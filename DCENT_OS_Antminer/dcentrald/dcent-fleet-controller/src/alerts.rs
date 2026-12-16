//! Alert rules v0 — threshold rules on hashrate/watts/temps dispatching to
//! an operator-configured webhook, fail-soft.
//!
//! Semantics ported from the toolbox's alerting layer
//! (`dcent-toolbox/core/alerting.py`): sink abstraction, secret/URL
//! redaction in logs, and FAIL-SOFT delivery — an unreachable webhook is
//! logged and swallowed, never a controller crash. The toolbox's
//! Telegram/SMTP sinks are Phase B; the webhook sink (the operator's own
//! LAN endpoint) is the v0 no-cloud surface.

use crate::egress::{EgressGuard, EgressPurpose};
use crate::httpc;
use serde::{Deserialize, Serialize};

/// Metric a rule thresholds on.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Metric {
    HashrateThs,
    PowerWatts,
    MaxTempC,
}

/// Comparison direction.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Comparator {
    Below,
    Above,
}

/// One alert rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AlertRule {
    pub name: String,
    pub metric: Metric,
    pub comparator: Comparator,
    pub threshold: f64,
    /// Restrict to one board_target (None = every device).
    #[serde(default)]
    pub board_target: Option<String>,
}

impl AlertRule {
    /// Does `value` breach this rule?
    pub fn breaches(&self, value: f64) -> bool {
        match self.comparator {
            Comparator::Below => value < self.threshold,
            Comparator::Above => value > self.threshold,
        }
    }
}

/// A fired alert (the webhook payload).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct AlertEvent {
    pub rule: String,
    pub device_id: String,
    pub board_target: String,
    pub metric: Metric,
    pub value: f64,
    pub threshold: f64,
}

/// Extract the rule's metric from a collected status value. Status is
/// passed as its three scalar projections (kept as a small struct so the
/// engine stays decoupled from the REST layer's JSON).
#[derive(Debug, Clone, Copy)]
pub struct StatusScalars {
    pub hashrate_ths: f64,
    pub power_watts: f64,
    pub max_temp_c: Option<f64>,
}

/// Webhook sink: POSTs alert events as JSON to the operator-configured
/// `host:port/path`. Fail-soft: delivery errors are logged (redacted —
/// host and path only) and returned, never propagated fatally.
#[derive(Debug, Clone)]
pub struct WebhookSink {
    host: String,
    port: u16,
    path: String,
}

impl WebhookSink {
    /// Parse an `http://host:port/path` webhook URL. HTTPS is Phase B
    /// (would add a TLS stack decision); anything else is refused.
    pub fn from_url(url: &str) -> Result<Self, String> {
        let rest = url
            .strip_prefix("http://")
            .ok_or_else(|| "webhook URL must be http:// (https is Phase B)".to_string())?;
        let (authority, path) = match rest.split_once('/') {
            Some((a, p)) => (a, format!("/{p}")),
            None => (rest, "/".to_string()),
        };
        let (host, port) = authority
            .rsplit_once(':')
            .and_then(|(h, p)| p.parse::<u16>().ok().map(|p| (h.to_string(), p)))
            .ok_or_else(|| "webhook URL must carry an explicit :port".to_string())?;
        if host.is_empty() {
            return Err("webhook host must not be empty".to_string());
        }
        Ok(Self { host, port, path })
    }

    /// `host:port` for the egress guard's webhook allowlist.
    pub fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// The full URL form (for consistency checks against config).
    pub fn url(&self) -> String {
        format!("http://{}:{}{}", self.host, self.port, self.path)
    }

    /// Deliver one event. Returns Ok(()) when the sink accepted (2xx),
    /// Err otherwise — the ENGINE swallows errors (fail-soft), callers
    /// who want hard failure opt in themselves.
    pub fn deliver(&self, event: &AlertEvent, guard: &EgressGuard) -> Result<(), String> {
        let body = serde_json::to_string(event).map_err(|e| e.to_string())?;
        match httpc::post_json(
            guard,
            &self.host,
            self.port,
            &self.path,
            &body,
            EgressPurpose::OperatorWebhook,
        ) {
            Ok(resp) if (200..300).contains(&resp.status) => Ok(()),
            Ok(resp) => Err(format!(
                "webhook returned {} for rule {}",
                resp.status, event.rule
            )),
            Err(e) => Err(format!("webhook delivery failed: {e}")),
        }
    }
}

/// The rules engine: evaluate collected statuses against rules, dispatch
/// breaches to the webhook sink, fail-soft on everything.
#[derive(Debug, Clone)]
pub struct AlertEngine {
    pub rules: Vec<AlertRule>,
    pub sink: WebhookSink,
}

impl AlertEngine {
    /// Evaluate one device's scalars; returns the events that fired.
    pub fn evaluate(
        &self,
        device_id: &str,
        board_target: &str,
        s: &StatusScalars,
    ) -> Vec<AlertEvent> {
        self.rules
            .iter()
            .filter(|r| r.board_target.as_deref().is_none_or(|b| b == board_target))
            .filter_map(|r| {
                let value = match r.metric {
                    Metric::HashrateThs => s.hashrate_ths,
                    Metric::PowerWatts => s.power_watts,
                    Metric::MaxTempC => s.max_temp_c?,
                };
                r.breaches(value).then_some(AlertEvent {
                    rule: r.name.clone(),
                    device_id: device_id.to_string(),
                    board_target: board_target.to_string(),
                    metric: r.metric,
                    value,
                    threshold: r.threshold,
                })
            })
            .collect()
    }

    /// Dispatch events to the sink. FAIL-SOFT: every delivery error is
    /// logged (webhook authority only — no query strings, no creds) and
    /// swallowed; the returned counts summarize what happened.
    pub fn dispatch_fail_soft(&self, events: &[AlertEvent], guard: &EgressGuard) -> (usize, usize) {
        let mut delivered = 0usize;
        let mut failed = 0usize;
        for event in events {
            match self.sink.deliver(event, guard) {
                Ok(()) => delivered += 1,
                Err(e) => {
                    failed += 1;
                    // Redacted: authority (host:port) only, never the full URL.
                    tracing::warn!(target: "fleet_alerts", webhook = %self.sink.authority(), "{e}");
                }
            }
        }
        (delivered, failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scalars(hashrate: f64, watts: f64, temp: Option<f64>) -> StatusScalars {
        StatusScalars {
            hashrate_ths: hashrate,
            power_watts: watts,
            max_temp_c: temp,
        }
    }

    #[test]
    fn rule_breach_logic_is_directional() {
        let rule = AlertRule {
            name: "low-hash".into(),
            metric: Metric::HashrateThs,
            comparator: Comparator::Below,
            threshold: 5.0,
            board_target: None,
        };
        assert!(rule.breaches(1.0));
        assert!(!rule.breaches(5.0));
        assert!(!rule.breaches(50.0));
        let hot = AlertRule {
            name: "hot".into(),
            metric: Metric::MaxTempC,
            comparator: Comparator::Above,
            threshold: 80.0,
            board_target: None,
        };
        assert!(hot.breaches(85.0));
        assert!(!hot.breaches(70.0));
    }

    #[test]
    fn engine_fires_only_on_matching_board_and_metric() {
        let engine = AlertEngine {
            rules: vec![AlertRule {
                name: "s9-low-hash".into(),
                metric: Metric::HashrateThs,
                comparator: Comparator::Below,
                threshold: 5.0,
                board_target: Some("am1-s9".into()),
            }],
            sink: WebhookSink::from_url("http://127.0.0.1:1/hook").expect("url"),
        };
        let fired = engine.evaluate("d1", "am1-s9", &scalars(1.0, 700.0, Some(60.0)));
        assert_eq!(fired.len(), 1);
        assert_eq!(fired.first().map(|e| e.rule.as_str()), Some("s9-low-hash"));
        // Different board: rule silent.
        assert!(engine
            .evaluate("d2", "am3-s21", &scalars(1.0, 700.0, Some(60.0)))
            .is_empty());
        // Missing temp: MaxTempC rules silent, no panic.
        let engine2 = AlertEngine {
            rules: vec![AlertRule {
                name: "hot".into(),
                metric: Metric::MaxTempC,
                comparator: Comparator::Above,
                threshold: 80.0,
                board_target: None,
            }],
            sink: WebhookSink::from_url("http://127.0.0.1:1/hook").expect("url"),
        };
        assert!(engine2
            .evaluate("d3", "am1-s9", &scalars(1.0, 700.0, None))
            .is_empty());
    }

    #[test]
    fn webhook_url_parsing_is_strict() {
        assert!(WebhookSink::from_url("http://127.0.0.1:9090/hook").is_ok());
        assert!(WebhookSink::from_url("http://127.0.0.1:9090").is_ok());
        assert!(WebhookSink::from_url("https://127.0.0.1:9090/hook").is_err());
        assert!(WebhookSink::from_url("http://127.0.0.1/hook").is_err());
        let sink = WebhookSink::from_url("http://203.0.113.5:9090/alert").expect("ok");
        assert_eq!(sink.authority(), "203.0.113.5:9090");
    }

    #[test]
    fn dispatch_is_fail_soft_when_sink_is_down() {
        let engine = AlertEngine {
            rules: vec![],
            sink: WebhookSink::from_url("http://127.0.0.1:1/hook").expect("url"),
        };
        let event = AlertEvent {
            rule: "r".into(),
            device_id: "d".into(),
            board_target: "am1-s9".into(),
            metric: Metric::HashrateThs,
            value: 1.0,
            threshold: 5.0,
        };
        let guard = EgressGuard::new().with_webhook("127.0.0.1:1");
        let (delivered, failed) = engine.dispatch_fail_soft(&[event], &guard);
        assert_eq!(delivered, 0);
        assert_eq!(failed, 1); // swallowed, counted, not propagated
    }
}
