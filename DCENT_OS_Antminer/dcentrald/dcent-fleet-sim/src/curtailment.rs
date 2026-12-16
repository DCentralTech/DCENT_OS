//! Fleet curtailment (sleep/wake) model — the A8 cut ladder, sim half.
//!
//! A8 (supremacy master plan §6): "Cut-ladder fleet path to ≤5 s → ~25 W
//! and ≤60 s restore (LuxOS bar), reboot-persistent sleep state; measure
//! in sim, later bench. Feeds P1 fleet."
//!
//! This module ports the ladder shape of the daemon's
//! `dcentrald-thermal::curtailment` controller into the simulator so the
//! fleet drill can MEASURE the latency honestly on loopback:
//!
//! - **Cut (sleep):** hash power is cut FIRST (hashrate → 0 at the moment
//!   the signed command is accepted — the workspace safety law "cut hash
//!   power before anything else"), then board power ramps down to the
//!   sleep floor within `cut_budget_s` (default 5 s, the A8 bar). Fans go
//!   to the sleep floor (modeled inside the watts ramp, not separately).
//! - **Sleep floor:** ~25 W (thermal crate's documented sleep target):
//!   PSU + control board + floor airflow only, watchdog + API serving +
//!   stratum connection stay up (they are the sim's own listeners).
//! - **Restore (wake):** voltage re-enable, chip re-enumeration and the
//!   frequency ramp are modeled as one monotonic ramp over `wake_ramp_s`
//!   (default 60 s, the A8 restore bar); hashrate and watts climb back to
//!   the device's active baseline.
//! - **Reboot-persistent sleep intent:** the sleep command is persisted
//!   to `<state_dir>/<device_id>.curtail.json` and re-applied at boot, so
//!   a device that reboots while curtained comes up STILL curtailed
//!   (demand-response participation survives restarts).
//!
//! The ladder is *time-parametric* on purpose: production bars are the
//! `Default` spec; tests and CI inject short budgets so the suite stays
//! fast while asserting the same state machine. The fleet drill (P1,
//! `dcent-fleet-demo`) runs the REAL budgets and records the measured
//! wall-clock latencies as evidence.
//!
//! Curtailment is commanded through the existing
//! `dcentos.signed-config-push/v1` path with the scalar field
//! `fleet_curtail = "sleep" | "wake"`. It is deliberately NOT a
//! SAFETY_DENYLIST entry: cutting hash power is the SAFE direction (the
//! denylist exists to stop fleet-wide *upward* actuation — voltage,
//! thermal ceilings, override acknowledgements); a curtailment command
//! must still be operator-signed and board-addressed like every push.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Sleep-floor power target (watts) — the A8 "~25 W" bar.
pub const SLEEP_WATTS: f64 = 25.0;
/// Cut budget (seconds): command-accepted → sleeping floor. A8 bar ≤ 5 s.
pub const CUT_BUDGET_S: f64 = 5.0;
/// Wake ramp (seconds): sleep floor → full active hashrate/watts.
/// A8 bar ≤ 60 s (LuxOS restore ladder).
pub const WAKE_RAMP_S: f64 = 60.0;

/// Curtailment state machine (mirrors `dcentrald-thermal` states).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CurtailState {
    /// Normal operation (mining at baseline).
    Active,
    /// Cutting: hash already down, power ramping to the floor.
    EnteringSleep,
    /// Sleep floor (~25 W). Reboot-persistent.
    Sleeping,
    /// Ramping back up to active baseline.
    Waking,
}

impl CurtailState {
    /// Stable wire string (status JSON + Prometheus label value).
    pub fn as_str(&self) -> &'static str {
        match self {
            CurtailState::Active => "active",
            CurtailState::EnteringSleep => "entering_sleep",
            CurtailState::Sleeping => "sleeping",
            CurtailState::Waking => "waking",
        }
    }

    /// Prometheus gauge value (documented in metrics_text).
    pub fn gauge(&self) -> f64 {
        match self {
            CurtailState::Active => 0.0,
            CurtailState::EnteringSleep => 1.0,
            CurtailState::Sleeping => 2.0,
            CurtailState::Waking => 3.0,
        }
    }
}

/// Time-parametric ladder spec (defaults = the production A8 bars).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CurtailSpec {
    /// Command-accepted → fully-at-floor budget.
    pub cut_budget_s: f64,
    /// Floor → fully-restored budget.
    pub wake_ramp_s: f64,
    /// Sleep-floor watts.
    pub sleep_watts: f64,
}

impl Default for CurtailSpec {
    fn default() -> Self {
        Self {
            cut_budget_s: CUT_BUDGET_S,
            wake_ramp_s: WAKE_RAMP_S,
            sleep_watts: SLEEP_WATTS,
        }
    }
}

/// The per-device curtailment model. `Instant`-driven: transitions
/// advance on `tick()` by wall-clock elapsed time, never by read count.
pub struct CurtailModel {
    spec: CurtailSpec,
    state: CurtailState,
    transition_started: Option<Instant>,
    /// Active-baseline hashrate (TH/s) the device restores to.
    active_ths: f64,
    /// Active-baseline wall power (W) the device restores to.
    active_watts: f64,
}

impl CurtailModel {
    /// New model at `Active` for a device with the given baselines.
    pub fn new(spec: CurtailSpec, active_ths: f64, active_watts: f64) -> Self {
        Self {
            spec,
            state: CurtailState::Active,
            transition_started: None,
            active_ths,
            active_watts,
        }
    }

    /// New model booted straight into the sleep floor (reboot-persistence
    /// path — the persisted intent is applied before serving).
    pub fn new_sleeping(spec: CurtailSpec, active_ths: f64, active_watts: f64) -> Self {
        Self {
            spec,
            state: CurtailState::Sleeping,
            transition_started: None,
            active_ths,
            active_watts,
        }
    }

    /// Accept a `fleet_curtail` command value. Returns `true` when a
    /// transition was started, `false` when already in the requested
    /// terminal state. Unknown values are refused by the caller (strict
    /// parse at the push boundary); this fn only takes canonical ones.
    pub fn command(&mut self, sleep: bool) -> bool {
        match (sleep, self.state) {
            (true, CurtailState::Active) | (true, CurtailState::Waking) => {
                self.state = CurtailState::EnteringSleep;
                self.transition_started = Some(Instant::now());
                true
            }
            (false, CurtailState::Sleeping) | (false, CurtailState::EnteringSleep) => {
                self.state = CurtailState::Waking;
                self.transition_started = Some(Instant::now());
                true
            }
            _ => false,
        }
    }

    /// Advance transitions by elapsed wall time. Called on every status /
    /// metrics read (the drill's poll loop); the internal clock makes the
    /// observation latency-bound, not read-count-bound.
    pub fn tick(&mut self) {
        let started = match self.transition_started {
            Some(t) => t,
            None => return,
        };
        let elapsed = started.elapsed().as_secs_f64();
        match self.state {
            CurtailState::EnteringSleep if elapsed >= self.spec.cut_budget_s => {
                self.state = CurtailState::Sleeping;
                self.transition_started = None;
            }
            CurtailState::Waking if elapsed >= self.spec.wake_ramp_s => {
                self.state = CurtailState::Active;
                self.transition_started = None;
            }
            _ => {}
        }
    }

    /// Current state (after an internal tick).
    pub fn state(&mut self) -> CurtailState {
        self.tick();
        self.state
    }

    /// Rendered telemetry for the current state: `(hashrate_ths, watts)`.
    /// Law: hash cuts to zero the instant a sleep command is accepted
    /// (during `EnteringSleep`), while power ramps down over the budget.
    pub fn render(&mut self) -> (f64, f64) {
        self.tick();
        let t = self
            .transition_started
            .map(|s| s.elapsed().as_secs_f64())
            .unwrap_or(0.0);
        match self.state {
            CurtailState::Active => (self.active_ths, self.active_watts),
            CurtailState::EnteringSleep => {
                let f = (t / self.spec.cut_budget_s).clamp(0.0, 1.0);
                (0.0, lerp(self.active_watts, self.spec.sleep_watts, f))
            }
            CurtailState::Sleeping => (0.0, self.spec.sleep_watts),
            CurtailState::Waking => {
                let f = (t / self.spec.wake_ramp_s).clamp(0.0, 1.0);
                (
                    lerp(0.0, self.active_ths, f),
                    lerp(self.spec.sleep_watts, self.active_watts, f),
                )
            }
        }
    }

    /// True once the cut has fully landed (drill assertion helper).
    pub fn is_sleeping(&mut self) -> bool {
        self.state() == CurtailState::Sleeping
    }

    /// The active baselines (drill restore verification input).
    pub fn baselines(&self) -> (f64, f64) {
        (self.active_ths, self.active_watts)
    }

    pub fn spec(&self) -> CurtailSpec {
        self.spec
    }
}

fn lerp(a: f64, b: f64, f: f64) -> f64 {
    a + (b - a) * f
}

/// Persisted sleep intent file for `<state_dir>/<device_id>.curtail.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CurtailIntent {
    /// Schema tag (durable contract, like every sim envelope). `String`
    /// (not `&'static str`) because the struct is DESERIALIZED from the
    /// on-disk file — a borrowed schema field cannot outlive the read.
    pub schema: String,
    /// True = boot into the sleep floor (reboot-persistent curtailment).
    pub sleep: bool,
}

/// `CurtailIntent` schema string.
pub const CURTAIL_INTENT_SCHEMA: &str = "dcentos.fleet-curtail-intent/v1";

/// Path of a device's persisted intent file under `state_dir`.
pub fn intent_path(state_dir: &Path, device_id: &str) -> PathBuf {
    state_dir.join(format!("{}.curtail.json", device_id))
}

/// Persist the intent (called on every accepted curtail command; best
/// effort is NOT acceptable here — a failed persist is an error the push
/// boundary reports, so persistence is honestly load-bearing).
pub fn persist_intent(state_dir: &Path, device_id: &str, sleep: bool) -> Result<(), SimCurtailError> {
    let path = intent_path(state_dir, device_id);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| SimCurtailError::Persist(format!("mkdir {}: {e}", parent.display())))?;
    }
    let body = serde_json::to_string(&CurtailIntent {
        schema: CURTAIL_INTENT_SCHEMA.to_string(),
        sleep,
    })
    .map_err(|e| SimCurtailError::Persist(format!("serialize: {e}")))?;
    std::fs::write(&path, body)
        .map_err(|e| SimCurtailError::Persist(format!("write {}: {e}", path.display())))
}

/// Read the persisted intent at boot (absent file = Active, as before).
pub fn load_intent(state_dir: &Path, device_id: &str) -> Result<Option<bool>, SimCurtailError> {
    let path = intent_path(state_dir, device_id);
    let body = match std::fs::read_to_string(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(SimCurtailError::Persist(format!(
                "read {}: {e}",
                path.display()
            )))
        }
    };
    let intent: CurtailIntent = serde_json::from_str(&body)
        .map_err(|e| SimCurtailError::Persist(format!("parse {}: {e}", path.display())))?;
    if intent.schema != CURTAIL_INTENT_SCHEMA {
        return Err(SimCurtailError::Persist(format!(
            "{}: unknown schema {:?}",
            path.display(),
            intent.schema
        )));
    }
    Ok(Some(intent.sleep))
}

/// Curtailment persistence errors (strict: surface, never swallow).
#[derive(Debug, thiserror::Error)]
pub enum SimCurtailError {
    #[error("curtailment intent persistence failed: {0}")]
    Persist(String),
}

/// The `fleet_curtail` config key (documented push contract).
pub const FLEET_CURTAIL_KEY: &str = "fleet_curtail";

/// Strict parse of the command value at the push boundary: exactly
/// `"sleep"` or `"wake"` (a typo'd curtailment command must refuse, not
/// default).
pub fn parse_command(value: &serde_json::Value) -> Result<bool, String> {
    match value.as_str() {
        Some("sleep") => Ok(true),
        Some("wake") => Ok(false),
        other => Err(format!(
            "fleet_curtail must be the string \"sleep\" or \"wake\" (got {other:?})"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast() -> CurtailSpec {
        CurtailSpec {
            cut_budget_s: 0.3,
            wake_ramp_s: 0.5,
            sleep_watts: 25.0,
        }
    }

    fn wait_for(model: &mut CurtailModel, want: CurtailState, budget_s: f64) -> bool {
        let start = Instant::now();
        while start.elapsed().as_secs_f64() < budget_s {
            if model.state() == want {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        model.state() == want
    }

    #[test]
    fn sleep_cut_lands_within_budget_and_hash_cuts_first() {
        let mut m = CurtailModel::new(fast(), 200.0, 3500.0);
        assert!(m.command(true), "cut starts from active");
        // Hash power is cut the instant the command is accepted.
        let (ths, _w) = m.render();
        assert_eq!(ths, 0.0, "hashrate must be 0 immediately after sleep command");
        // Watts ramp monotonically down; never below the floor.
        let mut last = 3500.0;
        for _ in 0..10 {
            std::thread::sleep(std::time::Duration::from_millis(35));
            let (_t, w) = m.render();
            assert!(w <= last + 1e-9, "watts must not rise during cut: {w} > {last}");
            assert!(w >= 25.0 - 1e-9, "watts never below the sleep floor");
            last = w;
        }
        assert!(
            wait_for(&mut m, CurtailState::Sleeping, 1.5),
            "cut lands within budget+slack"
        );
        let (ths, w) = m.render();
        assert_eq!(ths, 0.0);
        assert!((w - 25.0).abs() < 1e-9, "sleep floor is exactly spec watts");
    }

    #[test]
    fn wake_ramp_restores_baselines_within_budget() {
        let mut m = CurtailModel::new(fast(), 200.0, 3500.0);
        m.command(true);
        assert!(wait_for(&mut m, CurtailState::Sleeping, 1.5));
        assert!(m.command(false), "wake starts from sleeping");
        // Monotonic ramp on both axes.
        let (mut last_ths, mut last_w) = m.render();
        while m.state() == CurtailState::Waking {
            std::thread::sleep(std::time::Duration::from_millis(40));
            let (ths, w) = m.render();
            assert!(ths >= last_ths - 1e-9, "hashrate ramps up monotonically");
            assert!(w >= last_w - 1e-9, "watts ramp up monotonically");
            last_ths = ths;
            last_w = w;
        }
        assert!(wait_for(&mut m, CurtailState::Active, 1.5));
        let (ths, w) = m.render();
        assert!((ths - 200.0).abs() < 1e-9 && (w - 3500.0).abs() < 1e-9);
    }

    #[test]
    fn default_spec_is_the_a8_bar() {
        let s = CurtailSpec::default();
        assert_eq!(s.cut_budget_s, 5.0, "A8: cut ladder <= 5 s");
        assert_eq!(s.wake_ramp_s, 60.0, "A8: restore <= 60 s");
        assert_eq!(s.sleep_watts, 25.0, "A8: ~25 W floor");
    }

    #[test]
    fn redundant_commands_are_idempotent() {
        let mut m = CurtailModel::new(fast(), 13.5, 780.0);
        assert!(m.command(true));
        assert!(!m.command(true), "second sleep while cutting is a no-op");
        assert!(wait_for(&mut m, CurtailState::Sleeping, 1.5));
        assert!(!m.command(true), "sleep while sleeping is a no-op");
        assert!(m.command(false));
        assert!(!m.command(false), "wake while waking is a no-op");
    }

    #[test]
    fn command_parse_is_strict() {
        assert_eq!(parse_command(&serde_json::json!("sleep")), Ok(true));
        assert_eq!(parse_command(&serde_json::json!("wake")), Ok(false));
        assert!(parse_command(&serde_json::json!("Sleep")).is_err());
        assert!(parse_command(&serde_json::json!("halt")).is_err());
        assert!(parse_command(&serde_json::json!(true)).is_err());
        assert!(parse_command(&serde_json::json!(null)).is_err());
    }

    #[test]
    fn intent_roundtrip_and_absence() {
        let dir = std::env::temp_dir().join(format!("dcent-curtail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(load_intent(&dir, "dev0").expect("absent"), None);
        persist_intent(&dir, "dev0", true).expect("persist sleep");
        assert_eq!(load_intent(&dir, "dev0").expect("sleep intent"), Some(true));
        persist_intent(&dir, "dev0", false).expect("persist wake");
        assert_eq!(load_intent(&dir, "dev0").expect("wake intent"), Some(false));
        // Corrupt file (unknown schema) is a hard error, not silent Active.
        let path = intent_path(&dir, "dev0");
        std::fs::write(&path, "{\"schema\":\"other/v9\",\"sleep\":true}").expect("write junk");
        assert!(load_intent(&dir, "dev0").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn booted_sleeping_stays_at_floor() {
        let mut m = CurtailModel::new_sleeping(fast(), 86.0, 3250.0);
        assert_eq!(m.state(), CurtailState::Sleeping);
        let (ths, w) = m.render();
        assert_eq!((ths, w), (0.0, 25.0));
        // A wake command still works from the booted-sleeping state.
        assert!(m.command(false));
    }
}
