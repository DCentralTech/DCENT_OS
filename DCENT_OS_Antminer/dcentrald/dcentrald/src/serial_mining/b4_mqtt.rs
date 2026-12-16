//! Bind the installed MQTT publisher to the active serial owner's stats.
use super::b4_mqtt_lifecycle::{maintain, sample};
use crate::runtime::notifications::{RuntimeMqttConfig, RuntimeNotificationConfig};
use dcentrald_api::mqtt::{run_publisher, withdraw_device_discovery, MqttPublisherConfig};
use std::time::Duration;
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;

struct Published {
    config: RuntimeMqttConfig,
    options: MqttPublisherConfig,
    mac: String,
}

impl PartialEq for Published {
    fn eq(&self, other: &Self) -> bool {
        self.config == other.config && self.options.device == other.options.device && self.mac == other.mac
    }
}

pub(super) async fn observe(
    mut settings: RuntimeMqttConfig,
    reload: Option<String>,
    state: watch::Receiver<dcentrald_api::MinerState>,
    power: watch::Receiver<dcentrald_autotuner::LivePowerEstimate>,
    stop: CancellationToken,
) {
    let (stats, _) = broadcast::channel(16);
    let samples = sample(state, power, stats.clone(), Duration::from_secs(1));
    let publisher = maintain(stop.clone(), Duration::from_secs(5), || {
        if let Some(config) = reload.as_deref().and_then(|path| RuntimeNotificationConfig::load(path).ok()) {
            settings = config.mqtt;
        }
        if !settings.enabled {
            return None;
        }
        let mac = std::fs::read_to_string("/sys/class/net/eth0/address").ok()?;
        Some(Published { config: settings.clone(), options: settings.publisher_config(), mac: mac.trim().to_owned() })
    }, |active| Box::pin(run_publisher(
        active.options.clone(), stats.subscribe(), active.mac.clone(), stop.child_token(), None,
    )), |old, next| old.config.discovery && next.is_none_or(|next|
        !next.config.discovery || next.config.broker != old.config.broker
            || next.config.topic_prefix != old.config.topic_prefix
            || next.mac != old.mac || next.options.device != old.options.device),
    |old| {
        let config = old.options.clone();
        let mac = old.mac.clone();
        Box::pin(async move { withdraw_device_discovery(&config, &mac).await })
    });
    tokio::select! {
        biased;
        _ = stop.cancelled() => {},
        _ = samples => {},
        _ = publisher => {},
    }
}
