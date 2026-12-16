//! BitAxe Accessory Protocol (BAP) UART2 host adapter (`#12`).
//!
//! Wires `dcentaxe_bap::BapServer` on `UART_NUM_2` (GPIO39 TX / GPIO40 RX,
//! 115200-8N1) for BitAxe Touch, GT Touch, and DCENT_axe BAP-equipped boards.
//!
//! Safety contract (BAP-2):
//! - Every frequency/voltage mutation routes through
//!   `DcentAxeConfig::qualify_operating_point()` before mutating config or NVS.
//! - Unauthenticated Wi-Fi credential writes over the external UART header are
//!   refused fail-closed.
//! - Lock acquisition strictly follows the canonical `SharedState` order
//!   (`stats -> config -> telemetry -> swarm -> nvs`).

use std::time::{Duration, Instant};

use dcentaxe_bap::uart::EspBapTransport;
use dcentaxe_bap::{AppSnapshot, BapAppState, BapServer};
use esp_idf_hal::gpio::{self, InputPin, OutputPin};
use esp_idf_hal::uart::{Uart, UartDriver};
use log::{info, warn};

use crate::config::ControlSurface;
use crate::nvs_config;
use crate::shared::{self, SharedState};

const BAP_POLL_CADENCE: Duration = Duration::from_millis(100);
const BAP_IDENTIFY_WINDOW_SECS: u64 = 30;
const BAP_MIN_FAN_PCT: u8 = 20;

pub struct SharedBapAppState {
    state: SharedState,
}

impl SharedBapAppState {
    pub fn new(state: SharedState) -> Self {
        Self { state }
    }

    fn persist_config(&self, cfg_snapshot: &crate::config::DcentAxeConfig) {
        if let Ok(mut guard) = self.state.nvs.lock() {
            if let Some(nvs) = guard.as_mut() {
                if let Err(e) = nvs_config::save_config(nvs, cfg_snapshot) {
                    warn!("BAP: failed to persist updated config: {}", e);
                }
            }
        }
    }
}

impl BapAppState for SharedBapAppState {
    fn snapshot(&self) -> AppSnapshot {
        // Canonical lock order: stats -> config -> telemetry.
        let stats_snap = self
            .state
            .stats
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot();
        let cfg = self
            .state
            .config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let telem = self
            .state
            .telemetry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        let device_model = cfg.board_config().model.name().to_string();
        AppSnapshot {
            hashrate_ghs: stats_snap.hashrate_5m_ghs,
            hashrate_1m_ghs: stats_snap.hashrate_1m_ghs,
            temperature_c: telem.chip_temp_c,
            power_w: telem.power_w,
            voltage_mv: telem.voltage_mv.unwrap_or(0.0),
            current_ma: telem.current_ma,
            shares_accepted: stats_snap.accepted_shares,
            shares_rejected: stats_snap.rejected_shares,
            frequency_mhz: cfg.target_frequency,
            asic_voltage_mv: cfg.target_voltage_mv,
            fan_speed_pct: telem.fan_speed_pct,
            auto_fan: cfg.fan_target_temp_c > 0,
            best_difficulty: stats_snap.best_difficulty,
            block_height: u64::from(stats_snap.block_height),
            wifi_connected: !telem.device_ip.is_empty() && telem.device_ip != "?.?.?.?",
            wifi_ssid: cfg.wifi_ssid,
            wifi_rssi_dbm: telem.wifi_rssi,
            device_model,
            firmware_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }

    fn set_frequency(&self, mhz: f32) -> Result<(), String> {
        let updated = {
            let mut cfg = self.state.config.lock().unwrap_or_else(|e| e.into_inner());
            let q = cfg.qualify_operating_point(
                mhz,
                cfg.target_voltage_mv,
                ControlSurface::LegacyRest,
            );
            if q.refused {
                return Err(format!("frequency {:.1} MHz refused by board envelope", mhz));
            }
            cfg.target_frequency = q.frequency_mhz;
            cfg.clone()
        };
        self.persist_config(&updated);
        info!("BAP: frequency set to {:.1} MHz", updated.target_frequency);
        Ok(())
    }

    fn set_asic_voltage(&self, mv: u16) -> Result<(), String> {
        let updated = {
            let mut cfg = self.state.config.lock().unwrap_or_else(|e| e.into_inner());
            let q = cfg.qualify_operating_point(
                cfg.target_frequency,
                mv,
                ControlSurface::LegacyRest,
            );
            if q.refused {
                return Err(format!("voltage {} mV refused by board envelope", mv));
            }
            cfg.target_voltage_mv = q.voltage_mv;
            cfg.clone()
        };
        self.persist_config(&updated);
        info!("BAP: core voltage set to {} mV", updated.target_voltage_mv);
        Ok(())
    }

    fn set_fan_speed(&self, pct: u8) -> Result<(), String> {
        let clamped = pct.clamp(BAP_MIN_FAN_PCT, 100);
        let updated = {
            let mut cfg = self.state.config.lock().unwrap_or_else(|e| e.into_inner());
            cfg.fan_target_temp_c = 0;
            cfg.fan_speed_pct = clamped;
            cfg.clone()
        };
        self.persist_config(&updated);
        info!("BAP: manual fan speed set to {}%", clamped);
        Ok(())
    }

    fn set_auto_fan(&self, enabled: bool) -> Result<(), String> {
        let updated = {
            let mut cfg = self.state.config.lock().unwrap_or_else(|e| e.into_inner());
            cfg.fan_target_temp_c = if enabled { 65 } else { 0 };
            cfg.clone()
        };
        self.persist_config(&updated);
        info!("BAP: auto-fan set to {}", enabled);
        Ok(())
    }

    fn set_wifi_ssid(&self, _ssid: &str) -> Result<(), String> {
        // BAP-2: never expose passwordless Wi-Fi credential rewrites over UART.
        Err("Wi-Fi credentials must be changed via authenticated dashboard or setup portal".into())
    }

    fn set_wifi_password(&self, _password: &str) -> Result<(), String> {
        // BAP-2: never expose passwordless Wi-Fi credential rewrites over UART.
        Err("Wi-Fi credentials must be changed via authenticated dashboard or setup portal".into())
    }

    fn restart_mining(&self) -> Result<(), String> {
        info!("BAP: restart requested by accessory — scheduling reboot");
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(500));
            unsafe {
                esp_idf_svc::sys::esp_restart();
            }
        });
        Ok(())
    }

    fn identify(&self) -> Result<(), String> {
        let now_s = shared::unix_time_ms() / 1000;
        let mut swarm = self.state.swarm.lock().unwrap_or_else(|e| e.into_inner());
        swarm.identify_until_epoch_s = now_s.saturating_add(BAP_IDENTIFY_WINDOW_SECS);
        info!("BAP: identify requested ({}s)", BAP_IDENTIFY_WINDOW_SECS);
        Ok(())
    }
}

/// Spawn the BAP UART2 server on a background thread. Fail-soft on UART init
/// error so base mining is never disturbed.
pub fn spawn<UART, TX, RX>(state: SharedState, uart: UART, tx: TX, rx: RX)
where
    UART: Uart + 'static,
    TX: OutputPin + 'static,
    RX: InputPin + 'static,
{
    let cfg = EspBapTransport::recommended_config();
    let driver = match UartDriver::new(
        uart,
        tx,
        rx,
        Option::<gpio::AnyIOPin<'_>>::None,
        Option::<gpio::AnyIOPin<'_>>::None,
        &cfg,
    ) {
        Ok(drv) => drv,
        Err(e) => {
            warn!("BAP: UART2 init failed ({:?}) — BAP accessory link disabled", e);
            return;
        }
    };

    let app = SharedBapAppState::new(state);
    let mut server = BapServer::new(EspBapTransport::new(driver), app);

    if let Err(e) = std::thread::Builder::new()
        .name("bap-uart".into())
        .stack_size(6 * 1024)
        .spawn(move || {
            info!("BAP: UART2 server started (115200-8N1, GPIO39 TX / GPIO40 RX)");
            let epoch = Instant::now();
            loop {
                let now_ms = epoch.elapsed().as_millis() as u64;
                if let Err(e) = server.poll_frames(now_ms) {
                    warn!("BAP: poll_frames error: {:?}", e);
                }
                if let Err(e) = server.tick_subscriptions(now_ms) {
                    warn!("BAP: tick_subscriptions error: {:?}", e);
                }
                std::thread::sleep(BAP_POLL_CADENCE);
            }
        })
    {
        warn!("BAP: failed to spawn UART2 server thread: {}", e);
    }
}
