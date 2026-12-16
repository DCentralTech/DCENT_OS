// SPDX-License-Identifier: GPL-3.0-or-later
//
// DCENT_axe Avalon — entry point for the Canaan Avalon Nano 3 / Nano 3S / Mini 3.
//
// A7/D68 Fail-Closed Pool Policy:
//   When no owner config file exists (or pool URL/worker is empty/placeholder),
//   the daemon stays IDLE and NEVER hashes to a hardcoded third-party pool.
//
// Thermal / Fan / Watchdog Supervision:
//   Runs continuous in-loop supervision over K230 hwmon SoC-die temps, IIO-NTC
//   hashboard temps, sysfs PWM fan control (honoring the Home 30% PWM cap),
//   `/dev/timer5` fan tachometer, I2C INA226/HUSB238A telemetry, and Linux
//   `/dev/watchdog` keepalives (never writing magic-close `'V'` on fault).

mod bridge;
mod config;

use anyhow::Result;
use dcentaxe_nano3s_hal::pwm::FanPwmProfile;
use tracing::{error, info, warn};

/// Mining-loop pacing.
#[cfg(unix)]
const LOOP_TICK_MS: u64 = 10;
/// Run thermal, fan, power, and watchdog supervision every 100 loop ticks (~1s).
#[cfg(unix)]
const SUPERVISION_EVERY_TICKS: u64 = 100;

/// Decision produced by the in-loop thermal/fan/watchdog supervisor.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ThermalSupervisionAction {
    /// Temperatures healthy; set clamped PWM duty and kick hardware WDT.
    Nominal { target_duty_pct: u8, max_temp_c: f32 },
    /// Above `temp_warn_c` but below `temp_cut_c`; ramp fan (clamped to profile) and kick WDT.
    WarnRamp { target_duty_pct: u8, max_temp_c: f32 },
    /// At/above `temp_cut_c` or sensor loss: CUT mining immediately (never kick WDT on fault).
    ThermalCut {
        target_duty_pct: u8,
        max_temp_c: Option<f32>,
        reason: &'static str,
    },
}

/// Pure thermal + profile-clamped fan control decision (host-testable).
pub fn evaluate_thermal_decision(
    max_temp_c: Option<f32>,
    warn_c: f32,
    cut_c: f32,
    profile: FanPwmProfile,
    allow_sensorless_lab_bypass: bool,
) -> ThermalSupervisionAction {
    let Some(t) = max_temp_c else {
        if allow_sensorless_lab_bypass {
            return ThermalSupervisionAction::Nominal {
                target_duty_pct: profile.clamp_duty_pct(30),
                max_temp_c: 0.0,
            };
        }
        return ThermalSupervisionAction::ThermalCut {
            target_duty_pct: profile.clamp_duty_pct(100),
            max_temp_c: None,
            reason: "no plausible thermal telemetry reading",
        };
    };

    if t >= cut_c {
        return ThermalSupervisionAction::ThermalCut {
            target_duty_pct: profile.clamp_duty_pct(100),
            max_temp_c: Some(t),
            reason: "temperature reached or exceeded hard cut threshold",
        };
    }

    if t >= warn_c {
        let span = (cut_c - warn_c).max(1.0);
        let frac = ((t - warn_c) / span).clamp(0.0, 1.0);
        let requested = (30.0 + frac * 70.0).round() as u8;
        return ThermalSupervisionAction::WarnRamp {
            target_duty_pct: profile.clamp_duty_pct(requested),
            max_temp_c: t,
        };
    }

    ThermalSupervisionAction::Nominal {
        target_duty_pct: profile.clamp_duty_pct(25),
        max_temp_c: t,
    }
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    info!("dcentaxe-nano3s {} starting", env!("CARGO_PKG_VERSION"));
    info!("target: Canaan Avalon Nano 3 / Nano 3S / Mini 3 (K230 RISC-V Linux)");

    let board = dcentaxe_nano3s_hal::detect_platform();
    info!(?board, "platform detection complete");

    let Some(cfg) = config::load()? else {
        warn!(
            "no owner pool config found ($DCENTAXE_NANO3S_CONFIG, /data/dcentaxe-nano3s.toml, \
             or ./dcentaxe-nano3s.toml) — staying IDLE (fail-closed A7/D68 policy; no default pool)"
        );
        return Ok(());
    };
    cfg.validate_owner_pool()?;
    info!(
        pool_url = %cfg.pool.url,
        pool_port = cfg.pool.port,
        worker = %cfg.pool.worker_name,
        target_freq = cfg.miner.frequency_mhz,
        home_fan_cap = cfg.safety.home_fan_cap,
        "owner config validated"
    );

    #[cfg(not(unix))]
    {
        error!("dcentaxe-nano3s requires a Unix host (SysV msgq is unsupported on Windows)");
        return Ok(());
    }

    #[cfg(unix)]
    {
        run_unix_main(&cfg)
    }
}

/// Lab-only escape hatch for missing thermal sensors. Default OFF; loudly logged.
#[cfg(unix)]
const UNSAFE_LAB_SAFETY_BYPASS_ENV: &str = "DCENTAXE_UNSAFE_LAB_SAFETY_BYPASS";

/// K230 on-die sensor documented range: -40..=125 °C (±3 °C).
#[cfg(unix)]
const K230_DIE_MILLIC_MIN: i32 = -40_000;
#[cfg(unix)]
const K230_DIE_MILLIC_MAX: i32 = 125_000;

/// Read highest plausible temperature across K230 hwmon SoC-die sensors and
/// IIO-NTC hashboard ADC channels.
#[cfg(unix)]
fn sample_max_temp_c(ntc_channels: &[u8]) -> Option<f32> {
    let mut max_c: Option<f32> = None;
    if let Ok(temps) = dcentaxe_nano3s_hal::temp::read_all_temps() {
        for (label, millic) in temps {
            if (K230_DIE_MILLIC_MIN..=K230_DIE_MILLIC_MAX).contains(&millic) {
                let c = (millic as f32) / 1000.0;
                tracing::debug!(label = %label, temp_c = c, "hwmon temp sample");
                max_c = Some(max_c.map_or(c, |prev| prev.max(c)));
            }
        }
    }
    if !ntc_channels.is_empty() {
        let params = dcentaxe_nano3s_hal::temp::NtcParams::standard_10k_3950();
        if let Ok(ntc_readings) = dcentaxe_nano3s_hal::temp::read_iio_ntc_channels(ntc_channels, &params)
        {
            for (label, c) in ntc_readings {
                tracing::debug!(label = %label, temp_c = c, "IIO-NTC temp sample");
                max_c = Some(max_c.map_or(c, |prev| prev.max(c)));
            }
        }
    }
    max_c
}

#[cfg(unix)]
#[allow(deprecated)]
fn run_unix_main(cfg: &config::Config) -> Result<()> {
    use std::cell::RefCell;
    use std::sync::mpsc;
    use std::time::Duration;

    use tracing::debug;

    use dcentaxe_asic::common::AsicModel;
    use dcentaxe_asic::AsicDriver;
    use dcentaxe_mining::dispatcher::{DispatcherConfig, MiningDispatcher};
    use dcentaxe_nano3s_asic::AvalonShimDriver;
    use dcentaxe_nano3s_hal::husb238a;
    use dcentaxe_nano3s_hal::i2c::LinuxI2cBus;
    use dcentaxe_nano3s_hal::ina226::{self, Ina226Scale};
    use dcentaxe_nano3s_hal::pwm::SysfsPwmChannel;
    use dcentaxe_nano3s_hal::timer::{LinuxTimer5Tach, TachReader};
    use dcentaxe_nano3s_hal::wdt::{HardwareWatchdog, LinuxWatchdog};
    use dcentaxe_stratum::{MiningEvent, MiningWork, StratumClient, StratumConfig, StratumEvent};

    let lab_bypass = std::env::var(UNSAFE_LAB_SAFETY_BYPASS_ENV).ok().as_deref() == Some("1");
    let fan_profile = if cfg.safety.home_fan_cap {
        FanPwmProfile::HomeQuiet
    } else {
        FanPwmProfile::Standard
    };

    // ── Pre-loop thermal guard (hwmon SoC-die + IIO-NTC) ────────────────────
    let initial_temp = sample_max_temp_c(&cfg.safety.ntc_channels);
    if initial_temp.is_none() && !lab_bypass {
        error!(
            "refusing to enter mining loop: no plausible hwmon or IIO-NTC temperature reading \
             resolved (bench override: {}=1)",
            UNSAFE_LAB_SAFETY_BYPASS_ENV
        );
        return Ok(());
    }
    if initial_temp.is_none() && lab_bypass {
        warn!(
            "{}=1 set — entering lab loop without thermal telemetry",
            UNSAFE_LAB_SAFETY_BYPASS_ENV
        );
    }

    // ── Optional Linux HAL actuators & telemetry handles ────────────────────
    let pwm_ch = match SysfsPwmChannel::new(
        cfg.safety.pwm_chip,
        cfg.safety.pwm_channel,
        cfg.safety.pwm_period_ns,
        fan_profile,
    ) {
        Ok(ch) => {
            if let Err(e) = ch.export().and_then(|()| ch.configure_period()) {
                warn!(error = %e, "sysfs PWM init unavailable on this host");
                None
            } else {
                Some(ch)
            }
        }
        Err(e) => {
            warn!(error = %e, "invalid PWM configuration");
            None
        }
    };

    let mut tach = match LinuxTimer5Tach::open_default(1000) {
        Ok(t) => Some(t),
        Err(e) => {
            debug!(error = %e, "/dev/timer5 tachometer unavailable");
            None
        }
    };

    let mut i2c_bus = cfg.safety.i2c_bus.as_deref().and_then(|dev| {
        LinuxI2cBus::open(dev)
            .map_err(|e| debug!(dev, error = %e, "I2C telemetry bus unavailable"))
            .ok()
    });
    let ina_scale = Ina226Scale::for_max_current(10.0, 0.005).ok();

    let mut wdt = match LinuxWatchdog::open_default(cfg.safety.wdt_timeout_secs) {
        Ok(w) => {
            info!(
                timeout_secs = w.timeout_secs(),
                "Linux /dev/watchdog armed for mining loop"
            );
            Some(w)
        }
        Err(e) => {
            debug!(error = %e, "/dev/watchdog unavailable");
            None
        }
    };

    warn!(
        "opening DEPRECATED lab-only AvalonShimDriver (BUSL RT-Smart blob shim); \
         shipping images must use clean-room dcent-avalon-a3197s"
    );
    let mut driver = match AvalonShimDriver::open_default() {
        Ok(d) => {
            info!("AvalonShimDriver opened (lab-only)");
            d
        }
        Err(e) => {
            warn!(error = %e, "AvalonShimDriver::open_default() failed");
            if let Some(ref mut w) = wdt {
                let _ = w.disarm_clean_shutdown();
            }
            return Ok(());
        }
    };

    let chip_count_hint = cfg.miner.asic_count;
    let detected = match driver.init(cfg.miner.frequency_mhz, chip_count_hint, 256.0) {
        Ok(n) => {
            info!(chips = n, "driver.init() succeeded");
            n
        }
        Err(e) => {
            warn!(error = %e, "driver.init() failed — daemon exiting");
            if let Some(ref mut w) = wdt {
                let _ = w.disarm_clean_shutdown();
            }
            return Ok(());
        }
    };

    let driver_cell: RefCell<Box<dyn AsicDriver>> = RefCell::new(Box::new(driver));
    let (event_tx, event_rx) = mpsc::channel::<StratumEvent>();
    let (share_tx, share_rx) = mpsc::channel::<MiningEvent>();

    let stratum_config = StratumConfig {
        url: cfg.pool.url.clone(),
        port: cfg.pool.port,
        worker_name: cfg.pool.worker_name.clone(),
        password: cfg.pool.password.clone(),
        suggest_difficulty: cfg.pool.suggest_difficulty,
        version_rolling: cfg.pool.version_rolling,
    };
    let _stratum = std::thread::Builder::new()
        .name("stratum".into())
        .spawn(move || {
            let mut client = StratumClient::new(stratum_config, event_tx, share_rx);
            client.run();
            warn!("StratumClient::run returned — pool thread exiting");
        })
        .expect("failed to spawn stratum thread");

    let asic_count_for_cfg = if detected > 0 { detected } else { 12 };
    let dispatcher_cfg = DispatcherConfig::for_avalon(cfg.miner.frequency_mhz, asic_count_for_cfg);
    let mut dispatcher = MiningDispatcher::new(event_rx, share_tx, dispatcher_cfg);
    info!("MiningDispatcher constructed");

    let mut send_work_fn = |work: &MiningWork, job_id: u8| -> Result<(), String> {
        let job = bridge::avalon_work_to_job(work, job_id);
        driver_cell
            .borrow_mut()
            .send_work(&job)
            .map_err(|e| e.to_string())
    };

    let mut process_work_fn = || -> Vec<(u8, u32, u32, u32, u8)> {
        match driver_cell.borrow_mut().read_responses(LOOP_TICK_MS as u16) {
            Ok(rs) => rs
                .into_iter()
                .filter_map(bridge::avalon_nonce_for_dispatcher)
                .collect(),
            Err(e) => {
                debug!(error = %e, "read_responses failed");
                Vec::new()
            }
        }
    };

    let mut apply_hw_fn = |new_diff: Option<f64>, new_mask: Option<u32>| {
        if let Some(mask) = new_mask {
            if let Err(e) = driver_cell.borrow_mut().set_version_mask(mask) {
                error!(error = %e, "set_version_mask failed");
            }
        }
        if let Some(diff) = new_diff {
            if let Err(e) = driver_cell.borrow_mut().set_difficulty(diff) {
                error!(error = %e, "set_difficulty failed");
            }
        }
    };

    let max = AsicModel::Avalon.max_frequency();
    let min = AsicModel::Avalon.min_frequency();
    info!(min_freq = min, max_freq = max, "entering supervised mining loop");

    let mut tick: u64 = 0;
    loop {
        if tick % SUPERVISION_EVERY_TICKS == 0 {
            let max_temp = sample_max_temp_c(&cfg.safety.ntc_channels);
            let action = evaluate_thermal_decision(
                max_temp,
                cfg.safety.temp_warn_c,
                cfg.safety.temp_cut_c,
                fan_profile,
                lab_bypass,
            );
            match action {
                ThermalSupervisionAction::Nominal { target_duty_pct, .. }
                | ThermalSupervisionAction::WarnRamp { target_duty_pct, .. } => {
                    if let Some(ref ch) = pwm_ch {
                        if let Err(e) = ch.set_duty_pct(target_duty_pct) {
                            warn!(error = %e, "fan PWM update failed");
                        }
                    }
                    if let Some(ref mut t) = tach {
                        if let Ok(rpm) = t.read_rpm() {
                            debug!(fan_rpm = rpm, "timer5 fan tach reading");
                        }
                    }
                    if let Some(ref mut bus) = i2c_bus {
                        if let Some(ref scale) = ina_scale {
                            if let Ok(sample) = ina226::read_sample_over_i2c(bus, 0x40, scale) {
                                debug!(
                                    bus_mv = sample.bus_mv,
                                    power_w = sample.power_w,
                                    "INA226 input-rail sample"
                                );
                            }
                        }
                        if let Ok(pd) = husb238a::read_status(bus, husb238a::DEFAULT_I2C_ADDR) {
                            debug!(
                                attached = pd.attached,
                                contract_mv = pd.contract_voltage_mv,
                                contract_ma = pd.contract_current_ma,
                                "HUSB238A PD contract"
                            );
                        }
                    }
                    if let Some(ref mut w) = wdt {
                        if let Err(e) = w.ping() {
                            error!(error = %e, "hardware watchdog keepalive failed");
                        }
                    }
                }
                ThermalSupervisionAction::ThermalCut {
                    target_duty_pct,
                    max_temp_c,
                    reason,
                } => {
                    error!(
                        ?max_temp_c,
                        target_duty_pct,
                        reason,
                        "THERMAL/SENSOR FAULT — stopping mining loop immediately (WDT not magic-closed)"
                    );
                    if let Some(ref ch) = pwm_ch {
                        let _ = ch.set_duty_pct(target_duty_pct);
                    }
                    break;
                }
            }
        }

        dispatcher.run_once(&mut send_work_fn, &mut process_work_fn, &mut apply_hw_fn);
        tick = tick.wrapping_add(1);
        std::thread::sleep(Duration::from_millis(LOOP_TICK_MS));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thermal_supervision_honors_home_pwm30_cap_and_cuts_on_overtemp_or_sensor_loss() {
        // Home profile clamps even thermal-cut cooling to 30%.
        let cut = evaluate_thermal_decision(Some(86.0), 75.0, 85.0, FanPwmProfile::HomeQuiet, false);
        assert!(matches!(
            cut,
            ThermalSupervisionAction::ThermalCut {
                target_duty_pct: 30,
                ..
            }
        ));

        // Standard profile allows 100% on thermal cut.
        let cut_std =
            evaluate_thermal_decision(Some(86.0), 75.0, 85.0, FanPwmProfile::Standard, false);
        assert!(matches!(
            cut_std,
            ThermalSupervisionAction::ThermalCut {
                target_duty_pct: 100,
                ..
            }
        ));

        // Sensor loss without lab bypass triggers ThermalCut.
        let lost = evaluate_thermal_decision(None, 75.0, 85.0, FanPwmProfile::HomeQuiet, false);
        assert!(matches!(
            lost,
            ThermalSupervisionAction::ThermalCut {
                max_temp_c: None,
                ..
            }
        ));

        // Nominal operation stays below cap.
        let nom = evaluate_thermal_decision(Some(55.0), 75.0, 85.0, FanPwmProfile::HomeQuiet, false);
        assert!(matches!(
            nom,
            ThermalSupervisionAction::Nominal {
                target_duty_pct: 25,
                ..
            }
        ));
    }
}
