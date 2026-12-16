// SPDX-License-Identifier: GPL-3.0-or-later
// D-Central Technologies — dcentrald-avalon A3197S runtime integration
//
// Wires the clean-room `dcent-avalon-a3197s` crate (`A3197sChainEngine`,
// `ChipTuner`, `Core1Watchdog`, and streaming `updater` with `OtaUploadLock` +
// `AtomicFileStagingSink` + Ed25519 signature hook) into `dcentrald-avalon`
// while strictly preserving every `BenchConfirm` and `engine::admission`
// fail-closed guard until physical hardware contact.

#![allow(dead_code)] // several supervision hooks become active once bench gates flip

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{bail, Result};
use dcent_avalon_a3197s::engine::{
    admission, A3197sChainEngine, CoolingProfile, Core1EscalationAction, Core1Watchdog,
    Core1WatchdogActors, Core1WatchdogConfig, EnginePhase, LadderStage,
};
use dcent_avalon_a3197s::params::A3197sParams;
use dcent_avalon_a3197s::tna_evidence as tna;
use dcent_avalon_a3197s::tuning::{
    ChainTelemetry, ChipTuner, ChipTunerConfig, TrialVerdict, TunerAction, TunerPlanError,
};
use dcent_avalon_a3197s::updater::{
    reclaim_ubifs_space, run_locked_rt_app_upload, AtomicFileStagingSink, Ed25519SignatureEnvelope,
    OtaUploadError, OtaUploadLock, OtaUploadReceipt, RtAppContract, SignatureVerifier,
    DEFAULT_LOG_CAP_BYTES,
};

use crate::config::{Config, ResolvedTargetProfile};

/// Fail-closed gate checking BOTH `A3197sParams::production()` (B1..B17) and
/// `engine::admission::validate_for_mining()`. Never permits native TX or rail
/// energization while bench receipts remain unconfirmed.
pub fn verify_a3197s_admission() -> Result<()> {
    if let Err(pending) = A3197sParams::production() {
        bail!("A3197S native driver blocked by BenchConfirm gate: {pending}");
    }
    if let Err(err) = admission::validate_for_mining() {
        bail!("A3197S chain engine blocked by admission gate: {err}");
    }
    Ok(())
}

/// Snapshot of runtime status exposed to HTTP `/api/v1/status` and CGMiner 4028.
#[derive(Debug, Clone)]
pub struct RuntimeStatusSnapshot {
    pub model: String,
    pub pool_url: String,
    pub pool_port: u16,
    pub worker_name: String,
    pub native_tx_authorized: bool,
    pub is_energizable: bool,
    pub bench_confirm_gate: String,
    pub cooling_profile: &'static str,
    pub max_fan_pct: u8,
    pub watchdog_reboots: u32,
    pub watchdog_last_reboot_us: Option<u64>,
    pub committed_offsets_mhz: [i16; tna::NANO3S_CHIP_COUNT],
    pub active_trial_chip: Option<usize>,
    pub ota_upload_locked: bool,
    pub ladder_stage: &'static str,
}

/// Live clean-room A3197S supervision + OTA state owned by `dcentrald-avalon`.
pub struct A3197sRuntime {
    model: String,
    pool_url: String,
    pool_port: u16,
    worker_name: String,
    tuner: ChipTuner,
    watchdog: Core1Watchdog,
    ota_lock: Arc<OtaUploadLock>,
    ota_stage_dir: PathBuf,
    watchdog_state_path: PathBuf,
    last_telemetry: Option<ChainTelemetry>,
    ladder_stage: LadderStage,
}

impl A3197sRuntime {
    /// Construct runtime supervision state from daemon config (loads persisted
    /// `Core1Watchdog` 1h flash-wear backoff timestamp if present on disk).
    pub fn from_config(cfg: &Config, target: Option<ResolvedTargetProfile>, start_us: u64) -> Self {
        let model = match target {
            Some(ResolvedTargetProfile::Nano3s(p)) => p.model_id.to_string(),
            Some(ResolvedTargetProfile::Nano3(p)) => p.model_id.to_string(),
            Some(ResolvedTargetProfile::AvalonQ(p)) => p.model_id.to_string(),
            Some(ResolvedTargetProfile::Industrial(p)) => p.model_id.to_string(),
            None => cfg
                .miner
                .model
                .clone()
                .unwrap_or_else(|| "unconfigured".to_string()),
        };

        let cooling_profile = if cfg.api.home_fan_cap {
            CoolingProfile::HomePwm30Cap
        } else {
            CoolingProfile::Unrestricted
        };
        let wd_cfg = Core1WatchdogConfig {
            cooling_profile,
            ..Core1WatchdogConfig::default()
        };
        let watchdog = match Core1Watchdog::from_persisted_state(
            wd_cfg,
            start_us,
            &cfg.api.watchdog_state_path,
        ) {
            Ok(wd) => wd,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    path = %cfg.api.watchdog_state_path.display(),
                    "corrupt or unreadable core1 watchdog state; failing closed into 1h flash-wear suppression window"
                );
                Core1Watchdog::new(wd_cfg, start_us, Some(start_us))
            }
        };

        let tuner_cfg = ChipTunerConfig {
            base_mhz: f64::from(cfg.miner.frequency_mhz.clamp(100.5, 1200.0)),
            ..ChipTunerConfig::default()
        };

        Self {
            model,
            pool_url: cfg.pool.url.clone(),
            pool_port: cfg.pool.port,
            worker_name: cfg.pool.worker_name.clone(),
            tuner: ChipTuner::new(tuner_cfg),
            watchdog,
            ota_lock: Arc::new(OtaUploadLock::new()),
            ota_stage_dir: cfg.api.ota_stage_dir.clone(),
            watchdog_state_path: cfg.api.watchdog_state_path.clone(),
            last_telemetry: None,
            ladder_stage: LadderStage::R0ChipIdentity,
        }
    }

    pub fn ota_lock(&self) -> Arc<OtaUploadLock> {
        Arc::clone(&self.ota_lock)
    }

    pub fn ota_stage_dir(&self) -> PathBuf {
        self.ota_stage_dir.clone()
    }

    pub fn tuner(&self) -> &ChipTuner {
        &self.tuner
    }

    pub fn watchdog(&self) -> &Core1Watchdog {
        &self.watchdog
    }

    pub fn record_core1_activity(&mut self, now_us: u64) {
        self.watchdog.record_core1_activity(now_us);
    }

    pub fn propose_tuning_step(
        &mut self,
        telemetry: ChainTelemetry,
    ) -> Result<TunerAction, TunerPlanError> {
        self.last_telemetry = Some(telemetry);
        self.tuner.propose_next_step(&telemetry)
    }

    pub fn evaluate_tuning_trial(
        &mut self,
        telemetry: ChainTelemetry,
    ) -> Result<TrialVerdict, TunerPlanError> {
        self.last_telemetry = Some(telemetry);
        self.tuner.evaluate_trial(&telemetry)
    }

    pub fn tick_watchdog(
        &mut self,
        now_us: u64,
        actors: &mut dyn Core1WatchdogActors,
    ) -> Result<Core1EscalationAction, String> {
        self.watchdog
            .tick_and_act(now_us, actors, Some(&self.watchdog_state_path))
    }

    /// Inspect an `A3197sChainEngine`'s current phase (used by desk/sim harnesses
    /// and future bench bring-up to mirror engine state into status telemetry).
    pub fn observe_engine_phase<B, P>(&mut self, engine: &A3197sChainEngine<B, P>)
    where
        B: dcent_avalon_a3197s::bus::HalfDuplexBus,
        P: dcent_avalon_a3197s::engine::Pacer,
    {
        self.ladder_stage = match engine.phase() {
            EnginePhase::Fresh => LadderStage::R0ChipIdentity,
            EnginePhase::Identified => LadderStage::R1PvtTelemetry,
            EnginePhase::Initialized => LadderStage::R2StaticInit,
            EnginePhase::Replayed => LadderStage::R3PhaseBReplay,
            EnginePhase::SpeedSwitched | EnginePhase::PllProgrammed => LadderStage::R4Speed,
            EnginePhase::Mining => LadderStage::R5NonceLoop,
        };
    }

    pub fn status_snapshot(&self) -> RuntimeStatusSnapshot {
        let gate_reason = match verify_a3197s_admission() {
            Ok(()) => "admitted".to_string(),
            Err(e) => e.to_string(),
        };
        let profile = self.watchdog.config().cooling_profile;
        let cooling_profile = match profile {
            CoolingProfile::HomePwm30Cap => "home-pwm30-cap",
            CoolingProfile::Unrestricted => "standard-unrestricted",
        };
        let ladder_stage = match self.ladder_stage {
            LadderStage::R0ChipIdentity => "R0-chip-identity",
            LadderStage::R1PvtTelemetry => "R1-pvt-telemetry",
            LadderStage::R2StaticInit => "R2-static-init",
            LadderStage::R3PhaseBReplay => "R3-phase-b-replay",
            LadderStage::R4Speed => "R4-speed-pll",
            LadderStage::R5NonceLoop => "R5-nonce-loop",
            LadderStage::R6Shares => "R6-shares",
        };
        RuntimeStatusSnapshot {
            model: self.model.clone(),
            pool_url: self.pool_url.clone(),
            pool_port: self.pool_port,
            worker_name: self.worker_name.clone(),
            native_tx_authorized: admission::native_tx_authorized(),
            is_energizable: admission::is_energizable(),
            bench_confirm_gate: gate_reason,
            cooling_profile,
            max_fan_pct: profile.max_fan_pct(),
            watchdog_reboots: self.watchdog.recovery_reboots_triggered(),
            watchdog_last_reboot_us: self.watchdog.last_recovery_reboot_us(),
            committed_offsets_mhz: *self.tuner.committed_offsets(),
            active_trial_chip: self.tuner.active_trial().map(|t| t.chip),
            ota_upload_locked: self.ota_lock.is_locked(),
            ladder_stage,
        }
    }
}

/// Run the locked streaming OTA upload helper without holding the runtime status
/// mutex, so concurrent HTTP uploads immediately receive `409 Conflict`.
pub fn stage_ota_upload_locked<'a, I>(
    lock: &OtaUploadLock,
    stage_dir: &std::path::Path,
    chunks: I,
    envelope: Option<&Ed25519SignatureEnvelope>,
    verifier: &dyn SignatureVerifier,
) -> Result<OtaUploadReceipt, OtaUploadError>
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let _ = reclaim_ubifs_space(stage_dir, &[], DEFAULT_LOG_CAP_BYTES);
    let target_path = stage_dir.join("rtos_core.elf");
    let upload_tmp = stage_dir.join("upload.stage.tmp");
    let mut sink = AtomicFileStagingSink::new(target_path).map_err(OtaUploadError::Io)?;
    run_locked_rt_app_upload(
        lock,
        RtAppContract::OUR_BLANK_RT_ARCHITECTURE,
        upload_tmp,
        chunks,
        envelope,
        verifier,
        &mut sink,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcent_avalon_a3197s::bus::MockBus;
    use dcent_avalon_a3197s::engine::{encode_reply_for_tests, SimPacer};
    use dcent_avalon_a3197s::updater::FailClosedSignatureVerifier;

    #[test]
    fn runtime_wires_a3197s_engine_tuner_watchdog_and_fails_closed_on_admission() {
        assert!(verify_a3197s_admission().is_err());

        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::default_for_avalon();
        cfg.miner.model = Some("nano3s".to_string());
        cfg.miner.frequency_mhz = 340.0;
        cfg.api.ota_stage_dir = tmp.path().join("ota");
        cfg.api.watchdog_state_path = tmp.path().join("wd.state");
        cfg.api.home_fan_cap = true;

        let target = cfg.resolve_target().unwrap();
        let mut rt = A3197sRuntime::from_config(&cfg, target, 0);

        let snap = rt.status_snapshot();
        assert_eq!(snap.model, "nano3s");
        assert!(!snap.native_tx_authorized);
        assert!(!snap.is_energizable);
        assert!(snap.bench_confirm_gate.contains("BENCH_CONFIRM PENDING"));
        assert_eq!(snap.max_fan_pct, 30);

        // Observe a desk A3197sChainEngine advancing through R0 -> R1.
        let mut bus = MockBus::new();
        for _ in 0..tna::NANO3S_CHIP_COUNT {
            bus.push_rx(&encode_reply_for_tests(0, &[tna::CHIP_ID_EXPECTED]));
        }
        let mut eng = A3197sChainEngine::new(bus, SimPacer::new());
        eng.stage_r0_chip_id_read().unwrap();
        rt.observe_engine_phase(&eng);
        assert_eq!(rt.status_snapshot().ladder_stage, "R1-pvt-telemetry");

        // Concurrent OTA lock yields 409 Conflict.
        let lock = rt.ota_lock();
        let _guard = lock.try_acquire().unwrap();
        let err = stage_ota_upload_locked(
            &lock,
            &rt.ota_stage_dir(),
            [b"\x7fELF".as_slice()],
            None,
            &FailClosedSignatureVerifier,
        )
        .expect_err("locked upload must 409");
        assert_eq!(err.http_status(), 409);
    }

    #[test]
    fn corrupt_watchdog_state_fails_closed_into_one_hour_suppression() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::default_for_avalon();
        cfg.miner.model = Some("nano3s".to_string());
        cfg.api.watchdog_state_path = tmp.path().join("corrupt-wd.state");
        std::fs::write(&cfg.api.watchdog_state_path, b"not-valid-state\n").unwrap();

        let start_us = 10_000_000u64;
        let rt = A3197sRuntime::from_config(&cfg, cfg.resolve_target().unwrap(), start_us);
        assert_eq!(rt.watchdog().last_recovery_reboot_us(), Some(start_us));
    }
}
