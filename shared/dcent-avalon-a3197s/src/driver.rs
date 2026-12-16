// SPDX-License-Identifier: GPL-3.0-or-later
//
// A3197sDriver — the native driver, implementing the shared
// `dcentaxe_asic::AsicDriver` trait so the existing
// `dcentaxe_mining::MiningDispatcher` drives it UNCHANGED (the same seam the
// Phase-1 shim uses today).
//
// Unified onto `A3197sChainEngine<B, P>` + `tna_evidence` (`with_engine`):
//   * `init` runs the pinned R0 -> R2 -> optional R3 -> R4 baud -> R4 PLL ->
//     report-target ladder,
//   * `set_frequency` / `set_chip_frequency` drive R4 PLL slew (broadcast or
//     per-chip via the 450-row H-B-PLL CPM model),
//   * `read_registers` runs the R1 PVT telemetry rung (quartic temp + optional
//     voltage decode from `tna_evidence`),
//   * `send_work` / `read_responses` drive the R5 23-word work frame + 0xA0
//     nonce-FIFO decode.
//
// `new()` resolves `A3197sParams::production()` AND checks
// `engine::admission::validate_for_mining()`, therefore FAILING CLOSED on the
// first withheld BENCH_CONFIRM value — a production driver cannot be built
// until physical bench qualification is complete. `with_params()` preserves the
// synthetic/capture-replay seam for `tests/data_path.rs` and `stratum_replay.rs`.

use dcentaxe_asic::common::{
    AsicError, AsicResult, MiningJob, RegisterData, RegisterType, RollBases,
};
use dcentaxe_asic::AsicDriver;
use tracing::{debug, warn};

use crate::bus::HalfDuplexBus;
use crate::engine::{
    admission, A3197sChainEngine, EngineError, EnginePhase, Pacer, PllPayloadPlane, RealPacer,
    TargetWords,
};
use crate::error::A3197sError;
use crate::nonce::decode_batch_with;
use crate::params::A3197sParams;
use crate::regs::difficulty_to_report_target;
use crate::tna_evidence as tna;
use crate::work::{
    build_per_chip_work_frame, build_work_frame, per_chip_coinbase, per_chip_extranonce2,
    per_chip_merkle,
};
use crate::work_frame::{self, WorkDispatch};

/// Default nonce receive buffer.
const RX_BUF: usize = 1024;

fn map_err_asic<E: Into<A3197sError>>(e: E) -> AsicError {
    let a: A3197sError = e.into();
    a.into()
}

fn map_engine_err(e: EngineError) -> AsicError {
    match e {
        EngineError::Bus(b) => AsicError::Serial(format!("a3197s bus: {b}")),
        EngineError::Decode(s) => AsicError::InvalidResponse(format!("a3197s decode: {s}")),
        EngineError::ReplyTimeout { .. } => AsicError::Timeout,
        other => AsicError::InitFailed(other.to_string()),
    }
}

fn build_header_bytes(job: &MiningJob, merkle_root: &[u8; 32]) -> [u8; 80] {
    let mut hdr = [0u8; 80];
    hdr[0..4].copy_from_slice(&job.version.to_le_bytes());
    hdr[4..36].copy_from_slice(&job.prev_block_hash);
    hdr[36..68].copy_from_slice(merkle_root);
    hdr[68..72].copy_from_slice(&job.ntime.to_le_bytes());
    hdr[72..76].copy_from_slice(&job.nbits.to_le_bytes());
    hdr[76..80].copy_from_slice(&job.starting_nonce.to_le_bytes());
    hdr
}

/// Wire execution mode for `A3197sDriver`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverWireMode {
    /// Synthetic / capture-replay path driven directly by `A3197sParams`.
    SyntheticParams,
    /// Unified `A3197sChainEngine` + `tna_evidence` wire path (R0/R1/R2/R3/R4/R5).
    TnaEngine {
        plane: PllPayloadPlane,
        run_phase_b_replay: bool,
        work_note3: u32,
    },
}

/// Native A3197S driver unified onto `A3197sChainEngine<B, P>`.
#[derive(Debug)]
pub struct A3197sDriver<B: HalfDuplexBus, P: Pacer = RealPacer> {
    engine: A3197sChainEngine<B, P>,
    params: A3197sParams,
    wire_mode: DriverWireMode,
    chip_count: u8,
    frequency: f32,
    active_targets: TargetWords,
    pvt_volt_select: Option<(u32, u32)>,
    poll_cursor_chip: u8,
    // Per-job dispatched base fields + the active mask, used to reconstruct
    // rolled version/ntime before share verify. Bases resolve per the job a
    // nonce report echoes — never a single chain-wide base.
    version_mask: u32,
    roll_bases: RollBases,
    // Injected double-SHA for per-chip Merkle-root folding (the daemon
    // supplies the real hasher; a plain fn pointer keeps this clean-room
    // crate free of any hash dependency and Debug-derivable). When absent,
    // the dispatch loop emits the shared-root frames (recorded fallback).
    double_sha: Option<fn(&[u8]) -> [u8; 32]>,
}

impl<B: HalfDuplexBus> A3197sDriver<B, RealPacer> {
    /// Build a PRODUCTION driver. Fails closed (loud `AsicError::InitFailed`
    /// carrying the risk id) until every chip-facing BENCH_CONFIRM value is
    /// bench-recovered AND `engine::admission::validate_for_mining()` passes —
    /// a guessed byte can never be mined on.
    pub fn new(bus: B) -> Result<Self, AsicError> {
        let params = A3197sParams::production().map_err(AsicError::from)?;
        admission::validate_for_mining().map_err(|e| AsicError::InitFailed(e.to_string()))?;
        Ok(Self::from_params(bus, params))
    }

    /// TEST / CAPTURE-REPLAY ONLY. Inject synthetic or captured params to
    /// exercise the wiring on a `MockBus` before the real values land.
    pub fn with_params(bus: B, params: A3197sParams) -> Self {
        Self::from_params(bus, params)
    }

    fn from_params(bus: B, params: A3197sParams) -> Self {
        Self {
            engine: A3197sChainEngine::new(bus, RealPacer::new()),
            params,
            wire_mode: DriverWireMode::SyntheticParams,
            chip_count: 0,
            frequency: 0.0,
            active_targets: TargetWords {
                word_at_0x208: 0,
                word_at_0x20c: 0,
            },
            pvt_volt_select: None,
            poll_cursor_chip: 0,
            version_mask: dcentaxe_asic::common::STRATUM_DEFAULT_VERSION_MASK,
            roll_bases: RollBases::default(),
            double_sha: None,
        }
    }
}

impl<B: HalfDuplexBus, P: Pacer> A3197sDriver<B, P> {
    /// TEST / DESK-SIM / FUTURE BENCH SEAM: construct an `A3197sDriver` backed
    /// directly by an `A3197sChainEngine<B, P>` using the `tna_evidence` wire
    /// protocol (R0 chip-ID, R1 PVT, R2 static init, optional R3 PHASE-B
    /// replay, R4 baud + PLL slew, R5 work/nonce FIFO).
    ///
    /// Note: opening a real Linux UART (`TermiosBus`) still requires the sealed
    /// `BenchChainAuthority` capability, preserving the fail-closed honesty
    /// contract until physical bench contact.
    pub fn with_engine(
        engine: A3197sChainEngine<B, P>,
        params: A3197sParams,
        plane: PllPayloadPlane,
        run_phase_b_replay: bool,
        work_note3: u32,
    ) -> Self {
        Self {
            engine,
            params,
            wire_mode: DriverWireMode::TnaEngine {
                plane,
                run_phase_b_replay,
                work_note3,
            },
            chip_count: 0,
            frequency: 0.0,
            active_targets: TargetWords {
                word_at_0x208: 0,
                word_at_0x20c: 0,
            },
            pvt_volt_select: None,
            poll_cursor_chip: 0,
            version_mask: dcentaxe_asic::common::STRATUM_DEFAULT_VERSION_MASK,
            roll_bases: RollBases::default(),
            double_sha: None,
        }
    }

    /// Supply the daemon's double-SHA so the dispatch loop can emit
    /// per-chip frames (each chip mining its own Merkle root via its own
    /// extranonce2 — the adjudicated D2 architecture). Without this the
    /// loop stays on shared-root frames; nothing about the wire encoding
    /// changes, only which root each chip's header carries.
    pub fn with_double_sha(mut self, double_sha: fn(&[u8]) -> [u8; 32]) -> Self {
        self.double_sha = Some(double_sha);
        self
    }

    /// Optional caller-supplied PVT voltage select pair `(sel0, sel1)` for R1
    /// `read_registers()` telemetry (unset by default so no unpinned voltage
    /// channel index is guessed).
    pub fn with_pvt_voltage_select(mut self, sel0: u32, sel1: u32) -> Self {
        self.pvt_volt_select = Some((sel0, sel1));
        self
    }

    /// Active wire mode (`SyntheticParams` vs `TnaEngine`).
    pub fn wire_mode(&self) -> DriverWireMode {
        self.wire_mode
    }

    /// Borrow the underlying `A3197sChainEngine`.
    pub fn engine(&self) -> &A3197sChainEngine<B, P> {
        &self.engine
    }

    /// Mutably borrow the underlying `A3197sChainEngine`.
    pub fn engine_mut(&mut self) -> &mut A3197sChainEngine<B, P> {
        &mut self.engine
    }

    /// Borrow the underlying bus (e.g. to inspect a `MockBus` in tests, or to
    /// reach a real peripheral for out-of-band control).
    pub fn bus(&self) -> &B {
        self.engine.bus()
    }

    /// Mutably borrow the underlying bus.
    pub fn bus_mut(&mut self) -> &mut B {
        self.engine.bus_mut()
    }

    /// Active report-target pair last computed by `set_difficulty`.
    pub fn active_targets(&self) -> TargetWords {
        self.active_targets
    }

    /// Stage-2 per-chip PLL frequency slew (validates envelope and invokes
    /// `A3197sChainEngine::stage_r4_pll_slew_chip` in `TnaEngine` mode).
    pub fn set_chip_frequency(&mut self, chip: u8, target_freq: f32) -> Result<(), AsicError> {
        let f = target_freq.round();
        if !f.is_finite()
            || f < self.params.freq.min_mhz as f32
            || f > self.params.freq.max_mhz as f32
        {
            return Err(AsicError::InitFailed(format!(
                "A3197S frequency {target_freq:?} MHz outside bench-confirmed envelope \
                 {}-{} MHz",
                self.params.freq.min_mhz, self.params.freq.max_mhz
            )));
        }
        if let DriverWireMode::TnaEngine { plane, .. } = self.wire_mode {
            if self.engine.phase() >= EnginePhase::SpeedSwitched {
                self.engine
                    .stage_r4_pll_slew_chip(chip, f64::from(f), plane)
                    .map_err(map_engine_err)?;
            }
        }
        Ok(())
    }

    fn batch_context(&self) -> (u32, &RollBases) {
        (self.version_mask, &self.roll_bases)
    }

    fn per_chip_root_for_job(&self, job: &MiningJob, chip: u16) -> Result<[u8; 32], AsicError> {
        match (self.double_sha, job.has_coinbase_parts()) {
            (Some(double_sha), true) => {
                let en2 = per_chip_extranonce2(chip, job.nonce2_size as usize);
                let spliced = per_chip_coinbase(&job.coinbase, job.nonce2_offset as usize, &en2)
                    .ok_or_else(|| {
                        AsicError::InvalidResponse(format!(
                            "coinbase too short for extranonce2 splice (offset {}, len {}, coinbase {})",
                            job.nonce2_offset,
                            en2.len(),
                            job.coinbase.len()
                        ))
                    })?;
                Ok(per_chip_merkle(&spliced, &job.merkle_branches, double_sha))
            }
            _ => Ok(job.merkle_root),
        }
    }
}

impl<B: HalfDuplexBus, P: Pacer> AsicDriver for A3197sDriver<B, P> {
    fn init(
        &mut self,
        frequency: f32,
        chain_count: u8,
        initial_difficulty: f64,
    ) -> Result<u8, AsicError> {
        match self.wire_mode {
            DriverWireMode::SyntheticParams => {
                // 1. init-speed UART.
                self.engine
                    .bus_mut()
                    .set_baud(self.params.baud.init_baud)
                    .map_err(map_err_asic)?;

                // 2. enumerate (synthetic mode trusts caller's chain_count hint).
                let detected = if chain_count > 0 { chain_count } else { 12 };
                self.chip_count = detected;

                // 3. negotiate the slow->fast baud change.
                self.engine
                    .bus_mut()
                    .set_baud(self.params.baud.mining_baud_host)
                    .map_err(map_err_asic)?;

                // 4. validate the requested frequency against the envelope.
                self.set_frequency(frequency)?;

                // 5. push the initial on-chip difficulty threshold.
                self.set_difficulty(initial_difficulty)?;

                debug!(
                    chips = detected,
                    "A3197sDriver init complete (synthetic params)"
                );
                Ok(detected)
            }
            DriverWireMode::TnaEngine {
                run_phase_b_replay, ..
            } => {
                // 1. R0 chip-ID read across the 12-chip string at enumeration baud.
                let ids = self
                    .engine
                    .stage_r0_chip_id_read()
                    .map_err(map_engine_err)?;
                let detected = if chain_count > 0 {
                    chain_count.min(ids.matched as u8)
                } else {
                    ids.matched as u8
                };
                self.chip_count = detected;

                // 2. R2 42-row static register init.
                self.engine
                    .stage_r2_static_init()
                    .map_err(map_engine_err)?;

                // 3. Optional R3 943-frame stock PHASE-B replay.
                if run_phase_b_replay {
                    self.engine
                        .stage_r3_phase_b_replay()
                        .map_err(map_engine_err)?;
                }

                // 4. R4 baud switch (frame on old baud, THEN host line switch).
                self.engine
                    .stage_r4_baud_switch(self.params.baud.mining_baud_host)
                    .map_err(map_engine_err)?;

                // 5. R4 PLL slew to requested frequency.
                self.set_frequency(frequency)?;

                // 6. R5 report-target write.
                self.set_difficulty(initial_difficulty)?;

                debug!(
                    chips = detected,
                    baud = self.engine.baud(),
                    "A3197sDriver init complete (unified A3197sChainEngine ladder)"
                );
                Ok(detected)
            }
        }
    }

    fn send_work(&mut self, job: &MiningJob) -> Result<(), AsicError> {
        // Record this job's base fields (keyed by the dispatcher job id) so
        // late nonce reports reconstruct against the job that actually hashed
        // them, not whichever job was dispatched most recently.
        self.roll_bases.record(job.job_id, job.version, job.ntime);

        let chips = if self.chip_count == 0 {
            1
        } else {
            self.chip_count as u16
        };

        match self.wire_mode {
            DriverWireMode::SyntheticParams => {
                for chip in 0..chips {
                    let frame = match (self.double_sha, job.has_coinbase_parts()) {
                        (Some(double_sha), true) => build_per_chip_work_frame(
                            &self.params.codec,
                            &self.params.work,
                            job,
                            chip,
                            double_sha,
                        )
                        .map_err(map_err_asic)?,
                        _ => build_work_frame(&self.params.codec, &self.params.work, job, chip)
                            .map_err(map_err_asic)?,
                    };
                    self.engine
                        .bus_mut()
                        .write_frame(&frame)
                        .map_err(map_err_asic)?;
                }
                Ok(())
            }
            DriverWireMode::TnaEngine { work_note3, .. } => {
                // Double nonce-arm (pinned stock law: 0x200 = 0x8000_0000 twice).
                for _ in 0..work_frame::NONCE_ARM_WRITE_COUNT {
                    self.engine
                        .write_register_broadcast(
                            tna::REG_NONCE_ARM,
                            &[work_frame::NONCE_ARM_WIRE_WORD],
                        )
                        .map_err(map_engine_err)?;
                }
                for chip in 0..chips {
                    let root = self.per_chip_root_for_job(job, chip)?;
                    let hdr = build_header_bytes(job, &root);
                    let dispatch = WorkDispatch {
                        header: &hdr,
                        nonce2: job.nonce2.wrapping_add(u32::from(chip)),
                        job_id: u32::from(job.job_id),
                        miner_id: 0,
                        asic_id: chip,
                        note3: work_note3,
                    };
                    let words = work_frame::build_work_frame_words(&dispatch)
                        .map_err(AsicError::InvalidResponse)?;
                    self.engine
                        .write_register_broadcast(tna::REG_WORK, &words)
                        .map_err(map_engine_err)?;
                }
                Ok(())
            }
        }
    }

    fn process_work(&mut self, rx_buf: &[u8]) -> Result<Vec<AsicResult>, AsicError> {
        let (mask, bases) = self.batch_context();
        Ok(decode_batch_with(
            &self.params.nonce_layout,
            rx_buf,
            mask,
            bases,
        ))
    }

    fn set_frequency(&mut self, target_freq: f32) -> Result<(), AsicError> {
        let f = target_freq.round();
        if !f.is_finite()
            || f < self.params.freq.min_mhz as f32
            || f > self.params.freq.max_mhz as f32
        {
            return Err(AsicError::InitFailed(format!(
                "A3197S frequency {target_freq:?} MHz outside bench-confirmed envelope \
                 {}-{} MHz",
                self.params.freq.min_mhz, self.params.freq.max_mhz
            )));
        }
        if let DriverWireMode::TnaEngine { plane, .. } = self.wire_mode {
            if self.engine.phase() >= EnginePhase::SpeedSwitched {
                let receipt = self
                    .engine
                    .stage_r4_pll_slew(f64::from(f), plane)
                    .map_err(map_engine_err)?;
                self.frequency = receipt.achieved_mhz as f32;
                return Ok(());
            }
        }
        self.frequency = f;
        Ok(())
    }

    fn set_version_mask(&mut self, mask: u32) -> Result<(), AsicError> {
        // RECONCILE the shim's incorrect no-op: the A3197S DOES do full AsicBoost
        // version-rolling. Record it — do NOT silently drop it.
        self.version_mask = mask;
        Ok(())
    }

    fn set_difficulty(&mut self, difficulty: f64) -> Result<(), AsicError> {
        let ((_, hi_word), (_, lo_word)) =
            difficulty_to_report_target(&self.params.regs, difficulty);
        self.active_targets = TargetWords {
            word_at_0x208: hi_word,
            word_at_0x20c: lo_word,
        };
        if let DriverWireMode::TnaEngine { .. } = self.wire_mode {
            if self.engine.phase() >= EnginePhase::Initialized {
                self.engine
                    .write_register_broadcast(tna::REG_TARGET_HI, &[hi_word])
                    .map_err(map_engine_err)?;
                self.engine
                    .write_register_broadcast(tna::REG_TARGET_LO, &[lo_word])
                    .map_err(map_engine_err)?;
            }
        }
        debug!(difficulty, "A3197sDriver set_difficulty -> report-target");
        Ok(())
    }

    fn set_max_baud(&mut self) -> Result<u32, AsicError> {
        let baud = self.params.baud.mining_baud_host;
        match self.wire_mode {
            DriverWireMode::TnaEngine { .. }
                if self.engine.phase() >= EnginePhase::Initialized
                    && self.engine.phase() < EnginePhase::SpeedSwitched =>
            {
                self.engine
                    .stage_r4_baud_switch(baud)
                    .map_err(map_engine_err)?;
            }
            _ => {
                self.engine
                    .bus_mut()
                    .set_baud(baud)
                    .map_err(map_err_asic)?;
            }
        }
        Ok(baud)
    }

    fn read_registers(&mut self) -> Result<Vec<RegisterData>, AsicError> {
        if let DriverWireMode::TnaEngine { .. } = self.wire_mode {
            if self.engine.phase() >= EnginePhase::Identified {
                let pvt = self
                    .engine
                    .stage_r1_pvt_telemetry_with_voltage(self.pvt_volt_select)
                    .map_err(map_engine_err)?;
                let mut regs = Vec::with_capacity(pvt.valid_temps + pvt.valid_volts);
                for chip in pvt.per_chip {
                    if let Some(temp_c) = chip.temp_c {
                        regs.push(RegisterData {
                            register_type: RegisterType::Temperature,
                            asic_nr: chip.chip,
                            value: temp_c,
                        });
                    }
                    if let Some(volt_code) = chip.volt_code {
                        regs.push(RegisterData {
                            register_type: RegisterType::Voltage,
                            asic_nr: chip.chip,
                            value: volt_code,
                        });
                    }
                }
                return Ok(regs);
            }
        }
        Ok(Vec::new())
    }

    fn chip_count(&self) -> u8 {
        self.chip_count
    }

    fn current_frequency(&self) -> f32 {
        self.frequency
    }

    fn read_responses(&mut self, timeout_ms: u16) -> Result<Vec<AsicResult>, AsicError> {
        match self.wire_mode {
            DriverWireMode::SyntheticParams => {
                let mut buf = [0u8; RX_BUF];
                let n = self
                    .engine
                    .bus_mut()
                    .read(&mut buf, (timeout_ms as u64) * 1000)
                    .map_err(map_err_asic)?;
                if n == 0 {
                    return Ok(Vec::new());
                }
                let (mask, bases) = self.batch_context();
                let results =
                    decode_batch_with(&self.params.nonce_layout, &buf[..n], mask, bases);
                if results.is_empty() {
                    warn!(
                        bytes = n,
                        "A3197sDriver read {n} bytes but decoded 0 nonces"
                    );
                }
                Ok(results)
            }
            DriverWireMode::TnaEngine { .. } => {
                let polled_chip = self.poll_cursor_chip;
                let chips = self.chip_count.max(1);
                self.poll_cursor_chip = (polled_chip + 1) % chips;
                match self.engine.poll_nonce_fifo_once(polled_chip) {
                    Ok(work_frame::NonceFifoRead::Heartbeat) => Ok(Vec::new()),
                    Ok(work_frame::NonceFifoRead::Records { records, .. }) => {
                        let out = records
                            .into_iter()
                            .filter(|r| r.is_valid())
                            .map(|r| {
                                let (base_ver, base_ntime) =
                                    self.roll_bases.get(r.work_id).unwrap_or((0x2000_0000, 0));
                                let rolled_version = (base_ver & !self.version_mask)
                                    | (r.vmask_raw & self.version_mask);
                                let rolled_ntime = if base_ntime > 0 {
                                    base_ntime.wrapping_add(u32::from(r.ntime_raw))
                                } else {
                                    0
                                };
                                AsicResult::Nonce {
                                    job_id: r.work_id,
                                    nonce: r.nonce,
                                    rolled_version,
                                    rolled_ntime,
                                    asic_nr: r.chip_id,
                                    timestamp_us: 0,
                                }
                            })
                            .collect();
                        Ok(out)
                    }
                    Err(EngineError::ReplyTimeout { .. }) => Ok(Vec::new()),
                    Err(e) => Err(map_engine_err(e)),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::MockBus;

    #[test]
    fn production_driver_fails_closed_loudly() {
        let err = A3197sDriver::new(MockBus::new()).expect_err("must fail closed");
        match err {
            AsicError::InitFailed(msg) => {
                assert!(msg.contains("BENCH_CONFIRM PENDING"), "loud gate: {msg}");
                assert!(msg.contains("B4"), "surfaces the register-map gate: {msg}");
            }
            other => panic!("expected loud InitFailed, got {other:?}"),
        }
    }

    #[test]
    fn synthetic_driver_inits_and_reports_chips() {
        let mut d = A3197sDriver::with_params(MockBus::new(), A3197sParams::synthetic());
        let n = d.init(300.0, 12, 256.0).unwrap();
        assert_eq!(n, 12);
        assert_eq!(d.chip_count(), 12);
        assert_eq!(d.current_frequency(), 300.0);
    }

    #[test]
    fn synthetic_driver_rejects_out_of_envelope_frequency() {
        let mut d = A3197sDriver::with_params(MockBus::new(), A3197sParams::synthetic());
        assert!(d.set_frequency(50.0).is_err());
        assert!(d.set_frequency(700.0).is_err());
        assert!(d.set_frequency(300.0).is_ok());
    }

    /// B1 routing-word adoption (2026-08-29): with an injected double-SHA
    /// and a coinbase-carrying job, the dispatch loop emits PER-CHIP
    /// frames — every chip's frame differs (own extranonce2 → own Merkle
    /// root). Without the hasher (or with a header-complete job) the loop
    /// keeps the identical shared-root frames for every chip.
    #[test]
    fn dispatch_adopts_per_chip_frames_when_hasher_and_coinbase_exist() {
        use crate::bus::MockBus;
        use dcentaxe_asic::common::MiningJob;

        // Deterministic toy hasher: NOT a hash, but injective enough that
        // distinct coinbases give distinct roots.
        fn toy_double_sha(data: &[u8]) -> [u8; 32] {
            let mut out = [0u8; 32];
            out[0..4].copy_from_slice(&(data.len() as u32).to_le_bytes());
            for (index, byte) in data.iter().enumerate() {
                out[index % 32] ^= byte.wrapping_add(index as u8);
            }
            out
        }

        let job = MiningJob::new_full(
            1,
            0x2000_0000,
            [0x11; 32],
            [0x00; 32],
            0x6651_0000,
            0x1703_2E1D,
            0,
        )
        .with_coinbase_parts(vec![0xCB; 64], vec![[0x33; 32]], 0, 32, 4, None);

        // The merkle-root words (10..18) are the discriminator: frames
        // always differ by chip address + routing word, but the ROOT is
        // what per-chip adoption changes.
        let merkle_words = |driver: &A3197sDriver<MockBus>| -> Vec<Vec<u32>> {
            driver
                .bus()
                .written
                .iter()
                .map(|frame| {
                    driver
                        .params
                        .codec
                        .decode(frame)
                        .expect("synthetic round-trip")
                        .words[10..18]
                        .to_vec()
                })
                .collect()
        };

        // Shared-root mode: every chip carries the SAME merkle words.
        let mut shared = A3197sDriver::with_params(MockBus::new(), A3197sParams::synthetic());
        shared.init(300.0, 3, 256.0).unwrap();
        shared.send_work(&job).unwrap();
        assert_eq!(shared.bus().written.len(), 3);
        let shared_roots = merkle_words(&shared);
        assert!(shared_roots.windows(2).all(|w| w[0] == w[1]));

        // Per-chip mode: with the hasher injected, every chip carries a
        // DIFFERENT merkle root (own extranonce2 → own fold).
        let mut per_chip = A3197sDriver::with_params(MockBus::new(), A3197sParams::synthetic())
            .with_double_sha(toy_double_sha);
        per_chip.init(300.0, 3, 256.0).unwrap();
        per_chip.send_work(&job).unwrap();
        assert_eq!(per_chip.bus().written.len(), 3);
        let per_chip_roots = merkle_words(&per_chip);
        assert!(
            per_chip_roots.windows(2).all(|w| w[0] != w[1]),
            "each chip must receive its own root"
        );
        assert_ne!(shared_roots[0], per_chip_roots[0]);

        // Header-complete job: per-chip mode falls back to shared roots.
        let header_only = MiningJob::new_full(2, 0x2000_0000, [7; 32], [9; 32], 1, 1, 0);
        let mut fallback = A3197sDriver::with_params(MockBus::new(), A3197sParams::synthetic())
            .with_double_sha(toy_double_sha);
        fallback.init(300.0, 3, 256.0).unwrap();
        fallback.send_work(&header_only).unwrap();
        let fallback_roots = merkle_words(&fallback);
        assert_eq!(fallback.bus().written.len(), 3);
        assert!(fallback_roots.windows(2).all(|w| w[0] == w[1]));
    }

    #[test]
    fn version_mask_is_recorded_not_dropped() {
        // Reconciles the shim's no-op: the mask must be retained.
        let mut d = A3197sDriver::with_params(MockBus::new(), A3197sParams::synthetic());
        d.set_version_mask(0x1FFF_E000).unwrap();
        assert_eq!(d.version_mask, 0x1FFF_E000);
    }

    #[test]
    fn unified_engine_driver_runs_r0_r2_r4_r1_pvt_and_per_chip_pll() {
        use crate::engine::{encode_reply_for_tests, SimPacer};
        use crate::work_frame::WORK_NOTE3_MUJINA;

        let mut bus = MockBus::new();
        // 12 chip-ID replies for R0
        for _ in 0..tna::NANO3S_CHIP_COUNT {
            bus.push_rx(&encode_reply_for_tests(0, &[tna::CHIP_ID_EXPECTED]));
        }
        // 1 PLL status reply for init R4 broadcast slew
        bus.push_rx(&encode_reply_for_tests(0, &[0x1]));
        // 12 PVT temp replies for read_registers() (raw 1823 -> 137°C)
        for _ in 0..tna::NANO3S_CHIP_COUNT {
            bus.push_rx(&encode_reply_for_tests(0, &[1823u32]));
        }
        // 1 PLL status reply for per-chip PLL slew
        bus.push_rx(&encode_reply_for_tests(0, &[0x1]));

        let engine = A3197sChainEngine::new(bus, SimPacer::new());
        let mut driver = A3197sDriver::with_engine(
            engine,
            A3197sParams::synthetic(),
            PllPayloadPlane::ShiftedHigh16,
            false,
            WORK_NOTE3_MUJINA,
        );
        let chips = driver.init(340.0, 12, 256.0).expect("engine-backed init");
        assert_eq!(chips, 12);
        assert_eq!(driver.engine().phase(), EnginePhase::PllProgrammed);

        let regs = driver.read_registers().expect("R1 PVT telemetry");
        assert_eq!(regs.len(), 12);
        assert!(regs
            .iter()
            .all(|r| r.register_type == RegisterType::Temperature && r.value == 137));

        driver
            .set_chip_frequency(4, 350.0)
            .expect("per-chip PLL slew");
    }
}
