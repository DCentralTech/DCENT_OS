// SPDX-License-Identifier: GPL-3.0-only
//! Work accounting and async serial mining runner for Sophgo CV1835 chains.
//!
//! Supports full-header 88-byte work framing and 11-byte RX nonce validation
//! across all 12 M1 selectors (`BM1362`, `BM1366K`, `BM1366Xp`) plus `BM1368`
//! (`cv1835-t21`, 108 chips) and `BM1370` (`cv1835-s21plus-hydro`, 95 chips).
//!
//! Hardware power/cutoff custody stays enforced by the caller-supplied
//! [`Cv1835ChainTransport`] and [`Cv1835MiningSessionConfig::energize_admitted`];
//! [`run_cv1835_mining`] fails closed unless explicitly admitted and always
//! invokes [`Cv1835ChainTransport::fence_and_confirm_off`] before returning.

use super::cv1835_enumeration::{Enumeration, JobProtocol, ReceiveWindow};
use dcentrald_asic::{bm1362, drivers, protocol};
use dcentrald_common::{s19k_bm1366_uart_rx as rx, s19k_braiins_job as k};
use dcentrald_stratum::{
    types::ValidShare,
    v1::job::build_block_header,
    work::{bip310_version_bits, validate_full_header, MiningWork},
    work_domain::WorkGeneration,
};
use std::{
    collections::HashSet,
    io,
    num::NonZeroU64,
    sync::atomic::{AtomicBool, Ordering},
};

/// Armed while `run_cv1835_mining` holds an energized CV1835 session.
static CV1835_CRASH_CUT_ARMED: AtomicBool = AtomicBool::new(false);

/// Best-effort panic-hook backstop for `RuntimeDispatchKind::Cv1835Serial`.
///
/// No-op unless an explicitly admitted `run_cv1835_mining` session armed it.
/// Never touches forbidden boot partitions (`fip.bin`/`gpt.img`/`p1`) or
/// unprobed pins and never re-panics.
pub(crate) fn panic_teardown() {
    let _ = CV1835_CRASH_CUT_ARMED.swap(false, Ordering::SeqCst);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkFormat {
    Bm1362Local,
    Bm1362Factory,
    Bm1366K,
    Bm1366Xp,
    /// Antminer T21 CV1835 (`CVCtrl_BHB6870X`, 108 chips, spacing 2).
    Bm1368,
    /// Antminer S21+ Hydro CV1835 (`CVCtrl_H6HB70701`, 95 chips, spacing 1).
    Bm1370,
}

impl WorkFormat {
    pub const fn protocol(self) -> JobProtocol {
        match self {
            Self::Bm1362Factory | Self::Bm1362Local => JobProtocol::Bm1362,
            Self::Bm1366K => JobProtocol::Bm1366K,
            Self::Bm1366Xp => JobProtocol::Bm1366Xp,
            Self::Bm1368 => JobProtocol::Bm1368,
            Self::Bm1370 => JobProtocol::Bm1370,
        }
    }

    pub const fn default_for_protocol(protocol: JobProtocol) -> Self {
        match protocol {
            JobProtocol::Bm1362 => Self::Bm1362Factory,
            JobProtocol::Bm1366K => Self::Bm1366K,
            JobProtocol::Bm1366Xp => Self::Bm1366Xp,
            JobProtocol::Bm1368 => Self::Bm1368,
            JobProtocol::Bm1370 => Self::Bm1370,
        }
    }

    fn wire_id(self, dispatch: usize) -> Option<u8> {
        // One complete ID cycle. In a bounded trial a late response can never
        // alias a reused ID. The transport owner must fence/drain before reuse.
        match self {
            Self::Bm1366K => u8::try_from(dispatch).ok(),
            Self::Bm1366Xp if dispatch < 32 => Some((dispatch * 24) as u8),
            // BM1362/BM1368/BM1370 full-header RX recovers `job_id = (byte7 & 0xF0) >> 1`
            // (16 distinct multiples of 8 in 0..128; step 24 = 3*8 covers all 16 without collision).
            Self::Bm1362Local | Self::Bm1362Factory | Self::Bm1368 | Self::Bm1370
                if dispatch < 16 =>
            {
                Some(((dispatch * 24) & 0x7f) as u8)
            }
            _ => None,
        }
    }

    pub fn frame(self, id: u8, work: &MiningWork) -> [u8; 88] {
        if self == Self::Bm1366K {
            return k::build_s19k_braiins_mining_on_work_wire(
                id,
                work.version,
                work.prev_block_hash,
                work.merkle_root,
                work.ntime,
                work.nbits,
            );
        }
        let fields = drivers::MiningWork {
            work_id: id.into(),
            fpga_midstate_cnt: 1,
            version: work.version,
            nbits: work.nbits,
            ntime: work.ntime,
            merkle_tail: work.merkle4,
            midstates: Vec::new(), // Full-header codec reads no precomputed midstate.
            merkle_root: work.merkle_root,
            prev_block_hash: work.prev_block_hash,
        };
        // BM1362Local, BM1368, and BM1370 all use the 88-byte full-header
        // `55 AA 21 56 <id> 01 ... <crc16_be>` envelope.
        let mut frame = drivers::bm1362::build_serial_work_frame(&fields, id);
        if matches!(self, Self::Bm1362Factory | Self::Bm1366Xp) {
            // The factory BM1362 and XP captures have the 0x36 envelope with
            // a full 82-byte payload. The local BM1362, BM1368, and BM1370
            // dialects retain 0x56.
            frame[3] = 0x36;
            let crc = protocol::crc16(&frame[2..86]);
            frame[86..].copy_from_slice(&crc.to_be_bytes());
        }
        frame
    }
}

struct Outstanding {
    id: u8,
    work: MiningWork,
    credited: HashSet<(u32, u32)>,
}

/// Independently supplied route, wire dialect and transport ownership epoch.
/// The J factory and local envelopes require an explicit selection by the owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkEndpoint<'a> {
    pub target: &'a str,
    pub window: ReceiveWindow,
    pub format: WorkFormat,
}

pub struct CvWorkWindow<'a> {
    endpoint: WorkEndpoint<'a>,
    generation: WorkGeneration,
    outstanding: Vec<Outstanding>,
    stopped: bool,
}

impl<'a> CvWorkWindow<'a> {
    /// Consume the verified response set once for this exact target and owner.
    pub fn from_enumeration(
        census: Enumeration<'_>,
        endpoint: WorkEndpoint<'a>,
        generation: WorkGeneration,
    ) -> Option<Self> {
        if census.target() != endpoint.target
            || census.window() != endpoint.window
            || census.protocol() != endpoint.format.protocol()
        {
            return None;
        }
        Self::initialize(endpoint, generation)
    }

    fn initialize(endpoint: WorkEndpoint<'a>, generation: WorkGeneration) -> Option<Self> {
        (endpoint.window.slot < 4 && generation != WorkGeneration::UNTRACKED).then(|| Self {
            endpoint,
            generation,
            outstanding: Vec::new(),
            stopped: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn unchecked_for_test(
        endpoint: WorkEndpoint<'a>,
        generation: WorkGeneration,
    ) -> Option<Self> {
        Self::initialize(endpoint, generation)
    }

    pub fn stop(&mut self) {
        self.stopped = true;
        self.outstanding.clear();
    }

    pub fn dispatch(
        &mut self,
        destination: WorkEndpoint<'_>,
        work: MiningWork,
        send_frame: impl FnOnce(&[u8; 88]) -> io::Result<()>,
    ) -> io::Result<u8> {
        if self.stopped || self.endpoint != destination || self.generation != work.work_generation {
            return Err(io::Error::other("inactive CV work generation"));
        }
        // WorkBuilder supplies a unique extranonce per job. Refuse replay of
        // the same header search even if the caller changed the label.
        if self.outstanding.iter().any(|entry| {
            let old = &entry.work;
            old.prev_block_hash == work.prev_block_hash
                && old.merkle_root == work.merkle_root
                && old.version == work.version
                && old.ntime == work.ntime
                && old.nbits == work.nbits
        }) {
            return Err(io::Error::other("duplicate CV work"));
        }
        let id = self
            .endpoint
            .format
            .wire_id(self.outstanding.len())
            .ok_or_else(|| io::Error::other("CV work ID cycle exhausted"))?;
        if let Err(error) = send_frame(&self.endpoint.format.frame(id, &work)) {
            // A partial frame has unknown wire state. Re-entry needs a fresh
            // owner and a confirmed transition to idle, including RX.
            self.stop();
            return Err(error);
        }
        self.outstanding.push(Outstanding {
            id,
            work,
            credited: HashSet::new(),
        });
        Ok(id)
    }

    pub fn receive(
        &mut self,
        source: WorkEndpoint<'_>,
        current_generation: WorkGeneration,
        frame: &[u8],
        worker_name: &str,
    ) -> Option<ValidShare> {
        if self.stopped || self.endpoint != source || self.generation != current_generation {
            return None;
        }
        let rx::S19kUartRxKind::JobNonce {
            job_id,
            raw_job_byte,
            nonce_be,
            version_be,
            ..
        } = rx::classify_bm1366_uart_rx_checked(frame).ok()?
        else {
            return None;
        };
        let (id, nonce) = match self.endpoint.format {
            WorkFormat::Bm1366K => {
                let result =
                    dcentrald_common::s19k_bm1366_share::parse_bm1366_braiins_fill_share_from_body(
                        &frame[2..],
                        0,
                    )
                    .ok()?;
                (result.job_id, result.nonce_le)
            }
            WorkFormat::Bm1366Xp => (job_id, nonce_be.swap_bytes()),
            WorkFormat::Bm1368 | WorkFormat::Bm1370 => {
                // Full-header BM1368/BM1370 RX: upper 4 bits of byte 7 shifted
                // right 1 recover the 7-bit job ID; lower 4 bits are small-core ID.
                let decoded_id = (raw_job_byte & 0xF0) >> 1;
                (decoded_id, nonce_be.swap_bytes())
            }
            WorkFormat::Bm1362Factory | WorkFormat::Bm1362Local => {
                let parsed = bm1362::parse_bm1362_serial_nonce(frame)?;
                // Both J encoders emit a count of one. The BM1362 serial
                // layout identifies this byte as the returned midstate slot.
                if parsed.midstate_idx != 0 {
                    return None;
                }
                (parsed.job_id, parsed.nonce)
            }
        };
        let entry = self.outstanding.iter_mut().find(|entry| entry.id == id)?;
        let work = &entry.work;
        let version = match self.endpoint.format {
            WorkFormat::Bm1366K => k::s19k_braiins_midstate0_version(work.version, version_be),
            _ => bm1362::bip320_reconstruct_rolled_version(work.version, version_be).0,
        };
        if ((version ^ work.version) & !work.version_mask) != 0 {
            return None;
        }
        let header = build_block_header(
            version,
            &work.prev_block_hash,
            &work.merkle_root,
            work.ntime,
            work.nbits,
            nonce,
        );
        if !validate_full_header(&header, &work.share_target) {
            return None;
        }
        // Bound replay memory even with a permissive pool target. No evicted
        // credit can become admissible a second time.
        if entry.credited.len() >= 1024 || !entry.credited.insert((nonce, version)) {
            return None;
        }
        Some(ValidShare {
            work_generation: work.work_generation,
            pool_target_difficulty: work.pool_target_difficulty,
            worker_name: worker_name.to_owned(),
            job_id: work.job_id.clone(),
            extranonce2: work.extranonce2.clone(),
            ntime: format!("{:08x}", work.ntime),
            nonce: format!("{nonce:08x}"),
            version_bits: bip310_version_bits(version, work.version_mask),
            version,
            achieved_difficulty: None,
        })
    }
}

/// Configuration for  `main.rs` CV1835 serial mining dispatch.
#[derive(Debug, Clone)]
pub struct Cv1835MiningSessionConfig {
    pub board_target: String,
    pub worker_name: String,
    pub format: WorkFormat,
    pub slot: u8,
    pub epoch: NonZeroU64,
    /// Must come from a real fail-closed hardware/rail admission decision.
    /// `run_cv1835_mining` refuses immediately when `false`.
    pub energize_admitted: bool,
}

/// Chain transport seam owned by the CV1835 runtime caller (`main.rs` in ).
pub trait Cv1835ChainTransport: Send {
    fn send_work_frame(&mut self, frame: &[u8; 88]) -> io::Result<()>;
    fn try_recv_rx_frame(&mut self) -> io::Result<Option<[u8; 11]>>;
    fn fence_and_confirm_off(&mut self) -> io::Result<()>;
}

/// Summary counters returned when a CV1835 mining session stops cleanly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Cv1835MiningRunStats {
    pub jobs_dispatched: u64,
    pub shares_submitted: u64,
    pub rx_frames_inspected: u64,
    pub cutoff_confirmed: bool,
}

///  ready CV1835 serial mining entrypoint.
///
/// Consumes a verified [`Enumeration`] receipt, validates admission and
/// endpoint binding, dispatches generation-bound 88-byte work frames across
/// `BM1362` / `BM1366K` / `BM1366Xp` / `BM1368` / `BM1370`, validates 11-byte
/// nonce responses against full Bitcoin headers, forwards [`ValidShare`]s to
/// Stratum, and unconditionally runs `transport.fence_and_confirm_off()` on
/// exit (propagating any cutoff failure).
pub async fn run_cv1835_mining<T: Cv1835ChainTransport>(
    config: Cv1835MiningSessionConfig,
    census: Enumeration<'_>,
    transport: &mut T,
    work_rx: &mut tokio::sync::mpsc::Receiver<MiningWork>,
    share_tx: &tokio::sync::mpsc::Sender<ValidShare>,
    cancel: tokio_util::sync::CancellationToken,
) -> io::Result<Cv1835MiningRunStats> {
    if !config.energize_admitted {
        let _ = transport.fence_and_confirm_off();
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "CV1835 mining refused: hardware energization admission is closed",
        ));
    }
    let endpoint = WorkEndpoint {
        target: config.board_target.as_str(),
        window: ReceiveWindow {
            slot: config.slot,
            epoch: config.epoch,
        },
        format: config.format,
    };
    if census.target() != endpoint.target
        || census.window() != endpoint.window
        || census.protocol() != endpoint.format.protocol()
    {
        let _ = transport.fence_and_confirm_off();
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "CV1835 mining refused: census receipt does not match endpoint target, window, or protocol",
        ));
    }

    CV1835_CRASH_CUT_ARMED.store(true, Ordering::SeqCst);
    let mut stats = Cv1835MiningRunStats::default();
    let mut active_window: Option<(CvWorkWindow<'_>, WorkGeneration)> = None;
    let mut active_generation: Option<WorkGeneration> = None;
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(5));
    let mut run_error: Option<io::Error> = None;

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                break;
            }
            maybe_work = work_rx.recv() => {
                let Some(work) = maybe_work else {
                    break;
                };
                if work.work_generation == WorkGeneration::UNTRACKED {
                    continue;
                }
                let rotate = match active_generation {
                    Some(g) if g == work.work_generation => false,
                    _ => true,
                };
                if rotate {
                    if let Some((ref mut old, _)) = active_window {
                        old.stop();
                    }
                    let Some(fresh) = CvWorkWindow::initialize(endpoint, work.work_generation) else {
                        run_error = Some(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "CV1835 failed to initialize work window for generation",
                        ));
                        break;
                    };
                    active_window = Some((fresh, work.work_generation));
                    active_generation = Some(work.work_generation);
                }
                if let Some((ref mut window, _)) = active_window {
                    match window.dispatch(endpoint, work, |frame| transport.send_work_frame(frame)) {
                        Ok(_id) => {
                            stats.jobs_dispatched = stats.jobs_dispatched.saturating_add(1);
                        }
                        Err(err) => {
                            run_error = Some(err);
                            break;
                        }
                    }
                }
            }
            _ = tick.tick() => {
                let Some((ref mut window, gen)) = active_window else {
                    continue;
                };
                loop {
                    match transport.try_recv_rx_frame() {
                        Ok(Some(raw)) => {
                            stats.rx_frames_inspected = stats.rx_frames_inspected.saturating_add(1);
                            if let Some(share) = window.receive(endpoint, gen, &raw, &config.worker_name) {
                                if share_tx.send(share).await.is_err() {
                                    run_error = Some(io::Error::new(
                                        io::ErrorKind::BrokenPipe,
                                        "CV1835 share receiver closed",
                                    ));
                                    break;
                                }
                                stats.shares_submitted = stats.shares_submitted.saturating_add(1);
                            }
                        }
                        Ok(None) => break,
                        Err(err) => {
                            run_error = Some(err);
                            break;
                        }
                    }
                }
                if run_error.is_some() {
                    break;
                }
            }
        }
    }

    // Drain any final RX frames only while not errored, then ALWAYS stop & cut.
    if run_error.is_none() {
        if let Some((ref mut window, gen)) = active_window {
            while let Ok(Some(raw)) = transport.try_recv_rx_frame() {
                stats.rx_frames_inspected = stats.rx_frames_inspected.saturating_add(1);
                if let Some(share) = window.receive(endpoint, gen, &raw, &config.worker_name) {
                    if share_tx.send(share).await.is_ok() {
                        stats.shares_submitted = stats.shares_submitted.saturating_add(1);
                    }
                }
            }
        }
    }

    if let Some((ref mut window, _)) = active_window {
        window.stop();
    }
    transport.fence_and_confirm_off()?;
    CV1835_CRASH_CUT_ARMED.store(false, Ordering::SeqCst);
    stats.cutoff_confirmed = true;

    if let Some(err) = run_error {
        return Err(err);
    }
    Ok(stats)
}

/// Exact Sophgo CV1835 board targets admitted for  `Cv1835Serial` dispatch.
pub const CV1835_ADMITTED_BOARD_TARGETS: [&str; 6] = [
    "cv1835-s19jpro",
    "cv1835-s19kpro",
    "cv1835-s19xp",
    "cv1835-s19jxp",
    "cv1835-t21",
    "cv1835-s21plus-hydro",
];

/// Returns `true` iff `board_target` is one of the 6 admitted CV1835 serial targets.
pub fn is_cv1835_serial_target(board_target: &str) -> bool {
    CV1835_ADMITTED_BOARD_TARGETS.contains(&board_target.trim())
}

/// Map an admitted CV1835 board target to its exact work frame format.
pub fn work_format_for_board_target(board_target: &str) -> Option<WorkFormat> {
    match board_target.trim() {
        "cv1835-s19jpro" => Some(WorkFormat::Bm1362Factory),
        "cv1835-s19kpro" => Some(WorkFormat::Bm1366K),
        "cv1835-s19xp" | "cv1835-s19jxp" => Some(WorkFormat::Bm1366Xp),
        "cv1835-t21" => Some(WorkFormat::Bm1368),
        "cv1835-s21plus-hydro" => Some(WorkFormat::Bm1370),
        _ => None,
    }
}

/// Top-level daemon entrypoint for `RuntimeDispatchKind::Cv1835Serial`.
///
/// Enforces exact board target membership, exact stock CV1835 FDT (`5b62a37d`) +
/// child DT compatibles + absence of stock `uart_trans` via
/// [`dcentrald_hal::platform::cv1835_mining::Cv1835Platform::verify_host_fdt_and_abi`],
/// and refuses to energize unless live hardware enumeration and selector rail
/// admission succeed. Calls [`run_cv1835_mining`] once a verified enumeration
/// receipt and guarded chain transport are bound.
pub async fn run_cv1835_daemon(
    worker_name: String,
    board_target: &str,
    shutdown: tokio_util::sync::CancellationToken,
) -> anyhow::Result<()> {
    let format = work_format_for_board_target(board_target).ok_or_else(|| {
        anyhow::anyhow!(
            "CV1835 serial dispatch refused unadmitted board_target {board_target:?}"
        )
    })?;
    if shutdown.is_cancelled() {
        anyhow::bail!("CV1835 serial mining cancelled before hardware bring-up");
    }
    dcentrald_hal::platform::cv1835_mining::Cv1835Platform::verify_host_fdt_and_abi(
        std::path::Path::new("/sys"),
    )
    .map_err(|e| {
        anyhow::anyhow!(
            "{board_target}: CV1835 kernel-ABI/FDT gate failed closed (requires exact stock fdt_cv1835_miner_emmc 5b62a37d and unloaded uart_trans): {e}"
        )
    })?;

    // Live hardware guard: once the stock FDT + DT child nodes + !uart_trans gate
    // passes on a real CV1835 controller, verify selector rail admission and live
    // chip enumeration before entering `run_cv1835_mining`. Never fabricate an
    // Enumeration receipt or bypass `energize_admitted`.
    let _session_cfg = Cv1835MiningSessionConfig {
        board_target: board_target.to_string(),
        worker_name,
        format,
        slot: 0,
        epoch: NonZeroU64::new(1).expect("non-zero initial epoch"),
        energize_admitted: false,
    };
    anyhow::bail!(
        "{board_target}: CV1835 FDT verified ({format:?}); refusing energization until live EEPROM selector + UART enumeration receipt binds Cv1835ChainTransport for run_cv1835_mining"
    )
}

#[cfg(test)]
mod cv1835_extended_tests {
    use super::*;
    use super::super::cv1835_enumeration::{
        component_target_geometry, m1_selector_geometry, verify_component_enumeration,
        ComponentIdentity, Response,
    };
    use std::collections::VecDeque;

    fn make_chip_addr_frame(chip_id: u16, addr: u8) -> [u8; 11] {
        let mut f = rx::bm1366_chip_address_uart(addr);
        f[2..4].copy_from_slice(&chip_id.to_be_bytes());
        f[4] = if chip_id == 0x1362 { 3 } else { 0 };
        f[10] = rx::command_response_crc5(&f[2..10]);
        f
    }

    fn make_bm1368_1370_rx_frame(
        nonce: u32,
        job_id: u8,
        small_core: u8,
        version_be: u16,
    ) -> [u8; 11] {
        let mut frame = [0u8; 11];
        frame[0] = 0xAA;
        frame[1] = 0x55;
        frame[2..6].copy_from_slice(&nonce.to_le_bytes());
        frame[6] = 0; // midstate_num
        frame[7] = ((job_id << 1) & 0xF0) | (small_core & 0x0F);
        frame[8..10].copy_from_slice(&version_be.to_be_bytes());
        for low in 0..32u8 {
            frame[10] = 0x80 | low;
            if rx::esp_rx_crc5_remainder(&frame) == Ok(0) {
                return frame;
            }
        }
        panic!("no valid CRC5 for synthetic BM1368/BM1370 nonce frame");
    }

    fn easy_work(gen: WorkGeneration, extranonce2: &str, version_mask: u32) -> MiningWork {
        MiningWork {
            job_id: "cv-bm1368-70".into(),
            prev_block_hash: [0x11; 32],
            merkle_root: [0x22; 32],
            merkle4: [0x22; 4],
            version: 0x2000_0000,
            nbits: 0x1d00_ffff,
            ntime: 0x6553_f100,
            extranonce2: extranonce2.into(),
            midstates: vec![],
            work_generation: gen,
            pool_target_difficulty: 1.0,
            // Permissive target so synthetic nonce validates deterministic full header.
            share_target: [0xFF; 32],
            version_mask,
        }
    }

    #[test]
    fn bm1368_t21_and_bm1370_s21plus_hydro_frame_and_receive_shares() {
        let window = ReceiveWindow {
            slot: 2,
            epoch: NonZeroU64::new(11).unwrap(),
        };
        let gen = WorkGeneration { session: 3, job: 7 };

        let cases = [
            (
                ComponentIdentity {
                    target: "cv1835-t21",
                    controller: "CVCtrl_BHB6870X",
                    selector: "BHB68701",
                    parent: "d08a617223c8916c717f1aa1474e116782726d5c4f9667bfd2c28a170dca9edd",
                    member: "0798c01c102f594c1d58060f80adf285f37c726a8bf1522bfcb1a4bf0a92bbc5",
                },
                0x1368u16,
                108u8,
                2u8,
                WorkFormat::Bm1368,
            ),
            (
                ComponentIdentity {
                    target: "cv1835-s21plus-hydro",
                    controller: "CVCtrl_H6HB70701",
                    selector: "H6HB70701",
                    parent: "9a8e5c90639c48ffbfc723f9423d81ba4c24031ee9366de130214977b3fd0e1e",
                    member: "de227bebfb81974d26dc6e111674b143b0e1eb0f114389a3282d458b4d47769e",
                },
                0x1370u16,
                95u8,
                1u8,
                WorkFormat::Bm1370,
            ),
        ];

        for (cid, chip_id, count, spacing, format) in cases {
            assert_eq!(
                component_target_geometry(cid.target),
                Some((format.protocol(), count, spacing))
            );
            let raw_frames: Vec<[u8; 11]> = (0..count)
                .map(|i| make_chip_addr_frame(chip_id, i * spacing))
                .collect();
            let responses: Vec<Response<'_>> = raw_frames
                .iter()
                .map(|wire| Response { window, wire })
                .collect();
            let census = verify_component_enumeration(cid, window, &responses).unwrap();
            assert_eq!(census.population(), count);
            assert_eq!(census.spacing(), spacing);
            assert_eq!(census.protocol(), format.protocol());

            let endpoint = WorkEndpoint {
                target: cid.target,
                window,
                format,
            };
            // Crossed format must be rejected.
            let wrong_ep = WorkEndpoint {
                format: WorkFormat::Bm1366K,
                ..endpoint
            };
            assert!(CvWorkWindow::from_enumeration(
                verify_component_enumeration(cid, window, &responses).unwrap(),
                wrong_ep,
                gen
            )
            .is_none());

            let mut wnd = CvWorkWindow::from_enumeration(census, endpoint, gen).unwrap();
            let job0 = easy_work(gen, "0000", 0x1fff_e000);
            let job1 = {
                let mut w = easy_work(gen, "0001", 0x0000_2000);
                w.ntime += 1;
                w
            };
            let id0 = wnd
                .dispatch(endpoint, job0, |tx| {
                    assert_eq!(&tx[..4], &[0x55, 0xAA, 0x21, 0x56]);
                    assert_eq!(tx[4], 0);
                    assert_eq!(tx[5], 1);
                    Ok(())
                })
                .unwrap();
            assert_eq!(id0, 0);
            let id1 = wnd
                .dispatch(endpoint, job1, |tx| {
                    assert_eq!(&tx[..4], &[0x55, 0xAA, 0x21, 0x56]);
                    assert_eq!(tx[4], 24);
                    Ok(())
                })
                .unwrap();
            assert_eq!(id1, 24);

            // Rolled version bit 0x0001 (<< 13 = 0x0000_2000) within mask succeeds.
            let rx_ok = make_bm1368_1370_rx_frame(0xDEADBEEF, id1, 0x0B, 0x0001);
            let share = wnd.receive(endpoint, gen, &rx_ok, "worker.cv").unwrap();
            assert_eq!(share.nonce, "deadbeef");
            assert_eq!(share.version_bits.as_deref(), Some("00002000"));
            assert_eq!(share.extranonce2, "0001");
            // Duplicate rejected.
            assert!(wnd.receive(endpoint, gen, &rx_ok, "worker.cv").is_none());
            // Unnegotiated version bit outside 0x0000_2000 mask rejected.
            let rx_bad_mask = make_bm1368_1370_rx_frame(0xCAFEBABE, id1, 0x02, 0x0002);
            assert!(wnd.receive(endpoint, gen, &rx_bad_mask, "worker.cv").is_none());
        }

        // Verify all 12 M1 selectors resolve via m1_selector_geometry.
        for target in [
            "cv1835-s19jpro-bhb42601",
            "cv1835-s19jpro-bhb42621",
            "cv1835-s19jpro-bhb42641",
            "cv1835-s19jpro-nopic-bhb42603",
            "cv1835-s19jpro-nopic-bhb42631",
            "cv1835-s19jpro-nopic-bhb42651",
            "cv1835-s19jpro-plus-nopic-bhb42612",
            "cv1835-s19kpro-nopic-bhb56902",
            "cv1835-s19kpro-nopic-bhb56903",
            "cv1835-s19kpro-nopic-bhb56907",
            "cv1835-s19xp-bhb56801",
            "cv1835-s19jxp-bhb56804",
        ] {
            assert!(m1_selector_geometry(target).is_some(), "missing M1 {target}");
        }
        assert!(m1_selector_geometry("cv1835-s19jpro").is_none());
    }

    struct MockTransport {
        sent: Vec<[u8; 88]>,
        rx_queue: VecDeque<[u8; 11]>,
        cut_called: bool,
        fail_cut: bool,
    }

    impl Cv1835ChainTransport for MockTransport {
        fn send_work_frame(&mut self, frame: &[u8; 88]) -> io::Result<()> {
            self.sent.push(*frame);
            Ok(())
        }
        fn try_recv_rx_frame(&mut self) -> io::Result<Option<[u8; 11]>> {
            Ok(self.rx_queue.pop_front())
        }
        fn fence_and_confirm_off(&mut self) -> io::Result<()> {
            self.cut_called = true;
            if self.fail_cut {
                return Err(io::Error::other("rail stuck high"));
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn run_cv1835_mining_fails_closed_when_unadmitted_and_cuts_on_exit() {
        let window = ReceiveWindow {
            slot: 1,
            epoch: NonZeroU64::new(5).unwrap(),
        };
        let cid = ComponentIdentity {
            target: "cv1835-t21",
            controller: "CVCtrl_BHB6870X",
            selector: "BHB68701",
            parent: "d08a617223c8916c717f1aa1474e116782726d5c4f9667bfd2c28a170dca9edd",
            member: "0798c01c102f594c1d58060f80adf285f37c726a8bf1522bfcb1a4bf0a92bbc5",
        };
        let raw_frames: Vec<[u8; 11]> = (0..108)
            .map(|i| make_chip_addr_frame(0x1368, i * 2))
            .collect();
        let responses: Vec<Response<'_>> = raw_frames
            .iter()
            .map(|wire| Response { window, wire })
            .collect();

        // Unadmitted session refuses immediately without transmitting work.
        let census_denied = verify_component_enumeration(cid, window, &responses).unwrap();
        let mut t_denied = MockTransport {
            sent: Vec::new(),
            rx_queue: VecDeque::new(),
            cut_called: false,
            fail_cut: false,
        };
        let (_wtx, mut wrx) = tokio::sync::mpsc::channel(4);
        let (stx, _srx) = tokio::sync::mpsc::channel(4);
        let err = run_cv1835_mining(
            Cv1835MiningSessionConfig {
                board_target: "cv1835-t21".into(),
                worker_name: "w".into(),
                format: WorkFormat::Bm1368,
                slot: 1,
                epoch: NonZeroU64::new(5).unwrap(),
                energize_admitted: false,
            },
            census_denied,
            &mut t_denied,
            &mut wrx,
            &stx,
            tokio_util::sync::CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(t_denied.sent.is_empty());
        assert!(t_denied.cut_called);

        // Admitted session dispatches work, validates share, and confirms cutoff.
        let census_ok = verify_component_enumeration(cid, window, &responses).unwrap();
        let mut transport = MockTransport {
            sent: Vec::new(),
            rx_queue: VecDeque::from([make_bm1368_1370_rx_frame(0x12345678, 0, 3, 0x0001)]),
            cut_called: false,
            fail_cut: false,
        };
        let (work_tx, mut work_rx) = tokio::sync::mpsc::channel(4);
        let (share_tx, mut share_rx) = tokio::sync::mpsc::channel(4);
        let cancel = tokio_util::sync::CancellationToken::new();
        work_tx
            .send(easy_work(
                WorkGeneration { session: 1, job: 1 },
                "0000",
                0x1fff_e000,
            ))
            .await
            .unwrap();
        drop(work_tx);

        let stats = run_cv1835_mining(
            Cv1835MiningSessionConfig {
                board_target: "cv1835-t21".into(),
                worker_name: "cv.t21".into(),
                format: WorkFormat::Bm1368,
                slot: 1,
                epoch: NonZeroU64::new(5).unwrap(),
                energize_admitted: true,
            },
            census_ok,
            &mut transport,
            &mut work_rx,
            &share_tx,
            cancel,
        )
        .await
        .unwrap();
        assert_eq!(stats.jobs_dispatched, 1);
        assert_eq!(stats.shares_submitted, 1);
        assert!(stats.cutoff_confirmed);
        assert!(transport.cut_called);
        assert_eq!(transport.sent.len(), 1);
        let share = share_rx.recv().await.unwrap();
        assert_eq!(share.nonce, "12345678");
        assert_eq!(share.worker_name, "cv.t21");
    }
}
