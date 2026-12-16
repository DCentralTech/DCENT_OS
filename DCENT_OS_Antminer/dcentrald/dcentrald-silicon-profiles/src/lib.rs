//! Canonical silicon characterization tables for the ASIC families
//! DCENT_OS supports.
//!
//! Each table is a discrete, integer-step `Profile` index pairing target
//! frequency (MHz), chain voltage (V), expected wall power (W, all boards),
//! and expected nameplate hashrate (TH/s, all boards). The tables are derived
//! from live `cgminer-API profiles` output captures of competitor firmware
//! (LuxOS, BraiinsOS+) and reverse-engineering notes in
//!  and .
//!
//! Every row is labeled `live-confirmed` (lifted verbatim from a live capture)
//! or `reconstructed` (linear-extrapolated from the cadence proven by
//! confirmed rows). Reconstructed rows must be re-verified the next time a
//! session has live API access — see the source RE document for the
//! re-verification checklist.
//!
//! This crate is pure data + light helpers. It has zero HAL dependency so
//! the autotuner, dashboard, and toolbox can all consume the same canonical
//! profile tables.
//!
//! Provenance / source documents:
//! - BM1362:
//!   (LUXminer 2026.4.3.192353 on Antminer S19j Pro at 203.0.113.79).
//!
//! Other ASIC families (BM1366/BM1368/BM1387/BM1398) are stubs in this
//! version pending live capture from a target on each silicon.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// 9 (2026-05-09): full ASIC chip catalog (10 chips spanning
/// BM1387 → BM1368). Lightweight metadata only — per-SKU geometry and
/// freq/voltage tables remain in the chip-specific `bm13xx.rs` modules.
pub mod asics;
/// Round-17 B3 (2026-08-08): first-party Bitmain maintenance-guide thermal
/// corpus — per-model sensor topology, stated expected counts, placement,
/// limits and fan counts, every fact cited to guide txt + PDF page
/// (). FIRST-PARTY desk
/// provenance, independent of the ePIC jig registry and the VNish matrix;
/// refusals stay `None` and are test-pinned. Data only — no thermal control
/// behaviour lives here.
pub mod bitmain_guide_thermal;
///  W7-A: BM1360 silicon profile.
///
/// **Status until W7.4 (2026-05-07): NAMED ONLY** placeholder (per
///  memory rule). **W7.4
/// (2026-05-07):** populated with PLL register data lifted from
///  (BM1366+ encoding family). Every
/// numeric row is still `Reconstructed`; no live BM1360 unit yet.
/// Live status: `ChipStatus::RegisterMappedFromRE`. See module docs.
///
/// Gated behind the `experimental_chips` Cargo feature so the
/// production registry does not silently route a BM1360 detection to
/// register-mapped-only fallback values; lab/research builds only.
#[cfg(feature = "experimental_chips")]
pub mod bm1360;
pub mod bm1362;
///  silicon-C: BM1366 (Antminer S19k Pro / S19 XP) silicon profile.
pub mod bm1366;
///  silicon-D: BM1368 (Antminer S21 / S21 Hydro — 5nm) silicon profile.
pub mod bm1368;
///  silicon-E: BM1370 (Antminer S21 Pro / S21 XP — 3nm) silicon profile.
pub mod bm1370;
///  W7.4: BM1373 silicon profile (Antminer S23 — pre-hardware).
///
/// BM1373 does NOT appear in the  RE chip-name inventory (see
/// `wave6-vnish-decrypted/CHIP_INVENTORY.md` — 8 names, BM1373 not
/// among them). The chip name comes from `general/BM1373_S23_RESEARCH.md`
/// (internal intel 2026-04-14, all values projected from BM1370). The
/// driver scaffold in `dcentrald-asic/src/drivers/bm1373.rs` is keyed on
/// `0x1373`. This silicon profile mirrors its register-mapped projection.
///
/// Gated behind `experimental_chips`.
#[cfg(feature = "experimental_chips")]
pub mod bm1373;
/// Rank-37 (2026-08-03) scaffold: BM1385 (Antminer S7 — 28 nm, pre-S9
/// generation) data-only geometry profile. Jig-extracted, fail-closed; no
/// live S7 on the fleet. See module docs for the byte-extraction provenance.
pub mod bm1385;
///  tune-D: BM1387 (Antminer S9 / S9i / T9) silicon profile.
pub mod bm1387;
/// Round 16 B7: BM1390 / BM1390P / BM1390S held-evidence record. Settles the
/// core count (128) from Bitmain's own per-core pattern files; refuses
/// chips-per-chain (three inconsistent sources) and every energization
/// datum. No rival `SiliconTable`.
pub mod bm1390;
///  scaffold: BM1391 (S11/S15/T15) data-only geometry profile.
pub mod bm1391;
/// Official Bitmain S11/S15/T15 evidence record for the BM1391 generation.
/// Signed stock settles S15/T15 ASIC identity; the official S15 guide settles
/// S15 3×60×256 topology and proves pattern labels are not chip counts. T15
/// physical geometry and S11 ASIC identity remain refused. No rival table.
pub mod bm1391_stock_fw;
///  scaffold: BM1396 (S17e/T17e) data-only profile.
pub mod bm1396;
///  silicon-A: BM1397 (Antminer S17 / S19 / S19j) silicon profile.
pub mod bm1397;
///  silicon-B: BM1398 (Antminer S19 / S19 Pro) silicon profile.
pub mod bm1398;
///  tune-E: BM1485 (Antminer L3 / L3+, Litecoin scrypt) silicon profile.
pub mod bm1485;
///  tune-F: BM1489 (Antminer L7, Litecoin scrypt) silicon profile.
pub mod bm1489;
///  W7-A: BM1491 silicon profile.
///
/// **Status until W7.4 (2026-05-07): NAMED ONLY** placeholder. **W7.4
/// (2026-05-07):** marked Scrypt-family (per `BM1373_S23_RESEARCH.md`
/// +  §10.1 — BM1491 sits adjacent to BM1489
/// in the VNish chip-name array, both Scrypt-class). Register
/// addresses still `[GAP]` (the 7 cgminer ELFs that mention BM1491
/// don't expose its registers in plain text — XOR-sealed); only the
/// Scrypt family classification + a placeholder PLL table shape is
/// `RegisterMappedFromRE`. Numeric rows remain `Reconstructed`.
///
/// Gated behind `experimental_chips` so production builds don't
/// route an unknown BM1491 detection to placeholder values.
#[cfg(feature = "experimental_chips")]
pub mod bm1491;
pub mod efficiency;
///  B2 (2026-05-22): runtime energize-refusal gate (drive-half
/// of matrix §7 #15). Classifies per-chain EEPROM preamble bytes into
/// a `ChainProbe`, then folds the platform's chains into a fail-closed
/// `SkuBinding` set OR an `EnergizeRefusal`. Called from each mining
/// path BEFORE any `set_voltage` / `enable_voltage` / `cold_boot_init`
/// write on a chain. HAL-free (pure data + classifier); env-gated
/// strictness (`DCENT_AM2_STRICT_SKU_REFUSE=1`, default OFF for
/// first-deploy telemetry-only rollout).
pub mod energize_gate;
///  tune-A: BraiinsOS GDTUNER state machine port.
pub mod gdtuner;
/// 9: per-control-board GPIO maps (CV1835 / AM335x / Amlogic /
/// Zynq / Braiins BBB).
pub mod gpio_maps;
/// UB-26 (2026-08-03): declarative hashboard IDENTITY catalog — all 50 roster
/// SKUs keyed by **exact** `model_id`, joined from the DCENT catalog, the ePIC
/// jig DB and the VNish 1.2.7 model matrix. Supplies the 34 SKUs that had no
/// `hashboards::HashboardCatalogEntry`; adding board #51 is a data row, not an
/// enum variant. Identity + provenance only — authorizes nothing.
pub mod hashboard_catalog;
/// UB-06 (2026-08-02): data-driven hashboard topology registry — 50 SKUs
/// keyed by SKU string, generated from the held ePIC UMC OS v1.22.0 jig
/// hashboard DB (desk evidence / Experimental provenance; the legacy
/// `hashboards::Hashboard` catalog stays the live-measured authority).
pub mod hashboard_topology;
/// 9: hashboard SKU catalog (BHB42601/42801/42611 + BHB56902 +
/// legacy BHB-S9/S11/S17 placeholders).
pub mod hashboards;
/// B11 (2026-09-02): hydro/immersion fleet foundation — stock-pinned
/// geometry for every hydro/immersion `machine` in the Phase A
/// asicminingsupplies topol haul (plus the VNish-only boards no stock
/// firmware is held for), the settled chain-count adjudication (2022-gen
/// 4 · XP/S21-gen 3), and the hashboard-code cooling-medium discriminator
/// the `board_desc.rs` doc comment points at
/// (`cooling_medium_for_hashboard_code`). Data + typing only — no
/// admission, no tuning fields, no invented thermal envelopes.
pub mod hydro_fleet;
/// Per-model power/efficiency operating-point catalog (S9 → S21).
///
/// Harvested + cited companion to the per-chip `SiliconTable` step ladder.
/// Holds dense, per-MODEL freq-vs-volt-vs-watt operating points (per-board +
/// per-unit + J/TH) with explicit MEASURED / INFERRED / GAP provenance so a
/// gap is never silently treated as fact. Additive: does NOT touch
/// `Profile` / `SiliconTable` or the autotuner `c_eff` power model.
pub mod operating_points;
/// W15.A4: PIC16F1704 CRC8 polynomial catalog (HAL-free).
pub mod pic1704_crc;
/// 6: per-(Platform, PicFw) heartbeat matrix.
///
/// Single source of truth for PIC / dsPIC / NoPic-DAC heartbeat timing.
/// Companion doc: .
pub mod pic_heartbeat;
/// 9: PIC microcontroller catalog (dsPIC33EP16GS202 + PIC1704
/// + S21 Amlogic NoPic sentinel).
pub mod pics;
/// Rank-35 (2026-08-03): fused `PowerTopology` descriptor — one declarative
/// dispatch input per PSU, joining the routing catalog (`psus`) with the
/// spec catalog (`dcentrald_api_types::psu_model`) plus the shipped-HAL
/// control-binding name and read-only-PMBus applicability. Data only —
/// constructs no driver, carries no polarity, wires into no live path.
pub mod power_topology;
/// 9: PSU catalog (16 PSUs from APW3++ → APW8 → APW12+ → APW121215a).
pub mod psus;
///  W5-A: runtime profile registry + JSON-bundle loader.
///
/// Owns the disk-backed profile catalog at `/etc/dcentrald/profiles.d/`.
/// See `plans/wave4-profile-import-infrastructure.md` §B for the spec.
pub mod registry;
///  nopic-capsule lane (2026-10-17): the noPIC SKU voltage-control
/// variant profiles (G-016) — the five Braiins noPIC SKUs resolve through
/// base model keys and REFUSE every PIC/dsPIC voltage actuation with one
/// named error; management surface enumerated; capsule marker cross-proof.
pub mod nopic_voltage_profile;
/// S19k Pro / BM1366 Amlogic NoPic profile admission (BETA offline gates).
/// Fabric identity + LM75-before-probe + Has_Pic:false refuse; mining stays
/// NOT IMPLEMENTED.
pub mod s19k_nopic_admission;
/// Gauntlet B5b (2026-09-02): S19-family stock topology transcribed
/// byte-exactly from Bitmain's own firmware in the asicminingsupplies mirror
/// (Phase A extractions). Pins NBS1902 76/chain + NBP1901 114/chain (the
/// "deliberate divergence" is two real boards), NBT1903 76/chain (T19
/// geometry settled desk-side), and BHB42701 108/chain BM1362 (S19j-classic
/// identity: refutes the old BM1398 identity-only roster claim). Transcription
/// + refusals only — no energization authority, no rival SiliconTable.
pub mod s19_family_stock_topol;
/// Gauntlet B6 (2026-09-02): first-party Bitmain stock-firmware + factory-jig
/// evidence for the BM1398 air family (S19 NBS1902 / S19 Pro NBP1901 /
/// T19 NBT1903): the factory XXTEA key tables (G1, AMTC jig VA `0x487a4` +
/// stock NBP1901 `bmminer` VA `0x7e2ac`), the PSU-version-keyed
/// rail-voltage→DAC-code law with its `55 AA 06 83` frame (G4), the
/// observed PSU/PIC1704 framed command sets (G5), and the stock
/// `levels.json` V/F ladders. Evidence + pure derivation only — no
/// hardware authority lives here; every electrical use is bench-gated.
pub mod s19_family_stock;
/// Round-15 A5 (2026-08-07): Scrypt product-line (L3+ / L7 / L9) topology
/// transcribed byte-exactly from authentic Bitmain stock images, plus the
/// stock L3+ chain-UART baud whitelist decoded from its own termios mapper.
/// Every field is `Option` and is `Some` only when a held stock artifact
/// states it literally — absent data stays `None` and is test-pinned as
/// refused. Establishes that the Antminer **L9 is BM1491, not BM1489**.
/// Data + refusals only — no driver behaviour lives here.
pub mod scrypt_stock_topology;
/// Rank-33 (2026-08-03): declarative per-SKU temperature-sensor topology
/// (direct vs I²C-mux transports, physical positions) over the
/// `hashboard_topology` registry, plus the shared fail-closed
/// `SensorSweep`/`SweepLedger` coverage accounting. Data + accounting only —
/// no thermal control behaviour lives here.
pub mod sensor_topology;
///  tune-C: staggered chain power-up planner.
pub mod staggered_powerup;
/// Gauntlet B10 (2026-09-02): Antminer **S21 air family** (S21 / S21 Pro /
/// S21 XP) stock-evidence contracts + the controller adjudication record.
/// The air AML stock records are sealed code-9 `ANDROID!` images — this
/// module transcribes their readable headers only — so the evidence base is
/// Bitmain's own factory test jigs (BHB68603 bench config: BM1368
/// 108/board 12 dom x 9; the S21pro/S21xp binaries: BM1370 + the
/// PIC1704 HAL) plus the zynq-class hydro records as controller-platform
/// cross-checks, and the live `a lab unit` PSU/fan datums. Transcription +
/// adjudication only — no SiliconTable, no envelope, no energization, and
/// NO `pic_type_hint` flip (the S21 verdict — part present, runtime idle —
/// is evidence for the promotion-time DCENT_EE review, never a code
/// change).
pub mod s21_family_stock_topol;
/// Gauntlet B9 (2026-09-02): Antminer T21 stock contracts transcribed
/// byte-exactly from Bitmain's own `t21-merge-20240926` image (the
/// asicminingsupplies mirror Phase A ingestion): BHB6870X geometry
/// (BM1368, 3 chains x 108, 12 domains x 9, interval 2), the APW11A PSU
/// dialect (@I2C 0x10, gpio 907, version keys), the PIC1704@0x20 chain-MCU
/// label + EEPROM/sensor map, the 4-fan layout, the zynq7007 controller map
/// (256 MiB DDR, 8-partition pl353 NAND), the stock S70/bmminer cold-init
/// sequence, and the stock levels/strategy tokens. Transcription-only —
/// no SiliconTable, no envelope, no energization; every electrical
/// constant is bench-gated evidence, never a DCENT tuning datum.
pub mod t21_stock_topol;
/// Rank-31 (2026-08-03): VNish 1.2.7 thermal/hardware matrix — 77 models
/// keyed by Bitmain `btm_model`, generated from the re-armada 2026-04-25
/// extraction of 18 VNish firmware images. THIRD-PARTY TRANSCRIPTION
/// provenance (`DeskVnishFirmwareExperimental`), distinct from the
/// ePIC-transcribed jig registry and from DCENT live measurement; conflicts
/// between the desk corpora are recorded + test-pinned, never overwritten.
/// Data + accounting only — no thermal control behaviour lives here.
pub mod vnish_thermal;

///  vf-actuation lane (2026-10-15): per-chip-family V/f actuation
/// envelopes derived from the baked `SiliconTable` ladders above — the
/// fail-closed safety-bounds surface consumed by the chain-driver planner
/// in `dcentrald-asic/src/vf_actuation.rs`. Families without in-repo
/// sourced, live-confirmed ladders get a typed refusal, never an invented
/// envelope.
pub mod vf_envelope;

pub use registry::{
    global, ProfileBundle, ProfileLoadError, ProfileMetadata, ProfileRegistry,
    ProfileSourceMetadata, ReloadStats,
};

pub use pic_heartbeat::{
    pic_heartbeat_config, HeartbeatConfig, PicFw, Platform as PicHeartbeatPlatform,
};

pub use dcentrald_api_types::power_profile_preset::{
    EvidenceClass, MeasuredEvidenceReceipt,
};

pub use operating_points::{
    by_chip_id as model_power_profiles_for_chip, by_model as model_power_profile,
    measured_anchor_for as measured_power_anchor_for, Cooling, ModelPowerProfile, OperatingPoint,
    PointConfidence, ALL_MODELS as ALL_MODEL_POWER_PROFILES,
};

/// W7.4 (2026-05-07): Live-status classification for a chip silicon
/// table as a whole. Distinct from `ProfileSource`, which labels the
/// **numeric values** in a single row. `ChipStatus` labels the
/// **driver-readiness state** of the entire chip family — does
/// dcentrald have register addresses, has it driven the chip on real
/// hardware, etc.
///
/// Authority hierarchy (highest first):
///   `LiveConfirmed` (5) > `RegisterMappedFromRE` (3) >
///   `NamedOnly` (1) > `Speculation` (0).
///
/// `RegisterMappedFromRE` means register addresses + PLL formula
/// + cores-per-chip have been lifted verbatim from a reverse-
///   engineered binary or vendor extraction, but the chip family has
///   **never been driven on real hardware** in dcentrald. Consumers
///   MUST refuse to mine on this chip family by default; the
///   `experimental_chips` Cargo feature flag is the lab override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChipStatus {
    /// Chip name surfaced in firmware / RE / datasheets but no
    /// register addresses, no PLL formula, no cores-per-chip
    /// recovered. Lowest authority. Routing here MUST refuse to mine
    /// and surface a diagnostic.
    NamedOnly,
    /// Like `NamedOnly` but with extra speculative numeric values
    /// from comparable chips. Reserved for future use.
    Speculation,
    /// Register addresses + PLL formula + cores-per-chip are recovered
    /// from RE (cgminer ELF, datasheet, or vendor extraction), but
    /// the chip has NEVER been driven by dcentrald on real hardware.
    /// Numeric profile rows can still be `Reconstructed`. Lab/research
    /// builds only — the `experimental_chips` feature flag is the
    /// gate. Production registries (no feature flag) skip these
    /// modules entirely.
    RegisterMappedFromRE,
    /// dcentrald has driven the chip family on a real hardware unit
    /// (first-hash logged, nonces accepted by a pool). Highest
    /// authority. Routes through the production registry, no feature
    /// flag required.
    LiveConfirmed,
}

impl ChipStatus {
    /// Authority rank (higher = higher authority).
    pub fn rank(&self) -> u8 {
        match self {
            ChipStatus::LiveConfirmed => 5,
            ChipStatus::RegisterMappedFromRE => 3,
            ChipStatus::NamedOnly => 1,
            ChipStatus::Speculation => 0,
        }
    }

    /// `true` only when the chip family has been hashed on real
    /// hardware. Use in driver dispatch to refuse mining on
    /// register-mapped-only chips by default.
    pub fn is_production_ready(&self) -> bool {
        matches!(self, ChipStatus::LiveConfirmed)
    }
}

/// W7.4 (2026-05-07): Voltage-controller family for a chip silicon
/// table. Mirrors `dcentrald-asic::drivers::PicType` and
/// `dcentrald-hal::platform::config::PicType`, but lives here so the
/// silicon-profiles crate can stay HAL-free (zero kernel/sysfs
/// imports). Consumers in `dcentrald-asic` translate via a `From`
/// adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PicKind {
    /// PIC16F1704 — S9 hash boards (8-bit DAC, ~8-9.4 V range).
    Pic16F1704,
    /// dsPIC33EP16GS202 — S17/S19/S19j Pro hash boards (16-bit DSP,
    /// millivolt precision, ~12-15 V range, framed protocol).
    DsPic33Ep,
    /// No PIC microcontroller — S21/S21 Pro hash boards (TAS5782M
    /// audio DACs repurposed as voltage regulators).
    NoPic,
    /// Voltage controller identity unknown — chip family is
    /// register-mapped-from-RE only and the controller has not been
    /// confirmed live. Routes that can branch on this MUST refuse
    /// voltage commands.
    Unknown,
}

/// W7.4 (2026-05-07): A single PLL-table row pairing a target
/// frequency in MHz with its 4-byte register encoding (BM1366+
/// family byte-segmented PLL register, see
///  §4.2).
///
/// Byte layout (big-endian):
///   - Byte 0: VCO_SCALE (0x40 if VCO < 2400 MHz; 0x50 if ≥ 2400 MHz)
///   - Byte 1: FBDIV (feedback divider)
///   - Byte 2: REFDIV (reference divider)
///   - Byte 3: POSTDIV encoded as `((POSTDIV1-1) << 4) | (POSTDIV2-1)`
///
/// For BM1387/BM1397/BM1398 (raw POSTDIV / single u32 / bit 30 PLLEN)
/// the encoding is fundamentally different — those chips don't share
/// this table type. Table consumers MUST dispatch on chip ID before
/// computing the PLL register.
pub type PllRegEntry = (u16, [u8; 4]);

/// Provenance label for a single profile row.
///
/// Source-class hierarchy (highest authority first), per
/// `plans/wave4-profile-import-infrastructure.md` §A:
///   `LiveConfirmed` (5) > `OperatorConfirmed` (4) > `VendorExtracted` (3) >
///   `Reconstructed` (2) > `Datasheet` (1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileSource {
    /// Lifted verbatim from a live `cgminer-API profiles` capture.
    LiveConfirmed,
    /// Linear-extrapolated from the cadence proven by live-confirmed rows.
    /// Must be re-verified on next live API session.
    Reconstructed,
    /// Operator-confirmed from direct observation but not in the
    /// captured `profiles` API output (see source doc anchor rows).
    OperatorConfirmed,
    /// Pulled verbatim from a stock vendor firmware (Bitmain `levels.json`,
    /// WhatsMiner UCI, VNish cgminer ELF resource blob, etc.). What
    /// wave-4 catalogs deliver.
    VendorExtracted,
    /// Datasheet-only — never observed live. Lowest authority.
    Datasheet,
}

impl ProfileSource {
    /// Rank within the source-class hierarchy. Higher = higher authority.
    /// Used by `ProfileRegistry::merge` to resolve same-key conflicts.
    pub fn rank(&self) -> u8 {
        match self {
            ProfileSource::LiveConfirmed => 5,
            ProfileSource::OperatorConfirmed => 4,
            ProfileSource::VendorExtracted => 3,
            ProfileSource::Reconstructed => 2,
            ProfileSource::Datasheet => 1,
        }
    }
}

/// A single silicon characterization profile row.
///
/// Field names track LuxOS's `ProfileSpec` Rust struct so pyasic-compat
/// clients consuming `/api/profiles` see identical shape.
///
/// ** W7-D**: `wall_watts` and `hashrate_ths` are `Option<...>` so
/// vendor-extracted profiles (e.g. Bitmain `levels.json`, which only
/// exposes freq + voltage) can land cleanly without faking watt/hashrate
/// numbers. Per W5-D round-trip blocker: vendor JSONs serialize these as
/// `null`, baked profiles serialize them as `{watts}` / `{hashrate}`.
///
/// **WP-38**: Serialized wire form includes a conservatively derived
/// `evidence_class` field without altering legacy input JSON shape or
/// requiring per-chip table literal changes. Any untrusted `evidence_class`
/// or digest supplied in imported JSON is ignored on deserialization so a
/// vendor bundle can never self-promote to `dcentos_measured`.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
pub struct Profile {
    /// Discrete index along the silicon characterization curve.
    /// Higher = more freq + more voltage + more watts + more hashrate.
    pub step: i32,

    /// Target chain frequency in MHz (identical across chains in
    /// single-voltage mode).
    pub freq_mhz: u32,

    /// Target chain voltage in volts. APW PSU + dsPIC controllers achieve
    /// only ~0.03 V granularity in practice; treat this as a target,
    /// not an absolute.
    pub voltage_v: f32,

    /// Expected wall power (AC-side) in watts, summed across all boards.
    /// `None` for vendor rows that don't expose watts (Bitmain
    /// `levels.json` only ships freq + voltage). Autotuner consumers
    /// MUST distinguish `None` (unknown — recompute via `power_model`)
    /// from `Some(0)` (asserted-zero).
    pub wall_watts: Option<u32>,

    /// Expected nameplate hashrate in TH/s, summed across all boards.
    /// `None` for vendor rows that don't expose hashrate.
    pub hashrate_ths: Option<f32>,

    /// Where this row's numbers came from.
    pub source: ProfileSource,
}

/// Wire projection of a [`Profile`] row including derived conservative
/// [`EvidenceClass`] provenance.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct ProfileWireProjection {
    pub step: i32,
    pub freq_mhz: u32,
    pub voltage_v: f32,
    pub wall_watts: Option<u32>,
    pub hashrate_ths: Option<f32>,
    pub source: ProfileSource,
    pub evidence_class: EvidenceClass,
}

impl Serialize for Profile {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.wire_projection().serialize(serializer)
    }
}

impl Profile {
    /// Conservatively derived evidence class for this silicon table row.
    ///
    /// Static silicon tables (including verbatim LuxOS/VNish captures) never
    /// mint `EvidenceClass::DcentosMeasured`: rows lacking power and hashrate
    /// data classify as `UnknownGap`, vendor/live-captured third-party rows as
    /// `VendorObserved`, and extrapolated/datasheet rows as
    /// `ModeledReconstructed`.
    pub const fn evidence_class(&self) -> EvidenceClass {
        if self.wall_watts.is_none() && self.hashrate_ths.is_none() {
            return EvidenceClass::UnknownGap;
        }
        match self.source {
            ProfileSource::LiveConfirmed
            | ProfileSource::OperatorConfirmed
            | ProfileSource::VendorExtracted => EvidenceClass::VendorObserved,
            ProfileSource::Reconstructed | ProfileSource::Datasheet => {
                EvidenceClass::ModeledReconstructed
            }
        }
    }

    /// Build the wire projection carrying `evidence_class`.
    pub const fn wire_projection(&self) -> ProfileWireProjection {
        ProfileWireProjection {
            step: self.step,
            freq_mhz: self.freq_mhz,
            voltage_v: self.voltage_v,
            wall_watts: self.wall_watts,
            hashrate_ths: self.hashrate_ths,
            source: self.source,
            evidence_class: self.evidence_class(),
        }
    }
    /// Wall efficiency in J/TH (lower = more efficient).
    ///
    /// Returns `None` for zero/unknown hashrate or unknown wall watts
    /// (avoids divide-by-zero and avoids fake-plausible numbers from
    /// vendor `null` values).
    pub fn watts_per_ths(&self) -> Option<f32> {
        let watts = self.wall_watts? as f32;
        let ths = self.hashrate_ths?;
        if ths <= 0.0 {
            return None;
        }
        Some(watts / ths)
    }

    /// LuxOS-style profile name. Step 0 has the special name `default`;
    /// every other step is named `<freq>MHz` (e.g. `145MHz`, `645MHz`).
    pub fn profile_name(&self) -> String {
        if self.step == 0 {
            "default".to_string()
        } else {
            format!("{}MHz", self.freq_mhz)
        }
    }

    /// Estimated heat output in BTU/h. The BM1362 turns essentially all
    /// wall power into heat (mining hardware is a near-100% resistive
    /// heater because the work products themselves are zero-mass).
    /// 1 watt ≈ 3.412 BTU/h.
    ///
    /// Returns `None` when `wall_watts` is unknown (vendor-extracted
    /// row with no watts data).
    pub fn heat_btu_per_hour(&self) -> Option<f32> {
        Some(self.wall_watts? as f32 * 3.412)
    }
}

/// A complete silicon characterization table for one chip family.
#[derive(Debug, Clone, Copy)]
pub struct SiliconTable {
    /// Chip family identifier (e.g. `"BM1362"`).
    pub chip_family: &'static str,

    /// The discrete profile rows, ordered by `step`.
    pub profiles: &'static [Profile],

    /// Index of the nameplate / `default` profile (typically `step == 0`).
    pub default_step: i32,

    /// Step where the silicon shows its best J/TH efficiency.
    pub sweet_spot_step: i32,

    /// W7.4 (2026-05-07): Driver-readiness state of this chip family.
    /// `LiveConfirmed` for chips that have been hashed on real hardware
    /// (BM1387/BM1362/BM1366/BM1368/BM1397/BM1398); `RegisterMappedFromRE`
    /// for chips whose register addresses are RE'd but no live unit yet
    /// (BM1360/BM1373); `NamedOnly` for chips known only as a string in
    /// vendor binaries (BM1491). Distinct from the per-row
    /// `Profile.source` provenance label.
    pub live_status: ChipStatus,
}

impl SiliconTable {
    /// Look up a profile by step index. Returns `None` if the step is
    /// outside this silicon's valid range.
    pub fn by_step(&self, step: i32) -> Option<&'static Profile> {
        self.profiles.iter().find(|p| p.step == step)
    }

    /// Look up a profile by its LuxOS-style name (`"default"` for step 0,
    /// `"<freq>MHz"` for everything else).
    ///
    /// Returns `None` if the name doesn't match any row.
    pub fn by_name(&self, name: &str) -> Option<&'static Profile> {
        self.profiles.iter().find(|p| p.profile_name() == name)
    }

    /// The default / nameplate profile.
    pub fn default_profile(&self) -> Option<&'static Profile> {
        self.by_step(self.default_step)
    }

    /// The most efficient profile in this table (lowest J/TH).
    pub fn sweet_spot_profile(&self) -> Option<&'static Profile> {
        self.by_step(self.sweet_spot_step)
    }

    /// Lowest valid step.
    pub fn min_step(&self) -> i32 {
        self.profiles.iter().map(|p| p.step).min().unwrap_or(0)
    }

    /// Highest valid step.
    pub fn max_step(&self) -> i32 {
        self.profiles.iter().map(|p| p.step).max().unwrap_or(0)
    }

    /// Returns the row with the lowest J/TH efficiency (best efficiency).
    /// Computed at call time, not pre-baked, so a table rebuild that adds
    /// new live-confirmed rows updates the answer automatically.
    pub fn computed_sweet_spot(&self) -> Option<&'static Profile> {
        self.profiles
            .iter()
            .filter(|p| p.watts_per_ths().is_some())
            .min_by(|a, b| {
                a.watts_per_ths()
                    .unwrap()
                    .partial_cmp(&b.watts_per_ths().unwrap())
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_profile(step: i32, watts: u32, ths: f32) -> Profile {
        Profile {
            step,
            freq_mhz: 545,
            voltage_v: 13.8,
            wall_watts: Some(watts),
            hashrate_ths: Some(ths),
            source: ProfileSource::LiveConfirmed,
        }
    }

    #[test]
    fn watts_per_ths_returns_none_for_zero_hashrate() {
        let p = sample_profile(0, 1000, 0.0);
        assert!(p.watts_per_ths().is_none());
    }

    #[test]
    fn watts_per_ths_computes_efficiency() {
        let p = sample_profile(0, 3126, 105.8);
        let eff = p.watts_per_ths().unwrap();
        // 3126 / 105.8 = 29.546...
        assert!((eff - 29.55).abs() < 0.01);
    }

    #[test]
    fn profile_name_step_zero_is_default_word() {
        let p = sample_profile(0, 1000, 50.0);
        assert_eq!(p.profile_name(), "default");
    }

    #[test]
    fn profile_name_nonzero_step_uses_frequency() {
        let mut p = sample_profile(-9, 1000, 50.0);
        p.freq_mhz = 320;
        assert_eq!(p.profile_name(), "320MHz");
    }

    #[test]
    fn heat_btu_per_hour_uses_canonical_conversion() {
        let p = sample_profile(0, 1000, 50.0);
        let btu = p.heat_btu_per_hour().expect("watts known");
        // 1000 W * 3.412 = 3412 BTU/h.
        assert!((btu - 3412.0).abs() < 0.01);
    }

    #[test]
    fn heat_btu_per_hour_returns_none_when_watts_unknown() {
        // W7-D round-trip: vendor row with null wall_watts must not
        // synthesize a fake BTU number.
        let p = Profile {
            step: 0,
            freq_mhz: 545,
            voltage_v: 1.34,
            wall_watts: None,
            hashrate_ths: None,
            source: ProfileSource::VendorExtracted,
        };
        assert!(p.heat_btu_per_hour().is_none());
        assert!(p.watts_per_ths().is_none());
        assert_eq!(p.evidence_class(), EvidenceClass::UnknownGap);
    }

    #[test]
    fn wp38_profile_wire_evidence_class_cannot_self_promote() {
        let vendor = sample_profile(-9, 1714, 62.1);
        assert_eq!(vendor.evidence_class(), EvidenceClass::VendorObserved);
        let serialized = serde_json::to_value(vendor).unwrap();
        assert_eq!(serialized["evidence_class"], "vendor_observed");
        assert_eq!(serialized["source"], "live_confirmed");

        let reconstructed = Profile {
            source: ProfileSource::Reconstructed,
            ..vendor
        };
        assert_eq!(
            reconstructed.evidence_class(),
            EvidenceClass::ModeledReconstructed
        );
        assert_eq!(
            serde_json::to_value(reconstructed).unwrap()["evidence_class"],
            "modeled_reconstructed"
        );

        // Legacy vendor JSON without evidence_class still parses, and forged
        // dcentos_measured metadata in imported JSON cannot promote a vendor row.
        let forged = r#"{
            "step": -9,
            "freq_mhz": 320,
            "voltage_v": 12.45,
            "wall_watts": 1714,
            "hashrate_ths": 62.1,
            "source": "live_confirmed",
            "evidence_class": "dcentos_measured",
            "receipt_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }"#;
        let parsed: Profile = serde_json::from_str(forged).unwrap();
        assert_eq!(parsed.evidence_class(), EvidenceClass::VendorObserved);
        assert_eq!(
            serde_json::to_value(parsed).unwrap()["evidence_class"],
            "vendor_observed"
        );
    }
}
