// SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
// SPDX-License-Identifier: GPL-3.0-only

//! 7-MTD Amlogic A113D NAND persistent-install & A/B UBIFS contract (host-testable, no HAL/IO).
//!
//! # Physical NAND Architecture & Brick-Prevention Invariants
//!
//! Amlogic A113D (256 MiB NAND, 128 KiB eraseblock `0x20000`, 2 KiB page, 6 MiB hole
//! `0x200000..0x800000`) ships in two mutually exclusive Linux `/proc/mtd` layouts:
//!
//! - **6-MTD (Braiins / `a lab unit` S19k / S21):** `mtd0` bootloader, `mtd1` tpl, `mtd2` stock_system
//!   (`0x3200000`), `mtd3` stock_config (`0x500000`), `mtd4` overlay (`0x2000000`), `mtd5` system
//!   (`0x9900000` at `0x6700000`, rootfs window at `+0x05100000`, flag at `+0x04D00000`).
//! - **7-MTD (Stock / VNish A113D — `am3-s19jpro-aml`, `am3-s19jproa`, `am3-s19jproplus`,
//!   `am3-s19kpro` NoPic):** `mtd0` bootloader (`0x200000`), `mtd1` tpl (`0x800000`), `mtd2` misc
//!   (`0x200000`), `mtd3` recovery (`0x1000000`), `mtd4` boot (`0x2000000`), **`mtd5` config
//!   (`0x500000` = 5 MiB factory config)**, **`mtd6` nvdata (`0xB900000` = 185 MiB, existing
//!   `UBI0` volume `ubi0:nvdada_log`, LEB `126976`, min_io `2048`)**.
//!
//! Writing the 6-MTD `mtd5+0x05100000` rootfs window onto a 7-MTD board targets a 5 MiB factory
//! `config` partition and bricks/fails NAND. Therefore:
//! 1. **Strict Mutual Exclusion:** 7-MTD code MUST refuse 6-MTD `/proc/mtd`, and 6-MTD code MUST
//!    refuse 7-MTD `/proc/mtd`.
//! 2. **Zero Raw Writes to `mtd0..mtd5`:** On 7-MTD units, `mtd0..mtd5` are read-only backup
//!    sources; payloads are staged strictly as ordinary files into A/B UBIFS slots
//!    (`/mnt/dcentos-nvdata/dcentos/native-boot/slot-{a,b}/`) on existing `mtd6` `ubi0:nvdada_log`
//!    without reformatting vendor data.
//! 3. **16 MiB Vendor Reserve:** Every UBIFS staging operation enforces at least 16 MiB of free
//!    space remaining on `ubi0:nvdada_log` after payload + conservative metadata allocation.
//! 4. **Rollback-Safe `/dev/nand_env`:** Stock `bootcmd` is backed up verbatim into
//!    `dcent_stock_bootcmd` (never clobbered once saved). Booting a newly staged slot sets
//!    `dcent_boot_pending=1`; U-Boot atomically flips `1 -> 2` + `env save` before running the
//!    UBIFS boot script. If power is lost or health checks fail before `S99upgrade` commits
//!    `dcent_boot_pending=0`, the next boot automatically rolls back to `dcent_prev_slot` (on A/B
//!    upgrade) or directly to `run dcent_stock_bootcmd` (on first install or fallback).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Canonical Toolbox install_mode identifier for 7-MTD Amlogic UBIFS staging.
pub const AML_7MTD_INSTALL_MODE: &str = "host_driven_7mtd_nvdata_ubifs";

/// Schema identifier for A/B UBIFS slot manifests.
pub const AML_7MTD_SLOT_MANIFEST_SCHEMA: &str = "dcentos.aml-7mtd-slot/v1";

/// Physical NAND eraseblock size (128 KiB) shared across A113D 6-MTD and 7-MTD units.
pub const AML_7MTD_ERASESIZE_BYTES: u32 = 0x0002_0000;

/// Physical NAND minimum I/O write size (2 KiB page).
pub const AML_7MTD_WRITESIZE_BYTES: u32 = 2_048;

/// Existing `UBI0` logical eraseblock size on `mtd6` (`nvdata`).
pub const AML_7MTD_UBI_LEB_SIZE_BYTES: u32 = 126_976;

/// Expected UBI device index and backing MTD index on 7-MTD units.
pub const AML_7MTD_UBI_DEVICE_NUM: u8 = 0;
pub const AML_7MTD_UBI_MTD_NUM: u8 = 6;

/// Existing vendor UBI volume name on `mtd6` (note the authentic vendor spelling `nvdada_log`).
pub const AML_7MTD_UBI_VOLUME_NAME: &str = "nvdada_log";
pub const AML_7MTD_UBI_MOUNT_SOURCE: &str = "ubi0:nvdada_log";

/// Mounted UBIFS paths for A/B native-boot slots.
pub const AML_7MTD_NVDATA_MOUNTPOINT: &str = "/mnt/dcentos-nvdata";
pub const AML_7MTD_NATIVE_BOOT_ROOT: &str = "/mnt/dcentos-nvdata/dcentos/native-boot";
pub const AML_7MTD_UBIFS_BOOT_PREFIX: &str = "/dcentos/native-boot";
/// Slot-agnostic UBIFS `copy_directory` resolved dynamically by U-Boot Hush (`slot-${dcent_slot}`).
pub const AML_7MTD_SLOT_AGNOSTIC_COPY_DIR: &str = "/dcentos/native-boot/slot-${dcent_slot}";

/// Minimum free space that MUST remain on `ubi0:nvdada_log` after staging a slot (16 MiB).
pub const AML_7MTD_VENDOR_RESERVE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum total size of a single staged native-boot slot bundle (64 MiB).
pub const AML_7MTD_MAX_BUNDLE_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum filesystem block size admitted by the headroom calculator (1 MiB).
pub const AML_7MTD_MAX_FS_BLOCK_BYTES: u64 = 1024 * 1024;

/// Amlogic U-Boot environment character device and exact 64 KiB size.
pub const AML_7MTD_NAND_ENV_DEV: &str = "/dev/nand_env";
pub const AML_7MTD_NAND_ENV_LEN: usize = 65_536;

/// Bounded U-Boot RAM load address and maximum size for `boot-ubifs.scr`.
pub const AML_7MTD_BOOT_SCRIPT_ADDR: u32 = 0x07C0_0000;
pub const AML_7MTD_BOOT_SCRIPT_MAX_BYTES: u32 = 0x0001_0000;

/// Bounded U-Boot RAM entry address for the returning pure-RAM SHA-256 boot guard.
pub const AML_7MTD_GUARD_ADDR: u32 = 0x0780_0000;

/// Physical hole between `mtd0` end (`0x200000`) and `mtd1` start (`0x800000`).
pub const AML_NAND_HOLE_MTD0_TO_MTD1: u64 = 0x0060_0000;

/// Raw MTD partitions (`mtd0..=mtd5`) that 7-MTD installers MUST NEVER erase or write.
pub const AML_7MTD_PROTECTED_RAW_MTDS: [u8; 6] = [0, 1, 2, 3, 4, 5];

/// `/dev/nand_env` variable names owned by the 7-MTD A/B rollback boot selector.
pub const AML_7MTD_ENV_BOOTCMD: &str = "bootcmd";
pub const AML_7MTD_ENV_STOCK_BOOTCMD: &str = "dcent_stock_bootcmd";
pub const AML_7MTD_ENV_SLOT: &str = "dcent_slot";
pub const AML_7MTD_ENV_PREV_SLOT: &str = "dcent_prev_slot";
pub const AML_7MTD_ENV_BOOT_PENDING: &str = "dcent_boot_pending";
pub const AML_7MTD_ENV_BOOT_SLOT_CMD: &str = "dcent_boot_slot";

/// Required regular files inside each staged UBIFS slot directory.
pub const AML_7MTD_REQUIRED_SLOT_FILES: [&str; 7] = [
    "Image",
    "ramdisk.uimage",
    "final.dtb",
    "boot-guard.bin",
    "boot-ubifs.scr",
    "NATIVE_BOOT.json",
    "NATIVE_BOOT.sig",
];

/// Optional companion files permitted alongside the required slot roster.
pub const AML_7MTD_OPTIONAL_SLOT_FILES: [&str; 2] = ["boot-sd.scr", "PUBLISHED.json"];

/// Single partition geometry row pinned to `/proc/mtd` and A113D NAND physical layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MtdPartitionSpec {
    pub index: u8,
    pub name: &'static str,
    pub offset: u64,
    pub size: u64,
    pub erasesize: u32,
}

/// Exact 6-MTD Braiins / `a lab unit` S19k / S21 partition table (for mutual-exclusion classification).
pub const SIX_MTD_PARTITIONS: [MtdPartitionSpec; 6] = [
    MtdPartitionSpec {
        index: 0,
        name: "bootloader",
        offset: 0x0000_0000,
        size: 0x0020_0000,
        erasesize: AML_7MTD_ERASESIZE_BYTES,
    },
    MtdPartitionSpec {
        index: 1,
        name: "tpl",
        offset: 0x0080_0000,
        size: 0x0080_0000,
        erasesize: AML_7MTD_ERASESIZE_BYTES,
    },
    MtdPartitionSpec {
        index: 2,
        name: "stock_system",
        offset: 0x0100_0000,
        size: 0x0320_0000,
        erasesize: AML_7MTD_ERASESIZE_BYTES,
    },
    MtdPartitionSpec {
        index: 3,
        name: "stock_config",
        offset: 0x0420_0000,
        size: 0x0050_0000,
        erasesize: AML_7MTD_ERASESIZE_BYTES,
    },
    MtdPartitionSpec {
        index: 4,
        name: "overlay",
        offset: 0x0470_0000,
        size: 0x0200_0000,
        erasesize: AML_7MTD_ERASESIZE_BYTES,
    },
    MtdPartitionSpec {
        index: 5,
        name: "system",
        offset: 0x0670_0000,
        size: 0x0990_0000,
        erasesize: AML_7MTD_ERASESIZE_BYTES,
    },
];

/// Exact 7-MTD Stock / VNish A113D partition table (`mtd5` = 5 MiB `config`, `mtd6` = 185 MiB `nvdata`).
pub const SEVEN_MTD_PARTITIONS: [MtdPartitionSpec; 7] = [
    MtdPartitionSpec {
        index: 0,
        name: "bootloader",
        offset: 0x0000_0000,
        size: 0x0020_0000,
        erasesize: AML_7MTD_ERASESIZE_BYTES,
    },
    MtdPartitionSpec {
        index: 1,
        name: "tpl",
        offset: 0x0080_0000,
        size: 0x0080_0000,
        erasesize: AML_7MTD_ERASESIZE_BYTES,
    },
    MtdPartitionSpec {
        index: 2,
        name: "misc",
        offset: 0x0100_0000,
        size: 0x0020_0000,
        erasesize: AML_7MTD_ERASESIZE_BYTES,
    },
    MtdPartitionSpec {
        index: 3,
        name: "recovery",
        offset: 0x0120_0000,
        size: 0x0100_0000,
        erasesize: AML_7MTD_ERASESIZE_BYTES,
    },
    MtdPartitionSpec {
        index: 4,
        name: "boot",
        offset: 0x0220_0000,
        size: 0x0200_0000,
        erasesize: AML_7MTD_ERASESIZE_BYTES,
    },
    MtdPartitionSpec {
        index: 5,
        name: "config",
        offset: 0x0420_0000,
        size: 0x0050_0000,
        erasesize: AML_7MTD_ERASESIZE_BYTES,
    },
    MtdPartitionSpec {
        index: 6,
        name: "nvdata",
        offset: 0x0470_0000,
        size: 0x0B90_0000,
        erasesize: AML_7MTD_ERASESIZE_BYTES,
    },
];

/// Qualified 7-MTD Amlogic board identity and GPIO437 SafeOff polarity profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Aml7MtdTargetProfile {
    pub board_target: &'static str,
    pub platform: &'static str,
    pub gpio437_on_value: u8,
    pub gpio437_off_value: u8,
}

/// All 4 primary 7-MTD Amlogic targets (all verified `0=ON, 1=OFF` in `amlogic-gpio437.json`).
pub const AML_7MTD_ADMITTED_TARGETS: [Aml7MtdTargetProfile; 4] = [
    Aml7MtdTargetProfile {
        board_target: "am3-s19jpro-aml",
        platform: "am3-aml-s19jpro",
        gpio437_on_value: 0,
        gpio437_off_value: 1,
    },
    Aml7MtdTargetProfile {
        board_target: "am3-s19jproa",
        platform: "am3-aml-s19jproa",
        gpio437_on_value: 0,
        gpio437_off_value: 1,
    },
    Aml7MtdTargetProfile {
        board_target: "am3-s19jproplus",
        platform: "am3-aml-s19jproplus",
        gpio437_on_value: 0,
        gpio437_off_value: 1,
    },
    Aml7MtdTargetProfile {
        board_target: "am3-s19kpro",
        platform: "am3-aml-s19kpro",
        gpio437_on_value: 0,
        gpio437_off_value: 1,
    },
];

/// Classified live `/proc/mtd` layout for Amlogic A113D NAND.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmlMtdLayout {
    /// 6-MTD Braiins / `a lab unit` S19k / S21 (`mtd5` = 153 MiB `system`).
    SixMtdBraiins,
    /// 7-MTD Stock / VNish (`mtd5` = 5 MiB `config`, `mtd6` = 185 MiB `nvdata`).
    SevenMtdStockNvdata,
}

/// Parsed single row from Linux `/proc/mtd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMtdRow {
    pub index: u8,
    pub size: u64,
    pub erasesize: u32,
    pub name: String,
}

/// A/B UBIFS native-boot slot under `/mnt/dcentos-nvdata/dcentos/native-boot/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Aml7MtdSlot {
    SlotA,
    SlotB,
}

impl Aml7MtdSlot {
    /// Canonical directory basename (`slot-a` or `slot-b`).
    pub const fn dir_name(self) -> &'static str {
        match self {
            Self::SlotA => "slot-a",
            Self::SlotB => "slot-b",
        }
    }

    /// Canonical `/dev/nand_env` `dcent_slot` value (`a` or `b`).
    pub const fn env_value(self) -> &'static str {
        match self {
            Self::SlotA => "a",
            Self::SlotB => "b",
        }
    }

    /// Opposite slot for inactive A/B staging.
    pub const fn other(self) -> Self {
        match self {
            Self::SlotA => Self::SlotB,
            Self::SlotB => Self::SlotA,
        }
    }

    /// Mounted Linux path on the target (`/mnt/dcentos-nvdata/dcentos/native-boot/slot-{a,b}`).
    pub const fn target_mount_dir(self) -> &'static str {
        match self {
            Self::SlotA => "/mnt/dcentos-nvdata/dcentos/native-boot/slot-a",
            Self::SlotB => "/mnt/dcentos-nvdata/dcentos/native-boot/slot-b",
        }
    }

    /// UBIFS path passed to U-Boot `ubifsload` (`/dcentos/native-boot/slot-{a,b}`).
    pub const fn ubifs_dir(self) -> &'static str {
        match self {
            Self::SlotA => "/dcentos/native-boot/slot-a",
            Self::SlotB => "/dcentos/native-boot/slot-b",
        }
    }

    /// Parse `dcent_slot` value from `/dev/nand_env` (`"a"`/`"b"` or `"slot-a"`/`"slot-b"`).
    pub fn from_env_value(raw: &str) -> Result<Self, Aml7MtdError> {
        match raw.trim() {
            "a" | "slot-a" => Ok(Self::SlotA),
            "b" | "slot-b" => Ok(Self::SlotB),
            other => Err(Aml7MtdError::InvalidSlotValue(other.to_string())),
        }
    }
}

/// Lifecycle state stored in `/dev/nand_env` `dcent_boot_pending`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Aml7MtdPendingState {
    /// `"0"` — active slot passed 25s health checks and was committed by `S99upgrade`.
    Committed,
    /// `"1"` — newly staged by installer/`sysupgrade`, awaiting first U-Boot trial.
    Armed,
    /// `"2"` — U-Boot saved `2` before launching the staged slot; rebooting while still `2`
    /// triggers automatic rollback.
    TrialInFlight,
}

impl Aml7MtdPendingState {
    pub const fn as_env_value(self) -> &'static str {
        match self {
            Self::Committed => "0",
            Self::Armed => "1",
            Self::TrialInFlight => "2",
        }
    }

    pub fn from_env_value(raw: &str) -> Result<Self, Aml7MtdError> {
        match raw.trim() {
            "0" => Ok(Self::Committed),
            "1" => Ok(Self::Armed),
            "2" => Ok(Self::TrialInFlight),
            other => Err(Aml7MtdError::InvalidBootPendingValue(other.to_string())),
        }
    }
}

/// Single file entry recorded inside an A/B UBIFS slot manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aml7MtdSlotFileDigest {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

/// Signed/verified A/B UBIFS slot manifest written alongside staged payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aml7MtdSlotManifest {
    pub schema: String,
    pub board_target: String,
    pub slot: Aml7MtdSlot,
    pub version: String,
    pub manifest_sha256: String,
    pub files: Vec<Aml7MtdSlotFileDigest>,
}

/// Parsed 64 KiB `/dev/nand_env` U-Boot environment image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aml7MtdNandEnv {
    pub crc: u32,
    pub crc_ok: bool,
    pub vars: BTreeMap<String, String>,
}

/// Deterministic decision made by the synthesized 7-MTD U-Boot `bootcmd` state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Aml7MtdUbootDecision {
    /// `dcent_boot_pending=0` -> boot committed active slot normally.
    BootCommittedSlot { slot: Aml7MtdSlot },
    /// `dcent_boot_pending=1` -> U-Boot promotes `1 -> 2`, saves env, and boots staged slot.
    ArmTrialAndBoot { slot: Aml7MtdSlot },
    /// `dcent_boot_pending=2` with `dcent_prev_slot` set -> U-Boot auto-rollback to previous slot.
    RollbackToPreviousSlot { from: Aml7MtdSlot, to: Aml7MtdSlot },
    /// `dcent_boot_pending=2` (or invalid/missing slot) with no previous slot -> boot stock!
    FallbackToStock { reason: &'static str },
}

/// Typed fail-closed errors for every 7-MTD contract check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Aml7MtdError {
    MalformedProcMtd(String),
    UnknownMtdLayout(String),
    SixMtdRefusedBySevenMtdWriter,
    SevenMtdRefusedBySixMtdWriter,
    RefusedRawWriteToProtectedMtd(u8),
    RefusedRawWriteToUbifsNvdata,
    UnadmittedTargetIdentity { platform: String, board_target: String },
    InvalidSlotValue(String),
    InvalidBootPendingValue(String),
    InvalidFsBlockSize(u64),
    InsufficientVendorHeadroom {
        avail_bytes: u64,
        required_bytes: u64,
        reserve_bytes: u64,
    },
    BundleExceedsMaximum { total_bytes: u64, max_bytes: u64 },
    InvalidSlotManifest(String),
    InvalidNandEnvLength(usize),
    NandEnvCrcMismatch { stored: u32, computed: u32 },
    NandEnvEmpty,
    NandEnvOverflow { body_bytes: usize, max_bytes: usize },
    NandEnvInvalidEntry(String),
    MissingStockBootcmd,
    RecursiveStockBootcmd,
    EnvMutationNotArmed(String),
}

impl fmt::Display for Aml7MtdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedProcMtd(msg) => write!(f, "malformed /proc/mtd: {msg}"),
            Self::UnknownMtdLayout(msg) => write!(f, "unknown Amlogic /proc/mtd layout: {msg}"),
            Self::SixMtdRefusedBySevenMtdWriter => write!(
                f,
                "6-MTD Braiins/system layout refused by 7-MTD nvdata UBIFS writer (use 6-MTD mtd5 rail)"
            ),
            Self::SevenMtdRefusedBySixMtdWriter => write!(
                f,
                "7-MTD stock/nvdata layout refused by 6-MTD mtd5 writer (mtd5 is 5 MiB factory config!)"
            ),
            Self::RefusedRawWriteToProtectedMtd(idx) => write!(
                f,
                "raw NAND erase/write to protected /dev/mtd{idx} is unconditionally forbidden on 7-MTD boards"
            ),
            Self::RefusedRawWriteToUbifsNvdata => write!(
                f,
                "raw NAND erase/write to /dev/mtd6 (nvdata) is forbidden; stage files via mounted UBIFS ubi0:nvdada_log"
            ),
            Self::UnadmittedTargetIdentity {
                platform,
                board_target,
            } => write!(
                f,
                "unadmitted 7-MTD Amlogic identity '{platform}:{board_target}'"
            ),
            Self::InvalidSlotValue(val) => {
                write!(f, "invalid 7-MTD A/B slot value '{val}' (expected a or b)")
            }
            Self::InvalidBootPendingValue(val) => write!(
                f,
                "invalid dcent_boot_pending value '{val}' (expected 0, 1, or 2)"
            ),
            Self::InvalidFsBlockSize(sz) => {
                write!(f, "invalid UBIFS allocation block size: {sz}")
            }
            Self::InsufficientVendorHeadroom {
                avail_bytes,
                required_bytes,
                reserve_bytes,
            } => write!(
                f,
                "insufficient UBIFS headroom on ubi0:nvdada_log: available={avail_bytes}B < required={required_bytes}B (includes {reserve_bytes}B vendor reserve)"
            ),
            Self::BundleExceedsMaximum {
                total_bytes,
                max_bytes,
            } => write!(
                f,
                "7-MTD slot bundle size {total_bytes}B exceeds maximum {max_bytes}B"
            ),
            Self::InvalidSlotManifest(msg) => write!(f, "invalid 7-MTD slot manifest: {msg}"),
            Self::InvalidNandEnvLength(len) => write!(
                f,
                "/dev/nand_env blob length must be {AML_7MTD_NAND_ENV_LEN} bytes, got {len}"
            ),
            Self::NandEnvCrcMismatch { stored, computed } => write!(
                f,
                "/dev/nand_env CRC32 mismatch: stored=0x{stored:08X} computed=0x{computed:08X}"
            ),
            Self::NandEnvEmpty => write!(f, "/dev/nand_env contains no key=value variables"),
            Self::NandEnvOverflow {
                body_bytes,
                max_bytes,
            } => write!(
                f,
                "/dev/nand_env payload {body_bytes}B exceeds capacity {max_bytes}B"
            ),
            Self::NandEnvInvalidEntry(msg) => write!(f, "invalid /dev/nand_env entry: {msg}"),
            Self::MissingStockBootcmd => {
                write!(f, "cannot synthesize or revert 7-MTD bootcmd without non-empty stock bootcmd")
            }
            Self::RecursiveStockBootcmd => write!(
                f,
                "refusing to record a DCENT-managed bootcmd as dcent_stock_bootcmd (recursion guard)"
            ),
            Self::EnvMutationNotArmed(msg) => {
                write!(f, "7-MTD /dev/nand_env state invalid for commit: {msg}")
            }
        }
    }
}

impl std::error::Error for Aml7MtdError {}

/// Returns `true` iff `board_target` is one of the 4 admitted primary 7-MTD Amlogic targets.
pub fn is_admitted_7mtd_board_target(board_target: &str) -> bool {
    let trimmed = board_target.trim();
    AML_7MTD_ADMITTED_TARGETS
        .iter()
        .any(|p| p.board_target == trimmed)
}

/// Admits an exact `(platform, board_target)` pair for the 7-MTD Amlogic fleet.
pub fn admit_7mtd_target_identity(
    platform: &str,
    board_target: &str,
) -> Result<Aml7MtdTargetProfile, Aml7MtdError> {
    let p_trim = platform.trim();
    let b_trim = board_target.trim();
    for profile in AML_7MTD_ADMITTED_TARGETS {
        if profile.platform == p_trim && profile.board_target == b_trim {
            return Ok(profile);
        }
    }
    Err(Aml7MtdError::UnadmittedTargetIdentity {
        platform: p_trim.to_string(),
        board_target: b_trim.to_string(),
    })
}

/// Strictly parses Linux `/proc/mtd` text into ordered [`ParsedMtdRow`] entries.
pub fn parse_proc_mtd(contents: &str) -> Result<Vec<ParsedMtdRow>, Aml7MtdError> {
    let mut lines = contents
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());

    let Some(header) = lines.next() else {
        return Err(Aml7MtdError::MalformedProcMtd(
            "empty /proc/mtd".to_string(),
        ));
    };
    let header_cols: Vec<&str> = header.split_whitespace().collect();
    if header_cols.as_slice() != ["dev:", "size", "erasesize", "name"] {
        return Err(Aml7MtdError::MalformedProcMtd(format!(
            "unexpected header '{header}'"
        )));
    }

    let mut rows = Vec::new();
    for (expected_idx, line) in lines.enumerate() {
        let mut parts = line.splitn(4, |c: char| c.is_ascii_whitespace());
        let dev_col = parts.next().unwrap_or("");
        let size_col = parts.next().unwrap_or("").trim();
        let erase_col = parts.next().unwrap_or("").trim();
        let name_col = parts.next().unwrap_or("").trim();

        let Some(idx_str) = dev_col
            .strip_prefix("mtd")
            .and_then(|rest| rest.strip_suffix(':'))
        else {
            return Err(Aml7MtdError::MalformedProcMtd(format!(
                "invalid device column '{dev_col}' on row {expected_idx}"
            )));
        };
        let index: u8 = idx_str.parse().map_err(|_| {
            Aml7MtdError::MalformedProcMtd(format!("non-numeric mtd index in '{dev_col}'"))
        })?;
        if usize::from(index) != expected_idx {
            return Err(Aml7MtdError::MalformedProcMtd(format!(
                "out-of-order mtd index {index} (expected {expected_idx})"
            )));
        }

        if size_col.len() != 8 || !size_col.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Aml7MtdError::MalformedProcMtd(format!(
                "size column '{size_col}' is not 8-digit hex"
            )));
        }
        let size = u64::from_str_radix(size_col, 16).map_err(|_| {
            Aml7MtdError::MalformedProcMtd(format!("unparseable size hex '{size_col}'"))
        })?;

        if erase_col.len() != 8 || !erase_col.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Aml7MtdError::MalformedProcMtd(format!(
                "erasesize column '{erase_col}' is not 8-digit hex"
            )));
        }
        let erasesize = u32::from_str_radix(erase_col, 16).map_err(|_| {
            Aml7MtdError::MalformedProcMtd(format!("unparseable erasesize hex '{erase_col}'"))
        })?;

        let Some(inner_name) = name_col
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
        else {
            return Err(Aml7MtdError::MalformedProcMtd(format!(
                "partition name must be double-quoted, got '{name_col}'"
            )));
        };
        if inner_name.is_empty() || inner_name.contains('"') {
            return Err(Aml7MtdError::MalformedProcMtd(format!(
                "invalid partition name '{name_col}'"
            )));
        }

        rows.push(ParsedMtdRow {
            index,
            size,
            erasesize,
            name: inner_name.to_string(),
        });
    }

    if rows.is_empty() {
        return Err(Aml7MtdError::MalformedProcMtd(
            "no mtd partition rows found".to_string(),
        ));
    }

    Ok(rows)
}

fn rows_match_table(rows: &[ParsedMtdRow], expected: &[MtdPartitionSpec]) -> bool {
    if rows.len() != expected.len() {
        return false;
    }
    rows.iter().zip(expected.iter()).all(|(row, spec)| {
        row.index == spec.index
            && row.size == spec.size
            && row.erasesize == spec.erasesize
            && row.name == spec.name
    })
}

/// Classifies a live `/proc/mtd` snapshot strictly as 6-MTD Braiins or 7-MTD Stock/NVData.
/// Any unknown, truncated, reordered, or size-drifted table fails closed.
pub fn classify_amlogic_mtd_layout(contents: &str) -> Result<AmlMtdLayout, Aml7MtdError> {
    let rows = parse_proc_mtd(contents)?;
    if rows_match_table(&rows, &SEVEN_MTD_PARTITIONS) {
        return Ok(AmlMtdLayout::SevenMtdStockNvdata);
    }
    if rows_match_table(&rows, &SIX_MTD_PARTITIONS) {
        return Ok(AmlMtdLayout::SixMtdBraiins);
    }
    Err(Aml7MtdError::UnknownMtdLayout(format!(
        "observed {} partition(s) matching neither 6-MTD Braiins nor 7-MTD stock/nvdata",
        rows.len()
    )))
}

/// Mutual-exclusion guard for 7-MTD writers: admits ONLY exact 7-MTD stock/nvdata layout.
pub fn guard_7mtd_only(contents: &str) -> Result<(), Aml7MtdError> {
    match classify_amlogic_mtd_layout(contents)? {
        AmlMtdLayout::SevenMtdStockNvdata => Ok(()),
        AmlMtdLayout::SixMtdBraiins => Err(Aml7MtdError::SixMtdRefusedBySevenMtdWriter),
    }
}

/// Mutual-exclusion guard for 6-MTD writers: admits ONLY exact 6-MTD Braiins layout.
pub fn guard_6mtd_only(contents: &str) -> Result<(), Aml7MtdError> {
    match classify_amlogic_mtd_layout(contents)? {
        AmlMtdLayout::SixMtdBraiins => Ok(()),
        AmlMtdLayout::SevenMtdStockNvdata => Err(Aml7MtdError::SevenMtdRefusedBySixMtdWriter),
    }
}

/// Hard invariant guard: 7-MTD installers NEVER issue raw erase/write operations to any `/dev/mtdN`.
///
/// Specifically:
/// - `mtd0..=mtd5` (`bootloader`, `tpl`, `misc`, `recovery`, `boot`, `config`) are strictly
///   read-only backup sources. Writing to `mtd5` (5 MiB factory `config`) bricks/corrupts the unit.
/// - `mtd6` (`nvdata`) owns existing `UBI0/ubi0:nvdada_log`; payloads are written as regular files
///   through the mounted UBIFS filesystem, NEVER via raw `flash_erase`/`nandwrite`.
pub fn guard_no_raw_mtd_write(mtd_index: u8) -> Result<(), Aml7MtdError> {
    if AML_7MTD_PROTECTED_RAW_MTDS.contains(&mtd_index) {
        return Err(Aml7MtdError::RefusedRawWriteToProtectedMtd(mtd_index));
    }
    if mtd_index == AML_7MTD_UBI_MTD_NUM {
        return Err(Aml7MtdError::RefusedRawWriteToUbifsNvdata);
    }
    Err(Aml7MtdError::RefusedRawWriteToProtectedMtd(mtd_index))
}

/// Selects the inactive A/B UBIFS slot for staging.
/// On initial install (`active == None`), stages into `SlotA`.
pub const fn select_inactive_slot(active: Option<Aml7MtdSlot>) -> Aml7MtdSlot {
    match active {
        None => Aml7MtdSlot::SlotA,
        Some(slot) => slot.other(),
    }
}

/// Enforces the 16 MiB vendor-data headroom invariant on `ubi0:nvdada_log`.
///
/// Mirrors `classic-native-boot.py`'s conservative allocation accounting:
/// - Each file is rounded up to whole `fs_block_size` units.
/// - Conservative metadata allowance: 3 blocks per file + 2 blocks per newly created directory.
/// - Returns remaining free bytes ABOVE the 16 MiB vendor reserve on success.
pub fn check_nvdata_headroom(
    avail_bytes: u64,
    fs_block_size: u64,
    file_sizes: &[u64],
    new_directories: u64,
) -> Result<u64, Aml7MtdError> {
    if fs_block_size == 0 || fs_block_size > AML_7MTD_MAX_FS_BLOCK_BYTES {
        return Err(Aml7MtdError::InvalidFsBlockSize(fs_block_size));
    }

    let mut total_logical: u64 = 0;
    let mut payload_allocated: u64 = 0;
    for &sz in file_sizes {
        total_logical = total_logical.saturating_add(sz);
        if total_logical > AML_7MTD_MAX_BUNDLE_BYTES {
            return Err(Aml7MtdError::BundleExceedsMaximum {
                total_bytes: total_logical,
                max_bytes: AML_7MTD_MAX_BUNDLE_BYTES,
            });
        }
        let blocks = sz.saturating_add(fs_block_size - 1) / fs_block_size;
        payload_allocated = payload_allocated.saturating_add(blocks.saturating_mul(fs_block_size));
    }

    let file_count = file_sizes.len() as u64;
    let meta_units = file_count
        .saturating_mul(3)
        .saturating_add(new_directories.saturating_mul(2));
    let metadata_allocated = meta_units.saturating_mul(fs_block_size);
    let required = payload_allocated
        .saturating_add(metadata_allocated)
        .saturating_add(AML_7MTD_VENDOR_RESERVE_BYTES);

    if avail_bytes < required {
        return Err(Aml7MtdError::InsufficientVendorHeadroom {
            avail_bytes,
            required_bytes: required,
            reserve_bytes: AML_7MTD_VENDOR_RESERVE_BYTES,
        });
    }
    Ok(avail_bytes - required)
}

fn is_lower_hex_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates that a signed `NATIVE_BOOT.json` `copy_directory` is compatible with
/// staging into `target_slot`: admits ONLY the slot-agnostic dynamic path
/// `/dcentos/native-boot/slot-${dcent_slot}` OR the exact matching slot path
/// `/dcentos/native-boot/slot-{a,b}`. Rejects opposite-slot or hash-addressed bundles.
pub fn validate_copy_directory_for_slot(
    copy_directory: &str,
    target_slot: Aml7MtdSlot,
) -> Result<(), Aml7MtdError> {
    if copy_directory == AML_7MTD_SLOT_AGNOSTIC_COPY_DIR
        || copy_directory == target_slot.ubifs_dir()
    {
        return Ok(());
    }
    Err(Aml7MtdError::InvalidSlotManifest(format!(
        "NATIVE_BOOT.json copy_directory '{copy_directory}' is incompatible with target {} (expected '{}' or '{}')",
        target_slot.dir_name(),
        AML_7MTD_SLOT_AGNOSTIC_COPY_DIR,
        target_slot.ubifs_dir(),
    )))
}

/// Validates an [`Aml7MtdSlotManifest`] for schema, board target, complete required file roster,
/// bounded sizes, and lowercase 64-hex SHA-256 digests. Returns total logical payload bytes.
pub fn validate_slot_manifest(manifest: &Aml7MtdSlotManifest) -> Result<u64, Aml7MtdError> {
    if manifest.schema != AML_7MTD_SLOT_MANIFEST_SCHEMA {
        return Err(Aml7MtdError::InvalidSlotManifest(format!(
            "unexpected schema '{}'",
            manifest.schema
        )));
    }
    if !is_admitted_7mtd_board_target(&manifest.board_target) {
        return Err(Aml7MtdError::InvalidSlotManifest(format!(
            "board_target '{}' is not an admitted 7-MTD target",
            manifest.board_target
        )));
    }
    if manifest.version.trim().is_empty() {
        return Err(Aml7MtdError::InvalidSlotManifest(
            "version must not be empty".to_string(),
        ));
    }
    if !is_lower_hex_sha256(&manifest.manifest_sha256) {
        return Err(Aml7MtdError::InvalidSlotManifest(
            "manifest_sha256 must be 64 lowercase hex characters".to_string(),
        ));
    }

    let mut seen = BTreeSet::new();
    let mut total_bytes: u64 = 0;

    for file in &manifest.files {
        let is_allowed = AML_7MTD_REQUIRED_SLOT_FILES.contains(&file.name.as_str())
            || AML_7MTD_OPTIONAL_SLOT_FILES.contains(&file.name.as_str());
        if !is_allowed {
            return Err(Aml7MtdError::InvalidSlotManifest(format!(
                "unexpected file '{}' in slot roster",
                file.name
            )));
        }
        if !seen.insert(file.name.as_str()) {
            return Err(Aml7MtdError::InvalidSlotManifest(format!(
                "duplicate file '{}' in slot roster",
                file.name
            )));
        }
        if file.bytes == 0 {
            return Err(Aml7MtdError::InvalidSlotManifest(format!(
                "file '{}' must be non-empty",
                file.name
            )));
        }
        if !is_lower_hex_sha256(&file.sha256) {
            return Err(Aml7MtdError::InvalidSlotManifest(format!(
                "file '{}' has malformed sha256",
                file.name
            )));
        }
        total_bytes = total_bytes.saturating_add(file.bytes);
    }

    for req in AML_7MTD_REQUIRED_SLOT_FILES {
        if !seen.contains(req) {
            return Err(Aml7MtdError::InvalidSlotManifest(format!(
                "missing required slot file '{req}'"
            )));
        }
    }

    if total_bytes > AML_7MTD_MAX_BUNDLE_BYTES {
        return Err(Aml7MtdError::BundleExceedsMaximum {
            total_bytes,
            max_bytes: AML_7MTD_MAX_BUNDLE_BYTES,
        });
    }

    Ok(total_bytes)
}

/// ISO-HDLC CRC32 (U-Boot `crc32` polynomial `0xEDB88320`) matching `/dev/nand_env`.
pub fn crc32_iso_hdlc(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Parses a 64 KiB `/dev/nand_env` blob and verifies its ISO-HDLC CRC32 header.
pub fn parse_nand_env_blob(blob: &[u8]) -> Result<Aml7MtdNandEnv, Aml7MtdError> {
    if blob.len() != AML_7MTD_NAND_ENV_LEN {
        return Err(Aml7MtdError::InvalidNandEnvLength(blob.len()));
    }
    let Some(header) = blob.get(0..4) else {
        return Err(Aml7MtdError::InvalidNandEnvLength(blob.len()));
    };
    let Some(body) = blob.get(4..) else {
        return Err(Aml7MtdError::InvalidNandEnvLength(blob.len()));
    };
    let crc = match header {
        [b0, b1, b2, b3] => u32::from_le_bytes([*b0, *b1, *b2, *b3]),
        _ => return Err(Aml7MtdError::InvalidNandEnvLength(blob.len())),
    };
    let computed = crc32_iso_hdlc(body);
    let crc_ok = computed == crc;
    if !crc_ok {
        return Err(Aml7MtdError::NandEnvCrcMismatch {
            stored: crc,
            computed,
        });
    }

    let mut vars = BTreeMap::new();
    for part in body.split(|b| *b == 0) {
        if part.is_empty() {
            break;
        }
        let s = std::str::from_utf8(part)
            .map_err(|_| Aml7MtdError::NandEnvInvalidEntry("non-UTF-8 env entry".to_string()))?;
        let Some((k, v)) = s.split_once('=') else {
            return Err(Aml7MtdError::NandEnvInvalidEntry(format!(
                "missing '=' delimiter in '{s}'"
            )));
        };
        if k.is_empty() {
            return Err(Aml7MtdError::NandEnvInvalidEntry(
                "empty env key".to_string(),
            ));
        }
        vars.insert(k.to_string(), v.to_string());
    }

    if vars.is_empty() {
        return Err(Aml7MtdError::NandEnvEmpty);
    }

    Ok(Aml7MtdNandEnv { crc, crc_ok, vars })
}

/// Encodes a U-Boot environment map into a CRC32-protected 64 KiB `/dev/nand_env` blob.
pub fn encode_nand_env_blob(vars: &BTreeMap<String, String>) -> Result<Vec<u8>, Aml7MtdError> {
    if vars.is_empty() {
        return Err(Aml7MtdError::NandEnvEmpty);
    }
    let max_body = AML_7MTD_NAND_ENV_LEN - 4;
    let mut body = Vec::with_capacity(max_body);
    for (k, v) in vars {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            return Err(Aml7MtdError::NandEnvInvalidEntry(format!(
                "invalid key/value for key '{k}'"
            )));
        }
        body.extend_from_slice(k.as_bytes());
        body.push(b'=');
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    if body.len() > max_body {
        return Err(Aml7MtdError::NandEnvOverflow {
            body_bytes: body.len(),
            max_bytes: max_body,
        });
    }
    body.resize(max_body, 0);
    let crc = crc32_iso_hdlc(&body);
    let mut out = Vec::with_capacity(AML_7MTD_NAND_ENV_LEN);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Synthesizes the U-Boot `dcent_boot_slot` command that mounts `ubi0:nvdada_log` on `nvdata`
/// and runs the active slot's CRC-checked `boot-ubifs.scr` via `autoscr`.
///
/// Zero raw NAND erases/writes; if `ubi`, `ubifsmount`, `ubifsload`, or `autoscr` fails, control
/// returns to `bootcmd`, which immediately falls through to `run dcent_stock_bootcmd`.
pub const fn synthesize_boot_slot_cmd() -> &'static str {
    "ubifsumount; setenv verify yes && ubi part nvdata && ubifsmount ubi0:nvdada_log && ubifsload 0x07c00000 /dcentos/native-boot/slot-${dcent_slot}/boot-ubifs.scr 0x10000 && autoscr 0x07c00000"
}

/// Synthesizes the rollback-safe 7-MTD U-Boot `bootcmd`.
///
/// State transitions:
/// - `dcent_boot_pending=0`: normal committed boot -> `run dcent_boot_slot`; on failure falls
///   through to `run dcent_stock_bootcmd`.
/// - `dcent_boot_pending=1`: newly staged trial -> sets `dcent_boot_pending=2`, runs `env save`,
///   then `run dcent_boot_slot`; on failure falls through to `run dcent_stock_bootcmd`.
/// - `dcent_boot_pending=2` (or unexpected): previous trial died/lost power before `S99upgrade`
///   committed `0`. If `dcent_prev_slot` is non-empty, restores `dcent_slot=${dcent_prev_slot}`,
///   clears `dcent_prev_slot`, sets `dcent_boot_pending=0`, runs `env save`, and boots the
///   previous slot. Otherwise (or if previous slot fails), runs `dcent_stock_bootcmd`.
pub const fn synthesize_rollback_bootcmd() -> &'static str {
    "if test \"${dcent_boot_pending}\" = \"0\"; then run dcent_boot_slot; elif test \"${dcent_boot_pending}\" = \"1\"; then setenv dcent_boot_pending 2; env save; run dcent_boot_slot; else echo DCENT_OS 7-MTD rollback triggered; if test -n \"${dcent_prev_slot}\"; then setenv dcent_slot ${dcent_prev_slot}; setenv dcent_prev_slot; setenv dcent_boot_pending 0; env save; run dcent_boot_slot; fi; fi; echo DCENT_OS 7-MTD fallback to stock; run dcent_stock_bootcmd"
}

fn looks_like_dcent_managed_bootcmd(cmd: &str) -> bool {
    cmd.contains(AML_7MTD_ENV_STOCK_BOOTCMD)
        || cmd.contains(AML_7MTD_ENV_BOOT_SLOT_CMD)
        || cmd.contains(AML_7MTD_ENV_BOOT_PENDING)
}

/// Synthesizes the updated `/dev/nand_env` variable map for staging `target_slot`.
///
/// Invariants enforced:
/// - `current` MUST have a valid CRC32.
/// - `dcent_stock_bootcmd` is preserved verbatim if already present; on first install it is
///   captured from `current.vars["bootcmd"]`, which MUST be non-empty and MUST NOT already be a
///   DCENT-managed bootcmd (recursion guard).
/// - On A/B upgrade from a committed slot (`dcent_boot_pending == "0"` and current slot differs
///   from `target_slot`), `dcent_prev_slot` is set to the current committed slot for automatic
///   rollback. On first install from stock, `dcent_prev_slot` is cleared so rollback returns to
///   stock.
/// - `dcent_slot` is set to `target_slot`, `dcent_boot_pending` is armed to `"1"`.
pub fn stage_7mtd_nand_env(
    current: &Aml7MtdNandEnv,
    target_slot: Aml7MtdSlot,
) -> Result<BTreeMap<String, String>, Aml7MtdError> {
    if !current.crc_ok {
        return Err(Aml7MtdError::NandEnvCrcMismatch {
            stored: current.crc,
            computed: 0,
        });
    }

    let mut next = current.vars.clone();

    let stock_bootcmd = match current.vars.get(AML_7MTD_ENV_STOCK_BOOTCMD) {
        Some(existing) => {
            let trimmed = existing.trim();
            if trimmed.is_empty() {
                return Err(Aml7MtdError::MissingStockBootcmd);
            }
            if looks_like_dcent_managed_bootcmd(trimmed) {
                return Err(Aml7MtdError::RecursiveStockBootcmd);
            }
            trimmed.to_string()
        }
        None => {
            let orig = current
                .vars
                .get(AML_7MTD_ENV_BOOTCMD)
                .map(String::as_str)
                .unwrap_or("")
                .trim();
            if orig.is_empty() {
                return Err(Aml7MtdError::MissingStockBootcmd);
            }
            if looks_like_dcent_managed_bootcmd(orig) {
                return Err(Aml7MtdError::RecursiveStockBootcmd);
            }
            orig.to_string()
        }
    };

    // Determine whether we are upgrading from an already-committed DCENT slot.
    let current_pending = current
        .vars
        .get(AML_7MTD_ENV_BOOT_PENDING)
        .map(String::as_str);
    let current_slot = current
        .vars
        .get(AML_7MTD_ENV_SLOT)
        .and_then(|s| Aml7MtdSlot::from_env_value(s).ok());

    match (current_pending, current_slot) {
        (Some("0"), Some(prev)) if prev != target_slot => {
            next.insert(
                AML_7MTD_ENV_PREV_SLOT.to_string(),
                prev.env_value().to_string(),
            );
        }
        (Some("0"), Some(_)) => {
            // Re-staging into same slot preserves any valid fallback to stock (no self-prev).
            next.remove(AML_7MTD_ENV_PREV_SLOT);
        }
        _ => {
            // First install from stock or re-staging over uncommitted trial: rollback goes to stock.
            next.remove(AML_7MTD_ENV_PREV_SLOT);
        }
    }

    next.insert(AML_7MTD_ENV_STOCK_BOOTCMD.to_string(), stock_bootcmd);
    next.insert(
        AML_7MTD_ENV_SLOT.to_string(),
        target_slot.env_value().to_string(),
    );
    next.insert(
        AML_7MTD_ENV_BOOT_PENDING.to_string(),
        Aml7MtdPendingState::Armed.as_env_value().to_string(),
    );
    next.insert(
        AML_7MTD_ENV_BOOT_SLOT_CMD.to_string(),
        synthesize_boot_slot_cmd().to_string(),
    );
    next.insert(
        AML_7MTD_ENV_BOOTCMD.to_string(),
        synthesize_rollback_bootcmd().to_string(),
    );

    // Ensure the resulting environment fits within 64 KiB before admitting it.
    let _ = encode_nand_env_blob(&next)?;
    Ok(next)
}

/// Commits a healthy 7-MTD boot (`S99upgrade` after 25s same-PID health check) by setting
/// `dcent_boot_pending=0` while preserving `dcent_stock_bootcmd` and active `dcent_slot`.
pub fn commit_7mtd_nand_env(
    current: &Aml7MtdNandEnv,
) -> Result<BTreeMap<String, String>, Aml7MtdError> {
    if !current.crc_ok {
        return Err(Aml7MtdError::NandEnvCrcMismatch {
            stored: current.crc,
            computed: 0,
        });
    }
    let stock = current
        .vars
        .get(AML_7MTD_ENV_STOCK_BOOTCMD)
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    if stock.is_empty() {
        return Err(Aml7MtdError::MissingStockBootcmd);
    }
    if looks_like_dcent_managed_bootcmd(stock) {
        return Err(Aml7MtdError::RecursiveStockBootcmd);
    }
    let slot_raw = current
        .vars
        .get(AML_7MTD_ENV_SLOT)
        .map(String::as_str)
        .ok_or_else(|| Aml7MtdError::EnvMutationNotArmed("dcent_slot missing".to_string()))?;
    let _ = Aml7MtdSlot::from_env_value(slot_raw)?;

    let pending_raw = current
        .vars
        .get(AML_7MTD_ENV_BOOT_PENDING)
        .map(String::as_str)
        .ok_or_else(|| {
            Aml7MtdError::EnvMutationNotArmed("dcent_boot_pending missing".to_string())
        })?;
    let _state = Aml7MtdPendingState::from_env_value(pending_raw)?;

    let mut next = current.vars.clone();
    next.insert(
        AML_7MTD_ENV_BOOT_PENDING.to_string(),
        Aml7MtdPendingState::Committed.as_env_value().to_string(),
    );
    let _ = encode_nand_env_blob(&next)?;
    Ok(next)
}

/// Deterministically reverts `/dev/nand_env` to stock (`bootcmd = dcent_stock_bootcmd`) and removes
/// all DCENT 7-MTD selector variables.
pub fn revert_7mtd_nand_env_to_stock(
    current: &Aml7MtdNandEnv,
) -> Result<BTreeMap<String, String>, Aml7MtdError> {
    if !current.crc_ok {
        return Err(Aml7MtdError::NandEnvCrcMismatch {
            stored: current.crc,
            computed: 0,
        });
    }
    let stock = current
        .vars
        .get(AML_7MTD_ENV_STOCK_BOOTCMD)
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    if stock.is_empty() {
        return Err(Aml7MtdError::MissingStockBootcmd);
    }
    if looks_like_dcent_managed_bootcmd(stock) {
        return Err(Aml7MtdError::RecursiveStockBootcmd);
    }

    let mut next = current.vars.clone();
    next.insert(AML_7MTD_ENV_BOOTCMD.to_string(), stock.to_string());
    next.remove(AML_7MTD_ENV_STOCK_BOOTCMD);
    next.remove(AML_7MTD_ENV_SLOT);
    next.remove(AML_7MTD_ENV_PREV_SLOT);
    next.remove(AML_7MTD_ENV_BOOT_PENDING);
    next.remove(AML_7MTD_ENV_BOOT_SLOT_CMD);

    let _ = encode_nand_env_blob(&next)?;
    Ok(next)
}

/// Evaluates one cold/warm U-Boot boot cycle against `env`, applying the exact state transitions
/// encoded by [`synthesize_rollback_bootcmd`].
pub fn simulate_uboot_boot_step(
    env: &mut BTreeMap<String, String>,
) -> Result<Aml7MtdUbootDecision, Aml7MtdError> {
    let stock_present = env
        .get(AML_7MTD_ENV_STOCK_BOOTCMD)
        .map(|s| !s.trim().is_empty() && !looks_like_dcent_managed_bootcmd(s))
        .unwrap_or(false);
    if !stock_present {
        return Err(Aml7MtdError::MissingStockBootcmd);
    }

    let pending_raw = env
        .get(AML_7MTD_ENV_BOOT_PENDING)
        .map(String::as_str)
        .unwrap_or("");
    let slot = env
        .get(AML_7MTD_ENV_SLOT)
        .and_then(|s| Aml7MtdSlot::from_env_value(s).ok());
    let prev_slot = env
        .get(AML_7MTD_ENV_PREV_SLOT)
        .and_then(|s| Aml7MtdSlot::from_env_value(s).ok());

    match (pending_raw, slot) {
        ("0", Some(active)) => Ok(Aml7MtdUbootDecision::BootCommittedSlot { slot: active }),
        ("1", Some(staged)) => {
            env.insert(
                AML_7MTD_ENV_BOOT_PENDING.to_string(),
                Aml7MtdPendingState::TrialInFlight
                    .as_env_value()
                    .to_string(),
            );
            Ok(Aml7MtdUbootDecision::ArmTrialAndBoot { slot: staged })
        }
        ("2", Some(failed)) => {
            if let Some(prev) = prev_slot {
                if prev != failed {
                    env.insert(
                        AML_7MTD_ENV_SLOT.to_string(),
                        prev.env_value().to_string(),
                    );
                    env.remove(AML_7MTD_ENV_PREV_SLOT);
                    env.insert(
                        AML_7MTD_ENV_BOOT_PENDING.to_string(),
                        Aml7MtdPendingState::Committed.as_env_value().to_string(),
                    );
                    return Ok(Aml7MtdUbootDecision::RollbackToPreviousSlot {
                        from: failed,
                        to: prev,
                    });
                }
            }
            Ok(Aml7MtdUbootDecision::FallbackToStock {
                reason: "trial_boot_uncommitted_no_prev_slot",
            })
        }
        _ => Ok(Aml7MtdUbootDecision::FallbackToStock {
            reason: "unrecognized_pending_or_slot_state",
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROC_MTD_7MTD: &str = "\
dev:    size   erasesize  name
mtd0: 00200000 00020000 \"bootloader\"
mtd1: 00800000 00020000 \"tpl\"
mtd2: 00200000 00020000 \"misc\"
mtd3: 01000000 00020000 \"recovery\"
mtd4: 02000000 00020000 \"boot\"
mtd5: 00500000 00020000 \"config\"
mtd6: 0b900000 00020000 \"nvdata\"
";

    const PROC_MTD_6MTD: &str = "\
dev:    size   erasesize  name
mtd0: 00200000 00020000 \"bootloader\"
mtd1: 00800000 00020000 \"tpl\"
mtd2: 03200000 00020000 \"stock_system\"
mtd3: 00500000 00020000 \"stock_config\"
mtd4: 02000000 00020000 \"overlay\"
mtd5: 09900000 00020000 \"system\"
";

    fn sample_stock_env() -> Aml7MtdNandEnv {
        let mut vars = BTreeMap::new();
        vars.insert("bootdelay".to_string(), "1".to_string());
        vars.insert("baudrate".to_string(), "115200".to_string());
        vars.insert(
            "bootcmd".to_string(),
            "run storeboot".to_string(),
        );
        let blob = encode_nand_env_blob(&vars).expect("encode stock env");
        parse_nand_env_blob(&blob).expect("parse stock env")
    }

    fn sample_slot_manifest(board: &str, slot: Aml7MtdSlot) -> Aml7MtdSlotManifest {
        let sha = "a".repeat(64);
        let files = AML_7MTD_REQUIRED_SLOT_FILES
            .iter()
            .map(|name| Aml7MtdSlotFileDigest {
                name: (*name).to_string(),
                bytes: 1_048_576,
                sha256: sha.clone(),
            })
            .collect();
        Aml7MtdSlotManifest {
            schema: AML_7MTD_SLOT_MANIFEST_SCHEMA.to_string(),
            board_target: board.to_string(),
            slot,
            version: "0.11.0".to_string(),
            manifest_sha256: "b".repeat(64),
            files,
        }
    }

    #[test]
    fn physical_nand_equivalence_matches_held_256mib_geometry() {
        // 7-MTD mtd2+mtd3+mtd4 == 6-MTD mtd2 (stock_system)
        let seven_sys = SEVEN_MTD_PARTITIONS[2].size
            + SEVEN_MTD_PARTITIONS[3].size
            + SEVEN_MTD_PARTITIONS[4].size;
        assert_eq!(seven_sys, SIX_MTD_PARTITIONS[2].size);
        assert_eq!(SEVEN_MTD_PARTITIONS[2].offset, SIX_MTD_PARTITIONS[2].offset);

        // 7-MTD mtd5 (config, 5 MiB) == 6-MTD mtd3 (stock_config, 5 MiB)
        assert_eq!(SEVEN_MTD_PARTITIONS[5].size, 0x0050_0000);
        assert_eq!(SEVEN_MTD_PARTITIONS[5].size, SIX_MTD_PARTITIONS[3].size);
        assert_eq!(SEVEN_MTD_PARTITIONS[5].offset, SIX_MTD_PARTITIONS[3].offset);

        // 7-MTD mtd6 (nvdata, 185 MiB) == 6-MTD mtd4 (overlay) + mtd5 (system)
        assert_eq!(
            SEVEN_MTD_PARTITIONS[6].size,
            SIX_MTD_PARTITIONS[4].size + SIX_MTD_PARTITIONS[5].size
        );
        assert_eq!(SEVEN_MTD_PARTITIONS[6].offset, SIX_MTD_PARTITIONS[4].offset);

        // Total physical NAND span = 256 MiB (including 6 MiB mtd0->mtd1 hole)
        assert_eq!(
            SEVEN_MTD_PARTITIONS[6].offset + SEVEN_MTD_PARTITIONS[6].size,
            0x1000_0000
        );
        assert_eq!(
            SEVEN_MTD_PARTITIONS[1].offset - SEVEN_MTD_PARTITIONS[0].size,
            AML_NAND_HOLE_MTD0_TO_MTD1
        );
    }

    #[test]
    fn proc_mtd_mutual_exclusion_guards_6mtd_vs_7mtd() {
        assert_eq!(
            classify_amlogic_mtd_layout(PROC_MTD_7MTD),
            Ok(AmlMtdLayout::SevenMtdStockNvdata)
        );
        assert_eq!(
            classify_amlogic_mtd_layout(PROC_MTD_6MTD),
            Ok(AmlMtdLayout::SixMtdBraiins)
        );

        assert_eq!(guard_7mtd_only(PROC_MTD_7MTD), Ok(()));
        assert_eq!(
            guard_7mtd_only(PROC_MTD_6MTD),
            Err(Aml7MtdError::SixMtdRefusedBySevenMtdWriter)
        );

        assert_eq!(guard_6mtd_only(PROC_MTD_6MTD), Ok(()));
        assert_eq!(
            guard_6mtd_only(PROC_MTD_7MTD),
            Err(Aml7MtdError::SevenMtdRefusedBySixMtdWriter)
        );
    }

    #[test]
    fn proc_mtd_parser_rejects_drifted_reordered_or_malformed_tables() {
        let wrong_mtd5 = PROC_MTD_7MTD.replace("\"config\"", "\"system\"");
        assert!(matches!(
            classify_amlogic_mtd_layout(&wrong_mtd5),
            Err(Aml7MtdError::UnknownMtdLayout(_))
        ));

        let wrong_size = PROC_MTD_7MTD.replace("0b900000", "0b800000");
        assert!(matches!(
            classify_amlogic_mtd_layout(&wrong_size),
            Err(Aml7MtdError::UnknownMtdLayout(_))
        ));

        let truncated = PROC_MTD_7MTD
            .lines()
            .take(6)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(matches!(
            classify_amlogic_mtd_layout(&truncated),
            Err(Aml7MtdError::UnknownMtdLayout(_))
        ));

        assert!(matches!(
            parse_proc_mtd(""),
            Err(Aml7MtdError::MalformedProcMtd(_))
        ));
        assert!(matches!(
            parse_proc_mtd("wrong header\nmtd0: 00200000 00020000 \"bootloader\"\n"),
            Err(Aml7MtdError::MalformedProcMtd(_))
        ));
    }

    #[test]
    fn raw_mtd_writes_are_unconditionally_refused_on_7mtd() {
        for idx in 0..=5 {
            assert_eq!(
                guard_no_raw_mtd_write(idx),
                Err(Aml7MtdError::RefusedRawWriteToProtectedMtd(idx))
            );
        }
        assert_eq!(
            guard_no_raw_mtd_write(6),
            Err(Aml7MtdError::RefusedRawWriteToUbifsNvdata)
        );
    }

    #[test]
    fn admitted_7mtd_target_identities_and_cross_target_refusal() {
        for (platform, target) in [
            ("am3-aml-s19jpro", "am3-s19jpro-aml"),
            ("am3-aml-s19jproa", "am3-s19jproa"),
            ("am3-aml-s19jproplus", "am3-s19jproplus"),
            ("am3-aml-s19kpro", "am3-s19kpro"),
        ] {
            let prof = admit_7mtd_target_identity(platform, target).expect("admitted");
            assert_eq!(prof.gpio437_on_value, 0);
            assert_eq!(prof.gpio437_off_value, 1);
            assert!(is_admitted_7mtd_board_target(target));
        }

        // Cross-wired platform/target or 6-MTD target must fail closed.
        assert!(admit_7mtd_target_identity("am3-aml-s19jpro", "am3-s19jproplus").is_err());
        assert!(admit_7mtd_target_identity("am3-aml-s19k", "am3-s19k").is_err());
        assert!(admit_7mtd_target_identity("am3-aml-t21", "am3-t21").is_err());
        assert!(!is_admitted_7mtd_board_target("am3-s19k"));
    }

    #[test]
    fn vendor_headroom_enforces_16mib_reserve_strictly() {
        let block = 4096u64;
        let files = [15 * 1024 * 1024, 25 * 1024 * 1024, 32 * 1024, 8192, 4096];
        // Payload = 40 MiB + 44 KiB; metadata = (3*5 + 2*2)*4KiB = 76 KiB; reserve = 16 MiB.
        let exact_need =
            40 * 1024 * 1024 + 44 * 1024 + (3 * 5 + 2 * 2) * block + AML_7MTD_VENDOR_RESERVE_BYTES;

        assert_eq!(check_nvdata_headroom(exact_need, block, &files, 2), Ok(0));
        assert_eq!(
            check_nvdata_headroom(exact_need + 4096, block, &files, 2),
            Ok(4096)
        );
        assert!(matches!(
            check_nvdata_headroom(exact_need - 1, block, &files, 2),
            Err(Aml7MtdError::InsufficientVendorHeadroom { .. })
        ));
        assert!(matches!(
            check_nvdata_headroom(128 * 1024 * 1024, 0, &files, 1),
            Err(Aml7MtdError::InvalidFsBlockSize(0))
        ));
    }

    #[test]
    fn slot_manifest_validation_checks_roster_target_and_bounds() {
        let good = sample_slot_manifest("am3-s19jproplus", Aml7MtdSlot::SlotA);
        assert_eq!(
            validate_slot_manifest(&good),
            Ok(7 * 1_048_576)
        );

        let mut missing_sig = good.clone();
        missing_sig.files.retain(|f| f.name != "NATIVE_BOOT.sig");
        assert!(matches!(
            validate_slot_manifest(&missing_sig),
            Err(Aml7MtdError::InvalidSlotManifest(_))
        ));

        let mut foreign_file = good.clone();
        foreign_file.files.push(Aml7MtdSlotFileDigest {
            name: "../evil".to_string(),
            bytes: 16,
            sha256: "c".repeat(64),
        });
        assert!(matches!(
            validate_slot_manifest(&foreign_file),
            Err(Aml7MtdError::InvalidSlotManifest(_))
        ));

        let mut wrong_board = good;
        wrong_board.board_target = "am3-s19k".to_string();
        assert!(matches!(
            validate_slot_manifest(&wrong_board),
            Err(Aml7MtdError::InvalidSlotManifest(_))
        ));
    }

    #[test]
    fn nand_env_roundtrip_crc_and_corruption_detection() {
        let env = sample_stock_env();
        assert!(env.crc_ok);
        assert_eq!(env.vars.get("bootcmd").map(String::as_str), Some("run storeboot"));

        let mut blob = encode_nand_env_blob(&env.vars).expect("encode");
        assert_eq!(blob.len(), AML_7MTD_NAND_ENV_LEN);
        blob[100] ^= 0x01;
        assert!(matches!(
            parse_nand_env_blob(&blob),
            Err(Aml7MtdError::NandEnvCrcMismatch { .. })
        ));
        assert!(matches!(
            parse_nand_env_blob(&blob[..1024]),
            Err(Aml7MtdError::InvalidNandEnvLength(1024))
        ));
    }

    #[test]
    fn bootcmd_first_install_trial_power_loss_auto_rollbacks_to_stock() {
        let stock = sample_stock_env();
        let staged_map = stage_7mtd_nand_env(&stock, Aml7MtdSlot::SlotA).expect("stage slot-a");
        assert_eq!(
            staged_map.get(AML_7MTD_ENV_STOCK_BOOTCMD).map(String::as_str),
            Some("run storeboot")
        );
        assert_eq!(staged_map.get(AML_7MTD_ENV_SLOT).map(String::as_str), Some("a"));
        assert_eq!(
            staged_map.get(AML_7MTD_ENV_BOOT_PENDING).map(String::as_str),
            Some("1")
        );
        assert!(!staged_map.contains_key(AML_7MTD_ENV_PREV_SLOT));

        // Boot 1: U-Boot transitions 1 -> 2 and attempts SlotA.
        let mut live = staged_map.clone();
        let boot1 = simulate_uboot_boot_step(&mut live).expect("boot 1");
        assert_eq!(
            boot1,
            Aml7MtdUbootDecision::ArmTrialAndBoot {
                slot: Aml7MtdSlot::SlotA
            }
        );
        assert_eq!(live.get(AML_7MTD_ENV_BOOT_PENDING).map(String::as_str), Some("2"));

        // Simulated power loss / crash before S99upgrade commits 0.
        // Boot 2: U-Boot sees pending=2 with no previous slot -> falls back to stock!
        let boot2 = simulate_uboot_boot_step(&mut live).expect("boot 2");
        assert_eq!(
            boot2,
            Aml7MtdUbootDecision::FallbackToStock {
                reason: "trial_boot_uncommitted_no_prev_slot"
            }
        );
    }

    #[test]
    fn ab_upgrade_commit_and_failed_upgrade_rollback_to_prev_slot() {
        // 1. First install into SlotA and commit healthy boot.
        let stock = sample_stock_env();
        let mut live = stage_7mtd_nand_env(&stock, Aml7MtdSlot::SlotA).expect("stage A");
        assert_eq!(
            simulate_uboot_boot_step(&mut live).expect("boot A"),
            Aml7MtdUbootDecision::ArmTrialAndBoot {
                slot: Aml7MtdSlot::SlotA
            }
        );
        let parsed_live = parse_nand_env_blob(&encode_nand_env_blob(&live).expect("enc")).expect("parse");
        let committed_a = commit_7mtd_nand_env(&parsed_live).expect("commit A");
        assert_eq!(
            committed_a.get(AML_7MTD_ENV_BOOT_PENDING).map(String::as_str),
            Some("0")
        );

        // 2. Normal reboot on committed SlotA.
        let mut live_a = committed_a.clone();
        assert_eq!(
            simulate_uboot_boot_step(&mut live_a).expect("normal boot A"),
            Aml7MtdUbootDecision::BootCommittedSlot {
                slot: Aml7MtdSlot::SlotA
            }
        );

        // 3. Stage A/B sysupgrade into inactive SlotB.
        assert_eq!(select_inactive_slot(Some(Aml7MtdSlot::SlotA)), Aml7MtdSlot::SlotB);
        let parsed_a = parse_nand_env_blob(&encode_nand_env_blob(&committed_a).expect("enc")).expect("parse");
        let mut staged_b = stage_7mtd_nand_env(&parsed_a, Aml7MtdSlot::SlotB).expect("stage B");
        // Original stock bootcmd MUST remain intact across upgrades!
        assert_eq!(
            staged_b.get(AML_7MTD_ENV_STOCK_BOOTCMD).map(String::as_str),
            Some("run storeboot")
        );
        assert_eq!(staged_b.get(AML_7MTD_ENV_SLOT).map(String::as_str), Some("b"));
        assert_eq!(staged_b.get(AML_7MTD_ENV_PREV_SLOT).map(String::as_str), Some("a"));
        assert_eq!(staged_b.get(AML_7MTD_ENV_BOOT_PENDING).map(String::as_str), Some("1"));

        // 4. Trial boot of SlotB crashes before S99 commits -> next boot rolls back to SlotA!
        assert_eq!(
            simulate_uboot_boot_step(&mut staged_b).expect("boot B trial"),
            Aml7MtdUbootDecision::ArmTrialAndBoot {
                slot: Aml7MtdSlot::SlotB
            }
        );
        assert_eq!(
            simulate_uboot_boot_step(&mut staged_b).expect("rollback to A"),
            Aml7MtdUbootDecision::RollbackToPreviousSlot {
                from: Aml7MtdSlot::SlotB,
                to: Aml7MtdSlot::SlotA
            }
        );
        assert_eq!(staged_b.get(AML_7MTD_ENV_SLOT).map(String::as_str), Some("a"));
        assert_eq!(staged_b.get(AML_7MTD_ENV_BOOT_PENDING).map(String::as_str), Some("0"));
        assert!(!staged_b.contains_key(AML_7MTD_ENV_PREV_SLOT));

        // 5. Explicit revert to stock restores original bootcmd cleanly.
        let parsed_rb = parse_nand_env_blob(&encode_nand_env_blob(&staged_b).expect("enc")).expect("parse");
        let reverted = revert_7mtd_nand_env_to_stock(&parsed_rb).expect("revert");
        assert_eq!(reverted.get("bootcmd").map(String::as_str), Some("run storeboot"));
        assert!(!reverted.contains_key(AML_7MTD_ENV_STOCK_BOOTCMD));
        assert!(!reverted.contains_key(AML_7MTD_ENV_SLOT));
        assert!(!reverted.contains_key(AML_7MTD_ENV_BOOT_PENDING));
        assert!(!reverted.contains_key(AML_7MTD_ENV_BOOT_SLOT_CMD));
    }

    #[test]
    fn refuses_recursive_dcent_bootcmd_as_stock_backup() {
        let mut vars = BTreeMap::new();
        vars.insert(
            "bootcmd".to_string(),
            synthesize_rollback_bootcmd().to_string(),
        );
        let env = parse_nand_env_blob(&encode_nand_env_blob(&vars).expect("enc")).expect("parse");
        assert_eq!(
            stage_7mtd_nand_env(&env, Aml7MtdSlot::SlotA),
            Err(Aml7MtdError::RecursiveStockBootcmd)
        );
    }

    #[test]
    fn synthesized_uboot_commands_never_touch_raw_mtd0_to_mtd5() {
        let slot_cmd = synthesize_boot_slot_cmd();
        let boot_cmd = synthesize_rollback_bootcmd();
        for forbidden in ["nand write", "nand erase", "flash_erase", "nandwrite", "/dev/mtd"] {
            assert!(!slot_cmd.contains(forbidden), "slot_cmd contains {forbidden}");
            assert!(!boot_cmd.contains(forbidden), "boot_cmd contains {forbidden}");
        }
        assert!(slot_cmd.contains("ubi part nvdata"));
        assert!(slot_cmd.contains("ubifsmount ubi0:nvdada_log"));
        assert!(slot_cmd.contains("/dcentos/native-boot/slot-${dcent_slot}/boot-ubifs.scr"));
        assert!(boot_cmd.contains("run dcent_stock_bootcmd"));
        assert!(boot_cmd.contains("dcent_boot_pending"));
    }

    #[test]
    fn copy_directory_validation_enforces_slot_agnostic_or_exact_target_slot() {
        // Slot-agnostic dynamic directory is admitted for both slot-a and slot-b.
        assert!(validate_copy_directory_for_slot(AML_7MTD_SLOT_AGNOSTIC_COPY_DIR, Aml7MtdSlot::SlotA).is_ok());
        assert!(validate_copy_directory_for_slot(AML_7MTD_SLOT_AGNOSTIC_COPY_DIR, Aml7MtdSlot::SlotB).is_ok());

        // Exact slot match is admitted; opposite slot is refused.
        assert!(validate_copy_directory_for_slot("/dcentos/native-boot/slot-a", Aml7MtdSlot::SlotA).is_ok());
        assert!(validate_copy_directory_for_slot("/dcentos/native-boot/slot-b", Aml7MtdSlot::SlotB).is_ok());
        assert!(matches!(
            validate_copy_directory_for_slot("/dcentos/native-boot/slot-a", Aml7MtdSlot::SlotB),
            Err(Aml7MtdError::InvalidSlotManifest(_))
        ));
        assert!(matches!(
            validate_copy_directory_for_slot("/dcentos/native-boot/slot-b", Aml7MtdSlot::SlotA),
            Err(Aml7MtdError::InvalidSlotManifest(_))
        ));

        // Hash-addressed directory cannot be staged into A/B slot-{a,b}.
        let hash_dir = format!("/dcentos/native-boot/{}", "a".repeat(64));
        assert!(matches!(
            validate_copy_directory_for_slot(&hash_dir, Aml7MtdSlot::SlotA),
            Err(Aml7MtdError::InvalidSlotManifest(_))
        ));
    }
}
