// SPDX-License-Identifier: GPL-3.0-or-later
// D-Central Technologies — K230 install/coexistence planning primitives
// (design-stage, lane C11, 2026-10-11).
//
// # What this is
//
// A DECLARATIVE, identity-and-plan-only module for the DCENT_OS install path
// on Canaan K230 Avalon hardware (Nano 3 / Nano 3S / Mini 3 / Avalon Q /
// A15x family). It holds:
//
//   1. `K230_MODEL_MAPS` — the four evidence-pinned SPI-NAND partition maps
//      (nano3s, nano3, a15x, a15xhy). Every row cites its held artifact.
//   2. `K230OtaAupPackage` — the stock K230 OTA/Udisk update-package parser
//      (the 0xB8-byte header + six 0x48-byte big-endian item records +
//      per-item SHA-256 verification). This is the *package* format of
//      `USB_UP.AUP` / `Avalon_15x*_OTA_*.aup` — it is NOT the AES-GCM
//      "AUP format" v2 encrypted container that `crate::aup` parses; the two
//      share a name and nothing else.
//   3. `detect_model_from_version_line` — the CGMiner port-4028 `version`
//      detection preflight: PROD/MODEL/HWTYPE/SWTYPE/DNA/MAC -> a model
//      identity, fail-closed on anything not in the registry.
//   4. `plan_write_from_aup` — a typed write-plan adapter: validates an
//      AUP's slot targets against a model map and reports the preserve-set
//      (factory SPL pair, data partition) vs the replace-set.
//
// # What this is NOT — read before using it
//
// **This module cannot flash anything and grants no authority.** There is no
// USB code, no file I/O, no networking, no firmware bytes, and no code path
// that could mutate a device. The write plan is *data about a hypothetical
// operation*, produced so humans and tests can review exactly what a future,
// separately-reviewed flash executor would touch — the same posture as the
// toolbox's dry-run `plan_flash` (`dcent_toolbox/core/k230_flasher.py`) and
// the fixture permit schemas, which remain the only paths with any (still
// empty) destructive runtime set. Live flashing on any unit stays behind the
// root- live-hardware operator gate.
//
// Maps marked `verified: false` (avalonq: derived from the A15x reference;
// mini3: no artifact held) are display-only: `plan_write_from_aup` refuses
// them outright.
//
// # Evidence
//
//              (held artifacts)
//         (Nano 3S AUP grammar)
//     (maps §1/§1b)
//    (C11 dossier)
//
//                                                                 (version lines)
//
//                                                                 (KDIMG/KBURN)

use core::fmt;

/// A named flash region (one slot) in a K230 SPI-NAND map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotRegion {
    /// Region name as it appears in stock AUP item records / MTD scans.
    pub name: &'static str,
    /// Byte offset of this slot on the medium.
    pub offset: u32,
    /// Slot size in bytes.
    pub size: u32,
}

impl SlotRegion {
    /// The half-open end offset `[offset, offset + size)`.
    pub const fn end(&self) -> u32 {
        self.offset + self.size
    }

    /// Whether `other` lies fully inside this region.
    pub const fn contains(&self, other: &SlotRegion) -> bool {
        other.offset >= self.offset && other.end() <= self.end()
    }
}

/// One K230 model's install-relevant identity + NAND map.
#[derive(Debug, Clone, Copy)]
pub struct K230ModelMap {
    /// Registry key (matches the toolbox `K230_MODELS` keys where one exists).
    pub key: &'static str,
    /// Human display name.
    pub display_name: &'static str,
    /// `home` or `industrial`.
    pub family: &'static str,
    /// Stock HW tag(s) observed for this model (AUP header / CGMiner HWTYPE).
    pub hw_tags: &'static [&'static str],
    /// Stock SW family (all current held lines are MM319).
    pub sw_family: &'static str,
    /// U-Boot `board=` value(s) seen in held stock envs.
    pub board_names: &'static [&'static str],
    /// Factory SPL pair (updater-untouched on every held model).
    pub spl_pair: [SlotRegion; 2],
    /// All updatable slots (uboot/env/rtt/linux/rootfs/app, A and B).
    pub slots: &'static [SlotRegion],
    /// Persistent data region, when evidenced.
    pub data: Option<SlotRegion>,
    /// Whether this map is pinned to held bytes (vs derived/inferred).
    pub verified: bool,
    /// Where the evidence is, precisely enough to re-check.
    pub source: &'static str,
}

impl K230ModelMap {
    /// The preserve-set for a full-image install: the factory SPL pair plus
    /// the data partition. These must survive every slot-scoped write.
    pub fn preserved_regions(&self) -> Vec<SlotRegion> {
        let mut v = Vec::with_capacity(3);
        v.push(self.spl_pair[0]);
        v.push(self.spl_pair[1]);
        if let Some(d) = self.data {
            v.push(d);
        }
        v
    }

    /// Find the slot covering `offset`, if any.
    pub fn slot_at(&self, offset: u32) -> Option<&SlotRegion> {
        self.slots
            .iter()
            .chain(self.spl_pair.iter())
            .find(|s| offset >= s.offset && offset < s.end())
    }

    /// Whether any updatable slot overlaps the SPL pair or data regions.
    /// A stock-shaped AUP never does; a corrupt or foreign one might.
    pub fn slots_touch_preserved_regions(&self) -> bool {
        let preserved = self.preserved_regions();
        self.slots.iter().any(|s| {
            preserved
                .iter()
                .any(|p| s.offset < p.end() && p.offset < s.end())
        })
    }
}

/// The four evidence-pinned K230 maps.
///
/// Byte sources: Nano 3S Udisk `USB_UP.AUP` item records; Nano 3 recovery
/// master boundary scan (`NANO3_IMAGE_MAP`); A15x AC + HY OTA packages
/// (byte-identical maps across cooling variants — re-verified 2026-10-11,
/// every item SHA-256 matched its payload slice).
pub static K230_MODEL_MAPS: &[K230ModelMap] = &[
    K230ModelMap {
        key: "nano3s",
        display_name: "Avalon Nano 3S",
        family: "home",
        hw_tags: &["N_MM1v1_X1"],
        sw_family: "MM319",
        board_names: &["k230_nano3s"],
        spl_pair: [
            SlotRegion { name: "spl_1", offset: 0x0, size: 0x80000 },
            SlotRegion { name: "spl_2", offset: 0x80000, size: 0x80000 },
        ],
        slots: &[
            SlotRegion { name: "uboot_a", offset: 0x100000, size: 0x200000 },
            SlotRegion { name: "uboot_b", offset: 0x300000, size: 0x200000 },
            SlotRegion { name: "uboot_env_a", offset: 0x500000, size: 0x80000 },
            SlotRegion { name: "uboot_env_b", offset: 0x580000, size: 0x80000 },
            // Stock 3S carries ONE shared physical target for rtt/linux in
            // both A/B fields of the updater records.
            SlotRegion { name: "rtt", offset: 0x600000, size: 0x400000 },
            SlotRegion { name: "linux", offset: 0xA00000, size: 0x800000 },
            SlotRegion { name: "rootfs", offset: 0x1200000, size: 0x3000000 },
            SlotRegion { name: "app", offset: 0x4200000, size: 0xC00000 },
        ],
        data: None,
        verified: true,
        source: " §2 (USB_UP.AUP item records)",
    },
    K230ModelMap {
        key: "nano3",
        display_name: "Avalon Nano 3 (non-S)",
        family: "home",
        hw_tags: &[],
        sw_family: "MM319",
        board_names: &["k230_heater"],
        spl_pair: [
            SlotRegion { name: "spl_1", offset: 0x0, size: 0x80000 },
            SlotRegion { name: "spl_2", offset: 0x80000, size: 0x80000 },
        ],
        slots: &[
            SlotRegion { name: "uboot_a", offset: 0x100000, size: 0x100000 },
            SlotRegion { name: "uboot_b", offset: 0x200000, size: 0x100000 },
            SlotRegion { name: "uboot_env_a", offset: 0x300000, size: 0x10000 },
            SlotRegion { name: "uboot_env_b", offset: 0x380000, size: 0x10000 },
            SlotRegion { name: "linux_a", offset: 0x400000, size: 0x800000 },
            SlotRegion { name: "linux_b", offset: 0xC00000, size: 0x800000 },
            SlotRegion { name: "rootfs_a", offset: 0x1400000, size: 0x1800000 },
            SlotRegion { name: "rootfs_b", offset: 0x2C00000, size: 0x1800000 },
            SlotRegion { name: "app_a", offset: 0x4400000, size: 0x1000000 },
            SlotRegion { name: "app_b", offset: 0x5400000, size: 0x1000000 },
            // The non-S Nano 3 has NO rtt partition.
        ],
        data: Some(SlotRegion { name: "data", offset: 0x6400000, size: 0x0 }),
        verified: true,
        source: " §1b (recovery-master scan; env pair CRC-verified)",
    },
    K230ModelMap {
        key: "a15x",
        display_name: "Avalon A15x family (air-cooled reference)",
        family: "industrial",
        // Pinned to the OTA package's own HW tag. The live-observed
        // `MM4v2_X3` CGMiner HWTYPE (held A1566 portal capture) is NOT
        // pinned here: no held artifact proves that controller board runs
        // this exact map, so the detection preflight conservatively treats
        // MM-prefixed HWTYPEs as manage-only until a unit proves otherwise.
        hw_tags: &["KM1v2_X3_AC_LT"],
        sw_family: "MM319",
        board_names: &["k230_evb"],
        spl_pair: [
            SlotRegion { name: "spl_1", offset: 0x0, size: 0x80000 },
            SlotRegion { name: "spl_2", offset: 0x80000, size: 0x80000 },
        ],
        slots: &[
            SlotRegion { name: "uboot_a", offset: 0x100000, size: 0x200000 },
            SlotRegion { name: "uboot_b", offset: 0x300000, size: 0x200000 },
            SlotRegion { name: "uboot_env_a", offset: 0x500000, size: 0x80000 },
            SlotRegion { name: "uboot_env_b", offset: 0x580000, size: 0x80000 },
            SlotRegion { name: "rtt_a", offset: 0x600000, size: 0x400000 },
            SlotRegion { name: "rtt_b", offset: 0xA00000, size: 0x400000 },
            SlotRegion { name: "linux_a", offset: 0xE00000, size: 0x800000 },
            SlotRegion { name: "linux_b", offset: 0x1600000, size: 0x800000 },
            SlotRegion { name: "rootfs_a", offset: 0x1E00000, size: 0x3000000 },
            SlotRegion { name: "rootfs_b", offset: 0x4E00000, size: 0x3000000 },
            SlotRegion { name: "app_a", offset: 0x7E00000, size: 0xE00000 },
            SlotRegion { name: "app_b", offset: 0x8C00000, size: 0xE00000 },
        ],
        data: None,
        verified: true,
        source: "Avalon_15x_release_OTA_2025081201_131780c.aup item records (SHA-256 verified 2026-10-11)",
    },
    K230ModelMap {
        key: "a15xhy",
        display_name: "Avalon A15x family (hydro)",
        family: "industrial",
        hw_tags: &["KM1v1_X4_HY"],
        sw_family: "MM319",
        board_names: &["k230_mm_hydro"],
        spl_pair: [
            SlotRegion { name: "spl_1", offset: 0x0, size: 0x80000 },
            SlotRegion { name: "spl_2", offset: 0x80000, size: 0x80000 },
        ],
        slots: &[
            SlotRegion { name: "uboot_a", offset: 0x100000, size: 0x200000 },
            SlotRegion { name: "uboot_b", offset: 0x300000, size: 0x200000 },
            SlotRegion { name: "uboot_env_a", offset: 0x500000, size: 0x80000 },
            SlotRegion { name: "uboot_env_b", offset: 0x580000, size: 0x80000 },
            SlotRegion { name: "rtt_a", offset: 0x600000, size: 0x400000 },
            SlotRegion { name: "rtt_b", offset: 0xA00000, size: 0x400000 },
            SlotRegion { name: "linux_a", offset: 0xE00000, size: 0x800000 },
            SlotRegion { name: "linux_b", offset: 0x1600000, size: 0x800000 },
            SlotRegion { name: "rootfs_a", offset: 0x1E00000, size: 0x3000000 },
            SlotRegion { name: "rootfs_b", offset: 0x4E00000, size: 0x3000000 },
            SlotRegion { name: "app_a", offset: 0x7E00000, size: 0xE00000 },
            SlotRegion { name: "app_b", offset: 0x8C00000, size: 0xE00000 },
        ],
        data: None,
        verified: true,
        source: "Avalon_15xHY_release_OTA_2025111202_773bb92.aup item records (SHA-256 verified 2026-10-11; map byte-identical to air-cooled)",
    },
    // DELIBERATELY ABSENT: `avalonq` and `mini3` rows. No stock artifact is
    // held for either model. The Avalon Q is expected to follow the A15x
    // reference map, but a derived row would violate this registry's
    // evidence-only rule; add it when a Q-class artifact or a live read-only
    // probe pins the map (C11 dossier §10 item 2).
];

/// Look up a map by registry key.
pub fn model_map(key: &str) -> Result<&'static K230ModelMap, K230InstallError> {
    K230_MODEL_MAPS
        .iter()
        .find(|m| m.key == key)
        .ok_or_else(|| K230InstallError::UnknownModel {
            key: key.to_owned(),
            known: K230_MODEL_MAPS
                .iter()
                .map(|m| m.key)
                .collect::<Vec<_>>()
                .join(", "),
        })
}

// ── Stock K230 OTA/Udisk update package (the "6-slot AUP") ───────────────────

/// One item record of the stock K230 update package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct K230AupItem {
    /// Item name (`uboot`, `uboot_env`, `rtt`, `linux`, `rootfs`, `app`).
    pub name: String,
    /// Offset of the payload inside the package file.
    pub data_offset: u32,
    /// Payload byte length.
    pub data_size: u32,
    /// Slot A write target (NAND byte offset).
    pub nand_off_a: u32,
    /// Slot A declared size.
    pub nand_size_a: u32,
    /// Slot B write target (equal to A when stock carries one shared target).
    pub nand_off_b: u32,
    /// Slot B declared size.
    pub nand_size_b: u32,
    /// SHA-256 of the payload slice (verified by [`K230OtaAupPackage::verify`]).
    pub sha256: [u8; 32],
}

/// A parsed stock K230 OTA/Udisk update package.
///
/// Grammar (big-endian fields; `K230_UDISK_AUP_FORMAT.md` §2 and the C11
/// dossier §5). Header field offsets measured on the held artifacts
/// (`Avalon_15x_release_OTA_2025081201_131780c.aup`, re-verified 2026-10-11):
/// `0x00` BE u32 `0x10` · `0x04` vendor[8] · `0x0C` product[16] · `0x1C`
/// soc[16] · `0x2C` build-time[28] · `0x48` firmware-name[64] · `0x88`
/// hw-tag[16] · `0x98` sw-tag[16] · `0xA8` update-type[16] (header ends at
/// 0xB8). Then six 0x48-byte item records = name[16] + six BE u32 +
/// SHA-256[32]; payloads sequential from 0x800.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct K230OtaAupPackage {
    /// Vendor string (`canaan`).
    pub vendor: String,
    /// Product string (`Nano3s`, `15x`, `15xHY`, ...).
    pub product: String,
    /// SoC string (`k230`).
    pub soc: String,
    /// Build timestamp string.
    pub build_time: String,
    /// Firmware (file) name.
    pub firmware_name: String,
    /// Hardware tag (`N_MM1v1_X1`, `KM1v2_X3_AC_LT`, ...).
    pub hw_tag: String,
    /// Software tag (`MM319`).
    pub sw_tag: String,
    /// Update type (`USB`, `OTA`).
    pub update_type: String,
    /// The six item records, in file order.
    pub items: Vec<K230AupItem>,
}

const AUP_HDR_SIZE: usize = 0xB8;
const AUP_ITEM_SIZE: usize = 0x48;
const AUP_ITEM_COUNT: usize = 6;
const AUP_PAYLOAD_BASE: usize = 0x800;

fn be_u32(buf: &[u8], off: usize) -> Result<u32, K230InstallError> {
    let b: [u8; 4] = buf
        .get(off..off + 4)
        .ok_or(K230InstallError::Truncated)?
        .try_into()
        .map_err(|_| K230InstallError::Truncated)?;
    Ok(u32::from_be_bytes(b))
}

fn cstr(buf: &[u8], off: usize, len: usize) -> Result<String, K230InstallError> {
    let field = buf.get(off..off + len).ok_or(K230InstallError::Truncated)?;
    let end = field.iter().position(|&b| b == 0).unwrap_or(len);
    String::from_utf8(field[..end].to_vec()).map_err(|_| K230InstallError::NotAscii)
}

impl K230OtaAupPackage {
    /// Parse the package header + item records (no hash verification).
    pub fn parse(buf: &[u8]) -> Result<Self, K230InstallError> {
        if buf.len() < AUP_PAYLOAD_BASE {
            return Err(K230InstallError::Truncated);
        }
        if be_u32(buf, 0)? != 0x10 {
            return Err(K230InstallError::BadMagic);
        }
        let mut p = K230OtaAupPackage {
            vendor: cstr(buf, 0x04, 8)?,
            product: cstr(buf, 0x0C, 16)?,
            soc: cstr(buf, 0x1C, 16)?,
            build_time: cstr(buf, 0x2C, 28)?,
            firmware_name: cstr(buf, 0x48, 64)?,
            hw_tag: cstr(buf, 0x88, 16)?,
            sw_tag: cstr(buf, 0x98, 16)?,
            update_type: cstr(buf, 0xA8, 16)?,
            items: Vec::with_capacity(AUP_ITEM_COUNT),
        };
        if p.soc != "k230" {
            return Err(K230InstallError::NotK230 { soc: p.soc });
        }
        for i in 0..AUP_ITEM_COUNT {
            let base = AUP_HDR_SIZE + i * AUP_ITEM_SIZE;
            let vals = base + 16;
            let sha_off = vals + 24;
            let item = K230AupItem {
                name: cstr(buf, base, 16)?,
                data_offset: be_u32(buf, vals)?,
                data_size: be_u32(buf, vals + 4)?,
                nand_off_a: be_u32(buf, vals + 8)?,
                nand_size_a: be_u32(buf, vals + 12)?,
                nand_off_b: be_u32(buf, vals + 16)?,
                nand_size_b: be_u32(buf, vals + 20)?,
                sha256: buf
                    .get(sha_off..sha_off + 32)
                    .ok_or(K230InstallError::Truncated)?
                    .try_into()
                    .map_err(|_| K230InstallError::Truncated)?,
            };
            p.items.push(item);
        }
        Ok(p)
    }

    /// Verify every item's SHA-256 against its payload slice.
    pub fn verify(&self, buf: &[u8]) -> Result<(), K230InstallError> {
        use sha2::{Digest, Sha256};
        for item in &self.items {
            // `data_offset`/`data_size` are attacker-controlled u32 record
            // fields: their sum must not be taken in u32 arithmetic (a
            // hostile package with data_offset=0xFFFFFFF0, data_size=0x20
            // overflowed the add and panicked debug builds — pinned by
            // `tests/aup_robustness.rs::verify_absurd_lengths_*`). Widen to
            // u64 so an out-of-buffer payload is a clean
            // [`K230InstallError::PayloadOutOfRange`], never a wrap.
            let end = u64::from(item.data_offset) + u64::from(item.data_size);
            let slice = buf
                .get(item.data_offset as usize..end as usize)
                .ok_or_else(|| K230InstallError::PayloadOutOfRange {
                    name: item.name.clone(),
                })?;
            let digest: [u8; 32] = Sha256::digest(slice).into();
            if digest != item.sha256 {
                return Err(K230InstallError::ShaMismatch {
                    name: item.name.clone(),
                });
            }
        }
        Ok(())
    }

    /// Match this package's HW tag against a model map's `hw_tags`.
    pub fn matches_model(&self, map: &K230ModelMap) -> bool {
        map.hw_tags.iter().any(|t| *t == self.hw_tag)
    }
}

// ── Detection preflight (CGMiner `version` line) ─────────────────────────────

/// A resolved device identity from a CGMiner port-4028 `version` reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceIdentity {
    /// `PROD=` value (e.g. `Avalon Nano3s`, `AvalonMiner 1566`).
    pub prod: String,
    /// `MODEL=` value.
    pub model: String,
    /// `HWTYPE=` value (e.g. `N_MM1v1_X1`, `MM4v2_X3`).
    pub hwtype: String,
    /// `SWTYPE=` value (e.g. `MM319`).
    pub swtype: String,
    /// Resolved registry key, when the HWTYPE is known to the map registry.
    pub resolved_map: Option<&'static str>,
    /// True when the identity matches the K210-era manage-only class: the
    /// CGMiner API works but the controller cannot run Linux at all.
    pub manage_only: bool,
}

/// K210-era HWTYPE prefixes observed in the held portal captures and the
/// industrial AUP corpus (A12xx–A14x stock). These units are manage-only.
const MANAGE_ONLY_HWTYPE_PREFIXES: &[&str] = &["MM"];

impl DeviceIdentity {
    /// Parse the comma-separated key=value tail of a CGMiner `version`
    /// reply (`...|VERSION,CGMiner=4.11.1,API=3.7,PROD=...,MODEL=...,` ...).
    ///
    /// Fail-closed: every one of PROD/MODEL/HWTYPE/SWTYPE must be present
    /// and non-empty. This is a parser, not a prober: it never opens a
    /// socket; the caller supplies the string (e.g. from an operator-exported
    /// capture or the held portal JSON).
    pub fn parse_version_tail(tail: &str) -> Result<Self, K230InstallError> {
        let mut prod = String::new();
        let mut model = String::new();
        let mut hwtype = String::new();
        let mut swtype = String::new();
        for pair in tail.split(',') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            let v = v.trim();
            match k.trim() {
                "PROD" => prod = v.to_owned(),
                "MODEL" => model = v.to_owned(),
                "HWTYPE" => hwtype = v.to_owned(),
                "SWTYPE" => swtype = v.to_owned(),
                _ => {}
            }
        }
        for (name, val) in [
            ("PROD", &prod),
            ("MODEL", &model),
            ("HWTYPE", &hwtype),
            ("SWTYPE", &swtype),
        ] {
            if val.is_empty() {
                return Err(K230InstallError::VersionFieldMissing { field: name });
            }
        }
        // HWTYPE shapes: home line = N_MM1v1_X1 (N_ prefix); industrial
        // MM* tags (e.g. MM4v2_X3 from the held A1566 portal capture) are
        // not pinned to any verified map row, so they classify
        // manage-only until a held artifact or live probe joins them to a
        // map. Fail-closed on everything else.
        let resolved_map = K230_MODEL_MAPS
            .iter()
            .find(|m| m.hw_tags.iter().any(|t| hwtype == *t))
            .map(|m| m.key);
        let manage_only =
            resolved_map.is_none() && hwtype.starts_with(MANAGE_ONLY_HWTYPE_PREFIXES[0]);
        Ok(DeviceIdentity {
            prod,
            model,
            hwtype,
            swtype,
            resolved_map,
            manage_only,
        })
    }
}

// ── Write-plan adapter (review artifact, not an executor) ────────────────────

/// One planned write: what slot, what bytes, from which package item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedWrite {
    /// Item name in the package.
    pub item: String,
    /// Model-map slot name the target resolves to (or `foreign:<off>`).
    pub slot: String,
    /// Target NAND offset.
    pub nand_offset: u32,
    /// Declared slot size on the medium.
    pub slot_size: u32,
    /// Payload size (payload is 0xFF-padded up to `slot_size` on write).
    pub payload_size: u32,
}

/// A reviewable write plan derived from a stock OTA/Udisk package against a
/// model map. **Carries no execution semantics and no authority.**
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct K230WritePlan {
    /// Registry key of the target model map.
    pub model: &'static str,
    /// The planned writes (slot A targets; stock AUPs repeat B targets in
    /// the same records where they are distinct).
    pub writes: Vec<PlannedWrite>,
    /// Regions that must be preserved and are NOT written by this package.
    pub preserved: Vec<(String, u32, u32)>,
    /// True when every write target resolved to a known slot inside the map.
    pub fully_resolved: bool,
    /// Permanently false. A plan is data for review; only the separately
    /// reviewed toolbox executor + operator permit ladder can ever flash.
    pub authority: bool,
}

/// Validate a package against a model map and derive the (non-authoritative)
/// write plan.
///
/// Refusals: unverified maps (derived rows), HW-tag mismatch, any target
/// outside the map's slots, or any target overlapping the preserve-set.
pub fn plan_write_from_aup(
    pkg: &K230OtaAupPackage,
    map: &'static K230ModelMap,
) -> Result<K230WritePlan, K230InstallError> {
    if !map.verified {
        return Err(K230InstallError::UnverifiedMap { key: map.key });
    }
    if !pkg.matches_model(map) {
        return Err(K230InstallError::HwTagMismatch {
            package_tag: pkg.hw_tag.clone(),
            model: map.key,
        });
    }
    let mut writes = Vec::with_capacity(pkg.items.len() * 2);
    let mut fully_resolved = true;
    for item in &pkg.items {
        // Stock semantics: when the A and B record fields name the SAME
        // physical target, the updater carries one payload for that shared
        // target (`K230_UDISK_AUP_FORMAT.md` §2 "NAND map semantics").
        // Deduplicate those into a single planned write.
        let mut seen_targets: Vec<(u32, u32)> = Vec::with_capacity(2);
        for (off, size) in [
            (item.nand_off_a, item.nand_size_a),
            (item.nand_off_b, item.nand_size_b),
        ] {
            if off == 0 && size == 0 {
                continue;
            }
            if seen_targets.contains(&(off, size)) {
                continue;
            }
            seen_targets.push((off, size));
            let hit = map.slots.iter().find(|s| s.offset == off && s.size == size);
            match hit {
                Some(s) => writes.push(PlannedWrite {
                    item: item.name.clone(),
                    slot: s.name.to_owned(),
                    nand_offset: off,
                    slot_size: size,
                    payload_size: item.data_size,
                }),
                None => {
                    fully_resolved = false;
                    writes.push(PlannedWrite {
                        item: item.name.clone(),
                        slot: format!("foreign:0x{off:X}"),
                        nand_offset: off,
                        slot_size: size,
                        payload_size: item.data_size,
                    });
                }
            }
        }
    }
    if !fully_resolved {
        return Err(K230InstallError::UnresolvedTargets);
    }
    // Preserve-set overlap: a stock-shaped package never writes SPL/data.
    let preserved = map.preserved_regions();
    for w in &writes {
        for p in &preserved {
            // Widen before adding: both fields come from hostile package
            // records and their u32 sum could otherwise overflow (same
            // pinned class as `verify`'s payload-end computation).
            let w_end = u64::from(w.nand_offset) + u64::from(w.slot_size);
            if (w.nand_offset as u64) < u64::from(p.end()) && u64::from(p.offset) < w_end {
                return Err(K230InstallError::TouchesPreservedRegion {
                    item: w.item.clone(),
                    slot: w.slot.clone(),
                });
            }
        }
    }
    Ok(K230WritePlan {
        model: map.key,
        writes,
        preserved: preserved
            .iter()
            .map(|p| (p.name.to_owned(), p.offset, p.size))
            .collect(),
        fully_resolved: true,
        authority: false,
    })
}

// ── Errors ────────────────────────────────────────────────────────────────────

/// Errors from the install-planning module. None of them represent (or
/// authorize) any device operation.
#[derive(Debug, thiserror::Error)]
pub enum K230InstallError {
    #[error("buffer too short for the K230 OTA package grammar")]
    Truncated,
    #[error("not a K230 OTA/Udisk package (header word != 0x10)")]
    BadMagic,
    #[error("package field is not valid UTF-8/ASCII")]
    NotAscii,
    #[error("package SoC is {soc:?}, expected \"k230\"")]
    NotK230 { soc: String },
    #[error("payload of item {name:?} lies outside the package buffer")]
    PayloadOutOfRange { name: String },
    #[error("SHA-256 mismatch on item {name:?}")]
    ShaMismatch { name: String },
    #[error("unknown K230 model key {key:?} (known: {known})")]
    UnknownModel { key: String, known: String },
    #[error("version line is missing field {field:?}")]
    VersionFieldMissing { field: &'static str },
    #[error("model map {key:?} is derived/unverified and cannot be planned against")]
    UnverifiedMap { key: &'static str },
    #[error("package HW tag {package_tag:?} does not match model {model:?}")]
    HwTagMismatch {
        package_tag: String,
        model: &'static str,
    },
    #[error("package targets a slot absent from the model map (foreign target)")]
    UnresolvedTargets,
    #[error("planned write of item {item:?} ({slot:?}) overlaps a preserved region")]
    TouchesPreservedRegion { item: String, slot: String },
}

impl fmt::Display for K230ModelMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}, {})", self.display_name, self.key, self.family)
    }
}

// ── Tests (synthetic packages only; no corpus bytes embedded) ────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn build_package(hw_tag: &str, env_off_a: u32) -> Vec<u8> {
        // Minimal synthetic stock-shaped package: header + 6 records + one
        // payload word per item (SHA computed over each 4-byte slice).
        use sha2::{Digest, Sha256};
        let mut buf = vec![0u8; AUP_PAYLOAD_BASE];
        fn put_str(buf: &mut [u8], off: usize, s: &str) {
            let b = s.as_bytes();
            buf[off..off + b.len()].copy_from_slice(b);
        }
        buf[0..4].copy_from_slice(&0x10u32.to_be_bytes());
        put_str(&mut buf, 0x04, "canaan");
        put_str(&mut buf, 0x0C, "Nano3s");
        put_str(&mut buf, 0x1C, "k230");
        put_str(&mut buf, 0x2C, "2026-01-01 00:00:00");
        put_str(&mut buf, 0x48, "synthetic");
        put_str(&mut buf, 0x88, hw_tag);
        put_str(&mut buf, 0x98, "MM319");
        put_str(&mut buf, 0xA8, "OTA");
        let targets: [(&str, u32, u32, u32, u32); 6] = [
            ("uboot", 0x100000, 0x200000, 0x300000, 0x200000),
            ("uboot_env", env_off_a, 0x80000, 0x580000, 0x80000),
            ("rtt", 0x600000, 0x400000, 0x600000, 0x400000),
            ("linux", 0xA00000, 0x800000, 0xA00000, 0x800000),
            ("rootfs", 0x1200000, 0x3000000, 0x1200000, 0x3000000),
            ("app", 0x4200000, 0xC00000, 0x4200000, 0xC00000),
        ];
        for (i, (name, oa, sa, ob, sb)) in targets.iter().enumerate() {
            let base = AUP_HDR_SIZE + i * AUP_ITEM_SIZE;
            put_str(&mut buf, base, name);
            let vals = base + 16;
            let payload = [0xA5u8, 0x5A, 0x00, i as u8];
            let doff = AUP_PAYLOAD_BASE + i * 4;
            buf[vals..vals + 4].copy_from_slice(&(doff as u32).to_be_bytes());
            buf[vals + 4..vals + 8].copy_from_slice(&4u32.to_be_bytes());
            buf[vals + 8..vals + 12].copy_from_slice(&oa.to_be_bytes());
            buf[vals + 12..vals + 16].copy_from_slice(&sa.to_be_bytes());
            buf[vals + 16..vals + 20].copy_from_slice(&ob.to_be_bytes());
            buf[vals + 20..vals + 24].copy_from_slice(&sb.to_be_bytes());
            let digest: [u8; 32] = Sha256::digest(payload).into();
            buf[vals + 24..vals + 56].copy_from_slice(&digest);
            buf.extend_from_slice(&payload);
        }
        buf
    }

    #[test]
    fn registry_maps_are_well_formed() {
        for m in K230_MODEL_MAPS {
            assert!(m.verified, "{} must be evidence-pinned", m.key);
            assert!(!m.source.is_empty(), "{} needs an evidence source", m.key);
            // HW tags: every row except nano3 carries at least one held
            // package tag; the non-S Nano 3 has NO published stock package,
            // so its HW tag is a documented evidence gap, not an invention.
            if m.key != "nano3" {
                assert!(!m.hw_tags.is_empty(), "{} needs HW tags", m.key);
            }
            // No updatable slot may overlap the SPL pair or data region.
            assert!(
                !m.slots_touch_preserved_regions(),
                "{} has a slot overlapping the preserve-set",
                m.key
            );
            // Slots must be pairwise non-overlapping and sorted by offset.
            let mut slots: Vec<_> = m.slots.to_vec();
            slots.sort_by_key(|s| s.offset);
            for w in slots.windows(2) {
                assert!(w[0].end() <= w[1].offset, "{} slots overlap", m.key);
            }
            assert!(m.spl_pair[0].offset == 0 && m.spl_pair[1].offset == 0x80000);
        }
    }

    #[test]
    fn no_map_grants_authority() {
        // The registry itself carries no authority field — this test pins
        // the module posture: every plan has authority == false.
        let buf = build_package("N_MM1v1_X1", 0x500000);
        let pkg = K230OtaAupPackage::parse(&buf).unwrap();
        pkg.verify(&buf).unwrap();
        let plan = plan_write_from_aup(&pkg, model_map("nano3s").unwrap()).unwrap();
        assert!(!plan.authority);
        assert!(plan.fully_resolved);
        // 8 writes: uboot_a/b + env_a/b distinct, rtt/linux/rootfs/app
        // shared-target singletons (stock 3S semantics).
        assert_eq!(plan.writes.len(), 8);
        // Preserve-set: SPL pair (+ data when the model has one).
        let names: Vec<_> = plan.preserved.iter().map(|(n, _, _)| n.as_str()).collect();
        assert!(names.contains(&"spl_1") && names.contains(&"spl_2"));
    }

    #[test]
    fn package_parse_and_sha_roundtrip() {
        let buf = build_package("N_MM1v1_X1", 0x500000);
        let pkg = K230OtaAupPackage::parse(&buf).unwrap();
        assert_eq!(pkg.vendor, "canaan");
        assert_eq!(pkg.soc, "k230");
        assert_eq!(pkg.hw_tag, "N_MM1v1_X1");
        assert_eq!(pkg.sw_tag, "MM319");
        assert_eq!(pkg.items.len(), 6);
        assert_eq!(pkg.items[0].name, "uboot");
        pkg.verify(&buf).unwrap();
        // Corrupt one payload byte -> SHA mismatch naming the item.
        let mut bad = buf.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        let e = pkg.verify(&bad).unwrap_err();
        assert!(e.to_string().contains("SHA-256 mismatch"), "{e}");
    }

    #[test]
    fn rejects_bad_magic_and_foreign_soc() {
        let mut buf = build_package("N_MM1v1_X1", 0x500000);
        buf[0..4].copy_from_slice(&0x20u32.to_be_bytes());
        assert!(matches!(
            K230OtaAupPackage::parse(&buf),
            Err(K230InstallError::BadMagic)
        ));
        let mut k210 = build_package("N_MM1v1_X1", 0x500000);
        for (i, b) in b"k210".iter().enumerate() {
            k210[0x1C + i] = *b;
        }
        assert!(matches!(
            K230OtaAupPackage::parse(&k210),
            Err(K230InstallError::NotK230 { .. })
        ));
    }

    #[test]
    fn hw_tag_mismatch_refuses_plan() {
        // A Nano 3S-tagged package must never plan against the A15x map.
        let buf = build_package("N_MM1v1_X1", 0x500000);
        let pkg = K230OtaAupPackage::parse(&buf).unwrap();
        let e = plan_write_from_aup(&pkg, model_map("a15x").unwrap()).unwrap_err();
        assert!(e.to_string().contains("does not match"), "{e}");
    }

    #[test]
    fn foreign_target_refuses_plan() {
        // env slot moved to an offset absent from the nano3s map.
        let buf = build_package("N_MM1v1_X1", 0x900000);
        let pkg = K230OtaAupPackage::parse(&buf).unwrap();
        assert!(matches!(
            plan_write_from_aup(&pkg, model_map("nano3s").unwrap()),
            Err(K230InstallError::UnresolvedTargets)
        ));
    }

    #[test]
    fn a15x_package_shape_plans_fully() {
        // The A15x OTA shape: distinct A/B targets on all six records.
        let mut buf = build_package("KM1v2_X3_AC_LT", 0x500000);
        // Rewrite the record targets to the A15x positions (A and B fields:
        // vals+8/+12 = off_a/size_a, vals+16/+20 = off_b/size_b).
        let fix = |buf: &mut [u8], i: usize, oa: u32, sa: u32, ob: u32, sb: u32| {
            let vals = AUP_HDR_SIZE + i * AUP_ITEM_SIZE + 16;
            buf[vals + 8..vals + 12].copy_from_slice(&oa.to_be_bytes());
            buf[vals + 12..vals + 16].copy_from_slice(&sa.to_be_bytes());
            buf[vals + 16..vals + 20].copy_from_slice(&ob.to_be_bytes());
            buf[vals + 20..vals + 24].copy_from_slice(&sb.to_be_bytes());
        };
        fix(&mut buf, 2, 0x600000, 0x400000, 0xA00000, 0x400000); // rtt
        fix(&mut buf, 3, 0xE00000, 0x800000, 0x1600000, 0x800000); // linux
        fix(&mut buf, 4, 0x1E00000, 0x3000000, 0x4E00000, 0x3000000); // rootfs
        fix(&mut buf, 5, 0x7E00000, 0xE00000, 0x8C00000, 0xE00000); // app
                                                                    // Payloads are unchanged; SHAs still cover the same slices.
        let pkg = K230OtaAupPackage::parse(&buf).unwrap();
        pkg.verify(&buf).unwrap();
        let plan = plan_write_from_aup(&pkg, model_map("a15x").unwrap()).unwrap();
        assert_eq!(plan.writes.len(), 12); // six A + six distinct B slots
        let slot_names: Vec<_> = plan.writes.iter().map(|w| w.slot.as_str()).collect();
        for expect in [
            "rtt_a", "rtt_b", "linux_a", "linux_b", "rootfs_a", "rootfs_b", "app_a", "app_b",
        ] {
            assert!(slot_names.contains(&expect), "missing {expect}");
        }
    }

    #[test]
    fn held_version_lines_resolve() {
        // Exact tails from the held portal captures (values only; no
        // proprietary content — these are our own recorded telemetry).
        let nano3s_tail = "CGMiner=4.11.1,API=3.7,PROD=Avalon Nano3s,MODEL=Nano3s,HWTYPE=N_MM1v1_X1,SWTYPE=MM319,LVERSION=25061101_97e23a6,DNA=02010000b9d4c620,MAC=e0e1a93cecb4,UPAPI=2|";
        let id = DeviceIdentity::parse_version_tail(nano3s_tail).unwrap();
        assert_eq!(id.resolved_map, Some("nano3s"));
        assert!(!id.manage_only);
        assert_eq!(id.hwtype, "N_MM1v1_X1");
        assert_eq!(id.swtype, "MM319");

        let a1566_tail = "CGMiner=4.11.1,API=3.7,STM8=20.08.01,PROD=AvalonMiner 1566,MODEL=1566,HWTYPE=MM4v2_X3,SWTYPE=MM319,VERSION=24102886_25462b2_d8095f2,LOADER=d0d779de.00,DNA=02010000039c2c74,MAC=70069251c5c6,UPAPI=2|";
        let id = DeviceIdentity::parse_version_tail(a1566_tail).unwrap();
        // MM-prefixed HWTYPE with no pinned map row: manage-only, unresolved.
        assert_eq!(id.resolved_map, None);
        assert!(id.manage_only);

        // Missing HWTYPE fails closed.
        let e = DeviceIdentity::parse_version_tail("CGMiner=4.11.1,PROD=x,MODEL=y,SWTYPE=MM319")
            .unwrap_err();
        assert!(e.to_string().contains("HWTYPE"));
    }

    #[test]
    fn model_lookup_fail_closed() {
        let e = model_map("avalonq").unwrap_err();
        assert!(e.to_string().contains("avalonq"), "{e}");
        assert!(e.to_string().contains("nano3s"));
    }
}
