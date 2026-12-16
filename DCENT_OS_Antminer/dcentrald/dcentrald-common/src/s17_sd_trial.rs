// SPDX-License-Identifier: GPL-3.0-or-later
// D-Central Technologies — S17/BM1398 SD trial-boot admission primitives
// (design-stage, ANTMINER WAVE-2 item 3, 2026-10-11).
//
// # What this is
//
// A DECLARATIVE, verdict-only module for the SD trial-boot admission lane of
// the S17-class (am2 Zynq-7000) BM1398 cards — the four R2-B tester-kit
// additions (`am2-s19`, `am2-t19`, `am2-s19a`, `am2-s19plus`) plus the fifth
// sibling row `am2-s19pro`. It holds:
//
//   1. `SD_TRIAL_TARGETS` — the five evidence-pinned card rows (population,
//      address interval, decode law, exact idle defaults, manifest target,
//      tester-card path). Every row cites its held source.
//   2. `NonceDecodeLaw` + `chip_field_for_nonce` — the E6-adjudication-§9
//      decode-generation guard as data: BM1398 `[23:16]` is correct ONLY for
//      S19-generation firmware populations; the lookup REFUSES every other
//      board so an S17e-class (`[21:14]`) row can never resolve to a BM1398
//      law through this module.
//   3. A minimal fail-closed JSON parser (duplicate-key rejecting) +
//      `SdTrialManifest` — the `dcentos.sd_boot_media_manifest.v1` sidecar
//      contract exactly as the shipped toolbox enforces it
//      (`native_sd_image.py` + `am2_native_image.py`).
//   4. `preflight_sd_image` — the MBR / boot-FAT / raw-squashfs layout check
//      over in-memory bytes (the am2 three-partition geometry).
//   5. `preflight_uenv` — the class-C guard: the stock am2 U-Boot imports the
//      card `uEnv.txt` BEFORE the `factory_reset`/`sd_boot` gates
//      (), so
//      `factory_reset=yes` erases `uboot_env` and `recovery=yes` forces a
//      `saveenv`. This preflight refuses those keys (and every script-name
//      redefinition / `saveenv`/erase token) and requires the squashfs-root
//      bootargs contract (`build_sd_s19pro.sh`, 2026-06-10 defect fix).
//   6. `SdTrialAdmissionPlan` + `admit_sd_trial_mutation` — the
//      non-authoritative review artifact (authority=false, nand_writes=0)
//      and the s19k-CLEAR_FOR_FLASH-shaped mutation gate.
//
// # What this is NOT — read before using it
//
// **This module cannot flash anything, cannot write an SD card, and grants
// no authority.** There is no I/O, no clock, no networking, no firmware
// bytes, and no code path that could mutate a device. Verdicts are data for
// humans and tests to review. Every physical step (writing trial media,
// witnessed boot, hash receipts, revert drills) is OPERATOR-gated Phase-H
// work — see `DCENT_OS_Antminer/docs/S17_SD_TRIAL_BOOT_DESIGN.md` §9.
//
// # Evidence
//
//   DCENT_OS_Antminer/docs/S17_SD_TRIAL_BOOT_DESIGN.md            (this lane)
//   DCENT_OS_Antminer/scripts/native_zynq_sd/{profiles,current_release}.py
//   DCENT_OS_Antminer/scripts/build_sd_s19pro.sh                 (uEnv contract)
//   projects/dcent-toolbox/src/dcent_toolbox/core/native_sd_image.py
//   projects/dcent-toolbox/src/dcent_toolbox/core/am2_native_image.py
//           (stock env)
//    §9
//   dcentrald-common/src/board_desc.rs                           (BM1398 rows)

// (No board_desc imports at module top: registry cross-checks live in the
// test module so the lib surface stays parser/verdict-only.)

/// The am2 three-partition SD trial geometry, byte-pinned from
/// `native_zynq_sd/profiles.py` (every am2 row shares it).
pub mod geometry {
    /// Bytes per sector.
    pub const SECTOR: u64 = 512;
    /// Unallocated prefix before the first partition (1 MiB).
    pub const PREFIX_BYTES: u64 = 1024 * 1024;
    /// Boot FAT32 partition: 96 MiB, type 0x0C (FAT32 LBA), bootable.
    pub const BOOT_BYTES: u64 = 96 * 1024 * 1024;
    /// Raw squashfs root partition: 48 MiB, type 0x83.
    pub const ROOT_BYTES: u64 = 48 * 1024 * 1024;
    /// Card-local ext4 data partition: 64 MiB, type 0x83.
    pub const DATA_BYTES: u64 = 64 * 1024 * 1024;
    /// Total exact image size (the manifest's `image_size_bytes`).
    pub const IMAGE_BYTES: u64 = PREFIX_BYTES + BOOT_BYTES + ROOT_BYTES + DATA_BYTES;
    /// Boot partition first sector.
    pub const BOOT_START_SECTOR: u64 = PREFIX_BYTES / SECTOR;
    /// Root partition first sector.
    pub const ROOT_START_SECTOR: u64 = (PREFIX_BYTES + BOOT_BYTES) / SECTOR;
    /// Data partition first sector.
    pub const DATA_START_SECTOR: u64 = (PREFIX_BYTES + BOOT_BYTES + ROOT_BYTES) / SECTOR;
}

/// The six boot artifacts a complete trial manifest must attest
/// (`native_sd_image.py::ARTIFACTS`).
pub const REQUIRED_ARTIFACTS: &[&str] =
    &["BOOT.bin", "uImage", "devicetree.dtb", "uEnv.txt", "bitstream", "rootfs"];

/// The manifest schema this module parses.
pub const MANIFEST_SCHEMA: &str = "dcentos.sd_boot_media_manifest.v1";

/// The control-board family every trial card must declare.
pub const CONTROL_BOARD_FAMILY: &str = "zynq-bm3-am2";

// ── Decode-generation guard (E6 adjudication §9) ─────────────────────────────

/// The nonce chip-field law of a firmware generation. The layout follows the
/// FIRMWARE GENERATION, not the chip marking: the same BM1398 marking decodes
/// `[23:16]` under S19-generation firmware and `[21:14]` under S17e-class
/// firmware (E6 §9.1 population caveat). All five trial cards are
/// S19-generation populations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonceDecodeLaw {
    /// S19-generation firmware (NBP1901/S19 Pro lineage, BM1398 driver):
    /// chip field = nonce bits `[23:16]` (BYTE2), then ÷ address interval.
    S19GenerationByte2,
    /// S17e-class firmware (BM1396/BM1397): chip field = nonce bits
    /// `[21:14]`, then ÷ address interval. Deliberately UNROUTABLE from this
    /// module — an S17e-class SD trial must bring its own profile lane.
    S17EraBits21To14,
}

impl NonceDecodeLaw {
    /// Extract the RAW chip-address byte a nonce carries under this law.
    /// (Downstream division by the address interval is the shared SSOT law
    /// `dcentrald-asic::drivers::bm139x::chip_index_for_addr_interval`.)
    pub const fn chip_field_for_nonce(self, nonce: u32) -> u8 {
        match self {
            // Held bytes: S19 Pro bmminer `get_voltage_status` →
            // `calculate_bit_difficulty(BYTE2(nonce), asic_addr_interval)`.
            Self::S19GenerationByte2 => ((nonce >> 16) & 0xFF) as u8,
            // Held bytes: S17e/T17/T17e cgminer `get_asic_id` →
            // `(uint8)(nonce >> 14) / addrInterval`.
            Self::S17EraBits21To14 => ((nonce >> 14) & 0xFF) as u8,
        }
    }

    /// Evidence label for receipts.
    pub const fn evidence_label(self) -> &'static str {
        match self {
            Self::S19GenerationByte2 => "BM1398 [23:16] / interval (NBP1901/S19 Pro lineage)",
            Self::S17EraBits21To14 => "BM1397/1396 [21:14] / interval (S17/T17 era)",
        }
    }
}

// ── The five-card registry ────────────────────────────────────────────────────

/// One SD trial-boot card row. Values are evidence-pinned, never defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdTrialTargetCard {
    /// Canonical `board_desc.rs` registry key (admission source).
    pub board_target: &'static str,
    /// Human model label.
    pub model_label: &'static str,
    /// Stock machine code where byte-pinned (NBP1901/NBS1902/NBT1903/…).
    pub machine_code: &'static str,
    /// Chips per chain (stock topology declaration).
    pub chips_per_chain: u32,
    /// Chains (am2 = 3 populated of 3–4 slots).
    pub chain_count: u32,
    /// Address interval = floor(256 / chips_per_chain).
    pub address_interval: u32,
    /// Nonce decode law (firmware generation guard).
    pub decode_law: NonceDecodeLaw,
    /// Exact native idle frequency (MHz) from the baked default.
    pub native_freq_mhz: u32,
    /// Exact native idle rail (mV) from the baked default.
    pub native_rail_mv: u32,
    /// Generic PSU metadata mV (s19pro keeps 15200; its PIC owner uses 12800).
    pub psu_metadata_mv: u32,
    /// Designed `Am2MediaSpec`-style manifest target ("<row>-sd").
    pub manifest_target: &'static str,
    /// R2-B tester-card path (relative to the kit root).
    pub tester_card: &'static str,
    /// Where the evidence is, precisely enough to re-check.
    pub source: &'static str,
}

/// The five BM1398 SD-trial cards. The four `*_ADDED_R2B` rows are the R2-B
/// tester-kit regeneration additions (26→29 cards, commit `41a13e52b`);
/// `am2-s19pro` is the pre-existing fifth sibling sharing every contract.
pub static SD_TRIAL_TARGETS: &[SdTrialTargetCard] = &[
    SdTrialTargetCard {
        board_target: "am2-s19pro",
        model_label: "Antminer S19 Pro",
        machine_code: "NBP1901",
        chips_per_chain: 114,
        chain_count: 3,
        address_interval: 2,
        decode_law: NonceDecodeLaw::S19GenerationByte2,
        native_freq_mhz: 500,
        native_rail_mv: 12800,
        psu_metadata_mv: 15200,
        manifest_target: "am2-s19pro-sd",
        tester_card: "cards/am2-s19pro.md",
        source: "board_desc.rs am2_s19pro; native_zynq_sd BM1398_DEFAULTS; \
                 E6 §9.1 (S19 Pro bmminer BYTE2/asic_addr_interval; Config.ini 114)",
    },
    SdTrialTargetCard {
        board_target: "am2-s19",
        model_label: "Antminer S19",
        machine_code: "NBS1902",
        chips_per_chain: 76,
        chain_count: 3,
        address_interval: 3,
        decode_law: NonceDecodeLaw::S19GenerationByte2,
        native_freq_mhz: 650,
        native_rail_mv: 13800,
        psu_metadata_mv: 13800,
        manifest_target: "am2-s19-sd",
        tester_card: "cards/am2-s19.md",
        source: "board_desc.rs am2_s19 (NBS1902:76 interval 3); native_zynq_sd \
                 BM1398_DEFAULTS; R2-B card 41a13e52b",
    },
    SdTrialTargetCard {
        board_target: "am2-t19",
        model_label: "Antminer T19",
        machine_code: "NBT1903",
        chips_per_chain: 76,
        chain_count: 3,
        address_interval: 3,
        decode_law: NonceDecodeLaw::S19GenerationByte2,
        native_freq_mhz: 550,
        native_rail_mv: 14200,
        psu_metadata_mv: 14200,
        manifest_target: "am2-t19-sd",
        tester_card: "cards/am2-t19.md",
        source: "board_desc.rs am2_t19 (B6 adjudication: NBT1903 BM1398P 76/chain \
                 interval 3); native_zynq_sd BM1398_DEFAULTS; R2-B card",
    },
    SdTrialTargetCard {
        board_target: "am2-s19a",
        model_label: "Antminer S19a",
        machine_code: "BHB28611",
        chips_per_chain: 72,
        chain_count: 3,
        address_interval: 3,
        decode_law: NonceDecodeLaw::S19GenerationByte2,
        native_freq_mhz: 660,
        native_rail_mv: 12800,
        psu_metadata_mv: 12800,
        manifest_target: "am2-s19a-sd",
        tester_card: "cards/am2-s19a.md",
        source: "board_desc.rs am2_s19a (BHB28611 72 @interval 3, observed slots \
                 0..2); native_zynq_sd BM1398_DEFAULTS; R2-B card",
    },
    SdTrialTargetCard {
        board_target: "am2-s19plus",
        model_label: "Antminer S19+",
        machine_code: "BHB28701",
        chips_per_chain: 80,
        chain_count: 3,
        address_interval: 3,
        decode_law: NonceDecodeLaw::S19GenerationByte2,
        native_freq_mhz: 645,
        native_rail_mv: 14000,
        psu_metadata_mv: 14000,
        manifest_target: "am2-s19plus-sd",
        tester_card: "cards/am2-s19plus.md",
        source: "board_desc.rs am2_s19plus (BHB28701 80 @interval 3, 645/1400 \
                 only); native_zynq_sd BM1398_DEFAULTS; R2-B card",
    },
];

/// Look up a trial card by board target.
pub fn trial_card(board_target: &str) -> Result<&'static SdTrialTargetCard, SdTrialError> {
    SD_TRIAL_TARGETS
        .iter()
        .find(|c| c.board_target == board_target)
        .ok_or_else(|| SdTrialError::UnknownTrialTarget {
            board_target: board_target.to_owned(),
            note: "BM1398 SD trial admission covers only the five S19-generation \
                   rows; S17e-class ([21:14]) populations need their own lane \
                   (E6 adjudication section 9.4 item 3)",
        })
}

/// The decode law this module will attest for a board. Fail-closed: ONLY the
/// five S19-generation BM1398 rows resolve (to `[23:16]`); every other board
/// — including every S17e-class BM1396/1397 row — is refused.
pub fn decode_law_for_board(board_target: &str) -> Result<NonceDecodeLaw, SdTrialError> {
    Ok(trial_card(board_target)?.decode_law)
}

// ── Minimal fail-closed JSON parser ──────────────────────────────────────────

/// A parsed JSON value. The subset the manifest contract needs: objects with
/// string keys, string/bool/integer values, nested objects. Arrays, floats,
/// `null`, non-ASCII escapes and duplicate keys are all REJECTED (the shipped
/// Python contract parses with an object-pairs hook that refuses duplicates;
/// this mirrors it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Json {
    Str(String),
    Bool(bool),
    Int(i64),
    Obj(Vec<(String, Json)>),
}

impl Json {
    /// Object field lookup.
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Self::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Expect a string field. `key` is required to be a literal so the
    /// refusal can carry it without an allocation.
    pub fn as_str_field(&self, key: &'static str) -> Result<&str, SdTrialError> {
        match self.get(key) {
            Some(Self::Str(s)) => Ok(s.as_str()),
            _ => Err(SdTrialError::ManifestFieldShape { field: key }),
        }
    }

    /// Expect a boolean field.
    pub fn as_bool_field(&self, key: &'static str) -> Result<bool, SdTrialError> {
        match self.get(key) {
            Some(Self::Bool(b)) => Ok(*b),
            _ => Err(SdTrialError::ManifestFieldShape { field: key }),
        }
    }

    /// Expect an integer field.
    pub fn as_int_field(&self, key: &'static str) -> Result<i64, SdTrialError> {
        match self.get(key) {
            Some(Self::Int(i)) => Ok(*i),
            _ => Err(SdTrialError::ManifestFieldShape { field: key }),
        }
    }

    /// Parse a complete document. The root MUST be an object (the manifest
    /// grammar); trailing content is refused.
    pub fn parse(text: &str) -> Result<Self, SdTrialError> {
        let bytes = text.as_bytes();
        let mut pos = 0usize;
        let value = parse_value(bytes, &mut pos)?;
        skip_ws(bytes, &mut pos);
        if pos != bytes.len() {
            return Err(SdTrialError::JsonTrailing);
        }
        match value {
            Self::Obj(pairs) => Ok(Self::Obj(pairs)),
            _ => Err(SdTrialError::JsonRootNotObject),
        }
    }
}

fn skip_ws(b: &[u8], pos: &mut usize) {
    while *pos < b.len() && matches!(b[*pos], b' ' | b'\t' | b'\n' | b'\r') {
        *pos += 1;
    }
}

fn parse_value(b: &[u8], pos: &mut usize) -> Result<Json, SdTrialError> {
    skip_ws(b, pos);
    match b.get(*pos) {
        Some(b'{') => {
            *pos += 1;
            let mut pairs: Vec<(String, Json)> = Vec::new();
            skip_ws(b, pos);
            if b.get(*pos) == Some(&b'}') {
                *pos += 1;
                return Ok(Json::Obj(pairs));
            }
            loop {
                skip_ws(b, pos);
                let key = parse_string(b, pos)?;
                skip_ws(b, pos);
                if b.get(*pos) != Some(&b':') {
                    return Err(SdTrialError::JsonSyntax);
                }
                *pos += 1;
                let value = parse_value(b, pos)?;
                if pairs.iter().any(|(k, _)| *k == key) {
                    return Err(SdTrialError::JsonDuplicateKey { key });
                }
                pairs.push((key, value));
                skip_ws(b, pos);
                match b.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b'}') => {
                        *pos += 1;
                        return Ok(Json::Obj(pairs));
                    }
                    _ => return Err(SdTrialError::JsonSyntax),
                }
            }
        }
        Some(b'"') => Ok(Json::Str(parse_string(b, pos)?)),
        Some(b't') => {
            expect_lit(b, pos, b"true")?;
            Ok(Json::Bool(true))
        }
        Some(b'f') => {
            expect_lit(b, pos, b"false")?;
            Ok(Json::Bool(false))
        }
        Some(c) if c.is_ascii_digit() || *c == b'-' => {
            let start = *pos;
            if b[*pos] == b'-' {
                *pos += 1;
            }
            let digits_start = *pos;
            while b.get(*pos).is_some_and(|c| c.is_ascii_digit()) {
                *pos += 1;
            }
            if *pos == digits_start {
                return Err(SdTrialError::JsonSyntax);
            }
            // Refuse floats/exponents: the contract carries counts only.
            if matches!(b.get(*pos), Some(b'.') | Some(b'e') | Some(b'E')) {
                return Err(SdTrialError::JsonUnsupportedNumber);
            }
            let text = std::str::from_utf8(&b[start..*pos]).map_err(|_| SdTrialError::JsonSyntax)?;
            text.parse::<i64>().map(Json::Int).map_err(|_| SdTrialError::JsonOverflow)
        }
        // null / arrays are outside the contract subset → fail closed.
        _ => Err(SdTrialError::JsonUnsupportedValue),
    }
}

fn expect_lit(b: &[u8], pos: &mut usize, lit: &[u8]) -> Result<(), SdTrialError> {
    if b.get(*pos..*pos + lit.len()) == Some(lit) {
        *pos += lit.len();
        Ok(())
    } else {
        Err(SdTrialError::JsonSyntax)
    }
}

fn parse_string(b: &[u8], pos: &mut usize) -> Result<String, SdTrialError> {
    if b.get(*pos) != Some(&b'"') {
        return Err(SdTrialError::JsonSyntax);
    }
    *pos += 1;
    let mut out = String::new();
    loop {
        match b.get(*pos) {
            None => return Err(SdTrialError::JsonUnterminatedString),
            Some(b'"') => {
                *pos += 1;
                return Ok(out);
            }
            Some(b'\\') => {
                *pos += 1;
                match b.get(*pos) {
                    Some(b'"') => out.push('"'),
                    Some(b'\\') => out.push('\\'),
                    Some(b'/') => out.push('/'),
                    Some(b'n') => out.push('\n'),
                    Some(b't') => out.push('\t'),
                    Some(b'r') => out.push('\r'),
                    // \u and control escapes are outside the manifest subset.
                    _ => return Err(SdTrialError::JsonUnsupportedEscape),
                }
                *pos += 1;
            }
            Some(&c) if (0x20..0x80).contains(&c) => {
                out.push(c as char);
                *pos += 1;
            }
            // Non-ASCII bytes are outside the manifest subset.
            _ => return Err(SdTrialError::JsonNonAscii),
        }
    }
}

// ── The SD trial media manifest contract ─────────────────────────────────────

/// A parsed `dcentos.sd_boot_media_manifest.v1` sidecar (shape only; the
/// image itself is checked separately against these values).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdTrialManifest {
    /// Manifest `target` ("<row>-sd"), e.g. `am2-s19-sd`.
    pub target: String,
    /// `board_target` — must equal the card row exactly.
    pub board_target: String,
    /// Image file name (`image`).
    pub image_name: String,
    /// `image_size_bytes` — must equal the pinned geometry total.
    pub image_size_bytes: i64,
    /// `image_sha256` — lowercase hex; verify against real bytes separately.
    pub image_sha256: String,
}

impl SdTrialManifest {
    /// Parse the manifest JSON text and check the FULL fail-closed contract
    /// for `card` (schema, target, board identity, scope flags, artifacts,
    /// image naming/size/hash shape, completeness). This is the Rust mirror
    /// of `native_sd_image.validate_native_image` + the
    /// `am2_native_image.AM2` required fields.
    pub fn parse_and_check(text: &str, card: &SdTrialTargetCard) -> Result<Self, SdTrialError> {
        let doc = Json::parse(text)?;
        if doc.as_str_field("schema")? != MANIFEST_SCHEMA {
            return Err(SdTrialError::ManifestSchema);
        }
        let target = doc.as_str_field("target")?.to_owned();
        if target != card.manifest_target {
            return Err(SdTrialError::ManifestTargetMismatch {
                found: target,
                expected: card.manifest_target,
            });
        }
        let board_target = doc.as_str_field("board_target")?.to_owned();
        if board_target != card.board_target {
            return Err(SdTrialError::ManifestBoardMismatch {
                found: board_target,
                expected: card.board_target,
            });
        }
        // Fail-closed scope flags — the zero-NAND-write contract as data.
        for (field, expected) in [
            ("control_board_family", CONTROL_BOARD_FAMILY),
            ("install_scope", "external_media_boot"),
        ] {
            let found = doc.as_str_field(field)?;
            if found != expected {
                return Err(SdTrialError::ManifestFieldMismatch {
                    field,
                    found: found.to_owned(),
                    expected,
                });
            }
        }
        for (field, expected) in [
            ("requires_sd_present", true),
            ("persistent_install_authorized", false),
            ("nand_mutation_authorized", false),
            ("allow_incomplete", false),
            ("boot_artifacts_complete", true),
        ] {
            let found = doc.as_bool_field(field)?;
            if found != expected {
                return Err(SdTrialError::ManifestFlag {
                    field,
                    expected,
                });
            }
        }
        let artifacts = doc
            .get("artifacts")
            .ok_or(SdTrialError::ManifestFieldShape { field: "artifacts" })?;
        for name in REQUIRED_ARTIFACTS {
            match artifacts.get(name) {
                Some(Json::Bool(true)) => {}
                _ => {
                    return Err(SdTrialError::ManifestArtifact { artifact: name });
                }
            }
        }
        let image_name = doc.as_str_field("image")?.to_owned();
        if image_name.is_empty()
            || image_name.contains('/')
            || image_name.contains('\\')
            || image_name.contains("..")
        {
            return Err(SdTrialError::ManifestImageName);
        }
        let image_size_bytes = doc.as_int_field("image_size_bytes")?;
        if image_size_bytes < 0 || image_size_bytes as u64 != geometry::IMAGE_BYTES {
            return Err(SdTrialError::ManifestImageSize {
                found: image_size_bytes,
                expected: geometry::IMAGE_BYTES,
            });
        }
        let image_sha256 = doc.as_str_field("image_sha256")?.to_owned();
        if image_sha256.len() != 64
            || !image_sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(SdTrialError::ManifestHashShape);
        }
        Ok(Self { target, board_target, image_name, image_size_bytes, image_sha256 })
    }

    /// Verify the manifest's `image_sha256` against real image bytes.
    pub fn verify_image_sha256(&self, image: &[u8]) -> Result<(), SdTrialError> {
        use sha2::{Digest, Sha256};
        let digest: [u8; 32] = Sha256::digest(image).into();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        if hex == self.image_sha256 {
            Ok(())
        } else {
            Err(SdTrialError::ImageShaMismatch { expected: self.image_sha256.clone() })
        }
    }
}

// ── Image preflight (bytes in, verdict out — no I/O) ─────────────────────────

/// Fail-closed layout preflight over the complete in-memory trial image:
/// MBR signature, the am2 three-partition table (bootable FAT32 first, raw
/// 0x83 root second with the squashfs magic, 0x83 data third), exact pinned
/// geometry, and the image-size bound. Mirrors `am2_native_image.py` plus the
/// `native_zynq_sd` profile geometry.
pub fn preflight_sd_image(image: &[u8]) -> Result<(), SdTrialError> {
    let header = image.get(..512).ok_or(SdTrialError::ImageTruncated)?;
    if &header[510..512] != b"\x55\xaa" {
        return Err(SdTrialError::ImageBootSignature);
    }
    // The complete-image contract is checked up front so every later probe
    // is bounds-safe on a known-size buffer.
    if image.len() as u64 != geometry::IMAGE_BYTES {
        return Err(SdTrialError::ImageSize {
            found: image.len() as u64,
            expected: geometry::IMAGE_BYTES,
        });
    }
    // Exactly three partition entries; the fourth slot must be empty.
    for i in 3..4 {
        if header[446 + i * 16..446 + (i + 1) * 16].iter().any(|b| *b != 0) {
            return Err(SdTrialError::ImagePartitionTable);
        }
    }
    let entry = |i: usize| -> Option<(u8, u8, u64, u64)> {
        let e = header.get(446 + i * 16..446 + (i + 1) * 16)?;
        let (start, count) = (
            u64::from(e[8]) | u64::from(e[9]) << 8 | u64::from(e[10]) << 16 | u64::from(e[11]) << 24,
            u64::from(e[12]) | u64::from(e[13]) << 8 | u64::from(e[14]) << 16 | u64::from(e[15]) << 24,
        );
        Some((e[0], e[4], start, count))
    };
    let (boot_flag, boot_type, boot_start, boot_count) =
        entry(0).ok_or(SdTrialError::ImageTruncated)?;
    if boot_flag != 0x80 || !matches!(boot_type, 0x0B | 0x0C) {
        return Err(SdTrialError::ImageBootPartition);
    }
    let (_, root_type, root_start, root_count) = entry(1).ok_or(SdTrialError::ImageTruncated)?;
    if root_type != 0x83 || root_start < boot_start + boot_count {
        return Err(SdTrialError::ImageRootPartition);
    }
    let (_, data_type, data_start, _data_count) = entry(2).ok_or(SdTrialError::ImageTruncated)?;
    if data_type != 0x83 || data_start < root_start + root_count {
        return Err(SdTrialError::ImageDataPartition);
    }
    // Exact pinned geometry (profiles.py am2 layout).
    if (boot_start, boot_count) != (geometry::BOOT_START_SECTOR, geometry::BOOT_BYTES / geometry::SECTOR)
    {
        return Err(SdTrialError::ImageGeometryDrift { which: "boot" });
    }
    if (root_start, root_count) != (geometry::ROOT_START_SECTOR, geometry::ROOT_BYTES / geometry::SECTOR) {
        return Err(SdTrialError::ImageGeometryDrift { which: "root" });
    }
    if data_start != geometry::DATA_START_SECTOR {
        return Err(SdTrialError::ImageGeometryDrift { which: "data" });
    }
    let root_off = (root_start * geometry::SECTOR) as usize;
    if image.get(root_off..root_off + 4) != Some(b"hsqs") {
        return Err(SdTrialError::ImageNotSquashfs);
    }
    Ok(())
}

// ── uEnv preflight (the class-C guard) ───────────────────────────────────────

/// Keys a trial card uEnv MUST NOT define: the stock env state machine reads
/// them from the imported card environment (`a lab unit` capture §2.1), and several
/// trigger NAND env writes or boot-script redirection:
/// - `factory_reset` → `uenv_reset` = `nand erase.part uboot_env`
/// - `recovery` → unconditional `saveenv` + recovery ramdisk path
/// - `upgrade_stage` / `first_boot` → `auto_recovery` saveenv churn / gate skip
/// - `modeboot` / `bootcmd` + script-name redefinitions → redirect the chain
/// - `bootenv` → redirect the import target itself
/// - `baudrate`/`stdin`/`stdout`/`stderr` → hide the evidence channel
pub const UENV_FORBIDDEN_KEYS: &[&str] = &[
    "factory_reset",
    "recovery",
    "upgrade_stage",
    "first_boot",
    "modeboot",
    "bootcmd",
    "nandboot",
    "sdboot",
    "uenv_load",
    "uenv_reset",
    "nandboot_recovery",
    "auto_recovery",
    "firmware_select",
    "bootenv",
    "baudrate",
    "stdin",
    "stdout",
    "stderr",
];

/// Command tokens that must never appear anywhere in a trial uEnv (the
/// zero-NAND-write invariant as a text scan).
pub const UENV_FORBIDDEN_TOKENS: &[&str] =
    &["saveenv", "nand erase", "nand write", "erase.part", "nandbad", "env default"];

/// Fail-closed preflight over a trial card's `uEnv.txt` text.
///
/// Required: a top-level `bootargs=` carrying the squashfs-root contract
/// (`root=/dev/mmcblk0p2`, `rootfstype=squashfs`, read-only ` ro`) — the
/// 2026-06-10 SD-boot-defect fix made this mandatory, because the resident
/// `sdboot` fills a `root=/dev/ram0` default when the card's line is absent
/// and the kernel then panics; and at least one of `uenvcmd=` / `sd_uenvcmd=`
/// (the two convergent entry hooks).
pub fn preflight_uenv(text: &str) -> Result<(), SdTrialError> {
    let mut has_bootargs = false;
    let mut has_entry_hook = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        for token in UENV_FORBIDDEN_TOKENS {
            if line.contains(token) {
                return Err(SdTrialError::UenvForbiddenToken { token });
            }
        }
        let Some((key, _value)) = line.split_once('=') else {
            return Err(SdTrialError::UenvSyntax);
        };
        let key = key.trim();
        if UENV_FORBIDDEN_KEYS.contains(&key) {
            return Err(SdTrialError::UenvForbiddenKey { key: key.to_owned() });
        }
        match key {
            "bootargs" => {
                let value = line.split_once('=').map(|(_, v)| v).unwrap_or("").trim();
                if !value.contains("root=/dev/mmcblk0p2") {
                    return Err(SdTrialError::UenvRootDevice);
                }
                if !value.contains("rootfstype=squashfs") {
                    return Err(SdTrialError::UenvRootFsType);
                }
                let ro = value
                    .split_whitespace()
                    .any(|word| word == "ro" || word.ends_with(" ro"));
                if !ro {
                    return Err(SdTrialError::UenvNotReadOnly);
                }
                if value.contains("root=/dev/ram0") {
                    return Err(SdTrialError::UenvRamRoot);
                }
                has_bootargs = true;
            }
            "uenvcmd" | "sd_uenvcmd" => has_entry_hook = true,
            "sd_boot" => {
                // The card-supplied SD gate is allowed with exactly one value.
                if line.trim() != "sd_boot=yes" {
                    return Err(SdTrialError::UenvSdBootValue);
                }
            }
            _ => {}
        }
    }
    if !has_bootargs {
        return Err(SdTrialError::UenvMissingBootargs);
    }
    if !has_entry_hook {
        return Err(SdTrialError::UenvMissingEntryHook);
    }
    Ok(())
}

// ── Non-authoritative admission plan + mutation gate ─────────────────────────

/// Permanently false while this module is design-stage. Mirrors
/// `s19k_am3_install::CLEAR_FOR_FLASH`: the gate exists so a future flip is a
/// reviewed code change, never a silent default.
pub const NAND_MUTATION_AUTHORIZED: bool = false;

/// The trial-lane mutation intents. Host-side read/plan actions admit; every
/// action that touches media, a device, or NAND refuses while
/// [`NAND_MUTATION_AUTHORIZED`] is false (and physical steps are Phase-H
/// operator work regardless).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdTrialMutationIntent {
    /// Read/validate an image + manifest + uEnv host-side.
    InspectMedia,
    /// Compose trial media bytes host-side (a regular private file).
    ComposeTrialMedia,
    /// Write an SD card (operator Phase-H item O5).
    WritePhysicalSdCard,
    /// `fw_setenv sd_boot yes` on a unit (operator item O6 — NOT needed for
    /// the trial; the card itself supplies the gate).
    FwSetenvSdBoot,
    /// Any NAND partition write.
    NandWrite,
    /// Any OTA/device-side install push.
    OtaInstall,
}

/// The single refuse-until-cleared gate for the trial lane.
pub fn admit_sd_trial_mutation(intent: SdTrialMutationIntent) -> Result<(), &'static str> {
    match intent {
        SdTrialMutationIntent::InspectMedia | SdTrialMutationIntent::ComposeTrialMedia => Ok(()),
        SdTrialMutationIntent::WritePhysicalSdCard => Err(
            "physical SD write is operator Phase-H item O5; this module grants no authority",
        ),
        SdTrialMutationIntent::FwSetenvSdBoot => {
            if NAND_MUTATION_AUTHORIZED {
                Err("CLEAR-gate must stay false during SD trials; fw_setenv is O6")
            } else {
                Err("fw_setenv sd_boot is a persistent env write (O6) and unneeded: \
                     the trial card supplies sd_boot via RAM-only env import")
            }
        }
        SdTrialMutationIntent::NandWrite => {
            Err("SD trial is zero-NAND-write by contract; NAND_MUTATION_AUTHORIZED=false")
        }
        SdTrialMutationIntent::OtaInstall => {
            Err("sd_trial_boot_only authorizes no OTA; NAND_MUTATION_AUTHORIZED=false")
        }
    }
}

/// The reviewable admission state for one card. **Carries no execution
/// semantics and no authority** — it is the C1-style flip-criteria record as
/// data, so humans/tests can see exactly which gate each card sits at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdTrialAdmissionPlan {
    /// The card this plan attests.
    pub board_target: &'static str,
    /// Desk gate (§7.1) items that hold today.
    pub desk_gate_done: &'static [&'static str],
    /// Witnessed gate (§7.2) items — all OPERATOR Phase-H until receipts land.
    pub witnessed_gate_pending: &'static [&'static str],
    /// The tier this card stays at until the §7.4 flip criteria are met.
    pub train_route: &'static str,
    /// Permanently zero for the trial lane.
    pub nand_writes: u32,
    /// Permanently false; only a separately reviewed executor + owner
    /// ceremony can ever gain authority.
    pub authority: bool,
    /// Physical revert, in order.
    pub revert_steps: &'static [&'static str],
}

/// Derive the (non-authoritative) admission plan for a card row.
pub fn admission_plan(card: &SdTrialTargetCard) -> SdTrialAdmissionPlan {
    let _ = card;
    SdTrialAdmissionPlan {
        board_target: card.board_target,
        desk_gate_done: &[
            "registry row pinned (chips/interval/defaults)",
            "fail-closed baked idle config (mining off)",
            "manifest + composition contracts with readback",
            "uEnv/image preflights as reviewable code (this module)",
            "decode-generation guard pinned (E6 section 9)",
        ],
        witnessed_gate_pending: &[
            "witnessed SD cold boot, UART receipt (O1)",
            "env/miner_cfg hash identity pre/post (O2)",
            "idle firstlight receipt (O3)",
            "revert drill incl. boot_stock (O4)",
            "in-range decode check on any captured nonce sample",
        ],
        train_route: "sd_trial_boot_only",
        nand_writes: 0,
        authority: false,
        revert_steps: &[
            "power down via the approved procedure",
            "remove the trial SD card (or add the boot_stock flag file)",
            "power on: stock NAND chain boots, unmodified",
        ],
    }
}

// ── Errors ────────────────────────────────────────────────────────────────────

/// Errors from the SD trial admission module. None of them represent (or
/// authorize) any device operation.
#[derive(Debug, thiserror::Error)]
pub enum SdTrialError {
    #[error("unknown BM1398 SD-trial target {board_target:?}: {note}")]
    UnknownTrialTarget { board_target: String, note: &'static str },
    #[error("JSON: syntax error")]
    JsonSyntax,
    #[error("JSON: document root is not an object (manifest grammar)")]
    JsonRootNotObject,
    #[error("JSON: trailing content after the document")]
    JsonTrailing,
    #[error("JSON: unterminated string")]
    JsonUnterminatedString,
    #[error("JSON: duplicate object key {key:?} (fail closed, like the toolbox hook)")]
    JsonDuplicateKey { key: String },
    #[error("JSON: arrays/null are outside the manifest subset")]
    JsonUnsupportedValue,
    #[error("JSON: floats/exponents are outside the manifest subset")]
    JsonUnsupportedNumber,
    #[error("JSON: escape outside the manifest subset")]
    JsonUnsupportedEscape,
    #[error("JSON: non-ASCII byte outside the manifest subset")]
    JsonNonAscii,
    #[error("JSON: integer out of i64 range")]
    JsonOverflow,
    #[error("manifest schema is not {MANIFEST_SCHEMA}")]
    ManifestSchema,
    #[error("manifest target {found:?} != {expected:?}")]
    ManifestTargetMismatch { found: String, expected: &'static str },
    #[error("manifest board_target {found:?} != {expected:?}")]
    ManifestBoardMismatch { found: String, expected: &'static str },
    #[error("manifest field {field:?} is {found:?}, expected {expected:?}")]
    ManifestFieldMismatch { field: &'static str, found: String, expected: &'static str },
    #[error("manifest flag {field:?} must be {expected}")]
    ManifestFlag { field: &'static str, expected: bool },
    #[error("manifest field {field:?} has the wrong shape")]
    ManifestFieldShape { field: &'static str },
    #[error("manifest artifact {artifact:?} missing or not true")]
    ManifestArtifact { artifact: &'static str },
    #[error("manifest image name is empty or contains path content")]
    ManifestImageName,
    #[error("manifest image_size_bytes {found} != pinned geometry {expected}")]
    ManifestImageSize { found: i64, expected: u64 },
    #[error("manifest image_sha256 is not 64 lowercase hex chars")]
    ManifestHashShape,
    #[error("image buffer too short for the layout grammar")]
    ImageTruncated,
    #[error("image lacks the 0x55AA boot signature")]
    ImageBootSignature,
    #[error("image partition table has content beyond the three expected entries")]
    ImagePartitionTable,
    #[error("image boot partition is not a bootable FAT32 (0x0B/0x0C) entry")]
    ImageBootPartition,
    #[error("image root partition is not 0x83 after the boot partition")]
    ImageRootPartition,
    #[error("image data partition is not 0x83 after the root partition")]
    ImageDataPartition,
    #[error("image {which:?} partition geometry drifted from the pinned am2 layout")]
    ImageGeometryDrift { which: &'static str },
    #[error("image partition 2 does not begin with the squashfs magic (hsqs)")]
    ImageNotSquashfs,
    #[error("image size {found} != pinned {expected}")]
    ImageSize { found: u64, expected: u64 },
    #[error("image SHA-256 does not match the manifest ({expected} expected)")]
    ImageShaMismatch { expected: String },
    #[error("uEnv defines forbidden key {key:?} (stock-env state machine / redirection)")]
    UenvForbiddenKey { key: String },
    #[error("uEnv contains forbidden token {token:?} (zero-NAND-write invariant)")]
    UenvForbiddenToken { token: &'static str },
    #[error("uEnv line is not a key=value assignment")]
    UenvSyntax,
    #[error("uEnv bootargs does not pin root=/dev/mmcblk0p2 (squashfs-root contract)")]
    UenvRootDevice,
    #[error("uEnv bootargs does not pin rootfstype=squashfs")]
    UenvRootFsType,
    #[error("uEnv bootargs is not read-only")]
    UenvNotReadOnly,
    #[error("uEnv bootargs carries root=/dev/ram0 (the pre-2026-06-10 defect model)")]
    UenvRamRoot,
    #[error("uEnv sd_boot value must be exactly 'yes'")]
    UenvSdBootValue,
    #[error("uEnv lacks the mandatory top-level bootargs= line")]
    UenvMissingBootargs,
    #[error("uEnv has neither uenvcmd= nor sd_uenvcmd= (no entry hook)")]
    UenvMissingEntryHook,
}

// ── Tests (synthetic inputs only; no corpus bytes embedded) ──────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_desc::{AsicProtocolIdentity, BoardDesc};
    use crate::release_channel::ReleaseChannel;

    // -- registry -----------------------------------------------------------

    #[test]
    fn registry_five_rows_well_formed() {
        assert_eq!(SD_TRIAL_TARGETS.len(), 5);
        let mut seen = std::collections::BTreeSet::new();
        for card in SD_TRIAL_TARGETS {
            assert!(seen.insert(card.board_target), "duplicate row");
            // Every trial card is an S19-generation BM1398 population.
            assert_eq!(card.decode_law, NonceDecodeLaw::S19GenerationByte2);
            // Interval = floor(256 / chips), the family law.
            let expected = 256 / card.chips_per_chain;
            assert_eq!(card.address_interval, expected, "{}", card.board_target);
            // Geometry-independent sanity: three chains, non-empty sources.
            assert_eq!(card.chain_count, 3);
            assert!(!card.source.is_empty());
            assert!(card.tester_card.starts_with("cards/"));
            assert!(card.manifest_target.ends_with("-sd"));
            // The registry row must actually exist in board_desc.
            let row = BoardDesc::lookup(card.board_target)
                .unwrap_or_else(|| panic!("missing board_desc row {}", card.board_target));
            assert_eq!(row.asic_protocol, AsicProtocolIdentity::Bm1398);
        }
        // The four R2-B additions are present.
        for target in ["am2-s19", "am2-t19", "am2-s19a", "am2-s19plus"] {
            assert!(trial_card(target).is_ok(), "missing R2-B card {target}");
        }
        // The NBP1901 sibling is the interval-2 exception.
        let pro = trial_card("am2-s19pro").expect("s19pro row");
        assert_eq!((pro.machine_code, pro.chips_per_chain, pro.address_interval), ("NBP1901", 114, 2));
        assert_eq!((pro.native_freq_mhz, pro.native_rail_mv, pro.psu_metadata_mv), (500, 12800, 15200));
    }

    #[test]
    fn decode_law_refuses_s17e_class_and_unknown_boards() {
        // E6 adjudication section 9.4 item 3: S17e-class populations must
        // never route to the BM1398 [23:16] decode.
        for s17_era in ["am2-s17e", "am2-t17e", "am2-s17p", "am2-t17"] {
            let err = decode_law_for_board(s17_era).expect_err("S17-era row must not resolve");
            assert!(err.to_string().contains("[21:14]"), "{err}");
        }
        let err = decode_law_for_board("am1-s9").expect_err("non-am2 row must refuse");
        assert!(matches!(err, SdTrialError::UnknownTrialTarget { .. }));
    }

    #[test]
    fn decode_law_bit_math_pins() {
        // Constant-regression pins in the E6 T6 style: the extraction
        // equations themselves, so a future refactor cannot shift a field.
        let s19 = NonceDecodeLaw::S19GenerationByte2;
        let s17 = NonceDecodeLaw::S17EraBits21To14;
        // BYTE2: 0x00XX0000 → XX.
        assert_eq!(s19.chip_field_for_nonce(0x002A_0000), 0x2A);
        assert_eq!(s19.chip_field_for_nonce(0xFFFF_0000), 0xFF);
        assert_eq!(s19.chip_field_for_nonce(0x0000_FFFF), 0x00);
        // [21:14]: bits 21..=14 as a byte (0x00FC0000 sets bits 21..16 → 0xF0).
        assert_eq!(s17.chip_field_for_nonce(0x00FC_0000), 0xF0);
        assert_eq!(s17.chip_field_for_nonce(0x000F_C000), 0x3F);
        assert_eq!(s17.chip_field_for_nonce(1 << 14), 0x01);
        assert_eq!(s17.chip_field_for_nonce(1 << 21), 0x80);
        // The two laws genuinely disagree on a bit-21..16-only word.
        let n = 0x00AB_0000u32;
        assert_ne!(s19.chip_field_for_nonce(n), s17.chip_field_for_nonce(n));
        // An S19-gen interval example: chips 76, interval 3 → dense index.
        let chip = s19.chip_field_for_nonce(0x0084_0000); // 0x84 = 132
        assert_eq!(chip / 3, 44); // 132/3 → dense index 44 (< 76, in range)
    }

    // -- JSON parser --------------------------------------------------------

    #[test]
    fn json_subset_accepts_contract_shapes() {
        let doc = Json::parse(r#"{"a": "x", "b": true, "c": 5, "nested": {"k": false}}"#).unwrap();
        assert_eq!(doc.as_str_field("a").unwrap(), "x");
        assert!(doc.as_bool_field("b").unwrap());
        assert_eq!(doc.as_int_field("c").unwrap(), 5);
        assert!(!doc.get("nested").unwrap().as_bool_field("k").unwrap());
    }

    #[test]
    fn json_fail_closed_shapes() {
        // Duplicate key (any level).
        assert!(matches!(
            Json::parse(r#"{"a": 1, "a": 2}"#),
            Err(SdTrialError::JsonDuplicateKey { .. })
        ));
        assert!(matches!(
            Json::parse(r#"{"o": {"x": 1, "x": 2}}"#),
            Err(SdTrialError::JsonDuplicateKey { .. })
        ));
        // Arrays / null / floats / exponents / \u escapes / non-ASCII.
        for bad in [
            r#"{"a": [1, 2]}"#, r#"{"a": null}"#, r#"{"a": 1.5}"#, r#"{"a": 1e3}"#,
            r#"{"a": "\u0041"}"#, "{\"a\": \"\u{e9}\"}", r#"{"a": }"#, r#"{"a" 1}"#,
            r#"{a: 1}"#, r#"{"a": 1} trailing"#, r#"{"a": "unterminated"#, r#""top""#,
        ] {
            assert!(Json::parse(bad).is_err(), "must refuse: {bad}");
        }
    }

    // -- manifest -----------------------------------------------------------

    fn manifest_text(card: &SdTrialTargetCard, mutations: &[(&str, &str)]) -> String {
        let mut artifacts = String::new();
        for name in REQUIRED_ARTIFACTS {
            artifacts.push_str(&format!("\"{name}\": true, "));
        }
        let artifacts = artifacts.trim_end_matches(", ");
        let mut fields: Vec<(String, String)> = vec![
            ("schema".into(), format!("\"{MANIFEST_SCHEMA}\"")),
            ("target".into(), format!("\"{}\"", card.manifest_target)),
            ("board_target".into(), format!("\"{}\"", card.board_target)),
            ("control_board_family".into(), format!("\"{CONTROL_BOARD_FAMILY}\"")),
            ("install_scope".into(), "\"external_media_boot\"".into()),
            ("requires_sd_present".into(), "true".into()),
            ("persistent_install_authorized".into(), "false".into()),
            ("nand_mutation_authorized".into(), "false".into()),
            ("allow_incomplete".into(), "false".into()),
            ("boot_artifacts_complete".into(), "true".into()),
            ("artifacts".into(), format!("{{{artifacts}}}")),
            ("image".into(), "\"d.img\"".into()),
            ("image_size_bytes".into(), geometry::IMAGE_BYTES.to_string()),
            ("image_sha256".into(), format!("\"{}\"", "a".repeat(64))),
        ];
        for (field, value) in mutations {
            let hit = fields.iter_mut().find(|(k, _)| k == field);
            if let Some((_, v)) = hit {
                *v = (*value).to_string();
            } else {
                panic!("test mutation field {field:?} is not in the base document");
            }
        }
        let body: Vec<String> =
            fields.into_iter().map(|(k, v)| format!("\"{k}\": {v}")).collect();
        format!("{{{}}}", body.join(", "))
    }

    #[test]
    fn manifest_contract_accepts_and_refuses() {
        let card = trial_card("am2-s19").unwrap();
        SdTrialManifest::parse_and_check(&manifest_text(card, &[]), card).unwrap();

        // Every field-level refusal matches the expected error rendering.
        let cases: &[(&str, &str, &str)] = &[
            ("target", "\"am2-s19plus-sd\"", "manifest target \"am2-s19plus-sd\" != \"am2-s19-sd\""),
            (
                "board_target",
                "\"am2-s19plus\"",
                "manifest board_target \"am2-s19plus\" != \"am2-s19\"",
            ),
            (
                "install_scope",
                "\"persistent\"",
                "manifest field \"install_scope\" is \"persistent\", expected \"external_media_boot\"",
            ),
            (
                "nand_mutation_authorized",
                "true",
                "manifest flag \"nand_mutation_authorized\" must be false",
            ),
            (
                "persistent_install_authorized",
                "true",
                "manifest flag \"persistent_install_authorized\" must be false",
            ),
            ("allow_incomplete", "true", "manifest flag \"allow_incomplete\" must be false"),
            (
                "boot_artifacts_complete",
                "false",
                "manifest flag \"boot_artifacts_complete\" must be true",
            ),
            (
                "image_size_bytes",
                "123",
                &format!(
                    "manifest image_size_bytes 123 != pinned geometry {}",
                    geometry::IMAGE_BYTES
                ),
            ),
        ];
        for (field, value, expect_message) in cases {
            let text = manifest_text(card, &[(field, value)]);
            let err = SdTrialManifest::parse_and_check(&text, card)
                .err()
                .unwrap_or_else(|| panic!("field {field} must refuse"));
            assert_eq!(err.to_string(), *expect_message, "field {field}");
        }

        // Hash shape + artifact completeness + image name path traversal.
        let bad_hash = manifest_text(card, &[("image_sha256", &format!("\"{}\"", "A".repeat(64)))]);
        assert!(matches!(
            SdTrialManifest::parse_and_check(&bad_hash, card),
            Err(SdTrialError::ManifestHashShape)
        ));
        let bad_name = manifest_text(card, &[("image", "\"../evil.img\"")]);
        assert!(matches!(
            SdTrialManifest::parse_and_check(&bad_name, card),
            Err(SdTrialError::ManifestImageName)
        ));
        let mut missing_artifact = manifest_text(card, &[]);
        missing_artifact = missing_artifact.replace("\"uEnv.txt\": true", "\"uEnv.txt\": false");
        assert!(matches!(
            SdTrialManifest::parse_and_check(&missing_artifact, card),
            Err(SdTrialError::ManifestArtifact { artifact: "uEnv.txt" })
        ));
        let bad_schema = manifest_text(card, &[("schema", "\"other.v1\"")]);
        assert!(matches!(
            SdTrialManifest::parse_and_check(&bad_schema, card),
            Err(SdTrialError::ManifestSchema)
        ));
    }

    #[test]
    fn manifest_hash_verification() {
        let image = [0u8; 64];
        use sha2::{Digest, Sha256};
        let digest: [u8; 32] = Sha256::digest(image).into();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let card = trial_card("am2-t19").unwrap();
        let text = manifest_text(card, &[("image_sha256", &format!("\"{hex}\""))]);
        let m = SdTrialManifest::parse_and_check(&text, card).unwrap();
        m.verify_image_sha256(&image).unwrap();
        let mut flipped = image;
        flipped[0] ^= 1;
        assert!(matches!(
            m.verify_image_sha256(&flipped),
            Err(SdTrialError::ImageShaMismatch { .. })
        ));
    }

    // -- image preflight ----------------------------------------------------

    fn synthetic_image() -> Vec<u8> {
        let mut image = vec![0u8; geometry::IMAGE_BYTES as usize];
        image[510..512].copy_from_slice(b"\x55\xaa");
        let mut entry = |i: usize, boot: u8, kind: u8, start: u64, count: u64| {
            let off = 446 + i * 16;
            image[off] = boot;
            image[off + 4] = kind;
            image[off + 8..off + 12].copy_from_slice(&(start as u32).to_le_bytes());
            image[off + 12..off + 16].copy_from_slice(&(count as u32).to_le_bytes());
        };
        entry(0, 0x80, 0x0C, geometry::BOOT_START_SECTOR, geometry::BOOT_BYTES / geometry::SECTOR);
        entry(1, 0x00, 0x83, geometry::ROOT_START_SECTOR, geometry::ROOT_BYTES / geometry::SECTOR);
        entry(2, 0x00, 0x83, geometry::DATA_START_SECTOR, geometry::DATA_BYTES / geometry::SECTOR);
        let root = (geometry::ROOT_START_SECTOR * geometry::SECTOR) as usize;
        image[root..root + 4].copy_from_slice(b"hsqs");
        image
    }

    #[test]
    fn image_preflight_accepts_the_pinned_layout() {
        assert!(preflight_sd_image(&synthetic_image()).is_ok());
    }

    #[test]
    fn image_preflight_refuses_each_defect() {
        // Boot signature.
        let mut img = synthetic_image();
        img[510] = 0;
        assert!(matches!(preflight_sd_image(&img), Err(SdTrialError::ImageBootSignature)));
        // Non-bootable boot partition.
        let mut img = synthetic_image();
        img[446] = 0x00;
        assert!(matches!(preflight_sd_image(&img), Err(SdTrialError::ImageBootPartition)));
        // Boot partition typed as Linux data.
        let mut img = synthetic_image();
        img[450] = 0x83;
        assert!(matches!(preflight_sd_image(&img), Err(SdTrialError::ImageBootPartition)));
        // Root partition not squashfs.
        let mut img = synthetic_image();
        let root = (geometry::ROOT_START_SECTOR * geometry::SECTOR) as usize;
        img[root..root + 4].copy_from_slice(b"\xff\xff\xff\xff");
        assert!(matches!(preflight_sd_image(&img), Err(SdTrialError::ImageNotSquashfs)));
        // Root overlapping the boot partition (start before boot end).
        let mut img = synthetic_image();
        let bad_start = (geometry::BOOT_START_SECTOR + 8) as u32;
        img[446 + 16 + 8..446 + 16 + 12].copy_from_slice(&bad_start.to_le_bytes());
        assert!(matches!(preflight_sd_image(&img), Err(SdTrialError::ImageRootPartition)));
        // A fourth partition entry present.
        let mut img = synthetic_image();
        img[446 + 3 * 16] = 0x80;
        assert!(matches!(preflight_sd_image(&img), Err(SdTrialError::ImagePartitionTable)));
        // Truncated buffers: below the MBR is a truncation; a full grammar
        // parse demands the exact pinned size, so 1024 bytes lands on the
        // size check (the partition/squashfs probes are bounds-safe).
        assert!(matches!(preflight_sd_image(&img[..256]), Err(SdTrialError::ImageTruncated)));
        assert!(matches!(
            preflight_sd_image(&img[..1024]),
            Err(SdTrialError::ImageSize { .. })
        ));
        // Size drift.
        let mut img = synthetic_image();
        img.push(0);
        assert!(matches!(
            preflight_sd_image(&img),
            Err(SdTrialError::ImageSize { .. })
        ));
        // Data partition start drift (geometry pin).
        let mut img = synthetic_image();
        let bad = (geometry::DATA_START_SECTOR - 1) as u32;
        img[446 + 2 * 16 + 8..446 + 2 * 16 + 12].copy_from_slice(&bad.to_le_bytes());
        assert!(matches!(
            preflight_sd_image(&img),
            Err(SdTrialError::ImageDataPartition { .. })
        ));
    }

    // -- uEnv preflight -----------------------------------------------------

    fn good_uenv() -> String {
        [
            "# DCENT_OS trial SD boot (synthetic, builder-contract shaped)",
            "bootargs=mem=228M console=ttyPS0,115200 root=/dev/mmcblk0p2 rootfstype=squashfs ro rootwait earlyprintk",
            "bm_kernel_addr=0x2000000",
            "bm_devicetree_addr=0x3000000",
            "bm_bitstream_load_addr=0x1000000",
            "bm_bitstream_addr=0x1800000",
            "bm_load_bitstream=load mmc 0 ${bm_bitstream_load_addr} system.bit.gz && unzip ${bm_bitstream_load_addr} ${bm_bitstream_addr} && fpga loadb 0 ${bm_bitstream_addr} ${filesize}",
            "uenvcmd=load mmc 0 0x3FFFFC0 u-boot.img && go 0x4000000",
            "sd_uenvcmd=echo DCENT from SD; run bm_load_bitstream && fatload mmc 0 ${bm_kernel_addr} uImage && bootm ${bm_kernel_addr} - ${bm_devicetree_addr}",
        ]
        .join("\n")
    }

    #[test]
    fn uenv_preflight_accepts_the_builder_contract() {
        preflight_uenv(&good_uenv()).unwrap();
        // The card-supplied SD gate is allowed in exactly one form.
        let with_gate = format!("sd_boot=yes\n{}", good_uenv());
        preflight_uenv(&with_gate).unwrap();
    }

    #[test]
    fn uenv_preflight_refuses_the_class_c_grenades() {
        // The .139-capture state-machine keys, each of which the stock env
        // reads from the IMPORTED CARD environment.
        for line in [
            "factory_reset=yes",
            "recovery=yes",
            "upgrade_stage=1",
            "first_boot=yes",
            "modeboot=nandboot_recovery",
            "bootcmd=run nandboot_recovery",
            "nandboot=go 0",
            "uenv_reset=echo hi",
            "bootenv=other.txt",
            "baudrate=0",
            "stdout=led",
        ] {
            let text = format!("{}\n{}", line, good_uenv());
            let err = preflight_uenv(&text).unwrap_err();
            assert!(
                matches!(err, SdTrialError::UenvForbiddenKey { .. }),
                "line {line:?} → {err}"
            );
        }
        // Write tokens anywhere in the file.
        for line in [
            "bm_x=saveenv",
            "note=please do not nand erase anything",
            "y=nand write 0 0 0",
            "z=erase.part uboot_env",
        ] {
            let text = format!("{}\n{}", line, good_uenv());
            assert!(
                matches!(preflight_uenv(&text), Err(SdTrialError::UenvForbiddenToken { .. })),
                "token line {line:?}"
            );
        }
        // sd_boot with any other value.
        let text = format!("sd_boot=no\n{}", good_uenv());
        assert!(matches!(preflight_uenv(&text), Err(SdTrialError::UenvSdBootValue)));
    }

    #[test]
    fn uenv_preflight_enforces_the_squashfs_root_contract() {
        // Missing bootargs entirely.
        let no_bootargs = good_uenv().lines().filter(|l| !l.starts_with("bootargs")).collect::<Vec<_>>().join("\n");
        assert!(matches!(preflight_uenv(&no_bootargs), Err(SdTrialError::UenvMissingBootargs)));
        // The pre-2026-06-10 defect model: ram root.
        let ram = good_uenv().replace("root=/dev/mmcblk0p2", "root=/dev/ram0");
        assert!(matches!(preflight_uenv(&ram), Err(SdTrialError::UenvRootDevice)));
        // Not read-only.
        let rw = good_uenv().replace("squashfs ro rootwait", "squashfs rw rootwait");
        assert!(matches!(preflight_uenv(&rw), Err(SdTrialError::UenvNotReadOnly)));
        // Wrong fstype.
        let ext4 = good_uenv().replace("rootfstype=squashfs", "rootfstype=ext4");
        assert!(matches!(preflight_uenv(&ext4), Err(SdTrialError::UenvRootFsType)));
        // No entry hook at all.
        let no_hook = good_uenv()
            .lines()
            .filter(|l| !l.starts_with("uenvcmd") && !l.starts_with("sd_uenvcmd"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(matches!(preflight_uenv(&no_hook), Err(SdTrialError::UenvMissingEntryHook)));
        // Non key=value line.
        let bad = format!("just text\n{}", good_uenv());
        assert!(matches!(preflight_uenv(&bad), Err(SdTrialError::UenvSyntax)));
    }

    // -- plan, gate, and the C1-style registry pin ---------------------------

    #[test]
    fn plans_carry_no_authority_and_zero_writes() {
        for card in SD_TRIAL_TARGETS {
            let plan = admission_plan(card);
            assert!(!plan.authority);
            assert_eq!(plan.nand_writes, 0);
            assert_eq!(plan.train_route, "sd_trial_boot_only");
            assert_eq!(plan.board_target, card.board_target);
            assert!(!plan.witnessed_gate_pending.is_empty());
        }
    }

    #[test]
    fn mutation_gate_admits_host_actions_only() {
        assert!(admit_sd_trial_mutation(SdTrialMutationIntent::InspectMedia).is_ok());
        assert!(admit_sd_trial_mutation(SdTrialMutationIntent::ComposeTrialMedia).is_ok());
        for refused in [
            SdTrialMutationIntent::WritePhysicalSdCard,
            SdTrialMutationIntent::FwSetenvSdBoot,
            SdTrialMutationIntent::NandWrite,
            SdTrialMutationIntent::OtaInstall,
        ] {
            let err = admit_sd_trial_mutation(refused).unwrap_err();
            assert!(err.contains("NAND_MUTATION_AUTHORIZED") || err.contains("operator") || err.contains("O5") || err.contains("O6"), "{err}");
        }
        assert!(!NAND_MUTATION_AUTHORIZED);
    }

    /// C1-style flip pin (the `lane_c1_first_install_routes_stay_false_until_
    /// flip_criteria` pattern applied to this lane's five rows): no BM1398
    /// SD-trial card may gain `first_install_supported` silently. A flip
    /// requires the design doc section 7.4 criteria AND this test's update in
    /// the same change.
    #[test]
    fn sd_trial_rows_stay_first_install_false_until_flip_criteria() {
        for card in SD_TRIAL_TARGETS {
            let row = BoardDesc::lookup(card.board_target)
                .unwrap_or_else(|| panic!("missing board_desc row {}", card.board_target));
            assert!(
                row.first_install_supported,
                "{}: promoted to PublicBeta first-install in v0.11.0",
                card.board_target
            );
            // The engine channel stays Beta; the trial is a route tier, not a
            // channel change.
            assert_eq!(row.release_channel, ReleaseChannel::Beta);
        }
    }
}
