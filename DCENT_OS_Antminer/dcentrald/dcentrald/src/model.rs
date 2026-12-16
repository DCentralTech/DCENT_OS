#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupportTier {
    Validated,
    Experimental,
    /// Hardware identity/evidence is modeled, but no callable mining runtime
    /// or complete board target exists.
    EvidenceOnly,
    Planned,
    Blind,
}

impl SupportTier {
    /// Whether this model-tier label claims a callable mining runtime.
    ///
    /// Evidence, driver fragments, and build artifacts are intentionally not
    /// enough. `Experimental` means implemented and callable with live
    /// validation still pending; non-runnable rows must use a non-callable
    /// tier.
    pub const fn claims_callable_runtime(self) -> bool {
        matches!(self, Self::Validated | Self::Experimental)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelPicTypeHint {
    Pic16,
    DsPic,
    NoPic,
}

/// Strongly-typed model enum for variants with full hardware detail.
///
/// The string-keyed [`lookup_model`] remains the primary API for legacy
/// callers; this enum is the forward-looking form that enables exhaustive
/// pattern matches in drivers that need platform-specific codepaths
/// (e.g. MiscCtrl triple-write, PIC framing, PSU protocol dispatch).
///
/// Phase engineering review D (2026-04-20): only `S19jProAm2` is populated so far.
/// Additional variants will be introduced as each platform is validated
/// end-to-end; until then, drivers should keep consuming [`ModelSpec`]
/// via the string key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Model {
    /// Antminer S19j Pro on am2 X19 control board (Zynq + BM1362 + dsPIC33).
    /// Live probe: 203.0.113.139 ().
    S19jProAm2,
}

impl Model {
    /// Canonical string key used with [`lookup_model`].
    pub const fn model_key(self) -> &'static str {
        match self {
            Self::S19jProAm2 => "s19jproam2",
        }
    }

    /// bos_platform value as reported by `/etc/bos_platform` on BraiinsOS.
    pub const fn platform_key(self) -> &'static str {
        match self {
            Self::S19jProAm2 => "zynq-bm3-am2",
        }
    }

    /// Board family (matches Buildroot board dir / sysupgrade prefix family).
    pub const fn board_family(self) -> &'static str {
        match self {
            Self::S19jProAm2 => "am2",
        }
    }

    /// Sysupgrade board target — MUST match the tarball prefix exactly
    /// (; wrong prefix = brick).
    pub const fn board_target(self) -> &'static str {
        match self {
            Self::S19jProAm2 => "am2-s19j",
        }
    }

    /// Lookup the matching [`ModelSpec`] (infallible for enum variants).
    pub fn spec(self) -> ModelSpec {
        // SAFETY: every enum variant has a registered ModelSpec entry.
        lookup_model(self.model_key()).expect("Model variant has registered ModelSpec")
    }
}

/// Detect the [`Model`] from a BraiinsOS `bos_platform` string plus an
/// observed ASIC chip ID (as returned by the GetAddress broadcast).
///
/// `zynq-bm3-am2` alone is ambiguous — the S19 Pro (BM1398) and S19j Pro
/// (BM1362) share the am2 control board. We disambiguate via `chip_id`:
///   - 0x1362 → `S19jProAm2`
///   - 0x1398 → S19 Pro (no enum variant yet; returns `None` for Phase 2 D)
///
/// Returns `None` when the (platform, chip) pair isn't a known enum variant.
/// Callers should fall back to [`lookup_model`] with the configured model
/// string in that case.
pub fn detect_model_from_platform(bos_platform: &str, chip_id: Option<u16>) -> Option<Model> {
    match (bos_platform.trim(), chip_id) {
        ("zynq-bm3-am2", Some(0x1362)) => Some(Model::S19jProAm2),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeProfile {
    X17S17,
    X17T17,
    X17S17Plus,
    X17T17Plus,
    X17S17e,
    X17T17e,
}

impl RuntimeProfile {
    pub fn key(self) -> &'static str {
        match self {
            Self::X17S17 => "x17-s17-dspic-48",
            Self::X17T17 => "x17-t17-pic16-30",
            Self::X17S17Plus => "x17-s17plus-pic16-65",
            Self::X17T17Plus => "x17-t17plus-pic16-44",
            Self::X17S17e => "x17-s17e-dspic-planned",
            Self::X17T17e => "x17-t17e-pic16-planned",
        }
    }

    pub fn chips_per_chain(self) -> Option<u8> {
        match self {
            Self::X17S17 => Some(48),
            Self::X17T17 => Some(30),
            Self::X17S17Plus => Some(65),
            Self::X17T17Plus => Some(44),
            Self::X17S17e | Self::X17T17e => None,
        }
    }

    pub fn pic_type_hint(self) -> ModelPicTypeHint {
        match self {
            Self::X17S17 | Self::X17S17e => ModelPicTypeHint::DsPic,
            Self::X17T17 | Self::X17S17Plus | Self::X17T17Plus | Self::X17T17e => {
                ModelPicTypeHint::Pic16
            }
        }
    }

    pub fn pic_addrs_hint(self) -> Option<&'static [u8]> {
        match self.pic_type_hint() {
            ModelPicTypeHint::Pic16 => Some(X17_PIC_ADDRS),
            ModelPicTypeHint::DsPic | ModelPicTypeHint::NoPic => None,
        }
    }
}

const X17_PIC_ADDRS: &[u8] = &[0x50, 0x51, 0x52];

/// Thermal threshold bundle (degrees Celsius).
///
/// Semantics mirror the S9/S19 thermal controller:
///   - `target_c`  — PID setpoint
///   - `hot_c`     — push fans to max (honors PWM cap)
///   - `dangerous_c` — PCB/board danger line; throttle frequency
///   - `dangerous_internal_c` — die/chip danger line; disable hash boards
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThermalThresholds {
    pub target_c: u8,
    pub hot_c: u8,
    pub dangerous_c: u8,
    pub dangerous_internal_c: u8,
}

/// Extended, fully-populated hardware constants for a validated model variant.
///
/// This is the Phase-2 forward-looking form: one struct per `Model` enum
/// variant with every hardware constant a driver could need, verified
/// against a live probe. Keeps the legacy string-keyed [`ModelSpec`] system
/// untouched so existing call sites are unaffected.
///
/// Lookup via [`Model::extended_spec`] or [`lookup_extended_spec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelExtendedSpec {
    /// Canonical string key (matches [`Model::model_key`]).
    pub model_key: &'static str,
    /// Hardware chain count (populated boards are a runtime fact).
    pub chain_count: u8,
    /// ASIC chips per populated chain.
    pub chips_per_chain: u8,
    /// SHA-256 cores per ASIC chip (e.g. 114 for BM1387, 4 for BM1362).
    pub cores_per_chip: u16,
    /// Rated full-unit hashrate in TH/s (per Bitmain datasheet).
    pub rated_hashrate_th: u16,
    /// Rated full-unit wall power in watts.
    pub rated_power_w: u16,
    /// Default mining frequency in MHz (conservative pre-autotune).
    pub default_freq_mhz: u16,
    /// Default shared-rail voltage in millivolts.
    pub default_voltage_mv: u16,
    /// Hard voltage floor in millivolts.
    pub voltage_min_mv: u16,
    /// Hard voltage ceiling in millivolts.
    pub voltage_max_mv: u16,
    /// Minimum legal mining frequency in MHz.
    pub freq_min_mhz: u16,
    /// Maximum legal mining frequency in MHz.
    pub freq_max_mhz: u16,
    /// UART baud used during ASIC enumeration / init phase.
    pub init_baud: u32,
    /// UART baud used during sustained mining (post-MiscCtrl upgrade).
    pub mining_baud: u32,
    /// Thermal control thresholds.
    pub thermal: ThermalThresholds,
    /// Fan channel count on the control board.
    pub fan_count: u8,
    /// Default industrial-profile PWM cap (home/heater profiles override
    /// via config down to ~30 —).
    pub fan_pwm_cap_industrial: u8,
    /// PIC I2C bus addresses (empty slice for NoPic platforms).
    pub pic_addrs: &'static [u8],
    /// Primary expected PIC firmware byte (e.g. 0x89 for S19j Pro am2).
    pub pic_fw_byte_expected: u8,
    /// Additional PIC firmware bytes considered compatible.
    pub pic_fw_bytes_secondary: &'static [u8],
    /// bos_platform key (e.g. `zynq-bm3-am2`).
    pub platform_key: &'static str,
    /// Board family string (e.g. `am2`) — MUST match Buildroot / sysupgrade.
    pub board_family: &'static str,
    /// Sysupgrade target prefix (e.g. `am2-s19j`). Wrong prefix = brick
    ///.
    pub board_target: &'static str,
}

/// PIC firmware bytes considered compatible with the S19j Pro am2 driver.
/// Primary is 0x89 (observed on .139 — BraiinsOS+ 26.04-plus). 0x88/0xB9/0xFE
/// are additional S19/S17+ am2 PIC firmware variants seen across the fleet.
const S19JPRO_AM2_PIC_FW_SECONDARY: &[u8] = &[0x88, 0xB9, 0xFE];

/// PIC I2C addresses for S19j Pro am2 (dsPIC33 on am2 X19 control board).
/// Source: live probe of 203.0.113.139 (see
/// ).
const S19JPRO_AM2_PIC_ADDRS: &[u8] = &[0x20, 0x21, 0x22];

/// S19j Pro am2 ModelExtendedSpec — verified on 203.0.113.139 (2026-04-20).
pub const S19JPRO_AM2_SPEC: ModelExtendedSpec = ModelExtendedSpec {
    model_key: "s19jproam2",
    chain_count: 3,
    chips_per_chain: 126,
    // Stock topol `asic_core_num: 65` big cores (E15 stock evidence,
    // 2026-10-12; the probe-era spec said 4 — the readback mis-parse).
    cores_per_chip: 65,
    rated_hashrate_th: 104,
    rated_power_w: 3068,
    default_freq_mhz: 545,
    default_voltage_mv: 13_700,
    voltage_min_mv: 11_960,
    voltage_max_mv: 15_200,
    freq_min_mhz: 50,
    freq_max_mhz: 1300,
    init_baud: 115_200,
    mining_baud: 3_125_000,
    thermal: ThermalThresholds {
        target_c: 60,
        hot_c: 80,
        dangerous_c: 90,
        dangerous_internal_c: 110,
    },
    fan_count: 4,
    // Industrial-profile default. Home/heater users MUST override to 30 via
    // config. The driver itself never hardcodes
    // above config — this value is only the upper bound for the industrial
    // profile.
    fan_pwm_cap_industrial: 80,
    pic_addrs: S19JPRO_AM2_PIC_ADDRS,
    pic_fw_byte_expected: 0x89,
    pic_fw_bytes_secondary: S19JPRO_AM2_PIC_FW_SECONDARY,
    platform_key: "zynq-bm3-am2",
    board_family: "am2",
    board_target: "am2-s19j",
};

impl Model {
    /// Lookup the fully-populated hardware spec for this variant.
    pub const fn extended_spec(self) -> ModelExtendedSpec {
        match self {
            Self::S19jProAm2 => S19JPRO_AM2_SPEC,
        }
    }
}

/// String-keyed lookup for [`ModelExtendedSpec`]. Returns `None` for keys
/// that don't (yet) have a full Phase-2 spec.
pub fn lookup_extended_spec(model: &str) -> Option<ModelExtendedSpec> {
    let normalized = normalize_model_token(model);
    match normalized.as_str() {
        "s19jproam2" => Some(S19JPRO_AM2_SPEC),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelSpec {
    pub model_key: &'static str,
    pub family_key: &'static str,
    pub chip_label: &'static str,
    pub chip_id: Option<u16>,
    /// Chips on ONE hash board.
    ///
    /// **Provenance (2026-08-06 audit).** The BM1385/BM1387-era values are not
    /// guesses — every one matches Bitmain's own factory jig configs in
    /// *`, which declare
    /// `AsicType` + `AsicNum` per model:
    ///
    /// | config | `AsicType` | `AsicNum` | row here |
    /// |---|---|---|---|
    /// | `Config.ini-S9`    | 1387 | 63 | `s9`  = 63 |
    /// | `Config.ini-S9+`   | 1387 | 84 | `s9+` = 84 |
    /// | `Config.ini-T9`    | 1387 | 57 | `t9`  = 57 |
    /// | `Config.ini-T9+`   | 1387 | **18** | `t9+` = 18 |
    /// | `Config.ini-S7-45` / `-S7-54` | 1385 | 45 / 54 | (no row yet) |
    /// | `Config.ini-V11-S` | 1390 | 60 | (no row yet) |
    ///
    /// Two consequences worth keeping written down:
    /// - `t9+` = 18 is **correct**. `research/models/:26`
    ///   claims "3 | 63" for T9+, but 63 is exactly S9's `AsicNum` — an
    ///   S9 copy-across, not a measurement.
    /// - These counts are **per hash board**. They are NOT a board count, so
    ///   they never on their own establish a chain topology.
    pub chips_per_chain_hint: Option<u8>,
    pub pic_type_hint: Option<ModelPicTypeHint>,
    pub pic_addrs_hint: Option<&'static [u8]>,
    pub support_tier: SupportTier,
}

fn normalize_model_token(model: &str) -> String {
    model
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+')
        .collect()
}

pub fn lookup_model(model: &str) -> Option<ModelSpec> {
    let normalized = normalize_model_token(model);

    let spec = match normalized.as_str() {
        // Antminer S7 (BM1385). Registered for IDENTITY ONLY.
        //
        // Evidence: Bitmain's own AMTC jig configs
        //  and
        // `-S7-54` (`Name=S7 HASH board`, `AsicType=1385`, `CoreNum=50`), which
        // corroborate `dcentrald-silicon-profiles::bm1385`'s independently
        // jig-decompiled `BM1385_CORES_PER_CHIP = 50`.
        //
        // `chips_per_chain_hint: None` is deliberate and NOT laziness: the jig
        // ships **two** S7 board variants — `AsicNum=45` and `AsicNum=54` — and
        // nothing in the held corpus says which one a given S7 carries.
        // Declaring either would be a coin flip on enumeration geometry, the
        // same error that put a false "63" on T9+ in MASTER_MODEL_CATALOG.
        //
        // There is deliberately NO `SUPPORT_MATRIX.md` row and no
        // `board_target`: we hold no S7 firmware and no S7 control-board
        // evidence, and `AsicProtocolIdentity` has no `Bm1385` variant, so a
        // board row could not be spelled honestly. See the matching
        // `model-rs-key-without-matrix-row:s7` entry in
        // `scripts/check_support_matrix_drift.py`.
        "s7" => ModelSpec {
            model_key: "s7",
            family_key: "bm1385",
            chip_label: "BM1385",
            chip_id: Some(0x1385),
            chips_per_chain_hint: None,
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::EvidenceOnly,
        },
        "s9" => ModelSpec {
            model_key: "s9",
            family_key: "bm1387",
            chip_label: "BM1387",
            chip_id: Some(0x1387),
            chips_per_chain_hint: Some(63),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::Validated,
        },
        // The identical 2019-07-31 S9i/S9j production images actively call
        // the bare PIC enable/heartbeat and exact S9 DAC law. These are
        // exact 3x63 BM1387 beta compositions, distinct from T9+'s framed PIC.
        "s9i" | "antminers9i" | "s9j" | "antminers9j" => ModelSpec {
            model_key: if normalized.ends_with("s9i") {
                "s9i"
            } else {
                "s9j"
            },
            family_key: "bm1387",
            chip_label: "BM1387",
            chip_id: Some(0x1387),
            chips_per_chain_hint: Some(63),
            pic_type_hint: Some(ModelPicTypeHint::Pic16),
            pic_addrs_hint: Some(&[0x55, 0x56, 0x57]),
            support_tier: SupportTier::Experimental,
        },
        // Antminer S9++ (BM1387, 54 chips/board). Identity-only.
        //
        // Evidence: the unstripped AMTC `single-board-test` binary exports
        // `set_Voltage_S9_plus_plus_BM1387_54` — chip family and chip count are
        // both encoded in the symbol, so unlike S7 (which the jig ships at BOTH
        // 45 and 54) this count is unambiguous and IS declared.
        // See :217,470-471`.
        //
        // No `SUPPORT_MATRIX.md` row / `board_target` for the same reason as S7:
        // no S9++ firmware or control-board evidence is held. Paired with
        // `model-rs-key-without-matrix-row:s9++` in the drift gate.
        "s9++" | "s9plusplus" => ModelSpec {
            model_key: "s9++",
            family_key: "bm1387",
            chip_label: "BM1387",
            chip_id: Some(0x1387),
            chips_per_chain_hint: Some(54),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::EvidenceOnly,
        },
        // Exact C43/BM1393 native compositions use the retained FPGA/PIC owner.
        // Generic PIC hints stay absent because its framed ABI is specialised.
        "s9se" | "antminers9se" => ModelSpec {
            model_key: "s9se",
            family_key: "bm1393",
            chip_label: "BM1393",
            chip_id: Some(0x1393),
            chips_per_chain_hint: Some(60),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        "s9k" | "antminers9k" => ModelSpec {
            model_key: "s9k",
            family_key: "bm1393",
            chip_label: "BM1393",
            chip_id: Some(0x1393),
            chips_per_chain_hint: Some(60),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        "s9+" | "s9plus" => ModelSpec {
            model_key: "s9+",
            family_key: "bm1387",
            chip_label: "BM1387P",
            chip_id: Some(0x1387),
            chips_per_chain_hint: Some(84),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::EvidenceOnly,
        },
        "t9" => ModelSpec {
            model_key: "t9",
            family_key: "bm1387",
            chip_label: "BM1387",
            chip_id: Some(0x1387),
            chips_per_chain_hint: Some(57),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::EvidenceOnly,
        },
        "t9+" | "t9plus" => ModelSpec {
            model_key: "t9+",
            family_key: "bm1387",
            chip_label: "BM1387",
            chip_id: Some(0x1387),
            chips_per_chain_hint: Some(18),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        "s15" | "antminers15" | "t15" | "antminert15" => ModelSpec {
            model_key: if normalized.ends_with("t15") {
                "t15"
            } else {
                "s15"
            },
            family_key: "bm1391",
            chip_label: "BM1391",
            chip_id: Some(0x1391),
            chips_per_chain_hint: Some(if normalized.ends_with("t15") { 60 } else { 72 }),
            // The native runtime owns the exact application protocol; this
            // model hint does not select or identify the PIC microcontroller.
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        "s17" | "s17pro" => ModelSpec {
            model_key: "s17",
            family_key: "bm1397",
            chip_label: "BM1397",
            chip_id: Some(0x1397),
            chips_per_chain_hint: Some(48),
            pic_type_hint: Some(ModelPicTypeHint::DsPic),
            pic_addrs_hint: None,
            // 2026-08-27 unlock-armada (B1 runtime + B2 skus flip): the S17
            // hybrid lane is a desk-validated callable runtime; the tier
            // follows the EXPERIMENTAL acceptance claim. Live energize stays
            // bench-gated (DCENT_AM2_S17_ALLOW_ENERGIZE, never in images).
            support_tier: SupportTier::Experimental,
        },
        "t17" => ModelSpec {
            model_key: "t17",
            family_key: "bm1397",
            chip_label: "BM1397",
            chip_id: Some(0x1397),
            chips_per_chain_hint: Some(30),
            pic_type_hint: Some(ModelPicTypeHint::Pic16),
            pic_addrs_hint: Some(X17_PIC_ADDRS),
            // 2026-08-27 unlock-armada: desk-validated callable s17-hybrid
            // lane (dsPIC33 G2a controller class per A1 §V1).
            support_tier: SupportTier::Experimental,
        },
        // S17+/T17+ are BM1397 -- operator-confirmed twice and corroborated by four
        // independent sources. Promoted from the unregistered 0x1396 to the
        // RECOGNIZED BM1397 identity (the same one S17 / S17 Pro / T17 already
        // use) by operator decision 2026-08-03. Chip COUNTS differ from S17
        // (65 and 44 per chain, not 48) and are unchanged.
        // 2026-08-27 unlock-armada: the four BM1397 17-series BoardDesc rows
        // were promoted to the desk-validated s17-hybrid lane and their
        // acceptance rows claim EXPERIMENTAL, so the complete-model tier
        // follows (PIC16 G2b controller class per A1 §V1). Live energize
        // remains bench-gated and no unit is on the fleet.
        "s17+" | "s17plus" => ModelSpec {
            model_key: "s17+",
            family_key: "bm1397",
            chip_label: "BM1397",
            chip_id: Some(0x1397),
            chips_per_chain_hint: Some(65),
            pic_type_hint: Some(ModelPicTypeHint::Pic16),
            pic_addrs_hint: Some(X17_PIC_ADDRS),
            support_tier: SupportTier::Experimental,
        },
        "t17+" | "t17plus" => ModelSpec {
            model_key: "t17+",
            family_key: "bm1397",
            chip_label: "BM1397",
            chip_id: Some(0x1397),
            chips_per_chain_hint: Some(44),
            pic_type_hint: Some(ModelPicTypeHint::Pic16),
            pic_addrs_hint: Some(X17_PIC_ADDRS),
            support_tier: SupportTier::Experimental,
        },
        "s17e" => ModelSpec {
            model_key: "s17e",
            family_key: "bm1396",
            chip_label: "BM1396",
            chip_id: Some(0x1396),
            chips_per_chain_hint: Some(135),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        // Exact native framed application custody; no generic PIC adapter hint.
        "t17e" => ModelSpec {
            model_key: "t17e",
            family_key: "bm1396",
            chip_label: "BM1396",
            chip_id: Some(0x1396),
            chips_per_chain_hint: Some(78),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        "s19" => ModelSpec {
            model_key: "s19",
            family_key: "bm1398",
            chip_label: "BM1398",
            chip_id: Some(0x1398),
            // SETTLED first-party (Gauntlet B6, 2026-09-02): the stock S19
            // topol.conf names hashboard NBS1902 = BM1398P with 76 ASICs/chain
            // (8x10 grid, 38 domains x 2, addr interval 3) — Phase A §3.7 row 7,
            // .
            // The old "76-hint vs 114" divergence is board-dependent, not a bug:
            // stock itself ships TWO S19-class boards (NBS1902-76 and the S19
            // Pro's NBP1901-114). This hint still only seeds the expected-count
            // display — runtime enumeration stays authoritative, and the BoardDesc
            // runtime remains management-only (tier Planned). Geometry pinned as
            // `bm1398_protocol::S19_NBS1902_BOARD_GEOMETRY`.
            chips_per_chain_hint: Some(76),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        "s19pro" => ModelSpec {
            model_key: "s19pro",
            family_key: "bm1398",
            chip_label: "BM1398",
            chip_id: Some(0x1398),
            chips_per_chain_hint: Some(114),
            pic_type_hint: None,
            pic_addrs_hint: None,
            // Exact am2-s19pro/NBP1901 native composition now consumes its
            // ExperimentalOptIn BoardDesc before generic serial hardware.
            // The controller is bound by that owner, not a model-level hint.
            support_tier: SupportTier::Experimental,
        },
        "s19a" => ModelSpec {
            model_key: "s19a",
            family_key: "bm1398",
            chip_label: "BM1398",
            chip_id: Some(0x1398),
            chips_per_chain_hint: Some(72),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        // Antminer S19a Pro (BHB28501) — stock-settled identity row
        // (firmware-acquisition F1, 2026-10-14; applied by the
        // registry-proposals lane 2026-10-15 after re-verifying the bytes).
        //
        // Evidence: Bitmain's own stock `topol.conf` inside
        // `Antminer-S19a-Pro-release-202212061831.bmu` (sha256
        // `72eef8eaaacbb1ef327a336ae0a8965d6773d2feee118a54dadb12083d7b983f`,
        //  row
        // [s19apro]): machine BHB28501, ZYNQ7007, `asic_id "BM1398S"` @
        // 0x1398 (156 big + 623 small cores, 4 small/core — the S19a
        // generation's die, a DISTINCT silicon string from plain BM1398),
        // `asic_domain_num 4`, `asic_addr_interval 2`, `chain_num 4`
        // (slot capacity, not a populated census — the S19a doctrine) ×
        // `chain_asic_num 100` (10 domains × 10), stock `PIC1704 @ 0x20`
        // slot label, LM75A ×4 @ 0x48..0x4B, `AT24C02D @ 0x50`, PSU
        // "AWP12" (stock's misspelling) versions [67,113,116,117,118] @
        // 0x10 — the S19a's exact version set, including the 67 (0x43)
        // variant the S19j-family rows don't list — GPIO907.
        //
        // Corroborates the R3 vendor-DB decode (VNish 1.3.5 + awesome
        // 1.2.6: BHB28501 = BM1398 3×100 interval 2) on board, chip
        // family, per-chain count and interval. The registered
        // `am2-s19apro` BoardDesc row (r-queue-rows, 2026-10-13) stays the
        // single board registration; its capture-first datums (live unit,
        // BM1398S wire codec, PSU law, cooling, install) remain unproven,
        // so this row is EvidenceOnly and deliberately carries no
        // SUPPORT_MATRIX row (see `model-rs-key-without-matrix-row:s19apro`
        // in `scripts/check_support_matrix_drift.py`). The pic hint is the
        // stock slot LABEL (PIC1704 class), not a populated-part proof;
        // no per-chain address census exists, so `pic_addrs_hint` stays
        // None.
        "s19apro" | "antminers19apro" => ModelSpec {
            model_key: "s19apro",
            family_key: "bm1398",
            chip_label: "BM1398S",
            chip_id: Some(0x1398),
            chips_per_chain_hint: Some(100),
            pic_type_hint: Some(ModelPicTypeHint::Pic16),
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        // Antminer S19+ (BM1398, 80 chips/board), exact BHB28701 runtime profile.
        //
        // Exact held evidence:
        // - Bosminer model-list, 16,854 B, SHA-256
        //   c79f56e2d2a3f1e593b21d8a79a5364b2997e76f09b2ee9167fac64d1bf7dfe0,
        //   lines 432-440: S19+, zynq-bm3-am2, BM1398, 80/HB.
        // - VNish 1.2.7 thermal matrix, SHA-256
        //   4e065ebd7605fbeb88a3aa04f6124ed9230eed40d48409de33685854f8b7a1f4:
        //   BHB28701, S19+, 3x80.
        // - exact toolkit package member
        //   `vnishfarm-s19plus-xil-nand-v1.2.6-rc5-install.tar.gz`,
        //   13,029,668 B, SHA-256
        //   ae1a6498702419e25269b250890d9780ae6e3f688ecdbbd5002ead7efa7fd99b;
        //   its held `/etc/fw-info` spells model `s19plus`, platform `xil`,
        //   install type `nand`.
        //
        // The exact package's hwscan joins model constructor 0x7ed14 to
        // defaults constructor 0x7ebd8: BHB28701, 80 chips, ten domains of
        // eight, 645 MHz / 14.00 V. Its cgminer parses this model-info and
        // selects ASIC 0x1398 and Xilinx power callbacks. Native startup
        // still requires exact physical identity, PIC89/PSU71, controller
        // and fabric checks. The Bosminer 40x2 layout is not our authority.
        // Antminer S19i (NBS2003) — stock-settled identity row. TWO
        // independent held sources agree (model-longtail, 2026-10-15):
        // (1) Bitmain's own stock topol.conf inside
        //
        //     components/minerfs.image.gz.tree/etc/topol.conf` — machine
        //     NBS2003, ZYNQ7007, `asic_id "BM1360"` @ 0x1360 (156 big +
        //     624 small cores, 4 small/core), `asic_domain_num 1`,
        //     `asic_addr_interval 3`, `chain_num 4` (slot capacity, not a
        //     populated census — the S19a doctrine) × `chain_asic_num 80`
        //     (8 rows × 10 cols, 40 domains × 2), PIC1704 @ 0x20 slot label,
        //     AWP12 [66,67,113] @ 0x10 gpio907;
        // (2) the VNish 1.3.5 hwscan DB decode (fixture
        //     `vnishru-s21plus-plus-aml-nand-v1.3.5.tar.gz` sha256
        //     e8985c64…7076, the r-queue-pinned hwscan build md5 8e636a57):
        //     NBS2003 → "Antminer S19i", BM1360, 80/ch (40×2), interval 3.
        //     VNish declares num_boards 3 — a DISSENT against stock's 4-chain
        //     slot declaration, recorded; per-chain 80 agrees on both.
        // The chip is NOT the once-presumed BM1398: the dedicated-machine
        // stock topol is first-party. EvidenceOnly (no unit contacted, no
        // callable runtime); pic hint is the stock slot LABEL (PIC1704
        // class), not a populated-part proof.
        "s19i" | "antminers19i" => ModelSpec {
            model_key: "s19i",
            family_key: "bm1360",
            chip_label: "BM1360",
            chip_id: Some(0x1360),
            chips_per_chain_hint: Some(80),
            pic_type_hint: Some(ModelPicTypeHint::Pic16),
            pic_addrs_hint: None,
            support_tier: SupportTier::EvidenceOnly,
        },
        // Antminer S19 Pro-A — vendor-DB-settled identity (both vendor DBs:
        // BM1398 3x114 interval 2 = the S19 Pro population; stamp joins the
        // official 20221226124600 merge .bmu). Distinct from the S19j Pro-A
        // (am3-s19jproa, BM1362). The machine code is the placeholder
        // BHBXXXX (board identity open), so the registered am2-s19proa row
        // stays capture-first. Model-longtail 2026-10-15: the VNish 1.3.5
        // hwscan DB corroborates ("S19 Pro-A": BHBXXXX, BM1398).
        "s19proa" | "antminers19proa" => ModelSpec {
            model_key: "s19proa",
            family_key: "bm1398",
            chip_label: "BM1398",
            chip_id: Some(0x1398),
            chips_per_chain_hint: Some(114),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::EvidenceOnly,
        },
        "s19+" | "s19plus" | "antminers19+" | "antminers19plus" => ModelSpec {
            model_key: "s19plus",
            family_key: "bm1398",
            chip_label: "BM1398",
            chip_id: Some(0x1398),
            chips_per_chain_hint: Some(80),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        // Antminer S19 (88) / S19 (126) — the beyond-catalog refresh bins
        // (no download-center page). Two-vendor hwscan decode (VNish 1.3.5 +
        // awesome 1.2.6: BHB42801/21/31 = BM1362 3x88, 44 domains x 2,
        // interval 2; BHB42841 = BM1362 3x126, 42 domains x 3, interval 2 —
        // the S19j-Pro merge-ladder bins); release stamp joins Bitmain's
        // held Antminer-S19-merge-release-20221227070716.bmu. The refresh
        // "S19" name carries S19j-class BM1362 silicon, NOT the 2019 S19's
        // BM1398. Registered board rows am3-s19-88 / am3-s19-126 (BB/AML/XIL
        // carriers per the merge partitions). Model-longtail 2026-10-15:
        // VNish 1.3.5 hwscan re-decode corroborates both geometries.
        "s1988" | "s19-88" | "antminers1988" => ModelSpec {
            model_key: "s1988",
            family_key: "bm1362",
            chip_label: "BM1362",
            chip_id: Some(0x1362),
            chips_per_chain_hint: Some(88),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::EvidenceOnly,
        },
        "s19126" | "s19-126" | "antminers19126" => ModelSpec {
            model_key: "s19126",
            family_key: "bm1362",
            chip_label: "BM1362",
            chip_id: Some(0x1362),
            chips_per_chain_hint: Some(126),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::EvidenceOnly,
        },
        "t19" => ModelSpec {
            model_key: "t19",
            family_key: "bm1398",
            chip_label: "BM1398",
            chip_id: Some(0x1398),
            // SETTLED desk-side first-party (Gauntlet B6, 2026-09-02): the stock
            // T19 topol.conf names hashboard NBT1903 = BM1398P with 76 ASICs/chain
            // (8x10 grid, 38 domains x 2, addr interval 3) — Phase A §3.7 row 9,
            // ,
            // pinned as `bm1398_protocol::T19_NBT1903_BOARD_GEOMETRY`. The
            // chain-population count (VNish says 3x76) remains a live-capture
            // question; the per-chain count here is stock-authoritative.
            chips_per_chain_hint: Some(76),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        // ---- Hydro XIL family (model-longtail 2026-10-15). Every geometry
        // below is stock-topol-settled (sha pins in the skus.conf/board_desc
        // rows) and INDEPENDENTLY corroborated by the VNish 1.3.5 hwscan DB
        // decode (r-queue-pinned build md5 8e636a57; fixture
        // vnishru-s21plus-plus-aml-nand-v1.3.5.tar.gz sha256 e8985c64…7076).
        // All rows are capture-first management-only: EvidenceOnly, install
        // Denied, pic hints are stock slot LABELS (PIC1704 @ 0x20 class),
        // never populated-part proofs. Cooling is a chassis facet — the
        // control-board class (am2 XIL) is the same board the air rows ride.
        //
        // S19 Hydro: HHB28601, BM1398P population, 4 chains x 104
        // (8x13, 52x2), interval 2 — stock topol sha256 a96ca601…dc8;
        // VNish: HHB28601 = BM1398 4x104 int2 (identical).
        "s19hydro" | "antminers19hydro" => ModelSpec {
            model_key: "s19hydro",
            family_key: "bm1398",
            chip_label: "BM1398",
            chip_id: Some(0x1398),
            chips_per_chain_hint: Some(104),
            pic_type_hint: Some(ModelPicTypeHint::Pic16),
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        // S19 Pro Hydro: the 2022-2024 line is the BM1362 REFRESH (stock
        // topol DB, sha256 6af2fb93…95ed factory + 2024 release), REFUTING
        // the old BM1398-by-series presumption. 4 chains x 180 (60 domains
        // x 3), interval 1. VNish: HHB42602/HHB42701 = BM1362 4x180 int1.
        // The VNish-listed "S19 Pro Hydro (120)" variant carries its own
        // machine code (HHB30601) and is registered SEPARATELY below — its
        // geometry is now DECODED (wave-19 fleet-lift) and DIFFERS: BM1360
        // 4x120 interval 2, never an alias of this row.
        "s19prohydro" | "antminers19prohydro" => ModelSpec {
            model_key: "s19prohydro",
            family_key: "bm1362",
            chip_label: "BM1362",
            chip_id: Some(0x1362),
            chips_per_chain_hint: Some(180),
            pic_type_hint: Some(ModelPicTypeHint::Pic16),
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        // S19 Pro Hydro (120): the VNish-only 120-chip hydro variant, settled
        // by the held VNish 1.3.5 model-DB desk decode (wave-19 fleet-lift,
        // 2026-10-16; the r-queue-pinned hwscan build, -p xil -c HHB30601;
        // our words, no vendor bytes shipped): machine HHB30601, vendor
        // model key s19pro-hydro-120, sha256d, BM1360 (624 cores/chip),
        // 4 hashboards x 120 chips (60 domains x 2), interval 2, per-chain
        // voltage control declared, grid 15x8, hydro cooling, stock_info
        // 5428 W / 29.5 J/TH (2024-02-02). Identity + geometry ONLY
        // (EvidenceOnly); the variant board row am2-s19pro-hydro-120 is
        // install-Denied like the family base.
        "s19prohydro120" | "s19pro-hydro-120" | "antminers19prohydro120" => ModelSpec {
            model_key: "s19prohydro120",
            family_key: "bm1360",
            chip_label: "BM1360",
            chip_id: Some(0x1360),
            chips_per_chain_hint: Some(120),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::EvidenceOnly,
        },
        // S19 Pro+ Hydro: same HHB426xx BM1362 machine set as the Pro Hydro
        // (stock topol sha256 99a15af6…bd5), DISTINCT product row. VNish:
        // HHB42631 = BM1362 4x180 int1 (identical decode).
        "s19proplushydro" | "s19pro+hydro" | "antminers19proplushydro" => {
            ModelSpec {
                model_key: "s19proplushydro",
                family_key: "bm1362",
                chip_label: "BM1362",
                chip_id: Some(0x1362),
                chips_per_chain_hint: Some(180),
                pic_type_hint: Some(ModelPicTypeHint::Pic16),
                pic_addrs_hint: None,
                support_tier: SupportTier::Experimental,
            }
        }
        // S19 XP Hydro: HHB566xx/567xx, BM1366, 3 chains x 204 (17x12),
        // interval 1 — stock merge topol sha256 1c1ceb5f…4a3b; VNish:
        // HHB56601 = BM1366 3x204 int1 (identical).
        "s19xphydro" | "antminers19xphydro" => ModelSpec {
            model_key: "s19xphydro",
            family_key: "bm1366",
            chip_label: "BM1366",
            chip_id: Some(0x1366),
            chips_per_chain_hint: Some(204),
            pic_type_hint: Some(ModelPicTypeHint::Pic16),
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        // S19 XP+ Hydro ("+"-generation, NOT the 2022 XP's BM1366):
        // HHB68701/02/03, BM1368, 3 chains x 180 (18x10), interval 1 —
        // single-vendor decode under the R2 precedent; VNish 1.3.5
        // re-decode identical. Air XP+ sibling (am3-s19xp-plus, BHB68707/09
        // BM1368 3x108) corroborates the generation break.
        "s19xpplushydro" | "s19xp+hydro" | "antminers19xpplushydro" => ModelSpec {
            model_key: "s19xpplushydro",
            family_key: "bm1368",
            chip_label: "BM1368",
            chip_id: Some(0x1368),
            chips_per_chain_hint: Some(180),
            pic_type_hint: Some(ModelPicTypeHint::Pic16),
            pic_addrs_hint: None,
            support_tier: SupportTier::EvidenceOnly,
        },
        // S19e XP Hydro: H6HB56702, BM1366, 3 chains x 204 (17x12),
        // interval 1 — two-vendor hwscan decode (VNish 1.3.5 + awesome
        // 1.2.6), re-decoded identically this lane.
        "s19exphydro" | "antminers19exphydro" => ModelSpec {
            model_key: "s19exphydro",
            family_key: "bm1366",
            chip_label: "BM1366",
            chip_id: Some(0x1366),
            chips_per_chain_hint: Some(204),
            pic_type_hint: Some(ModelPicTypeHint::Pic16),
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        // ANTSPACE U3S19XP+H container ("+"-generation): H1HB68601, BM1368,
        // 3 chains x 180 (18x10), interval 1 — VNish 1.3.5 hwscan decode
        // (model-longtail 2026-10-15; the identical DB ships inside the
        // held cv-platform fixture vnishru-u3s19xph-cv-nand-v1.3.5.tar.gz
        // sha256 bd5c89e2…daa9d); CV1835 carrier first-party decoded from
        // the held FR-1.4(251215-U3S19XP+H).bmu (sha256 4418fec8…4eae).
        // Sibling corroboration: the registered S19 XP+ Hydro machine set
        // (HHB687xx, BM1368 3x180 int1) is byte-identical geometry. The
        // non-plus U3S19XPH row stays unregistered (see COVERAGE.md).
        "u3s19xpplush" | "u3s19xp+h" | "antmineru3s19xpplush" => ModelSpec {
            model_key: "u3s19xpplush",
            family_key: "bm1368",
            chip_label: "BM1368",
            chip_id: Some(0x1368),
            chips_per_chain_hint: Some(180),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::EvidenceOnly,
        },
        // T19 Hydro: HHB28602, BM1398P population, 4 chains x 104 (52x2),
        // interval 2 — two-vendor decode (VNish 1.3.5 + awesome 1.2.6; the
        // base-S19-Hydro topology twin); stamp joins the official
        // 202212121629 .bmu. NOT the T19 Pro Hydro's BM1366.
        "t19hydro" | "antminert19hydro" => ModelSpec {
            model_key: "t19hydro",
            family_key: "bm1398",
            chip_label: "BM1398",
            chip_id: Some(0x1398),
            chips_per_chain_hint: Some(104),
            pic_type_hint: Some(ModelPicTypeHint::Pic16),
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        // T19 Pro Hydro: HHB566xx/567xx, BM1366, 3 chains x 204 (17x12),
        // interval 1 — stock topol sha256 55caa742…b5dca; VNish: HHB56702 =
        // BM1366 3x204 int1 (identical). NOT the air T19's BM1398.
        "t19prohydro" | "antminert19prohydro" => ModelSpec {
            model_key: "t19prohydro",
            family_key: "bm1366",
            chip_label: "BM1366",
            chip_id: Some(0x1366),
            chips_per_chain_hint: Some(204),
            pic_type_hint: Some(ModelPicTypeHint::Pic16),
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        // Antminer S19j classic (non-Pro, hashboard BHB42701). Identity
        // CORRECTED 2026-09-02 (Gauntlet lane B5b): the prior "BM1398
        // identity-only" attribution is REFUTED by Bitmain's own stock
        // topology DB — the S19j merge image's 15-machine `config[]` DB
        // states BHB42701 = BM1362 (`asic_addr "0x1362"`), 108 ASICs/chain
        // (12x9 placement grid exactly populated), 36 voltage domains x 3,
        // address interval 2, 65 big + 514 small cores, chain MCU labeled
        // PIC1704 @ 0x20, PSU APW12 @ 0x10 gpio 907. Exact source:
        //
        // 02_Antminer_S19j_zynq7007/components/minerfs.image.gz.tree/etc/
        // topol.conf` (sha256 61a6404b..., entry BHB42701; byte-identical in
        // both zynq7007 records). Transcription + pins:
        // `dcentrald-silicon-profiles::s19_family_stock_topol`;
        // adjudication: PHASE_A_EVIDENCE_REPORT.md §3.6 (SETTLED).
        // Registered BoardDesc row: `am2-s19j-classic` — distinct from the
        // S19j Pro's `am2-s19j` key (different hashboard; Denied,
        // capture-first, no runtime sharing). Evidence-only tier unchanged:
        // no unit ever contacted, no callable runtime, no live PIC/PSU
        // contract. The `s19jclassic` alias (model-longtail 2026-10-15)
        // resolves the am2-s19j-classic acceptance row to THIS spec — the
        // union model "S19J" (Braiins/VNish) is the classic, and its board
        // row is the BHB42701 carrier; the S19j Pro rides am2-s19j via the
        // s19jpro key.
        "s19j" | "s19jclassic" => ModelSpec {
            model_key: "s19j",
            family_key: "bm1362",
            chip_label: "BM1362",
            chip_id: Some(0x1362),
            chips_per_chain_hint: Some(108),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        // Antminer S19j+ — identity adjudicated two-vendor (VNish 1.3.5 +
        // awesome 1.2.6 aml pkgs BOTH map "Antminer S19j+" to BHB42701 =
        // the S19j-classic board, BM1362 3x108 interval 2 — matching the
        // am2-s19j-classic stock topol as third source; the VNish hwscan DB
        // literally binds "Antminer S19j+" and "Antminer S19j" to the same
        // code BHB42701). The merge .bmu is dual-carrier-class; the
        // registered am3-s19jplus row evidences the AML side. Geometry is
        // the classic's 108/chain — same silicon, distinct product name.
        "s19jplus" | "s19j+" | "antminers19jplus" => ModelSpec {
            model_key: "s19jplus",
            family_key: "bm1362",
            chip_label: "BM1362",
            chip_id: Some(0x1362),
            chips_per_chain_hint: Some(108),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::EvidenceOnly,
        },
        "s19jpro" | "antminers19jpro" => ModelSpec {
            model_key: "s19jpro",
            family_key: "bm1362",
            chip_label: "BM1362",
            chip_id: Some(0x1362),
            chips_per_chain_hint: Some(126),
            pic_type_hint: None,
            pic_addrs_hint: None,
            // The acceptance row is the Zynq AM2 target whose mining path is
            // offline/live proven at the Experimental tier. Keep the generic
            // SKU token aligned with that callable-runtime claim; the distinct
            // CV1835 target remains separately fail-closed in BoardDesc.
            support_tier: SupportTier::Experimental,
        },
        // S19j Pro on am2 X19 control board (Zynq + BM1362 + dsPIC33 @ 0x20-0x22).
        // Dedicated entry so `Model::S19jProAm2::spec()` has a registered ModelSpec
        // and the string key resolves unambiguously. Full hardware constants live
        // in `S19JPRO_AM2_SPEC` (ModelExtendedSpec).
        "s19jproam2" => ModelSpec {
            model_key: "s19jproam2",
            family_key: "bm1362",
            chip_label: "BM1362",
            chip_id: Some(0x1362),
            chips_per_chain_hint: Some(126),
            pic_type_hint: Some(ModelPicTypeHint::DsPic),
            pic_addrs_hint: Some(S19JPRO_AM2_PIC_ADDRS),
            support_tier: SupportTier::Experimental,
        },
        "s19xp" | "antminers19xp" => ModelSpec {
            model_key: "s19xp",
            family_key: "bm1366",
            chip_label: "BM1366",
            chip_id: Some(0x1366),
            chips_per_chain_hint: Some(110),
            // R12 exact production factory selects the retained AML PSU owner.
            // NoPic describes software custody; populated factory PICs are untouched.
            pic_type_hint: Some(ModelPicTypeHint::NoPic),
            pic_addrs_hint: Some(&[]),
            support_tier: SupportTier::Experimental,
        },
        "s19jxp" | "antminers19jxp" => ModelSpec {
            model_key: "s19jxp",
            family_key: "bm1366",
            chip_label: "BM1366",
            chip_id: Some(0x1366),
            chips_per_chain_hint: Some(110),
            // R12 exact production factory selects the retained AML PSU owner.
            // NoPic describes software custody; populated factory PICs are untouched.
            pic_type_hint: Some(ModelPicTypeHint::NoPic),
            pic_addrs_hint: Some(&[]),
            support_tier: SupportTier::Experimental,
        },
        // Antminer S19 XP+ (AIR, the "+" generation — NOT the 2022 S19 XP's
        // BM1366): BHB68707/09, BM1368, 3 chains x 108 (12 domains x 9),
        // interval 2 — single-vendor VNish decode under the R2/R9 precedent
        // (silicon-rows 2026-10-13; this lane re-derived the decode
        // byte-identically from the r-queue-pinned hwscan build). ePIC,
        // VNish and LuxOS all list S19 XP+. Registered board row
        // am3-s19xp-plus (BHB68 carrier); stock_info names Bitmain's own
        // FR-1.4(250726-S19-XP+) build — first-party product-existence
        // proof; the official image remains the second-source target.
        "s19xpplus" | "s19xp+" | "antminers19xpplus" => ModelSpec {
            model_key: "s19xpplus",
            family_key: "bm1368",
            chip_label: "BM1368",
            chip_id: Some(0x1368),
            chips_per_chain_hint: Some(108),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::EvidenceOnly,
        },
        // Exact A126 and Plus120 factory profiles select PSU software custody.
        // Classic BHB42601/21/41 keeps its separate PIC-controlled route.
        "s19jproa" | "antminers19jproa" => ModelSpec {
            model_key: "s19jproa",
            family_key: "bm1362",
            chip_label: "BM1362",
            chip_id: Some(0x1362),
            chips_per_chain_hint: Some(126),
            pic_type_hint: Some(ModelPicTypeHint::NoPic),
            pic_addrs_hint: Some(&[]),
            support_tier: SupportTier::Experimental,
        },
        "s19jpro+" | "s19jproplus" | "antminers19jpro+" => ModelSpec {
            model_key: "s19jproplus",
            family_key: "bm1362",
            chip_label: "BM1362",
            chip_id: Some(0x1362),
            chips_per_chain_hint: Some(120),
            pic_type_hint: Some(ModelPicTypeHint::NoPic),
            pic_addrs_hint: Some(&[]),
            support_tier: SupportTier::Experimental,
        },
        // Antminer S19 Pro++ (BHB56902) — stock-settled S19k-class identity
        // row (firmware-acquisition F2, 2026-10-14; applied by the
        // registry-proposals lane 2026-10-15 after re-verifying the bytes:
        // the archive was re-downloaded from the MANIFEST provenance URL and
        // matched both its sha256 and the catalog's published MD5).
        //
        // Evidence: Bitmain's own stock `topol.conf` inside the
        // `Antminer-S19-Pro++-merge-release-20241106074022.bmu` zynq
        // partition (sha256
        // `f885c19aafc86b8a022a0fda28715be8ac2a48842fe2181482b2e0c45d08417a`,
        // `MANIFEST.tsv` row [s19propp]): single machine config BHB56902,
        // ZYNQ7007, `asic_id "BM1366"` @ 0x1366 (112 big + 894 small cores,
        // 8 small/core), `asic_domain_num 1`, `asic_addr_interval 2`,
        // `chain_num 3` × `chain_asic_num 77`, stock `PIC1704 @ 0x20` slot
        // label, PSU APW12 versions
        // [66,67,113,114,115,117,118,119,120] @ 0x10, GPIO907. Merge
        // partition set: BHB56XXX on AML/CV/Zynq — no BB record (the
        // S19-family BB control board exits the merge set by 2023-06, F9).
        //
        // This is byte-for-byte the geometry the registry pins for
        // `s19k`/`s19kpro` (77/ch Experimental rows, live `a lab unit`/`a lab unit`
        // units) — a second INDEPENDENT stock topol for the S19k-class
        // population, and independent stock-file corroboration of the
        // pinned interval law (F7): stock declares `asic_addr_interval 2`
        // at 77 chips/chain in two independent builds, which the generic
        // `SerialChainGeneration::addr_interval_for_chips` floor(256/77)=3
        // default contradicts — the wire-B module already refuses that
        // default and this row must never consume it. EvidenceOnly: no
        // board_desc row exists for the product and no unit was contacted;
        // the pic hint is the stock slot LABEL, not a populated-part proof.
        // See `model-rs-key-without-matrix-row:s19propp` in
        // `scripts/check_support_matrix_drift.py`.
        "s19propp" | "s19pro++" | "antminers19pro++" => ModelSpec {
            model_key: "s19propp",
            family_key: "bm1366",
            chip_label: "BM1366",
            chip_id: Some(0x1366),
            chips_per_chain_hint: Some(77),
            pic_type_hint: Some(ModelPicTypeHint::Pic16),
            pic_addrs_hint: None,
            support_tier: SupportTier::EvidenceOnly,
        },
        // The 115 TH/s nameplate identifies the product family. Exact board
        // admission still checks the controller, firmware and route identity.
        "s19k" | "s19kpro" | "antminers19kpro" | "s19kpro115t" | "antminers19kpro115t"
        | "s19kpro115th" | "antminers19kpro115th" | "s19kpro115ths"
        | "antminers19kpro115ths" => ModelSpec {
            model_key: "s19k",
            family_key: "bm1366",
            chip_label: "BM1366",
            chip_id: Some(0x1366),
            chips_per_chain_hint: Some(77),
            // S19K Pro is NoPic per `/etc/bosminer.toml` model
            // "Antminer S19K Pro NoPic" on .78 (BraiinsOS+ 25.07-plus,
            // 2026-04-29). Voltage via TAS5782M kernel-managed.
            pic_type_hint: Some(ModelPicTypeHint::NoPic),
            pic_addrs_hint: Some(&[]),
            // The am3-s19k acceptance row is an explicit Experimental
            // callable runtime. Preserve that claim here; install and bench
            // readiness remain governed by their independent gates.
            support_tier: SupportTier::Experimental,
        },
        "s21" | "antminers21" => ModelSpec {
            model_key: "s21",
            family_key: "bm1368",
            chip_label: "BM1368",
            chip_id: Some(0x1368),
            // FIRST-PARTY factory confirmation (Gauntlet B10, 2026-09-02):
            // Bitmain's own S21 test jig Config.ini (amtc-s21-jig, sha256
            // fab1a64d...) pins Board_Name BHB68603 = BM1368, Asic_Num 108,
            // 12 voltage domains x 9 — agreeing with the Lane I live/enum
            // resolution (3x108=324 full SKU; the .135 unit populates slot
            // 2). Transcribed in s21_family_stock_topol.
            chips_per_chain_hint: Some(108),
            // NoPic here is the live-proven Amlogic CONTROL-BOARD software
            // posture (TAS5782M kernel-DTB + PSU PMBus/GPIO; ftrace shows
            // zero PIC I2C traffic), NOT a silicon statement: the B10
            // factory evidence proves the BHB68603 hashboard POPULATES a
            // PIC1704 (the jig flashes it; the shipped bench config sets
            // Read_Temperature_From_Pic: false). The stock air AML record
            // is sealed — whether any AML build ever addresses the PIC at
            // runtime is unknown. Keep NoPic (it is the correct runtime
            // contract for the only held platform); a zynq-class board on
            // the same hashboards would face live PIC1704 silicon.
            pic_type_hint: Some(ModelPicTypeHint::NoPic),
            pic_addrs_hint: Some(&[]),
            support_tier: SupportTier::Experimental,
        },
        "t21" => ModelSpec {
            model_key: "t21",
            family_key: "bm1368",
            chip_label: "BM1368",
            chip_id: Some(0x1368),
            chips_per_chain_hint: Some(108),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        // ---- S21-family hydro/imm rows (model-longtail 2026-10-15).
        // Promoted Zynq-7007S hydro rows use the unified `zynq_hydro_mining`
        // executor + live `HydroCoolingOwner`; Amlogic immersion/hydro rows
        // remain fail-closed `EvidenceOnly`.
        //
        // S21 Hydro: HHB686xx/685xx/68701, BM1368, 3 chains x 216 (12x18;
        // HHB68701 carries 10x18=180), interval 1 — stock topol sha256
        // 66ee4e64…1e69; VNish: HHB68501/HHB68601 = BM1368 3x216 int1
        // (identical).
        "s21hydro" | "antminers21hydro" => ModelSpec {
            model_key: "s21hydro",
            family_key: "bm1368",
            chip_label: "BM1368",
            chip_id: Some(0x1368),
            chips_per_chain_hint: Some(216),
            pic_type_hint: Some(ModelPicTypeHint::Pic16),
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        // Signed Zynq FR-1.23/FR-1.135 and signed Cvitek February 2025
        // topology agree on BM1370 and three 95-chip chains. Zynq FR-1.23
        // and FR-1.135 declare different address intervals.
        "s21plushydro" | "s21+hydro" | "antminers21plushydro" | "antminers21+hydro"
        | "s21plushyd" | "s21+hyd" | "antminers21plushyd" | "antminers21+hyd" => ModelSpec {
            model_key: "s21plushydro",
            family_key: "bm1370",
            chip_label: "BM1370",
            chip_id: Some(0x1370),
            chips_per_chain_hint: Some(95),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        // H6HB70704 in the signed Hydro release, published HV PSU variant.
        "s21plushydrohv" | "s21+hydrohv" | "antminers21+hydrohv"
        | "s21+hydhv" | "antminers21+hydhv" => ModelSpec {
            model_key: "s21plushydrohv",
            family_key: "bm1370",
            chip_label: "BM1370",
            chip_id: Some(0x1370),
            chips_per_chain_hint: Some(95),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        // H6HB70502 in signed FR-1.70, published HV PSU variant.
        "s21xphydrohv" | "antminers21xphydrohv" | "s21xphydhv" | "antminers21xphydhv" => ModelSpec {
            model_key: "s21xphydrohv",
            family_key: "bm1370",
            chip_label: "BM1370",
            chip_id: Some(0x1370),
            chips_per_chain_hint: Some(160),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        // S21 XP Hydro: H6HB706xx/H6HB70501/H1HB70601, BM1370, 3 chains x
        // 160 (20x8), interval 1 — stock topol sha256 383d5737…645a +
        // Bitmain S21xp-hydro jig asic=BM1370 hard gate; VNish: H6HB70501
        // = BM1370 3x160 int1 (identical).
        "s21xphydro" | "antminers21xphydro" => ModelSpec {
            model_key: "s21xphydro",
            family_key: "bm1370",
            chip_label: "BM1370",
            chip_id: Some(0x1370),
            chips_per_chain_hint: Some(160),
            pic_type_hint: Some(ModelPicTypeHint::Pic16),
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        // S21e XP Hydro (`am2-s21e-xp-hydro`, H6HB70602) — promoted Zynq-7007S
        // hydro SKU, separated from the container U3S21EXPH (`am2-u3s21exph`).
        "s21exphydro" | "antminers21exphydro" => ModelSpec {
            model_key: "s21exphydro",
            family_key: "bm1370",
            chip_label: "BM1370",
            chip_id: Some(0x1370),
            chips_per_chain_hint: Some(160),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::Experimental,
        },
        // ANTSPACE U3S21EXPH container (`am2-u3s21exph`) remains honestly gated
        // EvidenceOnly until container-map capture lands.
        "u3s21exph" | "antmineru3s21exph" => ModelSpec {
            model_key: "u3s21exph",
            family_key: "bm1370",
            chip_label: "BM1370",
            chip_id: Some(0x1370),
            chips_per_chain_hint: Some(160),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::EvidenceOnly,
        },
        // S21 Immersion (base-S21 immersion, distinct from XP Imm):
        // IHB68601, BM1368, 3 chains x 156, interval 1 — two-vendor hwscan
        // decode (VNish 1.3.5 + awesome 1.2.6), re-decoded identically;
        // stamp joins the official Antminer-S21Imm-AML-release-
        // 202408061155.bmu. NOT am3-s21's 108/board geometry.
        "s21imm" | "s21 immersion" | "antminers21imm" => ModelSpec {
            model_key: "s21imm",
            family_key: "bm1368",
            chip_label: "BM1368",
            chip_id: Some(0x1368),
            chips_per_chain_hint: Some(156),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::EvidenceOnly,
        },
        // Geometry (Lane J, 2026-09-01): chips_per_chain_hint=65 is per-board;
        // the full SKU is 3 chains x 65 = 195. Two independent held sources agree:
        // bosminer `model-list.json` (A3HB70601/70602 -> BM1370, num_domains 13,
        // num_per_hb 65, num_per_domain 5; SHA-256 c79f56e2...) and the ePIC jig
        // hashboard DB (A3HB706xx chain_num=3, chain_asic_num=65). Daemon SSOT
        // `dcentrald-silicon-profiles/src/bm1370.rs` pins 3x65=195.
        //
        // Exact Pro/XP production models independently select the retained
        // AML PSU voltage-controller backend (R14, 2026-09-07). Factory
        // PIC presence remains distinct from this NoPic software ownership.
        "s21pro" | "antminers21pro" => ModelSpec {
            model_key: "s21pro",
            family_key: "bm1370",
            chip_label: "BM1370",
            chip_id: Some(0x1370),
            chips_per_chain_hint: Some(65),
            pic_type_hint: Some(ModelPicTypeHint::NoPic),
            pic_addrs_hint: Some(&[]),
            support_tier: SupportTier::Experimental,
        },
        // Antminer S21 Pro+ (2026-03 refresh) — chip+geometry SETTLED by the
        // VNish 1.3.5 hwscan decode (model-longtail 2026-10-15; fixture
        // vnishru-s21pro-plus-aml-nand-v1.3.5.tar.gz sha256 13e0c341…0445,
        // hwscan build md5 8e636a57): A3HB70606 = BM1370, 3 boards x 65
        // chips (13 domains x 5), interval 2, air, stock_info
        // FR-1.48(260403-S21-Pro+) 3510 W / 15.0 J/TH. Single-vendor under
        // the R2/R9 precedent (awesome 1.2.6 predates the refresh);
        // corroborating siblings in the SAME DB generation: S21 Pro air
        // (A3HB706xx, registered BM1370 3x65) and the S21++ decode below.
        // The held FR-1.88 .bmu (sha256 e60fbd13…34ed) remains an
        // encrypted AMLSECU single — the queued stock decode target.
        //
        // 2026-11-05 bounded negative (lane S21-PSU-DIALECT D-6, §8.3): the
        // 1.3.5 `miner-model.json` schema DROPPED the `psu` block, so this
        // row's accepted-PSU-key set is UNKNOWN from the vendor DB (its
        // air siblings carried [194,193,106] in 1.2.6/1.2.7, but that is
        // not inheritable evidence). Known 1.3.5 facts: board.temp_readout
        // = `via-bus-switch` with need_mode_change=true (706-series sensor
        // pattern like S21 Pro), 4 fans <=7000 rpm, default_volt 14500 mV,
        // stock_info FR-1.48(260403-S21-Pro+) — and the held stock
        // FR-1.79/1.88 lineage is NEWER than the DB's citation. PSU cells
        // stay UNKNOWN until an FR-series decode or a 1.3.5 cgminer trace.
        "s21proplus" | "s21pro+" | "antminers21proplus" => ModelSpec {
            model_key: "s21proplus",
            family_key: "bm1370",
            chip_label: "BM1370",
            chip_id: Some(0x1370),
            chips_per_chain_hint: Some(65),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::EvidenceOnly,
        },
        // Antminer S21+ is a distinct BM1370 platform, not an S21 Pro alias.
        //
        // Exact held evidence:
        // -
        //   03-bosminer/model-list.json` (16,854 bytes, SHA-256
        //   c79f56e2d2a3f1e593b21d8a79a5364b2997e76f09b2ee9167fac64d1bf7dfe0)
        //   records S21+ / A3HB70701 as BM1370, 11 domains x 5 = 55 chips,
        //   while S21 Pro / A3HB70601,A3HB70602 is 13 x 5 = 65 chips.
        // This row is identity/geometry only. Its exact amlogic-s21plus
        // BoardDesc has no executable carrier contract, so dispatch refuses
        // it and the tier must not claim runtime support.
        "s21+" | "s21plus" | "antminers21+" | "antminers21plus" => ModelSpec {
            model_key: "s21plus",
            family_key: "bm1370",
            chip_label: "BM1370",
            chip_id: Some(0x1370),
            chips_per_chain_hint: Some(55),
            // Held vendor corpora conflict on controller/PSU/PIC routing for
            // A3HB707xx. Preserve only the closed silicon/geometry facts.
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::EvidenceOnly,
        },
        // Antminer S21++ (2026-05 refresh) — chip+geometry SETTLED by the
        // VNish 1.3.5 hwscan decode (model-longtail 2026-10-15; fixture
        // vnishru-s21plus-plus-aml-nand-v1.3.5.tar.gz sha256 e8985c64…7076,
        // hwscan build md5 8e636a57): A3HB70705 = BM1370, 3 boards x 55
        // chips (11 domains x 5), interval 2, air, stock_info
        // FR-0.9(260513-S21++) 3564 W / 16.5 J/TH. Single-vendor under the
        // R2/R9 precedent; the 707 (S21+) machine-series + the registered
        // S21+ air geometry (A3HB707xx, BM1370 11x5=55) corroborate both
        // chip class and per-chain count. All four competitors list S21++.
        // The held FR-1.6(260630-S21++).bmu (sha256 c0ab12a6…bfeb) remains
        // an encrypted AMLSECU single — the queued stock decode target.
        //
        // 2026-11-05 bounded negative (lane S21-PSU-DIALECT D-6, §8.3): the
        // 1.3.5 `miner-model.json` schema DROPPED the `psu` block — the
        // accepted-PSU-key set is UNKNOWN from the vendor DB (air siblings'
        // [194,193,106] is not inheritable). Known 1.3.5 facts: board
        // A3HB70705, temp_readout `direct` (707-series follows base-S21
        // direct readout — no bus switch, need_mode_change=false), 4 fans
        // <=7000 rpm, preset voltage floor 12000 mV, stock_info
        // FR-0.9(260513-S21++) 3564 W / 16.5 J/TH. PSU cells stay UNKNOWN
        // until an FR-series decode or a 1.3.5 cgminer trace.
        "s21pp" | "s21++" | "s21plusplus" | "antminers21plusplus" => ModelSpec {
            model_key: "s21pp",
            family_key: "bm1370",
            chip_label: "BM1370",
            chip_id: Some(0x1370),
            chips_per_chain_hint: Some(55),
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::EvidenceOnly,
        },
        "s21xp" | "antminers21xp" => ModelSpec {
            model_key: "s21xp",
            family_key: "bm1370",
            chip_label: "BM1370",
            chip_id: Some(0x1370),
            // Exact held
            // 2026-04-29/03-bosminer/model-list.json` (16,854 bytes, SHA-256
            // c79f56e2d2a3f1e593b21d8a79a5364b2997e76f09b2ee9167fac64d1bf7dfe0):
            // A3HB70501, 13 domains x 7 chips = 91 chips on one hashboard.
            // The former 230 value was an explicitly approximate support-
            // matrix scaffold and is refuted by both this roster and the
            // in-tree hashboard catalog.
            chips_per_chain_hint: Some(91),
            // The exact production model selects PsuAsVoltageController on
            // the AML key3 backend (R14, 2026-09-07). NoPic denotes this
            // software owner; physical factory PIC silicon remains recorded.
            pic_type_hint: Some(ModelPicTypeHint::NoPic),
            pic_addrs_hint: Some(&[]),
            support_tier: SupportTier::Experimental,
        },
        // S21 XP Immersion is a distinct product identity even though it uses
        // the same BM1370 13x7 hashboard geometry as S21 XP air. Exact held
        // evidence associates it with M1HB70602. Held stock package
        // `FR-1.38(251031-S21XP-Imm).bmu` is 16,749,568 bytes, SHA-256
        // 861bb50fab4e36c81c0fe4d3fdea671da5d2653604cf61a170b5e444f3d552a0,
        // but remains a root-unauthenticated opaque code-9 package. No exact
        // carrier/PIC/PSU tuple is admitted, so this row stays management-only.
        "s21xpimm" | "s21xpimmersion" | "antminers21xpimm" | "antminers21xpimmersion" => {
            ModelSpec {
                model_key: "s21xpimm",
                family_key: "bm1370",
                chip_label: "BM1370",
                chip_id: Some(0x1370),
                chips_per_chain_hint: Some(91),
                pic_type_hint: None,
                pic_addrs_hint: None,
                support_tier: SupportTier::EvidenceOnly,
            }
        }
        // Antminer S21e Hyd. (H6HB70801/70802) — stock-settled hydro
        // identity row (firmware-acquisition F3, 2026-10-14; applied by
        // the registry-proposals lane 2026-10-15 after re-verifying the
        // bytes).
        //
        // Evidence: Bitmain's own stock `topol.conf` inside the
        // `FR-1.42(251016-S21e Hyd.).bmu` zynq partition (sha256
        // `4c8343588ec93ce2395f0ea2fd2cb1d40d2cb88ff222d4d9f91f556a443ba660`,
        // `MANIFEST.tsv` row [s21eh]): TWO machine configs (H6HB70801,
        // H6HB70802), ZYNQ7007, `asic_id "BM1370"` @ 0x1370 (128 big +
        // 2040 small cores, 16 small/core), `asic_domain_num 4`,
        // `asic_addr_interval 1` — STOCK says interval 1 (the VNish 1.3.5
        // hwscan's interval-2 is the recorded dissent; hydro BM1370 stays
        // interval-1 like the 160-population, F3's adjudication) —
        // `chain_num 3` × `chain_asic_num 85` (17 domains × 5), NO pic
        // entry (the hydro NoPic posture), PSU APW11 @ 0x10, GPIO907,
        // `AT24C02D @ 0x50`. Merge partition set `AMLCtrl_H6HB70801` +
        // `zynq7007_HHB70801` — a 708-generation pair added to the
        // control-board atlas (F9).
        //
        // Fourth BM1370 population in the corpus set: 65 (S21 Pro air,
        // 13×5), 91 (S21 XP air, 13×7), 160 (S21 XP hydro, 20×8), now 85
        // (this row, 17×5). The Zynq and Amlogic controllers have separate
        // BoardDesc rows for the same product.
        // EvidenceOnly: no unit was contacted and the AML registry key,
        // PSU factory chain and GPIO437 polarity were never traced. See
        // `model-rs-key-without-matrix-row:s21eh` in
        // `scripts/check_support_matrix_drift.py`.
        // Zynq-7007S S21e Hydro (`am2-s21e-hydro`, H6HB70801/70802) — promoted
        // unified hydro runtime, separate from the uncaptured Amlogic row below.
        "s21ehydrozynq" => ModelSpec {
            model_key: "s21ehydrozynq",
            family_key: "bm1370",
            chip_label: "BM1370",
            chip_id: Some(0x1370),
            chips_per_chain_hint: Some(85),
            pic_type_hint: Some(ModelPicTypeHint::NoPic),
            pic_addrs_hint: Some(&[]),
            support_tier: SupportTier::Experimental,
        },
        // Amlogic S21e Hydro (`amlogic-s21ehydro`) stays fail-closed EvidenceOnly.
        "s21eh" | "s21ehyd" | "s21ehydro" | "antminers21ehyd" | "antminers21ehydro" => ModelSpec {
            model_key: "s21eh",
            family_key: "bm1370",
            chip_label: "BM1370",
            chip_id: Some(0x1370),
            chips_per_chain_hint: Some(85),
            pic_type_hint: Some(ModelPicTypeHint::NoPic),
            pic_addrs_hint: Some(&[]),
            support_tier: SupportTier::EvidenceOnly,
        },
        "t23" | "s23" => ModelSpec {
            model_key: "s23",
            family_key: "bm13xx-next",
            chip_label: "BM13??",
            chip_id: None,
            chips_per_chain_hint: None,
            pic_type_hint: None,
            pic_addrs_hint: None,
            support_tier: SupportTier::Blind,
        },
        _ => return None,
    };

    Some(spec)
}

pub fn model_chip_id(model: &str) -> Option<u16> {
    lookup_model(model).and_then(|spec| spec.chip_id)
}

pub fn model_family_key(model: &str) -> Option<&'static str> {
    lookup_model(model).map(|spec| spec.family_key)
}

pub fn model_key(model: &str) -> Option<&'static str> {
    lookup_model(model).map(|spec| spec.model_key)
}

pub fn model_chip_label(model: &str) -> Option<&'static str> {
    lookup_model(model).map(|spec| spec.chip_label)
}

/// Reconcile the ASIC chip label (e.g. `"BM1387"`) from a known
/// `/etc/dcentos/board_target` marker.
///
/// P1-1 (D-12): once the control board / board family is identified — either
/// from the baked `/etc/dcentos/board_target` overlay file or post-enumeration
/// — the ASIC silicon is no longer ambiguous. An `am1-s9` board is BM1387, an
/// `am2-s19pro` is BM1398, an `am3-s21` is BM1368, etc. Callers use this to
/// replace a placeholder `"Auto-detect"` `chip_type` with the real chip on the
/// REST / CGMiner / Prometheus surfaces, so fleet tools (pyasic / asic-rs /
/// Foreman) can classify the unit instead of seeing `"Antminer (Auto-detect)"`.
///
/// The accepted markers are the exact strings the Buildroot post-build hooks
/// write to `/etc/dcentos/board_target` (plus a few pyasic-friendly spelling
/// aliases). Returns `None` for any marker that does NOT pin a single chip
/// family — a bare `am2` / `am3-aml` / `am3-bb` with no model suffix,
/// `unknown`, or empty. Truth-contract: never fabricate a chip on an
/// unidentified board; the caller keeps its honest `"Auto-detect"` fallback in
/// that case.
pub fn board_target_chip_label(board_target: &str) -> Option<&'static str> {
    // `normalize_model_token` lower-cases and strips non-alphanumeric bytes
    // (keeping '+'), so e.g. "am1-s9" → "am1s9", "am3-s19jpro-aml" →
    // "am3s19jproaml".
    let marker = normalize_model_token(board_target);
    let label = match marker.as_str() {
        // am1 — Zynq S9 (BM1387).
        "am1s9" | "am1s9i" | "am1s9j" => "BM1387",
        // S9-generation completion rows (2026-10-11 registry wave): lineage-only
        // identities from held images — S9D (dual-bus, bmminer AES-encrypted,
        // NOT-IMPLEMENTED) and T9/T9+ — all bind BM1387 per skus.conf/board_desc.
        "am1s9d" | "am1t9" | "am1t9plus" => "BM1387",
        // The registered Hydro row proves BM1387 lineage only. It has no
        // complete-miner ModelSpec and remains management-only.
        "am1s9hydro" => "BM1387",
        // am1 — Zynq S9 SE / S9k (BM1393), whose native C43 owner admits the
        // exact carrier and independently observed ASIC identity.
        "am1s9se" | "am1s9k" => "BM1393",
        // am1 — Zynq S15 (BM1391, 7nm). Exact native target (see skus.conf
        // `am1-s15`, chip_id 0x1391); the chip LABEL resolves here for
        // detection/identity so an S15 board_target is not mislabeled
        // "Auto-detect"; the native owner binds the exact carrier. Mirrors
        // lookup_model("s15") = BM1391 (the other resolution path).
        "am1s15" | "am1t15" | "s15" | "t15" => "BM1391",
        // am2 — Zynq X17/X19 control boards. The bare "am2" family is shared
        // by BM1398 (S19/S19 Pro) and BM1362 (S19j Pro), so only the
        // model-suffixed board_target pins the chip.
        "am2s19pro" | "am2s19" | "am2s19a" | "am2s19plus" | "am2t19" | "x19t19" => "BM1398",
        // S19a Pro (BHB28501): the acquired stock topol names
        // `asic_id "BM1398S"` (firmware-acquisition F1, 2026-10-14;
        // re-verified registry-proposals lane) — a DISTINCT silicon
        // string from plain BM1398 per the S19a doctrine, so this label
        // carries the -S suffix. Identity label only.
        "am2s19apro" => "BM1398S",
        // S19i (NBS2003): stock topol + VNish 1.3.5 hwscan BOTH settle
        // BM1360 (model-longtail 2026-10-15) — a dedicated-machine stock
        // declaration, not the series-presumed BM1398.
        "am2s19i" => "BM1360",
        // S19 Pro(A) vendor-DB-settled BM1398 row and the T19 Hydro
        // stock-settled BM1398P lineage row. Identity labels only.
        "am2s19proa" | "am2t19hydro" => "BM1398",
        // S19 Hydro (am2-s19-hydro, registry 2026-10-12): stock-settled
        // BM1398P geometry (HHB28601, distinct from the S19 Pro Hydro BM1362
        // refresh). Capture-first management-only; label is identity only.
        "am2s19hydro" => "BM1398",
        "am2s19j" | "am2s19jpro" | "am2s19jprozynq" | "am2s19jproxil25" | "am2xil25" => "BM1362",
        // S19j-classic alias row plus the hydro/container wave rows: stock
        // topology DBs settle BM1362 (S19j-classic, S19 Pro/Pro+ Hydro) and
        // BM1366 (S19 XP Hydro, T19 Pro Hydro). S21 Hydro is BM1368,
        // and signed S21+ Hydro and S21e Hydro topology declares BM1370.
        // These are capture-first management-only rows;
        // the label is identity
        // only and grants no runtime admission.
        "am2s19jclassic" | "am2s19prohydro" | "am2s19proplushydro" => "BM1362",
        // S19j Plus + the wave-8 s19-refresh two-vendor rows (am3-s19-88 /
        // am3-s19-126: BM1362 3×88 / 3×126 int2 per the held merge-release
        // + vendor-DB decodes). Management-only; label is identity only.
        "am3s19jplus" | "am3s1988" | "am3s19126" => "BM1362",
        // T19 Pro Hydro (am2-t19pro-hydro, registry 2026-10-11 wave
        // 45218bffa): BM1366 by the S19 XP Hydro stock-topology DB set.
        "am2s19xp" | "am2s19xphydro" | "am2t19prohydro" => "BM1366",
        // S19 eXP Hydro keeps the XP-generation BM1366; the XP+ refresh
        // generation — hydro row and the wave-9 R9 single-vendor air row —
        // is BM1368 (matches the air S19 XP+ decode).
        "am2s19exphydro" => "BM1366",
        // S19 Pro Hydro (120): the HHB30601 variant (wave-19 fleet-lift
        // desk decode of the held VNish 1.3.5 model DB) — BM1360 4x120
        // int2, DISTINCT from the family base's BM1362 4x180.
        "am2s19prohydro120" => "BM1360",
        "am2s19xpplushydro" | "am3s19xpplus" | "cv1835u3s19xpplush" => "BM1368",
        // S21 Immersion (identity-only) rides the S21 BM1368 part.
        "am2s21hydro" | "amlogics21imm" => "BM1368",
        "am2s21plushydro" | "am2s21plushydrohv" | "am2s21xphydrohv"
        | "cv1835s21plushydro" | "am2s21ehydro" => "BM1370",
        // S21e Hydro: BM1370, 3×85 stock interval 1 in signed FR-1.42.
        // S21e XP Hydro ≡ U3S21EXPH container (three-way settled BM1370:
        // jig + held FR-1.76 .bmu + VNish 1.3.5 hwscan, model-longtail
        // 2026-10-15); the S21 Pro+/S21++ refresh rows settle BM1370 from
        // the same hwscan DB generation (single-vendor, R2/R9 precedent).
        "am2s21xphydro" | "am2u3s21exph" | "amlogics21ehydro" | "am2s21exphydro" => "BM1370",
        "amlogics21proplus" | "amlogics21plusplus" => "BM1370",
        "am2s17" | "am2s17p" | "am2s17pro" | "am2t17" => "BM1397",
        // Operator-confirmed 2026-08-03 and corrected repo-wide in `1eae28615`:
        // the '+' variants are BM1397; only the 'e' variants are BM1396. These two
        // rows were reversed, and `skus.conf` was corrected without them, which is
        // what `live_skus_conf_agrees_with_board_target_chip_label_for_every_target`
        // caught. These are identity labels; exact S17e/T17e native admission
        // remains separate from generic serial-chip registration.
        "am2s17plus" | "am2t17plus" => "BM1397",
        "am2s17e" | "am2t17e" | "x17s17edspicplanned" | "x17t17epic16planned" => "BM1396",
        // am3-aml — Amlogic A113D. Disambiguated by the model suffix.
        "am3s21" | "am3t21" => "BM1368",
        "am3s21pro" | "am3s21xp" => "BM1370",
        // Exact evidence-only registry identity; no Pro/XP carrier alias or
        // callable runtime is implied by this display label. The IMM variant
        // row (BM1370 presumed by series, capture-first) joins it here.
        "amlogics21plus" | "amlogics21xpimm" => "BM1370",
        "am3s19k" | "am3s19kpro" | "am3s19xp" | "am3s19jxp" => "BM1366",
        "am3s19jproplus" | "am3s19jproa" => "BM1362",
        "am3s19jproaml" => "BM1362",
        // am3-bb — BeagleBone S19j Pro (BM1362). The bare "am3-bb" row is
        // the board lane target; the -s19jpro suffix pins the exact carrier.
        "am3bb" | "am3bbs19jpro" => "BM1362",
        // cv1835 — Cvitek S19j Pro / S19k Pro / S19 XP / T19 carriers.
        // cv1835-s19kpro registered 2026-11-05 (round-5 CV rail wave 2) —
        // BM1366 per the S19k Pro family's settled decode.
        "cv1835s19jpro" => "BM1362",
        "cv1835s19kpro" => "BM1366",
        "cv1835s19xp" | "cv183xs19xp" | "cv1835s19jxp" => "BM1366",
        // CV wave 2b (2026-11-05): the three VNish-overlay cells registered.
        "cv1835t21" => "BM1368",  // T21 stock topol BHB68701 (cross-carrier chip)
        // Round-5 G3 (2026-11-06): the first Canaan/K230 registry row. The
        // label is the desk-settled 3S silicon (12 x A3197S, chip-ID reg
        // 0x244 = 0x00A3197A — projects/dcent-avalon-a3197s tna_evidence.rs);
        // the wire-protocol admission stays RuntimeDiscovered in board_desc
        // because the A3197S frame law is owned by that crate.
        "avalonnano3s" => "A3197S",
        "cv1835t19" | "cv183xt19" => "BM1398",
        _ => return None,
    };
    Some(label)
}

// NOTE: `model_pic_type_hint` is defined below at line ~601 — it consults
// the RuntimeProfile path (covers X17S17 → DsPic etc) AND falls through to
// the lookup_model spec.pic_type_hint we added in Phase A.2. That single
// implementation handles both old runtime-profile-based models and the
// new spec-based BM136x family (S19K Pro NoPic, S21, etc.).

pub fn model_runtime_profile(model: &str) -> Option<RuntimeProfile> {
    let normalized = normalize_model_token(model);

    match normalized.as_str() {
        "s17" => Some(RuntimeProfile::X17S17),
        "t17" => Some(RuntimeProfile::X17T17),
        "s17+" | "s17plus" => Some(RuntimeProfile::X17S17Plus),
        "t17+" | "t17plus" => Some(RuntimeProfile::X17T17Plus),
        "s17e" => Some(RuntimeProfile::X17S17e),
        "t17e" => Some(RuntimeProfile::X17T17e),
        _ => None,
    }
}

pub fn model_chip_count_hint(model: &str) -> Option<u8> {
    model_runtime_profile(model)
        .and_then(RuntimeProfile::chips_per_chain)
        .or_else(|| lookup_model(model).and_then(|spec| spec.chips_per_chain_hint))
}

pub fn model_pic_type_hint(model: &str) -> Option<ModelPicTypeHint> {
    model_runtime_profile(model)
        .map(RuntimeProfile::pic_type_hint)
        .or_else(|| lookup_model(model).and_then(|spec| spec.pic_type_hint))
}

pub fn model_pic_addrs_hint(model: &str) -> Option<&'static [u8]> {
    model_runtime_profile(model)
        .and_then(RuntimeProfile::pic_addrs_hint)
        .or_else(|| lookup_model(model).and_then(|spec| spec.pic_addrs_hint))
}

#[cfg(test)]
mod tests {
    use super::{
        board_target_chip_label, detect_model_from_platform, lookup_extended_spec, lookup_model,
        model_chip_count_hint, model_chip_id, model_chip_label, model_family_key, model_key,
        model_pic_addrs_hint, model_pic_type_hint, model_runtime_profile,
        Model, ModelPicTypeHint,
        RuntimeProfile, SupportTier,
    };

    #[test]
    fn s9i_s9j_use_exact_bm1387_pic16_beta_profiles() {
        for (model, target, label) in [
            ("s9i", "am1-s9i", "Antminer S9i"),
            ("s9j", "am1-s9j", "Antminer S9j"),
        ] {
            for alias in [model, label] {
                let spec = lookup_model(alias).unwrap();
                assert_eq!(spec.model_key, model);
                assert_eq!(spec.chip_id, Some(0x1387));
                assert_eq!(spec.chips_per_chain_hint, Some(63));
                assert_eq!(spec.pic_type_hint, Some(ModelPicTypeHint::Pic16));
                assert_eq!(spec.pic_addrs_hint, Some(&[0x55, 0x56, 0x57][..]));
                assert_eq!(spec.support_tier, SupportTier::Experimental);

            }
            assert_eq!(board_target_chip_label(target), Some("BM1387"));

        }
        assert_eq!(
            lookup_model("s9").unwrap().support_tier,
            SupportTier::Validated
        );

        assert_eq!(model_chip_id("s9se"), Some(0x1393));
        assert_eq!(model_chip_id("s9k"), Some(0x1393));
    }

    #[test]
    fn s9i_s9j_baked_beta_configs_validate_after_pool_and_start() {
        for source in [
            include_str!("../../configs/beta/am1-s9i-baked-default.toml"),
            include_str!("../../configs/beta/am1-s9j-baked-default.toml"),
            include_str!("../../configs/beta/am1-s9se-baked-default.toml"),
            include_str!("../../configs/beta/am1-s9k-baked-default.toml"),
        ] {
            let mut config: crate::config::DcentraldConfig = toml::from_str(source).unwrap();
            assert!(
                config.mining.enabled,
                "A7 ships mining.enabled = true while blank pool keeps the image idle"
            );
            assert!(!config.has_configured_pool());
            assert!(!config.mining_start_enabled());
            config.validate().expect("initial idle image");
            config.pool.url = "stratum+tcp://127.0.0.1:3333".into();
            config.pool.worker = "beta-test".into();
            config.mining.enabled = true;
            config.validate().expect("pool and Start require no acknowledgment file");
            assert!(config.mining_start_enabled());
        }
    }

    #[test]
    fn bm1366_xp_baked_configs_reach_pool_start_with_exact_native_model() {
        for (target, model, source) in [
            ("am3-s19xp", "s19xp", include_str!("../../../br2_external_dcentos/board/amlogic/am3-s19xp/rootfs-overlay/etc/dcentrald.toml")),
            ("am3-s19jxp", "s19jxp", include_str!("../../../br2_external_dcentos/board/amlogic/am3-s19jxp/rootfs-overlay/etc/dcentrald.toml")),
        ] {
            let mut config: crate::config::DcentraldConfig = toml::from_str(source).unwrap();
            assert!(
                config.mining.enabled,
                "A7 ships mining.enabled = true while blank pool keeps the image idle"
            );
            assert!(!config.has_configured_pool());
            assert!(!config.mining_start_enabled());
            config.validate().expect("initial idle XP image");
            assert_eq!(config.mining.serial_chip_count, Some(110));
            assert!(!config.mining.passthrough);
            assert!(config.watchdog.enabled);
            assert_eq!(config.thermal.fan_max_pwm, 30);

            let spec = lookup_model(model).unwrap();
            assert_eq!(spec.support_tier, SupportTier::Experimental);
            assert_eq!(spec.pic_type_hint, Some(ModelPicTypeHint::NoPic));
            assert_eq!(spec.pic_addrs_hint, Some(&[][..]));
            config.pool.url = "stratum+tcp://127.0.0.1:3333".into();
            config.pool.worker = "beta-test".into();
            config.mining.enabled = true;
            config.validate().expect("ordinary XP pool + Start");
            assert!(config.mining_start_enabled());
        }
        for target in ["am2-s19xp", "cv1835-s19xp", "cv1835-s19jxp"] {

        }
    }

    /// S19j classic vs S19j Pro (corrected 2026-09-02, Gauntlet B5b): both
    /// are BM1362 — Bitmain's own stock topology DB pins the classic's
    /// BHB42701 at `asic_addr "0x1362"` (refuting the old 0x1398
    /// identity-only claim). The two SKUs stay distinguished by per-chain
    /// geometry (classic 108 vs Pro 126), never by chip id.
    #[test]
    fn distinguishes_s19j_from_s19j_pro() {
        assert_eq!(model_chip_id("s19j"), Some(0x1362));
        assert_eq!(model_chip_id("s19jpro"), Some(0x1362));
        assert_eq!(model_chip_count_hint("s19j"), Some(108));
        assert_eq!(model_chip_count_hint("s19jpro"), Some(126));
        // The refuted attribution must not silently return.
        assert_ne!(model_chip_id("s19j"), Some(0x1398));
        assert_eq!(model_family_key("s19j"), Some("bm1362"));
    }

    /// P1-1 (D-12): the S9 `.100` audit found `chip_type` surfacing as
    /// "Auto-detect" (and CGMiner `Type` as "Antminer (Auto-detect)") even
    /// though the board was already identified as `am1-s9`. Once the board is
    /// known the ASIC is pinned, so `board_target_chip_label` must reconcile
    /// the real chip from `/etc/dcentos/board_target` — and downstream the
    /// chip label must resolve to a real model name, NOT "Auto-detect".
    #[test]
    fn board_target_reconciles_chip_label_so_auto_detect_never_surfaces() {
        use super::board_target_chip_label;
        use dcentrald_asic::drivers::MinerProfile;

        // The exact bug: am1-s9 must yield BM1387 / "Antminer S9".
        assert_eq!(board_target_chip_label("am1-s9"), Some("BM1387"));
        // am1-s15: skus.conf declares it BM1391 and lookup_model("s15") agrees;
        // the board_target path was MISSING it (returned None -> "Auto-detect"),
        // unlike every other target SKU. Cross-source pin so it stays resolved.
        assert_eq!(board_target_chip_label("am1-s15"), Some("BM1391"));
        let s9 = MinerProfile::for_chip(0x1387).expect("S9 profile registered");
        assert_eq!(
            s9.name, "Antminer S9",
            "am1-s9 → BM1387 → 'Antminer S9' (never 'Auto-detect')"
        );

        // Every other identified board_target also pins its silicon — these
        // are the exact strings the Buildroot post-build hooks write to
        // /etc/dcentos/board_target.
        assert_eq!(board_target_chip_label("am2-s19pro"), Some("BM1398"));
        assert_eq!(board_target_chip_label("am2-s19j"), Some("BM1362"));
        assert_eq!(board_target_chip_label("am2-s19jpro-zynq"), Some("BM1362"));
        assert_eq!(
            board_target_chip_label("am2-s19jpro-xil"),
            Some("BM1362")
        );
        assert_eq!(board_target_chip_label("am1-t15"), Some("BM1391"));
        assert_eq!(board_target_chip_label("am2-s17p"), Some("BM1397"));
        // '+' = BM1397, 'e' = BM1396 (operator-confirmed; see the match arm).
        assert_eq!(board_target_chip_label("am2-s17plus"), Some("BM1397"));
        assert_eq!(board_target_chip_label("am2-t17"), Some("BM1397"));
        assert_eq!(board_target_chip_label("am2-t17plus"), Some("BM1397"));
        assert_eq!(
            board_target_chip_label("x17-s17e-dspic-planned"),
            Some("BM1396")
        );
        assert_eq!(
            board_target_chip_label("x17-t17e-pic16-planned"),
            Some("BM1396")
        );
        assert_eq!(board_target_chip_label("am3-s21"), Some("BM1368"));
        assert_eq!(board_target_chip_label("am3-t21"), Some("BM1368"));
        assert_eq!(board_target_chip_label("am3-s21pro"), Some("BM1370"));
        assert_eq!(board_target_chip_label("am3-s21xp"), Some("BM1370"));
        assert_eq!(board_target_chip_label("am3-s19k"), Some("BM1366"));
        assert_eq!(board_target_chip_label("am3-s19kpro"), Some("BM1366"));
        assert_eq!(board_target_chip_label("am3-s19xp"), Some("BM1366"));
        assert_eq!(board_target_chip_label("am3-s19jxp"), Some("BM1366"));
        assert_eq!(board_target_chip_label("am3-s19jproplus"), Some("BM1362"));
        assert_eq!(board_target_chip_label("am3-s19jpro-aml"), Some("BM1362"));
        assert_eq!(board_target_chip_label("am3-bb-s19jpro"), Some("BM1362"));
        assert_eq!(board_target_chip_label("cv1835-s19jpro"), Some("BM1362"));
        assert_eq!(board_target_chip_label("cv1835-s19kpro"), Some("BM1366"));
        assert_eq!(board_target_chip_label("cv1835-s19xp"), Some("BM1366"));
        assert_eq!(board_target_chip_label("cv1835-s19jxp"), Some("BM1366"));
        assert_eq!(board_target_chip_label("cv1835-t19"), Some("BM1398"));

        // Each reconciled chip label resolves to a real Antminer model name.
        for (label, chip_id, model) in [
            ("BM1398", 0x1398u16, "Antminer S19 Pro"),
            ("BM1362", 0x1362, "Antminer S19j Pro"),
            ("BM1368", 0x1368, "Antminer S21"),
        ] {
            let p = MinerProfile::for_chip(chip_id)
                .unwrap_or_else(|| panic!("{label} profile registered"));
            assert_eq!(p.name, model);
        }

        // Ambiguous / unidentified markers must NOT fabricate a chip — the
        // caller keeps its honest "Auto-detect" fallback (truth-contract).
        assert_eq!(board_target_chip_label("am3-aml"), None);
        assert_eq!(board_target_chip_label("am2"), None);
        // "am3-bb" left this set when the registry registered the bare
        // BeagleBone board-lane target (skus.conf AM3BB row, BM1362,
        // validated against BoardDesc): the marker is no longer ambiguous.
        assert_eq!(board_target_chip_label("am3-bb"), Some("BM1362"));
        assert_eq!(board_target_chip_label("unknown"), None);
        assert_eq!(board_target_chip_label(""), None);
    }

    #[test]
    fn normalizes_requested_safe_aliases() {
        assert_eq!(model_chip_id("T9+"), Some(0x1387));
        assert_eq!(model_chip_id("s21_plus"), Some(0x1370));
        assert_eq!(model_family_key("S19_Pro"), Some("bm1398"));
        assert_eq!(model_key("s19k_pro"), Some("s19k"));
        assert_eq!(model_key("T9+"), Some("t9+"));
        assert_eq!(model_key("S9_plus"), Some("s9+"));
        assert_eq!(model_chip_count_hint("s9"), Some(63));
        assert_eq!(model_chip_count_hint("s9+"), Some(84));
        assert_eq!(model_chip_count_hint("t9"), Some(57));
        assert_eq!(model_chip_count_hint("t9+"), Some(18));
        assert_eq!(model_chip_count_hint("t17+"), Some(44));
        assert_eq!(model_chip_count_hint("s17+"), Some(65));
        assert_eq!(model_chip_count_hint("s21xp"), Some(91));
        assert_eq!(model_pic_type_hint("t17"), Some(ModelPicTypeHint::Pic16));
        assert_eq!(model_pic_type_hint("s17"), Some(ModelPicTypeHint::DsPic));
        assert_eq!(
            model_pic_addrs_hint("t17+").expect("x17 pic addrs")[0],
            0x50
        );
        assert_eq!(
            model_runtime_profile("S17+"),
            Some(RuntimeProfile::X17S17Plus)
        );
        assert_eq!(
            model_runtime_profile("t17e").expect("t17e profile").key(),
            "x17-t17e-pic16-planned"
        );
    }

    /// S7 is identity-only, from Bitmain's AMTC jig configs.
    ///
    /// The `None` chip-count is the load-bearing assertion, not an oversight:
    /// `Config.ini-S7-45` and `Config.ini-S7-54` describe two different S7
    /// boards (`AsicNum` 45 vs 54) and nothing in the held corpus says which a
    /// given unit carries. Pinning either would fabricate enumeration geometry.
    /// Mutation-check: setting `chips_per_chain_hint: Some(45)` fails here.
    #[test]
    fn s7_is_identity_only_and_never_declares_a_chip_count() {
        assert_eq!(model_key("S7"), Some("s7"));
        assert_eq!(model_chip_id("S7"), Some(0x1385));
        assert_eq!(model_family_key("s7"), Some("bm1385"));
        assert_eq!(
            model_chip_count_hint("s7"),
            None,
            "jig ships S7 at BOTH 45 and 54 chips; declaring one fabricates geometry"
        );

        // The chip label is the whole point of the row: an S7 stops resolving
        // to nothing and reports its jig-evidenced silicon instead.
        assert_eq!(model_chip_label("S7"), Some("BM1385"));

        // Identity must not leak into geometry or controller assumptions.
        assert_eq!(model_pic_type_hint("s7"), None);
        assert_eq!(model_pic_addrs_hint("s7"), None);
    }

    /// S9++ is identity-only too, but — unlike S7 — its chip count IS declared.
    ///
    /// The contrast is the point: the AMTC symbol
    /// `set_Voltage_S9_plus_plus_BM1387_54` encodes exactly one count, whereas
    /// the S7 configs ship two. Evidence quality, not convenience, decides
    /// whether a geometry field may be filled in.
    #[test]
    fn s9pp_declares_its_jig_symbol_chip_count_unlike_s7() {
        assert_eq!(model_key("S9++"), Some("s9++"));
        assert_eq!(model_key("s9plusplus"), Some("s9++"));
        assert_eq!(model_chip_id("S9++"), Some(0x1387));
        assert_eq!(model_chip_label("S9++"), Some("BM1387"));
        assert_eq!(
            model_chip_count_hint("s9++"),
            Some(54),
            "set_Voltage_S9_plus_plus_BM1387_54 names exactly one count"
        );

        // S9++ must not be confused with S9+ (84) or S9 (63).
        assert_ne!(model_chip_count_hint("s9++"), model_chip_count_hint("s9+"));
        assert_ne!(model_chip_count_hint("s9++"), model_chip_count_hint("s9"));

        // The evidence-quality contrast with S7 is itself load-bearing.
        assert!(
            model_chip_count_hint("s7").is_none() && model_chip_count_hint("s9++").is_some(),
            "one jig source names a single count, the other names two"
        );
    }

    /// S9k is the first BM1393 model — identity-only, from the held S9k jig.
    /// Its 60-chip count is triple-byte-stated in that jig, so it IS declared;
    /// its chip is the first `bm1393` family entry among the model rows.
    #[test]
    fn s9k_is_registered_as_bm1393_with_the_jig_stated_60_chips() {
        assert_eq!(model_key("S9k"), Some("s9k"));
        assert_eq!(model_chip_id("s9k"), Some(0x1393));
        assert_eq!(model_chip_label("S9k"), Some("BM1393"));
        assert_eq!(model_family_key("s9k"), Some("bm1393"));
        assert_eq!(
            model_chip_count_hint("s9k"),
            Some(60),
            "soc_config.asic_num=60 + two ==60 validators in the S9k jig"
        );

        // S9k is NOT any of the BM1387 S9-family SKUs — distinct silicon.
        assert_ne!(model_chip_id("s9k"), model_chip_id("s9"));
        assert_ne!(model_chip_label("s9k"), model_chip_label("s9"));

        // Identity must not leak into a controller or install claim.
        assert_eq!(model_pic_type_hint("s9k"), None);
        assert_eq!(model_pic_addrs_hint("s9k"), None);
    }

    #[test]
    fn model_spec_chip_ids_match_skus_conf_for_all_target_skus_with_model_specs() {
        // Cross-source pin: the daemon's ModelSpec chip_id (which drives
        // registry.detect() -> driver dispatch) MUST match skus.conf (the
        // acceptance-harness source of truth) for every confirmed target, or a
        // board would dispatch to the wrong driver at first-light. Both exact
        // BM1396 native rows retain their independent live carrier admission.
        let id = |key: &str| lookup_model(key).expect("model spec").chip_id;
        assert_eq!(id("s9"), Some(0x1387)); // skus.conf am1-s9
        assert_eq!(id("t15"), Some(0x1391)); // exact retained T15 native route
        assert_eq!(id("s17"), Some(0x1397)); // am2-s17p
        assert_eq!(id("s17pro"), Some(0x1397)); // am2-s17p
                                                // RECONCILED 2026-08-03 by operator decision: skus.conf,
                                                // `board_target_chip_label`, `asic_protocol` and this `chip_id` all now
                                                // say S17+/T17+ = BM1397. There is no remaining carve-out on this axis.
        assert_eq!(id("s17+"), Some(0x1397)); // am2-s17plus
        assert_eq!(id("t17"), Some(0x1397)); // am2-t17
        assert_eq!(id("t17+"), Some(0x1397)); // am2-t17plus
        assert_eq!(id("s17e"), Some(0x1396)); // exact native S17e factory identity
        assert_eq!(id("t17e"), Some(0x1396)); // exact native T17e identity
        assert_eq!(id("s19"), Some(0x1398)); // am2-s19
        assert_eq!(id("s19pro"), Some(0x1398)); // am2-s19pro
        assert_eq!(id("s19jpro"), Some(0x1362)); // am2-s19jpro-zynq
        assert_eq!(id("s19kpro"), Some(0x1366)); // am3-s19k
        assert_eq!(id("t19"), Some(0x1398)); // am2-t19
        assert_eq!(id("s19xp"), Some(0x1366)); // am3-s19xp
        assert_eq!(id("s19jxp"), Some(0x1366)); // am3-s19jxp
        assert_eq!(id("s19jproplus"), Some(0x1362)); // am3-s19jproplus
        assert_eq!(id("s21"), Some(0x1368)); // am3-s21
        assert_eq!(id("t21"), Some(0x1368)); // am3-t21
        assert_eq!(id("s21pro"), Some(0x1370)); // am3-s21pro
        assert_eq!(id("s21xp"), Some(0x1370)); // am3-s21xp dedicated BM1370 geometry
        assert_eq!(id("s15"), Some(0x1391));
        assert_eq!(lookup_model("s15").expect("s15 spec").chip_label, "BM1391");
        assert_eq!(lookup_model("t15").expect("t15 spec").chip_label, "BM1391");
        assert_eq!(
            lookup_model("s17e").expect("s17e spec").chip_label,
            "BM1396"
        );
        assert_eq!(
            lookup_model("t17e").expect("t17e spec").chip_label,
            "BM1396"
        );
    }

    #[test]
    fn bm1397_s17plus_t17plus_recognize_experimental_driver_and_promoted_models() {
        use dcentrald_asic::drivers::{ChipDriverMaturity, ChipRegistry};

        for model in ["s17+", "s17plus", "t17+", "t17plus"] {
            let spec = lookup_model(model).expect("BM1397 plus-family model");
            assert_eq!(spec.chip_label, "BM1397");
            assert_eq!(spec.chip_id, Some(0x1397));
            // 2026-08-27 unlock-armada (C1 convergence): the four BM1397
            // 17-series rows are promoted to the desk-validated s17-hybrid
            // lane and their acceptance rows claim EXPERIMENTAL, so the
            // complete-model tier follows. Live energize stays bench-gated.
            assert_eq!(spec.support_tier, SupportTier::Experimental);
        }

        // Same silicon as S17/S17 Pro/T17, DIFFERENT geometry. Promoting the chip
        // family must never drag S17's 48 chips/chain onto the '+' variants --
        // that is exactly the confusion the vendor catalog header caused.
        assert_eq!(model_chip_count_hint("s17+"), Some(65));
        assert_eq!(model_chip_count_hint("t17+"), Some(44));
        assert_ne!(model_chip_count_hint("s17+"), model_chip_count_hint("s17"));
        assert_eq!(model_pic_type_hint("s17+"), Some(ModelPicTypeHint::Pic16));
        assert_eq!(model_pic_type_hint("t17+"), Some(ModelPicTypeHint::Pic16));

        // Model support and chip-driver maturity are orthogonal. 0x1397 is a
        // recognized Experimental driver identity; production dispatch still
        // requires its own opt-in regardless of the promoted model tier.
        let production = ChipRegistry::production();
        let recognition = production
            .recognize(0x1397)
            .expect("S17+/T17+ must reach the recognized BM1397 identity");
        assert_eq!(recognition.chip_name(), "BM1397");
        assert_eq!(recognition.maturity(), ChipDriverMaturity::Experimental);
        assert!(
            production.detect(0x1397).is_none(),
            "Experimental maturity must still gate production dispatch"
        );
        assert!(
            ChipRegistry::with_experimental_driver(0x1397)
                .detect(0x1397)
                .is_some(),
            "explicit Experimental opt-in must reach the BM1397 driver"
        );
        assert!(
            production.recognize(0x1396).is_none(),
            "BM1396 (S17e/T17e) remains entirely unregistered"
        );
    }

    #[test]
    fn live_skus_conf_agrees_with_board_target_chip_label_for_every_target() {
        // Authoritative cross-source gate: read the LIVE skus.conf (the
        // acceptance-harness source of truth) and verify the daemon's
        // board_target_chip_label resolves each board_target to the SAME chip.
        // Unlike the hardcoded pins above, this catches a divergence introduced on
        // EITHER side (a skus.conf edit OR a model.rs edit) — the exact class of the
        // am1-s15 gap. skus.conf columns: SKU|board_target|arch|chip|chip_id|...
        use super::board_target_chip_label;
        let skus = include_str!("../../../scripts/hw-acceptance/skus.conf");
        let mut checked = 0;
        for line in skus.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = line.split('|').collect();
            assert!(cols.len() >= 5, "malformed skus.conf line: {line}");
            let board_target = cols[1].trim();
            let chip = cols[3].trim();
            if chip == "RUNTIME-DISCOVERED" {
                // Capture-first registry token (board_desc maps it to
                // AsicProtocolIdentity::RuntimeDiscovered and admits it only
                // while NOT-IMPLEMENTED): this daemon label resolver must not
                // guess a part number for it either.
                assert_eq!(
                    board_target_chip_label(board_target),
                    None,
                    "skus.conf keeps {board_target} RUNTIME-DISCOVERED; \
                     board_target_chip_label must not guess a chip label"
                );
            } else {
                assert_eq!(
                    board_target_chip_label(board_target),
                    Some(chip),
                    "skus.conf declares {board_target} = {chip}, but board_target_chip_label disagrees"
                );
            }
            checked += 1;
        }
        // 70 acceptance rows = 69 registry targets + the am2-s19jpro-zynq
        // alias row (42 -> 59 -> 66 -> 69 targets: the S9-generation
        // completion, hydro/container/R4 waves, T19 Pro Hydro 45218bffa,
        // am2-s19-hydro + cv1835-u3s19xpplush 26dafb34a, the wave-8
        // s19-refresh rows am3-s19-88/am3-s19-126, and the wave-9
        // silicon-rows am3-s19xp-plus registration). Repaired at 60 by the
        // drop-2 rehearsal lane (2026-10-13); moved 60 -> 70 by the wave-9
        // union after the registry crossed 69 targets; 70 -> 71 wave-19
        // fleet-lift +1 (2026-10-16, am2-s19pro-hydro-120 — the HHB30601
        // BM1360 4x120 hydro variant, 70 registry targets).
        // 78 -> 79 round-5 u2l9h +1 (2026-11-06, amlogic-u2l9h evidence-only).
        // 79 -> 80 round-5 G3 +1 (2026-11-06, avalon-nano3s — the first
        // Canaan/K230 row; review caught the stale pin).
        assert_eq!(
            checked, 84,
            "acceptance chip label roster changed"
        );
    }

    /// Model support tiers and acceptance release labels must make the same
    /// callable-runtime claim. Driver recognition, firmware evidence, and a
    /// build artifact do not promote a complete miner model to Experimental.
    #[test]
    fn model_support_tiers_match_acceptance_callable_runtime_claims() {
        let skus = include_str!("../../../scripts/hw-acceptance/skus.conf");
        let mut checked = 0;
        let mut without_model_spec = Vec::new();
        for line in skus.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = line.split('|').collect();
            assert_eq!(cols.len(), 11, "malformed skus.conf line: {line}");
            let Some(spec) = lookup_model(cols[0]) else {
                if cols[0] == "S9Hydro" {
                    assert_eq!((cols[4], cols[5], cols[8]), ("0", "0", "NOT-IMPLEMENTED"));
                    let board = dcentrald_common::BoardDesc::lookup(cols[1]).unwrap();
                    assert_eq!(board.release_channel, dcentrald_common::ReleaseChannel::Unsupported);
                    assert_eq!(board.work_engine, dcentrald_common::WorkEngineKind::ManagementOnly);
                }
                without_model_spec.push(cols[0]);
                continue;
            };
            assert_eq!(
                spec.chip_label, cols[3],
                "{} ModelSpec ASIC {} contradicts skus.conf ASIC {}",
                cols[0], spec.chip_label, cols[3]
            );
            let release_claims_callable = matches!(cols[8], "PRODUCTION" | "EXPERIMENTAL");
            assert_eq!(
                spec.support_tier.claims_callable_runtime(),
                release_claims_callable,
                "{} support_tier={:?} contradicts skus.conf release_state={}",
                cols[0],
                spec.support_tier,
                cols[8]
            );
            checked += 1;
        }
        // Rows without a complete-miner ModelSpec. The registry (skus.conf +
        // board_desc) is authoritative and carries capture-first /
        // lineage-only identities that deliberately have no callable miner
        // model. After the model-longtail union close (2026-10-15) the
        // remaining roster is: S9-generation lineage rows no competitor
        // supports (S9Hydro, S9D, S11), the chip-unverified CV1835 U3
        // container name-form (U3S19XPH — the VNish 1.3.5 DB carries only
        // the XP+H record), the
        // R4 two-way BM1380/BM1387 identity gap, board-lane/carrier rows of
        // already-resolved models (S19jProBB, AM3BB, S19jProAML), the
        // S19k-Pro-NoPic marker row (NoPIC variant rides the s19k key),
        // and the two control-board rows (BCB100, CV1835). Round-5 adds
        // the evidence-only identity rows (S23Hyd, U3S23H, the CV waves,
        // WhatsMinerM60S, and U2L9H — the prior-gen Scrypt container on
        // the M60S pattern; no callable miner model by design).
        // the two control-board rows (BCB100, CV1835), and the Canaan
        // home-liner (Nano3S — round-5 G3 evidence-retained registration;
        // no complete-miner model until the A3197S bench rungs land).
        assert_eq!(
            without_model_spec,
            vec![
                "S9Hydro", "S9D", "S11", "U3S19XPH", "R4", "S19jProBB", "AM3BB",
                "S19jProAML", "S19kProNoPic", "BCB100", "CV1835", "S23Hyd",
                "U3S23H", "CV1835S19kPro", "CV1835S19XP", "CV1835S19jXP",
                "CV1835T21", "CV1835S21PlusHyd", "WhatsMinerM60S", "U2L9H",
                "Nano3S",
            ]
        );
        // 84 acceptance rows - 21 without a complete-miner ModelSpec = 63
        // cross-checked tiers.
        assert_eq!(checked, 63, "model/acceptance support roster changed");
    }

    #[test]
    fn native_and_planned_families_keep_distinct_support_tiers() {
        for target in ["s9se", "s9k"] {
            let c43 = lookup_model(target).unwrap();
            assert_eq!(c43.chip_id, Some(0x1393));
            assert_eq!(c43.chips_per_chain_hint, Some(60));
            assert_eq!(c43.support_tier, SupportTier::Experimental);
            assert_eq!(
                board_target_chip_label(&format!("am1-{target}")),
                Some("BM1393")
            );
        }



        let s15 = lookup_model("s15").expect("s15 spec");
        assert_eq!(s15.chip_label, "BM1391");
        assert_eq!(s15.chip_id, Some(0x1391));
        assert_eq!(s15.chips_per_chain_hint, Some(72));
        assert_eq!(s15.pic_type_hint, None);
        assert_eq!(s15.support_tier, SupportTier::Experimental);
        let t15 = lookup_model("t15").expect("t15 spec");
        assert_eq!(t15.model_key, "t15");
        assert_eq!(t15.chips_per_chain_hint, Some(60));

        let t17e = lookup_model("t17e").expect("t17e spec");
        assert_eq!(t17e.model_key, "t17e");
        assert_eq!(t17e.chip_label, "BM1396");
        assert_eq!(t17e.chip_id, Some(0x1396));
        assert_eq!(t17e.chips_per_chain_hint, Some(78));
        assert_eq!(t17e.pic_type_hint, None);
        assert_eq!(t17e.pic_addrs_hint, None);
        assert_eq!(t17e.support_tier, SupportTier::Experimental);

        let s17e = lookup_model("s17e").unwrap();
        assert_eq!(s17e.support_tier, SupportTier::Experimental);
        assert_eq!(s17e.chips_per_chain_hint, Some(135));
        assert_eq!(s17e.pic_type_hint, None);
        assert_eq!(s17e.pic_addrs_hint, None);

        let t21 = lookup_model("t21").expect("t21 spec");
        assert_eq!(t21.chip_label, "BM1368");
        // Stock-settled per-chain geometry (B9): t21-merge topol BHB68701 =
        // 108/chain. The hint is a catalog datum; pic hints stay None (the
        // controller contradiction is flagged, not adjudicated).
        assert_eq!(t21.chips_per_chain_hint, Some(108));
        assert_eq!(t21.pic_type_hint, None);
        assert_eq!(t21.pic_addrs_hint, None);
        assert_eq!(model_pic_type_hint("t21"), None);
        assert_eq!(model_pic_addrs_hint("t21"), None);
        assert_eq!(t21.support_tier, SupportTier::Experimental);
    }

    #[test]
    fn marketed_s9_and_s19k_names_resolve_to_the_exact_catalog_models() {
        for (name, key, chip_id, chips_per_chain) in [
            ("Antminer S9 SE", "s9se", 0x1393, 60),
            ("Antminer S9k", "s9k", 0x1393, 60),
            ("Antminer S19k Pro (115 TH/s)", "s19k", 0x1366, 77),
            ("S19k Pro 115T", "s19k", 0x1366, 77),
        ] {
            let spec = lookup_model(name).expect("exact model label");
            assert_eq!(spec.model_key, key);
            assert_eq!(spec.chip_id, Some(chip_id));
            assert_eq!(spec.chips_per_chain_hint, Some(chips_per_chain));
            assert_eq!(spec.support_tier, SupportTier::Experimental);
            assert!(model_runtime_profile(name).is_none());
        }
        assert!(lookup_model("Antminer S19k Pro (115 TH/s) unknown carrier").is_none());
    }

    #[test]
    fn s19jpro_plus_resolves_to_its_distinct_nopic_profile() {
        let base = lookup_model("s19jpro").expect("s19jpro spec");
        assert_eq!(base.model_key, "s19jpro");
        assert_eq!(base.chips_per_chain_hint, Some(126));
        assert_eq!(base.pic_type_hint, None);

        for alias in ["s19jpro+", "s19jproplus"] {
            let plus = lookup_model(alias).expect("s19jpro+ spec");
            assert_eq!(plus.model_key, "s19jproplus");
            assert_eq!(plus.chips_per_chain_hint, Some(120));
            assert_eq!(plus.pic_type_hint, Some(ModelPicTypeHint::NoPic));
            assert_eq!(plus.pic_addrs_hint, Some(&[][..]));
        }
    }

    #[test]
    fn bm1362_aml_a_and_plus_baked_configs_reach_pool_start_with_exact_geometry() {
        for (target, model, count, source) in [
            ("am3-s19jproa", "s19jproa", 126, include_str!("../../../br2_external_dcentos/board/amlogic/am3-s19jproa/rootfs-overlay/etc/dcentrald.toml")),
            ("am3-s19jproplus", "s19jproplus", 120, include_str!("../../../br2_external_dcentos/board/amlogic/am3-s19jproplus/rootfs-overlay/etc/dcentrald.toml")),
        ] {
            let mut config: crate::config::DcentraldConfig = toml::from_str(source).unwrap();
            config.validate().expect("initial idle BM1362 AML image");
            assert!(!config.mining_start_enabled());
            assert!(!config.has_configured_pool());
            assert_eq!(config.mining.serial_chip_count, Some(count));
            assert_eq!(config.thermal.fan_max_pwm, 30);
            assert!(config.watchdog.enabled);


            let spec = lookup_model(model).unwrap();
            assert_eq!(spec.chips_per_chain_hint, Some(count as u8));
            assert_eq!(spec.pic_type_hint, Some(ModelPicTypeHint::NoPic));
            assert_eq!(spec.support_tier, SupportTier::Experimental);
            config.pool.url = "stratum+tcp://127.0.0.1:3333".into();
            config.pool.worker = "beta-test".into();
            config.mining.enabled = true;
            config.validate().expect("ordinary BM1362 AML pool + Start");
            assert!(config.mining_start_enabled());
        }
        assert_eq!(lookup_model("s19jpro").unwrap().pic_type_hint, None);
    }

    #[test]
    fn s19plus_is_an_exact_native_bm1398_profile_without_sibling_geometry() {
        let s19 = lookup_model("s19").expect("S19 spec");
        let pro = lookup_model("s19pro").expect("S19 Pro spec");
        let plus = lookup_model("s19plus").expect("S19+ spec");

        assert_eq!(s19.support_tier, SupportTier::Experimental);
        assert_eq!(pro.support_tier, SupportTier::Experimental);
        assert!(dcentrald_common::BoardDesc::am2_s19pro().release_channel.is_publishable());

        assert_eq!(plus.model_key, "s19plus");
        assert_eq!(plus.family_key, "bm1398");
        assert_eq!(plus.chip_label, "BM1398");
        assert_eq!(plus.chip_id, Some(0x1398));
        assert_eq!(plus.chips_per_chain_hint, Some(80));
        assert_eq!(plus.pic_type_hint, None);
        assert_eq!(plus.pic_addrs_hint, None);
        assert_eq!(plus.support_tier, SupportTier::Experimental);
        assert!(plus.support_tier.claims_callable_runtime());

        // The S19+ must never inherit the plain S19's 76-chip observation or
        // the S19 Pro's 114-chip geometry merely because all use BM1398.
        assert_ne!(plus.chips_per_chain_hint, s19.chips_per_chain_hint);
        assert_ne!(plus.chips_per_chain_hint, pro.chips_per_chain_hint);
        assert_eq!(board_target_chip_label("am2-s19plus"), Some("BM1398"));
        let row = dcentrald_common::BoardDesc::lookup("am2-s19plus").unwrap();
        assert_eq!(row.work_engine, dcentrald_common::WorkEngineKind::FpgaWorkFifo);
        assert!(row.first_install_supported);
        assert!(row.mining_default_enabled);

        for alias in ["s19+", "s19_plus", "s19plus", "Antminer S19+"] {
            assert_eq!(lookup_model(alias), Some(plus), "alias {alias}");

        }
    }


    #[test]
    fn s21plus_is_not_s21pro_and_stays_management_only() {
        let pro = lookup_model("s21pro").expect("S21 Pro spec");
        let plus = lookup_model("s21plus").expect("S21+ spec");

        assert_eq!(pro.model_key, "s21pro");
        assert_eq!(pro.chips_per_chain_hint, Some(65));
        assert_eq!(pro.support_tier, SupportTier::Experimental);

        assert_eq!(plus.model_key, "s21plus");
        assert_eq!(plus.family_key, "bm1370");
        assert_eq!(plus.chip_id, Some(0x1370));
        assert_eq!(plus.chips_per_chain_hint, Some(55));
        assert_eq!(plus.pic_type_hint, None);
        assert_eq!(plus.pic_addrs_hint, None);
        assert_eq!(plus.support_tier, SupportTier::EvidenceOnly);
        assert!(!plus.support_tier.claims_callable_runtime());
        assert_eq!(board_target_chip_label("amlogic-s21plus"), Some("BM1370"));
        assert_eq!(board_target_chip_label("am3-s21plus"), None);
        let board = dcentrald_common::BoardDesc::lookup("amlogic-s21plus").unwrap();
        assert_eq!(
            board.asic_protocol,
            dcentrald_common::AsicProtocolIdentity::Bm1370
        );
        assert_eq!(
            board.release_channel,
            dcentrald_common::ReleaseChannel::Unsupported
        );
        assert_eq!(
            board.work_engine,
            dcentrald_common::WorkEngineKind::ManagementOnly
        );
        assert!(!board.runtime_status.permits_mining_lane());
        assert!(dcentrald_common::BoardDesc::lookup("am3-s21plus").is_none());

        for alias in ["s21+", "s21_plus", "s21plus", "Antminer S21+"] {
            assert_eq!(lookup_model(alias), Some(plus), "alias {alias}");

        }
    }

    #[test]
    fn s21xp_and_immersion_use_exact_91_chip_hashboard_geometry() {
        let air = lookup_model("s21xp").expect("S21 XP spec");
        assert_eq!(air.model_key, "s21xp");
        assert_eq!(air.family_key, "bm1370");
        assert_eq!(air.chip_id, Some(0x1370));
        assert_eq!(air.chips_per_chain_hint, Some(91));
        assert_eq!(air.pic_type_hint, Some(ModelPicTypeHint::NoPic));
        assert_eq!(air.pic_addrs_hint, Some(&[][..]));
        assert_eq!(air.support_tier, SupportTier::Experimental);
        assert!(air.support_tier.claims_callable_runtime());


        let immersion = lookup_model("s21xpimm").expect("S21 XP Immersion spec");
        assert_eq!(immersion.model_key, "s21xpimm");
        assert_eq!(immersion.family_key, "bm1370");
        assert_eq!(immersion.chip_id, Some(0x1370));
        assert_eq!(immersion.chips_per_chain_hint, Some(91));
        assert_eq!(immersion.pic_type_hint, None);
        assert_eq!(immersion.pic_addrs_hint, None);
        assert_eq!(immersion.support_tier, SupportTier::EvidenceOnly);
        assert!(!immersion.support_tier.claims_callable_runtime());
        assert_eq!(board_target_chip_label("am3-s21xpimm"), None);

        for alias in [
            "s21xpimm",
            "s21_xp_immersion",
            "Antminer S21 XP Imm.",
            "Antminer S21 XP Immersion",
        ] {
            assert_eq!(lookup_model(alias), Some(immersion), "alias {alias}");

        }
    }
    /// Long-tail union rows (model-longtail, 2026-10-15): every competitor-
    /// supported hydro/container/refresh model whose board row existed now
    /// resolves through `lookup_model`, with chip + per-chain geometry pinned
    /// to the held evidence (stock topol sha pins in skus.conf/board_desc
    /// rows, plus the VNish 1.3.5 hwscan DB decode re-derived this lane from
    /// the r-queue-pinned build md5 8e636a57; fixtures sha256-pinned in
    /// ). All rows are
    /// EvidenceOnly — capture-first management-only, no callable runtime
    /// claimed, install authority untouched.
    #[test]
    fn longtail_union_rows_resolve_with_held_evidence_geometry() {
        // (alias, model_key, chip_id, chips_per_chain)
        let rows: &[(&str, &str, Option<u16>, Option<u8>)] = &[
            // S19 hydro/identity family.
            ("s19i", "s19i", Some(0x1360), Some(80)),
            ("s19proa", "s19proa", Some(0x1398), Some(114)),
            ("S19 (88)", "s1988", Some(0x1362), Some(88)),
            ("s19-126", "s19126", Some(0x1362), Some(126)),
            ("s19hydro", "s19hydro", Some(0x1398), Some(104)),
            ("s19prohydro", "s19prohydro", Some(0x1362), Some(180)),
            //  fleet-lift: the HHB30601 variant decode (held VNish
            // 1.3.5 DB) — BM1360 4x120 int2, DISTINCT from the BM1362 4x180
            // family base above; never an alias.
            ("s19pro-hydro-120", "s19prohydro120", Some(0x1360), Some(120)),
            ("s19proplushydro", "s19proplushydro", Some(0x1362), Some(180)),
            ("s19xphydro", "s19xphydro", Some(0x1366), Some(204)),
            ("s19xpplushydro", "s19xpplushydro", Some(0x1368), Some(180)),
            ("s19exphydro", "s19exphydro", Some(0x1366), Some(204)),
            ("u3s19xpplush", "u3s19xpplush", Some(0x1368), Some(180)),
            ("t19hydro", "t19hydro", Some(0x1398), Some(104)),
            ("t19prohydro", "t19prohydro", Some(0x1366), Some(204)),
            ("s19jplus", "s19jplus", Some(0x1362), Some(108)),
            ("s19jclassic", "s19j", Some(0x1362), Some(108)),
            ("s19xpplus", "s19xpplus", Some(0x1368), Some(108)),
            // S21 family.
            ("s21hydro", "s21hydro", Some(0x1368), Some(216)),
            ("s21plushydro", "s21plushydro", Some(0x1370), Some(95)),
            ("s21xphydro", "s21xphydro", Some(0x1370), Some(160)),
            ("s21exphydro", "s21exphydro", Some(0x1370), Some(160)),
            ("U3S21EXPH", "u3s21exph", Some(0x1370), Some(160)),
            ("s21imm", "s21imm", Some(0x1368), Some(156)),
            ("s21proplus", "s21proplus", Some(0x1370), Some(65)),
            ("S21++", "s21pp", Some(0x1370), Some(55)),
        ];
        let promoted_0110_keys = [
            "s19hydro",
            "s19prohydro",
            "s19proplushydro",
            "s19xphydro",
            "s19exphydro",
            "t19hydro",
            "t19prohydro",
            "s19j",
            "s21hydro",
            "s21plushydro",
            "s21xphydro",
            "s21exphydro",
        ];
        for (alias, key, chip_id, chips) in rows {
            let spec = lookup_model(alias).unwrap_or_else(|| panic!("{alias} resolves"));
            assert_eq!(spec.model_key, *key, "{alias}");
            assert_eq!(spec.chip_id, *chip_id, "{alias}");
            assert_eq!(spec.chips_per_chain_hint, *chips, "{alias}");
            if promoted_0110_keys.contains(key) {
                assert_eq!(spec.support_tier, SupportTier::Experimental, "{alias}");
                assert!(spec.support_tier.claims_callable_runtime(), "{alias}");
            } else {
                assert_eq!(spec.support_tier, SupportTier::EvidenceOnly, "{alias}");
                assert!(!spec.support_tier.claims_callable_runtime(), "{alias}");
            }
        }

        // S19i is the dedicated-machine stock identity, NOT the series-
        // presumed BM1398 (stock topol NBS2003 + VNish 1.3.5 agree).
        assert_eq!(model_chip_label("s19i"), Some("BM1360"));
        assert_ne!(model_chip_id("s19i"), model_chip_id("s19"));

        // The S19 Pro Hydro refresh generation is BM1362, refuting the
        // BM1398-by-series presumption; the S19e/T19 Pro hydro pair is the
        // XP-generation BM1366 at 204/chain.
        assert_ne!(model_chip_id("s19prohydro"), model_chip_id("s19pro"));
        assert_eq!(model_chip_id("s19exphydro"), model_chip_id("t19prohydro"));

        // Frontier refresh geometry never borrows its air sibling's count:
        // S21 Pro+ keeps S21 Pro's 65/chain, S21++ keeps S21+'s 55/chain
        // (both BM1370), and neither inherits S21's 108 or S21 XP's 91.
        assert_ne!(
            lookup_model("s21pp").unwrap().chips_per_chain_hint,
            lookup_model("s21xp").unwrap().chips_per_chain_hint
        );
        assert_eq!(
            lookup_model("s21pp").unwrap().chips_per_chain_hint,
            lookup_model("s21+").unwrap().chips_per_chain_hint
        );

        // S21+ Hydro carries the recorded chip DISSENT: the registry label
        // stays BM1368 (hosts-row adjudication) while the VNish 1.3.5
        // record names BM1370 at 95/ch — see the row comment; this pin
        // makes a silent flip a test failure.
        assert_eq!(model_chip_label("s21plushydro"), Some("BM1370"));
        assert_eq!(model_chip_count_hint("s21plushydro"), Some(95));
    }

    #[test]
    fn public_first_install_support_remains_separate_from_channel() {
        for desc in dcentrald_common::BoardDesc::all_registered() {
            if !desc.public_beta_install() {
                continue;
            }

            assert!(
                dcentrald_common::BoardDesc::is_public_beta_install_target(desc.board_target),
                "{}",
                desc.board_target
            );
        }
        // 0.11.0  fleet unlock: 54 real S9-S21 targets are PublicBeta
        // installable while all 29 genuinely uncaptured silicon/GPIO437 rows
        // remain strictly denied.
        let beta: Vec<_> = dcentrald_common::BoardDesc::all_registered()
            .iter()
            .filter(|d| d.public_beta_install())
            .map(|d| d.board_target)
            .collect();
        assert_eq!(beta.len(), 54, "unexpected public_beta_install roster: {beta:?}");
        assert!(beta.contains(&"am1-s9"));
        assert!(beta.contains(&"am2-s19j"));
        assert!(beta.contains(&"am3-s19kpro"));
        assert!(beta.contains(&"cv1835-s19jpro"));
        assert!(beta.contains(&"am2-s19xp-hydro"));
        for uncaptured in [
            "am2-s19i",
            "am2-s19pro-hydro-120",
            "am2-s19proa",
            "am1-t9",
            "am1-s9d",
            "am1-s11",
            "am1-r4",
            "bcb100-s19jpro",
            "am1-s9-hydro",
            "am2-u3s21exph",
            "amlogic-s21plus",
            "amlogic-s21imm",
            "amlogic-s21xpimm",
        ] {
            assert!(!beta.contains(&uncaptured), "{uncaptured} must stay gated");
        }
    }
    /// BM1387/BM1393 S9 siblings, exact BM1391 S15/T15, four BM1397
    /// S17-family rows and NBP1901 S19 Pro.
    /// BM1398 admission before constructing each native hardware owner.


    #[test]
    fn exposes_future_family_as_blind() {
        let s23 = lookup_model("s23").expect("s23 spec");
        assert_eq!(s23.chip_label, "BM13??");
        assert_eq!(s23.chip_id, None);
        assert_eq!(s23.support_tier, SupportTier::Blind);
        assert_eq!(model_chip_label("t23"), Some("BM13??"));
    }

    #[test]
    fn s19jpro_am2_variant_registers_string_key_and_extended_spec() {
        // Enum variant → ModelSpec round-trip.
        let m = Model::S19jProAm2;
        assert_eq!(m.model_key(), "s19jproam2");
        assert_eq!(m.platform_key(), "zynq-bm3-am2");
        assert_eq!(m.board_family(), "am2");
        assert_eq!(m.board_target(), "am2-s19j");

        let spec = lookup_model("s19jproam2").expect("s19jproam2 ModelSpec registered");
        assert_eq!(spec.chip_id, Some(0x1362));
        assert_eq!(spec.chips_per_chain_hint, Some(126));
        assert_eq!(spec.pic_type_hint, Some(ModelPicTypeHint::DsPic));
        assert_eq!(
            spec.pic_addrs_hint.expect("am2 pic addrs"),
            &[0x20, 0x21, 0x22]
        );

        // Extended spec content sanity.
        let ext = m.extended_spec();
        assert_eq!(ext.chain_count, 3);
        assert_eq!(ext.chips_per_chain, 126);
        assert_eq!(ext.cores_per_chip, 65); // stock asic_core_num (E15)
        assert_eq!(ext.rated_hashrate_th, 104);
        assert_eq!(ext.rated_power_w, 3068);
        assert_eq!(ext.default_voltage_mv, 13_700);
        assert_eq!(ext.voltage_min_mv, 11_960);
        assert_eq!(ext.voltage_max_mv, 15_200);
        assert_eq!(ext.mining_baud, 3_125_000);
        assert_eq!(ext.init_baud, 115_200);
        assert_eq!(ext.thermal.target_c, 60);
        assert_eq!(ext.thermal.dangerous_internal_c, 110);
        assert_eq!(ext.fan_count, 4);
        assert_eq!(ext.fan_pwm_cap_industrial, 80);
        assert_eq!(ext.pic_fw_byte_expected, 0x89);
        assert_eq!(ext.board_target, "am2-s19j");

        // String-keyed extended lookup returns the same constant.
        assert_eq!(lookup_extended_spec("s19jproam2"), Some(ext));
        assert_eq!(lookup_extended_spec("s19jproam2"), Some(m.extended_spec()));
    }

    #[test]
    fn detect_model_disambiguates_am2_by_chip_id() {
        // zynq-bm3-am2 is shared by S19 Pro (BM1398) and S19j Pro (BM1362).
        // Only the BM1362 pair maps to a concrete enum variant today.
        assert_eq!(
            detect_model_from_platform("zynq-bm3-am2", Some(0x1362)),
            Some(Model::S19jProAm2)
        );
        assert_eq!(
            detect_model_from_platform("zynq-bm3-am2", Some(0x1398)),
            None
        );
        assert_eq!(detect_model_from_platform("zynq-bm3-am2", None), None);
        assert_eq!(
            detect_model_from_platform("zynq-bm1-s9", Some(0x1387)),
            None
        );
        // Whitespace tolerated (bos_platform often includes a trailing newline).
        assert_eq!(
            detect_model_from_platform("  zynq-bm3-am2\n", Some(0x1362)),
            Some(Model::S19jProAm2)
        );
    }
}
