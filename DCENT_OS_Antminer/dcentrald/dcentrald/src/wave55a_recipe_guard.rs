//!  HIGH-8 (2026-05-24) — recipe-broken runtime guard.
//!
//! Fail-closed startup gate that refuses to launch `dcentrald` on
//! `a lab unit`-class AM2-XIL-Loki hardware when any forbidden
//! "must-not-set" `DCENT_AM2_*` env vars from the  PROVEN MINING
//! RECIPE are present in the environment.
//!
//! ## Context
//!
//! First DCENT_OS mining on `a lab unit` was achieved 2026-05-24 ():
//! 12 shares accepted by public-pool.io in 165 s via bosminer-handoff.
//! The proven path requires EXACTLY 13 specific env vars set (see
//! `tests/wave54_proven_mining_recipe.rs`). Four forbidden gates were
//! independently falsified on the live `a lab unit` unit. A fifth was later
//! forbidden after fw71 firmware disassembly proved its purported
//! calibration read was a voltage mutation:
//!
//! | Env var                                    | Why forbidden            |
//! |--------------------------------------------|--------------------------|
//! | `DCENT_AM2_PIC_RESET_AND_START_APP`        | BARE warmup transitions chip from fw=0x89 → fw=0x82 |
//! | `DCENT_AM2_PIC_RESET_STRACE_DERIVED`       | FRAMED warmup, same fw transition problem |
//! | `DCENT_AM2_PSU_LOKI_REGISTER_POINTER`      | Loki Enable bytes corrupt spoof state for next bosminer |
//! | `DCENT_AM2_PSU_CALIBRATION_PROBE_WAKE`     | Calibration probe corrupts Loki spoof state |
//! | `DCENT_AM2_APW12_STANDARD_COLD_ENGAGE`      | Retired path included a mislabeled fw71 voltage mutation |
//!
//! ## Decision contract
//!
//! - Fingerprint MUST match on ALL of: `platform == "zynq-bm3-am2"`,
//!   `board_target` ends with `xil` (suffix match), and (if present)
//!   `psu_hardware_variant == "loki"`. If `psu_hardware_variant` is
//!   absent the guard still fires on platform+board_target alone (the
//!   2 forbidden PIC vars affect dsPIC state regardless of PSU, and
//!   `a lab unit` is the only documented XIL-25 unit). The lab-only
//!   `DCENT_AM2_XIL25_FINGERPRINT_OVERRIDE=1` may bridge the deliberate
//!   `am2-s19j` sysupgrade package identity into `a lab unit` diagnostics, but
//!   it still requires the same AM2/Loki-compatible platform fingerprint.
//! - If fingerprint does NOT match (S9, `a lab unit`, `a lab unit`, `a lab unit`, `a lab unit`,
//!   any non-`a lab unit`-class), the guard is a no-op pass.
//! - If fingerprint matches AND any forbidden gate is set
//!   (via the canonical env-helper convention — `1`/`true`/`yes`/`on`
//!   case-insensitive), the guard REFUSES to start (returns
//!   `GuardDecision::Refuse` with the offending names).
//! - Operator override: `DCENT_BYPASS_WAVE54_GUARD=1` flips a
//!   forced refuse → a `Bypass` decision so the caller logs a loud
//!   warning and continues. Lab-only / recovery escape hatch.
//!
//! ## Wiring
//!
//! Called from `main.rs::run_main` AFTER config load + logging init +
//! platform-stamp read, BEFORE any I²C/UIO/PSU/PIC/chain hardware
//! touch. See the call site in `run_main()` just after the
//! `auto-enabled s19j-hybrid` info log, before the silicon-profile
//! registry load.
//!
//! ## Test guarantees
//!
//! See `tests/wave55a_recipe_broken_guard_refuses_forbidden_env_on_xil_25.rs`
//! for the host-runnable regression pins. The pure decision function
//! `evaluate_guard()` is the unit under test (no HAL deps; takes string
//! slices + an env list; returns a pure enum).
//!
//! ## Operator override hint
//!
//! Refusal error message must include both the runbook
//!  and the
//! load-bearing memory rule
//!  so a future
//! maintainer / operator can find the canonical recipe.
//!
//! ## Exit code
//!
//! On refusal the daemon exits with `EX_CONFIG = 78` (BSD sysexits
//! convention — "configuration error"), distinct from the strict-reject
//! unknown-flag exit code (2) and from generic runtime failures (1).

use tracing::{error, warn};

/// Environment gates forbidden by the  recipe and subsequent fw71
/// protocol-safety findings on `a lab unit`-class XIL S19j Pro hardware.
///
/// Keep this list in sync with:
/// - `tests/wave54_proven_mining_recipe.rs::FORBIDDEN_ENV_VARS`
///
/// - `DCENT_OS_Antminer/scripts/run_wave54_25_PROVEN_MINING.sh`
///
/// ##  standalone-mode carve-out (2026-05-25)
///
/// `DCENT_AM2_PIC_RESET_AND_START_APP` is **conditionally** forbidden.
/// On cold-cold DCENT_OS-from-NAND boot ( standalone path),
/// the chip starts in dsPIC fw=0x82 BOOTLOADER and requires the BARE
/// warmup to transition to fw=0x82 APP MODE (per  evidence).
/// The  classification (always-forbidden) held only for the
/// bosminer-handoff recipe, where the chip starts at fw=0x89 and
/// BARE warmup re-breaks rail engagement.
///
/// When `DCENT_AM2_STANDALONE_RE_FIX=1` is present, the guard
/// removes `DCENT_AM2_PIC_RESET_AND_START_APP` from the offender
/// scan (the remaining gates stay forbidden regardless of standalone vs
/// handoff mode). See
/// `evaluate_guard()` for the filter logic.
///
/// ##  standalone-mode FRAMED warmup carve-out (2026-05-25)
///
/// `DCENT_AM2_PIC_RESET_STRACE_DERIVED` is **also** conditionally
/// forbidden under the same `DCENT_AM2_STANDALONE_RE_FIX=1` umbrella.
/// On cold-cold AC-cycle, /55i/55j LIVE evidence proved that
/// the BARE warmup (`DCENT_AM2_PIC_RESET_AND_START_APP`) does NOT
/// transition the chip from `fw=0x82 BOOTLOADER` → `fw=0x89` APP MODE;
/// the FRAMED chain (byte-exact replay of bosminer's
/// `[55 AA 04 07 00 0B]` RESET + `[AA 04 00 0A]` JUMP + `[AA 04 17
/// 00 1B]` GET_VERSION) is the proven byte sequence that engages
/// chip rail to 13.7 V on cold-cold standalone.
///
/// The  classification of FRAMED-as-forbidden held only for
/// the bosminer-handoff recipe (where the chip is already at fw=0x89
/// and the FRAMED RESET would pull it back to fw=0x82). Under
/// standalone cold-cold, the chip is at fw=0x82 BOOTLOADER and the
/// FRAMED chain is the only known path to fw=0x89.
///
///  extends the existing  carve-out to drop BOTH
/// `DCENT_AM2_PIC_RESET_AND_START_APP` and
/// `DCENT_AM2_PIC_RESET_STRACE_DERIVED` from the offender scan when
/// `DCENT_AM2_STANDALONE_RE_FIX=1`. The other 2  gates
/// (`PSU_LOKI_REGISTER_POINTER` and `PSU_CALIBRATION_PROBE_WAKE`) stay
/// forbidden — they corrupt Loki spoof state regardless of mode.
pub const WAVE54_FORBIDDEN_ENV_VARS: &[&str] = &[
    "DCENT_AM2_PIC_RESET_AND_START_APP",
    "DCENT_AM2_PIC_RESET_STRACE_DERIVED",
    "DCENT_AM2_PSU_LOKI_REGISTER_POINTER",
    "DCENT_AM2_PSU_CALIBRATION_PROBE_WAKE",
];

/// APW121215a fw71 gates forbidden by the later command-effect audit.
///
/// Kept separate from [`WAVE54_FORBIDDEN_ENV_VARS`] because this finding was
/// not one of the four live-falsified  recipe breakers. Firmware
/// disassembly proves the retired standard-engage path contained opcode 0x06,
/// a voltage mutation formerly mislabeled as a calibration read. The current
/// path no longer emits that byte, but `a lab unit` admission remains fail-closed
/// because the overall energization recipe is obsolete and unverified.
pub const APW121215A_FW71_FORBIDDEN_ENV_VARS: &[&str] = &["DCENT_AM2_APW12_STANDARD_COLD_ENGAGE"];

/// VOLT-PIC-1 (2026-06-21) — lab-only SAFETY overrides that must NEVER be set on
/// the `a lab unit` home unit, in **every** mode (no standalone carve-out).
///
/// Unlike [`WAVE54_FORBIDDEN_ENV_VARS`] (which break the *mining recipe* and are
/// conditionally carved out for the standalone cold-boot path), these two env
/// vars loosen the **safety envelope** and are never part of any proven `a lab unit`
/// path — they exist only for bench/lab work on sacrificial hardware:
///
/// | Env var                          | What it loosens (forbidden on `a lab unit`) |
/// |----------------------------------|--------------------------------------|
/// | `DCENT_AM2_ALLOW_LAB_OVERVOLT`   | lifts the over-volt clamp ceiling    |
/// | `DCENT_AM2_TRUST_DEGRADED_FW`    | trusts a fw=0x86 (post-RESET degraded) dsPIC for voltage commands |
///
/// `a lab unit` is the operator's home-study unit (PWM-30 quiet cap, home posture), so
/// the guard fails closed with a loud refuse if either is present — STRENGTHENING
/// the `a lab unit` envelope. They are scanned regardless of `DCENT_AM2_STANDALONE_RE_FIX`
/// because neither is ever needed to bring `a lab unit` up. The fw=0x86 refusal and the
/// over-volt clamp themselves still live (and remain the primary guard) in
/// `dcentrald-asic`/`s19j_hybrid_mining`; this is defense-in-depth for `a lab unit`.
pub const XIL_25_FORBIDDEN_SAFETY_OVERRIDE_ENV_VARS: &[&str] = &[
    "DCENT_AM2_ALLOW_LAB_OVERVOLT",
    "DCENT_AM2_TRUST_DEGRADED_FW",
];

///  (2026-05-25) — Standalone-mode umbrella env var. When
/// truthy in the environment, drops `DCENT_AM2_PIC_RESET_AND_START_APP`
/// from the forbidden-list scan (the BARE warmup is the proven
/// cold-cold path for dsPIC fw=0x82 bootloader → app-mode transition
/// per  evidence). The other 3 forbidden gates remain
/// forbidden — they corrupt Loki spoof state regardless of cold-cold
/// vs post-bosminer chip state.
///
///
/// for the dual-state (fw=0x82 cold / fw=0x89 post-bosminer) model.
pub const STANDALONE_RE_FIX_ENV_VAR: &str = "DCENT_AM2_STANDALONE_RE_FIX";

/// Operator override — turns a refusal into a loud warning + continue.
/// Lab/recovery only; production launchers MUST NOT set this.
pub const BYPASS_ENV_VAR: &str = "DCENT_BYPASS_WAVE54_GUARD";

/// EX_CONFIG from BSD sysexits.h. Used as the daemon exit code when the
/// guard refuses to start (distinct from strict-reject's exit 2 and from
/// generic anyhow runtime failures).
pub const EX_CONFIG_EXIT_CODE: i32 = 78;

/// `/etc/dcentos/*` paths the guard reads to fingerprint the platform.
/// Held as constants so the test file can name them in error messages
/// and so the `read_*` helpers stay byte-flat with the existing
/// `auto_detect_s19j_hybrid` / `tokio_pool_for_board_target` readers.
pub const PLATFORM_FILE: &str = "/etc/dcentos/platform";
pub const BOARD_TARGET_FILE: &str = "/etc/dcentos/board_target";
pub const PSU_HARDWARE_VARIANT_FILE: &str = "/etc/dcentos/psu_hardware_variant";

/// Canonical platform string for the Antminer S19j Pro on the AM2 Zynq
/// control board (XIL `a lab unit`, `a lab unit`, `a lab unit` all match this stamp).
pub const ZYNQ_BM3_AM2_PLATFORM: &str = "zynq-bm3-am2";

/// Suffix that uniquely identifies `a lab unit`-class XIL units in
/// `/etc/dcentos/board_target`. Allows both `am2-xil` and
/// `am2-s19jpro-xil` forms (the toolbox has historically written both
/// shapes; the suffix match keeps us tolerant without false-matching
/// `a lab unit` or `a lab unit` which use a different board_target string).
pub const XIL_25_BOARD_TARGET_SUFFIX: &str = "xil";

/// Lab-only explicit `a lab unit` fingerprint override.
///
/// The current am2-s19jpro sysupgrade package must keep
/// `/etc/dcentos/board_target = am2-s19j` so the package prefix and install
/// gates keep matching `sysupgrade-am2-s19j/`.  standalone diagnostics
/// on the known home `a lab unit` unit need the `a lab unit`-gated code paths anyway, so the
/// launcher may set this env var. When set, the guard also treats the run as a
/// `a lab unit` fingerprint so any forbidden  gates still fail closed.
pub const XIL_25_FINGERPRINT_OVERRIDE_ENV: &str = "DCENT_AM2_XIL25_FINGERPRINT_OVERRIDE";

/// Default-off reachability gate for applying the AM2-Zynq/BM1362 `a lab unit`
/// recipe family to sibling units after their own operator A/B.
pub const AM2_ZYNQ_BM1362_CLASS_RECIPE_ENV: &str = "DCENT_AM2_ZYNQ_BM1362_CLASS_RECIPE";

/// Lab-only explicit `a lab unit` per-unit proof override. Launchers must set this
/// only after validating the unit's durable identity (for example MAC +
/// platform files); the daemon deliberately does not infer `a lab unit` from IP.
pub const XIL_109_FINGERPRINT_OVERRIDE_ENV: &str = "DCENT_AM2_XIL109_FINGERPRINT_OVERRIDE";

/// Canonical `psu_hardware_variant` for the Loki spoof board. When
/// present in `/etc/dcentos/psu_hardware_variant` this is the strongest
/// possible `a lab unit`-class fingerprint (the only documented Loki-spoof unit
/// on the active fleet is `a lab unit`). Absence is tolerated — fingerprint
/// passes on platform+board_target alone.
pub const LOKI_PSU_HARDWARE_VARIANT: &str = "loki";

/// Guard decision returned by [`evaluate_guard`] (the pure host-testable
/// algorithm). The caller in `main.rs` translates this into an
/// `error!` + `process::exit(78)` / `warn!` + `continue` / no-op pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardDecision {
    /// Fingerprint did not match (non-`a lab unit` unit OR `a lab unit` unit with
    /// clean env). No log, no warning — guard is a silent no-op. Holds
    /// the brief reason for trace-level diagnostics only.
    Pass {
        /// Short human-readable reason, e.g. "platform=zynq-bm3-am1"
        /// or "no forbidden env vars set". Not surfaced to operator;
        /// kept for `tracing::trace!` if a debug investigation needs it.
        reason: String,
    },
    /// Fingerprint matched AND at least one forbidden env var is set.
    /// Caller MUST log an `error!` listing `offenders`, mention the
    /// runbook + memory rule, and exit with `EX_CONFIG_EXIT_CODE`.
    Refuse {
        /// The env var names that are set, in guard-list order and
        /// deduplicated. Always non-empty when `Refuse` is returned.
        offenders: Vec<String>,
        /// Detected fingerprint values for the log line.
        platform: String,
        board_target: String,
        psu_hardware_variant: Option<String>,
    },
    /// Fingerprint matched AND forbidden gates set BUT the operator
    /// override `DCENT_BYPASS_WAVE54_GUARD=1` is present. Caller MUST
    /// log a `warn!` (loud, naming each offender), then proceed. This
    /// is the lab-only / recovery escape hatch.
    Bypass {
        offenders: Vec<String>,
        platform: String,
        board_target: String,
        psu_hardware_variant: Option<String>,
    },
}

/// Returns `true` if `value` matches the canonical DCENT_AM2_* env-flag
/// truth convention (mirrors `s19j_hybrid_mining::am2_env_flag` and the
/// `main::env_flag` helper). Accepts `1`, `true`/`TRUE`, `yes`/`YES`,
/// `on`/`ON`. Anything else (including empty string, `0`, `false`) is
/// false.
///
/// Kept as a free function so the test can call it directly without
/// re-importing the binary-crate helpers.
pub fn env_value_is_truthy(value: &str) -> bool {
    matches!(value, "1" | "true" | "TRUE" | "yes" | "YES" | "on" | "ON")
}

/// Returns `true` iff the platform/board_target/psu_hardware_variant
/// triple identifies a `a lab unit`-class AM2-XIL unit.
///
/// Match rules:
/// - `platform` MUST equal `zynq-bm3-am2`.
/// - `board_target` MUST end with `xil` (suffix match — tolerates
///   both `am2-xil` and `am2-s19jpro-xil` historical shapes).
/// - `psu_hardware_variant` MAY be absent. If present and `!= "loki"`,
///   the fingerprint does NOT match (caller likely declared a different
///   PSU variant → not the `a lab unit` Loki-spoof topology). If present and
///   `== "loki"` (or absent), match passes on platform + board_target.
pub fn fingerprint_matches_xil_25(
    platform: &str,
    board_target: &str,
    psu_hardware_variant: Option<&str>,
) -> bool {
    if platform.trim() != ZYNQ_BM3_AM2_PLATFORM {
        return false;
    }
    if !board_target.trim().ends_with(XIL_25_BOARD_TARGET_SUFFIX) {
        return false;
    }
    // psu_hardware_variant is optional. If explicitly declared as
    // something OTHER than "loki", treat it as a not-`a lab unit` declaration
    // and let the run proceed (operator has actively said this is not
    // the Loki topology). Absence or explicit "loki" → match.
    match psu_hardware_variant.map(str::trim) {
        Some("") | None => true,
        Some(v) if v.eq_ignore_ascii_case(LOKI_PSU_HARDWARE_VARIANT) => true,
        Some(_) => false,
    }
}

/// True for the AM2 Zynq + BM1362 class only. This is a class predicate, not an
/// activation gate: callers still need an explicit per-unit proof before using
/// any `a lab unit`-derived recipe on a sibling unit. A present non-BM1362 chip hint is
/// treated as a veto so a contradictory runtime probe fails closed.
pub fn am2_zynq_bm1362_class_matches(
    platform: &str,
    board_target: &str,
    chip_type_hint: Option<&str>,
) -> bool {
    if platform.trim() != ZYNQ_BM3_AM2_PLATFORM {
        return false;
    }

    let board_target = board_target.trim().to_ascii_lowercase();
    let board_target_is_bm1362 = matches!(board_target.as_str(), "am2-s19j" | "am2-s19jpro")
        || board_target.ends_with("s19jpro-xil")
        || board_target.ends_with("xil");

    let chip_hint_is_bm1362 = chip_type_hint
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| {
            let value = value.to_ascii_lowercase();
            value == "bm1362" || value == "0x1362" || value == "1362"
        });

    if chip_hint_is_bm1362 == Some(false) {
        return false;
    }

    board_target_is_bm1362 || chip_hint_is_bm1362.unwrap_or(false)
}

/// ADV-S18-02 (2026-11-05 round-5 armada red-team, HIGH) — durable per-unit
/// identity stamp for the `a lab unit` grandfather arm of the ADV-S17-01
/// variant-omission interlock. ADV-S19-07 (2026-11-05, same armada, HIGH)
/// closed the self-mint hole in the original ceremony: see
/// [`XIL_25_UNIT_IDENTITY_STAMP_FORMAT`] below.
///
/// The `a lab unit` fingerprint (recipe profile in production, platform stamps in
/// lab) is **config/image identity, not unit identity**: the recipe resolves
/// from the signed runtime image's `board_target` + profile, and the stamp
/// files are plain filesystem state — a full image+config clone of the
/// live-proven `a lab unit` onto any identical-model S19j Pro Zynq unit (the routine
/// fleet-provisioning act) satisfies all of it on the clone. This file pins
/// facts a rootfs/config clone cannot satisfy by itself: the clone's LIVE
/// hardware MAC differs from the pinned MAC recorded at the ceremony, AND the
/// pinned MAC is carried under an operator signature the clone cannot mint.
///
/// ADV-S19-07 (2026-11-05, HIGH) — the original stamp was a bare MAC line,
/// mintable by any root shell with one
/// `printf '%s\n' "$(cat /sys/class/net/eth0/address)" \
///   > /etc/dcentos/xil25_unit_identity`
/// on ANY unit: a sibling printing its OWN MAC satisfied the grandfather and
/// silently skipped the LOKI-L4 ladder adjudication — cheaper and quieter
/// than the disclosed clone residuals (no duplicate-MAC anomaly, no NAND
/// clone). The stamp is now an OPERATOR-SIGNED line (Ed25519 over
/// MAC ‖ "xil" — see [`XIL_25_UNIT_IDENTITY_STAMP_FORMAT`]); the daemon
/// carries only the PUBLIC half of the operator key
/// ([`compiled_xil25_unit_identity_public_key_hexes`], the same
/// `option_env!` key-registry convention the OTA/manifest pins use), so a
/// root shell on any unit — including the live-proven `a lab unit` itself — can
/// read the key but can never MINT with it. The minting ceremony is the
/// toolbox CLI `dcent xil-stamp keygen|mint|verify` (operator-held private
/// key, offline); the daemon only ever READS and VERIFIES the stamp.
///
/// Why Ed25519 and not the HMAC the finding's fix ladder named first: HMAC
/// verification requires the minting key itself, and the signed runtime image
/// is identical across every unit of the fleet — a symmetric key shipped for
/// verification would be readable by exactly the adversary the stamp exists
/// to refuse (any root shell on a sibling), re-opening the self-mint. Only
/// the public half of an asymmetric pair can live in the image honestly.
///
/// Why MAC ‖ "xil" and not MAC ‖ board serial: the only board serial this
/// stack can read is the hashboard EEPROM at I²C 0x51
/// (`runtime::hardware_info::read_miner_serial`), which requires I²C wire
/// bytes and the single-owner bus service — the unit-identity check is
/// contractually silent (no logs, no wire bytes; see the grandfather arm),
/// and no `/sys` board serial exists on zynq-bm3. The signature binds the
/// MAC under the operator key instead; the domain tag prevents cross-protocol
/// signature reuse.
///
/// File-mode convention (convention-hardening, NOT enforcement — root can
/// chmod): the stamp must be root-owned with an owner-only mode of 0400 or
/// 0600 ([`xil25_unit_identity_stamp_metadata_is_lawful`]); anything else —
/// non-root owner, group/other bits, a world-writable stamp — refuses.
/// ADV-S20-12: read-only 0400 is the SAFER convention and is accepted
/// (the old exact-0600 equality refused a stricter stamp and the mint CLI
/// then advised `chmod 600` — a widening of the owner-write bit). The
/// mint CLI's install hint writes 0400; this only raises the bar against
/// sloppy provisioning scripts, it cannot bind against root itself.
///
/// Residual, disclosed: (1) an attacker who obtains the OPERATOR PRIVATE KEY
/// can mint a valid stamp for any MAC — the key is the mint authority and
/// must live offline, never on a unit; (2) an attacker who clones the U-Boot
/// env (bit-exact whole-NAND dd) or spoofs the interface MAC on the genuine
/// unit's MAC still reproduces the pin — on this hardware there is no secure
/// element or eFuse reader in the stack, so a software-only check cannot bind
/// harder than the MAC; that residual is an operational anomaly (duplicate
/// MAC on the LAN), not a silent config clone. (3) A build compiled without
/// `DCENT_XIL25_UNIT_IDENTITY_PUBLIC_KEY_HEX` verifies NOTHING: the `a lab unit`
/// grandfather half fails closed (a keyless image grandfathers no one) —
/// refuse, don't silently fall back to the self-mintable bare-MAC shape.
pub const XIL_25_UNIT_IDENTITY_STAMP_FILE: &str = "/etc/dcentos/xil25_unit_identity";

/// ADV-S19-07 — the stamp line format the daemon accepts (one line, the
/// operator pastes exactly what `dcent xil-stamp mint` prints):
///
/// ```text
/// xil-unit-identity-v1 <mac> <signature-hex>
/// ```
///
/// - `<mac>`: the pinned MAC, any of the shapes
///   `AA:BB:CC:DD:EE:FF` / `aa-bb-cc-dd-ee-ff` / `aabbccddeeff` — both the
///   mint CLI and the daemon normalize to bare lowercase hex BEFORE
///   signing/verifying, so separator shapes never change the signed bytes.
/// - `<signature-hex>`: 64-byte Ed25519 signature, 128 hex chars, over the
///   message `b"xil-unit-identity-v1\x00" + <normalized mac ascii>`.
///
/// Every other shape — a bare MAC line (the old printf ceremony), a missing
/// tag, wrong field count, non-hex or wrong-length signature — fails closed
/// in [`xil25_unit_identity_stamp_verifies`].
pub const XIL_25_UNIT_IDENTITY_STAMP_FORMAT: &str =
    "xil-unit-identity-v1 <mac> <signature-hex>";

/// Build-env name of the compile-time-pinned operator public key list for
/// the `a lab unit` unit-identity stamp (comma-separated 64-hex-char Ed25519 public
/// keys, `current,previous` — the same bounded rotation-list shape as
/// `DCENT_MANIFEST_PUBLIC_KEY_HEX`). The private half NEVER ships: it lives
/// offline with the operator and mints stamps via
/// `dcent xil-stamp mint`.
pub const XIL_25_UNIT_IDENTITY_PUBLIC_KEY_HEX_ENV: &str =
    "DCENT_XIL25_UNIT_IDENTITY_PUBLIC_KEY_HEX";

/// Compile-time-pinned operator public key(s) for stamp verification, or
/// `None` when the build pinned no key (verification then fails closed —
/// see [`xil25_unit_identity_stamp_verifies`]). Mirrors
/// `dcentrald_api::ota_signature::compiled_manifest_public_key_hexes`:
/// bounded ordered list of at most 2, every entry must be non-empty,
/// anything malformed returns `None` (fail closed on shape drift).
pub fn compiled_xil25_unit_identity_public_key_hexes() -> Option<Vec<&'static str>> {
    let raw = option_env!("DCENT_XIL25_UNIT_IDENTITY_PUBLIC_KEY_HEX")?;
    let entries: Vec<&'static str> = raw.split(',').map(str::trim).collect();
    if entries.is_empty() || entries.len() > 2 {
        return None;
    }
    if entries.iter().any(|entry| entry.is_empty()) {
        return None;
    }
    Some(entries)
}

/// True only when the pinned MAC matches the live unit's MAC exactly — the
/// MAC half of the ADV-S18-02/ADV-S19-07 stamp check (ADV-S17-01 arm).
///
/// Pure host-testable comparator: both sides are normalized to bare lowercase
/// hex (`AA:BB:CC:DD:EE:FF`, `aa-bb-cc-dd-ee-ff` and `aabbccddeeff` all
/// compare equal), and the comparison FAILS CLOSED on every degenerate shape:
/// absent/empty pins, non-hex garbage, values that are not exactly 12 hex
/// digits, and the all-zero / all-FF non-addresses (an unprogrammed or
/// broadcast "MAC" never identifies a unit). A mismatching or absent stamp
/// must read as "this unit is NOT the grandfathered `a lab unit`" — the caller
/// then applies the ADV-S17-01 refusal, which names the ceremony.
///
/// ADV-S19-07: this comparator alone is NOT the stamp check anymore — a
/// bare matching MAC line is exactly the one-printf self-mint the finding
/// refused. The grandfather consults
/// [`xil25_unit_identity_stamp_verifies`], which requires the operator
/// signature over this same MAC pin in addition to the match.
pub fn xil25_unit_identity_stamp_matches(pinned: &str, live_mac: &str) -> bool {
    let (Some(pinned), Some(live)) = (
        normalize_mac_for_unit_identity(pinned),
        normalize_mac_for_unit_identity(live_mac),
    ) else {
        return false;
    };
    pinned == live
}

/// True only when the stamp file's ownership/mode satisfy the ADV-S19-07
/// convention: root-owned (`uid == 0`) and an owner-only mode of exactly
/// `0400` or `0600` (no group, no other, no setuid/setgid/sticky bits).
/// `mode` is the raw `st_mode` (file-type bits are masked off internally),
/// `uid` the raw owner id.
///
/// ADV-S20-12: read-only `0400` — the stricter convention — is accepted.
/// The old exact-`0600` equality refused it, and the toolbox mint CLI then
/// told the operator to `chmod 600` the stamp, i.e. to ADD the owner-write
/// bit to a read-only authority file. Owner-only readable (0400) or
/// owner-read-write (0600) are both lawful; the degenerate owner modes
/// (`0000` unreadable, `0200` write-only) fail closed like everything
/// looser.
///
/// This is convention-hardening, NOT enforcement: root can chmod anything,
/// and the signature check — not this — is the actual ADV-S19-07 fix. It
/// exists so a sloppy non-root provisioning script or a world-writable
/// leftover cannot even reach the signature check, and so the ceremony's
/// mode bar is pinned in code rather than folklore.
pub fn xil25_unit_identity_stamp_metadata_is_lawful(uid: u32, mode: u32) -> bool {
    let perm = mode & 0o7777;
    uid == 0 && (perm == 0o400 || perm == 0o600)
}

/// ADV-S19-07 — full stamp verification: the line parses per
/// [`XIL_25_UNIT_IDENTITY_STAMP_FORMAT`], the pinned MAC matches the LIVE
/// MAC ([`xil25_unit_identity_stamp_matches`]), and the Ed25519 signature
/// over `b"xil-unit-identity-v1\x00" + <normalized mac>` verifies under at
/// least one of the compile-time-pinned operator public keys.
///
/// FAILS CLOSED on: no pinned keys in this build (a keyless image
/// grandfathers no one — no silent fallback to the self-mintable bare-MAC
/// shape), malformed pinned keys, any malformed stamp shape (including the
/// old one-printf bare-MAC ceremony), MAC mismatch, and every signature
/// failure. Pure w.r.t. the stamp inputs; the file mode/ownership check is
/// the caller's (it needs stat metadata, see
/// [`xil25_unit_identity_stamp_metadata_is_lawful`]).
pub fn xil25_unit_identity_stamp_verifies(stamp: &str, live_mac: &str) -> bool {
    let Some(keys) = compiled_xil25_unit_identity_public_key_hexes() else {
        return false;
    };
    let decoded: Vec<Vec<u8>> = keys
        .iter()
        .map(|hex| hex::decode(hex))
        .collect::<Result<_, _>>()
        .unwrap_or_default();
    let refs: Vec<&[u8]> = decoded.iter().map(|key| key.as_slice()).collect();
    xil25_unit_identity_stamp_verifies_with_explicit_pubkeys(stamp, live_mac, &refs)
}

/// Test/explicit-key form of [`xil25_unit_identity_stamp_verifies`] — same
/// parsing, MAC comparison and signature verification, but against caller-
/// supplied Ed25519 public keys (each exactly 32 raw bytes) so host tests
/// need no build-time env var. Empty key list fails closed, matching the
/// keyless-build behavior.
pub fn xil25_unit_identity_stamp_verifies_with_explicit_pubkeys(
    stamp: &str,
    live_mac: &str,
    public_keys: &[&[u8]],
) -> bool {
    let Some((pinned_mac, signature)) = xil25_unit_identity_stamp_parse(stamp) else {
        return false;
    };
    // MAC half (ADV-S18-02): the pin must describe THIS unit's live MAC.
    if !xil25_unit_identity_stamp_matches(&pinned_mac, live_mac) {
        return false;
    }
    // Signature half (ADV-S19-07): the pin must carry the operator's
    // signature over the normalized MAC under a pinned public key.
    let message = xil25_unit_identity_stamp_signed_message(&pinned_mac);
    public_keys.iter().any(|key| {
        let Ok(key) = <[u8; 32]>::try_from(*key) else {
            return false;
        };
        let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&key) else {
            return false;
        };
        let Ok(signature) = ed25519_dalek::Signature::from_slice(&signature) else {
            return false;
        };
        key.verify_strict(&message, &signature).is_ok()
    })
}

/// Parse a stamp line into `(pinned MAC in normalized form, signature
/// bytes)`. Accepts exactly three whitespace-separated fields — the
/// `xil-unit-identity-v1` tag, a MAC-shaped pin, and 128 hex chars of
/// Ed25519 signature. Everything else is `None` (fail closed), most
/// importantly the old bare-MAC one-printf ceremony line.
fn xil25_unit_identity_stamp_parse(stamp: &str) -> Option<(String, [u8; 64])> {
    let mut fields = stamp.trim().split_whitespace();
    if fields.next()? != XIL_25_UNIT_IDENTITY_STAMP_TAG {
        return None;
    }
    let pinned_mac = fields.next()?;
    let signature_hex = fields.next()?;
    if fields.next().is_some() {
        return None;
    }
    let pinned_mac = normalize_mac_for_unit_identity(pinned_mac)?;
    if signature_hex.len() != 128 || !signature_hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut signature = [0u8; 64];
    for (slot, pair) in signature_hex.as_bytes().chunks_exact(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        signature[slot] = ((hi << 4) | lo) as u8;
    }
    Some((pinned_mac, signature))
}

/// The `xil-unit-identity-v1` leading tag of a lawful stamp line.
const XIL_25_UNIT_IDENTITY_STAMP_TAG: &str = "xil-unit-identity-v1";

/// The exact bytes the operator signature covers:
/// `b"xil-unit-identity-v1\x00" + <normalized mac ascii>` (domain
/// separation — the same tag is pinned in the toolbox mint CLI, which must
/// build the identical message).
fn xil25_unit_identity_stamp_signed_message(normalized_mac: &str) -> Vec<u8> {
    let mut message = XIL_25_UNIT_IDENTITY_STAMP_TAG.as_bytes().to_vec();
    message.push(0);
    message.extend_from_slice(normalized_mac.as_bytes());
    message
}

/// Normalize one MAC-shaped value to bare lowercase hex, or `None` when it is
/// not a usable unit-identity address (not 12 hex digits after separator
/// stripping, or the all-zero / all-FF non-addresses).
fn normalize_mac_for_unit_identity(value: &str) -> Option<String> {
    let stripped: String = value
        .trim()
        .chars()
        .filter(|c| *c != ':' && *c != '-')
        .collect();
    if stripped.len() != 12 || !stripped.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let lowered = stripped.to_ascii_lowercase();
    if lowered == "000000000000" || lowered == "ffffffffffff" {
        return None;
    }
    Some(lowered)
}

/// True only when the AM2-Zynq/BM1362 class matches and the caller supplied an
/// explicit `a lab unit` proof env. This keeps `a lab unit` reachability default-off. The
/// env is an external per-unit proof supplied by a launcher/runbook after
/// durable identity checks; the daemon deliberately does not infer `a lab unit` from
/// IP address or broad board class alone.
pub fn fingerprint_matches_xil_109<F>(
    platform: &str,
    board_target: &str,
    chip_type_hint: Option<&str>,
    env_lookup: F,
) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    am2_zynq_bm1362_class_matches(platform, board_target, chip_type_hint)
        && env_lookup(XIL_109_FINGERPRINT_OVERRIDE_ENV)
            .as_deref()
            .map(env_value_is_truthy)
            .unwrap_or(false)
}

/// Pure host-testable guard algorithm. Takes pre-read string values +
/// the full env table; returns the decision.
///
/// `env_lookup` is a callback so the test can pass an in-memory map
/// without poisoning the real process env. In production the caller
/// uses `runtime_guard_environment` to separate refusal reads from lab bypasses.
pub fn evaluate_guard<F>(
    platform: &str,
    board_target: &str,
    psu_hardware_variant: Option<&str>,
    env_lookup: F,
) -> GuardDecision
where
    F: Fn(&str) -> Option<String>,
{
    let explicit_xil25_override = env_lookup(XIL_25_FINGERPRINT_OVERRIDE_ENV)
        .as_deref()
        .map(env_value_is_truthy)
        .unwrap_or(false)
        && board_target.trim() == "am2-s19j"
        && fingerprint_matches_xil_25(platform, "am2-xil", psu_hardware_variant);

    if !fingerprint_matches_xil_25(platform, board_target, psu_hardware_variant)
        && !explicit_xil25_override
    {
        return GuardDecision::Pass {
            reason: format!(
                "fingerprint not `a lab unit`-class XIL (platform={platform:?} \
                 board_target={board_target:?} psu_hardware_variant={:?})",
                psu_hardware_variant
            ),
        };
    }

    //  (2026-05-25) — Standalone-mode carve-out for the
    // cold-cold DCENT_OS-from-NAND boot path. When the operator has
    // explicitly opted into the  standalone RE-finding path
    // via `DCENT_AM2_STANDALONE_RE_FIX=1`, the BARE warmup is the
    // proven cold-boot transition (per  evidence: 16-byte
    // parser flush + bare `[55 AA 07]` RESET → chip transitions from
    // fw=0x82 BOOTLOADER → fw=0x82 APP MODE). The  forbidden
    // classification of `DCENT_AM2_PIC_RESET_AND_START_APP` was
    // correct for the bosminer-handoff recipe (where the chip starts
    // at fw=0x89 and BARE warmup pulls it back to fw=0x82 → loses
    // chip rail). On the standalone path there is no fw=0x89 state
    // to break — the chip is fresh from AC-cycle.
    //
    //  (2026-05-25) — Standalone-mode FRAMED warmup carve-out.
    // /55i/55j LIVE evidence proved BARE alone does NOT lift
    // the chip from fw=0x82 BOOTLOADER → fw=0x89 APP MODE on cold-cold
    // `a lab unit`; the FRAMED chain (byte-exact replay of bosminer's
    // `[55 AA 04 07 00 0B]` RESET + `[AA 04 00 0A]` JUMP) is the
    // proven byte sequence that engages chip rail to 13.7 V. The
    //  classification of FRAMED-as-forbidden was correct only
    // for the bosminer-handoff recipe (chip already at fw=0x89; FRAMED
    // RESET would pull it back to fw=0x82). Under standalone, the
    // chip is at fw=0x82 BOOTLOADER and the FRAMED chain is the only
    // proven path to fw=0x89. Carve out the same way as BARE.
    //
    // Other 2 gates (`PSU_LOKI_REGISTER_POINTER`,
    // `PSU_CALIBRATION_PROBE_WAKE`) stay forbidden because they
    // corrupt Loki spoof state regardless of standalone vs handoff
    // mode (next bosminer engagement fails until AC-cycle).
    let standalone_re_fix = env_lookup(STANDALONE_RE_FIX_ENV_VAR)
        .map(|v| env_value_is_truthy(&v))
        .unwrap_or(false);

    // Fingerprint matches — scan the  recipe breakers, the later fw71
    // command-effect finding, then the VOLT-PIC-1 safety overrides.
    let mut offenders: Vec<String> = Vec::new();
    for name in WAVE54_FORBIDDEN_ENV_VARS {
        //  +  standalone-mode carve-out: skip BOTH
        // `DCENT_AM2_PIC_RESET_AND_START_APP` (BARE warmup)
        // AND `DCENT_AM2_PIC_RESET_STRACE_DERIVED` (FRAMED
        // warmup) when the operator has opted into the standalone
        // cold-boot path. The remaining 2 gates
        // (`PSU_LOKI_REGISTER_POINTER`, `PSU_CALIBRATION_PROBE_WAKE`)
        // stay forbidden — they corrupt Loki spoof state regardless
        // of cold-cold vs post-bosminer chip state.
        if standalone_re_fix
            && (*name == "DCENT_AM2_PIC_RESET_AND_START_APP"
                || *name == "DCENT_AM2_PIC_RESET_STRACE_DERIVED")
        {
            continue;
        }
        if let Some(value) = env_lookup(name) {
            if env_value_is_truthy(&value) {
                offenders.push((*name).to_string());
            }
        }
    }

    // The fw71 standard-engage gate is not a  finding and receives no
    // standalone carve-out. It is an obsolete energization path whose former
    // sequence contained a mislabeled voltage mutation.
    for name in APW121215A_FW71_FORBIDDEN_ENV_VARS {
        if let Some(value) = env_lookup(name) {
            if env_value_is_truthy(&value) {
                offenders.push((*name).to_string());
            }
        }
    }

    // VOLT-PIC-1: the lab over-volt / trust-degraded-fw safety overrides are
    // ALSO forbidden on `a lab unit`, in EVERY mode (no standalone carve-out — they are
    // never part of any proven `a lab unit` path; they only loosen the safety envelope
    // for bench/lab work on sacrificial hardware). This STRENGTHENS the `a lab unit`
    // home-unit guard: the over-volt clamp and the fw=0x86 refusal must never be
    // loosened on the operator's home study unit.
    for name in XIL_25_FORBIDDEN_SAFETY_OVERRIDE_ENV_VARS {
        if let Some(value) = env_lookup(name) {
            if env_value_is_truthy(&value) {
                offenders.push((*name).to_string());
            }
        }
    }

    if offenders.is_empty() {
        return GuardDecision::Pass {
            reason: "fingerprint matches `a lab unit`-class XIL but no forbidden \
                     env vars are set (recipe-compatible)"
                .to_string(),
        };
    }

    // Operator override: turn refusal into a loud warning + continue.
    let bypass = env_lookup(BYPASS_ENV_VAR)
        .map(|v| env_value_is_truthy(&v))
        .unwrap_or(false);

    let p = platform.trim().to_string();
    let b = board_target.trim().to_string();
    let psu_hv = psu_hardware_variant
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if bypass {
        GuardDecision::Bypass {
            offenders,
            platform: p,
            board_target: b,
            psu_hardware_variant: psu_hv,
        }
    } else {
        GuardDecision::Refuse {
            offenders,
            platform: p,
            board_target: b,
            psu_hardware_variant: psu_hv,
        }
    }
}

fn runtime_guard_environment(name: &str) -> Option<String> {
    if WAVE54_FORBIDDEN_ENV_VARS.contains(&name)
        || APW121215A_FW71_FORBIDDEN_ENV_VARS.contains(&name)
        || XIL_25_FORBIDDEN_SAFETY_OVERRIDE_ENV_VARS.contains(&name)
        // This only enlarges the refusal scope; it cannot grant hardware use.
        || name == XIL_25_FINGERPRINT_OVERRIDE_ENV
    {
        std::env::var(name).ok()
    } else {
        // Bypass and standalone carve-outs remain explicit lab capabilities.
        dcentrald_common::lab_env::var(name).ok()
    }
}

/// Read `/etc/dcentos/*` fingerprint files + the live process env and
/// run [`evaluate_guard`]. Returns `Ok(())` for `Pass` / `Bypass`
/// (after logging in the `Bypass` case), or `Err(anyhow::Error)` with
/// `EX_CONFIG_EXIT_CODE` exit-code metadata for `Refuse`. The caller
/// in `main.rs` should match on the result and `process::exit(78)` on
/// the `Err` branch (rather than `?`-bubbling) so the operator gets a
/// clean exit code instead of an anyhow stack trace.
///
/// On `Refuse`, logs a full `tracing::error!` with the offending env
/// vars, the fingerprint, the runbook path, and the load-bearing
/// memory rule name — so a future maintainer / operator can find the
/// canonical recipe without needing to read this source file.
///
/// On `Bypass`, logs a `tracing::warn!` that the lab-override is
/// active and the run is proceeding despite the recipe-broken env.
///
/// On `Pass`, returns silently (no log — non-`a lab unit` units must not see
/// any  noise).
pub fn enforce() -> std::result::Result<(), GuardRefusal> {
    let platform = std::fs::read_to_string(PLATFORM_FILE)
        .or_else(|_| std::fs::read_to_string("/etc/bos_platform"))
        .unwrap_or_default();
    let board_target = std::fs::read_to_string(BOARD_TARGET_FILE).unwrap_or_default();
    let psu_hardware_variant = std::fs::read_to_string(PSU_HARDWARE_VARIANT_FILE).ok();

    let decision = evaluate_guard(
        platform.trim(),
        board_target.trim(),
        psu_hardware_variant.as_deref().map(str::trim),
        runtime_guard_environment,
    );

    match decision {
        GuardDecision::Pass { .. } => Ok(()),
        GuardDecision::Bypass {
            offenders,
            platform,
            board_target,
            psu_hardware_variant,
        } => {
            warn!(
                offenders = ?offenders,
                platform = %platform,
                board_target = %board_target,
                psu_hardware_variant = ?psu_hardware_variant,
                bypass_env = BYPASS_ENV_VAR,
                "Wave-55a guard BYPASSED via {} — proceeding despite recipe-broken env. \
                 This is a LAB-ONLY override; production launchers MUST NOT set this. \
.",
                BYPASS_ENV_VAR
            );
            Ok(())
        }
        GuardDecision::Refuse {
            offenders,
            platform,
            board_target,
            psu_hardware_variant,
        } => {
            error!(
                offenders = ?offenders,
                platform = %platform,
                board_target = %board_target,
                psu_hardware_variant = ?psu_hardware_variant,
                "Wave-55a guard REFUSING to start: {} forbidden env var(s) set on \
                 `a lab unit`-class XIL hardware. Each of these env vars has been LIVE-FALSIFIED \
                 on `a lab unit` — setting any one re-breaks the Wave-54 PROVEN MINING RECIPE \
                 (12 shares accepted by public-pool.io in 165s via bosminer-handoff). \
                 Forbidden vars set: {}. Runbook: \
                  \
                 Load-bearing rule: . \
                 To override for lab/recovery only, set {}=1 (loud warning + continue). \
                 Exiting with EX_CONFIG ({}).",
                offenders.len(),
                offenders.join(", "),
                BYPASS_ENV_VAR,
                EX_CONFIG_EXIT_CODE,
            );
            Err(GuardRefusal {
                offenders,
                platform,
                board_target,
                psu_hardware_variant,
            })
        }
    }
}

/// Surfaced refusal — the caller (`main.rs`) is expected to
/// `process::exit(EX_CONFIG_EXIT_CODE)` after observing this. Not an
/// `anyhow::Error` so we get a clean exit code rather than a backtrace.
#[derive(Debug, Clone)]
pub struct GuardRefusal {
    pub offenders: Vec<String>,
    pub platform: String,
    pub board_target: String,
    pub psu_hardware_variant: Option<String>,
}

impl std::fmt::Display for GuardRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Wave-55a guard refused start: forbidden env vars [{}] set on `a lab unit`-class XIL \
             ({}/{})..",
            self.offenders.join(", "),
            self.platform,
            self.board_target,
        )
    }
}

impl std::error::Error for GuardRefusal {}

#[cfg(test)]
mod inline_tests {
    //! Inline unit tests (also pinned by the host-runnable integration
    //! test at `tests/wave55a_recipe_broken_guard_refuses_forbidden_env_on_xil_25.rs`).
    //! These run with `cargo test -p dcentrald --lib` on any host
    //! (no HAL deps in this module).
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn runtime_guard_lab_capability_cannot_hide_release_refusals() {
        const CHILD: &str = "DCENT_WAVE55A_LAB_ENV_TEST_CHILD";
        if std::env::var(CHILD).as_deref() != Ok("1") {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("runtime_guard_lab_capability_cannot_hide_release_refusals")
                .env(CHILD, "1")
                .env("DCENT_AM2_PIC_RESET_AND_START_APP", "1")
                .env("DCENT_AM2_PSU_LOKI_REGISTER_POINTER", "1")
                .env(STANDALONE_RE_FIX_ENV_VAR, "1")
                .env(BYPASS_ENV_VAR, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let decision = evaluate_guard(
            ZYNQ_BM3_AM2_PLATFORM, "am2-xil", Some("loki"),
            runtime_guard_environment,
        );
        if dcentrald_common::lab_env::compiled() {
            let GuardDecision::Bypass { offenders, .. } = decision else {
                panic!("lab capability must preserve the explicit bypass: {decision:?}");
            };
            assert!(!offenders.iter().any(|name| name == "DCENT_AM2_PIC_RESET_AND_START_APP"));
        } else {
            let GuardDecision::Refuse { offenders, .. } = decision else {
                panic!("release must refuse both forbidden requests: {decision:?}");
            };
            assert!(offenders.iter().any(|name| name == "DCENT_AM2_PIC_RESET_AND_START_APP"));
            assert!(offenders.iter().any(|name| name == "DCENT_AM2_PSU_LOKI_REGISTER_POINTER"));
        }
    }

    fn env_from(map: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let owned: HashMap<String, String> = map
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |name: &str| owned.get(name).cloned()
    }

    #[test]
    fn fingerprint_matches_canonical_xil_25() {
        assert!(fingerprint_matches_xil_25(
            "zynq-bm3-am2",
            "am2-xil",
            Some("loki")
        ));
        assert!(fingerprint_matches_xil_25(
            "zynq-bm3-am2",
            "am2-s19jpro-xil",
            Some("loki")
        ));
        // psu_hardware_variant absent — still matches (platform + suffix
        // are sufficient).
        assert!(fingerprint_matches_xil_25(
            "zynq-bm3-am2",
            "am2-xil",
            None
        ));
    }

    #[test]
    fn fingerprint_rejects_non_xil_25_units() {
        // S9 / am1
        assert!(!fingerprint_matches_xil_25("zynq-bm1-s9", "am1-s9", None));
        // .109 — XIL but not `a lab unit`
        assert!(!fingerprint_matches_xil_25(
            "zynq-bm3-am2",
            "am2-s19jpro",
            Some("loki")
        ));
        // .135 AML
        assert!(!fingerprint_matches_xil_25(
            "amlogic-a113d",
            "am3-aml-s21",
            None
        ));
        // .79 BB
        assert!(!fingerprint_matches_xil_25(
            "am335x-bb",
            "am3-bb-s19jpro",
            None
        ));
        // .129 S19 Pro
        assert!(!fingerprint_matches_xil_25(
            "zynq-bm3-am2",
            "am2-s19pro",
            None
        ));
    }

    #[test]
    fn fingerprint_rejects_explicit_non_loki_psu_variant() {
        // Operator declared bare-apw3 (not Loki) → don't match, even on
        // a `xil`-suffixed board_target.
        assert!(!fingerprint_matches_xil_25(
            "zynq-bm3-am2",
            "am2-xil",
            Some("bare-apw3")
        ));
    }

    #[test]
    fn passes_when_fingerprint_matches_but_no_forbidden_env() {
        let env = env_from(&[("DCENT_AM2_TRUST_RAIL_FALLBACK", "1")]);
        let decision = evaluate_guard("zynq-bm3-am2", "am2-xil", Some("loki"), env);
        assert!(matches!(decision, GuardDecision::Pass { .. }));
    }

    #[test]
    fn refuses_for_each_forbidden_env_var_individually() {
        for forbidden in WAVE54_FORBIDDEN_ENV_VARS
            .iter()
            .chain(APW121215A_FW71_FORBIDDEN_ENV_VARS)
        {
            let env = env_from(&[(*forbidden, "1")]);
            let decision = evaluate_guard("zynq-bm3-am2", "am2-xil", Some("loki"), env);
            match decision {
                GuardDecision::Refuse { offenders, .. } => {
                    assert_eq!(offenders, vec![(*forbidden).to_string()]);
                }
                other => panic!("expected Refuse for {forbidden}, got {other:?}"),
            }
        }
    }

    #[test]
    fn fpga_uart_relay_cold_env_is_not_forbidden() {
        // 2026-06-11 (LIVE-PINNED): DCENT_AM2_FPGA_UART_RELAY_COLD drives the
        // observed bosminer low-bit GPIO state at 0x41220000 before enum. The
        // v+2 live run proved this is necessary to match bosminer state but not
        // sufficient to fix standalone enum=0. It touches NO dsPIC, so it must
        // not be added to the forbidden list. Pin both: absence from the list,
        // and that setting it on a `a lab unit` fingerprint does not trip the guard.
        assert!(
            !WAVE54_FORBIDDEN_ENV_VARS.contains(&"DCENT_AM2_FPGA_UART_RELAY_COLD"),
            "DCENT_AM2_FPGA_UART_RELAY_COLD must NOT be forbidden — it matches \
             bosminer GPIO state and touches no dsPIC"
        );
        let env = env_from(&[("DCENT_AM2_FPGA_UART_RELAY_COLD", "1")]);
        let decision = evaluate_guard("zynq-bm3-am2", "am2-xil", Some("loki"), env);
        assert!(
            matches!(decision, GuardDecision::Pass { .. }),
            "relay-enable env alone must not trigger a guard refusal, got {decision:?}"
        );
    }

    #[test]
    fn override_extends_guard_to_am2_s19j_package_identity() {
        let env = env_from(&[
            (XIL_25_FINGERPRINT_OVERRIDE_ENV, "1"),
            ("DCENT_AM2_PSU_LOKI_REGISTER_POINTER", "1"),
        ]);
        let decision = evaluate_guard("zynq-bm3-am2", "am2-s19j", Some("loki"), env);
        match decision {
            GuardDecision::Refuse { offenders, .. } => {
                assert_eq!(
                    offenders,
                    vec!["DCENT_AM2_PSU_LOKI_REGISTER_POINTER".to_string()]
                );
            }
            other => panic!("expected Refuse with override on am2-s19j, got {other:?}"),
        }
    }

    #[test]
    fn override_alone_passes_on_am2_s19j_package_identity() {
        let env = env_from(&[(XIL_25_FINGERPRINT_OVERRIDE_ENV, "1")]);
        let decision = evaluate_guard("zynq-bm3-am2", "am2-s19j", Some("loki"), env);
        assert!(matches!(decision, GuardDecision::Pass { .. }));
    }

    #[test]
    fn override_requires_exact_am2_s19j_package_identity() {
        for board_target in ["am2-s19jpro", "am2-s19pro", "am2-s19"] {
            let env = env_from(&[
                (XIL_25_FINGERPRINT_OVERRIDE_ENV, "1"),
                ("DCENT_AM2_PSU_LOKI_REGISTER_POINTER", "1"),
            ]);
            let decision = evaluate_guard("zynq-bm3-am2", board_target, Some("loki"), env);
            assert!(
                matches!(decision, GuardDecision::Pass { .. }),
                "override must not promote {board_target} into the .25 guard"
            );
        }
    }

    #[test]
    fn override_does_not_match_non_loki_psu_variant() {
        let env = env_from(&[
            (XIL_25_FINGERPRINT_OVERRIDE_ENV, "1"),
            ("DCENT_AM2_PSU_LOKI_REGISTER_POINTER", "1"),
        ]);
        let decision = evaluate_guard("zynq-bm3-am2", "am2-s19j", Some("bare-apw3"), env);
        assert!(matches!(decision, GuardDecision::Pass { .. }));
    }

    #[test]
    fn bypass_env_converts_refuse_to_bypass() {
        let env = env_from(&[
            ("DCENT_AM2_PIC_RESET_STRACE_DERIVED", "1"),
            (BYPASS_ENV_VAR, "1"),
        ]);
        let decision = evaluate_guard("zynq-bm3-am2", "am2-xil", Some("loki"), env);
        match decision {
            GuardDecision::Bypass { offenders, .. } => {
                assert_eq!(
                    offenders,
                    vec!["DCENT_AM2_PIC_RESET_STRACE_DERIVED".to_string()]
                );
            }
            other => panic!("expected Bypass, got {other:?}"),
        }
    }

    // ----- ADV-S18-02: the .25 unit-identity stamp comparator -----

    #[test]
    fn xil25_unit_identity_stamp_matches_on_exact_mac() {
        // The exact live shape /sys/class/net/eth0/address produces.
        assert!(xil25_unit_identity_stamp_matches(
            "7a:c9:2e:11:22:33",
            "7a:c9:2e:11:22:33"
        ));
        // Separator and case shapes from a hand-run mint ceremony compare
        // equal after normalization.
        assert!(xil25_unit_identity_stamp_matches(
            "7A:C9:2E:11:22:33",
            "7a:c9:2e:11:22:33\n"
        ));
        assert!(xil25_unit_identity_stamp_matches(
            "7a-c9-2e-11-22-33",
            "7ac92e112233"
        ));
        // Surrounding whitespace is trimmed on both sides.
        assert!(xil25_unit_identity_stamp_matches(
            " 7a:c9:2e:11:22:33 ",
            "7a:c9:2e:11:22:33"
        ));
    }

    #[test]
    fn xil25_unit_identity_stamp_fails_closed_on_mismatch() {
        // A clone of the stamp onto a different unit: the pin no longer
        // describes the live hardware — refuse (ADV-S18-02 attack shape).
        assert!(!xil25_unit_identity_stamp_matches(
            "7a:c9:2e:11:22:33",
            "7a:c9:2e:44:55:66"
        ));
    }

    #[test]
    fn xil25_unit_identity_stamp_fails_closed_on_degenerate_shapes() {
        // Absent / empty / whitespace-only pin or live value.
        for (pinned, live) in [
            ("", "7a:c9:2e:11:22:33"),
            ("   ", "7a:c9:2e:11:22:33"),
            ("7a:c9:2e:11:22:33", ""),
            ("7a:c9:2e:11:22:33", "not-a-mac"),
        ] {
            assert!(
                !xil25_unit_identity_stamp_matches(pinned, live),
                "({pinned:?}, {live:?}) must fail closed"
            );
        }
        // Not 12 hex digits (short / long / non-hex).
        for value in ["7ac92e11223", "7ac92e1122334", "7ac92e11223g"] {
            assert!(
                !xil25_unit_identity_stamp_matches(value, "7a:c9:2e:11:22:33"),
                "{value:?} is not a MAC"
            );
        }
        // The all-zero (unprogrammed) and all-FF (broadcast) non-addresses
        // never identify a unit.
        for value in ["00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"] {
            assert!(
                !xil25_unit_identity_stamp_matches(value, value),
                "{value} must never satisfy unit identity"
            );
        }
    }

    #[test]
    fn xil25_unit_identity_stamp_file_is_pinned_to_etc_dcentos() {
        // The ceremony path stays inside the /etc/dcentos stamp family the
        // fingerprint readers already use (platform / board_target /
        // psu_hardware_variant).
        assert_eq!(
            XIL_25_UNIT_IDENTITY_STAMP_FILE,
            "/etc/dcentos/xil25_unit_identity"
        );
    }

    // ----- ADV-S19-07: the operator-signed stamp verify -----

    /// Deterministic test mint: the exact bytes `dcent xil-stamp mint`
    /// produces (same message construction, same normalization).
    fn mint_test_stamp(seed: &[u8; 32], mac: &str) -> (String, Vec<u8>) {
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(seed);
        let public = key.verifying_key().as_bytes().to_vec();
        let normalized = normalize_mac_for_unit_identity(mac).unwrap();
        let message = xil25_unit_identity_stamp_signed_message(&normalized);
        let signature = key.sign(&message);
        (
            format!(
                "{XIL_25_UNIT_IDENTITY_STAMP_TAG} {} {}",
                normalized,
                hex::encode(signature.to_bytes())
            ),
            public,
        )
    }

    #[test]
    fn xil25_stamp_round_trips_under_the_minting_key() {
        let (stamp, public) = mint_test_stamp(&[7u8; 32], "7a:c9:2e:11:22:33");
        // Cross-language golden vector: the toolbox minter
        // (`dcent xil-stamp mint`, python `cryptography` Ed25519) with the
        // same seed + MAC produces BYTE-IDENTICAL output (Ed25519 is
        // deterministic) — pinned in tests/test_xil25_unit_stamp.py with
        // the same constant. Python-minted stamps verify in Rust.
        assert_eq!(
            stamp,
            "xil-unit-identity-v1 7ac92e112233 dcbfdf8cb153ef468f6039018e457bd8\
             efc0a17b759b6b09fb2407fe7745e9fb2748d732a083e9fb7f45f9ce7a5d244f82e4e\
             56f51c611f5a3865776eb1ed00d"
        );
        let keys: [&[u8]; 1] = [&public];
        // The minted line verifies against the live MAC of the same unit…
        assert!(xil25_unit_identity_stamp_verifies_with_explicit_pubkeys(
            &stamp,
            "7a:c9:2e:11:22:33",
            &keys
        ));
        // …and MAC shape never matters (both sides normalize before verify).
        assert!(xil25_unit_identity_stamp_verifies_with_explicit_pubkeys(
            &stamp,
            "7AC92E112233\n",
            &keys
        ));
    }

    #[test]
    fn xil25_stamp_refuses_wrong_key() {
        // A stamp minted under key A must NOT verify under key B — the
        // sibling's root shell knows A's PUBLIC half only and cannot mint.
        let (stamp, _public) = mint_test_stamp(&[7u8; 32], "7a:c9:2e:11:22:33");
        let (_, other_public) = mint_test_stamp(&[9u8; 32], "00:00:00:00:00:01");
        let keys: [&[u8]; 1] = [&other_public];
        assert!(!xil25_unit_identity_stamp_verifies_with_explicit_pubkeys(
            &stamp,
            "7a:c9:2e:11:22:33",
            &keys
        ));
        // Rotation shape: the (current, previous) list still accepts the
        // stamp minted under either pinned half.
        let (_, previous_public) = mint_test_stamp(&[7u8; 32], "00:00:00:00:00:02");
        let rotation: [&[u8]; 2] = [&other_public, &previous_public];
        assert!(xil25_unit_identity_stamp_verifies_with_explicit_pubkeys(
            &stamp,
            "7a:c9:2e:11:22:33",
            &rotation
        ));
    }

    #[test]
    fn xil25_stamp_refuses_wrong_and_stale_macs() {
        // Wrong live MAC: the stamp pin describes a different unit.
        let (stamp, public) = mint_test_stamp(&[7u8; 32], "7a:c9:2e:11:22:33");
        let keys: [&[u8]; 1] = [&public];
        assert!(!xil25_unit_identity_stamp_verifies_with_explicit_pubkeys(
            &stamp,
            "7a:c9:2e:44:55:66",
            &keys
        ));
        // THE ADV-S19-07 clone case: a sibling carrying the ORIGINAL unit's
        // stamp (stale pin, valid signature) REFUSES — the pin is the
        // original's MAC, the sibling's live MAC differs, and the sibling
        // cannot mint a fresh stamp because it holds only the public key.
        assert!(!xil25_unit_identity_stamp_verifies_with_explicit_pubkeys(
            &stamp,
            "aa:bb:cc:dd:ee:01",
            &keys
        ));
    }

    #[test]
    fn xil25_stamp_refuses_the_one_printf_self_mint() {
        // THE ADV-S19-07 pin: the old ceremony — any root shell printing the
        // unit's OWN live MAC into the stamp file — must no longer satisfy
        // the grandfather, even though the MAC "matches" perfectly. Only the
        // operator-signed line does.
        let (_, public) = mint_test_stamp(&[7u8; 32], "7a:c9:2e:11:22:33");
        let keys: [&[u8]; 1] = [&public];
        for self_minted in [
            "7a:c9:2e:11:22:33",
            "7ac92e112233",
            "7A:C9:2E:11:22:33\n",
            " 7a:c9:2e:11:22:33 ",
        ] {
            assert!(
                !xil25_unit_identity_stamp_verifies_with_explicit_pubkeys(
                    self_minted,
                    "7a:c9:2e:11:22:33",
                    &keys
                ),
                "the bare-MAC printf shape {self_minted:?} must NOT verify — \
                 that is the ADV-S19-07 self-mint"
            );
        }
    }

    #[test]
    fn xil25_stamp_refuses_tampered_and_malformed_lines() {
        let (stamp, public) = mint_test_stamp(&[7u8; 32], "7a:c9:2e:11:22:33");
        let keys: [&[u8]; 1] = [&public];
        // Flip one signature nibble.
        let tampered = {
            let mut line: Vec<char> = stamp.chars().collect();
            let last = line.len() - 1;
            line[last] = if line[last] == '0' { '1' } else { '0' };
            line.into_iter().collect::<String>()
        };
        assert!(!xil25_unit_identity_stamp_verifies_with_explicit_pubkeys(
            &tampered,
            "7a:c9:2e:11:22:33",
            &keys
        ));
        // Truncated / extended signature, wrong tag, extra field, empty.
        let truncated = format!(
            "{XIL_25_UNIT_IDENTITY_STAMP_TAG} 7ac92e112233 {}",
            &stamp[stamp.len() - 120..]
        );
        for malformed in [
            truncated.as_str(),
            &format!("xil-unit-identity-v2 {}", &stamp[27..]),
            &format!("{stamp} extra"),
            "",
            "not a stamp at all",
        ] {
            assert!(
                !xil25_unit_identity_stamp_verifies_with_explicit_pubkeys(
                    malformed,
                    "7a:c9:2e:11:22:33",
                    &keys
                ),
                "{malformed:?} must fail closed"
            );
        }
        // Empty/short public-key list fails closed too (keyless-build law).
        assert!(!xil25_unit_identity_stamp_verifies_with_explicit_pubkeys(
            &stamp,
            "7a:c9:2e:11:22:33",
            &[]
        ));
        assert!(!xil25_unit_identity_stamp_verifies_with_explicit_pubkeys(
            &stamp,
            "7a:c9:2e:11:22:33",
            &[&[0u8; 31][..]]
        ));
    }

    #[test]
    fn xil25_stamp_fails_closed_when_no_key_is_compiled_into_the_build() {
        // A keyless build verifies NOTHING — no silent fallback to the
        // self-mintable bare-MAC shape. (The test host never sets
        // DCENT_XIL25_UNIT_IDENTITY_PUBLIC_KEY_HEX; when a build DOES pin
        // keys, this still pins that the compiled-key entry point exists and
        // stays the only production path.)
        let (stamp, _public) = mint_test_stamp(&[7u8; 32], "7a:c9:2e:11:22:33");
        if compiled_xil25_unit_identity_public_key_hexes().is_none() {
            assert!(!xil25_unit_identity_stamp_verifies(&stamp, "7a:c9:2e:11:22:33"));
        }
        // The env-var name stays pinned so the build surface (hermetic env
        // threading, release scripts) greps cleanly.
        assert_eq!(
            XIL_25_UNIT_IDENTITY_PUBLIC_KEY_HEX_ENV,
            "DCENT_XIL25_UNIT_IDENTITY_PUBLIC_KEY_HEX"
        );
    }

    #[test]
    fn xil25_stamp_mode_check_accepts_only_root_owned_0400_or_0600() {
        // The ADV-S19-07 convention-hardening bar: root-owned + an
        // owner-only mode (raw st_mode — file-type bits are masked
        // internally). ADV-S20-12: read-only 0400 — the stricter
        // convention — is lawful; exact-0600 equality used to refuse it
        // and the mint CLI then advised chmod-up (widening the write bit).
        assert!(xil25_unit_identity_stamp_metadata_is_lawful(0, 0o600));
        assert!(xil25_unit_identity_stamp_metadata_is_lawful(0, 0o400));
        assert!(xil25_unit_identity_stamp_metadata_is_lawful(
            0,
            0o100600
        ));
        assert!(xil25_unit_identity_stamp_metadata_is_lawful(
            0,
            0o100400
        ));
        // Non-root owner refuses…
        assert!(!xil25_unit_identity_stamp_metadata_is_lawful(1000, 0o600));
        assert!(!xil25_unit_identity_stamp_metadata_is_lawful(1000, 0o400));
        // …any group/other bit refuses (covers world-writable 0666/0644),
        // and the degenerate owner modes (unreadable 0000, write-only
        // 0200) fail closed too — only the READABLE owner-only modes pass…
        for mode in [0o644, 0o640, 0o604, 0o666, 0o777, 0o000, 0o200, 0o300, 0o500, 0o700] {
            assert!(
                !xil25_unit_identity_stamp_metadata_is_lawful(0, mode),
                "mode {mode:o} must refuse"
            );
        }
        // …and setuid/setgid/sticky refuse even on an otherwise-lawful file.
        assert!(!xil25_unit_identity_stamp_metadata_is_lawful(0, 0o4600));
        assert!(!xil25_unit_identity_stamp_metadata_is_lawful(0, 0o2600));
        assert!(!xil25_unit_identity_stamp_metadata_is_lawful(0, 0o1600));
        assert!(!xil25_unit_identity_stamp_metadata_is_lawful(0, 0o4400));
    }

    #[test]
    fn truthy_env_value_recognition_matches_am2_env_flag_convention() {
        for v in &["1", "true", "TRUE", "yes", "YES", "on", "ON"] {
            assert!(env_value_is_truthy(v), "{v:?} must be truthy");
        }
        for v in &["", "0", "false", "FALSE", "no", "off", "2", "1 "] {
            assert!(!env_value_is_truthy(v), "{v:?} must NOT be truthy");
        }
    }

    #[test]
    fn non_xil_25_with_all_forbidden_env_set_still_passes() {
        // Critical no-regression: on S9 / `a lab unit` / `a lab unit` / `a lab unit` /
        // `a lab unit`, even if every forbidden env var is set, the guard
        // MUST pass (it would be a behavior change for non-`a lab unit` units
        // otherwise — those gates have legitimate uses elsewhere).
        let env = env_from(&[
            ("DCENT_AM2_PIC_RESET_AND_START_APP", "1"),
            ("DCENT_AM2_PIC_RESET_STRACE_DERIVED", "1"),
            ("DCENT_AM2_PSU_LOKI_REGISTER_POINTER", "1"),
            ("DCENT_AM2_PSU_CALIBRATION_PROBE_WAKE", "1"),
            ("DCENT_AM2_APW12_STANDARD_COLD_ENGAGE", "1"),
        ]);
        // `a lab unit` (XIL but not `a lab unit`)
        let decision = evaluate_guard("zynq-bm3-am2", "am2-s19jpro", Some("loki"), env);
        assert!(matches!(decision, GuardDecision::Pass { .. }));
    }

    // ----- VOLT-PIC-1: lab over-volt / trust-degraded-fw forbidden on .25 -----

    #[test]
    fn refuses_lab_overvolt_on_xil_25_fingerprint() {
        let env = env_from(&[("DCENT_AM2_ALLOW_LAB_OVERVOLT", "1")]);
        let decision = evaluate_guard("zynq-bm3-am2", "am2-xil", Some("loki"), env);
        match decision {
            GuardDecision::Refuse { offenders, .. } => {
                assert_eq!(offenders, vec!["DCENT_AM2_ALLOW_LAB_OVERVOLT".to_string()]);
            }
            other => {
                panic!("expected Refuse for DCENT_AM2_ALLOW_LAB_OVERVOLT on .25, got {other:?}")
            }
        }
    }

    #[test]
    fn refuses_trust_degraded_fw_on_xil_25_fingerprint() {
        let env = env_from(&[("DCENT_AM2_TRUST_DEGRADED_FW", "1")]);
        let decision = evaluate_guard("zynq-bm3-am2", "am2-xil", Some("loki"), env);
        match decision {
            GuardDecision::Refuse { offenders, .. } => {
                assert_eq!(offenders, vec!["DCENT_AM2_TRUST_DEGRADED_FW".to_string()]);
            }
            other => {
                panic!("expected Refuse for DCENT_AM2_TRUST_DEGRADED_FW on .25, got {other:?}")
            }
        }
    }

    #[test]
    fn refuses_each_safety_override_env_var_individually() {
        for forbidden in XIL_25_FORBIDDEN_SAFETY_OVERRIDE_ENV_VARS {
            let env = env_from(&[(*forbidden, "1")]);
            let decision = evaluate_guard("zynq-bm3-am2", "am2-xil", Some("loki"), env);
            match decision {
                GuardDecision::Refuse { offenders, .. } => {
                    assert_eq!(offenders, vec![(*forbidden).to_string()]);
                }
                other => panic!("expected Refuse for {forbidden} on .25, got {other:?}"),
            }
        }
    }

    #[test]
    fn safety_overrides_are_not_carved_out_by_standalone_mode() {
        // VOLT-PIC-1 vars are forbidden in EVERY mode — unlike the two PIC-reset
        // vars, the standalone cold-boot carve-out must NOT exempt them.
        let env = env_from(&[
            (STANDALONE_RE_FIX_ENV_VAR, "1"),
            ("DCENT_AM2_TRUST_DEGRADED_FW", "1"),
        ]);
        let decision = evaluate_guard("zynq-bm3-am2", "am2-xil", Some("loki"), env);
        match decision {
            GuardDecision::Refuse { offenders, .. } => {
                assert_eq!(offenders, vec!["DCENT_AM2_TRUST_DEGRADED_FW".to_string()]);
            }
            other => panic!("expected Refuse even in standalone mode, got {other:?}"),
        }
    }

    #[test]
    fn safety_overrides_pass_on_non_xil_25_units() {
        // No regression: on non-`a lab unit` units these vars retain their legitimate
        // lab use, so the guard is a no-op pass even with both set.
        let env = env_from(&[
            ("DCENT_AM2_ALLOW_LAB_OVERVOLT", "1"),
            ("DCENT_AM2_TRUST_DEGRADED_FW", "1"),
        ]);
        // `a lab unit` (XIL but not `a lab unit`)
        let decision = evaluate_guard("zynq-bm3-am2", "am2-s19jpro", Some("loki"), env);
        assert!(matches!(decision, GuardDecision::Pass { .. }));
        // S9 / am1
        let env_s9 = env_from(&[
            ("DCENT_AM2_ALLOW_LAB_OVERVOLT", "1"),
            ("DCENT_AM2_TRUST_DEGRADED_FW", "1"),
        ]);
        let decision_s9 = evaluate_guard("zynq-bm1-s9", "am1-s9", None, env_s9);
        assert!(matches!(decision_s9, GuardDecision::Pass { .. }));
    }
}
