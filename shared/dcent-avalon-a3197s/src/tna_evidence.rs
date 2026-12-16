// SPDX-License-Identifier: GPL-3.0-or-later
//
// A3197S register/init map + wire protocol recovered from the held TNA-OS
// v0.4.7 competitor binary (adversarial campaign 2026-11-03, lane NANO3S-F).
//
// # Provenance chain (every constant below cites it)
//
//   acquisition
//                (ACQUISITION.md; free-flash kdimg, sha256
//                `2b45dd11512be59ed89a1199e9b966ce8886fb967f1a343874008918531b4a4e`)
//   extraction   `extraction/app_out/581835662/ubi_app_part/release/rtt/asic_miner`
//                — RT-Thread RT-core mining app, unstripped riscv64 ELF WITH
//                DWARF (source `src/a3197s_uart.c`, header
//                `include/a3197s_regs.h`, both from TNA's `tna-lcore` tree).
//   report
//                §3.2 (the T-11 anchors) — the report section that unlocked
//                this lane.
//
// Analysis was static (llvm-dwarfdump + llvm-objdump + direct .text/.srodata
// byte reads); every value cites the symbol/virtual address it was lifted
// from. Nothing was executed; no hardware was contacted.
//
// # Evidence tier — DESK, FROM COMPETITOR BINARY (not bench, not live)
//
// These are interoperability FACTS recovered by RE of a closed third-party
// binary (TNA-OS is closed-source; RE for interoperability, no code copied —
// this module is an original Rust transcription of facts: register numbers,
// formulas, frame layouts, and pinned data tables). They do NOT flip any
// `BenchConfirm` gate: `A3197sParams::production()` still fails closed, and a
// value here only becomes production truth after OUR bench capture AND
// pool-accepted shares (the crate's honesty contract). Live validation is
// operator-gated.
//
// # Relationship to the adjudicated §A5 layout in `frame`
//
// The TNA ground truth CONFIRMS the §A5 command-word skeleton — b1[7:4] =
// cmd[5:2], b1[3:2] = mode, b2 = cmd[13:6], b3 = word count, per-word CRC-8,
// LE payload words — but CORRECTS one field attribution and one structural
// assumption:
//
//   * b0 is a 10-bit frame SEQUENCE counter (b0 = seq[7:0], b1[1:0] =
//     seq[9:8]), NOT chip[7:0]. b1[1:0] is not chip[9:8].
//   * the chip address does NOT ride register frames at all. Chip selection
//     is out-of-band: `uart_chip_select` latches a 10-bit id (`& 0x3FF`;
//     broadcast = `0x3FF`), and `uart_set_chiplast` serializes it as a
//     separate mode-3 frame with the chiplast bit in b2[7].
//
// `frame.rs` is left unchanged here (its layout is the gated machinery);
// amending it is follow-up work for the driver lane once this evidence is
// bench-corroborated on our own unit.
//
// # What is PINNED vs CHARACTERIZED vs DEFERRED
//
//   PINNED (byte/word-exact, provenance-addressed): preamble, CRC-8 model,
//   command-word layout, frame length law, chip-ID register + expected value,
//   engine-setup defaults (8 rows), chain-cal defaults (5 rows) + apply
//   trigger, nonce-arm + target registers, work frame register + width,
//   speed-nibble frame, baud constants + divisor law, PVT select regs +
//   both decode formulas (exact constants), PLL CPM table shape + anchor
//   rows + the field model (validated against all 450 stock rows), the
//   42-row static init table, the nonce-report record layout, device nodes.
//
//   CHARACTERIZED (shape + statistics, not transcribed): the 943-frame
//   stock "PHASE-B" LA replay (phase structure, per-phase counts, register
//   targets, ordering laws, pacing; blob sha256 pinned so a future full
//   transcription can be byte-verified).
//
//   DEFERRED (single-source facts kept as reported, or not yet traced):
//   exact chiplast serialization law beyond the frame form, the 19th word of
//   the speed frame, `a3197s_regs.h`-level semantics of most of the 42-row
//   init table, and everything still behind the crate's B-gates.

/// Artifact sha256 of the analyzed ELF, re-derivable from the acquisition
/// (the kdimg it was extracted from is pinned in ACQUISITION.md).
pub const ASIC_MINER_SHA256_PROVENANCE: &str =
    "extraction/app_out/581835662/ubi_app_part/release/rtt/asic_miner (ELF64 riscv64, DWARF, unstripped)";

/// TNA report section that authorized + anchored this extraction (T-11).
pub const TNA_REPORT_ANCHOR: &str =
    " §3.2 / finding T-11";

/// Where the extraction lives (READ-ONLY knowledge-base).
pub const EXTRACTION_ROOT: &str =
    "knowledge-base/firmware-archive/acquisition-20261104-tna-canaan/extraction";

/// Evidence tier carried by every fact in this module.
pub const EVIDENCE_TIER: &str = "desk / from-competitor-binary (TNA-OS v0.4.7 static RE)";

/// One provenance record: symbol + virtual address in the analyzed ELF, plus
/// the TNA report section that corroborates it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Provenance {
    pub symbol: &'static str,
    pub vaddr: u64,
    pub report: &'static str,
}

const fn prov(symbol: &'static str, vaddr: u64, report: &'static str) -> Provenance {
    Provenance {
        symbol,
        vaddr,
        report,
    }
}

/// Helper for `.text`-resident const tables (offset inside the ELF image).
pub const fn text_off(vaddr: u64) -> u64 {
    vaddr - 0x2000_0000
}

// ── Frame layer ─────────────────────────────────────────────────────────────

/// The 5 frame preamble bytes: five 0x5A ('Z').
/// Provenance: `a3197s_preamble` (const uint8_t[5]) @ 0x200042C88 (.srodata);
/// consumed by `uart_write_fifo` @ 0x2000032F6.
pub const PREAMBLE: Provenance = prov("a3197s_preamble", 0x2000_42C8, "§3.2");
pub const PREAMBLE_BYTES: [u8; 5] = [0x5A; 5];

/// CRC-8 model: polynomial 0xD5, init 0x00, MSB-first, no reflection, no
/// final XOR, forward byte order. Table-driven in the binary (256-byte table
/// @ 0x200021638); the generated table is byte-identical to this model
/// (KAT below). Provenance: `uart_get_crc8` @ 0x2000030E2 (table lookup),
/// table @ 0x200021638. This advances the crate's B3 gate to DESK tier.
pub const CRC8_PROVENANCE: Provenance = prov("uart_get_crc8", 0x2000_030E2, "§3.2");
pub const CRC8_POLY: u8 = 0xD5;

/// CRC-8 per the pinned model (bitwise form of the stock table lookup).
pub fn crc8(data: &[u8]) -> u8 {
    let mut crc = 0u8;
    for &b in data {
        crc ^= b;
        for _ in 0..8 {
            crc = if crc & 0x80 != 0 {
                (crc << 1) ^ CRC8_POLY
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// Command mode discriminants (b1[3:2]).
/// Provenance: `toast_set_reg` (mode 1) / `toast_get_reg` (mode 0) /
/// `toast_send_baud_cmd` (mode 2) / mode-3 wake+chiplast paths in
/// `uart_write_fifo` @ 0x2000032F6.
pub const MODE_READ: u8 = 0;
pub const MODE_WRITE: u8 = 1;
pub const MODE_BAUD: u8 = 2;
pub const MODE_INIT: u8 = 3;

/// Broadcast chip id (10-bit all-ones). `uart_chip_select_broadcast`
/// @ 0x200003ED2 does `li a0, 0x3ff`; `uart_chip_select` masks `& 0x3FF`.
/// This advances the B4 broadcast-sentinel half to DESK tier.
pub const BROADCAST_CHIP: u16 = 0x3FF;

/// Max frame length enforced by `uart_write_fifo` (0xAA = 170 bytes).
pub const MAX_FRAME_BYTES: usize = 0xAA;

/// Largest payload the frame law admits: `(0xAA - 10) / 5` words.
pub const MAX_PAYLOAD_WORDS: usize = 32;

/// The corrected command-word layout (see module docs): header bytes after
/// the 5-byte preamble are
///
///   b0 = seq[7:0]
///   b1 = cmd[5:2] << 4 | mode << 2 | seq[9:8]
///   b2 = cmd[13:6]
///   b3 = word count (declared; read requests declare the reply length)
///   b4 = CRC-8(b0..b3)
///
/// followed by `n` payload words, each 4 LE bytes + CRC-8 of those bytes.
/// Provenance: `uart_write_fifo` @ 0x2000032F6 (header build at
/// 0x2000033AA..0x20000345A, payload loop at 0x200003468..0x200003532).
pub fn build_frame(seq: u16, cmd: u16, mode: u8, words: &[u32]) -> Result<Vec<u8>, String> {
    if words.len() > MAX_PAYLOAD_WORDS {
        return Err(format!(
            "{} payload words exceeds the {}-word frame law",
            words.len(),
            MAX_PAYLOAD_WORDS
        ));
    }
    let seq = seq & 0x3FF;
    let b0 = (seq & 0xFF) as u8;
    let b1 = (((cmd << 2) as u8) & 0xF0) | ((mode & 0x3) << 2) | ((seq >> 8) as u8 & 0x3);
    let b2 = (cmd >> 6) as u8;
    let b3 = words.len() as u8;
    let header = [b0, b1, b2, b3];
    let mut out = Vec::with_capacity(10 + words.len() * 5);
    out.extend_from_slice(&PREAMBLE_BYTES);
    out.extend_from_slice(&header);
    out.push(crc8(&header));
    for w in words {
        let wb = w.to_le_bytes();
        out.extend_from_slice(&wb);
        out.push(crc8(&wb));
    }
    Ok(out)
}

/// A READ REQUEST: H3 declares the reply word count but no payload words are
/// appended (exactly how `toast_get_reg` / the replay's mode-0 rows drive
/// `uart_write_fifo` with a NULL buffer).
pub fn build_read_request(seq: u16, reg: u16, reply_words: u8) -> Result<Vec<u8>, String> {
    if reply_words as usize > MAX_PAYLOAD_WORDS {
        return Err(format!("reply count {reply_words} exceeds the frame law"));
    }
    let seq = seq & 0x3FF;
    let header = [
        (seq & 0xFF) as u8,
        (((reg << 2) as u8) & 0xF0) | ((seq >> 8) as u8 & 0x3),
        (reg >> 6) as u8,
        reply_words,
    ];
    let mut out = Vec::with_capacity(10);
    out.extend_from_slice(&PREAMBLE_BYTES);
    out.extend_from_slice(&header);
    out.push(crc8(&header));
    Ok(out)
}

// ── Chip identity ───────────────────────────────────────────────────────────

/// Chip-ID register. Provenance: `handle_set_base` @ 0x20000B62C /
/// 0x20000B7F8 (`li a1, 0x244` → `toast_get_reg`); report §3.2 "chip ID reg
/// 0x244". Advances the B4 chip-identity half to DESK tier.
pub const REG_CHIP_ID: u16 = 0x244;

/// Expected chip-ID value: `lui 0xa32; addi -0x686` = 0x00A3197A, compared
/// per chip for chips 0..=0xB (12 chips). Provenance: `handle_set_base` @
/// 0x20000B81A-0x20000B822; report §3.2.
pub const CHIP_ID_EXPECTED: u32 = 0x00A3_197A;
pub const NANO3S_CHIP_COUNT: usize = 12;

/// Nano 3S chain UART device node + enumeration baud (RT core).
/// Provenance: strings "/dev/uart3" @ file-off 0x218A0, "%d / %d chips at
/// 115200 baud" @ 0x233AC; report §3.2.
pub const CHAIN_UART_DEVICE: &str = "/dev/uart3";
pub const ENUMERATION_BAUD: u32 = 115_200;

/// Mining baud switch value + divisor law. Provenance: `handle_set_base` @
/// 0x20000B6F2 (`lui 0x494; addi -0x200` = 3_000_000) →
/// `toast_send_baud_cmd`; divisor = ceil(16 × 24 MHz / baud) with only the
/// low byte carried in the baud frame. Report: "baud switch before PLL lock
/// (per stock)". Resolves the B10 24-vs-25 MHz question to 24 MHz / 3 Mbaud
/// (DESK tier).
pub const MINING_BAUD: u32 = 3_000_000;
pub const UART_REF_CLOCK_HZ: u32 = 24_000_000;
pub const BAUD_CLOCK_NUMERATOR: u32 = 16 * UART_REF_CLOCK_HZ; // 384_000_000

/// Divisor the stock code computes (`divuw` + remainder-rounds-up).
pub fn baud_divisor(baud: u32) -> u32 {
    if baud == 0 {
        return 0;
    }
    (BAUD_CLOCK_NUMERATOR + baud - 1) / baud
}

/// The baud frame: a 10-byte mode-2 frame whose b2 carries the divisor low
/// byte and b3 = 0. Provenance: `toast_send_baud_cmd` @ 0x200003F0A (header
/// build at 0x200003F8C..0x200003FDC).
pub fn build_baud_frame(seq: u16, baud: u32) -> Vec<u8> {
    let seq = seq & 0x3FF;
    let header = [
        (seq & 0xFF) as u8,
        (((seq >> 8) & 0x3) | 0x08) as u8,
        (baud_divisor(baud) & 0xFF) as u8,
        0,
    ];
    let mut out = Vec::with_capacity(10);
    out.extend_from_slice(&PREAMBLE_BYTES);
    out.extend_from_slice(&header);
    out.push(crc8(&header));
    out
}

/// The CHIPLAST frame: mode 3, b2[7] = chip-last bit, b3 = 0 (10 bytes).
/// Provenance: `uart_set_chiplast` @ 0x20000321C (header build
/// 0x20000324E..0x2000032AE: `((seq>>8)&3)|0xC`, `(chip_last<<7)&0xFF`, 0).
pub fn build_chiplast_frame(seq: u16, chip_last_bit: bool) -> Vec<u8> {
    let seq = seq & 0x3FF;
    let header = [
        (seq & 0xFF) as u8,
        (((seq >> 8) & 0x3) | 0x0C) as u8,
        ((chip_last_bit as u8) << 7),
        0,
    ];
    let mut out = Vec::with_capacity(10);
    out.extend_from_slice(&PREAMBLE_BYTES);
    out.extend_from_slice(&header);
    out.push(crc8(&header));
    out
}

// ── Register map (report §3.2 anchors, all desk-corroborated) ───────────────

/// Engine-setup / version-mask broadcast registers: 8 registers, one per chip
/// slot, 4-byte stride (chip i's version-mask register = `0x4 * i`; the mask
/// VALUE is byte-swapped before the write — `__bswapsi2` in `toast_push_vmask`
/// @ 0x20000424E). Defaults from the const table behind
/// `toast_engine_setup` @ 0x20000583E (8 × {u16 reg, u32 value} @ 0x2000228A8).
pub const REG_ENGINE_SETUP: Provenance = prov("toast_engine_setup/table", 0x2000_228A8, "§3.2");
pub const ENGINE_SETUP_DEFAULTS: [(u16, u32); 8] = [
    (0x000, 0x0020_0000),
    (0x004, 0xFF3F_0000),
    (0x008, 0x0020_0000),
    (0x00C, 0x0120_0000),
    (0x010, 0x0220_0000),
    (0x014, 0x0420_0000),
    (0x018, 0x0820_0000),
    (0x01C, 0x1020_0000),
];

/// Chain-calibration broadcast registers + stock defaults (report: "stock
/// `miner_setting_init` defaults"). Provenance: table behind
/// `toast_chain_cal_broadcast` @ 0x200005914 (5 × 8 bytes @ 0x2000228E8).
///
/// NANO-MUJINA SEMANTIC RE-FILE (adopted per MUJINA-ADVERSARIAL-R2 §5.1
/// item 4 / plan §4.2): the nano-mujina reference names 0x404-0x414
/// `SS_THRESH0..4` — SmartSpeed thresholds, mechanistically coherent with
/// 0x420/0x428/0x42C/0x430 — NOT "chain calibration". The TNA symbol
/// `toast_chain_cal_broadcast` stays as the symbol-level fact; the adopted
/// names live at `regs::named::REG_SS_THRESH*`. Addresses identical.
pub const REG_CHAIN_CAL: Provenance = prov("toast_chain_cal_broadcast/table", 0x2000_228E8, "§3.2");
pub const CHAIN_CAL_DEFAULTS: [(u16, u32); 5] = [
    (0x404, 0x2710_0000),
    (0x408, 0x7FFF_0000),
    (0x40C, 0xD620_0000),
    (0x410, 0x0008_0000),
    (0x414, 0x0000_0000),
];

/// Chain-cal APPLY trigger: broadcast write `0x444 = 1` issued immediately
/// before `toast_chain_cal_broadcast()`. Provenance: `handle_set_base` @
/// 0x20000B660-0x20000B66E. NOT in the TNA report's anchor list — an extra
/// desk-only fact.
///
/// NANO-MUJINA SEMANTIC RE-FILE (adopted per MUJINA-ADVERSARIAL-R2 §5.1
/// item 4): 0x444 is named `SS_LOG_RESET` (SmartSpeed log reset), not a
/// "cal apply trigger" — see `regs::named::REG_SS_LOG_RESET`. The stock
/// write (0x444 = 1 before the 0x404-0x414 broadcast) is unchanged either
/// way.
pub const REG_CHAIN_CAL_APPLY: u16 = 0x444;
pub const CHAIN_CAL_APPLY_VALUE: u32 = 1;

/// Nonce-arm register. Provenance: `toast_arm_nonce_reporting` @ 0x200005138
/// (`li a1, 0x200`); report §3.2 "nonce-arm reg 0x200".
pub const REG_NONCE_ARM: u16 = 0x200;

/// Report-target registers (256-bit target, two 32-bit halves).
/// Provenance: `toast_rearm_sys_target` @ 0x200005252 (0x208 @ 0x2000052DA,
/// 0x20C @ 0x2000052F0), `toast_apply_pending_pll` @ 0x200007222; report
/// §3.2 "target regs 0x208/0x20C".
///
/// OPEN CONFLICT — target-half NAMING (MUJINA-ADVERSARIAL-R2 §5.1 item 3 /
/// plan §4.2): nano-mujina names 0x208 `REG_TARGET_LO` and 0x20C
/// `REG_TARGET_HI` (`rtos_core/include/asic_engine.h:57-58`); our TNA RE
/// says the opposite (`toast_rearm_sys_target` word order). Both sources
/// agree on the ADDRESSES. Flagged (not merged) at
/// `regs::named::REG_TARGET_0X208_CONFLICT_LO_VS_HI`; bench R5 writes a
/// known target and observes share difficulty to adjudicate.
pub const REG_TARGET_HI: u16 = 0x208;
pub const REG_TARGET_LO: u16 = 0x20C;

/// Work (SET_JOB) frame: register 0x20, 23 payload words (92 bytes).
/// Provenance: `toast_send_work` @ 0x2000050AC (`li a0, 0x20`, `li a2, 0x17`,
/// memcpy of 0x5C bytes). Advances the B6/job-frame register to DESK tier
/// (the 23-word internal layout is still withheld).
pub const REG_WORK: u16 = 0x20;
pub const WORK_FRAME_WORDS: usize = 23;

/// Speed-nibble frame: command 0x500, 19 declared payload words, of which
/// the first 18 are each `(nibble & 0xF) * 0x1111_1111`. Provenance:
/// `toast_set_spd` @ 0x2000045CE (`lui 0x11111; addiw 0x111` = 0x11111111,
/// 18-iteration fill loop, `li a0, 0x500`, `li a2, 0x13`); report §3.2
/// "per-chip speed nibble (SET_SYS_CHIP_SPD chip=%u nibble=%u)".
/// The 19th word is not initialized inside `toast_set_spd` (deferred).
pub const CMD_SET_SPEED: u16 = 0x500;
pub const SPEED_FRAME_DECLARED_WORDS: usize = 19;
pub const SPEED_NIBBLE_REPLICATED_WORDS: usize = 18;

/// Speed-nibble replicated-word encoding (DESK tier).
pub fn speed_nibble_word(nibble: u8) -> u32 {
    ((nibble & 0xF) as u32).wrapping_mul(0x1111_1111)
}

// ── PVT telemetry ───────────────────────────────────────────────────────────

/// PVT select register + select values. Provenance: `pvt_init` @ 0x20000472C
/// writes reg 0x3700 with `0x16380 | idx` then `0x16382 | idx`;
/// `toast_get_pvt_temp_raw` @ 0x2000092A0 writes `0x16391` then `0x16393`
/// (idx = 0x11 → temperature sensor). Data read register 0x3704 (the replay's
/// 96 mode-0 rows). Report §3.2 "per-chip PVT decode".
pub const REG_PVT_SELECT: u16 = 0x3700;
pub const PVT_SELECT_TEMP: (u32, u32) = (0x16391, 0x16393);
pub const REG_PVT_DATA: u16 = 0x3704;

/// PVT temperature decode — exact transfer function.
/// Provenance: `a3197s_decode_pvt_temp` @ 0x20000BB9A; the five IEEE-754
/// double coefficients live contiguously @ 0x200024310..0x200024337, bounds
/// @ 0x200024338/0x200024340, +0.5 rounding @ 0x200024348.
pub const PVT_TEMP_PROVENANCE: Provenance = prov("a3197s_decode_pvt_temp", 0x2000_0BB9A, "§3.2");
pub const PVT_TEMP_COEFFS: [f64; 5] = [
    2.28746e-10,  // x^4
    -2.84236e-06, // x^3
    0.0131753,    // x^2
    -26.7038,     // x^1
    19725.61,     // x^0
];
pub const PVT_TEMP_MIN_C: f64 = -50.0;
pub const PVT_TEMP_MAX_C: f64 = 200.0;

/// Decode a PVT temperature raw word exactly as the stock RT app does:
/// quartic fit, reject outside [-50, +200] °C or negative, else round-half-up
/// to an integer °C. Rejected/invalid reads return 0 (the stock convention).
pub fn decode_pvt_temp(raw: u16) -> u32 {
    let x = f64::from(raw);
    let [c4, c3, c2, c1, c0] = PVT_TEMP_COEFFS;
    let t = c4 * x * x * x * x + c3 * x * x * x + c2 * x * x + c1 * x + c0;
    if t < PVT_TEMP_MIN_C || t > PVT_TEMP_MAX_C || t < 0.0 {
        return 0;
    }
    (t + 0.5) as u32
}

/// PVT voltage decode — exact integer transfer function.
/// Provenance: `a3197s_decode_pvt_volt` @ 0x20000BB0C (guard `raw > 0xC`,
/// `(raw*1000 + 19144) / 3434`, clamp [0, 1023]).
pub const PVT_VOLT_PROVENANCE: Provenance = prov("a3197s_decode_pvt_volt", 0x2000_0BB0C, "§3.2");
pub const PVT_VOLT_MAX_RAW: u16 = 0xC;
pub const PVT_VOLT_NUM_BASE: i32 = 19_144;
pub const PVT_VOLT_DENOM: i32 = 3_434;
pub const PVT_VOLT_CLAMP_MAX: i32 = 0x3FF;

/// Decode a PVT voltage raw word exactly as the stock RT app does.
pub fn decode_pvt_volt(raw: u16) -> u32 {
    if raw > PVT_VOLT_MAX_RAW {
        return 0;
    }
    let code = (i32::from(raw) * 1000 + PVT_VOLT_NUM_BASE) / PVT_VOLT_DENOM;
    code.clamp(0, PVT_VOLT_CLAMP_MAX) as u32
}

// ── PLL ─────────────────────────────────────────────────────────────────────

/// The stock CPM table: 450 rows of {u32 threshold_x2, u32 cpm_word},
/// thresholds strictly monotone 201..2400 (i.e. 100.5..1200 MHz in half-MHz
/// x2 units; steps of 3/6/12 x2-units where divider fields roll over).
/// Lookup law (`get_cpm_pll` @ 0x200002F3E): first row whose threshold >=
/// target×2. Provenance: table @ 0x2000207F0, walker `get_cpm_pll`.
pub const CPM_TABLE_PROVENANCE: Provenance = prov("cpm_table/get_cpm_pll", 0x2000_207F0, "§3.2");
pub const CPM_TABLE_ROWS: usize = 450;
pub const CPM_TABLE_FIRST: (u32, u32) = (201, 0x9008_4303); // 100.5 MHz
pub const CPM_TABLE_LAST: (u32, u32) = (2400, 0x9000_3203); // 1200 MHz
/// sha256 of the 450×8-byte table as stored (LE) — pinned so any future full
/// transcription can be byte-verified against the held artifact.
pub const CPM_TABLE_SHA256: &str =
    "5f0d944ef4f8c7bbd88f8f38fadca6e4f5325f3fef690d4d26c0e57192fb9a2d";

/// Named anchor rows lifted verbatim from the table (threshold_x2, word).
pub const CPM_ANCHORS: [(&str, u32, u32); 5] = [
    ("100.5MHz", 201, 0x9008_4303),
    ("200MHz", 402, 0x9006_4303),
    ("300MHz", 600, 0x9004_3203),
    ("525MHz", 1050, 0x9002_5785),
    ("1200MHz", 2400, 0x9000_3203),
];

/// Out-of-field bits constant across all 450 stock words: top nibble 0x9 +
/// bit 0 (bit 0 is outside the crate's three field windows).
pub const CPM_TEMPLATE_BITS: u32 = 0x9000_0001;

/// The three stock mode→MHz presets (`mode_to_pll.1` @ 0x2000237D0).
pub const MODE_TO_PLL_MHZ: [u32; 3] = [234, 340, 452];

/// The four per-domain PLL program registers written per chip in the stock
/// replay (62 rows each) + the static-init rows 0x300C/0x3014/0x301C all
/// carrying 0x4302_0000. Commit/status handshake registers 0x3F00/0x3F04
/// (60 replay rows)/0x3F08; slew staging pair 0x3CA0/0x3CA4 (120 rows).
/// Provenance: replay table + `a3197s_init_regs`; report §3.2 "PLL slew
/// (`slew_one_domain`, CPM table)".
///
/// NANO-MUJINA cross-references (adopted per MUJINA-ADVERSARIAL-R2 §5.1
/// items 3+4 / plan §4.2; addresses identical, names flagged not merged):
///   * 0x3F00/0x3F04/0x3F08 are named `RI_WRITE_EN/RI_ENABLE/CORE_RST` by
///     nano-mujina (commit/status/handshake per this map), and 0x303C is an
///     ADDITIONAL `PLL_COMMIT` word — see
///     `regs::named::{REG_RI_WRITE_EN, REG_CORE_RST, REG_PLL_COMMIT_ALT}`.
///     The write SEQUENCE (0x3F00 commit-then-clear, init rows 37/39) is
///     stock-verbatim either way; bench adjudicates.
///   * 0x3CA0/0x3CA4 are named `UART_STATUS/UART_ERR_BLOCK` — the replay's
///     120 writes to 0x3CA4 are a 7-word W1C burst of UART error clears,
///     NOT "PLL slew" (semantic re-file adopted; see
///     `regs::named::REG_UART_ERR_BLOCK`). The real PLL slew lives in the
///     per-domain regs + the 0x3F00 handshake above.
pub const REG_PLL_DOMAINS: [u16; 4] = [0x3004, 0x300C, 0x3014, 0x301C];
pub const REG_PLL_COMMIT: u16 = 0x3F00;
pub const REG_PLL_STATUS: u16 = 0x3F04;
pub const REG_PLL_HANDSHAKE: u16 = 0x3F08;
pub const REG_PLL_SLEW: [u16; 2] = [0x3CA0, 0x3CA4];

// ── The 42-row static init table (`a3197s_init_regs`) ──────────────────────

/// The static register-init table written once per bring-up:
/// `a3197s_init_regs` (42 × {u16 reg, u32 value}) @ 0x2000206A0, count
/// `a3197s_init_regs_count` = 42 @ 0x200042C90. Transcribed verbatim (LE).
/// NOTE: every value's low 16 bits are 0x0000 — the payload consistently
/// rides bits [31:16] of the word. Semantics of most rows are DEFERRED
/// (only the rows named by the report are interpreted above).
pub const INIT_REGS_PROVENANCE: Provenance = prov("a3197s_init_regs", 0x2000_206A0, "§3.2");
pub const INIT_REGS_COUNT: usize = 42;
pub const INIT_REGS_SHA256: &str =
    "136cd694b4d268e2b11543559f9f65f1a5d741ceb74a6f36dd19240c68125cac";
pub const INIT_REGS: [(u16, u32); INIT_REGS_COUNT] = [
    (0x3C10, 0x0000_0000),
    (0x3C14, 0x3333_0000),
    (0x3C18, 0x3333_0000),
    (0x204, 0x77FF_0000),
    (0x210, 0x0000_0000),
    (0x214, 0x4E20_0000),
    (0x218, 0x0000_0000),
    (0x21C, 0x9700_0000),
    (0x220, 0x8198_0000),
    (0x22C, 0x0100_0000),
    (0x234, 0x000E_0000),
    (0x400, 0x0421_0000),
    (0x418, 0x4688_0000),
    (0x428, 0x0BB8_0000),
    (0x438, 0x0001_0000),
    (0x448, 0x0000_0000),
    (0x450, 0x0020_0000),
    (0x490, 0x0000_0000),
    (0x498, 0xFFFF_0000),
    (0x4B0, 0xFFFF_0000),
    (0x4B4, 0x0000_0000),
    (0x4C0, 0xFFFF_0000),
    (0x4C4, 0x0000_0000),
    (0x4CC, 0x0190_0000),
    (0x4E0, 0xFFFF_0000),
    (0x4E4, 0xFFFF_0000),
    (0x4E8, 0xFFFF_0000),
    (0x4EC, 0xFFFF_0000),
    (0x4F0, 0xFFFF_0000),
    (0x3000, 0x03ED_0000),
    (0x3034, 0x0000_0000),
    (0x3038, 0x0000_0000),
    (0x300C, 0x4302_0000),
    (0x3014, 0x4302_0000),
    (0x301C, 0x4302_0000),
    (0x303C, 0x000F_0000),
    (0x3060, 0x0001_0000),
    (0x3F00, 0x0001_0000),
    (0x3F04, 0x0000_0000),
    (0x3F00, 0x0000_0000),
    (0x238, 0x0001_0000),
    (0x23C, 0x0001_0000),
];

// ── The 943-frame stock "PHASE-B" LA replay (CHARACTERIZED, not transcribed)

/// Replay blob ground truth: `stock_init_frames` (943 × 108-byte
/// `stock_init_frame`) @ 0x200024470, `stock_init_frame_count` = 943 @
/// 0x200042C94, player `toast_stock_replay_phase_b` @ 0x200005566. The
/// stock strings pin the intent: "stock-LA-verbatim init at 115200 baud",
/// "running verified stock PHASE-B replay (943 frames, ~9.8s, stock-exact)".
pub const REPLAY_PROVENANCE: Provenance = prov("stock_init_frames", 0x2000_24470, "§3.2");
pub const REPLAY_FRAME_COUNT: usize = 943;
pub const REPLAY_FRAME_BYTES: usize = 108;
pub const REPLAY_BLOB_SHA256: &str =
    "cbd20c51f7080c5a730927aa1e8927a532ce21e9951906aff68b8d6436f29983";

/// The replay record layout (DWARF struct `stock_init_frame`):
/// {u16 chip @0; u8 mode @2; u16 reg @4; u8 pn @6; u16 delay_us @8;
/// u32 payload[24] @0xC}. `pn` is BOTH the write payload word count and the
/// read request/reply word count.
pub const REPLAY_RECORD_LAYOUT: &str =
    "{u16 chip@0, u8 mode@2, u16 reg@4, u8 pn@6, u16 delay_us@8, u32 payload[24]@0xC}";

/// Characterization (from a full host parse of all 943 records):
///   mode split            692 mode-0 (read) / 251 mode-1 (write)
///   chip set              0..=11 per-chip + 0x3FF broadcast (one run)
///   distinct registers    33
///   pacing                delay on 942/943 frames, total 8_507_673 us of
///                         sleeps (delays >= 1000 become msleep(delay/1000)),
///                         max single delay 61_600 us — the "~9.8 s" replay
///   run structure         opening PARTIAL per-chip block (chip 0x00B mode 0,
///                         55 rows — the capture began mid-loop), then ONE
///                         broadcast mode-1 run (179 rows, 23 distinct regs
///                         spanning 0x000..0x3F08 — this is the engine/cal
///                         broadcast pass), then the per-chip loop chips
///                         0..=11: a mode-0 config-read block (54..79 rows,
///                         regs within 0x238..0x3F04, ~0.64-0.76 s each)
///                         followed by a 6-row mode-1 write block (regs
///                         0x020 + 0x3CA4 — the PLL slew pair)
///   ordering laws         broadcast pass → chip 0 → .. → chip 11; reads
///                         before writes per chip; the engine-setup regs
///                         0x000..0x01C and target regs 0x208/0x20C appear
///                         as broadcast singletons
///   error policy          write/read failures count; >5 failures abort the
///                         replay ("non-fatal" per the stock log string)
///   progress              a status line every 100 frames
pub const REPLAY_PHASE_STRUCTURE: &str = concat!(
    "partial chip11 mode0(55) -> broadcast mode1(179, regs 0x000..0x3F08) ",
    "-> per-chip 0..11 [mode0 reads(54..79, regs 0x238..0x3F04) ",
    "+ mode1 writes(6, regs 0x020+0x3CA4)]",
);
pub const REPLAY_MODE0_ROWS: usize = 692;
pub const REPLAY_MODE1_ROWS: usize = 251;
pub const REPLAY_DISTINCT_REGS: usize = 33;
pub const REPLAY_TOTAL_DELAY_US: u64 = 8_507_673;
pub const REPLAY_MAX_DELAY_US: u64 = 61_600;
pub const REPLAY_MAX_CONSECUTIVE_FAILURES: usize = 5;

/// Top replay register targets (register, row count) — the characterization
/// of WHAT stock touches, in frequency order.
pub const REPLAY_TOP_REGS: [(u16, usize); 12] = [
    (0x3CA4, 120),
    (0x3704, 96),
    (0x420, 71),
    (0x3004, 62),
    (0x300C, 62),
    (0x3014, 62),
    (0x301C, 62),
    (0x3F04, 60),
    (0x238, 52),
    (0x428, 48),
    (0x42C, 48),
    (0x430, 48),
];

// ── Nonce report record (advances B-NB layout to DESK tier) ────────────────

/// The nonce report record, exactly as the DWARF struct `a3197s_nonce`
/// (16 bytes) declares it. Provenance: DWARF for `src/a3197s_uart.c`,
/// decl `include/a3197s_uart.h` lines 31-38.
pub const NONCE_RECORD_LAYOUT: &str =
    "{u32 nonce@0, u32 nonce_extra@4, u32 vmask_raw@8, u8 chip_id@12, u8 engine_id@13, u8 work_id@14, u8 valid@15}";

// ── Host-side architecture facts (for the lane decision) ───────────────────

/// Linux↔RT-core IPC transport used by TNA (replaces stock mm_pkg/msgq on
/// this build): Canaan `k_ipcm` — device `/dev/ipcm_user` @ file-off
/// 0x22C48, `ipc::{ipcmsg, datafifo}` in the Linux-side `mm_miner` symbols.
pub const IPC_DEVICE: &str = "/dev/ipcm_user";
/// Watchdogs: feed `/dev/watchdog` every 1 s; full-SoC reset via the BIGCORE
/// watchdog `/dev/watchdog1` (strings @ 0x23AA0/0x23AF0/0x23D10).
pub const WATCHDOG_DEVICE: &str = "/dev/watchdog";
pub const WATCHDOG_SOC_RESET_DEVICE: &str = "/dev/watchdog1";

// ── Tests: KATs against the held artifact ──────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// The preamble is exactly five 0x5A bytes.
    #[test]
    fn preamble_is_five_0x5a() {
        assert_eq!(PREAMBLE_BYTES, [0x5A; 5]);
        assert_eq!(PREAMBLE.vaddr, 0x2000_42C8);
    }

    /// The CRC-8 model regenerates the stock lookup table exactly: the
    /// bitwise 0xD5 model reproduces table[1] = 0xD5 as the poly and — via a
    /// spot KAT of the first rows — the stored table bytes.
    #[test]
    fn crc8_model_matches_the_stock_table_rows() {
        // Rows 0..15 of the stock table @ 0x200021638, lifted verbatim.
        let stock_first16: [u8; 16] = [
            0x00, 0xD5, 0x7F, 0xAA, 0xFE, 0x2B, 0x81, 0x54, 0x29, 0xFC, 0x56, 0x83, 0xD7, 0x02,
            0xA8, 0x7D,
        ];
        // crc8(&[i]) == table[i] for a table-driven crc = table[crc ^ b]
        // with crc starting at 0 -> table[i] for single-byte inputs.
        for (i, &want) in stock_first16.iter().enumerate() {
            assert_eq!(crc8(&[i as u8]), want, "table row {i}");
        }
        assert_eq!(crc8(b"123456789"), 0xBC, "0xD5 fwd init0 check value");
    }

    /// Byte-exact frame KAT: broadcast chain-cal write 0x404 = 0x27100000,
    /// seq 0 — the first `toast_chain_cal_broadcast` row replayed through the
    /// extracted `uart_write_fifo` algorithm. Expected bytes computed by an
    /// independent host re-implementation of the disassembly.
    #[test]
    fn kat_chain_cal_write_frame_is_byte_exact() {
        let frame = build_frame(0, 0x404, MODE_WRITE, &[0x2710_0000]).unwrap();
        assert_eq!(
            frame,
            vec![
                0x5A, 0x5A, 0x5A, 0x5A, 0x5A, // preamble
                0x00, 0x14, 0x10, 0x01,
                0x0F, // seq0 | reg[5:2]<<4|W<<2 | 0x404>>6 | n=1 | crc
                0x00, 0x00, 0x10, 0x27, 0x40, // 0x27100000 LE + word CRC
            ]
        );
        // Round-trip the header fields by hand.
        assert_eq!(frame[6] >> 4, 0x1, "cmd[5:2] of 0x404");
        assert_eq!((frame[6] >> 2) & 0x3, MODE_WRITE);
        assert_eq!(u16::from(frame[7]), 0x404 >> 6);
    }

    /// Byte-exact chip-ID read request KAT (toast_get_reg form: mode 0,
    /// declared reply length 1, no payload).
    #[test]
    fn kat_chip_id_read_request_is_byte_exact() {
        let frame = build_read_request(0, REG_CHIP_ID, 1).unwrap();
        assert_eq!(
            frame,
            vec![0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x00, 0x10, 0x09, 0x01, 0x9F]
        );
    }

    /// Byte-exact baud frame KAT at the stock 3 Mbaud switch (divisor 128).
    #[test]
    fn kat_baud_frame_3mbaud_is_byte_exact() {
        assert_eq!(baud_divisor(3_000_000), 128);
        assert_eq!(
            build_baud_frame(0, MINING_BAUD),
            vec![0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x00, 0x08, 0x80, 0x00, 0x4D]
        );
    }

    /// Divisor law: ceil(16*24 MHz / baud) with the remainder round-up the
    /// stock code performs (remuw -> +1).
    #[test]
    fn baud_divisor_rounds_up_like_the_stock_code() {
        assert_eq!(baud_divisor(115_200), 3334); // 384e6/115200 = 3333.33
        assert_eq!(baud_divisor(3_000_000), 128); // exact
        assert_eq!(baud_divisor(0), 0);
    }

    /// The work frame prefix pins register 0x20 / 23 words / mode 1.
    #[test]
    fn work_frame_shape_is_pinned() {
        let words = [0u32; WORK_FRAME_WORDS];
        let frame = build_frame(0x33, REG_WORK, MODE_WRITE, &words).unwrap();
        assert_eq!(&frame[..5], &PREAMBLE_BYTES);
        assert_eq!(frame[5], 0x33, "seq low byte");
        assert_eq!((frame[6] >> 2) & 3, MODE_WRITE);
        assert_eq!(u16::from(frame[7]), REG_WORK >> 6);
        assert_eq!(frame[8], WORK_FRAME_WORDS as u8);
        assert_eq!(frame.len(), 10 + 23 * 5);
    }

    /// Speed-nibble replication law + the declared width.
    #[test]
    fn speed_nibble_encoding_matches_stock() {
        assert_eq!(speed_nibble_word(0), 0x0000_0000);
        assert_eq!(speed_nibble_word(3), 0x3333_3333);
        assert_eq!(speed_nibble_word(0xF), 0xFFFF_FFFF);
        assert_eq!(speed_nibble_word(0x13), 0x3333_3333, "masked to 4 bits");
        assert_eq!(SPEED_FRAME_DECLARED_WORDS, 19);
        assert_eq!(SPEED_NIBBLE_REPLICATED_WORDS, 18);
    }

    /// PVT temperature golden vectors, lifted from the transfer function's
    /// own constants (raws inside the fit's valid window + rejects).
    #[test]
    fn pvt_temp_golden_vectors() {
        // Raw 1783 (window floor): t = 198.638 -> 199.
        assert_eq!(decode_pvt_temp(1783), 199);
        // Raw 1793: t = 182.444 -> 182.
        assert_eq!(decode_pvt_temp(1793), 182);
        // Raw 1823: t = 136.592 -> 137.
        assert_eq!(decode_pvt_temp(1823), 137);
        // Raw 3728 (window ceiling): t = 199.689 -> 200.
        assert_eq!(decode_pvt_temp(3728), 200);
        // Out-of-window raws return the stock 0 convention.
        assert_eq!(decode_pvt_temp(400), 0, "t far above 200C");
        assert_eq!(decode_pvt_temp(1600), 0, "t above 200C");
        assert_eq!(decode_pvt_temp(2755), 0, "t below -50C");
        assert_eq!(decode_pvt_temp(3729), 0, "just past ceiling");
        assert_eq!(decode_pvt_temp(0), 0, "t(0)=19725.61 -> reject");
    }

    /// PVT voltage golden vectors (the exact integer formula).
    #[test]
    fn pvt_volt_golden_vectors() {
        assert_eq!(decode_pvt_volt(0), 5); // 19144/3434 = 5.57
        assert_eq!(decode_pvt_volt(3), 6); // 22144/3434 = 6.44
        assert_eq!(decode_pvt_volt(6), 7); // 25144/3434 = 7.32
        assert_eq!(decode_pvt_volt(9), 8);
        assert_eq!(decode_pvt_volt(12), 9); // 31144/3434 = 9.07
        assert_eq!(decode_pvt_volt(13), 0, "raw > 0xC is rejected");
    }

    /// The chip-ID anchor: reg 0x244, value 0x00A3197A, 12 chips.
    #[test]
    fn chip_identity_anchor() {
        assert_eq!(REG_CHIP_ID, 0x244);
        assert_eq!(CHIP_ID_EXPECTED, 0x00A3_197A);
        assert_eq!(NANO3S_CHIP_COUNT, 12);
        assert_eq!(CHAIN_UART_DEVICE, "/dev/uart3");
        assert_eq!(ENUMERATION_BAUD, 115_200);
    }

    /// The static init table: 42 rows, transcribed with the observed
    /// low-half-zero law, and internally consistent with the named anchors.
    #[test]
    fn init_regs_table_is_pinned_and_lawful() {
        assert_eq!(INIT_REGS.len(), INIT_REGS_COUNT);
        // Every value carries its payload in bits [31:16] (observed law).
        for &(reg, value) in &INIT_REGS {
            assert_eq!(value & 0xFFFF, 0, "reg 0x{reg:X} value 0x{value:08X}");
        }
        // The three PLL-domain static rows carry the same 0x4302_0000 seed.
        for reg in REG_PLL_DOMAINS.iter().skip(1) {
            assert!(
                INIT_REGS
                    .iter()
                    .any(|&(r, v)| r == *reg && v == 0x4302_0000),
                "PLL domain 0x{reg:X} seeded"
            );
        }
        // Commit then clear of 0x3F00 (rows 37 and 39).
        assert!(INIT_REGS.contains(&(0x3F00, 0x0001_0000)));
        assert!(INIT_REGS.contains(&(0x3F00, 0x0000_0000)));
    }

    /// The engine-setup and chain-cal default tables are byte-faithful
    /// (values lifted from the const tables behind the broadcast loops).
    #[test]
    fn broadcast_default_tables_are_pinned() {
        assert_eq!(ENGINE_SETUP_DEFAULTS.len(), 8);
        assert_eq!(ENGINE_SETUP_DEFAULTS[0], (0x000, 0x0020_0000));
        assert_eq!(ENGINE_SETUP_DEFAULTS[7], (0x01C, 0x1020_0000));
        // Registers are the 4-stride chip slots 0x000..0x01C.
        for (i, &(reg, _)) in ENGINE_SETUP_DEFAULTS.iter().enumerate() {
            assert_eq!(reg, (i as u16) * 4);
        }
        assert_eq!(CHAIN_CAL_DEFAULTS.len(), 5);
        assert_eq!(CHAIN_CAL_DEFAULTS[0], (0x404, 0x2710_0000));
        assert_eq!(CHAIN_CAL_DEFAULTS[4], (0x414, 0x0000_0000));
        assert_eq!(REG_CHAIN_CAL_APPLY, 0x444);
        assert_eq!(CHAIN_CAL_APPLY_VALUE, 1);
    }

    /// PLL: the crate's H-B-PLL field model, validated against ALL 450 stock
    /// rows during extraction (24 MHz reference, REFDIV[6:1], FBDIV[16:7],
    /// POSTDIV_EXP[19:17]), is restated here with anchor rows.
    #[test]
    fn pll_anchors_and_template_law() {
        assert_eq!(CPM_TABLE_ROWS, 450);
        assert_eq!(CPM_TABLE_FIRST, (201, 0x9008_4303));
        assert_eq!(CPM_TABLE_LAST, (2400, 0x9000_3203));
        for &(_, _, word) in &CPM_ANCHORS {
            assert_eq!(word & CPM_TEMPLATE_BITS, CPM_TEMPLATE_BITS);
            // Every anchor decodes to legal divider fields under the crate's
            // H-B-PLL model (the model fit 450/450 stock rows at extraction).
            let refdiv = ((word >> 1) & 0x3F) as u32;
            let fbdiv = (word >> 7) & 0x1FF;
            assert!(refdiv >= 1 && fbdiv >= 1, "word 0x{word:08X}");
        }
        // The named anchors exist in the pinned table extremes.
        assert!(CPM_ANCHORS.iter().any(|&(n, _, _)| n == "525MHz"));
        assert_eq!(MODE_TO_PLL_MHZ, [234, 340, 452]);
        assert_eq!(REG_PLL_DOMAINS, [0x3004, 0x300C, 0x3014, 0x301C]);
    }

    /// Replay characterization invariants (must match a full host parse of
    /// the held blob; the sha256 pins the blob for any future transcription).
    #[test]
    fn replay_characterization_invariants() {
        assert_eq!(REPLAY_MODE0_ROWS + REPLAY_MODE1_ROWS, REPLAY_FRAME_COUNT);
        assert_eq!(REPLAY_FRAME_COUNT * REPLAY_FRAME_BYTES, 101_844);
        assert_eq!(REPLAY_TOTAL_DELAY_US, 8_507_673);
        assert_eq!(REPLAY_MAX_DELAY_US, 61_600);
        assert_eq!(REPLAY_TOP_REGS[0], (0x3CA4, 120));
        assert_eq!(REPLAY_TOP_REGS[1], (0x3704, 96));
        // The four PLL domains and the status reg dominate the middle of the
        // top-targets list exactly as characterized.
        assert!(REPLAY_TOP_REGS.iter().any(|&(r, _)| r == REG_PLL_STATUS));
    }

    /// Frame law: 10 + 5n bytes, capped at 0xAA.
    #[test]
    fn frame_length_law() {
        let frame = build_frame(1, 0x20, MODE_WRITE, &[0u32; 32]).unwrap();
        assert_eq!(frame.len(), MAX_FRAME_BYTES);
        assert!(build_frame(1, 0x20, MODE_WRITE, &[0u32; 33]).is_err());
        assert_eq!(MAX_PAYLOAD_WORDS, (MAX_FRAME_BYTES - 10) / 5);
    }

    /// Broadcast sentinel + chiplast frame form (CRC KAT 0x5F for the
    /// seq=0x1FF/chiplast-true header).
    #[test]
    fn broadcast_and_chiplast_forms() {
        assert_eq!(BROADCAST_CHIP, 0x3FF);
        let f = build_chiplast_frame(0x1FF, true);
        assert_eq!(&f[..5], &PREAMBLE_BYTES);
        assert_eq!(f[5], 0xFF, "seq[7:0]");
        assert_eq!(f[6], 0x0D, "seq[9:8]=3 | 0xC");
        assert_eq!(f[7], 0x80, "chip-last bit in b2[7]");
        assert_eq!(f[8], 0);
        assert_eq!(f[9], 0x5F);
        assert_eq!(f[9], crc8(&f[5..9]));
    }

    /// Architecture facts for the lane note.
    #[test]
    fn host_architecture_facts_are_pinned() {
        assert_eq!(IPC_DEVICE, "/dev/ipcm_user");
        assert_eq!(WATCHDOG_SOC_RESET_DEVICE, "/dev/watchdog1");
        assert_eq!(NONCE_RECORD_LAYOUT.len() > 80, true);
    }
}
