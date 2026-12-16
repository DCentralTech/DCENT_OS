//! Producer-side chain-index nonce-space law for the BM1362-generation serial
//! families — DCENT_OS's implementation of the stock `nonce[3:0] = chain` law.
//!
//! ## The law being implemented (settled science — do not re-derive)
//!
//! E15 §9.6 (2026-10-13 domain-re lane,
//!
//! §9.6, confidence HIGH) proved that in every held stock production miner of
//! the S19j+/S21 serial generation (S19j Pro / S19 XP / S19k Pro / T21 / S21
//! Hyd `bmminer` binaries + the S21 factory jig), the accounting nibble in
//! production RESULT frames — the low 4 bits of the nonce word, the thing the
//! stock consumer `cmp #3` splits its 4 statistics slots on — is the **SOURCE
//! CHAIN INDEX** (hashboard 0..3), NOT a hash domain and NOT a small-core
//! lane:
//!
//! * S19j Pro `bmminer` consumer `FUN_0003448c`: `counters[nibble]`,
//!   `counters[nibble*256 + asic + 4]`,
//!   `counters[core + ((asic + nibble*256) << 10) + 0x404]`; the out-of-range
//!   path logs `"chain = %d, chip = %d, core = %d"` with the nibble as the
//!   chain argument, and the 4 x 528-byte structs it indexes are
//!   `runtime_chain[4]` (allocator string `"malloc %d runtime_chain failed"`).
//! * S21 jig `check_nonce@0x5E680`:
//!   `if ((*(_BYTE *)&nonce_buf->nonce & 0xF) != ctx->config->chain)` with the
//!   log `"receive nonce from chain: %d, but not gChain: %d"` — the nonce
//!   word's own low nibble is the chain tag, and the stock work dispatcher
//!   partitions the nonce space so each chain's nonces carry its index in
//!   bits [3:0].
//! * T21 `bmminer` register handler books readbacks by byte0's nibble into a
//!   `runtime_chain[4]`-shaped histogram (`hist[chain] == asic_count(chain)`).
//!
//! The stock producer-side mechanism is rated MEDIUM in §9.6.4 ("inferred
//! from nonce-space partitioning; FPGA/dispatch code not held"). This module
//! is OUR producer side: when DCENT_OS dispatches work across chains, the
//! nonce space each chain receives is aligned so the returned nonce's nibble
//! decodes back to the dispatching chain's slot — the same law the stock
//! consumers enforce, now ours on both ends.
//!
//! ## Which word carries the tag
//!
//! The nibble lives in the SAME word the per-chip division law (E6 §4.4,
//! `2026-10-11-per-chip-nonce-attribution-re.md`) runs over — in stock those
//! are one stored u32 (the §9.3/§9.6 counters derive chain, chip and core
//! from a single decode). On our serial wire that word is the big-endian
//! view of the 4 nonce bytes,
//! `N = u32::from_be_bytes(frame[2..6]) == Bm1362SerialNonce::attribution_word()`
//! (`(N >> 17) & 0xFF` = chip address, `N >> 25` = big core, free bits
//! [16:0]). The chain tag is therefore `N & 0xF`, and symmetrically the
//! producer encodes the tag into the 88-byte serial work frame's 4-byte
//! `starting_nonce` field (payload offsets [2..6]) in the same BE view —
//! see [`ChainNonceSpace::start_nonce_bytes_be`].
//!
//! ## Why the partition is legal for every supported generation
//!
//! For BM1362 / BM1366 / BM1368 / BM1370 the nonce word is fully partitioned
//! into big core [31:25] + chip address [24:17] + free search bits [16:0]
//! (ASIC_REGISTER_BIBLE §"Nonce Bit Field Encoding", S19j+/S21 row). The
//! chain tag bits [3:0] lie strictly inside the free region, so fixing them
//! per chain costs each (chip, core) lane 1/16 of its freedom and collides
//! with NO identity field. Older serial eras (BM1397 [21:14], BM1398 NBP1901
//! [23:16]) and the FPGA BM1387 path predate the 4-slot law's stock evidence
//! and are deliberately NOT in the supported table.
//!
//! ## Hardware honesty
//!
//! This module is nonce-space allocation arithmetic + accounting, desk
//! proven by unit tests against the cited decode laws. No live-hardware
//! behavior is claimed: whether physical silicon honors a tagged
//! `starting_nonce` by restricting its search to the tagged residue class is
//! not yet bench-tested, which is exactly what the accounting cross-check
//! ([`ChainTagLedger`]) observes — a mismatch is counted, logged by the
//! caller, and never gates a share (full-header validation stays the sole
//! share gate).
//!
//! ## Graceful degradation per chain count
//!
//! The stock table has exactly 4 slots (`runtime_chain[4]`; the consumer
//! acceptance threshold 3 tracks the Zynq 4-chain maximum). A unit with
//! fewer populated chains simply allocates fewer spaces — one per populated
//! SLOT index (sparse topologies like the AM2 `a lab unit` canonical ttyS1+ttyS3
//! pair use slots 0 and 2, not 0 and 1) — and nibbles naming unpopulated or
//! impossible slots surface as [`ChainTagCheck::Mismatch`] /
//! [`ChainTagCheck::OutOfRange`] events. A single-chain unit on slot 0
//! degenerates to the all-zeros `starting_nonce` the proven accepted-share
//! path has always sent (byte-identical wire frames).
//!
//! ## The Amlogic multi-UART producer (wave-11)
//!
//! The S19k/S21 multi-UART runtime broadcasts ONE serial work body to every
//! chain backend (`serial_mining.rs` `s19k_multi_send_work_unfenced`). On
//! the native-exact transports each UART serves exactly ONE chain index
//! (S19k logical chains 0/1/2 from `S19K_NATIVE_LOGICAL_CHAIN_ROUTES`;
//! S21 physical slots 0..2 from `S21_UARTS`), so the broadcast splits into
//! per-UART bodies via [`retag_serial_work_body`] — the same [`ChainNonceSpace`]
//! law, applied to the queued body at the send site. UART sets whose
//! tty→board mapping is unproven (S19k Track-1 passthrough) or genuinely
//! shared stay on the verbatim broadcast (documented, never a silent skip).
//!
//! ## Track-1 discovery evidence (wave-12, 2026-10-14)
//!
//! The tty→board/chain map is still UNBOUND for live hardware: the route
//! tables named above are RE-derived from stock/VNish firmware, not
//! per-unit proof. The discovery evidence path that can bind it now exists:
//! the `dcent-chain-discover` daemon-crate binary (bounded scan whose ONLY
//! admitted TX frame is the GetAddress broadcast `55 AA 52 05 00 00 0A`,
//! strict allowlist enforced at every write boundary, live-miner paths
//! refused without the exact `--live-chain-scan-authorized` operator token)
//! plus twin runs proving the census/correlation mechanics — evidence,
//! usage, and the twin map table live in
//! . Honesty law carried by
//! every evidence record: the twin map is TWIN truth; binding the LIVE map
//! requires the same utility run on authorized hardware under the
//! operator-gated runbook (Live-Hardware Safety rule). Until that
//! authorized live run exists, Track-1 stays unbound — the passthrough
//! degradation above remains the correct behavior.

/// Number of chain slots the stock law admits: `runtime_chain[4]`, hashboard
/// indices 0..=3 (E15 §9.6; the consumer `cmp #3` bound and the S21 jig
/// `gChain` comparison both track this 4-slot maximum). Nibble values >= 4
/// are impossible chains and are error-binned by the stock consumers.
pub const RUNTIME_CHAIN_SLOTS: usize = 4;

/// Mask of the chain-index nibble in the nonce word (bits [3:0]).
pub const CHAIN_TAG_MASK: u32 = 0xF;

/// Decode the chain-index nibble from a nonce word (E15 §9.6 consumer law).
///
/// `word` MUST be the same view the per-chip division law runs over — the
/// big-endian interpretation of the 4 serial RESULT nonce bytes (see the
/// module docs). The returned value is 0..=15; values >=
/// [`RUNTIME_CHAIN_SLOTS`] name impossible chains and belong in the
/// error bin (stock `"chain = %d"` out-of-range path).
#[inline]
#[must_use]
pub const fn chain_tag_from_nonce_word(word: u32) -> u8 {
    (word & CHAIN_TAG_MASK) as u8
}

/// The serial-chain generations the 4-slot chain-tag law applies to: the
/// BM1362-era and later 4-hashboard-capable serial families with nonce chip
/// field [24:17] (ASIC_REGISTER_BIBLE "Nonce Bit Field Encoding", S19j+/S21
/// row; E6 §4.4 per-chip nonce attribution adjudication).
///
/// Field layout is shared by all four (only populations/strides differ):
/// big core [31:25], chip address [24:17], free search bits [16:0] ⊇ the
/// chain tag [3:0].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialChainGeneration {
    /// BM1362 — S19j / S19j Pro (AM2 XIL + AM3 BB proven platforms).
    Bm1362,
    /// BM1366 — S19 XP (110/chain) and S19k-class (77/chain) populations.
    Bm1366,
    /// BM1368 — S21-class population (108/chain).
    Bm1368,
    /// BM1370 — S21 Pro air population (65/chain). (Relabelled from the
    /// drifted "T21-class" 2026-10-15, firmware-acquisition F8: T21 is
    /// settled BM1368 3×108 (Gauntlet B9 stock topol `t21-merge-20240926`);
    /// the 65/chain BM1370 population is the S21 Pro air board, 13×5 per
    /// `s21_family_stock_topol.rs`. The 65 value was and stays correct.)
    Bm1370,
}

impl SerialChainGeneration {
    /// Every supported generation, in chip-id order.
    pub const ALL: [Self; 4] = [Self::Bm1362, Self::Bm1366, Self::Bm1368, Self::Bm1370];

    /// Number of supported generations (companion of [`Self::ALL`]).
    pub const ALL_LEN: usize = Self::ALL.len();

    /// Chip identity (matches `dcentrald-asic` `drivers::<gen>::CHIP_ID`;
    /// cross-pinned by the `chain_nonce_space` tests in `dcentrald-asic`).
    #[must_use]
    pub const fn chip_id(self) -> u16 {
        match self {
            Self::Bm1362 => 0x1362,
            Self::Bm1366 => 0x1366,
            Self::Bm1368 => 0x1368,
            Self::Bm1370 => 0x1370,
        }
    }

    /// Stable ordinal (index into the ledger's per-generation counter
    /// array; companion of [`Self::ALL`]).
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Bm1362 => 0,
            Self::Bm1366 => 1,
            Self::Bm1368 => 2,
            Self::Bm1370 => 3,
        }
    }

    /// Stable operator-facing label (API JSON + Prometheus `generation`
    /// label + the operator doc — pinned by tests).
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Bm1362 => "BM1362",
            Self::Bm1366 => "BM1366",
            Self::Bm1368 => "BM1368",
            Self::Bm1370 => "BM1370",
        }
    }

    /// Canonical default chips per chain for the generation's lead population
    /// (BM1366 carries two admitted populations — 110 XP and 77 S19k-class;
    /// the lead is the XP pair; stride adapts per population via
    /// [`Self::addr_interval_for_chips`]).
    #[must_use]
    pub const fn default_chips_per_chain(self) -> u8 {
        match self {
            Self::Bm1362 => 126,
            Self::Bm1366 => 110,
            Self::Bm1368 => 108,
            Self::Bm1370 => 65,
        }
    }

    /// Post-assignment chip-address stride for a population of `chips` chips:
    /// `floor(256 / chips)` clamped to >= 1 — the E6 §4.4 division law
    /// (`chip_index = field / interval`).
    #[must_use]
    pub const fn addr_interval_for_chips(self, chips: u8) -> u8 {
        if chips == 0 || chips >= 128 {
            2 // never zero (fail-safe); >=128-chip populations are not admitted
        } else {
            (256 / (chips as u16)) as u8
        }
    }

    /// Lowest nonce bit of the chip-address field ([24:17] — bit 17).
    pub const CHIP_FIELD_LO: u8 = 17;
    /// Highest nonce bit of the chip-address field ([24:17] — bit 24).
    pub const CHIP_FIELD_HI: u8 = 24;
    /// Lowest nonce bit of the big-core field ([31:25] — bit 25).
    pub const CORE_FIELD_LO: u8 = 25;
    /// Highest free/search bit (free region is [16:0]).
    pub const FREE_FIELD_HI: u8 = 16;

    /// Extract the raw 8-bit chip address field `[24:17]` from a nonce word
    /// (E6 §4.4; the caller divides by the population stride and applies the
    /// `chip_index < chip_count` guard).
    #[inline]
    #[must_use]
    pub const fn chip_addr_field(word: u32) -> u8 {
        ((word >> Self::CHIP_FIELD_LO) & 0xFF) as u8
    }

    /// Extract the big-core field `[31:25]` from a nonce word.
    #[inline]
    #[must_use]
    pub const fn big_core_field(word: u32) -> u8 {
        (word >> Self::CORE_FIELD_LO) as u8
    }
}

/// One chain's slice of the nonce space under the §9.6 law: every nonce word
/// in the space satisfies `word & 0xF == chain_index`.
///
/// Build one per POPULATED hashboard slot (slot indices, not sequential
/// chain ordinals — a sparse ttyS1+ttyS3 unit uses slots 0 and 2). Slot
/// indices >= [`RUNTIME_CHAIN_SLOTS`] are refused (impossible chains).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainNonceSpace {
    chain_index: u8,
}

impl ChainNonceSpace {
    /// The space for hashboard slot `chain_index` (0..=3); `None` for an
    /// impossible chain (the stock error bin).
    #[must_use]
    pub const fn new(chain_index: u8) -> Option<Self> {
        if (chain_index as usize) < RUNTIME_CHAIN_SLOTS {
            Some(Self { chain_index })
        } else {
            None
        }
    }

    /// The dispatching chain slot this space is keyed to.
    #[must_use]
    pub const fn chain_index(self) -> u8 {
        self.chain_index
    }

    /// Membership predicate: does `word` belong to this chain's space?
    /// (The law the stock consumer checks as `(nonce & 0xF) == chain`.)
    #[must_use]
    pub const fn contains_word(self, word: u32) -> bool {
        (word & CHAIN_TAG_MASK) == self.chain_index as u32
    }

    /// The starting-nonce WORD for this chain: the lowest nonce word in the
    /// space (tag in bits [3:0], everything else zero). For slot 0 this is
    /// `0x0000_0000` — byte-identical to the all-zeros starting nonce the
    /// proven accepted-share serial path has always sent.
    #[must_use]
    pub const fn start_nonce_word(self) -> u32 {
        self.chain_index as u32 & CHAIN_TAG_MASK
    }

    /// The 4 `starting_nonce` bytes for the 88-byte BM1362-family serial work
    /// frame (payload offsets [2..6]), in wire order.
    ///
    /// The field shares the nonce serialization with the RESULT frame, whose
    /// 4 nonce bytes compose the division-law word big-endian
    /// (`N = u32::from_be_bytes(...)`, E6 §4.4) — so the BE serialization
    /// here lands the tag in the LOW nibble of the LAST byte (payload[5] &
    /// 0xF), exactly the nibble `chain_tag_from_nonce_word` decodes from a
    /// returned nonce. Slot 0 serializes to the historical all-zero fill
    /// (the held stock bosminer T1-pack evidence pins `starting_nonce` at
    /// this same payload offset, filled `0` — `s19k_bosminer_t1_pack.rs`).
    #[must_use]
    pub const fn start_nonce_bytes_be(self) -> [u8; 4] {
        self.start_nonce_word().to_be_bytes()
    }

    /// Synthesize a nonce word that is simultaneously (a) inside this
    /// chain's space and (b) a structurally valid nonce for `generation`:
    /// chip-address field carrying `chip_addr` (a raw post-assignment ladder
    /// address), big-core field `big_core`, and the remaining free bits
    /// [16:4] set from `free_upper` (13 bits, bits [16:4] of freedom above
    /// the tag).
    ///
    /// This is the desk probe of the closed loop: dispatch (this space) →
    /// chip lane (`generation` + `chip_addr`/`big_core`) → returned nonce →
    /// `chain_tag_from_nonce_word(word) == chain_index`. Test/probe only —
    /// production never synthesizes nonces.
    #[must_use]
    pub const fn sample_nonce_word(
        self,
        chip_addr: u8,
        big_core: u8,
        free_upper: u16,
    ) -> u32 {
        let core = ((big_core as u32) & 0x7F) << SerialChainGeneration::CORE_FIELD_LO;
        let chip = ((chip_addr as u32) & 0xFF) << SerialChainGeneration::CHIP_FIELD_LO;
        let free = ((free_upper as u32) & 0x1FFF) << 4;
        core | chip | free | (self.chain_index as u32 & CHAIN_TAG_MASK)
    }
}

/// Body length of the BM1362-family full-header serial work BODY queued by
/// the serial mining runtimes: `[0x21, len, payload(82)]` — the form
/// `SerialChainBackend::send_work` wraps with the `55 AA` preamble and
/// CRC16 (preamble/CRC stay off this view).
pub const SERIAL_WORK_BODY_LEN: usize = 84;

/// Wire view of one admitted serial work body shape for the §9.6 tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialWorkBodyShape {
    /// `21 36 <job> 01 <sno=0> …` — the S19k Braiins/Ghidra closed form
    /// (`s19k_braiins_job::pack_s19k_braiins_ghidra_job_body`; stock fill
    /// zero-fill pinned at `BOSMINER_FILL_NONCE_OFF`).
    ClosedBm1366,
    /// `21 56 <job> 01 <sno=0> …` — the FPGA/ESP full-header form
    /// (`serial_mining::serial_full_header_work`; the BM1362-AML / BM1368 /
    /// BM1366-XP / BM1370 Amlogic arm).
    FullHeaderEsp,
}

/// Why a body did (or did not) receive the §9.6 chain tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainTagRetag {
    /// The body was taggable and now carries `chain_slot`'s tag in its
    /// starting-nonce bytes.
    Tagged { chain_slot: u8 },
    /// The body is not an admitted work-body shape (control/register/BM1398
    /// midstate forms, wrong length, or a foreign producer's non-zero
    /// starting-nonce base fill). It is left UNTOUCHED — the caller keeps
    /// the historical verbatim broadcast for it.
    NotTaggable,
}

/// Patch the starting-nonce bytes of a queued BM1362-family serial work
/// BODY so the work it describes searches `chain_slot`'s nonce space — the
/// producer side of the §9.6 law at the Amlogic multi-UART send site
/// (wave-11).
///
/// The admitted shapes are the two 84-byte forms of [`SerialWorkBodyShape`]
/// (length field `0x36` or `0x56`, `num_midstates == 0x01`, and the
/// historical all-zero `starting_nonce` base fill at body offsets
/// `[4..8]` — the same field offset the 88-byte frame realizes as
/// payload[2..6]; see [`ChainNonceSpace::start_nonce_bytes_be`]). Only the
/// 4 starting-nonce bytes change; every other body byte (job_id at [2] in
/// particular) is byte-identical, so per-path CRC16 and job-id-keyed TX/RX
/// correlation are unaffected.
///
/// * Slot 0 writes the all-zero fill back — the patched body is
///   byte-identical to the input (the proven single-chain wire form).
/// * A taggable body plus an impossible slot (`>= RUNTIME_CHAIN_SLOTS`) is
///   `Err` — fail-closed, matching the builder law
///   (`build_serial_work_payload_with_chain_tag`), so a mis-wired dispatch
///   slot refuses at the send site instead of mislabeling the nonce space.
#[allow(clippy::result_unit_err)]
pub fn retag_serial_work_body(body: &mut [u8], chain_slot: u8) -> Result<ChainTagRetag, ()> {
    if serial_work_body_shape(body).is_none() || body[4..8] != [0, 0, 0, 0] {
        return Ok(ChainTagRetag::NotTaggable);
    }
    let Some(space) = ChainNonceSpace::new(chain_slot) else {
        // Fail-closed: an admitted work body must never carry an
        // impossible chain (the stock runtime_chain[4] bound).
        return Err(());
    };
    body[4..8].copy_from_slice(&space.start_nonce_bytes_be());
    Ok(ChainTagRetag::Tagged { chain_slot })
}

/// Classify a queued serial work body as one of the §9.6-taggable shapes.
///
/// Returns `None` for everything else — register/control commands
/// (`0x58`/`0x53`-class), the BM1398 4-midstate form (`21 96`, 148 bytes,
/// outside the supported-generation table), short/long frames, or any
/// `0x21` body whose `num_midstates` byte is not the historical `0x01`.
/// Callers broadcast `None` bodies verbatim (the pre-law behavior).
#[must_use]
pub fn serial_work_body_shape(body: &[u8]) -> Option<SerialWorkBodyShape> {
    if body.len() != SERIAL_WORK_BODY_LEN || body[0] != 0x21 || body[3] != 0x01 {
        return None;
    }
    match body[1] {
        0x36 => Some(SerialWorkBodyShape::ClosedBm1366),
        0x56 => Some(SerialWorkBodyShape::FullHeaderEsp),
        _ => None,
    }
}

/// Producer-site identity for the §9.6 tag-derivation counters (wave-12
/// chain-ledger observability lane). One variant per PRODUCTION decision
/// site — the counter set is closed like the ledger itself, so a new
/// producer path must land here (and in the operator doc) to be counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainTagProducerPath {
    /// Amlogic native-exact multi-UART broadcast split — the wire-body
    /// retag path ([`retag_serial_work_body`] applied per UART at the send
    /// site; S19k per-UART logical routes, S21 physical slots).
    NativeMultiUart,
    /// AM2 dual-chain per-chain work-frame builder
    /// (`build_serial_work_frame_with_chain_tag` from the s19j hybrid
    /// chain state; BM1362 on physical hashboard slots).
    Am2DualChain,
}

impl ChainTagProducerPath {
    /// Every counted producer path, in canonical order.
    pub const ALL: [Self; 2] = [Self::NativeMultiUart, Self::Am2DualChain];

    /// Number of counted producer paths (companion of [`Self::ALL`]).
    pub const ALL_LEN: usize = Self::ALL.len();

    /// Stable ordinal (index into the ledger's per-path counter array).
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::NativeMultiUart => 0,
            Self::Am2DualChain => 1,
        }
    }

    /// Stable operator-facing label (API JSON + Prometheus `path` label +
    /// the operator doc — pinned by tests; change only in the same commit).
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::NativeMultiUart => "native_multi_uart",
            Self::Am2DualChain => "am2_dual_chain",
        }
    }
}

/// Per-producer-path §9.6 tag-derivation counters (wave-12 observability).
///
/// These count LEDGER DECISIONS — how tags were derived, degraded or
/// refused — never share acceptance or any pool verdict. `tagged` and
/// `slot0_degenerate` overlap by design: slot 0's tag IS the all-zero
/// historical fill, so every slot-0 retag is both a tagged decision and a
/// degenerate (byte-identical) one. `not_taggable` bodies (control /
/// register / foreign-producer forms) and `refused` decisions (a taggable
/// body plus an impossible slot — the fail-closed `runtime_chain[4]` bound,
/// unreachable on validated transports) degrade to the historical verbatim
/// broadcast and are counted, never silently skipped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChainTagRetagCounters {
    tagged: u64,
    tagged_by_slot: [u64; RUNTIME_CHAIN_SLOTS],
    slot0_degenerate: u64,
    not_taggable: u64,
    refused: u64,
}

impl ChainTagRetagCounters {
    /// Tagged work bodies/frames dispatched (every slot, including slot 0).
    #[must_use]
    pub const fn tagged(&self) -> u64 {
        self.tagged
    }

    /// Tagged decisions split by dispatching chain slot (per-UART identity
    /// on the native-multi path; per-hashboard on the AM2 dual-chain path).
    #[must_use]
    pub const fn tagged_by_slot(&self) -> [u64; RUNTIME_CHAIN_SLOTS] {
        self.tagged_by_slot
    }

    /// Subset of [`Self::tagged`] where slot 0's tag is the all-zero fill —
    /// the wire form is byte-identical to the proven historical broadcast.
    #[must_use]
    pub const fn slot0_degenerate(&self) -> u64 {
        self.slot0_degenerate
    }

    /// Bodies left untouched (not an admitted §9.6 work-body shape, or a
    /// foreign producer's non-zero starting-nonce base fill).
    #[must_use]
    pub const fn not_taggable(&self) -> u64 {
        self.not_taggable
    }

    /// Fail-closed refusals: a taggable body plus an impossible chain slot.
    #[must_use]
    pub const fn refused(&self) -> u64 {
        self.refused
    }
}

/// One accounting disposition of a returned nonce's chain tag against the
/// slot that dispatched the work (the §9.6 consumer law, our side).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainTagCheck {
    /// The nibble names the dispatching chain — the in-range stock path
    /// (`counters[nibble]`).
    Match { chain: u8 },
    /// The nibble names a possible chain (0..=3) but NOT the dispatching
    /// slot — a cross-chain nonce. HW-error-class accounting event (the
    /// stock ring filter drops these as `"Chain %d is not exist."`-class
    /// mismatches for the wrong slot); never a share gate.
    Mismatch { decoded: u8, dispatching: u8 },
    /// The nibble names an impossible chain (>= [`RUNTIME_CHAIN_SLOTS`]) —
    /// the stock error bin (values 4..15, `"chain = %d"` out-of-range log).
    OutOfRange { decoded: u8 },
}

/// Cumulative per-unit (or per-chain) chain-tag accounting ledger.
///
/// Pure counters; the mining loop owns logging and error-signal fan-out
/// following the existing dispatcher HW-error conventions (`hw_errors` /
/// `crc_errors` counters + a `tracing` event + the stop summary). A mismatch
/// never rejects a share — full-header validation stays the sole gate
/// (BIP320 rule analog: no pre-validation filters on decoded nonce fields).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChainTagLedger {
    checks: u64,
    matched: u64,
    mismatched: u64,
    out_of_range: u64,
    ///  observability: per-producer-path tag-derivation counters
    /// (LEDGER DECISIONS — derivation/degradation/refusal, never share
    /// acceptance). Additive; the check-side counters above are unchanged.
    retag: [ChainTagRetagCounters; ChainTagProducerPath::ALL_LEN],
    /// Tagged decisions per chip family (`SerialChainGeneration::ALL`
    /// order) — cross-unit families never share a path, but the counter is
    /// per-family so fleet scrapes stay comparable.
    retag_by_generation: [u64; SerialChainGeneration::ALL_LEN],
}

impl ChainTagLedger {
    /// Check one returned nonce word against the slot that dispatched the
    /// work it answered, book the disposition, and return it.
    ///
    /// `nonce_word` is the division-law (BE) view of the RESULT nonce bytes;
    /// `dispatching` is the physical hashboard slot the work frame carrying
    /// this job was sent to.
    pub fn check(&mut self, nonce_word: u32, dispatching: u8) -> ChainTagCheck {
        let decoded = chain_tag_from_nonce_word(nonce_word);
        self.checks = self.checks.saturating_add(1);
        let verdict = if usize::from(decoded) >= RUNTIME_CHAIN_SLOTS {
            self.out_of_range = self.out_of_range.saturating_add(1);
            ChainTagCheck::OutOfRange { decoded }
        } else if decoded == dispatching {
            self.matched = self.matched.saturating_add(1);
            ChainTagCheck::Match { chain: decoded }
        } else {
            self.mismatched = self.mismatched.saturating_add(1);
            ChainTagCheck::Mismatch {
                decoded,
                dispatching,
            }
        };
        verdict
    }

    /// Total tags checked (matched + mismatched + out-of-range).
    #[must_use]
    pub const fn checks(&self) -> u64 {
        self.checks
    }

    /// Tags that named the dispatching chain.
    #[must_use]
    pub const fn matched(&self) -> u64 {
        self.matched
    }

    /// Tags that named a possible but wrong chain (cross-chain nonces).
    #[must_use]
    pub const fn mismatched(&self) -> u64 {
        self.mismatched
    }

    /// Tags naming impossible chains (nibble 4..15).
    #[must_use]
    pub const fn out_of_range(&self) -> u64 {
        self.out_of_range
    }

    // ------------------------------------------------------------------
    //  observability: producer-side ledger-decision counters.
    // ------------------------------------------------------------------

    /// Record one §9.6 producer decision: a taggable work body/frame was
    /// dispatched carrying `slot`'s tag (the `Tagged` verdict of
    /// [`retag_serial_work_body`] / the `build_.._with_chain_tag` builder
    /// law). Slot 0 is ALSO booked as a degenerate decision — its tag is
    /// the all-zero historical fill, so the wire form is byte-identical to
    /// the proven pre-law broadcast. `slot >= RUNTIME_CHAIN_SLOTS` is a
    /// contract violation (callers only reach `Tagged` with an admitted
    /// slot); it books nothing but the refusal counter, so a mis-wired
    /// call site is still observable.
    pub fn note_retag(
        &mut self,
        path: ChainTagProducerPath,
        generation: SerialChainGeneration,
        slot: u8,
    ) {
        let counters = &mut self.retag[path.index()];
        if usize::from(slot) >= RUNTIME_CHAIN_SLOTS {
            counters.refused = counters.refused.saturating_add(1);
            return;
        }
        counters.tagged = counters.tagged.saturating_add(1);
        counters.tagged_by_slot[usize::from(slot)] =
            counters.tagged_by_slot[usize::from(slot)].saturating_add(1);
        if slot == 0 {
            counters.slot0_degenerate = counters.slot0_degenerate.saturating_add(1);
        }
        let gen_idx = generation.index();
        self.retag_by_generation[gen_idx] = self.retag_by_generation[gen_idx].saturating_add(1);
    }

    /// Record one §9.6 producer degradation: the body was NOT an admitted
    /// work-body shape (control/register/foreign-producer form) and kept
    /// the historical verbatim broadcast.
    pub fn note_not_taggable(&mut self, path: ChainTagProducerPath) {
        let counters = &mut self.retag[path.index()];
        counters.not_taggable = counters.not_taggable.saturating_add(1);
    }

    /// Record one §9.6 producer refusal: a taggable body plus an impossible
    /// chain slot (`>= runtime_chain[4]`), or an impossible-slot bind
    /// attempt — the fail-closed law. Unreachable on validated transports;
    /// counted so a mis-wired dispatch is observable, never silent.
    pub fn note_refused(&mut self, path: ChainTagProducerPath) {
        let counters = &mut self.retag[path.index()];
        counters.refused = counters.refused.saturating_add(1);
    }

    /// Per-producer-path tag-derivation counters (see
    /// [`ChainTagRetagCounters`]).
    #[must_use]
    pub const fn retag(&self, path: ChainTagProducerPath) -> ChainTagRetagCounters {
        self.retag[path.index()]
    }

    /// Tagged decisions per chip family, in `SerialChainGeneration::ALL`
    /// order (index via [`SerialChainGeneration::index`]).
    #[must_use]
    pub const fn retag_by_generation(&self) -> [u64; SerialChainGeneration::ALL_LEN] {
        self.retag_by_generation
    }

    /// Tagged decisions across every producer path.
    #[must_use]
    pub fn retag_total(&self) -> u64 {
        self.retag
            .iter()
            .fold(0u64, |sum, c| sum.saturating_add(c.tagged))
    }

    /// Merge another ledger's counters into `self` (saturating). The AM2
    /// dual-chain runtime merges its two per-chain ledgers this way to
    /// publish one unit-level view; per-path/per-slot/per-generation
    /// counters add element-wise, check-side counters add scalar-wise.
    pub fn merge(&mut self, other: &Self) {
        self.checks = self.checks.saturating_add(other.checks);
        self.matched = self.matched.saturating_add(other.matched);
        self.mismatched = self.mismatched.saturating_add(other.mismatched);
        self.out_of_range = self.out_of_range.saturating_add(other.out_of_range);
        for (mine, theirs) in self.retag.iter_mut().zip(other.retag.iter()) {
            mine.tagged = mine.tagged.saturating_add(theirs.tagged);
            for (slot, add) in mine.tagged_by_slot.iter_mut().zip(theirs.tagged_by_slot.iter()) {
                *slot = slot.saturating_add(*add);
            }
            mine.slot0_degenerate = mine.slot0_degenerate.saturating_add(theirs.slot0_degenerate);
            mine.not_taggable = mine.not_taggable.saturating_add(theirs.not_taggable);
            mine.refused = mine.refused.saturating_add(theirs.refused);
        }
        for (mine, add) in self
            .retag_by_generation
            .iter_mut()
            .zip(other.retag_by_generation.iter())
        {
            *mine = mine.saturating_add(*add);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    // ------------------------------------------------------------------
    // Per-generation closed loop: a nonce drawn from chain N's assigned
    // space decodes to N under the generation's law, and remains a valid
    // (chip, core) nonce for that generation.
    // ------------------------------------------------------------------

    #[test]
    fn every_generation_every_slot_round_trips() {
        for gen in SerialChainGeneration::ALL {
            for slot in 0..u8::try_from(RUNTIME_CHAIN_SLOTS).unwrap() {
                let space = ChainNonceSpace::new(slot).expect("slot < 4 admits a space");
                // Several free-bit draws across the [16:4] freedom, plus
                // population-representative chip addresses from the
                // generation's own stride ladder.
                let interval = gen.addr_interval_for_chips(gen.default_chips_per_chain());
                for chip_linear in [0u8, 1, gen.default_chips_per_chain() / 2, gen.default_chips_per_chain() - 1] {
                    let chip_addr = chip_linear.saturating_mul(interval);
                    for big_core in [0u8, 1, 3, 63] {
                        for free_upper in [0u16, 1, 0x0FFF, 0x1FFF] {
                            let word = space.sample_nonce_word(chip_addr, big_core, free_upper);
                            // (a) the chain-tag decode returns the slot
                            assert_eq!(
                                chain_tag_from_nonce_word(word),
                                slot,
                                "{gen:?} slot {slot}: nibble must decode home"
                            );
                            // (b) the space membership agrees
                            assert!(space.contains_word(word));
                            // (c) the generation's chip law still decodes the
                            // lane the word was drawn from
                            assert_eq!(SerialChainGeneration::chip_addr_field(word), chip_addr);
                            assert_eq!(
                                SerialChainGeneration::chip_addr_field(word) / interval,
                                chip_linear,
                                "{gen:?}: division law must recover the dense index"
                            );
                            assert_eq!(SerialChainGeneration::big_core_field(word), big_core & 0x7F);
                            // (d) the tag bits are inside the free region —
                            // no identity field was touched
                            assert_eq!(word >> 17, ((big_core as u32) << 8 | chip_addr as u32) & 0x7FFF);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn tag_bits_live_in_the_free_region_for_all_generations() {
        // The free region is [16:0]; the tag is [3:0]; the identity fields
        // start at bit 17. Prove non-overlap directly on the masks.
        for gen in SerialChainGeneration::ALL {
            let identity_mask: u32 = !((1u32 << (SerialChainGeneration::FREE_FIELD_HI + 1)) - 1);
            assert_eq!(
                identity_mask & CHAIN_TAG_MASK,
                0,
                "{gen:?}: tag must not overlap core/chip identity bits"
            );
        }
    }

    // ------------------------------------------------------------------
    // Dispatch round trip: allocator -> wire bytes -> returned word.
    // ------------------------------------------------------------------

    #[test]
    fn start_nonce_bytes_round_trip_through_the_division_law_view() {
        for slot in 0..u8::try_from(RUNTIME_CHAIN_SLOTS).unwrap() {
            let space = ChainNonceSpace::new(slot).unwrap();
            let bytes = space.start_nonce_bytes_be();
            // The RESULT-frame view of these same 4 bytes (BE compose) is the
            // word the consumer law decodes.
            let word = u32::from_be_bytes(bytes);
            assert_eq!(chain_tag_from_nonce_word(word), slot);
            assert_eq!(space.start_nonce_word(), word);
        }
    }

    #[test]
    fn slot_zero_degenerates_to_the_historical_all_zero_fill() {
        // The proven accepted-share path has always sent starting_nonce = 0;
        // slot 0's space must serialize to exactly those bytes.
        assert_eq!(
            ChainNonceSpace::new(0).unwrap().start_nonce_bytes_be(),
            [0u8; 4]
        );
        assert_eq!(ChainNonceSpace::new(0).unwrap().start_nonce_word(), 0);
    }

    #[test]
    fn partition_is_disjoint_and_covers_all_possible_chains() {
        // Any nonce word belongs to exactly one chain space: the four spaces
        // partition the word set by their nibble. Property sweep.
        for word in 0u32..0x2000 {
            let tag = chain_tag_from_nonce_word(word);
            let owners = (0..4u8)
                .filter(|&s| ChainNonceSpace::new(s).unwrap().contains_word(word))
                .collect::<Vec<_>>();
            // Exactly one owner when the nibble names a possible chain;
            // none when it names an impossible one (4..15).
            let expected: Vec<u8> = if usize::from(tag) < RUNTIME_CHAIN_SLOTS {
                vec![tag]
            } else {
                Vec::new()
            };
            assert_eq!(owners, expected);
        }
    }

    #[test]
    fn impossible_slots_are_refused() {
        for slot in 4u8..=15 {
            assert!(ChainNonceSpace::new(slot).is_none());
        }
        assert!(ChainNonceSpace::new(0).is_some());
        assert!(ChainNonceSpace::new(3).is_some());
    }

    // ------------------------------------------------------------------
    // Accounting ledger: match / cross-chain mismatch / impossible chain.
    // ------------------------------------------------------------------

    fn word_with_tag(tag: u8) -> u32 {
        // A structurally clean nonce (chip 0, core 0, free 0) with the tag
        // forced — the ledger only reads [3:0].
        tag as u32 & 0xF
    }

    #[test]
    fn ledger_books_matches() {
        let mut ledger = ChainTagLedger::default();
        let space = ChainNonceSpace::new(2).unwrap();
        let word = space.sample_nonce_word(0x7E, 5, 0x123);
        assert_eq!(ledger.check(word, 2), ChainTagCheck::Match { chain: 2 });
        assert_eq!(ledger.check(space.start_nonce_word(), 2), ChainTagCheck::Match { chain: 2 });
        assert_eq!(ledger.checks(), 2);
        assert_eq!(ledger.matched(), 2);
        assert_eq!(ledger.mismatched(), 0);
        assert_eq!(ledger.out_of_range(), 0);
    }

    #[test]
    fn ledger_books_cross_chain_mismatches() {
        let mut ledger = ChainTagLedger::default();
        // Chain 1's nonce answered work dispatched on slot 0.
        let foreign = word_with_tag(1);
        assert_eq!(
            ledger.check(foreign, 0),
            ChainTagCheck::Mismatch {
                decoded: 1,
                dispatching: 0
            }
        );
        // And the symmetric direction.
        assert_eq!(
            ledger.check(word_with_tag(0), 3),
            ChainTagCheck::Mismatch {
                decoded: 0,
                dispatching: 3
            }
        );
        assert_eq!(ledger.checks(), 2);
        assert_eq!(ledger.mismatched(), 2);
        assert_eq!(ledger.matched(), 0);
    }

    #[test]
    fn ledger_books_impossible_chains() {
        let mut ledger = ChainTagLedger::default();
        // Nibbles 4..15 name impossible chains (runtime_chain[4]); a live
        // structurally-valid word can carry them only via corruption or a
        // foreign producer.
        for tag in 4u8..=15 {
            assert_eq!(
                ledger.check(word_with_tag(tag), 0),
                ChainTagCheck::OutOfRange { decoded: tag }
            );
        }
        assert_eq!(ledger.checks(), 12);
        assert_eq!(ledger.out_of_range(), 12);
    }

    // ------------------------------------------------------------------
    //  observability: producer-side ledger-decision counters.
    // ------------------------------------------------------------------

    #[test]
    fn retag_counters_book_every_producer_decision_path() {
        // One ledger, both producer paths, distinct decisions — the
        // per-path/per-slot/per-generation bookkeeping must stay exact.
        let mut ledger = ChainTagLedger::default();
        // Native-multi (S19k-class: BM1366) split across slots 0/1/2.
        ledger.note_retag(ChainTagProducerPath::NativeMultiUart, SerialChainGeneration::Bm1366, 0);
        ledger.note_retag(ChainTagProducerPath::NativeMultiUart, SerialChainGeneration::Bm1366, 1);
        ledger.note_retag(ChainTagProducerPath::NativeMultiUart, SerialChainGeneration::Bm1366, 2);
        ledger.note_not_taggable(ChainTagProducerPath::NativeMultiUart);
        // AM2 dual-chain (BM1362) on physical slots 0 and 2.
        ledger.note_retag(ChainTagProducerPath::Am2DualChain, SerialChainGeneration::Bm1362, 0);
        ledger.note_retag(ChainTagProducerPath::Am2DualChain, SerialChainGeneration::Bm1362, 2);
        ledger.note_refused(ChainTagProducerPath::Am2DualChain);

        let native = ledger.retag(ChainTagProducerPath::NativeMultiUart);
        assert_eq!(native.tagged(), 3);
        assert_eq!(native.tagged_by_slot(), [1, 1, 1, 0]);
        assert_eq!(native.slot0_degenerate(), 1);
        assert_eq!(native.not_taggable(), 1);
        assert_eq!(native.refused(), 0);

        let am2 = ledger.retag(ChainTagProducerPath::Am2DualChain);
        assert_eq!(am2.tagged(), 2);
        assert_eq!(am2.tagged_by_slot(), [1, 0, 1, 0]);
        assert_eq!(am2.slot0_degenerate(), 1);
        assert_eq!(am2.not_taggable(), 0);
        assert_eq!(am2.refused(), 1);

        // Per-family totals and the cross-path total.
        assert_eq!(ledger.retag_by_generation(), [2, 3, 0, 0]);
        assert_eq!(ledger.retag_total(), 5);
        // Check-side counters untouched by producer decisions.
        assert_eq!(ledger.checks(), 0);
        assert_eq!(ledger.matched(), 0);
    }

    #[test]
    fn retag_slot0_is_both_tagged_and_degenerate() {
        // Slot 0's tag is the all-zero fill: the decision is a REAL tagged
        // dispatch whose wire form is byte-identical to the historical
        // broadcast. It must be visible in BOTH counters (never only one).
        let mut ledger = ChainTagLedger::default();
        ledger.note_retag(ChainTagProducerPath::NativeMultiUart, SerialChainGeneration::Bm1368, 0);
        let counters = ledger.retag(ChainTagProducerPath::NativeMultiUart);
        assert_eq!(counters.tagged(), 1);
        assert_eq!(counters.slot0_degenerate(), 1);
        assert_eq!(counters.tagged_by_slot()[0], 1);
        // A non-zero slot is tagged but NOT degenerate.
        ledger.note_retag(ChainTagProducerPath::NativeMultiUart, SerialChainGeneration::Bm1368, 3);
        let counters = ledger.retag(ChainTagProducerPath::NativeMultiUart);
        assert_eq!(counters.tagged(), 2);
        assert_eq!(counters.slot0_degenerate(), 1);
    }

    #[test]
    fn retag_impossible_slot_books_refusal_never_a_tag() {
        // note_retag with an impossible slot is a caller contract
        // violation; the ledger books it as a refusal (observable) and
        // never as a tagged dispatch.
        let mut ledger = ChainTagLedger::default();
        ledger.note_retag(ChainTagProducerPath::Am2DualChain, SerialChainGeneration::Bm1362, 7);
        let counters = ledger.retag(ChainTagProducerPath::Am2DualChain);
        assert_eq!(counters.tagged(), 0);
        assert_eq!(counters.refused(), 1);
        assert_eq!(ledger.retag_by_generation(), [0, 0, 0, 0]);
    }

    #[test]
    fn retag_counters_merge_saturating_for_the_hybrid_unit_view() {
        // The AM2 dual-chain runtime merges its two per-chain ledgers into
        // one unit-level view; element-wise sums must stay exact.
        let mut chain_a = ChainTagLedger::default();
        chain_a.note_retag(ChainTagProducerPath::Am2DualChain, SerialChainGeneration::Bm1362, 0);
        chain_a.check(0, 0); // slot 0 word on slot 0 -> match
        let mut chain_b = ChainTagLedger::default();
        chain_b.note_retag(ChainTagProducerPath::Am2DualChain, SerialChainGeneration::Bm1362, 2);
        chain_b.note_not_taggable(ChainTagProducerPath::Am2DualChain);
        chain_b.check(0x0000_0002, 2); // slot 2 word -> match

        chain_a.merge(&chain_b);
        let merged = chain_a.retag(ChainTagProducerPath::Am2DualChain);
        assert_eq!(merged.tagged(), 2);
        assert_eq!(merged.tagged_by_slot(), [1, 0, 1, 0]);
        assert_eq!(merged.not_taggable(), 1);
        assert_eq!(chain_a.retag_by_generation(), [2, 0, 0, 0]);
        assert_eq!(chain_a.checks(), 2);
        assert_eq!(chain_a.matched(), 2);
    }

    #[test]
    fn producer_path_and_generation_labels_are_pinned() {
        // The labels ride into API JSON + Prometheus labels + the operator
        // doc — a silent rename must fail here.
        assert_eq!(
            ChainTagProducerPath::NativeMultiUart.label(),
            "native_multi_uart"
        );
        assert_eq!(ChainTagProducerPath::Am2DualChain.label(), "am2_dual_chain");
        for (path, index) in ChainTagProducerPath::ALL
            .iter()
            .map(|p| (*p, p.index()))
            .collect::<Vec<_>>()
        {
            assert!(index < ChainTagProducerPath::ALL_LEN);
            assert_eq!(ChainTagProducerPath::ALL[index], path);
        }
        for gen in SerialChainGeneration::ALL {
            assert_eq!(
                gen.label(),
                match gen {
                    SerialChainGeneration::Bm1362 => "BM1362",
                    SerialChainGeneration::Bm1366 => "BM1366",
                    SerialChainGeneration::Bm1368 => "BM1368",
                    SerialChainGeneration::Bm1370 => "BM1370",
                }
            );
            assert_eq!(SerialChainGeneration::ALL[gen.index()], gen);
        }
    }

    #[test]
    fn generation_table_pins_the_evidence_backed_constants() {
        // The four §9.6 families and their lead populations, pinned so a
        // silent table edit fails here (the dcentrald-asic tests cross-pin
        // against the live driver constants).
        assert_eq!(SerialChainGeneration::Bm1362.chip_id(), 0x1362);
        assert_eq!(SerialChainGeneration::Bm1366.chip_id(), 0x1366);
        assert_eq!(SerialChainGeneration::Bm1368.chip_id(), 0x1368);
        assert_eq!(SerialChainGeneration::Bm1370.chip_id(), 0x1370);
        assert_eq!(SerialChainGeneration::Bm1362.default_chips_per_chain(), 126);
        assert_eq!(SerialChainGeneration::Bm1366.default_chips_per_chain(), 110);
        assert_eq!(SerialChainGeneration::Bm1368.default_chips_per_chain(), 108);
        assert_eq!(SerialChainGeneration::Bm1370.default_chips_per_chain(), 65);
        // Stride law: floor(256/N) for the lead populations.
        assert_eq!(SerialChainGeneration::Bm1362.addr_interval_for_chips(126), 2);
        assert_eq!(SerialChainGeneration::Bm1366.addr_interval_for_chips(110), 2);
        assert_eq!(SerialChainGeneration::Bm1366.addr_interval_for_chips(77), 3);
        assert_eq!(SerialChainGeneration::Bm1368.addr_interval_for_chips(108), 2);
        assert_eq!(SerialChainGeneration::Bm1370.addr_interval_for_chips(65), 3);
    }

    // ------------------------------------------------------------------
    //  Amlogic multi-UART producer: the body retag helper.
    // ------------------------------------------------------------------

    /// The two admitted 84-byte work-body forms as the mining runtimes
    /// build them (job/midstates header, zero starting nonce, filler).
    fn work_body(len_field: u8) -> [u8; SERIAL_WORK_BODY_LEN] {
        let mut body = [0u8; SERIAL_WORK_BODY_LEN];
        body[0] = 0x21;
        body[1] = len_field;
        body[2] = 24; // asic_job_id
        body[3] = 0x01; // num_midstates
        body[8..12].copy_from_slice(&0x1812_30FAu32.to_le_bytes()); // nbits
        body[12..16].copy_from_slice(&0x673A_1B2Cu32.to_le_bytes()); // ntime
        body[80..84].copy_from_slice(&0x2000_0000u32.to_le_bytes()); // version
        body
    }

    #[test]
    fn shape_admits_exactly_the_two_work_body_forms() {
        assert_eq!(
            serial_work_body_shape(&work_body(0x36)),
            Some(SerialWorkBodyShape::ClosedBm1366)
        );
        assert_eq!(
            serial_work_body_shape(&work_body(0x56)),
            Some(SerialWorkBodyShape::FullHeaderEsp)
        );
        // Register/control commands, the BM1398 4-midstate body, wrong
        // length, wrong type byte, wrong midstates byte, and unknown
        // length fields are all NotTaggable (caller broadcasts verbatim).
        assert_eq!(serial_work_body_shape(&[0x53, 0x05, 0x00, 0x00]), None);
        assert_eq!(serial_work_body_shape(&[0x58, 0x09, 0x00, 0x28]), None);
        let mut bm1398 = vec![0u8; 148];
        bm1398[0] = 0x21;
        bm1398[1] = 0x96;
        bm1398[3] = 0x01;
        assert_eq!(serial_work_body_shape(&bm1398), None);
        assert_eq!(serial_work_body_shape(&work_body(0x36)[..80]), None);
        let mut wrong_midstates = work_body(0x36);
        wrong_midstates[3] = 0x04;
        assert_eq!(serial_work_body_shape(&wrong_midstates), None);
        let mut unknown_len = work_body(0x36);
        unknown_len[1] = 0x55;
        assert_eq!(serial_work_body_shape(&unknown_len), None);
    }

    #[test]
    fn retag_patches_only_the_starting_nonce_bytes() {
        for slot in 0..4u8 {
            for (len_field, shape) in [
                (0x36u8, SerialWorkBodyShape::ClosedBm1366),
                (0x56u8, SerialWorkBodyShape::FullHeaderEsp),
            ] {
                let base = work_body(len_field);
                let mut tagged = base;
                assert_eq!(
                    retag_serial_work_body(&mut tagged, slot),
                    Ok(ChainTagRetag::Tagged { chain_slot: slot })
                );
                // Only [4..8] differ, and they are the space's BE start
                // nonce (tag in the low nibble of the LAST byte).
                for i in 0..SERIAL_WORK_BODY_LEN {
                    let expected = if (4..8).contains(&i) {
                        ChainNonceSpace::new(slot).unwrap().start_nonce_bytes_be()[i - 4]
                    } else {
                        base[i]
                    };
                    assert_eq!(tagged[i], expected, "shape {shape:?} slot {slot} byte {i}");
                }
                assert_eq!(&tagged[4..8], &[0, 0, 0, slot]);
                // The RESULT-frame view of a returned nonce drawn from this
                // space decodes back to the slot (dispatch→wire→nibble loop
                // at the body level).
                let word =
                    u32::from_be_bytes(ChainNonceSpace::new(slot).unwrap().start_nonce_bytes_be());
                assert_eq!(chain_tag_from_nonce_word(word), slot);
            }
        }
    }

    #[test]
    fn retag_slot_zero_is_byte_identical_to_the_broadcast_body() {
        for len_field in [0x36u8, 0x56u8] {
            let base = work_body(len_field);
            let mut tagged = base;
            assert_eq!(
                retag_serial_work_body(&mut tagged, 0),
                Ok(ChainTagRetag::Tagged { chain_slot: 0 })
            );
            assert_eq!(tagged, base, "slot 0 keeps the proven wire bytes");
        }
    }

    #[test]
    fn retag_refuses_impossible_slots_fail_closed() {
        for slot in 4u8..=15 {
            let mut body = work_body(0x36);
            assert_eq!(retag_serial_work_body(&mut body, slot), Err(()));
            // The body is left untagged on refusal (no partial patch).
            assert_eq!(body[4..8], [0, 0, 0, 0]);
        }
    }

    #[test]
    fn retag_leaves_foreign_and_control_bodies_untouched() {
        // A foreign producer's non-zero base starting nonce: NOT retagged
        // (degrade to the verbatim broadcast instead of double-tagging).
        let mut foreign = work_body(0x36);
        foreign[4..8].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0x01]);
        let before = foreign;
        assert_eq!(
            retag_serial_work_body(&mut foreign, 2),
            Ok(ChainTagRetag::NotTaggable)
        );
        assert_eq!(foreign, before);
        // Register-write and chain-inactive control bodies.
        let mut control = [0x58u8, 0x09, 0x00, 0x28, 1, 2, 3, 4, 5, 6];
        let before = control;
        assert_eq!(
            retag_serial_work_body(&mut control, 1),
            Ok(ChainTagRetag::NotTaggable)
        );
        assert_eq!(control, before);
    }

    // Property sweep: for arbitrary words, the decoded tag is always a
    // nibble, spaces partition by nibble, and the ledger never panics.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn arbitrary_words_decode_and_partition(word in any::<u32>(), slot in 0u8..4) {
            let tag = chain_tag_from_nonce_word(word);
            prop_assert!(tag <= 15);
            let space = ChainNonceSpace::new(slot).unwrap();
            prop_assert_eq!(space.contains_word(word), tag == slot);
            let mut ledger = ChainTagLedger::default();
            let verdict = ledger.check(word, slot);
            prop_assert_eq!(ledger.checks(), 1);
            let booked = match verdict {
                ChainTagCheck::Match { .. } | ChainTagCheck::Mismatch { .. } | ChainTagCheck::OutOfRange { .. } => true,
            };
            prop_assert!(booked);
        }
    }
}
