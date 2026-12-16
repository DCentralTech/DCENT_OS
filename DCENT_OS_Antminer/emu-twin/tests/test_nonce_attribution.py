"""Per-chip nonce attribution tests (E6 T1-T4, 2026-10-11).

Spec: vendor-inputs/research/protocols/
2026-10-11-per-chip-nonce-attribution-re.md — the twin is the ground-truth
oracle for the daemon's BM1362 nonce-space division decode:

  N          = BE(4 wire nonce bytes)          (daemon: nonce.swap_bytes())
  chip_addr  = (N >> 17) & 0xFF
  chip_index = chip_addr // addr_interval      (stride-2 ladder: interval 2)
  big_core   = N >> 25

What is proven here (host-side, twin only — no hardware):
  * lane-true emission: every emitted nonce decodes EXACTLY to the ledger
    chip that searched it (T4a), zero out-of-range indices on clean runs
    (T4c);
  * coverage: over several jobs all 126 chip slots populate within a loose
    chi-square bound (T4b) — a wrong bit position or shift would cluster
    or clip;
  * geometry-aware HW-error injection (T3): default free-bits corruption
    still attributes to the TRUE chip (T4d's per-chip error observable —
    error counts rise ONLY on injected chips, neighbors stay clean);
    explicit field corruption misattributes exactly as the ledger predicts
    (out-of-range predicted -> out-of-range observed);
  * the bit math itself as literal constant-regression pins (T6), mirrored
    against the daemon constants;
  * tier honesty: lane nonces are still REAL shares (sha256d meets target).

License: GPL-3.0 (DCENT_OS emu-twin).
Fund: https://d-central.tech/fund/
"""

from __future__ import annotations

import hashlib
import random
import struct

import pytest

import chain_server as cs
import nonce_engine as ne
import protocol as wire

# Test profile: easy targets so each chip's 2^17-free-bit lane contains a
# hit with near-certainty and the pure-Python search stays seconds-scale.
DIFFICULTY = 2e-6
NOMINAL_CHIPS = 126  # S19j Pro .139 geometry (stride-2 ladder, 0x00..0xFC)
ADDR_INTERVAL = 2


def _fields(job_id: int, seed: int | None = None) -> wire.JobFields:
    rng = random.Random(0xD1CE + job_id if seed is None else seed)
    return wire.JobFields(
        job_id=job_id,
        num_midstates=1,
        starting_nonce=rng.randrange(1 << 17),
        nbits=0x1D00_FFFF,
        ntime=0x6802_AB6E,
        merkle_root=bytes(rng.randrange(256) for _ in range(32)),
        prev_block_hash=bytes(rng.randrange(256) for _ in range(32)),
        version=0x2000_0000,
    )


def _addressed_chain(n_chips: int, **kwargs) -> cs.SimChain:
    """A SimChain that has walked the stride-2 SetAddress ladder."""
    chain = cs.SimChain(n_chips=n_chips, difficulty=DIFFICULTY, **kwargs)
    chain.chain_inactive()
    for i in range(n_chips):
        assert chain.set_chip_address(i * ADDR_INTERVAL)
    return chain


class TestE6BitMathPins:
    """T6 — constant-regression pins on the exact decode equations."""

    def test_lane_constants_mirror_daemon_spec(self):
        # E6 §4.4: chip field at bits [24:17] of N, core at [31:25], free
        # bits [16:0]. These positions are the FAMILY LAW — drift here
        # breaks daemon-side attribution silently.
        assert ne.LANE_ADDR_SHIFT == 17
        assert ne.LANE_CORE_SHIFT == 25
        assert ne.LANE_FREE_BITS == 17
        assert ne.LANE_FREE_MASK == 0x1FFFF
        # E15 stock census (topol.conf asic_core_num = 65): the core field
        # carries ids 0..64 INCLUSIVE — 65 values, not 64 and not the old
        # driver-readback 4. See
        # 2026-10-11-e15-bm1362-stock-nonce-decode-re.md §5.4.
        assert cs.LANE_BIG_CORES == 65
        # The corruption masks live in INT space (the twin XORs the LE
        # word); their BE-word images decide which fields they touch. The
        # free mask must stay inside [16:0] of N; the field mask must avoid
        # [16:0] entirely and hit identity bits.
        be_free = ne._swap32(cs.HW_ERR_FREE_BITS_MASK)
        be_field = ne._swap32(cs.HW_ERR_FIELD_MASK)
        assert be_free != 0 and be_free & ~ne.LANE_FREE_MASK == 0
        assert be_field != 0 and be_field & ne.LANE_FREE_MASK == 0
        assert be_field & (((1 << 8) - 1) << ne.LANE_ADDR_SHIFT) != 0  # chip
        assert be_field & (((1 << 7) - 1) << ne.LANE_CORE_SHIFT) != 0  # core

    def test_lane_composition_is_field_exact(self):
        # N = (core << 25) | (addr << 17) | k — identity bits never bleed
        # into the free bits and vice versa. Every stock-legal core id
        # 0..64 (E15 census; including the boundary 64 = 0b1000000) must
        # compose field-exactly.
        for core in range(65):
            for addr in (0x00, 0x2A, 0xFC):
                for k in (0, 1, 0x2A5A, ne.LANE_FREE_MASK):
                    n = ne.lane((core << 25) | (addr << 17), k)
                    assert (n >> 25) == core
                    assert ((n >> 17) & 0xFF) == addr
                    assert (n & ne.LANE_FREE_MASK) == k
        # k beyond the free-bit space wraps (the lane has only 2^17 nonces);
        # the base here has no free bits of its own (bits 25,24,17 only).
        assert (
            ne.lane(0x0302_0000, ne.LANE_FREE_MASK + 6) & ne.LANE_FREE_MASK == 5
        )

    def test_decode_mirror_matches_hand_computed_vectors(self):
        # The daemon decodes N = BE(wire bytes); the twin int IS the LE view
        # of the same bytes. Composed vector: N = (1 << 25) | (0x30 << 17)
        # = 0x0260_0000 -> chip_addr = 0x30 (48) -> index 24, core = 1.
        n_be = (1 << 25) | (0x30 << 17)
        assert n_be == 0x0260_0000
        nonce_le = ne._swap32(n_be)
        chip, core, addr = cs.decode_nonce_attribution(nonce_le, ADDR_INTERVAL)
        assert (chip, core, addr) == (24, 1, 0x30)
        # Swap is an involution and the LE view is exactly the BE-packed
        # bytes of N re-read little-endian (same 4 wire bytes, two views).
        assert ne._swap32(nonce_le) == n_be
        assert struct.pack("<I", nonce_le) == struct.pack(">I", n_be)
        # The maximal ladder address 0xFC decodes to dense index 126, which
        # is OUT of range for a 126-chip chain — the daemon's chip_count
        # guard exists for exactly this shape. (0xFC << 17 = 0x01F8_0000.)
        chip, _, addr = cs.decode_nonce_attribution(
            ne._swap32(0x01F8_0000), ADDR_INTERVAL
        )
        assert (chip, addr) == (126, 0xFC)


class TestLaneTrueEmission:
    """T1/T2/T4a/T4c — exact-match decode against the ground-truth ledger."""

    def test_every_clean_nonce_decodes_to_its_ledger_chip(self):
        chain = _addressed_chain(8, hw_error_injection=False)
        total = 0
        for job_id in (24, 40, 56, 72, 88):
            responses = chain.dispatch_job(_fields(job_id))
            assert responses, "easy difficulty: every chip finds a share"
            total += len(responses)
        assert total >= 24
        assert len(chain.nonce_ledger) == total
        for entry in chain.nonce_ledger:
            assert entry["corrupted"] == "none"
            chip, core, addr = cs.decode_nonce_attribution(
                entry["nonce"], ADDR_INTERVAL
            )
            assert chip == entry["chip"], (
                f"nonce {entry['nonce']:#010x} decoded to chip {chip}, "
                f"ledger says {entry['chip']}"
            )
            assert core == entry["big_core"]
            assert addr == entry["addr"]
            # The searched address is one of chip i's two stride-2 slots.
            assert entry["addr"] in (
                entry["chip"] * ADDR_INTERVAL,
                entry["chip"] * ADDR_INTERVAL + 1,
            )
            assert core < cs.LANE_BIG_CORES
            # T4c: zero out-of-range chip indices on a clean run.
            assert chip < 8

    def test_wire_frames_carry_the_ledgered_nonces(self):
        # Frame-level: what went on the wire parses back to the ledgered
        # nonce/job/small_core and decodes to the ledger chip (the exact
        # bytes the daemon's parse_bm1362_serial_nonce will see).
        chain = _addressed_chain(6, hw_error_injection=False)
        fields = _fields(24)
        responses = chain.dispatch_job(fields)
        assert len(responses) == len(chain.nonce_ledger)
        for frame, entry in zip(responses, chain.nonce_ledger):
            parsed = wire.parse_nonce_response(frame)
            assert parsed.is_job_response
            assert parsed.nonce == entry["nonce"]
            assert parsed.small_core == entry["small_core"]
            assert parsed.small_core == entry["nonce"] & 0x0F
            # Echo transform: the chip returns bits [6:3] of the sent id;
            # the daemon's (result & 0xF0) >> 1 reconstructs them as the
            # slot id (== sent id for ids that fit the 7-bit echo space).
            assert parsed.job_id == fields.job_id & 0x78
            chip, core, _ = cs.decode_nonce_attribution(parsed.nonce)
            assert (chip, core) == (entry["chip"], entry["big_core"])

    def test_lane_nonces_are_still_real_shares(self):
        # Tier honesty: switching to lane-true emission did not fake any
        # share — every returned nonce independently meets the target.
        target = ne.target_from_difficulty(DIFFICULTY)
        chain = _addressed_chain(4, hw_error_injection=False)
        fields = _fields(24)
        prefix = fields.header_prefix()
        responses = chain.dispatch_job(fields)
        assert responses
        for frame in responses:
            parsed = wire.parse_nonce_response(frame)
            header80 = prefix + struct.pack("<I", parsed.nonce)
            digest = hashlib.sha256(hashlib.sha256(header80).digest()).digest()
            assert int.from_bytes(digest, "little") <= target


class TestCoverage126:
    """T4b — over several jobs, all 126 chip slots populate (loose
    chi-square guard against a wrong bit position/shift, which would
    cluster or clip the decoded indices)."""

    def test_all_126_slots_populate_within_loose_chi_square(self):
        chain = _addressed_chain(
            NOMINAL_CHIPS, hw_error_injection=False, rng_seed=0xA1_E6
        )
        counts = [0] * NOMINAL_CHIPS
        for job_id in (24, 40, 56):
            responses = chain.dispatch_job(_fields(job_id))
            assert responses
            for frame in responses:
                parsed = wire.parse_nonce_response(frame)
                chip, _, _ = cs.decode_nonce_attribution(parsed.nonce)
                assert 0 <= chip < NOMINAL_CHIPS
                counts[chip] += 1
        # Every slot saw at least one attributed nonce.
        missing = [i for i, c in enumerate(counts) if c == 0]
        assert not missing, f"slots never attributed: {missing}"
        # Loose chi-square vs uniform expectation (df = 125): a bit-position
        # error would concentrate the mass on a power-of-two subset instead
        # of spreading it across the ladder.
        total = sum(counts)
        expected = total / NOMINAL_CHIPS
        chi2 = sum((c - expected) ** 2 / expected for c in counts)
        assert chi2 < 3.0 * (NOMINAL_CHIPS - 1), (
            f"decoded chip distribution too lopsided for the division law: "
            f"chi2={chi2:.1f} (bound {3.0 * (NOMINAL_CHIPS - 1):.0f})"
        )


class TestGeometryAwareCorruption:
    """T3/T4d — free-bits corruption attributes to the TRUE chip and raises
    per-chip errors ONLY there; field corruption misattributes exactly as
    the ledger predicts."""

    def test_bad_hw_error_mode_is_refused(self):
        with pytest.raises(ValueError):
            cs.SimChain(n_chips=2, hw_error_mode="nonsense")

    def test_free_bit_corruption_stays_on_true_chip(self):
        # Fault chips: every returned nonce corrupted. Neighbors: never.
        chain = _addressed_chain(8, hw_error_injection=True, rng_seed=0xE6_01)
        fault = {2, 6}
        for i, chip in enumerate(chain.chips):
            # Deterministic override: the sigmoid stays for real runs; here
            # we pin the injection geometry exactly (1.0 fault / 0.0 clean).
            chip.error_rate = (lambda t: 1.0) if i in fault else (lambda t: 0.0)
        for job_id in (24, 40, 56, 72, 88, 104):
            responses = chain.dispatch_job(_fields(job_id))
            assert responses
        clean_chips = set(range(8)) - fault
        per_chip_err = {i: 0 for i in range(8)}
        per_chip_ok = {i: 0 for i in range(8)}
        for entry in chain.nonce_ledger:
            chip, core, _ = cs.decode_nonce_attribution(entry["nonce"])
            assert chip == entry["chip"], (
                "free-bits corruption must NOT move the decoded chip"
            )
            if entry["corrupted"] == "free":
                assert entry["chip"] in fault
                per_chip_err[entry["chip"]] += 1
            else:
                per_chip_ok[entry["chip"]] += 1
        # Errors rise ONLY on the injected chips; neighbors stay clean —
        # the exact observable the autotuner's TABS binary search consumes.
        assert all(per_chip_err[c] > 0 for c in fault)
        assert all(per_chip_err[c] == 0 for c in clean_chips)
        assert all(per_chip_ok[c] > 0 for c in clean_chips)
        # Corrupted nonces no longer meet the target (daemon-side they fail
        # validate_full_header -> per-chip HW error at the TRUE chip).
        target = chain.share_target
        for entry in chain.nonce_ledger:
            if entry["corrupted"] == "free":
                header = chain.jobs[entry["job_id"]][1] + struct.pack(
                    "<I", entry["nonce"]
                )
                digest = hashlib.sha256(hashlib.sha256(header).digest()).digest()
                assert int.from_bytes(digest, "little") > target

    def test_field_corruption_misattributes_as_ledger_predicts(self):
        # Explicit field injection: undoing the corruption must recover the
        # TRUE chip (proof the mask is what moved the decode), and the
        # corrupted decode either lands on a foreign bin or out of range —
        # never silently on the true chip.
        chain = _addressed_chain(
            8, hw_error_injection=True, hw_error_mode="field", rng_seed=0xE6_02
        )
        fault = {3}
        for i, chip in enumerate(chain.chips):
            chip.error_rate = (lambda t: 1.0) if i in fault else (lambda t: 0.0)
        for job_id in (24, 40, 56, 72):
            responses = chain.dispatch_job(_fields(job_id))
            assert responses
        saw_field_corruption = 0
        for entry in chain.nonce_ledger:
            if entry["corrupted"] == "field":
                saw_field_corruption += 1
                assert entry["chip"] in fault
                # Undoing the corruption recovers the true chip decode.
                true_chip, true_core, _ = cs.decode_nonce_attribution(
                    entry["nonce"] ^ cs.HW_ERR_FIELD_MASK
                )
                assert true_chip == entry["chip"]
                assert true_core == entry["big_core"]
                # The corrupted decode NEVER lands back on the true chip
                # (the BE-space mask flips chip-field bits {0,1,3,6} — an
                # XOR, so the field provably changes): the daemon counts a
                # chain-level HW error (out of range) or misattributes to a
                # foreign bin, exactly as T3(b) predicts.
                obs_chip, _, _ = cs.decode_nonce_attribution(entry["nonce"])
                assert obs_chip != entry["chip"]
            else:
                assert entry["chip"] not in fault
        assert saw_field_corruption > 0
