"""Chain-server tests: the full mini-loop, host-side.

The loop: connect over localhost TCP -> ChainInactive -> SetAddress ladder
-> GetAddress roster (unique parseable responses) -> register writes (PLL /
TicketMask / FastUART baud ladder) -> dispatch a job frame -> the chain
finds a REAL valid share (low target) -> the nonce response parses -> the
share meets the target when sha256d is recomputed independently.

G-invariant spirit: a dedicated test asserts no code path opens real device
files (/dev/*, Windows device namespaces) during a live session.

License: GPL-3.0 (DCENT_OS emu-twin).
Fund: https://d-central.tech/fund/
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import random
import socket
import struct
import threading
import time

import pytest

import chain_server as cs
import nonce_engine as ne
import physics as phys
import protocol as wire

# J5 (wave 8, B5 fast-test profile): DCENT_TWIN_FAST=1 opts into a faster
# LOCAL test profile. Default values are the full-fidelity path and are
# UNCHANGED. The fast profile only eases deterministic WAIT/DIFFICULTY
# parameters — every assertion (independent sha256d share recompute, parse
# pacing, staleness accounting) still runs and still pins the same invariants:
#   * DIFFICULTY 2e-5 -> 2e-6: 10x easier target (SMALLER difficulty =
#     bigger target — see nonce_engine.target_from_difficulty), so each
#     chip's bounded window contains a hit with near-certainty and the pure
#     search ends sooner. Shares are still REAL nonces that independently
#     recompute below the (easier) target — same evidence class, weaker
#     filter.
#   * response-read timeouts 15 s -> 2.5 s first / 0.5 s grace: dispatch_job
#     computes ALL of a job's responses before the session writes them in
#     ONE sendall batch, so once the first response frame arrives the rest
#     are already in the socket buffer; a 15 s per-chip read only ever
#     burned wall clock on the (deterministic) chip-3 window miss
#     (measured: 15.0 of the test's 16.2 s was read-timeout, not search).
#   * H1 paced-parse rate 4.0 -> 16.0 frames/s: the burst still parses an
#     order of magnitude slower than it is received (the pinned property).
TWIN_FAST = os.environ.get("DCENT_TWIN_FAST") == "1"

N_CHIPS = 4
DIFFICULTY = 2e-6 if TWIN_FAST else 2e-5   # low target: found-share rate, not terahash
MAX_NONCES = 1 << 18       # bounded per-chip window (~1-2 s Python)
# Per-chip response-read timeouts for the mini mining loop (see J5 note above).
READ_FIRST_TIMEOUT = 2.5 if TWIN_FAST else 15.0
READ_GRACE_TIMEOUT = 0.5 if TWIN_FAST else 15.0


def _fields(job_id: int = 24) -> wire.JobFields:
    rng = random.Random(0xD1CE + job_id)
    return wire.JobFields(
        job_id=job_id,
        num_midstates=1,
        starting_nonce=0,
        nbits=0x1D00_FFFF,
        ntime=0x6802_AB6E,
        merkle_root=bytes(rng.randrange(256) for _ in range(32)),
        prev_block_hash=bytes(rng.randrange(256) for _ in range(32)),
        version=0x2000_0000,
    )


class Client:
    """Tiny test client: send frames, read exact-size responses."""

    def __init__(self, port: int) -> None:
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=30)
        self.buf = bytearray()

    def send(self, data: bytes) -> None:
        self.sock.sendall(data)

    def read(self, n: int, timeout: float = 10.0) -> bytes:
        """Read up to n bytes; returns short on timeout/close (never raises
        on timeout so 'no response' cases are testable)."""
        deadline = time.monotonic() + timeout
        while len(self.buf) < n and time.monotonic() < deadline:
            remaining = max(0.05, deadline - time.monotonic())
            self.sock.settimeout(remaining)
            try:
                chunk = self.sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def close(self) -> None:
        self.sock.close()


@pytest.fixture()
def server():
    chain = cs.SimChain(
        n_chips=N_CHIPS,
        difficulty=DIFFICULTY,
        max_nonces_per_job=MAX_NONCES,
        hw_error_injection=False,  # happy path; injection has its own test
    )
    srv = cs.ChainServer(chain, host="127.0.0.1", port=0)
    srv.start()
    try:
        yield srv
    finally:
        srv.close()


class TestEnumeration:
    def test_inactive_ladder_getaddress_roster(self, server):
        client = Client(server.port)
        try:
            # 1. ChainInactive broadcast: no responses, addresses wiped
            client.send(wire.chain_inactive_frame())
            # 2. SetAddress ladder: stride 2, first un-addressed chip claims
            for i in range(N_CHIPS):
                client.send(wire.set_chip_address_frame(i * 2))
            # 3. GetAddress broadcast: every chip answers, in chain order
            client.send(wire.get_address_frame())
            seen = []
            for _ in range(N_CHIPS):
                frame = client.read(wire.BM136X_RESPONSE_WIRE_BYTES)
                parsed = wire.parse_register_response(frame)
                seen.append(parsed.responder_address)
                assert parsed.chip_id == wire.BM1362_CHIP_ID
                assert parsed.core_count_encoding == 0x03
                assert parsed.reg == wire.REG_CHIP_ADDRESS
                assert parsed.register_value == (
                    (wire.BM1362_CHIP_ID << 16) | (0x03 << 8)
                    | parsed.responder_address
                )
            assert seen == [0, 2, 4, 6]
        finally:
            client.close()

    def test_inactive_resets_addresses(self, server):
        client = Client(server.port)
        try:
            client.send(wire.chain_inactive_frame())
            for i in range(N_CHIPS):
                client.send(wire.set_chip_address_frame(i * 2))
            client.send(wire.chain_inactive_frame())
            client.send(wire.get_address_frame())
            # nothing answers until re-addressed: short read window
            assert client.read(1, timeout=0.5) == b""
        finally:
            client.close()

    def test_ladder_is_serialized_first_unassigned_claims(self, server):
        chain = server.chain
        chain.chain_inactive()
        assert chain.set_chip_address(0)
        assert chain.set_chip_address(2)
        assert [c.address for c in chain.chips[:2]] == [0, 2]
        # extras beyond chip count return False
        for i in range(N_CHIPS):
            chain.set_chip_address(i)
        assert not chain.set_chip_address(0xFE)


class TestRegistersAndBaud:
    def test_pll_write_reflected_in_readback_and_freq(self, server):
        client = Client(server.port)
        try:
            client.send(wire.chain_inactive_frame())
            for i in range(N_CHIPS):
                client.send(wire.set_chip_address_frame(i * 2))
            # nameplate PLL: FBDIV=218, REFDIV=1, postdiv 0x41 -> 545 MHz
            reg_545 = (0x40 << 24) | (218 << 16) | (0x01 << 8) | 0x41
            client.send(
                wire.broadcast_write_frame(wire.REG_PLL0, reg_545)
            )
            client.send(wire.single_read_frame(2, wire.REG_PLL0))
            frame = client.read(wire.BM136X_RESPONSE_WIRE_BYTES)
            parsed = wire.parse_register_response(frame)
            assert parsed.responder_address == 2
            assert parsed.register_value == reg_545
            assert server.chain.chips[1].freq_mhz == 545.0
        finally:
            client.close()

    def test_fastuart_baud_ladder(self, server):
        chain = server.chain
        chain.chain_inactive()
        for i in range(N_CHIPS):
            chain.set_chip_address(i * 2)
        assert chain.baud == wire.DEFAULT_BAUD
        chain.broadcast_write(
            wire.REG_FAST_UART_CONFIG, wire.FAST_UART_CONFIG_VALUE
        )
        assert chain.baud == wire.OPERATIONAL_BAUD
        chain.broadcast_write(wire.REG_FAST_UART_CONFIG, 0)
        assert chain.baud == wire.DEFAULT_BAUD

    def test_ticket_mask_broadcast_writes_all_chips(self, server):
        chain = server.chain
        chain.chain_inactive()
        for i in range(N_CHIPS):
            chain.set_chip_address(i * 2)
        chain.broadcast_write(wire.REG_TICKET_MASK, 0x1FF)
        for chip in chain.assigned_chips():
            assert chip.registers[wire.REG_TICKET_MASK] == 0x1FF


class TestMiniMiningLoop:
    def test_dispatch_job_returns_real_share_that_meets_target(self, server):
        client = Client(server.port)
        try:
            # admission flow
            client.send(wire.chain_inactive_frame())
            for i in range(N_CHIPS):
                client.send(wire.set_chip_address_frame(i * 2))
            # job dispatch (direct form, deterministic fields)
            fields = _fields(job_id=24)
            client.send(wire.build_job_frame(fields))
            target = ne.target_from_difficulty(DIFFICULTY)
            got_any = False
            # one 11-byte response per searching chip that found a share;
            # all of a job's responses are computed before ANY is written
            # (dispatch_job returns the full list, the session sends one
            # batch), so after the first frame arrives a short grace window
            # is sufficient (J5: the default profile keeps 15 s for every
            # read — identical wait behaviour to the pre-wave-8 test).
            read_timeout = READ_FIRST_TIMEOUT
            for _ in range(N_CHIPS):
                frame = client.read(
                    wire.BM136X_RESPONSE_WIRE_BYTES, timeout=read_timeout
                )
                if len(frame) < wire.BM136X_RESPONSE_WIRE_BYTES:
                    break
                read_timeout = READ_GRACE_TIMEOUT
                parsed = wire.parse_nonce_response(frame)
                assert parsed.is_job_response
                assert parsed.job_id == 24  # JOB_ID_INCREMENT ladder echo
                # INDEPENDENT recompute: full header, plain hashlib
                header80 = fields.header_prefix() + struct.pack(
                    "<I", parsed.nonce
                )
                digest = hashlib.sha256(
                    hashlib.sha256(header80).digest()
                ).digest()
                le = int.from_bytes(digest, "little")
                assert le <= target, (
                    f"nonce {parsed.nonce:#x} does not meet the target"
                )
                got_any = True
            assert got_any, "no searching chip found a share in the window"
        finally:
            client.close()

    def test_job_id_echo_ladder(self, server):
        # JOB_ID_INCREMENT=24 keeps the [6:3] echo unique within 16 dispatches
        chain = server.chain
        chain.chain_inactive()
        for i in range(N_CHIPS):
            chain.set_chip_address(i * 2)
        for step in range(4):
            job_id = (step * wire.JOB_ID_INCREMENT) & wire.JOB_ID_MASK
            fields = _fields(job_id=job_id)
            responses = chain.dispatch_job(fields)
            assert responses, "expected at least one share response"
            for frame in responses:
                parsed = wire.parse_nonce_response(frame)
                assert parsed.job_id == job_id


class TestHwErrorInjection:
    def test_chip_past_its_cliff_returns_failing_nonce(self):
        # bins with the cliff far BELOW the operating point -> error ~1 ->
        # every returned nonce fails daemon-side validation
        bins = [
            phys.ChipBin(
                "weak", 0.8, 400.0, 0.5, "[DCENT-MODEL] weak bin test"
            )
        ]
        chain = cs.SimChain(
            n_chips=2,
            difficulty=DIFFICULTY,
            max_nonces_per_job=MAX_NONCES,
            bins=bins,
            hw_error_injection=True,
        )
        chain.chain_inactive()
        for i in range(2):
            chain.set_chip_address(i * 2)
        chain.broadcast_write(
            wire.REG_PLL0, (0x40 << 24) | (218 << 16) | (0x01 << 8) | 0x41
        )
        assert chain.chips[0].freq_mhz == 545.0
        responses = chain.dispatch_job(_fields(job_id=0))
        assert responses
        target = ne.target_from_difficulty(DIFFICULTY)
        prefix = _fields(job_id=0).header_prefix()
        saw_corrupt = False
        for frame in responses:
            parsed = wire.parse_nonce_response(frame)
            header80 = prefix + struct.pack("<I", parsed.nonce)
            digest = hashlib.sha256(
                hashlib.sha256(header80).digest()
            ).digest()
            if int.from_bytes(digest, "little") > target:
                saw_corrupt = True
        assert saw_corrupt, "weak-bin chip must inject HW errors"
        assert sum(c.hw_errors_injected for c in chain.chips) >= 1

    def test_healthy_chip_errors_stay_rare(self, server):
        # nameplate bins: cliff ~560+/-6 MHz vs 545 MHz operation on a cool
        # die -> error rate ~1e-3 or less per share
        chain = server.chain
        rate = chain.chips[0].error_rate(chain.chip_die_temps()[0])
        assert rate < 1e-3


class TestStatusAndConfig:
    def test_status_reports_model_outputs_with_tier_label(self, server):
        status = server.chain.status()
        assert status["n_chips"] == N_CHIPS
        assert status["assigned"] == 0
        assert status["baud"] == wire.DEFAULT_BAUD
        assert "T1-sim" in status["tier"]

    def test_set_rail(self, server):
        server.chain.set_rail(12.45)
        assert server.chain.rail_v == 12.45
        with pytest.raises(ValueError):
            server.chain.set_rail(0)

    def test_loopback_only_policy(self):
        chain = cs.SimChain(n_chips=1)
        with pytest.raises(ValueError):
            cs.ChainServer(chain, host="0.0.0.0", port=0)


class TestGInvariantNoDevices:
    """G-spirit: the emulator must never open a real device file."""

    def test_guard_path_rejects_device_namespaces(self):
        for bad in (
            "/dev/ttyS2",
            "/dev/i2c-1",
            "/dev/mem",
            "\\\\.\\COM3",
            "\\\\?\\Volume{...}",
        ):
            with pytest.raises(PermissionError):
                cs._guard_path(bad)

    def test_guard_path_allows_normal_files(self, tmp_path):
        ok = str(tmp_path / "status.log")
        assert cs._guard_path(ok) == ok

    def test_status_log_opens_through_guard(self, tmp_path):
        log_path = tmp_path / "emu-status.log"
        handle = cs.open_status_log(str(log_path))
        try:
            assert handle is not None
            handle.write("ok\n")
        finally:
            handle.close()
        assert log_path.read_text(encoding="utf-8") == "ok\n"
        assert cs.open_status_log(None) is None

    def test_live_session_never_opens_device_files(self, server, monkeypatch):
        """Run a full enumeration session with builtins.open patched to
        explode on any device-like path — proving no code path touches
        real hardware."""
        import builtins
        import re

        real_open = builtins.open

        def guarded_open(file, *args, **kwargs):
            name = str(file).replace("\\", "/").lower()
            if name.startswith(("/dev/", "//./", "//?/")) or re.match(
                r"^com\d", name
            ):
                raise AssertionError(f"device path opened: {file!r}")
            return real_open(file, *args, **kwargs)

        monkeypatch.setattr(builtins, "open", guarded_open)
        client = Client(server.port)
        try:
            client.send(wire.chain_inactive_frame())
            for i in range(N_CHIPS):
                client.send(wire.set_chip_address_frame(i * 2))
            client.send(wire.get_address_frame())
            for _ in range(N_CHIPS):
                frame = client.read(wire.BM136X_RESPONSE_WIRE_BYTES)
                assert wire.parse_register_response(frame).chip_id == 0x1362
        finally:
            client.close()


class TestResync:
    def test_idle_padding_and_garbage_are_skipped(self, server):
        client = Client(server.port)
        try:
            client.send(b"\x00\x00\xFF\x13")  # idle + garbage
            client.send(wire.chain_inactive_frame())
            for i in range(N_CHIPS):
                client.send(wire.set_chip_address_frame(i * 2))
            client.send(wire.get_address_frame())
            expected = N_CHIPS * wire.BM136X_RESPONSE_WIRE_BYTES
            frames = client.read(expected, timeout=15.0)
            assert len(frames) == expected
            for i in range(N_CHIPS):
                parsed = wire.parse_register_response(
                    frames[
                        i * 11 : (i + 1) * 11
                    ]
                )
                assert parsed.responder_address == i * 2
        finally:
            client.close()


class TestF9Scheduling:
    """Wave-6d F9 scheduling: stale-work skip, exact-frame dedupe, bounded
    job ring, and scan-pool equivalence.  Protocol/physics semantics are
    unchanged — these pin the SCHEDULING only."""

    def _session_pair(self, chain):
        """socketpair + background run_chain_session; returns (peer, stop)."""
        a, b = socket.socketpair()
        stop = threading.Event()
        threading.Thread(
            target=cs.run_chain_session, args=(chain, b, stop), daemon=True
        ).start()
        return a, stop

    def _wait_counters(self, chain, predicate, timeout=10.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate(chain.scan_stats):
                return True
            time.sleep(0.05)
        return predicate(chain.scan_stats)

    def test_stale_works_are_skipped_newest_first(self):
        # > STALE_AFTER_NEWER newer dispatches of the same job id make an
        # older work provably dead daemon-side (32-deep per-id history):
        # the session layer must search only the newest window.
        chain = cs.SimChain(
            n_chips=2,
            difficulty=1e12,      # target ~0: no hits, search is cheap
            max_nonces_per_job=4,
            hw_error_injection=False,
        )
        chain.chain_inactive()
        for i in range(2):
            chain.set_chip_address(i * 2)
        n = cs.STALE_AFTER_NEWER + 6
        frames = b"".join(
            wire.build_job_frame(_fields(job_id=8)) for _ in range(n)
        )
        peer, stop = self._session_pair(chain)
        try:
            peer.sendall(frames)
            ok = self._wait_counters(
                chain,
                lambda s: s["jobs_deduped"] >= n - 1,
            )
            # identical frames dedupe to ONE distinct work (jobs_seen counts
            # distinct works; duplicates neither advance the staleness clock
            # nor trigger a search)
            stats = chain.scan_stats
            assert stats["jobs_seen"] == 1
            assert stats["jobs_deduped"] == n - 1
            assert stats["jobs_searched"] == 1
            assert stats["jobs_skipped_stale"] == 0
        finally:
            stop.set()
            peer.close()

    def test_distinct_stale_works_skipped(self):
        chain = cs.SimChain(
            n_chips=1,
            difficulty=1e12,
            max_nonces_per_job=2,
            hw_error_injection=False,
        )
        chain.chain_inactive()
        chain.set_chip_address(0)
        n = cs.STALE_AFTER_NEWER + 6
        # DISTINCT works for one job id (unique merkle each, like the real
        # daemon's per-frame extranonce refresh)
        out = bytearray()
        for k in range(n):
            f = _fields(job_id=16)
            f.merkle_root = bytes([k] * 32)
            out += wire.build_job_frame(f)
        peer, stop = self._session_pair(chain)
        try:
            peer.sendall(bytes(out))
            self._wait_counters(
                chain, lambda s: s["jobs_seen"] >= n
            )
            time.sleep(0.3)
            stats = chain.scan_stats
            # newest-first: the oldest 6+ works are beyond the staleness
            # horizon and must be skipped; newest STALE_AFTER_NEWER-1... the
            # batch is parsed whole, so only works with < STALE_AFTER_NEWER
            # newer siblings get searched
            assert stats["jobs_skipped_stale"] >= 6
            assert stats["jobs_searched"] == n - stats["jobs_skipped_stale"]
        finally:
            stop.set()
            peer.close()

    def test_work_seq_and_staleness_unit(self):
        chain = cs.SimChain(n_chips=1)
        with chain.lock:
            s0 = chain.note_work(24)
            for _ in range(cs.STALE_AFTER_NEWER - 1):
                chain.note_work(24)
        assert not chain.work_is_stale(24, s0)
        with chain.lock:
            chain.note_work(24)
        assert chain.work_is_stale(24, s0)
        assert not chain.work_is_stale(24, s0 + cs.STALE_AFTER_NEWER)

    def test_old_epoch_works_dropped_on_clean_job(self):
        # The daemon flushes its work history on every clean stratum job
        # (new prev_block_hash).  When a work of a NEW epoch arrives, every
        # QUEUED work of the old epoch is provably dead daemon-side and must
        # be dropped, not searched (r9b nonce #1 died exactly this way).
        chain = cs.SimChain(
            n_chips=1,
            difficulty=1e12,
            max_nonces_per_job=2,
            hw_error_injection=False,
        )
        chain.chain_inactive()
        chain.set_chip_address(0)
        out = bytearray()
        n_old, n_new = 5, 3
        for k in range(n_old):
            f = _fields(job_id=8)
            f.merkle_root = bytes([k] * 32)
            f.prev_block_hash = bytes([0xAA] * 32)
            out += wire.build_job_frame(f)
        for k in range(n_new):
            f = _fields(job_id=16)
            f.merkle_root = bytes([0x40 + k] * 32)
            f.prev_block_hash = bytes([0xBB] * 32)
            out += wire.build_job_frame(f)
        peer, stop = self._session_pair(chain)
        try:
            peer.sendall(bytes(out))
            self._wait_counters(
                chain, lambda s: s["jobs_seen"] >= n_old + n_new
            )
            time.sleep(0.3)
            stats = chain.scan_stats
            # the first new-epoch work flushes every queued old-epoch work
            assert stats["jobs_dropped_flush"] == n_old
            # only same-epoch (new) works are ever searched
            assert stats["jobs_searched"] <= n_new
        finally:
            stop.set()
            peer.close()

    def test_jobs_ring_is_bounded(self):
        chain = cs.SimChain(
            n_chips=1,
            difficulty=1e12,
            max_nonces_per_job=1,
            hw_error_injection=False,
        )
        chain.jobs_ring_cap = 4
        chain.chain_inactive()
        chain.set_chip_address(0)
        for k in range(10):
            f = _fields(job_id=k)
            f.merkle_root = bytes([k] * 32)
            chain.dispatch_job(f)
        assert len(chain.jobs) <= 4

    def test_scan_pool_matches_inline_target_semantics(self):
        # The optional multiprocess pool must return the SAME class of
        # result as the inline path: nonces that genuinely meet the target.
        target = ne.target_from_difficulty(DIFFICULTY)
        chain = cs.SimChain(
            n_chips=2,
            difficulty=DIFFICULTY,
            max_nonces_per_job=MAX_NONCES,
            hw_error_injection=False,
        )
        chain.chain_inactive()
        for i in range(2):
            chain.set_chip_address(i * 2)
        chain.attach_scan_pool(2, chunk_nonces=4096)
        try:
            fields = _fields(job_id=24)
            prefix = fields.header_prefix()
            responses = chain.dispatch_job(fields)
            assert responses, "pool path must still find real shares"
            for frame in responses:
                parsed = wire.parse_nonce_response(frame)
                header80 = prefix + struct.pack("<I", parsed.nonce)
                digest = hashlib.sha256(
                    hashlib.sha256(header80).digest()
                ).digest()
                assert int.from_bytes(digest, "little") <= target
        finally:
            chain.close_scan_pool()


class TestH1GoldenPath:
    """Wave-7 H1 golden path (C7-F1 BOTH legs): (a) the r9e kernel-drained
    regime — receive uncapped, job-frame PARSE paced, oldest-backlog trim;
    (b) the receive-time staleness clock via job-id peek.  These pin the
    SCHEDULING/CLOCK only; protocol and search semantics are unchanged."""

    def _chain(self, n=1):
        chain = cs.SimChain(
            n_chips=n,
            difficulty=1e12,      # target ~0: no hits, search is cheap
            max_nonces_per_job=2,
            hw_error_injection=False,
        )
        chain.chain_inactive()
        for i in range(n):
            chain.set_chip_address(i * 2)
        return chain

    def _session_pair(self, chain):
        """socketpair + background run_chain_session; returns (peer, stop)."""
        a, b = socket.socketpair()
        stop = threading.Event()
        threading.Thread(
            target=cs.run_chain_session, args=(chain, b, stop), daemon=True
        ).start()
        return a, stop

    def _wait_counters(self, chain, predicate, timeout=10.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate(chain.scan_stats):
                return True
            time.sleep(0.05)
        return predicate(chain.scan_stats)

    def _distinct_frames(self, job_id, n, prev_block=None):
        out = bytearray()
        for k in range(n):
            f = _fields(job_id=job_id)
            f.merkle_root = bytes([k] * 32)
            if prev_block is not None:
                f.prev_block_hash = prev_block
            out += wire.build_job_frame(f)
        return bytes(out)

    def test_receive_clock_runs_ahead_of_paced_parse(self):
        # THE r9e-fix pin (leg b): under parse pacing the per-id staleness
        # clock must advance at RECEIVE time, not parse time.  r9e measured
        # a searched work that had 535 newer same-slot works sitting UNPARSED
        # in-bridge — a parse-advanced clock called it fresh and the search
        # was wasted on a provably-evicted work.  Here a one-shot burst of
        # STALE_AFTER_NEWER+6 distinct works for one id is received whole;
        # even before parse catches up, the oldest works must be classified
        # stale by the RECEIVE-time clock and never searched.
        chain = self._chain()
        # leg (a): heavily paced parse (J5 fast profile: 16/s — still an
        # order of magnitude slower than the one-burst receive above it)
        chain.parse_rate = 16.0 if TWIN_FAST else 4.0
        chain.peek_backlog_frames = 64
        n = cs.STALE_AFTER_NEWER + 6
        peer, stop = self._session_pair(chain)
        try:
            peer.sendall(self._distinct_frames(8, n))
            # receive-time clock advances immediately (long before the paced
            # parse consumes the burst)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                with chain.lock:
                    if chain.work_seq.get(8, 0) >= n:
                        break
                time.sleep(0.02)
            with chain.lock:
                rx = chain.work_seq.get(8, 0)
                seen = chain.scan_stats["jobs_seen"]
            assert rx == n, f"peek must count all {n} works at receive ({rx})"
            assert seen < n, "paced parse must lag the receive-time clock"
            # let the paced parse finish the burst
            ok = self._wait_counters(
                chain, lambda s: s["jobs_seen"] >= n, timeout=30.0
            )
            assert ok, "paced parse must eventually consume the burst"
            stats = chain.scan_stats
            # works with >= STALE_AFTER_NEWER newer received siblings are
            # provably evicted daemon-side: skipped, never searched
            assert stats["jobs_skipped_stale"] >= 6
            assert stats["jobs_searched"] == n - stats["jobs_skipped_stale"]
            assert stats["peek_desyncs"] == 0
        finally:
            stop.set()
            peer.close()

    def test_pacing_bounds_backlog_by_dropping_oldest(self):
        # leg (a): with parse paced far below the arrival rate, the unparsed
        # backlog is bounded by dropping the OLDEST complete job frames
        # (provably dead once the receive-time clock passed them); command
        # frames interleaved among them are NEVER dropped.
        chain = self._chain()
        chain.parse_rate = 6.0
        chain.peek_backlog_frames = 8
        peer, stop = self._session_pair(chain)
        try:
            # 40 job frames + one cmd frame mid-stream, in one burst
            burst = bytearray()
            burst += self._distinct_frames(8, 20)
            burst += wire.get_address_frame()
            burst += self._distinct_frames(16, 20)
            peer.sendall(bytes(burst))
            ok = self._wait_counters(
                chain,
                lambda s: s["jobs_dropped_backlog"] >= 4,
                timeout=20.0,
            )
            assert ok, "backlog trim must drop the oldest job frames"
            # the interleaved command was answered (never trimmed away)
            peer.settimeout(10.0)
            got = b""
            deadline = time.monotonic() + 10.0
            while len(got) < 11 and time.monotonic() < deadline:
                try:
                    got += peer.recv(4096)
                except socket.timeout:
                    break
            assert len(got) >= 11, "cmd responses must survive the trim"
            resp = wire.parse_register_response(got[:11])
            assert resp.reg == wire.REG_CHIP_ADDRESS
            stats = chain.scan_stats
            # receive clock counted every distinct job frame, dropped or not
            with chain.lock:
                total_rx = (
                    chain.work_seq.get(8, 0) + chain.work_seq.get(16, 0)
                )
            assert total_rx == 40
            assert stats["frames_cmd"] == 1
            assert stats["peek_desyncs"] == 0
        finally:
            stop.set()
            peer.close()

    def test_dedupe_does_not_advance_receive_clock(self):
        # byte-identical re-sends dedupe at RECEIVE time as well: the per-id
        # clock must not advance for them (same semantics as the pre-peek
        # parse path; a re-scan could only re-return the same nonce).
        chain = self._chain()
        peer, stop = self._session_pair(chain)
        try:
            frame = wire.build_job_frame(_fields(job_id=8))
            peer.sendall(frame * 5)
            self._wait_counters(
                chain, lambda s: s["jobs_deduped"] >= 4, timeout=10.0
            )
            with chain.lock:
                assert chain.work_seq.get(8, 0) == 1
                assert chain.scan_stats["jobs_rx_peeked"] == 1
                assert chain.scan_stats["jobs_seen"] == 1
            assert chain.scan_stats["peek_desyncs"] == 0
        finally:
            stop.set()
            peer.close()

    def test_peek_and_note_share_one_clock(self):
        # peek_note_work advances the same sequence note_work reads; only
        # the counter differs (jobs_rx_peeked vs jobs_seen).
        chain = cs.SimChain(n_chips=1)
        with chain.lock:
            s1 = chain.peek_note_work(24)
            s2 = chain.note_work(24)
            s3 = chain.peek_note_work(24)
        assert (s1, s2, s3) == (1, 2, 3)
        assert chain.scan_stats["jobs_rx_peeked"] == 2
        assert chain.scan_stats["jobs_seen"] == 1
        assert chain.work_is_stale(24, 1) is False
        with chain.lock:
            for _ in range(cs.STALE_AFTER_NEWER):
                chain.peek_note_work(24)
        assert chain.work_is_stale(24, 1) is True

    def test_unpaced_session_reports_like_legacy(self):
        # parse_rate=0 (default): receive==parse order, so the peek layer is
        # transparent — every distinct received work is parsed, counted once,
        # and searchable while fresh; nothing is trimmed.
        chain = self._chain()
        peer, stop = self._session_pair(chain)
        try:
            peer.sendall(self._distinct_frames(24, 3))
            ok = self._wait_counters(
                chain, lambda s: s["jobs_seen"] >= 3, timeout=10.0
            )
            assert ok
            time.sleep(0.2)
            stats = chain.scan_stats
            assert stats["jobs_rx_peeked"] == 3
            assert stats["jobs_searched"] == 3
            assert stats["jobs_dropped_backlog"] == 0
            assert stats["jobs_skipped_stale"] == 0
            assert stats["peek_desyncs"] == 0
        finally:
            stop.set()
            peer.close()

@pytest.mark.parametrize("workers", [0, 2])
def test_vbits_wire_reply_hashes_the_rolled_job(workers):
    chain = cs.SimChain(n_chips=1, difficulty=1e-7, max_nonces_per_job=1 << 16,
                        hw_error_injection=False)
    chain.chain_inactive()
    chain.set_chip_address(0)
    chain.attach_scan_pool(workers)
    try:
        for job_id, mask in ((24, 0x20), (152, 0)):
            command = wire.broadcast_write_frame(wire.REG_VERSION_MASK, 0x90000000 | mask)
            cs.route_command(chain, wire.parse_cmd_frame(command))
            fields = _fields(job_id)
            frames = chain.dispatch_job(fields)
            assert frames
            for frame in frames:
                assert int.from_bytes(frame[8:10], "big") == mask
                nonce = wire.parse_nonce_response(frame).nonce
                header = (struct.pack("<I", fields.version | (mask << 13)) + fields.prev_block_hash
                          + fields.merkle_root + struct.pack("<III", fields.ntime, fields.nbits, nonce))
                digest = hashlib.sha256(hashlib.sha256(header).digest()).digest()
                assert int.from_bytes(digest, "little") <= chain.share_target
                assert chain.nonce_ledger[-1]["version_bits"] == mask
    finally:
        chain.close_scan_pool()


def test_factory_job_id_echo_matches_paired_capture():
    fixture = Path(__file__).resolve().parents[2] / "scripts/fixtures/mining_kat_vectors.json"
    pairs = json.loads(fixture.read_text())["bm1362_factory"]["pairs"]
    chain = cs.SimChain(n_chips=1, difficulty=1e-7, max_nonces_per_job=1 << 16,
                        hw_error_injection=False)
    chain.chain_inactive()
    chain.set_chip_address(0)
    for pair in pairs:
        tx, rx = bytes.fromhex(pair["tx"]), bytes.fromhex(pair["rx"])
        fields = wire.parse_job_frame(tx)
        frames = chain.dispatch_job(fields)
        assert frames and all(frame[7] & 0xf8 == rx[7] & 0xf8 for frame in frames)
        assert wire.build_job_frame(fields) == tx
        response = wire.parse_nonce_response(rx, job_length=tx[3])
        assert response.job_id == fields.job_id
        assert wire.crc5(rx[2:]) == 0
        assert wire.build_nonce_response(response.nonce, fields.job_id, response.version_bits_raw,
                                         response.midstate_idx, response.small_core, tx[3]) == rx
        header = fields.header_prefix(response.version_bits_raw) + rx[2:6]
        assert hashlib.sha256(hashlib.sha256(header).digest()).digest()[::-1].hex() == pair["display_hash"]
