"""BM1362 hashboard-chain emulator server: a chain of simulated chips behind
a TCP port that REALLY mines.

One `ChainServer` == one chain (one hashboard) on one TCP port.  It speaks
the BM13xx serial wire protocol (`protocol.py`, byte-true mirror of
`dcentrald-asic/src/protocol.rs` + the BM1362 builders), hosts N simulated
chips, registers per-chip addresses through the real admission flow
(ChainInactive -> SetAddress ladder -> GetAddress roster), accepts 88-byte
job frames, runs a REAL double-SHA256 nonce search (`nonce_engine.py`) for a
configurable subset of searching chips, and emits 11-byte BM1362 nonce
responses whose nonces genuinely meet the configured share target.

Per-chip state:
  - address (None until the SetAddress ladder assigns it; stride 2)
  - register file (ChipAddress, PLL0/1/3, TicketMask, MiscCtrl, FastUART...)
  - frequency (decoded from PLL0 writes via the BM1362 divider formula)
  - voltage-domain rail (board-level, set via set_rail / SETCONFIG hooks)
  - temperature (physics-driven: `physics.BoardThermalModel`)
  - silicon bin -> sigmoid HW-error cliff; when a chip is operating past its
    cliff, its returned nonces are corrupted with probability = error_rate
    (feeding daemon-side HW-error trackers/autotuner supervisors).

Safety invariants (G-spirit, enforced structurally):
  - The server ONLY opens listening TCP sockets on localhost (or a caller
    given host).  There is no code path that opens a device file: every
    filesystem-touching helper goes through `_guard_path()`, which refuses
    anything under /dev/ (POSIX) or a Windows device namespace.
  - No live hardware, no SSH, no non-localhost default binds.

Tier honesty: T1 sim / T2 twin evidence only; model outputs, not silicon
truth.  Reported hashrate/temperature/power are physics-model outputs — the
Python nonce-search rate is NOT a hashrate measurement.

Run (stdlib only, Python 3.9+):
    py -3 chain_server.py --chips 8 --port 40260 --difficulty 0.001

License: GPL-3.0 (DCENT_OS emu-twin).
Fund: https://d-central.tech/fund/
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import os
import random
import socket
import struct
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Deque, Dict, List, Optional, TextIO, Tuple

import nonce_engine
import physics
import protocol as wire

# ---------------------------------------------------------------------------
# F9 scheduling constants (wave 6d, 2026-10-08)
# ---------------------------------------------------------------------------

# The daemon-side truth this models: dcentrald-common
# serial_work_policy.rs DEFAULT_WORK_HISTORY_PER_ID = 32 — the daemon keeps a
# 32-deep work history per ECHOED JOB SLOT and validates a returned nonce
# NEWEST-FIRST against every entry (s19j_hybrid_mining.rs nonce_poll path).
# The echo transform ((id<<1)&0xF0)>>1 keeps only bits [6:3] of the sent id,
# so the daemon's 32 wire ids {0,8,...,248} collapse PAIRWISE (id, id+128)
# into 16 slots — each slot ring receives works at ~2x the per-id rate
# (PROVEN by r9d: a nonce returned under wire id 80 was found searching a
# work dispatched under id 208 — the same slot).  A work is provably evicted
# after 32 newer same-slot works; 12 newer dispatches of its OWN raw id
# (well under the ~16-deep effective per-id share of the slot ring) is the
# skip threshold, with margin for the return latency.
STALE_AFTER_NEWER = 12

# Bounded memory: cap the job-echo ring and the session-layer exact-frame
# dedupe ring (the F1 wire capture shows ~38 distinct works/s sustained; a
# few hundred entries cover the whole daemon history window).
JOBS_RING_CAP = 4096
DEDUPE_RING_CAP = 512

# F9 search scheduling: the session loop searches queued works in time
# budgeted slices of SEARCH_SLICE_S between receives, so the peer's socket
# is drained (and superseded works age into skip-stale) even mid-search —
# the daemon's DevmemUart never sees more than one slice of backlog.  The
# carryover queue itself is bounded by PENDING_CAP as a backstop (the
# steady-state live set is STALE_AFTER_NEWER x distinct ids ~ 768).
SEARCH_SLICE_S = 0.5
PENDING_CAP = 4096

# ---------------------------------------------------------------------------
# H1 golden-path constants (wave 7, 2026-10-08) — BOTH legs of F9's design
# (phase-c objective 1 as folded by C7-F1):
#   (a) the r9e kernel-drained regime: the socket is RECEIVED uncapped (the
#       kernel/chardev pipe stays drained; the daemon is never TCP-
#       backpressured, so its DevmemUart writer can never hit the r9f
#       6,934-timeout wedge), while the job-frame PARSE is paced
#       (PARSE_RATE_DEFAULT frames/s; 0 = uncapped legacy behavior) and the
#       unparsed byte backlog is bounded by dropping the OLDEST complete job
#       frames (PEEK_BACKLOG_FRAMES) — they are provably dead daemon-side
#       once the receive-time staleness clock has passed them.
#   (b) the receive-time staleness clock: the job-id byte of every received
#       job frame is PEEKED at receive time (before/independent of parse),
#       advancing the same per-id work sequence the stale-skip uses.  r9e
#       proved a parse-advanced clock LAGS the daemon's real dispatch state
#       under pacing (a searched work had 535 newer same-slot works unparsed
#       in-bridge); the peek couples the clock back to the wire.
# ---------------------------------------------------------------------------
PARSE_RATE_DEFAULT = 0.0     # job frames/s parsed (0 = uncapped: legacy)
PEEK_BACKLOG_FRAMES = 64     # unparsed job frames kept before oldest-trim
PEEK_FIFO_CAP = 4096         # hard backstop on peeked-not-yet-parsed entries

# ---------------------------------------------------------------------------
# G-spirit device-path guard: no code path may open a real device
# ---------------------------------------------------------------------------

_FORBIDDEN_PATH_PREFIXES = ("/dev/", "\\\\.\\", "\\\\?\\")  # POSIX + Win32 devices


def _guard_path(path: str) -> str:
    """Refuse any path that names a device special file (G-invariant).

    Every filesystem path this module opens (the optional status log) goes
    through here first.  The chain wire itself is TCP-only.
    """
    normalized = path.replace("\\", "/").lower()
    for prefix in _FORBIDDEN_PATH_PREFIXES:
        if normalized.startswith(prefix.replace("\\", "/").lower()):
            raise PermissionError(
                f"emu-twin chain server never touches real devices: {path!r}"
            )
    return path


def open_status_log(path: Optional[str]) -> Optional[TextIO]:
    """Open (through the device guard) an append-mode status log; None when
    no log was requested."""
    if path is None:
        return None
    return open(_guard_path(path), "a", encoding="utf-8")


# ---------------------------------------------------------------------------
# H1 receive-time staleness peek (golden-path leg b, wave 7)
# ---------------------------------------------------------------------------


class _WorkPeeker:
    """Receive-time job-id peeker: advances the staleness clock the moment
    job-frame BYTES arrive, not when they are parsed.

    Walks the SAME receive buffer with the SAME framing rules as the parse
    loop (preamble + size hint), one cursor ahead of it.  For every complete
    job frame it classifies exactly what the parse loop will later decide —
    CRC-bad, byte-identical duplicate, or a new work — and pushes one FIFO
    entry per frame so the parse loop can pop the receive-time facts for the
    frame it just consumed.  The dedupe ring lives HERE when the peeker is
    active (single ownership: the parse loop never touches it).

    Alignment guarantees used by tests + the desync fallback:
      - feed() only ever advances past COMPLETE frames using the identical
        boundary rules, so FIFO entries and parse consumption stay 1:1 in
        order; any residual mismatch (peek_desyncs counter) degrades the
        affected work to the legacy parse-time clock (note_work) — never a
        wrong-frame pairing.
    """

    __slots__ = ("chain", "pos", "fifo", "recent")

    def __init__(self, chain: "SimChain") -> None:
        self.chain = chain
        self.pos = 0                 # cursor into the shared receive buffer
        self.fifo: "Deque[Tuple[str, int, Optional[int], float]]" = deque()
        self.recent: Dict[bytes, None] = {}  # exact-frame dedupe ring

    # -- receive-side walk ---------------------------------------------------

    def feed(self, buf: bytearray) -> None:
        """Peek every complete job frame in `buf` past the cursor.  Cheap by
        design: no header-material decode, no search — one CRC16 + dict ops
        per job frame so the clock tracks the wire even under parse pacing."""
        chain = self.chain
        while self.pos < len(buf):
            b = buf[self.pos]
            if b == 0x00:                       # inter-frame UART idle padding
                self.pos += 1
                continue
            if b == 0x55 and len(buf) - self.pos == 1:
                break                            # lone preamble candidate: wait
            if buf[self.pos : self.pos + 2] != wire.CMD_PREAMBLE:
                # resync: skip to the next preamble, mirroring the parse
                # loop's resync WITHOUT consuming (parse owns deletion)
                idx = bytes(buf).find(wire.CMD_PREAMBLE, self.pos + 1)
                if idx < 0:
                    break                        # undecided until more bytes
                self.pos = idx
                continue
            size = wire.frame_size_hint(bytes(buf[self.pos : self.pos + 8]))
            if size is None or len(buf) - self.pos < size:
                break                            # incomplete frame: wait
            p = self.pos
            if buf[p + 2] & wire.TYPE_JOB:
                self._peek_job(buf, p)
                self.pos = p + wire.JOB_FRAME_WIRE_BYTES
            else:
                self.pos = p + size              # cmd frame: parse owns it
        if len(self.fifo) > PEEK_FIFO_CAP:
            # backstop only (trim keeps the FIFO far below this in the
            # paced regime; unpaced sessions never accumulate)
            self.trim(buf, 0)

    def _peek_job(self, buf: bytearray, p: int) -> None:
        """Classify one complete job frame at `p` and push its FIFO entry."""
        chain = self.chain
        hdr = buf[p + 2]
        if (
            hdr != wire.HDR_JOB_WRITE
            or buf[p + 3] not in wire.JOB_LEN_ACCEPTED
            or wire.crc16(bytes(buf[p + 2 : p + 86]))
            != (buf[p + 86] << 8) | buf[p + 87]
        ):
            # parse_job_frame will raise ProtocolError -> frame dropped
            self.fifo.append(("bad", -1, None, 0.0))
            return
        frame = bytes(buf[p : p + wire.JOB_FRAME_WIRE_BYTES])
        if frame in self.recent:
            # byte-identical re-send: dedupe (must NOT advance the per-id
            # staleness clock — same semantics as the pre-peek parse path)
            self.fifo.append(("dup", -1, None, 0.0))
            return
        self.recent[frame] = None
        if len(self.recent) > DEDUPE_RING_CAP:
            self.recent.pop(next(iter(self.recent)))
        job_id = frame[4]                        # payload[0] (job id byte)
        with chain.lock:
            seq = chain.peek_note_work(job_id)
        self.fifo.append(("new", job_id, seq, time.monotonic()))

    # -- parse-side consumption ----------------------------------------------

    def note_deleted(self, nbytes: int) -> None:
        """Keep the cursor consistent when the parse loop deletes from the
        front of the shared buffer."""
        self.pos -= nbytes
        if self.pos < 0:                          # never expected; self-heal
            self.pos = 0
            self.fifo.clear()
            self.chain.scan_stats["peek_desyncs"] += 1

    def pop(self) -> Tuple[str, int, Optional[int], float]:
        if not self.fifo:
            self.chain.scan_stats["peek_desyncs"] += 1
            return ("new", -1, None, 0.0)        # caller falls back to note_work
        return self.fifo.popleft()

    # -- backlog trim (paced-regime bound; dropped works are provably dead) --

    def trim(self, buf: bytearray, backlog_frames: int) -> None:
        """Drop the OLDEST complete job frames until at most `backlog_frames`
        peeked-not-parsed entries remain.  Command frames are never dropped
        (the daemon awaits their responses); 0x00 padding rides along with
        the frame dropped after it."""
        chain = self.chain
        guard = 0
        while len(self.fifo) > backlog_frames and guard < 512:
            guard += 1
            i = 0
            n = len(buf)
            drop_at = -1
            drop_size = 0
            while i < n:
                if buf[i] == 0x00:
                    i += 1
                    continue
                if buf[i] == 0x55 and n - i == 1:
                    break
                if buf[i : i + 2] != wire.CMD_PREAMBLE:
                    idx = bytes(buf).find(wire.CMD_PREAMBLE, i + 1)
                    if idx < 0:
                        break
                    i = idx
                    continue
                size = wire.frame_size_hint(bytes(buf[i : i + 8]))
                if size is None or n - i < size:
                    break                         # incomplete: stop the walk
                if buf[i + 2] & wire.TYPE_JOB:
                    drop_at, drop_size = i, size
                    break                         # candidate: first job frame
                i += size                         # keep cmd frames
            if drop_at < 0:
                break                             # nothing trimmable
            # delete the frame's bytes (it is always before the peek cursor)
            del buf[drop_at : drop_at + drop_size]
            self.note_deleted(drop_size)
            kind = self.fifo.popleft()[0] if self.fifo else "new"
            chain.scan_stats["jobs_dropped_backlog"] = (
                chain.scan_stats.get("jobs_dropped_backlog", 0) + 1
            )
            if kind == "new":
                # a dropped-before-parse work: count it as seen-at-receive
                # but never searched (the peek already advanced the clock)
                pass


# ---------------------------------------------------------------------------
# Simulated chip
# ---------------------------------------------------------------------------


@dataclass
class SimChip:
    """One simulated BM1362 chip on the chain."""

    index: int                       # physical position on the board
    address: Optional[int] = None    # None until the SetAddress ladder
    bin_spec: physics.ChipBin = field(
        default_factory=lambda: physics.ChipBin(
            label="default", k_per_mhz=0.8, f_cliff25_mhz=560.0,
            derate_mhz_per_c=0.5, source="[DCENT-MODEL]",
        )
    )
    searching_core: bool = True      # whether this chip runs the real search
    registers: Dict[int, int] = field(default_factory=dict)
    hw_errors_injected: int = 0
    shares_found: int = 0

    def __post_init__(self) -> None:
        # POR register defaults (drivers/bm1362.rs: MiscCtrl POR = 0x00000001)
        self.registers.setdefault(wire.REG_CHIP_ADDRESS, wire.BM1366_CHIP_ID << 16)
        self.registers.setdefault(wire.REG_MISC_CONTROL, 0x0000_0001)
        self.registers.setdefault(wire.REG_PLL0, 0x40A8_0265)  # RE-018 default
        self.registers.setdefault(wire.REG_TICKET_MASK, 0x0000_00FF)

    @property
    def freq_mhz(self) -> float:
        decoded = wire.decode_pll_reg_to_freq_mhz(
            self.registers.get(wire.REG_PLL0, 0)
        )
        return float(decoded) if decoded else 0.0

    def write_register(self, reg: int, value: int) -> None:
        self.registers[reg] = value & 0xFFFFFFFF
        if reg == wire.REG_CHIP_ADDRESS:
            self.address = value & 0xFF

    def error_rate(self, die_temp_c: float) -> float:
        return physics.error_rate(self.freq_mhz, die_temp_c, self.bin_spec)


# ---------------------------------------------------------------------------
# The simulated chain
# ---------------------------------------------------------------------------


class CScanEngine:
    """W9-B2 class-D nonce source: C/SHA-NI scan against the NEWEST job.

    Adapted from W9-A's class-B s19_nonce_agent (emu-twin/qemu, committed
    read-only zone; the .so is a byte copy). Daemon-side laws served:

    - the response's RAW job byte must equal an outstanding 21 36 TX
      wire[4] on the same UART (fill correlation, admit_fill_work_id_
      tx_rx_correlate) — the frame builder carries the byte verbatim;
    - the daemon validates a returned nonce NEWEST-FIRST against its
      per-slot work history, so a hit for recently-dispatched work stays
      valid while that job-id slot's history retains it — retargeting to
      the newest job every RETARGET_S keeps every hit inside that window;
    - the returned nonce must meet the POOL share target (stub pool at
      difficulty 1.0 => pdiff-1 = 2^224-1): one genuine hit then meets
      the daemon's fixed difficulty-1 ticket law AND submits as a share.

    NO SYNTHETIC NONCES: every hit is re-verified with the pure-python
    reference (nonce_engine — the same math the daemon's
    validate_full_header runs) before the frame is queued to async_tx.
    """

    PDIFF1 = (1 << 224) - 1
    PDIFF1_BE = PDIFF1.to_bytes(32, "big")

    def __init__(
        self,
        chain: "SimChain",
        so_path: str,
        workers: int = 8,
        chunk: int = 1 << 20,
        retarget_s: float = 4.0,
        log_path: Optional[str] = None,
    ) -> None:
        self.chain = chain
        self.lib = ctypes.CDLL(so_path)
        self.lib.s19_scan_window.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32,
            ctypes.c_uint32, ctypes.c_char_p,
        ]
        self.lib.s19_scan_window.restype = ctypes.c_int32
        self.workers = max(1, workers)
        self.chunk = chunk
        self.retarget_s = retarget_s
        self.stop = threading.Event()
        self.mu = threading.Lock()
        # generation snapshot: (gen, job_id, mid, tail12)
        self.gen = 0
        self.snap: Optional[Tuple[int, int, bytes, bytes]] = None
        self.cursor = 0            # next nonce to scan in the current gen
        self.found_gen = -1        # generation that already produced a hit
        self.hash_total = 0
        self.hits: List[Tuple[float, int, int]] = []  # (ts, job_id, nonce)
        self.nh = open(_guard_path(log_path), "a", encoding="utf-8") if log_path else None
        self.t0 = time.time()
        self.threads = [
            threading.Thread(target=self._worker, args=(i,), daemon=True,
                             name=f"cscan-{i}")
            for i in range(self.workers)
        ]

    # -- bookkeeping -------------------------------------------------------

    def log(self, msg: str) -> None:
        line = f"[+{time.time()-self.t0:8.2f}s] {msg}"
        if self.nh is not None:
            self.nh.write(line + "\n")
            self.nh.flush()
        print(f"cscan: {line}", flush=True)

    def offer_job(self, fields: wire.JobFields, header_prefix: bytes) -> None:
        """Register the newest dispatched job (called under chain lock)."""
        mid = nonce_engine.true_midstate(header_prefix[:64])
        tail12 = header_prefix[64:76]
        with self.mu:
            self.gen += 1
            self.snap = (self.gen, fields.job_id & 0xFF, mid, tail12)
            self.cursor = 0
            self.found_gen = -1

    def start(self) -> None:
        for t in self.threads:
            t.start()
        self.log(f"engine start: workers={self.workers} chunk={self.chunk} "
                 f"retarget_s={self.retarget_s} target=pdiff1")

    def close(self) -> None:
        self.stop.set()

    # -- scanning ----------------------------------------------------------

    def _grab(self, gen: int) -> Optional[Tuple[int, int, int, int, bytes, bytes]]:
        """Take the next chunk of the current generation (or None if it moved)."""
        with self.mu:
            snap = self.snap
            if snap is None or snap[0] != gen:
                return None
            start = self.cursor & 0xFFFFFFFF
            self.cursor += self.chunk
            return (snap[0], snap[1], start, self.chunk, snap[2], snap[3])

    def _worker(self, wid: int) -> None:
        while not self.stop.is_set():
            with self.mu:
                snap = self.snap
                gen_now = snap[0] if snap else -1
                done = snap is not None and self.found_gen == snap[0]
            if snap is None or done:
                time.sleep(0.05)
                continue
            work = self._grab(gen_now)
            if work is None:
                continue
            gen, job_id, start, count, mid, tail = work
            hit = self.lib.s19_scan_window(mid, tail, start, count, self.PDIFF1_BE)
            with self.mu:
                self.hash_total += count
            if hit >= 0:
                self._on_hit(gen, job_id, int(hit), wid)

    def _verify_reference(self, mid: bytes, tail12: bytes, nonce: int) -> Tuple[bool, bytes]:
        inner = nonce_engine.sha256_from_midstate(
            mid, tail12 + struct.pack("<I", nonce))
        digest = hashlib.sha256(inner).digest()
        return int.from_bytes(digest, "little") <= self.PDIFF1, digest

    def _on_hit(self, gen: int, job_id: int, nonce: int, wid: int) -> None:
        with self.mu:
            snap = self.snap
            if snap is None or snap[0] != gen:
                return  # generation moved on; the hit is stale work
            _, jid, mid, tail = snap
            self.found_gen = gen
        ok, digest = self._verify_reference(mid, tail, nonce)
        if not ok:
            self.log(f"REJECT job={job_id} worker={wid} nonce=0x{nonce:08x} "
                     f"failed the pure-python reference gate — NOT sent")
            return
        frame = wire.build_nonce_response_bm1366(nonce=nonce, asic_job_id=job_id)
        self.chain.async_tx.append(frame)
        self.hits.append((time.time() - self.t0, job_id, nonce))
        self.chain.scan_stats["nonces_returned"] = (
            self.chain.scan_stats.get("nonces_returned", 0) + 1)
        self.log(f"HIT job=0x{job_id:02x} nonce={nonce} (0x{nonce:08x}) "
                 f"digest_le={int.from_bytes(digest, 'little'):064x} "
                 f"worker={wid} frame={frame.hex()} total_hashes~{self.hash_total}")


class SimChain:
    """An ordered chain of SimChips plus its physics board model."""

    def __init__(
        self,
        n_chips: int = 8,
        difficulty: float = 0.001,
        rail_v: float = 13.8,
        pwm_percent: float = 100.0,
        searching_fraction: float = 1.0,
        max_nonces_per_job: int = 1 << 20,
        bins: Optional[List[physics.ChipBin]] = None,
        power: Optional[physics.PowerParams] = None,
        thermal: Optional[physics.ThermalParams] = None,
        rng_seed: int = 0xB01362,
        hw_error_injection: bool = True,
    ) -> None:
        if n_chips <= 0:
            raise ValueError("chain needs at least one chip")
        self.n_chips = n_chips
        self.difficulty = difficulty
        self.share_target = nonce_engine.target_from_difficulty(difficulty)
        self.rail_v = rail_v
        self.max_nonces_per_job = max_nonces_per_job
        self.hw_error_injection = hw_error_injection
        self.rng = random.Random(rng_seed)
        self.chips: List[SimChip] = []
        bins = bins if bins is not None else physics.default_nameplate_bins(n_chips)
        n_search = max(1, int(round(n_chips * searching_fraction)))
        for i in range(n_chips):
            self.chips.append(
                SimChip(
                    index=i,
                    bin_spec=bins[i % len(bins)],
                    searching_core=i < n_search,
                )
            )
        self.power = power if power is not None else physics.calibrate_bm1362_s19jpro()
        self.thermal_model = physics.BoardThermalModel(
            n_chips=n_chips,
            thermal=thermal if thermal is not None
            else physics.default_s19jpro_thermal_params(),
            power=self.power,
            pwm_percent=pwm_percent,
        )
        # ring of jobs seen, for job_id echo verification (F9: bounded FIFO)
        self.jobs: Dict[int, Tuple[wire.JobFields, bytes]] = {}
        # F9 scheduling state: per-job-id monotonic work sequence + counters.
        # Pure scheduling surfaces — protocol/physics semantics unchanged.
        self.work_seq: Dict[int, int] = {}
        self.stale_after_newer = STALE_AFTER_NEWER
        self.jobs_ring_cap = JOBS_RING_CAP
        self.scan_stats: Dict[str, int] = {
            "jobs_seen": 0,
            "jobs_rx_peeked": 0,
            "jobs_searched": 0,
            "jobs_skipped_stale": 0,
            "jobs_dropped_flush": 0,
            "jobs_deduped": 0,
            "jobs_dropped_backlog": 0,
            "frames_cmd": 0,
            "nonces_returned": 0,
            "max_pending_batch": 0,
            "peek_desyncs": 0,
        }
        # Optional persistent multiprocess scan pool (None = inline search,
        # the deterministic default every test pins).
        self.scan_pool = None
        self.scan_pool_workers = 0
        self.scan_chunk_nonces = 32768
        # W9-B2 class-D: async nonce-response queue drained by the session
        # loop, and the optional C-scanner engine (None = inline search).
        self.async_tx: Deque[bytes] = deque()
        self.c_scan_engine: Optional["CScanEngine"] = None
        self.baud = wire.DEFAULT_BAUD  # logical only: the TCP transport is
        # baud-agnostic; the ladder models chip-side UART law timing
        self._addr_cursor = 0
        # RLock: server sessions call chain methods that also lock (the
        # search itself runs OUTSIDE the lock — see dispatch_job)
        self.lock = threading.RLock()

    # -- enumeration -------------------------------------------------------

    def chain_inactive(self) -> None:
        """ChainInactive broadcast: every chip forgets its address."""
        for chip in self.chips:
            chip.address = None
            chip.registers[wire.REG_CHIP_ADDRESS] = wire.BM1366_CHIP_ID << 16

    def set_chip_address(self, addr: int) -> bool:
        """First un-addressed chip claims `addr` (serialized ladder)."""
        for chip in self.chips:
            if chip.address is None:
                chip.address = addr & 0xFF
                chip.registers[wire.REG_CHIP_ADDRESS] = (
                    (wire.BM1366_CHIP_ID << 16) | addr & 0xFFFF
                )
                return True
        return False  # every chip already addressed

    def assigned_chips(self) -> List[SimChip]:
        return [c for c in self.chips if c.address is not None]

    # -- registers ---------------------------------------------------------

    def _apply_register_side_effects(self, reg: int, value: int) -> None:
        """Chip-side law: the FAST_UART_CONFIG stock value (0x00003011)
        moves the chain onto the operational rung of the baud ladder
        (logical timing only — the TCP transport relays bytes regardless)."""
        if reg == wire.REG_FAST_UART_CONFIG:
            if value == wire.FAST_UART_CONFIG_VALUE:
                self.baud = wire.OPERATIONAL_BAUD
            else:
                self.baud = wire.DEFAULT_BAUD

    def write_register(self, chip_addr: int, reg: int, value: int) -> List[SimChip]:
        """Single-chip write; returns the chips written."""
        targets = [
            c for c in self.chips
            if c.address is not None and c.address == chip_addr
        ]
        for chip in targets:
            chip.write_register(reg, value)
        if targets:
            self._apply_register_side_effects(reg, value)
        return targets

    def broadcast_write(self, reg: int, value: int) -> List[SimChip]:
        for chip in self.assigned_chips():
            chip.write_register(reg, value)
        self._apply_register_side_effects(reg, value)
        return self.assigned_chips()

    def set_rail(self, volts: float) -> None:
        """Set the chain voltage-domain rail (server-side config; the real
        chain rail is a dsPIC/PSU concern owned by the future I2C sidecar —
        no BM1362 wire register claims rail volts, so we do not invent one)."""
        if volts <= 0:
            raise ValueError("rail voltage must be positive")
        self.rail_v = volts

    def read_register(self, chip: SimChip, reg: int) -> int:
        if reg == wire.REG_CHIP_ADDRESS:
            return (
                (wire.BM1366_CHIP_ID << 16)
                | (wire.BM1362_CORE_COUNT_ENCODING << 8)
                | (chip.address or 0)
            )
        return chip.registers.get(reg, 0)

    # -- physics -----------------------------------------------------------

    def step_physics(self, dt_s: float) -> None:
        self.thermal_model.step(dt_s, self.chip_freqs(), self.rail_v)

    def chip_freqs(self) -> List[float]:
        return [c.freq_mhz for c in self.chips]

    def chip_die_temps(self) -> List[float]:
        return self.thermal_model.chip_die_temps()

    # -- work tracking (F9 scheduling; no protocol change) ------------------

    def note_work(self, job_id: int) -> int:
        """Register one observed work dispatch for `job_id` at PARSE time;
        return its monotonic sequence number.  Call under the chain lock.

        Pure scheduling surface: this only counts dispatch order so the
        session layer can drop works the daemon has provably evicted from
        its 32-deep per-id work history (see STALE_AFTER_NEWER).
        """
        seq = self._advance_work_seq(job_id)
        self.scan_stats["jobs_seen"] += 1
        return seq

    def peek_note_work(self, job_id: int) -> int:
        """Receive-time variant (H1 golden-path leg b): advance the same
        per-id sequence the moment a job frame's BYTES arrive (the peeker
        calls this under the chain lock).  Does NOT touch jobs_seen — that
        stays a parse-layer counter so unpaced sessions report identically."""
        seq = self._advance_work_seq(job_id)
        self.scan_stats["jobs_rx_peeked"] += 1
        return seq

    def _advance_work_seq(self, job_id: int) -> int:
        seq = self.work_seq.get(job_id, 0) + 1
        self.work_seq[job_id] = seq
        return seq

    def work_is_stale(self, job_id: int, seq: int) -> bool:
        """True when >= STALE_AFTER_NEWER newer dispatches of the same job id
        have arrived since `seq` — such a work can no longer validate
        daemon-side (its history slot is gone), so searching it is waste."""
        return (self.work_seq.get(job_id, 0) - seq) >= self.stale_after_newer

    # -- scan pool (optional; default inline) --------------------------------

    def attach_scan_pool(self, workers: int, chunk_nonces: int = 32768) -> None:
        """Create a persistent multiprocess scan pool (stdlib
        concurrent.futures).  Identical search semantics to the inline path
        (first hit per chip window, window math unchanged) — only WHERE the
        sha256d work runs changes.  Tests keep the default (no pool)."""
        import concurrent.futures as cf

        if workers <= 1:
            return
        self.scan_pool = cf.ProcessPoolExecutor(max_workers=workers)
        self.scan_pool_workers = workers
        self.scan_chunk_nonces = max(1024, chunk_nonces)

    def close_scan_pool(self) -> None:
        if self.scan_pool is not None:
            self.scan_pool.shutdown(wait=True)
            self.scan_pool = None
            self.scan_pool_workers = 0

    # -- mining ------------------------------------------------------------

    def dispatch_job(self, fields: wire.JobFields) -> List[bytes]:
        """Run the REAL nonce search for one job; return response frames.

        W9-B2 class-D mode (`--c-scan`): the search is delegated to the
        C/SHA-NI scanner (s19_fifo_scan.so, W9-A's committed class-B engine,
        copied here) driven by a background generation thread that retargets
        to the NEWEST dispatched job; found nonces are pushed to
        `self.async_tx` as BM1366 fill-dialect frames (raw job byte) which
        the session loop drains to the socket. The inline python search
        below stays available (and unchanged) for non-c-scan runs.

        Each searching chip scans its own bounded nonce window (subsampled:
        found-share rate, not terahash).  A chip operating past its
        sigmoid error cliff corrupts its returned nonce with probability
        error_rate (HW-error injection -> daemon-side hw_err accounting).
        The search itself runs OUTSIDE the chain lock (commands and physics
        keep flowing while chips hash, like real silicon); only state
        snapshots/updates take the lock.

        F9 throughput notes (semantics unchanged): the MidstateJob is built
        ONCE per job (the per-chip loop used to rebuild it — including a
        pure-Python midstate compression — for all 126 chips), and when
        a scan pool is attached the per-chip windows run as parallel chunks.
        """
        header_prefix = fields.header_prefix()
        with self.lock:
            # bounded FIFO job ring (echo verification)
            if fields.job_id not in self.jobs and len(self.jobs) >= self.jobs_ring_cap:
                del self.jobs[next(iter(self.jobs))]
            self.jobs[fields.job_id] = (fields, header_prefix)
            targets = [
                (i, chip)
                for i, chip in enumerate(self.chips)
                if chip.address is not None and chip.searching_core
            ]
            if getattr(self, "c_scan_engine", None) is not None:
                self.c_scan_engine.offer_job(fields, header_prefix)
                return []
        # F9: die temps feed ONLY the HW-error sigmoid below.  With injection
        # disabled (the twin-run and test default) computing 126 of them
        # under the chain lock per frame is dead work — so they are taken
        # lazily, and never when `--no-hw-errors` is set.  When injection is
        # ON the values and their locking are exactly as before.
        dies: Optional[List[float]] = None
        if self.hw_error_injection:
            with self.lock:
                dies = self.chip_die_temps()

        job = nonce_engine.MidstateJob.from_header_prefix(
            header_prefix,
            target=self.share_target,
            job_id=fields.job_id,
        )

        # per-chip window starts (window math unchanged)
        starts: Dict[int, int] = {
            i: (fields.starting_nonce + chip.index * self.max_nonces_per_job * 2)
            & 0xFFFFFFFF
            for i, chip in targets
        }
        # pool path: first hit per chip window, identical result to search()
        hits: Optional[Dict[int, int]] = None
        if self.scan_pool is not None and targets:
            hits = self._pool_search_windows(job, starts)

        responses: List[bytes] = []
        for i, chip in targets:
            if hits is not None:
                nonce_out = hits.get(i)  # type: ignore[union-attr]
                if nonce_out is None:
                    continue
            else:
                share = nonce_engine.search(
                    job,
                    start_nonce=starts[i],
                    max_nonces=self.max_nonces_per_job,
                )
                if share is None:
                    continue
                nonce_out = share.nonce
            corrupted = (
                dies is not None
                and self.rng.random() < chip.error_rate(dies[i])
            )
            with self.lock:
                if corrupted:
                    # corrupt the nonce: daemon-side validation will fail
                    # (feeds hw_err_tracker / bad-chip supervisors)
                    nonce_out ^= 0x5A5A_0000
                    chip.hw_errors_injected += 1
                else:
                    chip.shares_found += 1
                responses.append(
                    wire.build_nonce_response(
                        nonce=nonce_out,
                        job_id=fields.job_id,
                        version_bits=0,
                        small_core=self.rng.randrange(16),
                    )
                )
        self.scan_stats["jobs_searched"] += 1
        self.scan_stats["nonces_returned"] += len(responses)
        return responses

    def _pool_search_windows(
        self, job: "nonce_engine.MidstateJob", starts: Dict[int, int]
    ) -> Dict[int, int]:
        """Parallel first-hit scan of every chip window.  The windows are
        partitioned into contiguous slices — one slice per pool worker —
        and each worker runs the same first-hit-per-window loop the inline
        path runs, so the result is identical; only WHERE the sha256d work
        runs changes.  One future per worker per job (not per chip window)
        keeps executor IPC off the ~33 distinct-works/s dispatch rate the
        twin actually sees (measured on F1's phase-a wire capture)."""
        assert self.scan_pool is not None
        prefix = job.header_prefix
        if prefix is None:  # pragma: no cover - midstate-form (parity path)
            raise NotImplementedError("pool scan requires the prefix job form")
        items = sorted(starts.items())  # deterministic partition
        workers = max(1, self.scan_pool_workers)
        slice_len = max(1, (len(items) + workers - 1) // workers)
        futures = [
            self.scan_pool.submit(
                _pool_scan_windows, bytes(prefix), job.target,
                [(i, start, self.max_nonces_per_job)
                 for i, start in items[k : k + slice_len]],
            )
            for k in range(0, len(items), slice_len)
        ]
        hits: Dict[int, int] = {}
        for fut in futures:
            hits.update(fut.result())
        return hits

    # -- status ------------------------------------------------------------

    def status(self) -> Dict[str, object]:
        return {
            "n_chips": self.n_chips,
            "assigned": len(self.assigned_chips()),
            "baud": self.baud,
            "difficulty": self.difficulty,
            "rail_v": self.rail_v,
            "board_temp_c": round(self.thermal_model.board_temp_c, 2),
            "sensor_temp_c": round(self.thermal_model.sensor_temp_c, 2),
            "board_power_w": round(
                self.thermal_model.board_power_w(
                    self.chip_freqs(), self.rail_v
                ),
                2,
            ),
            "chip_freqs_mhz": [round(f, 1) for f in self.chip_freqs()],
            "die_temps_c": [round(t, 1) for t in self.chip_die_temps()],
            "error_rates": [
                round(c.error_rate(t), 4)
                for c, t in zip(self.chips, self.chip_die_temps())
            ],
            "hw_errors_injected": sum(
                c.hw_errors_injected for c in self.chips
            ),
            "shares_found": sum(c.shares_found for c in self.chips),
            "scan": dict(self.scan_stats),
            "scan_workers": self.scan_pool_workers,
            "parse_rate": float(getattr(self, "parse_rate", 0.0) or 0.0),
            "peek_backlog_frames": int(
                getattr(self, "peek_backlog_frames", 0) or 0
            ),
            "tier": "T1-sim / T2-twin evidence only; model outputs, not "
            "silicon truth",
        }


# ---------------------------------------------------------------------------
# Multiprocess scan worker (module level: must be picklable)
# ---------------------------------------------------------------------------


def _pool_scan_windows(
    prefix: bytes,
    target: int,
    windows: List[Tuple[int, int, int]],
) -> Dict[int, int]:
    """First hit per (chip_index, start_nonce, count) window; identical
    math to nonce_engine._scan's prefix fast path.  Kept local so the
    worker needs no shared state beyond its arguments.

    Share gate: the raw sha256d digest compared LITTLE-endian (the daemon's
    byte-reversed-vs-BE-target convention — r10a-proven; see
    nonce_engine.hash_to_uint_le)."""
    base = hashlib.sha256(prefix[:64])
    tail16 = prefix[64:]
    sha256 = hashlib.sha256
    pack = struct.pack
    from_bytes = int.from_bytes
    out: Dict[int, int] = {}
    for i, start, count in windows:
        for k in range(count):
            nonce = (start + k) & 0xFFFFFFFF
            inner = base.copy()
            inner.update(tail16 + pack("<I", nonce))
            if from_bytes(sha256(inner.digest()).digest(), "little") <= target:
                out[i] = nonce
                break
    return out


# ---------------------------------------------------------------------------
# Command routing (host frame -> chip responses)
# ---------------------------------------------------------------------------


def route_command(chain: SimChain, frame: wire.CmdFrame) -> List[bytes]:
    """Apply one decoded command frame to the chain; return response frames
    in chip order.

    Intent is routed by header byte + frame length (the BM1397+/BM1362
    family uses bare headers 0x40/0x41/0x42/0x51/0x52/0x53; the BM1387
    space composes TYPE_CMD|GROUP_ALL|opcode).  SETADDR vs WRITE shares an
    opcode and is differentiated by length (5 vs 9) per protocol.rs.
    """
    if frame.is_job:
        raise ValueError("job frames are not commands")

    header = frame.header

    # ChainInactive (0x53 BM1362 law, 0x55 BM1387) — reset addresses
    if header in (wire.HDR_BM139X_INACTIVE_BCAST, wire.HDR_CMD_BCAST_INACTIVE):
        chain.chain_inactive()
        return []

    # SetChipAddress (0x40, length 5): first un-addressed chip claims it
    if header in (wire.HDR_BM139X_SETADDR, wire.HDR_CMD_SETADDR) and frame.is_setaddr:
        chain.set_chip_address(frame.chip_addr)
        return []

    # Reads: broadcast (0x52/0x54) or single (0x42/0x44)
    if header in (
        wire.HDR_BM139X_READ_BCAST,
        wire.HDR_CMD_BCAST_READ,
    ):
        return [
            wire.build_register_response(
                chip_addr=c.address or 0,
                reg=frame.reg,
                value=chain.read_register(c, frame.reg),
            )
            for c in chain.assigned_chips()
        ]
    if header in (wire.HDR_BM139X_READ_SINGLE, wire.HDR_CMD_READ):
        targets = [
            c for c in chain.assigned_chips() if c.address == frame.chip_addr
        ]
        return [
            wire.build_register_response(
                chip_addr=c.address or 0,
                reg=frame.reg,
                value=chain.read_register(c, frame.reg),
            )
            for c in targets
        ]

    # Writes (9-byte): broadcast (0x51/0x58) or single (0x41/0x48)
    if header in (wire.HDR_BM139X_WRITE_BCAST, wire.HDR_CMD_BCAST_SETCONFIG,
                  wire.HDR_CMD_BCAST_WRITE):
        assert frame.value is not None
        chain.broadcast_write(frame.reg, frame.value)
        return []
    if header in (wire.HDR_BM139X_WRITE_SINGLE, wire.HDR_CMD_SETCONFIG,
                  wire.HDR_CMD_WRITE):
        assert frame.value is not None
        chain.write_register(frame.chip_addr, frame.reg, frame.value)
        return []

    raise wire.ProtocolError(f"unrouted header {header:#04x}")


# ---------------------------------------------------------------------------
# TCP server (one chain per port)
# ---------------------------------------------------------------------------


def run_chain_session(
    chain: "SimChain",
    conn: socket.socket,
    stop: threading.Event,
    rx_counter: "Optional[List[int]]" = None,
    tx_counter: "Optional[List[int]]" = None,
    drain_rate: float = 0.0,
) -> None:
    """Serve one connected chain client against `chain` (shared session loop).

    D2 (wave 4): extracted from ChainServer._session so a BRIDGE connection
    (QEMU chardev socket for the twin's ttyPS1 chain UART) runs the exact same
    frame parse/route/dispatch loop the listening server uses. rx/tx counters
    are 1-element lists the caller can read (mutable-box pattern; keeps the
    helper stdlib-typing simple).

    F9 (wave 6d) scheduling, semantics preserved:
      - parse ALL frames from the recv buffer first; commands route inline
        (they are cheap register reads/writes), works are collected.
      - exact-duplicate work frames are dropped (bounded dedupe ring) — a
        re-scan of an identical window can only return an identical nonce,
        which the daemon's SeenShareSet drops anyway.
      - works are searched NEWEST-FIRST, and any work whose job id has since
        received >= STALE_AFTER_NEWER newer dispatches is SKIPPED: the daemon
        keeps a 32-deep work history per id (DEFAULT_WORK_HISTORY_PER_ID) and
        validates nonces newest-first against it, so such a work is provably
        dead — searching it can never yield an accepted share.  This is what
        keeps a work flood (the daemon pushes ~38 distinct works/s at the
        twin) from building a FIFO backlog of worthless scans.  Unsearched
        still-live works CARRY OVER to the next loop: the policy is
        self-balancing — whatever the search capacity, it is always spent on
        the newest (longest-lived) works first and the rest age out and are
        skipped rather than backing up the socket.
      - searching runs in TIME-BUDGETED SLICES (SEARCH_SLICE_S) between
        receives, so the socket keeps being drained (and the staleness clock
        keeps advancing) even while a large batch is being searched — the
        QEMU chardev writer never sees more than a slice of backlog.
      - the per-work search runs OUTSIDE the chain lock (dispatch_job locks
        internally only for state snapshot/update), so commands, physics and
        status never queue behind hashing.
    """
    buf = bytearray()
    # H1 golden path (wave 7, C7-F1 both legs):
    #   leg (b) — receive-time staleness clock.  The peeker walks the SAME
    #   buffer ahead of parse with identical framing rules, classifying every
    #   complete job frame (bad/dup/new) and advancing the per-id work
    #   sequence at RECEIVE time, so under parse pacing the stale-skip still
    #   measures the daemon's real dispatch state (r9e: a parse-advanced
    #   clock lagged 535 works behind an in-bridge byte backlog).
    #   leg (a) — the r9e kernel-drained regime.  RECEIVES stay uncapped
    #   (the chardev pipe drains; the daemon is never TCP-backpressured, so
    #   the r9f DevmemUart TX wedge cannot trigger), while job-frame PARSE is
    #   optionally paced (chain.parse_rate, 0 = legacy uncapped) and the
    #   unparsed backlog is bounded by dropping the OLDEST complete job
    #   frames (chain.peek_backlog_frames) — provably dead daemon-side once
    #   the receive-time clock has passed them, so dropping loses nothing.
    peek = _WorkPeeker(chain)
    parse_rate = float(getattr(chain, "parse_rate", 0.0) or 0.0)
    parse_burst = max(1.0, parse_rate * 0.5) if parse_rate > 0 else 0.0
    parse_bucket = parse_burst
    backlog_frames = int(getattr(chain, "peek_backlog_frames", 0) or 0)
    nonce_log = getattr(chain, "nonce_log", None)
    recent = peek.recent  # dedupe ring owned by the peeker (see class doc)
    # carryover queue of (seq, fields, rx_monotonic), OLDEST-FIRST; searched
    # from the right
    pending: List[Tuple[int, wire.JobFields, float]] = []
    # prev_block_hash of the newest work seen (clean-job epoch marker)
    epoch_marker: Optional[bytes] = None
    # F9 receive pacing (r9f): optional token bucket capping how many BYTES
    # are READ from the socket per second (0 = uncapped).  Together with a
    # small SO_RCVBUF this creates REAL TCP backpressure with a SHALLOW
    # backlog: the daemon's DevmemUart writer self-throttles (F1 measured
    # the tolerance), which unblocks the QEMU chardev host->guest RX path a
    # full-rate flood starves for MINUTES (r9d: a nonce frame sent at work
    # #49,581 was read by the daemon ~520 s later).  Parsing everything that
    # WAS received (r9e lesson: pacing the PARSE only leaves the staleness
    # clock lagging behind an in-bridge byte backlog — the twin then works
    # provably-evicted works).  Pure scheduling: search semantics unchanged.
    # NOT used by the H1 golden path (receive stays uncapped there).
    bucket = 0.0
    bucket_cap = 65536.0
    if drain_rate and drain_rate > 0:
        # bytes budget: drain_rate job frames/s, ~88 B/frame with headroom
        bucket_cap = max(drain_rate * 88 * 0.5, 4096.0)
    last_refill = time.monotonic()
    # H1 RX probe (r10b lesson): the daemon counts EVERY complete AA 55-led
    # 11-byte frame in total_rx_frames BEFORE parsing and silently skips
    # frames whose flags bit7 is 0 (s19j_hybrid_mining.rs: 'not a job-
    # response frame').  A flags=0 probe frame therefore ticks the daemon's
    # RX counter with ZERO side effects (no nonce, no crc_error, no share
    # path) — a continuous, disclosed RX-health signal that detects an
    # r10b-class starved QEMU instance in ~1 min instead of ~20.
    rx_probe_every = float(getattr(chain, "rx_probe_every", 0.0) or 0.0)
    rx_probe_next = (time.monotonic() + 15.0) if rx_probe_every else None
    RX_PROBE_FRAME = bytes([0xAA, 0x55]) + bytes(9)  # flags = 0x00
    while not stop.is_set():
        # short receive timeout while work is queued or bytes are backloged:
        # the search slice must keep running even when the peer is quiet
        now = time.monotonic()
        if drain_rate and drain_rate > 0:
            bucket = min(bucket_cap, bucket + (now - last_refill) * drain_rate * 88.0)
        if parse_rate > 0:
            parse_bucket = min(
                parse_burst, parse_bucket + (now - last_refill) * parse_rate
            )
        last_refill = now
        if rx_probe_next is not None and now >= rx_probe_next:
            try:
                conn.sendall(RX_PROBE_FRAME)
                chain.scan_stats["rx_probes"] = (
                    chain.scan_stats.get("rx_probes", 0) + 1
                )
            except OSError:
                return
            rx_probe_next = now + rx_probe_every
        # W9-B2 class-D: drain async nonce-response frames (C-scan engine)
        async_q = getattr(chain, "async_tx", None)
        if async_q:
            while async_q:
                frame = async_q.popleft()
                try:
                    conn.sendall(frame)
                    nl = getattr(chain, "nonce_log", None)
                    if nl is not None:
                        nl.write(
                            f"{datetime.now(timezone.utc).isoformat()} "
                            f"SENT {frame.hex()}\n")
                        nl.flush()
                except OSError:
                    return
        conn.settimeout(0.2 if (pending or buf) else 30.0)
        chunk = None
        if not (drain_rate and drain_rate > 0 and bucket < 512.0):
            try:
                want = 65536
                if drain_rate and drain_rate > 0:
                    want = min(65536, int(bucket))
                chunk = conn.recv(want)
            except socket.timeout:
                chunk = None  # quiet interval: fall through to the search slice
            except OSError:
                return
        if chunk == b"":
            return  # peer closed the connection
        if chunk is not None:
            if drain_rate and drain_rate > 0:
                bucket -= len(chunk)
            if rx_counter is not None:
                rx_counter[0] += len(chunk)
            buf.extend(chunk)
            # leg (b): advance the staleness clock at RECEIVE time, then
            # (leg a) bound the unparsed backlog under pacing
            peek.feed(buf)
            if backlog_frames:
                peek.trim(buf, backlog_frames)
        out = bytearray()
        batch = 0
        parse_throttled = False
        while buf:
            if buf[:2] == wire.CMD_PREAMBLE:
                size = wire.frame_size_hint(bytes(buf[:8]))
                if size is None or len(buf) < size:
                    break  # incomplete frame; wait for more bytes
                is_job = bool(buf[2] & wire.TYPE_JOB)
                if is_job and parse_rate > 0 and parse_bucket < 1.0:
                    # leg (a): parse budget spent — leave this and everything
                    # after it for a later iteration (receives keep flowing)
                    parse_throttled = True
                    break
                nbytes = size
                frame = bytes(buf[:size])
                del buf[:size]
                peek.note_deleted(nbytes)
                if is_job:
                    if parse_rate > 0:
                        parse_bucket -= 1.0
                    entry = peek.pop()
                    kind, entry_id, entry_seq, rx_ts = entry
                    try:
                        fields = wire.parse_job_frame(frame)
                    except wire.ProtocolError:
                        continue  # drop malformed job frames (peek: kind=="bad")
                    if kind == "dup":
                        # byte-identical re-send: the same work; never
                        # searched (a re-scan could only re-return the same
                        # nonce, which the daemon's SeenShareSet drops)
                        chain.scan_stats["jobs_deduped"] += 1
                        continue
                    if kind != "new" or entry_id != fields.job_id or entry_seq is None:
                        # peek/parse desync (not expected): degrade this one
                        # work to the legacy parse-time clock
                        with chain.lock:
                            seq = chain.note_work(fields.job_id)
                        rx_ts = time.monotonic()
                    else:
                        seq = entry_seq
                        chain.scan_stats["jobs_seen"] += 1
                    # F9 flush-epoch rule (mirrors the daemon's OWN history
                    # flush, s19j_hybrid_mining "NEW BLOCK - flushing serial
                    # work history"): a work whose prev_block_hash differs
                    # from the newest seen marks a clean-job boundary; the
                    # daemon cleared its history then, so every QUEUED work
                    # of the old epoch is provably dead — drop them instead
                    # of searching them (r9b nonce #1 died exactly this way:
                    # returned 1.9 s after a flush it could not see).
                    if (
                        epoch_marker is not None
                        and fields.prev_block_hash != epoch_marker
                    ):
                        keep = [
                            w for w in pending
                            if w[1].prev_block_hash == fields.prev_block_hash
                        ]
                        dropped_flush = len(pending) - len(keep)
                        if dropped_flush:
                            chain.scan_stats["jobs_dropped_flush"] += (
                                dropped_flush
                            )
                            pending[:] = keep
                    epoch_marker = fields.prev_block_hash
                    pending.append((seq, fields, rx_ts))
                    batch += 1
                else:
                    try:
                        cmd = wire.parse_cmd_frame(frame)
                    except wire.ProtocolError:
                        continue  # drop CRC-bad frames (resync by size)
                    chain.scan_stats["frames_cmd"] += 1
                    with chain.lock:
                        try:
                            responses = route_command(chain, cmd)
                        except wire.ProtocolError:
                            responses = []
                    out.extend(b"".join(responses))
            elif buf[0] == 0x00:
                # inter-frame UART idle padding — skip
                del buf[:1]
                peek.note_deleted(1)
            elif buf[0] == 0x55 and len(buf) == 1:
                # D2 seam fix: a lone 0x55 is a preamble CANDIDATE whose 0xAA
                # partner may still be in flight (QEMU chardev UART trickle
                # delivers one byte per chunk). WAIT for it instead of
                # discarding — the old resync path ate the first byte of every
                # frame that straddled a chunk boundary.
                break
            else:
                # resync: scan to next preamble
                idx = bytes(buf).find(wire.CMD_PREAMBLE)
                cut = idx if idx > 0 else 1
                del buf[:cut]
                peek.note_deleted(cut)
        if batch > chain.scan_stats["max_pending_batch"]:
            chain.scan_stats["max_pending_batch"] = batch
        # search newest-first in a time-budgeted slice, skipping works the
        # daemon has provably evicted (the staleness clock is RECEIVE-time —
        # leg b); carry the rest into the next loop
        slice_deadline = time.monotonic() + SEARCH_SLICE_S
        while pending:
            seq, fields, rx_ts = pending.pop()  # newest (arrival order = oldest first)
            if chain.work_is_stale(fields.job_id, seq):
                chain.scan_stats["jobs_skipped_stale"] += 1
                continue
            responses = chain.dispatch_job(fields)
            if responses:
                out.extend(b"".join(responses))
                if nonce_log is not None:
                    age_s = time.monotonic() - rx_ts
                    try:
                        nonces = [
                            f"0x{wire.parse_nonce_response(r).nonce:08X}"
                            for r in responses
                        ]
                    except wire.ProtocolError:
                        nonces = ["?" for _ in responses]
                    nonce_log.write(
                        f"SENT {datetime.now(timezone.utc).isoformat()} "
                        f"nonce={','.join(nonces)} job_id={fields.job_id} "
                        f"seq={seq} age_s={age_s:.3f} "
                        f"frames={b''.join(responses).hex()}\n"
                    )
                    nonce_log.flush()
                # a hit must go out while its work is still daemon-live:
                # flush immediately, not at slice end
                try:
                    conn.sendall(bytes(out))
                    if tx_counter is not None:
                        tx_counter[0] += len(out)
                    out = bytearray()
                except OSError:
                    return
            if time.monotonic() >= slice_deadline:
                break
        if parse_throttled and not pending:
            # nothing searchable and parse is budget-limited: yield briefly
            # so the session thread cannot spin on a flooded socket
            time.sleep(0.02)
        # opportunistically prune provably-stale works off the old end so the
        # carryover cannot grow without bound (24 x ~32 live ids is the
        # steady-state bound; this is its backstop)
        drop = 0
        while pending and chain.work_is_stale(pending[0][1].job_id, pending[0][0]):
            pending.pop(0)
            drop += 1
        if drop:
            chain.scan_stats["jobs_skipped_stale"] += drop
        if len(pending) > PENDING_CAP:
            # backstop only (not reachable at measured daemon rates): the
            # oldest slice of the queue is dropped so memory stays bounded
            n_drop = len(pending) - PENDING_CAP
            del pending[:n_drop]
            chain.scan_stats["jobs_dropped_backlog"] = (
                chain.scan_stats.get("jobs_dropped_backlog", 0) + n_drop
            )
        if out:
            try:
                conn.sendall(bytes(out))
                if tx_counter is not None:
                    tx_counter[0] += len(out)
            except OSError:
                return


class ChainServer:
    """Threaded TCP front-end for one SimChain.

    The daemon (or a test client) connects, writes command/job frames, and
    reads response frames.  Frame boundaries: CMD frames by their length
    byte, JOB frames fixed at 88 bytes, responses are 11 bytes each.
    """

    TICK_S = 1.0  # physics tick

    def __init__(
        self,
        chain: SimChain,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        if host not in ("127.0.0.1", "localhost", "::1"):
            # G-spirit: default posture is loopback-only operation
            raise ValueError(
                "emu-twin chain server binds loopback only by policy; "
                f"refused {host!r}"
            )
        self.chain = chain
        self.host = host
        self.port = port
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, port))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(4)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._physics_thread: Optional[threading.Thread] = None
        self.rx_bytes = 0
        self.tx_bytes = 0

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._serve, name=f"chain-{self.port}", daemon=True
        )
        self._thread.start()
        self._physics_thread = threading.Thread(
            target=self._physics_loop, name=f"phys-{self.port}", daemon=True
        )
        self._physics_thread.start()

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass

    def _physics_loop(self) -> None:
        while not self._stop.is_set():
            time.sleep(self.TICK_S)
            if self._stop.is_set():
                return
            try:
                with self.chain.lock:
                    self.chain.step_physics(self.TICK_S)
            except Exception:  # pragma: no cover - physics must never kill IO
                pass

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self._sock.accept()
            except OSError:
                return  # socket closed
            with conn:
                self._session(conn)

    def _session(self, conn: socket.socket) -> None:
        run_chain_session(
            self.chain, conn, self._stop,
            rx_counter := [0], tx_counter := [0],
            drain_rate=getattr(self.chain, "drain_rate", 0.0),
        )
        self.rx_bytes += rx_counter[0]
        self.tx_bytes += tx_counter[0]

    # -- context manager ----------------------------------------------------

    def __enter__(self) -> "ChainServer":
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Bridge mode (D2 twin seam): connect out to a QEMU chardev socket
# ---------------------------------------------------------------------------


class _TeeSocket:
    """Socket wrapper that hex-logs every recv/send chunk (wire evidence)."""

    def __init__(self, sock: socket.socket, log: Optional[TextIO]) -> None:
        self._sock = sock
        self._log = log
        self.rx_bytes = 0
        self.tx_bytes = 0

    def recv(self, n: int) -> bytes:
        data = self._sock.recv(n)
        if data and self._log is not None:
            self._log.write(f">>> guest->chain ({len(data)}B) {data.hex()}\n")
            self._log.flush()
        self.rx_bytes += len(data)
        return data

    def sendall(self, data: bytes) -> None:
        if self._log is not None:
            self._log.write(f"<<< chain->guest ({len(data)}B) {data.hex()}\n")
            self._log.flush()
        self._sock.sendall(data)
        self.tx_bytes += len(data)

    def settimeout(self, t: float) -> None:
        self._sock.settimeout(t)


def _run_bridge(chain: SimChain, args: argparse.Namespace) -> int:
    host, _, port_s = args.connect.rpartition(":")
    port = int(port_s)
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("bridge connects loopback only by policy")
    wire_log = open_status_log(args.wire_log) if args.wire_log else None
    print(
        f"emu-twin chain BRIDGE (class-D BM1366): connecting to {host}:{port} "
        f"({args.chips} chips, difficulty {args.difficulty}, "
        f"c_scan={args.c_scan})",
        flush=True,
    )
    sock = None
    deadline = time.monotonic() + 120.0  # QEMU chardev may come up late
    last_error: Optional[Exception] = None
    while sock is None and time.monotonic() < deadline:
        try:
            sock = socket.create_connection((host, port), timeout=10)
        except OSError as exc:
            last_error = exc
            time.sleep(1.0)
    if sock is None:
        raise ConnectionError(f"bridge could not reach {host}:{port} in 120s: {last_error}")
    # F9 (r9f): a small receive buffer makes --drain-rate backpressure
    # IMMEDIATE — with the default autotuned kernel buffer the daemon's work
    # flood parks ~a minute of frames in-kernel before the writer throttles,
    # and every one of them is dead on arrival (r9e measured 535 newer
    # same-slot works while one sat unparsed in-bridge).
    if args.rcvbuf:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, args.rcvbuf)
        except OSError:
            pass  # platform refused; pacing still bounds the read rate
    tee = _TeeSocket(sock, wire_log)
    stop = threading.Event()

    # F9: periodic status logging in BRIDGE mode too — the listening-server
    # path always had it, but bridge mode silently ignored --status-log, which
    # left the Phase-A exit orchestrator polling a file that was never
    # written (F1's early-exit poll never fired).
    status_log = open_status_log(args.status_log) if args.status_log else None

    def _status_loop() -> None:
        last = time.monotonic()
        while not stop.is_set():
            time.sleep(0.5)
            if args.print_status_interval <= 0:
                continue
            if time.monotonic() - last < args.print_status_interval:
                continue
            last = time.monotonic()
            try:
                line = f"status: {chain.status()}"
            except Exception:  # pragma: no cover - status must never kill IO
                continue
            print(line, flush=True)
            if status_log is not None:
                status_log.write(line + "\n")
                status_log.flush()

    status_thread = threading.Thread(
        target=_status_loop, name="bridge-status", daemon=True
    )
    status_thread.start()

    counters = [0, 0]
    try:
        run_chain_session(
            chain, tee, stop, counters, counters,  # type: ignore[arg-type]
            drain_rate=args.drain_rate,
        )
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        try:
            sock.close()
        except OSError:
            pass
        if wire_log is not None:
            wire_log.close()
        if status_log is not None:
            status_log.close()
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="chain_server",
        description=(
            "BM1362 hashboard-chain emulator (emu-twin). Host-side TCP chain "
            "that REALLY mines: real double-SHA256 nonce search, physics-"
            "driven temperature/power, sigmoid HW-error cliff. "
            "Fund: https://d-central.tech/fund/"
        ),
    )
    parser.add_argument("--host", default="127.0.0.1",
                        help="bind host (loopback only by policy)")
    parser.add_argument("--port", type=int, default=40260,
                        help="TCP port for this chain")
    parser.add_argument("--chips", type=int, default=8,
                        help="simulated chips on the chain")
    parser.add_argument("--difficulty", type=float, default=0.001,
                        help="share difficulty (may be fractional)")
    parser.add_argument("--rail-v", type=float, default=13.8,
                        help="chain rail voltage")
    parser.add_argument("--pwm", type=float, default=100.0,
                        help="fan PWM percent (thermal model)")
    parser.add_argument("--search-fraction", type=float, default=1.0,
                        help="fraction of chips running the real search")
    parser.add_argument("--max-nonces", type=int, default=1 << 20,
                        help="per-chip per-job nonce scan bound")
    parser.add_argument("--no-hw-errors", action="store_true",
                        help="disable HW-error injection")
    parser.add_argument("--scan-workers", type=int, default=1,
                        help="multiprocess scan workers for the nonce search "
                        "(1 = inline single-thread search, the deterministic "
                        "default; identical search results either way)")
    parser.add_argument("--drain-rate", type=float, default=0.0,
                        help="cap socket READ bytes/s at ~this many job "
                        "frames/s (0 = uncapped).  With --rcvbuf this makes "
                        "the daemon self-throttle its work flood, unblocking "
                        "the QEMU chardev RX path a full-rate flood starves; "
                        "pure scheduling (NOT used by the H1 golden path — "
                        "it TCP-backpressures the daemon toward the r9f "
                        "DevmemUart TX wedge)")
    parser.add_argument("--rcvbuf", type=int, default=0,
                        help="SO_RCVBUF for the bridge socket (0 = system "
                        "default).  Small values (e.g. 4096) make drain-rate "
                        "backpressure immediate")
    parser.add_argument("--parse-rate", type=float, default=PARSE_RATE_DEFAULT,
                        help="H1 golden-path leg (a) (r9e regime): pace the "
                        "PARSE of job frames at this many frames/s (0 = "
                        "uncapped legacy).  RECEIVES stay uncapped so the "
                        "kernel/chardev pipe drains and the daemon is never "
                        "TCP-backpressured; the staleness clock still "
                        "advances at receive time (leg b, always on)")
    parser.add_argument("--peek-backlog", type=int, default=PEEK_BACKLOG_FRAMES,
                        help="bound on peeked-not-yet-parsed job frames "
                        "before the OLDEST complete job frames are dropped "
                        "(they are provably dead daemon-side once the "
                        "receive-time clock passed them); 0 disables trim")
    parser.add_argument("--rx-probe-every", type=float, default=0.0,
                        help="send one 11-byte flags=0 probe frame every N "
                        "seconds (0 = off).  The daemon counts it in "
                        "total_rx_frames and silently drops it (no nonce, "
                        "no crc_error, no share path) — a disclosed "
                        "RX-health signal that exposes an r10b-class "
                        "starved QEMU chardev instance in ~1 minute")
    parser.add_argument("--nonce-log", default=None,
                        help="bridge mode: append one wall-clock line per "
                        "returned nonce frame (RX-latency measurement — "
                        "correlate 'SENT' timestamps with the daemon's "
                        "'AM2 serial nonce' log lines)")
    parser.add_argument("--print-status-interval", type=float, default=30.0,
                        help="seconds between status prints (0 = never); "
                        "bridge mode writes them to --status-log as well")
    parser.add_argument("--status-log", default=None,
                        help="append status lines to this file (device paths "
                        "are refused by the G-spirit guard)")
    parser.add_argument("--connect", default=None, metavar="HOST:PORT",
                        help="BRIDGE mode (D2 twin seam): instead of listening, "
                        "connect OUT to an already-running QEMU chardev socket "
                        "(the guest chain UART) and serve the chain there")
    parser.add_argument("--wire-log", default=None,
                        help="bridge mode: append a hex transcript of every "
                        "chunk seen in each direction (evidence)")
    parser.add_argument("--c-scan", action="store_true",
                        help="W9-B2 class-D mode: delegate the nonce search "
                        "to the C/SHA-NI scanner (s19_fifo_scan.so) with a "
                        "background generation thread; responses are BM1366 "
                        "fill-dialect frames queued async (raw job byte)")
    parser.add_argument("--scan-so", default=None,
                        help="path to s19_fifo_scan.so (default: alongside "
                        "this script)")
    parser.add_argument("--c-scan-workers", type=int, default=8,
                        help="C-scanner worker threads (ctypes releases the "
                        "GIL during the C call)")
    parser.add_argument("--retarget-s", type=float, default=4.0,
                        help="restart the scan on the newest dispatched job "
                        "every N seconds (keeps hits inside the daemon's "
                        "outstanding/live-work window)")
    args = parser.parse_args(argv)

    chain = SimChain(
        n_chips=args.chips,
        difficulty=args.difficulty,
        rail_v=args.rail_v,
        pwm_percent=args.pwm,
        searching_fraction=args.search_fraction,
        max_nonces_per_job=args.max_nonces,
        hw_error_injection=not args.no_hw_errors,
    )
    chain.drain_rate = args.drain_rate  # read by both session paths
    chain.parse_rate = args.parse_rate  # H1 leg (a): job-parse pacing
    chain.peek_backlog_frames = args.peek_backlog  # H1 leg (a): backlog bound
    chain.rx_probe_every = args.rx_probe_every    # H1 RX-health probe
    if args.scan_workers > 1:
        chain.attach_scan_pool(args.scan_workers)
    if args.c_scan:
        so_path = args.scan_so or os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "s19_fifo_scan.so")
        chain.c_scan_engine = CScanEngine(
            chain, so_path,
            workers=args.c_scan_workers, retarget_s=args.retarget_s,
            log_path=args.nonce_log or "cscan.log",
        )
        chain.c_scan_engine.start()

    nonce_log_fh = None
    if args.connect is not None:
        if args.nonce_log:
            nonce_log_fh = open(_guard_path(args.nonce_log), "a",
                                encoding="utf-8")
            chain.nonce_log = nonce_log_fh
        try:
            return _run_bridge(chain, args)
        finally:
            chain.close_scan_pool()
            if nonce_log_fh is not None:
                nonce_log_fh.close()

    server = ChainServer(chain, host=args.host, port=args.port)
    server.start()
    print(
        f"emu-twin chain server: {args.chips} BM1362 chips on "
        f"{server.host}:{server.port} (difficulty {args.difficulty}, rail "
        f"{args.rail_v} V, PWM {args.pwm}%)",
        flush=True,
    )
    status_log = open_status_log(args.status_log)
    try:
        last_status = time.monotonic()
        while True:
            time.sleep(0.5)
            if args.print_status_interval > 0 and (
                time.monotonic() - last_status >= args.print_status_interval
            ):
                last_status = time.monotonic()
                line = f"status: {chain.status()}"
                print(line, flush=True)
                if status_log is not None:
                    status_log.write(line + "\n")
                    status_log.flush()
    except KeyboardInterrupt:
        pass
    finally:
        server.close()
        chain.close_scan_pool()
        if status_log is not None:
            status_log.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
