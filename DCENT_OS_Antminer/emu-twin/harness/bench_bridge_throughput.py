#!/usr/bin/env python3
"""bench_bridge_throughput.py — F9 bridge throughput benchmark (wave 6d).

Replays the guest->chain chunks recorded in a bridge wire log (F1's Phase-A
exit runs) through `chain_server.run_chain_session` over a real socketpair,
and measures the scheduling/throughput behavior that governed the Phase-A
exit verdict:

  - drain rate: job frames/s processed (searched or policy-skipped)
  - frame age at process time (arrival -> processed; the daemon keeps a
    32-deep work history per echoed job id — dcentrald-common
    DEFAULT_WORK_HISTORY_PER_ID — so a work older than 32 newer dispatches
    of its id is provably dead on arrival)
  - effective searched H/s (jobs searched x searching chips x window)
  - shares found (difficulty 1.0 — usually zero in a short replay; this is
    a scheduling benchmark, not a mining benchmark)

Usage (from emu-twin/):
    py -3 harness/bench_bridge_throughput.py --wire-log qemu/scratch/<log> \
        [--frames 6000] [--chips 126] [--max-nonces 128] [--paced 40] \
        [--label before-128]

Stdlib only.  Tier honesty: T1 sim measurement of the emu-twin host bridge.
License: GPL-3.0 (DCENT_OS emu-twin).  Fund: https://d-central.tech/fund/
"""
from __future__ import annotations

import argparse
import re
import socket
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_server as cs  # noqa: E402
import protocol as wire  # noqa: E402


def load_chunks(wire_log: Path):
    """Return the recorded guest->chain byte chunks, in order."""
    data = wire_log.read_text(encoding="utf-8", errors="replace")
    chunks = []
    for m in re.finditer(r">>> guest->chain \((\d+)B\) ([0-9a-f]*)", data):
        hx = m.group(2)
        if hx:
            chunks.append(bytes.fromhex(hx))
    return chunks


def chunk_frame_bounds(chunk: bytes):
    """Yield (offset, size, is_job) for every parseable frame in a chunk."""
    i = 0
    while i < len(chunk):
        if chunk[i : i + 2] == wire.CMD_PREAMBLE:
            size = wire.frame_size_hint(chunk[i : i + 8])
            if size is None or i + size > len(chunk):
                return
            yield i, size, bool(chunk[i + 2] & wire.TYPE_JOB)
            i += size
        else:
            i += 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--wire-log", required=True, type=Path)
    ap.add_argument("--frames", type=int, default=6000,
                    help="job frames to replay (0 = all)")
    ap.add_argument("--chips", type=int, default=126)
    ap.add_argument("--max-nonces", type=int, default=128)
    ap.add_argument("--difficulty", type=float, default=1.0)
    ap.add_argument("--paced", type=float, default=0.0,
                    help="if >0, feed job frames at this rate/s (else max speed)")
    ap.add_argument("--scan-workers", type=int, default=1,
                    help="attach a multiprocess scan pool with N workers")
    ap.add_argument("--label", default="bench")
    args = ap.parse_args()

    chunks = load_chunks(args.wire_log)
    selected = []
    jobs_taken = 0
    for c in chunks:
        n_jobs = sum(1 for _, _, j in chunk_frame_bounds(c) if j)
        if args.frames and jobs_taken + n_jobs > args.frames:
            out = bytearray()
            taken = 0
            for off, size, is_job in chunk_frame_bounds(c):
                if is_job and jobs_taken + taken >= args.frames:
                    break
                out += c[off : off + size]
                if is_job:
                    taken += 1
            if out:
                selected.append(bytes(out))
            jobs_taken += taken
            break
        selected.append(c)
        jobs_taken += n_jobs

    chain = cs.SimChain(
        n_chips=args.chips,
        difficulty=args.difficulty,
        max_nonces_per_job=args.max_nonces,
        hw_error_injection=False,
    )
    chain.chain_inactive()
    for i in range(args.chips):
        chain.set_chip_address(i * 2)
    if args.scan_workers > 1:
        chain.attach_scan_pool(args.scan_workers)

    # Instrument dispatch: per-work age at process time + searched counter.
    n_searched = [0]
    ages = []
    first_send = {}   # (job_id, starting_nonce, merkle_root) -> send time
    orig_dispatch = chain.dispatch_job

    def timed_dispatch(fields):
        key = (fields.job_id, fields.starting_nonce, fields.merkle_root)
        t_send = first_send.get(key)
        if t_send is not None:
            ages.append(time.monotonic() - t_send)
        n_searched[0] += 1
        return orig_dispatch(fields)

    chain.dispatch_job = timed_dispatch  # type: ignore[assignment]

    stop = threading.Event()
    a, b = socket.socketpair()

    def feeder():
        for c in selected:
            for off, size, is_job in chunk_frame_bounds(c):
                if is_job:
                    try:
                        f = wire.parse_job_frame(c[off : off + size])
                    except wire.ProtocolError:
                        continue
                    key = (f.job_id, f.starting_nonce, f.merkle_root)
                    if key not in first_send:
                        first_send[key] = time.monotonic()
            try:
                a.sendall(c)
            except OSError:
                return
            if args.paced:
                n = sum(1 for _, _, j in chunk_frame_bounds(c) if j)
                if n:
                    time.sleep(n / args.paced)

    t_start = time.monotonic()
    feeder_thread = threading.Thread(target=feeder, daemon=True)
    feeder_thread.start()
    threading.Thread(
        target=cs.run_chain_session, args=(chain, b, stop), daemon=True
    ).start()
    feeder_thread.join(timeout=1800)

    # Quiescence: processed+skipped count stable for 3 s after feeding ends.
    def progress() -> int:
        stats = getattr(chain, "scan_stats", None)
        skipped = stats["jobs_skipped_stale"] if isinstance(stats, dict) else 0
        return n_searched[0] + skipped

    last, stable_since = -1, time.monotonic()
    while time.monotonic() - stable_since < 6.0:
        time.sleep(1.0)
        cur = progress()
        if cur != last:
            last, stable_since = cur, time.monotonic()
        if time.monotonic() - t_start > 3600:
            break
    stop.set()
    a.close()
    try:
        b.close()
    except OSError:
        pass
    if hasattr(chain, "close_scan_pool"):  # HEAD (pre-F9) chains lack it
        chain.close_scan_pool()
    t_end = time.monotonic()

    total_jobs = len(first_send)
    searched = n_searched[0]
    stats = getattr(chain, "scan_stats", None)
    skipped = stats["jobs_skipped_stale"] if isinstance(stats, dict) else 0
    wall = t_end - t_start
    n_search_chips = sum(
        1 for c in chain.chips if c.searching_core and c.address is not None
    )
    hashes = searched * n_search_chips * args.max_nonces
    ages_s = sorted(ages) if ages else [0.0]

    def pct(p):
        return ages_s[min(len(ages_s) - 1, int(p * len(ages_s)))]

    print(f"[{args.label}] frames={total_jobs} max_nonces={args.max_nonces} "
          f"paced={args.paced or 'max'}")
    print(f"[{args.label}] wall_s={wall:.1f} drain_jobs_s={total_jobs / wall:.1f} "
          f"searched={searched} skipped_stale={skipped}")
    print(f"[{args.label}] eff_Hs={hashes / wall / 1e6:.2f}M "
          f"(searched x {n_search_chips} chips x {args.max_nonces})")
    print(f"[{args.label}] age_s: median={pct(0.5):.2f} p90={pct(0.9):.2f} "
          f"max={ages_s[-1]:.2f}")
    print(f"[{args.label}] shares_found={sum(c.shares_found for c in chain.chips)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
