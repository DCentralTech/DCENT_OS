#!/usr/bin/env python3
"""Join held external AC samples to settled pool-credit receipts for one run."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from dataclasses import dataclass, field
from decimal import Decimal, localcontext
from pathlib import Path

from s19k_endurance_verify import load_meter, stable_regular_bytes

SCHEMA = "dcentos-wall-work-join/v1"
V1_CAPTURE_SCHEMA = "dcentos-stratum-v1-bench-events/v1"
LEDGER_SCHEMA = "dcentos-stratum-bench-ledger/v1"
TRANSITION_SCHEMA = "dcentos-wall-work-transition/v1"
AVAILABILITY_SCHEMA = "dcentos-wall-work-availability/v1"
CAPTURE_MAX_BYTES = 32 * 1024 * 1024
RUN_FIELDS = (
    "run_id",
    "unit_identity_sha256",
    "clock_alignment_id",
    "scope",
    "start_unix_ms",
    "end_unix_ms",
)
OUTCOMES = ("accepted", "rejected", "stale")
MAX_U64 = (1 << 64) - 1
HASHES_PER_DIFFICULTY_ONE = 1 << 32
TERA = 10**12


class InvalidEvidence(ValueError):
    pass


@dataclass
class PoolCaptureTimeline:
    """Validated source timing used to decide which measurement cuts are legal."""

    start: int = 0
    end: int | None = None
    correlations: list[tuple[int, int]] = field(default_factory=list)
    unanswered: list[int] = field(default_factory=list)


def unique_keys(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidEvidence(f"duplicate JSON key {key}")
        result[key] = value
    return result


def refuse_json_constant(value: str) -> None:
    raise InvalidEvidence(f"unsupported JSON constant {value}")


def validate_keys(value: object, keys: tuple[str, ...], label: str) -> dict:
    if not isinstance(value, dict) or set(value) != set(keys):
        raise InvalidEvidence(f"{label} fields do not match the schema")
    return value


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_value(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise InvalidEvidence(f"{label} must be a lowercase SHA-256 digest")
    return value


def read_json(path: Path, expected_sha256: str | None = None) -> dict:
    data = stable_regular_bytes(path, "bench JSON", 16 * 1024 * 1024)
    if expected_sha256 is not None and sha256(data) != hash_value(expected_sha256, "bench JSON"):
        raise InvalidEvidence(f"{path.name} does not match its recorded manifest digest")
    value = json.loads(data, parse_float=Decimal, object_pairs_hook=unique_keys, parse_constant=refuse_json_constant)
    if not isinstance(value, dict):
        raise InvalidEvidence("bench JSON must be an object")
    return value


def uint(value: object, label: str, *, minimum: int = 0) -> int:
    if type(value) is not int or not minimum <= value <= MAX_U64:
        raise InvalidEvidence(f"{label} must be an unsigned integer >= {minimum}")
    return value


def identifier(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise InvalidEvidence(f"{label} must be a nonempty identifier")
    return value


def run_identity(document: dict) -> dict:
    run = validate_keys(document["run"], RUN_FIELDS, "run")
    identifier(run["run_id"], "run ID")
    hash_value(run["unit_identity_sha256"], "unit identity")
    identifier(run["clock_alignment_id"], "clock-alignment record")
    if run["scope"] not in ("physical", "synthetic"):
        raise InvalidEvidence("run scope must be physical or synthetic")
    start = uint(run["start_unix_ms"], "start", minimum=1)
    end = uint(run["end_unix_ms"], "end", minimum=1)
    if end <= start:
        raise InvalidEvidence("run interval must have a positive duration")
    return run


def outcome_delta(pool: dict, run: dict) -> dict[str, int]:
    epochs = []
    values = []
    for key, boundary in (("counters_before", "start_unix_ms"), ("counters_after", "end_unix_ms")):
        snapshot = validate_keys(pool[key], ("epoch", "unix_ms", *OUTCOMES), key)
        if uint(snapshot["unix_ms"], key) != run[boundary]:
            raise InvalidEvidence(f"{key} is outside its declared boundary")
        epochs.append(identifier(snapshot["epoch"], "counter epoch"))
        values.append([uint(snapshot[outcome], outcome) for outcome in OUTCOMES])
    if epochs[0] != epochs[1]:
        raise InvalidEvidence("counter epoch changed inside the interval")
    delta = dict(zip(OUTCOMES, (last - first for first, last in zip(*values))))
    if any(count < 0 for count in delta.values()):
        raise InvalidEvidence("pool outcome counter regressed inside the interval")
    return delta


def v1_credit(value: object) -> Decimal | None:
    if value is None:
        return None
    if type(value) not in (int, Decimal):
        raise InvalidEvidence("V1 credit requires submitted assigned difficulty")
    difficulty = Decimal(value)
    # Current V1 assignments arrive as f64. Preserve the exported decimal after validation.
    if not 0 < float(difficulty) < math.inf:
        raise InvalidEvidence("V1 assigned difficulty is outside the finite positive range")
    return difficulty


def pool_work(pool: dict, run: dict) -> tuple[dict, Decimal, int, Decimal | None]:
    protocol = pool["protocol"]
    if protocol not in ("stratum-v1", "stratum-v2"):
        raise InvalidEvidence("pool protocol must be stratum-v1 or stratum-v2")
    if not isinstance(pool["events"], list):
        raise InvalidEvidence("outcomes must be a list")
    counts = dict.fromkeys(OUTCOMES, 0)
    known = Decimal(0)
    squares = Decimal(0)
    unknown = 0
    seen = set()
    previous_ack = run["start_unix_ms"]
    for row in pool["events"]:
        row = validate_keys(
            row, ("receipt_id", "kind", "first_submit_unix_ms", "last_submit_unix_ms",
                  "ack_unix_ms", "count", "credit"), "pool outcome",
        )
        receipt = identifier(row["receipt_id"], "pool receipt ID")
        if receipt in seen:
            raise InvalidEvidence("duplicate pool receipt")
        seen.add(receipt)
        first = uint(row["first_submit_unix_ms"], "first covered submit", minimum=1)
        last = uint(row["last_submit_unix_ms"], "last covered submit", minimum=1)
        ack = uint(row["ack_unix_ms"], "ACK", minimum=1)
        if not run["start_unix_ms"] <= first <= last <= ack < run["end_unix_ms"]:
            raise InvalidEvidence("pool receipt crosses the measurement interval")
        if ack < previous_ack:
            raise InvalidEvidence("pool outcomes are out of timestamp order")
        previous_ack = ack
        kind = row["kind"]
        if kind not in OUTCOMES:
            raise InvalidEvidence("pool outcome class is unknown")
        count = uint(row["count"], "pool outcome count", minimum=1)
        if (kind != "accepted" or protocol == "stratum-v1") and (count != 1 or first != last):
            raise InvalidEvidence("single-share outcomes need one submit and one result")
        if protocol == "stratum-v2" and count > (1 << 32) - 1:
            raise InvalidEvidence("V2 accepted count exceeds the protocol field")
        counts[kind] += count
        if kind != "accepted":
            if row["credit"] is not None:
                raise InvalidEvidence("rejected or stale work cannot carry accepted credit")
            continue
        if protocol == "stratum-v1":
            credit = v1_credit(row["credit"])
        else:
            credit = Decimal(uint(row["credit"], "V2 raw batch sum")) if row["credit"] is not None else None
            # Legacy/zero raw sums stay unknown, even if runtime status reported a fallback.
            if not credit:
                credit = None
        if credit is None:
            unknown += count
        else:
            known += credit
            if protocol == "stratum-v1":
                squares += credit * credit
    if counts != outcome_delta(pool, run):
        raise InvalidEvidence("pool outcome counters do not match the captured receipts")
    sampling_rse = (squares.sqrt() / known) if protocol == "stratum-v1" and known > 0 and not unknown else None
    return counts, known, unknown, sampling_rse


def estimate_energy(meter: dict, run: dict, meter_path: Path, *,
                    allow_zero: bool = False) -> tuple[Decimal, int, int, int]:
    if meter["source"] != "external_ac_true_power":
        raise InvalidEvidence("power source must be an independent AC true-power meter")
    identifier(meter["instrument_id"], "instrument identity")
    identifier(meter["calibration_id"], "instrument calibration receipt")
    allowed_gap = uint(meter["max_gap_ms"], "declared meter gap", minimum=1)
    rows, raw = load_meter(meter_path, allow_zero=allow_zero)
    if sha256(raw) != hash_value(meter["samples_sha256"], "meter CSV"):
        raise InvalidEvidence("meter CSV does not match its capture digest")
    start, end = run["start_unix_ms"], run["end_unix_ms"]
    aligned = [(at, mw) for at, mw in rows if start <= at <= end]
    if len(aligned) < 2 or aligned[0][0] != start or aligned[-1][0] != end:
        raise InvalidEvidence("meter has no exact samples at both interval boundaries")
    gap = 0
    integration = zero_power_ms = 0
    for (t1, mw1), (t2, mw2) in zip(aligned, aligned[1:]):
        elapsed_ms = t2 - t1
        gap = max(gap, elapsed_ms)
        integration += (mw1 + mw2) * elapsed_ms
        if mw1 == mw2 == 0:
            zero_power_ms += elapsed_ms
    if gap > allowed_gap:
        raise InvalidEvidence("meter sample gap exceeds its declared coverage bound")
    # Trapezoids in mW × ms, then convert to joules.
    return Decimal(integration) / 2_000_000, len(aligned), gap, zero_power_ms


def empty_result(run: dict, protocol: str) -> dict:
    return {
        "schema": SCHEMA,
        "run": run,
        "protocol": protocol,
        "status": "unscored",
        "reason": None,
        "outcomes": None,
        "accepted_unknown_count": None,
        "known_accepted_difficulty": None,
        "total_accepted_difficulty": None,
        "estimated_accepted_th": None,
        "estimated_accepted_th_per_s": None,
        "estimated_ac_joules": None,
        "estimated_j_per_accepted_th": None,
        "meter_accuracy_ppm": None,
        "meter_sample_count": None,
        "meter_max_gap_ms": None,
        "share_sampling_rse_approx": None,
    }


def score(pool: dict, meter: dict | None, meter_path: Path | None) -> dict:
    run = run_identity(pool)
    if pool["protocol"] not in ("stratum-v1", "stratum-v2"):
        raise InvalidEvidence("pool protocol must be stratum-v1 or stratum-v2")
    result = empty_result(run, pool["protocol"])
    with localcontext() as ctx:
        ctx.prec = 50
        work = pool_work(pool, run) if pool["coverage"] == "complete_correlated_outcomes" else None
        if meter is None and meter_path is None:
            return result | {"reason": "missing_external_ac_meter"}
        if meter is None or meter_path is None:
            raise InvalidEvidence("meter manifest and sample CSV must be supplied together")
        if run_identity(meter) != run:
            raise InvalidEvidence("pool and meter run, unit, clock, scope or interval differ")
        if meter["samples_sha256"] == pool["capture_sha256"]:
            raise InvalidEvidence("pool and meter must be independent captures")
        energy, samples, gap, _zero_power_ms = estimate_energy(meter, run, meter_path)
        accuracy = uint(meter["accuracy_ppm"], "meter stated accuracy")
        if accuracy > 1_000_000:
            raise InvalidEvidence("meter stated accuracy exceeds 100 percent")
        result.update(
            estimated_ac_joules=str(energy), meter_accuracy_ppm=accuracy,
            meter_sample_count=samples, meter_max_gap_ms=gap,
        )
        if work is None:
            return result | {"reason": "incomplete_pool_receipts"}
        counts, known, unknown, rse = work
        result.update(
            outcomes=counts, accepted_unknown_count=unknown,
            known_accepted_difficulty=str(known),
        )
        if unknown:
            return result | {"reason": "unknown_accepted_pool_credit"}
        if counts["accepted"] == 0:
            return result | {"reason": "no_accepted_pool_work"}
        th = known * HASHES_PER_DIFFICULTY_ONE / TERA
        seconds = Decimal(run["end_unix_ms"] - run["start_unix_ms"]) / 1000
        return result | {
            "status": "scored",
            "total_accepted_difficulty": str(known),
            "estimated_accepted_th": str(th),
            "estimated_accepted_th_per_s": str(th / seconds),
            "estimated_j_per_accepted_th": str(energy / th),
            "share_sampling_rse_approx": str(rse) if rse is not None else None,
        }


def read_capture_inputs(
    pool_path: Path, capture_path: Path, meter_path: Path | None,
    *, pool_sha256: str | None = None, meter_sha256: str | None = None,
    require_derived: bool = False,
) -> tuple[dict, dict | None]:
    pool = validate_keys(
        read_json(pool_path, pool_sha256),
        ("schema", "run", "protocol", "coverage", "capture_sha256",
         "counters_before", "counters_after", "events"),
        "pool manifest",
    )
    if pool["schema"] != SCHEMA or pool["coverage"] not in ("complete_correlated_outcomes", "partial"):
        raise InvalidEvidence("pool schema/coverage is unsupported")
    capture = stable_regular_bytes(capture_path, "original pool capture", CAPTURE_MAX_BYTES)
    if sha256(capture) != hash_value(pool["capture_sha256"], "original pool capture"):
        raise InvalidEvidence("pool capture does not match its manifest digest")
    if V1_CAPTURE_SCHEMA.encode() in capture.partition(b"\n")[0]:
        expected = normalize_stratum_v1(capture, run_identity(pool))
        expected = json.loads(json.dumps(expected), parse_float=Decimal)
        if pool != expected:
            raise InvalidEvidence("normalized pool manifest disagrees with its Stratum V1 capture")
    elif LEDGER_SCHEMA.encode() in capture.partition(b"\n")[0]:
        expected = normalize_bench_ledger(capture, run_identity(pool))
        expected = json.loads(json.dumps(expected, default=float), parse_float=Decimal)
        if pool != expected:
            raise InvalidEvidence("normalized pool manifest disagrees with its source ledger")
    elif require_derived:
        raise InvalidEvidence("paired admission requires independently correlated source receipts")
    if meter_path is None:
        return pool, None
    return pool, read_meter_manifest(meter_path, meter_sha256)


def read_meter_manifest(meter_path: Path, meter_sha256: str | None = None) -> dict:
    meter = validate_keys(
        read_json(meter_path, meter_sha256),
        ("schema", "run", "source", "instrument_id", "calibration_id",
         "max_gap_ms", "accuracy_ppm", "samples_sha256"),
        "meter manifest",
    )
    if meter["schema"] != SCHEMA:
        raise InvalidEvidence("meter schema is unsupported")
    return meter


def normalize_stratum_v1(capture: bytes, run: dict, *, timeline: PoolCaptureTimeline | None = None) -> dict:
    """Build the scorer manifest from the share-only stream of a single relay."""
    if not capture.endswith(b"\n"):
        raise InvalidEvidence("Stratum V1 capture needs complete JSONL records")
    start = run["start_unix_ms"]
    end = run["end_unix_ms"]
    digest = sha256(capture)
    before = dict(epoch=digest, unix_ms=start, **dict.fromkeys(OUTCOMES, 0))
    after = dict(epoch=digest, unix_ms=end, **dict.fromkeys(OUTCOMES, 0))
    fields = ("event", "sequence", "unix_ms")
    capture_start = previous = 0
    capture_end = None
    submitted = 0
    pending = {}
    events = []
    crosses_boundary = False
    for sequence, line in enumerate(capture.splitlines(), 1):
        row = json.loads(line, parse_float=Decimal, object_pairs_hook=unique_keys, parse_constant=refuse_json_constant)
        if not isinstance(row, dict) or capture_end is not None:
            raise InvalidEvidence("invalid record or records after Stratum V1 capture end")
        if uint(row.get("sequence"), "Stratum V1 sequence", minimum=1) != sequence:
            raise InvalidEvidence("Stratum V1 capture has a record gap or duplicate")
        now = uint(row.get("unix_ms"), "Stratum V1 timestamp", minimum=1)
        if now < previous:
            raise InvalidEvidence("Stratum V1 capture clock regressed")
        previous = now
        event = row.get("event")
        if sequence == 1:
            validate_keys(row, (*fields, "schema"), "Stratum V1 capture header")
            if event != "start" or row["schema"] != V1_CAPTURE_SCHEMA:
                raise InvalidEvidence("Stratum V1 capture schema is unsupported")
            capture_start = now
        elif event == "end":
            validate_keys(row, fields, "Stratum V1 capture end")
            capture_end = now
        elif event == "submit":
            validate_keys(row, (*fields, "share"), "Stratum V1 submit")
            share = uint(row["share"], "Stratum V1 share", minimum=1)
            submitted += 1
            if share != submitted:
                raise InvalidEvidence("Stratum V1 share numbers are not consecutive")
            pending[share] = now
        elif event == "outcome":
            validate_keys(row, (*fields, "share", "kind", "credit"), "Stratum V1 outcome")
            share = uint(row["share"], "Stratum V1 share", minimum=1)
            first = pending.pop(share, None)
            kind = row["kind"]
            if first is None or kind not in OUTCOMES:
                raise InvalidEvidence("Stratum V1 outcome lacks a unique submit or known outcome")
            credit = v1_credit(row["credit"])
            if credit is not None and kind != "accepted":
                raise InvalidEvidence("rejected or stale work cannot carry accepted credit")
            if timeline is not None:
                timeline.correlations.append((first, now))
            if now < start:
                before[kind] += 1
            if now < end:
                after[kind] += 1
            if start <= first and now < end:
                events.append(dict(
                    receipt_id=f"share-{share}", kind=kind, first_submit_unix_ms=first,
                    last_submit_unix_ms=first, ack_unix_ms=now, count=1,
                    credit=float(credit) if credit is not None else None,
                ))
            elif first < end and now >= start:
                crosses_boundary = True
        else:
            raise InvalidEvidence("unknown Stratum V1 capture event")
    if timeline is not None:
        timeline.start, timeline.end = capture_start, capture_end
        timeline.unanswered.extend(pending.values())
    complete = (
        capture_start <= start and capture_end is not None and end <= capture_end
        and not crosses_boundary and not any(first < end for first in pending.values())
    )
    return dict(
        schema=SCHEMA, run=run, protocol="stratum-v1", capture_sha256=digest,
        coverage="complete_correlated_outcomes" if complete else "partial",
        counters_before=before, counters_after=after, events=events,
    )


def parse_bench_ledger(
    capture: bytes, run: dict, ack_cutoff: int, *, timeline: PoolCaptureTimeline | None = None,
) -> dict:
    """Correlate source-side submits and outcome receipts across pool session epochs."""
    if not capture.endswith(b"\n"):
        raise InvalidEvidence("pool ledger needs complete JSONL records")
    start, end = run["start_unix_ms"], run["end_unix_ms"]
    fields = ("event", "sequence", "unix_ms")
    pending = {}
    seen = set()
    events = []
    submitted = delayed = late = unknown = 0
    first_record = now = 0
    last_record = protocol = None
    crosses_boundary = False
    for sequence, line in enumerate(capture.splitlines(), 1):
        record = json.loads(line, parse_float=Decimal, object_pairs_hook=unique_keys, parse_constant=refuse_json_constant)
        if not isinstance(record, dict) or last_record is not None:
            raise InvalidEvidence("invalid record or data after pool ledger end")
        if uint(record.get("sequence"), "ledger record sequence") != sequence:
            raise InvalidEvidence("pool ledger has a record gap or duplicate")
        previous, now = now, uint(record.get("unix_ms"), "ledger timestamp", minimum=1)
        if now < previous:
            raise InvalidEvidence("pool ledger clock regressed")
        event = record.get("event")
        if sequence == 1:
            validate_keys(record, (*fields, "schema", "protocol"), "pool ledger header")
            protocol = record["protocol"]
            if event != "start" or record["schema"] != LEDGER_SCHEMA or protocol not in ("stratum-v1", "stratum-v2"):
                raise InvalidEvidence("pool ledger schema or protocol is unsupported")
            first_record = now
        elif event == "submit":
            validate_keys(record, (*fields, "epoch", "share_id", "assigned_difficulty"), "pool ledger submit")
            key = (identifier(record["epoch"], "pool session epoch"), identifier(record["share_id"], "submit ID"))
            if key in seen:
                raise InvalidEvidence("duplicate submit ID inside a pool session epoch")
            seen.add(key)
            if protocol == "stratum-v2" and record["assigned_difficulty"] is not None:
                raise InvalidEvidence("V2 credit must come from an authoritative raw batch sum")
            pending[key] = now, v1_credit(record["assigned_difficulty"])
            submitted += start <= now < end
        elif event == "outcome":
            validate_keys(record, (*fields, "epoch", "share_ids", "kind", "raw_credit"), "pool ledger outcome")
            kind, ids = record["kind"], record["share_ids"]
            epoch = identifier(record["epoch"], "pool session epoch")
            if kind not in OUTCOMES or not isinstance(ids, list) or not ids:
                raise InvalidEvidence("pool ledger outcome requires known kind and correlated submit IDs")
            if (protocol == "stratum-v1" or kind != "accepted") and len(ids) != 1:
                raise InvalidEvidence("a single-share receipt requires one submit ID")
            entries = []
            for share_id in ids:
                key = epoch, identifier(share_id, "outcome submit ID")
                if key not in pending:
                    raise InvalidEvidence("pool ledger receipt has no uniquely associated pending submit")
                entries.append(pending.pop(key))
            selected = [item for item in entries if start <= item[0] < end]
            raw = record["raw_credit"]
            if (kind != "accepted" or protocol == "stratum-v1") and raw is not None:
                raise InvalidEvidence("raw credit is reserved for accepted V2 batches")
            raw = uint(raw, "raw V2 batch credit") if raw is not None else None
            if timeline is not None:
                timeline.correlations.append((min(at for at, _ in entries), now))
            if now >= start and (len(selected) != len(entries) or now >= end):
                crosses_boundary |= bool(selected) or now < end
            if not selected or now > ack_cutoff:
                late += len(selected)
                continue
            delayed += len(selected) if now >= end else 0
            credit = None
            if kind == "accepted":
                credit = selected[0][1] if protocol == "stratum-v1" else raw or None
                if len(selected) != len(entries):
                    credit = None
                if credit is None:
                    unknown += len(selected)
            events.append({
                "receipt_id": f"ledger-{sequence}", "kind": kind, "count": len(selected),
                "first_submit_unix_ms": min(item[0] for item in selected),
                "last_submit_unix_ms": max(item[0] for item in selected),
                "ack_unix_ms": now, "credit": credit,
            })
        elif event == "end":
            validate_keys(record, fields, "pool ledger footer")
            last_record = now
        else:
            raise InvalidEvidence("unknown pool ledger event")
    if timeline is not None:
        timeline.start, timeline.end = first_record, last_record
        timeline.unanswered.extend(at for at, _ in pending.values())
    counts = dict.fromkeys(OUTCOMES, 0)
    for event in events:
        counts[event["kind"]] += event["count"]
    return dict(protocol=protocol, events=events, counts=counts, submitted=submitted, delayed=delayed,
                late=late, unknown=unknown, crosses_boundary=crosses_boundary,
                covers_window=first_record <= start and last_record is not None and last_record >= end,
                covers_horizon=first_record <= start and last_record is not None and last_record >= max(end, ack_cutoff),
                unanswered=submitted - sum(counts.values()))


def normalize_bench_ledger(capture: bytes, run: dict, *, timeline: PoolCaptureTimeline | None = None) -> dict:
    start, end = run["start_unix_ms"], run["end_unix_ms"]
    ledger = parse_bench_ledger(capture, run, end - 1, timeline=timeline)
    capture_digest = sha256(capture)
    complete = (ledger["covers_horizon"] and not ledger["crosses_boundary"] and not ledger["unanswered"])
    return dict(
        schema=SCHEMA, run=run, protocol=ledger["protocol"], capture_sha256=capture_digest,
        coverage="complete_correlated_outcomes" if complete else "partial",
        counters_before=dict(epoch=capture_digest, unix_ms=start, **dict.fromkeys(OUTCOMES, 0)),
        counters_after=dict(epoch=capture_digest, unix_ms=end, **ledger["counts"]),
        events=ledger["events"],
    )


def read_availability(path: Path, expected_sha256: str, run: dict) -> dict:
    trace = validate_keys(read_json(path, expected_sha256), ("schema", "run", "intervals"), "availability trace")
    if trace["schema"] != AVAILABILITY_SCHEMA or run_identity(trace) != run:
        raise InvalidEvidence("availability trace identifies a different run or schema")
    if not isinstance(trace["intervals"], list):
        raise InvalidEvidence("availability intervals must be a list")
    duration = dict.fromkeys(("available", "planned_outage", "product_unavailable", "unobserved"), 0)
    previous = run["start_unix_ms"]
    for interval in trace["intervals"]:
        interval = validate_keys(interval, ("start_unix_ms", "end_unix_ms", "state"), "availability interval")
        begin = uint(interval["start_unix_ms"], "availability interval start")
        end = uint(interval["end_unix_ms"], "availability interval end")
        state = identifier(interval["state"], "availability state")
        if begin != previous or not begin < end <= run["end_unix_ms"] or state not in duration:
            raise InvalidEvidence("availability intervals must cover the run in contiguous non-overlapping order")
        duration[state] += end - begin
        previous = end
    if previous != run["end_unix_ms"]:
        raise InvalidEvidence("availability trace omits part of the scheduled run")
    total = run["end_unix_ms"] - run["start_unix_ms"]
    return {"duration_ms": duration, "observed_available_lower_bound_pct": str(Decimal(duration["available"]) * 100 / total),
            "available_pct": str(Decimal(duration["available"]) * 100 / total) if not duration["unobserved"] else None}


def score_transition(manifest_path: Path, capture_path: Path, meter_path: Path, meter_csv: Path,
                     availability_path: Path | None = None, *, manifest_sha256: str | None = None) -> dict:
    fields = ("schema", "run", "capture_sha256", "meter_manifest_sha256", "ack_deadline_unix_ms")
    if availability_path is not None:
        fields += ("availability_sha256",)
    manifest = validate_keys(read_json(manifest_path, manifest_sha256), fields, "transition manifest")
    if manifest["schema"] != TRANSITION_SCHEMA:
        raise InvalidEvidence("transition manifest schema is unsupported")
    run = run_identity(manifest)
    ack_cutoff = uint(manifest["ack_deadline_unix_ms"], "outcome deadline")
    if ack_cutoff < run["end_unix_ms"]:
        raise InvalidEvidence("transition outcome deadline precedes the submission window end")
    raw = stable_regular_bytes(capture_path, "original pool ledger", CAPTURE_MAX_BYTES)
    if sha256(raw) != hash_value(manifest["capture_sha256"], "pool ledger"):
        raise InvalidEvidence("pool ledger does not match its recorded digest")
    meter = read_meter_manifest(meter_path, hash_value(manifest["meter_manifest_sha256"], "meter manifest"))
    if run_identity(meter) != run or meter["samples_sha256"] == manifest["capture_sha256"]:
        raise InvalidEvidence("transition requires an independent meter for the same run")
    ledger = parse_bench_ledger(raw, run, ack_cutoff)
    availability = None
    if availability_path is not None:
        availability = read_availability(availability_path, hash_value(manifest["availability_sha256"], "availability"), run)
    start, end = run["start_unix_ms"], run["end_unix_ms"]
    # Count pool acknowledgements for submissions in this run. The separate
    # credit deadline may extend past the startup observation window.
    first_accept = next((event for event in ledger["events"]
                         if event["kind"] == "accepted" and event["ack_unix_ms"] < end), None)
    if not ledger["covers_window"]:
        acceptance = {"status": "unobserved", "elapsed_ms": None}
    elif first_accept is None:
        acceptance = {"status": "right_censored", "elapsed_ms": None}
    else:
        acceptance = {"status": "observed", "elapsed_ms": first_accept["ack_unix_ms"] - start,
                      "receipt_id": first_accept["receipt_id"]}
    acceptance["observation_window_ms"] = end - start
    with localcontext() as context:
        context.prec = 50
        energy, samples, gap, zero_power_ms = estimate_energy(meter, run, meter_csv, allow_zero=True)
        known = sum((Decimal(event["credit"]) for event in ledger["events"] if event["credit"] is not None), Decimal(0))
        th = known * HASHES_PER_DIFFICULTY_ONE / TERA
        seconds = Decimal(run["end_unix_ms"] - run["start_unix_ms"]) / 1000
        submitted = ledger["submitted"]
        reasons = [reason for present, reason in (
            (not ledger["covers_horizon"], "pool_capture_does_not_cover_outcome_deadline"),
            (bool(ledger["unknown"]), "accepted_credit_unknown"),
            (bool(ledger["unanswered"]), "submits_without_outcomes_by_deadline"),
        ) if present]
        complete = not reasons
        if th > 0 and not energy:
            raise InvalidEvidence("accepted work is incompatible with zero measured energy")
        accuracy = uint(meter["accuracy_ppm"], "meter stated accuracy")
        if accuracy > 1_000_000:
            raise InvalidEvidence("meter stated accuracy exceeds 100 percent")
        return {
            "schema": TRANSITION_SCHEMA, "status": "scored" if complete else "unscored", "reasons": reasons,
            "run": run, "availability": availability, "protocol": ledger["protocol"], "capture_covers_outcome_deadline": ledger["covers_horizon"],
            "first_pool_acceptance": acceptance,
            "meter": {"instrument_id": meter["instrument_id"], "calibration_id": meter["calibration_id"]},
            "source_capture_sha256": [manifest["capture_sha256"], meter["samples_sha256"]],
            "ack_deadline_unix_ms": ack_cutoff, "outcomes": ledger["counts"], "submitted": submitted,
            "unanswered": ledger["unanswered"], "acknowledged_after_window": ledger["delayed"],
            "acknowledged_after_deadline": ledger["late"], "accepted_unknown_count": ledger["unknown"],
            "rejected_percent_of_submits": str(Decimal(ledger["counts"]["rejected"]) * 100 / submitted) if submitted else None,
            "stale_percent_of_submits": str(Decimal(ledger["counts"]["stale"]) * 100 / submitted) if submitted else None,
            "estimated_ac_joules": str(energy), "meter_sample_count": samples, "meter_max_gap_ms": gap,
            "meter_accuracy_ppm": accuracy,
            "zero_power_sample_interval_ms": zero_power_ms,
            "known_accepted_th": str(th), "known_accepted_th_per_s": str(th / seconds),
            "estimated_j_per_accepted_th": str(energy / th) if complete and th else None,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--pool", type=Path, help="normalized pool manifest")
    source.add_argument(
        "--normalize-stratum-v1", type=Path, metavar="RUN_JSON",
        help="emit a normalized pool manifest from a proxy benchmark capture and run identity",
    )
    source.add_argument("--normalize-ledger", type=Path, metavar="RUN_JSON",
                        help="derive a settled manifest from a correlated pool source ledger")
    source.add_argument("--transition", type=Path, metavar="TRANSITION_JSON",
                        help="score an outage or restart interval through its outcome deadline")
    parser.add_argument("--pool-capture", type=Path, required=True, help="held original pool receipt")
    parser.add_argument("--meter", type=Path, help="AC meter manifest")
    parser.add_argument("--meter-csv", type=Path, help="wall_unix_ms,power_mw samples")
    parser.add_argument("--availability", type=Path, help="optional separately observed, pinned availability trace")
    args = parser.parse_args()
    if args.availability and not args.transition:
        parser.error("--availability requires --transition")
    if (args.normalize_stratum_v1 or args.normalize_ledger) and (args.meter or args.meter_csv):
        parser.error("meter inputs are only used when scoring a normalized pool manifest")
    try:
        if args.normalize_stratum_v1 or args.normalize_ledger:
            run = run_identity({"run": read_json(args.normalize_stratum_v1 or args.normalize_ledger)})
            capture = stable_regular_bytes(args.pool_capture, "pool source capture", CAPTURE_MAX_BYTES)
            if args.normalize_stratum_v1:
                print(json.dumps(normalize_stratum_v1(capture, run), indent=2))
            else:
                document = normalize_bench_ledger(capture, run)
                # V1 source decimals are f64 pool assignments, as for proxy normalizations.
                print(json.dumps(document, indent=2, default=float))
            return 0
        if args.transition:
            if args.meter is None or args.meter_csv is None:
                raise InvalidEvidence("transition requires an independent AC meter manifest and samples")
            result = score_transition(args.transition, args.pool_capture, args.meter, args.meter_csv, args.availability)
        else:
            pool, meter = read_capture_inputs(args.pool, args.pool_capture, args.meter)
            result = score(pool, meter, args.meter_csv)
    except (OSError, ValueError) as error:
        print(json.dumps({"schema": SCHEMA, "status": "invalid", "reason": str(error)}))
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "scored" else 3


if __name__ == "__main__":
    raise SystemExit(main())
