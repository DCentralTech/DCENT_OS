"""Tests for the emu-twin Stratum V1 stub pool (I2-owned).

Covers: share-target math (fail-closed semantics mirrored from the production
``dcentrald-stratum`` difficulty.rs), header construction helpers, the
handshake wire shapes the production V1 client sends, and — the core
deliverable — the stub issuing a job, the TEST computing a share itself with
real sha256d, and the stub re-validating that share by recomputation.
"""

from __future__ import annotations

import json
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import stratum_stub
from stratum_stub import (
    PDIFF1_TARGET_INT,
    StratumStub,
    build_header,
    difficulty_to_target_int,
    find_share,
    make_job,
    merkle_root,
    meets_target,
    reverse_words_per_4,
    sha256d,
    target_int_to_bytes,
)

# A difficulty low enough that a real-sha256d search succeeds in well under a
# second on one core (target ~2^238 -> ~1 in 90k nonces).
TEST_DIFFICULTY = 0.00005


# ---------------------------------------------------------------------------
# Target math (mirror of difficulty.rs contracts)
# ---------------------------------------------------------------------------


class TestTargetMath:
    def test_pdiff1_constant(self):
        assert PDIFF1_TARGET_INT == (1 << 224) - 1

    def test_difficulty_one_is_pdiff1(self):
        assert difficulty_to_target_int(1.0) == PDIFF1_TARGET_INT

    def test_non_finite_fails_closed(self):
        for bad in (float("nan"), float("inf"), float("-inf")):
            assert difficulty_to_target_int(bad) == 0

    def test_non_positive_is_accept_all_sentinel(self):
        assert difficulty_to_target_int(0.0) == (1 << 256) - 1
        assert difficulty_to_target_int(-1.0) == (1 << 256) - 1

    def test_sub_one_scales_wider_than_pdiff1(self):
        # documented stub divergence: the production client clamps <=1.0 to
        # pdiff1; the stub scales so host scenarios can find shares fast.
        # (float division: (2^224-1) rounds to 2^224, so the exact product is
        # within +-1 ulp of 2^225 — assert the relation, not the last bit)
        wide = difficulty_to_target_int(0.5)
        assert PDIFF1_TARGET_INT < wide <= (1 << 225)
        assert difficulty_to_target_int(0.25) > wide

    def test_monotone_harder_difficulty_never_easier_target(self):
        diffs = [1e-5, 1e-4, 0.5, 1.0, 2.0, 16.0, 4096.0, 1e6]
        targets = [difficulty_to_target_int(d) for d in diffs]
        for easier, harder in zip(targets, targets[1:]):
            assert harder <= easier

    def test_meets_target_is_bigendian_lte(self):
        # Bitcoin/daemon share gate (r10a-proven, wave 7): the REVERSED digest
        # (block-hash display form) is compared big-endian against the target.
        target = target_int_to_bytes(0x0102)  # 32-byte BE: ...00 01 02
        assert meets_target(b"\x01\x01" + bytes(30), target)      # rev ...01 01
        assert meets_target(b"\x02\x01" + bytes(30), target)      # rev ...01 02
        assert not meets_target(b"\x03\x01" + bytes(30), target)  # rev ...01 03
        assert not meets_target(b"\x00\x00\x01" + bytes(29), target)  # ...01 00 00


# ---------------------------------------------------------------------------
# Header construction helpers (mirror of job.rs / work.rs)
# ---------------------------------------------------------------------------


class TestHeaderMath:
    def test_reverse_words_per_4(self):
        assert reverse_words_per_4(bytes.fromhex("aabbccdd")) == bytes.fromhex("ddccbbaa")
        assert reverse_words_per_4(b"") == b""
        with pytest.raises(ValueError):
            reverse_words_per_4(b"\x00" * 3)

    def test_merkle_fold_matches_job_rs_semantics(self):
        # current = sha256d(current || branch), raw byte order, per job.rs
        coinbase_hash = bytes(range(32))
        branch = bytes(range(32, 64))
        expected = sha256d(coinbase_hash + branch)
        assert merkle_root(coinbase_hash, [branch]) == expected

    def test_header_layout_is_80_bytes_le_fields(self):
        import struct

        header = build_header(
            0x20000000, bytes(32), bytes(32), 0x66112233, 0x1D00FFFF, 0xAABBCCDD
        )
        assert len(header) == 80
        assert header[0:4] == struct.pack("<I", 0x20000000)
        assert header[68:72] == struct.pack("<I", 0x66112233)
        assert header[72:76] == struct.pack("<I", 0x1D00FFFF)
        assert header[76:80] == struct.pack("<I", 0xAABBCCDD)


# ---------------------------------------------------------------------------
# Wire behavior end-to-end over a real socket
# ---------------------------------------------------------------------------


class LineClient:
    """Minimal JSON-lines TCP client for talking to the stub directly."""

    def __init__(self, port: int, timeout: float = 10.0) -> None:
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        self.sock.settimeout(timeout)
        self._buf = bytearray()
        self._id = 0

    def close(self) -> None:
        self.sock.close()

    def request(self, method: str, params: list) -> dict:
        self._id += 1
        line = json.dumps({"id": self._id, "method": method, "params": params})
        self.sock.sendall((line + "\n").encode())
        return self.wait_for_id(self._id)

    def wait_for_id(self, request_id: int) -> dict:
        while True:
            message = self.read_message()
            if message.get("id") == request_id:
                return message

    def read_message(self) -> dict:
        while True:
            if b"\n" in self._buf:
                raw, _, rest = self._buf.partition(b"\n")
                self._buf = bytearray(rest)
                text = raw.decode().strip()
                if text:
                    return json.loads(text)
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("stub closed")
            self._buf.extend(chunk)

    def send_raw(self, text: str) -> None:
        self.sock.sendall((text + "\n").encode())


@pytest.fixture()
def stub():
    server = StratumStub(difficulty=TEST_DIFFICULTY, seed=0xABCD).start()
    yield server
    server.stop()


class TestHandshakeShapes:
    def test_subscribe_result_shape(self, stub):
        client = LineClient(stub.port)
        try:
            response = client.request("mining.subscribe", ["pytest/0.1"])
            result = response["result"]
            assert response["error"] is None
            assert isinstance(result, list) and len(result) == 3
            # result[1] = extranonce1 hex (session id), result[2] = en2 size
            extranonce1 = bytes.fromhex(result[1])
            assert len(extranonce1) >= 4
            assert result[2] == 4
        finally:
            client.close()

    def test_authorize_streams_difficulty_then_notify(self, stub):
        client = LineClient(stub.port)
        try:
            client.request("mining.subscribe", ["pytest/0.1"])
            auth = client.request("mining.authorize", ["twin.worker", "x"])
            assert auth["result"] is True
            difficulty = client.read_message()
            assert difficulty["method"] == "mining.set_difficulty"
            assert difficulty["params"] == [TEST_DIFFICULTY]
            notify = client.read_message()
            assert notify["method"] == "mining.notify"
            params = notify["params"]
            assert len(params) == 9  # client parser requires exactly these 9
            assert isinstance(params[8], bool)
            assert len(params[1]) == 64  # prev_hash hex (32 bytes)
            assert len(params[6]) == 8  # nbits
            assert len(params[7]) == 8  # ntime
        finally:
            client.close()

    def test_configure_and_extensions_answered(self, stub):
        client = LineClient(stub.port)
        try:
            configure = client.request(
                "mining.configure", [["version-rolling", "subscribe-extranonce"], {}]
            )
            result = configure["result"]
            assert result["version-rolling"] is True
            assert result["version-rolling.mask"] == "1fffe000"
            assert client.request("mining.extranonce.subscribe", [])["result"] is True
            pong = client.request("mining.ping", [])
            assert pong["result"] is None
            version = client.request("client.get_version", [])
            assert "emu-twin-stratum-stub" in version["result"]
        finally:
            client.close()

    def test_invalid_json_lines_are_ignored_not_fatal(self, stub):
        client = LineClient(stub.port)
        try:
            client.send_raw("this is not json")
            client.send_raw("")
            response = client.request("mining.subscribe", ["pytest/0.1"])
            assert isinstance(response["result"], list)
        finally:
            client.close()


class TestShareValidation:
    def test_stub_issues_job_and_validates_self_computed_share(self, stub):
        """The core contract: stub issues a job; the test finds a share with
        REAL sha256d; the stub re-validates by recomputation and accepts."""
        client = LineClient(stub.port)
        try:
            subscribe = client.request("mining.subscribe", ["pytest/0.1"])
            extranonce1 = bytes.fromhex(subscribe["result"][1])
            client.request("mining.authorize", ["twin.worker", "x"])
            difficulty_msg = client.read_message()
            assert difficulty_msg["params"] == [stub.difficulty]
            notify = client.read_message()
            job_id = notify["params"][0]

            job = stub.get_job(job_id)
            assert job is not None, "stub must track every job it issued"

            share = find_share(
                job,
                extranonce1,
                difficulty=stub.difficulty,
                max_attempts=2_000_000,
                timeout_secs=60.0,
            )
            assert share is not None, "real-sha256d search must find a low-diff share"

            response = client.request(
                "mining.submit",
                [
                    "twin.worker",
                    job_id,
                    share["extranonce2_hex"],
                    share["ntime_hex"],
                    share["nonce_hex"],
                ],
            )
            assert response["result"] is True, response
            assert response["error"] is None

            stats = stub.stats()
            assert stats["accepted"] == 1
            assert stats["rejected"] == 0
            record = stats["shares"][-1]
            assert record["share_hash"] == share["hash_hex"]
            # the stub really recomputed: the stored hash must equal sha256d
            # of the stored reconstructed header
            recomputed = sha256d(bytes.fromhex(record["header_hex"]))
            assert recomputed.hex() == record["share_hash"]
            assert recomputed[::-1] <= bytes.fromhex(record["target"])
            assert stats["latency_ms"]["last"] is not None
        finally:
            client.close()

    def test_garbage_nonce_rejected_as_above_target(self, stub):
        client = LineClient(stub.port)
        try:
            subscribe = client.request("mining.subscribe", ["pytest/0.1"])
            client.request("mining.authorize", ["twin.worker", "x"])
            client.read_message()  # set_difficulty
            notify = client.read_message()
            job_id, ntime = notify["params"][0], notify["params"][7]

            response = client.request(
                "mining.submit",
                ["twin.worker", job_id, "00000000", ntime, "deadbeef"],
            )
            assert response["result"] is False
            error = response["error"]
            assert error[1] == "share-hash-above-target"
            stats = stub.stats()
            assert stats["rejected"] == 1 and stats["accepted"] == 0
        finally:
            client.close()

    def test_unknown_job_rejected(self, stub):
        client = LineClient(stub.port)
        try:
            client.request("mining.subscribe", ["pytest/0.1"])
            client.request("mining.authorize", ["twin.worker", "x"])
            client.read_message()
            client.read_message()
            response = client.request(
                "mining.submit", ["twin.worker", "nope", "00000000", "00000000", "00000000"]
            )
            assert response["result"] is False
            assert response["error"][1] == "unknown-job"
        finally:
            client.close()

    def test_version_bits_param_with_zero_value_still_valid(self, stub):
        """An explicit zero matches omission when the base version has no
        set bits inside the negotiated mask."""
        client = LineClient(stub.port)
        try:
            subscribe = client.request("mining.subscribe", ["pytest/0.1"])
            extranonce1 = bytes.fromhex(subscribe["result"][1])
            client.request("mining.authorize", ["twin.worker", "x"])
            client.read_message()
            notify = client.read_message()
            job_id = notify["params"][0]
            job = stub.get_job(job_id)
            share = find_share(job, extranonce1, stub.difficulty, max_attempts=2_000_000)
            assert share is not None
            response = client.request(
                "mining.submit",
                [
                    "twin.worker",
                    job_id,
                    share["extranonce2_hex"],
                    share["ntime_hex"],
                    share["nonce_hex"],
                    "00000000",
                ],
            )
            assert response["result"] is True
        finally:
            client.close()


class TestJobFactory:
    def test_jobs_are_deterministic(self):
        first = make_job(3, ntime=0x66112233)
        second = make_job(3, ntime=0x66112233)
        # Job CONTENT is deterministic; issued_at is wall-clock by design
        # (TTL bookkeeping, stratum_stub.py:187) and can tick between the
        # two constructions, so it is excluded from the comparison.
        first_fields = {k: v for k, v in first.describe().items() if k != "issued_at"}
        second_fields = {k: v for k, v in second.describe().items() if k != "issued_at"}
        assert first_fields == second_fields

    def test_jobs_differ_per_index(self):
        assert make_job(1).prev_hash_hex != make_job(2).prev_hash_hex


class TestStatsAndLifecycle:
    def test_issue_job_pushes_to_authorized_sessions(self, stub):
        client = LineClient(stub.port)
        try:
            client.request("mining.subscribe", ["pytest/0.1"])
            client.request("mining.authorize", ["twin.worker", "x"])
            client.read_message()
            client.read_message()
            job = stub.issue_job(ntime=0x77889900)
            notify = client.read_message()
            assert notify["method"] == "mining.notify"
            assert notify["params"][0] == job.job_id
            assert notify["params"][7] == "77889900"
            assert stub.stats()["jobs_issued"] == 2
        finally:
            client.close()

    def test_difficulty_must_be_finite_positive(self):
        with pytest.raises(ValueError):
            StratumStub(difficulty=0.0)
        with pytest.raises(ValueError):
            StratumStub(difficulty=float("inf"))


class MemoryWire:
    """Drive the real JSON-lines dispatcher without a listening socket."""
    def __init__(self, stub):
        import io
        self.stub = stub
        self.output = io.BytesIO()
        self.session = stratum_stub._Session(stub, self.output)
        stub._register_session(self.session)
        self.handler = object.__new__(stratum_stub._StubHandler)
        self.seq = 0

    def request(self, method, params):
        self.seq += 1
        self.output.seek(0)
        self.output.truncate()
        self.handler._dispatch(self.stub, self.session, json.dumps(
            {"id": self.seq, "method": method, "params": params}))
        return json.loads(self.output.getvalue().splitlines()[0])


def fixed_job(name="kat", clean=True):
    return stratum_stub.Job(name, bytes(range(32)).hex(), "face", "cafe", [],
                            "20002000", "1d00ffff", "12345678", clean)


def test_explicit_zero_submit_clears_negotiated_field():
    pool = StratumStub()
    pool.issue_job(fixed_job())
    wire = MemoryWire(pool)
    wire.request("mining.subscribe", [])
    wire.request("mining.authorize", ["test"])
    fields = ["test", "kat", "00000000", "12345678", "00000000"]
    wire.request("mining.submit", fields + ["00000000"])
    wire.request("mining.submit", fields)
    explicit, omitted = pool.stats()["shares"]
    common = ("03020100070605040b0a09080f0e0d0c13121110171615141b1a19181f1e1d1c"
              "c3c0ea4751747dad7f1fd4d62f44cbccdd71b2fdee7d08bc076325343547c237"
              "78563412ffff001d00000000")
    assert explicit["header_hex"] == "00000020" + common
    assert explicit["share_hash"] == "af3b79782539091c17c4e2c96bbfc35bae84ae13d6a81557de1ed2fdd7d31bcb"
    assert omitted["header_hex"] == "00200020" + common
    assert omitted["share_hash"] == "d431012de4bef1809a33be46e9f65d74ebe5d9c8712019bff2819f02bf5d64a5"


def test_unknown_job_has_rejection_record():
    pool = StratumStub()
    wire = MemoryWire(pool)
    reply = wire.request("mining.submit", ["test", "missing", "00000000", "12345678", "00000001"])
    assert reply["error"][1] == "unknown-job"
    assert any(row["job_id"] == "missing" and row["reason"] == "unknown-job"
               for row in pool.stats()["shares"])


def test_ledger_replays_negotiation_and_job_boundaries(tmp_path):
    import inspect
    path = tmp_path / "pool.jsonl"
    # Exercise the wire policy on the release base before inspecting its journal.
    options = {"validate": True, "ledger": path} if "validate" in inspect.signature(StratumStub).parameters else {}
    pool = StratumStub(difficulty=1e-8, **options)
    pool.issue_job(fixed_job())
    wire = MemoryWire(pool)
    wire.request("mining.configure", [["version-rolling"], {"version-rolling.mask": "00004000"}])
    wire.request("mining.subscribe", [])
    wire.request("mining.authorize", ["test"])
    # This nonce clears both targets under both the old and negotiated masks.
    fields = ["test", "kat", "00000000", "12345678", "0000088a", "00004000"]
    assert wire.request("mining.submit", fields)["result"] is True
    duplicate = wire.request("mining.submit", fields)
    assert duplicate["result"] is False and duplicate["error"][1] == "duplicate"
    assert wire.request("mining.submit", fields[:-1] + ["00002000"])["error"][1] == "unnegotiated-version-bits"
    pool.set_difficulty(1)
    assert wire.request("mining.submit", fields[:-2] + ["00000018"])["result"] is True
    pool.issue_job(fixed_job("new", clean=False))
    assert wire.request("mining.submit", ["test", "new", *fields[2:]])["error"][1] == "share-hash-above-target"
    pool.issue_job(fixed_job("clean"))
    assert wire.request("mining.submit", fields)["error"][1] == "unknown-job"
    second = MemoryWire(pool)
    second.request("mining.configure", [["version-rolling"], {"version-rolling.mask": "00000000"}])
    second.request("mining.subscribe", [])
    second.request("mining.authorize", ["test"])
    assert second.request("mining.submit", fields)["error"][1] == "unknown-job"
    assert second.request("mining.submit", ["test", "clean", *fields[2:]])["error"][1] == "unnegotiated-version-bits"
    assert second.request("mining.submit", [])["error"][0] == 24
    records = [json.loads(line) for line in path.read_text().splitlines()]
    submits = [row for row in records if row["kind"] == "submit"]
    assert len(submits) == pool.stats()["submits_seen"] == 9
    assert all(row["delivered"] for row in submits)
    assert submits[0]["proof"]["target"] == f"{(65535 << 208) * 100000000:064x}"
    assert submits[3]["proof"]["target"] == submits[0]["proof"]["target"]
    assert submits[4]["proof"]["target"] == f"{65535 << 208:064x}"
    assert len({row["session"] for row in submits}) == 2
    for mode, numerator in (("pdiff", PDIFF1_TARGET_INT), ("bdiff", 65535 << 208)):
        assert stratum_stub.validating_target("1.25", mode) == numerator * 4 // 5
    vectors = json.loads((ROOT.parent / "scripts/fixtures/mining_kat_vectors.json").read_text())
    band = vectors["esp13"]
    for mode, accepted in (("bdiff", False), ("pdiff", True)):
        limit = stratum_stub.validating_target(band["difficulty"], mode)
        assert f"{limit:064x}" == vectors["targets"][band["difficulty"]][mode]
        assert (int(band["display_hash"], 16) <= limit) == accepted
    with pytest.raises(ValueError):
        stratum_stub.validating_target("0.00000000001", "bdiff")
