#!/usr/bin/env python3
"""Pin the complete dcentrald-stratum module and authority surface."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import unittest


REPO_ROOT = Path(__file__).resolve().parents[3]
DCENTOS_ROOT = REPO_ROOT / "projects" / "dcentos"
CRATE_ROOT = DCENTOS_ROOT / "dcentrald" / "dcentrald-stratum"
SOURCE_ROOT = CRATE_ROOT / "src"
REGISTRY_PATH = (
    DCENTOS_ROOT
    / "docs"
    / "architecture"
    / "dcentrald_stratum_module_registry.json"
)
LEDGER_PATH = (
    REPO_ROOT
    / "docs"
    / "dev"
    / "2026-08-05-hardware-supremacy-campaign"
    / "capability-ledger.json"
)

PUBLIC_PATTERNS = {
    "structs": r"^pub struct\s+",
    "enums": r"^pub enum\s+",
    "traits": r"^pub trait\s+",
    "type_aliases": r"^pub type\s+",
    "functions_and_methods": r"^\s*pub(?:\s+(?:async|const|unsafe))*\s+fn\s+",
    "constants": r"^pub const\s+",
    "statics": r"^pub static\s+",
}

TEST_PATTERN = re.compile(
    r"#\[(?:tokio::)?test(?:\([^\]]*\))?\]\s*"
    r"(?:#\[[^\]]+\]\s*)*(?:async\s+)?fn\s+([A-Za-z0-9_]+)"
)

# module, source below src/, compile feature, surface class, all-feature tests
MODULE_SPECS = [
    ("acceptance_tracker", "acceptance_tracker.rs", None, "accounting_state", 9),
    ("coin", "coin.rs", "scrypt-l7", "algorithm_catalog", 5),
    # Z4 DATUM lane D1 (2026-11-06): the OCEAN DATUM wire grammar —
    # default-OFF behind the `datum` feature (the staged-feature law;
    # DATUM_PROTOCOL_SUPPORTED stays false regardless).
    ("datum", "datum/mod.rs", "datum", "namespace", 0),
    ("datum.frame", "datum/frame.rs", "datum", "codec_parser", 13),
    ("datum.crypto", "datum/crypto.rs", "datum", "cryptographic_transport", 8),
    ("datum.messages", "datum/messages.rs", "datum", "protocol_state_machine", 16),
    # Z4 DATUM lane D2 (2026-11-06): the session state machine (handshake
    # establishment, nonce/session-key law, the typed failure vocabulary for
    # D3's V1-backup ladder; generic over any AsyncRead+AsyncWrite pipe —
    # no socket, no daemon wiring) and the in-process mock DATUM Prime
    # double (real crypto, deterministic keys, never shipped). Same law as
    # D1: default-OFF, out of every profile row, no DATUM_PROTOCOL_SUPPORTED
    # change.
    ("datum.client", "datum/client.rs", "datum", "network_runtime", 18),
    ("datum.double", "datum/double.rs", "datum", "test_harness", 6),
    # Z4 DATUM lane D3 (2026-11-07): the transport + V1-fallback ladder.
    # Same law as D1/D2: default-OFF, out of every profile row, no
    # DATUM_PROTOCOL_SUPPORTED change. config = the additive [datum]
    # section (endpoint + pinned pool identity + stint window); transport
    # = the TCP connector + reconnect-driven session pump over a connector
    # seam (tests run the D2 double in-process, loopback-only, the pinned
    # ocean.xyz endpoint never dialed); ladder = the typed
    # DatumFailure→V1-backup bridge + the channel-trio fallback client on
    # the EXISTING StratumV1Client ladder. messages repinned 15 -> 16: the
    # whole-block error-outcome round-trip regression the D3 pump's honest
    # NoJob replies surfaced (decode consumed the status byte twice).
    ("datum.config", "datum/config.rs", "datum", "dto_catalog", 6),
    ("datum.transport", "datum/transport.rs", "datum", "network_transport", 8),
    ("datum.ladder", "datum/ladder.rs", "datum", "network_runtime", 7),
    # Z4 DATUM lane D4 (2026-11-07): the mining loop + template engine, and
    # THE ATOMIC FLAG FLIP (same lane, flip commit): DATUM_PROTOCOL_SUPPORTED
    # false -> true, refuse_datum_protocol follows the feature cut (naming is
    # honest where the client is compiled in; no-datum builds still refuse),
    # and the router refuses datum* protocol STRINGS in every build
    # (refuse_datum_routing — the [datum] section is the only path). The
    # datum feature itself stays default-OFF (opt-in client, sim-proven;
    # live ocean.xyz + public claim + matrix promotion stay D5). template =
    # the GBT source + coinbase assembly (BIP34 minimal push, pool outputs
    # verbatim, BIP141 commitment) + merkle math; mining = the session
    # driver: GBT -> 0x10/0x11 -> job on job_tx -> share -> local check ->
    # 0x27 -> 0x8F -> local-vs-pool accounting; block-found -> local node;
    # 0xF9 + poll refresh. ladder repinned 5 -> 6: the full-loop fallback
    # e2e (kill datum mid-loop -> V1 backup serves -> stint -> datum
    # resumes mining). mining's bitcoind spawn is env-gated
    # (DCENT_DATUM_REGTEST_BITCOIND) exactly like v2.jd's.
    ("datum.template", "datum/template.rs", "datum", "work_builder", 16),
    ("datum.mining", "datum/mining.rs", "datum", "network_runtime", 19),
    ("derivations", "derivations.rs", None, "pure_derivation", 16),
    ("pool_api", "pool_api.rs", None, "dto_catalog", 28),
    ("pool_failover", "pool_failover.rs", None, "state_machine", 20),
    ("pool_quality", "pool_quality.rs", None, "telemetry_projection", 13),  # 13 (was 12) since 2026-10-14 wave-12: diff-u32 boundary-proof test
    # quota_scheduler census repinned 28 -> 31 (2026-11-05 round-4 W2): the
    # three QR-01 backoff-law tests (doubling cap, nothing-to-protect fast
    # path, mark_alive reset) landed with the dead-probe teardown backoff.
    # QUOTA-LIVENESS repin 31 -> 45 (2026-11-05 round-4 W3): the
    # submitted_target_work accounting mode tests (mode parse, exact
    # nanowork conversion, rejecting-pool rotation with the accepted-law
    # starvation control, paired recording in both modes, mixed-target
    # expected-work normalization, long-run convergence, GCD scale
    # invariance, the (3,1) work segment, the 2^96-cap no-overflow corner,
    # garbage-difficulty fail-closed, QR-01 orthogonality, paired
    # snapshot columns).
    ("quota_scheduler", "quota_scheduler.rs", None, "state_machine", 47),
    # Z4 DATUM lane D3 (2026-11-07): router repinned 37 -> 44 — the seven
    # fn-gated (feature="datum") validate_datum_contract / router-seam
    # tests; every profile row keeps its census (datum tests are excluded
    # from all profiles by the gate).
    ("router", "router.rs", None, "runtime_router", 47),
    ("scrypt", "scrypt.rs", None, "algorithm_contract", 2),
    ("share_pipeline", "share_pipeline.rs", None, "work_validation", 2),
    # types.rs test census repinned 35 -> 43 (test-debt wave 11, 2026-10-13):
    # eight tests landed with the jd-blockfound producer wiring (633cc3c06)
    # and the config-robustness pool/d= + donation-gate work (07b00a346)
    # after the bd077d93a-era pin.
    # FIX-H / H-03 (2026-11-03): +1 no-notify serde-default pin (was 50).
    ("types", "types.rs", None, "dto_catalog", 53),
    ("url_validator", "url_validator.rs", None, "parser_policy", 37),
    ("v1", "v1/mod.rs", None, "namespace", 0),
    # Inline tests only; literal cfg(test) include! sources are owned below.
    # v1.client census repinned 162 -> 163 (2026-11-05 round-4 W2): the
    # QR-03 pool3-without-pool2 scheduler-refusal test.
    # QUOTA-LIVENESS repin 163 -> 165 (2026-11-05 round-4 W3): the
    # accounting-mode scheduler-construction test + the paired-telemetry
    # snapshot test landed with the submitted-work charge site.
    # H-09: changed-tip admission, stale-work retirement, and session isolation.
    # Eager-handshake regression: wire order and notify-time pool difficulty.
    # Session difficulty starts fresh after authorization on every reconnect.
    ("v1.client", "v1/client.rs", None, "network_runtime", 175),
    ("v1.codec", "v1/codec.rs", None, "codec_parser", 18),
    # FIX-H / H-03 (2026-11-03): +2 keepalive/read-timeout coherence and
    # connect-path source-contract tests (was 31).
    ("v1.connection", "v1/connection.rs", None, "network_transport", 36),
    ("v1.difficulty", "v1/difficulty.rs", None, "pure_derivation", 38),
    ("v1.job", "v1/job.rs", None, "work_builder", 28),
    ("v1.messages", "v1/messages.rs", None, "codec_parser", 63),
    ("v1.policy", "v1/policy.rs", None, "parser_policy", 2),
    ("v1.mock_pool", "v1/mock_pool.rs", "mock-pool", "test_harness", 2),
    ("v2", "v2/mod.rs", None, "namespace", 0),
    ("v2.adapter", "v2/adapter.rs", "sv2", "work_adapter", 44),
    ("v2.auth", "v2/auth.rs", "sv2", "authentication_policy", 9),
    ("v2.channel", "v2/channel.rs", "sv2", "protocol_state_machine", 75),
    ("v2.client", "v2/client.rs", "sv2", "network_runtime", 58),
    (
        "v2.difficulty_autotune",
        "v2/difficulty_autotune.rs",
        "sv2",
        "pure_derivation",
        19,
    ),
    ("v2.framing", "v2/framing.rs", "sv2", "codec_parser", 22),
    ("v2.jd", "v2/jd.rs", "jd", "network_runtime", 29),
    ("v2.jd_block_found", "v2/jd_block_found.rs", "jd", "network_runtime", 10),
    ("v2.noise", "v2/noise.rs", "sv2", "cryptographic_transport", 49),
    ("v2.test_server", "v2/test_server.rs", "mock-pool", "test_harness", 2),
    ("v2.types", "v2/types.rs", "sv2", "dto_catalog", 17),
    ("version_mask", "version_mask.rs", None, "work_validation", 4),
    ("work", "work.rs", None, "work_validation", 34),
    ("work_domain", "work_domain.rs", None, "allocator_state", 5),
]

# Explicit cfg(test) include! ownership: these are compiled library tests, not
# standalone integration targets or new production modules. Raw src/ regexes
# missed the first 27 tests even before the quota work; compiled default --list
# now corroborates the total including all 39 imported test functions.
INCLUDED_TEST_SPECS = {
    "v1.client": [
        ("../../tests/support/v1_partial_write.rs", 1),
        ("../../tests/support/v1_bip310_session_negotiation.rs", 27),
        ("../../tests/support/v1_quota_drain.rs", 12),
    ],
    "work": [
        ("../tests/support/b3_bb_work_tests.rs", 1),
    ],
}

PROFILE_SPECS = [
    # Module/library counts are complete source censuses including declared
    # literal test imports and direct function gates, not execution claims.
    # Integration/doc columns preserve their historical selected scope; the
    # package column is their arithmetic sum with the current library census.
    # 2026-11-05 round-4 W2 repin: +4 ungated tests (3 QR-01 backoff laws in
    # quota_scheduler, 1 QR-03 hole-refusal in v1.client) land in every
    # profile's library census; package totals follow the arithmetic sum.
    # QUOTA-LIVENESS repin (2026-11-05 round-4 W3): +16 ungated tests (14
    # submitted_target_work scheduler laws + 2 client construction/
    # telemetry tests) land in every profile's library census; package
    # totals follow the arithmetic sum.
    # Explicit pool dialect: +2 ungated serde controls and +3 SV2 client
    # custody/bookkeeping regressions. Integration subtotals remain selected.
    # The V1 connect budget adds three ungated tests. The V2 channel and
    # client already contain five additional tests in the SV2 profiles.
    # WP-22: +2 ungated tests (1 in v1.difficulty for exact bdiff1 vectors and
    # 1 in v1_bip310_session_negotiation.rs for per-delivered-job version validation).
    # B3: +1 ungated test in tests/support/b3_bb_work_tests.rs (work.rs).
    ("v1_only", [], 23, 710, 1, 1, 712),
    ("sv2_only", ["sv2"], 31, 996, 1, 1, 998),
    ("default", ["sv2", "jd"], 33, 1039, 1, 1, 1041),
    ("scrypt_l7", ["sv2", "jd", "scrypt-l7"], 34, 1044, 1, 1, 1046),
    ("mock_default", ["sv2", "jd", "mock-pool"], 35, 1047, 12, 1, 1060),
    # DATUM D1 (2026-11-06): the datum modules are default-OFF and gated out of
    # every profile row here (module cell 36, library 1018 unchanged); the
    # all-feature LIBRARY total moves 1018→1054 via tests_all_features sums.
    # DATUM D2 (2026-11-06): same law — datum.client (+18) and datum.double
    # (+6) join the tests_all_features sums only (1054→1078); every profile
    # row keeps its cells.
    # DATUM D3 (2026-11-07): same law — datum.config (+6), datum.transport
    # (+8), datum.ladder (+5), datum.messages (+1 regression) and the
    # router datum-gate tests (+7) join the tests_all_features sums only
    # (1078→1105); every profile row keeps its cells.
    # DATUM D4 (2026-11-07): same law through THE FLAG FLIP — the feature
    # stays default-OFF (opt-in client), so datum.template (+11),
    # datum.mining (+9) and the datum.ladder e2e (+1) join the
    # tests_all_features sums only (1105→1139); every profile row keeps
    # its cells.
    ("all_features", ["sv2", "jd", "scrypt-l7", "mock-pool"], 36, 1052, 12, 1, 1065),
]

INTEGRATION_SPECS = [
    # Modern response ownership, complete fields, atomic initialization and
    # terminal disconnect; explicit legacy compatibility controls retained.
    ("sv2_open_admission", "tests/sv2_open_admission.rs", "sv2", 11),
    # Exact numeric U256 custody, both job dialects and both channel types.
    ("sv2_target_custody", "tests/sv2_target_custody.rs", "sv2", 6),
    # Explicit modern OPTION dialect, strict parsing, opaque future activation,
    # legacy defaults and composition with the independently pinned header.
    ("sv2_job_wire_dialects", "tests/sv2_job_wire_dialects.rs", "sv2", 18),
    # Independent nonuniform raw-header oracle for the four SV2/V1 adapter
    # boundaries. The whole target requires JD, which also enables SV2.
    ("sv2_header_byte_order", "tests/sv2_header_byte_order.rs", "jd", 4),
    ("sv2_multi_pool", "tests/sv2_multi_pool.rs", "mock-pool", 17),
    ("v1_mock_pool", "tests/v1_mock_pool.rs", "mock-pool", 2),
    ("v1_parser_corpus", "tests/v1_parser_corpus.rs", None, 1),
    # FIX-H / H-03 (2026-11-03): kernel getsockopt verification of the
    # pool-socket keepalive options (the lib forbids unsafe code, so the
    # raw socket-option reads live in this integration-test crate).
    ("pool_socket_keepalive", "tests/pool_socket_keepalive.rs", None, 2),
    # QUOTA-LIVENESS repin 3 -> 5 (2026-11-05 round-4 W3): the rejecting-
    # pool 24 h trace replay (accepted-accounting starvation control +
    # submitted_work rotation) and the QR-01 orthogonality replay
    # (rejecting-but-writing pool stays live; dead pool keeps the probe
    # ladder).
    ("v1_quota_pool_group", "tests/v1_quota_pool_group.rs", None, 5),
    ("known_answer_vectors", "tests/known_answer_vectors.rs", None, 1),
    ("wp22_bdiff", "tests/wp22_bdiff.rs", None, 1),
]

DIRECT_CONSUMERS = [
    "DCENT_OS_Antminer/dcentrald/dcentrald",
    "DCENT_OS_Antminer/dcentrald/dcentrald-api",
    "DCENT_OS_Antminer/dcentrald/fuzz",
    "DCENT_OS_Antminer/dcentrald/hotpath-benches",
    "DCENT_OS_Antminer/tools/sv2-interop",
]

SURFACE_CLASSES = {
    "accounting_state": "In-memory accepted/rejected share accounting; no pool truth oracle.",
    "algorithm_catalog": "Feature-gated coin/algorithm vocabulary; no Scrypt implementation or miner route.",
    "pure_derivation": "Pure bounded arithmetic and formatting from caller-owned values.",
    "dto_catalog": "Protocol/config/status vocabulary; construction is not observation or admission.",
    "state_machine": "In-memory failover transitions; runtime drive remains separately gated.",
    "telemetry_projection": "Projection of locally observed protocol state; not pool-side ground truth.",
    "runtime_router": "Selects and launches configured clients; it grants no endpoint trust by itself.",
    "algorithm_contract": "Scrypt wire facts plus an explicit unimplemented share-check refusal.",
    "work_validation": "Host work construction/validation; accepted local hashes are not pool acceptance.",
    "parser_policy": "URL/parser admission policy; parsing does not authenticate DNS or the peer.",
    "namespace": "Public module namespace with feature-gated children.",
    "network_runtime": "Async TCP protocol runtime; network contact occurs only when a consumer runs it.",
    "codec_parser": "Bounded wire encoding/decoding over caller-owned bytes.",
    "network_transport": "V1 TCP/TLS transport with configured endpoint authority.",
    "work_builder": "Transforms jobs into host work; no ASIC dispatch or share-delivery proof.",
    "test_harness": "Feature-gated loopback-only mock server/client helpers; never production-default.",
    "work_adapter": "Maps SV2 channel/job state into shared work vocabulary.",
    "authentication_policy": "Authority-key and local-only exception policy; no key provisioning owner.",
    "protocol_state_machine": "SV2 channel transitions and bounded frame handling.",
    "cryptographic_transport": "Noise encryption and certificate verification; endpoint trust requires a pinned key.",
    "allocator_state": "Finite V1 extranonce/generation allocation in memory.",
}


def public_census(text: str) -> dict[str, int]:
    return {
        name: len(re.findall(pattern, text, re.MULTILINE))
        for name, pattern in PUBLIC_PATTERNS.items()
    }


def names_of(text: str) -> list[str]:
    # S22-12 (ADVERSARIAL-S22 LOW): was 'test_names' — pytest collected
    # it as a test and ERRORed at setup in every run (the 'text' param
    # matches no fixture). A helper must not carry the test_ prefix.
    return TEST_PATTERN.findall(text)


def manifest_section_keys(text: str, section: str) -> set[str]:
    keys: set[str] = set()
    active = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            active = line == f"[{section}]"
            continue
        if active and line and not line.startswith("#") and "=" in line:
            keys.add(line.split("=", 1)[0].strip())
    return keys


def manifest_features(text: str) -> dict[str, list[str]]:
    features: dict[str, list[str]] = {}
    active = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line.startswith("[") and line.endswith("]"):
            active = line == "[features]"
            continue
        if not active or not line or "=" not in line:
            continue
        name, value = (part.strip() for part in line.split("=", 1))
        features[name] = re.findall(r'"([^"]+)"', value)
    return features


def pub_use_statements(text: str) -> list[str]:
    statements: list[str] = []
    pending: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not pending and line.startswith("pub use "):
            pending.append(line)
        elif pending:
            pending.append(line)
        if pending and line.endswith(";"):
            statements.append(" ".join(" ".join(pending).split()))
            pending = []
    if pending:
        raise AssertionError("unterminated pub use statement")
    return statements


def feature_active(required: str | None, enabled: set[str]) -> bool:
    return required is None or required in enabled


def included_test_sources(module: str, path: Path, text: str) -> list[dict]:
    """Own exact literal test imports without promoting them to public modules."""
    includes = list(re.finditer(r'^\s*include!\("([^"\n]+\.rs)"\);', text, re.MULTILINE))
    declared = INCLUDED_TEST_SPECS.get(module, [])
    if [match.group(1) for match in includes] != [name for name, _ in declared]:
        raise AssertionError(f"unregistered or reordered include! test source in {module}")
    if not includes:
        return []
    test_module = re.search(r"#\[cfg\(test\)\]\s*mod\s+tests\s*\{", text)
    if test_module is None or any(match.start() < test_module.start() for match in includes):
        raise AssertionError(f"included tests lack cfg(test) ownership in {module}")
    result = []
    for (relative, expected), match in zip(declared, includes):
        target = (path.parent / relative).resolve()
        try:
            target.relative_to((CRATE_ROOT / "tests" / "support").resolve())
        except ValueError as error:
            raise AssertionError(f"included test source escapes support directory: {relative}") from error
        body = target.read_text(encoding="utf-8")
        if "include!(" in body:
            raise AssertionError(f"nested test import requires explicit registry support: {relative}")
        actual = len(names_of(body))
        if actual != expected:
            raise AssertionError(f"{relative} included test census drifted: {actual} != {expected}")
        result.append({
            "source": target.relative_to(REPO_ROOT).as_posix(),
            "include_literal": relative,
            "tests_all_features": actual,
            "authority": "cfg(test) library source included by the owning module; not a standalone integration target",
        })
    return result


def module_test_source_texts(row: dict) -> list[str]:
    return [
        (REPO_ROOT / source).read_text(encoding="utf-8")
        for source in [row["source"], *[item["source"] for item in row.get("included_test_sources", [])]]
    ]


def profile_library_test_census(rows: list[dict], enabled: set[str]) -> int:
    """Count module and direct test-function feature gates without running Rust.

    Current direct test gates use only cfg(feature = "..."). Fail on a new
    cfg expression instead of guessing its meaning or retaining a stale pin.
    """
    total = 0
    attributed_fn = re.compile(
        r"(?P<attrs>(?:\s*#\[[^\]]+\]\s*)+)"
        r"(?:async\s+)?fn\s+(?P<name>[A-Za-z0-9_]+)"
    )
    for row in rows:
        if not feature_active(row["compile_feature"], enabled):
            continue
        text = "\n".join(module_test_source_texts(row))
        discovered = []
        for match in attributed_fn.finditer(text):
            attrs = match["attrs"]
            if not re.search(r"#\[(?:tokio::)?test(?:\(|\])", attrs):
                continue
            discovered.append(match["name"])
            gates = re.findall(r"#\[cfg\((.*?)\)\]", attrs)
            required = []
            for gate in gates:
                feature = re.fullmatch(r'feature\s*=\s*"([^"]+)"', gate.strip())
                if feature is None:
                    raise AssertionError(f"unhandled test cfg in {row['module']}: {gate}")
                required.append(feature.group(1))
            if all(feature in enabled for feature in required):
                total += 1
        if discovered != names_of(text):
            raise AssertionError(f"profile test parser drifted in {row['module']}")
    return total


def build_registry() -> dict[str, object]:
    rows = []
    texts = [(SOURCE_ROOT / "lib.rs").read_text(encoding="utf-8")]
    for module, source, feature, surface_class, expected_tests in MODULE_SPECS:
        path = SOURCE_ROOT / source
        text = path.read_text(encoding="utf-8")
        texts.append(text)
        discovered_tests = len(names_of(text))
        if discovered_tests != expected_tests:
            raise AssertionError(
                f"{module} inline test census drifted: {discovered_tests} != {expected_tests}"
            )
        imports = included_test_sources(module, path, text)
        rows.append(
            {
                "module": module,
                "source": (
                    "DCENT_OS_Antminer/dcentrald/dcentrald-stratum/src/" + source
                ),
                "compile_feature": feature,
                "surface_class": surface_class,
                "inline_tests_all_features": discovered_tests,
                "included_test_sources": imports,
                "tests_all_features": discovered_tests + sum(item["tests_all_features"] for item in imports),
                "public_definition_census": public_census(text),
                "ledger_rows": [],
            }
        )

    integration_rows = []
    for name, source, feature, expected_tests in INTEGRATION_SPECS:
        path = CRATE_ROOT / source
        discovered_tests = len(names_of(path.read_text(encoding="utf-8")))
        if discovered_tests != expected_tests:
            raise AssertionError(
                f"{name} integration census drifted: {discovered_tests} != {expected_tests}"
            )
        integration_rows.append(
            {
                "name": name,
                "source": "DCENT_OS_Antminer/dcentrald/dcentrald-stratum/" + source,
                "compile_feature": feature,
                "tests": discovered_tests,
            }
        )

    profiles = []
    for (
        name,
        features,
        expected_modules,
        library_tests,
        integration_tests,
        doc_tests,
        package_tests,
    ) in PROFILE_SPECS:
        enabled = set(features)
        active_modules = sorted(
            row["module"]
            for row in rows
            if feature_active(row["compile_feature"], enabled)
        )
        if len(active_modules) != expected_modules:
            raise AssertionError(
                f"{name} module census drifted: {len(active_modules)} != {expected_modules}"
            )
        discovered_library_tests = profile_library_test_census(rows, enabled)
        if discovered_library_tests != library_tests:
            raise AssertionError(
                f"{name} library census drifted: {discovered_library_tests} != {library_tests}"
            )
        if package_tests != library_tests + integration_tests + doc_tests:
            raise AssertionError(f"{name} selected package total is not the declared census sum")
        profiles.append(
            {
                "name": name,
                "features": features,
                "active_modules": active_modules,
                "library_tests": library_tests,
                "library_tests_basis": "exact source module, declared cfg(test) literal imports, and direct test-function feature-gate census; not execution",
                "integration_tests": integration_tests,
                "doc_tests": doc_tests,
                "package_tests": package_tests,
                "benchmarks": 0,
            }
        )

    manifest = (CRATE_ROOT / "Cargo.toml").read_text(encoding="utf-8")
    all_source = "\n".join(texts)
    return {
        "schema_version": 1,
        "generated": "2026-11-19",
        "crate": "dcentrald-stratum",
        "crate_root": "DCENT_OS_Antminer/dcentrald/dcentrald-stratum/src/lib.rs",
        "authority_ceiling": (
            "Protocol clients, local work validation, encrypted transcripts, and "
            "loopback mock acceptance do not prove DNS/peer identity, pool custody, "
            "live accepted shares, payout correctness, miner hardware identity, ASIC "
            "dispatch, safe operating points, or any hardware actuator."
        ),
        "ledger_scope_reason": (
            "No current hardware-capability ledger row names dcentrald-stratum as an "
            "evidence anchor. Network protocol maturity cannot be laundered into "
            "silicon, carrier, power, thermal, work-delivery, or share-acceptance maturity."
        ),
        "source_policy": {
            "rust_source_files": len(list(SOURCE_ROOT.rglob("*.rs"))),
            "public_module_files": len(rows),
            "source_bytes": sum(path.stat().st_size for path in SOURCE_ROOT.rglob("*.rs")),
            "unsafe_blocks": len(re.findall(r"\bunsafe\s*\{", all_source)),
            "test_sources_outside_src": [
                item["source"] for row in rows for item in row["included_test_sources"]
            ],
            "production_network_runtime": [
                "v1.client",
                "v1.connection",
                "v2.client",
                "v2.jd",
            ],
            "production_filesystem_or_subprocess": [],
            # DATUM D4 (2026-11-07): datum.mining joins v2.jd in the
            # env-gated real-bitcoind law — an explicitly selected binary
            # path, never a surprise spawn.
            "test_only_external_subprocess": [
                {
                    "module": "v2.jd",
                    "env_gate": "DCENT_SV2_JD_REGTEST_BITCOIND",
                    "default": "in-process high-fidelity mock",
                },
                {
                    "module": "datum.mining",
                    "env_gate": "DCENT_DATUM_REGTEST_BITCOIND",
                    "default": "in-process double + deterministic sim source",
                },
            ],
        },
        "surface_classes": SURFACE_CLASSES,
        "modules": rows,
        "root_surface": {
            "public_modules": [
                row["module"] for row in rows if "." not in row["module"]
            ],
            "public_use_statements": pub_use_statements(texts[0]),
            "direct_public_definition_census": public_census(texts[0]),
            "direct_tests": len(names_of(texts[0])),
        },
        "public_definition_totals": public_census(all_source),
        "all_feature_library_tests": sum(row["tests_all_features"] for row in rows),
        "integration_tests": integration_rows,
        "profiles": profiles,
        "package_test_count_scope": (
            "Profile integration_tests and doc_tests retain historical selected "
            "subtotals; package_tests is their sum with the exact library census, "
            "not a complete package test census. Additional integration targets "
            "and updated per-profile integration/doc discovery remain outside "
            "this selected inventory. None of these counts implies execution."
        ),
        "features": manifest_features(manifest),
        "direct_dependencies": sorted(manifest_section_keys(manifest, "dependencies")),
        "dev_dependencies": sorted(manifest_section_keys(manifest, "dev-dependencies")),
        "direct_consumers": DIRECT_CONSUMERS,
        "security_invariants": [
            "the crate forbids unsafe code",
            "remote SV2 mining and JD peers require an exact authority key",
            "TOFU and explicit cleartext are restricted to the connected socket's loopback peer",
            "present-but-invalid authority keys never downgrade",
            "SV2 mining transport always uses Noise; JD cleartext is a local test exception only",
            "mock-pool server helpers are absent from production-default builds",
            "real bitcoind regtest execution requires an explicit environment path",
            "the removed sv2-pure-rust feature cannot advertise an unimplemented k256 fallback",
        ],
        "known_external_blockers": [
            "live accepted SV2 shares and pool accounting remain BENCH_HOLD",
            "remote endpoint trust requires operator-provisioned authority-key URLs",
            "Job Declaration is an opt-in supervisor/probe path, not proven work injection",
            # DATUM D4 flip (2026-11-07): the client is implemented and
            # sim-proven (opt-in feature); what stays gated is the LIVE pool.
            "OCEAN DATUM live-pool round-trip (ocean.xyz) remains D5/operator-gated; the client is sim-proven and opt-in — the public parity claim and matrix promotion are not yet earned",
            "the Scrypt share-check path explicitly refuses as unimplemented",
        ],
    }


class DcentraldStratumModuleRegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.expected = build_registry()
        cls.registry = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))

    def test_registry_is_exact_and_complete(self) -> None:
        self.assertEqual(self.registry, self.expected)
        self.assertEqual(len(self.registry["modules"]), 47)
        self.assertEqual(self.registry["source_policy"]["rust_source_files"], 48)
        # 923 prior inline cases +42 scheduler +10 client +39 owned imports
        # (QUOTA-LIVENESS W3: +14 scheduler +2 client for the
        # submitted_target_work accounting mode). DATUM D3 (2026-11-07):
        # +27 (datum config/transport/ladder + the messages regression +
        # router datum-gate tests) → 1105. DATUM D4 (2026-11-07, the flag
        # flip lane): +21 (datum.template +11, datum.mining +9, the
        # datum.ladder full-loop fallback e2e +1) → 1139.
        self.assertEqual(self.registry["all_feature_library_tests"], 1176)
        # DATUM D3 (2026-11-07): +35 public definitions (DatumConfig +
        # endpoint/connector/params types, the ladder bridge + fallback
        # client, the transport pump, router seam fns) → 765. DATUM D4
        # (2026-11-07): +40 (GbtTemplate/txn + HttpGbtSource + the
        # assembly math + errors in datum.template; the mining config/
        # channels/accounting/report + MockDatumTemplateSource seam in
        # datum.mining; with_template_source on the ladder) → 805.
        # The shared full-header validator exposes one multi-target entry point.
        # WP-22 adds DifficultyTargetBasis + 3 bdiff helpers + 2 V1 firmware constructors (+6).
        self.assertEqual(sum(self.registry["public_definition_totals"].values()), 862)

    def test_module_source_and_test_bijection_is_exact(self) -> None:
        registered = {Path(row["source"]).relative_to(
            "DCENT_OS_Antminer/dcentrald/dcentrald-stratum/src"
        ).as_posix() for row in self.registry["modules"]}
        discovered = {
            path.relative_to(SOURCE_ROOT).as_posix()
            for path in SOURCE_ROOT.rglob("*.rs")
            if path.name != "lib.rs"
        }
        self.assertEqual(registered, discovered)
        self.assertEqual(
            sum(row["tests_all_features"] for row in self.registry["modules"]),
            1176,
        )

    def test_imported_library_tests_have_exact_owner_and_no_ledger_authority(self) -> None:
        rows = {row["module"]: row for row in self.registry["modules"]}
        owner = rows["v1.client"]
        self.assertEqual(owner["inline_tests_all_features"], 175)
        self.assertEqual(owner["tests_all_features"], 215)
        self.assertEqual(
            [(Path(item["source"]).name, item["tests_all_features"]) for item in owner["included_test_sources"]],
            [("v1_partial_write.rs", 1), ("v1_bip310_session_negotiation.rs", 27), ("v1_quota_drain.rs", 12)],
        )
        self.assertEqual(owner["ledger_rows"], [])
        work_owner = rows["work"]
        self.assertEqual(work_owner["inline_tests_all_features"], 34)
        self.assertEqual(work_owner["tests_all_features"], 35)
        self.assertEqual(
            [(Path(item["source"]).name, item["tests_all_features"]) for item in work_owner["included_test_sources"]],
            [("b3_bb_work_tests.rs", 1)],
        )
        self.assertEqual(work_owner["ledger_rows"], [])
        self.assertEqual(rows["quota_scheduler"]["ledger_rows"], [])
        self.assertEqual(rows["quota_scheduler"]["surface_class"], "state_machine")
        self.assertTrue(all(not row["included_test_sources"] for name, row in rows.items() if name not in {"v1.client", "work"}))
        self.assertTrue(all(profile["package_tests"] == profile["library_tests"] + profile["integration_tests"] + profile["doc_tests"] for profile in self.registry["profiles"]))

    def test_unregistered_literal_import_is_refused(self) -> None:
        path = SOURCE_ROOT / "v1" / "client.rs"
        text = path.read_text(encoding="utf-8").replace(
            'include!("../../tests/support/v1_quota_drain.rs");',
            'include!("../../tests/support/unregistered.rs");',
        )
        with self.assertRaisesRegex(AssertionError, "unregistered or reordered"):
            included_test_sources("v1.client", path, text)

    def test_library_import_without_test_only_owner_is_refused(self) -> None:
        path = SOURCE_ROOT / "v1" / "client.rs"
        text = path.read_text(encoding="utf-8").replace(
            "#[cfg(test)]\nmod tests {", "mod tests {", 1,
        )
        with self.assertRaisesRegex(AssertionError, r"cfg\(test\) ownership"):
            included_test_sources("v1.client", path, text)

    def test_profiles_features_and_dependencies_are_exact(self) -> None:
        profiles = {row["name"]: row for row in self.registry["profiles"]}
        self.assertEqual(
            {name: row["library_tests"] for name, row in profiles.items()},
            {
                # Current module/function gates plus all declared library imports
                # (WP-22 repin: +2 ungated tests in every profile).
                "v1_only": 710,
                "sv2_only": 996,
                "default": 1039,
                "scrypt_l7": 1044,
                "mock_default": 1047,
                "all_features": 1052,
            },
        )
        self.assertEqual(
            self.registry["features"],
            {
                "default": ["sv2", "jd"],
                "sv2": ["dep:chacha20poly1305", "dep:secp256k1", "dep:rand_core"],
                "jd": ["sv2"],
                "scrypt-l7": [],
                "mock-pool": ["sv2"],
                "datum": ["dep:crypto_box", "dep:ed25519-dalek"],
            },
        )
        self.assertNotIn("k256", self.registry["direct_dependencies"])
        self.assertNotIn("sv2-pure-rust", self.registry["features"])

    def test_public_surface_and_consumers_are_exact(self) -> None:
        self.assertEqual(len(self.registry["root_surface"]["public_modules"]), 18)
        self.assertEqual(len(self.registry["root_surface"]["public_use_statements"]), 8)
        self.assertEqual(self.registry["direct_consumers"], DIRECT_CONSUMERS)
        for rel in DIRECT_CONSUMERS:
            manifest = REPO_ROOT / rel / "Cargo.toml"
            self.assertIn(
                "dcentrald-stratum",
                manifest.read_text(encoding="utf-8"),
                rel,
            )

    def test_network_authentication_and_test_subprocess_fail_closed(self) -> None:
        root = (SOURCE_ROOT / "lib.rs").read_text(encoding="utf-8")
        auth = (SOURCE_ROOT / "v2" / "auth.rs").read_text(encoding="utf-8")
        client = (SOURCE_ROOT / "v2" / "client.rs").read_text(encoding="utf-8")
        jd = (SOURCE_ROOT / "v2" / "jd.rs").read_text(encoding="utf-8")
        manifest = (CRATE_ROOT / "Cargo.toml").read_text(encoding="utf-8")
        self.assertIn("#![forbid(unsafe_code)]", root)
        self.assertIn("admit_authority_key_for_peer(&pool.url, peer_is_loopback)", client)
        self.assertIn("admit_authority_key_for_peer(url, peer_is_loopback)", jd)
        self.assertIn("SV2 cleartext override requires an actual loopback peer", auth)
        self.assertIn("address.ip().is_loopback()", client)
        self.assertIn("address.ip().is_loopback()", jd)
        self.assertIn('std::env::var("DCENT_SV2_JD_REGTEST_BITCOIND").ok()?', jd)
        self.assertNotIn('"/usr/bin/bitcoind"', jd)
        self.assertNotIn('"bitcoind".into()', jd)
        self.assertNotIn("sv2-pure-rust", manifest)
        self.assertNotIn("k256", manifest)

    def test_production_has_no_unsafe_filesystem_or_subprocess_path(self) -> None:
        source_files = list(SOURCE_ROOT.rglob("*.rs"))
        combined = "\n".join(path.read_text(encoding="utf-8") for path in source_files)
        self.assertNotRegex(combined, r"\bunsafe\s*\{")
        for path in source_files:
            text = path.read_text(encoding="utf-8")
            markers = [match.start() for match in re.finditer(r"std::(?:fs|process)::", text)]
            if not markers:
                continue
            test_module = re.search(r"#\[cfg\(test\)\]\s*mod\s+tests\s*\{", text)
            self.assertIsNotNone(test_module, path)
            self.assertTrue(all(pos > test_module.start() for pos in markers), path)

    def test_hardware_ledger_cannot_borrow_network_maturity(self) -> None:
        ledger_text = LEDGER_PATH.read_text(encoding="utf-8")
        self.assertNotIn("dcentrald-stratum", ledger_text)
        self.assertTrue(all(not row["ledger_rows"] for row in self.registry["modules"]))

    def test_workflow_aggregate_and_campaign_own_the_surface(self) -> None:
        workflow = (
            REPO_ROOT / ".github" / "workflows" / "dcentos-offline-gates.yml"
        ).read_text(encoding="utf-8")
        aggregate = (DCENTOS_ROOT / "scripts" / "ci_offline_gates.sh").read_text(
            encoding="utf-8"
        )
        campaign = (
            REPO_ROOT
            / "docs"
            / "dev"
            / "2026-08-05-hardware-supremacy-campaign"
            / "README.md"
        ).read_text(encoding="utf-8")
        self.assertIn("cargo test --locked -p dcentrald-stratum --lib", workflow)
        self.assertIn("cargo test --locked -p dcentrald-stratum --no-default-features --lib", workflow)
        self.assertIn("cargo test --locked -p dcentrald-stratum --features scrypt-l7 --lib", workflow)
        self.assertIn("cargo test --locked -p dcentrald-stratum --features mock-pool", workflow)
        self.assertIn("scripts/test_dcentrald_stratum_module_registry.py -q", aggregate)
        self.assertIn("Stratum crate registry convergence", campaign)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write-registry", action="store_true")
    arguments, remaining = parser.parse_known_args()
    if arguments.write_registry:
        REGISTRY_PATH.write_bytes(
            (json.dumps(build_registry(), indent=2, sort_keys=True) + "\n").encode("utf-8"),
        )
        print(REGISTRY_PATH)
        return 0
    unittest_args = [__file__, *remaining]
    result = unittest.main(argv=unittest_args, exit=False)
    return 0 if result.result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
