# =============================================================================
# SRI interop harness config smoke tests (wave 12, 2026-10-14)
#
# Pure-logic validation of the pinned SRI container harness that lives next
# to this file (docker-compose.yml, docker_env.example, *.Dockerfile,
# ../run_sri_interop.sh). These run WITHOUT docker and WITHOUT the network —
# CI never depends on docker. The docker-backed `docker compose config`
# validation is a separate test that skips cleanly when docker is absent
# (same shutil.which idiom as the toolbox suites).
#
# Run:
#   . ~/.venvs/dcent/bin/activate
#   python -m pytest DCENT_OS_Antminer/dcentrald/dcentrald-stratum/tests/sri_stack/test_harness_config.py -v
# =============================================================================
import re
import shutil
import subprocess
from pathlib import Path

import pytest

STACK_DIR = Path(__file__).resolve().parent
COMPOSE = STACK_DIR / "docker-compose.yml"
BITCOIND_DOCKERFILE = STACK_DIR / "bitcoind.Dockerfile"
SV2TP_DOCKERFILE = STACK_DIR / "sv2-tp.Dockerfile"
ENV_EXAMPLE = STACK_DIR / "docker_env.example"
LAUNCHER = STACK_DIR.parent / "run_sri_interop.sh"

# Every published port must be bound to loopback only — the lane's
# no-network-exposure law, enforced here so a future edit cannot quietly
# expose an SRI service to the LAN.
LOOPBACK_PORT_RE = re.compile(r"^\s*-\s*\"127\.0\.0\.1:\d+:\d+\"\s*$", re.M)

# Required env keys the launcher/compose contract depends on (sv2-apps
# v0.8.0 env layout; the pool is configured entirely from POOL__* vars).
REQUIRED_ENV_KEYS = (
    "POOL__LISTEN_ADDRESS",
    "POOL__AUTHORITY_PUBLIC_KEY",
    "POOL__AUTHORITY_SECRET_KEY",
    "POOL__COINBASE_REWARD_SCRIPT",
    "POOL__TEMPLATE_PROVIDER_TYPE__BITCOINCOREIPC__VERSION",
    "POOL__TEMPLATE_PROVIDER_TYPE__BITCOINCOREIPC__NETWORK",
    "POOL__TEMPLATE_PROVIDER_TYPE__BITCOINCOREIPC__DATA_DIR",
    "POOL__JDS__LISTEN_ADDRESS",
    "TPROXY__DOWNSTREAM_PORT",
    "TPROXY__UPSTREAM_PRIMARY__ADDRESS",
    "TPROXY__UPSTREAM_PRIMARY__PORT",
)

# Image digests pinned by the harness (name:digest). The two registry
# images are pinned in docker-compose.yml; the two local builds pin their
# base image + tarball sha256s in their Dockerfiles.
PINNED_REGISTRY_IMAGES = {
    "stratumv2/pool_sv2@sha256:679e08ae5dd99bac01394b0c592c97f45982d0d9d24e03f460ccd1c2592d3a00",
    "stratumv2/translator_sv2@sha256:a6b7380999fb6048caa269766afc64541880849cec6c34594e48133ca4d454ef",
}
PINNED_TARBALL_SHA256S = {
    "bitcoind.Dockerfile": "d3e4c58a35b1d0a97a457462c94f55501ad167c660c245cb1ffa565641c65074",
    "sv2-tp.Dockerfile": "927e9a4dc985fe1ad747feca5f1736198d18c138ba46787cdcb8013bf547b57f",
}
PINNED_BASE_DIGEST = "sha256:7c7b2c966bc9ee8cedfeef67e0e279108992c77681fa595db4a9d65c06ccc587"


def test_files_exist():
    for path in (COMPOSE, BITCOIND_DOCKERFILE, SV2TP_DOCKERFILE, ENV_EXAMPLE, LAUNCHER):
        assert path.is_file(), f"missing harness file: {path}"


def test_compose_images_are_digest_pinned():
    text = COMPOSE.read_text()
    images = re.findall(r"image:\s*(\S+)", text)
    registry_images = [i for i in images if "/" in i and not i.startswith("dcent-sri-")]
    assert set(registry_images) == PINNED_REGISTRY_IMAGES, (
        f"registry images drifted from the pinned set: {registry_images}"
    )
    for image in registry_images:
        assert "@sha256:" in image, f"image not digest-pinned: {image}"


def test_compose_publishes_loopback_only():
    text = COMPOSE.read_text()
    ports = re.findall(r"^\s*-\s*\"([^\"]+)\"\s*$", text, re.M)
    published = [p for p in ports if ":" in p]
    assert published, "no published ports found"
    for p in published:
        assert p.startswith("127.0.0.1:"), f"port published beyond loopback: {p}"


def test_compose_state_stays_in_runtime_binds():
    text = COMPOSE.read_text()
    # Every volume source must be the launcher-provided runtime dir (or a
    # subdir of it) — no state outside the worktree.
    volumes = re.findall(r"-\s*\$\{SRI_RUNTIME_DIR[^}]*\}([^:\s]*)", text)
    assert volumes, "no SRI_RUNTIME_DIR binds found"
    for suffix in volumes:
        assert suffix in ("", "/tpdata"), f"unexpected runtime bind: {suffix}"


def test_dockerfiles_pin_base_and_tarballs():
    for name, sha in PINNED_TARBALL_SHA256S.items():
        text = (STACK_DIR / name).read_text()
        assert f"@{PINNED_BASE_DIGEST}" in text, f"{name}: base image digest pin missing"
        assert sha in text, f"{name}: tarball sha256 pin missing"
        assert "sha256sum -c" in text, f"{name}: tarball checksum verification missing"


def test_bitcoind_rpcallowip_matches_compose_subnet():
    compose_text = COMPOSE.read_text()
    dockerfile_text = BITCOIND_DOCKERFILE.read_text()
    subnets = re.findall(r"subnet:\s*(\S+)", compose_text)
    assert subnets == ["172.31.201.0/24"], f"compose subnet drifted: {subnets}"
    assert "-rpcallowip=172.31.201.0/24" in dockerfile_text.replace(" ", ""), (
        "bitcoind rpcallowip no longer covers the compose subnet"
    )


def test_env_example_carries_required_keys():
    text = ENV_EXAMPLE.read_text()
    for key in REQUIRED_ENV_KEYS:
        assert re.search(rf"^{re.escape(key)}=", text, re.M), f"env example missing {key}"


def test_env_example_pool_signature_is_not_default_sri():
    # The interop run must be identifiable in coinbases: the pool signature
    # is overridden from the SRI default.
    text = ENV_EXAMPLE.read_text()
    assert "POOL__POOL_SIGNATURE=SRI-Interop-DCENT" in text


def test_launcher_pins_compose_plugin_and_bounded_lifetime():
    text = LAUNCHER.read_text()
    assert "timeout" in text, "launcher must bound container lifetime"
    assert "docker compose down" in text, "launcher must always tear the stack down"
    assert "40343e21ca777173e69cff5dbafeb37c6f81f3b0d57d9e597f036e95eb63e76a" in text, (
        "launcher must document the pinned docker compose plugin sha256"
    )


def test_sv2tp_datadir_prefixed_regtest_is_created():
    # sv2-tp dies with "StartLogging failed" unless the net-specific
    # datadir exists; the Dockerfile must pre-create it (2026-10-14 find).
    text = SV2TP_DOCKERFILE.read_text()
    assert "mkdir -p /tpdata/regtest" in text


# ── docker-dependent validation (skips cleanly without docker) ─────────────

@pytest.mark.skipif(shutil.which("docker") is None, reason="docker not installed")
def test_compose_config_validates_with_docker():
    import yaml  # local import keeps the pure tests dependency-free

    compose = yaml.safe_load(COMPOSE.read_text())
    services = compose["services"]
    assert set(services) == {"bitcoind", "sv2_tp", "pool_sv2", "tproxy_sv2"}

    result = subprocess.run(
        [
            "docker",
            "compose",
            "-f",
            str(COMPOSE),
            "--env-file",
            "/dev/null",
            "config",
            "--quiet",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    # /dev/null as env-file leaves the required SRI_* vars unset, which
    # compose reports as an error — accept either clean validation or the
    # exact "launcher must set" interpolation error, but not YAML/shape
    # errors.
    combined = result.stdout + result.stderr
    acceptable = result.returncode == 0 or "launcher must set" in combined
    assert acceptable, f"docker compose config rejected the harness: {combined[:400]}"


def test_release_sri_network_images_and_share_evidence():
    """No Docker: exercise the launcher contract and independently known block."""
    from copy import deepcopy
    import importlib.util
    import pytest

    launcher = (STACK_DIR.parent / "run_sri_interop.sh").read_text()
    assert "compose up -d --build" not in launcher
    assert launcher.count("compose up -d --no-build --pull never") == 2
    assert "docker compose config --images" in launcher
    assert "docker image inspect" in launcher
    assert "cargo test --locked --offline" in launcher

    spec = importlib.util.spec_from_file_location("ledger", STACK_DIR / "verify_share_ledger.py")
    ledger = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ledger)
    # Bitcoin developer guide's serialized header and known hash.
    limit = "000000000000000009a11b3972c8e532fe964de937c9e0096b43814e67af3728"
    registered = {"standard": limit}
    job = dict(route="standard", channel=1, job=11, version=2, version_mask=0,
               prev_hash="b6ff0b1b1680a2862a30ca44d346d9e8910d334beb48ca0c0000000000000000",
               merkle_root="9d10aa52ee949386ca9385695f04ede270dda20810decd12bc9b048aaab31471",
               min_ntime=0x545ad924, nbits=0x181bc330)
    submit = dict(route="standard", channel=1, sequence=2, job=11, version=2,
                  ntime=job["min_ntime"], nonce=0x64089ffe)
    verdict = dict(route="standard", channel=1, sequence=2, accepted=True, new_submits_accepted_count=1)
    observed = dict(route="standard", channel=1, first_sequence=0, target=limit)
    good = dict(pool_jobs=[job], client_submits=[submit], pool_verdicts=[verdict], wire_targets=[observed])
    assert ledger.verify(good, registered) == {"standard": 1}
    # Replay the independently specified SRI Standard wire, including the
    # receiver's U256 order, and require a pool verdict for this sequence.
    import struct
    capture_spec = importlib.util.spec_from_file_location("capture", STACK_DIR / "qualification_ledger.py")
    capture = importlib.util.module_from_spec(capture_spec)
    capture_spec.loader.exec_module(capture)
    assert int(capture.MAX_TARGET, 16) == (0xffff << 208) * 262144
    def wire(direction, kind, payload):
        return f"WP21_{direction} {kind} {payload.hex()}"
    records = [
        wire("RX", "11", struct.pack("<II", 1, 1) + bytes.fromhex(limit)[::-1] + b"\0" + bytes(4)),
        wire("RX", "15", struct.pack("<IIBI", 1, 11, 0, 2) + bytes.fromhex(job["merkle_root"])),
        wire("RX", "20", struct.pack("<II", 1, 11) + bytes.fromhex(job["prev_hash"])
             + struct.pack("<II", job["min_ntime"], job["nbits"])),
        wire("RX", "21", struct.pack("<I", 1) + bytes.fromhex(limit)[::-1]),
        wire("TX", "1a", struct.pack("<6I", 1, 1, 11, submit["nonce"], submit["ntime"], 2)),
        wire("RX", "1c", struct.pack("<IIIQ", 1, 1, 1, 1)),
    ]
    assert ledger.verify(capture.decode(records), capture.REGISTRATION) == {"standard": 1}
    # A new tip retires previous jobs, even if a second activation repeats the ID.
    with pytest.raises(ValueError, match="current pool work"):
        capture.decode(records[:3] + records[2:])
    with pytest.raises(ValueError, match="registered difficulty"):
        capture.decode([records[0], wire("RX", "21", struct.pack("<I", 1) + b"\xff" * 32)])
    with pytest.raises(ValueError, match="unmatched"):
        ledger.verify(capture.decode(records[:-1]), capture.REGISTRATION)
    with pytest.raises(ValueError, match="individual"):
        ledger.verify(capture.decode(records[:-1] + [wire("RX", "1c", struct.pack("<IIIQ", 1, 1, 2, 2))]),
                      capture.REGISTRATION)
    assert "docker network create --internal --subnet 172.31.201.0/24" in launcher
    assert "service_net pool env DCENT_SRI_INTEROP=1" in launcher
    assert "1 passed; 0 failed; 0 ignored;" in launcher
    assert "setpriv --reuid" in launcher
    assert (STACK_DIR / "qualification-compose.yml").read_text().count("ports: !reset []") == 4
    assert "POOL__SHARES_PER_MINUTE=60" in (STACK_DIR / "qualification-pool.conf").read_text()
    # The extended-channel coinbase and submitted extranonce reconstruct
    # Bitcoin's genesis Merkle root. Its published nonce meets this boundary.
    genesis_hash = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
    extended = dict(route="extended", channel=2, job=12, version=1, version_mask=0,
                    prev_hash="00" * 32, min_ntime=0x495fab29, nbits=0x1d00ffff,
                    merkle_path=[], extranonce_size=1,
                    coinbase_prefix="0100000001" + "00" * 32 + "ffffffff4d04",
                    extranonce_prefix="ffff", coinbase_suffix=(
                        "1d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72"
                        "206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b"
                        "73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a8"
                        "28e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d"
                        "578a4c702b6bf11d5fac00000000"
                    ))
    extended_submit = dict(route="extended", channel=2, job=12, sequence=3,
                           version=1, ntime=extended["min_ntime"], nonce=0x7c2bac1d, extranonce="00")
    both = dict(pool_jobs=[job, extended], client_submits=[submit, extended_submit],
                pool_verdicts=[verdict, dict(verdict, route="extended", channel=2, sequence=3)],
                wire_targets=[observed, dict(observed, route="extended", channel=2, target=genesis_hash)])
    assert ledger.verify(both, dict(registered, extended=genesis_hash)) == {"standard": 1, "extended": 1}

    for table, field, value in (("pool_jobs", "prev_hash", "00" * 32),
                                ("wire_targets", "target", "ff" * 32),
                                ("wire_targets", "first_sequence", 3),
                                ("client_submits", "job", 10),
                                ("pool_verdicts", "sequence", 3),
                                ("pool_verdicts", "accepted", False)):
        bad = deepcopy(good)
        bad[table][0][field] = value
        with pytest.raises(ValueError):
            ledger.verify(bad, registered)
    with pytest.raises(ValueError, match="no verified submission"):
        ledger.verify(good, dict(registered, extended=limit))
    with pytest.raises(ValueError, match="duplicate"):
        ledger.verify(dict(good, pool_verdicts=[verdict, verdict]), registered)
    with pytest.raises(ValueError, match="no verified submission"):
        ledger.verify(dict(pool_jobs=[], client_submits=[], pool_verdicts=[], wire_targets=[]), registered)
