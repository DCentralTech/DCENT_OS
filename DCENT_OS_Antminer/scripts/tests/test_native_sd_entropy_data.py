"""Private source/claim boundaries and actual canonical ext4 TEST-C readback.

Tests whose names contain 'format' invoke host mkfs/fakeroot and belong under
the shared heavy lock. Other cases exercise regular-file/claim boundaries only.
"""
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

PROJECT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("private_native_entropy_test", PROJECT / "scripts/prepare_native_sd_entropy_data.py")
module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(module)
BOOT = "11111111-1111-4111-8111-111111111111"
DATA_UUID = "954980cc-ef16-5f77-99b2-2686c984b077"
TRANSACTION = "22222222-2222-4222-8222-222222222222"
TARGET = "am2-s19"


def write(path, body, mode=0o600):
    path.write_bytes(body)
    path.chmod(mode)


def declaration():
    return module.entropy._declaration("TEST-ONLY-DECLARATION", TARGET, TRANSACTION)


def package(root, *, pair=None):
    root.mkdir(mode=0o700)
    keys = root / "keys"
    keys.mkdir(mode=0o700)
    if pair:
        for name in ["random-seed", ".random-seed.born"]:
            write(keys / name, (pair / name).read_bytes())
    else:
        seed = bytes(range(256)) * 2
        write(keys / "random-seed", seed)
        write(keys / ".random-seed.born", ("v1 " + BOOT + " " + hashlib.sha256(seed).hexdigest()).encode())
    fd = os.open(keys, os.O_RDONLY | os.O_DIRECTORY)
    try:
        bound = module.entropy._pair(fd)
    finally:
        os.close(fd)
    manifest = {"profile": module.entropy.PROFILE, "declaration": declaration(), "pair": bound,
                "seed_bytes": 512, "requested_helper_mode": "--initialize-if-missing-at",
                "fixture": "TEST-ONLY; not real entropy or physical identity"}
    write(root / "private-manifest.json", json.dumps(manifest).encode())
    write(root / "state.json", json.dumps({"profile": module.entropy.PROFILE, "state": "prepared"}).encode())
    return root


@pytest.fixture(scope="module")
def host_tools():
    library = Path("/usr/lib/x86_64-linux-gnu/libfakeroot/libfakeroot-sysv.so")
    if not library.exists():
        library = Path("/usr/lib/aarch64-linux-gnu/libfakeroot/libfakeroot-sysv.so")
    paths = {
        "shell": Path("/bin/sh"), "python": Path("/usr/bin/python3"),
        "fakeroot": Path("/usr/bin/fakeroot"), "faked": Path("/usr/bin/faked-sysv"),
        "preload": library, "mke2fs": Path("/usr/sbin/mke2fs"), "e2fsck": Path("/usr/sbin/e2fsck"),
        "getopt": Path("/usr/bin/getopt"), "cut": Path("/usr/bin/cut"),
    }
    assert all(path.exists() for path in paths.values()), "declared Linux test tools are required"
    return {name: {"path": str(path.resolve()), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
            for name, path in paths.items()}


@pytest.fixture
def job(tmp_path, host_tools):
    inputs = tmp_path / "inputs"
    inputs.mkdir(mode=0o700)
    image = inputs / "source.img"
    write(image, b"TEST-ONLY-FAKE-SOURCE")
    for suffix in [".manifest.json", ".sig", ".runtime-image.json", ".runtime-image.sig"]:
        write(Path(str(image) + suffix), ("TEST-ONLY" + suffix).encode())
    public = inputs / "test-public.pem"
    write(public, b"TEST-ONLY-KEY")
    tools = inputs / "host-tools.json"
    write(tools, json.dumps(host_tools).encode())
    jobs = tmp_path / "jobs"
    jobs.mkdir(mode=0o700)
    return {"image": image, "target": TARGET, "version": "0.10.0", "channel": "beta", "public": public,
            "package": package(tmp_path / "package"), "declaration": declaration(),
            "output": jobs / "new-data", "tool_manifest": tools}


def auth(snapshot, name, target, version, channel):
    # Control-plane fixture only. Real artifact/crypto qualification is a
    # separately retained command using the actual independent signed reader.
    base = Path(f"/proc/self/fd/{snapshot}")
    assert (base / name).read_bytes() == b"TEST-ONLY-FAKE-SOURCE"
    assert (base / "release.pub").read_bytes() == b"TEST-ONLY-KEY"
    assert target == TARGET and version == "0.10.0" and channel == "beta"
    return {"source_sha256": hashlib.sha256((base / name).read_bytes()).hexdigest(),
            "board_target": target, "data_bytes": module.DATA_BYTES, "data_uuid": DATA_UUID,
            "data_label": "DCENT_SD_DATA", "data_start_sector": 296960}


def state(job):
    return json.loads((job["package"] / "state.json").read_text())["state"]


def stop_after_claim(name):
    if name == "claimed":
        raise ValueError("TEST deliberate postclaim interruption")


def test_authentication_failure_never_claims_or_creates_data(job):
    def rejected(*args):
        raise ValueError("TEST wrong signing authority")

    with pytest.raises(ValueError, match="signing authority"):
        module.prepare(**job, authenticate_source=rejected)
    assert state(job) == "prepared"
    assert (job["output"] / "preparation-failed.json").is_file()
    assert not (job["output"] / "data.ext4").exists()


def test_authentication_cannot_select_a_different_snapshot(job):
    def changed(*args):
        return {**auth(*args), "source_sha256": "0" * 64}

    with pytest.raises(ValueError, match="retained input"):
        module.prepare(**job, authenticate_source=changed)
    assert state(job) == "prepared"


@pytest.mark.parametrize("failure", ["partial", "claimed", "pair", "manifest-hardlink", "seed-hardlink", "keys-symlink"])
def test_unavailable_package_never_reaches_copy(job, tmp_path, failure):
    root = job["package"]
    if failure == "partial":
        write(root / ".state.new", b"TEST partial claim")
    elif failure == "claimed":
        write(root / "state.json", json.dumps({"profile": module.entropy.PROFILE, "state": "claimed"}).encode())
    elif failure == "pair":
        write(root / "keys/random-seed", b"corrupt")
    elif failure.endswith("hardlink"):
        path = root / ("private-manifest.json" if failure == "manifest-hardlink" else "keys/random-seed")
        os.link(path, tmp_path / "extra-link")
    else:
        (root / "keys").rename(root / "original-keys")
        (root / "keys").symlink_to(root / "original-keys", target_is_directory=True)
    with pytest.raises((OSError, ValueError)):
        module.prepare(**job, authenticate_source=auth)
    assert not (job["output"] / "data.ext4").exists()


def test_claimed_failure_is_retained_and_cannot_be_reoffered(job):
    source = job["image"].read_bytes()
    pair = (job["package"] / "keys/random-seed").read_bytes()
    with pytest.raises(ValueError, match="postclaim"):
        module.prepare(**job, authenticate_source=auth, fault=stop_after_claim)
    assert state(job) == "claimed"
    assert (job["output"] / "preparation-failed.json").is_file()
    repeated = {**job, "output": job["output"].with_name("second-data")}
    with pytest.raises(ValueError, match="state"):
        module.prepare(**repeated, authenticate_source=auth)
    assert not (repeated["output"] / "data.ext4").exists()
    assert job["image"].read_bytes() == source
    assert (job["package"] / "keys/random-seed").read_bytes() == pair


def test_output_and_symlink_parent_are_create_only(job, tmp_path):
    job["output"].mkdir()
    write(job["output"] / "sentinel", b"untouched")
    with pytest.raises(FileExistsError):
        module.prepare(**job, authenticate_source=auth)
    assert (job["output"] / "sentinel").read_bytes() == b"untouched"
    alias = tmp_path / "alias"
    alias.symlink_to(job["output"].parent, target_is_directory=True)
    with pytest.raises(OSError):
        module.prepare(**{**job, "output": alias / "new"}, authenticate_source=auth)
    assert not (job["output"].parent / "new").exists() and state(job) == "prepared"


def test_ancestor_replacement_cannot_redirect_outputs_or_claim(job):
    parent = job["output"].parent
    saved = parent.with_name("held-original-jobs")

    def replace(name):
        if name == "before_claim":
            parent.rename(saved)
            parent.mkdir(mode=0o700)
            job["output"].mkdir(mode=0o700)
            write(job["output"] / "sentinel", b"untouched")

    with pytest.raises(ValueError, match="identity changed"):
        module.prepare(**job, authenticate_source=auth, fault=replace)
    assert state(job) == "prepared"
    assert sorted(p.name for p in job["output"].iterdir()) == ["sentinel"]
    assert (job["output"] / "sentinel").read_bytes() == b"untouched"
    assert (saved / job["output"].name / "preparation-failed.json").is_file()


def test_package_replacement_after_claim_does_not_copy_to_a_foreign_tree(job):
    old = job["package"].with_name("held-package")

    def replace(name):
        if name == "claimed":
            job["package"].rename(old)
            job["package"].mkdir(mode=0o700)
            write(job["package"] / "sentinel", b"untouched")

    with pytest.raises(ValueError, match="identity changed"):
        module.prepare(**job, authenticate_source=auth, fault=replace)
    assert json.loads((old / "state.json").read_text())["state"] == "claimed"
    assert sorted(p.name for p in job["package"].iterdir()) == ["sentinel"]
    assert not (job["output"] / "data.ext4").exists()


def test_tool_hash_mismatch_is_before_claim(job):
    path = job["tool_manifest"]
    tools = json.loads(path.read_text())
    tools["mke2fs"]["sha256"] = "0" * 64
    write(path, json.dumps(tools).encode())
    with pytest.raises(ValueError, match="host tool SHA256"):
        module.prepare(**job, authenticate_source=auth)
    assert state(job) == "prepared"


@pytest.mark.parametrize("bad_path", [None, 7, [], "", "relative-tool"])
def test_invalid_tool_path_clean_refusal_before_claim(job, bad_path, monkeypatch, capsys):
    tools = json.loads(job["tool_manifest"].read_text())
    tools["mke2fs"]["path"] = bad_path
    write(job["tool_manifest"], json.dumps(tools).encode())
    original = module.prepare
    monkeypatch.setattr(module, "prepare", lambda *a, **kw: original(*a, **kw, authenticate_source=auth))
    arguments = ["--image", str(job["image"]), "--public-key", str(job["public"]),
                 "--package", str(job["package"]), "--output", str(job["output"]),
                 "--tool-pins", str(job["tool_manifest"]), "--target", TARGET,
                 "--version", "0.10.0", "--device-id", "TEST-ONLY-DECLARATION",
                 "--transaction-id", TRANSACTION]
    assert module.main(arguments) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert json.loads(captured.err) == {"status": "optional_data_preparation_incomplete",
                                      "error_type": "ValueError", "installation_performed": False}
    assert state(job) == "prepared" and not (job["output"] / "data.ext4").exists()


def test_private_manifest_must_be_object_before_claim(job):
    write(job["package"] / "private-manifest.json", b"[]")
    with pytest.raises(ValueError, match="package/declaration"):
        module.prepare(**job, authenticate_source=auth)
    assert state(job) == "prepared"


def test_plan_is_repeatable_non_consuming_and_never_stages_private_pair(job):
    before = {path.name: path.read_bytes() for path in job["package"].iterdir() if path.is_file()}
    def forbidden(*_args):
        pytest.fail("plan invoked formatter")

    for output in (job["output"], job["output"].with_name("second-plan")):
        result = module.prepare(**{**job, "output": output}, plan=True,
                                authenticate_source=auth, formatter=forbidden)
        assert result["status"] == "private_data_plan_validated"
        assert result["claim_performed"] is result["data_created"] is False
        assert sorted(path.name for path in output.iterdir()) == ["authenticated-source", "plan.json"]
        assert json.loads((output / "plan.json").read_text()) == result
        public = json.dumps(result)
        for secret in ["private_pair", "declaration", "pair", "seed_sha256", "birth_sha256", "data_sha256"]:
            assert secret not in result
        assert (job["package"] / "keys/random-seed").read_bytes().hex() not in public
        assert state(job) == "prepared"
    assert before == {path.name: path.read_bytes() for path in job["package"].iterdir() if path.is_file()}


@pytest.mark.parametrize("changed", ["parent", "output"])
def test_private_output_permissions_rechecked_before_claim(job, changed):
    def unsafe(name):
        if name == "before_claim":
            (job["output"].parent if changed == "parent" else job["output"]).chmod(0o755)

    with pytest.raises(ValueError, match="mode0700"):
        module.prepare(**job, authenticate_source=auth, fault=unsafe)
    assert state(job) == "prepared" and not (job["output"] / "data.ext4").exists()


def test_special_input_is_rejected_before_device_or_fifo_open(tmp_path, monkeypatch):
    os.mkfifo(tmp_path / "pipe")
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    real_open = os.open

    def checked_open(path, *args, **kwargs):
        if path == "pipe":
            pytest.fail("special input was opened")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(module.os, "open", checked_open)
    try:
        with pytest.raises(ValueError, match="before opening"):
            module.Input(fd, "pipe", 512)
    finally:
        os.close(fd)


def test_authenticate_uses_the_pinned_directory_projection_and_consumer_generation(tmp_path, monkeypatch):
    raw = b"TEST source identity"
    write(tmp_path / "source.img", raw)
    write(tmp_path / "release.pub", b"TEST explicit key")
    script = b"TEST consumer source"
    monkeypatch.setattr(module, "CONSUMER", {"test-consumer": hashlib.sha256(script).hexdigest()})
    profile = {"board_target": TARGET, "data_bytes": module.DATA_BYTES, "data_uuid": DATA_UUID,
               "data_label": "DCENT_SD_DATA", "data_start_sector": 296960}
    class Root:
        broken = False

        def _entry(self, name):
            return (2, 0o755) if name in {"test-consumer", "etc/dcentos/native-zynq-sd.json"} else None

        def read(self, name, *_args):
            return json.dumps(profile).encode() if name.endswith(".json") else (script + b"!" if self.broken else script)

    root = Root()
    calls = []

    def validate(path, target, **options):
        calls.append((path, target, options))
        assert path.read_bytes() == raw and options["pubkey"].read_bytes() == b"TEST explicit key"
        return {"image_sha256": hashlib.sha256(raw).hexdigest()}

    reader = SimpleNamespace(validate_current_native_release=validate, native_contents=lambda *a: (
        root, {}, {}, [(296960, 131072, 0x83)], {"data_uuid": DATA_UUID}))
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        result = module.authenticate(fd, "source.img", TARGET, "0.10.0", "beta", reader=reader)
        assert result["data_uuid"] == DATA_UUID and len(calls) == 1
        assert str(calls[0][0]).startswith("/proc/self/fd/")
        root.broken = True
        with pytest.raises(ValueError, match="consumer generation"):
            module.authenticate(fd, "source.img", TARGET, "0.10.0", "beta", reader=reader)
        profile = []
        with pytest.raises(ValueError, match="data profile"):
            module.authenticate(fd, "source.img", TARGET, "0.10.0", "beta", reader=reader)
    finally:
        os.close(fd)


@pytest.fixture(scope="module")
def actual_test_pair(tmp_path_factory):
    compiler = shutil.which("cc")
    assert compiler, "native TEST-only compiler fixture required"
    root = tmp_path_factory.mktemp("native-entropy-TEST-C")
    helper = root / "seed-entropy-TEST"
    subprocess.run([compiler, "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-DSEED_ENTROPY_TESTING=1", str(PROJECT / "br2_external_dcentos/packages/seed-entropy/src/seed-entropy.c"),
                    "-o", str(helper)], check=True, capture_output=True)
    keys = root / "keys"
    keys.mkdir(mode=0o700)
    write(root / "TEST-random", bytes(range(256)) * 2)
    fd = os.open(keys, os.O_RDONLY | os.O_DIRECTORY)
    try:
        subprocess.run([str(helper), "--initialize-if-missing-at", str(fd), "random-seed"],
                       env={**os.environ, "SEED_ENTROPY_TEST_BOOT_ID": BOOT,
                            "SEED_ENTROPY_TEST_READINESS": "ready",
                            "SEED_ENTROPY_TEST_RANDOM_PATH": str(root / "TEST-random")},
                       pass_fds=(fd,), capture_output=True, check=True)
    finally:
        os.close(fd)
    return keys


def native_package(job, actual_test_pair):
    for name in ["random-seed", ".random-seed.born"]:
        write(job["package"] / "keys" / name, (actual_test_pair / name).read_bytes())
    fd = os.open(job["package"] / "keys", os.O_RDONLY | os.O_DIRECTORY)
    try:
        path = job["package"] / "private-manifest.json"
        document = json.loads(path.read_text())
        document["pair"] = module.entropy._pair(fd)
        write(path, json.dumps(document).encode())
    finally:
        os.close(fd)


def test_format_actual_TEST_C_pair_exact_canonical_readback(job, actual_test_pair, capsys):
    native_package(job, actual_test_pair)
    result = module.prepare(**job, authenticate_source=auth)
    assert result["status"] == "private_data_prepared_and_verified" and state(job) == "claimed"
    assert set(result) == {"status", "board_target", "data_bytes", "source_image_sha256", "installation_performed"}
    assert capsys.readouterr() == ("", "")
    receipt = json.loads((job["output"] / "private-receipt.json").read_text())
    assert receipt["readback"]["namespace_and_allocations_verified"] is True
    assert receipt["readback"]["packed_pair_equal"] is True
    assert receipt["readback"]["entries"] == 5
    assert stat.S_IMODE((job["output"] / "data.ext4").stat().st_mode) == 0o600
    raw = (job["output"] / "data.ext4").read_bytes()
    assert raw[1116:1128] == bytes.fromhex("040000004200000043000000")


def test_format_driver_pins_both_epoch_names():
    """S22-4: the formatter driver must pin BOTH epoch names explicitly —
    mke2fs >=1.47 gives SOURCE_DATE_EPOCH precedence over
    E2FSPROGS_FAKE_TIME, and the driver deliberately spreads **os.environ,
    so an inherited SOURCE_DATE_EPOCH (a Buildroot recipe export is the
    canonical leak) would silently move every 'pinned' time."""
    assert "'E2FSPROGS_FAKE_TIME':'1700000000'" in module.FORMAT_DRIVER
    assert "'SOURCE_DATE_EPOCH':'1700000000'" in module.FORMAT_DRIVER


def test_format_five_builds_of_identical_inputs_are_byte_identical(
        tmp_path, host_tools, actual_test_pair):
    """S22-4 (the closing determinism proof): five full format runs over
    identical inputs must produce byte-identical data.ext4. The half-pin
    regime was live-proven nondeterministic on this host's mke2fs 1.47.2 —
    the freshly staged files' inode times rode the wall clock through
    mke2fs -d (5 builds, 5 distinct digests; the floating bytes sat at
    256-byte-inode stride) — and with BOTH epoch names pinned the five
    builds collapse to one digest."""
    digests = set()
    for index in range(5):
        inputs = tmp_path / f"inputs{index}"
        inputs.mkdir(mode=0o700)
        image = inputs / "source.img"
        write(image, b"TEST-ONLY-FAKE-SOURCE")
        for suffix in [".manifest.json", ".sig", ".runtime-image.json", ".runtime-image.sig"]:
            write(Path(str(image) + suffix), ("TEST-ONLY" + suffix).encode())
        public = inputs / "test-public.pem"
        write(public, b"TEST-ONLY-KEY")
        tools = inputs / "host-tools.json"
        write(tools, json.dumps(host_tools).encode())
        jobs = tmp_path / f"jobs{index}"
        jobs.mkdir(mode=0o700)
        job = {"image": image, "target": TARGET, "version": "0.10.0", "channel": "beta",
               "public": public, "package": package(tmp_path / f"package{index}"),
               "declaration": declaration(), "output": jobs / "new-data", "tool_manifest": tools}
        native_package(job, actual_test_pair)
        result = module.prepare(**job, authenticate_source=auth)
        assert result["status"] == "private_data_prepared_and_verified", index
        digests.add(hashlib.sha256((job["output"] / "data.ext4").read_bytes()).hexdigest())
    assert len(digests) == 1, (
        "five builds of identical inputs produced differing data.ext4 — the "
        "S22-4 determinism law regressed"
    )


def test_format_extra_allocated_namespace_is_rejected(job, actual_test_pair):
    native_package(job, actual_test_pair)

    def extra(output, stage, *args):
        fd = module.new_file(stage, "unexpected", b"TEST extra allocation")
        os.close(fd)
        module.run_format(output, stage, *args)

    with pytest.raises(ValueError, match="bootstrap namespace"):
        module.prepare(**job, authenticate_source=auth, formatter=extra)
    assert state(job) == "claimed"
    assert not (job["output"] / "private-receipt.json").exists()


def test_format_ancestor_replacement_cannot_redirect_executable_or_data(job, actual_test_pair):
    native_package(job, actual_test_pair)
    parent = job["output"].parent
    saved = parent.with_name("held-format-jobs")

    def moved(output, *args):
        parent.rename(saved)
        parent.mkdir(mode=0o700)
        job["output"].mkdir(mode=0o700)
        write(job["output"] / "sentinel", b"untouched")
        write(job["output"] / "data.ext4", b"outside sentinel")
        module.run_format(output, *args)

    with pytest.raises(ValueError, match="identity changed"):
        module.prepare(**job, authenticate_source=auth, formatter=moved)
    assert (job["output"] / "data.ext4").read_bytes() == b"outside sentinel"
    assert (job["output"] / "sentinel").read_bytes() == b"untouched"
    original = saved / job["output"].name
    assert (original / "data.ext4").stat().st_size == module.DATA_BYTES
    assert (original / "preparation-failed.json").exists()


def test_format_change_after_independent_readback_cannot_publish_success(job, actual_test_pair):
    native_package(job, actual_test_pair)

    def changed(name):
        if name == "before_receipt":
            with (job["output"] / "data.ext4").open("r+b") as file:
                file.write(b"TEST tamper")

    with pytest.raises(ValueError, match="after readback"):
        module.prepare(**job, authenticate_source=auth, fault=changed)
    assert not (job["output"] / "private-receipt.json").exists()


def test_public_cli_help_and_no_update_surface():
    command = [sys_python(), "-I", "-S", str(PROJECT / "scripts/prepare_native_sd_entropy_data.py"), "--help"]
    result = subprocess.run(command, capture_output=True, check=False)
    assert result.returncode == 0 and b"https://d-central.tech/fund/" in result.stdout
    assert b"--current-image" not in result.stdout and b"--device " not in result.stdout


def sys_python():
    return str(Path("/usr/bin/python3").resolve())
