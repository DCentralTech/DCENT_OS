"""Actual seed recovery plus coordinator admission and pre-main boundaries."""

import fcntl
import importlib.util
import os
import shutil
import stat
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

PROJECT = Path(__file__).resolve().parents[2]
OWN = PROJECT / "br2_external_dcentos/board/zynq/native-sd/rootfs-overlay"
SOURCE = OWN / "usr/libexec/dcentos/native-zynq-sd-entropy.py"
SERVICE = OWN / "etc/init.d/S45persistent"
C_SOURCE = PROJECT / "br2_external_dcentos/packages/seed-entropy/src/seed-entropy.c"
A = "11111111-1111-4111-8111-111111111111"
B = "22222222-2222-4222-8222-222222222222"
C = "33333333-3333-4333-8333-333333333333"


@pytest.fixture
def worker(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("native_entropy_test", SOURCE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    monkeypatch.setattr(module, "OWNER", os.geteuid())
    monkeypatch.setattr(module, "RUN", state)
    monkeypatch.setattr(module, "boot_epoch", lambda: B)
    descriptor = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
    try:
        yield module, descriptor, state
    finally:
        os.close(descriptor)


@contextmanager
def unused_keys(_storage):
    yield 51


def phase(state):
    import json

    return json.loads((state / "status.json").read_text())["phase"]


def test_only_authoritative_not_ready_is_retried(worker):
    module, descriptor, state = worker
    calls = []
    now = [0]

    def invoke(command, **kwargs):
        calls.append((command, kwargs))
        assert command[1:] == ["--initialize-if-missing-at", "51", "random-seed"]
        return SimpleNamespace(returncode=1, stdout=b"", stderr=module.NOT_READY)

    module.TOTAL_SECONDS = 2
    result = module.reconcile(
        descriptor, B, object(), keys=unused_keys, invoke=invoke,
        clock=lambda: now[0], sleep=lambda seconds: now.__setitem__(0, now[0] + seconds),
    )
    assert result == 1 and len(calls) == 2
    assert all(item[1]["pass_fds"] == (51,) for item in calls)
    assert phase(state) == "readiness_deadline"


@pytest.mark.parametrize("stderr", [b"consumed seed state is ambiguous", b"", b"other\n"])
def test_invalid_state_is_not_retried_or_changed(worker, stderr):
    module, descriptor, state = worker
    sentinel = state / "unchanged"
    sentinel.write_bytes(b"unchanged")
    calls = []

    def invoke(*args, **kwargs):
        calls.append(args)
        return SimpleNamespace(returncode=1, stdout=b"", stderr=stderr)

    assert module.reconcile(descriptor, B, object(), keys=unused_keys, invoke=invoke) == 1
    assert len(calls) == 1 and sentinel.read_bytes() == b"unchanged"
    assert phase(state) == "initializer_rejected_state"


def test_stop_before_admission_never_invokes_initializer(worker):
    module, descriptor, state = worker
    (state / "cancel").write_text(B + "\n")
    (state / "cancel").chmod(0o600)
    assert module.reconcile(
        descriptor, B, object(), keys=lambda _: pytest.fail("admission after cancellation"),
        invoke=lambda *a, **k: pytest.fail("initializer after cancellation"),
    ) == 0
    assert phase(state) == "cancelled"


def test_cancellation_during_admission_never_invokes_initializer(worker):
    module, descriptor, state = worker

    @contextmanager
    def keys(_storage):
        (state / "cancel").write_text(B + "\n")
        (state / "cancel").chmod(0o600)
        yield 51

    assert module.reconcile(
        descriptor, B, object(), keys=keys,
        invoke=lambda *a, **k: pytest.fail("initializer after cancellation"),
    ) == 0
    assert phase(state) == "cancelled"


def test_wrong_boot_and_symlink_cancel_are_not_accepted(worker):
    module, descriptor, state = worker
    cancel = state / "cancel"
    cancel.write_text(A + "\n")
    cancel.chmod(0o600)
    with pytest.raises(ValueError, match="epoch"):
        module.cancelled(descriptor, B)
    cancel.unlink()
    sentinel = state.parent / "sentinel"
    sentinel.write_text(B + "\n")
    cancel.symlink_to(sentinel)
    with pytest.raises(OSError):
        module.cancelled(descriptor, B)
    assert sentinel.read_text() == B + "\n"


def test_helper_timeout_is_terminal(worker):
    module, descriptor, state = worker

    def invoke(command, **kwargs):
        assert kwargs["timeout"] <= module.HELPER_SECONDS
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    assert module.reconcile(descriptor, B, object(), keys=unused_keys, invoke=invoke) == 1
    assert phase(state) == "initializer_timed_out"


def test_failed_storage_admission_never_invokes_initializer(worker):
    module, descriptor, _ = worker

    def rejected(**kwargs):
        assert kwargs == {"verification_only": True}
        raise ValueError("foreign data mount")

    with pytest.raises(ValueError, match="foreign data mount"):
        module.reconcile(
            descriptor, B, SimpleNamespace(prepare=rejected),
            invoke=lambda *a, **k: pytest.fail("initializer without admission"),
        )


def test_keys_descriptor_stays_on_admitted_mount_and_rechecks(worker, monkeypatch, tmp_path):
    module, _, _ = worker
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    keys = data / "keys"
    keys.mkdir(mode=0o700)
    node = tmp_path / "card-node"
    original = Path.lstat
    device = data.stat().st_dev

    def lstat(path):
        if path == node:
            return SimpleNamespace(st_mode=stat.S_IFBLK | 0o600, st_rdev=device)
        return original(path)

    monkeypatch.setattr(module, "DATA", data)
    monkeypatch.setattr(Path, "lstat", lstat)
    profile = {"data_device": str(node)}
    storage = SimpleNamespace(prepare=lambda **kwargs: dict(profile))
    with module.admitted_keys(storage) as descriptor:
        assert os.path.samestat(os.fstat(descriptor), keys.stat())
    outside = tmp_path / "outside"
    outside.mkdir()
    with pytest.raises(ValueError, match="changed during"), module.admitted_keys(storage) as descriptor:
        keys.rename(data / "old-keys")
        keys.symlink_to(outside, target_is_directory=True)
        assert os.path.samestat(os.fstat(descriptor), (data / "old-keys").stat())
    assert list(outside.iterdir()) == []
    with pytest.raises(OSError), module.admitted_keys(storage):
        pytest.fail("followed keys symlink")


def test_wrong_inherited_lock_is_rejected_before_admission(worker, monkeypatch):
    module, _, state = worker
    lock = state / "worker.lock"
    lock.touch(mode=0o600)
    other = state / "other.lock"
    other.touch(mode=0o600)
    fd = os.open(other, os.O_RDONLY)
    try:
        monkeypatch.setattr(module, "LOCK_FD", fd)
        monkeypatch.setattr(module, "load_storage", lambda: pytest.fail("wrong lock admitted"))
        assert module.main(["--worker"]) == 1
    finally:
        os.close(fd)


@pytest.fixture(scope="module")
def native_test_helper(tmp_path_factory):
    compiler = shutil.which("cc")
    if not compiler or not shutil.which("bwrap"):
        pytest.skip("native compiler and private mount namespace required")
    root = tmp_path_factory.mktemp("seed-reconciliation-native")
    binary = root / "seed-entropy-test"
    subprocess.run(
        [compiler, "-std=c99", "-O2", "-Wall", "-Wextra", "-Werror",
         "-DSEED_ENTROPY_TESTING=1", str(C_SOURCE), "-o", str(binary)],
        check=True, capture_output=True,
    )
    return binary


def fake_environment(case, boot, readiness="ready", inside=False):
    prefix = Path("/work") if inside else case
    return {
        "SEED_ENTROPY_TEST_BOOT_ID": boot,
        "SEED_ENTROPY_TEST_READINESS": readiness,
        "SEED_ENTROPY_TEST_RANDOM_PATH": str(prefix / "fake-random"),
        "SEED_ENTROPY_TEST_IOCTL_LOG": str(prefix / "credit.log"),
        "SEED_ENTROPY_TEST_MIX_LOG": str(prefix / "mix.log"),
    }


def seed_case(root, binary):
    root.mkdir(mode=0o700)
    keys = root / "keys"
    keys.mkdir(mode=0o700)
    random = root / "fake-random"
    random.write_bytes(bytes((index * 37 + 11) % 256 for index in range(512)))
    random.chmod(0o600)
    descriptor = os.open(keys, os.O_RDONLY | os.O_DIRECTORY)
    try:
        result = subprocess.run(
            [str(binary), "--initialize-if-missing-at", str(descriptor), "random-seed"],
            env={**os.environ, **fake_environment(root, A)}, pass_fds=(descriptor,),
            capture_output=True, check=False,
        )
        assert result.returncode == 0, result.stderr
    finally:
        os.close(descriptor)
    random.write_bytes(bytes((index * 29 + 7) % 256 for index in range(512)))
    return keys


def consume_test_seed(case, binary, **overrides):
    command = [
        "bwrap", "--unshare-user", "--uid", "0", "--gid", "0", "--tmpfs", "/",
        "--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib",
        "--ro-bind", "/lib64", "/lib64", "--dev", "/dev",
        "--bind", str(case), "/work", "--ro-bind", str(binary), "/seed-helper",
        "--unshare-net", "--die-with-parent", "/seed-helper", "/work/keys/random-seed",
    ]
    env = {**os.environ, **fake_environment(case, B, "not-ready", inside=True), **overrides}
    return subprocess.run(command, env=env, capture_output=True, check=False)


@pytest.mark.parametrize("resume_boot", [B, C], ids=["same-boot", "after-power-loss"])
def test_actual_C_deferred_credit_recovers_without_recredit(
    worker, monkeypatch, tmp_path, native_test_helper, resume_boot,
):
    module, parent, state = worker
    case = tmp_path / "native-case"
    keys_path = seed_case(case, native_test_helper)
    result = consume_test_seed(case, native_test_helper)
    assert result.returncode == 1 and module.NOT_READY in result.stderr
    assert not (keys_path / "random-seed").exists()
    assert not (keys_path / ".random-seed.born").exists()
    credited = keys_path / ".random-seed.credited"
    assert credited.exists() and len((case / "credit.log").read_bytes()) == 512
    credit = (case / "credit.log").read_bytes()
    calls = []
    now = [0]
    monkeypatch.setattr(module, "HELPER", native_test_helper)
    monkeypatch.setattr(module, "boot_epoch", lambda: resume_boot)

    @contextmanager
    def keys(_storage):
        descriptor = os.open(keys_path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            yield descriptor
        finally:
            os.close(descriptor)

    def invoke(command, **kwargs):
        calls.append(command)
        assert command[1] == "--initialize-if-missing-at"
        kwargs["env"].update(fake_environment(
            case, resume_boot, "ready" if len(calls) == 3 else "not-ready",
        ))
        kwargs.pop("check")
        return subprocess.run(command, check=False, **kwargs)

    assert module.reconcile(
        parent, resume_boot, object(), keys=keys, invoke=invoke,
        clock=lambda: now[0], sleep=lambda seconds: now.__setitem__(0, now[0] + seconds),
    ) == 0
    assert len(calls) == 3 and (case / "credit.log").read_bytes() == credit
    seed = keys_path / "random-seed"
    birth = keys_path / ".random-seed.born"
    assert seed.read_bytes() == (case / "fake-random").read_bytes()
    assert birth.read_bytes().startswith(("v1 " + resume_boot + " ").encode())
    assert seed.stat().st_nlink == 1 and stat.S_IMODE(seed.stat().st_mode) == 0o600
    assert birth.stat().st_nlink == 1 and stat.S_IMODE(birth.stat().st_mode) == 0o600
    assert not credited.exists() and not (keys_path / ".random-seed.new").exists()
    inode = seed.stat().st_ino
    assert module.reconcile(parent, resume_boot, object(), keys=keys, invoke=invoke) == 0
    assert seed.stat().st_ino == inode and (case / "credit.log").read_bytes() == credit
    assert phase(state) == "seed_available_or_reconciled"


def test_actual_C_previous_boot_consumed_ambiguity_is_preserved(
    worker, monkeypatch, tmp_path, native_test_helper,
):
    module, parent, state = worker
    case = tmp_path / "ambiguous-case"
    keys_path = seed_case(case, native_test_helper)
    result = consume_test_seed(
        case, native_test_helper, SEED_ENTROPY_TEST_FAILPOINT="after_consume_fsync",
    )
    assert result.returncode == 90
    consumed = keys_path / ".random-seed.consumed"
    before = (consumed.stat().st_ino, consumed.read_bytes())
    monkeypatch.setattr(module, "HELPER", native_test_helper)
    monkeypatch.setattr(module, "boot_epoch", lambda: C)

    @contextmanager
    def keys(_storage):
        descriptor = os.open(keys_path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            yield descriptor
        finally:
            os.close(descriptor)

    def invoke(command, **kwargs):
        kwargs["env"].update(fake_environment(case, C))
        kwargs.pop("check")
        return subprocess.run(command, check=False, **kwargs)

    assert module.reconcile(parent, C, object(), keys=keys, invoke=invoke) == 1
    assert (consumed.stat().st_ino, consumed.read_bytes()) == before
    assert not (case / "credit.log").exists()
    assert not (keys_path / "random-seed").exists()
    assert phase(state) == "initializer_rejected_state"


def shell_fixture(root):
    run = root / "run"
    run.mkdir(mode=0o755)
    (run / "dcentos").mkdir(mode=0o755)
    (run / "dcentos/native-zynq-sd-ready").write_text(B + "\n")
    boot = root / "boot-id"
    boot.write_text(B + "\n")
    storage = root / "native-zynq-sd-storage.py"
    storage.touch()
    helper = root / "seed-entropy"
    helper.write_text("#!/bin/sh\nprintf '%s\\n' \"$*\" >>'" + str(root / "shutdown-calls") + "'\n")
    helper.chmod(0o755)
    worker = root / "entropy-worker.py"
    worker.touch(mode=0o755)
    python = root / "python"
    python.write_text(
        "#!/bin/sh\ncase \"$*\" in *native-zynq-sd-storage.py*) exit 0;; esac\n"
        "printf 'started\\n' >>'" + str(root / "interpreter-starts") + "'\nexec /bin/sleep 5\n"
    )
    python.chmod(0o755)
    timeout = root / "timeout"
    timeout.write_text("#!/bin/sh\nexec /usr/bin/busybox timeout \"$@\"\n")
    timeout.chmod(0o755)
    service = root / "S45"
    body = SERVICE.read_text()
    for old, new in [
        ("/run", str(run)), ("/proc/sys/kernel/random/boot_id", str(boot)),
        ("/usr/libexec/dcentos/native-zynq-sd-entropy.py", str(worker)),
        ("/usr/libexec/dcentos/native-zynq-sd-storage.py", str(storage)),
        ("/usr/sbin/seed-entropy", str(helper)), ("/usr/bin/python3", str(python)),
        ("/usr/bin/timeout", str(timeout)), ("190", "2"),
    ]:
        body = body.replace(old, new)
    body = body.replace("            sync\n", "            : # no global host sync in fixture\n")
    service.write_text(body)
    return service, run / "dcentos/seed-entropy"


def shell_command(root, service):
    return [
        "bwrap", "--unshare-user", "--uid", "0", "--gid", "0",
        "--ro-bind", "/", "/", "--bind", str(root), str(root),
        "--dev", "/dev", "--unshare-net", "--die-with-parent",
        "/bin/sh", str(service),
    ]


@pytest.mark.skipif(not shutil.which("bwrap") or not shutil.which("busybox"), reason="native tools")
def test_actual_shell_excludes_duplicate_pre_main_and_stop_waits_for_timeout(tmp_path):
    service, state = shell_fixture(tmp_path)
    command = shell_command(tmp_path, service)
    start = time.monotonic()
    first = subprocess.run(command + ["start"], capture_output=True, timeout=5, check=False)
    assert first.returncode == 0 and time.monotonic() - start < 3
    deadline = time.monotonic() + 3
    while not (tmp_path / "interpreter-starts").exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    second = subprocess.run(command + ["start"], capture_output=True, timeout=5, check=False)
    assert second.returncode == 0
    result = subprocess.run(command + ["stop"], capture_output=True, timeout=12, check=False)
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "interpreter-starts").read_text().splitlines() == ["started"]
    assert (state / "cancel").read_text() == B + "\n"
    assert (tmp_path / "shutdown-calls").read_text().splitlines() == [
        "--initialize-if-missing /data/keys/random-seed"
    ]
    fd = os.open(state / "worker.lock", os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        os.close(fd)


@pytest.mark.skipif(not shutil.which("bwrap") or not shutil.which("busybox"), reason="native tools")
def test_actual_shell_does_not_follow_runtime_state_symlink(tmp_path):
    service, state = shell_fixture(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "sentinel").write_bytes(b"untouched")
    state.symlink_to(outside, target_is_directory=True)
    result = subprocess.run(
        shell_command(tmp_path, service) + ["start"],
        capture_output=True, timeout=5, check=False,
    )
    assert result.returncode == 0 and b"unsafe" in result.stderr
    assert sorted(path.name for path in outside.iterdir()) == ["sentinel"]
    assert (outside / "sentinel").read_bytes() == b"untouched"
    assert not (tmp_path / "interpreter-starts").exists()


@pytest.mark.skipif(not shutil.which("bwrap") or not shutil.which("busybox"), reason="native tools")
def test_start_does_not_wait_for_a_foreground_storage_interpreter(tmp_path):
    service, state = shell_fixture(tmp_path)
    python = tmp_path / "python"
    python.write_text(
        "#!/bin/sh\ncase \"$*\" in *native-zynq-sd-storage.py*)\n"
        "printf 'unexpected\\n' >>'" + str(tmp_path / "foreground-verifier") + "'\n"
        "exec /bin/sleep 30;; esac\n"
        "printf 'started\\n' >>'" + str(tmp_path / "interpreter-starts") + "'\n"
        "exec /bin/sleep 5\n"
    )
    command = shell_command(tmp_path, service)
    start = time.monotonic()
    result = subprocess.run(command + ["start"], capture_output=True, timeout=3, check=False)
    assert result.returncode == 0 and time.monotonic() - start < 2
    deadline = time.monotonic() + 4
    while not (tmp_path / "interpreter-starts").exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert (tmp_path / "interpreter-starts").read_text().splitlines() == ["started"]
    assert not (tmp_path / "foreground-verifier").exists()
    # The synthetic stalled worker's watchdog releases the actual lifetime
    # lock; no fixture child needs a host PID kill or entropy injection.
    while time.monotonic() < deadline:
        with (state / "worker.lock").open("rb") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                time.sleep(0.02)
    else:
        pytest.fail("interpreter watchdog did not release worker exclusion")
