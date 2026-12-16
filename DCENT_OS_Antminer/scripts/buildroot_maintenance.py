#!/usr/bin/env python3
"""Materialize one source-bound maintenance delta atop pinned Buildroot.

No download, compiler, Configure, package build, target program or Git commit
is run. Only the two admitted recipe files and the redundant patch change.
"""
import argparse
import difflib
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import uuid

BASE_COMMIT = "7c8edc1b402efcd7bba2dabfe0b3be877adaed7a"
POLICY_DIR = Path(__file__).resolve().parent / "buildroot-maintenance/openssl-3.6.5"
POLICY = "exact-base-plus-source-bound-maintenance-only"
COMPOSED_PROFILE = "openssl-3.6.5-ncurses-6.5-20250720"
COMPOSED_POLICY = "exact-base-plus-source-bound-openssl365-ncurses-maintenance-only"
NCURSES_PATH = "package/ncurses/ncurses.mk"
KEYS = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
        "st_size", "st_mtime_ns", "st_ctime_ns")
PATHS = ("package/libopenssl/libopenssl.mk", "package/libopenssl/libopenssl.hash",
         "package/libopenssl/0004-Scope-aes_cfb128_vaes_encdec_wrapper-to-x64.patch")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(body):
    return hashlib.sha256(body).hexdigest()


def meta(info):
    return [getattr(info, key) for key in KEYS]


def direct(path, directory=False):
    path = Path(path)
    require(path.is_absolute() and ".." not in path.parts, "direct absolute path required")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for index, part in enumerate(path.parts[1:]):
            leaf = index == len(path.parts) - 2 and not directory
            new = os.open(part, os.O_NOFOLLOW | os.O_CLOEXEC |
                          (os.O_RDONLY | os.O_NONBLOCK if leaf else os.O_RDONLY | os.O_DIRECTORY),
                          dir_fd=fd)
            os.close(fd)
            fd = new
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_file(path, allow_empty=False, readonly_retained=False):
    """Retained SHA-pinned patches may have aliases; mutation inputs stay unique."""
    fd = direct(path)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode)
                and (before.st_nlink >= 1 if readonly_retained else before.st_nlink == 1)
                and (0 if allow_empty else 1) <= before.st_size <= 65536,
                "small unique regular maintenance input")
        body = os.pread(fd, before.st_size + 1, 0)
        require(len(body) == before.st_size and meta(os.fstat(fd)) == meta(before), "whole held input")
        named = direct(path)
        try:
            require(meta(os.fstat(named)) == meta(before), "named/held maintenance input")
        finally:
            os.close(named)
        return body
    finally:
        os.close(fd)


def load_policy(directory=None, profile="openssl-3.6.5"):
    """The CLI has no alternate policy/commit option; fixtures pass private data."""
    require(profile in ("openssl-3.6.5", COMPOSED_PROFILE), "exact known maintenance profile")
    composed = profile == COMPOSED_PROFILE
    directory = Path(directory) if directory is not None else POLICY_DIR.parent / profile
    policy = json.loads(read_file(directory / "manifest.json"))
    schema = ("dcentos.buildroot-openssl365-ncurses-maintenance/v2" if composed
              else "dcentos.buildroot-openssl365-maintenance/v1")
    require(policy["schema"] == schema and policy["base_commit"] == BASE_COMMIT,
            "exact tracked maintenance policy")
    paths = [*PATHS, NCURSES_PATH] if composed else list(PATHS)
    actions = ["replace", "replace", "delete", "replace"] if composed else ["replace", "replace", "delete"]
    require([row["path"] for row in policy["actions"]] == paths, "exact profile paths")
    require([row["action"] for row in policy["actions"]] == actions, "exact profile actions")
    if composed:
        require(policy.get("profile") == COMPOSED_PROFILE, "composed profile identity")
        require(policy["actions"][3]["after_sha256"] == "056704515d1a812fe4d91b9fecf401adbc90e830a64615bd63310c75e89d64d0",
                "qualified ncurses postimage required")
    patch = read_file(directory / "maintenance.patch")
    require(sha(patch) == policy["patch_sha256"], "tracked maintenance patch differs")
    bodies = {}
    for row in policy["actions"]:
        if row["action"] != "replace":
            continue
        body = read_file(directory / Path(row["path"]).name)
        require(sha(body) == row["after_sha256"] and len(body) == row["after_bytes"], "tracked postimage differs")
        bodies[row["path"]] = body
    policy["_bodies"] = bodies
    policy["_patch"] = patch
    if composed:
        policy["_checkout_policy"] = COMPOSED_POLICY
    return policy


def git(root, *arguments):
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", GIT_TERMINAL_PROMPT="0")
    return subprocess.run(
        ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
         "-c", "core.filemode=true", "-c", "core.excludesFile=/dev/null",
         "--no-pager", "-C", str(root), *arguments],
        env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15,
    ).stdout


def inspect(root, policy):
    root = Path(root).absolute()
    rootfd = direct(root, directory=True)
    try:
        identity = meta(os.fstat(rootfd))[:2]
        require(Path(git(root, "rev-parse", "--show-toplevel").decode().strip()) == root,
                "Buildroot must be its own Git checkout, not a parent monorepo")
        require(git(root, "rev-parse", "HEAD").decode().strip() == policy["base_commit"], "pinned upstream HEAD differs")
        require(not git(root, "diff", "--cached", "--name-only", "-z", "HEAD"), "staged source modifications forbidden")
        index = git(root, "ls-files", "-v", "-z").rstrip(b"\0").split(b"\0")
        require(index and all(row.startswith(b"H ") for row in index),
                "assume-unchanged/skip-worktree index flags forbidden")
        exclude = Path(git(root, "rev-parse", "--git-path", "info/exclude").decode().strip())
        if not exclude.is_absolute():
            exclude = root / exclude
        if os.path.lexists(exclude):
            require(all(not line.strip() or line.lstrip().startswith(b"#")
                        for line in read_file(exclude, allow_empty=True).splitlines()),
                    "local untracked-source exclusion rules forbidden")
        before = {}
        for row in policy["actions"]:
            body = git(root, "show", "HEAD:" + row["path"])
            require(len(body) <= 65536 and sha(body) == row["before_sha256"], "upstream recipe preimage differs")
            before[row["path"]] = body
        for path, digest in policy.get("retained_sha256", {}).items():
            require(sha(git(root, "show", "HEAD:" + path)) == digest
                    and sha(read_file(root / path, readonly_retained=True)) == digest,
                    "retained upstream patch differs")
        patch = b"".join(
            "".join(difflib.unified_diff(
                before[row["path"]].decode().splitlines(True),
                policy["_bodies"].get(row["path"], b"").decode().splitlines(True),
                fromfile="a/" + row["path"],
                tofile="b/" + row["path"] if row["action"] == "replace" else "/dev/null",
            )).encode() for row in policy["actions"]
        )
        require(patch == policy["_patch"] and sha(patch) == policy["patch_sha256"], "patch does not describe exact HEAD-to-postimage delta")
        status = git(root, "status", "--porcelain=v1", "-z", "--untracked-files=all")
        admitted = {b" M " + row["path"].encode() if row["action"] == "replace"
                    else b" D " + row["path"].encode() for row in policy["actions"]}
        changes = status.rstrip(b"\0").split(b"\0") if status else []
        require(not changes or len(changes) == len(policy["actions"]) and set(changes) == admitted,
                "only exact unstaged maintenance delta allowed; other tracked/untracked source refused")
        state = "base-clean" if not changes else "approved-maintenance"
        for row in policy["actions"]:
            path = root / row["path"]
            if state == "approved-maintenance" and row["action"] == "delete":
                require(not os.path.lexists(path), "deleted maintenance patch still present")
            else:
                body = read_file(path)
                expected = row["before_sha256"] if state == "base-clean" else row["after_sha256"]
                require(sha(body) == expected and stat.S_IMODE(path.lstat().st_mode) == 0o644,
                        "recipe bytes/mode differ from exact source state")
        current = direct(root, directory=True)
        try:
            require(meta(os.fstat(current))[:2] == identity, "checkout root moved")
        finally:
            os.close(current)
        return {"state": state, "base_commit": policy["base_commit"],
                "patch_sha256": policy["patch_sha256"], "checkout_policy": policy.get("_checkout_policy", POLICY),
                "ordinary_git_inspection_only": True}
    finally:
        os.close(rootfd)


def apply(root, policy):
    root = Path(root).absolute()
    initial = inspect(root, policy)
    if initial["state"] == "approved-maintenance":
        return dict(initial, changed=False)
    held = []
    temporary = []
    changed = []
    primary = None
    close_errors = []
    try:
        for row in policy["actions"]:
            path = root / row["path"]
            fd = direct(path)
            before = os.fstat(fd)
            held.append((path, fd, meta(before), row))
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                    and 0 < before.st_size <= 65536
                    and stat.S_IMODE(before.st_mode) == 0o644,
                    "preapply small unique regular recipe")
            require(sha(os.pread(fd, before.st_size + 1, 0)) == row["before_sha256"], "preapply held bytes")
        for path, fd, before, row in held:
            require(meta(os.fstat(fd)) == before, "preapply held epoch")
            named = direct(path)
            try:
                require(meta(os.fstat(named)) == before, "preapply named epoch")
            finally:
                os.close(named)
            if row["action"] == "replace":
                stage = path.with_name(".dcent-maintenance-" + uuid.uuid4().hex)
                temporary.append(stage)
                output = os.open(stage, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                try:
                    view = memoryview(policy["_bodies"][row["path"]])
                    while view:
                        count = os.write(output, view)
                        require(count > 0, "whole maintenance postimage")
                        view = view[count:]
                    require(os.fstat(output).st_uid == before[3] and os.fstat(output).st_gid == before[4], "same owner/group required")
                    os.fchmod(output, stat.S_IMODE(before[2]))
                    os.fsync(output)
                finally:
                    os.close(output)
                os.replace(stage, path)
                temporary.remove(stage)
            else:
                path.unlink()
            changed.append(row["path"])
            require(sha(os.pread(fd, before[6] + 1, 0)) == row["before_sha256"], "old held body retained after unlink")
            directory = direct(path.parent, directory=True)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        result = dict(inspect(root, policy), changed=True)
        require(result["state"] == "approved-maintenance", "complete maintenance state required")
    except BaseException as error:
        primary = {"type": type(error).__name__, "message": str(error)}
    finally:
        for path, fd, _before, _row in reversed(held):
            try:
                os.close(fd)
            except BaseException as error:
                close_errors.append({"path": str(path), "error": repr(error)})
        for path in temporary:
            try:
                path.unlink()
            except BaseException as error:
                close_errors.append({"temporary": str(path), "error": repr(error)})
    require(primary is None and not close_errors,
            json.dumps({"primary": primary, "close_errors": close_errors, "changed": changed,
                        "automatic_rollback": False}, sort_keys=True))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("apply", "verify"))
    parser.add_argument("--buildroot-root", type=Path, required=True)
    parser.add_argument("--profile", choices=("openssl-3.6.5", COMPOSED_PROFILE), default="openssl-3.6.5")
    args = parser.parse_args()
    policy = load_policy(profile=args.profile)
    result = apply(args.buildroot_root, policy) if args.action == "apply" else inspect(args.buildroot_root, policy)
    require(result["state"] == "approved-maintenance", "maintenance has not been applied")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
