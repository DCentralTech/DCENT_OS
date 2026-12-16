"""Identify the S9 capsule, signed payloads and daemon used by a twin run."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile


TUPLE = "am1-s9"
PREFIX = "sysupgrade-" + TUPLE
# Public release verification key, PLAN-FULL RG-24. Raw Ed25519 SPKI prefix.
PUBLIC_DER = bytes.fromhex("302a300506032b6570032100"
                           "131d0f0830b9a4118fe2bfb0670babef628a9611aa186d05db081ce0d1599bec")


def stream_hash(stream):
    digest = hashlib.sha256()
    for part in iter(lambda: stream.read(1 << 20), b""):
        digest.update(part)
    return digest.hexdigest()


def file_hash(path):
    with Path(path).open("rb") as stream:
        return stream_hash(stream)


def capsule_identity(path, signed=False):
    """Accept the flat sysupgrade S9 layout. Never extract arbitrary tar paths."""
    with Path(path).open("rb") as source, tarfile.open(fileobj=source) as archive, tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        members = {}
        for member in archive:
            if member.isdir() and member.name == PREFIX:
                continue
            prefix, sep, name = member.name.partition("/")
            if (not member.isfile() or prefix != PREFIX or not sep or
                    not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name) or name in members):
                raise ValueError("unsupported S9 capsule layout")
            members[name] = member
        if not {"SHA256SUMS", "root", "kernel"} <= members.keys():
            raise ValueError("unsupported S9 capsule layout: missing root, kernel or checksums")

        def read(name):
            return archive.extractfile(members[name]).read()

        sums = {}
        for line in read("SHA256SUMS").decode("ascii").splitlines():
            match = re.fullmatch(r"([0-9a-f]{64}) [ *](?:\./)?([A-Za-z0-9][A-Za-z0-9_.-]*)", line)
            if not match or match[2] in sums or match[2] not in members:
                raise ValueError("unsupported S9 capsule checksum entry")
            sums[match[2]] = match[1]
        if not {"root", "kernel"} <= sums.keys():
            raise ValueError("unbound S9 payload")
        for name, expected in sums.items():
            data = read(name)
            if hashlib.sha256(data).hexdigest() != expected:
                raise ValueError(f"capsule payload mismatch {name}")
            if name == "root":
                (directory / "root").write_bytes(data)

        identity = dict(root_sha256=sums["root"], kernel_sha256=sums["kernel"])
        elf = subprocess.run(["unsquashfs", "-processors", "1", "-cat", str(directory / "root"),
                              "usr/local/bin/dcentrald"], capture_output=True, check=True).stdout
        if not elf.startswith(b"\x7fELF"):
            raise ValueError("candidate dcentrald is missing or is not an ELF")
        identity["elf_sha256"] = hashlib.sha256(elf).hexdigest()
        if signed:
            name = "MANIFEST.json" if "MANIFEST.json" in members else "MANIFEST"
            if name not in members or "MANIFEST.sig" not in members:
                raise ValueError("signed inner manifest missing")
            data = read(name)
            (directory / "manifest").write_bytes(data)
            (directory / "signature").write_bytes(read("MANIFEST.sig"))
            (directory / "public.der").write_bytes(PUBLIC_DER)
            subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                            "-inkey", "public.der", "-in", "manifest", "-sigfile", "signature"],
                           cwd=directory, check=True, capture_output=True)
            manifest = json.loads(data)
            if manifest["board_target"] != TUPLE or manifest["product"] != "DCENT_OS":
                raise ValueError("signed target mismatch")
            for label, leaf in (("rootfs", "root"), ("kernel", "kernel")):
                payload = manifest["payloads"][label]
                if (payload["sha256"] != sums[leaf] or payload["path"] != f"{PREFIX}/{leaf}"
                        or payload["size"] != members[leaf].size):
                    raise ValueError("signed payload mismatch")
            identity["manifest_sha256"] = hashlib.sha256(data).hexdigest()
            identity["source_commit"] = manifest["provenance"]["source_commit"]
            identity["version"] = manifest["version"]
        source.seek(0)
        identity["candidate_sha256"] = stream_hash(source)
        return identity


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capsule", type=Path)
    args = parser.parse_args()
    print(json.dumps(capsule_identity(args.capsule)))
