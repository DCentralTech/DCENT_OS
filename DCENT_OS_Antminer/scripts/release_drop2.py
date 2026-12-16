"""Offline 0.11.0 candidate manifest and flat GitHub asset layout."""
from __future__ import annotations

import json
import stat
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

from release_producer import file_record, get_producer, regular_path
import runtime_image_manifest as runtime

VERSION = "0.11.0"
MANIFEST = "MANIFEST_0.11.0.json"
PROFILE = "dcentos-offline-release/v1"
DOWNLOAD = "https://github.com/DCentralTech/DCENT_OS/releases/download/v0.11.0"
PUBLIC_KEY = "DCENTOS_BETA_RELEASE_ED25519.pub.pem"
SCRIPTS = Path(__file__).resolve().parent
HOST_PATH = re.compile(r"(?:/(?:home|mnt|tmp|Users|private|root|var|opt|run|media|Volumes)/|file:|(?<![a-z0-9])[a-z]:[/\\]|\\\\)", re.I)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def asset_name(value):
    require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,230}", value),
            "invalid flat asset name")
    return value


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def read_document(path):
    return json.loads(runtime.regular_bytes(path, 16 * 1024**2), object_pairs_hook=unique_object)


def json_bytes(document):
    return (json.dumps(document, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def current_key(pubkey):
    from lib.release_key_registry import current_hex, load_registry
    key = runtime.public_key_bytes(pubkey).hex()
    require(key == current_hex(load_registry(SCRIPTS / "release_key_registry.json")),
            "release public key differs from registry current")
    return key


def drop1_key(pubkey, reference, output_root):
    from release_preparation import ANCHOR
    import hashlib
    require(reference and not Path(reference).resolve().is_relative_to(output_root.resolve()),
            "independently retained Drop-1 public key required")
    raw = runtime.regular_bytes(Path(reference), 16384)
    require(hashlib.sha256(raw).hexdigest() == ANCHOR and raw == runtime.regular_bytes(pubkey, 16384),
            "release public key differs from Drop-1")
    return current_key(pubkey)


def signing_key(run):
    """Validate custody before any SBOM or manifest signer may run."""
    require(sys.platform == "linux", "Drop-2 operator signing requires the Linux release host")
    worktrees = subprocess.check_output(["git", "worktree", "list", "--porcelain", "-z"], cwd=SCRIPTS)
    checkouts = [Path(os.fsdecode(field[9:])).resolve() for field in worktrees.split(b"\0")
                 if field.startswith(b"worktree ")]
    require(checkouts and not any(run.is_relative_to(root) or root.is_relative_to(run) for root in checkouts),
            "Drop-2 run must be outside all checkouts")
    value = os.environ.get("DCENT_RELEASE_SIGNING_KEY")
    require(value and Path(value).is_absolute(), "external release signing authority required")
    source = Path(value)
    path = source.resolve()
    require(path == source and path.is_file() and path.stat().st_nlink == 1, "linked or missing custody file")
    mode = path.stat()
    require(mode.st_uid == os.geteuid() and not stat.S_IMODE(mode.st_mode) & 0o077,
            "custody file must be private and owned by the signing user")
    require(not {"emu-twin", "releases", "public-releases", "staging", "export", "assets"}.intersection(path.parts)
            and not path.is_relative_to(run), "custody file inside a run, emulation or release tree")
    require(not any(path.is_relative_to(root) for root in checkouts)
            and not any((parent / ".git").is_file() or (parent / ".git/HEAD").is_file() for parent in path.parents),
            "custody file inside a checkout")
    return path


def match_signer(key, pub):
    require(runtime.openssl("pkey", "-in", key, "-pubout", "-outform", "DER", "-passin", "pass:") ==
            runtime.openssl("pkey", "-pubin", "-in", pub, "-outform", "DER"), "wrong offline signer")


def check_public_text(raw):
    from urllib.parse import unquote
    text = raw.decode()
    require(not HOST_PATH.search(unquote(text)), "host path in public release metadata")


def verify_ota(artifact, board, install_mode, freeze, pubkey, *, sd_payload=False):
    from release_runtime_exports import artifact_reader, tar_payloads
    from release_preparation import package_prefix
    folder = package_prefix(asset_name(board), sd_payload)
    try:
        with artifact_reader(artifact) as (stream, _):
            members = tar_payloads(stream, {folder + "MANIFEST.json": 256 * 1024, folder + "MANIFEST.sig": 64,
                                            folder + "release_ed25519.pub": 16384})
    except (tarfile.TarError, EOFError) as exc:
        raise ValueError("malformed OTA archive") from exc
    with tempfile.TemporaryDirectory() as scratch:
        subject = Path(scratch) / "MANIFEST.json"
        signature = Path(scratch) / "MANIFEST.sig"
        subject.write_bytes(members[folder + subject.name])
        signature.write_bytes(members[folder + signature.name])
        runtime.verify_signature(subject, signature, pubkey)
        authority = read_document(subject)
    if sd_payload:
        require(authority.get("package_type") == "sdcard_payload" and authority.get("nand_install") is False
                and install_mode == "first_install_only", "wrong signed SD payload scope")
    else:
        require(authority.get("artifact_maturity") == "experimental",
                "signed inner MANIFEST.json requires artifact_maturity=experimental")
    from release_preparation import ANCHOR, digest
    leaf = members[folder + "release_ed25519.pub"]
    require(digest(leaf) == ANCHOR and leaf == runtime.regular_bytes(pubkey, 16384), "wrong package leaf")
    require(authority.get("board_target") == board and authority.get("version") == VERSION
            and (sd_payload or authority.get("toolbox", {}).get("install_mode") == install_mode)
            and authority.get("provenance", {}).get("source_commit") == freeze, "signed OTA identity mismatch")


def signature_subject(name):
    return name[:-4] + ".json" if name.endswith(".runtime-image.sig") else name[:-4]


def public_filename(producer, original, date):
    # Keep the dated tar convention understood by the shipped Toolbox reader.
    primary = producer.primary_artifact
    if original == primary or original.startswith(primary + "."):
        replacement = producer.release_stem + "_beta" + date + Path(primary).suffix
        return asset_name(replacement + original[len(primary):])
    return asset_name(producer.producer + "--" + original)


def verified_row(row, assets, pubkey, freeze, *, a7=False):
    """Bind public member aliases back to every file in the signed producer result."""
    require(set(row) == {"producer", "board_target", "version", "source_commit", "hardware_recipe",
                         "install_route", "install_mode", "artifact_kind", "files", "reproducibility"} | ({"mining_owners"} if a7 else set()),
            "unexpected public target fields")
    producer = get_producer(row["producer"])
    primary = producer.primary_artifact
    members = {}
    for item in row["files"]:
        require(set(item) == {"original", "url", "path", "sha256", "size"}, "unexpected public member fields")
        name = asset_name(item["path"])
        original = asset_name(item["original"])
        require(original not in members and item["url"] == DOWNLOAD + "/" + name,
                "duplicate member or incorrect GitHub URL")
        require(file_record(assets, name) == {k: item[k] for k in ("size", "sha256", "path")},
                "public member size or digest mismatch: " + name)
        members[original] = item

    sboms = {primary + ".sbom." + fmt + ".json" for fmt in ("spdx", "cyclonedx")}
    required = {primary, primary + ".sig", primary + ".runtime-image.json", primary + ".runtime-image.sig",
                "producer-result.json", "producer-result.json.sig", "RG-07.json", "RG-07.json.sig"} | sboms | {p + ".sig" for p in sboms}
    require(required <= members.keys(), "missing signed artifact, descriptor, SBOM or producer result")
    dated = re.fullmatch(re.escape(producer.release_stem) + r"_beta([0-9]{8})" + re.escape(Path(primary).suffix),
                         members[primary]["path"])
    require(dated and all(item["path"] == public_filename(producer, original, dated[1])
                          for original, item in members.items()), "incorrect dated release asset name")
    for original, item in members.items():
        if original.endswith(".sig"):
            subject = members.get(signature_subject(original))
            require(subject and item["path"] == (subject["path"][:-5] + ".sig" if original.endswith(".runtime-image.sig")
                                                 else subject["path"] + ".sig"), "detached signature lacks its subject")
            runtime.verify_signature(assets / subject["path"], assets / item["path"], pubkey)
    signed = read_document(assets / members["producer-result.json"]["path"])
    require(isinstance(signed["channel"], str) and signed["channel"].strip().lower() != "stable",
            "invalid or Stable release designation in producer result")
    for field in ("producer", "board_target", "version", "install_mode", "hardware_recipe", "artifact_kind", "source_commit"):
        require(row[field] == signed[field], "signed producer identity mismatch: " + field)
    require(row["version"] == VERSION and row["source_commit"] == freeze and row["board_target"] == producer.board_target
            and row["install_route"] == producer.install_route and row["artifact_kind"] == producer.artifact_kind,
            "release artifact identity mismatch")
    roles = {"primary": primary, "primary_signature": primary + ".sig",
             "runtime_manifest": primary + ".runtime-image.json", "runtime_signature": primary + ".runtime-image.sig"}
    require({role: rec["path"] for role, rec in signed["files"].items()} == roles, "incorrect signed artifact roles")
    sha = members[primary]["sha256"]
    require(row["reproducibility"] == finish_projection(read_document(assets / members["RG-07.json"]["path"]),
                                                       signed, pubkey),
            "reproducibility record differs from the authenticated primary")
    cyclonedx = read_document(assets / members[primary + ".sbom.cyclonedx.json"]["path"])
    spdx = read_document(assets / members[primary + ".sbom.spdx.json"]["path"])
    require(cyclonedx["bomFormat"] == "CycloneDX" and cyclonedx["specVersion"] == "1.6"
            and {"alg": "SHA-256", "content": sha} in cyclonedx["metadata"]["component"]["hashes"]
            and spdx["spdxVersion"] == "SPDX-2.3" and sha in spdx["documentNamespace"].split("/"),
            "SBOM is not bound to the release artifact")
    if a7:
        validate_mining_owners(row, sha, members[primary + ".runtime-image.json"]["sha256"])
    bound = {}
    for item in [*signed["files"].values(), *signed["ancillary"]]:
        original = asset_name(item["path"])
        require(original not in bound and original in members and
                all(item[k] == members[original][k] for k in ("size", "sha256")), "signed member binding mismatch")
        bound[original] = item
    generated = sboms | {s + ".sig" for s in sboms} | {"producer-result.json", "producer-result.json.sig"}
    require(members.keys() == bound.keys() | generated, "unexpected release member")
    if producer.artifact_kind != "native-sd-image":
        verify_ota(assets / members[primary]["path"], producer.board_target, row["install_mode"], freeze, pubkey,
                   sd_payload=producer.artifact_kind == "sd-payload-tar")
    return {**{k: row[k] for k in ("producer", "board_target", "version", "source_commit", "hardware_recipe",
                                   "install_route", "install_mode", "artifact_kind")},
            **{k: members[primary][k] for k in ("path", "size", "sha256", "url")},
            **({"mining_owners": row["mining_owners"]} if a7 else {}),
            "companions": sorted((r for name, r in members.items() if name != primary), key=lambda r: r["path"])}


def validate_mining_owners(row, image_hash, runtime_hash):
    owners = row["mining_owners"]
    require(isinstance(owners, list) and owners, "missing A7 callable owner")
    cells = set()
    for item in owners:
        keys = {"profile", "version", "board_target", "revision", "image_sha256", "runtime_manifest_sha256",
                "install_route", "dispatch", "operation", "energizing_owner", "evidence_class", "channel",
                "risk_version", "rg17_cut_receipt_sha256"}
        require(set(item) == keys and item["profile"] == "dcentos-mining-owner/v1"
                and item["risk_version"] == "crash-cut-gap/v1" and item["version"] == row["version"]
                and item["board_target"] == row["board_target"] and item["image_sha256"] == image_hash
                and item["runtime_manifest_sha256"] == runtime_hash
                and item["channel"] in ("beta", "experimental", "lab-preview")
                and item["operation"] in ("mining", "firstlight-census", "firstlight-work")
                and all(isinstance(item[k], str) and item[k].strip() for k in
                        ("revision", "install_route", "dispatch", "energizing_owner", "evidence_class")), "invalid A7 owner binding")
        cut = item["rg17_cut_receipt_sha256"]
        require(cut is None or re.fullmatch(r"[a-f0-9]{64}", cut), "invalid A7 cut receipt")
        cell = tuple(item[k] for k in ("revision", "install_route", "dispatch", "operation"))
        require(cell not in cells, "ambiguous A7 mining owner")
        cells.add(cell)
    require(any(c[-1] == "mining" for c in cells), "missing normal mining owner")


def checked_pins(document, assets, pubkey, freeze):
    from release_train import FUND_URL
    check_public_text(json_bytes(document))
    require(set(document) == {"manifest_profile", "version", "drop", "source_commit", "fund_url", "targets"}
            and document["fund_url"] == FUND_URL, "unexpected public manifest fields or Fund link")
    a7 = document["manifest_profile"] == "dcentos-offline-release/v2"
    require((a7 or document["manifest_profile"] == PROFILE) and document["version"] == VERSION and document["drop"] == 2
            and re.fullmatch("[a-f0-9]{40}|[a-f0-9]{64}", freeze) and document["source_commit"] == freeze,
            "incorrect manifest profile, version or freeze")
    names = [asset_name(item["path"]).casefold() for row in document["targets"] for item in row["files"]]
    require(names and len(names) == len(set(names)), "empty or colliding flat download set")
    pins = [verified_row(row, assets, pubkey, freeze, a7=a7) for row in document["targets"]]
    require(len({(p["board_target"], p["install_route"], p["hardware_recipe"]) for p in pins}) == len(pins),
            "duplicate release tuple")
    return sorted(pins, key=lambda r: (r["board_target"], r["install_route"], r["hardware_recipe"]))


def signed_document(manifest, pubkey):
    # Parse the same bytes that passed verification, even if staging is being updated.
    with tempfile.TemporaryDirectory() as scratch:
        subject = Path(scratch) / "document"
        signature = Path(scratch) / "signature"
        raw = runtime.regular_bytes(manifest, 16 * 1024**2)
        subject.write_bytes(raw)
        signature.write_bytes(runtime.regular_bytes(Path(str(manifest) + ".sig"), 64))
        runtime.verify_signature(subject, signature, pubkey)
        return json.loads(raw, object_pairs_hook=unique_object)


def finish_projection(proof, document, pubkey):
    primary = {**document["files"]["primary"], "path": Path(document["files"]["primary"]["path"]).name}
    require(set(proof) == {"profile", "source_commit", "producer", "board_target", "hardware_recipe", "signer",
                           "unsigned_prepare_sha256", "builder_id", "finished", "repeat_finish"}
            and proof["profile"] == "dcentos-deterministic-finish/v1"
            and all(proof[k] == document[k] for k in ("source_commit", "producer", "board_target", "hardware_recipe"))
            and proof["signer"] == current_key(pubkey) and proof["finished"] == proof["repeat_finish"] == primary
            and re.fullmatch(r"[0-9a-f]{64}", proof["unsigned_prepare_sha256"])
            and re.fullmatch(r"sha256:[0-9a-f]{64}", proof["builder_id"]), "invalid signed RG-07 finish proof")
    return {"unsigned_prepares_identical": True, "unsigned_prepare_sha256": proof["unsigned_prepare_sha256"],
            "deterministic_finish": True, "sha256": primary["sha256"], "builder_id": proof["builder_id"]}


def load_pins(manifest, assets, pubkey, freeze):
    key = current_key(pubkey)
    document = signed_document(manifest, pubkey)
    return {"version": VERSION, "source_commit": freeze, "public_key_hex": key,
            "pins": checked_pins(document, assets, pubkey, freeze)}


def write_candidate(receipt, results, freeze, base_url, staged):
    import release_train as train
    from release_preparation import private_dir
    check_public_text(base_url.encode())
    require(base_url.rstrip("/") == DOWNLOAD, "Drop-2 URLs must use the tagged GitHub release")
    match = re.fullmatch(r"MANIFEST_DROP2_([0-9]{8})\.json", receipt.name)
    require(match, "dated Drop-2 manifest receipt required")
    key = signing_key(private_dir(receipt.parent.absolute()))
    source_pubkey = Path(os.environ.get("DCENT_RELEASE_PUBKEY_FILE", ""))
    rows = []
    final = receipt.parent / "assets"
    with tempfile.TemporaryDirectory(prefix=".drop2-", dir=receipt.parent) as scratch:
        assets = Path(scratch) / "assets"
        assets.mkdir()
        pubkey = assets / PUBLIC_KEY
        pubkey.write_bytes(runtime.regular_bytes(source_pubkey, 16384))
        drop1_key(pubkey, os.environ.get("DROP1_PEM"), receipt.parent)
        match_signer(key, pubkey)
        for result in results:
            require(result["source_commit"] == freeze and result["version"] == VERSION, "wrong candidate version or F")
            train.verify_publication(result, str(Path(train.DCENTOS_DIR) / result["artifact"]["path"]))
            document = result["producer_result"]
            producer = get_producer(document["producer"])
            row = {k: document[k] for k in ("producer", "board_target", "source_commit", "artifact_kind",
                                             "install_mode", "version", "hardware_recipe")}
            row["install_route"] = producer.install_route
            row["files"] = []
            for record in result["publish"]["files"]:
                original = Path(record["path"]).name
                name = public_filename(producer, original, match[1])
                source = regular_path(staged, record["path"])
                with source.open("rb") as inp, (assets / name).open("xb") as out:
                    shutil.copyfileobj(inp, out, 1024**2)
                require(file_record(assets, name) == {**record, "path": name}, "staged file changed before signing")
                row["files"].append({**record, "path": name, "original": original, "url": DOWNLOAD + "/" + name})
            row["files"].sort(key=lambda r: r["path"])
            repro = result.get("reproducibility") or {}
            if "pass2_root" in repro:
                train._verify_sealed_reproducibility(result, producer, document, result["producer_output_root"],
                                                     str(receipt.parent.resolve()), str(pubkey))
            proof = assets / public_filename(producer, "RG-07.json", match[1])
            row["reproducibility"] = finish_projection(signed_document(proof, pubkey), document, pubkey)
            # WP-32 supplies the independently reviewed exact release routes.
            # The final image and exported runtime manifest have already been measured above.
            channels = read_document(receipt.parent / "CHANNELS.json")["rows"]
            image = next(r for r in row["files"] if r["original"] == producer.primary_artifact)
            runtime_file = next(r for r in row["files"] if r["original"] == producer.primary_artifact + ".runtime-image.json")
            row["mining_owners"] = []
            for ch in channels:
                if (ch["board_target"], ch["sha256"], ch["source_commit"]) != (row["board_target"], image["sha256"], freeze):
                    continue
                for owner in ch["mining_owners"]:
                    row["mining_owners"].append(dict(profile="dcentos-mining-owner/v1",
                        version=row["version"], board_target=row["board_target"], revision=ch["revision"],
                        image_sha256=image["sha256"], runtime_manifest_sha256=runtime_file["sha256"],
                        install_route=ch["route_kind"], dispatch=owner["dispatch"], operation=owner["operation"],
                        energizing_owner=owner["energizing_owner"], channel=ch["channel"], evidence_class=ch["evidence_class"],
                        risk_version="crash-cut-gap/v1", rg17_cut_receipt_sha256=owner["rg17_cut_receipt_sha256"]))
            validate_mining_owners(row, image["sha256"], runtime_file["sha256"])
            rows.append(row)
        manifest = {"manifest_profile": "dcentos-offline-release/v2", "version": VERSION, "drop": 2, "source_commit": freeze,
                    "fund_url": train.FUND_URL, "targets": sorted(rows, key=lambda r: r["producer"])}
        checked_pins(manifest, assets, pubkey, freeze)
        path = assets / MANIFEST
        path.write_bytes(json_bytes(manifest))
        signed = subprocess.run([sys.executable, "-I", "-B", str(SCRIPTS / "sign_release_artifact.py"), str(path),
                                 "--pubkey", str(pubkey)], env={**os.environ, "DCENT_RELEASE_SIGNING_KEY": str(key)},
                                capture_output=True)
        require(signed.returncode == 0, "release manifest signer failed")
        runtime.verify_signature(path, assets / (MANIFEST + ".sig"), pubkey)
        if final.exists():
            require(final.is_dir() and not final.is_symlink() and
                    {p.name for p in assets.iterdir()} == {p.name for p in final.iterdir()} and
                    all(file_record(final, p.name) == file_record(assets, p.name) for p in assets.iterdir()),
                    "existing candidate assets differ")
        else:
            assets.rename(final)
        for suffix in ("", ".sig"):
            temp = Path(scratch) / ("receipt" + suffix)
            shutil.copyfile(final / (MANIFEST + suffix), temp)
            os.replace(temp, str(receipt) + suffix)
    return str(receipt)
