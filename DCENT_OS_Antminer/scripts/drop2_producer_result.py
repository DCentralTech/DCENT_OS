"""Turn an offline finish and the retained WP-33 capsule audit into a sealed train member."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import release_drop2 as drop
import release_preparation as prep
import release_producer as producer
import release_producer_evidence as evidence
import release_set_publication as publication
import release_train as train
import runtime_image_manifest as runtime
import source_closure


def audit_inputs(index, source, artifacts, product):
    """WP-33 supplies the live unsigned capsule projections and inventories from build A."""
    name = product.primary_artifact
    rows = index["audit_files"]
    names = {r["path"] for r in rows}
    required = {name + suffix for suffix in (".source-closure.json", ".rust-dependencies.json", ".buildroot-legal.json")}
    required.update((*evidence.PROJECTION_NAMES, evidence.projections.PACKAGING_INPUT_NAME, "TESTER_README.txt"))
    drop.require(required <= names and not any(n.endswith((".sig", ".key", ".pem", ".env")) or n in
                 (name, prep.FINISHED, prep.PREPARED, "producer-result.json") or n.startswith(name + ".runtime-image")
                 for n in names), "invalid unsigned capsule audit set")
    prep.clone_members(source, artifacts, rows)
    closure = source_closure.validate_receipt_schema(drop.read_document(artifacts / (name + ".source-closure.json")))
    drop.require(producer.file_record(artifacts, evidence.projections.PACKAGING_INPUT_NAME)["sha256"]
                 == index["build_inputs_sha256"], "selected packaging input projection differs from build A")
    drop.require(closure["source"]["commit"] == index["source_commit"] and closure["build"]["target"] == product.build_target
                 and closure["build"]["container"]["image_id"] == index["builder_id"]
                 and closure["build"]["toolchain"]["archive_sha256"] == index["toolchain_sha256"]
                 and closure["release_capsule"]["release_invocation_id"] == index["invocation"]
                 and closure["release_capsule"]["source_snapshot_id"] == index["source_snapshot_id"]
                 and closure["scope"] == source_closure.closure_scope(source_closure.RECEIPT_AUTH_DETACHED_REQUIRED),
                 "unsigned closure must select this authenticated release invocation")
    return closure


def producer_result(policy, approvals, freeze, name, a, b, run, audit_dir, date, pub, retained):
    """One producer per WP-33 build invocation, all producers in the same locked rc."""
    prep.private_dir(run)
    prep.separated(run, a, b, audit_dir, policy, approvals)
    build_receipts = {}
    selected, _, records, binding = prep.bind_builds(policy, approvals, freeze, name, a, b, build_receipts=build_receipts)
    product = producer.get_producer(name)
    target = next(t for t in train.drop_targets(2) if t.producer == name)
    channel = drop.read_document(a / prep.RUNTIME)["channel"]
    output_name = producer.release_name(product, channel, date)
    destination = run / output_name
    key = drop.signing_key(run)
    drop.drop1_key(pub, retained, run)
    drop.match_signer(key, pub)
    prep.separated(key, run, a, b, policy, approvals, audit_dir, pub, Path(retained))
    state = dict(schema=train.SEGMENT_SCHEMA, drop=2, debug=False, git_head=freeze, drop_date=date, segments=[])
    if (run / train.SEGMENTS_SUBDIR / "state.json").exists():
        drop.require(train.load_segment_state(str(run)) == state, "resumed run identity differs")
    output = product.primary_artifact
    if destination.exists() or destination.is_symlink():
        prep.private_dir(destination)
    lane_log = run / (name + ".build.log")
    prior = train.load_segment_results(str(run)).get(target.name)
    drop.require(prior is None or destination.is_dir() and lane_log.is_file(), "partial persisted producer result")
    drop.require(not lane_log.is_symlink(), "aliased build log")
    def record(directory):
        # The signed producer document lists all retained provenance and original filenames.
        subject = drop.signed_document(directory / "producer-result.json", pub)
        ancillary = [r["path"] for r in subject["ancillary"]] + ["producer-result.json", "producer-result.json.sig"]
        directory_name = directory.name
        document = producer.create_result(directory.parent, product, freeze, drop.VERSION, channel,
                directory_name + "/" + output, [directory_name + "/" + n for n in ancillary],
                product.hardware_recipe, subject["install_mode"])
        primary = document["files"]["primary"]
        result = dict(name=target.name, board_target=product.board_target, install_route=product.install_route,
                      channel=channel, version=drop.VERSION, source_commit=freeze, hardware_recipe=product.hardware_recipe,
                      producer_output_root=str(directory.parent), producer_result=document, status="built",
                      fund_link={"ok": train.scan_result_fund_link(document, str(directory.parent))[0]},
                      artifact={"path": os.path.relpath(directory.parent / primary["path"], train.DCENTOS_DIR),
                                "bytes": primary["size"], "sha256": primary["sha256"]}, lane_log=str(lane_log))
        train.verify_sealed_segment_result(result, str(run))
        projection = drop.finish_projection(drop.signed_document(directory / prep.FINISHED, pub), document, pub)
        drop.require(projection["unsigned_prepare_sha256"] == binding and projection["builder_id"] == selected["builder_id"],
                     "sealed result differs from selected unsigned builds")
        return result
    with tempfile.TemporaryDirectory(dir=run) as temporary:
        work = Path(temporary)
        left, log = build_receipts["a"]
        audit = work / "audit"
        closure = audit_inputs(left, audit_dir, audit, product)
        source_doc = audit / (output + ".source-closure.json")
        original = next(r for r in records if r["path"] == prep.PACKAGE)
        original = dict(original, path=output)
        # Check every pre-finish artifact binding, before invoking any signer.
        shutil.copyfile(a / prep.PACKAGE, audit / output)
        drop.require(all(r == source_closure.artifact_entry(str(producer.regular_path(audit, r["path"])))
                         for r in closure["artifacts"]), "unsigned capsule artifact bindings differ")
        invs = [audit / (output + suffix) for suffix in (".buildroot-legal.json", ".rust-dependencies.json")]
        for inv in invs:
            drop.require(drop.read_document(inv)["artifact"] == original, "unsigned SBOM input binds different media")
        # Run v4's source and input reconstruction while the signing authority is still unused.
        # Its unsigned verification profile is private to this temporary check.
        projection = work / "unsigned-closure.json"
        projection.write_bytes(source_closure.canonical_bytes(dict(closure, scope=source_closure.closure_scope(
            source_closure.RECEIPT_AUTH_UNSIGNED))))
        source_closure.verify_portable_manifest(argparse.Namespace(manifest=str(projection), repo_root=str(prep.ROOT),
                artifact_dir=str(audit), source_snapshot_projection=str(audit / evidence.projections.SOURCE_NAME),
                release_invocation_projection=str(audit / evidence.projections.INVOCATION_NAME),
                build_input_projection=str(audit / evidence.projections.PACKAGING_INPUT_NAME)))
        (audit / output).unlink()
        if lane_log.exists():
            drop.require(prep.digest(runtime.regular_bytes(lane_log, 64*1024**2)) == left["build_log"]["sha256"],
                         "resumed build log differs")
        if destination.exists():
            result = record(destination)
            drop.require(prior is None or prior == result, "resumed producer record differs from its sealed bytes")
        else:
            media = work / "media"
            prep.finish(policy, approvals, freeze, name, a, b, media, pub, retained)
            for member in media.iterdir():
                drop.require(not (audit / member.name).exists(), "audit collides with finished media")
                member.rename(audit / member.name)
            primary = audit / output
            final = producer.file_record(audit, output)
            for inv in invs:
                document = drop.read_document(inv)
                document["artifact"] = final
                inv.write_bytes(source_closure.canonical_bytes(document))
            closure["artifacts"] = [source_closure.artifact_entry(str(audit / r["path"])) for r in closure["artifacts"]]
            source_doc.write_bytes(source_closure.canonical_bytes(closure))
            prep.sign(source_doc, key, pub)
            evidence.verify_audit_contents(audit, product, freeze, product.build_target, prep.ROOT, pub)
            evidence.verify_installed_daemon(audit, product, closure, pub, drop.VERSION, channel, product.hardware_recipe)
            mode = "first_install_only"
            if product.artifact_kind == "sysupgrade-tar":
                from dcent_toolbox.core.install_package import InstallPackage
                mode = InstallPackage.load(primary).manifest.toolbox_install_mode
            elif product.artifact_kind == "native-sd-image":
                from dcent_toolbox.core import current_sd_install as sd
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
                identity = Ed25519PublicKey.from_public_bytes(runtime.public_key_bytes(pub))
                _, sidecars = sd._verify_published_snapshot(primary, product.board_target, drop.VERSION, channel,
                        identity, runtime.regular_bytes(primary, sd.MAX_NATIVE_IMAGE_BYTES),
                        runtime.regular_bytes(audit / (output + ".sig"), 64), project_companions=True)
                (audit / (output + ".manifest.json")).write_bytes(sidecars[".manifest.json"])
                readme = audit / "TESTER_README.txt"
                instructions = runtime.regular_bytes(readme, 1024**2)
                readme.write_bytes(instructions.replace(original["sha256"].encode(), final["sha256"].encode()))
            roles = {output + suffix for suffix in ("", ".sig", ".runtime-image.json", ".runtime-image.sig")}
            ancillary = sorted(p.name for p in audit.iterdir() if p.name not in roles)
            subject = producer.create_result(audit, product, freeze, drop.VERSION, channel, output, ancillary,
                                             product.hardware_recipe, mode)
            doc = audit / "producer-result.json"
            doc.write_bytes(drop.json_bytes(subject))
            prep.sign(doc, key, pub)
            # Seal with the standard capability-owned release-set API. Failed verification
            # leaves the whole prospective release beneath this temporary directory.
            def stage(*args):
                subprocess.run([sys.executable, "-I", "-B", str(prep.SC / "release_set_publication.py"), *map(str, args)],
                               check=True, capture_output=True)
            cap, manifest = work / "stage.capability", work / "members.json"
            stage("create-stage", "--parent", work, "--capability-output", cap)
            owned = Path(publication.parse_capability(cap)["stage_path"])
            for p in audit.iterdir():
                p.rename(owned / p.name)
            stage("manifest-stage", "--capability-file", cap, "--output", manifest)
            stage("seal-stage", "--capability-file", cap, "--manifest", manifest, "--output-name", output_name)
            stage("publish", "--capability-file", cap, "--output-parent", work)
            record(work / output_name)
            # The public-set promoter makes its output traversable. This
            # release is still private until the separately reviewed upload.
            (work / output_name).chmod(0o700)
            prep.move_directory(work / output_name, destination)
            result = record(destination)
        if not lane_log.exists():
            shutil.copyfile(log, work / "verified.log")
            drop.require(prep.digest(runtime.regular_bytes(work / "verified.log", 64*1024**2)) == left["build_log"]["sha256"],
                         "build log changed")
            os.link(work / "verified.log", lane_log)
            (work / "verified.log").unlink()
        train.write_segment_state(str(run), state)
        train.persist_segment_result(str(run), result)
