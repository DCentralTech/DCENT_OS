#!/usr/bin/env python3
"""AM2 exact FPGA envelope, complete environment transaction and boot execution."""

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import struct
import sys
import tarfile
import tempfile
import unittest
import zlib

from lib import am2_ota_boot as ota

WORKSPACE = Path(__file__).resolve().parents[3]
NONCE = "a" * 64


def source(slot=1):
    return {
        **ota.fabric.nand_boot_environment(slot, "run nandboot_recovery"),
        "firmware": str(slot),
        "bootcmd": "run $modeboot",
        "miner_hwid": "retained-unit",
        "ethaddr": "02:00:00:00:00:01",
    }


def full(receipt, state):
    return {
        **receipt["unchanged"],
        **{k: v for k, v in receipt[state].items() if v is not None},
    }


class NativeTransactionTests(unittest.TestCase):
    def test_payload_readback_requires_the_authenticated_extent(self):
        payload = b"AM2 payload extent\0" * 17000
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "volume"
            path.write_bytes(payload)
            ota.verify_payload_bytes(path, len(payload), digest)
            path.write_bytes(payload + b"\xff" * 4096)
            ota.verify_payload_bytes(path, len(payload), digest, volume_prefix=True)
            with self.assertRaisesRegex(ValueError, "authenticated size"):
                ota.verify_payload_bytes(path, len(payload), digest)
            path.write_bytes(payload[:-1])
            with self.assertRaisesRegex(ValueError, "ended before"):
                ota.verify_payload_bytes(
                    path, len(payload), digest, volume_prefix=True
                )
            path.write_bytes(b"\0" + payload[1:])
            with self.assertRaisesRegex(ValueError, "SHA-256 differs"):
                ota.verify_payload_bytes(
                    path, len(payload), digest, volume_prefix=True
                )

    def test_payload_readback_handles_short_reads_and_reports_io_failure(self):
        class ShortReads(io.BytesIO):
            def read(self, size=-1):
                return super().read(min(size, 17))

        class ReadFailure(ShortReads):
            def read(self, size=-1):
                if self.tell() >= 17:
                    raise OSError("fixture read error")
                return super().read(size)

        payload = b"bounded test payload\0" * 31
        self.assertEqual(
            ota.hash_payload_extent(ShortReads(payload), len(payload)),
            hashlib.sha256(payload).hexdigest(),
        )
        with self.assertRaisesRegex(OSError, "fixture read error"):
            ota.hash_payload_extent(ReadFailure(payload), len(payload))

    def test_actual_payload_readback_cli_detects_truncation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "volume"
            payload = b"verified prefix\0" * 29
            path.write_bytes(payload)
            cmd = [
                sys.executable, str(Path(ota.__file__)), "verify-payload-bytes",
                str(path), "--size", str(len(payload)), "--sha256",
                hashlib.sha256(payload).hexdigest(), "--volume-prefix",
            ]
            result = subprocess.run(cmd, text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            path.write_bytes(payload[:-1])
            result = subprocess.run(cmd, text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("ended before its authenticated size", result.stderr)

    def test_complete_forward_and_rollback_preserve_unrelated_keys_and_absence(self):
        for current in (1, 2):
            receipt, forward, rollback = ota.transition(source(current), current, NONCE)
            self.assertIn(b"dcent_native_slot=\n", forward)
            self.assertIn(b"dcent_fpga_load2=", forward)
            self.assertEqual(len(forward.splitlines()), len(receipt["after"]))
            self.assertIn(b"dcent_native_transaction=\n", rollback)
            ota.verify_environment(receipt, full(receipt, "after"), "after")
            ota.verify_environment(receipt, source(current), "before")
            for key in receipt["after"]:
                altered = full(receipt, "after")
                altered[key] = "changed"
                with self.assertRaises(ValueError, msg=key):
                    ota.verify_environment(receipt, altered, "after")
            altered = full(receipt, "after")
            altered["miner_hwid"] = "other-unit"
            with self.assertRaises(ValueError):
                ota.verify_environment(receipt, altered, "after")

    def test_rollback_after_pending_committed_and_automatic_fallback(self):
        receipt, _, expected = ota.transition(source(), 1, NONCE)
        for current, stage in ((2, "0"), (2, "1"), (2, None), (1, None)):
            actual = full(receipt, "after")
            actual["firmware"] = str(current)
            if stage is None:
                del actual["first_boot"], actual["upgrade_stage"]
            else:
                actual["upgrade_stage"] = stage
            self.assertEqual(ota.rollback_script(receipt, actual, current), expected)

    def test_rollback_cannot_replay_an_older_update_or_inject_commands(self):
        receipt, _, _ = ota.transition(source(), 1, NONCE)
        actual = full(receipt, "after")
        actual["dcent_native_transaction"] = "b" * 64
        with self.assertRaises(ValueError):
            ota.rollback_script(receipt, actual, 2)
        malicious = json.loads(json.dumps(receipt))
        malicious["before"]["dcent_nandboot"] = "nand erase.chip"
        with self.assertRaises(ValueError):
            ota.validate_receipt(malicious)

    def test_fallback_scratch_variables_are_restored_without_relaxing_factory_identity(
        self,
    ):
        original = source()
        original["bootargs"] = "old boot arguments"
        receipt, _, expected = ota.transition(original, 1, NONCE)
        actual = full(receipt, "after")
        actual["firmware"] = "1"
        del actual["first_boot"], actual["upgrade_stage"]
        actual.update(
            bootargs="failed native kernel arguments", filesize="0x1fcc13", verify="yes"
        )
        self.assertEqual(ota.rollback_script(receipt, actual, 1), expected)
        self.assertIn(b"bootargs=old boot arguments\n", expected)
        actual["miner_hwid"] = "different unit"
        with self.assertRaises(ValueError):
            ota.rollback_script(receipt, actual, 1)

    def test_subsequent_update_has_a_distinct_generation_and_complete_rollback(self):
        first, _, _ = ota.transition(source(), 1, NONCE)
        committed = full(first, "after")
        del committed["first_boot"], committed["upgrade_stage"]
        second, _, _ = ota.transition(committed, 2, "b" * 64)
        ota.verify_environment(second, committed, "before")
        self.assertEqual(second["destination_firmware"], 1)
        self.assertNotEqual(
            second["after"]["dcent_native_transaction"],
            first["after"]["dcent_native_transaction"],
        )

    def test_no_duplicate_or_wrong_completion_selector(self):
        good = f"ubi.mtd=7 dcent.fpga_load_completed=1 dcent.fpga_sha256={ota.fabric.BITSTREAM_SHA256}"
        ota.validate_cmdline(good, 1)
        for bad in (
            good + " ubi.mtd=7",
            good.replace("completed=1", "completed=0"),
            good.replace("ubi.mtd=7", "ubi.mtd=8"),
        ):
            with self.assertRaises(ValueError):
                ota.validate_cmdline(bad, 1)
        with self.assertRaises(ValueError):
            ota.parse_environment(b"firmware=1\nfirmware=2\n")


class PreparedJobBindingTests(unittest.TestCase):
    BEFORE = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    AFTER = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    JOB = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
    PACKAGE = "d" * 64

    def prepared(self, current=1, job=True):
        receipt, _, _ = ota.transition(source(current), current, NONCE)
        environment = (
            dict(zip(ota.JOB_ENV_KEYS, (self.JOB, self.PACKAGE, self.BEFORE)))
            if job
            else {}
        )
        receipt = ota.bind_preparation(receipt, self.PACKAGE, self.BEFORE, environment)
        actual = full(receipt, "after")
        del actual["first_boot"], actual["upgrade_stage"]
        cmdline = f"ubi.mtd={receipt['destination_firmware'] + 6} dcent.fpga_load_completed=1 dcent.fpga_sha256={ota.fabric.BITSTREAM_SHA256}"
        return receipt, actual, cmdline

    def test_exact_both_slot_transactions_join_the_measured_job_after_commit(self):
        for current in (1, 2):
            receipt, actual, cmdline = self.prepared(current)
            observed = ota.verify_committed(
                receipt,
                actual,
                cmdline,
                self.AFTER,
                expected_job_id=self.JOB,
                expected_package_sha256=self.PACKAGE,
                expected_source_boot_id=self.BEFORE,
            )
            self.assertTrue(observed["boot_environment_committed"])
            self.assertFalse(observed["physical_hashing_verified"])
            self.assertEqual(observed["job_id"], self.JOB)
            self.assertEqual(observed["firmware"], 3 - current)
            self.assertEqual(observed["native_transaction"], NONCE)

    def test_partial_or_foreign_worker_bindings_cannot_own_the_preparation(self):
        receipt, _, _ = ota.transition(source(), 1, NONCE)
        good = dict(zip(ota.JOB_ENV_KEYS, (self.JOB, self.PACKAGE, self.BEFORE)))
        for key in ota.JOB_ENV_KEYS:
            for value in (None, "", "foreign"):
                altered = dict(good)
                if value is None:
                    del altered[key]
                else:
                    altered[key] = value
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    ota.bind_preparation(receipt, self.PACKAGE, self.BEFORE, altered)
        bound = ota.bind_preparation(receipt, self.PACKAGE, self.BEFORE, good)
        with self.assertRaises(ValueError):
            ota.bind_preparation(bound, self.PACKAGE, self.BEFORE, good)

    def test_copied_or_modified_receipt_cannot_claim_a_different_job(self):
        receipt, actual, cmdline = self.prepared()
        for key in receipt["job_binding"]:
            altered = json.loads(json.dumps(receipt))
            altered["job_binding"][key] = "other"
            with self.subTest(key=key), self.assertRaises(ValueError):
                ota.verify_committed(altered, actual, cmdline, self.AFTER)
        with self.assertRaises(ValueError):
            ota.verify_committed(
                receipt,
                actual,
                cmdline,
                self.AFTER,
                expected_job_id=self.AFTER,
                expected_package_sha256=self.PACKAGE,
                expected_source_boot_id=self.BEFORE,
            )
        with self.assertRaises(ValueError):
            ota.verify_committed(
                receipt, actual, cmdline, self.AFTER, expected_job_id=self.JOB
            )

    def test_pending_wrong_slot_same_boot_and_foreign_environment_never_commit(self):
        receipt, actual, cmdline = self.prepared()
        for key, value in (
            ("first_boot", ""),
            ("upgrade_stage", "1"),
            ("firmware", "1"),
            ("dcent_native_transaction", "b" * 64),
            ("miner_hwid", "other-unit"),
            ("new_factory_key", "unexpected"),
        ):
            altered = {**actual, key: value}
            with self.subTest(key=key), self.assertRaises(ValueError):
                ota.verify_committed(receipt, altered, cmdline, self.AFTER)
        with self.assertRaises(ValueError):
            ota.verify_committed(receipt, actual, cmdline, self.BEFORE)
        for altered in (
            cmdline.replace("ubi.mtd=8", "ubi.mtd=7"),
            cmdline.replace("completed=1", "completed=0"),
            cmdline + " ubi.mtd=8",
        ):
            with self.assertRaises(ValueError):
                ota.verify_committed(receipt, actual, altered, self.AFTER)

    def test_cli_updates_and_old_rollback_receipts_keep_distinct_evidence(self):
        receipt, actual, cmdline = self.prepared(job=False)
        self.assertIsNone(
            ota.verify_committed(receipt, actual, cmdline, self.AFTER)["job_id"]
        )
        legacy, _, rollback = ota.transition(source(), 1, NONCE)
        self.assertEqual(ota.rollback_script(legacy, actual, 2), rollback)
        with self.assertRaises(ValueError):
            ota.verify_committed(legacy, actual, cmdline, self.AFTER)

    def test_actual_cli_consumes_exact_environment_and_expected_job(self):
        receipt, actual, cmdline = self.prepared()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "receipt.json").write_text(json.dumps(receipt))
            (root / "environment").write_text(
                "".join(f"{k}={v}\n" for k, v in actual.items())
            )
            (root / "cmdline").write_text(cmdline)
            (root / "boot-id").write_text(self.AFTER)
            command = [
                sys.executable,
                str(Path(ota.__file__)),
                "verify-committed",
                "--receipt",
                str(root / "receipt.json"),
                "--environment",
                str(root / "environment"),
                "--cmdline",
                str(root / "cmdline"),
                "--boot-id",
                str(root / "boot-id"),
                "--expected-job-id",
                self.JOB,
                "--expected-package-sha256",
                self.PACKAGE,
                "--expected-source-boot-id",
                self.BEFORE,
            ]
            result = subprocess.run(command, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["job_id"], self.JOB)
            (root / "boot-id").write_text(self.BEFORE)
            result = subprocess.run(command, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)


@unittest.skipUnless(
    sys.platform == "linux"
    and shutil.which("fw_setenv")
    and shutil.which("fw_printenv"),
    "Linux libubootenv ordinary-file transaction fixtures",
)
class ExecutedEnvironmentCommitTests(unittest.TestCase):
    def invoke(self, failure, *, slot=1, preparation="exact"):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            before = source(slot)
            receipt, forward, _ = ota.transition(before, slot, NONCE)
            (root / "receipt.json").write_text(json.dumps(receipt))
            (root / "retained").mkdir()
            shutil.copyfile(root / "receipt.json", root / "retained/receipt.json")
            (root / "env.change").write_bytes(forward[:-3])
            (root / "env.expected").write_bytes(forward)
            observed = list(before.items())
            if preparation == "reordered":
                observed.reverse()
            elif preparation == "missing-key":
                observed = [(key, value) for key, value in observed if key != "miner_hwid"]
            elif preparation == "duplicate":
                observed.append(("firmware", str(slot)))
            elif preparation == "receipt-differs":
                (root / "retained/receipt.json").write_text(json.dumps(receipt) + "\n")
            (root / "env.preflip").write_text("".join(f"{key}={value}\n" for key, value in observed))
            raw = b"".join(f"{k}={v}\0".encode() for k, v in before.items()) + b"\0"
            raw = raw.ljust(131072 - 5, b"\0")
            record = struct.pack("<IB", zlib.crc32(raw), 1) + raw
            (root / "env").write_bytes(record * 2)
            config = root / "fw_env.config"
            config.write_text(
                f"{root / 'env'} 0x0 0x20000 0x20000\n"
                f"{root / 'env'} 0x20000 0x20000 0x20000\n"
            )
            participant = WORKSPACE / (
                "DCENT_OS_Antminer/br2_external_dcentos/board/zynq/"
                "rootfs-overlay/usr/libexec/dcentos/am2-native-ota.sh"
            )
            script = r"""
set -eu
. "$PARTICIPANT"
fw_setenv() {
    printf 'attempted\n' > "$AM2_OTA_DIR/store.attempted"
    case "$FAILURE" in
        unchanged) return 9 ;;
        partial) "$REAL_SETENV" -c "$FW_ENV_CONFIG" firmware 2; return 9 ;;
    esac
    "$REAL_SETENV" "$@" || return $?
    case "$FAILURE" in
        late-error) return 9 ;;
        foreign-key) "$REAL_SETENV" -c "$FW_ENV_CONFIG" miner_hwid altered ;;
    esac
}
fw_printenv() {
    [ "$FAILURE" != read-error ] || return 9
    "$REAL_PRINTENV" "$@" || return $?
    if [ "$FAILURE" = read-warning ]; then echo warning >&2; fi
}
if ! am2_ota_commit_script; then
    [ ! -e "$FW_SETENV_SCRIPT" ]
    echo PREPARE=refused
    exit 0
fi
cmp "$FW_SETENV_SCRIPT" "$AM2_OTA_DIR/env.expected"
if am2_ota_apply_environment; then result=0; else result=$?; fi
printf 'RESULT=%s:%s\n' "$result" "$AM2_OTA_ENV_RESULT"
"""
            result = subprocess.run(
                ["sh", "-c", script],
                check=False,
                timeout=30,
                env={
                    **os.environ,
                    "PARTICIPANT": str(participant),
                    "FAILURE": failure,
                    "REAL_SETENV": shutil.which("fw_setenv"),
                    "REAL_PRINTENV": shutil.which("fw_printenv"),
                    "AM2_OTA_TOOL": str(Path(ota.__file__)),
                    "AM2_OTA_DIR": str(root),
                    "AM2_OTA_SAVE": str(root / "retained"),
                    "ENV_PRE_TEMP": str(root / "env.preflip"),
                    "FW_ENV_CONFIG": str(config),
                    "FW_SETENV_SCRIPT": str(root / "env.commit"),
                },
                text=True,
                capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            if "PREPARE=refused" in result.stdout:
                self.assertFalse((root / "store.attempted").exists())
                self.assertEqual((root / "env").read_bytes(), record * 2)
            return result.stdout, result.stderr

    def test_reordered_readback_regenerates_the_exact_script_for_both_slots(self):
        for slot in (1, 2):
            with self.subTest(slot=slot):
                output, errors = self.invoke("none", slot=slot, preparation="reordered")
                self.assertIn("RESULT=0:committed", output, errors)

    def test_source_drift_or_receipt_mismatch_refuses_before_store(self):
        for preparation in ("missing-key", "duplicate", "receipt-differs"):
            with self.subTest(preparation=preparation):
                output, errors = self.invoke("none", preparation=preparation)
                self.assertIn("PREPARE=refused", output, errors)

    def test_real_redundant_commit_and_late_error_both_prove_complete_success(self):
        for failure in ("none", "late-error"):
            with self.subTest(failure=failure):
                output, errors = self.invoke(failure)
                self.assertIn("RESULT=0:committed", output, errors)
                if failure == "late-error":
                    self.assertIn("complete CRC-valid readback", errors)

    def test_unchanged_environment_is_distinguished_from_partial_or_foreign_change(
        self,
    ):
        for failure, expected in (
            ("unchanged", "unchanged"),
            ("partial", "indeterminate"),
            ("foreign-key", "indeterminate"),
        ):
            with self.subTest(failure=failure):
                output, errors = self.invoke(failure)
                self.assertIn(f"RESULT=1:{expected}", output, errors)

    def test_failed_or_warning_readback_never_establishes_committed_state(self):
        for failure in ("read-error", "read-warning"):
            with self.subTest(failure=failure):
                output, errors = self.invoke(failure)
                self.assertIn("RESULT=1:indeterminate", output, errors)


class ExactFitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        archive = (
            WORKSPACE
            / "vendor-inputs/firmware-archive/braiins-26.08.1/braiins-os_zynq-bm3-am2_ssh_2026-08-20-0-33fea20e-26.08.1-plus.tar.gz"
        )
        with tarfile.open(archive) as handle:
            member = next(
                item
                for item in handle.getmembers()
                if item.name.endswith("firmware/system.bit.gz")
            )
            cls.raw = gzip.decompress(handle.extractfile(member).read())

    def test_constructed_exact_payload_fits_partition_and_accepts_erased_tail(self):
        fit = ota.fit_from_raw(self.raw)
        self.assertLess(len(fit), 2097152)
        ota.validate_fit(fit)
        ota.validate_fit(fit + b"\xff" * (2097152 - len(fit)))
        self.assertIn(hashlib.sha256(self.raw).digest(), fit)

    def test_container_form_inflates_to_the_same_admitted_fit(self):
        # The s19j vendor-inputs extraction is a padded 2 MiB partition read
        # whose first bytes are the gzip member (W8-BITSTREAM-PROVENANCE
        # 4.2 F-2); the producer delivers that container byte-for-byte via
        # DCENT_AM2_S19J_BITSTREAM. The admission pins the INFLATED member.
        container = gzip.compress(self.raw, mtime=0) + b"\xff" * 512
        self.assertEqual(ota.fit_from_raw(container), ota.fit_from_raw(self.raw))
        with self.assertRaises(ValueError):
            ota.fit_from_raw(
                gzip.compress(self.raw[:-1] + bytes([self.raw[-1] ^ 1]), mtime=0)
            )
        # A member truncated before its CRC32/ISIZE trailer inflates to a
        # silent partial payload; the admission must refuse it.
        truncated = gzip.compress(self.raw, mtime=0)[:-8] + b"\xff" * 512
        with self.assertRaises(ValueError):
            ota.fit_from_raw(truncated)
        # Oversized members are cut off at the admitted size bound and
        # refused (deflate-amplification bombs cannot exhaust memory).
        with self.assertRaises(ValueError):
            ota.fit_from_raw(
                gzip.compress(b"\x00" * (ota.fabric.BITSTREAM_SIZE + 1), mtime=0)
            )

    @unittest.skipUnless(
        sys.platform == "linux" and shutil.which("mkimage") and shutil.which("fdtget"),
        "Linux U-Boot tools",
    )
    def test_actual_first_install_producer_fit_is_accepted_by_native_ota(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            compressed = root / "system.bit.gz"
            compressed.write_bytes(gzip.compress(self.raw, mtime=0))
            uenv = root / "uEnv.txt"
            uenv.write_text(
                "bm_load_bitstream=fixture\nbm_set_bootargs=fixture\nsd_uenvcmd=fixture\n"
            )
            fit = ota.fabric.prepare(
                compressed, root / "fabric", uenv, shutil.which("mkimage")
            )
            data = fit.read_bytes()
            ota.validate_fit(data + b"\xff" * (2097152 - len(data)))

    @unittest.skipUnless(
        sys.platform == "linux" and shutil.which("mkimage") and shutil.which("fdtget"),
        "Linux U-Boot tools",
    )
    def test_real_uboot_tools_parse_the_generated_fit(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fabric.itb"
            path.write_bytes(ota.fit_from_raw(self.raw))
            result = subprocess.run(
                ["mkimage", "-l", str(path)], capture_output=True, text=True
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("system-bit", result.stdout)
            digest = subprocess.check_output(
                ["fdtget", "-t", "bx", str(path), "/images/system-bit/hash-1", "value"],
                text=True,
            )
            self.assertEqual(
                bytes(int(word, 16) for word in digest.split()).hex(),
                ota.fabric.BITSTREAM_SHA256,
            )

    def test_wrong_payload_hash_header_and_non_erased_tail_refuse(self):
        fit = ota.fit_from_raw(self.raw)
        for bad in (
            b"bad",
            fit[:-1],
            fit + b"\0",
            fit.replace(b"system-bit\0", b"system-bat\0", 1),
        ):
            with self.assertRaises(ValueError):
                ota.validate_fit(bad)
        with self.assertRaises(ValueError):
            ota.fit_from_raw(self.raw[:-1] + bytes([self.raw[-1] ^ 1]))


@unittest.skipUnless(sys.platform == "linux", "Linux transparent command adapter")
class ExecutedNativeBootTests(unittest.TestCase):
    def invoke(self, previous, stage="0", failure="", selected=None, shell=None):
        with tempfile.TemporaryDirectory() as directory:
            trace = Path(directory) / "trace"
            env = ota.native_environment(previous, NONCE)
            env.update(
                firmware=str(selected or 3 - previous),
                upgrade_stage=stage,
                first_boot="yes",
            )
            assignments = "\n".join(
                f"{key}={shlex.quote(value)}" for key, value in env.items()
            )
            script = (
                r"""set -u
TRACE=$1
FAILURE=$2
PREVIOUS=$3
# Command-name aliases are transparent hardware adapters: the producer's
# U-Boot scripts remain byte-exact, including dotted U-Boot command names.
if [ -n "${BASH_VERSION:-}" ]; then shopt -s expand_aliases; fi
alias mw.l=mw_l
alias cmp.b=cmp_b
setenv() { local key=$1; shift; export "$key=$*"; }
run() { local key=$1 value; eval 'value=${'"$key"'-}'; eval "$value"; }
mw_l() { echo "MW $*" >> "$TRACE"; }
nand() { echo "NAND $*" >> "$TRACE"; [ "$FAILURE" != all ] && { [ "$firmware" = "$PREVIOUS" ] || [ "$FAILURE" != nand ]; }; }
fdt() { case "${3:-}" in dcent_hash_algo) dcent_hash_algo=sha256 ;; dcent_hash_size) dcent_hash_size=0x20 ;; dcent_hash_addr) dcent_hash_addr=0x011ffff0 ;; esac; }
itest() { [ "$1" = "$3" ]; }
cmp_b() { [ "$firmware" = "$PREVIOUS" ] || [ "$FAILURE" != digest ]; }
imxtract() { echo EXTRACT >> "$TRACE"; filesize=0x1fcc13; [ "$firmware" = "$PREVIOUS" ] || [ "$FAILURE" != extract ]; }
fpga() { echo FPGA >> "$TRACE"; [ "$firmware" = "$PREVIOUS" ] || [ "$FAILURE" != fpga ]; }
ubi() { echo "UBI $*" >> "$TRACE"; [ "$firmware" = "$PREVIOUS" ] || [ "$FAILURE" != kernel ]; }
bootm() { echo "BOOT $bootargs" >> "$TRACE"; if [ "$firmware" != "$PREVIOUS" ] && [ "$FAILURE" = returned ]; then return 0; fi; exit 0; }
saveenv() { echo "SAVE firmware=$firmware stage=$upgrade_stage first=$first_boot" >> "$TRACE"; [ "$FAILURE" != save ]; }
"""
                + assignments
                + "\nrun nandboot\n"
            )
            result = subprocess.run(
                [
                    *(shell or ["bash"]),
                    "-c",
                    script,
                    "native-boot",
                    str(trace),
                    failure,
                    str(previous),
                ],
                capture_output=True,
                text=True,
            )
            return result.returncode, trace.read_text() if trace.exists() else "", result.stderr

    def test_both_slots_program_before_kernel_and_arm_once(self):
        for previous in (1, 2):
            rc, trace, error = self.invoke(previous)
            self.assertEqual(rc, 0, error)
            self.assertIn(f"SAVE firmware={3 - previous} stage=1 first=yes", trace)
            self.assertIn(f"NAND read 0x01000000 fpga{3 - previous} 0x200000", trace)
            self.assertLess(trace.index("FPGA"), trace.index("UBI"))
            self.assertIn(f"ubi.mtd={9 - previous}", trace)
            self.assertIn("dcent.fpga_load_completed=1", trace)
            self.assertIn(" panic=5 ", trace)

    def test_every_failed_new_boot_tries_previous_native_once(self):
        for previous in (1, 2):
            for failure in ("nand", "digest", "extract", "fpga", "kernel", "returned"):
                with self.subTest(previous=previous, failure=failure):
                    rc, trace, error = self.invoke(previous, failure=failure)
                    self.assertEqual(rc, 0, error)
                    self.assertIn(f"SAVE firmware={previous} stage= first=", trace)
                    self.assertIn(f"ubi.mtd={6 + previous}", trace)
                    self.assertEqual(
                        trace.count(f"NAND read 0x01000000 fpga{previous} "), 1
                    )

    def test_second_boot_goes_directly_to_previous_and_double_failure_terminates(self):
        for previous in (1, 2):
            rc, trace, error = self.invoke(previous, stage="1")
            self.assertEqual(rc, 0, error)
            self.assertNotIn(f"fpga{3 - previous} ", trace)
            rc, trace, _ = self.invoke(previous, failure="all")
            self.assertNotEqual(rc, 0)
            self.assertEqual(trace.count("NAND read"), 2)

    def test_failed_stage_save_never_reads_flash_and_committed_boot_never_saves(self):
        rc, trace, _ = self.invoke(1, failure="save")
        self.assertNotEqual(rc, 0)
        self.assertNotIn("NAND", trace)
        rc, trace, error = self.invoke(1, stage="")
        self.assertEqual(rc, 0, error)
        self.assertNotIn("SAVE", trace)

    def exercise_ash(self, shell):
        # Linux ash is an independent parser/evaluator for the actual authored
        # hush-shaped text. MMIO/NAND/FPGA calls remain adapters, not real HW.
        for previous in (1, 2):
            rc, trace, error = self.invoke(previous, shell=shell)
            self.assertEqual(rc, 0, error)
            self.assertIn(f"SAVE firmware={3 - previous} stage=1 first=yes", trace)
            self.assertIn(" panic=5 ", trace)
            self.assertLess(trace.index("FPGA"), trace.index("UBI"))
            # The persisted attempt stage observed above is the next-reset
            # input; no NAND durability is inferred from this shell oracle.
            rc, trace, error = self.invoke(previous, stage="1", shell=shell)
            self.assertEqual(rc, 0, error)
            self.assertNotIn(f"fpga{3 - previous} ", trace)
            self.assertIn(f"SAVE firmware={previous} stage= first=", trace)
            for failure in ("nand", "digest", "extract", "fpga", "kernel", "returned"):
                with self.subTest(previous=previous, failure=failure):
                    rc, trace, error = self.invoke(previous, failure=failure, shell=shell)
                    self.assertEqual(rc, 0, error)
                    self.assertEqual(trace.count(f"NAND read 0x01000000 fpga{previous} "), 1)
            rc, trace, _ = self.invoke(previous, failure="save", shell=shell)
            self.assertNotEqual(rc, 0)
            self.assertNotIn("NAND", trace)
            rc, trace, _ = self.invoke(previous, failure="all", shell=shell)
            self.assertNotEqual(rc, 0)
            self.assertEqual(trace.count("NAND read"), 2)

    @unittest.skipUnless(shutil.which("busybox"), "BusyBox ash required")
    def test_busybox_ash_executes_the_native_dispatch_and_every_failure_edge(self):
        self.exercise_ash([shutil.which("busybox"), "ash"])
        # Optional second independent parser is deliberately within this test:
        # default blocking gates must execute host ash without claiming a
        # missing corpus/qemu leg as a skipped or successful stock proof.
        stock = os.environ.get("DCENT_AM2_STOCK_ROOTFS")
        if stock:
            self.assertTrue(shutil.which("qemu-arm"))
            binary = Path(stock) / "bin/busybox"
            self.assertTrue(binary.is_file())
            self.exercise_ash([shutil.which("qemu-arm"), "-L", stock, str(binary), "ash"])


if __name__ == "__main__":
    unittest.main()
