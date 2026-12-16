# SPDX-License-Identifier: GPL-3.0-only
"""Recheck retained inert AUPs with separate SDK verifier inputs and a real C parser."""
import ast
import ctypes
import hashlib
import json
from pathlib import Path
import re
import subprocess

import pytest

import build_nano3s_sdk as builder
from nano3s_aup_producer import check_profile
from qualify_nano3s_ota import LAB, NEXT, emit_report
from rehearse_nano3s_sdk_ota import compile_pinned_parser

HOST = LAB.parent / "sdk-ota-host.7EYkvHoK"
HEADER = HOST / "aup_pubkey_test_aup_package_pem/aup_pubkey.h"
FIXTURE = "Avalon___OTA_2026112001_000000.aup"


def inert_public():
    # SDK CMake's generated *public-only* verifier header. No SDK signer input is used.
    source = HEADER.read_bytes()
    assert hashlib.sha256(source).hexdigest() == "8a1dabc18057e589f302df88fa3cf42ecfd4c16eb9e96380ef03a8956719f40a"
    return "".join(ast.literal_eval(t) for t in re.findall(r'"[^"]*"', source.decode("ascii")))


def test_two_presigned_profiles(tmp_path):
    other_public = tmp_path / "test-role.pub"
    other_public.write_text(inert_public())
    intended = check_profile(other_public, "production")
    packages = {name: (HOST / "aup_pkg" / name / FIXTURE).read_bytes() for name in ("dev", "test")}
    assert hashlib.sha256(packages["dev"]).hexdigest() == "306f34982d9c0aad378de72e51e9c0e688da51e733aab1fe6870681e01c0dcb8"
    assert hashlib.sha256(packages["test"]).hexdigest() == "fe64bc2566683c8bc4a7901695ae6e96fbea48a956d264439e5699dc52a5a267"
    reports = []
    for role, trusted in (("dev", builder.SDK_LAB_PUBLIC), ("test", other_public)):
        work = tmp_path / role
        work.mkdir()
        public_header = work / "verifier.h"
        public_header.write_text("static const char aup_public_pem[] = " + json.dumps(trusted.read_text()) + ";\n")
        lib = ctypes.CDLL(str(compile_pinned_parser(LAB / "sdk", work, public_header)))
        lib.ota_state_size.restype = ctypes.c_size_t
        lib.ota_reset.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        lib.ota_reset.restype = None
        lib.ota_feed.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ctypes.c_int8)]
        lib.ota_feed.restype = ctypes.c_int
        for signing_role, data in packages.items():
            accepted = role == signing_role
            if accepted:
                builder.verify_sdk_signature(data, trusted)
            else:
                with pytest.raises(subprocess.CalledProcessError):
                    builder.verify_sdk_signature(data, trusted)
            state = ctypes.create_string_buffer(lib.ota_state_size())
            lib.ota_reset(state, None)
            progress = ctypes.c_int8()
            rc = lib.ota_feed(state, data, len(data), ctypes.byref(progress))
            assert (rc, progress.value) == ((1, 100) if accepted else (-4, 0))
            reports.append({"verifier": role, "signer": signing_role, "python_accepted": accepted, "ota_feed": rc})
    emit_report("anchors", {"scope": "real parser, null sink; SDK test product, one synthetic app",
                            "public_test_spki_sha256": hashlib.sha256(intended).hexdigest(), "cases": reports})
