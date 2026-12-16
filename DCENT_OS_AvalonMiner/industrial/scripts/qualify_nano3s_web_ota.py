# SPDX-License-Identifier: GPL-3.0-only
"""Isolated registered SDK upload callback and file-backed resident IPC qualification."""
import json
from pathlib import Path
import re
import subprocess
import tempfile

import build_nano3s_sdk as builder
from qualify_nano3s_ota import LAB, SCRIPTS, emit_report

def compile_web_fixture(stage):
    sdk = LAB / "sdk"
    def source(name):
        return subprocess.check_output(["git", "-C", sdk, "show", f"{builder.SDK_REVISION}:{name}"])

    for name in ("apps/miner-web/web/upload.h", "apps/miner-web/web/webstatus.c", "apps/miner-web/web/webstatus.h",
                 "apps/miner-web/tests/stubs/civetweb.h", "apps/miner/common/json/jwrite.h",
                 "apps/miner/common/json/jwrite.c", "apps/miner/common/proto/ota_proto.h"):
        (stage / Path(name).name).write_bytes(source(name))
    # Stage unchanged SDK functions without materializing credential/session
    # implementation or headers. The fixture supplies an already-admitted session
    # or a denied session; the real route handler still enforces that decision.
    upload = source("apps/miner-web/web/upload.c").decode()
    glue = source("apps/miner-web/web/civetweb_glue.c").decode()
    router = source("apps/miner-web/web/router.h").decode()
    assert "web_upload_register(mgc, MM_OTA_SOCK_PATH, g_systemcfg);" in glue
    uri = re.search(r'^#define WEB_UPGRADE_URI\s+"[^"]+"', router, re.M).group(0)
    def section(start, end):
        return upload[upload.index(start):upload.index(end)]
    selected = (uri + "\n" + section("#define UPLOAD_IO_TIMEOUT_S", "static int web_upload_authed(")
                + section("static int field_found(", "static int wp_core_call(")
                + section("void web_upload_register(", "void web_wallpaper_register("))
    (stage / "registered_upload.inc").write_text(selected)
    exe = stage / "web-route"
    subprocess.run(["cc", "-std=gnu11", "-O2", "-UNDEBUG", "-I", stage,
                    SCRIPTS / "fixtures/nano3s_upload_dispatch.c", stage / "webstatus.c", stage / "jwrite.c",
                    "-o", exe], check=True)
    return exe


def stream_web_case(exe, resident, root, fault):
    with tempfile.TemporaryDirectory(prefix="b8-unix-") as ipc:
        path = str(Path(ipc) / "ota.sock")
        def request(uri, session):
            reply = subprocess.check_output([exe, path, "stream", uri, session], cwd=root,
                                           text=True, timeout=60).splitlines()
            http, forms = map(int, reply[0].split())
            return http, forms, json.loads(reply[1])["STATUS"][0] if len(reply) > 1 else None
        assert request("/absent", "admitted") == (404, 0, None)
        denied, forms, body = request("/api/v1/upgrade", "denied")
        assert (denied, forms, body["Code"]) == (401, 0, 602)
        with subprocess.Popen([resident, path, fault, "--unix"], cwd=root, stdout=subprocess.PIPE,
                              text=True) as proc:
            try:
                assert proc.stdout.readline().strip() == "listening"
                http, forms, body = request("/api/v1/upgrade", "admitted")
                output = proc.communicate(timeout=15)[0]
                assert proc.returncode == 0
            finally:
                proc.kill()
        ok = fault == "ok"
        assert forms == 1 and http == 200
        assert (body["STATUS"], body["Code"]) == (("S", 200) if ok else ("E", 500))
        assert ("Upgrade ok(1)" if ok else "Upgrade failed(-6)") in body["Msg"]
        return [int(n) for n in output.split()], dict(case=fault, http=http, status=body["STATUS"],
                    code=body["Code"], denied_http=denied, denied_forms=0, missing_route_http=404)


def test_registered_upgrade_handler_to_resident(tmp_path):
    from qualify_nano3s_sink import exercise_sink
    exercise_sink(tmp_path, web=True)
