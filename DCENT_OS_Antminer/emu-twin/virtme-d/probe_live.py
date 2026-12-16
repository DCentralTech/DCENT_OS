#!/usr/bin/env python3
"""probe_live.py — attach to an ALREADY-RUNNING march console socket and run
probe commands (K1R). Usage: python3 probe_live.py <port> [probe-file]"""
import os
import socket
import sys
import time

PORT = int(sys.argv[1])
PROBE = sys.argv[2] if len(sys.argv) > 2 else None

sock = socket.create_connection(("127.0.0.1", PORT), timeout=3)
sock.settimeout(5)
buf = b""
N = 0

def pump():
    global buf
    try:
        data = sock.recv(4096)
        if data:
            buf += data
            sys.stdout.write(data.decode("utf-8", "replace"))
            sys.stdout.flush()
    except socket.timeout:
        pass

def wait_for(token, timeout_s):
    global buf
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if token.encode() in buf:
            return True
        pump()
    return False

def run(cmd, timeout_s=60):
    global N, buf
    N += 1
    marker = f"K1RP-{N:02d}-DONE"
    buf = b""
    sock.sendall(cmd.encode() + b"; echo " + marker.encode() + b"\n")
    # the console ECHOES the command (marker #1); the real output + marker
    # follow. Wait for the SECOND occurrence (class-A 4r4 lesson).
    deadline = time.time() + timeout_s
    seen = 0
    while time.time() < deadline:
        pump()
        seen = buf.count(marker.encode())
        if seen >= 2:
            break
    print(f"[probe] {N:02d} {'ok ' if seen >= 2 else 'TIMEOUT'} ({seen}) :: {cmd[:70]}")

time.sleep(1)
pump()
if PROBE:
    with open(PROBE) as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                run(line)
else:
    run("true", 20)
sock.close()
