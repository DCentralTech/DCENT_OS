#!/usr/bin/env bash
# build_data_image.sh — K1R: build the twin /data ext4 image (virtio-blk).
# The dcentrald session latch's persistence allowlist accepts ext4; the
# daemon's documented config override order puts /data/dcentrald.toml
# first. Contents: dcent/ (state dir) + dcentrald.toml (twin config:
# mining enabled, stratum -> host slirp 10.0.2.2). Disclosed twin seams.
# Output: scratch/data-k1r.ext4 (16 MiB). Run in WSL (mkfs.ext4 -d).
set -euo pipefail

VD_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRATCH="$VD_DIR/scratch"
STAGE="$SCRATCH/data-stage"

rm -rf "$STAGE"
mkdir -p "$STAGE/dcent"

cat > "$STAGE/dcentrald.toml" <<'EOF'
# K1R TWIN OVERRIDE (/data/dcentrald.toml — the daemon's documented
# override order puts this file first). Base = /etc/dcentrald.toml with:
# mining enabled + stratum pool -> QEMU slirp host (10.0.2.2) where
# stratum_stub.py listens. Disclosed twin seam (wave8/k1r-classd-march.md).

[general]
hostname = "dcentos-s19kpro"
log_level = "debug"

[mining]
enabled = true
serial_chip_type = "BM1366"
serial_chip_count = 77
frequency_mhz = 400
voltage_mv = 13900
model = "s19k"
suggest_difficulty = 8192
passthrough = false
version_rolling = true
serial_device = "/dev/ttyS2"

[platform]
target = "am3-aml-s19k"
board_target = "am3-s19k"

[pool]
url = "stratum+tcp://10.0.2.2:13333"
worker = "k1r-twin"
password = "d=1"

[thermal]
target_temp_c = 65
hot_temp_c = 75
dangerous_temp_c = 88
fan_max_pwm = 30
fan_min_pwm = 10

[psu]
model = "APW121215f"
power_target_w = 754
power_step_w = 300
hashrate_target_ths = 120.0
hashrate_step_ths = 11.0

[hashboard]
eeprom_parser = "x21_aes"
decoded_reference_file = "/etc/dcentos/hashboard_decoded.json"

[api]
cgminer_port = 4028
http_port = 8080
websocket = true
EOF

rm -f "$SCRATCH/data-k1r.ext4"
truncate -s 16M "$SCRATCH/data-k1r.ext4"
mkfs.ext4 -q -F -d "$STAGE" -L DCENTDATA "$SCRATCH/data-k1r.ext4" \
    2>> "$SCRATCH/data-build.log"
ls -la "$SCRATCH/data-k1r.ext4"
echo "== K1R: /data ext4 image ready =="
