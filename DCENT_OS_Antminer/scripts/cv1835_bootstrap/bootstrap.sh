#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# New first-party owner. Never executes an AnthillOS/BOS staging candidate.
dcent_bootstrap_main() {
    mount -t ext4 -o ro,noload,nodev,nosuid,noexec /dev/mmcblk0p7 /nvdata || return 1
    # Verify the private tmpfs copy, so mutable source bytes cannot change
    # between checksum and extraction. The complete archive is pinned in FIT.
    dd if=/nvdata/dcentos/bootstrap-v1/runtime.tar of=/run/dcentos/runtime.tar \
        bs=512 count="$DCENT_RUNTIME_SECTORS" || return 1
    printf '%s  %s\n' "$DCENT_RUNTIME_SHA256" /run/dcentos/runtime.tar |
        sha256sum -c - || return 1
    mkdir -p /run/dcentos/runtime || return 1
    tar -xf /run/dcentos/runtime.tar -C /run/dcentos/runtime || return 1
    cd /run/dcentos/runtime || return 1
    # Payload tree and its executable entry were validated before archiving.
    # A returning entry falls through to the independent recovery path.
    ./entry
}
