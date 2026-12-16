#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
PATH=/bin:/sbin
export PATH
. /etc/dcentos/bootstrap.conf
echo "DCENT_OS CV1835 bootstrap recovery: serial console, no storage writes"
if [ -n "$DCENT_RECOVERY_INTERFACE" ]; then
    # This branch exists only when the composer included an explicit owner key
    # and pinned static Dropbear multi-call binary. Password auth is disabled.
    mkdir -p /root/.ssh /run/dropbear
    chmod 0700 /root/.ssh
    cp /etc/dcentos/recovery.pub /root/.ssh/authorized_keys
    chmod 0600 /root/.ssh/authorized_keys
    ip link set "$DCENT_RECOVERY_INTERFACE" up &&
        udhcpc -n -q -i "$DCENT_RECOVERY_INTERFACE" -s /lib/dcentos/udhcpc.sh
    if /sbin/dropbearmulti dropbearkey -t ed25519 -f /run/dropbear/hostkey; then
        /sbin/dropbearmulti dropbear -s -j -k -r /run/dropbear/hostkey -p 22
    fi
fi
while :; do
    /bin/sh -i
    sleep 1
done
