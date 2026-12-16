#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
case "$1" in
    deconfig) ifconfig "$interface" 0.0.0.0 ;;
    bound|renew)
        [ -n "$subnet" ] || exit 1
        ifconfig "$interface" "$ip" netmask "$subnet" up || exit 1
        if [ -n "$router" ]; then
            set -- $router
            route add default gw "$1" dev "$interface"
        fi
        ;;
esac
