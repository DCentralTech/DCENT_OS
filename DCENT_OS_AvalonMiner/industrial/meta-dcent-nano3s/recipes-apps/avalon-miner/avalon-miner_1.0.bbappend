# SPDX-License-Identifier: GPL-3.0-only
require dcent-nano3s-aup.inc
FILESEXTRAPATHS:prepend := "${THISDIR}/files:"
SRC_URI:append = " file://0001-verify-ota-nand-readback-before-slot-switch.patch \
                   file://0002-start-mining-from-owner-pool.patch \
                   file://0003-qualify-nano3s-ota-selection.patch \
                   file://0004-nano3s-crash-cut-and-hal.patch"

# The upstream recipe builds directly from the SDK checkout. Stage the exact
# miner tree privately so BitBake can apply the patch without changing that checkout.
DCENT_NANO3S_MINER_REV = "07fe73fae805007c8d84a268dfbbcb6ed669658f"
EXTERNALSRC = ""
S = "${WORKDIR}/dcent-miner-source"
EXTRA_OECMAKE:append = " -DMINER_GIT_SHA=${DCENT_NANO3S_MINER_REV}"
CFLAGS:append = " -DDCENT_NANO3S_RELEASE=1"

dcent_unpack_nano3s_miner() {
    archive="${WORKDIR}/dcent-nano3s-miner-source.tar"
    install -d "${S}"
    git -C "${CANAAN_SDK_ROOT}" archive --format=tar --output="$archive" \
        "${DCENT_NANO3S_MINER_REV}" apps/miner \
        ':(exclude,glob)apps/miner/**/*.pem' ':(exclude,glob)apps/miner/**/*.key'
    tar -xf "$archive" --strip-components=2 -C "${S}"
    git -C "${CANAAN_SDK_ROOT}" show \
        "${DCENT_NANO3S_MINER_REV}:product/k230/miner/avalon-home/nano3s/services/avalon-miner.init" > "${S}/avalon-miner.init"
    rm -f "$archive"
}

do_unpack[postfuncs] =+ "dcent_unpack_nano3s_miner"

do_install:append() {
    install -m 0755 "${S}/avalon-miner.init" "${D}${sysconfdir}/init.d/avalon-miner"
}
