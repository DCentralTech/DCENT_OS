# SPDX-License-Identifier: GPL-3.0-only
SUMMARY = "D-Central Nano 3S miner diagnostics"
LICENSE = "GPL-3.0-only"
LIC_FILES_CHKSUM = "file://${COMMON_LICENSE_DIR}/GPL-3.0-only;md5=c79ff39f19dfec6d293b95dea7b07891"
SRC_URI = "file://dcent-nano3s-status.c"
S = "${WORKDIR}"
COMPATIBLE_MACHINE = "^k230-nano3s$"

do_compile() {
    ${CC} ${CPPFLAGS} ${CFLAGS} dcent-nano3s-status.c ${LDFLAGS} -o dcent-nano3s-status
}

do_install() {
    install -d "${D}${bindir}"
    install -m 0755 dcent-nano3s-status "${D}${bindir}/dcent-nano3s-status"
}
