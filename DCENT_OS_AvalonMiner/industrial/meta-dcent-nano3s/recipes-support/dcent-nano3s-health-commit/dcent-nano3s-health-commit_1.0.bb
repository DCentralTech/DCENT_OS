# SPDX-License-Identifier: GPL-3.0-only
SUMMARY = "D-Central Nano 3S post-boot OTA trial health committer"
LICENSE = "GPL-3.0-only"
LIC_FILES_CHKSUM = "file://${COMMON_LICENSE_DIR}/GPL-3.0-only;md5=c79ff39f19dfec6d293b95dea7b07891"

SRC_URI = " \
    file://dcent-nano3s-health-commit.sh \
    file://dcent-nano3s-health-commit.init \
"

S = "${WORKDIR}"
COMPATIBLE_MACHINE = "^k230-nano3s$"

inherit update-rc.d

INITSCRIPT_NAME = "dcent-nano3s-health-commit"
INITSCRIPT_PARAMS = "defaults 99"

RDEPENDS:${PN} = "dcent-nano3s-status libubootenv-bin"

do_install() {
    install -d "${D}${sbindir}" "${D}${sysconfdir}/init.d"
    install -m 0755 "${WORKDIR}/dcent-nano3s-health-commit.sh" \
        "${D}${sbindir}/dcent-nano3s-health-commit"
    install -m 0755 "${WORKDIR}/dcent-nano3s-health-commit.init" \
        "${D}${sysconfdir}/init.d/dcent-nano3s-health-commit"
}
