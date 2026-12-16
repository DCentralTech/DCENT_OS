# SPDX-License-Identifier: GPL-3.0-only
FILESEXTRAPATHS:prepend := "${THISDIR}/files:${THISDIR}/../../../../dcent-ui-shared:"
SRC_URI:append = " file://dashboard.html file://mining-status.js file://0001-live-pool-save.patch;apply=no file://0002-live-pool-result.patch"
LICENSE = "MIT & GPL-3.0-only"
LIC_FILES_CHKSUM:append = " file://${COMMON_LICENSE_DIR}/GPL-3.0-only;md5=c79ff39f19dfec6d293b95dea7b07891"
DEPENDS:append = " patch-native"
DCENT_NANO3S_WEB_REV = "07fe73fae805007c8d84a268dfbbcb6ed669658f"
EXTERNALSRC = ""
S = "${WORKDIR}/dcent-web-source/apps/miner-web"
CFLAGS:append = " -DDCENT_NANO3S_RELEASE=1"

dcent_unpack_nano3s_web() {
    install -d "${WORKDIR}/dcent-web-source"
    archive="${WORKDIR}/dcent-nano3s-web.tar"
    git -C "${CANAAN_SDK_ROOT}" archive --format=tar --output="$archive" \
        "${DCENT_NANO3S_WEB_REV}" apps/miner-web
    tar -xf "$archive" -C "${WORKDIR}/dcent-web-source"
    rm -f "$archive"
    # Upstream CMake builds shared libraries from the adjacent pinned miner tree.
    ln -sfn "${CANAAN_SDK_ROOT}/apps/miner" "${S}/../miner"
}
do_unpack[postfuncs] =+ "dcent_unpack_nano3s_web"

do_install:append() {
    pages="${D}${datadir}/miner-web/www"
    install -m 0644 "${WORKDIR}/mining-status.js" "$pages/mining-status.js"
    install -m 0644 "${WORKDIR}/dashboard.html" "$pages/dashboard.html"
    patch --batch --fuzz=0 -d "$pages" -p1 < "${WORKDIR}/0001-live-pool-save.patch"
    for page in "$pages"/*.html; do
        if ! grep -Fq 'https://d-central.tech/fund/' "$page"; then
            grep -q '</body>' "$page" || bbfatal "No body in installed page $page"
            sed -i '/<\/body>/i\<footer><a href="https://d-central.tech/fund/">D-Central Fund</a></footer>' "$page"
        fi
    done
}
