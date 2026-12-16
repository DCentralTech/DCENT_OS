# SPDX-License-Identifier: GPL-3.0-only
FILESEXTRAPATHS:prepend := "${THISDIR}/files:"
SRC_URI:append:k230-nano3s = " file://0300-nano3s-report-loaded-slots.patch"
