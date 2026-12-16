# SPDX-License-Identifier: GPL-3.0-only
FILESEXTRAPATHS:prepend := "${THISDIR}/files:"
SRC_URI:append:class-native = " file://0001-mkfs-ubifs-fixed-image-option.patch"
