# SPDX-License-Identifier: GPL-2.0-only
DCENT_AXG_TACH_VERSION = 0.11.0
DCENT_AXG_TACH_SITE = $(BR2_EXTERNAL_DCENTOS_PATH)/packages/dcent-axg-tach/src
DCENT_AXG_TACH_SITE_METHOD = local
DCENT_AXG_TACH_LICENSE = GPL-2.0-only
DCENT_AXG_TACH_LICENSE_FILES = dcent_axg_tach.c

$(eval $(kernel-module))
$(eval $(generic-package))
