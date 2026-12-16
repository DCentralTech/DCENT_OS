S9_NAND_WINDOW_VERSION = 1.0.0
S9_NAND_WINDOW_SITE = $(BR2_EXTERNAL_DCENTOS_PATH)/../../dcent-toolbox/src/dcent_toolbox/_s9_install
S9_NAND_WINDOW_SITE_METHOD = local
S9_NAND_WINDOW_LICENSE = GPL-3.0-only
S9_NAND_WINDOW_LICENSE_FILES = s9_nand_window.c

define S9_NAND_WINDOW_BUILD_CMDS
	$(TARGET_CC) $(TARGET_CFLAGS) -std=c11 -Wall -Wextra -Werror -static \
		-o $(@D)/s9-nand-window $(@D)/s9_nand_window.c
endef

define S9_NAND_WINDOW_INSTALL_TARGET_CMDS
	install -D -m 0755 $(@D)/s9-nand-window \
		$(TARGET_DIR)/usr/libexec/dcentos/s9-nand-window
endef

$(eval $(generic-package))
