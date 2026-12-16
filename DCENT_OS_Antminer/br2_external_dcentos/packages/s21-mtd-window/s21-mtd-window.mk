S21_MTD_WINDOW_VERSION = 1.0.0
S21_MTD_WINDOW_SITE = $(BR2_EXTERNAL_DCENTOS_PATH)/../scripts/first_install/amlogic_rootfs_window
S21_MTD_WINDOW_SITE_METHOD = local
S21_MTD_WINDOW_LICENSE = GPL-3.0-only
S21_MTD_WINDOW_LICENSE_FILES = probe_main.c mtd_io.c

S21_MTD_WINDOW_INPUTS = $(addprefix $(S21_MTD_WINDOW_OVERRIDE_SRCDIR)/,probe_main.c mtd_io.c mtd_io.h window.h)
S21_MTD_WINDOW_INPUT_DIR = $(S21_MTD_WINDOW_DIR)/.dcent-inputs
S21_MTD_WINDOW_INPUT_STAMP = $(S21_MTD_WINDOW_DIR)/.dcent-inputs.sha256

define S21_MTD_WINDOW_BUILD_CMDS
	$(TARGET_CC) $(TARGET_CFLAGS) -std=c11 -Wall -Wextra -Werror -DAML_MTD_PROBE_ONLY \
		$(TARGET_LDFLAGS) -static -o $(@D)/dcent-s21-mtd-window \
		$(S21_MTD_WINDOW_INPUT_DIR)/probe_main.c $(S21_MTD_WINDOW_INPUT_DIR)/mtd_io.c
endef

define S21_MTD_WINDOW_INSTALL_TARGET_CMDS
	install -D -m 0755 $(@D)/dcent-s21-mtd-window \
		$(TARGET_DIR)/usr/libexec/dcentos/dcent-s21-mtd-window
endef

$(eval $(generic-package))

.PHONY: s21-mtd-window-check-inputs
$(S21_MTD_WINDOW_INPUT_STAMP): s21-mtd-window-check-inputs | $(S21_MTD_WINDOW_TARGET_RSYNC)
	@set -e; \
	inputs="$$(sha256sum $(S21_MTD_WINDOW_INPUTS))"; \
	[ "$$inputs" != "$$(cat "$@" 2>/dev/null || :)" ] || exit 0; \
	mkdir -p "$(S21_MTD_WINDOW_INPUT_DIR)"; \
	for source in $(S21_MTD_WINDOW_INPUTS); do \
		copy="$(S21_MTD_WINDOW_INPUT_DIR)/$${source##*/}"; \
		install -m 0644 "$$source" "$$copy"; \
		cmp "$$source" "$$copy"; \
	done; \
	[ "$$inputs" = "$$(sha256sum $(S21_MTD_WINDOW_INPUTS))" ]; \
	printf '%s\n' "$$inputs" > "$@.tmp"; \
	mv "$@.tmp" "$@"

$(S21_MTD_WINDOW_TARGET_CONFIGURE): $(S21_MTD_WINDOW_INPUT_STAMP)
