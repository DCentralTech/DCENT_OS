AM2_NAND_WINDOW_VERSION = 1.0.0
AM2_NAND_WINDOW_SITE = $(BR2_EXTERNAL_DCENTOS_PATH)/../scripts/first_install
AM2_NAND_WINDOW_SITE_METHOD = local
AM2_NAND_WINDOW_LICENSE = GPL-3.0-only
AM2_NAND_WINDOW_LICENSE_FILES = am2_nand_window.c

AM2_NAND_WINDOW_INPUTS = \
	$(AM2_NAND_WINDOW_OVERRIDE_SRCDIR)/am2_nand_window.c \
	$(BR2_EXTERNAL_DCENTOS_PATH)/../scripts/lib/am2_ota_boot.py \
	$(BR2_EXTERNAL_DCENTOS_PATH)/../scripts/prepare_am2_fabric_boot.py \
	$(BR2_EXTERNAL_DCENTOS_PATH)/board/zynq/rootfs-overlay/usr/libexec/dcentos/am2-native-ota.sh \
	$(BR2_EXTERNAL_DCENTOS_PATH)/board/zynq/rootfs-overlay/usr/sbin/dcent-am2-ota-rollback
AM2_NAND_WINDOW_INPUT_DIR = $(AM2_NAND_WINDOW_DIR)/.dcent-inputs
AM2_NAND_WINDOW_INPUT_STAMP = $(AM2_NAND_WINDOW_DIR)/.dcent-inputs.sha256

define AM2_NAND_WINDOW_BUILD_CMDS
	$(TARGET_CC) $(TARGET_CFLAGS) -std=c11 -Wall -Wextra -Werror $(TARGET_LDFLAGS) \
		-o $(@D)/am2-nand-window $(@D)/am2_nand_window.c
endef

define AM2_NAND_WINDOW_INSTALL_TARGET_CMDS
	install -D -m 0755 $(@D)/am2-nand-window \
		$(TARGET_DIR)/usr/libexec/dcentos/am2-nand-window
	install -D -m 0755 $(AM2_NAND_WINDOW_INPUT_DIR)/am2_ota_boot.py \
		$(TARGET_DIR)/usr/libexec/dcentos/am2_ota_boot.py
	install -D -m 0644 $(AM2_NAND_WINDOW_INPUT_DIR)/prepare_am2_fabric_boot.py \
		$(TARGET_DIR)/usr/libexec/dcentos/prepare_am2_fabric_boot.py
	install -D -m 0755 $(AM2_NAND_WINDOW_INPUT_DIR)/am2-native-ota.sh \
		$(TARGET_DIR)/usr/libexec/dcentos/am2-native-ota.sh
	install -D -m 0755 $(AM2_NAND_WINDOW_INPUT_DIR)/dcent-am2-ota-rollback \
		$(TARGET_DIR)/usr/sbin/dcent-am2-ota-rollback
endef

$(eval $(generic-package))

# Buildroot's local-package configure stamp only orders the rsync step.
# Recheck the exact install inputs even on an already configured package.
# Refresh the content stamp last so an interrupted copy is retried.
.PHONY: am2-nand-window-check-inputs
$(AM2_NAND_WINDOW_INPUT_STAMP): am2-nand-window-check-inputs | $(AM2_NAND_WINDOW_TARGET_RSYNC)
	@set -e; \
	inputs="$$(sha256sum $(AM2_NAND_WINDOW_INPUTS))"; \
	if [ "$$inputs" = "$$(cat "$@" 2>/dev/null || :)" ]; then exit 0; fi; \
	mkdir -p "$(AM2_NAND_WINDOW_INPUT_DIR)"; \
	for source in $(AM2_NAND_WINDOW_INPUTS); do \
		copy="$(AM2_NAND_WINDOW_INPUT_DIR)/$${source##*/}"; \
		install -m 0644 "$$source" "$$copy"; \
		cmp "$$source" "$$copy"; \
	done; \
	[ "$$inputs" = "$$(sha256sum $(AM2_NAND_WINDOW_INPUTS))" ] || { \
		echo "AM2 native OTA package inputs changed during staging" >&2; exit 1; \
	}; \
	install -m 0644 "$(AM2_NAND_WINDOW_INPUT_DIR)/am2_nand_window.c" "$(@D)/am2_nand_window.c"; \
	printf '%s\n' "$$inputs" > "$@.tmp"; \
	mv "$@.tmp" "$@"

# Start at configure so Buildroot also refreshes its package file inventory.
$(AM2_NAND_WINDOW_TARGET_CONFIGURE): $(AM2_NAND_WINDOW_INPUT_STAMP)
