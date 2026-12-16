// SPDX-License-Identifier: GPL-3.0-only
/* Exact S19j XP Zynq idle-management identity for the isolated model. */
#define MODEL_ARGS "mem=240M console=ttyPS0,115200 root=/dev/ram0 rootfstype=ext2 " \
                   "ramdisk_size=32768 ro init=/bin/management-init dcent.model=s19j-xp-zynq-idle-v1\n"
#define MODEL_BOARD_TARGET "am2-xil-s19j-xp\n"
#define MARKER "am2-xil-s19j-xp BHB56XXX signed idle management model SD\n"
#define MODEL_LOG_PREFIX "DCENT_S19J_XP"
#define MODEL_READ_ONLY_DATA_ADMISSION 1
#define FIXTURE_PASSWORD_JSON "{\"password\":\"s19j-xp-zynq-local-model-owner-only\"}"
#define INCORRECT_PASSWORD_JSON "{\"password\":\"s19j-xp-zynq-local-model-refusal-only\"}"
#include "u3s21exph_idle_model_init.c"
