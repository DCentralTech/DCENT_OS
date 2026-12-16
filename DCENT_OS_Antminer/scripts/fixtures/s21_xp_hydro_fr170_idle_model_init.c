// SPDX-License-Identifier: GPL-3.0-only
/* Exact S21 XP Hydro FR-1.70 profile for the isolated Zynq idle model. */
#define MODEL_ARGS "mem=240M console=ttyPS0,115200 root=/dev/ram0 rootfstype=ext2 " \
                   "ramdisk_size=32768 ro init=/bin/management-init dcent.model=s21-xp-hydro-fr170-idle-v1\n"
#define MODEL_BOARD_TARGET "am2-s21xp-hydro\n"
#define MARKER "am2-s21xp-hydro FR-1.70 signed idle management model SD\n"
#define MODEL_LOG_PREFIX "DCENT_S21_XP_FR170"
#define FIXTURE_PASSWORD_JSON "{\"password\":\"s21-xp-fr170-local-model-owner-only\"}"
#define INCORRECT_PASSWORD_JSON "{\"password\":\"s21-xp-fr170-local-model-refusal-only\"}"
#define MODEL_READ_ONLY_DATA_ADMISSION 1
#include "u3s21exph_idle_model_init.c"
