// SPDX-License-Identifier: GPL-3.0-only
/* Exact S21e XP Hydro H6 profile for the isolated Zynq idle model. */
#define MODEL_ARGS "mem=240M console=ttyPS0,115200 root=/dev/ram0 rootfstype=ext2 " \
                   "ramdisk_size=32768 ro init=/bin/management-init dcent.model=s21e-xp-hydro-h6-idle-v1\n"
#define MODEL_BOARD_TARGET "am2-xil-s21e-xp-hydro\n"
#define MARKER "am2-xil-s21e-xp-hydro H6 signed idle management model SD\n"
#define MODEL_LOG_PREFIX "DCENT_H6"
#define FIXTURE_PASSWORD_JSON "{\"password\":\"h6-local-model-owner-only\"}"
#define INCORRECT_PASSWORD_JSON "{\"password\":\"h6-local-model-refusal-only\"}"
#include "u3s21exph_idle_model_init.c"
