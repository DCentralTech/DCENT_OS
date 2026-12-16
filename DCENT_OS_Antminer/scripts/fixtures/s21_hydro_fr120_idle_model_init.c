// SPDX-License-Identifier: GPL-3.0-only
/* Exact S21 Hydro FR-1.20 profile for the isolated Zynq idle model. */
#define MODEL_ARGS "mem=240M console=ttyPS0,115200 root=/dev/ram0 rootfstype=ext2 " \
                   "ramdisk_size=32768 ro init=/bin/management-init dcent.model=s21-hydro-fr120-idle-v1\n"
#define MODEL_BOARD_TARGET "am2-s21-hydro\n"
#define MARKER "am2-s21-hydro FR-1.20 signed idle management model SD\n"
#define MODEL_LOG_PREFIX "DCENT_S21_HYDRO"
#define FIXTURE_PASSWORD_JSON "{\"password\":\"s21-hydro-local-model-owner-only\"}"
#define INCORRECT_PASSWORD_JSON "{\"password\":\"s21-hydro-local-model-refusal-only\"}"
#include "u3s21exph_idle_model_init.c"
