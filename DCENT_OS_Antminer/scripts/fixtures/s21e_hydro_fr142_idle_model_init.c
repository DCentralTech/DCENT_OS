// SPDX-License-Identifier: GPL-3.0-only
/* Exact S21e Hydro FR-1.42 profile for the isolated Zynq idle model. */
#define MODEL_ARGS "mem=240M console=ttyPS0,115200 root=/dev/ram0 rootfstype=ext2 " \
                   "ramdisk_size=32768 ro init=/bin/management-init dcent.model=s21e-hydro-fr142-idle-v1\n"
#define MODEL_BOARD_TARGET "am2-s21e-hydro\n"
#define MARKER "am2-s21e-hydro FR-1.42 signed idle management model SD\n"
#define MODEL_LOG_PREFIX "DCENT_S21E_HYDRO_FR142"
#define FIXTURE_PASSWORD_JSON "{\"password\":\"s21e-hydro-fr142-local-model-owner-only\"}"
#define INCORRECT_PASSWORD_JSON "{\"password\":\"s21e-hydro-fr142-local-model-refusal-only\"}"
#define MODEL_READ_ONLY_DATA_ADMISSION 1
#include "u3s21exph_idle_model_init.c"
