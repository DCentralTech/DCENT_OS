// SPDX-License-Identifier: GPL-3.0-only
/* Exact S19 XP+ Hydro FR-1.27 profile for the isolated Zynq idle model. */
#define MODEL_ARGS "mem=240M console=ttyPS0,115200 root=/dev/ram0 rootfstype=ext2 " \
                   "ramdisk_size=32768 ro init=/bin/management-init dcent.model=s19-xp-plus-hydro-fr127-idle-v1\n"
#define MODEL_BOARD_TARGET "am2-s19xp-plus-hydro\n"
#define MARKER "am2-s19xp-plus-hydro FR-1.27 signed idle management model SD\n"
#define MODEL_LOG_PREFIX "DCENT_S19_XP_PLUS_HYDRO"
#define MODEL_READ_ONLY_DATA_ADMISSION 1
#define FIXTURE_PASSWORD_JSON "{\"password\":\"s19-xp-plus-hydro-local-model-owner-only\"}"
#define INCORRECT_PASSWORD_JSON "{\"password\":\"s19-xp-plus-hydro-local-model-refusal-only\"}"
#include "u3s21exph_idle_model_init.c"
