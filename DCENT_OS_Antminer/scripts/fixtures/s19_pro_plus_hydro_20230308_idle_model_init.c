// SPDX-License-Identifier: GPL-3.0-only
/* Exact identity for the isolated S19 Pro+ Hydro Zynq development model. */
#define MODEL_ARGS "mem=240M console=ttyPS0,115200 root=/dev/ram0 rootfstype=ext2 " \
                   "ramdisk_size=32768 ro init=/bin/management-init dcent.model=s19-pro-plus-hydro-20230308-idle-v1\n"
#define MODEL_BOARD_TARGET "am2-s19pro-plus-hydro\n"
#define MARKER "am2-s19pro-plus-hydro 20230308 signed idle management model SD\n"
#define MODEL_LOG_PREFIX "DCENT_S19_PRO_PLUS_20230308"
#define FIXTURE_PASSWORD_JSON "{\"password\":\"s19-pro-plus-hydro-20230308-local-model-owner-only\"}"
#define INCORRECT_PASSWORD_JSON "{\"password\":\"s19-pro-plus-hydro-20230308-local-model-refusal-only\"}"
#define MODEL_READ_ONLY_DATA_ADMISSION 1
#define MODEL_CHECK_NOMINAL_HASHRATE 1
#include "u3s21exph_idle_model_init.c"
