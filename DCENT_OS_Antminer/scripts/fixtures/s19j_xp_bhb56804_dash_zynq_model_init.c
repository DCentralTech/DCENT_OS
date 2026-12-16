// SPDX-License-Identifier: GPL-3.0-only

#define MODEL_ARGS "mem=240M console=ttyPS0,115200 root=/dev/ram0 rootfstype=ext2 " \
                   "ramdisk_size=32768 ro init=/bin/management-init dcent.model=xil-s19j-xp-bhb56804-dash-idle-v1\n"
#define MODEL_BOARD_TARGET "am2-xil-s19j-xp-bhb56804-dash\n"
#define MODEL_HARDWARE_WITNESS "reference_hashboard=BHB56804-\nstock_topology_hashboard=BHB56804\n"
#define MARKER "am2-xil-s19j-xp-bhb56804-dash signed idle management model SD\n"
#define MODEL_LOG_PREFIX "DCENT_S19J_XP_DASH"
#define MODEL_READ_ONLY_DATA_ADMISSION 1
#define MODEL_CHECK_NOMINAL_HASHRATE 1
#define FIXTURE_PASSWORD_JSON "{\"password\":\"s19j-xp-dashed-zynq-local-model-owner-only\"}"
#define INCORRECT_PASSWORD_JSON "{\"password\":\"s19j-xp-dashed-zynq-local-model-refusal-only\"}"
#include "u3s21exph_idle_model_init.c"
