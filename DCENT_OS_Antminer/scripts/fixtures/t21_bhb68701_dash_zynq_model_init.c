// SPDX-License-Identifier: GPL-3.0-only

#define MODEL_ARGS "mem=240M console=ttyPS0,115200 root=/dev/ram0 rootfstype=ext2 " \
                   "ramdisk_size=32768 ro init=/bin/management-init dcent.model=t21-xil-bhb68701-dash-idle-v1\n"
#define MODEL_BOARD_TARGET "t21-xil-bhb68701-dash\n"
#define MODEL_HARDWARE_WITNESS "reference_hashboard=BHB68701-\nstock_topology_hashboard=BHB68701\n"
#define MODEL_LOG_PREFIX "DCENT_T21_ZYNQ"
#define MARKER "t21-xil-bhb68701-dash signed idle management model SD\n"
#define FIXTURE_PASSWORD_JSON "{\"password\":\"t21-xil-bhb68701-dash-local-model-owner-only\"}"
#define INCORRECT_PASSWORD_JSON "{\"password\":\"t21-xil-bhb68701-dash-local-model-refusal-only\"}"
#define MODEL_READ_ONLY_DATA_ADMISSION 1
#define MODEL_CHECK_NOMINAL_HASHRATE 1
#include "u3s21exph_idle_model_init.c"
