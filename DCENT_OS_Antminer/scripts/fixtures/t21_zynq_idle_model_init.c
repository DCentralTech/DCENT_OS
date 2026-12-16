// SPDX-License-Identifier: GPL-3.0-only
/* Idle management for the T21 Zynq FR-1.20 development SD. */

#define MODEL_ARGS "mem=240M console=ttyPS0,115200 root=/dev/ram0 rootfstype=ext2 " \
                   "ramdisk_size=32768 ro init=/bin/management-init dcent.model=t21-xil-idle-v1\n"
#define MODEL_BOARD_TARGET "t21-xil\n"
#define MODEL_HARDWARE_WITNESS "stock_hashboards=BHB68701,BHB68703,BHB68705,BHB68707,BHB68709\n"
#define MODEL_LOG_PREFIX "DCENT_T21_ZYNQ"
#define MARKER "t21-xil signed idle management model SD\n"
#define FIXTURE_PASSWORD_JSON "{\"password\":\"t21-xil-local-model-owner-only\"}"
#define INCORRECT_PASSWORD_JSON "{\"password\":\"t21-xil-local-model-refusal-only\"}"
#define MODEL_READ_ONLY_DATA_ADMISSION 1
#define MODEL_CHECK_NOMINAL_HASHRATE 1
#include "u3s21exph_idle_model_init.c"
