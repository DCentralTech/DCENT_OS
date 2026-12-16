// SPDX-License-Identifier: GPL-3.0-only
/* Idle-management PID 1 for an exact independently verified NoPIC stock profile. */

#if !defined(S19_NOPIC_MODEL_ID) || !defined(S19_NOPIC_BOARD) || !defined(S19_NOPIC_HASHBOARDS)
#error "Select an exact NoPIC model, board target and stock hashboard roster."
#endif

#define MODEL_ARGS "mem=240M console=ttyPS0,115200 root=/dev/ram0 rootfstype=ext2 " \
                   "ramdisk_size=32768 ro init=/bin/management-init dcent.model=" S19_NOPIC_MODEL_ID "-idle-v1\n"
#define MODEL_BOARD_TARGET S19_NOPIC_BOARD "\n"
#ifdef S19_NOPIC_REFERENCE_MODEL
#define MODEL_HARDWARE_WITNESS "reference_hashboard=" S19_NOPIC_HASHBOARDS "\n"
#else
#define MODEL_HARDWARE_WITNESS "stock_hashboards=" S19_NOPIC_HASHBOARDS "\n"
#endif
#define MODEL_LOG_PREFIX "DCENT_S19_NOPIC"
#define MARKER S19_NOPIC_BOARD " signed idle management model SD\n"
#define FIXTURE_PASSWORD_JSON "{\"password\":\"" S19_NOPIC_MODEL_ID "-local-model-owner-only\"}"
#define INCORRECT_PASSWORD_JSON "{\"password\":\"" S19_NOPIC_MODEL_ID "-local-model-refusal-only\"}"
#define MODEL_READ_ONLY_DATA_ADMISSION 1
#ifdef S19_NOPIC_REQUIRE_CURRENT_NOMINAL
#define MODEL_CHECK_NOMINAL_HASHRATE 1
#endif
#include "u3s21exph_idle_model_init.c"
