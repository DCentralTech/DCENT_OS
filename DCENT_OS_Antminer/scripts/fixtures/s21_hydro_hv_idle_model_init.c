// SPDX-License-Identifier: GPL-3.0-only
/* Exact Zynq S21 Hydro HV profiles for the isolated idle model. */
#if defined(MODEL_S21_PLUS_HYDRO_HV) == defined(MODEL_S21_XP_HYDRO_HV)
#error "Select exactly one S21 Hydro HV idle model."
#endif

#if defined(MODEL_S21_PLUS_HYDRO_HV)
#define MODEL_ID "s21-plus-hydro-hv"
#define MODEL_BOARD "am2-s21plus-hydro-hv"
#define MODEL_HASHBOARD "H6HB70704"
#define MODEL_LOG_PREFIX "DCENT_S21_PLUS_HV"
#else
#define MODEL_ID "s21-xp-hydro-hv"
#define MODEL_BOARD "am2-s21xp-hydro-hv"
#define MODEL_HASHBOARD "H6HB70502"
#define MODEL_LOG_PREFIX "DCENT_S21_XP_HV"
#endif

#define MODEL_ARGS "mem=240M console=ttyPS0,115200 root=/dev/ram0 rootfstype=ext2 " \
                   "ramdisk_size=32768 ro init=/bin/management-init dcent.model=" MODEL_ID "-idle-v1\n"
#define MODEL_BOARD_TARGET MODEL_BOARD "\n"
#define MODEL_HARDWARE_WITNESS "stock_hashboard=" MODEL_HASHBOARD "\noriginal_psu_from_publisher=APW11G0\n"
#define MARKER MODEL_BOARD " signed idle management model SD\n"
#define FIXTURE_PASSWORD_JSON "{\"password\":\"" MODEL_ID "-local-model-owner-only\"}"
#define INCORRECT_PASSWORD_JSON "{\"password\":\"" MODEL_ID "-local-model-refusal-only\"}"
#define MODEL_READ_ONLY_DATA_ADMISSION 1
#include "u3s21exph_idle_model_init.c"
