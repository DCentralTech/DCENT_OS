// SPDX-License-Identifier: GPL-3.0-only

#define TARGET "cv1835-t21-bhb68701-dash"
#define BOOTARGS "rdinit=/init panic=-1 dcent.model=t21-cv1835-bhb68701-dash-20251113-idle-v1"
#define MODEL_HARDWARE_WITNESS "reference_hashboard=BHB68701-\nstock_topology_hashboard=BHB68701"
#include "s21_plus_hydro_cv1835_model_init.c"
