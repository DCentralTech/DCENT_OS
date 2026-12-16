/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 D-Central Technologies */
#ifndef DCENT_CV183X_PWM_LAB_PLATFORM_H
#define DCENT_CV183X_PWM_LAB_PLATFORM_H

#include "pwm-model.h"

#define DCENT_CV183X_PWM_LAB_CONTRACT 1U

/*
 * No DT binding/alias is provided. A future separately reviewed lab harness
 * must supply this data plus the exact MEM resource and unnamed clock.
 * These assertions require external CV1835 physical evidence; the driver
 * neither verifies them nor infers reset/register state from an OF alias.
 */
struct dcent_cv183x_pwm_lab_data {
	unsigned int contract_version;
	bool cv1835_resource_verified;
	struct cv_pwm_claim initial_state;
};

#endif
