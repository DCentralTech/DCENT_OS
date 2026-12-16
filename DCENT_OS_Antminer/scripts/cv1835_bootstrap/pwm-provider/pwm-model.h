/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 D-Central Technologies */
#ifndef DCENT_CV183X_PWM_MODEL_H
#define DCENT_CV183X_PWM_MODEL_H

#ifdef __KERNEL__
#include <linux/types.h>
typedef u64 cv_pwm_u64;
typedef u32 cv_pwm_u32;
#else
#include <stdbool.h>
#include <stdint.h>
typedef uint64_t cv_pwm_u64;
typedef uint32_t cv_pwm_u32;
#endif

#define CV_PWM_CHANNELS 4U
#define CV_PWM_CHANNEL_MASK 15U
#define CV_PWM_MAX_PERIOD_NS 2147483647ULL
/* Relative offsets/order from held d3bc1599... module, not another SoC. */
#define CV_PWM_R44 0x44U
#define CV_PWM_OE 0xd0U

enum cv_pwm_result {
	CV_PWM_OK = 0,
	CV_PWM_INVALID = -1,
	CV_PWM_UNSUPPORTED = -2,
	CV_PWM_RANGE = -3,
	CV_PWM_OWNERSHIP = -4,
	CV_PWM_FAULT = -5,
};

/* External assertions, never inferred from a compatible string or a read. */
struct cv_pwm_claim {
	unsigned int channels_owned;
	bool verified_inactive;
	bool stable_clock_owned;
	cv_pwm_u32 verified_r44;
	cv_pwm_u32 verified_oe;
	cv_pwm_u32 verified_polarity;
};

struct cv_pwm_counts {
	cv_pwm_u32 period;
	cv_pwm_u32 compare;
};

struct cv_pwm_snapshot {
	cv_pwm_u64 period_ns;
	cv_pwm_u64 duty_ns;
	bool enabled;
};

struct cv_pwm_model {
	bool admitted;
	bool faulted;
	cv_pwm_u32 active_mask;
	cv_pwm_u64 active_rate;
	struct cv_pwm_counts counts[CV_PWM_CHANNELS];
	struct cv_pwm_snapshot cached[CV_PWM_CHANNELS];
};

struct cv_pwm_io {
	void *context;
	/* Ordered write; failure means state unknown. No readback assumption. */
	int (*write32)(void *context, unsigned int offset, cv_pwm_u32 value);
};

struct cv_pwm_request {
	unsigned int channel;
	cv_pwm_u64 period_ns;
	cv_pwm_u64 duty_ns;
	cv_pwm_u64 rate_hz;
	unsigned int polarity; /* Only normal (zero) is represented. */
	bool enabled;
};

int cv_pwm_model_admit(struct cv_pwm_model *model,
		       const struct cv_pwm_claim *claim);
int cv_pwm_model_apply(struct cv_pwm_model *model, const struct cv_pwm_io *io,
		       const struct cv_pwm_request *request);
int cv_pwm_model_disable(struct cv_pwm_model *model, const struct cv_pwm_io *io,
			 unsigned int channel);
int cv_pwm_model_release(struct cv_pwm_model *model);
int cv_pwm_model_snapshot(const struct cv_pwm_model *model, unsigned int channel,
			  struct cv_pwm_snapshot *snapshot);
int cv_pwm_model_capture(void);

#endif
