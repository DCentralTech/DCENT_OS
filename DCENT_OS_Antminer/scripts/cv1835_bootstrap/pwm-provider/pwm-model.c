/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 D-Central Technologies */
#include "pwm-model.h"

struct cv_pwm_write {
	unsigned int offset;
	cv_pwm_u32 value;
};

static cv_pwm_u64 divide_ceil(cv_pwm_u64 numerator, cv_pwm_u64 denominator)
{
	return numerator / denominator + !!(numerator % denominator);
}

static int ready(const struct cv_pwm_model *model, const struct cv_pwm_io *io,
		 unsigned int channel)
{
	if (!model || !io || !io->write32 || channel >= CV_PWM_CHANNELS)
		return CV_PWM_INVALID;
	if (model->faulted)
		return CV_PWM_FAULT;
	if (!model->admitted || (model->active_mask & ~CV_PWM_CHANNEL_MASK))
		return CV_PWM_OWNERSHIP;
	return CV_PWM_OK;
}

static int execute(struct cv_pwm_model *model, const struct cv_pwm_io *io,
		   const struct cv_pwm_write *writes, unsigned int count)
{
	unsigned int i;

	for (i = 0; i < count; i++) {
		if (io->write32(io->context, writes[i].offset, writes[i].value)) {
			/* Do not guess rollback after a possibly partial write. */
			model->faulted = true;
			return CV_PWM_FAULT;
		}
	}
	return CV_PWM_OK;
}

int cv_pwm_model_admit(struct cv_pwm_model *model,
		       const struct cv_pwm_claim *claim)
{
	unsigned int i;

	if (!model || !claim)
		return CV_PWM_INVALID;
	if (model->admitted || model->faulted)
		return CV_PWM_FAULT;
	if (claim->channels_owned != CV_PWM_CHANNEL_MASK ||
	    !claim->verified_inactive || !claim->stable_clock_owned ||
	    claim->verified_r44 || claim->verified_oe || claim->verified_polarity)
		return CV_PWM_OWNERSHIP;
	model->active_mask = 0;
	model->active_rate = 0;
	for (i = 0; i < CV_PWM_CHANNELS; i++) {
		model->counts[i].period = 0;
		model->counts[i].compare = 0;
		model->cached[i] = (struct cv_pwm_snapshot){ 0, 0, false };
	}
	model->admitted = true;
	return CV_PWM_OK;
}

int cv_pwm_model_disable(struct cv_pwm_model *model, const struct cv_pwm_io *io,
			 unsigned int channel)
{
	cv_pwm_u32 mask;
	struct cv_pwm_write writes[4];
	int result = ready(model, io, channel);

	if (result)
		return result;
	if (!(model->active_mask & (1U << channel)))
		return CV_PWM_OK;
	mask = model->active_mask & ~(1U << channel);
	writes[0] = (struct cv_pwm_write){ CV_PWM_OE, mask };
	writes[1] = (struct cv_pwm_write){ CV_PWM_R44, mask };
	writes[2] = (struct cv_pwm_write){ 4U + 8U * channel, 1U };
	writes[3] = (struct cv_pwm_write){ 8U * channel, 2U };
	result = execute(model, io, writes, 4);
	if (result)
		return result;
	model->active_mask = mask;
	model->counts[channel] = (struct cv_pwm_counts){ 1U, 2U };
	if (!mask)
		model->active_rate = 0;
	return CV_PWM_OK;
}

int cv_pwm_model_apply(struct cv_pwm_model *model, const struct cv_pwm_io *io,
		       const struct cv_pwm_request *request)
{
	cv_pwm_u64 product, ticks, duty_ticks, reported_period, reported_duty;
	cv_pwm_u32 mask, bit;
	struct cv_pwm_write writes[5];
	int result;

	if (!request)
		return CV_PWM_INVALID;
	result = ready(model, io, request->channel);
	if (result)
		return result;
	if (request->polarity)
		return CV_PWM_UNSUPPORTED;
	if (!request->period_ns || request->period_ns > CV_PWM_MAX_PERIOD_NS ||
	    request->duty_ns > request->period_ns)
		return CV_PWM_RANGE;
	/* Disabling is not a claim about a supported constant output level. */
	if (!request->enabled) {
		result = cv_pwm_model_disable(model, io, request->channel);
		if (!result) {
			model->cached[request->channel].period_ns = request->period_ns;
			model->cached[request->channel].duty_ns = request->duty_ns;
		}
		return result;
	}
	if (!request->duty_ns || request->duty_ns == request->period_ns)
		return CV_PWM_UNSUPPORTED;
	if (!request->rate_hz ||
	    request->rate_hz > (~(cv_pwm_u64)0) / request->period_ns)
		return CV_PWM_RANGE;
	if (model->active_mask && model->active_rate != request->rate_hz)
		return CV_PWM_RANGE;
	product = request->period_ns * request->rate_hz;
	ticks = product / 1000000000ULL;
	if (ticks < 2 || ticks > 0xffffffffULL)
		return CV_PWM_RANGE;
	/* period <= INT_MAX and ticks <= U32_MAX bound this product below 2^63. */
	duty_ticks = request->duty_ns * ticks / request->period_ns;
	if (!duty_ticks || duty_ticks >= ticks)
		return CV_PWM_RANGE;
	/* Build an integer-ns snapshot that reproduces the exact accepted counts. */
	reported_period = divide_ceil(ticks * 1000000000ULL, request->rate_hz);
	if (!reported_period || reported_period > CV_PWM_MAX_PERIOD_NS ||
	    reported_period > (~(cv_pwm_u64)0) / request->rate_hz)
		return CV_PWM_RANGE;
	reported_duty = divide_ceil(duty_ticks * reported_period, ticks);
	if (!reported_duty || reported_duty >= reported_period ||
	    reported_period * request->rate_hz / 1000000000ULL != ticks ||
	    reported_duty * ticks / reported_period != duty_ticks)
		return CV_PWM_RANGE;
	bit = 1U << request->channel;
	mask = model->active_mask;
	writes[0] = (struct cv_pwm_write){ 4U + 8U * request->channel,
					(cv_pwm_u32)ticks };
	writes[1] = (struct cv_pwm_write){ 8U * request->channel,
					(cv_pwm_u32)(ticks - duty_ticks) };
	writes[2] = (struct cv_pwm_write){ CV_PWM_R44, mask & ~bit };
	writes[3] = (struct cv_pwm_write){ CV_PWM_OE, mask | bit };
	writes[4] = (struct cv_pwm_write){ CV_PWM_R44, mask | bit };
	result = execute(model, io, writes, 5);
	if (result)
		return result;
	model->counts[request->channel].period = (cv_pwm_u32)ticks;
	model->counts[request->channel].compare = (cv_pwm_u32)(ticks - duty_ticks);
	model->active_mask = mask | bit;
	model->active_rate = request->rate_hz;
	model->cached[request->channel].period_ns = reported_period;
	model->cached[request->channel].duty_ns = reported_duty;
	return CV_PWM_OK;
}

int cv_pwm_model_snapshot(const struct cv_pwm_model *model, unsigned int channel,
			  struct cv_pwm_snapshot *snapshot)
{
	if (!model || !snapshot || channel >= CV_PWM_CHANNELS)
		return CV_PWM_INVALID;
	if (model->faulted)
		return CV_PWM_FAULT;
	if (!model->admitted)
		return CV_PWM_OWNERSHIP;
	*snapshot = model->cached[channel];
	snapshot->enabled = !!(model->active_mask & (1U << channel));
	return CV_PWM_OK;
}

int cv_pwm_model_release(struct cv_pwm_model *model)
{
	if (!model)
		return CV_PWM_INVALID;
	if (model->faulted || model->active_mask)
		return CV_PWM_FAULT;
	if (!model->admitted)
		return CV_PWM_OWNERSHIP;
	model->admitted = false;
	return CV_PWM_OK;
}

int cv_pwm_model_capture(void)
{
	return CV_PWM_UNSUPPORTED;
}
