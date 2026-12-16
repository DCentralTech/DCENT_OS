/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 D-Central Technologies */
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include "pwm-model.h"

struct write_event { unsigned int offset; cv_pwm_u32 value; };
struct fake_io {
	struct write_event trace[64];
	cv_pwm_u32 registers[64];
	unsigned int count;
	int fail_at;
};

static int write_fake(void *context, unsigned int offset, cv_pwm_u32 value)
{
	struct fake_io *fake = context;
	unsigned int ordinal = fake->count;

	assert(!(offset & 3U) && offset < sizeof(fake->registers));
	assert(ordinal < 64);
	fake->trace[ordinal] = (struct write_event){ offset, value };
	fake->count++;
	/* Failure may happen after the device saw a write. */
	fake->registers[offset / 4U] = value;
	return fake->fail_at >= 0 && ordinal == (unsigned int)fake->fail_at;
}

static const struct cv_pwm_claim claim = {
	.channels_owned = CV_PWM_CHANNEL_MASK,
	.verified_inactive = true,
	.stable_clock_owned = true,
};

static struct cv_pwm_request request(unsigned int channel)
{
	return (struct cv_pwm_request){ channel, 40000, 20000, 100000000, 0, true };
}

static void start(struct cv_pwm_model *model, struct fake_io *fake,
		  struct cv_pwm_io *io)
{
	memset(model, 0, sizeof(*model));
	memset(fake, 0, sizeof(*fake));
	fake->fail_at = -1;
	*io = (struct cv_pwm_io){ fake, write_fake };
	assert(cv_pwm_model_admit(model, &claim) == CV_PWM_OK);
}

static void event(const struct fake_io *fake, unsigned int ordinal,
		  unsigned int offset, cv_pwm_u32 value)
{
	assert(ordinal < fake->count);
	assert(fake->trace[ordinal].offset == offset);
	assert(fake->trace[ordinal].value == value);
}

static void test_admission(void)
{
	struct cv_pwm_model model = { 0 };
	struct cv_pwm_claim bad;
	unsigned int variant;

	for (variant = 0; variant < 6; variant++) {
		bad = claim;
		switch (variant) {
		case 0: bad.channels_owned = 7; break;
		case 1: bad.verified_inactive = false; break;
		case 2: bad.stable_clock_owned = false; break;
		case 3: bad.verified_r44 = 1; break;
		case 4: bad.verified_oe = 1; break;
		default: bad.verified_polarity = 1; break;
		}
		assert(cv_pwm_model_admit(&model, &bad) == CV_PWM_OWNERSHIP);
		assert(!model.admitted);
	}
	assert(cv_pwm_model_admit(&model, &claim) == 0);
	assert(cv_pwm_model_admit(&model, &claim) == CV_PWM_FAULT);
	assert(cv_pwm_model_release(&model) == 0);
	assert(cv_pwm_model_release(&model) == CV_PWM_OWNERSHIP);
}

static void test_four_channels_and_update(void)
{
	struct cv_pwm_model model;
	struct fake_io fake;
	struct cv_pwm_io io;
	unsigned int channel;
	cv_pwm_u32 previous = 0;
	struct cv_pwm_request next;

	start(&model, &fake, &io);
	for (channel = 0; channel < 4; channel++) {
		struct cv_pwm_request req = request(channel);
		cv_pwm_u32 bit = 1U << channel;

		fake.count = 0;
		assert(cv_pwm_model_apply(&model, &io, &req) == 0);
		assert(fake.count == 5);
		event(&fake, 0, 4U + channel * 8U, 4000);
		event(&fake, 1, channel * 8U, 2000);
		event(&fake, 2, CV_PWM_R44, previous & ~bit);
		event(&fake, 3, CV_PWM_OE, previous | bit);
		event(&fake, 4, CV_PWM_R44, previous | bit);
		previous |= bit;
		assert(model.active_mask == previous);
		assert(fake.registers[CV_PWM_R44 / 4U] == previous);
		assert(fake.registers[CV_PWM_OE / 4U] == previous);
	}
	fake.count = 0;
	assert(cv_pwm_model_disable(&model, &io, 1) == 0);
	assert(fake.count == 4);
	event(&fake, 0, CV_PWM_OE, 13);
	event(&fake, 1, CV_PWM_R44, 13);
	event(&fake, 2, 12, 1);
	event(&fake, 3, 8, 2);
	assert(model.counts[0].period == 4000 && model.counts[3].compare == 2000);
	fake.count = 0;
	next = request(2);
	next.period_ns = 50000;
	next.duty_ns = 10000;
	assert(cv_pwm_model_apply(&model, &io, &next) == 0);
	event(&fake, 0, 20, 5000);
	event(&fake, 1, 16, 4000);
	event(&fake, 2, CV_PWM_R44, 9);
	event(&fake, 3, CV_PWM_OE, 13);
	event(&fake, 4, CV_PWM_R44, 13);
}

static void unchanged_rejection(struct cv_pwm_model *model, struct fake_io *fake,
			       const struct cv_pwm_io *io,
			       const struct cv_pwm_request *req, int expected)
{
	struct cv_pwm_model before = *model;
	unsigned int count = fake->count;

	assert(cv_pwm_model_apply(model, io, req) == expected);
	assert(fake->count == count);
	assert(memcmp(&before, model, sizeof(before)) == 0);
}

static void test_math_and_unsupported(void)
{
	struct cv_pwm_model model;
	struct fake_io fake;
	struct cv_pwm_io io;
	struct cv_pwm_request req;
	unsigned int variant;

	start(&model, &fake, &io);
	for (variant = 0; variant < 12; variant++) {
		int expected = CV_PWM_RANGE;

		req = request(0);
		switch (variant) {
		case 0: req.period_ns = 0; break;
		case 1: req.period_ns = CV_PWM_MAX_PERIOD_NS + 1; break;
		case 2: req.duty_ns = 40001; break;
		case 3: req.rate_hz = 0; break;
		case 4: req.rate_hz = ~(cv_pwm_u64)0; break;
		case 5: req.rate_hz = 1; break;
		case 6: req.rate_hz = 25000; break; /* exactly one period tick */
		case 7: req.rate_hz = 200000000000000ULL; break; /* >U32 ticks */
		case 8: req.duty_ns = 1; break; /* quantizes to zero */
		case 9: req.duty_ns = 0; expected = CV_PWM_UNSUPPORTED; break;
		case 10: req.duty_ns = req.period_ns; expected = CV_PWM_UNSUPPORTED; break;
		default: req.polarity = 1; expected = CV_PWM_UNSUPPORTED; break;
		}
		unchanged_rejection(&model, &fake, &io, &req, expected);
	}
	req = request(4);
	unchanged_rejection(&model, &fake, &io, &req, CV_PWM_INVALID);
	assert(cv_pwm_model_capture() == CV_PWM_UNSUPPORTED);
	assert(fake.count == 0 && model.active_mask == 0);
}

static void test_clock_and_lifecycle(void)
{
	struct cv_pwm_model model;
	struct fake_io fake;
	struct cv_pwm_io io;
	struct cv_pwm_request req = request(0);

	start(&model, &fake, &io);
	assert(cv_pwm_model_apply(&model, &io, &req) == 0);
	assert(cv_pwm_model_release(&model) == CV_PWM_FAULT);
	fake.count = 0;
	req.channel = 1;
	req.rate_hz = 50000000;
	unchanged_rejection(&model, &fake, &io, &req, CV_PWM_RANGE);
	assert(cv_pwm_model_disable(&model, &io, 0) == 0);
	assert(model.active_rate == 0);
	fake.count = 0;
	assert(cv_pwm_model_apply(&model, &io, &req) == 0);
	event(&fake, 0, 12, 2000);
	event(&fake, 1, 8, 1000);
	req.enabled = false;
	req.duty_ns = 0; /* Disable is distinct from an enabled 0% waveform. */
	req.rate_hz = 0;
	fake.count = 0;
	assert(cv_pwm_model_apply(&model, &io, &req) == 0 && fake.count == 4);
	fake.count = 0;
	assert(cv_pwm_model_disable(&model, &io, 1) == 0 && fake.count == 0);
	assert(cv_pwm_model_release(&model) == 0);
	unchanged_rejection(&model, &fake, &io, &req, CV_PWM_OWNERSHIP);
}

static void test_partial_apply_failure(void)
{
	unsigned int index;

	for (index = 0; index < 5; index++) {
		struct cv_pwm_model model;
		struct fake_io fake;
		struct cv_pwm_io io;
		struct cv_pwm_request req = request(2);

		start(&model, &fake, &io);
		fake.fail_at = (int)index;
		assert(cv_pwm_model_apply(&model, &io, &req) == CV_PWM_FAULT);
		assert(fake.count == index + 1 && model.faulted && !model.active_mask);
		assert(model.counts[2].period == 0);
		assert(cv_pwm_model_disable(&model, &io, 2) == CV_PWM_FAULT);
		assert(cv_pwm_model_apply(&model, &io, &req) == CV_PWM_FAULT);
		assert(fake.count == index + 1);
		assert(cv_pwm_model_release(&model) == CV_PWM_FAULT);
		assert(cv_pwm_model_admit(&model, &claim) == CV_PWM_FAULT);
	}
}

static void test_partial_disable_failure(void)
{
	unsigned int index;

	for (index = 0; index < 4; index++) {
		struct cv_pwm_model model;
		struct fake_io fake;
		struct cv_pwm_io io;
		struct cv_pwm_request req = request(0);

		start(&model, &fake, &io);
		assert(cv_pwm_model_apply(&model, &io, &req) == 0);
		fake.count = 0;
		fake.fail_at = (int)index;
		assert(cv_pwm_model_disable(&model, &io, 0) == CV_PWM_FAULT);
		assert(fake.count == index + 1 && model.faulted && model.active_mask == 1);
		assert(cv_pwm_model_disable(&model, &io, 0) == CV_PWM_FAULT);
		assert(fake.count == index + 1);
	}
}

static void test_snapshot_roundtrip(void)
{
	const struct cv_pwm_request cases[] = {
		{0, 40000, 20000, 123456789, 0, true},
		{0, 3, 1, 1500000001, 0, true},
		{0, 11, 3, 3000000007ULL, 0, true},
		{0, 1000000, 333333, 100000000000ULL, 0, true},
		{0, 1000000000, 500000000, 4294967295ULL, 0, true},
		{0, CV_PWM_MAX_PERIOD_NS, 1073741823, 1000000000, 0, true},
		{0, 1000000000, 500000000, 3, 0, true},
	};
	unsigned int index;

	for (index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
		struct cv_pwm_model model;
		struct fake_io fake;
		struct cv_pwm_io io;
		struct cv_pwm_snapshot snapshot;
		struct cv_pwm_request replay = cases[index];
		struct cv_pwm_counts counts;

		start(&model, &fake, &io);
		assert(cv_pwm_model_apply(&model, &io, &cases[index]) == 0);
		counts = model.counts[0];
		assert(cv_pwm_model_snapshot(&model, 0, &snapshot) == 0);
		assert(snapshot.enabled && snapshot.period_ns <= replay.period_ns);
		assert(snapshot.duty_ns <= replay.duty_ns);
		replay.period_ns = snapshot.period_ns;
		replay.duty_ns = snapshot.duty_ns;
		fake.count = 0;
		assert(cv_pwm_model_apply(&model, &io, &replay) == 0);
		assert(fake.count == 5 && model.counts[0].period == counts.period);
		assert(model.counts[0].compare == counts.compare);
		assert(cv_pwm_model_disable(&model, &io, 0) == 0);
		assert(cv_pwm_model_snapshot(&model, 0, &snapshot) == 0 && !snapshot.enabled);
		assert(cv_pwm_model_apply(&model, &io, &replay) == 0);
		assert(model.counts[0].period == counts.period && model.counts[0].compare == counts.compare);
	}
}

int main(void)
{
	test_admission();
	test_four_channels_and_update();
	test_math_and_unsupported();
	test_clock_and_lifecycle();
	test_partial_apply_failure();
	test_partial_disable_failure();
	test_snapshot_roundtrip();
	puts("PASS: 7 scenario groups; four-channel traces, 13 pre-write refusals, 9 partial-I/O faults, 7 snapshot round trips");
	return 0;
}
