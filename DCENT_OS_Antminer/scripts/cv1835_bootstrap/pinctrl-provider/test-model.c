/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 D-Central Technologies */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "pad-model.h"

struct event { bool write; unsigned int offset; cv_pad_u32 value; };
struct fake {
	cv_pad_u32 words[CV_PAD_WINDOW / 4U];
	struct event events[64];
	unsigned int count;
	int fail_read;
	int fail_write;
};

static int read_fake(void *context, unsigned int offset, cv_pad_u32 *value)
{
	struct fake *fake = context;

	assert(!(offset & 3U) && offset < CV_PAD_WINDOW && fake->count < 64);
	*value = fake->words[offset / 4U];
	fake->events[fake->count++] = (struct event){ false, offset, *value };
	return fake->fail_read;
}

static int write_fake(void *context, unsigned int offset, cv_pad_u32 value)
{
	struct fake *fake = context;

	assert(!(offset & 3U) && offset < CV_PAD_WINDOW && fake->count < 64);
	fake->words[offset / 4U] = value; /* Failure may be after the store. */
	fake->events[fake->count++] = (struct event){ true, offset, value };
	return fake->fail_write;
}

static const struct cv_pad_claim valid = { true, true, true, true };

static void start(struct cv_pad_model *model, struct fake *fake, struct cv_pad_io *io)
{
	memset(model, 0, sizeof(*model));
	memset(fake, 0, sizeof(*fake));
	*io = (struct cv_pad_io){ fake, read_fake, write_fake };
	assert(cv_pad_admit(model, &valid) == 0);
}

static void test_admission_and_ownership(void)
{
	struct cv_pad_model model = { 0 };
	struct cv_pad_claim claim;
	unsigned int index;

	for (index = 0; index < 4; index++) {
		claim = valid;
		switch (index) {
		case 0: claim.exact_cv1835_resource_verified = false; break;
		case 1: claim.all_eight_pads_exclusively_fenced = false; break;
		case 2: claim.read_modify_write_semantics_verified = false; break;
		default: claim.downstream_consumers_quiesced = false; break;
		}
		assert(cv_pad_admit(&model, &claim) == CV_PAD_OWNERSHIP);
	}
	assert(cv_pad_request(&model, 0) == CV_PAD_OWNERSHIP);
	assert(cv_pad_admit(&model, &valid) == 0);
	assert(cv_pad_admit(&model, &valid) == CV_PAD_FAULT);
	for (index = 0; index < CV_PAD_COUNT; index++) {
		assert(cv_pad_request(&model, index) == 0);
		assert(cv_pad_request(&model, index) == CV_PAD_BUSY);
	}
	assert(model.owned_mask == CV_PAD_OWNED_MASK);
	assert(cv_pad_finish(&model) == CV_PAD_BUSY);
	for (index = 0; index < CV_PAD_COUNT; index++)
		assert(cv_pad_free(&model, index) == 0);
	assert(cv_pad_free(&model, 0) == CV_PAD_OWNERSHIP);
	assert(cv_pad_finish(&model) == 0);
	assert(cv_pad_request(&model, 0) == CV_PAD_OWNERSHIP);
}

static void test_functions_and_groups(void)
{
	unsigned int pad, function, supported = 0, selector;

	for (function = 0; function < CV_PAD_FUNCTIONS; function++) {
		unsigned int other;
		unsigned int matches = 0;

		for (other = function + 1; other < CV_PAD_FUNCTIONS; other++)
			assert(strcmp(cv_pad_functions[function].name, cv_pad_functions[other].name));
		for (pad = 0; pad < CV_PAD_COUNT; pad++) {
			int result = cv_pad_function_selector(pad, function, &selector);
			unsigned int group;
			bool named = false;

			for (group = 0; group < cv_pad_functions[function].count; group++)
				if (!strcmp(cv_pad_definitions[pad].name, cv_pad_functions[function].groups[group]))
					named = true;
			assert((result == 0) == named);
			if (named) {
				assert(selector == 3 || selector == cv_pad_definitions[pad].pwm_selector);
				supported++;
				matches++;
			}
		}
		assert(matches == cv_pad_functions[function].count);
	}
	assert(supported == 16);
	assert(cv_pad_function_selector(3, 3, &selector) == 0 && selector == 2);
	assert(cv_pad_function_selector(6, 3, &selector) == 0 && selector == 1);
	assert(cv_pad_function_selector(8, 0, &selector) == CV_PAD_INVALID);
	assert(cv_pad_function_selector(0, 14, &selector) == CV_PAD_INVALID);
}

static void test_masked_traces_and_reacquire(void)
{
	struct cv_pad_model model;
	struct fake fake;
	struct cv_pad_io io;
	unsigned int pad, pattern;
	const cv_pad_u32 patterns[] = { 0, 0xffffffffU, 0xa5a5a5a5U, 0x80000000U, 0x12345678U };

	start(&model, &fake, &io);
	for (pad = 0; pad < CV_PAD_COUNT; pad++) {
		unsigned int offset = cv_pad_definitions[pad].offset;
		cv_pad_u32 before[CV_PAD_WINDOW / 4U];

		assert(cv_pad_request(&model, pad) == 0);
		for (pattern = 0; pattern < sizeof(patterns) / sizeof(patterns[0]); pattern++) {
			unsigned int choice;

			for (choice = 0; choice < 2; choice++) {
				unsigned int selector = choice ? 3 : cv_pad_definitions[pad].pwm_selector;
				cv_pad_u32 expected = (patterns[pattern] & ~7U) | selector;

				fake.words[offset / 4U] = patterns[pattern];
				memcpy(before, fake.words, sizeof(before));
				fake.count = 0;
				assert(cv_pad_apply(&model, &io, pad, selector) == 0);
				assert(fake.count == 2 && !fake.events[0].write && fake.events[1].write);
				assert(fake.events[0].offset == offset && fake.events[0].value == patterns[pattern]);
				assert(fake.events[1].offset == offset && fake.events[1].value == expected);
				before[offset / 4U] = expected;
				assert(!memcmp(before, fake.words, sizeof(before)));
			}
		}
		fake.count = 0;
		assert(cv_pad_free(&model, pad) == 0 && fake.count == 0);
		assert(!(model.known_mask & (1U << pad)));
		assert(cv_pad_request(&model, pad) == 0);
		fake.words[offset / 4U] = 0x76543210U;
		assert(cv_pad_apply(&model, &io, pad, 3) == 0);
		assert(fake.words[offset / 4U] == 0x76543213U);
		assert(cv_pad_free(&model, pad) == 0);
	}
	assert(cv_pad_finish(&model) == 0);
}

static void test_pre_io_rejections(void)
{
	struct cv_pad_model model, before;
	struct fake fake;
	struct cv_pad_io io;
	unsigned int pad, selector;

	start(&model, &fake, &io);
	for (pad = 0; pad < CV_PAD_COUNT; pad++) {
		assert(cv_pad_apply(&model, &io, pad, 3) == CV_PAD_OWNERSHIP);
		assert(cv_pad_request(&model, pad) == 0);
		for (selector = 0; selector < 16; selector++) {
			if (selector == 3 || selector == cv_pad_definitions[pad].pwm_selector)
				continue;
			before = model;
			assert(cv_pad_apply(&model, &io, pad, selector) == CV_PAD_UNSUPPORTED);
			assert(!memcmp(&before, &model, sizeof(model)) && fake.count == 0);
		}
	}
	assert(cv_pad_apply(&model, &io, 8, 3) == CV_PAD_INVALID);
	assert(cv_pad_request(&model, 8) == CV_PAD_INVALID);
	assert(cv_pad_free(&model, 8) == CV_PAD_INVALID);
}

static void test_faults_and_balanced_cleanup(void)
{
	unsigned int failure;

	for (failure = 0; failure < 2; failure++) {
		struct cv_pad_model model;
		struct fake fake;
		struct cv_pad_io io;
		unsigned int count;

		start(&model, &fake, &io);
		assert(cv_pad_request(&model, 0) == 0);
		fake.words[0xd0 / 4U] = 0xa5a50000U;
		fake.fail_read = failure == 0;
		fake.fail_write = failure == 1;
		assert(cv_pad_apply(&model, &io, 0, 1) == CV_PAD_FAULT);
		assert(fake.count == failure + 1 && model.faulted && !model.known_mask);
		assert(fake.words[0xd0 / 4U] == (failure ? 0xa5a50001U : 0xa5a50000U));
		count = fake.count;
		assert(cv_pad_request(&model, 1) == CV_PAD_FAULT);
		assert(cv_pad_apply(&model, &io, 0, 3) == CV_PAD_FAULT);
		assert(fake.count == count);
		assert(cv_pad_free(&model, 0) == 0 && !model.owned_mask);
		assert(fake.count == count && cv_pad_finish(&model) == 0);
		assert(model.faulted && cv_pad_admit(&model, &valid) == CV_PAD_FAULT);
	}
}

int main(void)
{
	test_admission_and_ownership();
	test_functions_and_groups();
	test_masked_traces_and_reacquire();
	test_pre_io_rejections();
	test_faults_and_balanced_cleanup();
	puts("PASS: 5 groups; 16 named mappings, 80 exact RMW traces, 112 unsupported selectors, read/write faults and balanced lifecycle");
	return 0;
}
