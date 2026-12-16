/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 D-Central Technologies */
#ifndef DCENT_CV1835_PAD_MODEL_H
#define DCENT_CV1835_PAD_MODEL_H
#ifdef __KERNEL__
#include <linux/types.h>
typedef u32 cv_pad_u32;
#else
#include <stdbool.h>
#include <stdint.h>
typedef uint32_t cv_pad_u32;
#endif

#define CV_PAD_COUNT 8U
#define CV_PAD_FUNCTIONS 14U
#define CV_PAD_OWNED_MASK 255U
#define CV_PAD_BASE 0x03001000U
#define CV_PAD_WINDOW 4096U
#define CV_PAD_SELECTOR_MASK 7U

enum cv_pad_result {
	CV_PAD_OK = 0, CV_PAD_INVALID = -1, CV_PAD_UNSUPPORTED = -2,
	CV_PAD_OWNERSHIP = -3, CV_PAD_BUSY = -4, CV_PAD_FAULT = -5,
};

/* These flags require an external laboratory witness; admission performs no I/O. */
struct cv_pad_claim {
	bool exact_cv1835_resource_verified;
	bool all_eight_pads_exclusively_fenced;
	bool read_modify_write_semantics_verified;
	bool downstream_consumers_quiesced;
};

struct cv_pad_definition {
	const char *name;
	unsigned int offset;
	unsigned int pwm_function;
	unsigned int pwm_selector;
	unsigned int gpio_function;
};

struct cv_pad_function {
	const char *name;
	const char *groups[2];
	unsigned int count;
};

extern const struct cv_pad_definition cv_pad_definitions[CV_PAD_COUNT];
extern const struct cv_pad_function cv_pad_functions[CV_PAD_FUNCTIONS];

struct cv_pad_model {
	bool admitted;
	bool faulted;
	unsigned int owned_mask;
	unsigned int known_mask;
	unsigned int last_selector[CV_PAD_COUNT];
};

struct cv_pad_io {
	void *context;
	int (*read32)(void *context, unsigned int offset, cv_pad_u32 *value);
	int (*write32)(void *context, unsigned int offset, cv_pad_u32 value);
};

int cv_pad_admit(struct cv_pad_model *model, const struct cv_pad_claim *claim);
int cv_pad_request(struct cv_pad_model *model, unsigned int pad);
int cv_pad_free(struct cv_pad_model *model, unsigned int pad);
int cv_pad_function_selector(unsigned int pad, unsigned int function, unsigned int *selector);
int cv_pad_apply(struct cv_pad_model *model, const struct cv_pad_io *io,
		 unsigned int pad, unsigned int selector);
int cv_pad_finish(struct cv_pad_model *model);
#endif
