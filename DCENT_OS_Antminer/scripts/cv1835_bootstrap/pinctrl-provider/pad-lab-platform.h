/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef DCENT_CV1835_PAD_LAB_PLATFORM_H
#define DCENT_CV1835_PAD_LAB_PLATFORM_H
#include "pad-model.h"
#define DCENT_CV1835_PAD_LAB_CONTRACT 1U

/* No creator is supplied. This is an external lab witness, not auto-detection. */
struct dcent_cv1835_pad_lab_data {
	unsigned int contract_version;
	struct cv_pad_claim claim;
	/* Platform device deletion must wait for all consumer references to end. */
	bool consumer_lifetime_quiescence_managed;
};
#endif
