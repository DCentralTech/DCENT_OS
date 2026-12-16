/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (C) 2026 D-Central Technologies */
#include "pad-model.h"

/* Exact eight CV1835 pads; function indices are private to this source owner. */
const struct cv_pad_definition cv_pad_definitions[CV_PAD_COUNT] = {
	{ "UART2_RTS", 0xd0, 0, 1, 6 },
	{ "UART2_CTS", 0xe4, 1, 1, 7 },
	{ "SPI0_SDI", 0xa8, 2, 2, 8 },
	{ "SPI0_SDO", 0xac, 3, 2, 9 },
	{ "SPI0_SCK", 0xb0, 4, 2, 10 },
	{ "SPI0_CS_X", 0xb4, 5, 2, 11 },
	{ "IIC2_SCL", 0xb8, 3, 1, 12 },
	{ "IIC2_SDA", 0xc8, 2, 1, 13 },
};

const struct cv_pad_function cv_pad_functions[CV_PAD_FUNCTIONS] = {
	{ "PWM_8", { "UART2_RTS", 0 }, 1 },
	{ "PWM_9", { "UART2_CTS", 0 }, 1 },
	{ "PWM_15", { "SPI0_SDI", "IIC2_SDA" }, 2 },
	{ "PWM_14", { "SPI0_SDO", "IIC2_SCL" }, 2 },
	{ "PWM_12", { "SPI0_SCK", 0 }, 1 },
	{ "PWM_13", { "SPI0_CS_X", 0 }, 1 },
	{ "XGPIOB_18", { "UART2_RTS", 0 }, 1 },
	{ "XGPIOB_19", { "UART2_CTS", 0 }, 1 },
	{ "XGPIOB_8", { "SPI0_SDI", 0 }, 1 },
	{ "XGPIOB_10", { "SPI0_SDO", 0 }, 1 },
	{ "XGPIOB_7", { "SPI0_SCK", 0 }, 1 },
	{ "XGPIOB_9", { "SPI0_CS_X", 0 }, 1 },
	{ "XGPIOB_11", { "IIC2_SCL", 0 }, 1 },
	{ "XGPIOB_13", { "IIC2_SDA", 0 }, 1 },
};

int cv_pad_admit(struct cv_pad_model *model, const struct cv_pad_claim *claim)
{
	unsigned int pad;

	if (!model || !claim)
		return CV_PAD_INVALID;
	if (model->admitted || model->faulted || model->owned_mask)
		return CV_PAD_FAULT;
	if (!claim->exact_cv1835_resource_verified ||
	    !claim->all_eight_pads_exclusively_fenced ||
	    !claim->read_modify_write_semantics_verified ||
	    !claim->downstream_consumers_quiesced)
		return CV_PAD_OWNERSHIP;
	model->known_mask = 0;
	for (pad = 0; pad < CV_PAD_COUNT; pad++)
		model->last_selector[pad] = 0;
	model->admitted = true;
	return CV_PAD_OK;
}

int cv_pad_request(struct cv_pad_model *model, unsigned int pad)
{
	if (!model || pad >= CV_PAD_COUNT)
		return CV_PAD_INVALID;
	if (!model->admitted)
		return CV_PAD_OWNERSHIP;
	if (model->faulted)
		return CV_PAD_FAULT;
	if (model->owned_mask & (1U << pad))
		return CV_PAD_BUSY;
	model->owned_mask |= 1U << pad;
	return CV_PAD_OK;
}

int cv_pad_free(struct cv_pad_model *model, unsigned int pad)
{
	if (!model || pad >= CV_PAD_COUNT)
		return CV_PAD_INVALID;
	if (!model->admitted || !(model->owned_mask & (1U << pad)))
		return CV_PAD_OWNERSHIP;
	/* Linux clears its owner even after failed set_mux. Balance without MMIO. */
	model->owned_mask &= ~(1U << pad);
	model->known_mask &= ~(1U << pad);
	return CV_PAD_OK;
}

int cv_pad_function_selector(unsigned int pad, unsigned int function, unsigned int *selector)
{
	if (pad >= CV_PAD_COUNT || function >= CV_PAD_FUNCTIONS || !selector)
		return CV_PAD_INVALID;
	if (function == cv_pad_definitions[pad].pwm_function)
		*selector = cv_pad_definitions[pad].pwm_selector;
	else if (function == cv_pad_definitions[pad].gpio_function)
		*selector = 3;
	else
		return CV_PAD_UNSUPPORTED;
	return CV_PAD_OK;
}

int cv_pad_apply(struct cv_pad_model *model, const struct cv_pad_io *io,
		 unsigned int pad, unsigned int selector)
{
	cv_pad_u32 previous, next;

	if (!model || !io || !io->read32 || !io->write32 || pad >= CV_PAD_COUNT)
		return CV_PAD_INVALID;
	if (!model->admitted || !(model->owned_mask & (1U << pad)))
		return CV_PAD_OWNERSHIP;
	if (model->faulted)
		return CV_PAD_FAULT;
	if (selector != cv_pad_definitions[pad].pwm_selector && selector != 3)
		return CV_PAD_UNSUPPORTED;
	if (io->read32(io->context, cv_pad_definitions[pad].offset, &previous))
		goto unknown;
	next = (previous & ~(cv_pad_u32)CV_PAD_SELECTOR_MASK) | (cv_pad_u32)selector;
	if (io->write32(io->context, cv_pad_definitions[pad].offset, next))
		goto unknown;
	model->known_mask |= 1U << pad;
	model->last_selector[pad] = selector;
	return CV_PAD_OK;
unknown:
	/* A write error may be after the device saw it. Never guess restoration. */
	model->known_mask &= ~(1U << pad);
	model->faulted = true;
	return CV_PAD_FAULT;
}

int cv_pad_finish(struct cv_pad_model *model)
{
	if (!model)
		return CV_PAD_INVALID;
	if (!model->admitted)
		return CV_PAD_OWNERSHIP;
	if (model->owned_mask)
		return CV_PAD_BUSY;
	/* Fault remains latched; close does not certify hardware or allow re-admit. */
	model->admitted = false;
	return CV_PAD_OK;
}
