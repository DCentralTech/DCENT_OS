// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 D-Central Technologies
/* Unintegrated CV1835 laboratory adapter; no automatic hardware binding. */
#include <linux/clk.h>
#include <linux/err.h>
#include <linux/io.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/platform_device.h>
#include <linux/pwm.h>

#include "pwm-lab-platform.h"

#if !IS_ENABLED(CONFIG_ARCH_CV183X)
#error "This isolated adapter is scoped to ARCH_CV183X"
#endif

struct dcent_pwm {
	struct pwm_chip chip;
	struct mutex lock;
	void __iomem *base;
	struct clk *clock;
	struct cv_pwm_model model;
	struct cv_pwm_io io;
};

static int as_errno(int result)
{
	switch (result) {
	case CV_PWM_OK: return 0;
	case CV_PWM_INVALID: return -EINVAL;
	case CV_PWM_UNSUPPORTED: return -EOPNOTSUPP;
	case CV_PWM_RANGE: return -ERANGE;
	case CV_PWM_OWNERSHIP: return -EPERM;
	default: return -EIO;
	}
}

static int dcent_write(void *context, unsigned int offset, cv_pwm_u32 value)
{
	struct dcent_pwm *controller = context;

	/* No readback, guessed +0x44 semantics, or relaxed ordering. */
	writel(value, controller->base + offset);
	return 0; /* writel has no recoverable bus-error return value. */
}

static int dcent_apply(struct pwm_chip *chip, struct pwm_device *pwm,
		       const struct pwm_state *state)
{
	struct dcent_pwm *controller = container_of(chip, struct dcent_pwm, chip);
	struct cv_pwm_request request = {
		.channel = pwm->hwpwm,
		.period_ns = state->period,
		.duty_ns = state->duty_cycle,
		.polarity = state->polarity,
		.enabled = state->enabled,
	};
	int result;

	mutex_lock(&controller->lock);
	request.rate_hz = clk_get_rate(controller->clock);
	result = cv_pwm_model_apply(&controller->model, &controller->io, &request);
	mutex_unlock(&controller->lock);
	return as_errno(result);
}

static int dcent_request(struct pwm_chip *chip, struct pwm_device *pwm)
{
	struct dcent_pwm *controller = container_of(chip, struct dcent_pwm, chip);
	struct cv_pwm_snapshot snapshot;
	int result;

	mutex_lock(&controller->lock);
	result = cv_pwm_model_snapshot(&controller->model, pwm->hwpwm, &snapshot);
	mutex_unlock(&controller->lock);
	return as_errno(result);
}

static void dcent_get_state(struct pwm_chip *chip, struct pwm_device *pwm,
			    struct pwm_state *state)
{
	struct dcent_pwm *controller = container_of(chip, struct dcent_pwm, chip);
	struct cv_pwm_snapshot snapshot;
	int result;

	mutex_lock(&controller->lock);
	result = cv_pwm_model_snapshot(&controller->model, pwm->hwpwm, &snapshot);
	if (!result) {
		/* Owned software state, not undocumented register readback. */
		state->period = snapshot.period_ns;
		state->duty_cycle = snapshot.duty_ns;
		state->enabled = snapshot.enabled;
		state->polarity = PWM_POLARITY_NORMAL;
	}
	mutex_unlock(&controller->lock);
	if (result)
		dev_err(chip->dev, "lab PWM state is unknown: %d\n", result);
}

static void dcent_free(struct pwm_chip *chip, struct pwm_device *pwm)
{
	struct dcent_pwm *controller = container_of(chip, struct dcent_pwm, chip);
	int result;

	mutex_lock(&controller->lock);
	result = cv_pwm_model_disable(&controller->model, &controller->io, pwm->hwpwm);
	mutex_unlock(&controller->lock);
	if (result)
		dev_err(chip->dev, "lab PWM free could not establish inactive state: %d\n", result);
}

static int dcent_capture(struct pwm_chip *chip, struct pwm_device *pwm,
			 struct pwm_capture *result, unsigned long timeout)
{
	/* Capture would diverge OE/R44 ownership. No measurement or mutation. */
	return as_errno(cv_pwm_model_capture());
}

static const struct pwm_ops dcent_ops = {
	.request = dcent_request,
	.free = dcent_free,
	.get_state = dcent_get_state,
	.apply = dcent_apply,
	.capture = dcent_capture,
	.owner = THIS_MODULE,
};

static int dcent_probe(struct platform_device *device)
{
	const struct dcent_cv183x_pwm_lab_data *lab = dev_get_platdata(&device->dev);
	struct dcent_pwm *controller;
	struct resource *resource;
	int result;

	/* No compatible string, module parameter or board-number inference. */
	if (!lab || lab->contract_version != DCENT_CV183X_PWM_LAB_CONTRACT ||
	    !lab->cv1835_resource_verified)
		return -ENODEV;
	controller = devm_kzalloc(&device->dev, sizeof(*controller), GFP_KERNEL);
	if (!controller)
		return -ENOMEM;
	result = cv_pwm_model_admit(&controller->model, &lab->initial_state);
	if (result)
		return as_errno(result);
	resource = platform_get_resource(device, IORESOURCE_MEM, 0);
	if (!resource || resource_size(resource) < CV_PWM_OE + sizeof(u32))
		return -EINVAL;
	controller->base = devm_ioremap_resource(&device->dev, resource);
	if (IS_ERR(controller->base))
		return PTR_ERR(controller->base);
	controller->clock = devm_clk_get(&device->dev, NULL);
	if (IS_ERR(controller->clock))
		return PTR_ERR(controller->clock);
	result = clk_rate_exclusive_get(controller->clock);
	if (result)
		return result;
	result = clk_prepare_enable(controller->clock);
	if (result)
		goto put_exclusive;
	if (!clk_get_rate(controller->clock)) {
		result = -ERANGE;
		goto disable_clock;
	}
	mutex_init(&controller->lock);
	controller->io.context = controller;
	controller->io.write32 = dcent_write;
	controller->chip.dev = &device->dev;
	controller->chip.ops = &dcent_ops;
	controller->chip.base = -1;
	controller->chip.npwm = CV_PWM_CHANNELS;
	platform_set_drvdata(device, controller);
	result = pwmchip_add(&controller->chip);
	if (!result)
		return 0;
disable_clock:
	clk_disable_unprepare(controller->clock);
put_exclusive:
	clk_rate_exclusive_put(controller->clock);
	return result;
}

static int quiesce(struct dcent_pwm *controller)
{
	unsigned int channel;
	int result = CV_PWM_OK;

	mutex_lock(&controller->lock);
	for (channel = 0; channel < CV_PWM_CHANNELS && !result; channel++)
		result = cv_pwm_model_disable(&controller->model, &controller->io, channel);
	if (!result)
		result = cv_pwm_model_release(&controller->model);
	mutex_unlock(&controller->lock);
	return as_errno(result);
}

static int dcent_remove(struct platform_device *device)
{
	struct dcent_pwm *controller = platform_get_drvdata(device);
	int result = pwmchip_remove(&controller->chip);

	if (result)
		return result;
	result = quiesce(controller);
	if (result)
		dev_err(&device->dev, "lab PWM teardown state is unknown: %d\n", result);
	clk_disable_unprepare(controller->clock);
	clk_rate_exclusive_put(controller->clock);
	/* The chip is already unregistered. Complete resource teardown once. */
	return 0;
}

static int dcent_suspend(struct device *device)
{
	/* No proven register retention/restore contract. Refuse system sleep. */
	return -EOPNOTSUPP;
}

static const struct dev_pm_ops dcent_pm = {
	.suspend = dcent_suspend,
	.freeze = dcent_suspend,
	.poweroff = dcent_suspend,
};

static struct platform_driver dcent_driver = {
	.probe = dcent_probe,
	.remove = dcent_remove,
	.driver = {
		.name = "dcent-cv183x-pwm-lab",
		.pm = &dcent_pm,
	},
};
module_platform_driver(dcent_driver);
MODULE_DESCRIPTION("Unintegrated CV1835 PWM laboratory provider; explicit platform-data ownership required");
MODULE_AUTHOR("D-Central Technologies");
MODULE_LICENSE("GPL");
