// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 D-Central Technologies
/* Unintegrated, explicit laboratory CV1835 eight-pad owner. */
#include <linux/err.h>
#include <linux/io.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/platform_device.h>
#include <linux/pinctrl/pinctrl.h>
#include <linux/pinctrl/pinmux.h>

#include "pad-lab-platform.h"

#if !IS_ENABLED(CONFIG_ARCH_CV183X)
#error "This isolated adapter requires the exact CV183X source boundary"
#endif

struct dcent_pads {
	struct mutex lock;
	void __iomem *base;
	struct pinctrl_dev *pinctrl;
	struct pinctrl_desc descriptor;
	struct cv_pad_model model;
	struct cv_pad_io io;
};

static const struct pinctrl_pin_desc dcent_pins[] = {
	PINCTRL_PIN(0, "UART2_RTS"), PINCTRL_PIN(1, "UART2_CTS"),
	PINCTRL_PIN(2, "SPI0_SDI"), PINCTRL_PIN(3, "SPI0_SDO"),
	PINCTRL_PIN(4, "SPI0_SCK"), PINCTRL_PIN(5, "SPI0_CS_X"),
	PINCTRL_PIN(6, "IIC2_SCL"), PINCTRL_PIN(7, "IIC2_SDA"),
};
static const unsigned int group_pins[CV_PAD_COUNT] = { 0, 1, 2, 3, 4, 5, 6, 7 };

static int as_errno(int result)
{
	switch (result) {
	case CV_PAD_OK: return 0;
	case CV_PAD_INVALID: return -EINVAL;
	case CV_PAD_UNSUPPORTED: return -EOPNOTSUPP;
	case CV_PAD_OWNERSHIP: return -EPERM;
	case CV_PAD_BUSY: return -EBUSY;
	default: return -EIO;
	}
}

static int dcent_read(void *context, unsigned int offset, cv_pad_u32 *value)
{
	struct dcent_pads *pads = context;

	*value = readl(pads->base + offset);
	return 0; /* readl/writel have no recoverable bus-error return value. */
}

static int dcent_write(void *context, unsigned int offset, cv_pad_u32 value)
{
	struct dcent_pads *pads = context;

	writel(value, pads->base + offset);
	return 0;
}

static int dcent_request(struct pinctrl_dev *pinctrl, unsigned int pin)
{
	struct dcent_pads *pads = pinctrl_dev_get_drvdata(pinctrl);
	int result;

	mutex_lock(&pads->lock);
	result = cv_pad_request(&pads->model, pin);
	mutex_unlock(&pads->lock);
	return as_errno(result);
}

static int dcent_free(struct pinctrl_dev *pinctrl, unsigned int pin)
{
	struct dcent_pads *pads = pinctrl_dev_get_drvdata(pinctrl);
	int result;

	mutex_lock(&pads->lock);
	result = cv_pad_free(&pads->model, pin);
	mutex_unlock(&pads->lock);
	if (result)
		pr_err("dcent CV1835 pad ownership release mismatch: %d\n", result);
	/* Free leaves the pad value unchanged; no unproven restoration recipe. */
	return as_errno(result);
}

static int dcent_groups_count(struct pinctrl_dev *pinctrl)
{
	return CV_PAD_COUNT;
}

static const char *dcent_group_name(struct pinctrl_dev *pinctrl, unsigned int group)
{
	return group < CV_PAD_COUNT ? cv_pad_definitions[group].name : NULL;
}

static int dcent_group_pins(struct pinctrl_dev *pinctrl, unsigned int group,
			    const unsigned int **pins, unsigned int *count)
{
	if (group >= CV_PAD_COUNT)
		return -EINVAL;
	*pins = &group_pins[group];
	*count = 1;
	return 0;
}

static int dcent_functions_count(struct pinctrl_dev *pinctrl)
{
	return CV_PAD_FUNCTIONS;
}

static const char *dcent_function_name(struct pinctrl_dev *pinctrl, unsigned int function)
{
	return function < CV_PAD_FUNCTIONS ? cv_pad_functions[function].name : NULL;
}

static int dcent_function_groups(struct pinctrl_dev *pinctrl, unsigned int function,
				 const char * const **groups, unsigned int *count)
{
	if (function >= CV_PAD_FUNCTIONS)
		return -EINVAL;
	*groups = cv_pad_functions[function].groups;
	*count = cv_pad_functions[function].count;
	return 0;
}

static int dcent_set_mux(struct pinctrl_dev *pinctrl, unsigned int function, unsigned int group)
{
	struct dcent_pads *pads = pinctrl_dev_get_drvdata(pinctrl);
	unsigned int selector;
	int result = cv_pad_function_selector(group, function, &selector);

	if (result)
		return as_errno(result);
	mutex_lock(&pads->lock);
	result = cv_pad_apply(&pads->model, &pads->io, group, selector);
	mutex_unlock(&pads->lock);
	return as_errno(result);
}

static int dcent_gpio_request(struct pinctrl_dev *pinctrl,
			      struct pinctrl_gpio_range *range, unsigned int pin)
{
	/* No qualified GPIO routing: do not fall back to mux request ownership. */
	return -EOPNOTSUPP;
}

static void dcent_gpio_free(struct pinctrl_dev *pinctrl,
			    struct pinctrl_gpio_range *range, unsigned int pin)
{
	/* A successful GPIO request is impossible in this scoped adapter. */
}

static int dcent_gpio_direction(struct pinctrl_dev *pinctrl,
				struct pinctrl_gpio_range *range, unsigned int pin, bool input)
{
	return -EOPNOTSUPP;
}

static const struct pinctrl_ops dcent_pinctrl_ops = {
	.get_groups_count = dcent_groups_count,
	.get_group_name = dcent_group_name,
	.get_group_pins = dcent_group_pins,
};
static const struct pinmux_ops dcent_pinmux_ops = {
	.request = dcent_request,
	.free = dcent_free,
	.get_functions_count = dcent_functions_count,
	.get_function_name = dcent_function_name,
	.get_function_groups = dcent_function_groups,
	.set_mux = dcent_set_mux,
	.gpio_request_enable = dcent_gpio_request,
	.gpio_disable_free = dcent_gpio_free,
	.gpio_set_direction = dcent_gpio_direction,
	.strict = true,
};

static int dcent_probe(struct platform_device *device)
{
	const struct dcent_cv1835_pad_lab_data *lab = dev_get_platdata(&device->dev);
	struct dcent_pads *pads;
	struct resource *resource;
	int result;

	if (!lab || device->dev.of_node ||
	    lab->contract_version != DCENT_CV1835_PAD_LAB_CONTRACT ||
	    !lab->consumer_lifetime_quiescence_managed)
		return -ENODEV;
	pads = devm_kzalloc(&device->dev, sizeof(*pads), GFP_KERNEL);
	if (!pads)
		return -ENOMEM;
	result = cv_pad_admit(&pads->model, &lab->claim);
	if (result)
		return as_errno(result);
	resource = platform_get_resource(device, IORESOURCE_MEM, 0);
	if (!resource || resource->start != CV_PAD_BASE || resource_size(resource) != CV_PAD_WINDOW)
		return -EINVAL;
	pads->base = devm_ioremap_resource(&device->dev, resource);
	if (IS_ERR(pads->base))
		return PTR_ERR(pads->base);
	mutex_init(&pads->lock);
	pads->io = (struct cv_pad_io){ pads, dcent_read, dcent_write };
	pads->descriptor.name = dev_name(&device->dev);
	pads->descriptor.pins = dcent_pins;
	pads->descriptor.npins = ARRAY_SIZE(dcent_pins);
	pads->descriptor.pctlops = &dcent_pinctrl_ops;
	pads->descriptor.pmxops = &dcent_pinmux_ops;
	pads->descriptor.owner = THIS_MODULE;
	platform_set_drvdata(device, pads);
	result = pinctrl_register_and_init(&pads->descriptor, &device->dev, pads, &pads->pinctrl);
	if (result)
		return result;
	/* This exact core frees the controller if enable fails. Do not unregister twice. */
	return pinctrl_enable(pads->pinctrl);
}

static int dcent_remove(struct platform_device *device)
{
	struct dcent_pads *pads = platform_get_drvdata(device);
	int result;

	/* Lab creator must release consumers before deleting the platform device.
	 * pinctrl_unregister is void and has no busy veto in the pinned core.
	 */
	pinctrl_unregister(pads->pinctrl);
	mutex_lock(&pads->lock);
	result = cv_pad_finish(&pads->model);
	mutex_unlock(&pads->lock);
	if (result)
		dev_err(&device->dev, "lab creator violated pad consumer lifetime contract: %d\n", result);
	return 0;
}

static int dcent_suspend(struct device *device)
{
	return -EOPNOTSUPP; /* No qualified retention/restore protocol. */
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
		.name = "dcent-cv1835-pinctrl-lab",
		.suppress_bind_attrs = true,
		.pm = &dcent_pm,
	},
};
module_platform_driver(dcent_driver);
MODULE_DESCRIPTION("Unintegrated CV1835 eight-pad laboratory pinctrl owner");
MODULE_AUTHOR("D-Central Technologies");
MODULE_LICENSE("GPL");
