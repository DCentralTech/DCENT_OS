// SPDX-License-Identifier: GPL-2.0-only
/*
 * dcent_axg_tach.c — Optional IRQ-driven 4-fan tachometer for Amlogic A113D (AXG)
 *
 * Captures falling-edge tachometer pulses (2 pulses/rev standard Antminer PWM
 * fans) using kernel GPIO IRQs + monotonic ktime_get_ns() timestamps and exports
 * a 4-fan RPM snapshot via /sys/class/misc/dcent_axg_tach/rpm.
 *
 * Zero RPM is reported whenever no pulse has arrived within STALE_NS (1.5 s) so
 * stalled fans are never masked by stale periods.
 */

#include <linux/device.h>
#include <linux/fs.h>
#include <linux/gpio/consumer.h>
#include <linux/interrupt.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/math64.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/spinlock.h>

#define DCENT_AXG_FAN_COUNT       4
#define DCENT_AXG_PULSES_PER_REV  2ULL
#define DCENT_AXG_STALE_NS        1500000000ULL /* 1.5 s -> report 0 RPM */
#define DCENT_AXG_MIN_PERIOD_NS   2000000ULL    /* 15,000 RPM plausibility floor */

struct dcent_tach_channel {
	struct gpio_desc *gpiod;
	int irq;
	spinlock_t lock;
	u64 last_edge_ns;
	u64 last_period_ns;
};

struct dcent_axg_tach {
	struct dcent_tach_channel ch[DCENT_AXG_FAN_COUNT];
	struct miscdevice miscdev;
};

static irqreturn_t dcent_tach_irq(int irq, void *data)
{
	struct dcent_tach_channel *ch = data;
	unsigned long flags;
	u64 now = ktime_get_ns();

	spin_lock_irqsave(&ch->lock, flags);
	if (ch->last_edge_ns != 0 && now > ch->last_edge_ns) {
		u64 delta = now - ch->last_edge_ns;
		if (delta >= DCENT_AXG_MIN_PERIOD_NS)
			ch->last_period_ns = delta;
	}
	ch->last_edge_ns = now;
	spin_unlock_irqrestore(&ch->lock, flags);
	return IRQ_HANDLED;
}

static u32 dcent_tach_compute_rpm(struct dcent_tach_channel *ch, u64 now_ns)
{
	unsigned long flags;
	u64 last_edge;
	u64 period;

	spin_lock_irqsave(&ch->lock, flags);
	last_edge = ch->last_edge_ns;
	period = ch->last_period_ns;
	spin_unlock_irqrestore(&ch->lock, flags);

	if (last_edge == 0 || period < DCENT_AXG_MIN_PERIOD_NS)
		return 0;
	if (now_ns > last_edge && (now_ns - last_edge) > DCENT_AXG_STALE_NS)
		return 0;

	/* RPM = 60e9 / (period_ns * pulses_per_rev) */
	return (u32)div64_u64(60000000000ULL, period * DCENT_AXG_PULSES_PER_REV);
}

static ssize_t rpm_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct miscdevice *misc = dev_get_drvdata(dev);
	struct dcent_axg_tach *tach =
		container_of(misc, struct dcent_axg_tach, miscdev);
	u64 now = ktime_get_ns();
	u32 rpm[DCENT_AXG_FAN_COUNT];
	int i;

	for (i = 0; i < DCENT_AXG_FAN_COUNT; i++)
		rpm[i] = dcent_tach_compute_rpm(&tach->ch[i], now);

	return scnprintf(buf, PAGE_SIZE, "%u %u %u %u\n",
			 rpm[0], rpm[1], rpm[2], rpm[3]);
}
static DEVICE_ATTR_RO(rpm);

static struct attribute *dcent_tach_attrs[] = {
	&dev_attr_rpm.attr,
	NULL,
};
ATTRIBUTE_GROUPS(dcent_tach);

static const struct file_operations dcent_tach_fops = {
	.owner = THIS_MODULE,
};

static void dcent_axg_tach_misc_deregister(void *data)
{
	misc_deregister(data);
}

static int dcent_axg_tach_probe(struct platform_device *pdev)
{
	struct dcent_axg_tach *tach;
	int i, ret;

	tach = devm_kzalloc(&pdev->dev, sizeof(*tach), GFP_KERNEL);
	if (!tach)
		return -ENOMEM;

	for (i = 0; i < DCENT_AXG_FAN_COUNT; i++) {
		spin_lock_init(&tach->ch[i].lock);
		tach->ch[i].gpiod = devm_gpiod_get_index(&pdev->dev, "tach", i, GPIOD_IN);
		if (IS_ERR(tach->ch[i].gpiod))
			return PTR_ERR(tach->ch[i].gpiod);

		tach->ch[i].irq = gpiod_to_irq(tach->ch[i].gpiod);
		if (tach->ch[i].irq < 0)
			return tach->ch[i].irq;

		ret = devm_request_irq(&pdev->dev, tach->ch[i].irq,
				       dcent_tach_irq, IRQF_TRIGGER_FALLING,
				       "dcent_axg_tach", &tach->ch[i]);
		if (ret)
			return ret;
	}

	tach->miscdev.minor = MISC_DYNAMIC_MINOR;
	tach->miscdev.name = "dcent_axg_tach";
	tach->miscdev.parent = &pdev->dev;
	tach->miscdev.fops = &dcent_tach_fops;
	tach->miscdev.groups = dcent_tach_groups;

	ret = misc_register(&tach->miscdev);
	if (ret)
		return ret;

	return devm_add_action_or_reset(&pdev->dev,
					dcent_axg_tach_misc_deregister,
					&tach->miscdev);
}

static const struct of_device_id dcent_axg_tach_of_match[] = {
	{ .compatible = "dcentos,amlogic-axg-tach" },
	{ /* sentinel */ }
};
MODULE_DEVICE_TABLE(of, dcent_axg_tach_of_match);

static struct platform_driver dcent_axg_tach_driver = {
	.probe = dcent_axg_tach_probe,
	.driver = {
		.name = "dcent_axg_tach",
		.of_match_table = dcent_axg_tach_of_match,
	},
};
module_platform_driver(dcent_axg_tach_driver);

MODULE_AUTHOR("DCENT_OS Contributors");
MODULE_DESCRIPTION("Optional IRQ-driven 4-fan tachometer for Amlogic A113D (AXG)");
MODULE_LICENSE("GPL v2");
