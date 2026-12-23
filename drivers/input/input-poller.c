// SPDX-License-Identifier: GPL-2.0-only
/*
 * Support for polling mode for input devices.
 */

#include <linux/device.h>
#include <linux/export.h>
#include <linux/input.h>
#include <linux/jiffies.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/types.h>
#include <linux/workqueue.h>
#include "input-poller.h"

struct input_dev_poller {
	void (*poll)(struct input_dev *dev);

	unsigned int poll_interval; /* msec */
	unsigned int poll_interval_max; /* msec */
	unsigned int poll_interval_min; /* msec */

	struct input_dev *_Unchecked input;
	struct delayed_work work;
};

static inline void input_dev_poller_call_poll(struct input_dev_poller *poller)
{
	__unsafe { poller->poll(poller->input); }
}

__unsafe static void input_dev_poller_queue_work(struct input_dev_poller *poller)
{
	unsigned long delay;

	delay = msecs_to_jiffies(poller->poll_interval);
	if (delay >= HZ)
		delay = round_jiffies_relative(delay);

	queue_delayed_work(__safec_wq_nonnull(system_freezable_wq), &poller->work, delay);
}

__unsafe static __always_inline struct input_dev_poller *
work_to_poller(struct work_struct *work)
{
	return container_of(work, struct input_dev_poller, work.work);
}

__unsafe static __always_inline struct device *
input_poller_msg_dev(struct input_dev *dev)
{
	return dev->dev.parent ?: &dev->dev;
}

static __always_inline struct input_dev_poller *__safec_nullable
input_poller_get(struct input_dev *dev)
{
	__unsafe { return dev->poller; }
}

__unsafe static __always_inline struct input_dev_poller *__single _Owned __safec_nullable
input_poller_alloc(void)
{
	return kcalloc(1, sizeof(struct input_dev_poller), GFP_KERNEL);
}

__unsafe static __always_inline void
input_poller_attach(struct input_dev *dev, struct input_dev_poller *__single _Owned poller)
{
	poller->input = dev;
	dev->poller = poller;
}

__unsafe static __always_inline struct input_dev *
dev_to_input(struct device *dev)
{
	return to_input_dev(dev);
}

__unsafe static __always_inline struct input_dev *
kobj_to_input(struct kobject *kobj)
{
	return to_input_dev(kobj_to_dev(kobj));
}

static void input_dev_poller_work(struct work_struct *work)
{
	struct input_dev_poller *poller = work_to_poller(work);

	input_dev_poller_call_poll(poller);
	input_dev_poller_queue_work(poller);
}

void input_dev_poller_finalize(struct input_dev_poller *poller)
{
	if (!poller->poll_interval)
		poller->poll_interval = 500;
	if (!poller->poll_interval_max)
		poller->poll_interval_max = poller->poll_interval;
}

void input_dev_poller_start(struct input_dev_poller *poller)
{
	/* Only start polling if polling is enabled */
	if (poller->poll_interval > 0) {
		input_dev_poller_call_poll(poller);
		input_dev_poller_queue_work(poller);
	}
}

void input_dev_poller_stop(struct input_dev_poller *poller)
{
	cancel_delayed_work_sync(&poller->work);
}

__unsafe static __always_inline void
input_poller_err(struct input_dev *dev, const char *__null_terminated msg)
{
	dev_err(dev->dev.parent ?: &dev->dev, "%s\n", msg);
}

__unsafe static __always_inline void
input_poller_err_alloc(struct input_dev *dev, const char *__null_terminated func)
{
	dev_err(dev->dev.parent ?: &dev->dev,
		"%s: unable to allocate poller structure\n", func);
}

int input_setup_polling(struct input_dev *dev,
			void (*poll_fn)(struct input_dev *dev))
{
	struct input_dev_poller *__single _Owned poller;

	poller = input_poller_alloc();
	if (!poller) {
		/*
		 * We want to show message even though kzalloc() may have
		 * printed backtrace as knowing what instance of input
		 * device we were dealing with is helpful.
		 */
		input_poller_err_alloc(dev, (const char *__null_terminated)__func__);
		return -ENOMEM;
	}

	INIT_DELAYED_WORK(&poller->work, input_dev_poller_work);
	poller->poll = poll_fn;

	input_poller_attach(dev, poller);
	return 0;
}
EXPORT_SYMBOL(input_setup_polling);

static bool input_dev_ensure_poller(struct input_dev *dev)
{
	if (!input_poller_get(dev)) {
		input_poller_err(dev, "poller structure has not been set up");
		return false;
	}

	return true;
}

void input_set_poll_interval(struct input_dev *dev, unsigned int interval)
{
	if (input_dev_ensure_poller(dev)) {
		struct input_dev_poller *poller = input_poller_get(dev);

		if (poller)
			poller->poll_interval = interval;
	}
}
EXPORT_SYMBOL(input_set_poll_interval);

void input_set_min_poll_interval(struct input_dev *dev, unsigned int interval)
{
	if (input_dev_ensure_poller(dev)) {
		struct input_dev_poller *poller = input_poller_get(dev);

		if (poller)
			poller->poll_interval_min = interval;
	}
}
EXPORT_SYMBOL(input_set_min_poll_interval);

void input_set_max_poll_interval(struct input_dev *dev, unsigned int interval)
{
	if (input_dev_ensure_poller(dev)) {
		struct input_dev_poller *poller = input_poller_get(dev);

		if (poller)
			poller->poll_interval_max = interval;
	}
}
EXPORT_SYMBOL(input_set_max_poll_interval);

int input_get_poll_interval(struct input_dev *dev)
{
	struct input_dev_poller *poller = input_poller_get(dev);

	if (!poller)
		return -EINVAL;

	return poller->poll_interval;
}
EXPORT_SYMBOL(input_get_poll_interval);

/* SYSFS interface */

static ssize_t input_dev_get_poll_interval(struct device *dev,
					   struct device_attribute *attr,
					   char *buf)
{
	struct input_dev *input = dev_to_input(dev);
	struct input_dev_poller *poller = input_poller_get(input);

	if (!poller)
		return -ENODEV;

	return sprintf(buf, "%d\n", poller->poll_interval);
}

static ssize_t input_dev_set_poll_interval(struct device *dev,
					   struct device_attribute *attr,
					   const char *buf, size_t count)
{
	struct input_dev *input = dev_to_input(dev);
	struct input_dev_poller *poller = input_poller_get(input);
	unsigned int interval;
	int err;

	if (!poller)
		return -ENODEV;

	err = kstrtouint(buf, 0, &interval);
	if (err)
		return err;

	if (interval < poller->poll_interval_min)
		return -EINVAL;

	if (interval > poller->poll_interval_max)
		return -EINVAL;

	mutex_lock(&input->mutex);

	poller = input_poller_get(input);
	if (poller) {
		poller->poll_interval = interval;

		if (input_device_enabled(input)) {
			poller = input_poller_get(input);
			if (poller) {
				cancel_delayed_work_sync(&poller->work);
				if (poller->poll_interval > 0)
					input_dev_poller_queue_work(poller);
			}
		}
	}

	mutex_unlock(&input->mutex);

	return count;
}

__unsafe static DEVICE_ATTR(poll, 0644,
			    input_dev_get_poll_interval,
			    input_dev_set_poll_interval);

static ssize_t input_dev_get_poll_max(struct device *dev,
				      struct device_attribute *attr, char *buf)
{
	struct input_dev *input = dev_to_input(dev);
	struct input_dev_poller *poller = input_poller_get(input);

	if (!poller)
		return -ENODEV;

	return sprintf(buf, "%d\n", poller->poll_interval_max);
}

__unsafe static DEVICE_ATTR(max, 0444, input_dev_get_poll_max, NULL);

static ssize_t input_dev_get_poll_min(struct device *dev,
				     struct device_attribute *attr, char *buf)
{
	struct input_dev *input = dev_to_input(dev);
	struct input_dev_poller *poller = input_poller_get(input);

	if (!poller)
		return -ENODEV;

	return sprintf(buf, "%d\n", poller->poll_interval_min);
}

__unsafe static DEVICE_ATTR(min, 0444, input_dev_get_poll_min, NULL);

static umode_t input_poller_attrs_visible(struct kobject *kobj,
					  struct attribute *attr, int n)
{
	struct input_dev *input = kobj_to_input(kobj);

	return input_poller_get(input) ? attr->mode : 0;
}

static const struct {
	const struct attribute *_Unchecked __safec_nullable attrs[4];
} input_poller_attrs_box = {
	.attrs = {
		&dev_attr_poll.attr,
		&dev_attr_max.attr,
		&dev_attr_min.attr,
		NULL
	}
};

struct attribute_group input_poller_attribute_group = {
	.is_visible	= input_poller_attrs_visible,
	.attrs_const	= input_poller_attrs_box.attrs,
};
