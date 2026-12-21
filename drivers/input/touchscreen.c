// SPDX-License-Identifier: GPL-2.0-only
/*
 *  Generic helper functions for touchscreens and other two-dimensional
 *  pointing devices
 *
 *  Copyright (c) 2014 Sebastian Reichel <sre@kernel.org>
 */

#include <linux/export.h>
#include <linux/property.h>
#include <linux/input.h>
#include <linux/input/mt.h>
#include <linux/input/touchscreen.h>
#include <linux/module.h>

static bool touchscreen_get_prop_u32(struct device *dev,
				     const char *property,
				     unsigned int default_value,
				     unsigned int *value)
{
	u32 val;
	int error;

	error = device_property_read_u32(dev, property, &val);
	if (error) {
		*value = default_value;
		return false;
	}

	*value = val;
	return true;
}

static __always_inline struct input_absinfo *__safec_counted_by_or_null(ABS_CNT) __safec_nullable
touchscreen_absinfo(struct input_dev *dev)
{
	__unsafe { return dev->absinfo; }
}

__unsafe static __always_inline struct device *__safec_nullable
touchscreen_input_parent(struct input_dev *input)
{
	return input->dev.parent;
}

__unsafe static __always_inline void
touchscreen_warn_axis(struct input_dev *dev, unsigned long axis)
{
	dev_warn(&dev->dev,
		 "Parameters are specified but the axis %lu is not set up\n",
		 axis);
}

static void touchscreen_set_params(struct input_dev *dev,
				   unsigned long axis,
				   int min, int max, int fuzz)
{
	struct input_absinfo *__safec_counted_by_or_null(ABS_CNT) __safec_nullable dev_absinfo =
		touchscreen_absinfo(dev);
	struct input_absinfo *absinfo;

	if (!test_bit(axis, dev->absbit) || !dev_absinfo) {
		touchscreen_warn_axis(dev, axis);
		return;
	}

	absinfo = &dev_absinfo[axis];
	absinfo->minimum = min;
	absinfo->maximum = max;
	absinfo->fuzz = fuzz;
}

/**
 * touchscreen_parse_properties - parse common touchscreen properties
 * @input: input device that should be parsed
 * @multitouch: specifies whether parsed properties should be applied to
 *	single-touch or multi-touch axes
 * @prop: pointer to a struct touchscreen_properties into which to store
 *	axis swap and invert info for use with touchscreen_report_x_y();
 *	or %NULL
 *
 * This function parses common properties for touchscreens and sets up the
 * input device accordingly. The function keeps previously set up default
 * values if no value is specified.
 */
__unsafe static __always_inline void
touchscreen_invert_axis(struct input_dev *input, unsigned int axis)
{
	struct input_absinfo *absinfo = &input->absinfo[axis];

	absinfo->maximum -= absinfo->minimum;
	absinfo->minimum = 0;
}

static __always_inline void
touchscreen_swap_axes(struct input_dev *input, unsigned int axis_x,
		      unsigned int axis_y)
{
	__unsafe { swap(input->absinfo[axis_x], input->absinfo[axis_y]); }
}

void touchscreen_parse_properties(struct input_dev *input, bool multitouch,
				  struct touchscreen_properties *prop)
{
	struct device *dev;
	struct input_absinfo *absinfo;
	unsigned int axis, axis_x, axis_y;
	unsigned int minimum, maximum, fuzz;
	bool data_present;
	int def_val;

	if (!touchscreen_input_parent(input))
		return;

	input_alloc_absinfo(input);
	if (!input->absinfo)
		return;

	axis_x = multitouch ? ABS_MT_POSITION_X : ABS_X;
	axis_y = multitouch ? ABS_MT_POSITION_Y : ABS_Y;

	def_val = input_abs_get_min(input, axis_x);
	dev = touchscreen_input_parent(input);
	if (!dev)
		return;
	data_present = touchscreen_get_prop_u32(dev, "touchscreen-min-x",
						def_val, &minimum);
	def_val = input_abs_get_max(input, axis_x) + 1;
	dev = touchscreen_input_parent(input);
	if (!dev)
		return;
	data_present |= touchscreen_get_prop_u32(dev, "touchscreen-size-x",
						 def_val, &maximum);
	def_val = input_abs_get_fuzz(input, axis_x);
	dev = touchscreen_input_parent(input);
	if (!dev)
		return;
	data_present |= touchscreen_get_prop_u32(dev, "touchscreen-fuzz-x",
						 def_val, &fuzz);
	if (data_present)
		touchscreen_set_params(input, axis_x, minimum, maximum - 1, fuzz);

	def_val = input_abs_get_min(input, axis_y);
	dev = touchscreen_input_parent(input);
	if (!dev)
		return;
	data_present = touchscreen_get_prop_u32(dev, "touchscreen-min-y",
						def_val, &minimum);
	def_val = input_abs_get_max(input, axis_y) + 1;
	dev = touchscreen_input_parent(input);
	if (!dev)
		return;
	data_present |= touchscreen_get_prop_u32(dev, "touchscreen-size-y",
						 def_val, &maximum);
	def_val = input_abs_get_fuzz(input, axis_y);
	dev = touchscreen_input_parent(input);
	if (!dev)
		return;
	data_present |= touchscreen_get_prop_u32(dev, "touchscreen-fuzz-y",
						 def_val, &fuzz);
	if (data_present)
		touchscreen_set_params(input, axis_y, minimum, maximum - 1, fuzz);

	axis = multitouch ? ABS_MT_PRESSURE : ABS_PRESSURE;
	def_val = input_abs_get_max(input, axis);
	dev = touchscreen_input_parent(input);
	if (!dev)
		return;
	data_present = touchscreen_get_prop_u32(dev,
						"touchscreen-max-pressure",
						def_val, &maximum);
	def_val = input_abs_get_fuzz(input, axis);
	dev = touchscreen_input_parent(input);
	if (!dev)
		return;
	data_present |= touchscreen_get_prop_u32(dev,
						 "touchscreen-fuzz-pressure",
						 def_val, &fuzz);
	if (data_present)
		touchscreen_set_params(input, axis, 0, maximum, fuzz);

	if (!prop)
		return;

	prop->max_x = input_abs_get_max(input, axis_x);
	prop->max_y = input_abs_get_max(input, axis_y);

	dev = touchscreen_input_parent(input);
	if (!dev)
		return;
	prop->invert_x =
		device_property_read_bool(dev, "touchscreen-inverted-x");
	prop->invert_y =
		device_property_read_bool(dev, "touchscreen-inverted-y");
	prop->swap_x_y =
		device_property_read_bool(dev, "touchscreen-swapped-x-y");

	if (prop->invert_x)
		touchscreen_invert_axis(input, axis_x);
	if (prop->invert_y)
		touchscreen_invert_axis(input, axis_y);
	if (prop->swap_x_y)
		touchscreen_swap_axes(input, axis_x, axis_y);
}
EXPORT_SYMBOL(touchscreen_parse_properties);

static void
touchscreen_apply_prop_to_x_y(const struct touchscreen_properties *prop,
			      unsigned int *x, unsigned int *y)
{
	if (prop->invert_x)
		*x = prop->max_x - *x;

	if (prop->invert_y)
		*y = prop->max_y - *y;

	if (prop->swap_x_y)
		swap(*x, *y);
}

/**
 * touchscreen_set_mt_pos - Set input_mt_pos coordinates
 * @pos: input_mt_pos to set coordinates of
 * @prop: pointer to a struct touchscreen_properties
 * @x: X coordinate to store in pos
 * @y: Y coordinate to store in pos
 *
 * Adjust the passed in x and y values applying any axis inversion and
 * swapping requested in the passed in touchscreen_properties and store
 * the result in a struct input_mt_pos.
 */
void touchscreen_set_mt_pos(struct input_mt_pos *pos,
			    const struct touchscreen_properties *prop,
			    unsigned int x, unsigned int y)
{
	touchscreen_apply_prop_to_x_y(prop, &x, &y);
	pos->x = x;
	pos->y = y;
}
EXPORT_SYMBOL(touchscreen_set_mt_pos);

/**
 * touchscreen_report_pos - Report touchscreen coordinates
 * @input: input_device to report coordinates for
 * @prop: pointer to a struct touchscreen_properties
 * @x: X coordinate to report
 * @y: Y coordinate to report
 * @multitouch: Report coordinates on single-touch or multi-touch axes
 *
 * Adjust the passed in x and y values applying any axis inversion and
 * swapping requested in the passed in touchscreen_properties and then
 * report the resulting coordinates on the input_dev's x and y axis.
 */
void touchscreen_report_pos(struct input_dev *input,
			    const struct touchscreen_properties *prop,
			    unsigned int x, unsigned int y,
			    bool multitouch)
{
	touchscreen_apply_prop_to_x_y(prop, &x, &y);
	input_report_abs(input, multitouch ? ABS_MT_POSITION_X : ABS_X, x);
	input_report_abs(input, multitouch ? ABS_MT_POSITION_Y : ABS_Y, y);
}
EXPORT_SYMBOL(touchscreen_report_pos);

MODULE_LICENSE("GPL v2");
MODULE_DESCRIPTION("Helper functions for touchscreens and other devices");
