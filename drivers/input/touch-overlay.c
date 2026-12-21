// SPDX-License-Identifier: GPL-2.0-only
/*
 *  Helper functions for overlay objects on touchscreens
 *
 *  Copyright (c) 2023 Javier Carrasco <javier.carrasco@wolfvision.net>
 */

#include <linux/export.h>
#include <linux/input.h>
#include <linux/input/mt.h>
#include <linux/input/touch-overlay.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/property.h>

struct touch_overlay_segment {
	struct list_head list;
	u32 x_origin;
	u32 y_origin;
	u32 x_size;
	u32 y_size;
	u32 key;
	bool has_key;
	bool pressed;
	int slot;
};

static int touch_overlay_get_segment(const struct fwnode_handle *segment_node,
				     struct touch_overlay_segment *segment,
				     bool *has_key)
{
	int error;

	error = fwnode_property_read_u32(segment_node, "x-origin",
					 &segment->x_origin);
	if (error)
		return error;

	error = fwnode_property_read_u32(segment_node, "y-origin",
					 &segment->y_origin);
	if (error)
		return error;

	error = fwnode_property_read_u32(segment_node, "x-size",
					 &segment->x_size);
	if (error)
		return error;

	error = fwnode_property_read_u32(segment_node, "y-size",
					 &segment->y_size);
	if (error)
		return error;

	error = fwnode_property_read_u32(segment_node, "linux,code",
					 &segment->key);
	if (!error)
		*has_key = true;
	else if (error != -EINVAL)
		return error;
	else
		*has_key = false;

	return 0;
}

/**
 * touch_overlay_map - map overlay objects from the device tree and set
 * key capabilities if buttons are defined.
 * @list: pointer to the list that will hold the segments
 * @input: pointer to the already allocated input_dev
 *
 * Returns 0 on success and error number otherwise.
 *
 * If buttons are defined, key capabilities are set accordingly.
 */
__unsafe static __always_inline struct device *__safec_nullable
touch_overlay_parent(struct input_dev *input)
{
	return input->dev.parent;
}

__unsafe static __always_inline struct touch_overlay_segment *
touch_overlay_seg(struct list_head *ptr)
{
	return list_entry(ptr, struct touch_overlay_segment, list);
}

static __always_inline struct input_mt *__safec_nullable
touch_overlay_mt(struct input_dev *input)
{
	__unsafe { return input->mt; }
}

static __always_inline struct list_head *
touch_overlay_next(struct list_head *p)
{
	__unsafe { return p->next; }
}

struct touch_overlay_parsed {
	u32 x_origin;
	u32 y_origin;
	u32 x_size;
	u32 y_size;
	u32 key;
	bool has_key;
};

struct touch_overlay_buf {
	size_t count;
	struct touch_overlay_parsed items[] __counted_by(count);
};

__unsafe static __always_inline struct touch_overlay_buf *__single _Owned __safec_nullable
touch_overlay_alloc_buf(size_t count)
{
	size_t sz = struct_size((struct touch_overlay_buf *)NULL, items, count);
	void *__single raw = kcalloc(1, sz, GFP_KERNEL);
	struct touch_overlay_buf *__bidi_indexable buf;

	if (!raw)
		return NULL;

	buf = __unsafe_forge_bidi_indexable(struct touch_overlay_buf *, raw, sz);
	buf->count = count;
	return buf;
}

__unsafe static __always_inline void
touch_overlay_free_buf(struct touch_overlay_buf *_Owned buf)
{
	kfree(buf);
}

static __always_inline void
touch_overlay_link_seg(struct touch_overlay_segment *segment,
		       struct list_head *list)
{
	list_add_tail(&segment->list, list);
}

__unsafe static __always_inline size_t
touch_overlay_count(struct fwnode_handle *overlay)
{
	struct fwnode_handle *fw_segment;
	size_t count = 0;

	fwnode_for_each_available_child_node(overlay, fw_segment)
		count++;

	return count;
}

__unsafe static __always_inline int
touch_overlay_collect(struct fwnode_handle *overlay,
		      struct touch_overlay_buf *buf)
{
	struct fwnode_handle *fw_segment;
	size_t idx = 0;
	int error;

	fwnode_for_each_available_child_node(overlay, fw_segment) {
		struct touch_overlay_segment parsed = {};
		bool has_key = false;

		error = touch_overlay_get_segment(fw_segment, &parsed, &has_key);
		if (error) {
			fwnode_handle_put(fw_segment);
			return error;
		}
		if (idx < buf->count) {
			buf->items[idx].x_origin = parsed.x_origin;
			buf->items[idx].y_origin = parsed.y_origin;
			buf->items[idx].x_size = parsed.x_size;
			buf->items[idx].y_size = parsed.y_size;
			buf->items[idx].key = parsed.key;
			buf->items[idx].has_key = has_key;
			idx++;
		}
	}

	return 0;
}

__unsafe static __always_inline struct touch_overlay_segment *__safec_nullable
touch_overlay_alloc_seg(struct device *dev)
{
	return devm_kzalloc(dev, sizeof(struct touch_overlay_segment), GFP_KERNEL);
}

int touch_overlay_map(struct list_head *list, struct input_dev *input)
{
	struct fwnode_handle *overlay;
	struct device *dev = touch_overlay_parent(input);
	struct touch_overlay_buf *_Owned buf;
	struct touch_overlay_segment *segment;
	size_t count;
	size_t idx;
	int error;

	if (!dev)
		return 0;

	overlay = device_get_named_child_node(dev, "touch-overlay");
	if (!overlay)
		return 0;

	count = touch_overlay_count(overlay);
	if (!count) {
		fwnode_handle_put(overlay);
		return 0;
	}

	buf = touch_overlay_alloc_buf(count);
	if (!buf) {
		fwnode_handle_put(overlay);
		return -ENOMEM;
	}

	error = touch_overlay_collect(overlay, buf);
	fwnode_handle_put(overlay);
	if (error) {
		touch_overlay_free_buf(buf);
		return error;
	}

	for (idx = 0; idx < buf->count; idx++) {
		if (buf->items[idx].has_key)
			input_set_capability(input, EV_KEY, buf->items[idx].key);

		dev = touch_overlay_parent(input);
		if (!dev) {
			touch_overlay_free_buf(buf);
			return -ENODEV;
		}

		segment = touch_overlay_alloc_seg(dev);
		if (!segment) {
			touch_overlay_free_buf(buf);
			return -ENOMEM;
		}
		segment->x_origin = buf->items[idx].x_origin;
		segment->y_origin = buf->items[idx].y_origin;
		segment->x_size = buf->items[idx].x_size;
		segment->y_size = buf->items[idx].y_size;
		segment->key = buf->items[idx].key;
		segment->has_key = buf->items[idx].has_key;
		touch_overlay_link_seg(segment, list);
	}

	touch_overlay_free_buf(buf);
	return 0;
}
EXPORT_SYMBOL(touch_overlay_map);

/**
 * touch_overlay_get_touchscreen_abs - get abs size from the touchscreen area.
 * @list: pointer to the list that holds the segments
 * @x: horizontal abs
 * @y: vertical abs
 */
void touch_overlay_get_touchscreen_abs(struct list_head *list, u16 *x, u16 *y)
{
	struct touch_overlay_segment *segment;
	struct list_head *ptr;

	for (ptr = touch_overlay_next(list); ptr != list;
	     ptr = touch_overlay_next(ptr)) {
		segment = touch_overlay_seg(ptr);
		if (!segment->key) {
			*x = segment->x_size - 1;
			*y = segment->y_size - 1;
			break;
		}
	}
}
EXPORT_SYMBOL(touch_overlay_get_touchscreen_abs);

static bool touch_overlay_segment_event(struct touch_overlay_segment *seg,
					struct input_mt_pos *pos)
{
	if (pos->x >= seg->x_origin && pos->x < (seg->x_origin + seg->x_size) &&
	    pos->y >= seg->y_origin && pos->y < (seg->y_origin + seg->y_size))
		return true;

	return false;
}

/**
 * touch_overlay_mapped_touchscreen - check if a touchscreen area is mapped
 * @list: pointer to the list that holds the segments
 *
 * Returns true if a touchscreen area is mapped or false otherwise.
 */
bool touch_overlay_mapped_touchscreen(struct list_head *list)
{
	struct touch_overlay_segment *segment;
	struct list_head *ptr;

	for (ptr = touch_overlay_next(list); ptr != list;
	     ptr = touch_overlay_next(ptr)) {
		segment = touch_overlay_seg(ptr);
		if (!segment->key)
			return true;
	}

	return false;
}
EXPORT_SYMBOL(touch_overlay_mapped_touchscreen);

static bool touch_overlay_event_on_ts(struct list_head *list,
				      struct input_mt_pos *pos)
{
	struct touch_overlay_segment *segment;
	struct list_head *ptr;

	for (ptr = touch_overlay_next(list); ptr != list;
	     ptr = touch_overlay_next(ptr)) {
		segment = touch_overlay_seg(ptr);
		if (segment->key)
			continue;

		if (touch_overlay_segment_event(segment, pos)) {
			pos->x -= segment->x_origin;
			pos->y -= segment->y_origin;
			return true;
		}
		/* ignore touch events outside the defined area */
		return false;
	}

	return true;
}

static bool touch_overlay_button_event(struct input_dev *input,
				       struct touch_overlay_segment *segment,
				       struct input_mt_pos *pos, int slot)
{
	struct input_mt *mt = touch_overlay_mt(input);
	struct input_mt_slot *s;
	bool button_contact;

	if (!mt)
		return false;

	s = &mt->slots[slot];
	button_contact = touch_overlay_segment_event(segment, pos);

	if (segment->slot == slot && segment->pressed) {
		/* sliding out of the button releases it */
		if (!button_contact) {
			input_report_key(input, segment->key, false);
			segment->pressed = false;
			/* keep available for a possible touch event */
			return false;
		}
		/* ignore sliding on the button while pressed */
		s->frame = mt->frame;
		return true;
	} else if (button_contact) {
		input_report_key(input, segment->key, true);
		mt = touch_overlay_mt(input);
		if (mt)
			mt->slots[slot].frame = mt->frame;
		segment->slot = slot;
		segment->pressed = true;
		return true;
	}

	return false;
}

/**
 * touch_overlay_sync_frame - update the status of the segments and report
 * buttons whose tracked slot is unused.
 * @list: pointer to the list that holds the segments
 * @input: pointer to the input device associated to the contact
 */
void touch_overlay_sync_frame(struct list_head *list, struct input_dev *input)
{
	struct touch_overlay_segment *segment;
	struct input_mt *mt = touch_overlay_mt(input);
	struct input_mt_slot *s;
	struct list_head *ptr;

	if (!mt)
		return;

	for (ptr = touch_overlay_next(list); ptr != list;
	     ptr = touch_overlay_next(ptr)) {
		segment = touch_overlay_seg(ptr);
		if (!segment->key)
			continue;

		mt = touch_overlay_mt(input);
		if (!mt)
			break;
		s = &mt->slots[segment->slot];
		if (!input_mt_is_used(mt, s) && segment->pressed) {
			input_report_key(input, segment->key, false);
			segment->pressed = false;
		}
	}
}
EXPORT_SYMBOL(touch_overlay_sync_frame);

/**
 * touch_overlay_process_contact - process contacts according to the overlay
 * mapping. This function acts as a filter to release the calling driver
 * from the contacts that are either related to overlay buttons or out of the
 * overlay touchscreen area, if defined.
 * @list: pointer to the list that holds the segments
 * @input: pointer to the input device associated to the contact
 * @pos: pointer to the contact position
 * @slot: slot associated to the contact (0 if multitouch is not supported)
 *
 * Returns true if the contact was processed (reported for valid key events
 * and dropped for contacts outside the overlay touchscreen area) or false
 * if the contact must be processed by the caller. In that case this function
 * shifts the (x,y) coordinates to the overlay touchscreen axis if required.
 */
bool touch_overlay_process_contact(struct list_head *list,
				   struct input_dev *input,
				   struct input_mt_pos *pos, int slot)
{
	struct touch_overlay_segment *segment;
	struct list_head *ptr;

	/*
	 * buttons must be prioritized over overlay touchscreens to account for
	 * overlappings e.g. a button inside the touchscreen area.
	 */
	for (ptr = touch_overlay_next(list); ptr != list;
	     ptr = touch_overlay_next(ptr)) {
		segment = touch_overlay_seg(ptr);
		if (segment->key &&
		    touch_overlay_button_event(input, segment, pos, slot))
			return true;
	}

	/*
	 * valid contacts on the overlay touchscreen are left for the client
	 * to be processed/reported according to its (possibly) unique features.
	 */
	return !touch_overlay_event_on_ts(list, pos);
}
EXPORT_SYMBOL(touch_overlay_process_contact);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Helper functions for overlay objects on touch devices");
