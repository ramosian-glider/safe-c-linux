/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _HID_SAFEC_H
#define _HID_SAFEC_H

#include <linux/hid.h>

static inline struct hid_usage *
__bidi_indexable
hid_field_usages(const struct hid_field *field)
{
	__unsafe {
		return __unsafe_forge_bidi_indexable(struct hid_usage *,
						     field->usage,
						     (size_t)field->maxusage *
						     sizeof(*field->usage));
	}
}

static inline __s32 *
__bidi_indexable
hid_field_values(const struct hid_field *field)
{
	__unsafe {
		return __unsafe_forge_bidi_indexable(__s32 *,
						     field->value,
						     (size_t)field->maxusage *
						     sizeof(*field->value));
	}
}

static inline __s32 *
__bidi_indexable
hid_field_new_values(const struct hid_field *field)
{
	__unsafe {
		return __unsafe_forge_bidi_indexable(__s32 *,
						     field->new_value,
						     (size_t)field->maxusage *
						     sizeof(*field->new_value));
	}
}

static inline __s32 *
__bidi_indexable
hid_field_priorities(const struct hid_field *field)
{
	__unsafe {
		return __unsafe_forge_bidi_indexable(__s32 *,
						     field->usages_priorities,
						     (size_t)field->maxusage *
						     sizeof(*field->usages_priorities));
	}
}

static inline struct hid_collection *
__bidi_indexable
hid_collections(const struct hid_device *hdev)
{
	__unsafe {
		return __unsafe_forge_bidi_indexable(struct hid_collection *,
						     hdev->collection,
						     (size_t)hdev->collection_size *
						     sizeof(*hdev->collection));
	}
}

static inline const __u8 *
__bidi_indexable
hid_rdesc_bytes(const __u8 *ptr, unsigned int size)
{
	__unsafe {
		return __unsafe_forge_bidi_indexable(const __u8 *, ptr, size);
	}
}

#endif /* _HID_SAFEC_H */
