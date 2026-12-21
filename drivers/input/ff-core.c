// SPDX-License-Identifier: GPL-2.0-or-later
/*
 *  Force feedback support for Linux input subsystem
 *
 *  Copyright (c) 2006 Anssi Hannula <anssi.hannula@gmail.com>
 *  Copyright (c) 2006 Dmitry Torokhov <dtor@mail.ru>
 */

/* #define DEBUG */

#include <linux/export.h>
#include <linux/input.h>
#include <linux/limits.h>
#include <linux/mutex.h>
#include <linux/overflow.h>
#include <linux/sched.h>
#include <linux/slab.h>

/*
 * Check that the effect_id is a valid effect and whether the user
 * is the owner
 */
static int check_effect_access(struct ff_device *ff, int effect_id,
				struct file *file)
{
	if (effect_id < 0 || effect_id >= ff->max_effects ||
	    !ff->effect_owners[effect_id])
		return -EINVAL;

	if (file && ff->effect_owners[effect_id] != file)
		return -EACCES;

	return 0;
}

__unsafe static inline struct ff_effect *__bidi_indexable
ff_effects_arr(struct ff_device *ff)
{
	return __unsafe_forge_bidi_indexable(struct ff_effect *,
		ff->effects,
		(size_t)ff->max_effects * sizeof(*ff->effects));
}

static __always_inline struct ff_device *__safec_nullable
ff_dev(struct input_dev *dev)
{
	__unsafe { return dev->ff; }
}

__unsafe static __always_inline struct ff_device *__single _Owned __safec_nullable
ff_alloc_dev(unsigned int max_effects)
{
	size_t sz = struct_size((struct ff_device *)NULL, effect_owners, max_effects);
	void *__single raw = kcalloc(1, sz, GFP_KERNEL);
	struct ff_device *__bidi_indexable ff;

	if (!raw)
		return NULL;

	ff = __unsafe_forge_bidi_indexable(struct ff_device *, raw, sz);
	ff->max_effects = max_effects;
	return ff;
}

__unsafe static __always_inline int
ff_alloc_effects(struct ff_device *ff, unsigned int max_effects)
{
	ff->effects = kcalloc(max_effects, sizeof(*ff->effects), GFP_KERNEL);
	return ff->effects ? 0 : -ENOMEM;
}

__unsafe static __always_inline void
ff_attach_dev(struct input_dev *dev, struct ff_device *__single _Owned ff)
{
	dev->ff = ff;
}

__unsafe static __always_inline int
ff_do_upload(struct input_dev *dev, struct ff_effect *effect, int old_id)
{
	struct ff_device *ff = ff_dev(dev);
	struct ff_effect *__safec_nullable old;

	if (!ff)
		return -ENOSYS;

	old = old_id >= 0 ? &ff_effects_arr(ff)[old_id] : NULL;
	return ff->upload(dev, effect, old);
}

static __always_inline void
ff_do_playback(struct input_dev *dev, int effect_id, int value)
{
	struct ff_device *ff = ff_dev(dev);

	if (ff)
		ff->playback(dev, effect_id, value);
}

static __always_inline int
ff_do_erase(struct input_dev *dev, int effect_id)
{
	struct ff_device *ff = ff_dev(dev);

	return ff ? ff->erase(dev, effect_id) : -ENOSYS;
}

__unsafe static __always_inline void
ff_free_raw(struct ff_device *_Owned ff)
{
	kfree(ff);
}

__unsafe static __always_inline void
ff_free_dev(struct ff_device *ff)
{
	kfree(ff->private);
	kfree(ff->effects);
	kfree(ff);
}

/*
 * Checks whether 2 effects can be combined together
 */
static inline int check_effects_compatible(struct ff_effect *e1,
					   struct ff_effect *e2)
{
	__unsafe {
		return e1->type == e2->type &&
		       (e1->type != FF_PERIODIC ||
			e1->u.periodic.waveform == e2->u.periodic.waveform);
	}
}

/*
 * Convert an effect into compatible one
 */
static int compat_effect(struct ff_device *ff, struct ff_effect *effect)
{
	int magnitude;

	switch (effect->type) {
	case FF_RUMBLE:
		if (!test_bit(FF_PERIODIC, ff->ffbit))
			return -EINVAL;

		/*
		 * calculate magnitude of sine wave as average of rumble's
		 * 2/3 of strong magnitude and 1/3 of weak magnitude
		 */
		magnitude = effect->u.rumble.strong_magnitude / 3 +
			    effect->u.rumble.weak_magnitude / 6;

		effect->type = FF_PERIODIC;
		__unsafe {
			effect->u.periodic.waveform = FF_SINE;
			effect->u.periodic.period = 50;
			effect->u.periodic.magnitude = magnitude;
			effect->u.periodic.offset = 0;
			effect->u.periodic.phase = 0;
			effect->u.periodic.envelope.attack_length = 0;
			effect->u.periodic.envelope.attack_level = 0;
			effect->u.periodic.envelope.fade_length = 0;
			effect->u.periodic.envelope.fade_level = 0;
		}

		return 0;

	default:
		/* Let driver handle conversion */
		return 0;
	}
}

/**
 * input_ff_upload() - upload effect into force-feedback device
 * @dev: input device
 * @effect: effect to be uploaded
 * @file: owner of the effect
 */
int input_ff_upload(struct input_dev *dev, struct ff_effect *effect,
		    struct file *file)
{
	struct ff_device *ff = ff_dev(dev);
	struct ff_effect *__safec_nullable old;
	int old_id = -1;
	int error;
	int id;

	if (!test_bit(EV_FF, dev->evbit))
		return -ENOSYS;

	if (!ff)
		return -ENODEV;

	if (effect->type < FF_EFFECT_MIN || effect->type > FF_EFFECT_MAX ||
	    !test_bit(effect->type, dev->ffbit)) {
		dev_dbg(&dev->dev, "invalid or not supported effect type in upload\n");
		return -EINVAL;
	}

#ifdef __SAFE_C__
	bool bad_periodic;

	__unsafe {
		bad_periodic = effect->type == FF_PERIODIC &&
			(effect->u.periodic.waveform < FF_WAVEFORM_MIN ||
			 effect->u.periodic.waveform > FF_WAVEFORM_MAX ||
			 !test_bit(effect->u.periodic.waveform, dev->ffbit));
	}
	if (bad_periodic) {
		dev_dbg(&dev->dev, "invalid or not supported wave form in upload\n");
		return -EINVAL;
	}
#else
	if (effect->type == FF_PERIODIC &&
	    (effect->u.periodic.waveform < FF_WAVEFORM_MIN ||
	     effect->u.periodic.waveform > FF_WAVEFORM_MAX ||
	     !test_bit(effect->u.periodic.waveform, dev->ffbit))) {
		dev_dbg(&dev->dev, "invalid or not supported wave form in upload\n");
		return -EINVAL;
	}
#endif

	if (!test_bit(effect->type, ff->ffbit)) {
		error = compat_effect(ff, effect);
		if (error)
			return error;
	}

	mutex_lock(&ff->mutex);

	if (effect->id == -1) {
		for (id = 0; id < ff->max_effects; id++)
			if (!ff->effect_owners[id])
				break;

		if (id >= ff->max_effects) {
			error = -ENOSPC;
			goto out_unlock;
		}

		effect->id = id;
		old = NULL;

	} else {
		id = effect->id;

		error = check_effect_access(ff, id, file);
		if (error)
			goto out_unlock;

		old = &ff_effects_arr(ff)[id];

		if (!check_effects_compatible(effect, old)) {
			error = -EINVAL;
			goto out_unlock;
		}
		old_id = id;
	}

	error = ff_do_upload(dev, effect, old_id);
	if (error)
		goto out_unlock;

	ff = ff_dev(dev);
	if (!ff) {
		error = -ENODEV;
		goto out_unlock;
	}

	spin_lock_irq(&dev->event_lock);
	__unsafe { ff_effects_arr(ff)[id] = *effect; }
	ff->effect_owners[id] = file;
	spin_unlock_irq(&dev->event_lock);

out_unlock:
	ff = ff_dev(dev);
	if (ff)
		mutex_unlock(&ff->mutex);
	return error;
}
EXPORT_SYMBOL_GPL(input_ff_upload);

/*
 * Erases the effect if the requester is also the effect owner. The mutex
 * should already be locked before calling this function.
 */
static int erase_effect(struct input_dev *dev, int effect_id,
			struct file *file)
{
	struct ff_device *ff = ff_dev(dev);
	int error;

	if (!ff)
		return -ENODEV;

	error = check_effect_access(ff, effect_id, file);
	if (error)
		return error;

	spin_lock_irq(&dev->event_lock);
	ff_do_playback(dev, effect_id, 0);
	ff = ff_dev(dev);
	if (ff)
		__unsafe { ff->effect_owners[effect_id] = NULL; }
	spin_unlock_irq(&dev->event_lock);

	ff = ff_dev(dev);
	if (!ff)
		return -ENODEV;

	if (ff->erase) {
		error = ff_do_erase(dev, effect_id);
		if (error) {
			spin_lock_irq(&dev->event_lock);
			ff = ff_dev(dev);
			if (ff)
				ff->effect_owners[effect_id] = file;
			spin_unlock_irq(&dev->event_lock);

			return error;
		}
	}

	return 0;
}

/**
 * input_ff_erase - erase a force-feedback effect from device
 * @dev: input device to erase effect from
 * @effect_id: id of the effect to be erased
 * @file: purported owner of the request
 *
 * This function erases a force-feedback effect from specified device.
 * The effect will only be erased if it was uploaded through the same
 * file handle that is requesting erase.
 */
int input_ff_erase(struct input_dev *dev, int effect_id, struct file *file)
{
	struct ff_device *ff = ff_dev(dev);
	int error;

	if (!test_bit(EV_FF, dev->evbit))
		return -ENOSYS;

	if (!ff)
		return -ENODEV;

	mutex_lock(&ff->mutex);
	error = erase_effect(dev, effect_id, file);
	ff = ff_dev(dev);
	if (ff)
		mutex_unlock(&ff->mutex);

	return error;
}
EXPORT_SYMBOL_GPL(input_ff_erase);

/*
 * input_ff_flush - erase all effects owned by a file handle
 * @dev: input device to erase effect from
 * @file: purported owner of the effects
 *
 * This function erases all force-feedback effects associated with
 * the given owner from specified device. Note that @file may be %NULL,
 * in which case all effects will be erased.
 */
int input_ff_flush(struct input_dev *dev, struct file *file)
{
	struct ff_device *ff = ff_dev(dev);
	int i;

	if (!ff)
		return 0;

	dev_dbg(&dev->dev, "flushing now\n");

	mutex_lock(&ff->mutex);

	for (i = 0; ; i++) {
		ff = ff_dev(dev);
		if (!ff || i >= ff->max_effects)
			break;
		erase_effect(dev, i, file);
	}

	ff = ff_dev(dev);
	if (ff)
		mutex_unlock(&ff->mutex);

	return 0;
}
EXPORT_SYMBOL_GPL(input_ff_flush);

/**
 * input_ff_event() - generic handler for force-feedback events
 * @dev: input device to send the effect to
 * @type: event type (anything but EV_FF is ignored)
 * @code: event code
 * @value: event value
 */
int input_ff_event(struct input_dev *dev, unsigned int type,
		   unsigned int code, int value)
{
	struct ff_device *ff = ff_dev(dev);

	if (type != EV_FF || !ff)
		return 0;

	switch (code) {
	case FF_GAIN:
		if (!test_bit(FF_GAIN, dev->ffbit) || value > 0xffffU)
			break;

		ff->set_gain(dev, value);
		break;

	case FF_AUTOCENTER:
		if (!test_bit(FF_AUTOCENTER, dev->ffbit) || value > 0xffffU)
			break;

		ff->set_autocenter(dev, value);
		break;

	default:
		if (check_effect_access(ff, code, NULL) == 0)
			ff->playback(dev, code, value);
		break;
	}

	return 0;
}
EXPORT_SYMBOL_GPL(input_ff_event);

/**
 * input_ff_create() - create force-feedback device
 * @dev: input device supporting force-feedback
 * @max_effects: maximum number of effects supported by the device
 *
 * This function allocates all necessary memory for a force feedback
 * portion of an input device and installs all default handlers.
 * @dev->ffbit should be already set up before calling this function.
 * Once ff device is created you need to setup its upload, erase,
 * playback and other handlers before registering input device
 */
int input_ff_create(struct input_dev *dev, unsigned int max_effects)
{
	struct ff_device *__single _Owned ff;
	int i;

	if (!max_effects) {
		dev_err(&dev->dev, "cannot allocate device without any effects\n");
		return -EINVAL;
	}

	if (max_effects > FF_MAX_EFFECTS) {
		dev_err(&dev->dev, "cannot allocate more than FF_MAX_EFFECTS effects\n");
		return -EINVAL;
	}

	ff = ff_alloc_dev(max_effects);
	if (!ff)
		return -ENOMEM;

	if (ff_alloc_effects(ff, max_effects)) {
		ff_free_raw(ff);
		return -ENOMEM;
	}

	__unsafe { mutex_init(&ff->mutex); }

	dev->flush = input_ff_flush;
	dev->event = input_ff_event;
	__set_bit(EV_FF, dev->evbit);

	/* Copy "true" bits into ff device bitmap */
	for_each_set_bit(i, dev->ffbit, FF_CNT)
		__set_bit(i, ff->ffbit);

	/* we can emulate RUMBLE with periodic effects */
	if (test_bit(FF_PERIODIC, ff->ffbit))
		__set_bit(FF_RUMBLE, dev->ffbit);

	ff_attach_dev(dev, ff);

	return 0;
}
EXPORT_SYMBOL_GPL(input_ff_create);

/**
 * input_ff_destroy() - frees force feedback portion of input device
 * @dev: input device supporting force feedback
 *
 * This function is only needed in error path as input core will
 * automatically free force feedback structures when device is
 * unregistered or destroyed.
 */
void input_ff_destroy(struct input_dev *dev)
{
	struct ff_device *ff = ff_dev(dev);

	__clear_bit(EV_FF, dev->evbit);
	if (ff) {
		if (ff->destroy)
			ff->destroy(ff);
		ff_free_dev(ff);
		__unsafe { dev->ff = NULL; }
	}
}
EXPORT_SYMBOL_GPL(input_ff_destroy);
