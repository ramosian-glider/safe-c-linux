// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 1992, 1998-2004 Linus Torvalds, Ingo Molnar
 *
 * This file contains the interrupt probing code and driver APIs.
 */

#include <linux/irq.h>
#include <linux/module.h>
#include <linux/interrupt.h>
#include <linux/delay.h>
#include <linux/async.h>

#include "internals.h"

/*
 * Autodetection depends on the fact that any interrupt that
 * comes in on to an unassigned handler will get stuck with
 * "IRQS_WAITING" cleared and the interrupt disabled.
 */
__unsafe static DEFINE_MUTEX(probing_active);

__unsafe static inline void probe_irq_quiesce_one(int irq)
{
	struct irq_desc *__safec_nullable desc = irq_to_desc(irq);

	if (!desc)
		return;

	raw_spin_lock_irq(&desc->lock);
	if (!desc->action && irq_settings_can_probe(desc)) {
		struct irq_chip *__safec_nullable chip = desc->irq_data.chip;

		/*
		 * Some chips need to know about probing in progress:
		 */
		if (chip && chip->irq_set_type)
			chip->irq_set_type(&desc->irq_data, IRQ_TYPE_PROBE);
		irq_activate_and_startup(desc, IRQ_NORESEND);
	}
	raw_spin_unlock_irq(&desc->lock);
}

__unsafe static inline void probe_irq_arm_one(int irq)
{
	struct irq_desc *__safec_nullable desc = irq_to_desc(irq);

	if (!desc)
		return;

	raw_spin_lock_irq(&desc->lock);
	if (!desc->action && irq_settings_can_probe(desc)) {
		desc->istate |= IRQS_AUTODETECT | IRQS_WAITING;
		if (irq_activate_and_startup(desc, IRQ_NORESEND))
			desc->istate |= IRQS_PENDING;
	}
	raw_spin_unlock_irq(&desc->lock);
}

__unsafe static inline void probe_irq_collect_one(int irq, unsigned long *mask)
{
	struct irq_desc *__safec_nullable desc = irq_to_desc(irq);

	if (!desc)
		return;

	raw_spin_lock_irq(&desc->lock);
	if (desc->istate & IRQS_AUTODETECT) {
		/* It triggered already - consider it spurious. */
		if (!(desc->istate & IRQS_WAITING)) {
			desc->istate &= ~IRQS_AUTODETECT;
			irq_shutdown_and_deactivate(desc);
		} else if (irq < 32) {
			*mask |= 1 << irq;
		}
	}
	raw_spin_unlock_irq(&desc->lock);
}

__unsafe static inline void probe_irq_mask_one(int irq, unsigned int *mask)
{
	struct irq_desc *__safec_nullable desc = irq_to_desc(irq);

	if (!desc)
		return;

	raw_spin_lock_irq(&desc->lock);
	if (desc->istate & IRQS_AUTODETECT) {
		if (irq < 16 && !(desc->istate & IRQS_WAITING))
			*mask |= 1 << irq;

		desc->istate &= ~IRQS_AUTODETECT;
		irq_shutdown_and_deactivate(desc);
	}
	raw_spin_unlock_irq(&desc->lock);
}

__unsafe static inline void probe_irq_off_one(int irq, int *irq_found,
					      int *nr_of_irqs)
{
	struct irq_desc *__safec_nullable desc = irq_to_desc(irq);

	if (!desc)
		return;

	raw_spin_lock_irq(&desc->lock);
	if (desc->istate & IRQS_AUTODETECT) {
		if (!(desc->istate & IRQS_WAITING)) {
			if (!*nr_of_irqs)
				*irq_found = irq;
			(*nr_of_irqs)++;
		}
		desc->istate &= ~IRQS_AUTODETECT;
		irq_shutdown_and_deactivate(desc);
	}
	raw_spin_unlock_irq(&desc->lock);
}

/**
 *	probe_irq_on	- begin an interrupt autodetect
 *
 *	Commence probing for an interrupt. The interrupts are scanned
 *	and a mask of potential interrupt lines is returned.
 *
 */
unsigned long probe_irq_on(void)
{
	unsigned long mask = 0;
	int i, nr_irqs = irq_get_nr_irqs();

	/*
	 * quiesce the kernel, or at least the asynchronous portion
	 */
	async_synchronize_full();
	mutex_lock(&probing_active);
	/*
	 * something may have generated an irq long ago and we want to
	 * flush such a longstanding irq before considering it as spurious.
	 */
	for (i = nr_irqs - 1; i >= 0; i--)
		probe_irq_quiesce_one(i);

	/* Wait for longstanding interrupts to trigger. */
	msleep(20);

	/*
	 * enable any unassigned irqs
	 * (we must startup again here because if a longstanding irq
	 * happened in the previous stage, it may have masked itself)
	 */
	for (i = irq_get_nr_irqs() - 1; i >= 0; i--)
		probe_irq_arm_one(i);

	/*
	 * Wait for spurious interrupts to trigger
	 */
	msleep(100);

	/*
	 * Now filter out any obviously spurious interrupts
	 */
	nr_irqs = irq_get_nr_irqs();
	for (i = 0; i < nr_irqs; i++)
		probe_irq_collect_one(i, &mask);

	return mask;
}
EXPORT_SYMBOL(probe_irq_on);

/**
 *	probe_irq_mask - scan a bitmap of interrupt lines
 *	@val:	mask of interrupts to consider
 *
 *	Scan the interrupt lines and return a bitmap of active
 *	autodetect interrupts. The interrupt probe logic state
 *	is then returned to its previous value.
 *
 *	Note: we need to scan all the irq's even though we will
 *	only return autodetect irq numbers - just so that we reset
 *	them all to a known state.
 */
unsigned int probe_irq_mask(unsigned long val)
{
	unsigned int mask = 0;
	unsigned int i, nr_irqs = irq_get_nr_irqs();

	for (i = 0; i < nr_irqs; i++)
		probe_irq_mask_one(i, &mask);
	mutex_unlock(&probing_active);

	return mask & val;
}
EXPORT_SYMBOL(probe_irq_mask);

/**
 *	probe_irq_off	- end an interrupt autodetect
 *	@val: mask of potential interrupts (unused)
 *
 *	Scans the unused interrupt lines and returns the line which
 *	appears to have triggered the interrupt. If no interrupt was
 *	found then zero is returned. If more than one interrupt is
 *	found then minus the first candidate is returned to indicate
 *	their is doubt.
 *
 *	The interrupt probe logic state is returned to its previous
 *	value.
 *
 *	BUGS: When used in a module (which arguably shouldn't happen)
 *	nothing prevents two IRQ probe callers from overlapping. The
 *	results of this are non-optimal.
 */
int probe_irq_off(unsigned long val)
{
	int irq_found = 0, nr_of_irqs = 0;
	unsigned int i, nr_irqs = irq_get_nr_irqs();

	for (i = 0; i < nr_irqs; i++)
		probe_irq_off_one(i, &irq_found, &nr_of_irqs);
	mutex_unlock(&probing_active);

	if (nr_of_irqs > 1)
		irq_found = -irq_found;

	return irq_found;
}
EXPORT_SYMBOL(probe_irq_off);

