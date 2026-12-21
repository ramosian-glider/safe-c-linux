// SPDX-License-Identifier: GPL-2.0

#include <linux/interrupt.h>
#include <linux/irq.h>
#include <linux/irqdesc.h>
#include <linux/irqnr.h>

#include "internals.h"

__unsafe static inline void machine_kexec_mask_one(unsigned int irq)
{
	struct irq_desc *__safec_nullable desc = irq_to_desc(irq);
	struct irq_chip *__safec_nullable chip;
	int check_eoi = 1;

	if (!desc)
		return;

	chip = irq_desc_get_chip(desc);
	if (!chip || !irqd_is_started(&desc->irq_data))
		return;

	if (IS_ENABLED(CONFIG_GENERIC_IRQ_KEXEC_CLEAR_VM_FORWARD)) {
		/*
		 * First try to remove the active state from an interrupt which is forwarded
		 * to a VM. If the interrupt is not forwarded, try to EOI the interrupt.
		 */
		check_eoi = __irq_set_irqchip_state(desc, IRQCHIP_STATE_ACTIVE, false);
	}

	if (check_eoi && chip->irq_eoi && irqd_irq_inprogress(&desc->irq_data))
		chip->irq_eoi(&desc->irq_data);

	irq_shutdown(desc);
}

void machine_kexec_mask_interrupts(void)
{
	unsigned int i, nr_irqs = irq_get_nr_irqs();

	for (i = 0; i < nr_irqs; i++)
		machine_kexec_mask_one(i);
}
