// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/interrupt.h>
#include <linux/irqdomain.h>
#include <linux/device.h>
#include <linux/gfp.h>
#include <linux/irq.h>

#include "internals.h"

/*
 * Device resource management aware IRQ request/free implementation.
 */
struct irq_devres {
	unsigned int irq;
	void *_Unchecked dev_id;
};

__unsafe static __always_inline struct irq_devres *__single
devm_irq_devres_from_void(void *res)
{
	return __unsafe_forge_single(struct irq_devres *, res);
}

static void devm_irq_release(struct device *dev, void *res)
{
	struct irq_devres *this = devm_irq_devres_from_void(res);

	__unsafe {
		free_irq(this->irq, this->dev_id);
	}
}

static int devm_irq_match(struct device *dev, void *res, void *data)
{
	struct irq_devres *this = devm_irq_devres_from_void(res);
	struct irq_devres *match = devm_irq_devres_from_void(data);

	return this->irq == match->irq && this->dev_id == match->dev_id;
}

__unsafe static __always_inline
struct irq_devres *__single __safec_nullable
devm_irq_devres_alloc(void)
{
	return devres_alloc(devm_irq_release, sizeof(struct irq_devres),
			    GFP_KERNEL);
}

__unsafe static __always_inline void devm_irq_devres_free(struct irq_devres *dr)
{
	devres_free(dr);
}

__unsafe static __always_inline void devm_irq_devres_add(struct device *dev,
							 const struct irq_devres *dr)
{
	devres_add(dev, (struct irq_devres *)dr);
}

__unsafe static __always_inline int devm_irq_devres_release(struct device *dev,
							    struct irq_devres *match)
{
	return devres_release(dev, devm_irq_release, devm_irq_match, match);
}

__unsafe static int devm_request_result(struct device *dev, int rc, unsigned int irq,
					irq_handler_t handler,
					irq_handler_t __safec_nullable thread_fn,
					const char *devname)
{
	if (rc >= 0)
		return rc;

	return dev_err_probe(dev, rc, "request_irq(%u) %ps %ps %s\n",
			     irq, handler, thread_fn, devname ? : "");
}

__unsafe static __always_inline const char *
irq_dev_name(const struct device *dev)
{
	return dev_name(dev);
}

__unsafe static __always_inline int
__devm_request_threaded_irq_impl(struct device *dev, unsigned int irq,
				 irq_handler_t handler,
				 irq_handler_t __safec_nullable thread_fn,
				 unsigned long irqflags, const char *devname,
				 void *dev_id)
{
	struct irq_devres *__single __safec_nullable dr;
	int rc;

	dr = devm_irq_devres_alloc();
	if (!dr)
		return -ENOMEM;

	if (devname)
		rc = request_threaded_irq(irq, handler, thread_fn, irqflags,
					  devname, dev_id);
	else
		rc = request_threaded_irq(irq, handler, thread_fn, irqflags,
					  irq_dev_name(dev), dev_id);
	if (rc) {
		devm_irq_devres_free(dr);
		return rc;
	}

	dr->irq = irq;
	dr->dev_id = dev_id;
	devm_irq_devres_add(dev, dr);

	return 0;
}

static int __devm_request_threaded_irq(struct device *dev, unsigned int irq,
				       irq_handler_t handler,
				       irq_handler_t __safec_nullable thread_fn,
				       unsigned long irqflags,
				       const char *devname, void *dev_id)
{
	return __devm_request_threaded_irq_impl(dev, irq, handler, thread_fn,
						irqflags, devname, dev_id);
}

/**
 * devm_request_threaded_irq - allocate an interrupt line for a managed device with error logging
 * @dev:	Device to request interrupt for
 * @irq:	Interrupt line to allocate
 * @handler:	Function to be called when the interrupt occurs
 * @thread_fn:	Function to be called in a threaded interrupt context. NULL
 *		for devices which handle everything in @handler
 * @irqflags:	Interrupt type flags
 * @devname:	An ascii name for the claiming device, dev_name(dev) if NULL
 * @dev_id:	A cookie passed back to the handler function
 *
 * Except for the extra @dev argument, this function takes the same
 * arguments and performs the same function as request_threaded_irq().
 * Interrupts requested with this function will be automatically freed on
 * driver detach.
 *
 * If an interrupt allocated with this function needs to be freed
 * separately, devm_free_irq() must be used.
 *
 * When the request fails, an error message is printed with contextual
 * information (device name, interrupt number, handler functions and
 * error code). Don't add extra error messages at the call sites.
 *
 * Return: 0 on success or a negative error number.
 */
int devm_request_threaded_irq(struct device *dev, unsigned int irq,
			      irq_handler_t handler,
			      irq_handler_t __safec_nullable thread_fn,
			      unsigned long irqflags, const char *devname,
			      void *dev_id)
{
	int rc = __devm_request_threaded_irq(dev, irq, handler, thread_fn,
					     irqflags, devname, dev_id);

	return devm_request_result(dev, rc, irq, handler, thread_fn, devname);
}
EXPORT_SYMBOL(devm_request_threaded_irq);

__unsafe static __always_inline int
__devm_request_any_context_irq_impl(struct device *dev, unsigned int irq,
				    irq_handler_t handler,
				    unsigned long irqflags,
				    const char *devname, void *dev_id)
{
	struct irq_devres *__single __safec_nullable dr;
	int rc;

	dr = devm_irq_devres_alloc();
	if (!dr)
		return -ENOMEM;

	if (devname)
		rc = request_any_context_irq(irq, handler, irqflags, devname,
					     dev_id);
	else
		rc = request_any_context_irq(irq, handler, irqflags,
					     irq_dev_name(dev), dev_id);
	if (rc < 0) {
		devm_irq_devres_free(dr);
		return rc;
	}

	dr->irq = irq;
	dr->dev_id = dev_id;
	devm_irq_devres_add(dev, dr);

	return rc;
}

static int __devm_request_any_context_irq(struct device *dev, unsigned int irq,
					  irq_handler_t handler,
					  unsigned long irqflags,
					  const char *devname, void *dev_id)
{
	return __devm_request_any_context_irq_impl(dev, irq, handler, irqflags,
						   devname, dev_id);
}

/**
 * devm_request_any_context_irq - allocate an interrupt line for a managed device with error logging
 * @dev:	Device to request interrupt for
 * @irq:	Interrupt line to allocate
 * @handler:	Function to be called when the interrupt occurs
 * @irqflags:	Interrupt type flags
 * @devname:	An ascii name for the claiming device, dev_name(dev) if NULL
 * @dev_id:	A cookie passed back to the handler function
 *
 * Except for the extra @dev argument, this function takes the same
 * arguments and performs the same function as request_any_context_irq().
 * Interrupts requested with this function will be automatically freed on
 * driver detach.
 *
 * If an interrupt allocated with this function needs to be freed
 * separately, devm_free_irq() must be used.
 *
 * When the request fails, an error message is printed with contextual
 * information (device name, interrupt number, handler functions and
 * error code). Don't add extra error messages at the call sites.
 *
 * Return: IRQC_IS_HARDIRQ or IRQC_IS_NESTED on success, or a negative error
 * number.
 */
int devm_request_any_context_irq(struct device *dev, unsigned int irq,
				 irq_handler_t handler, unsigned long irqflags,
				 const char *devname, void *dev_id)
{
	int rc = __devm_request_any_context_irq(dev, irq, handler, irqflags,
						devname, dev_id);

	return devm_request_result(dev, rc, irq, handler, NULL, devname);
}
EXPORT_SYMBOL(devm_request_any_context_irq);

/**
 *	devm_free_irq - free an interrupt
 *	@dev: device to free interrupt for
 *	@irq: Interrupt line to free
 *	@dev_id: Device identity to free
 *
 *	Except for the extra @dev argument, this function takes the
 *	same arguments and performs the same function as free_irq().
 *	This function instead of free_irq() should be used to manually
 *	free IRQs allocated with devm_request_irq().
 */
void devm_free_irq(struct device *dev, unsigned int irq, void *dev_id)
{
	struct irq_devres match_data = { irq, dev_id };

	WARN_ON(devm_irq_devres_release(dev, &match_data));
}
EXPORT_SYMBOL(devm_free_irq);

struct irq_desc_devres {
	unsigned int from;
	unsigned int cnt;
};

__unsafe static void devm_irq_desc_release(struct device *dev, void *res)
{
	struct irq_desc_devres *__single this = res;

	irq_free_descs(this->from, this->cnt);
}

__unsafe static __always_inline
struct irq_desc_devres *__single __safec_nullable
devm_irq_desc_devres_alloc(void)
{
	return devres_alloc(devm_irq_desc_release,
			    sizeof(struct irq_desc_devres), GFP_KERNEL);
}

static __always_inline void
devm_irq_desc_devres_free(struct irq_desc_devres *dr)
{
	devres_free(dr);
}

static __always_inline void
devm_irq_desc_devres_add(struct device *dev, struct irq_desc_devres *dr)
{
	devres_add(dev, dr);
}

/**
 * __devm_irq_alloc_descs - Allocate and initialize a range of irq descriptors
 *			    for a managed device
 * @dev:	Device to allocate the descriptors for
 * @irq:	Allocate for specific irq number if irq >= 0
 * @from:	Start the search from this irq number
 * @cnt:	Number of consecutive irqs to allocate
 * @node:	Preferred node on which the irq descriptor should be allocated
 * @owner:	Owning module (can be NULL)
 * @affinity:	Optional pointer to an irq_affinity_desc array of size @cnt
 *		which hints where the irq descriptors should be allocated
 *		and which default affinities to use
 *
 * Returns the first irq number or error code.
 *
 * Note: Use the provided wrappers (devm_irq_alloc_desc*) for simplicity.
 */
__unsafe static __always_inline int
__devm_irq_alloc_descs_impl(struct device *dev, int irq, unsigned int from,
			    unsigned int cnt, int node,
			    struct module *__safec_nullable owner,
			    const struct irq_affinity_desc *__safec_nullable affinity)
{
	struct irq_desc_devres *__single __safec_nullable dr;
	int base;

	dr = devm_irq_desc_devres_alloc();
	if (!dr)
		return -ENOMEM;

	base = __irq_alloc_descs(irq, from, cnt, node, owner, affinity);
	if (base < 0) {
		devm_irq_desc_devres_free(dr);
		return base;
	}

	dr->from = base;
	dr->cnt = cnt;
	devm_irq_desc_devres_add(dev, dr);

	return base;
}

int __devm_irq_alloc_descs(struct device *dev, int irq, unsigned int from,
			   unsigned int cnt, int node, struct module *owner,
			   const struct irq_affinity_desc *affinity)
{
	return __devm_irq_alloc_descs_impl(dev, irq, from, cnt, node, owner,
					   affinity);
}
EXPORT_SYMBOL_GPL(__devm_irq_alloc_descs);

#ifdef CONFIG_GENERIC_IRQ_CHIP
/**
 * devm_irq_alloc_generic_chip - Allocate and initialize a generic chip
 *                               for a managed device
 * @dev:	Device to allocate the generic chip for
 * @name:	Name of the irq chip
 * @num_ct:	Number of irq_chip_type instances associated with this
 * @irq_base:	Interrupt base nr for this chip
 * @reg_base:	Register base address (virtual)
 * @handler:	Default flow handler associated with this chip
 *
 * Returns an initialized irq_chip_generic structure. The chip defaults
 * to the primary (index 0) irq_chip_type and @handler
 */
struct irq_chip_generic *
devm_irq_alloc_generic_chip(struct device *dev, const char *name, int num_ct,
			    unsigned int irq_base, void __iomem *reg_base,
			    irq_flow_handler_t handler)
{
	struct irq_chip_generic *gc;

	gc = devm_kzalloc_flex(dev, *gc, chip_types, num_ct);
	if (gc)
		irq_init_generic_chip(gc, name, num_ct,
				      irq_base, reg_base, handler);

	return gc;
}
EXPORT_SYMBOL_GPL(devm_irq_alloc_generic_chip);

struct irq_generic_chip_devres {
	struct irq_chip_generic *gc;
	u32 msk;
	unsigned int clr;
	unsigned int set;
};

static void devm_irq_remove_generic_chip(struct device *dev, void *res)
{
	struct irq_generic_chip_devres *this = res;

	irq_remove_generic_chip(this->gc, this->msk, this->clr, this->set);
}

/**
 * devm_irq_setup_generic_chip - Setup a range of interrupts with a generic
 *                               chip for a managed device
 *
 * @dev:	Device to setup the generic chip for
 * @gc:		Generic irq chip holding all data
 * @msk:	Bitmask holding the irqs to initialize relative to gc->irq_base
 * @flags:	Flags for initialization
 * @clr:	IRQ_* bits to clear
 * @set:	IRQ_* bits to set
 *
 * Set up max. 32 interrupts starting from gc->irq_base. Note, this
 * initializes all interrupts to the primary irq_chip_type and its
 * associated handler.
 */
int devm_irq_setup_generic_chip(struct device *dev, struct irq_chip_generic *gc,
				u32 msk, enum irq_gc_flags flags,
				unsigned int clr, unsigned int set)
{
	struct irq_generic_chip_devres *dr;

	dr = devres_alloc(devm_irq_remove_generic_chip,
			  sizeof(*dr), GFP_KERNEL);
	if (!dr)
		return -ENOMEM;

	irq_setup_generic_chip(gc, msk, flags, clr, set);

	dr->gc = gc;
	dr->msk = msk;
	dr->clr = clr;
	dr->set = set;
	devres_add(dev, dr);

	return 0;
}
EXPORT_SYMBOL_GPL(devm_irq_setup_generic_chip);
#endif /* CONFIG_GENERIC_IRQ_CHIP */

#ifdef CONFIG_IRQ_DOMAIN
__unsafe static void devm_irq_domain_remove(struct device *dev, void *res)
{
	struct irq_domain *__single *__single domain = res;

	irq_domain_remove(*domain);
}

static __always_inline void *__single __safec_nullable
devm_irq_domain_dr_alloc(void)
{
	return devres_alloc(devm_irq_domain_remove,
			    sizeof(struct irq_domain *), GFP_KERNEL);
}

__unsafe static __always_inline void
devm_irq_domain_dr_commit(struct device *dev, void *dr,
			  const struct irq_domain *domain)
{
	struct irq_domain *__single *__single slot = dr;

	*slot = (struct irq_domain *)domain;
	devres_add(dev, dr);
}

static __always_inline void devm_irq_domain_dr_free(void *dr)
{
	devres_free(dr);
}

__unsafe static __always_inline struct irq_domain *
devm_domain_enomem(struct device *dev)
{
	return ERR_PTR(-ENOMEM);
}

/**
 * devm_irq_domain_instantiate() - Instantiate a new irq domain data for a
 *                                 managed device.
 * @dev:	Device to instantiate the domain for
 * @info:	Domain information pointer pointing to the information for this
 *		domain
 *
 * Return: A pointer to the instantiated irq domain or an ERR_PTR value.
 */
__unsafe static __always_inline struct irq_domain *
devm_instantiate_domain_for_dev(const struct irq_domain_info *info)
{
	return irq_domain_instantiate(info);
}

__unsafe static __always_inline struct irq_domain *
devm_irq_domain_instantiate_impl(struct device *dev,
				   const struct irq_domain_info *info)
{
	struct irq_domain *domain;
	void *__single __safec_nullable dr = devm_irq_domain_dr_alloc();

	if (!dr)
		return devm_domain_enomem(dev);

	domain = devm_instantiate_domain_for_dev(info);
	if (!IS_ERR(domain))
		devm_irq_domain_dr_commit(dev, dr, domain);
	else
		devm_irq_domain_dr_free(dr);

	return domain;
}

struct irq_domain *devm_irq_domain_instantiate(struct device *dev,
					       const struct irq_domain_info *info)
{
	return devm_irq_domain_instantiate_impl(dev, info);
}
EXPORT_SYMBOL_GPL(devm_irq_domain_instantiate);
#endif /* CONFIG_IRQ_DOMAIN */
