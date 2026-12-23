// SPDX-License-Identifier: GPL-2.0+
/*
 *  Universal/legacy platform driver for 8250/16550-type serial ports
 *
 *  Supports:
 *	      ISA-compatible 8250/16550 ports
 *	      ACPI 8250/16550 ports
 *	      PNP 8250/16550 ports
 *	      "serial8250" platform devices
 */
#include <linux/acpi.h>
#include <linux/array_size.h>
#include <linux/cleanup.h>
#include <linux/err.h>
#include <linux/io.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/once.h>
#include <linux/platform_device.h>
#include <linux/stringify.h>

#include <linux/serial_8250.h>

#ifdef CONFIG_SPARC
#include <linux/sunserialcore.h>
#endif

#include "8250.h"

/*
 * Configuration:
 * share_irqs:     Whether we pass IRQF_SHARED to request_irq().
 *                 This option is unsafe when used on edge-triggered interrupts.
 */
__unsafe static bool share_irqs = IS_ENABLED(CONFIG_SERIAL_8250_SHARE_IRQ);

__unsafe unsigned int nr_uarts = CONFIG_SERIAL_8250_RUNTIME_UARTS;

#include <asm/serial.h>

/*
 * SERIAL_PORT_DFNS tells us about built-in ports that have no
 * standard enumeration mechanism. Platforms that can find all
 * serial ports via mechanisms like ACPI or PCI need not supply it.
 */
#ifndef SERIAL_PORT_DFNS
#define SERIAL_PORT_DFNS
#endif

static const struct old_serial_port old_serial_port[] = {
	SERIAL_PORT_DFNS /* defined in asm/serial.h */
};

__unsafe struct serial8250_isa_state serial8250_isa;
void serial8250_set_isa_configurator(serial8250_isa_config_fn v)
{
	__unsafe { serial8250_isa.config = v; }
}
EXPORT_SYMBOL(serial8250_set_isa_configurator);

__unsafe static __always_inline void serial8250_init_old_port(int i)
{
	struct uart_8250_port *up = serial8250_get_port(i);
	struct uart_port *port = &up->port;

	port->iobase   = old_serial_port[i].port;
	port->irq      = irq_canonicalize(old_serial_port[i].irq);
	port->irqflags = 0;
	port->uartclk  = old_serial_port[i].baud_base * 16;
	port->flags    = old_serial_port[i].flags;
	port->hub6     = 0;
	port->membase  = old_serial_port[i].iomem_base;
	port->iotype   = old_serial_port[i].io_type;
	port->regshift = old_serial_port[i].iomem_reg_shift;

	if (share_irqs)
		port->irqflags |= IRQF_SHARED;

	{
		void (*__safec_nullable isa_config)(int, struct uart_port *, u32 *) =
			serial8250_isa.config;

		if (isa_config != NULL)
			isa_config(i, &up->port, &up->capabilities);
	}
}

static void __init __serial8250_isa_init_ports(void)
{
	int i;

	if (nr_uarts > UART_NR)
		nr_uarts = UART_NR;

	/*
	 * Set up initial ISA ports based on nr_uart module param, or else
	 * default to CONFIG_SERIAL_8250_RUNTIME_UARTS. Note that we do not
	 * need to increase nr_uarts when setting up the initial ISA ports.
	 */
	for (i = 0; i < nr_uarts; i++)
		serial8250_setup_port(i);

	/* chain base port ops to support Remote Supervisor Adapter */
	__unsafe {
		if (univ8250_base.base_ops) {
			const struct uart_ops *base_ops = univ8250_base.base_ops;

			univ8250_port_ops = *base_ops;
			univ8250_rsa_support(&univ8250_port_ops, base_ops);
		}
	}

	for (i = 0; i < ARRAY_SIZE(old_serial_port) && i < nr_uarts; i++)
		serial8250_init_old_port(i);
}

void __init serial8250_isa_init_ports(void)
{
	__unsafe { DO_ONCE(__serial8250_isa_init_ports); }
}

/*
 * Generic 16550A platform devices
 */
__unsafe static __always_inline struct uart_8250_port *_Owned __safec_nullable
serial8250_alloc_port(void)
{
	return kzalloc_obj(struct uart_8250_port);
}

__unsafe static __always_inline void
serial8250_free_port(struct uart_8250_port *_Owned __safec_nullable p)
{
	kfree(p);
}

static __always_inline int
serial8250_register_8250_port_rc(struct uart_8250_port *uart)
{
	return PTR_ERR_OR_ZERO(serial8250_register_8250_port(uart));
}

static int serial8250_probe_acpi(struct platform_device *pdev)
{
	struct resource *regs;
	int ret;

	struct uart_8250_port *_Owned uart = serial8250_alloc_port();
	if (!uart)
		return -ENOMEM;

	regs = platform_get_mem_or_io(pdev, 0);
	if (!regs) {
		ret = dev_err_probe(&pdev->dev, -EINVAL, "no registers defined\n");
		serial8250_free_port(uart);
		return ret;
	}

	switch (resource_type(regs)) {
	case IORESOURCE_IO:
		uart->port.iobase = regs->start;
		break;
	case IORESOURCE_MEM:
		uart->port.mapbase = regs->start;
		uart->port.mapsize = resource_size(regs);
		uart->port.flags = UPF_IOREMAP;
		break;
	default:
		serial8250_free_port(uart);
		return -EINVAL;
	}

	/* default clock frequency */
	uart->port.uartclk = 1843200;
	uart->port.type = PORT_16550A;
	uart->port.dev = &pdev->dev;
	uart->port.flags |= UPF_SKIP_TEST | UPF_BOOT_AUTOCONF;

	ret = uart_read_and_validate_port_properties(&uart->port);
	/* no interrupt -> fall back to polling */
	if (ret == -ENXIO)
		ret = 0;
	if (ret) {
		serial8250_free_port(uart);
		return ret;
	}

	ret = serial8250_register_8250_port_rc(uart);
	serial8250_free_port(uart);
	return ret;
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct plat_serial8250_port *
serial8250_next_platdata(struct plat_serial8250_port *p)
{
	return __unsafe_forge_single(struct plat_serial8250_port *,
				     (unsigned long)p + sizeof(*p));
}

__unsafe static __always_inline struct plat_serial8250_port *__safec_nullable
serial8250_get_platdata(const struct device *dev)
{
	return dev_get_platdata(dev);
}
#endif

__unsafe static __always_inline void
serial8250_copy_plat_ops(struct uart_8250_port *uart,
			 const struct plat_serial8250_port *p)
{
	if (p->serial_in)
		uart->port.serial_in = p->serial_in;
	if (p->serial_out)
		uart->port.serial_out = p->serial_out;
	if (p->dl_read)
		uart->dl_read = p->dl_read;
	if (p->dl_write)
		uart->dl_write = p->dl_write;
	uart->port.handle_irq	= p->handle_irq;
	uart->port.handle_break	= p->handle_break;
	uart->port.set_termios	= p->set_termios;
	uart->port.set_ldisc	= p->set_ldisc;
	uart->port.get_mctrl	= p->get_mctrl;
	uart->port.pm		= p->pm;
}

__unsafe static __always_inline void
serial8250_check_reg_err(int i,
			 const struct plat_serial8250_port *p,
			 struct uart_8250_port *uart)
{
	struct uart_8250_port *uport = serial8250_register_8250_port(uart);

	if (IS_ERR(uport))
		dev_err(uart->port.dev, "unable to register port at index %d "
			"(IO%lx MEM%llx IRQ%d): %pe\n", i,
			p->iobase, (unsigned long long)p->mapbase,
			p->irq, uport);
}

static int serial8250_probe_platform(struct platform_device *dev)
{
	int i;
	struct plat_serial8250_port *__single __safec_nullable p;

#ifdef __SAFE_C__
	p = serial8250_get_platdata(&dev->dev);
#else
	p = dev_get_platdata(&dev->dev);
#endif

	struct uart_8250_port *_Owned uart = serial8250_alloc_port();
	if (!uart)
		return -ENOMEM;

#ifdef __SAFE_C__
	for (i = 0; p && p->flags != 0; i++) {
#else
	for (i = 0; p && p->flags != 0; p++, i++) {
#endif
		uart->port.iobase	= p->iobase;
		__unsafe { uart->port.membase = p->membase; }
		uart->port.irq		= p->irq;
		uart->port.irqflags	= p->irqflags;
		uart->port.uartclk	= p->uartclk;
		uart->port.regshift	= p->regshift;
		uart->port.iotype	= p->iotype;
		uart->port.flags		= p->flags;
		uart->port.mapbase	= p->mapbase;
		uart->port.mapsize	= p->mapsize;
		uart->port.hub6		= p->hub6;
		uart->port.has_sysrq	= p->has_sysrq;
		uart->port.private_data	= p->private_data;
		uart->port.type		= p->type;
		uart->bugs		= p->bugs;
		serial8250_copy_plat_ops(uart, p);
		uart->port.dev		= &dev->dev;

		if (share_irqs)
			uart->port.irqflags |= IRQF_SHARED;

		serial8250_check_reg_err(i, p, uart);
#ifdef __SAFE_C__
		p = serial8250_next_platdata(p);
#endif
	}
	serial8250_free_port(uart);
	return 0;
}

/*
 * Register a set of serial devices attached to a platform device.
 * The list is terminated with a zero flags entry, which means we expect
 * all entries to have at least UPF_BOOT_AUTOCONF set.
 */
static int serial8250_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	bool has_pdata;

#ifdef __SAFE_C__
	has_pdata = serial8250_get_platdata(dev) != NULL;
#else
	has_pdata = dev_get_platdata(dev) != NULL;
#endif
	if (has_pdata)
		return serial8250_probe_platform(pdev);

	/*
	 * Probe platform UART devices defined using standard hardware
	 * discovery mechanism like ACPI or DT. Support only ACPI based
	 * serial device for now.
	 */
	if (has_acpi_companion(dev))
		return serial8250_probe_acpi(pdev);

	return 0;
}

static void serial8250_remove_port(struct platform_device *dev, int i)
{
	__unsafe {
		struct uart_8250_port *up = serial8250_get_port(i);

		if (up->port.dev == &dev->dev)
			serial8250_unregister_port(up);
	}
}

__unsafe static __always_inline void
__safec_serial8250_suspend_one(struct platform_device *dev, int i)
{
	struct uart_8250_port *up = serial8250_get_port(i);

	if (up->port.type != PORT_UNKNOWN && up->port.dev == &dev->dev)
		uart_suspend_port(&serial8250_reg, &up->port);
}

static void serial8250_suspend_one(struct platform_device *dev, int i)
{
	__safec_serial8250_suspend_one(dev, i);
}

static void serial8250_resume_one(struct platform_device *dev, int i)
{
	__unsafe {
		struct uart_8250_port *up = serial8250_get_port(i);

		if (up->port.type != PORT_UNKNOWN && up->port.dev == &dev->dev)
			serial8250_resume_port(up);
	}
}

/*
 * Remove serial ports registered against a platform device.
 */
static void serial8250_remove(struct platform_device *dev)
{
	int i;

	for (i = 0; i < nr_uarts; i++)
		serial8250_remove_port(dev, i);
}

static int serial8250_suspend(struct platform_device *dev, pm_message_t state)
{
	int i;

	for (i = 0; i < UART_NR; i++)
		serial8250_suspend_one(dev, i);

	return 0;
}

static int serial8250_resume(struct platform_device *dev)
{
	int i;

	for (i = 0; i < UART_NR; i++)
		serial8250_resume_one(dev, i);

	return 0;
}

static const struct acpi_device_id acpi_platform_serial_table[] = {
	{ "RSCV0003" }, /* RISC-V Generic 16550A UART */
	{ }
};
#ifndef __SAFE_C__
MODULE_DEVICE_TABLE(acpi, acpi_platform_serial_table);
#endif

__unsafe static struct platform_driver serial8250_isa_driver = {
	.probe		= serial8250_probe,
	.remove		= serial8250_remove,
	.suspend	= serial8250_suspend,
	.resume		= serial8250_resume,
	.driver		= {
		.name	= "serial8250",
		.acpi_match_table = acpi_platform_serial_table,
		.probe_type = PROBE_FORCE_SYNCHRONOUS,
	},
};

/*
 * This "device" covers _all_ ISA 8250-compatible serial devices listed
 * in the table in include/asm/serial.h.
 */
__unsafe static int serial8250_register_isa_driver(void)
{
	return platform_driver_register(&serial8250_isa_driver);
}

__unsafe static void serial8250_unregister_isa_driver(void)
{
	platform_driver_unregister(&serial8250_isa_driver);
}

__unsafe static __always_inline void
__safec_serial8250_register_isa_ports(void)
{
	serial8250_register_ports(&serial8250_reg, &serial8250_isa.devs->dev);
}

static int __init serial8250_init(void)
{
	struct platform_device *isa_dev;
	int ret;

	if (nr_uarts == 0)
		return -ENODEV;

	serial8250_isa_init_ports();

	pr_info("Serial: 8250/16550 driver, %d ports, IRQ sharing %s\n",
		nr_uarts, str_enabled_disabled(share_irqs));

#ifdef CONFIG_SPARC
	ret = sunserial_register_minors(&serial8250_reg, UART_NR);
#else
	serial8250_reg.nr = UART_NR;
	ret = uart_register_driver(&serial8250_reg);
#endif
	if (ret)
		goto out;

	ret = serial8250_pnp_init();
	if (ret)
		goto unreg_uart_drv;

	ret = serial8250_hub6_init();
	if (ret)
		goto unreg_pnp;

	isa_dev = platform_device_alloc("serial8250", PLAT8250_DEV_LEGACY);
	if (!isa_dev) {
		ret = -ENOMEM;
		goto unreg_hub6;
	}
	__unsafe { serial8250_isa.devs = isa_dev; }

	ret = platform_device_add(isa_dev);
	if (ret)
		goto put_dev;

	__safec_serial8250_register_isa_ports();

	ret = serial8250_register_isa_driver();
	if (ret == 0)
		goto out;

	platform_device_del(isa_dev);
put_dev:
	platform_device_put(isa_dev);
unreg_hub6:
	serial8250_hub6_exit();
unreg_pnp:
	serial8250_pnp_exit();
unreg_uart_drv:
#ifdef CONFIG_SPARC
	sunserial_unregister_minors(&serial8250_reg, UART_NR);
#else
	uart_unregister_driver(&serial8250_reg);
#endif
out:
	return ret;
}
module_init(serial8250_init);

static void __exit serial8250_exit(void)
{
	struct platform_device *isa_dev;

	/*
	 * This tells serial8250_unregister_port() not to re-register
	 * the ports (thereby making serial8250_isa_driver permanently
	 * in use).
	 */
	__unsafe {
		isa_dev = serial8250_isa.devs;
		serial8250_isa.devs = NULL;
	}

	serial8250_unregister_isa_driver();
	if (isa_dev)
		platform_device_unregister(isa_dev);

	serial8250_hub6_exit();
	serial8250_pnp_exit();

#ifdef CONFIG_SPARC
	sunserial_unregister_minors(&serial8250_reg, UART_NR);
#else
	uart_unregister_driver(&serial8250_reg);
#endif
}
#if defined(__SAFE_C__) && !defined(MODULE)
static const struct {
	exitcall_t fn;
} __exitcall_serial8250_exit __exit_call = { serial8250_exit };
#else
module_exit(serial8250_exit);
#endif

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Generic 8250/16x50 serial platform driver");

module_param_hw(share_irqs, bool, other, 0644);
MODULE_PARM_DESC(share_irqs, "Share IRQs with other non-8250/16x50 devices (unsafe)");

module_param(nr_uarts, uint, 0644);
MODULE_PARM_DESC(nr_uarts, "Maximum number of UARTs supported. (1-" __stringify(CONFIG_SERIAL_8250_NR_UARTS) ")");

MODULE_ALIAS_CHARDEV_MAJOR(TTY_MAJOR);
