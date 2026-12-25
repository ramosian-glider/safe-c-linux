// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2014 Linaro Ltd.
 * Author: Rob Herring <robh@kernel.org>
 *
 * Based on 8250 earlycon:
 * (c) Copyright 2004 Hewlett-Packard Development Company, L.P.
 *	Bjorn Helgaas <bjorn.helgaas@hp.com>
 */

#define pr_fmt(fmt)	KBUILD_MODNAME ": " fmt

#include <linux/console.h>
#include <linux/ctype.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/serial_core.h>
#include <linux/sizes.h>
#include <linux/of.h>
#include <linux/of_fdt.h>
#include <linux/acpi.h>

#ifdef CONFIG_FIX_EARLYCON_MEM
#include <asm/fixmap.h>
#endif

#include <asm/serial.h>

__unsafe static struct console early_con = {
	.name =		"uart",		/* fixed up at earlycon registration */
	.flags =	CON_PRINTBUFFER | CON_BOOT,
	.index =	0,
};

__unsafe static struct earlycon_device early_console_dev = {
	.con = &early_con,
};

#ifdef CONFIG_FIX_EARLYCON_MEM
__unsafe static __always_inline unsigned char __iomem *_Unchecked
earlycon_fixmap_ptr(resource_size_t paddr)
{
	return __unsafe_forge_single(unsigned char __iomem *,
		__fix_to_virt(FIX_EARLYCON_MEM_BASE) + (paddr & ~PAGE_MASK));
}
#endif

static unsigned char __iomem *_Unchecked __safec_nullable __init
earlycon_map(resource_size_t paddr, size_t size)
{
	unsigned char __iomem *__single _Unchecked __safec_nullable base;
#ifdef CONFIG_FIX_EARLYCON_MEM
	set_fixmap_io(FIX_EARLYCON_MEM_BASE, paddr & PAGE_MASK);
	base = earlycon_fixmap_ptr(paddr);
#else
	base = ioremap(paddr, size);
#endif
	if (!base)
		pr_err("%s: Couldn't map %pa\n", (const char *__null_terminated)__func__, &paddr);

	return base;
}

__unsafe static __always_inline void
earlycon_init_from_name(struct console *earlycon,
			const char *__null_terminated name_in)
{
	size_t orig_len = strlen(name_in);
	const char *__bidi_indexable name =
		__unsafe_forge_bidi_indexable(const char *, name_in, orig_len + 1);
	const char *__bidi_indexable s = name + orig_len;
	size_t len;

	/* Scan backwards to split the trailing index from the console name. */
	while (s > name && isdigit(s[-1]))
		s--;
	if (*s)
		earlycon->index = simple_strtoul(
			__unsafe_forge_null_terminated(const char *, s),
			NULL, 10);
	len = s - name;
	strscpy(earlycon->name, name_in, min(len + 1, sizeof(earlycon->name)));
	earlycon->data = &early_console_dev;
}

static void __init earlycon_init(struct earlycon_device *device,
				 const char *__null_terminated name_in)
{
	struct console *earlycon;

	__unsafe { earlycon = device->con; }
	earlycon_init_from_name(earlycon, name_in);
}

static __always_inline void __init
earlycon_log_info(struct earlycon_device *device, const char *_Noescape ioinfos)
{
	__unsafe {
		struct console *earlycon = device->con;

		pr_info("%s%d%s (options '%s')\n",
			__unsafe_null_terminated_from_indexable(earlycon->name),
			earlycon->index,
			__unsafe_null_terminated_from_indexable(ioinfos),
			__unsafe_null_terminated_from_indexable(device->options));
	}
}

static void __init earlycon_print_info(struct earlycon_device *device)
{
	struct uart_port *port = &device->port;
	char ioinfos[64];

	uart_get_ioinfos(port, ioinfos, sizeof(ioinfos));
	earlycon_log_info(device, ioinfos);
}

__unsafe static __always_inline int
earlycon_parse_addr(char *options, enum uart_iotype *iotype,
		    resource_size_t *addr,
		    char *__single _Unchecked __safec_nullable *opt_out)
{
	char *__single _Unchecked __safec_nullable opt = options;
	int ret = uart_parse_earlycon(options, iotype, addr, &opt);

	*opt_out = opt;
	return ret;
}

__unsafe static __always_inline void
earlycon_parse_baud_clk(struct earlycon_device *device, char *options)
{
	struct uart_port *port = &device->port;
	char *__null_terminated opt = __unsafe_forge_null_terminated(char *, options);
	char *__null_terminated __safec_nullable uartclk;
	int length;

	device->baud = simple_strtoul(opt, NULL, 0);
	uartclk = strchr(opt, ',');
	if (uartclk && kstrtouint(uartclk + 1, 0, &port->uartclk) < 0)
		pr_warn("[%s] unsupported earlycon uart clkrate option\n", opt);
	length = min(strcspn(opt, " ") + 1, (size_t)(sizeof(device->options)));
	strscpy(device->options, opt, length);
}

static int __init parse_options(struct earlycon_device *device, char *options)
{
	struct uart_port *port = &device->port;
	resource_size_t addr;
	char *__single _Unchecked __safec_nullable opt_out = options;

	if (earlycon_parse_addr(options, &port->iotype, &addr, &opt_out))
		return -EINVAL;
	__unsafe { options = opt_out; }

	switch (port->iotype) {
	case UPIO_MEM:
		port->mapbase = addr;
		break;
	case UPIO_MEM16:
		port->regshift = 1;
		port->mapbase = addr;
		break;
	case UPIO_MEM32:
	case UPIO_MEM32BE:
		port->regshift = 2;
		port->mapbase = addr;
		break;
	case UPIO_PORT:
		port->iobase = addr;
		break;
	default:
		return -EINVAL;
	}

	if (options)
		earlycon_parse_baud_clk(device, options);

	return 0;
}

static __always_inline int __init
earlycon_call_setup(const struct earlycon_id *match,
		    struct earlycon_device *device, char *__safec_nullable buf)
{
	__unsafe {
		earlycon_init(device,
			      __unsafe_null_terminated_from_indexable(match->name));
		return match->setup ? match->setup(device, buf) : -ENODEV;
	}
}

__unsafe static __always_inline int earlycon_parse_options(char *buf)
{
	return parse_options(&early_console_dev, buf);
}

__unsafe static __always_inline int
earlycon_call_setup_dev(const struct earlycon_id *match,
			char *__safec_nullable buf)
{
	int err = earlycon_call_setup(match, &early_console_dev, buf);

	earlycon_print_info(&early_console_dev);
	return err;
}

static int __init register_earlycon(char *__safec_nullable buf, const struct earlycon_id *match)
{
	int err;
	bool has_write;

	/* On parsing error, pass the options buf to the setup function */
	if (buf && !earlycon_parse_options(buf))
		buf = NULL;

	spin_lock_init(&early_console_dev.port.lock);
	if (!early_console_dev.port.uartclk)
		early_console_dev.port.uartclk = BASE_BAUD * 16;
	if (early_console_dev.port.mapbase)
		early_console_dev.port.membase =
			earlycon_map(early_console_dev.port.mapbase, 64);

	err = earlycon_call_setup_dev(match, buf);
	if (err < 0)
		return err;
	__unsafe { has_write = early_console_dev.con->write != NULL; }
	if (!has_write)
		return -ENODEV;

	__unsafe { register_console(early_console_dev.con); }
	return 0;
}

__unsafe static __always_inline const struct earlycon_id *__bidi_indexable
earlycon_table_entries(size_t *nr_entries)
{
	size_t tbl_bytes = (unsigned long)__earlycon_table_end -
			   (unsigned long)__earlycon_table;

	*nr_entries = tbl_bytes / sizeof(struct earlycon_id);
	return __unsafe_forge_bidi_indexable(const struct earlycon_id *,
					     __earlycon_table, tbl_bytes);
}

__unsafe static __always_inline char *__bidi_indexable
earlycon_forge_buf(char *buf_in)
{
	size_t buf_len = strlen(__unsafe_forge_null_terminated(const char *, buf_in)) + 1;

	return __unsafe_forge_bidi_indexable(char *, buf_in, buf_len);
}

static __always_inline bool
earlycon_match_name(const char *__bidi_indexable buf,
		    const struct earlycon_id *match, size_t *len_out)
{
	__unsafe {
		const char *__null_terminated mname =
			__unsafe_null_terminated_from_indexable(match->name);
		size_t len = strlen(mname);

		*len_out = len;
		return !strncmp(__unsafe_null_terminated_from_indexable(buf), mname, len);
	}
}

/**
 *	setup_earlycon - match and register earlycon console
 *	@buf:	earlycon param string
 *
 *	Registers the earlycon console matching the earlycon specified
 *	in the param string @buf. Acceptable param strings are of the form
 *	   <name>,io|mmio|mmio32|mmio32be,<addr>,<options>
 *	   <name>,0x<addr>,<options>
 *	   <name>,<options>
 *	   <name>
 *
 *	Only for the third form does the earlycon setup() method receive the
 *	<options> string in the 'options' parameter; all other forms set
 *	the parameter to NULL.
 *
 *	Returns 0 if an attempt to register the earlycon was made,
 *	otherwise negative error code
 */
int __init setup_earlycon(char *buf_in)
{
	const struct earlycon_id *__bidi_indexable table_start;
	size_t nr_entries, i;
	char *__bidi_indexable buf;
	bool empty_compatible = true;

	if (!buf_in || !buf_in[0])
		return -EINVAL;

	if (console_is_registered(&early_con))
		return -EALREADY;

	buf = earlycon_forge_buf(buf_in);
	table_start = earlycon_table_entries(&nr_entries);

again:
	for (i = 0; i < nr_entries; i++) {
		const struct earlycon_id *match = &table_start[i];
		size_t len;

		if (!earlycon_match_name(buf, match, &len))
			continue;

		/* prefer entries with empty compatible */
		if (empty_compatible && *match->compatible)
			continue;

		if (buf[len]) {
			if (buf[len] != ',')
				continue;
			buf += len + 1;
			return register_earlycon(buf, match);
		}
		return register_earlycon(NULL, match);
	}

	if (empty_compatible) {
		empty_compatible = false;
		goto again;
	}

	return -ENOENT;
}

/*
 * This defers the initialization of the early console until after ACPI has
 * been initialized.
 */
__unsafe bool earlycon_acpi_spcr_enable __initdata;

/* early_param wrapper for setup_earlycon() */
static int __init param_setup_earlycon(char *__safec_nullable buf)
{
	int err;

	/* Just 'earlycon' is a valid param for devicetree and ACPI SPCR. */
	if (!buf || !buf[0]) {
		if (IS_ENABLED(CONFIG_ACPI_SPCR_TABLE)) {
			earlycon_acpi_spcr_enable = true;
			return 0;
		} else if (!buf) {
			return early_init_dt_scan_chosen_stdout();
		}
	}

	err = setup_earlycon(buf);
	if (err == -ENOENT || err == -EALREADY)
		return 0;
	return err;
}
early_param("earlycon", param_setup_earlycon);

/*
 * The `console` parameter is overloaded. It's handled here as an early param
 * and in `printk.c` as a late param. It's possible to specify an early
 * `bootconsole` using `earlycon=uartXXXX` (handled above), or via
 * the `console=uartXXX` alias. See the comment in `8250_early.c`.
 */
static int __init param_setup_earlycon_console_alias(char *__safec_nullable buf)
{
	/*
	 * A plain `console` parameter must not enable the SPCR `bootconsole`
	 * like a plain `earlycon` does.
	 *
	 * A `console=` parameter that specifies an empty value is used to
	 * disable the `console`, not the `earlycon` `bootconsole`. The
	 * disabling of the `console` is handled by `printk.c`.
	 */
	if (!buf || !buf[0])
		return 0;

	return param_setup_earlycon(buf);
}
early_param("console", param_setup_earlycon_console_alias);

#ifdef CONFIG_OF_EARLY_FLATTREE

int __init of_setup_earlycon(const struct earlycon_id *match,
			     unsigned long node,
			     const char *options)
{
	int err;
	struct uart_port *port = &early_console_dev.port;
	const __be32 *val;
	bool big_endian;
	u64 addr;

	if (console_is_registered(&early_con))
		return -EALREADY;

	spin_lock_init(&port->lock);
	port->iotype = UPIO_MEM;
	addr = of_flat_dt_translate_address(node);
	if (addr == OF_BAD_ADDR) {
		pr_warn("[%s] bad address\n", match->name);
		return -ENXIO;
	}
	port->mapbase = addr;

	val = of_get_flat_dt_prop(node, "reg-offset", NULL);
	if (val)
		port->mapbase += be32_to_cpu(*val);
	port->membase = earlycon_map(port->mapbase, SZ_4K);

	val = of_get_flat_dt_prop(node, "reg-shift", NULL);
	if (val)
		port->regshift = be32_to_cpu(*val);
	big_endian = of_get_flat_dt_prop(node, "big-endian", NULL) != NULL ||
		(IS_ENABLED(CONFIG_CPU_BIG_ENDIAN) &&
		 of_get_flat_dt_prop(node, "native-endian", NULL) != NULL);
	val = of_get_flat_dt_prop(node, "reg-io-width", NULL);
	if (val) {
		switch (be32_to_cpu(*val)) {
		case 1:
			port->iotype = UPIO_MEM;
			break;
		case 2:
			port->iotype = UPIO_MEM16;
			break;
		case 4:
			port->iotype = (big_endian) ? UPIO_MEM32BE : UPIO_MEM32;
			break;
		default:
			pr_warn("[%s] unsupported reg-io-width\n", match->name);
			return -EINVAL;
		}
	}

	val = of_get_flat_dt_prop(node, "current-speed", NULL);
	if (val)
		early_console_dev.baud = be32_to_cpu(*val);

	val = of_get_flat_dt_prop(node, "clock-frequency", NULL);
	if (val)
		port->uartclk = be32_to_cpu(*val);

	if (options) {
		early_console_dev.baud = simple_strtoul(options, NULL, 0);
		strscpy(early_console_dev.options, options,
			sizeof(early_console_dev.options));
	}
	earlycon_init(&early_console_dev, match->name);
	err = match->setup(&early_console_dev, options);
	earlycon_print_info(&early_console_dev);
	if (err < 0)
		return err;
	if (!early_console_dev.con->write)
		return -ENODEV;


	register_console(early_console_dev.con);
	return 0;
}

#endif /* CONFIG_OF_EARLY_FLATTREE */
