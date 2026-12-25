// SPDX-License-Identifier: GPL-2.0
#include <linux/console.h>
#include <linux/kernel.h>
#include <linux/kexec.h>
#include <linux/init.h>
#include <linux/string.h>
#include <linux/screen_info.h>
#include <linux/usb/ch9.h>
#include <linux/pci_regs.h>
#include <linux/pci_ids.h>
#include <linux/errno.h>
#include <linux/pgtable.h>
#include <asm/io.h>
#include <asm/processor.h>
#include <asm/fcntl.h>
#include <asm/setup.h>
#include <xen/hvc-console.h>
#include <asm/pci-direct.h>
#include <asm/fixmap.h>
#include <linux/usb/ehci_def.h>
#include <linux/usb/xhci-dbgp.h>
#include <asm/pci_x86.h>
#include <linux/static_call.h>

/* Simple VGA output */
#define VGABASE		(__ISA_IO_base + 0xb8000)

__unsafe static int max_ypos = 25, max_xpos = 80;
__unsafe static int current_ypos = 25, current_xpos;

__unsafe static inline u16 early_vga_readw(unsigned int off)
{
#ifdef __SAFE_C__
	return readw(__unsafe_forge_single(const volatile void __iomem *,
					   (void *)(VGABASE + off)));
#else
	return readw(VGABASE + off);
#endif
}

__unsafe static inline void early_vga_writew(u16 val, unsigned int off)
{
#ifdef __SAFE_C__
	writew(val, __unsafe_forge_single(volatile void __iomem *,
					  (void *)(VGABASE + off)));
#else
	writew(val, VGABASE + off);
#endif
}

__unsafe static inline const char *early_as_cstr(const void *s)
{
	return __unsafe_forge_null_terminated(const char *, s);
}

static inline const char *early_str_adv(const char *s, size_t n)
{
	while (n-- && *s)
		s++;
	return s;
}

static void early_vga_write(struct console *con, const char *str, unsigned n)
{
	char c;
	int  i, k, j;

	while (n > 0) {
		c = *str;
		if (c == '\0')
			break;
		n--;
		if (n > 0)
			str++;
		if (current_ypos >= max_ypos) {
			/* scroll 1 line up */
			for (k = 1, j = 0; k < max_ypos; k++, j++) {
				for (i = 0; i < max_xpos; i++) {
					early_vga_writew(early_vga_readw(2 * (max_xpos * k + i)),
							 2 * (max_xpos * j + i));
				}
			}
			for (i = 0; i < max_xpos; i++)
				early_vga_writew(0x720, 2 * (max_xpos * j + i));
			current_ypos = max_ypos-1;
		}
#ifdef CONFIG_KGDB_KDB
		if (c == '\b') {
			if (current_xpos > 0)
				current_xpos--;
		} else if (c == '\r') {
			current_xpos = 0;
		} else
#endif
		if (c == '\n') {
			current_xpos = 0;
			current_ypos++;
		} else if (c != '\r')  {
			early_vga_writew(((0x7 << 8) | (unsigned short)c),
					 2 * (max_xpos * current_ypos + current_xpos++));
			if (current_xpos >= max_xpos) {
				current_xpos = 0;
				current_ypos++;
			}
		}
	}
}

__unsafe static struct console early_vga_console = {
	.name =		"earlyvga",
	.write =	early_vga_write,
	.flags =	CON_PRINTBUFFER,
	.index =	-1,
};

/* Serial functions loosely based on a similar package from Klaus P. Gerlicher */

__unsafe static unsigned long early_serial_base = 0x3f8;  /* ttyS0 */

#define XMTRDY          0x20

#define DLAB		0x80

#define TXR             0       /*  Transmit register (WRITE) */
#define RXR             0       /*  Receive register  (READ)  */
#define IER             1       /*  Interrupt Enable          */
#define IIR             2       /*  Interrupt ID              */
#define FCR             2       /*  FIFO control              */
#define LCR             3       /*  Line control              */
#define MCR             4       /*  Modem control             */
#define LSR             5       /*  Line Status               */
#define MSR             6       /*  Modem Status              */
#define DLL             0       /*  Divisor Latch Low         */
#define DLH             1       /*  Divisor latch High        */

static __noendbr unsigned int io_serial_in(unsigned long addr, int offset)
{
	return inb(addr + offset);
}
ANNOTATE_NOENDBR_SYM(io_serial_in);

static __noendbr void io_serial_out(unsigned long addr, int offset, int value)
{
	outb(value, addr + offset);
}
ANNOTATE_NOENDBR_SYM(io_serial_out);

__unsafe extern struct static_call_key STATIC_CALL_KEY(serial_in);
DEFINE_STATIC_CALL(serial_in, io_serial_in);
__unsafe extern struct static_call_key STATIC_CALL_KEY(serial_out);
DEFINE_STATIC_CALL(serial_out, io_serial_out);

__unsafe static __always_inline unsigned int
early_serial_in(unsigned long addr, int offset)
{
	return static_call(serial_in)(addr, offset);
}

__unsafe static __always_inline void
early_serial_out(unsigned long addr, int offset, int value)
{
	static_call(serial_out)(addr, offset, value);
}

__unsafe static __always_inline bool early_serial_is_io(void)
{
	return static_call_query(serial_in) == io_serial_in;
}

__unsafe static __always_inline unsigned long
early_strtoul(const char *s, size_t *consumed, unsigned int base)
{
	char *__single e;
	unsigned long val = simple_strtoul(s, &e, base);

	*consumed = (size_t)(e - s);
	return val;
}

__unsafe static __always_inline unsigned long long
early_strtoull(const char *s, size_t *consumed, unsigned int base)
{
	char *__single e;
	unsigned long long val = simple_strtoull(s, &e, base);

	*consumed = (size_t)(e - s);
	return val;
}

__unsafe static __always_inline unsigned long
early_ioremap_addr(resource_size_t phys_addr, unsigned long size)
{
	return (unsigned long)early_ioremap(phys_addr, size);
}

__unsafe static __always_inline bool early_console_is_set(void)
{
	return early_console != NULL;
}

__unsafe static __always_inline void early_console_set(struct console *con)
{
	early_console = con;
}

static int early_serial_putc(unsigned char ch)
{
	unsigned timeout = 0xffff;

	while ((early_serial_in(early_serial_base, LSR) & XMTRDY) == 0 && --timeout)
		cpu_relax();
	early_serial_out(early_serial_base, TXR, ch);
	return timeout ? 0 : -1;
}

static void early_serial_write(struct console *con, const char *s, unsigned n)
{
	while (n > 0) {
		char c = *s;

		if (!c)
			break;
		n--;
		if (n > 0)
			s++;
		if (c == '\n')
			early_serial_putc('\r');
		early_serial_putc(c);
	}
}

static __init void early_serial_hw_init(unsigned divisor)
{
	unsigned char c;

	early_serial_out(early_serial_base, LCR, 0x3);	/* 8n1 */
	early_serial_out(early_serial_base, IER, 0);	/* no interrupt */
	early_serial_out(early_serial_base, FCR, 0);	/* no fifo */
	early_serial_out(early_serial_base, MCR, 0x3);	/* DTR + RTS */

	c = early_serial_in(early_serial_base, LCR);
	early_serial_out(early_serial_base, LCR, c | DLAB);
	early_serial_out(early_serial_base, DLL, divisor & 0xff);
	early_serial_out(early_serial_base, DLH, (divisor >> 8) & 0xff);
	early_serial_out(early_serial_base, LCR, c & ~DLAB);

#if defined(CONFIG_KEXEC_CORE) && defined(CONFIG_X86_64)
	if (early_serial_is_io())
		kexec_debug_8250_port = early_serial_base;
#endif
}

#define DEFAULT_BAUD 9600

static __init void early_serial_init(const char *s)
{
	unsigned divisor;
	unsigned long baud = DEFAULT_BAUD;
	size_t consumed;
	const char *__null_terminated __safec_nullable comma;

	if (*s == ',')
		++s;

	if (*s) {
		unsigned port;
		if (!strncmp(s, "0x", 2)) {
			early_serial_base = early_strtoul(s, &consumed, 16);
		} else {
			static const int __initconst bases[] = { 0x3f8, 0x2f8 };

			if (!strncmp(s, "ttyS", 4))
				s = early_str_adv(s, 4);
			port = early_strtoul(s, &consumed, 10);
			if (port > 1 || consumed == 0)
				port = 0;
			early_serial_base = bases[port];
		}
		comma = strchr(s, ',');
		if (comma && *comma) {
			const char *next = comma;

			s = next + 1;
		} else {
			s = "";
		}
	}

	if (*s) {
		baud = early_strtoull(s, &consumed, 0);

		if (baud == 0 || consumed == 0)
			baud = DEFAULT_BAUD;
	}

	/* Convert from baud to divisor value */
	divisor = 115200 / baud;

	/* Set up the HW */
	early_serial_hw_init(divisor);
}

__unsafe static __noendbr void mem32_serial_out(unsigned long addr, int offset, int value)
{
#ifdef __SAFE_C__
	u32 __iomem *vaddr;

	vaddr = __unsafe_forge_single(u32 __iomem *,
				      (void *)(addr + (long)offset * (long)sizeof(u32)));
	writel(value, vaddr);
#else
	u32 __iomem *vaddr = (u32 __iomem *)addr;
	/* shift implied by pointer type */
	writel(value, vaddr + offset);
#endif
}
ANNOTATE_NOENDBR_SYM(mem32_serial_out);

__unsafe static __noendbr unsigned int mem32_serial_in(unsigned long addr, int offset)
{
#ifdef __SAFE_C__
	u32 __iomem *vaddr;

	vaddr = __unsafe_forge_single(u32 __iomem *,
				      (void *)(addr + (long)offset * (long)sizeof(u32)));
	return readl(vaddr);
#else
	u32 __iomem *vaddr = (u32 __iomem *)addr;
	/* shift implied by pointer type */
	return readl(vaddr + offset);
#endif
}
ANNOTATE_NOENDBR_SYM(mem32_serial_in);

__unsafe static __always_inline void early_serial_use_mem32(void)
{
	static_call_update(serial_in, mem32_serial_in);
	static_call_update(serial_out, mem32_serial_out);
}

/*
 * early_mmio_serial_init() - Initialize MMIO-based early serial console.
 * @s: MMIO-based serial specification.
 */
static __init void early_mmio_serial_init(const char *s)
{
	unsigned long baudrate;
	unsigned long membase;
	size_t consumed;
	const char *__null_terminated __safec_nullable comma;

	if (*s == ',')
		s++;

	if (!strncmp(s, "0x", 2)) {
		/* NB: only 32-bit addresses are supported. */
		membase = early_strtoul(s, &consumed, 16);
		early_serial_base = early_ioremap_addr(membase, PAGE_SIZE);

		early_serial_use_mem32();

		comma = strchr(s, ',');
		if (comma && *comma) {
			const char *next = comma;

			s = next + 1;
		} else {
			s = "";
		}
	}

	if (!strncmp(s, "nocfg", 5)) {
		baudrate = 0;
	} else {
		baudrate = early_strtoul(s, &consumed, 0);
		if (baudrate == 0 || consumed == 0)
			baudrate = DEFAULT_BAUD;
	}

	if (baudrate)
		early_serial_hw_init(115200 / baudrate);
}

#ifdef CONFIG_PCI
/*
 * early_pci_serial_init()
 *
 * This function is invoked when the early_printk param starts with "pciserial"
 * The rest of the param should be "[force],B:D.F,baud", where B, D & F describe
 * the location of a PCI device that must be a UART device. "force" is optional
 * and overrides the use of an UART device with a wrong PCI class code.
 */
static __init void early_pci_serial_init(const char *s)
{
	unsigned divisor;
	unsigned long baud = DEFAULT_BAUD;
	u8 bus, slot, func;
	u32 classcode, bar0;
	u16 cmdreg;
	size_t consumed;
	int force = 0;

	if (*s == ',')
		++s;

	if (*s == 0)
		return;

	/* Force the use of an UART device with wrong class code */
	if (!strncmp(s, "force,", 6)) {
		force = 1;
		s = early_str_adv(s, 6);
	}

	/*
	 * Part the param to get the BDF values
	 */
	bus = (u8)early_strtoul(s, &consumed, 16);
	s = early_str_adv(s, consumed);
	if (*s != ':')
		return;
	++s;
	slot = (u8)early_strtoul(s, &consumed, 16);
	s = early_str_adv(s, consumed);
	if (*s != '.')
		return;
	++s;
	func = (u8)early_strtoul(s, &consumed, 16);
	s = early_str_adv(s, consumed);

	/* A baud might be following */
	if (*s == ',')
		s++;

	/*
	 * Find the device from the BDF
	 */
	cmdreg = read_pci_config(bus, slot, func, PCI_COMMAND);
	classcode = read_pci_config(bus, slot, func, PCI_CLASS_REVISION);
	bar0 = read_pci_config(bus, slot, func, PCI_BASE_ADDRESS_0);

	/*
	 * Verify it is a 16550-UART type device
	 */
	if (((classcode >> 16 != PCI_CLASS_COMMUNICATION_MODEM) &&
	     (classcode >> 16 != PCI_CLASS_COMMUNICATION_SERIAL)) ||
	    (((classcode >> 8) & 0xff) != PCI_SERIAL_16550_COMPATIBLE)) {
		if (!force)
			return;
	}

	/*
	 * Determine if it is IO or memory mapped
	 */
	if ((bar0 & PCI_BASE_ADDRESS_SPACE) == PCI_BASE_ADDRESS_SPACE_IO) {
		/* it is IO mapped */
		early_serial_base = bar0 & PCI_BASE_ADDRESS_IO_MASK;
		write_pci_config(bus, slot, func, PCI_COMMAND,
				 cmdreg|PCI_COMMAND_IO);
	} else {
		/* It is memory mapped - assume 32-bit alignment */
		early_serial_use_mem32();
		/* WARNING! assuming the address is always in the first 4G */
		early_serial_base =
			early_ioremap_addr(bar0 & PCI_BASE_ADDRESS_MEM_MASK, 0x10);
#if defined(CONFIG_KEXEC_CORE) && defined(CONFIG_X86_64)
		kexec_debug_8250_mmio32 = bar0 & PCI_BASE_ADDRESS_MEM_MASK;
#endif
		write_pci_config(bus, slot, func, PCI_COMMAND,
				 cmdreg|PCI_COMMAND_MEMORY);
	}

	/*
	 * Initialize the hardware
	 */
	if (*s) {
		if (strcmp(s, "nocfg") == 0)
			/* Sometimes, we want to leave the UART alone
			 * and assume the BIOS has set it up correctly.
			 * "nocfg" tells us this is the case, and we
			 * should do no more setup.
			 */
			return;
		if (kstrtoul(s, 0, &baud) < 0 || baud == 0)
			baud = DEFAULT_BAUD;
	}

	/* Convert from baud to divisor value */
	divisor = 115200 / baud;

	/* Set up the HW */
	early_serial_hw_init(divisor);
}
#endif

__unsafe static struct console early_serial_console = {
	.name =		"earlyser",
	.write =	early_serial_write,
	.flags =	CON_PRINTBUFFER,
	.index =	-1,
};

static void early_console_register(struct console *con, int keep_early)
{
	if (con->index != -1) {
		char name[sizeof(con->name)];

		memcpy(name, con->name, sizeof(name));
		name[sizeof(name) - 1] = '\0';
		printk(KERN_CRIT "ERROR: earlyprintk= %s already used\n",
		       name);
		return;
	}
	if (keep_early)
		con->flags &= ~CON_BOOT;
	else
		con->flags |= CON_BOOT;
	early_console_set(con);
	register_console(con);
}

static int __init setup_early_printk(char *__safec_nullable raw_buf)
{
	const char *__null_terminated buf;
	int keep;

	if (!raw_buf)
		return 0;

	if (early_console_is_set())
		return 0;

	buf = early_as_cstr(raw_buf);
	keep = (strstr(buf, "keep") != NULL);

	while (*buf != '\0') {
		if (!strncmp(buf, "mmio32", 6)) {
			buf = early_str_adv(buf, 6);
			early_mmio_serial_init(buf);
			early_console_register(&early_serial_console, keep);
		}
		if (!strncmp(buf, "serial", 6)) {
			buf = early_str_adv(buf, 6);
			early_serial_init(buf);
			early_console_register(&early_serial_console, keep);
			if (!strncmp(buf, ",ttyS", 5))
				buf = early_str_adv(buf, 5);
		}
		if (!strncmp(buf, "ttyS", 4)) {
			early_serial_init(early_str_adv(buf, 4));
			early_console_register(&early_serial_console, keep);
		}
#ifdef CONFIG_PCI
		if (!strncmp(buf, "pciserial", 9)) {
			buf = early_str_adv(buf, 9); /* Keep from match the above "pciserial" */
			early_pci_serial_init(buf);
			early_console_register(&early_serial_console, keep);
		}
#endif
		if (!strncmp(buf, "vga", 3) &&
		    boot_params.screen_info.orig_video_isVGA == 1) {
			max_xpos = boot_params.screen_info.orig_video_cols;
			max_ypos = boot_params.screen_info.orig_video_lines;
			current_ypos = boot_params.screen_info.orig_y;
			early_console_register(&early_vga_console, keep);
		}
#ifdef CONFIG_EARLY_PRINTK_DBGP
		if (!strncmp(buf, "dbgp", 4) && !early_dbgp_init(early_str_adv(buf, 4)))
			early_console_register(&early_dbgp_console, keep);
#endif
#ifdef CONFIG_HVC_XEN
		if (!strncmp(buf, "xen", 3))
			early_console_register(&xenboot_console, keep);
#endif
#ifdef CONFIG_EARLY_PRINTK_USB_XDBC
		if (!strncmp(buf, "xdbc", 4))
			early_xdbc_parse_parameter(early_str_adv(buf, 4), keep);
#endif

		if (*buf == '\0')
			break;
		buf++;
	}
	return 0;
}

early_param("earlyprintk", setup_early_printk);
