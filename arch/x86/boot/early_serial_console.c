// SPDX-License-Identifier: GPL-2.0
/*
 * Serial port routines for use during early boot reporting. This code is
 * included from both the compressed kernel and the regular kernel.
 */
#include "boot.h"

#define DEFAULT_SERIAL_PORT 0x3f8 /* ttyS0 */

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

#define DEFAULT_BAUD 9600
#define BASE_BAUD (1843200 / 16)

static void early_serial_init(int port, int baud)
{
	unsigned char c;
	unsigned divisor;

	outb(0x3, port + LCR);	/* 8n1 */
	outb(0, port + IER);	/* no interrupt */
	outb(0, port + FCR);	/* no fifo */
	outb(0x3, port + MCR);	/* DTR + RTS */

	divisor	= BASE_BAUD / baud;
	c = inb(port + LCR);
	outb(c | DLAB, port + LCR);
	outb(divisor & 0xff, port + DLL);
	outb((divisor >> 8) & 0xff, port + DLH);
	outb(c & ~DLAB, port + LCR);

	early_serial_base = port;
}

static void parse_earlyprintk(void)
{
	int baud = DEFAULT_BAUD;
	char arg[32];
	int pos = 0;
	int port = 0;

	if (cmdline_find_option("earlyprintk", arg, sizeof(arg)) > 0) {
#if defined(__SAFE_C__) && defined(_LINUX_KSTRTOX_H)
		char *__single e;
#else
		char *e;
#endif

		if (!strncmp(arg, "serial", 6)) {
			port = DEFAULT_SERIAL_PORT;
			pos += 6;
		}

		if (arg[pos] == ',')
			pos++;

		/*
		 * make sure we have
		 *	"serial,0x3f8,115200"
		 *	"serial,ttyS0,115200"
		 *	"ttyS0,115200"
		 */
		if (pos == 7 && !strncmp(arg + pos, "0x", 2)) {
#if defined(__SAFE_C__) && defined(_LINUX_KSTRTOX_H)
			__unsafe {
				port = simple_strtoull(__unsafe_forge_null_terminated(const char *, arg + pos), &e, 16);
				if (port == 0 || (unsigned long)(arg + pos) == (unsigned long)e)
					port = DEFAULT_SERIAL_PORT;
				else
					pos = (unsigned long)e - (unsigned long)arg;
			}
#else
			port = simple_strtoull(arg + pos, &e, 16);
			if (port == 0 || arg + pos == e)
				port = DEFAULT_SERIAL_PORT;
			else
				pos = e - arg;
#endif
		} else if (!strncmp(arg + pos, "ttyS", 4)) {
			/* += strlen("ttyS"); */
			pos += 4;

			if (arg[pos++] == '1')
				port = 0x2f8; /* ttyS1 */
			else
				port = DEFAULT_SERIAL_PORT;
		}

		if (arg[pos] == ',')
			pos++;

#if defined(__SAFE_C__) && defined(_LINUX_KSTRTOX_H)
		__unsafe {
			baud = simple_strtoull(__unsafe_forge_null_terminated(const char *, arg + pos), &e, 0);
		}
		if (baud == 0 || (unsigned long)(arg + pos) == (unsigned long)e)
#else
		baud = simple_strtoull(arg + pos, &e, 0);
		if (baud == 0 || arg + pos == e)
#endif
			baud = DEFAULT_BAUD;
	}

	if (port)
		early_serial_init(port, baud);
}

static unsigned int probe_baud(int port)
{
	unsigned char lcr, dll, dlh;
	unsigned int quot;

	lcr = inb(port + LCR);
	outb(lcr | DLAB, port + LCR);
	dll = inb(port + DLL);
	dlh = inb(port + DLH);
	outb(lcr, port + LCR);
	quot = (dlh << 8) | dll;

	return BASE_BAUD / quot;
}

static void parse_console_uart8250(void)
{
#if defined(__SAFE_C__) && defined(_LINUX_KSTRTOX_H)
	char optstr[64], *__single options;
#else
	char optstr[64], *options;
#endif
	int baud;
	int port = 0;

	/*
	 * console=uart8250,io,0x3f8,115200n8
	 * need to make sure it is last one console !
	 */
	if (cmdline_find_option("console", optstr, sizeof(optstr)) <= 0)
		return;

#if defined(__SAFE_C__) && defined(_LINUX_KSTRTOX_H)
	__unsafe {
		if (!strncmp(optstr, "uart8250,io,", 12))
			port = simple_strtoull(__unsafe_forge_null_terminated(const char *, optstr + 12), &options, 0);
		else if (!strncmp(optstr, "uart,io,", 8))
			port = simple_strtoull(__unsafe_forge_null_terminated(const char *, optstr + 8), &options, 0);
		else
			return;
	}

	if (options && (options[0] == ',')) {
		__unsafe {
			baud = simple_strtoull(__unsafe_forge_null_terminated(const char *,
				__unsafe_forge_bidi_indexable(char *, options, 2) + 1), NULL, 0);
		}
		if (!baud)
			baud = DEFAULT_BAUD;
	} else {
		baud = probe_baud(port);
	}
#else
	options = optstr;

	if (!strncmp(options, "uart8250,io,", 12))
		port = simple_strtoull(options + 12, &options, 0);
	else if (!strncmp(options, "uart,io,", 8))
		port = simple_strtoull(options + 8, &options, 0);
	else
		return;

	if (options && (options[0] == ',')) {
		baud = simple_strtoull(options + 1, NULL, 0);
		if (!baud)
			baud = DEFAULT_BAUD;
	} else {
		baud = probe_baud(port);
	}
#endif

	if (port)
		early_serial_init(port, baud);
}

void console_init(void)
{
	parse_earlyprintk();

	if (!early_serial_base)
		parse_console_uart8250();
}
