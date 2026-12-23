// SPDX-License-Identifier: GPL-2.0+
/*
 *  Driver core for serial ports
 *
 *  Based on drivers/char/serial.c, by Linus Torvalds, Theodore Ts'o.
 *
 *  Copyright 1999 ARM Limited
 *  Copyright (C) 2000-2001 Deep Blue Solutions Ltd.
 */
#include <linux/module.h>
#include <linux/tty.h>
#include <linux/tty_flip.h>
#include <linux/slab.h>
#include <linux/sched/signal.h>
#include <linux/init.h>
#include <linux/console.h>
#include <linux/ctype.h>
#include <linux/gpio/consumer.h>
#include <linux/kernel.h>
#include <linux/of.h>
#include <linux/pm_runtime.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/device.h>
#include <linux/serial.h> /* for serial_state and serial_icounter_struct */
#include <linux/serial_core.h>
#include <linux/sysrq.h>
#include <linux/delay.h>
#include <linux/mutex.h>
#include <linux/math64.h>
#include <linux/security.h>

#include <linux/irq.h>
#include <linux/uaccess.h>

#include "serial_base.h"

/*
 * This is used to lock changes in serial line configuration.
 */
__unsafe static DEFINE_MUTEX(port_mutex);

/*
 * lockdep: port->lock is initialized in two places, but we
 *          want only one lock-class:
 */
__unsafe static struct lock_class_key port_lock_key;

#define HIGH_BITS_OFFSET	((sizeof(long)-sizeof(int))*8)

/*
 * Max time with active RTS before/after data is sent.
 */
#define RS485_MAX_RTS_DELAY	100 /* msecs */

static void uart_change_pm(struct uart_state *state,
			   enum uart_pm_state pm_state);

static void uart_port_shutdown(struct tty_port *port);

#ifdef __SAFE_C__
__unsafe static inline struct uart_state *__single uart_tty_state(struct tty_struct *tty)
{
	return tty->driver_data;
}

__unsafe static inline struct uart_state *__single __safec_nullable
uart_tty_state_or_null(struct tty_struct *tty)
{
	return tty->driver_data;
}

__unsafe static inline struct tty_port *__single uart_dev_tty_port(struct device *dev)
{
	return dev_get_drvdata(dev);
}
#else
static inline struct uart_state *uart_tty_state(struct tty_struct *tty)
{
	return tty->driver_data;
}

static inline struct uart_state *uart_tty_state_or_null(struct tty_struct *tty)
{
	return tty->driver_data;
}

static inline struct tty_port *uart_dev_tty_port(struct device *dev)
{
	return dev_get_drvdata(dev);
}
#endif

#ifdef __SAFE_C__
__unsafe static inline struct uart_state *uart_drv_state(struct uart_driver *drv,
							 unsigned int line)
{
	struct uart_state *__bidi_indexable states;

	states = __unsafe_forge_bidi_indexable(struct uart_state *,
		drv->state, drv->nr * sizeof(*drv->state));
	return &states[line];
}
#else
static inline struct uart_state *uart_drv_state(struct uart_driver *drv,
						unsigned int line)
{
	return drv->state + line;
}
#endif

#ifdef __SAFE_C__
#define __sc_owned _Owned
#define __sc_static _Static
#define __sc_nt __null_terminated
#define sc_forge_user(T, a) __unsafe_forge_single(T, a)
#else
#define __sc_owned
#define __sc_static
#define __sc_nt
#define sc_forge_user(T, a) ((T)(a))
#endif

__unsafe static __always_inline void sc_bug_on(bool cond)
{
	BUG_ON(cond);
}

__unsafe static __always_inline struct uart_state *
sc_container_uart_state(struct tty_port *port)
{
	return container_of(port, struct uart_state, port);
}

__unsafe static __always_inline void
sc_port_lock_irq(struct uart_port *uport)
{
	uart_port_lock_irq(uport);
}

__unsafe static __always_inline void
sc_port_unlock_irq(struct uart_port *uport)
{
	uart_port_unlock_irq(uport);
}

__unsafe static __always_inline void
sc_port_lock_irqsave(struct uart_port *uport, unsigned long *flags)
{
	uart_port_lock_irqsave(uport, flags);
}

__unsafe static __always_inline void
sc_port_unlock_irqrestore(struct uart_port *uport, unsigned long flags)
{
	uart_port_unlock_irqrestore(uport, flags);
}

__unsafe static __always_inline bool
sc_tty_port_initialized(const struct tty_port *port)
{
	return tty_port_initialized(port);
}

__unsafe static __always_inline void
sc_tty_port_set_initialized(struct tty_port *port, bool initialized)
{
	tty_port_set_initialized(port, initialized);
}

__unsafe static __always_inline void
sc_tty_port_set_suspended(struct tty_port *port, bool suspended)
{
	tty_port_set_suspended(port, suspended);
}

__unsafe static __always_inline void
sc_tty_port_set_active(struct tty_port *port, bool active)
{
	tty_port_set_active(port, active);
}

__unsafe static __always_inline bool
sc_tty_port_active(const struct tty_port *port)
{
	return tty_port_active(port);
}

__unsafe static __always_inline bool
sc_tty_port_has_xmit_buf(const struct tty_port *port)
{
	return port->xmit_buf != NULL;
}

__unsafe static __always_inline u8 *__sc_owned __safec_nullable
sc_tty_port_try_set_xmit_buf(struct tty_port *port, u8 *__sc_owned buf)
{
	if (!port->xmit_buf) {
		port->xmit_buf = buf;
		kfifo_init(&port->xmit_fifo, port->xmit_buf, PAGE_SIZE);
		return NULL;
	}
	return buf;
}

__unsafe static __always_inline u8 *__sc_owned __safec_nullable
sc_tty_port_take_xmit_buf(struct tty_port *port)
{
	u8 *buf = port->xmit_buf;

	port->xmit_buf = NULL;
	INIT_KFIFO(port->xmit_fifo);
	return buf;
}

__unsafe static __always_inline int
sc_kfifo_put(struct tty_port *port, unsigned char c)
{
	return kfifo_put(&port->xmit_fifo, c);
}

__unsafe static __always_inline bool
sc_uart_console_registered_locked(struct uart_port *port)
{
	return uart_console_registered_locked(port);
}

__unsafe static __always_inline bool sc_uart_cts_enabled(struct uart_port *port)
{
	return uart_cts_enabled(port);
}

__unsafe static __always_inline bool sc_uart_softcts_mode(struct uart_port *port)
{
	return uart_softcts_mode(port);
}

__unsafe static __always_inline void
sc_kfree_u8(u8 *__sc_owned __safec_nullable buf)
{
	kfree(buf);
}

__unsafe static __always_inline void
sc_cons_restore_termios(struct uart_port *uport, struct tty_struct *tty)
{
	if (uport->cons->cflag) {
		tty->termios.c_cflag = uport->cons->cflag;
		tty->termios.c_ispeed = uport->cons->ispeed;
		tty->termios.c_ospeed = uport->cons->ospeed;
		uport->cons->cflag = 0;
		uport->cons->ispeed = 0;
		uport->cons->ospeed = 0;
	}
}

__unsafe static __always_inline void
sc_cons_save_termios(struct uart_port *uport, const struct ktermios *termios)
{
	uport->cons->cflag = termios->c_cflag;
	uport->cons->ispeed = termios->c_ispeed;
	uport->cons->ospeed = termios->c_ospeed;
}

__unsafe static __always_inline void
sc_zero_serial_struct(struct serial_struct *retinfo)
{
	memset(retinfo, 0, sizeof(*retinfo));
}

__unsafe static __always_inline bool
sc_tty_io_error(const struct tty_struct *tty)
{
	return tty_io_error((struct tty_struct *)tty);
}

__unsafe static __always_inline int
sc_tty_port_users(const struct tty_port *port)
{
	return tty_port_users((struct tty_port *)port);
}

__unsafe static __always_inline void sc_set_current_interruptible(void)
{
	set_current_state(TASK_INTERRUPTIBLE);
}

__unsafe static __always_inline void sc_set_current_running(void)
{
	__set_current_state(TASK_RUNNING);
}

__unsafe static __always_inline void sc_device_set_awake_path(struct device *dev)
{
	device_set_awake_path(dev);
}

__unsafe static __always_inline bool
sc_tty_port_suspended(const struct tty_port *port)
{
	return tty_port_suspended((struct tty_port *)port);
}

__unsafe static __always_inline bool
sc_uart_console_hwflow_active(struct uart_port *port)
{
	return uart_console_hwflow_active(port);
}

__unsafe static __always_inline void
sc_uart_port_set_cons(struct uart_port *uport, struct console *__safec_nullable cons)
{
	if (cons)
		uart_port_set_cons(uport, cons);
}

__unsafe static __always_inline void
sc_dcd_change_notify(struct tty_struct *tty, bool active)
{
	struct tty_ldisc *ld = tty_ldisc_ref(tty);

	if (ld) {
		if (ld->ops->dcd_change)
			ld->ops->dcd_change(tty, active);
		tty_ldisc_deref(ld);
	}
}

__unsafe static __always_inline void
sc_init_drv_ports(struct uart_driver *drv, const struct tty_port_operations *ops)
{
	int i;

	for (i = 0; i < drv->nr; i++) {
		struct uart_state *state = uart_drv_state(drv, i);
		struct tty_port *port = &state->port;

		tty_port_init(port);
		port->ops = ops;
	}
}

__unsafe static __always_inline bool sc_uart_tx_stopped(struct uart_port *port)
{
	return uart_tx_stopped(port);
}

static __always_inline bool sc_uart_console(struct uart_port *port)
{
	__unsafe { return uart_console(port); }
}

__unsafe static __always_inline bool
sc_uart_console_registered(struct uart_port *port)
{
	return uart_console_registered(port);
}

__unsafe static __always_inline unsigned long
sc_uart_fifo_timeout(struct uart_port *port)
{
	return uart_fifo_timeout(port);
}

__unsafe static __always_inline int
sc_put_user_uint(unsigned int val, unsigned int __user *uptr)
{
	return put_user(val, uptr);
}

__unsafe static __always_inline struct tty_struct *__safec_nullable
sc_tty_port_tty(struct tty_port *port)
{
	return port->tty;
}

static __always_inline struct tty_port *
sc_uport_tty_port(struct uart_port *uport)
{
	__unsafe { return &uport->state->port; }
}

static __always_inline void sc_uport_mutex_lock(struct uart_port *uport)
{
	struct tty_port *port;

	__unsafe { port = &uport->state->port; }
	mutex_lock(&port->mutex);
}

static __always_inline void sc_uport_mutex_unlock(struct uart_port *uport)
{
	struct tty_port *port;

	__unsafe { port = &uport->state->port; }
	mutex_unlock(&port->mutex);
}

static __always_inline void
sc_uport_wait_add(struct uart_port *uport, struct wait_queue_entry *wait)
{
	struct tty_port *port;

	__unsafe { port = &uport->state->port; }
	add_wait_queue(&port->delta_msr_wait, wait);
}

static __always_inline void
sc_uport_wait_remove(struct uart_port *uport, struct wait_queue_entry *wait)
{
	struct tty_port *port;

	__unsafe { port = &uport->state->port; }
	remove_wait_queue(&port->delta_msr_wait, wait);
}

__unsafe static __always_inline int
sc_port_kfifo_in(struct uart_port *port, const u8 *buf, size_t count)
{
	struct tty_port *tport = &port->state->port;

	if (!tport->xmit_buf)
		return -1;
	return kfifo_in(&tport->xmit_fifo, buf, count);
}

__unsafe static __always_inline bool sc_irq_is_wakeup_set(unsigned int irq)
{
	struct irq_data *d = irq_get_irq_data(irq);

	return d && irqd_is_wakeup_set(d);
}

static __always_inline dev_t
sc_uport_devt(struct uart_driver *drv, struct uart_port *uport)
{
	struct tty_driver *__safec_nullable tty_drv;

	__unsafe { tty_drv = drv->tty_driver; }
	if (!tty_drv)
		return 0;
	return MKDEV(tty_drv->major, tty_drv->minor_start) + uport->line;
}

__unsafe static __always_inline bool sc_signal_pending_current(void)
{
	return signal_pending(current);
}

__unsafe static __always_inline void
sc_init_waitqueue_current(struct wait_queue_entry *wait)
{
	init_waitqueue_entry(wait, current);
	INIT_LIST_HEAD(&wait->entry);
}

__unsafe static __always_inline void
sc_serial_port_out(struct uart_port *uport, int offset, u32 val)
{
	serial_port_out(uport, offset, val);
}

__unsafe static __always_inline void
sc_set_iomem_base(struct serial_struct *retinfo, resource_size_t mapbase)
{
	retinfo->iomem_base = __unsafe_forge_single(void *, (unsigned long)mapbase);
}

__unsafe static __always_inline void
sc_warn_custom_speed(struct uart_port *uport)
{
	dev_notice_ratelimited(uport->dev,
		"%s sets custom speed on %s. This is deprecated.\n",
		current->comm, tty_name(uport->state->port.tty));
}

__unsafe static __always_inline void
sc_dev_warn_port_delay(const struct uart_port *port, bool before, u32 delay_ms, bool clamped)
{
	if (!port->dev)
		return;
	if (before) {
		if (clamped)
			dev_warn_ratelimited(port->dev,
				"%s (%u): RTS delay before sending clamped to %u ms\n",
				port->name, port->line, delay_ms);
		else
			dev_warn_ratelimited(port->dev,
				"%s (%u): RTS delay before sending not supported\n",
				port->name, port->line);
	} else {
		if (clamped)
			dev_warn_ratelimited(port->dev,
				"%s (%u): RTS delay after sending clamped to %u ms\n",
				port->name, port->line, delay_ms);
		else
			dev_warn_ratelimited(port->dev,
				"%s (%u): RTS delay after sending not supported\n",
				port->name, port->line);
	}
}

__unsafe static __always_inline void
sc_dev_warn_port_rts_polarity(const struct uart_port *port, bool on_send)
{
	if (!port->dev)
		return;
	if (on_send)
		dev_warn_ratelimited(port->dev,
			"%s (%u): invalid RTS setting, using RTS_ON_SEND instead\n",
			port->name, port->line);
	else
		dev_warn_ratelimited(port->dev,
			"%s (%u): invalid RTS setting, using RTS_AFTER_SEND instead\n",
			port->name, port->line);
}

/* Callers below wrap arg->userptr conversions for uart_ioctl */

__unsafe static __always_inline struct uart_driver *__single __safec_nullable
sc_tty_driver_state(struct tty_struct *tty)
{
	return tty->driver->driver_state;
}

__unsafe static __always_inline struct uart_driver *__single __safec_nullable
sc_drv_state_from_ttydrv(struct tty_driver *drv)
{
	return drv->driver_state;
}

__unsafe static __always_inline void
sc_tty_set_driver_data(struct tty_struct *tty, struct uart_state *state)
{
	tty->driver_data = state;
}

__unsafe static __always_inline int
sc_uart_tty_port_open(struct tty_struct *tty, struct file *filp)
{
	struct uart_state *state = uart_tty_state(tty);

	return tty_port_open(&state->port, tty, filp);
}

__unsafe static __always_inline struct uart_driver *__single __safec_nullable
sc_seq_uart_driver(struct seq_file *m)
{
	struct tty_driver *__single ttydrv = m->private;

	return ttydrv->driver_state;
}

__unsafe static __always_inline const char *__bidi_indexable
sc_str_to_bidi(const char *p)
{
	const char *__null_terminated np = __unsafe_forge_null_terminated(const char *, p);

	return __unsafe_forge_bidi_indexable(const char *, p, strlen(np) + 1);
}

__unsafe static __always_inline const char *__bidi_indexable
sc_cstr_to_bidi(char *p)
{
	const char *__null_terminated np = __unsafe_forge_null_terminated(const char *, p);

	return __unsafe_forge_bidi_indexable(const char *, p, strlen(np) + 1);
}

__unsafe static __always_inline char *__single __safec_nullable
sc_earlycon_parse_tail(const char *__bidi_indexable bp, resource_size_t *addr)
{
	const char *__null_terminated np = __unsafe_null_terminated_from_indexable(bp);
	char *__null_terminated __safec_nullable opt;

	*addr = simple_strtoull(np, NULL, 0);
	opt = strchr(np, ',');
	if (opt)
		opt++;
	return __unsafe_forge_single(char *, opt);
}

__unsafe static __always_inline unsigned long
sc_simple_strtoul_bidi(const char *__bidi_indexable cp)
{
	return simple_strtoul(__unsafe_null_terminated_from_indexable(cp), NULL, 10);
}

__unsafe static __always_inline void sc_dev_err_drain(struct uart_port *uport)
{
	if (uport->dev)
		dev_err(uport->dev, "%s: Unable to drain transmitter\n", uport->name);
}

__unsafe static __always_inline void
sc_format_ioinfos(const struct uart_port *port, char *buf, size_t size,
		  const char *mmio_width)
{
	if (uart_iotype_mmio(port->iotype)) {
		scnprintf(buf, size, " MMIO%s:%pa", mmio_width, &port->mapbase);
	} else if (uart_iotype_io(port->iotype)) {
		if (port->iotype == UPIO_PORT)
			scnprintf(buf, size, " I/O:0x%lx", port->iobase);
		else if (port->iotype == UPIO_HUB6)
			scnprintf(buf, size, " I/O:0x%lx, offset 0x%x",
				  port->iobase, port->hub6);
	}
}

__unsafe static __always_inline int sc_alloc_drv_states(struct uart_driver *drv)
{
	drv->state = kzalloc_objs(struct uart_state, drv->nr);
	return drv->state ? 0 : -ENOMEM;
}

__unsafe static __always_inline void sc_free_drv_states(struct uart_driver *drv)
{
	kfree(drv->state);
	drv->state = NULL;
}

__unsafe static __always_inline void
sc_init_tty_driver(struct tty_driver *normal, struct uart_driver *drv,
		   const struct tty_operations *ops)
{
	drv->tty_driver = normal;

	normal->driver_name	= drv->driver_name;
	normal->name		= drv->dev_name;
	normal->major		= drv->major;
	normal->minor_start	= drv->minor;
	normal->type		= TTY_DRIVER_TYPE_SERIAL;
	normal->subtype		= SERIAL_TYPE_NORMAL;
	normal->init_termios	= tty_std_termios;
	normal->init_termios.c_cflag = B9600 | CS8 | CREAD | HUPCL | CLOCAL;
	normal->init_termios.c_ispeed = normal->init_termios.c_ospeed = 9600;
	normal->driver_state = drv;
	tty_set_operations(normal, ops);
}

__unsafe static __always_inline void
sc_seq_line_header(struct seq_file *m, unsigned int line, const char *type_str,
		   const char *__bidi_indexable ioinfos, unsigned int irq)
{
#ifdef __SAFE_C__
	const char *__null_terminated ioinfos_str =
		__unsafe_null_terminated_from_indexable(ioinfos);
#else
	const char *ioinfos_str = ioinfos;
#endif
	seq_printf(m, "%u: uart:%s%s irq:%u", line, type_str, ioinfos_str, irq);
}

__unsafe static __always_inline void
sc_seq_line_stats(struct seq_file *m, struct uart_port *uport, unsigned int status)
{
	char stat_buf[32];

	seq_printf(m, " tx:%u rx:%u", uport->icount.tx, uport->icount.rx);
	if (uport->icount.frame)
		seq_printf(m, " fe:%u", uport->icount.frame);
	if (uport->icount.parity)
		seq_printf(m, " pe:%u", uport->icount.parity);
	if (uport->icount.brk)
		seq_printf(m, " brk:%u", uport->icount.brk);
	if (uport->icount.overrun)
		seq_printf(m, " oe:%u", uport->icount.overrun);
	if (uport->icount.buf_overrun)
		seq_printf(m, " bo:%u", uport->icount.buf_overrun);

#define INFOBIT(bit, str) \
	if (uport->mctrl & (bit)) \
		strncat(stat_buf, (str), sizeof(stat_buf) - strlen(stat_buf) - 2)
#define STATBIT(bit, str) \
	if (status & (bit)) \
		strncat(stat_buf, (str), sizeof(stat_buf) - strlen(stat_buf) - 2)

	stat_buf[0] = '\0';
	stat_buf[1] = '\0';
	INFOBIT(TIOCM_RTS, "|RTS");
	STATBIT(TIOCM_CTS, "|CTS");
	INFOBIT(TIOCM_DTR, "|DTR");
	STATBIT(TIOCM_DSR, "|DSR");
	STATBIT(TIOCM_CAR, "|CD");
	STATBIT(TIOCM_RNG, "|RI");
	if (stat_buf[0])
		stat_buf[0] = ' ';

	seq_puts(m, stat_buf);
#undef STATBIT
#undef INFOBIT
}

__unsafe static __always_inline void sc_seq_proc_banner(struct seq_file *m)
{
	seq_printf(m, "serinfo:1.0 driver%s%s revision:%s\n", "", "", "");
}

__unsafe static __always_inline struct uart_driver *__single __safec_nullable
sc_console_uart_driver(struct console *co)
{
	return co->data;
}

__unsafe static __always_inline int
sc_alloc_port_name(struct uart_port *uport, const char *__sc_static dev_name,
		   unsigned int name_base)
{
	uport->name = kasprintf(GFP_KERNEL, "%s%u", dev_name,
				name_base + uport->line);
	return uport->name ? 0 : -ENOMEM;
}

static __always_inline void sc_free_port_name(struct uart_port *uport)
{
#ifdef __SAFE_C__
	__unsafe {
		if (uport->name)
			kfree(__unsafe_null_terminated_to_indexable(uport->name));
	}
#else
	kfree(uport->name);
#endif
}

__unsafe static __always_inline int sc_alloc_tty_groups(struct uart_port *uport,
							const struct attribute_group *grp)
{
#ifdef __SAFE_C__
	const struct attribute_group **__bidi_indexable groups =
		kzalloc_objs(*uport->tty_groups, 3);

	if (!groups)
		return -ENOMEM;
	groups[0] = grp;
	uport->tty_groups = groups;
#else
	uport->tty_groups = kzalloc_objs(*uport->tty_groups, 3);
	if (!uport->tty_groups)
		return -ENOMEM;
	uport->tty_groups[0] = grp;
#endif
	return 0;
}

__unsafe static __always_inline void sc_set_tty_group1(struct uart_port *uport)
{
#ifdef __SAFE_C__
	const struct attribute_group **__bidi_indexable groups =
		__unsafe_forge_bidi_indexable(const struct attribute_group **,
			uport->tty_groups, 3 * sizeof(*uport->tty_groups));

	groups[1] = uport->attr_group;
#else
	uport->tty_groups[1] = uport->attr_group;
#endif
}

__unsafe static __always_inline void sc_free_tty_groups(struct uart_port *uport)
{
	kfree(uport->tty_groups);
}

__unsafe static __always_inline void sc_of_console_check(struct uart_port *uport)
{
	if (uport->cons && uport->dev)
		of_console_check(uport->dev->of_node, uport->cons->name, uport->line);
}

__unsafe static __always_inline void
sc_register_tty_port_dev(struct tty_port *port, struct tty_driver *tty_drv,
			 struct uart_port *uport)
{
	struct device *tty_dev;

	tty_dev = tty_port_register_device_attr_serdev(port, tty_drv,
			uport->line, uport->dev, &uport->port_dev->dev, port,
			uport->tty_groups);
	if (!IS_ERR(tty_dev)) {
		device_set_wakeup_capable(tty_dev, 1);
	} else {
		uport->flags |= UPF_DEAD;
		if (uport->dev)
			dev_err(uport->dev, "Cannot register tty device on line %u\n",
				uport->line);
	}
}

__unsafe static __always_inline void
sc_dev_alert_wrong_port(struct uart_port *uport, struct uart_port *__safec_nullable other)
{
	if (uport->dev)
		dev_alert(uport->dev, "Removing wrong port: %p != %p\n", other, uport);
}

__unsafe static __always_inline bool
sc_port_has_rs485_config(struct uart_port *port)
{
	return port->rs485_config != NULL;
}

__unsafe static __always_inline int
sc_port_call_rs485_config(struct uart_port *port,
			  struct ktermios *__safec_nullable termios,
			  struct serial_rs485 *rs485)
{
	return port->rs485_config(port, termios, rs485);
}

__unsafe static __always_inline bool
sc_port_has_iso7816_config(struct uart_port *port)
{
	return port->iso7816_config != NULL;
}

__unsafe static __always_inline int
sc_port_call_iso7816_config(struct uart_port *port,
			    struct serial_iso7816 *iso7816)
{
	return port->iso7816_config(port, iso7816);
}

__unsafe static __always_inline bool sc_device_may_wakeup(struct device *dev)
{
	return device_may_wakeup(dev);
}

static int uart_dcd_enabled(const struct uart_port *uport)
{
	return !!(uport->status & UPSTAT_DCD_ENABLE);
}

static inline struct uart_port *__safec_nullable uart_port_ref(struct uart_state *state)
{
	if (atomic_add_unless(&state->refcount, 1, 0))
		__unsafe { return state->uart_port; }
	return NULL;
}

static inline void uart_port_deref(struct uart_port *uport)
{
	struct uart_state *state;

	__unsafe { state = uport->state; }
	if (atomic_dec_and_test(&state->refcount))
		wake_up(&state->remove_wait);
}

static inline struct uart_port *__safec_nullable
uart_port_ref_lock(struct uart_state *state, unsigned long *flags)
{
	struct uart_port *__safec_nullable uport = uart_port_ref(state);

	if (uport)
		sc_port_lock_irqsave(uport, flags);

	return uport;
}

static inline void uart_port_unlock_deref(struct uart_port *__safec_nullable uport,
					  unsigned long flags)
{
	if (uport) {
		sc_port_unlock_irqrestore(uport, flags);
		uart_port_deref(uport);
	}
}

static inline struct uart_port *__safec_nullable uart_port_check(struct uart_state *state)
{
	lockdep_assert_held(&state->port.mutex);
	__unsafe { return state->uart_port; }
}

/**
 * uart_write_wakeup - schedule write processing
 * @port: port to be processed
 *
 * This routine is used by the interrupt handler to schedule processing in the
 * software interrupt portion of the driver. A driver is expected to call this
 * function when the number of characters in the transmit buffer have dropped
 * below a threshold.
 *
 * Locking: @port->lock should be held
 */
__unsafe static __always_inline void sc_uport_tty_wakeup(struct uart_port *port)
{
	tty_port_tty_wakeup(&port->state->port);
}

void uart_write_wakeup(struct uart_port *port)
{
	struct uart_state *state;

	__unsafe { state = port->state; }
	/*
	 * This means you called this function _after_ the port was
	 * closed.  No cookie for you.
	 */
	sc_bug_on(!state);
	sc_uport_tty_wakeup(port);
}
EXPORT_SYMBOL(uart_write_wakeup);

static void uart_stop(struct tty_struct *tty)
{
	struct uart_state *state = uart_tty_state(tty);
	struct uart_port *port;
	unsigned long flags;

	port = uart_port_ref_lock(state, &flags);
	if (port)
		__unsafe { port->ops->stop_tx(port); }
	uart_port_unlock_deref(port, flags);
}

__unsafe static __always_inline void sc_uart_port_start_tx_body(struct uart_port *port)
{
	struct serial_port_device *__safec_nullable port_dev = port->port_dev;
	struct device *__safec_nullable dev;
	int err;

	if (!port_dev)
		return;

	/* Increment the runtime PM usage count for the active check below */
	err = pm_runtime_get(&port_dev->dev);
	if (err < 0 && err != -EINPROGRESS) {
		pm_runtime_put_noidle(&port_dev->dev);
		return;
	}

	/*
	 * Start TX if enabled, and kick runtime PM. If the device is not
	 * enabled, serial_port_runtime_resume() calls start_tx() again
	 * after enabling the device.
	 */
	dev = port->dev;
	if (!dev || !pm_runtime_enabled(dev) ||
	    pm_runtime_active(&port_dev->dev))
		port->ops->start_tx(port);
	pm_runtime_mark_last_busy(&port_dev->dev);
	pm_runtime_put_autosuspend(&port_dev->dev);
}

static void uart_port_start_tx(struct uart_port *port)
{
	sc_uart_port_start_tx_body(port);
}

static void __uart_start_port(struct uart_port *__safec_nullable port)
{
	if (!port || port->flags & UPF_DEAD || sc_uart_tx_stopped(port))
		return;

	uart_port_start_tx(port);
}

static void uart_start(struct tty_struct *tty)
{
	struct uart_state *state = uart_tty_state(tty);
	struct uart_port *port;
	unsigned long flags;

	port = uart_port_ref_lock(state, &flags);
	__uart_start_port(port);
	uart_port_unlock_deref(port, flags);
}

static void
uart_update_mctrl(struct uart_port *port, unsigned int set, unsigned int clear)
{
	unsigned long flags;
	unsigned int old;

	sc_port_lock_irqsave(port, &flags);
	old = port->mctrl;
	port->mctrl = (old & ~clear) | set;
	if (old != port->mctrl && !(port->rs485.flags & SER_RS485_ENABLED))
		__unsafe { port->ops->set_mctrl(port, port->mctrl); }
	sc_port_unlock_irqrestore(port, flags);
}

#define uart_set_mctrl(port, set)	uart_update_mctrl(port, set, 0)
#define uart_clear_mctrl(port, clear)	uart_update_mctrl(port, 0, clear)

static void uart_port_dtr_rts(struct uart_port *uport, bool active)
{
	if (active)
		uart_set_mctrl(uport, TIOCM_DTR | TIOCM_RTS);
	else
		uart_clear_mctrl(uport, TIOCM_DTR | TIOCM_RTS);
}

/* Caller holds port mutex */
static void uart_change_line_settings(struct tty_struct *tty, struct uart_state *state,
				      const struct ktermios *old_termios)
{
	struct uart_port *__safec_nullable uport = uart_port_check(state);
	struct ktermios *termios;
	bool old_hw_stopped;

	/*
	 * If we have no tty, termios, or the port does not exist,
	 * then we can't set the parameters for this port.
	 */
	if (!tty || !uport || uport->type == PORT_UNKNOWN)
		return;

	termios = &tty->termios;
	__unsafe { uport->ops->set_termios(uport, termios, old_termios); }

	/*
	 * Set modem status enables based on termios cflag
	 */
	sc_port_lock_irq(uport);
	if (termios->c_cflag & CRTSCTS)
		uport->status |= UPSTAT_CTS_ENABLE;
	else
		uport->status &= ~UPSTAT_CTS_ENABLE;

	if (termios->c_cflag & CLOCAL)
		uport->status &= ~UPSTAT_DCD_ENABLE;
	else
		uport->status |= UPSTAT_DCD_ENABLE;

	/* reset sw-assisted CTS flow control based on (possibly) new mode */
	old_hw_stopped = uport->hw_stopped;
	__unsafe {
		uport->hw_stopped = sc_uart_softcts_mode(uport) &&
				    !(uport->ops->get_mctrl(uport) & TIOCM_CTS);
	}
	if (uport->hw_stopped != old_hw_stopped) {
		if (!old_hw_stopped)
			__unsafe { uport->ops->stop_tx(uport); }
		else
			__uart_start_port(uport);
	}
	sc_port_unlock_irq(uport);
}

__unsafe static __always_inline void
sc_change_line_settings_tty(struct tty_struct *tty, const struct ktermios *__safec_nullable old_termios)
{
	uart_change_line_settings(tty, uart_tty_state(tty), old_termios);
}

__unsafe static __always_inline u8 *__sc_owned __safec_nullable
sc_alloc_xmit_buf_locked(struct uart_state *state, u8 *__sc_owned buf)
{
	struct uart_port *uport;
	unsigned long flags;
	u8 *__sc_owned __safec_nullable leftover;

	uport = uart_port_ref_lock(state, &flags);
	leftover = sc_tty_port_try_set_xmit_buf(&state->port, buf);
	uart_port_unlock_deref(uport, flags);
	return leftover;
}

__unsafe static __always_inline u8 *__sc_owned __safec_nullable
sc_take_xmit_buf_locked(struct uart_state *state)
{
	struct uart_port *uport;
	unsigned long flags;
	u8 *__sc_owned __safec_nullable xmit_buf;

	uport = uart_port_ref_lock(state, &flags);
	xmit_buf = sc_tty_port_take_xmit_buf(&state->port);
	uart_port_unlock_deref(uport, flags);
	return xmit_buf;
}

static int uart_alloc_xmit_buf(struct tty_port *port)
{
	struct uart_state *state = sc_container_uart_state(port);
	u8 *__sc_owned buf;
	u8 *__sc_owned __safec_nullable leftover;

	/*
	 * Initialise and allocate the transmit and temporary
	 * buffer.
	 */
	buf = kzalloc(PAGE_SIZE, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;

	leftover = sc_alloc_xmit_buf_locked(state, buf);
	/*
	 * Do not free() the buffer under the port lock, see
	 * uart_free_xmit_buf().
	 */
	sc_kfree_u8(leftover);

	return 0;
}

static void uart_free_xmit_buf(struct tty_port *port)
{
	struct uart_state *state = sc_container_uart_state(port);
	u8 *__sc_owned __safec_nullable xmit_buf;

	/*
	 * Do not free() the transmit buffer under the port lock since
	 * this can create various circular locking scenarios. For instance,
	 * console driver may need to allocate/free a debug object, which
	 * can end up in printk() recursion.
	 */
	xmit_buf = sc_take_xmit_buf_locked(state);

	sc_kfree_u8(xmit_buf);
}

/*
 * Startup the port.  This will be called once per open.  All calls
 * will be serialised by the per-port mutex.
 */
static int uart_port_startup(struct tty_struct *tty, struct uart_state *state,
			     bool init_hw)
{
	struct uart_port *__safec_nullable uport = uart_port_check(state);
	int retval;

	if (!uport || uport->type == PORT_UNKNOWN)
		return 1;

	/*
	 * Make sure the device is in D0 state.
	 */
	uart_change_pm(state, UART_PM_STATE_ON);

	retval = uart_alloc_xmit_buf(&state->port);
	if (retval)
		return retval;

	uport = uart_port_check(state);
	if (!uport)
		return 1;

	__unsafe { retval = uport->ops->startup(uport); }
	if (retval == 0) {
		if (sc_uart_console(uport))
			sc_cons_restore_termios(uport, tty);
		/*
		 * Initialise the hardware port settings.
		 */
		sc_change_line_settings_tty(tty, NULL);

		/*
		 * Setup the RTS and DTR signals once the
		 * port is open and ready to respond.
		 */
		uport = uart_port_check(uart_tty_state(tty));
		if (uport && init_hw && C_BAUD(tty))
			uart_port_dtr_rts(uport, true);
	}

	/*
	 * This is to allow setserial on this port. People may want to set
	 * port/irq/type and then reconfigure the port properly if it failed
	 * now.
	 */
	if (retval && capable(CAP_SYS_ADMIN))
		return 1;

	return retval;
}

static int uart_startup(struct tty_struct *tty, struct uart_state *state,
			bool init_hw)
{
	struct tty_port *port = &state->port;
	struct uart_port *__safec_nullable uport;
	int retval;

	if (sc_tty_port_initialized(port))
		goto out_base_port_startup;

	retval = uart_port_startup(tty, state, init_hw);
	if (retval) {
		set_bit(TTY_IO_ERROR, &tty->flags);
		return retval;
	}

out_base_port_startup:
	uport = uart_port_check(state);
	if (!uport)
		return -EIO;

	serial_base_port_startup(uport);

	return 0;
}

/*
 * This routine will shutdown a serial port; interrupts are disabled, and
 * DTR is dropped if the hangup on close termio flag is on.  Calls to
 * uart_shutdown are serialised by the per-port semaphore.
 *
 * uport == NULL if uart_port has already been removed
 */
static void uart_shutdown(struct tty_struct *tty, struct uart_state *state)
{
	struct uart_port *__safec_nullable uport = uart_port_check(state);
	struct tty_port *port = &state->port;

	/*
	 * Set the TTY IO error marker
	 */
	if (tty)
		set_bit(TTY_IO_ERROR, &tty->flags);

	if (uport)
		serial_base_port_shutdown(uport);

	port = &state->port;
	if (sc_tty_port_initialized(port)) {
		sc_tty_port_set_initialized(port, false);

		/*
		 * Turn off DTR and RTS early.
		 */
		uport = uart_port_check(state);
		if (uport) {
			if (sc_uart_console(uport) && tty)
				sc_cons_save_termios(uport, &tty->termios);

			if (!tty || C_HUPCL(tty))
				uart_port_dtr_rts(uport, false);
		}

		port = &state->port;
		uart_port_shutdown(port);
	}

	/*
	 * It's possible for shutdown to be called after suspend if we get
	 * a DCD drop (hangup) at just the right time.  Clear suspended bit so
	 * we don't try to resume a port that has been shutdown.
	 */
	sc_tty_port_set_suspended(port, false);

	uart_free_xmit_buf(port);
}

/**
 * uart_update_timeout - update per-port frame timing information
 * @port: uart_port structure describing the port
 * @cflag: termios cflag value
 * @baud: speed of the port
 *
 * Set the @port frame timing information from which the FIFO timeout value is
 * derived. The @cflag value should reflect the actual hardware settings as
 * number of bits, parity, stop bits and baud rate is taken into account here.
 *
 * Locking: caller is expected to take @port->lock
 */
void
uart_update_timeout(struct uart_port *port, unsigned int cflag,
		    unsigned int baud)
{
	u64 temp = tty_get_frame_size(cflag);

	temp *= NSEC_PER_SEC;
	port->frame_time = (unsigned int)DIV64_U64_ROUND_UP(temp, baud);
}
EXPORT_SYMBOL(uart_update_timeout);

/**
 * uart_get_baud_rate - return baud rate for a particular port
 * @port: uart_port structure describing the port in question.
 * @termios: desired termios settings
 * @old: old termios (or %NULL)
 * @min: minimum acceptable baud rate
 * @max: maximum acceptable baud rate
 *
 * Decode the termios structure into a numeric baud rate, taking account of the
 * magic 38400 baud rate (with spd_* flags), and mapping the %B0 rate to 9600
 * baud or min argument, whichever is greater.
 *
 * If the new baud rate is invalid, try the @old termios setting. If it's still
 * invalid, clip to the nearest chip supported rate.
 *
 * The @termios structure is updated to reflect the baud rate we're actually
 * going to be using. Don't do this for the case where B0 is requested ("hang
 * up").
 *
 * Locking: caller dependent
 */
unsigned int
uart_get_baud_rate(struct uart_port *port, struct ktermios *termios,
		   const struct ktermios *old, unsigned int min, unsigned int max)
{
	unsigned int try;
	unsigned int baud;
	unsigned int altbaud;
	upf_t flags = port->flags & UPF_SPD_MASK;

	switch (flags) {
	case UPF_SPD_HI:
		altbaud = 57600;
		break;
	case UPF_SPD_VHI:
		altbaud = 115200;
		break;
	case UPF_SPD_SHI:
		altbaud = 230400;
		break;
	case UPF_SPD_WARP:
		altbaud = 460800;
		break;
	default:
		altbaud = 38400;
		break;
	}

	for (try = 0; try < 2; try++) {
		baud = tty_termios_baud_rate(termios);

		/*
		 * The spd_hi, spd_vhi, spd_shi, spd_warp kludge...
		 * Die! Die! Die!
		 */
		if (try == 0 && baud == 38400)
			baud = altbaud;

		/*
		 * Special case: B0 rate.
		 */
		if (baud == 0)
			return max(min, 9600);

		if (baud >= min && baud <= max)
			return baud;

		/*
		 * If the range cannot be met then try again with
		 * the old baud rate if possible.
		 */
		termios->c_cflag &= ~CBAUD;
		if (old) {
			baud = tty_termios_baud_rate(old);
			tty_termios_encode_baud_rate(termios, baud, baud);
			old = NULL;
			continue;
		}

		/*
		 * As a last resort, if the range cannot be met then clip to
		 * the nearest chip supported rate.
		 */
		if (baud <= min)
			baud = min + 1;
		else
			baud = max - 1;

		tty_termios_encode_baud_rate(termios, baud, baud);
	}

	/* Should never happen */
	WARN_ON(1);
	return 0;
}
EXPORT_SYMBOL(uart_get_baud_rate);

/**
 * uart_get_divisor - return uart clock divisor
 * @port: uart_port structure describing the port
 * @baud: desired baud rate
 *
 * Calculate the divisor (baud_base / baud) for the specified @baud,
 * appropriately rounded.
 *
 * If 38400 baud and custom divisor is selected, return the custom divisor
 * instead.
 *
 * Locking: caller dependent
 */
unsigned int
uart_get_divisor(struct uart_port *port, unsigned int baud)
{
	unsigned int quot;

	/*
	 * Old custom speed handling.
	 */
	if (baud == 38400 && (port->flags & UPF_SPD_MASK) == UPF_SPD_CUST)
		quot = port->custom_divisor;
	else
		quot = DIV_ROUND_CLOSEST(port->uartclk, 16 * baud);

	return quot;
}
EXPORT_SYMBOL(uart_get_divisor);

__unsafe static __always_inline int
sc_put_char_locked(struct uart_state *state, u8 c)
{
	struct uart_port *port;
	unsigned long flags;
	int ret = 0;

	port = uart_port_ref_lock(state, &flags);
	if (!sc_tty_port_has_xmit_buf(&state->port)) {
		uart_port_unlock_deref(port, flags);
		return 0;
	}

	if (port)
		ret = sc_kfifo_put(&state->port, c);
	uart_port_unlock_deref(port, flags);
	return ret;
}

static int uart_put_char(struct tty_struct *tty, u8 c)
{
	struct uart_state *state = uart_tty_state(tty);

	return sc_put_char_locked(state, c);
}

static void uart_flush_chars(struct tty_struct *tty)
{
	uart_start(tty);
}

static ssize_t uart_write(struct tty_struct *tty, const u8 *buf, size_t count)
{
#ifdef __SAFE_C__
	struct uart_state *__safec_nullable state = uart_tty_state_or_null(tty);
#else
	struct uart_state *state = tty->driver_data;
#endif
	struct uart_port *port;
	unsigned long flags;
	int ret = 0;

	/*
	 * This means you called this function _after_ the port was
	 * closed.  No cookie for you.
	 */
#ifdef __SAFE_C__
	if (!state) {
		WARN_ON(1);
		return -EL3HLT;
	}
#else
	if (WARN_ON(!state))
		return -EL3HLT;
#endif

	port = uart_port_ref_lock(state, &flags);
	if (!port)
		return 0;

	ret = sc_port_kfifo_in(port, buf, count);
	if (ret >= 0)
		__uart_start_port(port);
	else
		ret = 0;

	uart_port_unlock_deref(port, flags);
	return ret;
}

static unsigned int uart_write_room(struct tty_struct *tty)
{
	struct uart_state *state = uart_tty_state(tty);
	struct uart_port *port;
	unsigned long flags;
	unsigned int ret;

	port = uart_port_ref_lock(state, &flags);
	if (!sc_tty_port_has_xmit_buf(&state->port))
		ret = 0;
	else
		ret = kfifo_avail(&state->port.xmit_fifo);
	uart_port_unlock_deref(port, flags);
	return ret;
}

static unsigned int uart_chars_in_buffer(struct tty_struct *tty)
{
	struct uart_state *state = uart_tty_state(tty);
	struct uart_port *port;
	unsigned long flags;
	unsigned int ret;

	port = uart_port_ref_lock(state, &flags);
	ret = kfifo_len(&state->port.xmit_fifo);
	uart_port_unlock_deref(port, flags);
	return ret;
}

static void uart_flush_buffer(struct tty_struct *tty)
{
#ifdef __SAFE_C__
	struct uart_state *__safec_nullable state = uart_tty_state_or_null(tty);
#else
	struct uart_state *state = tty->driver_data;
#endif
	struct uart_port *port;
	unsigned long flags;

	/*
	 * This means you called this function _after_ the port was
	 * closed.  No cookie for you.
	 */
#ifdef __SAFE_C__
	if (!state) {
		WARN_ON(1);
		return;
	}
#else
	if (WARN_ON(!state))
		return;
#endif

	pr_debug("uart_flush_buffer(%d) called\n", tty->index);

	port = uart_port_ref_lock(state, &flags);
	if (!port)
		return;
	kfifo_reset(&state->port.xmit_fifo);
	__unsafe {
		if (port->ops->flush_buffer)
			port->ops->flush_buffer(port);
	}
	uart_port_unlock_deref(port, flags);
	tty_port_tty_wakeup(&state->port);
}

/*
 * This function performs low-level write of high-priority XON/XOFF
 * character and accounting for it.
 *
 * Requires uart_port to implement .serial_out().
 */
void uart_xchar_out(struct uart_port *uport, int offset)
{
	sc_serial_port_out(uport, offset, uport->x_char);
	uport->icount.tx++;
	uport->x_char = 0;
}
EXPORT_SYMBOL_GPL(uart_xchar_out);

static void uart_send_xchar_port(struct uart_port *port, u8 ch)
{
	bool has_send_xchar;

	__unsafe { has_send_xchar = port->ops->send_xchar != NULL; }
	if (has_send_xchar) {
		__unsafe { port->ops->send_xchar(port, ch); }
	} else {
		unsigned long flags;

		sc_port_lock_irqsave(port, &flags);
		port->x_char = ch;
		/* It goes out even if the transmission is stopped */
		if (ch && !(port->flags & UPF_DEAD))
			uart_port_start_tx(port);
		sc_port_unlock_irqrestore(port, flags);
	}
}

/*
 * This function is used to send a high-priority XON/XOFF character to
 * the device
 */
static void uart_send_xchar(struct tty_struct *tty, u8 ch)
{
	struct uart_state *state = uart_tty_state(tty);
	struct uart_port *__safec_nullable port;

	port = uart_port_ref(state);
	if (!port)
		return;

	uart_send_xchar_port(port, ch);
	uart_port_deref(port);
}

static void uart_throttle(struct tty_struct *tty)
{
	struct uart_state *state = uart_tty_state(tty);
	upstat_t mask = UPSTAT_SYNC_FIFO;
	struct uart_port *__safec_nullable port;

	port = uart_port_ref(state);
	if (!port)
		return;

	if (I_IXOFF(tty))
		mask |= UPSTAT_AUTOXOFF;
	if (C_CRTSCTS(tty))
		mask |= UPSTAT_AUTORTS;

	if (port->status & mask) {
		__unsafe {
			if (port->ops->throttle)
				port->ops->throttle(port);
		}
		mask &= ~port->status;
	}

	if (mask & UPSTAT_AUTORTS)
		uart_clear_mctrl(port, TIOCM_RTS);

	if (mask & UPSTAT_AUTOXOFF)
		uart_send_xchar_port(port, STOP_CHAR(tty));

	uart_port_deref(port);
}

static void uart_unthrottle(struct tty_struct *tty)
{
	struct uart_state *state = uart_tty_state(tty);
	upstat_t mask = UPSTAT_SYNC_FIFO;
	struct uart_port *__safec_nullable port;

	port = uart_port_ref(state);
	if (!port)
		return;

	if (I_IXOFF(tty))
		mask |= UPSTAT_AUTOXOFF;
	if (C_CRTSCTS(tty))
		mask |= UPSTAT_AUTORTS;

	if (port->status & mask) {
		__unsafe {
			if (port->ops->unthrottle)
				port->ops->unthrottle(port);
		}
		mask &= ~port->status;
	}

	if (mask & UPSTAT_AUTORTS)
		uart_set_mctrl(port, TIOCM_RTS);

	if (mask & UPSTAT_AUTOXOFF)
		uart_send_xchar_port(port, START_CHAR(tty));

	uart_port_deref(port);
}

static int uart_get_info(struct tty_port *port, struct serial_struct *retinfo)
{
	struct uart_state *state;
	struct uart_port *__safec_nullable uport;

	/* Initialize structure in case we error out later to prevent any stack info leakage. */
	sc_zero_serial_struct(retinfo);

	/*
	 * Ensure the state we copy is consistent and no hardware changes
	 * occur as we go
	 */
	mutex_lock(&port->mutex);
	state = sc_container_uart_state(port);
	uport = uart_port_check(state);
	if (!uport) {
		mutex_unlock(&port->mutex);
		return -ENODEV;
	}

	retinfo->type	    = uport->type;
	retinfo->line	    = uport->line;
	retinfo->port	    = uport->iobase;
	if (HIGH_BITS_OFFSET)
		retinfo->port_high = (long) uport->iobase >> HIGH_BITS_OFFSET;
	retinfo->irq		    = uport->irq;
	retinfo->flags	    = (__force int)uport->flags;
	retinfo->xmit_fifo_size  = uport->fifosize;
	retinfo->baud_base	    = uport->uartclk / 16;
	retinfo->close_delay	    = jiffies_to_msecs(port->close_delay) / 10;
	retinfo->closing_wait    = port->closing_wait == ASYNC_CLOSING_WAIT_NONE ?
				ASYNC_CLOSING_WAIT_NONE :
				jiffies_to_msecs(port->closing_wait) / 10;
	retinfo->custom_divisor  = uport->custom_divisor;
	retinfo->hub6	    = uport->hub6;
	retinfo->io_type         = uport->iotype;
	retinfo->iomem_reg_shift = uport->regshift;
	sc_set_iomem_base(retinfo, uport->mapbase);
	mutex_unlock(&port->mutex);

	return 0;
}

static int uart_get_info_user(struct tty_struct *tty,
			 struct serial_struct *ss)
{
	struct uart_state *state = uart_tty_state(tty);
	struct tty_port *port = &state->port;

	return uart_get_info(port, ss) < 0 ? -EIO : 0;
}

static int uart_change_port(struct uart_port *uport,
			    const struct serial_struct *new_info,
			    unsigned long new_port)
{
	unsigned long old_iobase, old_mapbase;
	unsigned int old_type, old_iotype, old_hub6, old_shift;
	int retval;

	old_iobase = uport->iobase;
	old_mapbase = uport->mapbase;
	old_type = uport->type;
	old_hub6 = uport->hub6;
	old_iotype = uport->iotype;
	old_shift = uport->regshift;

	__unsafe {
		if (old_type != PORT_UNKNOWN && uport->ops->release_port)
			uport->ops->release_port(uport);
	}

	uport->iobase = new_port;
	uport->type = new_info->type;
	uport->hub6 = new_info->hub6;
	uport->iotype = new_info->io_type;
	uport->regshift = new_info->iomem_reg_shift;
	uport->mapbase = (unsigned long)new_info->iomem_base;

	__unsafe {
		if (uport->type == PORT_UNKNOWN || !uport->ops->request_port)
			return 0;

		retval = uport->ops->request_port(uport);
	}
	if (retval == 0)
		return 0; /* succeeded => done */

	/*
	 * If we fail to request resources for the new port, try to restore the
	 * old settings.
	 */
	uport->iobase = old_iobase;
	uport->type = old_type;
	uport->hub6 = old_hub6;
	uport->iotype = old_iotype;
	uport->regshift = old_shift;
	uport->mapbase = old_mapbase;

	if (old_type == PORT_UNKNOWN)
		return retval;

	__unsafe { retval = uport->ops->request_port(uport); }
	/* If we failed to restore the old settings, we fail like this. */
	if (retval)
		uport->type = PORT_UNKNOWN;

	/* We failed anyway. */
	return -EBUSY;
}

__unsafe static __always_inline void sc_shutdown_tty(struct tty_struct *tty)
{
	uart_shutdown(tty, uart_tty_state(tty));
}

__unsafe static __always_inline int sc_startup_tty(struct tty_struct *tty, bool init_hw)
{
	return uart_startup(tty, uart_tty_state(tty), init_hw);
}

__unsafe static __always_inline void sc_resume_line_settings(struct uart_state *state)
{
	struct tty_struct *tty = state->port.tty;

	if (tty)
		uart_change_line_settings(tty, state, NULL);
}

__unsafe static __always_inline void sc_resume_shutdown(struct uart_state *state)
{
	uart_shutdown(state->port.tty, state);
}

static int uart_set_info(struct tty_struct *tty, struct serial_struct *new_info)
{
	struct uart_state *state = uart_tty_state(tty);
	struct uart_port *__safec_nullable uport;
	unsigned long new_port;
	unsigned int old_custom_divisor, close_delay, closing_wait;
	bool change_irq, change_port;
	upf_t old_flags, new_flags;
	int retval = 0;

	mutex_lock(&state->port.mutex);
	uport = uart_port_check(state);

	/*
	 * TTY_IO_ERROR is also set on a port that could not be started, and
	 * this is how such a port is configured. Only refuse a hung up port.
	 */
	if (!uport || !sc_tty_port_active(&state->port)) {
		retval = -EIO;
		goto out_unlock;
	}

	new_port = new_info->port;
	if (HIGH_BITS_OFFSET)
		new_port += (unsigned long) new_info->port_high << HIGH_BITS_OFFSET;

	new_info->irq = irq_canonicalize(new_info->irq);
	close_delay = msecs_to_jiffies(new_info->close_delay * 10);
	closing_wait = new_info->closing_wait == ASYNC_CLOSING_WAIT_NONE ?
			ASYNC_CLOSING_WAIT_NONE :
			msecs_to_jiffies(new_info->closing_wait * 10);


	change_irq  = !(uport->flags & UPF_FIXED_PORT)
		&& new_info->irq != uport->irq;

	/*
	 * Since changing the 'type' of the port changes its resource
	 * allocations, we should treat type changes the same as
	 * IO port changes.
	 */
	change_port = !(uport->flags & UPF_FIXED_PORT)
		&& (new_port != uport->iobase ||
		    (unsigned long)new_info->iomem_base != uport->mapbase ||
		    new_info->hub6 != uport->hub6 ||
		    new_info->io_type != uport->iotype ||
		    new_info->iomem_reg_shift != uport->regshift ||
		    new_info->type != uport->type);

	old_flags = uport->flags;
	new_flags = (__force upf_t)new_info->flags;
	old_custom_divisor = uport->custom_divisor;

	if (!(uport->flags & UPF_FIXED_PORT)) {
		unsigned int uartclk = new_info->baud_base * 16;
		/* check needs to be done here before other settings made */
		if (uartclk == 0) {
			retval = -EINVAL;
			goto out_unlock;
		}
	}
	if (!capable(CAP_SYS_ADMIN)) {
		if (change_irq || change_port ||
		    (new_info->baud_base != uport->uartclk / 16) ||
		    (close_delay != state->port.close_delay) ||
		    (closing_wait != state->port.closing_wait) ||
		    (new_info->xmit_fifo_size &&
		     new_info->xmit_fifo_size != uport->fifosize) ||
		    (((new_flags ^ old_flags) & ~UPF_USR_MASK) != 0)) {
			retval = -EPERM;
			goto out_unlock;
		}
		uport->flags = ((uport->flags & ~UPF_USR_MASK) |
			       (new_flags & UPF_USR_MASK));
		uport->custom_divisor = new_info->custom_divisor;
		goto check_and_exit;
	}

	if (change_irq || change_port) {
		retval = security_locked_down(LOCKDOWN_TIOCSSERIAL);
		if (retval)
			goto out_unlock;
	}

	/* Ask the low level driver to verify the settings. */
	__unsafe {
		if (uport->ops->verify_port) {
			retval = uport->ops->verify_port(uport, new_info);
			if (retval)
				goto out_unlock;
		}
	}

	if ((new_info->irq >= irq_get_nr_irqs()) || (new_info->irq < 0) ||
	    (new_info->baud_base < 9600)) {
		retval = -EINVAL;
		goto out_unlock;
	}

	if (change_port || change_irq) {
		/* Make sure that we are the sole user of this port. */
		if (sc_tty_port_users(&state->port) > 1) {
			retval = -EBUSY;
			goto out_unlock;
		}

		/*
		 * We need to shutdown the serial port at the old
		 * port/type/irq combination.
		 */
		sc_shutdown_tty(tty);
		state = uart_tty_state(tty);
		uport = uart_port_check(state);
		if (!uport) {
			retval = -EIO;
			goto out_unlock;
		}
	}

	if (change_port) {
		retval = uart_change_port(uport, new_info, new_port);
		if (retval)
			goto out_unlock;
	}

	if (change_irq)
		uport->irq      = new_info->irq;
	if (!(uport->flags & UPF_FIXED_PORT))
		uport->uartclk  = new_info->baud_base * 16;
	uport->flags            = (uport->flags & ~UPF_CHANGE_MASK) |
				 (new_flags & UPF_CHANGE_MASK);
	uport->custom_divisor   = new_info->custom_divisor;
	state->port.close_delay  = close_delay;
	state->port.closing_wait = closing_wait;
	if (new_info->xmit_fifo_size)
		uport->fifosize = new_info->xmit_fifo_size;

 check_and_exit:
	if (uport->type == PORT_UNKNOWN)
		goto out_unlock;

	if (sc_tty_port_initialized(&state->port)) {
		if (((old_flags ^ uport->flags) & UPF_SPD_MASK) ||
		    old_custom_divisor != uport->custom_divisor) {
			/*
			 * If they're setting up a custom divisor or speed,
			 * instead of clearing it, then bitch about it.
			 */
			if (uport->flags & UPF_SPD_MASK)
				sc_warn_custom_speed(uport);
			sc_change_line_settings_tty(tty, NULL);
			state = uart_tty_state(tty);
		}

		goto out_unlock;
	}

	retval = sc_startup_tty(tty, true);
	state = uart_tty_state(tty);
	if (retval < 0)
		goto out_unlock;
	if (retval == 0)
		sc_tty_port_set_initialized(&state->port, true);
	retval = 0;

out_unlock:
	mutex_unlock(&state->port.mutex);
	return retval;
}

static int uart_set_info_user(struct tty_struct *tty, struct serial_struct *ss)
{
	int ret;

	down_write(&tty->termios_rwsem);
	/*
	 * This semaphore protects port->count.  It is also
	 * very useful to prevent opens.  Also, take the
	 * port configuration semaphore to make sure that a
	 * module insertion/removal doesn't change anything
	 * under us.
	 */
	ret = uart_set_info(tty, ss);
	up_write(&tty->termios_rwsem);
	return ret;
}

/**
 * uart_get_lsr_info - get line status register info
 * @state: UART being queried
 * @value: returned modem value
 */
static int uart_get_lsr_info(struct uart_state *state, unsigned int __user *value)
{
	struct uart_port *__safec_nullable uport = uart_port_check(state);
	unsigned int result;

	if (!uport)
		return -EIO;

	__unsafe { result = uport->ops->tx_empty(uport); }

	/*
	 * If we're about to load something into the transmit
	 * register, we'll pretend the transmitter isn't empty to
	 * avoid a race condition (depending on when the transmit
	 * interrupt happens).
	 */
	if (uport->x_char ||
	    (!kfifo_is_empty(&state->port.xmit_fifo) &&
	     !sc_uart_tx_stopped(uport)))
		result &= ~TIOCSER_TEMT;

	return sc_put_user_uint(result, value);
}

__unsafe static __always_inline int
sc_ioctl_get_lsr_info(struct uart_state *state, unsigned long arg)
{
	return uart_get_lsr_info(state, sc_forge_user(unsigned int __user *, arg));
}

static int uart_tiocmget(struct tty_struct *tty)
{
	struct uart_state *state = uart_tty_state(tty);
	struct uart_port *__safec_nullable uport;
	unsigned int res;

	mutex_lock(&state->port.mutex);

	if (sc_tty_io_error(tty)) {
		mutex_unlock(&state->port.mutex);
		return -EIO;
	}

	uport = uart_port_check(state);
	if (!uport) {
		mutex_unlock(&state->port.mutex);
		return -EIO;
	}

	sc_port_lock_irq(uport);
	__unsafe { res = uport->mctrl | uport->ops->get_mctrl(uport); }
	sc_port_unlock_irq(uport);
	mutex_unlock(&state->port.mutex);

	return res;
}

static int
uart_tiocmset(struct tty_struct *tty, unsigned int set, unsigned int clear)
{
	struct uart_state *state = uart_tty_state(tty);
	struct uart_port *__safec_nullable uport;

	mutex_lock(&state->port.mutex);

	if (sc_tty_io_error(tty)) {
		mutex_unlock(&state->port.mutex);
		return -EIO;
	}

	uport = uart_port_check(state);
	if (!uport) {
		mutex_unlock(&state->port.mutex);
		return -EIO;
	}

	uart_update_mctrl(uport, set, clear);
	mutex_unlock(&state->port.mutex);

	return 0;
}

static int uart_break_ctl(struct tty_struct *tty, int break_state)
{
	struct uart_state *state = uart_tty_state(tty);
	struct uart_port *__safec_nullable uport;

	mutex_lock(&state->port.mutex);

	if (sc_tty_io_error(tty)) {
		mutex_unlock(&state->port.mutex);
		return -EIO;
	}

	uport = uart_port_check(state);
	if (!uport) {
		mutex_unlock(&state->port.mutex);
		return -EIO;
	}

	if (uport->type != PORT_UNKNOWN)
		__unsafe {
			if (uport->ops->break_ctl)
				uport->ops->break_ctl(uport, break_state);
		}
	mutex_unlock(&state->port.mutex);

	return 0;
}

static int uart_do_autoconfig(struct tty_struct *tty)
{
	struct uart_state *state = uart_tty_state(tty);
	struct uart_port *__safec_nullable uport;
	int flags, ret;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	/*
	 * Take the per-port semaphore.  This prevents count from
	 * changing, and hence any extra opens of the port while
	 * we're auto-configuring.
	 */
	if (mutex_lock_interruptible(&state->port.mutex))
		return -ERESTARTSYS;

	/* As in uart_set_info(), only refuse a hung up port. */
	if (!sc_tty_port_active(&state->port)) {
		ret = -EIO;
		goto out_unlock;
	}

	uport = uart_port_check(state);
	if (!uport) {
		ret = -EIO;
		goto out_unlock;
	}

	if (sc_tty_port_users(&state->port) != 1) {
		ret = -EBUSY;
		goto out_unlock;
	}

	sc_shutdown_tty(tty);
	state = uart_tty_state(tty);
	uport = uart_port_check(state);
	if (!uport) {
		ret = -EIO;
		goto out_unlock;
	}

	/*
	 * If we already have a port type configured,
	 * we must release its resources.
	 */
	if (uport->type != PORT_UNKNOWN)
		__unsafe {
			if (uport->ops->release_port)
				uport->ops->release_port(uport);
		}

	flags = UART_CONFIG_TYPE;
	if (uport->flags & UPF_AUTO_IRQ)
		flags |= UART_CONFIG_IRQ;

	/*
	 * This will claim the ports resources if
	 * a port is found.
	 */
	__unsafe { uport->ops->config_port(uport, flags); }

	ret = sc_startup_tty(tty, true);
	state = uart_tty_state(tty);
	if (ret < 0)
		goto out_unlock;
	if (ret > 0) {
		ret = 0;
		goto out_unlock;
	}

	sc_tty_port_set_initialized(&state->port, true);
	ret = 0;

out_unlock:
	mutex_unlock(&state->port.mutex);
	return ret;
}

static void uart_enable_ms(struct uart_port *uport)
{
	/*
	 * Force modem status interrupts on
	 */
	__unsafe {
		if (uport->ops->enable_ms)
			uport->ops->enable_ms(uport);
	}
}

/*
 * Wait for any of the 4 modem inputs (DCD,RI,DSR,CTS) to change
 * - mask passed in arg for lines of interest
 *   (use |'ed TIOCM_RNG/DSR/CD/CTS for masking)
 * Caller should use TIOCGICOUNT to see which one it was
 *
 * FIXME: This wants extracting into a common all driver implementation
 * of TIOCMWAIT using tty_port.
 */
static int uart_wait_modem_status(struct tty_struct *tty, unsigned long arg)
{
	struct uart_state *state = uart_tty_state(tty);
	struct uart_port *__safec_nullable uport;
	struct wait_queue_entry wait;
	struct uart_icount cprev, cnow;
	int ret;

	sc_init_waitqueue_current(&wait);

	/*
	 * note the counters on entry
	 */
	uport = uart_port_ref(state);
	if (!uport)
		return -EIO;

	sc_uport_mutex_lock(uport);
	if (sc_tty_io_error(tty)) {
		sc_uport_mutex_unlock(uport);
		ret = -EIO;
		goto out_deref;
	}

	sc_port_lock_irq(uport);
	memcpy(&cprev, &uport->icount, sizeof(struct uart_icount));
	uart_enable_ms(uport);
	sc_port_unlock_irq(uport);

	sc_uport_mutex_unlock(uport);

	sc_uport_wait_add(uport, &wait);
	for (;;) {
		sc_set_current_interruptible();

		sc_port_lock_irq(uport);
		memcpy(&cnow, &uport->icount, sizeof(struct uart_icount));
		sc_port_unlock_irq(uport);

		if (((arg & TIOCM_RNG) && (cnow.rng != cprev.rng)) ||
		    ((arg & TIOCM_DSR) && (cnow.dsr != cprev.dsr)) ||
		    ((arg & TIOCM_CD)  && (cnow.dcd != cprev.dcd)) ||
		    ((arg & TIOCM_CTS) && (cnow.cts != cprev.cts))) {
			ret = 0;
			break;
		}

		if (sc_tty_io_error(tty)) {
			ret = -EIO;
			break;
		}

		schedule();

		/* see if a signal did it */
		if (sc_signal_pending_current()) {
			ret = -ERESTARTSYS;
			break;
		}

		cprev = cnow;
	}
	sc_set_current_running();
	sc_uport_wait_remove(uport, &wait);
out_deref:
	uart_port_deref(uport);

	return ret;
}

/*
 * Get counter of input serial line interrupts (DCD,RI,DSR,CTS)
 * Return: write counters to the user passed counter struct
 * NB: both 1->0 and 0->1 transitions are counted except for
 *     RI where only 0->1 is counted.
 */
static int uart_get_icount(struct tty_struct *tty,
			  struct serial_icounter_struct *icount)
{
	struct uart_state *state = uart_tty_state(tty);
	struct uart_icount cnow;
	struct uart_port *uport;
	unsigned long flags;

	uport = uart_port_ref_lock(state, &flags);
	if (!uport)
		return -EIO;
	memcpy(&cnow, &uport->icount, sizeof(struct uart_icount));
	uart_port_unlock_deref(uport, flags);

	icount->cts         = cnow.cts;
	icount->dsr         = cnow.dsr;
	icount->rng         = cnow.rng;
	icount->dcd         = cnow.dcd;
	icount->rx          = cnow.rx;
	icount->tx          = cnow.tx;
	icount->frame       = cnow.frame;
	icount->overrun     = cnow.overrun;
	icount->parity      = cnow.parity;
	icount->brk         = cnow.brk;
	icount->buf_overrun = cnow.buf_overrun;

	return 0;
}

#define SER_RS485_LEGACY_FLAGS	(SER_RS485_ENABLED | SER_RS485_RTS_ON_SEND | \
				 SER_RS485_RTS_AFTER_SEND | SER_RS485_RX_DURING_TX | \
				 SER_RS485_TERMINATE_BUS)

static int uart_check_rs485_flags(struct uart_port *port, struct serial_rs485 *rs485)
{
	u32 flags = rs485->flags;

	/* Don't return -EINVAL for unsupported legacy flags */
	flags &= ~SER_RS485_LEGACY_FLAGS;

	/*
	 * For any bit outside of the legacy ones that is not supported by
	 * the driver, return -EINVAL.
	 */
	if (flags & ~port->rs485_supported.flags)
		return -EINVAL;

	/* Asking for address w/o addressing mode? */
	if (!(rs485->flags & SER_RS485_ADDRB) &&
	    (rs485->flags & (SER_RS485_ADDR_RECV|SER_RS485_ADDR_DEST)))
		return -EINVAL;

	/* Address given but not enabled? */
	if (!(rs485->flags & SER_RS485_ADDR_RECV) && rs485->addr_recv)
		return -EINVAL;
	if (!(rs485->flags & SER_RS485_ADDR_DEST) && rs485->addr_dest)
		return -EINVAL;

	return 0;
}

static void uart_sanitize_serial_rs485_delays(const struct uart_port *port,
					      struct serial_rs485 *rs485)
{
	if (!port->rs485_supported.delay_rts_before_send) {
		if (rs485->delay_rts_before_send)
			sc_dev_warn_port_delay(port, true, 0, false);
		rs485->delay_rts_before_send = 0;
	} else if (rs485->delay_rts_before_send > RS485_MAX_RTS_DELAY) {
		rs485->delay_rts_before_send = RS485_MAX_RTS_DELAY;
		sc_dev_warn_port_delay(port, true, rs485->delay_rts_before_send, true);
	}

	if (!port->rs485_supported.delay_rts_after_send) {
		if (rs485->delay_rts_after_send)
			sc_dev_warn_port_delay(port, false, 0, false);
		rs485->delay_rts_after_send = 0;
	} else if (rs485->delay_rts_after_send > RS485_MAX_RTS_DELAY) {
		rs485->delay_rts_after_send = RS485_MAX_RTS_DELAY;
		sc_dev_warn_port_delay(port, false, rs485->delay_rts_after_send, true);
	}
}

static void uart_sanitize_serial_rs485(const struct uart_port *port, struct serial_rs485 *rs485)
{
	u32 supported_flags = port->rs485_supported.flags;

	if (!(rs485->flags & SER_RS485_ENABLED)) {
		memset(rs485, 0, sizeof(*rs485));
		return;
	}

	/* Clear other RS485 flags but SER_RS485_TERMINATE_BUS and return if enabling RS422 */
	if (rs485->flags & SER_RS485_MODE_RS422) {
		rs485->flags &= (SER_RS485_ENABLED | SER_RS485_MODE_RS422 | SER_RS485_TERMINATE_BUS);
		return;
	}

	rs485->flags &= supported_flags;

	/* Pick sane settings if the user hasn't */
	if (!(rs485->flags & SER_RS485_RTS_ON_SEND) ==
	    !(rs485->flags & SER_RS485_RTS_AFTER_SEND)) {
		if (supported_flags & SER_RS485_RTS_ON_SEND) {
			rs485->flags |= SER_RS485_RTS_ON_SEND;
			rs485->flags &= ~SER_RS485_RTS_AFTER_SEND;
			sc_dev_warn_port_rts_polarity(port, true);
		} else {
			rs485->flags |= SER_RS485_RTS_AFTER_SEND;
			rs485->flags &= ~SER_RS485_RTS_ON_SEND;
			sc_dev_warn_port_rts_polarity(port, false);
		}
	}

	uart_sanitize_serial_rs485_delays(port, rs485);

	/* Return clean padding area to userspace */
	memset(rs485->padding0, 0, sizeof(rs485->padding0));
	memset(rs485->padding1, 0, sizeof(rs485->padding1));
}

static void uart_set_rs485_termination(const struct uart_port *port,
				       const struct serial_rs485 *rs485)
{
	if (!(rs485->flags & SER_RS485_ENABLED))
		return;

	__unsafe {
		gpiod_set_value_cansleep(port->rs485_term_gpio,
					 !!(rs485->flags & SER_RS485_TERMINATE_BUS));
	}
}

static void uart_set_rs485_rx_during_tx(const struct uart_port *port,
					const struct serial_rs485 *rs485)
{
	if (!(rs485->flags & SER_RS485_ENABLED))
		return;

	__unsafe {
		gpiod_set_value_cansleep(port->rs485_rx_during_tx_gpio,
					 !!(rs485->flags & SER_RS485_RX_DURING_TX));
	}
}

__unsafe static __always_inline int
sc_port_call_own_rs485_config(struct uart_port *port)
{
	return sc_port_call_rs485_config(port, NULL, &port->rs485);
}

static int uart_rs485_config(struct uart_port *port)
{
	struct serial_rs485 *rs485 = &port->rs485;
	unsigned long flags;
	int ret;

	if (!(rs485->flags & SER_RS485_ENABLED))
		return 0;

	uart_sanitize_serial_rs485(port, rs485);
	uart_set_rs485_termination(port, rs485);
	uart_set_rs485_rx_during_tx(port, rs485);

	if (!sc_port_has_rs485_config(port))
		return -ENOTTY;

	sc_port_lock_irqsave(port, &flags);
	ret = sc_port_call_own_rs485_config(port);
	sc_port_unlock_irqrestore(port, flags);
	if (ret) {
		memset(&port->rs485, 0, sizeof(port->rs485));
		/* unset GPIOs */
		__unsafe {
			gpiod_set_value_cansleep(port->rs485_term_gpio, 0);
			gpiod_set_value_cansleep(port->rs485_rx_during_tx_gpio, 0);
		}
	}

	return ret;
}

static int uart_get_rs485_config(struct uart_port *port,
			 struct serial_rs485 __user *rs485)
{
	struct serial_rs485 aux;
	unsigned long flags;

	sc_port_lock_irqsave(port, &flags);
	aux = port->rs485;
	sc_port_unlock_irqrestore(port, flags);

	if (copy_to_user(rs485, &aux, sizeof(aux)))
		return -EFAULT;

	return 0;
}

static int uart_set_rs485_config(struct tty_struct *tty, struct uart_port *port,
			 struct serial_rs485 __user *rs485_user)
{
	struct serial_rs485 rs485;
	unsigned long flags;
	int ret;

	if (!(port->rs485_supported.flags & SER_RS485_ENABLED))
		return -ENOTTY;

	if (copy_from_user(&rs485, rs485_user, sizeof(*rs485_user)))
		return -EFAULT;

	ret = uart_check_rs485_flags(port, &rs485);
	if (ret)
		return ret;
	uart_sanitize_serial_rs485(port, &rs485);
	uart_set_rs485_termination(port, &rs485);
	uart_set_rs485_rx_during_tx(port, &rs485);

	if (!sc_port_has_rs485_config(port))
		return -ENOTTY;

	sc_port_lock_irqsave(port, &flags);
	ret = sc_port_call_rs485_config(port, &tty->termios, &rs485);
	if (!ret) {
		port->rs485 = rs485;

		/* Reset RTS and other mctrl lines when disabling RS485 */
		if (!(rs485.flags & SER_RS485_ENABLED))
			__unsafe { port->ops->set_mctrl(port, port->mctrl); }
	}
	sc_port_unlock_irqrestore(port, flags);
	if (ret) {
		/* restore old GPIO settings */
		__unsafe {
			gpiod_set_value_cansleep(port->rs485_term_gpio,
				!!(port->rs485.flags & SER_RS485_TERMINATE_BUS));
			gpiod_set_value_cansleep(port->rs485_rx_during_tx_gpio,
				!!(port->rs485.flags & SER_RS485_RX_DURING_TX));
		}
		return ret;
	}

	if (copy_to_user(rs485_user, &port->rs485, sizeof(port->rs485)))
		return -EFAULT;

	return 0;
}

static int uart_get_iso7816_config(struct uart_port *port,
				   struct serial_iso7816 __user *iso7816)
{
	struct serial_iso7816 aux;
	unsigned long flags;

	if (!sc_port_has_iso7816_config(port))
		return -ENOTTY;

	sc_port_lock_irqsave(port, &flags);
	aux = port->iso7816;
	sc_port_unlock_irqrestore(port, flags);

	if (copy_to_user(iso7816, &aux, sizeof(aux)))
		return -EFAULT;

	return 0;
}

static int uart_set_iso7816_config(struct uart_port *port,
				   struct serial_iso7816 __user *iso7816_user)
{
	struct serial_iso7816 iso7816;
	unsigned long flags;
	int i, ret;

	if (!sc_port_has_iso7816_config(port))
		return -ENOTTY;

	if (copy_from_user(&iso7816, iso7816_user, sizeof(*iso7816_user)))
		return -EFAULT;

	/*
	 * There are 5 words reserved for future use. Check that userspace
	 * doesn't put stuff in there to prevent breakages in the future.
	 */
	for (i = 0; i < ARRAY_SIZE(iso7816.reserved); i++)
		if (iso7816.reserved[i])
			return -EINVAL;

	sc_port_lock_irqsave(port, &flags);
	ret = sc_port_call_iso7816_config(port, &iso7816);
	sc_port_unlock_irqrestore(port, flags);
	if (ret)
		return ret;

	if (copy_to_user(iso7816_user, &port->iso7816, sizeof(port->iso7816)))
		return -EFAULT;

	return 0;
}

__unsafe static __always_inline int
sc_ioctl_get_rs485(struct uart_port *uport, unsigned long arg)
{
	return uart_get_rs485_config(uport, sc_forge_user(struct serial_rs485 __user *, arg));
}

__unsafe static __always_inline int
sc_ioctl_set_rs485(struct tty_struct *tty, unsigned long arg)
{
	struct uart_port *__safec_nullable uport = uart_port_check(uart_tty_state(tty));

	if (!uport)
		return -EIO;
	return uart_set_rs485_config(tty, uport, sc_forge_user(struct serial_rs485 __user *, arg));
}

__unsafe static __always_inline int
sc_ioctl_set_iso7816(struct uart_port *uport, unsigned long arg)
{
	return uart_set_iso7816_config(uport, sc_forge_user(struct serial_iso7816 __user *, arg));
}

__unsafe static __always_inline int
sc_ioctl_get_iso7816(struct uart_port *uport, unsigned long arg)
{
	return uart_get_iso7816_config(uport, sc_forge_user(struct serial_iso7816 __user *, arg));
}

/*
 * Called via sys_ioctl.  We can use spin_lock_irq() here.
 */
static int
uart_ioctl(struct tty_struct *tty, unsigned int cmd, unsigned long arg)
{
	struct uart_state *state;
	struct uart_port *__safec_nullable uport;
	int ret = -ENOIOCTLCMD;

	/* This ioctl doesn't rely on the hardware to be present. */
	if (cmd == TIOCSERCONFIG) {
		down_write(&tty->termios_rwsem);
		ret = uart_do_autoconfig(tty);
		up_write(&tty->termios_rwsem);
		return ret;
	}

	if (sc_tty_io_error(tty))
		return -EIO;

	/* This should only be used when the hardware is present. */
	if (cmd == TIOCMIWAIT)
		return uart_wait_modem_status(tty, arg);

	/* rs485_config requires more locking than others */
	if (cmd == TIOCSRS485)
		down_write(&tty->termios_rwsem);

	state = uart_tty_state(tty);
	mutex_lock(&state->port.mutex);
	if (sc_tty_io_error(tty)) {
		ret = -EIO;
		goto out_unlock_mutex;
	}
	uport = uart_port_check(state);
	if (!uport) {
		ret = -EIO;
		goto out_unlock_mutex;
	}

	/*
	 * All these rely on hardware being present and need to be
	 * protected against the tty being hung up.
	 */

	switch (cmd) {
	case TIOCSERGETLSR: /* Get line status register */
		ret = sc_ioctl_get_lsr_info(state, arg);
		break;

	case TIOCGRS485:
		ret = sc_ioctl_get_rs485(uport, arg);
		break;

	case TIOCSRS485:
		ret = sc_ioctl_set_rs485(tty, arg);
		state = uart_tty_state(tty);
		break;

	case TIOCSISO7816:
		ret = sc_ioctl_set_iso7816(uport, arg);
		break;

	case TIOCGISO7816:
		ret = sc_ioctl_get_iso7816(uport, arg);
		break;
	default:
		__unsafe {
			if (uport->ops->ioctl)
				ret = uport->ops->ioctl(uport, cmd, arg);
		}
		break;
	}

out_unlock_mutex:
	mutex_unlock(&state->port.mutex);

	if (cmd == TIOCSRS485)
		up_write(&tty->termios_rwsem);

	return ret;
}

__unsafe static __always_inline void sc_port_set_ldisc(struct tty_struct *tty)
{
	struct uart_port *__safec_nullable uport = uart_port_check(uart_tty_state(tty));

	if (uport && uport->ops->set_ldisc)
		uport->ops->set_ldisc(uport, &tty->termios);
}

static void uart_set_ldisc(struct tty_struct *tty)
{
	struct uart_state *state = uart_tty_state(tty);
	struct uart_port *__safec_nullable uport;

	mutex_lock(&state->port.mutex);
	if (sc_tty_io_error(tty))
		goto out_unlock;
	uport = uart_port_check(state);
	if (!uport)
		goto out_unlock;

	sc_port_set_ldisc(tty);
	state = uart_tty_state(tty);
out_unlock:
	mutex_unlock(&state->port.mutex);
}

static void uart_set_termios(struct tty_struct *tty,
			     const struct ktermios *old_termios)
{
	struct uart_state *state = uart_tty_state(tty);
	struct uart_port *__safec_nullable uport;
	unsigned int cflag = tty->termios.c_cflag;
	unsigned int iflag_mask = IGNBRK|BRKINT|IGNPAR|PARMRK|INPCK;
	bool sw_changed = false;

	mutex_lock(&state->port.mutex);

	if (sc_tty_io_error(tty))
		goto out_unlock;
	uport = uart_port_check(state);
	if (!uport)
		goto out_unlock;

	/*
	 * Drivers doing software flow control also need to know
	 * about changes to these input settings.
	 */
	if (uport->flags & UPF_SOFT_FLOW) {
		iflag_mask |= IXANY|IXON|IXOFF;
		sw_changed =
		   tty->termios.c_cc[VSTART] != old_termios->c_cc[VSTART] ||
		   tty->termios.c_cc[VSTOP] != old_termios->c_cc[VSTOP];
	}

	/*
	 * These are the bits that are used to setup various
	 * flags in the low level driver. We can ignore the Bfoo
	 * bits in c_cflag; c_[io]speed will always be set
	 * appropriately by set_termios() in tty_ioctl.c
	 */
	if ((cflag ^ old_termios->c_cflag) == 0 &&
	    tty->termios.c_ospeed == old_termios->c_ospeed &&
	    tty->termios.c_ispeed == old_termios->c_ispeed &&
	    ((tty->termios.c_iflag ^ old_termios->c_iflag) & iflag_mask) == 0 &&
	    !sw_changed)
		goto out_unlock;

	sc_change_line_settings_tty(tty, old_termios);
	state = uart_tty_state(tty);
	/* reload cflag from termios; port driver may have overridden flags */
	cflag = tty->termios.c_cflag;

	/* Handle transition to B0 status */
	if (((old_termios->c_cflag & CBAUD) != B0) && ((cflag & CBAUD) == B0)) {
		uport = uart_port_check(state);
		if (uport)
			uart_clear_mctrl(uport, TIOCM_RTS | TIOCM_DTR);
	}
	/* Handle transition away from B0 status */
	else if (((old_termios->c_cflag & CBAUD) == B0) && ((cflag & CBAUD) != B0)) {
		unsigned int mask = TIOCM_DTR;

		if (!(cflag & CRTSCTS) || !tty_throttled(tty))
			mask |= TIOCM_RTS;
		state = uart_tty_state(tty);
		uport = uart_port_check(state);
		if (uport)
			uart_set_mctrl(uport, mask);
	}

out_unlock:
	mutex_unlock(&state->port.mutex);
}

/*
 * Calls to uart_close() are serialised via the tty_lock in
 *   drivers/tty/tty_io.c:tty_release()
 *   drivers/tty/tty_io.c:do_tty_hangup()
 */
static void uart_close(struct tty_struct *tty, struct file *filp)
{
#ifdef __SAFE_C__
	struct uart_state *__safec_nullable state = uart_tty_state_or_null(tty);
#else
	struct uart_state *state = tty->driver_data;
#endif

	if (!state) {
		struct uart_driver *__safec_nullable drv = sc_tty_driver_state(tty);
		struct tty_port *port;

		if (!drv)
			return;
		state = uart_drv_state(drv, tty->index);
		port = &state->port;
		spin_lock_irq(&port->lock);
		--port->count;
		spin_unlock_irq(&port->lock);
		return;
	}

	pr_debug("uart_close(%d) called\n", tty->index);

	{
		struct tty_port *__safec_nullable port;

		__unsafe { port = tty->port; }
		if (port)
			tty_port_close(port, tty, filp);
	}
}

static void uart_tty_port_shutdown(struct tty_port *port)
{
	struct uart_state *state = sc_container_uart_state(port);
	struct uart_port *__safec_nullable uport = uart_port_check(state);

	/*
	 * At this point, we stop accepting input.  To do this, we
	 * disable the receive line status interrupts.
	 */
	if (!uport) {
		WARN(1, "detached port still initialized!\n");
		return;
	}

	sc_port_lock_irq(uport);
	__unsafe { uport->ops->stop_rx(uport); }
	sc_port_unlock_irq(uport);

	serial_base_port_shutdown(uport);
	uart_port_shutdown(port);

	/*
	 * It's possible for shutdown to be called after suspend if we get
	 * a DCD drop (hangup) at just the right time.  Clear suspended bit so
	 * we don't try to resume a port that has been shutdown.
	 */
	sc_tty_port_set_suspended(port, false);

	uart_free_xmit_buf(port);

	state = sc_container_uart_state(port);
	uart_change_pm(state, UART_PM_STATE_OFF);
}

static void uart_wait_until_sent(struct tty_struct *tty, int timeout)
{
	struct uart_state *state = uart_tty_state(tty);
	struct uart_port *__safec_nullable port;
	unsigned long char_time, expire, fifo_timeout;

	port = uart_port_ref(state);
	if (!port)
		return;

	if (port->type == PORT_UNKNOWN || port->fifosize == 0) {
		uart_port_deref(port);
		return;
	}

	/*
	 * Set the check interval to be 1/5 of the estimated time to
	 * send a single character, and make it at least 1.  The check
	 * interval should also be less than the timeout.
	 *
	 * Note: we have to use pretty tight timings here to satisfy
	 * the NIST-PCTS.
	 */
	char_time = max(nsecs_to_jiffies(port->frame_time / 5), 1UL);

	if (timeout && timeout < char_time)
		char_time = timeout;

	if (!sc_uart_cts_enabled(port)) {
		/*
		 * If the transmitter hasn't cleared in twice the approximate
		 * amount of time to send the entire FIFO, it probably won't
		 * ever clear.  This assumes the UART isn't doing flow
		 * control, which is currently the case.  Hence, if it ever
		 * takes longer than FIFO timeout, this is probably due to a
		 * UART bug of some kind.  So, we clamp the timeout parameter at
		 * 2 * FIFO timeout.
		 */
		fifo_timeout = sc_uart_fifo_timeout(port);
		if (timeout == 0 || timeout > 2 * fifo_timeout)
			timeout = 2 * fifo_timeout;
	}

	expire = jiffies + timeout;

	pr_debug("uart_wait_until_sent(%u), jiffies=%lu, expire=%lu...\n",
		port->line, jiffies, expire);

	/*
	 * Check whether the transmitter is empty every 'char_time'.
	 * 'timeout' / 'expire' give us the maximum amount of time
	 * we wait.
	 */
	for (;;) {
		bool empty;

		sc_uport_mutex_lock(port);
		__unsafe { empty = sc_tty_io_error(tty) || port->ops->tx_empty(port); }
		if (empty) {
			sc_uport_mutex_unlock(port);
			break;
		}
		sc_uport_mutex_unlock(port);

		msleep_interruptible(jiffies_to_msecs(char_time));
		if (sc_signal_pending_current())
			break;
		if (timeout && time_after(jiffies, expire))
			break;
	}
	uart_port_deref(port);
}

__unsafe static __always_inline void sc_hangup_flush_shutdown(struct tty_struct *tty)
{
	uart_flush_buffer(tty);
	uart_shutdown(tty, uart_tty_state(tty));
}

/*
 * Calls to uart_hangup() are serialised by the tty_lock in
 *   drivers/tty/tty_io.c:do_tty_hangup()
 * This runs from a workqueue and can sleep for a _short_ time only.
 */
static void uart_hangup(struct tty_struct *tty)
{
	struct uart_state *state = uart_tty_state(tty);
	struct uart_port *__safec_nullable uport;
	bool power_off;

	pr_debug("uart_hangup(%d)\n", tty->index);

	mutex_lock(&state->port.mutex);
	uport = uart_port_check(state);
	WARN(!uport, "hangup of detached port!\n");
	power_off = uport && !sc_uart_console(uport);

	if (sc_tty_port_active(&state->port)) {
		unsigned long flags;

		sc_hangup_flush_shutdown(tty);
		state = uart_tty_state(tty);
		spin_lock_irqsave(&state->port.lock, flags);
		state->port.count = 0;
		spin_unlock_irqrestore(&state->port.lock, flags);
		sc_tty_port_set_active(&state->port, false);
		tty_port_tty_set(&state->port, NULL);
		if (power_off)
			uart_change_pm(state, UART_PM_STATE_OFF);
		wake_up_interruptible(&state->port.open_wait);
		wake_up_interruptible(&state->port.delta_msr_wait);
	}
	mutex_unlock(&state->port.mutex);
}

/* uport == NULL if uart_port has already been removed */
static void uart_port_shutdown(struct tty_port *port)
{
	struct uart_state *state;
	struct uart_port *__safec_nullable uport;

	/*
	 * clear delta_msr_wait queue to avoid mem leaks: we may free
	 * the irq here so the queue might never be woken up.  Note
	 * that we won't end up waiting on delta_msr_wait again since
	 * any outstanding file descriptors should be pointing at
	 * hung_up_tty_fops now.
	 */
	wake_up_interruptible(&port->delta_msr_wait);

	state = sc_container_uart_state(port);
	uport = uart_port_check(state);
	if (uport) {
		/* Free the IRQ and disable the port. */
		__unsafe { uport->ops->shutdown(uport); }

		/* Ensure that the IRQ handler isn't running on another CPU. */
		synchronize_irq(uport->irq);
	}
}

static bool uart_carrier_raised(struct tty_port *port)
{
	struct uart_state *state = sc_container_uart_state(port);
	struct uart_port *uport;
	unsigned long flags;
	int mctrl;

	uport = uart_port_ref_lock(state, &flags);
	/*
	 * Should never observe uport == NULL since checks for hangup should
	 * abort the tty_port_block_til_ready() loop before checking for carrier
	 * raised -- but report carrier raised if it does anyway so open will
	 * continue and not sleep
	 */
#ifdef __SAFE_C__
	if (!uport) {
		WARN_ON(1);
		return true;
	}
#else
	if (WARN_ON(!uport))
		return true;
#endif
	uart_enable_ms(uport);
	__unsafe { mctrl = uport->ops->get_mctrl(uport); }
	uart_port_unlock_deref(uport, flags);

	return mctrl & TIOCM_CAR;
}

static void uart_dtr_rts(struct tty_port *port, bool active)
{
	struct uart_state *state = sc_container_uart_state(port);
	struct uart_port *__safec_nullable uport;

	uport = uart_port_ref(state);
	if (!uport)
		return;
	uart_port_dtr_rts(uport, active);
	uart_port_deref(uport);
}

static int uart_install(struct tty_driver *driver, struct tty_struct *tty)
{
	struct uart_driver *__safec_nullable drv = sc_drv_state_from_ttydrv(driver);
	struct uart_state *state;

	if (!drv)
		return -ENODEV;
	state = uart_drv_state(drv, tty->index);
	sc_tty_set_driver_data(tty, state);

	return tty_standard_install(driver, tty);
}

/*
 * Calls to uart_open are serialised by the tty_lock in
 *   drivers/tty/tty_io.c:tty_open()
 * Note that if this fails, then uart_close() _will_ be called.
 *
 * In time, we want to scrap the "opening nonpresent ports"
 * behaviour and implement an alternative way for setserial
 * to set base addresses/ports/types.  This will allow us to
 * get rid of a certain amount of extra tests.
 */
static int uart_open(struct tty_struct *tty, struct file *filp)
{
	int retval;

	retval = sc_uart_tty_port_open(tty, filp);
	if (retval > 0)
		retval = 0;

	return retval;
}

static int uart_port_activate(struct tty_port *port, struct tty_struct *tty)
{
	struct uart_state *state = sc_container_uart_state(port);
	struct uart_port *__safec_nullable uport;
	int ret;

	uport = uart_port_check(state);
	if (!uport || uport->flags & UPF_DEAD)
		return -ENXIO;

	/*
	 * Start up the serial port.
	 */
	ret = uart_startup(tty, state, false);
	if (ret > 0)
		sc_tty_port_set_active(port, true);

	return ret;
}

static const char *uart_type(struct uart_port *port)
{
	const char *__sc_nt __safec_nullable str = NULL;

	__unsafe {
		if (port->ops->type)
			str = port->ops->type(port);
	}
	return str ? str : "unknown";
}

bool uart_iotype_mmio(enum uart_iotype iotype)
{
	switch (iotype) {
	case UPIO_MEM:
	case UPIO_MEM32:
	case UPIO_AU:
	case UPIO_TSI:
	case UPIO_MEM32BE:
	case UPIO_MEM16:
		return true;
	default:
		return false;
	}
}
EXPORT_SYMBOL_GPL(uart_iotype_mmio);

bool uart_iotype_io(enum uart_iotype iotype)
{
	switch (iotype) {
	case UPIO_PORT:
	case UPIO_HUB6:
		return true;
	default:
		return false;
	}
}
EXPORT_SYMBOL_GPL(uart_iotype_io);

#ifdef CONFIG_PROC_FS

static void uart_line_info(struct seq_file *m, struct uart_state *state)
{
	enum uart_pm_state pm_state;
	struct uart_port *__safec_nullable uport;
	char ioinfos[64];
	unsigned int status;

	mutex_lock(&state->port.mutex);

	uport = uart_port_check(state);
	if (!uport)
		goto out_unlock;

	uart_get_ioinfos(uport, ioinfos, sizeof(ioinfos));
	sc_seq_line_header(m, uport->line, uart_type(uport), ioinfos, uport->irq);

	if (uport->type == PORT_UNKNOWN) {
		seq_putc(m, '\n');
		goto out_unlock;
	}

	if (capable(CAP_SYS_ADMIN)) {
		pm_state = state->pm_state;
		if (pm_state != UART_PM_STATE_ON) {
			uart_change_pm(state, UART_PM_STATE_ON);
			uport = uart_port_check(state);
			if (!uport)
				goto out_unlock;
		}
		sc_port_lock_irq(uport);
		__unsafe { status = uport->ops->get_mctrl(uport); }
		sc_port_unlock_irq(uport);
		if (pm_state != UART_PM_STATE_ON) {
			uart_change_pm(state, pm_state);
			uport = uart_port_check(state);
			if (!uport)
				goto out_unlock;
		}

		sc_seq_line_stats(m, uport, status);
	}
	seq_putc(m, '\n');
out_unlock:
	mutex_unlock(&state->port.mutex);
}

__unsafe static __always_inline void
sc_proc_show_lines(struct seq_file *m)
{
	struct uart_driver *__safec_nullable drv = sc_seq_uart_driver(m);
	int i;

	if (!drv)
		return;
	for (i = 0; i < drv->nr; i++)
		uart_line_info(m, uart_drv_state(drv, i));
}

static int uart_proc_show(struct seq_file *m, void *v)
{
	sc_seq_proc_banner(m);
	sc_proc_show_lines(m);
	return 0;
}
#endif

static void uart_port_spin_lock_init(struct uart_port *port)
{
	spin_lock_init(&port->lock);
	lockdep_set_class(&port->lock, &port_lock_key);
}

#if defined(CONFIG_SERIAL_CORE_CONSOLE) || defined(CONFIG_CONSOLE_POLL)
/**
 * uart_console_write - write a console message to a serial port
 * @port: the port to write the message
 * @s: array of characters
 * @count: number of characters in string to write
 * @putchar: function to write character to port
 */
void uart_console_write(struct uart_port *port, const char *s,
			unsigned int count,
			void (*putchar)(struct uart_port *, unsigned char))
{
	unsigned int i;

	for (i = 0; i < count; i++) {
		unsigned char c = *s;

		if (!c) {
			putchar(port, c);
			break;
		}
		if (i < count - 1)
			s++;
		if (c == '\n')
			putchar(port, '\r');
		putchar(port, c);
	}
}
EXPORT_SYMBOL_GPL(uart_console_write);

/**
 * uart_parse_earlycon - Parse earlycon options
 * @p:	     ptr to 2nd field (ie., just beyond '<name>,'); %NULL if
 *	     no console options were supplied
 * @iotype:  ptr for decoded iotype (out)
 * @addr:    ptr for decoded mapbase/iobase (out)
 * @options: ptr for <options> field; %NULL if not present (out)
 *
 * Decodes earlycon kernel command line parameters of the form:
 *  * earlycon=<name>,io|mmio|mmio16|mmio32|mmio32be|mmio32native,<addr>,<options>
 *  * console=<name>,io|mmio|mmio16|mmio32|mmio32be|mmio32native,<addr>,<options>
 *
 * The optional form:
 *  * earlycon=<name>,0x<addr>,<options>
 *  * console=<name>,0x<addr>,<options>
 *
 * is also accepted; the returned @iotype will be %UPIO_MEM.
 *
 * Returns: 0 on success or -%EINVAL on failure
 */
int uart_parse_earlycon(char *p, enum uart_iotype *iotype,
			resource_size_t *addr, char *_Unchecked *options)
{
	if (!p)
		return -EINVAL;

#ifdef __SAFE_C__
	{
		const char *__bidi_indexable bp = sc_cstr_to_bidi(p);

		if (strncmp(bp, "mmio,", 5) == 0) {
			*iotype = UPIO_MEM;
			bp += 5;
		} else if (strncmp(bp, "mmio16,", 7) == 0) {
			*iotype = UPIO_MEM16;
			bp += 7;
		} else if (strncmp(bp, "mmio32,", 7) == 0) {
			*iotype = UPIO_MEM32;
			bp += 7;
		} else if (strncmp(bp, "mmio32be,", 9) == 0) {
			*iotype = UPIO_MEM32BE;
			bp += 9;
		} else if (strncmp(bp, "mmio32native,", 13) == 0) {
			*iotype = IS_ENABLED(CONFIG_CPU_BIG_ENDIAN) ?
				UPIO_MEM32BE : UPIO_MEM32;
			bp += 13;
		} else if (strncmp(bp, "io,", 3) == 0) {
			*iotype = UPIO_PORT;
			bp += 3;
		} else if (strncmp(bp, "0x", 2) == 0) {
			*iotype = UPIO_MEM;
		} else {
			return -EINVAL;
		}

		__unsafe { *options = sc_earlycon_parse_tail(bp, addr); }
	}
#else
	if (strncmp(p, "mmio,", 5) == 0) {
		*iotype = UPIO_MEM;
		p += 5;
	} else if (strncmp(p, "mmio16,", 7) == 0) {
		*iotype = UPIO_MEM16;
		p += 7;
	} else if (strncmp(p, "mmio32,", 7) == 0) {
		*iotype = UPIO_MEM32;
		p += 7;
	} else if (strncmp(p, "mmio32be,", 9) == 0) {
		*iotype = UPIO_MEM32BE;
		p += 9;
	} else if (strncmp(p, "mmio32native,", 13) == 0) {
		*iotype = IS_ENABLED(CONFIG_CPU_BIG_ENDIAN) ?
			UPIO_MEM32BE : UPIO_MEM32;
		p += 13;
	} else if (strncmp(p, "io,", 3) == 0) {
		*iotype = UPIO_PORT;
		p += 3;
	} else if (strncmp(p, "0x", 2) == 0) {
		*iotype = UPIO_MEM;
	} else {
		return -EINVAL;
	}

	/*
	 * Before you replace it with kstrtoull(), think about options separator
	 * (',') it will not tolerate
	 */
	*addr = simple_strtoull(p, NULL, 0);
	p = strchr(p, ',');
	if (p)
		p++;

	*options = p;
#endif
	return 0;
}
EXPORT_SYMBOL_GPL(uart_parse_earlycon);

/**
 * uart_parse_options - Parse serial port baud/parity/bits/flow control.
 * @options: pointer to option string
 * @baud: pointer to an 'int' variable for the baud rate.
 * @parity: pointer to an 'int' variable for the parity.
 * @bits: pointer to an 'int' variable for the number of data bits.
 * @flow: pointer to an 'int' variable for the flow control character.
 *
 * uart_parse_options() decodes a string containing the serial console
 * options. The format of the string is <baud><parity><bits><flow>,
 * eg: 115200n8r
 */
void
uart_parse_options(const char *options, int *baud, int *parity,
		   int *bits, int *flow)
{
#ifdef __SAFE_C__
	const char *__bidi_indexable s = sc_str_to_bidi(options);
#else
	const char *s = options;
#endif

#ifdef __SAFE_C__
	*baud = sc_simple_strtoul_bidi(s);
#else
	*baud = simple_strtoul(s, NULL, 10);
#endif
	while (isdigit(*s))
		s++;
	if (*s)
		*parity = *s++;
	if (*s)
		*bits = *s++ - '0';
	if (*s)
		*flow = *s;
}
EXPORT_SYMBOL_GPL(uart_parse_options);

/**
 * uart_set_options - setup the serial console parameters
 * @port: pointer to the serial ports uart_port structure
 * @co: console pointer
 * @baud: baud rate
 * @parity: parity character - 'n' (none), 'o' (odd), 'e' (even)
 * @bits: number of data bits
 * @flow: flow control character - 'r' (rts)
 *
 * Locking: Caller must hold console_list_lock in order to serialize
 * early initialization of the serial-console lock.
 */
int
uart_set_options(struct uart_port *port, struct console *__safec_nullable co,
		 int baud, int parity, int bits, int flow)
{
	struct ktermios termios;
	static const struct ktermios dummy;

	/*
	 * Ensure that the serial-console lock is initialised early.
	 *
	 * Note that the console-registered check is needed because
	 * kgdboc can call uart_set_options() for an already registered
	 * console via tty_find_polling_driver() and uart_poll_init().
	 */
	if (!sc_uart_console_registered_locked(port) && !port->console_reinit)
		uart_port_spin_lock_init(port);

	memset(&termios, 0, sizeof(struct ktermios));

	termios.c_cflag |= CREAD | HUPCL | CLOCAL;
	tty_termios_encode_baud_rate(&termios, baud, baud);

	if (bits == 7)
		termios.c_cflag |= CS7;
	else
		termios.c_cflag |= CS8;

	switch (parity) {
	case 'o': case 'O':
		termios.c_cflag |= PARODD;
		fallthrough;
	case 'e': case 'E':
		termios.c_cflag |= PARENB;
		break;
	}

	if (flow == 'r')
		termios.c_cflag |= CRTSCTS;

	/*
	 * some uarts on other side don't support no flow control.
	 * So we set * DTR in host uart to make them happy
	 */
	port->mctrl |= TIOCM_DTR;

	__unsafe { port->ops->set_termios(port, &termios, &dummy); }

	/*
	 * If console hardware flow control was specified and is supported,
	 * the related policy UPSTAT_CTS_ENABLE must be set to allow console
	 * drivers to identify if CTS should be used for polling.
	 */
	if (flow == 'r' && (termios.c_cflag & CRTSCTS)) {
		unsigned long flags;

		/* Synchronize @status RMW update against the console. */
		sc_port_lock_irqsave(port, &flags);
		port->status |= UPSTAT_CTS_ENABLE;
		sc_port_unlock_irqrestore(port, flags);
	}

	/*
	 * Allow the setting of the UART parameters with a NULL console
	 * too:
	 */
	if (co) {
		co->cflag = termios.c_cflag;
		co->ispeed = termios.c_ispeed;
		co->ospeed = termios.c_ospeed;
	}

	return 0;
}
EXPORT_SYMBOL_GPL(uart_set_options);
#endif /* CONFIG_SERIAL_CORE_CONSOLE */

/**
 * uart_change_pm - set power state of the port
 *
 * @state: port descriptor
 * @pm_state: new state
 *
 * Locking: port->mutex has to be held
 */
static void uart_change_pm(struct uart_state *state,
			   enum uart_pm_state pm_state)
{
	struct uart_port *__safec_nullable port = uart_port_check(state);

	if (state->pm_state != pm_state) {
		if (port)
			__unsafe {
				if (port->ops->pm)
					port->ops->pm(port, pm_state, state->pm_state);
			}
		state->pm_state = pm_state;
	}
}

struct uart_match {
	dev_t devt;
};

static struct device *__safec_nullable
sc_find_uart_tty_dev(struct serial_port_device *__safec_nullable port_dev,
		     dev_t devt,
		     int (*match_fn)(struct device *, const void *))
{
	struct uart_match match = {
		.devt = devt,
	};

	return port_dev ? device_find_child(&port_dev->dev, &match, match_fn) : NULL;
}

__unsafe static __always_inline dev_t sc_match_port_devt(const void *data)
{
	const struct uart_match *__single match = data;

	return match->devt;
}

static int serial_match_port(struct device *dev, const void *data)
{
	dev_t devt = sc_match_port_devt(data);

	if (!devt)
		return 0;

	return dev->devt == devt; /* Actually, only one tty per port */
}

int uart_suspend_port(struct uart_driver *drv, struct uart_port *uport)
{
	dev_t match_devt = sc_uport_devt(drv, uport);
	struct uart_state *state = uart_drv_state(drv, uport->line);
	struct serial_port_device *__safec_nullable port_dev;
	struct device *__safec_nullable tty_dev;
	struct device *__safec_nullable uport_dev;

	__unsafe { port_dev = uport->port_dev; }

	mutex_lock(&state->port.mutex);

	tty_dev = sc_find_uart_tty_dev(port_dev, match_devt, serial_match_port);
	if (tty_dev && sc_device_may_wakeup(tty_dev)) {
		enable_irq_wake(uport->irq);
		put_device(tty_dev);
		mutex_unlock(&state->port.mutex);
		return 0;
	}
	if (tty_dev)
		put_device(tty_dev);

	/*
	 * Nothing to do if the console is not suspending
	 * except stop_rx to prevent any asynchronous data
	 * over RX line. However ensure that we will be
	 * able to Re-start_rx later.
	 */
	if (!console_suspend_enabled && sc_uart_console(uport)) {
		bool has_start_rx;

		__unsafe { has_start_rx = uport->ops->start_rx != NULL; }
		if (has_start_rx) {
			sc_port_lock_irq(uport);
			__unsafe { uport->ops->stop_rx(uport); }
			sc_port_unlock_irq(uport);
		}
		__unsafe { uport_dev = uport->dev; }
		if (uport_dev)
			sc_device_set_awake_path(uport_dev);
		mutex_unlock(&state->port.mutex);
		return 0;
	}

	uport->suspended = 1;

	if (sc_tty_port_initialized(&state->port)) {
		const struct uart_ops *ops;
		int tries;
		unsigned int mctrl;

		__unsafe { ops = uport->ops; }
		sc_tty_port_set_suspended(&state->port, true);
		sc_tty_port_set_initialized(&state->port, false);

		sc_port_lock_irq(uport);
		ops->stop_tx(uport);
		if (!(uport->rs485.flags & SER_RS485_ENABLED))
			ops->set_mctrl(uport, 0);
		/* save mctrl so it can be restored on resume */
		mctrl = uport->mctrl;
		uport->mctrl = 0;
		ops->stop_rx(uport);
		sc_port_unlock_irq(uport);

		/*
		 * Wait for the transmitter to empty.
		 */
		for (tries = 3; !ops->tx_empty(uport) && tries; tries--)
			msleep(10);
		if (!tries)
			sc_dev_err_drain(uport);

		ops->shutdown(uport);
		uport->mctrl = mctrl;
	}

	/*
	 * Suspend the console device before suspending the port.
	 */
	if (sc_uart_console(uport))
		__unsafe { console_suspend(uport->cons); }

	uart_change_pm(state, UART_PM_STATE_OFF);
	mutex_unlock(&state->port.mutex);

	return 0;
}
EXPORT_SYMBOL(uart_suspend_port);

int uart_resume_port(struct uart_driver *drv, struct uart_port *uport)
{
	dev_t match_devt = sc_uport_devt(drv, uport);
	struct uart_state *state = uart_drv_state(drv, uport->line);
	struct serial_port_device *__safec_nullable port_dev;
	struct device *__safec_nullable tty_dev;
	struct ktermios termios;

	__unsafe { port_dev = uport->port_dev; }

	mutex_lock(&state->port.mutex);

	tty_dev = sc_find_uart_tty_dev(port_dev, match_devt, serial_match_port);
	if (!uport->suspended && tty_dev && sc_device_may_wakeup(tty_dev)) {
		if (sc_irq_is_wakeup_set(uport->irq))
			disable_irq_wake(uport->irq);
		put_device(tty_dev);
		mutex_unlock(&state->port.mutex);
		return 0;
	}
	if (tty_dev)
		put_device(tty_dev);
	uport->suspended = 0;

	/*
	 * Re-enable the console device after suspending.
	 */
	if (sc_uart_console(uport)) {
		bool has_start_rx;

		/*
		 * First try to use the console cflag setting.
		 */
		memset(&termios, 0, sizeof(struct ktermios));
		__unsafe {
			termios.c_cflag = uport->cons->cflag;
			termios.c_ispeed = uport->cons->ispeed;
			termios.c_ospeed = uport->cons->ospeed;
		}

		/*
		 * If that's unset, use the tty termios setting.
		 */
		{
			struct tty_struct *__safec_nullable tty = sc_tty_port_tty(&state->port);

			if (tty && termios.c_cflag == 0)
				termios = tty->termios;
		}

		if (console_suspend_enabled)
			uart_change_pm(state, UART_PM_STATE_ON);
		__unsafe { uport->ops->set_termios(uport, &termios, NULL); }
		__unsafe { has_start_rx = uport->ops->start_rx != NULL; }
		if (!console_suspend_enabled && has_start_rx) {
			sc_port_lock_irq(uport);
			__unsafe { uport->ops->start_rx(uport); }
			sc_port_unlock_irq(uport);
		}
		if (console_suspend_enabled)
			__unsafe { console_resume(uport->cons); }
	}

	if (sc_tty_port_suspended(&state->port)) {
		const struct uart_ops *ops;
		int ret;

		__unsafe { ops = uport->ops; }
		uart_change_pm(state, UART_PM_STATE_ON);
		sc_port_lock_irq(uport);
		if (!(uport->rs485.flags & SER_RS485_ENABLED))
			ops->set_mctrl(uport, 0);
		sc_port_unlock_irq(uport);
		if (console_suspend_enabled || !sc_uart_console(uport)) {
			ret = ops->startup(uport);
			if (ret == 0) {
				sc_resume_line_settings(state);
				uart_rs485_config(uport);
				sc_port_lock_irq(uport);
				if (!(uport->rs485.flags & SER_RS485_ENABLED))
					ops->set_mctrl(uport, uport->mctrl);
				ops->start_tx(uport);
				sc_port_unlock_irq(uport);
				sc_tty_port_set_initialized(&state->port, true);
			} else {
				/*
				 * Failed to resume - maybe hardware went away?
				 * Clear the "initialized" flag so we won't try
				 * to call the low level drivers shutdown method.
				 */
				sc_resume_shutdown(state);
			}
		}

		sc_tty_port_set_suspended(&state->port, false);
	}
	mutex_unlock(&state->port.mutex);

	return 0;
}
EXPORT_SYMBOL(uart_resume_port);

static const char *uart_get_mmio_width(struct uart_port *port)
{
	switch (port->iotype) {
	case UPIO_MEM16:
		return "16";
	case UPIO_MEM32:
	case UPIO_MEM32BE:
		return "32";
	case UPIO_AU:
	case UPIO_MEM:
	default:
		return "";
	}
}

void uart_get_ioinfos(struct uart_port *port, char *buf, size_t size)
{
	buf[0] = '\0';
	sc_format_ioinfos(port, buf, size, uart_get_mmio_width(port));
}
EXPORT_SYMBOL(uart_get_ioinfos);

__unsafe static __always_inline void
sc_report_port(struct uart_port *port, const char *__bidi_indexable ioinfos)
{
	const char *dname = port->dev ? dev_name(port->dev) : "";
	const char *sep = port->dev ? ": " : "";
	const char *type_str = uart_type(port);
#ifdef __SAFE_C__
	const char *__null_terminated ioinfos_str =
		__unsafe_null_terminated_from_indexable(ioinfos);
#else
	const char *ioinfos_str = ioinfos;
#endif

	pr_info("%s%s%s%s (irq = %u, base_baud = %u) is a %s\n",
		dname, sep, port->name, ioinfos_str,
		port->irq, port->uartclk / 16, type_str);

	/* The magic multiplier feature is a bit obscure, so report it too.  */
	if (port->flags & UPF_MAGIC_MULTIPLIER)
		pr_info("%s%s%s extra baud rates supported: %u, %u",
			dname, sep, port->name,
			port->uartclk / 8, port->uartclk / 4);
}

static inline void
uart_report_port(struct uart_port *port)
{
	char ioinfos[64];

	uart_get_ioinfos(port, ioinfos, sizeof(ioinfos));
	sc_report_port(port, ioinfos);
}

static void
uart_configure_port(struct uart_state *state, struct uart_port *port)
{
	unsigned int flags;

	/* If there isn't a port here, don't do anything further. */
	if (uart_iotype_mmio(port->iotype) || uart_iotype_io(port->iotype))
		if (!port->iobase && !port->mapbase && !port->membase)
			return;

	/*
	 * Now do the auto configuration stuff.  Note that config_port
	 * is expected to claim the resources and map the port for us.
	 */
	flags = 0;
	if (port->flags & UPF_AUTO_IRQ)
		flags |= UART_CONFIG_IRQ;
	if (port->flags & UPF_BOOT_AUTOCONF) {
		if (!(port->flags & UPF_FIXED_TYPE)) {
			port->type = PORT_UNKNOWN;
			flags |= UART_CONFIG_TYPE;
		}
		/* Synchronize with possible boot console. */
		if (sc_uart_console(port))
			console_lock();
		__unsafe { port->ops->config_port(port, flags); }
		if (sc_uart_console(port))
			console_unlock();
	}

	if (port->type != PORT_UNKNOWN) {
		unsigned long lock_flags;
		unsigned int mask = TIOCM_DTR;

		uart_report_port(port);

		/* Synchronize with possible boot console. */
		if (sc_uart_console(port))
			console_lock();

		/* Power up port for set_mctrl() */
		uart_change_pm(state, UART_PM_STATE_ON);

		/*
		 * Ensure that the modem control lines are de-activated.
		 * keep the DTR setting that is set in uart_set_options()
		 * We probably don't need a spinlock around this, but
		 */
		sc_port_lock_irqsave(port, &lock_flags);
		/* Console hardware flow control polls CTS. */
		if (sc_uart_console_hwflow_active(port))
			mask |= TIOCM_RTS;

		port->mctrl &= mask;

		if (!(port->rs485.flags & SER_RS485_ENABLED))
			__unsafe { port->ops->set_mctrl(port, port->mctrl); }
		sc_port_unlock_irqrestore(port, lock_flags);

		uart_rs485_config(port);

		if (sc_uart_console(port))
			console_unlock();

		/*
		 * If this driver supports console, and it hasn't been
		 * successfully registered yet, try to re-register it.
		 * It may be that the port was not available.
		 */
		__unsafe {
			if (port->cons && !console_is_registered(port->cons))
				register_console(port->cons);
		}

		/*
		 * Power down all ports by default, except the
		 * console if we have one.
		 */
		if (!sc_uart_console(port))
			uart_change_pm(state, UART_PM_STATE_OFF);
	}
}

#ifdef CONFIG_CONSOLE_POLL

static int uart_poll_init(struct tty_driver *driver, int line, char *options)
{
	struct uart_driver *drv = driver->driver_state;
	struct uart_state *state = drv->state + line;
	enum uart_pm_state pm_state;
	struct tty_port *tport;
	struct uart_port *__safec_nullable port;
	int baud = 9600;
	int bits = 8;
	int parity = 'n';
	int flow = 'n';
	int ret = 0;

	tport = &state->port;

	guard(mutex)(&tport->mutex);

	port = uart_port_check(state);
	if (!port || port->type == PORT_UNKNOWN ||
	    !(port->ops->poll_get_char && port->ops->poll_put_char))
		return -1;

	pm_state = state->pm_state;
	uart_change_pm(state, UART_PM_STATE_ON);

	if (port->ops->poll_init) {
		/*
		 * We don't set initialized as we only initialized the hw,
		 * e.g. state->xmit is still uninitialized.
		 */
		if (!tty_port_initialized(tport))
			ret = port->ops->poll_init(port);
	}

	if (!ret && options) {
		uart_parse_options(options, &baud, &parity, &bits, &flow);
		console_list_lock();
		ret = uart_set_options(port, NULL, baud, parity, bits, flow);
		console_list_unlock();
	}

	if (ret)
		uart_change_pm(state, pm_state);

	return ret;
}

static int uart_poll_get_char(struct tty_driver *driver, int line)
{
	struct uart_driver *drv = driver->driver_state;
	struct uart_state *state = drv->state + line;
	struct uart_port *port;
	int ret = -1;

	port = uart_port_ref(state);
	if (port) {
		ret = port->ops->poll_get_char(port);
		uart_port_deref(port);
	}

	return ret;
}

static void uart_poll_put_char(struct tty_driver *driver, int line, char ch)
{
	struct uart_driver *drv = driver->driver_state;
	struct uart_state *state = drv->state + line;
	struct uart_port *port;

	port = uart_port_ref(state);
	if (!port)
		return;

	if (ch == '\n')
		port->ops->poll_put_char(port, '\r');
	port->ops->poll_put_char(port, ch);
	uart_port_deref(port);
}
#endif

static const struct tty_operations uart_ops = {
	.install	= uart_install,
	.open		= uart_open,
	.close		= uart_close,
	.write		= uart_write,
	.put_char	= uart_put_char,
	.flush_chars	= uart_flush_chars,
	.write_room	= uart_write_room,
	.chars_in_buffer= uart_chars_in_buffer,
	.flush_buffer	= uart_flush_buffer,
	.ioctl		= uart_ioctl,
	.throttle	= uart_throttle,
	.unthrottle	= uart_unthrottle,
	.send_xchar	= uart_send_xchar,
	.set_termios	= uart_set_termios,
	.set_ldisc	= uart_set_ldisc,
	.stop		= uart_stop,
	.start		= uart_start,
	.hangup		= uart_hangup,
	.break_ctl	= uart_break_ctl,
	.wait_until_sent= uart_wait_until_sent,
#ifdef CONFIG_PROC_FS
	.proc_show	= uart_proc_show,
#endif
	.tiocmget	= uart_tiocmget,
	.tiocmset	= uart_tiocmset,
	.set_serial	= uart_set_info_user,
	.get_serial	= uart_get_info_user,
	.get_icount	= uart_get_icount,
#ifdef CONFIG_CONSOLE_POLL
	.poll_init	= uart_poll_init,
	.poll_get_char	= uart_poll_get_char,
	.poll_put_char	= uart_poll_put_char,
#endif
};

static const struct tty_port_operations uart_port_ops = {
	.carrier_raised = uart_carrier_raised,
	.dtr_rts	= uart_dtr_rts,
	.activate	= uart_port_activate,
	.shutdown	= uart_tty_port_shutdown,
};

/**
 * uart_register_driver - register a driver with the uart core layer
 * @drv: low level driver structure
 *
 * Register a uart driver with the core driver. We in turn register with the
 * tty layer, and initialise the core driver per-port state.
 *
 * We have a proc file in /proc/tty/driver which is named after the normal
 * driver.
 *
 * @drv->port should be %NULL, and the per-port structures should be registered
 * using uart_add_one_port() after this call has succeeded.
 *
 * Locking: none, Interrupts: enabled
 */
int uart_register_driver(struct uart_driver *drv)
{
	struct tty_driver *normal;
	int i, retval = -ENOMEM;

	sc_bug_on(drv->state != NULL);

	/*
	 * Maybe we should be using a slab cache for this, especially if
	 * we have a large number of ports to handle.
	 */
	if (sc_alloc_drv_states(drv))
		goto out;

	normal = tty_alloc_driver(drv->nr, TTY_DRIVER_REAL_RAW |
			TTY_DRIVER_DYNAMIC_DEV);
	retval = PTR_ERR_OR_ZERO(normal);
	if (retval)
		goto out_kfree;

	sc_init_tty_driver(normal, drv, &uart_ops);

	/*
	 * Initialise the UART state(s).
	 */
	sc_init_drv_ports(drv, &uart_port_ops);

	retval = tty_register_driver(normal);
	if (retval >= 0)
		return retval;

	for (i = 0; i < drv->nr; i++)
		tty_port_destroy(&uart_drv_state(drv, i)->port);
	tty_driver_kref_put(normal);
	drv->tty_driver = NULL;
out_kfree:
	sc_free_drv_states(drv);
out:
	return retval;
}
EXPORT_SYMBOL(uart_register_driver);

/**
 * uart_unregister_driver - remove a driver from the uart core layer
 * @drv: low level driver structure
 *
 * Remove all references to a driver from the core driver. The low level
 * driver must have removed all its ports via the uart_remove_one_port() if it
 * registered them with uart_add_one_port(). (I.e. @drv->port is %NULL.)
 *
 * Locking: none, Interrupts: enabled
 */
void uart_unregister_driver(struct uart_driver *drv)
{
	struct tty_driver *__safec_nullable p;
	unsigned int i;

	__unsafe { p = drv->tty_driver; }
	if (p) {
		tty_unregister_driver(p);
		tty_driver_kref_put(p);
	}
	for (i = 0; i < drv->nr; i++)
		tty_port_destroy(&uart_drv_state(drv, i)->port);
	sc_free_drv_states(drv);
	drv->tty_driver = NULL;
}
EXPORT_SYMBOL(uart_unregister_driver);

struct tty_driver *__safec_nullable uart_console_device(struct console *co, int *index)
{
	struct uart_driver *__safec_nullable p = sc_console_uart_driver(co);

	if (!p)
		return NULL;
	*index = co->index;
	__unsafe { return p->tty_driver; }
}
EXPORT_SYMBOL_GPL(uart_console_device);

static ssize_t uartclk_show(struct device *dev,
	struct device_attribute *attr, char *buf)
{
	struct serial_struct tmp;
	struct tty_port *port = uart_dev_tty_port(dev);

	uart_get_info(port, &tmp);
	return sprintf(buf, "%d\n", tmp.baud_base * 16);
}

static ssize_t type_show(struct device *dev,
	struct device_attribute *attr, char *buf)
{
	struct serial_struct tmp;
	struct tty_port *port = uart_dev_tty_port(dev);

	uart_get_info(port, &tmp);
	return sprintf(buf, "%d\n", tmp.type);
}

static ssize_t line_show(struct device *dev,
	struct device_attribute *attr, char *buf)
{
	struct serial_struct tmp;
	struct tty_port *port = uart_dev_tty_port(dev);

	uart_get_info(port, &tmp);
	return sprintf(buf, "%d\n", tmp.line);
}

static ssize_t port_show(struct device *dev,
	struct device_attribute *attr, char *buf)
{
	struct serial_struct tmp;
	struct tty_port *port = uart_dev_tty_port(dev);
	unsigned long ioaddr;

	uart_get_info(port, &tmp);
	ioaddr = tmp.port;
	if (HIGH_BITS_OFFSET)
		ioaddr |= (unsigned long)tmp.port_high << HIGH_BITS_OFFSET;
	return sprintf(buf, "0x%lX\n", ioaddr);
}

static ssize_t irq_show(struct device *dev,
	struct device_attribute *attr, char *buf)
{
	struct serial_struct tmp;
	struct tty_port *port = uart_dev_tty_port(dev);

	uart_get_info(port, &tmp);
	return sprintf(buf, "%d\n", tmp.irq);
}

static ssize_t flags_show(struct device *dev,
	struct device_attribute *attr, char *buf)
{
	struct serial_struct tmp;
	struct tty_port *port = uart_dev_tty_port(dev);

	uart_get_info(port, &tmp);
	return sprintf(buf, "0x%X\n", tmp.flags);
}

static ssize_t xmit_fifo_size_show(struct device *dev,
	struct device_attribute *attr, char *buf)
{
	struct serial_struct tmp;
	struct tty_port *port = uart_dev_tty_port(dev);

	uart_get_info(port, &tmp);
	return sprintf(buf, "%d\n", tmp.xmit_fifo_size);
}

static ssize_t close_delay_show(struct device *dev,
	struct device_attribute *attr, char *buf)
{
	struct serial_struct tmp;
	struct tty_port *port = uart_dev_tty_port(dev);

	uart_get_info(port, &tmp);
	return sprintf(buf, "%u\n", tmp.close_delay);
}

static ssize_t closing_wait_show(struct device *dev,
	struct device_attribute *attr, char *buf)
{
	struct serial_struct tmp;
	struct tty_port *port = uart_dev_tty_port(dev);

	uart_get_info(port, &tmp);
	return sprintf(buf, "%u\n", tmp.closing_wait);
}

static ssize_t custom_divisor_show(struct device *dev,
	struct device_attribute *attr, char *buf)
{
	struct serial_struct tmp;
	struct tty_port *port = uart_dev_tty_port(dev);

	uart_get_info(port, &tmp);
	return sprintf(buf, "%d\n", tmp.custom_divisor);
}

static ssize_t io_type_show(struct device *dev,
	struct device_attribute *attr, char *buf)
{
	struct serial_struct tmp;
	struct tty_port *port = uart_dev_tty_port(dev);

	uart_get_info(port, &tmp);
	return sprintf(buf, "%u\n", tmp.io_type);
}

static ssize_t iomem_base_show(struct device *dev,
	struct device_attribute *attr, char *buf)
{
	struct serial_struct tmp;
	struct tty_port *port = uart_dev_tty_port(dev);

	uart_get_info(port, &tmp);
	return sprintf(buf, "0x%lX\n", (unsigned long)tmp.iomem_base);
}

static ssize_t iomem_reg_shift_show(struct device *dev,
	struct device_attribute *attr, char *buf)
{
	struct serial_struct tmp;
	struct tty_port *port = uart_dev_tty_port(dev);

	uart_get_info(port, &tmp);
	return sprintf(buf, "%u\n", tmp.iomem_reg_shift);
}

static ssize_t console_show(struct device *dev,
	struct device_attribute *attr, char *buf)
{
	struct tty_port *port = uart_dev_tty_port(dev);
	struct uart_state *state;
	struct uart_port *__safec_nullable uport;
	bool console = false;

	mutex_lock(&port->mutex);
	state = sc_container_uart_state(port);
	uport = uart_port_check(state);
	if (uport)
		console = sc_uart_console_registered(uport);
	mutex_unlock(&port->mutex);

	return sprintf(buf, "%c\n", console ? 'Y' : 'N');
}

static ssize_t console_store(struct device *dev,
	struct device_attribute *attr, const char *buf, size_t count)
{
	struct tty_port *port = uart_dev_tty_port(dev);
	struct uart_state *state;
	struct uart_port *__safec_nullable uport;
	bool oldconsole, newconsole;
	int ret;

	ret = kstrtobool(buf, &newconsole);
	if (ret)
		return ret;

	mutex_lock(&port->mutex);
	state = sc_container_uart_state(port);
	uport = uart_port_check(state);
	if (!uport) {
		ret = -ENXIO;
		goto out_unlock;
	}

	oldconsole = sc_uart_console_registered(uport);
	if (oldconsole && !newconsole) {
		struct console *__safec_nullable con;

		__unsafe { con = uport->cons; }
		if (!con) {
			ret = -ENOENT;
			goto out_unlock;
		}
		ret = unregister_console(con);
		if (ret < 0)
			goto out_unlock;
	} else if (!oldconsole && newconsole) {
		struct console *__safec_nullable con;

		__unsafe { con = uport->cons; }
		if (!sc_uart_console(uport) || !con) {
			ret = -ENOENT;
			goto out_unlock;
		}

		uport->console_reinit = 1;
		register_console(con);
	}
	ret = count;

out_unlock:
	mutex_unlock(&port->mutex);
	return ret;
}

__unsafe static DEVICE_ATTR_RO(uartclk);
__unsafe static DEVICE_ATTR_RO(type);
__unsafe static DEVICE_ATTR_RO(line);
__unsafe static DEVICE_ATTR_RO(port);
__unsafe static DEVICE_ATTR_RO(irq);
__unsafe static DEVICE_ATTR_RO(flags);
__unsafe static DEVICE_ATTR_RO(xmit_fifo_size);
__unsafe static DEVICE_ATTR_RO(close_delay);
__unsafe static DEVICE_ATTR_RO(closing_wait);
__unsafe static DEVICE_ATTR_RO(custom_divisor);
__unsafe static DEVICE_ATTR_RO(io_type);
__unsafe static DEVICE_ATTR_RO(iomem_base);
__unsafe static DEVICE_ATTR_RO(iomem_reg_shift);
__unsafe static DEVICE_ATTR_RW(console);

static const struct {
	const struct attribute *_Unchecked __safec_nullable attrs[15];
} tty_dev_attrs_box = {
	.attrs = {
		&dev_attr_uartclk.attr,
		&dev_attr_type.attr,
		&dev_attr_line.attr,
		&dev_attr_port.attr,
		&dev_attr_irq.attr,
		&dev_attr_flags.attr,
		&dev_attr_xmit_fifo_size.attr,
		&dev_attr_close_delay.attr,
		&dev_attr_closing_wait.attr,
		&dev_attr_custom_divisor.attr,
		&dev_attr_io_type.attr,
		&dev_attr_iomem_base.attr,
		&dev_attr_iomem_reg_shift.attr,
		&dev_attr_console.attr,
		NULL
	}
};

static const struct attribute_group tty_dev_attr_group = {
	.attrs_const = tty_dev_attrs_box.attrs,
};

/**
 * serial_core_add_one_port - attach a driver-defined port structure
 * @drv: pointer to the uart low level driver structure for this port
 * @uport: uart port structure to use for this port.
 *
 * Context: task context, might sleep
 *
 * This allows the driver @drv to register its own uart_port structure with the
 * core driver. The main purpose is to allow the low level uart drivers to
 * expand uart_port, rather than having yet more levels of structures.
 * Caller must hold port_mutex.
 */
static int serial_core_add_one_port(struct uart_driver *drv, struct uart_port *uport)
{
	struct tty_driver *__safec_nullable tty_drv;
	struct console *__safec_nullable drv_cons;
	struct uart_state *state;
	bool has_attr_group;
	int ret;

	__unsafe {
		tty_drv = drv->tty_driver;
		drv_cons = drv->cons;
	}
	if (uport->line >= drv->nr || !tty_drv)
		return -EINVAL;

	state = uart_drv_state(drv, uport->line);

	mutex_lock(&state->port.mutex);
	if (state->uart_port) {
		ret = -EINVAL;
		goto out_unlock;
	}

	if (sc_alloc_port_name(uport, drv->dev_name, tty_drv->name_base)) {
		ret = -ENOMEM;
		goto out_unlock;
	}

	/*
	 * uart_configure_port() may set uport->attr_group and register the
	 * console. Allocate room for both groups and a NULL terminator first.
	 */
	if (sc_alloc_tty_groups(uport, &tty_dev_attr_group)) {
		sc_free_port_name(uport);
		ret = -ENOMEM;
		goto out_unlock;
	}

	/* Link the port to the driver state table and vice versa */
	atomic_set(&state->refcount, 1);
	init_waitqueue_head(&state->remove_wait);
	state->uart_port = uport;
	uport->state = state;

	/*
	 * If this port is in use as a console then the spinlock is already
	 * initialised.
	 */
	if (!sc_uart_console_registered(uport))
		uart_port_spin_lock_init(uport);

	state->pm_state = UART_PM_STATE_UNDEFINED;
	sc_uart_port_set_cons(uport, drv_cons);
	uport->minor = tty_drv->minor_start + uport->line;

	sc_of_console_check(uport);

	/*
	 * TTY port has to be linked with the driver before register_console()
	 * in uart_configure_port(), because user-space could open the console
	 * immediately after.
	 */
	tty_port_link_device(&state->port, tty_drv, uport->line);
	uart_configure_port(state, uport);

	state->port.console = sc_uart_console(uport);

	has_attr_group = uport->attr_group != NULL;
	if (has_attr_group)
		sc_set_tty_group1(uport);

	/* Ensure serdev drivers can call serdev_device_open() right away */
	uport->flags &= ~UPF_DEAD;

	/*
	 * Register the port whether it's detected or not.  This allows
	 * setserial to be used to alter this port's parameters.
	 */
	sc_register_tty_port_dev(&state->port, tty_drv, uport);
	ret = 0;

out_unlock:
	mutex_unlock(&state->port.mutex);
	return ret;
}

/**
 * serial_core_remove_one_port - detach a driver defined port structure
 * @drv: pointer to the uart low level driver structure for this port
 * @uport: uart port structure for this port
 *
 * Context: task context, might sleep
 *
 * This unhooks (and hangs up) the specified port structure from the core
 * driver. No further calls will be made to the low-level code for this port.
 * Caller must hold port_mutex.
 */
static void serial_core_remove_one_port(struct uart_driver *drv,
					struct uart_port *uport)
{
	struct uart_state *state = uart_drv_state(drv, uport->line);
	struct uart_port *__safec_nullable uart_port;
	struct tty_driver *__safec_nullable tty_drv;
	bool no_port;

	mutex_lock(&state->port.mutex);
	uart_port = uart_port_check(state);
	if (uart_port != uport)
		sc_dev_alert_wrong_port(uport, uart_port);
	no_port = !uart_port;
	mutex_unlock(&state->port.mutex);

	if (no_port)
		return;

	/*
	 * Remove the devices from the tty layer
	 */
	__unsafe { tty_drv = drv->tty_driver; }
	if (tty_drv)
		tty_port_unregister_device(&state->port, tty_drv, uport->line);

	tty_port_tty_vhangup(&state->port);

	/*
	 * If the port is used as a console, unregister it
	 */
	if (sc_uart_console(uport))
		__unsafe { unregister_console(uport->cons); }

	mutex_lock(&state->port.mutex);
	state->port.console = false;

	if (sc_tty_port_initialized(&state->port))
		uart_shutdown(NULL, state);
	mutex_unlock(&state->port.mutex);

	/*
	 * Free the port IO and memory resources, if any.
	 */
	if (uport->type != PORT_UNKNOWN)
		__unsafe {
			if (uport->ops->release_port)
				uport->ops->release_port(uport);
		}
	sc_free_tty_groups(uport);
	sc_free_port_name(uport);

	/*
	 * Indicate that there isn't a port here anymore.
	 */
	uport->type = PORT_UNKNOWN;
	uport->port_dev = NULL;

	mutex_lock(&state->port.mutex);
	WARN_ON(atomic_dec_return(&state->refcount) < 0);
	wait_event(state->remove_wait, !atomic_read(&state->refcount));
	state->uart_port = NULL;
	mutex_unlock(&state->port.mutex);
}

__unsafe static struct serial_ctrl_device *
serial_core_get_ctrl_dev(struct serial_port_device *port_dev)
{
	struct device *dev = &port_dev->dev;

	return to_serial_base_ctrl_device(dev->parent);
}

/*
 * Find a registered serial core controller device if one exists. Returns
 * the first device matching the ctrl_id. Caller must hold port_mutex.
 */
static struct serial_ctrl_device *__safec_nullable serial_core_ctrl_find(struct uart_driver *drv,
							struct device *__safec_nullable phys_dev,
							int ctrl_id)
{
	struct uart_state *state;
	int i;

	lockdep_assert_held(&port_mutex);

	for (i = 0; i < drv->nr; i++) {
		struct uart_port *__safec_nullable uport;
		struct serial_port_device *__safec_nullable port_dev;
		struct device *__safec_nullable uport_dev;

		state = uart_drv_state(drv, i);
		__unsafe { uport = state->uart_port; }
		if (!uport)
			continue;
		__unsafe { port_dev = uport->port_dev; }
		if (!port_dev)
			continue;

		__unsafe { uport_dev = uport->dev; }
		if (uport_dev == phys_dev &&
		    uport->ctrl_id == ctrl_id)
			return serial_core_get_ctrl_dev(port_dev);
	}

	return NULL;
}

static struct serial_ctrl_device *__safec_nullable
serial_core_ctrl_device_add(struct uart_port *port, int *err)
{
	struct device *__safec_nullable dev;
	struct serial_ctrl_device *added;

	__unsafe { dev = port->dev; }
	if (!dev) {
		*err = -ENODEV;
		return NULL;
	}
	added = serial_base_ctrl_add(port, dev);
	*err = PTR_ERR_OR_ZERO(added);
	if (*err)
		return NULL;
	return added;
}

static int serial_core_port_device_add(struct serial_ctrl_device *ctrl_dev,
				       struct uart_port *port)
{
	struct serial_port_device *port_dev;
	int err;

	port_dev = serial_base_port_add(port, ctrl_dev);
	err = PTR_ERR_OR_ZERO(port_dev);
	if (err)
		return err;

	port->port_dev = port_dev;

	return 0;
}

__unsafe static __always_inline int
sc_setup_ctrl_and_port(struct uart_port *port, bool *created_ctrl)
{
	struct serial_ctrl_device *__safec_nullable new_ctrl_dev;
	int ret;

	new_ctrl_dev = serial_core_ctrl_device_add(port, &ret);
	if (!new_ctrl_dev)
		return ret;
	ret = serial_core_port_device_add(new_ctrl_dev, port);
	if (ret) {
		serial_base_ctrl_device_remove(new_ctrl_dev);
		return ret;
	}
	*created_ctrl = true;
	return 0;
}

static __always_inline void
sc_cleanup_failed_port_reg(struct uart_port *port, bool created_ctrl)
{
	struct serial_port_device *__safec_nullable port_dev;
	struct serial_ctrl_device *__safec_nullable ctrl_dev = NULL;

	__unsafe { port_dev = port->port_dev; }
	if (port_dev) {
		if (created_ctrl)
			ctrl_dev = serial_core_get_ctrl_dev(port_dev);
		serial_base_port_device_remove(port_dev);
		port->port_dev = NULL;
	}
	if (ctrl_dev)
		serial_base_ctrl_device_remove(ctrl_dev);
}

/*
 * Initialize a serial core port device, and a controller device if needed.
 */
int serial_core_register_port(struct uart_driver *drv, struct uart_port *port)
{
	struct serial_ctrl_device *__safec_nullable found_ctrl_dev;
	bool created_ctrl = false;
	int ret;

	mutex_lock(&port_mutex);

	/*
	 * Prevent serial_port_runtime_resume() from trying to use the port
	 * until serial_core_add_one_port() has completed
	 */
	port->flags |= UPF_DEAD;

	/* Inititalize a serial core controller device if needed */
	__unsafe { found_ctrl_dev = serial_core_ctrl_find(drv, port->dev, port->ctrl_id); }
	if (!found_ctrl_dev)
		ret = sc_setup_ctrl_and_port(port, &created_ctrl);
	else
		ret = serial_core_port_device_add(found_ctrl_dev, port);

	/*
	 * Initialize a serial core port device. Tag the port dead to prevent
	 * serial_port_runtime_resume() trying to do anything until port has
	 * been registered. It gets cleared by serial_core_add_one_port().
	 */
	if (ret)
		goto err_unlock;

	ret = serial_base_match_and_update_preferred_console(drv, port);
	if (ret)
		goto err_unregister_port_dev;

	ret = serial_core_add_one_port(drv, port);
	if (ret)
		goto err_unregister_port_dev;

	mutex_unlock(&port_mutex);
	return 0;

err_unregister_port_dev:
	sc_cleanup_failed_port_reg(port, created_ctrl);

err_unlock:
	mutex_unlock(&port_mutex);
	return ret;
}

/*
 * Removes a serial core port device, and the related serial core controller
 * device if the last instance.
 */
void serial_core_unregister_port(struct uart_driver *drv, struct uart_port *port)
{
	struct device *__safec_nullable phys_dev;
	struct serial_port_device *__safec_nullable port_dev;
	struct serial_ctrl_device *ctrl_dev;
	int ctrl_id = port->ctrl_id;

	mutex_lock(&port_mutex);

	/*
	 * A NULL port device means there is no registered port device to
	 * remove: serial_core_remove_one_port() clears port_dev on
	 * teardown, and it is never set if registration failed before
	 * serial_core_port_device_add().
	 */
	__unsafe {
		phys_dev = port->dev;
		port_dev = port->port_dev;
	}
	if (!port_dev) {
		mutex_unlock(&port_mutex);
		return;
	}

	ctrl_dev = serial_core_get_ctrl_dev(port_dev);

	port->flags |= UPF_DEAD;

	serial_core_remove_one_port(drv, port);

	/* Note that struct uart_port *port is no longer valid at this point */
	serial_base_port_device_remove(port_dev);

	/* Drop the serial core controller device if no ports are using it */
	if (!serial_core_ctrl_find(drv, phys_dev, ctrl_id))
		serial_base_ctrl_device_remove(ctrl_dev);

	mutex_unlock(&port_mutex);
}

/**
 * uart_handle_dcd_change - handle a change of carrier detect state
 * @uport: uart_port structure for the open port
 * @active: new carrier detect status
 *
 * Caller must hold uport->lock.
 */
void uart_handle_dcd_change(struct uart_port *uport, bool active)
{
	struct tty_port *port = sc_uport_tty_port(uport);
	struct tty_struct *__safec_nullable tty = sc_tty_port_tty(port);

	lockdep_assert_held_once(&uport->lock);

	if (tty)
		sc_dcd_change_notify(tty, active);

	uport->icount.dcd++;

	if (uart_dcd_enabled(uport)) {
		if (active)
			wake_up_interruptible(&port->open_wait);
		else if (tty)
			tty_hangup(tty);
	}
}
EXPORT_SYMBOL_GPL(uart_handle_dcd_change);

/**
 * uart_handle_cts_change - handle a change of clear-to-send state
 * @uport: uart_port structure for the open port
 * @active: new clear-to-send status
 *
 * Caller must hold uport->lock.
 */
void uart_handle_cts_change(struct uart_port *uport, bool active)
{
	lockdep_assert_held_once(&uport->lock);

	uport->icount.cts++;

	if (sc_uart_softcts_mode(uport)) {
		if (uport->hw_stopped) {
			if (active) {
				uport->hw_stopped = false;
				__unsafe { uport->ops->start_tx(uport); }
				uart_write_wakeup(uport);
			}
		} else {
			if (!active) {
				uport->hw_stopped = true;
				__unsafe { uport->ops->stop_tx(uport); }
			}
		}

	}
}
EXPORT_SYMBOL_GPL(uart_handle_cts_change);

/**
 * uart_insert_char - push a char to the uart layer
 *
 * User is responsible to call tty_flip_buffer_push when they are done with
 * insertion.
 *
 * @port: corresponding port
 * @status: state of the serial port RX buffer (LSR for 8250)
 * @overrun: mask of overrun bits in @status
 * @ch: character to push
 * @flag: flag for the character (see TTY_NORMAL and friends)
 */
void uart_insert_char(struct uart_port *port, unsigned int status,
		      unsigned int overrun, u8 ch, u8 flag)
{
	struct tty_port *tport;

	__unsafe { tport = &port->state->port; }

	if ((status & port->ignore_status_mask & ~overrun) == 0)
		if (tty_insert_flip_char(tport, ch, flag) == 0)
			++port->icount.buf_overrun;

	/*
	 * Overrun is special.  Since it's reported immediately,
	 * it doesn't affect the current character.
	 */
	if (status & ~port->ignore_status_mask & overrun)
		if (tty_insert_flip_char(tport, 0, TTY_OVERRUN) == 0)
			++port->icount.buf_overrun;
}
EXPORT_SYMBOL_GPL(uart_insert_char);

#ifdef CONFIG_MAGIC_SYSRQ_SERIAL
static const u8 sysrq_toggle_seq[] = CONFIG_MAGIC_SYSRQ_SERIAL_SEQUENCE;

static void uart_sysrq_on(struct work_struct *w)
{
	int sysrq_toggle_seq_len = strlen(sysrq_toggle_seq);

	sysrq_toggle_support(1);
	pr_info("SysRq is enabled by magic sequence '%*pE' on serial\n",
		sysrq_toggle_seq_len, sysrq_toggle_seq);
}
static DECLARE_WORK(sysrq_enable_work, uart_sysrq_on);

/**
 * uart_try_toggle_sysrq - Enables SysRq from serial line
 * @port: uart_port structure where char(s) after BREAK met
 * @ch: new character in the sequence after received BREAK
 *
 * Enables magic SysRq when the required sequence is met on port
 * (see CONFIG_MAGIC_SYSRQ_SERIAL_SEQUENCE).
 *
 * Returns: %false if @ch is out of enabling sequence and should be
 * handled some other way, %true if @ch was consumed.
 */
bool uart_try_toggle_sysrq(struct uart_port *port, u8 ch)
{
	int sysrq_toggle_seq_len = strlen(sysrq_toggle_seq);

	if (!sysrq_toggle_seq_len)
		return false;

	BUILD_BUG_ON(ARRAY_SIZE(sysrq_toggle_seq) >= U8_MAX);
	if (sysrq_toggle_seq[port->sysrq_seq] != ch) {
		port->sysrq_seq = 0;
		return false;
	}

	if (++port->sysrq_seq < sysrq_toggle_seq_len) {
		port->sysrq = jiffies + SYSRQ_TIMEOUT;
		return true;
	}

	schedule_work(&sysrq_enable_work);

	port->sysrq = 0;
	return true;
}
EXPORT_SYMBOL_GPL(uart_try_toggle_sysrq);
#endif

/**
 * uart_get_rs485_mode() - retrieve rs485 properties for given uart
 * @port: uart device's target port
 *
 * This function implements the device tree binding described in
 * Documentation/devicetree/bindings/serial/rs485.yaml.
 */
int uart_get_rs485_mode(struct uart_port *port)
{
	struct serial_rs485 *rs485conf = &port->rs485;
	struct device *__safec_nullable pdev;
	struct device *dev;
	enum gpiod_flags dflags;
	struct gpio_desc *desc;
	u32 rs485_delay[2];
	int ret;

	__unsafe { pdev = port->dev; }

	if (!(port->rs485_supported.flags & SER_RS485_ENABLED))
		return 0;

	/*
	 * Retrieve properties only if a firmware node exists. If no firmware
	 * node exists, then don't touch rs485 config and keep initial rs485
	 * properties set by driver.
	 */
	if (!pdev)
		return 0;
	dev = pdev;
	if (!__dev_fwnode(dev))
		return 0;

	ret = device_property_read_u32_array(dev, "rs485-rts-delay",
					     rs485_delay, 2);
	if (!ret) {
		rs485conf->delay_rts_before_send = rs485_delay[0];
		rs485conf->delay_rts_after_send = rs485_delay[1];
	} else {
		rs485conf->delay_rts_before_send = 0;
		rs485conf->delay_rts_after_send = 0;
	}

	uart_sanitize_serial_rs485_delays(port, rs485conf);

	/*
	 * Clear full-duplex and enabled flags, set RTS polarity to active high
	 * to get to a defined state with the following properties:
	 */
	rs485conf->flags &= ~(SER_RS485_RX_DURING_TX | SER_RS485_ENABLED |
			      SER_RS485_TERMINATE_BUS |
			      SER_RS485_RTS_AFTER_SEND);
	rs485conf->flags |= SER_RS485_RTS_ON_SEND;

	if (device_property_read_bool(dev, "rs485-rx-during-tx"))
		rs485conf->flags |= SER_RS485_RX_DURING_TX;

	if (device_property_read_bool(dev, "linux,rs485-enabled-at-boot-time"))
		rs485conf->flags |= SER_RS485_ENABLED;

	if (device_property_read_bool(dev, "rs485-rts-active-low")) {
		rs485conf->flags &= ~SER_RS485_RTS_ON_SEND;
		rs485conf->flags |= SER_RS485_RTS_AFTER_SEND;
	}

	/*
	 * Disabling termination by default is the safe choice:  Else if many
	 * bus participants enable it, no communication is possible at all.
	 * Works fine for short cables and users may enable for longer cables.
	 */
	desc = devm_gpiod_get_optional(dev, "rs485-term", GPIOD_OUT_LOW);
	ret = PTR_ERR_OR_ZERO(desc);
	if (ret)
		return dev_err_probe(dev, ret, "Cannot get rs485-term-gpios\n");
	port->rs485_term_gpio = desc;
	if (desc)
		port->rs485_supported.flags |= SER_RS485_TERMINATE_BUS;

	dflags = (rs485conf->flags & SER_RS485_RX_DURING_TX) ?
		 GPIOD_OUT_HIGH : GPIOD_OUT_LOW;
	desc = devm_gpiod_get_optional(dev, "rs485-rx-during-tx", dflags);
	ret = PTR_ERR_OR_ZERO(desc);
	if (ret)
		return dev_err_probe(dev, ret, "Cannot get rs485-rx-during-tx-gpios\n");
	port->rs485_rx_during_tx_gpio = desc;
	if (desc)
		port->rs485_supported.flags |= SER_RS485_RX_DURING_TX;

	return 0;
}
EXPORT_SYMBOL_GPL(uart_get_rs485_mode);

/* Compile-time assertions for serial_rs485 layout */
static_assert(offsetof(struct serial_rs485, padding) ==
              (offsetof(struct serial_rs485, delay_rts_after_send) + sizeof(__u32)));
static_assert(offsetof(struct serial_rs485, padding1) ==
	      offsetof(struct serial_rs485, padding[1]));
static_assert((offsetof(struct serial_rs485, padding[4]) + sizeof(__u32)) ==
	      sizeof(struct serial_rs485));

MODULE_DESCRIPTION("Serial driver core");
MODULE_LICENSE("GPL");
