// SPDX-License-Identifier: GPL-2.0-only
/*
 * Input device TTY line discipline
 *
 * Copyright (c) 1999-2002 Vojtech Pavlik
 *
 * This is a module that converts a tty line into a much simpler
 * 'serial io port' abstraction that the input device drivers use.
 */


#include <linux/uaccess.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/serio.h>
#include <linux/tty.h>
#include <linux/compat.h>

MODULE_AUTHOR("Vojtech Pavlik <vojtech@ucw.cz>");
MODULE_DESCRIPTION("Input device TTY line discipline");
MODULE_LICENSE("GPL");
MODULE_ALIAS_LDISC(N_MOUSE);

#define SERPORT_BUSY	1
#define SERPORT_ACTIVE	2
#define SERPORT_DEAD	3

struct serport {
#ifdef __SAFE_C__
	struct tty_struct *_Unchecked tty;
	wait_queue_head_t wait;
	struct serio *_Unchecked __safec_nullable serio;
#else
	struct tty_struct *tty;
	wait_queue_head_t wait;
	struct serio *__safec_nullable serio;
#endif
	struct serio_device_id id;
	spinlock_t lock;
	unsigned long flags;
};

/*
 * Callback functions from the serio code.
 */

#ifdef __SAFE_C__
static int serport_serio_write(struct serio *serio, unsigned char data);
static int serport_serio_open(struct serio *serio);
static void serport_serio_close(struct serio *serio);

__unsafe static __always_inline struct serport *__single
__safec_serport_from_serio(struct serio *serio)
{
	return serio->port_data;
}

__unsafe static __always_inline struct serport *__single
__safec_serport_from_tty(struct tty_struct *tty)
{
	return tty->disc_data;
}

static __always_inline int
__safec_serport_tty_write(struct serport *serport, unsigned char data)
{
	__unsafe {
		return serport->tty->ops->write ?
			-(serport->tty->ops->write(serport->tty, &data, 1) != 1) : -EIO;
	}
}

__unsafe static __always_inline struct serport *_Owned __safec_nullable
__safec_alloc_serport(void)
{
	return kzalloc_obj(struct serport);
}

__unsafe static __always_inline void
__safec_tty_set_disc_data(struct tty_struct *tty, struct serport *_Owned serport)
{
	tty->disc_data = serport;
}

__unsafe static __always_inline void
__safec_serport_close_free(struct tty_struct *tty)
{
	struct serport *__single serport = tty->disc_data;

	kfree(serport);
}

__unsafe static __always_inline const u8 *__bidi_indexable
__safec_forge_u8_arr(const u8 *p, size_t count)
{
	return count ? __unsafe_forge_bidi_indexable(const u8 *, p, count) :
		       __unsafe_forge_bidi_indexable(const u8 *, p, 1);
}

__unsafe static __always_inline const u8 *__bidi_indexable __safec_nullable
__safec_forge_fp_arr(const u8 *__safec_nullable fp, size_t count)
{
	return (fp && count) ?
		__unsafe_forge_bidi_indexable(const u8 *, fp, count) : NULL;
}

static __always_inline void
__safec_serio_interrupt(struct serio *_Unchecked serio, unsigned char ch,
			unsigned int ch_flags)
{
	__unsafe {
		serio_interrupt(serio, ch, ch_flags);
	}
}

__unsafe static __always_inline struct serio *_Owned __safec_nullable
__safec_alloc_serio(void)
{
	return kzalloc_obj(struct serio);
}

__unsafe static __always_inline void
__safec_serport_register_serio(struct tty_struct *tty, struct serio *_Owned serio)
{
	struct serport *__single serport = tty->disc_data;

	serport->serio = serio;
	strscpy(serio->name, "Serial port", sizeof(serio->name));
	snprintf(serio->phys, sizeof(serio->phys), "%s/serio0", tty_name(tty));
	serio->id = serport->id;
	serio->id.type = SERIO_RS232;
	serio->write = serport_serio_write;
	serio->open = serport_serio_open;
	serio->close = serport_serio_close;
	serio->port_data = serport;
	serio->dev.parent = tty->dev;
	serio_register_port(serio);
	printk(KERN_INFO "serio: Serial port %s\n", tty_name(tty));
}

static __always_inline void
__safec_serport_unregister_serio(struct serport *serport)
{
	__unsafe {
		if (serport->serio) {
			serio_unregister_port(serport->serio);
			serport->serio = NULL;
		}
	}
}

__unsafe static __always_inline int
__safec_serport_get_user_ulong(unsigned long *type, unsigned long arg)
{
	return get_user(*type, (unsigned long __user *)arg) ? -EFAULT : 0;
}

#ifdef CONFIG_COMPAT
__unsafe static __always_inline int
__safec_serport_get_compat_ulong(compat_ulong_t *type, unsigned long arg)
{
	void __user *uarg = compat_ptr(arg);

	return get_user(*type, (compat_ulong_t __user *)uarg) ? -EFAULT : 0;
}
#endif

static __always_inline void __safec_serport_write_wakeup(struct serport *serport)
{
	__unsafe {
		if (test_bit(SERPORT_ACTIVE, &serport->flags) && serport->serio)
			serio_drv_write_wakeup(serport->serio);
	}
}
#endif

static int serport_serio_write(struct serio *serio, unsigned char data)
{
#ifdef __SAFE_C__
	struct serport *__single serport = __safec_serport_from_serio(serio);

	return __safec_serport_tty_write(serport, data);
#else
	struct serport *serport = serio->port_data;
	return serport->tty->ops->write ?
		-(serport->tty->ops->write(serport->tty, &data, 1) != 1) : -EIO;
#endif
}

static int serport_serio_open(struct serio *serio)
{
#ifdef __SAFE_C__
	struct serport *__single serport = __safec_serport_from_serio(serio);
#else
	struct serport *serport = serio->port_data;
#endif
	unsigned long flags;

	spin_lock_irqsave(&serport->lock, flags);
	set_bit(SERPORT_ACTIVE, &serport->flags);
	spin_unlock_irqrestore(&serport->lock, flags);

	return 0;
}


static void serport_serio_close(struct serio *serio)
{
#ifdef __SAFE_C__
	struct serport *__single serport = __safec_serport_from_serio(serio);
#else
	struct serport *serport = serio->port_data;
#endif
	unsigned long flags;

	spin_lock_irqsave(&serport->lock, flags);
	clear_bit(SERPORT_ACTIVE, &serport->flags);
	spin_unlock_irqrestore(&serport->lock, flags);
}

/*
 * serport_ldisc_open() is the routine that is called upon setting our line
 * discipline on a tty. It prepares the serio struct.
 */

static int serport_ldisc_open(struct tty_struct *tty)
{
#ifdef __SAFE_C__
	struct serport *_Owned __safec_nullable serport;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	serport = __safec_alloc_serport();
	if (!serport)
		return -ENOMEM;

	serport->tty = tty;
	spin_lock_init(&serport->lock);
	init_waitqueue_head(&serport->wait);

	__safec_tty_set_disc_data(tty, serport);
	tty->receive_room = 256;
	set_bit(TTY_DO_WRITE_WAKEUP, &tty->flags);

	return 0;
#else
	struct serport *serport;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	serport = kzalloc_obj(*serport);
	if (!serport)
		return -ENOMEM;

	serport->tty = tty;
	spin_lock_init(&serport->lock);
	init_waitqueue_head(&serport->wait);

	tty->disc_data = serport;
	tty->receive_room = 256;
	set_bit(TTY_DO_WRITE_WAKEUP, &tty->flags);

	return 0;
#endif
}

/*
 * serport_ldisc_close() is the opposite of serport_ldisc_open()
 */

static void serport_ldisc_close(struct tty_struct *tty)
{
#ifdef __SAFE_C__
	__safec_serport_close_free(tty);
#else
	struct serport *serport = tty->disc_data;

	kfree(serport);
#endif
}

/*
 * serport_ldisc_receive() is called by the low level tty driver when characters
 * are ready for us. We forward the characters and flags, one by one to the
 * 'interrupt' routine.
 */

static void serport_ldisc_receive(struct tty_struct *tty, const u8 *cp,
				  const u8 *fp, size_t count)
{
#ifdef __SAFE_C__
	struct serport *__single serport = __safec_serport_from_tty(tty);
	struct serio *_Unchecked __safec_nullable serio;
	const u8 *__bidi_indexable cp_arr = __safec_forge_u8_arr(cp, count);
	const u8 *__bidi_indexable __safec_nullable fp_arr =
		__safec_forge_fp_arr(fp, count);
#else
	struct serport *serport = tty->disc_data;
	struct serio *serio;
	const u8 *cp_arr = cp;
	const u8 *fp_arr = fp;
#endif
	unsigned long flags;
	unsigned int ch_flags = 0;
	int i;

	spin_lock_irqsave(&serport->lock, flags);

	if (!test_bit(SERPORT_ACTIVE, &serport->flags)) {
		spin_unlock_irqrestore(&serport->lock, flags);
		return;
	}
	serio = serport->serio;
	if (!serio) {
		spin_unlock_irqrestore(&serport->lock, flags);
		return;
	}

	for (i = 0; i < count; i++) {
		if (fp_arr) {
			switch (fp_arr[i]) {
			case TTY_FRAME:
				ch_flags = SERIO_FRAME;
				break;

			case TTY_PARITY:
				ch_flags = SERIO_PARITY;
				break;

			default:
				ch_flags = 0;
				break;
			}
		}

#ifdef __SAFE_C__
		__safec_serio_interrupt(serio, cp_arr[i], ch_flags);
#else
		serio_interrupt(serio, cp_arr[i], ch_flags);
#endif
	}
	spin_unlock_irqrestore(&serport->lock, flags);
}

/*
 * serport_ldisc_read() just waits indefinitely if everything goes well.
 * However, when the serio driver closes the serio port, it finishes,
 * returning 0 characters.
 */

static ssize_t serport_ldisc_read(struct tty_struct * tty, struct file * file,
				  u8 *kbuf, size_t nr,
#ifdef __SAFE_C__
				  void *_Unchecked *cookie,
#else
				  void **cookie,
#endif
				  unsigned long offset)
{
#ifdef __SAFE_C__
	struct serport *__single serport = __safec_serport_from_tty(tty);
	struct serio *_Owned __safec_nullable serio;

	if (test_and_set_bit(SERPORT_BUSY, &serport->flags))
		return -EBUSY;

	serio = __safec_alloc_serio();
	if (!serio)
		return -ENOMEM;

	__safec_serport_register_serio(tty, serio);
	serport = __safec_serport_from_tty(tty);

	wait_event_interruptible(serport->wait, test_bit(SERPORT_DEAD, &serport->flags));
	__safec_serport_unregister_serio(serport);
#else
	struct serport *serport = tty->disc_data;
	struct serio *serio;

	if (test_and_set_bit(SERPORT_BUSY, &serport->flags))
		return -EBUSY;

	serio = kzalloc_obj(*serio);
	if (!serio)
		return -ENOMEM;
	serport->serio = serio;

	strscpy(serio->name, "Serial port", sizeof(serio->name));
	snprintf(serio->phys, sizeof(serio->phys), "%s/serio0", tty_name(tty));
	serio->id = serport->id;
	serio->id.type = SERIO_RS232;
	serio->write = serport_serio_write;
	serio->open = serport_serio_open;
	serio->close = serport_serio_close;
	serio->port_data = serport;
	serio->dev.parent = tty->dev;

	serio_register_port(serio);
	printk(KERN_INFO "serio: Serial port %s\n", tty_name(tty));

	wait_event_interruptible(serport->wait, test_bit(SERPORT_DEAD, &serport->flags));
	serio_unregister_port(serio);
	serport->serio = NULL;
#endif

	clear_bit(SERPORT_DEAD, &serport->flags);
	clear_bit(SERPORT_BUSY, &serport->flags);

	return 0;
}

static void serport_set_type(struct tty_struct *tty, unsigned long type)
{
#ifdef __SAFE_C__
	struct serport *__single serport = __safec_serport_from_tty(tty);
#else
	struct serport *serport = tty->disc_data;
#endif

	serport->id.proto = type & 0x000000ff;
	serport->id.id    = (type & 0x0000ff00) >> 8;
	serport->id.extra = (type & 0x00ff0000) >> 16;
}

/*
 * serport_ldisc_ioctl() allows to set the port protocol, and device ID
 */

static int serport_ldisc_ioctl(struct tty_struct *tty, unsigned int cmd,
			       unsigned long arg)
{
	if (cmd == SPIOCSTYPE) {
		unsigned long type;

#ifdef __SAFE_C__
		if (__safec_serport_get_user_ulong(&type, arg))
			return -EFAULT;
#else
		if (get_user(type, (unsigned long __user *) arg))
			return -EFAULT;
#endif

		serport_set_type(tty, type);
		return 0;
	}

	return -EINVAL;
}

#ifdef CONFIG_COMPAT
#define COMPAT_SPIOCSTYPE	_IOW('q', 0x01, compat_ulong_t)
static int serport_ldisc_compat_ioctl(struct tty_struct *tty,
				       unsigned int cmd, unsigned long arg)
{
	if (cmd == COMPAT_SPIOCSTYPE) {
		compat_ulong_t compat_type;

#ifdef __SAFE_C__
		if (__safec_serport_get_compat_ulong(&compat_type, arg))
			return -EFAULT;
#else
		void __user *uarg = compat_ptr(arg);

		if (get_user(compat_type, (compat_ulong_t __user *)uarg))
			return -EFAULT;
#endif

		serport_set_type(tty, compat_type);
		return 0;
	}

	return -EINVAL;
}
#endif

static void serport_ldisc_hangup(struct tty_struct *tty)
{
#ifdef __SAFE_C__
	struct serport *__single serport = __safec_serport_from_tty(tty);
#else
	struct serport *serport = tty->disc_data;
#endif
	unsigned long flags;

	spin_lock_irqsave(&serport->lock, flags);
	set_bit(SERPORT_DEAD, &serport->flags);
	spin_unlock_irqrestore(&serport->lock, flags);

	wake_up_interruptible(&serport->wait);
}

static void serport_ldisc_write_wakeup(struct tty_struct * tty)
{
#ifdef __SAFE_C__
	struct serport *__single serport = __safec_serport_from_tty(tty);

	__safec_serport_write_wakeup(serport);
#else
	struct serport *serport = tty->disc_data;
	unsigned long flags;

	spin_lock_irqsave(&serport->lock, flags);
	if (test_bit(SERPORT_ACTIVE, &serport->flags) && serport->serio)
		serio_drv_write_wakeup(serport->serio);
	spin_unlock_irqrestore(&serport->lock, flags);
#endif
}

/*
 * The line discipline structure.
 */

__unsafe static struct tty_ldisc_ops serport_ldisc = {
	.owner =	THIS_MODULE,
	.num =		N_MOUSE,
#ifndef __SAFE_C__
	.name =		"input",
#endif
	.open =		serport_ldisc_open,
	.close =	serport_ldisc_close,
#ifndef __SAFE_C__
	.read =		serport_ldisc_read,
#endif
	.ioctl =	serport_ldisc_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl =	serport_ldisc_compat_ioctl,
#endif
	.receive_buf =	serport_ldisc_receive,
	.hangup =	serport_ldisc_hangup,
	.write_wakeup =	serport_ldisc_write_wakeup
};

/*
 * The functions for insering/removing us as a module.
 */

#ifdef __SAFE_C__
__unsafe static __always_inline void serport_init_ldisc_ops(void)
{
	serport_ldisc.name = __unsafe_forge_single(char *, "input");
	serport_ldisc.read = (typeof(serport_ldisc.read))serport_ldisc_read;
}
#endif

static int __init serport_init(void)
{
	int retval;
#ifdef __SAFE_C__
	serport_init_ldisc_ops();
#endif
	retval = tty_register_ldisc(&serport_ldisc);
	if (retval)
		printk(KERN_ERR "serport.c: Error registering line discipline.\n");

	return  retval;
}

static void __exit serport_exit(void)
{
	tty_unregister_ldisc(&serport_ldisc);
}

module_init(serport_init);
#ifdef __SAFE_C__
static const struct {
	exitcall_t fn;
} __exitcall_serport_exit __exit_call = { serport_exit };
#else
module_exit(serport_exit);
#endif
