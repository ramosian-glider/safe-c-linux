// SPDX-License-Identifier: GPL-2.0
/*
 *  Copyright (C) 1991, 1992  Linus Torvalds
 */

/*
 * 'tty_io.c' gives an orthogonal feeling to tty's, be they consoles
 * or rs-channels. It also implements echoing, cooked mode etc.
 *
 * Kill-line thanks to John T Kohl, who also corrected VMIN = VTIME = 0.
 *
 * Modified by Theodore Ts'o, 9/14/92, to dynamically allocate the
 * tty_struct and tty_queue structures.  Previously there was an array
 * of 256 tty_struct's which was statically allocated, and the
 * tty_queue structures were allocated at boot time.  Both are now
 * dynamically allocated only when the tty is open.
 *
 * Also restructured routines so that there is more of a separation
 * between the high-level tty routines (tty_io.c and tty_ioctl.c) and
 * the low-level tty routines (serial.c, pty.c, console.c).  This
 * makes for cleaner and more compact code.  -TYT, 9/17/92
 *
 * Modified by Fred N. van Kempen, 01/29/93, to add line disciplines
 * which can be dynamically activated and de-activated by the line
 * discipline handling modules (like SLIP).
 *
 * NOTE: pay no attention to the line discipline code (yet); its
 * interface is still subject to change in this version...
 * -- TYT, 1/31/92
 *
 * Added functionality to the OPOST tty handling.  No delays, but all
 * other bits should be there.
 *	-- Nick Holloway <alfie@dcs.warwick.ac.uk>, 27th May 1993.
 *
 * Rewrote canonical mode and added more termios flags.
 *	-- julian@uhunix.uhcc.hawaii.edu (J. Cowley), 13Jan94
 *
 * Reorganized FASYNC support so mouse code can share it.
 *	-- ctm@ardi.com, 9Sep95
 *
 * New TIOCLINUX variants added.
 *	-- mj@k332.feld.cvut.cz, 19-Nov-95
 *
 * Restrict vt switching via ioctl()
 *      -- grif@cs.ucr.edu, 5-Dec-95
 *
 * Move console and virtual terminal code to more appropriate files,
 * implement CONFIG_VT and generalize console device interface.
 *	-- Marko Kohtala <Marko.Kohtala@hut.fi>, March 97
 *
 * Rewrote tty_init_dev and tty_release_dev to eliminate races.
 *	-- Bill Hawes <whawes@star.net>, June 97
 *
 * Added devfs support.
 *      -- C. Scott Ananian <cananian@alumni.princeton.edu>, 13-Jan-1998
 *
 * Added support for a Unix98-style ptmx device.
 *      -- C. Scott Ananian <cananian@alumni.princeton.edu>, 14-Jan-1998
 *
 * Reduced memory usage for older ARM systems
 *      -- Russell King <rmk@arm.linux.org.uk>
 *
 * Move do_SAK() into process context.  Less stack use in devfs functions.
 * alloc_tty_struct() always uses kmalloc()
 *			 -- Andrew Morton <andrewm@uow.edu.eu> 17Mar01
 */

#include <linux/types.h>
#include <linux/major.h>
#include <linux/errno.h>
#include <linux/signal.h>
#include <linux/fcntl.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/interrupt.h>
#include <linux/tty.h>
#include <linux/tty_driver.h>
#include <linux/tty_flip.h>
#include <linux/devpts_fs.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/console.h>
#include <linux/timer.h>
#include <linux/ctype.h>
#include <linux/kd.h>
#include <linux/mm.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/poll.h>
#include <linux/ppp-ioctl.h>
#include <linux/proc_fs.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/device.h>
#include <linux/wait.h>
#include <linux/bitops.h>
#include <linux/delay.h>
#include <linux/seq_file.h>
#include <linux/serial.h>
#include <linux/ratelimit.h>
#include <linux/compat.h>
#include <linux/uaccess.h>
#include <linux/termios_internal.h>
#include <linux/fs.h>

#include <linux/kbd_kern.h>
#include <linux/vt_kern.h>
#include <linux/selection.h>

#include <linux/kmod.h>
#include <linux/nsproxy.h>
#include "tty.h"

#undef TTY_DEBUG_HANGUP
#ifdef TTY_DEBUG_HANGUP
# define tty_debug_hangup(tty, f, args...)	tty_debug(tty, f, ##args)
#else
# define tty_debug_hangup(tty, f, args...)	do { } while (0)
#endif

#define TTY_PARANOIA_CHECK 1
#define CHECK_TTY_COUNT 1

struct ktermios tty_std_termios = {	/* for the benefit of tty drivers  */
	.c_iflag = ICRNL | IXON,
	.c_oflag = OPOST | ONLCR,
	.c_cflag = B38400 | CS8 | CREAD | HUPCL,
	.c_lflag = ISIG | ICANON | ECHO | ECHOE | ECHOK |
		   ECHOCTL | ECHOKE | IEXTEN,
	.c_cc = INIT_C_CC,
	.c_ispeed = 38400,
	.c_ospeed = 38400,
	/* .c_line = N_TTY, */
};
EXPORT_SYMBOL(tty_std_termios);

/* This list gets poked at by procfs and various bits of boot up code. This
 * could do with some rationalisation such as pulling the tty proc function
 * into this file.
 */

__unsafe LIST_HEAD(tty_drivers);			/* linked list of tty drivers */

/* Mutex to protect creating and releasing a tty */
DEFINE_MUTEX(tty_mutex);

static ssize_t tty_read(struct kiocb *, struct iov_iter *);
static ssize_t tty_write(struct kiocb *, struct iov_iter *);
static __poll_t tty_poll(struct file *, poll_table *);
static int tty_open(struct inode *, struct file *);
#ifdef CONFIG_COMPAT
static long tty_compat_ioctl(struct file *file, unsigned int cmd,
				unsigned long arg);
#else
#define tty_compat_ioctl NULL
#endif
static int __tty_fasync(int fd, struct file *filp, int on);
static int tty_fasync(int fd, struct file *filp, int on);
static void release_tty(struct tty_struct *tty, int idx);

/**
 * free_tty_struct - free a disused tty
 * @tty: tty struct to free
 *
 * Free the write buffers, tty queue and tty memory itself.
 *
 * Locking: none. Must be called after tty is definitely unused
 */
__unsafe static inline struct tty_file_private *tty_file_priv(struct file *file)
{
	return __unsafe_forge_single(struct tty_file_private *, file->private_data);
}

__unsafe static __always_inline struct tty_struct *__safec_nullable
tty_drv_tty_get(struct tty_driver *driver, int idx)
{
	struct tty_struct *__safec_nullable *__bidi_indexable ttys =
		__unsafe_forge_bidi_indexable(struct tty_struct *__safec_nullable *,
					      driver->ttys,
					      (size_t)driver->num *
					      sizeof(*driver->ttys));
	return ttys[idx];
}

__unsafe static __always_inline void
tty_drv_tty_set(struct tty_driver *driver, int idx, struct tty_struct *__safec_nullable tty)
{
	struct tty_struct *__safec_nullable *__bidi_indexable ttys =
		__unsafe_forge_bidi_indexable(struct tty_struct *__safec_nullable *,
					      driver->ttys,
					      (size_t)driver->num *
					      sizeof(*driver->ttys));
	ttys[idx] = tty;
}

__unsafe static __always_inline struct ktermios *__safec_nullable
tty_drv_termios_get(struct tty_driver *driver, int idx)
{
	struct ktermios *__safec_nullable *__bidi_indexable termios =
		__unsafe_forge_bidi_indexable(struct ktermios *__safec_nullable *,
					      driver->termios,
					      (size_t)driver->num *
					      sizeof(*driver->termios));
	return termios[idx];
}

__unsafe static __always_inline void
tty_drv_termios_set(struct tty_driver *driver, int idx, struct ktermios *__safec_nullable tp)
{
	struct ktermios *__safec_nullable *__bidi_indexable termios =
		__unsafe_forge_bidi_indexable(struct ktermios *__safec_nullable *,
					      driver->termios,
					      (size_t)driver->num *
					      sizeof(*driver->termios));
	termios[idx] = tp;
}

__unsafe static __always_inline struct tty_port *__safec_nullable
tty_drv_port_get(const struct tty_driver *driver, int idx)
{
	struct tty_port *__safec_nullable *__bidi_indexable ports =
		__unsafe_forge_bidi_indexable(struct tty_port *__safec_nullable *,
					      driver->ports,
					      (size_t)driver->num *
					      sizeof(*driver->ports));
	return ports[idx];
}

__unsafe static __always_inline struct cdev *__safec_nullable
tty_drv_cdev_get(struct tty_driver *driver, unsigned int idx)
{
	unsigned int n __maybe_unused =
		(driver->flags & TTY_DRIVER_DYNAMIC_ALLOC) ? 1 : driver->num;
	struct cdev *__safec_nullable *__bidi_indexable cdevs =
		__unsafe_forge_bidi_indexable(struct cdev *__safec_nullable *,
					      driver->cdevs,
					      (size_t)n *
					      sizeof(*driver->cdevs));
	return cdevs[idx];
}

__unsafe static __always_inline void
tty_drv_cdev_set(struct tty_driver *driver, unsigned int idx, struct cdev *__safec_nullable cdev)
{
	unsigned int n __maybe_unused =
		(driver->flags & TTY_DRIVER_DYNAMIC_ALLOC) ? 1 : driver->num;
	struct cdev *__safec_nullable *__bidi_indexable cdevs =
		__unsafe_forge_bidi_indexable(struct cdev *__safec_nullable *,
					      driver->cdevs,
					      (size_t)n *
					      sizeof(*driver->cdevs));
	cdevs[idx] = cdev;
}

__unsafe static inline void tty_wake_poll_int(struct wait_queue_head *wq, __poll_t key)
{
#ifdef __SAFE_C__
	__wake_up(wq, TASK_INTERRUPTIBLE, 1,
		  __unsafe_forge_single(void *, poll_to_key(key)));
#else
	wake_up_interruptible_poll(wq, key);
#endif
}

__unsafe static inline void tty_wake_poll(struct wait_queue_head *wq, __poll_t key)
{
#ifdef __SAFE_C__
	__wake_up(wq, TASK_NORMAL, 1,
		  __unsafe_forge_single(void *, poll_to_key(key)));
#else
	wake_up_poll(wq, key);
#endif
}

__unsafe static __always_inline int tty_alloc_file_priv(struct file *file)
{
	struct tty_file_private *priv = kmalloc_obj(*priv);

	if (!priv)
		return -ENOMEM;
	file->private_data = priv;
	return 0;
}

__unsafe static __always_inline void
tty_clear_and_free_file_priv(struct file *file)
{
	struct tty_file_private *__single priv = tty_file_priv(file);

	file->private_data = NULL;
	kfree(priv);
}

__unsafe static __always_inline const char *
tty_name_buf_str(const struct tty_struct *tty)
{
	return __unsafe_forge_null_terminated(const char *, tty->name);
}

__unsafe static __always_inline const char *
tty_drv_name_str(const struct tty_driver *driver)
{
	return driver->name;
}

#ifdef TTY_PARANOIA_CHECK
__unsafe static __always_inline unsigned int tty_inode_major(const struct inode *inode)
{
	return imajor(inode);
}

__unsafe static __always_inline unsigned int tty_inode_minor(const struct inode *inode)
{
	return iminor(inode);
}
#endif

__unsafe static __always_inline size_t tty_iov_iter_count(const struct iov_iter *i)
{
	return iov_iter_count(i);
}

__unsafe static __always_inline struct file *tty_iocb_file(struct kiocb *iocb)
{
	return iocb->ki_filp;
}

__unsafe static __always_inline struct inode *tty_file_inode(const struct file *file)
{
	return file_inode(file);
}

__unsafe static __always_inline bool tty_file_is_tty_read(const struct file *file)
{
	return file->f_op->read_iter == tty_read;
}

__unsafe static __always_inline bool tty_file_is_tty_write(const struct file *file)
{
	return file->f_op->write_iter == tty_write;
}

__unsafe static __always_inline bool
tty_file_is_redirected_write(const struct file *file)
{
	return file->f_op->write_iter == redirected_tty_write;
}

__unsafe static __always_inline bool tty_signal_pending_current(void)
{
	return signal_pending(current);
}

__unsafe static __always_inline struct tty_struct *
tty_from_hangup_work(struct work_struct *work)
{
	return container_of(work, struct tty_struct, hangup_work);
}

__unsafe static __always_inline struct tty_struct *
tty_from_kref(struct kref *kref)
{
	return container_of(kref, struct tty_struct, kref);
}

__unsafe static __always_inline struct tty_struct *
tty_from_sak_work(struct work_struct *work)
{
	return container_of(work, struct tty_struct, SAK_work);
}

__unsafe static __always_inline struct tty_driver *
tty_drv_from_kref(struct kref *kref)
{
	return container_of(kref, struct tty_driver, kref);
}

struct tty_drv_box {
	struct tty_driver *_Unchecked __safec_nullable drv;
};

static __always_inline void
tty_drv_to_box(struct tty_drv_box *box, struct tty_driver *driver)
{
	box->drv = driver;
}

__unsafe static __always_inline struct tty_driver *
tty_drv_from_box(const struct tty_drv_box *box)
{
	return __unsafe_forge_single(struct tty_driver *, box->drv);
}

struct tty_struct_box {
	struct tty_struct *_Unchecked tty;
};

__unsafe static __always_inline struct tty_struct *
tty_from_box(const struct tty_struct_box *box)
{
	return __unsafe_forge_single(struct tty_struct *, box->tty);
}

struct tty_ldisc_box {
	struct tty_ldisc *_Unchecked __safec_nullable ld;
};

static __always_inline void
tty_file_get_box(struct tty_struct_box *box, struct file *file)
{
	struct tty_file_private *priv = tty_file_priv(file);

	box->tty = priv->tty;
}

static __always_inline void
tty_ldisc_ref_wait_box(struct tty_ldisc_box *box, struct tty_struct *tty)
{
	box->ld = tty_ldisc_ref_wait(tty);
}

struct tty_cookie_box {
	void *_Unchecked __safec_nullable cookie;
};

__unsafe static __always_inline bool
tty_ldisc_has_read(const struct tty_ldisc *ld)
{
	return ld->ops->read != NULL;
}

__unsafe static __always_inline ssize_t
tty_ldisc_call_read(struct tty_ldisc *ld, struct tty_struct *tty,
		    struct file *file, u8 *buf, size_t size,
		    struct tty_cookie_box *cbox,
		    unsigned long offset)
{
	void *__single __safec_nullable c = cbox->cookie;
	ssize_t ret = ld->ops->read(tty, file, buf, size, &c, offset);

	cbox->cookie = c;
	return ret;
}

static __always_inline bool
tty_cookie_is_set(const struct tty_cookie_box *cbox)
{
	return cbox->cookie != NULL;
}

__unsafe static __always_inline bool
tty_ldisc_has_write(const struct tty_ldisc *ld)
{
	return ld->ops->write != NULL;
}

__unsafe static __always_inline ssize_t
tty_ldisc_call_write(struct tty_ldisc *ld, struct tty_struct *tty,
		     struct file *file, const u8 *buf, size_t size)
{
	return ld->ops->write(tty, file, buf, size);
}

__unsafe static __always_inline __poll_t
tty_ldisc_call_poll(struct tty_ldisc *ld, struct tty_struct *tty,
		    struct file *filp, poll_table *wait)
{
	return ld->ops->poll ? ld->ops->poll(tty, filp, wait) : 0;
}

__unsafe static __always_inline int
tty_ldisc_call_ioctl(struct tty_ldisc *ld, struct tty_struct *tty,
		     struct file *file, unsigned int cmd, unsigned long arg)
{
	int retval = -EINVAL;

	if (ld->ops->ioctl) {
		retval = ld->ops->ioctl(tty, cmd, arg);
		if (retval == -ENOIOCTLCMD)
			retval = -ENOTTY;
	}
	return retval;
}

__unsafe static __always_inline void
tty_ldisc_receive_char(struct tty_ldisc *ld, u8 ch)
{
	if (ld->ops->receive_buf)
		ld->ops->receive_buf(ld->tty, &ch, NULL, 1);
}

__unsafe static __always_inline void
tty_wakeup_ldisc(struct tty_struct *tty)
{
	struct tty_ldisc *ld = tty_ldisc_ref(tty);

	if (ld) {
		if (ld->ops->write_wakeup)
			ld->ops->write_wakeup(tty);
		tty_ldisc_deref(ld);
	}
}

__unsafe static __always_inline struct tty_struct *
tty_drv_err_tty(const struct tty_driver *driver, long err)
{
	return ERR_PTR(err);
}

__unsafe static __always_inline struct tty_struct *
tty_file_err_tty(const struct file *file, long err)
{
	return ERR_PTR(err);
}

__unsafe static __always_inline struct tty_struct *
__tty_file_err_cast(const struct file *file, unsigned long err)
{
	return __unsafe_forge_single(struct tty_struct *, err);
}
#define tty_file_err_cast(file, drv) \
	__tty_file_err_cast((file), (unsigned long)(drv))

__unsafe static __always_inline struct tty_driver *
tty_mod_err_drv(const struct module *__safec_nullable owner, long err)
{
	return ERR_PTR(err);
}

__unsafe static __always_inline struct device *
tty_drv_err_dev(const struct tty_driver *driver, long err)
{
	return ERR_PTR(err);
}

__unsafe static __always_inline struct tty_driver *
tty_drv_kref_get(struct tty_driver *driver)
{
	return tty_driver_kref_get(driver);
}

__unsafe static __always_inline bool
tty_drv_try_module_get(struct tty_driver *driver)
{
	return try_module_get(driver->owner);
}

__unsafe static __always_inline void
tty_drv_module_put(struct tty_driver *driver)
{
	module_put(driver->owner);
}

static __always_inline struct tty_driver *
tty_drv_get(const struct tty_struct *tty)
{
	__unsafe { return tty->driver; }
}

__unsafe static __always_inline int
tty_setup_driver_flip_wq(struct tty_driver *driver)
{
	struct workqueue_struct *__safec_nullable wq;
	int i;

	if ((driver->flags & TTY_DRIVER_NO_WORKQUEUE) || !driver->driver_name)
		return 0;
	wq = alloc_workqueue("%s-%s", WQ_UNBOUND | WQ_SYSFS,
			     0, driver->name, driver->driver_name);
	if (!wq)
		return -ENOMEM;
	driver->flip_wq = wq;
	for (i = 0; i < driver->num; i++) {
		struct tty_port *__single __safec_nullable port =
			tty_drv_port_get(driver, i);

		if (port)
			tty_port_link_driver_wq(port, driver);
	}
	return 0;
}

__unsafe static __always_inline struct workqueue_struct *__safec_nullable
tty_drv_flip_wq(const struct tty_driver *driver)
{
	return driver->flip_wq;
}

__unsafe static __always_inline void
tty_port_set_itty(struct tty_port *port, struct tty_struct *__safec_nullable tty)
{
	port->itty = tty;
}

__unsafe static __always_inline bool
tty_is_port_kopened(struct tty_port *port)
{
	return tty_port_kopened(port);
}

__unsafe static __always_inline void
tty_set_port_kopened(struct tty_port *port, int val)
{
	tty_port_set_kopened(port, val);
}

__unsafe static __always_inline void
tty_kfree_dev(struct device *__safec_nullable dev)
{
	kfree(dev);
}

__unsafe static __always_inline int
tty_get_user_int(int *val, unsigned long arg)
{
	return get_user(*val, __unsafe_forge_single(int __user *, arg)) ? -EFAULT : 0;
}

__unsafe static __always_inline int
tty_put_user_int(int val, unsigned long arg)
{
	return put_user(val, __unsafe_forge_single(int __user *, arg));
}

__unsafe static __always_inline int
tty_put_user_uint(unsigned int val, unsigned long arg)
{
	return put_user(val, __unsafe_forge_single(unsigned int __user *, arg));
}

__unsafe static void tty_kfree_tty_struct(struct tty_struct *tty)
{
	kfree(tty);
}

static void free_tty_struct(struct tty_struct *tty)
{
	tty_ldisc_deinit(tty);
	__unsafe {
		put_device(tty->dev);
		kvfree(tty->write_buf);
	}
	tty_kfree_tty_struct(tty);
}

static inline struct tty_struct *file_tty(struct file *file)
{
	struct tty_file_private *priv = tty_file_priv(file);

	__unsafe { return priv->tty; }
}

int tty_alloc_file(struct file *file)
{
	return tty_alloc_file_priv(file);
}

/* Associate a new file with the tty structure */
void tty_add_file(struct tty_struct *tty, struct file *file)
{
	struct tty_file_private *__single priv = tty_file_priv(file);

	priv->tty = tty;
	priv->file = file;

	spin_lock(&tty->files_lock);
	list_add(&priv->list, &tty->tty_files);
	spin_unlock(&tty->files_lock);
}

/**
 * tty_free_file - free file->private_data
 * @file: to free private_data of
 *
 * This shall be used only for fail path handling when tty_add_file was not
 * called yet.
 */
void tty_free_file(struct file *file)
{
	tty_clear_and_free_file_priv(file);
}

/* Delete file from its tty */
static void tty_del_file(struct file *file)
{
	struct tty_file_private *__single priv = tty_file_priv(file);
	struct tty_struct *tty;

	__unsafe { tty = priv->tty; }

	spin_lock(&tty->files_lock);
	list_del(&priv->list);
	spin_unlock(&tty->files_lock);
	tty_free_file(file);
}

/**
 * tty_name - return tty naming
 * @tty: tty structure
 *
 * Convert a tty structure into a name. The name reflects the kernel naming
 * policy and if udev is in use may not reflect user space
 *
 * Locking: none
 */
const char *tty_name(const struct tty_struct *__safec_nullable tty)
{
	if (!tty) /* Hmm.  NULL pointer.  That's fun. */
		return "NULL tty";
	return tty_name_buf_str(tty);
}
EXPORT_SYMBOL(tty_name);

const char *tty_driver_name(const struct tty_struct *tty)
{
	struct tty_driver *driver;

	if (!tty)
		return "";
	driver = tty_drv_get(tty);
	if (!driver)
		return "";
	return tty_drv_name_str(driver);
}

static int tty_paranoia_check(const struct tty_struct *tty, const struct inode *inode,
			      const char *routine)
{
#ifdef TTY_PARANOIA_CHECK
	if (!tty) {
		pr_warn("(%d:%d): %s: NULL tty\n",
			tty_inode_major(inode), tty_inode_minor(inode), routine);
		return 1;
	}
#endif
	return 0;
}

/* Caller must hold tty_lock */
static void check_tty_count(struct tty_struct *tty, const char *routine)
{
#ifdef CHECK_TTY_COUNT
	struct list_head *p;
	int count = 0, kopen_count = 0;

	spin_lock(&tty->files_lock);
	__unsafe {
		list_for_each(p, &tty->tty_files)
			count++;
	}
	spin_unlock(&tty->files_lock);

	{
		struct tty_driver *driver = tty_drv_get(tty);

		if (driver->type == TTY_DRIVER_TYPE_PTY &&
		    driver->subtype == PTY_TYPE_SLAVE) {
			__unsafe {
				if (tty->link && tty->link->count)
					count++;
			}
		}
	}
	{
		struct tty_port *__safec_nullable port;

		__unsafe { port = tty->port; }
		if (port && tty_is_port_kopened(port))
			kopen_count++;
	}
	if (tty->count != (count + kopen_count)) {
		tty_warn(tty, "%s: tty->count(%d) != (#fd's(%d) + #kopen's(%d))\n",
			 routine, tty->count, count, kopen_count);
	}
#endif
}

/**
 * get_tty_driver - find device of a tty
 * @device: device identifier
 * @index: returns the index of the tty
 *
 * This routine returns a tty driver structure, given a device number and also
 * passes back the index number.
 *
 * Locking: caller must hold tty_mutex
 */
__unsafe static struct tty_driver *__safec_nullable
get_tty_driver(dev_t device, int *index)
{
	struct tty_driver *p;

	list_for_each_entry(p, &tty_drivers, tty_drivers) {
		dev_t base = MKDEV(p->major, p->minor_start);

		if (device < base || device >= base + p->num)
			continue;
		*index = device - base;
		return tty_driver_kref_get(p);
	}
	return NULL;
}

__unsafe static int
tty_find_dev_number_locked(const char *name, int prefix_length, int index,
			   dev_t *number)
{
	struct tty_driver *p;

	list_for_each_entry(p, &tty_drivers, tty_drivers)
		if (prefix_length == strlen(p->name) && strncmp(name,
					p->name, prefix_length) == 0) {
			if (index < p->num) {
				*number = MKDEV(p->major, p->minor_start + index);
				return 0;
			}
		}
	return -ENODEV;
}

/**
 * tty_dev_name_to_number - return dev_t for device name
 * @name: user space name of device under /dev
 * @number: pointer to dev_t that this function will populate
 *
 * This function converts device names like ttyS0 or ttyUSB1 into dev_t like
 * (4, 64) or (188, 1). If no corresponding driver is registered then the
 * function returns -%ENODEV.
 *
 * Locking: this acquires tty_mutex to protect the tty_drivers list from
 *	being modified while we are traversing it, and makes sure to
 *	release it before exiting.
 */
int tty_dev_name_to_number(const char *name, dev_t *number)
{
	int ret;
	int index, prefix_length = 0;
	const char *__null_terminated str;

	for (str = name; *str && !isdigit(*str); str++)
		prefix_length++;

	if (!*str)
		return -EINVAL;

	ret = kstrtoint(str, 10, &index);
	if (ret)
		return ret;

	mutex_lock(&tty_mutex);
	ret = tty_find_dev_number_locked(name, prefix_length, index, number);
	mutex_unlock(&tty_mutex);
	return ret;
}
EXPORT_SYMBOL_GPL(tty_dev_name_to_number);

#ifdef CONFIG_CONSOLE_POLL

/**
 * tty_find_polling_driver - find device of a polled tty
 * @name: name string to match
 * @line: pointer to resulting tty line nr
 *
 * This routine returns a tty driver structure, given a name and the condition
 * that the tty driver is capable of polled operation.
 */
struct tty_driver *tty_find_polling_driver(char *name, int *line)
{
	struct tty_driver *p;
	int tty_line = 0;
	int len;
	char *str, *stp;

	for (str = name; *str; str++)
		if ((*str >= '0' && *str <= '9') || *str == ',')
			break;
	if (!*str)
		return NULL;

	len = str - name;
	tty_line = simple_strtoul(str, &str, 10);

	guard(mutex)(&tty_mutex);

	/* Search through the tty devices to look for a match */
	list_for_each_entry(p, &tty_drivers, tty_drivers) {
		if (!len || strncmp(name, p->name, len) != 0)
			continue;
		stp = str;
		if (*stp == ',')
			stp++;
		if (*stp == '\0')
			stp = NULL;

		if (tty_line >= 0 && tty_line < p->num && p->ops &&
		    p->ops->poll_init && !p->ops->poll_init(p, tty_line, stp)) {
			*line = tty_line;
			return tty_driver_kref_get(p);
		}
	}

	return NULL;
}
EXPORT_SYMBOL_GPL(tty_find_polling_driver);
#endif

static ssize_t hung_up_tty_read(struct kiocb *iocb, struct iov_iter *to)
{
	return 0;
}

static ssize_t hung_up_tty_write(struct kiocb *iocb, struct iov_iter *from)
{
	return -EIO;
}

/* No kernel lock held - none needed ;) */
static __poll_t hung_up_tty_poll(struct file *filp, poll_table *wait)
{
	return EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDNORM | EPOLLWRNORM;
}

static long hung_up_tty_ioctl(struct file *file, unsigned int cmd,
		unsigned long arg)
{
	return cmd == TIOCSPGRP ? -ENOTTY : -EIO;
}

static long hung_up_tty_compat_ioctl(struct file *file,
				     unsigned int cmd, unsigned long arg)
{
	return cmd == TIOCSPGRP ? -ENOTTY : -EIO;
}

static int hung_up_tty_fasync(int fd, struct file *file, int on)
{
	return -ENOTTY;
}

static void tty_show_fdinfo(struct seq_file *m, struct file *file)
{
	struct tty_struct *tty = file_tty(file);

	__unsafe {
		if (tty && tty->ops && tty->ops->show_fdinfo)
			tty->ops->show_fdinfo(tty, m);
	}
}

static const struct file_operations tty_fops = {
	.read_iter	= tty_read,
	.write_iter	= tty_write,
	.splice_read	= copy_splice_read,
	.splice_write	= iter_file_splice_write,
	.poll		= tty_poll,
	.unlocked_ioctl	= tty_ioctl,
	.compat_ioctl	= tty_compat_ioctl,
	.open		= tty_open,
	.release	= tty_release,
	.fasync		= tty_fasync,
	.show_fdinfo	= tty_show_fdinfo,
};

static const struct file_operations console_fops = {
	.read_iter	= tty_read,
	.write_iter	= redirected_tty_write,
	.splice_read	= copy_splice_read,
	.splice_write	= iter_file_splice_write,
	.poll		= tty_poll,
	.unlocked_ioctl	= tty_ioctl,
	.compat_ioctl	= tty_compat_ioctl,
	.open		= tty_open,
	.release	= tty_release,
	.fasync		= tty_fasync,
};

static const struct file_operations hung_up_tty_fops = {
	.read_iter	= hung_up_tty_read,
	.write_iter	= hung_up_tty_write,
	.poll		= hung_up_tty_poll,
	.unlocked_ioctl	= hung_up_tty_ioctl,
	.compat_ioctl	= hung_up_tty_compat_ioctl,
	.release	= tty_release,
	.fasync		= hung_up_tty_fasync,
};

__unsafe static __always_inline bool tty_file_is_hung_up(const struct file *filp)
{
	return filp->f_op == &hung_up_tty_fops;
}

__unsafe static __always_inline void tty_file_reset_fops(struct file *filp)
{
	filp->f_op = &tty_fops;
}

struct tty_redirect_state {
	struct file *_Unchecked __safec_nullable file;
};
__unsafe static DEFINE_SPINLOCK(redirect_lock);
__unsafe static struct tty_redirect_state tty_redirect;

/**
 * tty_wakeup - request more data
 * @tty: terminal
 *
 * Internal and external helper for wakeups of tty. This function informs the
 * line discipline if present that the driver is ready to receive more output
 * data.
 */
void tty_wakeup(struct tty_struct *tty)
{
	if (test_bit(TTY_DO_WRITE_WAKEUP, &tty->flags))
		tty_wakeup_ldisc(tty);
	tty_wake_poll_int(&tty->write_wait, EPOLLOUT);
}
EXPORT_SYMBOL_GPL(tty_wakeup);

/**
 * tty_release_redirect - Release a redirect on a pty if present
 * @tty: tty device
 *
 * This is available to the pty code so if the master closes, if the slave is a
 * redirect it can release the redirect.
 */
static struct file *__safec_nullable tty_release_redirect(struct tty_struct *tty)
{
	struct file *__single __safec_nullable f;

	spin_lock(&redirect_lock);

	__unsafe {
		f = tty_redirect.file;
		if (f && file_tty(f) == tty) {
			tty_redirect.file = NULL;
			spin_unlock(&redirect_lock);
			return f;
		}
	}
	spin_unlock(&redirect_lock);

	return NULL;
}

static void tty_release_redirect_box(struct tty_redirect_state *box,
				     struct tty_struct *tty)
{
	box->file = tty_release_redirect(tty);
}

struct tty_hangup_files {
	struct file *_Unchecked __safec_nullable cons_filp;
	int closecount;
};

__unsafe static void
tty_hangup_scan_files(struct tty_struct *tty, struct tty_hangup_files *hf)
{
	struct tty_file_private *priv;
	struct file *filp;

	hf->cons_filp = NULL;
	hf->closecount = 0;

	spin_lock(&tty->files_lock);
	/* This breaks for file handles being sent over AF_UNIX sockets ? */
	list_for_each_entry(priv, &tty->tty_files, list) {
		filp = priv->file;
		if (filp->f_op->write_iter == redirected_tty_write)
			hf->cons_filp = filp;
		if (filp->f_op->write_iter != tty_write)
			continue;
		hf->closecount++;
		__tty_fasync(-1, filp, 0);	/* can't block */
		filp->f_op = &hung_up_tty_fops;
	}
	spin_unlock(&tty->files_lock);
}

static void
tty_hangup_finish_ops(struct tty_struct *tty, const struct tty_hangup_files *hf)
{
	int n;

	__unsafe {
		if (hf->cons_filp) {
			struct file *cons_filp = hf->cons_filp;

			if (tty->ops->close)
				for (n = 0; n < hf->closecount; n++)
					tty->ops->close(tty, cons_filp);
		} else if (tty->ops->hangup) {
			tty->ops->hangup(tty);
		}
	}
}

/**
 * __tty_hangup - actual handler for hangup events
 * @tty: tty device
 * @exit_session: if non-zero, signal all foreground group processes
 *
 * This can be called by a "kworker" kernel thread. That is process synchronous
 * but doesn't hold any locks, so we need to make sure we have the appropriate
 * locks for what we're doing.
 *
 * The hangup event clears any pending redirections onto the hung up device. It
 * ensures future writes will error and it does the needed line discipline
 * hangup and signal delivery. The tty object itself remains intact.
 *
 * Locking:
 *  * BTM
 *
 *   * redirect lock for undoing redirection
 *   * file list lock for manipulating list of ttys
 *   * tty_ldiscs_lock from called functions
 *   * termios_rwsem resetting termios data
 *   * tasklist_lock to walk task list for hangup event
 *
 *    * ->siglock to protect ->signal/->sighand
 *
 */
static void __tty_hangup(struct tty_struct *tty, int exit_session)
{
	struct tty_hangup_files hf;
	struct tty_redirect_state fbox;
	struct file *__safec_nullable f;
	bool has_cons;
	int refs;

	if (!tty)
		return;

	tty_release_redirect_box(&fbox, tty);

	tty_lock(tty);

	if (test_bit(TTY_HUPPED, &tty->flags)) {
		tty_unlock(tty);
		return;
	}

	/*
	 * Some console devices aren't actually hung up for technical and
	 * historical reasons, which can lead to indefinite interruptible
	 * sleep in n_tty_read().  The following explicitly tells
	 * n_tty_read() to abort readers.
	 */
	set_bit(TTY_HUPPING, &tty->flags);

	/* inuse_filps is protected by the single tty lock,
	 * this really needs to change if we want to flush the
	 * workqueue with the lock held.
	 */
	check_tty_count(tty, "tty_hangup");

	tty_hangup_scan_files(tty, &hf);

	refs = tty_signal_session_leader(tty, exit_session);
	/* Account for the p->signal references we killed */
	while (refs--)
		tty_kref_put(tty);

	has_cons = hf.cons_filp != NULL;
	tty_ldisc_hangup(tty, has_cons);

	wake_up_interruptible(&tty->break_wait);

	spin_lock_irq(&tty->ctrl.lock);
	clear_bit(TTY_THROTTLED, &tty->flags);
	clear_bit(TTY_DO_WRITE_WAKEUP, &tty->flags);
	__unsafe {
		put_pid(tty->ctrl.session);
		put_pid(tty->ctrl.pgrp);
		tty->ctrl.session = NULL;
		tty->ctrl.pgrp = NULL;
	}
	tty->ctrl.pktstatus = 0;
	spin_unlock_irq(&tty->ctrl.lock);

	/*
	 * If one of the devices matches a console pointer, we
	 * cannot just call hangup() because that will cause
	 * tty->count and state->count to go out of sync.
	 * So we just call close() the right number of times.
	 */
	tty_hangup_finish_ops(tty, &hf);
	/*
	 * We don't want to have driver/ldisc interactions beyond the ones
	 * we did here. The driver layer expects no calls after ->hangup()
	 * from the ldisc side, which is now guaranteed.
	 */
	set_bit(TTY_HUPPED, &tty->flags);
	clear_bit(TTY_HUPPING, &tty->flags);
	tty_unlock(tty);

	__unsafe { f = fbox.file; }
	if (f)
		fput(f);
}

static void do_tty_hangup(struct work_struct *work)
{
	struct tty_struct *tty = tty_from_hangup_work(work);

	__tty_hangup(tty, 0);
}

/**
 * tty_hangup - trigger a hangup event
 * @tty: tty to hangup
 *
 * A carrier loss (virtual or otherwise) has occurred on @tty. Schedule a
 * hangup sequence to run after this event.
 */
void tty_hangup(struct tty_struct *tty)
{
	tty_debug_hangup(tty, "hangup\n");
	schedule_work(&tty->hangup_work);
}
EXPORT_SYMBOL(tty_hangup);

/**
 * tty_vhangup - process vhangup
 * @tty: tty to hangup
 *
 * The user has asked via system call for the terminal to be hung up. We do
 * this synchronously so that when the syscall returns the process is complete.
 * That guarantee is necessary for security reasons.
 */
void tty_vhangup(struct tty_struct *tty)
{
	tty_debug_hangup(tty, "vhangup\n");
	__tty_hangup(tty, 0);
}
EXPORT_SYMBOL(tty_vhangup);


/**
 * tty_vhangup_self - process vhangup for own ctty
 *
 * Perform a vhangup on the current controlling tty
 */
__unsafe static void tty_vhangup_current(void)
{
	struct tty_struct *__safec_nullable tty = get_current_tty();

	if (tty) {
		tty_vhangup(tty);
		tty_kref_put(tty);
	}
}

void tty_vhangup_self(void)
{
	tty_vhangup_current();
}

/**
 * tty_vhangup_session - hangup session leader exit
 * @tty: tty to hangup
 *
 * The session leader is exiting and hanging up its controlling terminal.
 * Every process in the foreground process group is signalled %SIGHUP.
 *
 * We do this synchronously so that when the syscall returns the process is
 * complete. That guarantee is necessary for security reasons.
 */
void tty_vhangup_session(struct tty_struct *tty)
{
	tty_debug_hangup(tty, "session hangup\n");
	__tty_hangup(tty, 1);
}

/**
 * tty_hung_up_p - was tty hung up
 * @filp: file pointer of tty
 *
 * Return: true if the tty has been subject to a vhangup or a carrier loss
 */
int tty_hung_up_p(struct file *filp)
{
	return filp && tty_file_is_hung_up(filp);
}
EXPORT_SYMBOL(tty_hung_up_p);

void __stop_tty(struct tty_struct *tty)
{
	if (tty->flow.stopped)
		return;
	tty->flow.stopped = true;
	__unsafe {
		if (tty->ops->stop)
			tty->ops->stop(tty);
	}
}

/**
 * stop_tty - propagate flow control
 * @tty: tty to stop
 *
 * Perform flow control to the driver. May be called on an already stopped
 * device and will not re-call the &tty_driver->stop() method.
 *
 * This functionality is used by both the line disciplines for halting incoming
 * flow and by the driver. It may therefore be called from any context, may be
 * under the tty %atomic_write_lock but not always.
 *
 * Locking:
 *	flow.lock
 */
void stop_tty(struct tty_struct *tty)
{
	unsigned long flags;

	spin_lock_irqsave(&tty->flow.lock, flags);
	__stop_tty(tty);
	spin_unlock_irqrestore(&tty->flow.lock, flags);
}
EXPORT_SYMBOL(stop_tty);

void __start_tty(struct tty_struct *tty)
{
	if (!tty->flow.stopped || tty->flow.tco_stopped)
		return;
	tty->flow.stopped = false;
	__unsafe {
		if (tty->ops->start)
			tty->ops->start(tty);
	}
	tty_wakeup(tty);
}

/**
 * start_tty - propagate flow control
 * @tty: tty to start
 *
 * Start a tty that has been stopped if at all possible. If @tty was previously
 * stopped and is now being started, the &tty_driver->start() method is invoked
 * and the line discipline woken.
 *
 * Locking:
 *	flow.lock
 */
void start_tty(struct tty_struct *tty)
{
	unsigned long flags;

	spin_lock_irqsave(&tty->flow.lock, flags);
	__start_tty(tty);
	spin_unlock_irqrestore(&tty->flow.lock, flags);
}
EXPORT_SYMBOL(start_tty);

__unsafe static void
tty_update_time_locked(struct tty_struct *tty, bool mtime, time64_t sec)
{
	struct tty_file_private *priv;

	list_for_each_entry(priv, &tty->tty_files, list) {
		struct inode *inode = file_inode(priv->file);
		struct timespec64 time = mtime ? inode_get_mtime(inode) : inode_get_atime(inode);

		/*
		 * We only care if the two values differ in anything other than the
		 * lower three bits (i.e every 8 seconds).  If so, then we can update
		 * the time of the tty device, otherwise it could be construded as a
		 * security leak to let userspace know the exact timing of the tty.
		 */
		if ((sec ^ time.tv_sec) & ~7) {
			if (mtime)
				inode_set_mtime(inode, sec, 0);
			else
				inode_set_atime(inode, sec, 0);
		}
	}
}

static void tty_update_time(struct tty_struct *tty, bool mtime)
{
	time64_t sec = ktime_get_real_seconds();

	spin_lock(&tty->files_lock);
	tty_update_time_locked(tty, mtime, sec);
	spin_unlock(&tty->files_lock);
}

/*
 * Iterate on the ldisc ->read() function until we've gotten all
 * the data the ldisc has for us.
 *
 * The "cookie" is something that the ldisc read function can fill
 * in to let us know that there is more data to be had.
 *
 * We promise to continue to call the ldisc until it stops returning
 * data or clears the cookie. The cookie may be something that the
 * ldisc maintains state for and needs to free.
 */
static ssize_t iterate_tty_read(struct tty_ldisc *ld, struct tty_struct *tty,
				struct file *file, struct iov_iter *to)
{
	struct tty_cookie_box cbox = { .cookie = NULL };
	unsigned long offset = 0;
	ssize_t retval = 0;
	size_t copied, count = tty_iov_iter_count(to);
	u8 kernel_buf[64];

	do {
		ssize_t size = min(count, sizeof(kernel_buf));

		if (!tty_ldisc_has_read(ld)) {
			retval = -EIO;
			break;
		}
		size = tty_ldisc_call_read(ld, tty, file, kernel_buf, size, &cbox, offset);
		if (!size)
			break;

		if (size < 0) {
			/* Did we have an earlier error (ie -EFAULT)? */
			if (retval)
				break;
			retval = size;

			/*
			 * -EOVERFLOW means we didn't have enough space
			 * for a whole packet, and we shouldn't return
			 * a partial result.
			 */
			if (retval == -EOVERFLOW)
				offset = 0;
			break;
		}

		copied = copy_to_iter(kernel_buf, size, to);
		offset += copied;
		count -= copied;

		/*
		 * If the user copy failed, we still need to do another ->read()
		 * call if we had a cookie to let the ldisc clear up.
		 *
		 * But make sure size is zeroed.
		 */
		if (unlikely(copied != size)) {
			count = 0;
			retval = -EFAULT;
		}
	} while (tty_cookie_is_set(&cbox));

	/* We always clear tty buffer in case they contained passwords */
	memzero_explicit(kernel_buf, sizeof(kernel_buf));
	return offset ? offset : retval;
}


/**
 * tty_read - read method for tty device files
 * @iocb: kernel I/O control block
 * @to: destination for the data read
 *
 * Perform the read system call function on this terminal device. Checks
 * for hung up devices before calling the line discipline method.
 *
 * Locking:
 *	Locks the line discipline internally while needed. Multiple read calls
 *	may be outstanding in parallel.
 */
static ssize_t tty_read(struct kiocb *iocb, struct iov_iter *to)
{
	struct file *file = tty_iocb_file(iocb);
	struct inode *inode;
	struct tty_struct_box tty_box;
	struct tty_ldisc_box ld_box;
	struct tty_struct *tty;
	struct tty_ldisc *__safec_nullable ld;
	ssize_t ret;

	tty_file_get_box(&tty_box, file);
	inode = tty_file_inode(file);
	__unsafe { tty = tty_box.tty; }
	if (tty_paranoia_check(tty, inode, "tty_read"))
		return -EIO;
	if (!tty || tty_io_error(tty))
		return -EIO;

	/* We want to wait for the line discipline to sort out in this
	 * situation.
	 */
	tty_ldisc_ref_wait_box(&ld_box, tty);
	__unsafe { ld = ld_box.ld; }
	if (!ld)
		return hung_up_tty_read(iocb, to);
	ret = -EIO;
	if (tty_ldisc_has_read(ld))
		ret = iterate_tty_read(ld, tty, file, to);
	tty_ldisc_deref(ld);

	if (ret > 0)
		tty_update_time(tty, false);

	return ret;
}

void tty_write_unlock(struct tty_struct *tty)
{
	mutex_unlock(&tty->atomic_write_lock);
	tty_wake_poll_int(&tty->write_wait, EPOLLOUT);
}

int tty_write_lock(struct tty_struct *tty, bool ndelay)
{
	if (!mutex_trylock(&tty->atomic_write_lock)) {
		if (ndelay)
			return -EAGAIN;
		if (mutex_lock_interruptible(&tty->atomic_write_lock))
			return -ERESTARTSYS;
	}
	return 0;
}

/*
 * Split writes up in sane blocksizes to avoid
 * denial-of-service type attacks
 */
__unsafe static int
tty_ensure_write_buf(struct tty_struct *tty, size_t chunk)
{
	if (tty->write_cnt < chunk) {
		u8 *buf_chunk;

		if (chunk < 1024)
			chunk = 1024;

		buf_chunk = kvmalloc(chunk, GFP_KERNEL | __GFP_RETRY_MAYFAIL);
		if (!buf_chunk)
			return -ENOMEM;
		kvfree(tty->write_buf);
		tty->write_cnt = chunk;
		tty->write_buf = buf_chunk;
	}
	return 0;
}

static ssize_t iterate_tty_write(struct tty_ldisc *ld, struct tty_struct *tty,
				 struct file *file, struct iov_iter *from)
{
	size_t chunk, count = tty_iov_iter_count(from);
	ssize_t ret, written = 0;
	u8 *__safec_nullable write_buf;

	ret = tty_write_lock(tty, file->f_flags & O_NDELAY);
	if (ret < 0)
		return ret;

	/*
	 * We chunk up writes into a temporary buffer. This
	 * simplifies low-level drivers immensely, since they
	 * don't have locking issues and user mode accesses.
	 *
	 * But if TTY_NO_WRITE_SPLIT is set, we should use a
	 * big chunk-size..
	 *
	 * The default chunk-size is 2kB, because the NTTY
	 * layer has problems with bigger chunks. It will
	 * claim to be able to handle more characters than
	 * it actually does.
	 */
	chunk = 2048;
	if (test_bit(TTY_NO_WRITE_SPLIT, &tty->flags))
		chunk = 65536;
	if (count < chunk)
		chunk = count;

	/* write_buf/write_cnt is protected by the atomic_write_lock mutex */
	ret = tty_ensure_write_buf(tty, chunk);
	if (ret < 0)
		goto out;

	__unsafe { write_buf = tty->write_buf; }
	if (unlikely(!write_buf)) {
		ret = count ? -EIO : 0;
		goto out;
	}

	/* Do the write .. */
	for (;;) {
		size_t size = min(chunk, count);

		ret = -EFAULT;
		if (copy_from_iter(write_buf, size, from) != size)
			break;

		if (!tty_ldisc_has_write(ld)) {
			ret = -EIO;
			break;
		}
		ret = tty_ldisc_call_write(ld, tty, file, write_buf, size);
		if (ret <= 0)
			break;

		written += ret;
		if (ret > size)
			break;

		/* FIXME! Have Al check this! */
		if (ret != size)
			iov_iter_revert(from, size-ret);

		count -= ret;
		if (!count)
			break;
		ret = -ERESTARTSYS;
		if (tty_signal_pending_current())
			break;
		cond_resched();
	}
	if (written) {
		tty_update_time(tty, true);
		ret = written;
	}
out:
	tty_write_unlock(tty);
	return ret;
}

static ssize_t file_tty_write(struct file *file, struct kiocb *iocb, struct iov_iter *from)
{
	struct tty_struct_box tty_box;
	struct tty_ldisc_box ld_box;
	struct tty_struct *tty;
	struct tty_ldisc *__safec_nullable ld;
	ssize_t ret;
	bool can_write, missing_write_room;

	tty_file_get_box(&tty_box, file);
	__unsafe { tty = tty_box.tty; }
	if (tty_paranoia_check(tty, tty_file_inode(file), "tty_write"))
		return -EIO;
	__unsafe { can_write = tty && tty->ops->write; }
	if (!can_write || tty_io_error(tty))
		return -EIO;
	/* Short term debug to catch buggy drivers */
	__unsafe { missing_write_room = tty->ops->write_room == NULL; }
	if (missing_write_room)
		tty_err(tty, "missing write_room method\n");
	tty_ldisc_ref_wait_box(&ld_box, tty);
	__unsafe { ld = ld_box.ld; }
	if (!ld)
		return hung_up_tty_write(iocb, from);
	if (!tty_ldisc_has_write(ld))
		ret = -EIO;
	else
		ret = iterate_tty_write(ld, tty, file, from);
	tty_ldisc_deref(ld);
	return ret;
}

__unsafe static __always_inline ssize_t
tty_write_iocb(struct kiocb *iocb, struct iov_iter *from)
{
	return file_tty_write(tty_iocb_file(iocb), iocb, from);
}

static ssize_t tty_write(struct kiocb *iocb, struct iov_iter *from)
{
	return tty_write_iocb(iocb, from);
}

__unsafe static __always_inline void
tty_take_redirect_locked(struct tty_redirect_state *box)
{
	struct file *__single __safec_nullable r = tty_redirect.file;

	box->file = r ? get_file(r) : NULL;
}

ssize_t redirected_tty_write(struct kiocb *iocb, struct iov_iter *iter)
{
	struct tty_redirect_state box;
	struct file *__safec_nullable p;

	spin_lock(&redirect_lock);
	tty_take_redirect_locked(&box);
	spin_unlock(&redirect_lock);
	__unsafe { p = box.file; }

	/*
	 * We know the redirected tty is just another tty, we can
	 * call file_tty_write() directly with that file pointer.
	 */
	if (p) {
		ssize_t res;

		res = file_tty_write(p, iocb, iter);
		fput(p);
		return res;
	}
	return tty_write(iocb, iter);
}

/**
 * tty_send_xchar - send priority character
 * @tty: the tty to send to
 * @ch: xchar to send
 *
 * Send a high priority character to the tty even if stopped.
 *
 * Locking: none for xchar method, write ordering for write method.
 */
int tty_send_xchar(struct tty_struct *tty, u8 ch)
{
	bool was_stopped = tty->flow.stopped;
	bool has_send_xchar;

	__unsafe { has_send_xchar = tty->ops->send_xchar != NULL; }
	if (has_send_xchar) {
		down_read(&tty->termios_rwsem);
		__unsafe { tty->ops->send_xchar(tty, ch); }
		up_read(&tty->termios_rwsem);
		return 0;
	}

	if (tty_write_lock(tty, false) < 0)
		return -ERESTARTSYS;

	down_read(&tty->termios_rwsem);
	if (was_stopped)
		start_tty(tty);
	__unsafe {
		if (tty->ops->write)
			tty->ops->write(tty, &ch, 1);
	}
	if (was_stopped)
		stop_tty(tty);
	up_read(&tty->termios_rwsem);
	tty_write_unlock(tty);
	return 0;
}

/**
 * pty_line_name - generate name for a pty
 * @driver: the tty driver in use
 * @index: the minor number
 * @p: output buffer of at least 6 bytes
 *
 * Generate a name from a @driver reference and write it to the output buffer
 * @p.
 *
 * Locking: None
 */
static void pty_line_name(struct tty_driver *driver, int index, char *p)
{
	static const char ptychar[] = "pqrstuvwxyzabcde";
	int i = index + driver->name_base;
	/* ->name is initialized to "ttyp", but "tty" is expected */
	sprintf(p, "%s%c%x",
		driver->subtype == PTY_TYPE_SLAVE ? "tty" : tty_drv_name_str(driver),
		ptychar[i >> 4 & 0xf], i & 0xf);
}

/**
 * tty_line_name - generate name for a tty
 * @driver: the tty driver in use
 * @index: the minor number
 * @p: output buffer of at least 7 bytes
 *
 * Generate a name from a @driver reference and write it to the output buffer
 * @p.
 *
 * Locking: None
 */
static ssize_t tty_line_name(struct tty_driver *driver, int index, char *p)
{
	if (driver->flags & TTY_DRIVER_UNNUMBERED_NODE)
		return sprintf(p, "%s", tty_drv_name_str(driver));
	else
		return sprintf(p, "%s%d", tty_drv_name_str(driver),
			       index + driver->name_base);
}

__unsafe static struct tty_struct *__safec_nullable
tty_drv_lookup_call(struct tty_driver *driver, struct file *file, int idx)
{
	return driver->ops->lookup(driver, file, idx);
}

__unsafe static bool tty_drv_has_lookup(struct tty_driver *driver)
{
	return driver->ops->lookup != NULL;
}

static struct tty_struct *__safec_nullable tty_driver_lookup_tty(struct tty_driver *driver,
		struct file *__safec_nullable file, int idx)
{
	struct tty_struct *__single __safec_nullable tty;

	if (tty_drv_has_lookup(driver)) {
		if (!file)
			tty = tty_drv_err_tty(driver, -EIO);
		else
			tty = tty_drv_lookup_call(driver, file, idx);
	} else {
		if (idx >= driver->num)
			return tty_drv_err_tty(driver, -EINVAL);
		tty = tty_drv_tty_get(driver, idx);
	}
	if (tty && !IS_ERR(tty))
		tty_kref_get(tty);
	return tty;
}

/**
 * tty_init_termios - helper for termios setup
 * @tty: the tty to set up
 *
 * Initialise the termios structure for this tty. This runs under the
 * %tty_mutex currently so we can be relaxed about ordering.
 */
void tty_init_termios(struct tty_struct *tty)
{
	struct tty_driver *driver = tty_drv_get(tty);
	struct ktermios *__single __safec_nullable tp;
	int idx = tty->index;

	if (driver->flags & TTY_DRIVER_RESET_TERMIOS)
		tty->termios = driver->init_termios;
	else {
		/* Check for lazy saved data */
		tp = tty_drv_termios_get(driver, idx);
		if (tp != NULL) {
			tty->termios = *tp;
			tty->termios.c_line  = driver->init_termios.c_line;
		} else
			tty->termios = driver->init_termios;
	}
	/* Compatibility until drivers always set this */
	tty->termios.c_ispeed = tty_termios_input_baud_rate(&tty->termios);
	tty->termios.c_ospeed = tty_termios_baud_rate(&tty->termios);
}
EXPORT_SYMBOL_GPL(tty_init_termios);

/**
 * tty_standard_install - usual tty->ops->install
 * @driver: the driver for the tty
 * @tty: the tty
 *
 * If the @driver overrides @tty->ops->install, it still can call this function
 * to perform the standard install operations.
 */
int tty_standard_install(struct tty_driver *driver, struct tty_struct *tty)
{
	tty_init_termios(tty);
	tty_drv_kref_get(driver);
	tty->count++;
	tty_drv_tty_set(driver, tty->index, tty);
	return 0;
}
EXPORT_SYMBOL_GPL(tty_standard_install);

__unsafe static int
tty_drv_install_call(struct tty_driver *driver, struct tty_struct *tty)
{
	return driver->ops->install ? driver->ops->install(driver, tty) :
		tty_standard_install(driver, tty);
}

__unsafe static void
tty_drv_remove_call(struct tty_driver *driver, struct tty_struct *tty)
{
	if (driver->ops->remove)
		driver->ops->remove(driver, tty);
	else
		tty_drv_tty_set(driver, tty->index, NULL);
}

static int tty_driver_install_tty_box(struct tty_drv_box *box,
				      struct tty_struct *tty)
{
	return tty_drv_install_call(tty_drv_from_box(box), tty);
}

static void tty_driver_remove_tty(struct tty_struct *tty)
{
	__unsafe { tty_drv_remove_call(tty->driver, tty); }
}

static int tty_reopen(struct tty_struct *tty)
{
	struct tty_driver *driver = tty_drv_get(tty);
	struct tty_ldisc *ld;
	int retval = 0;

	if (driver->type == TTY_DRIVER_TYPE_PTY &&
	    driver->subtype == PTY_TYPE_MASTER)
		return -EIO;

	if (!tty->count)
		return -EAGAIN;

	if (test_bit(TTY_EXCLUSIVE, &tty->flags) && !capable(CAP_SYS_ADMIN))
		return -EBUSY;

	ld = tty_ldisc_ref_wait(tty);
	if (ld) {
		tty_ldisc_deref(ld);
	} else {
		bool has_ldisc;

		retval = tty_ldisc_lock(tty, 5 * HZ);
		if (retval)
			return retval;

		has_ldisc = tty->ldisc != NULL;
		if (!has_ldisc)
			retval = tty_ldisc_reinit(tty, tty->termios.c_line);
		tty_ldisc_unlock(tty);
	}

	if (retval == 0)
		tty->count++;

	return retval;
}

/**
 * tty_init_dev - initialise a tty device
 * @driver: tty driver we are opening a device on
 * @idx: device index
 *
 * Prepare a tty device. This may not be a "new" clean device but could also be
 * an active device. The pty drivers require special handling because of this.
 *
 * Locking:
 *	The function is called under the tty_mutex, which protects us from the
 *	tty struct or driver itself going away.
 *
 * On exit the tty device has the line discipline attached and a reference
 * count of 1. If a pair was created for pty/tty use and the other was a pty
 * master then it too has a reference count of 1.
 *
 * WSH 06/09/97: Rewritten to remove races and properly clean up after a failed
 * open. The new code protects the open with a mutex, so it's really quite
 * straightforward. The mutex locking can probably be relaxed for the (most
 * common) case of reopening a tty.
 *
 * Return: new tty structure
 */
struct tty_struct *tty_init_dev(struct tty_driver *driver, int idx)
{
	struct tty_drv_box dbox;
	struct tty_struct *tty;
	int retval;

	/*
	 * First time open is complex, especially for PTY devices.
	 * This code guarantees that either everything succeeds and the
	 * TTY is ready for operation, or else the table slots are vacated
	 * and the allocated memory released.  (Except that the termios
	 * may be retained.)
	 */

	if (!tty_drv_try_module_get(driver))
		return tty_drv_err_tty(driver, -ENODEV);

	tty_drv_to_box(&dbox, driver);
	tty = alloc_tty_struct(driver, idx);
	if (!tty) {
		retval = -ENOMEM;
		goto err_module_put;
	}

	tty_lock(tty);
	retval = tty_driver_install_tty_box(&dbox, tty);
	if (retval < 0)
		goto err_free_tty;

	struct tty_port *__safec_nullable port;

	__unsafe {
		if (!tty->port) {
			struct tty_port *__single __safec_nullable p = tty_drv_port_get(driver, idx);

			if (p)
				tty->port = p;
		}
		port = tty->port;
	}
	if (!port) {
		__unsafe {
			WARN_RATELIMIT(1,
				"%s: %s driver does not set tty->port. This would crash the kernel. Fix the driver!\n",
				__func__, tty_drv_name_str(tty->driver));
		}
		retval = -EINVAL;
		goto err_release_lock;
	}

	retval = tty_ldisc_lock(tty, 5 * HZ);
	if (retval)
		goto err_release_lock;
	tty_port_set_itty(port, tty);

	/*
	 * Structures all installed ... call the ldisc open routines.
	 * If we fail here just call release_tty to clean up.  No need
	 * to decrement the use counts, as release_tty doesn't care.
	 */
	{
		struct tty_struct *__safec_nullable link;

		__unsafe { link = tty->link; }
		retval = tty_ldisc_setup(tty, link);
	}
	if (retval)
		goto err_release_tty;
	tty_ldisc_unlock(tty);
	/* Return the tty locked so that it cannot vanish under the caller */
	return tty;

err_free_tty:
	tty_unlock(tty);
	free_tty_struct(tty);
err_module_put:
	tty_drv_module_put(driver);
	return tty_drv_err_tty(driver, retval);

	/* call the tty release_tty routine to clean out this slot */
err_release_tty:
	tty_ldisc_unlock(tty);
	tty_info_ratelimited(tty, "ldisc open failed (%d), clearing slot %d\n",
			     retval, idx);
err_release_lock:
	tty_unlock(tty);
	release_tty(tty, idx);
	return tty_drv_err_tty(driver, retval);
}

__unsafe static struct ktermios *__safec_nullable
tty_get_or_alloc_termios(struct tty_driver *driver, int idx)
{
	struct ktermios *__single __safec_nullable tp;

	tp = tty_drv_termios_get(driver, idx);
	if (tp == NULL) {
		tp = kmalloc_obj(*tp);
		if (tp != NULL)
			tty_drv_termios_set(driver, idx, tp);
	}
	return tp;
}

/**
 * tty_save_termios() - save tty termios data in driver table
 * @tty: tty whose termios data to save
 *
 * Locking: Caller guarantees serialisation with tty_init_termios().
 */
void tty_save_termios(struct tty_struct *tty)
{
	struct tty_driver *driver = tty_drv_get(tty);
	struct ktermios *__single __safec_nullable tp;
	int idx = tty->index;

	/* If the port is going to reset then it has no termios to save */
	if (driver->flags & TTY_DRIVER_RESET_TERMIOS)
		return;

	/* Stash the termios data */
	tp = tty_get_or_alloc_termios(driver, idx);
	if (tp == NULL)
		return;
	*tp = tty->termios;
}
EXPORT_SYMBOL_GPL(tty_save_termios);

/**
 * tty_flush_works - flush all works of a tty/pty pair
 * @tty: tty device to flush works for (or either end of a pty pair)
 *
 * Sync flush all works belonging to @tty (and the 'other' tty).
 */
static void tty_flush_works(struct tty_struct *tty)
{
	flush_work(&tty->SAK_work);
	flush_work(&tty->hangup_work);
	__unsafe {
		if (tty->link) {
			flush_work(&tty->link->SAK_work);
			flush_work(&tty->link->hangup_work);
		}
	}
}

/**
 * release_one_tty - release tty structure memory
 * @work: work of tty we are obliterating
 *
 * Releases memory associated with a tty structure, and clears out the
 * driver table slots. This function is called when a device is no longer
 * in use. It also gets called when setup of a device fails.
 *
 * Locking:
 *	takes the file list lock internally when working on the list of ttys
 *	that the driver keeps.
 *
 * This method gets called from a work queue so that the driver private
 * cleanup ops can sleep (needed for USB at least)
 */
static void release_one_tty(struct work_struct *work)
{
	struct tty_struct *tty = tty_from_hangup_work(work);
	struct tty_driver *driver;

	__unsafe {
		if (tty->ops->cleanup)
			tty->ops->cleanup(tty);
	}

	driver = tty_drv_get(tty);
	tty_drv_module_put(driver);
	tty_driver_kref_put(driver);

	spin_lock(&tty->files_lock);
	list_del_init(&tty->tty_files);
	spin_unlock(&tty->files_lock);

	__unsafe {
		put_pid(tty->ctrl.pgrp);
		put_pid(tty->ctrl.session);
	}
	free_tty_struct(tty);
}

static void queue_release_one_tty(struct kref *kref)
{
	struct tty_struct *tty = tty_from_kref(kref);

	/* The hangup queue is now free so we can reuse it rather than
	 *  waste a chunk of memory for each port.
	 */
	INIT_WORK(&tty->hangup_work, release_one_tty);
	schedule_work(&tty->hangup_work);
}

/**
 * tty_kref_put - release a tty kref
 * @tty: tty device
 *
 * Release a reference to the @tty device and if need be let the kref layer
 * destruct the object for us.
 */
void tty_kref_put(struct tty_struct *__safec_nullable tty)
{
	if (tty)
		kref_put(&tty->kref, queue_release_one_tty);
}
EXPORT_SYMBOL(tty_kref_put);

static void tty_release_driver_entry(struct tty_struct *tty)
{
	tty_driver_remove_tty(tty);
}

/**
 * release_tty - release tty structure memory
 * @tty: tty device release
 * @idx: index of the tty device release
 *
 * Release both @tty and a possible linked partner (think pty pair),
 * and decrement the refcount of the backing module.
 *
 * Locking:
 *	tty_mutex
 *	takes the file list lock internally when working on the list of ttys
 *	that the driver keeps.
 */
static void release_tty(struct tty_struct *tty, int idx)
{
	/* This should always be true but check for the moment */
	WARN_ON(tty->index != idx);
	WARN_ON(!mutex_is_locked(&tty_mutex));
	__unsafe {
		if (tty->ops->shutdown)
			tty->ops->shutdown(tty);
	}
	tty_save_termios(tty);
	tty_release_driver_entry(tty);
	{
		struct tty_struct *__safec_nullable to;
		struct tty_port *__safec_nullable port;

		__unsafe {
			to = tty->link;
			port = tty->port;
		}
		if (port) {
			tty_port_set_itty(port, NULL);
			tty_buffer_cancel_work(port);
		}
		if (to) {
			struct tty_port *__safec_nullable to_port;

			__unsafe { to_port = to->port; }
			if (to_port) {
				tty_port_set_itty(to_port, NULL);
				tty_buffer_cancel_work(to_port);
			}
		}

		tty_kref_put(to);
		tty_kref_put(tty);
	}
}

#ifdef TTY_PARANOIA_CHECK
__unsafe static int
tty_release_check_other(struct tty_struct *tty, int idx)
{
	struct tty_driver *driver = tty->driver;

	if (driver->other) {
		struct tty_struct *__safec_nullable o_tty = tty->link;

		if (o_tty != tty_drv_tty_get(driver->other, idx)) {
			tty_debug(tty, "bad other table[%d] = %p\n",
				  idx, tty_drv_tty_get(driver->other, idx));
			return -1;
		}
		if (!o_tty || o_tty->link != tty) {
			tty_debug(tty, "bad link = %p\n", o_tty ? o_tty->link : NULL);
			return -1;
		}
	}
	return 0;
}
#endif

/**
 * tty_release_checks - check a tty before real release
 * @tty: tty to check
 * @idx: index of the tty
 *
 * Performs some paranoid checking before true release of the @tty. This is a
 * no-op unless %TTY_PARANOIA_CHECK is defined.
 */
static int tty_release_checks(struct tty_struct *tty, int idx)
{
#ifdef TTY_PARANOIA_CHECK
	struct tty_driver *driver = tty_drv_get(tty);

	if (idx < 0 || idx >= driver->num) {
		tty_debug(tty, "bad idx %d\n", idx);
		return -1;
	}

	/* not much to check for devpts */
	if (driver->flags & TTY_DRIVER_DEVPTS_MEM)
		return 0;

	if (tty != tty_drv_tty_get(driver, idx)) {
		tty_debug(tty, "bad driver table[%d] = %p\n",
			  idx, tty_drv_tty_get(driver, idx));
		return -1;
	}
	if (tty_release_check_other(tty, idx))
		return -1;
#endif
	return 0;
}

/**
 * tty_kclose - closes tty opened by tty_kopen
 * @tty: tty device
 *
 * Performs the final steps to release and free a tty device. It is the same as
 * tty_release_struct() except that it also resets %TTY_PORT_KOPENED flag on
 * @tty->port.
 */
void tty_kclose(struct tty_struct *tty)
{
	/*
	 * Ask the line discipline code to release its structures
	 */
	tty_ldisc_release(tty);

	/* Wait for pending work before tty destruction commences */
	tty_flush_works(tty);

	tty_debug_hangup(tty, "freeing structure\n");
	/*
	 * The release_tty function takes care of the details of clearing
	 * the slots and preserving the termios structure.
	 */
	mutex_lock(&tty_mutex);
	{
		struct tty_port *__safec_nullable port;

		__unsafe { port = tty->port; }
		if (port)
			tty_set_port_kopened(port, 0);
	}
	release_tty(tty, tty->index);
	mutex_unlock(&tty_mutex);
}
EXPORT_SYMBOL_GPL(tty_kclose);

/**
 * tty_release_struct - release a tty struct
 * @tty: tty device
 * @idx: index of the tty
 *
 * Performs the final steps to release and free a tty device. It is roughly the
 * reverse of tty_init_dev().
 */
void tty_release_struct(struct tty_struct *tty, int idx)
{
	/*
	 * Ask the line discipline code to release its structures
	 */
	tty_ldisc_release(tty);

	/* Wait for pending work before tty destruction commmences */
	tty_flush_works(tty);

	tty_debug_hangup(tty, "freeing structure\n");
	/*
	 * The release_tty function takes care of the details of clearing
	 * the slots and preserving the termios structure.
	 */
	mutex_lock(&tty_mutex);
	release_tty(tty, idx);
	mutex_unlock(&tty_mutex);
}
EXPORT_SYMBOL_GPL(tty_release_struct);

/**
 * tty_release - vfs callback for close
 * @inode: inode of tty
 * @filp: file pointer for handle to tty
 *
 * Called the last time each file handle is closed that references this tty.
 * There may however be several such references.
 *
 * Locking:
 *	Takes BKL. See tty_release_dev().
 *
 * Even releasing the tty structures is a tricky business. We have to be very
 * careful that the structures are all released at the same time, as interrupts
 * might otherwise get the wrong pointers.
 *
 * WSH 09/09/97: rewritten to avoid some nasty race conditions that could
 * lead to double frees or releasing memory still in use.
 */
__unsafe static void tty_close_file(struct file *filp)
{
	struct tty_struct *tty = file_tty(filp);

	if (tty->ops->close)
		tty->ops->close(tty, filp);
}

static void tty_dec_slave_count(const struct tty_struct *tty,
				struct tty_struct *o_tty)
{
	if (--o_tty->count < 0) {
		tty_warn(tty, "bad slave count (%d)\n", o_tty->count);
		o_tty->count = 0;
	}
}

int tty_release(struct inode *inode, struct file *filp)
{
	struct tty_struct *tty = file_tty(filp);
	struct tty_struct *__single __safec_nullable o_tty = NULL;
	struct tty_driver *driver;
	int	do_sleep, final;
	int	idx;
	long	timeout = 0;
	int	once = 1;

	if (tty_paranoia_check(tty, inode, __func__))
		return 0;

	tty_lock(tty);
	check_tty_count(tty, __func__);

	__tty_fasync(-1, filp, 0);
	tty = file_tty(filp);

	idx = tty->index;
	driver = tty_drv_get(tty);
	if (driver->type == TTY_DRIVER_TYPE_PTY &&
	    driver->subtype == PTY_TYPE_MASTER)
		__unsafe { o_tty = tty->link; }

	if (tty_release_checks(tty, idx)) {
		tty_unlock(tty);
		return 0;
	}

	tty_debug_hangup(tty, "releasing (count=%d)\n", tty->count);

	tty_close_file(filp);
	tty = file_tty(filp);

	/* If tty is pty master, lock the slave pty (stable lock order) */
#ifdef __SAFE_C__
	if (o_tty)
		tty_lock_slave(o_tty);
#else
	tty_lock_slave(o_tty);
#endif

	/*
	 * Sanity check: if tty->count is going to zero, there shouldn't be
	 * any waiters on tty->read_wait or tty->write_wait.  We test the
	 * wait queues and kick everyone out _before_ actually starting to
	 * close.  This ensures that we won't block while releasing the tty
	 * structure.
	 *
	 * The test for the o_tty closing is necessary, since the master and
	 * slave sides may close in any order.  If the slave side closes out
	 * first, its count will be one, since the master side holds an open.
	 * Thus this test wouldn't be triggered at the time the slave closed,
	 * so we do it now.
	 */
	while (1) {
		do_sleep = 0;

		if (tty->count <= 1) {
			if (waitqueue_active(&tty->read_wait)) {
				tty_wake_poll(&tty->read_wait, EPOLLIN);
				do_sleep++;
			}
			if (waitqueue_active(&tty->write_wait)) {
				tty_wake_poll(&tty->write_wait, EPOLLOUT);
				do_sleep++;
			}
		}
		if (o_tty && o_tty->count <= 1) {
			if (waitqueue_active(&o_tty->read_wait)) {
				tty_wake_poll(&o_tty->read_wait, EPOLLIN);
				do_sleep++;
			}
			if (waitqueue_active(&o_tty->write_wait)) {
				tty_wake_poll(&o_tty->write_wait, EPOLLOUT);
				do_sleep++;
			}
		}
		if (!do_sleep)
			break;

		if (once) {
			once = 0;
			tty_warn(tty, "read/write wait queue active!\n");
		}
		schedule_timeout_killable(timeout);
		if (timeout < 120 * HZ)
			timeout = 2 * timeout + 1;
		else
			timeout = MAX_SCHEDULE_TIMEOUT;
	}

	if (o_tty)
		tty_dec_slave_count(tty, o_tty);
	if (--tty->count < 0) {
		tty_warn(tty, "bad tty->count (%d)\n", tty->count);
		tty->count = 0;
	}

	/*
	 * We've decremented tty->count, so we need to remove this file
	 * descriptor off the tty->tty_files list; this serves two
	 * purposes:
	 *  - check_tty_count sees the correct number of file descriptors
	 *    associated with this tty.
	 *  - do_tty_hangup no longer sees this file descriptor as
	 *    something that needs to be handled for hangups.
	 */
	struct tty_struct_box tbox;

	tbox.tty = tty;
	tty_del_file(filp);
	tty = tty_from_box(&tbox);

	/*
	 * Perform some housekeeping before deciding whether to return.
	 *
	 * If _either_ side is closing, make sure there aren't any
	 * processes that still think tty or o_tty is their controlling
	 * tty.
	 */
	if (!tty->count) {
		read_lock(&tasklist_lock);
		__unsafe {
			if (tty->ctrl.session)
				session_clear_tty(tty->ctrl.session);
			if (o_tty && o_tty->ctrl.session)
				session_clear_tty(o_tty->ctrl.session);
		}
		read_unlock(&tasklist_lock);
	}

	/* check whether both sides are closing ... */
	final = !tty->count && !(o_tty && o_tty->count);

#ifdef __SAFE_C__
	if (o_tty)
		tty_unlock_slave(o_tty);
#else
	tty_unlock_slave(o_tty);
#endif
	tty_unlock(tty);

	/* At this point, the tty->count == 0 should ensure a dead tty
	 * cannot be re-opened by a racing opener.
	 */

	if (!final)
		return 0;

	tty_debug_hangup(tty, "final close\n");

	tty_release_struct(tty, idx);
	return 0;
}

/**
 * tty_open_current_tty - get locked tty of current task
 * @device: device number
 * @filp: file pointer to tty
 * @return: locked tty of the current task iff @device is /dev/tty
 *
 * Performs a re-open of the current task's controlling tty.
 *
 * We cannot return driver and index like for the other nodes because devpts
 * will not work then. It expects inodes to be from devpts FS.
 */
__unsafe static struct tty_struct *__safec_nullable
tty_open_current_tty(dev_t device, struct file *filp)
{
	struct tty_struct *__safec_nullable tty;
	int retval;

	if (device != MKDEV(TTYAUX_MAJOR, 0))
		return NULL;

	tty = get_current_tty();
	if (!tty)
		return ERR_PTR(-ENXIO);

	filp->f_flags |= O_NONBLOCK; /* Don't let /dev/tty block */
	/* noctty = 1; */
	tty_lock(tty);
	tty_kref_put(tty);	/* safe to drop the kref now */

	retval = tty_reopen(tty);
	if (retval < 0) {
		tty_unlock(tty);
		return ERR_PTR(retval);
	}
	return tty;
}

#ifdef CONFIG_VT
__unsafe static void
tty_vt_lookup_driver(struct tty_drv_box *box, int *index)
{
	struct tty_driver *__safec_nullable con_drv = vt_get_console_driver();

	box->drv = con_drv ? tty_driver_kref_get(con_drv) : NULL;
	*index = fg_console;
}
#endif

/**
 * tty_lookup_driver - lookup a tty driver for a given device file
 * @device: device number
 * @filp: file pointer to tty
 * @index: index for the device in the @return driver
 *
 * If returned value is not erroneous, the caller is responsible to decrement
 * the refcount by tty_driver_kref_put().
 *
 * Locking: %tty_mutex protects get_tty_driver()
 *
 * Return: driver for this inode (with increased refcount)
 */
__unsafe static struct tty_driver *
tty_lookup_driver(dev_t device, int *index)
{
	struct tty_driver *__safec_nullable driver = NULL;

	switch (device) {
#ifdef CONFIG_VT
	case MKDEV(TTY_MAJOR, 0): {
		struct tty_drv_box box;

		tty_vt_lookup_driver(&box, index);
		driver = box.drv;
		break;
	}
#endif
	case MKDEV(TTYAUX_MAJOR, 1): {
		struct tty_driver *__single __safec_nullable con_driver = console_device(index);

		if (con_driver) {
			driver = tty_drv_kref_get(con_driver);
			if (driver)
				break;
		}
		if (driver)
			tty_driver_kref_put(driver);
		return ERR_PTR(-ENODEV);
	}
	default:
		driver = get_tty_driver(device, index);
		if (!driver)
			return ERR_PTR(-ENODEV);
		break;
	}
#ifdef __SAFE_C__
	if (!driver)
		return ERR_PTR(-ENODEV);
#endif
	return driver;
}

__unsafe static struct tty_struct *tty_kopen(dev_t device, int shared)
{
	struct tty_struct *__single __safec_nullable tty;
	struct tty_driver *driver;
	int index = -1;

	mutex_lock(&tty_mutex);
	driver = tty_lookup_driver(device, &index);
	if (IS_ERR(driver)) {
		mutex_unlock(&tty_mutex);
		return ERR_CAST(driver);
	}

	/* check whether we're reopening an existing tty */
	tty = tty_driver_lookup_tty(driver, NULL, index);
	if (IS_ERR(tty) || shared)
		goto out;

	if (tty) {
		/* drop kref from tty_driver_lookup_tty() */
		tty_kref_put(tty);
		tty = NULL;
		mutex_unlock(&tty_mutex);
		tty_driver_kref_put(driver);
		return ERR_PTR(-EBUSY);
	} else { /* tty_init_dev returns tty with the tty_lock held */
		tty = tty_init_dev(driver, index);
		if (!tty || IS_ERR(tty))
			goto out;
		if (tty->port)
			tty_port_set_kopened(tty->port, 1);
	}
out:
	mutex_unlock(&tty_mutex);
	tty_driver_kref_put(driver);
	if (!tty)
		return ERR_PTR(-ENODEV);
	return tty;
}

/**
 * tty_kopen_exclusive - open a tty device for kernel
 * @device: dev_t of device to open
 *
 * Opens tty exclusively for kernel. Performs the driver lookup, makes sure
 * it's not already opened and performs the first-time tty initialization.
 *
 * Claims the global %tty_mutex to serialize:
 *  * concurrent first-time tty initialization
 *  * concurrent tty driver removal w/ lookup
 *  * concurrent tty removal from driver table
 *
 * Return: the locked initialized &tty_struct
 */
__unsafe struct tty_struct *tty_kopen_exclusive(dev_t device)
{
	return tty_kopen(device, 0);
}
EXPORT_SYMBOL_GPL(tty_kopen_exclusive);

/**
 * tty_kopen_shared - open a tty device for shared in-kernel use
 * @device: dev_t of device to open
 *
 * Opens an already existing tty for in-kernel use. Compared to
 * tty_kopen_exclusive() above it doesn't ensure to be the only user.
 *
 * Locking: identical to tty_kopen() above.
 */
__unsafe struct tty_struct *tty_kopen_shared(dev_t device)
{
	return tty_kopen(device, 1);
}
EXPORT_SYMBOL_GPL(tty_kopen_shared);

/**
 * tty_open_by_driver - open a tty device
 * @device: dev_t of device to open
 * @filp: file pointer to tty
 *
 * Performs the driver lookup, checks for a reopen, or otherwise performs the
 * first-time tty initialization.
 *
 *
 * Claims the global tty_mutex to serialize:
 *  * concurrent first-time tty initialization
 *  * concurrent tty driver removal w/ lookup
 *  * concurrent tty removal from driver table
 *
 * Return: the locked initialized or re-opened &tty_struct
 */
__unsafe static __always_inline struct tty_struct *__safec_nullable
tty_open_lookup(struct tty_driver *driver, struct file *filp, int index)
{
	return tty_driver_lookup_tty(driver, filp, index);
}

__unsafe static struct tty_struct *tty_open_by_driver(dev_t device,
					     struct file *filp)
{
	struct tty_struct *__single __safec_nullable tty;
	struct tty_driver *driver = NULL;
	int index = -1;
	int retval;

	mutex_lock(&tty_mutex);
	driver = tty_lookup_driver(device, &index);
	if (IS_ERR(driver)) {
		mutex_unlock(&tty_mutex);
		return tty_file_err_cast(filp, driver);
	}
	/* Don't let /dev/console block */
	if (device == MKDEV(TTYAUX_MAJOR, 1))
		filp->f_flags |= O_NONBLOCK;

	/* check whether we're reopening an existing tty */
	tty = tty_open_lookup(driver, filp, index);
	if (IS_ERR(tty)) {
		mutex_unlock(&tty_mutex);
		goto out;
	}

	if (tty) {
		struct tty_port *__safec_nullable port;

		__unsafe { port = tty->port; }
		if (port && tty_is_port_kopened(port)) {
			tty_kref_put(tty);
			mutex_unlock(&tty_mutex);
			tty_driver_kref_put(driver);
			return tty_file_err_tty(filp, -EBUSY);
		}
		mutex_unlock(&tty_mutex);
		retval = tty_lock_interruptible(tty);
		tty_kref_put(tty);  /* drop kref from tty_driver_lookup_tty() */
		if (retval) {
			if (retval == -EINTR)
				retval = -ERESTARTSYS;
			tty_driver_kref_put(driver);
			return tty_file_err_tty(filp, retval);
		}
		retval = tty_reopen(tty);
		if (retval < 0) {
			tty_unlock(tty);
			tty_driver_kref_put(driver);
			return tty_file_err_tty(filp, retval);
		}
	} else { /* Returns with the tty_lock held for now */
		tty = tty_init_dev(driver, index);
		mutex_unlock(&tty_mutex);
	}
out:
	tty_driver_kref_put(driver);
	if (!tty)
		return tty_file_err_tty(filp, -ENODEV);
	return tty;
}

/**
 * tty_open - open a tty device
 * @inode: inode of device file
 * @filp: file pointer to tty
 *
 * tty_open() and tty_release() keep up the tty count that contains the number
 * of opens done on a tty. We cannot use the inode-count, as different inodes
 * might point to the same tty.
 *
 * Open-counting is needed for pty masters, as well as for keeping track of
 * serial lines: DTR is dropped when the last close happens.
 * (This is not done solely through tty->count, now.  - Ted 1/27/92)
 *
 * The termios state of a pty is reset on the first open so that settings don't
 * persist across reuse.
 *
 * Locking:
 *  * %tty_mutex protects tty, tty_lookup_driver() and tty_init_dev().
 *  * @tty->count should protect the rest.
 *  * ->siglock protects ->signal/->sighand
 *
 * Note: the tty_unlock/lock cases without a ref are only safe due to %tty_mutex
 */
static void tty_open_acquire_box(struct tty_struct_box *box,
				 dev_t device, struct file *filp)
{
	struct tty_struct *__single __safec_nullable cur_tty;

	cur_tty = tty_open_current_tty(device, filp);
	if (cur_tty)
		box->tty = cur_tty;
	else
		box->tty = tty_open_by_driver(device, filp);
}

static int tty_open(struct inode *inode, struct file *filp)
{
	struct tty_struct_box tty_box;
	struct tty_struct *tty;
	int noctty, retval;
	dev_t device = inode->i_rdev;
	unsigned saved_flags = filp->f_flags;

	nonseekable_open(inode, filp);

retry_open:
	retval = tty_alloc_file(filp);
	if (retval)
		return -ENOMEM;

	tty_open_acquire_box(&tty_box, device, filp);
	__unsafe { tty = tty_box.tty; }

	if (IS_ERR(tty)) {
		tty_free_file(filp);
		retval = PTR_ERR(tty);
		if (retval != -EAGAIN || tty_signal_pending_current())
			return retval;
		schedule();
		goto retry_open;
	}

	tty_add_file(tty, filp);

	check_tty_count(tty, __func__);
	tty_debug_hangup(tty, "opening (count=%d)\n", tty->count);

	__unsafe {
		if (tty->ops->open)
			retval = tty->ops->open(tty, filp);
		else
			retval = -ENODEV;
	}
	filp->f_flags = saved_flags;

	if (retval) {
		tty_debug_hangup(tty, "open error %d, releasing\n", retval);

		tty_unlock(tty); /* need to call tty_release without BTM */
		tty_release(inode, filp);
		if (retval != -ERESTARTSYS)
			return retval;

		if (tty_signal_pending_current())
			return retval;

		schedule();
		/*
		 * Need to reset f_op in case a hangup happened.
		 */
		if (tty_hung_up_p(filp))
			tty_file_reset_fops(filp);
		goto retry_open;
	}
	clear_bit(TTY_HUPPED, &tty->flags);

	{
		struct tty_driver *driver = tty_drv_get(tty);

		noctty = (filp->f_flags & O_NOCTTY) ||
			 (IS_ENABLED(CONFIG_VT) && device == MKDEV(TTY_MAJOR, 0)) ||
			 device == MKDEV(TTYAUX_MAJOR, 1) ||
			 (driver->type == TTY_DRIVER_TYPE_PTY &&
			  driver->subtype == PTY_TYPE_MASTER);
	}
	if (!noctty)
		tty_open_proc_set_tty(filp, tty);
	tty_unlock(tty);
	return 0;
}


/**
 * tty_poll - check tty status
 * @filp: file being polled
 * @wait: poll wait structures to update
 *
 * Call the line discipline polling method to obtain the poll status of the
 * device.
 *
 * Locking: locks called line discipline but ldisc poll method may be
 * re-entered freely by other callers.
 */
static __poll_t tty_poll(struct file *filp, poll_table *wait)
{
	struct tty_struct_box tty_box;
	struct tty_ldisc_box ld_box;
	struct tty_struct *tty;
	struct tty_ldisc *__safec_nullable ld;
	__poll_t ret;

	tty_file_get_box(&tty_box, filp);
	__unsafe { tty = tty_box.tty; }
	if (tty_paranoia_check(tty, tty_file_inode(filp), "tty_poll"))
		return 0;

	tty_ldisc_ref_wait_box(&ld_box, tty);
	__unsafe { ld = ld_box.ld; }
	if (!ld)
		return hung_up_tty_poll(filp, wait);
	ret = tty_ldisc_call_poll(ld, tty, filp, wait);
	tty_ldisc_deref(ld);
	return ret;
}

__unsafe static __always_inline int
tty_fasync_helper(int fd, struct file *filp, int on, struct tty_struct *tty)
{
	return fasync_helper(fd, filp, on, &tty->fasync);
}

__unsafe static __always_inline void
tty_fasync_setown(struct tty_struct *tty, struct file *filp)
{
	unsigned long flags;
	enum pid_type type;
	struct pid *pid;

	spin_lock_irqsave(&tty->ctrl.lock, flags);
	if (tty->ctrl.pgrp) {
		pid = tty->ctrl.pgrp;
		type = PIDTYPE_PGID;
	} else {
		pid = task_pid(current);
		type = PIDTYPE_TGID;
	}
	get_pid(pid);
	spin_unlock_irqrestore(&tty->ctrl.lock, flags);
	__f_setown(filp, pid, type, 0);
	put_pid(pid);
}

static int __tty_fasync(int fd, struct file *filp, int on)
{
	struct tty_struct_box tty_box;
	struct tty_struct *tty;
	int retval = 0;

	tty_file_get_box(&tty_box, filp);
	__unsafe { tty = tty_box.tty; }
	if (tty_paranoia_check(tty, tty_file_inode(filp), "tty_fasync"))
		goto out;

	if (on) {
		retval = file_f_owner_allocate(filp);
		if (retval)
			goto out;
	}

	retval = tty_fasync_helper(fd, filp, on, tty);
	if (retval <= 0)
		goto out;

	if (on) {
		tty_fasync_setown(tty, filp);
		retval = 0;
	}
out:
	return retval;
}

__unsafe static __always_inline void
tty_drv_clear_termios(struct tty_driver *driver, int index)
{
	struct ktermios *__single __safec_nullable tp = tty_drv_termios_get(driver, index);

	if (tp) {
		tty_drv_termios_set(driver, index, NULL);
		kfree(tp);
	}
}

static int tty_fasync_impl(int fd, struct file *filp, int on);
__unsafe static __always_inline int
tty_fasync_locked(struct file *filp, int fd, int on)
{
	struct tty_struct *tty = file_tty(filp);
	int retval = -ENOTTY;

	tty_lock(tty);
	if (!tty_hung_up_p(filp))
		retval = __tty_fasync(fd, filp, on);
	tty_unlock(tty);
	return retval;
}

static int tty_fasync(int fd, struct file *filp, int on)
{
	return tty_fasync_locked(filp, fd, on);
}

__unsafe static bool tty_legacy_tiocsti __read_mostly = IS_ENABLED(CONFIG_LEGACY_TIOCSTI);
/**
 * tiocsti - fake input character
 * @tty: tty to fake input into
 * @p: pointer to character
 *
 * Fake input to a tty device. Does the necessary locking and input management.
 *
 * FIXME: does not honour flow control ??
 *
 * Locking:
 *  * Called functions take tty_ldiscs_lock
 *  * current->signal->tty check is safe without locks
 */
__unsafe static bool tty_current_is_controlling_tty(const struct tty_struct *tty)
{
	return current->signal->tty == tty;
}

__unsafe static int tty_get_user_u8(u8 *ch, unsigned long arg)
{
	return get_user(*ch, __unsafe_forge_single(u8 __user *, arg)) ? -EFAULT : 0;
}

__unsafe static int tty_copy_winsize_to_user(unsigned long arg, const struct winsize *ws)
{
	return copy_to_user(__unsafe_forge_single(struct winsize __user *, arg), ws, sizeof(*ws)) ? -EFAULT : 0;
}

__unsafe static int tty_copy_winsize_from_user(struct winsize *ws, unsigned long arg)
{
	return copy_from_user(ws, __unsafe_forge_single(struct winsize __user *, arg), sizeof(*ws)) ? -EFAULT : 0;
}

__unsafe static int tty_set_redirect_file(struct file *file)
{
	if (tty_redirect.file)
		return -EBUSY;

	tty_redirect.file = get_file(file);
	return 0;
}

__unsafe static int tty_copy_icount_to_user(unsigned long arg, const struct serial_icounter_struct *icount)
{
	return copy_to_user(__unsafe_forge_single(void __user *, arg), icount, sizeof(*icount)) ? -EFAULT : 0;
}

__unsafe static void tty_warn_deprecated_serial(const char *fn, int flags)
{
	pr_warn_ratelimited("%s: '%s' is using deprecated serial flags (with no effect): %.8x\n",
			    fn, current->comm, flags);
}

__unsafe static int tty_copy_serial_from_user(struct serial_struct *v, unsigned long arg)
{
	return copy_from_user(v, __unsafe_forge_single(struct serial_struct __user *, arg), sizeof(*v)) ? -EFAULT : 0;
}

__unsafe static int tty_copy_serial_to_user(unsigned long arg, const struct serial_struct *v)
{
	return copy_to_user(__unsafe_forge_single(struct serial_struct __user *, arg), v, sizeof(*v)) ? -EFAULT : 0;
}

__unsafe static void tty_zero_serial(struct serial_struct *v)
{
	memset(v, 0, sizeof(*v));
}

__unsafe static int tty_get_user_uint(unsigned int *val, unsigned long arg)
{
	return get_user(*val, __unsafe_forge_single(unsigned int __user *, arg));
}

static int tiocsti(struct tty_struct *tty, unsigned long arg)
{
	struct tty_ldisc *ld;
	u8 ch;

	if (!tty_legacy_tiocsti && !capable(CAP_SYS_ADMIN))
		return -EIO;

	if (!tty_current_is_controlling_tty(tty) && !capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (tty_get_user_u8(&ch, arg))
		return -EFAULT;
	tty_audit_tiocsti(tty, ch);
	ld = tty_ldisc_ref_wait(tty);
	if (!ld)
		return -EIO;
	{
		struct tty_port *__safec_nullable port;

		__unsafe { port = tty->port; }
		if (!port) {
			tty_ldisc_deref(ld);
			return -EIO;
		}
		tty_buffer_lock_exclusive(port);
		tty_ldisc_receive_char(ld, ch);
		tty_buffer_unlock_exclusive(port);
	}
	tty_ldisc_deref(ld);
	return 0;
}

/**
 * tiocgwinsz - implement window query ioctl
 * @tty: tty
 * @arg: user buffer for result
 *
 * Copies the kernel idea of the window size into the user buffer.
 *
 * Locking: @tty->winsize_mutex is taken to ensure the winsize data is
 * consistent.
 */
static int tiocgwinsz(struct tty_struct *tty, unsigned long arg)
{
	int ret;

	mutex_lock(&tty->winsize_mutex);
	ret = tty_copy_winsize_to_user(arg, &tty->winsize);
	mutex_unlock(&tty->winsize_mutex);

	return ret;
}

/**
 * tty_do_resize - resize event
 * @tty: tty being resized
 * @ws: new dimensions
 *
 * Update the termios variables and send the necessary signals to peform a
 * terminal resize correctly.
 */
int tty_do_resize(struct tty_struct *tty, struct winsize *ws)
{
	struct pid *pgrp;

	mutex_lock(&tty->winsize_mutex);

	if (!memcmp(ws, &tty->winsize, sizeof(*ws))) {
		mutex_unlock(&tty->winsize_mutex);
		return 0;
	}

	/* Signal the foreground process group */
	pgrp = tty_get_pgrp(tty);
	if (pgrp)
		kill_pgrp(pgrp, SIGWINCH, 1);
	put_pid(pgrp);

	tty->winsize = *ws;
	mutex_unlock(&tty->winsize_mutex);

	return 0;
}
EXPORT_SYMBOL(tty_do_resize);

/**
 * tiocswinsz - implement window size set ioctl
 * @tty: tty side of tty
 * @arg: user buffer for result
 *
 * Copies the user idea of the window size to the kernel. Traditionally this is
 * just advisory information but for the Linux console it actually has driver
 * level meaning and triggers a VC resize.
 *
 * Locking:
 *	Driver dependent. The default do_resize method takes the tty termios
 *	mutex and ctrl.lock. The console takes its own lock then calls into the
 *	default method.
 */
static int tiocswinsz(struct tty_struct *tty, unsigned long arg)
{
	struct winsize tmp_ws;

	if (tty_copy_winsize_from_user(&tmp_ws, arg))
		return -EFAULT;

	__unsafe {
		if (tty->ops->resize)
			return tty->ops->resize(tty, &tmp_ws);
	}
	return tty_do_resize(tty, &tmp_ws);
}

/**
 * tioccons - allow admin to move logical console
 * @file: the file to become console
 *
 * Allow the administrator to move the redirected console device.
 *
 * Locking: uses redirect_lock to guard the redirect information
 */
static int tioccons(struct file *file)
{
	int ret;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (tty_file_is_redirected_write(file)) {
		struct file *f;

		spin_lock(&redirect_lock);
		__unsafe {
			f = tty_redirect.file;
			tty_redirect.file = NULL;
		}
		spin_unlock(&redirect_lock);
		if (f)
			fput(f);
		return 0;
	}
	if (!tty_file_is_tty_write(file))
		return -ENOTTY;
	if (!(file->f_mode & FMODE_WRITE))
		return -EBADF;
	if (!(file->f_mode & FMODE_CAN_WRITE))
		return -EINVAL;

	spin_lock(&redirect_lock);
	ret = tty_set_redirect_file(file);
	spin_unlock(&redirect_lock);

	return ret;
}

/**
 * tiocsetd - set line discipline
 * @tty: tty device
 * @p: pointer to user data
 *
 * Set the line discipline according to user request.
 *
 * Locking: see tty_set_ldisc(), this function is just a helper
 */
static int tiocsetd(struct tty_struct *tty, unsigned long arg)
{
	int disc;

	if (tty_get_user_int(&disc, arg))
		return -EFAULT;

	return tty_set_ldisc(tty, disc);
}

/**
 * tiocgetd - get line discipline
 * @tty: tty device
 * @arg: user data pointer
 *
 * Retrieves the line discipline id directly from the ldisc.
 *
 * Locking: waits for ldisc reference (in case the line discipline is changing
 * or the @tty is being hungup)
 */
static int tiocgetd(struct tty_struct *tty, unsigned long arg)
{
	struct tty_ldisc *ld;
	int num;

	ld = tty_ldisc_ref_wait(tty);
	if (!ld)
		return -EIO;
	__unsafe { num = ld->ops->num; }
	tty_ldisc_deref(ld);
	return tty_put_user_int(num, arg);
}

/**
 * send_break - performed time break
 * @tty: device to break on
 * @duration: timeout in mS
 * @file: file object
 *
 * Perform a timed break on hardware that lacks its own driver level timed
 * break functionality.
 *
 * Locking:
 *	@tty->atomic_write_lock serializes
 */
static int send_break(struct file *file, struct tty_struct *tty, unsigned int duration)
{
	struct tty_driver *driver = tty_drv_get(tty);
	long timeout;
	int retval;
	bool has_break;

	__unsafe { has_break = tty->ops->break_ctl != NULL; }
	if (!has_break)
		return 0;

	if (driver->flags & TTY_DRIVER_HARDWARE_BREAK) {
		__unsafe { return tty->ops->break_ctl(tty, duration); }
	}

	/* Do the work ourselves */
	if (tty_write_lock(tty, false) < 0)
		return -EINTR;

	__unsafe {
		if (!tty->ops->break_ctl) {
			retval = 0;
			goto out_unlock;
		}
		retval = tty->ops->break_ctl(tty, -1);
	}
	if (retval) {
		if (retval == -EOPNOTSUPP) {
			/* some drivers can tell only dynamically */
			retval = 0;
		}
		goto out_unlock;
	}

	timeout = msecs_to_jiffies(duration);
	timeout = wait_event_interruptible_timeout(tty->break_wait,
						   tty_hung_up_p(file),
						   timeout);
	/* return early on hangup only */
	if (timeout > 0) {
		retval = -EIO;
		goto out_unlock;
	}

	__unsafe {
		if (tty->ops->break_ctl)
			retval = tty->ops->break_ctl(tty, 0);
	}
out_unlock:
	tty_write_unlock(tty);

	if (tty_signal_pending_current())
		retval = -EINTR;

	return retval;
}

/**
 * tty_get_tiocm - get tiocm status register
 * @tty: tty device
 *
 * Obtain the modem status bits from the tty driver if the feature
 * is supported.
 */
int tty_get_tiocm(struct tty_struct *tty)
{
	int retval = -ENOTTY;

	__unsafe {
		if (tty->ops->tiocmget)
			retval = tty->ops->tiocmget(tty);
	}

	return retval;
}
EXPORT_SYMBOL_GPL(tty_get_tiocm);

/**
 * tty_tiocmget - get modem status
 * @tty: tty device
 * @arg: pointer to result
 *
 * Obtain the modem status bits from the tty driver if the feature is
 * supported. Return -%ENOTTY if it is not available.
 *
 * Locking: none (up to the driver)
 */
static int tty_tiocmget(struct tty_struct *tty, unsigned long arg)
{
	int retval;

	retval = tty_get_tiocm(tty);
	if (retval >= 0)
		retval = tty_put_user_int(retval, arg);

	return retval;
}

/**
 * tty_tiocmset - set modem status
 * @tty: tty device
 * @cmd: command - clear bits, set bits or set all
 * @arg: pointer to desired bits
 *
 * Set the modem status bits from the tty driver if the feature
 * is supported. Return -%ENOTTY if it is not available.
 *
 * Locking: none (up to the driver)
 */
static int tty_tiocmset(struct tty_struct *tty, unsigned int cmd,
	     unsigned long arg)
{
	int retval;
	unsigned int set, clear, val;
	bool has_tiocmset;

	__unsafe { has_tiocmset = tty->ops->tiocmset != NULL; }
	if (!has_tiocmset)
		return -ENOTTY;

	retval = tty_get_user_uint(&val, arg);
	if (retval)
		return retval;
	set = clear = 0;
	switch (cmd) {
	case TIOCMBIS:
		set = val;
		break;
	case TIOCMBIC:
		clear = val;
		break;
	case TIOCMSET:
		set = val;
		clear = ~val;
		break;
	}
	set &= TIOCM_DTR|TIOCM_RTS|TIOCM_OUT1|TIOCM_OUT2|TIOCM_LOOP;
	clear &= TIOCM_DTR|TIOCM_RTS|TIOCM_OUT1|TIOCM_OUT2|TIOCM_LOOP;
	__unsafe { return tty->ops->tiocmset(tty, set, clear); }
}

/**
 * tty_get_icount - get tty statistics
 * @tty: tty device
 * @icount: output parameter
 *
 * Gets a copy of the @tty's icount statistics.
 *
 * Locking: none (up to the driver)
 */
int tty_get_icount(struct tty_struct *tty,
		   struct serial_icounter_struct *icount)
{
	memset(icount, 0, sizeof(*icount));

	__unsafe {
		if (tty->ops->get_icount)
			return tty->ops->get_icount(tty, icount);
	}
	return -ENOTTY;
}
EXPORT_SYMBOL_GPL(tty_get_icount);

static int tty_tiocgicount(struct tty_struct *tty, unsigned long arg)
{
	struct serial_icounter_struct icount;
	int retval;

	retval = tty_get_icount(tty, &icount);
	if (retval != 0)
		return retval;

	return tty_copy_icount_to_user(arg, &icount);
}

static int tty_set_serial(struct tty_struct *tty, struct serial_struct *ss)
{
	int flags;

	flags = ss->flags & ASYNC_DEPRECATED;

	if (flags)
		tty_warn_deprecated_serial(__func__, flags);

	__unsafe {
		if (!tty->ops->set_serial)
			return -ENOTTY;

		return tty->ops->set_serial(tty, ss);
	}
}

static int tty_tiocsserial(struct tty_struct *tty, unsigned long arg)
{
	struct serial_struct v;

	if (tty_copy_serial_from_user(&v, arg))
		return -EFAULT;

	return tty_set_serial(tty, &v);
}

static int tty_tiocgserial(struct tty_struct *tty, unsigned long arg)
{
	struct serial_struct v;
	int err;

	tty_zero_serial(&v);
	__unsafe {
		if (!tty->ops->get_serial)
			return -ENOTTY;
		err = tty->ops->get_serial(tty, &v);
	}
	if (!err && tty_copy_serial_to_user(arg, &v))
		err = -EFAULT;
	return err;
}

/*
 * if pty, return the slave side (real_tty)
 * otherwise, return self
 */
static struct tty_struct *tty_pair_get_tty(struct tty_struct *tty)
{
	struct tty_driver *driver = tty_drv_get(tty);

	if (driver->type == TTY_DRIVER_TYPE_PTY &&
	    driver->subtype == PTY_TYPE_MASTER) {
		__unsafe {
			if (tty->link)
				return tty->link;
		}
	}
	return tty;
}

/*
 * Split this up, as gcc can choke on it otherwise..
 */
long tty_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct tty_struct_box tty_box;
	struct tty_ldisc_box ld_box;
	struct tty_struct *tty;
	struct tty_struct *real_tty;
	int retval;
	struct tty_ldisc *__safec_nullable ld;

	tty_file_get_box(&tty_box, file);
	__unsafe { tty = tty_box.tty; }
	if (tty_paranoia_check(tty, tty_file_inode(file), "tty_ioctl"))
		return -EINVAL;

	real_tty = tty_pair_get_tty(tty);

	/*
	 * Factor out some common prep work
	 */
	switch (cmd) {
	case TIOCSETD:
	case TIOCSBRK:
	case TIOCCBRK:
	case TCSBRK:
	case TCSBRKP:
		retval = tty_check_change(tty);
		if (retval)
			return retval;
		if (cmd != TIOCCBRK) {
			tty_wait_until_sent(tty, 0);
			if (tty_signal_pending_current())
				return -EINTR;
		}
		break;
	}

	/*
	 *	Now do the stuff.
	 */
	switch (cmd) {
	case TIOCSTI:
		return tiocsti(tty, arg);
	case TIOCGWINSZ:
		return tiocgwinsz(real_tty, arg);
	case TIOCSWINSZ:
		return tiocswinsz(real_tty, arg);
	case TIOCCONS:
		return real_tty != tty ? -EINVAL : tioccons(file);
	case TIOCEXCL:
		set_bit(TTY_EXCLUSIVE, &tty->flags);
		return 0;
	case TIOCNXCL:
		clear_bit(TTY_EXCLUSIVE, &tty->flags);
		return 0;
	case TIOCGEXCL:
	{
		int excl = test_bit(TTY_EXCLUSIVE, &tty->flags);

		return tty_put_user_int(excl, arg);
	}
	case TIOCGETD:
		return tiocgetd(tty, arg);
	case TIOCSETD:
		return tiocsetd(tty, arg);
	case TIOCVHANGUP:
		if (!capable(CAP_SYS_ADMIN))
			return -EPERM;
		tty_vhangup(tty);
		return 0;
	case TIOCGDEV:
	{
		unsigned int ret = new_encode_dev(tty_devnum(real_tty));

		return tty_put_user_uint(ret, arg);
	}
	/*
	 * Break handling
	 */
	case TIOCSBRK:	/* Turn break on, unconditionally */
		__unsafe {
			if (tty->ops->break_ctl)
				return tty->ops->break_ctl(tty, -1);
		}
		return 0;
	case TIOCCBRK:	/* Turn break off, unconditionally */
		__unsafe {
			if (tty->ops->break_ctl)
				return tty->ops->break_ctl(tty, 0);
		}
		return 0;
	case TCSBRK:   /* SVID version: non-zero arg --> no break */
		/* non-zero arg means wait for all output data
		 * to be sent (performed above) but don't send break.
		 * This is used by the tcdrain() termios function.
		 */
		if (!arg)
			return send_break(file, tty, 250);
		return 0;
	case TCSBRKP:	/* support for POSIX tcsendbreak() */
		return send_break(file, tty, arg ? arg * 100 : 250);

	case TIOCMGET:
		return tty_tiocmget(tty, arg);
	case TIOCMSET:
	case TIOCMBIC:
	case TIOCMBIS:
		return tty_tiocmset(tty, cmd, arg);
	case TIOCGICOUNT:
		return tty_tiocgicount(tty, arg);
	case TCFLSH:
		switch (arg) {
		case TCIFLUSH:
		case TCIOFLUSH:
		/* flush tty buffer and allow ldisc to process ioctl */
			tty_buffer_flush(tty, NULL);
			break;
		}
		break;
	case TIOCSSERIAL:
		return tty_tiocsserial(tty, arg);
	case TIOCGSERIAL:
		return tty_tiocgserial(tty, arg);
	case TIOCGPTPEER:
		/* Special because the struct file is needed */
		return ptm_open_peer(file, tty, (int)arg);
	default:
		retval = tty_jobctrl_ioctl(tty, real_tty, file, cmd, arg);
		if (retval != -ENOIOCTLCMD)
			return retval;
	}
	__unsafe {
		if (tty->ops->ioctl) {
			retval = tty->ops->ioctl(tty, cmd, arg);
			if (retval != -ENOIOCTLCMD)
				return retval;
		}
	}
	tty_ldisc_ref_wait_box(&ld_box, tty);
	__unsafe { ld = ld_box.ld; }
	if (!ld)
		return hung_up_tty_ioctl(file, cmd, arg);
	retval = tty_ldisc_call_ioctl(ld, tty, file, cmd, arg);
	tty_ldisc_deref(ld);
	return retval;
}

#ifdef CONFIG_COMPAT

struct serial_struct32 {
	compat_int_t    type;
	compat_int_t    line;
	compat_uint_t   port;
	compat_int_t    irq;
	compat_int_t    flags;
	compat_int_t    xmit_fifo_size;
	compat_int_t    custom_divisor;
	compat_int_t    baud_base;
	unsigned short  close_delay;
	char    io_type;
	char    reserved_char;
	compat_int_t    hub6;
	unsigned short  closing_wait; /* time to wait before closing */
	unsigned short  closing_wait2; /* no longer used... */
	compat_uint_t   iomem_base;
	unsigned short  iomem_reg_shift;
	unsigned int    port_high;
	/* compat_ulong_t  iomap_base FIXME */
	compat_int_t    reserved;
};

static int compat_tty_tiocsserial(struct tty_struct *tty,
		struct serial_struct32 __user *ss)
{
	struct serial_struct32 v32;
	struct serial_struct v;

	if (copy_from_user(&v32, ss, sizeof(*ss)))
		return -EFAULT;

	memcpy(&v, &v32, offsetof(struct serial_struct32, iomem_base));
	v.iomem_base = compat_ptr(v32.iomem_base);
	v.iomem_reg_shift = v32.iomem_reg_shift;
	v.port_high = v32.port_high;
	v.iomap_base = 0;

	return tty_set_serial(tty, &v);
}

static int compat_tty_tiocgserial(struct tty_struct *tty,
			struct serial_struct32 __user *ss)
{
	struct serial_struct32 v32;
	struct serial_struct v;
	int err;

	memset(&v, 0, sizeof(v));
	memset(&v32, 0, sizeof(v32));

	if (!tty->ops->get_serial)
		return -ENOTTY;
	err = tty->ops->get_serial(tty, &v);
	if (!err) {
		memcpy(&v32, &v, offsetof(struct serial_struct32, iomem_base));
		v32.iomem_base = (unsigned long)v.iomem_base >> 32 ?
			0xfffffff : ptr_to_compat(v.iomem_base);
		v32.iomem_reg_shift = v.iomem_reg_shift;
		v32.port_high = v.port_high;
		if (copy_to_user(ss, &v32, sizeof(v32)))
			err = -EFAULT;
	}
	return err;
}
static long tty_compat_ioctl(struct file *file, unsigned int cmd,
				unsigned long arg)
{
	struct tty_struct *tty = file_tty(file);
	struct tty_ldisc *ld;
	int retval = -ENOIOCTLCMD;

	switch (cmd) {
	case TIOCOUTQ:
	case TIOCSTI:
	case TIOCGWINSZ:
	case TIOCSWINSZ:
	case TIOCGEXCL:
	case TIOCGETD:
	case TIOCSETD:
	case TIOCGDEV:
	case TIOCMGET:
	case TIOCMSET:
	case TIOCMBIC:
	case TIOCMBIS:
	case TIOCGICOUNT:
	case TIOCGPGRP:
	case TIOCSPGRP:
	case TIOCGSID:
	case TIOCSERGETLSR:
	case TIOCGRS485:
	case TIOCSRS485:
#ifdef TIOCGETP
	case TIOCGETP:
	case TIOCSETP:
	case TIOCSETN:
#endif
#ifdef TIOCGETC
	case TIOCGETC:
	case TIOCSETC:
#endif
#ifdef TIOCGLTC
	case TIOCGLTC:
	case TIOCSLTC:
#endif
	case TCSETSF:
	case TCSETSW:
	case TCSETS:
	case TCGETS:
#ifdef TCGETS2
	case TCGETS2:
	case TCSETSF2:
	case TCSETSW2:
	case TCSETS2:
#endif
	case TCGETA:
	case TCSETAF:
	case TCSETAW:
	case TCSETA:
	case TIOCGLCKTRMIOS:
	case TIOCSLCKTRMIOS:
#ifdef TCGETX
	case TCGETX:
	case TCSETX:
	case TCSETXW:
	case TCSETXF:
#endif
	case TIOCGSOFTCAR:
	case TIOCSSOFTCAR:

	case PPPIOCGCHAN:
	case PPPIOCGUNIT:
		return tty_ioctl(file, cmd, (unsigned long)compat_ptr(arg));
	case TIOCCONS:
	case TIOCEXCL:
	case TIOCNXCL:
	case TIOCVHANGUP:
	case TIOCSBRK:
	case TIOCCBRK:
	case TCSBRK:
	case TCSBRKP:
	case TCFLSH:
	case TIOCGPTPEER:
	case TIOCNOTTY:
	case TIOCSCTTY:
	case TCXONC:
	case TIOCMIWAIT:
	case TIOCSERCONFIG:
		return tty_ioctl(file, cmd, arg);
	}

	if (tty_paranoia_check(tty, file_inode(file), "tty_ioctl"))
		return -EINVAL;

	switch (cmd) {
	case TIOCSSERIAL:
		return compat_tty_tiocsserial(tty, compat_ptr(arg));
	case TIOCGSERIAL:
		return compat_tty_tiocgserial(tty, compat_ptr(arg));
	}
	if (tty->ops->compat_ioctl) {
		retval = tty->ops->compat_ioctl(tty, cmd, arg);
		if (retval != -ENOIOCTLCMD)
			return retval;
	}

	ld = tty_ldisc_ref_wait(tty);
	if (!ld)
		return hung_up_tty_compat_ioctl(file, cmd, arg);
	if (ld->ops->compat_ioctl)
		retval = ld->ops->compat_ioctl(tty, cmd, arg);
	if (retval == -ENOIOCTLCMD && ld->ops->ioctl)
		retval = ld->ops->ioctl(tty, cmd, (unsigned long)compat_ptr(arg));
	tty_ldisc_deref(ld);

	return retval;
}
#endif

__unsafe static int this_tty(const void *t, struct file *file, unsigned fd)
{
	if (likely(!tty_file_is_tty_read(file)))
		return 0;
	return (const void *)file_tty(file) != t ? 0 : fd + 1;
}

struct tty_pid_box {
	struct pid *_Unchecked __safec_nullable pid;
};

static void
tty_ctrl_get_session_box(struct tty_pid_box *box, struct tty_struct *tty)
{
	__unsafe { box->pid = get_pid(tty->ctrl.session); }
}

__unsafe static void
tty_sak_kill_tasks(struct tty_struct *tty, struct pid *__safec_nullable session)
{
	struct task_struct *g, *p;
	int i;

	read_lock(&tasklist_lock);
	/* Kill the entire session */
	do_each_pid_task(session, PIDTYPE_SID, p) {
		tty_notice(tty, "SAK: killed process %d (%s): by session\n",
			   task_pid_nr(p), p->comm);
		group_send_sig_info(SIGKILL,
				    __unsafe_forge_single(struct kernel_siginfo *, SEND_SIG_PRIV),
				    p, PIDTYPE_SID);
	} while_each_pid_task(session, PIDTYPE_SID, p);

	/* Now kill any processes that happen to have the tty open */
	for_each_process_thread(g, p) {
		if (p->signal->tty == tty) {
			tty_notice(tty, "SAK: killed process %d (%s): by controlling tty\n",
				   task_pid_nr(p), p->comm);
			group_send_sig_info(SIGKILL,
					    __unsafe_forge_single(struct kernel_siginfo *, SEND_SIG_PRIV),
					    p, PIDTYPE_SID);
			continue;
		}
		task_lock(p);
		i = iterate_fd(p->files, 0, this_tty, tty);
		if (i != 0) {
			tty_notice(tty, "SAK: killed process %d (%s): by fd#%d\n",
				   task_pid_nr(p), p->comm, i - 1);
			group_send_sig_info(SIGKILL,
					    __unsafe_forge_single(struct kernel_siginfo *, SEND_SIG_PRIV),
					    p, PIDTYPE_SID);
		}
		task_unlock(p);
	}
	read_unlock(&tasklist_lock);
}

void __do_SAK(struct tty_struct *tty)
{
	struct tty_pid_box box;
	struct pid *__safec_nullable session;
	unsigned long flags;

	spin_lock_irqsave(&tty->ctrl.lock, flags);
	tty_ctrl_get_session_box(&box, tty);
	spin_unlock_irqrestore(&tty->ctrl.lock, flags);
	__unsafe { session = box.pid; }

	tty_ldisc_flush(tty);

	tty_driver_flush_buffer(tty);

	tty_sak_kill_tasks(tty, session);
	put_pid(session);
}

static void do_SAK_work(struct work_struct *work)
{
	struct tty_struct *tty = tty_from_sak_work(work);

	__do_SAK(tty);
}

/*
 * The tq handling here is a little racy - tty->SAK_work may already be queued.
 * Fortunately we don't need to worry, because if ->SAK_work is already queued,
 * the values which we write to it will be identical to the values which it
 * already has. --akpm
 */
void do_SAK(struct tty_struct *tty)
{
	if (!tty)
		return;
	schedule_work(&tty->SAK_work);
}
EXPORT_SYMBOL(do_SAK);

/* Must put_device() after it's unused! */
static struct device *__safec_nullable tty_get_device(struct tty_struct *tty)
{
	dev_t devt = tty_devnum(tty);

	return class_find_device_by_devt(&tty_class, devt);
}


/**
 * alloc_tty_struct - allocate a new tty
 * @driver: driver which will handle the returned tty
 * @idx: minor of the tty
 *
 * This subroutine allocates and initializes a tty structure.
 *
 * Locking: none - @tty in question is not exposed at this point
 */
__unsafe static struct tty_struct *__safec_nullable
tty_kzalloc_tty_struct(struct tty_driver *driver, int idx)
{
	struct tty_struct *__safec_nullable tty =
		kzalloc_obj(struct tty_struct, GFP_KERNEL_ACCOUNT);

	if (tty) {
		tty->driver = driver;
		tty->ops = driver->ops;
		tty->index = idx;
	}
	return tty;
}

__unsafe static struct tty_struct *tty_null_tty_ret(struct tty_driver *driver)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(struct tty_struct *, 0);
#else
	return NULL;
#endif
}

static void tty_init_name(struct tty_struct *tty)
{
	struct tty_drv_box dbox;
	struct tty_driver *driver;

	tty_drv_to_box(&dbox, tty_drv_get(tty));
	driver = tty_drv_from_box(&dbox);
	tty_line_name(driver, tty->index, tty->name);
}

struct tty_struct *alloc_tty_struct(struct tty_driver *driver, int idx)
{
	struct tty_struct *__safec_nullable tty;

	tty = tty_kzalloc_tty_struct(driver, idx);
	if (!tty)
		return tty_null_tty_ret(driver);

	kref_init(&tty->kref);
	if (tty_ldisc_init(tty)) {
		tty_kfree_tty_struct(tty);
		return tty_null_tty_ret(driver);
	}
	__unsafe {
		tty->ctrl.session = NULL;
		tty->ctrl.pgrp = NULL;
		mutex_init(&tty->legacy_mutex);
		mutex_init(&tty->throttle_mutex);
		init_rwsem(&tty->termios_rwsem);
		mutex_init(&tty->winsize_mutex);
		init_ldsem(&tty->ldisc_sem);
		init_waitqueue_head(&tty->write_wait);
		init_waitqueue_head(&tty->read_wait);
		init_waitqueue_head(&tty->break_wait);
		INIT_WORK(&tty->hangup_work, do_tty_hangup);
		mutex_init(&tty->atomic_write_lock);
		spin_lock_init(&tty->ctrl.lock);
		spin_lock_init(&tty->flow.lock);
		spin_lock_init(&tty->files_lock);
		INIT_LIST_HEAD(&tty->tty_files);
		INIT_WORK(&tty->SAK_work, do_SAK_work);
	}

	tty_init_name(tty);
	__unsafe { tty->dev = tty_get_device(tty); }

	return tty;
}

int tty_put_char(struct tty_struct *tty, u8 ch)
{
	__unsafe {
		if (tty->ops->put_char)
			return tty->ops->put_char(tty, ch);
		if (tty->ops->write)
			return tty->ops->write(tty, &ch, 1);
	}
	return -EIO;
}
EXPORT_SYMBOL_GPL(tty_put_char);

__unsafe static int tty_cdev_add_obj(struct tty_driver *driver, dev_t dev,
		unsigned int index, unsigned int count)
{
	int err;
	struct cdev *__single __safec_nullable cdev;

	/* init here, since reused cdevs cause crashes */
	cdev = cdev_alloc();
	if (!cdev)
		return -ENOMEM;
	cdev->ops = &tty_fops;
	cdev->owner = driver->owner;
	err = cdev_add(cdev, dev, count);
	if (err) {
		kobject_put(&cdev->kobj);
		tty_drv_cdev_set(driver, index, NULL);
	} else {
		tty_drv_cdev_set(driver, index, cdev);
	}
	return err;
}

static int tty_cdev_add(struct tty_driver *driver, dev_t dev,
		unsigned int index, unsigned int count)
{
	return tty_cdev_add_obj(driver, dev, index, count);
}

/**
 * tty_register_device - register a tty device
 * @driver: the tty driver that describes the tty device
 * @index: the index in the tty driver for this tty device
 * @device: a struct device that is associated with this tty device.
 *	This field is optional, if there is no known struct device
 *	for this tty device it can be set to NULL safely.
 *
 * This call is required to be made to register an individual tty device
 * if the tty driver's flags have the %TTY_DRIVER_DYNAMIC_DEV bit set.  If
 * that bit is not set, this function should not be called by a tty
 * driver.
 *
 * Locking: ??
 *
 * Return: A pointer to the struct device for this tty device (or
 * ERR_PTR(-EFOO) on error).
 */
struct device *tty_register_device(struct tty_driver *driver, unsigned index,
				   struct device *device)
{
	return tty_register_device_attr(driver, index, device, NULL, NULL);
}
EXPORT_SYMBOL(tty_register_device);

static void tty_device_create_release(struct device *dev)
{
	dev_dbg(dev, "releasing...\n");
	tty_kfree_dev(dev);
}

__unsafe static void
tty_init_device_fields(struct device *dev, dev_t devt,
		       struct device *device,
		       const char *__safec_noescape name,
		       const struct attribute_group *_Unchecked *__safec_nullable attr_grp,
		       void *drvdata)
{
	dev->devt = devt;
	dev->class = &tty_class;
	dev->parent = device;
	dev->release = tty_device_create_release;
	dev_set_name(dev, "%s", name);
	dev->groups = (const struct attribute_group **)attr_grp;
	dev_set_drvdata(dev, drvdata);
}

__unsafe static void tty_dev_set_uevent_suppress(struct device *dev, int val)
{
	dev_set_uevent_suppress(dev, val);
}

__unsafe static __always_inline struct device *
tty_register_device_attr_impl(struct tty_driver *driver,
			      unsigned index, struct device *device,
			      void *drvdata,
			      const struct attribute_group *_Unchecked *__safec_nullable attr_grp)
{
	char name[64];
	dev_t devt = MKDEV(driver->major, driver->minor_start) + index;
	struct ktermios *tp;
	struct device *__safec_nullable dev;
	int retval;

	if (index >= driver->num) {
		pr_err("%s: Attempt to register invalid tty line number (%d)\n",
		       tty_drv_name_str(driver), index);
		return tty_drv_err_dev(driver, -EINVAL);
	}

	if (driver->type == TTY_DRIVER_TYPE_PTY)
		pty_line_name(driver, index, name);
	else
		tty_line_name(driver, index, name);

	dev = kzalloc_obj(struct device);
	if (!dev)
		return tty_drv_err_dev(driver, -ENOMEM);

	tty_init_device_fields(dev, devt, device, name, attr_grp, drvdata);

	tty_dev_set_uevent_suppress(dev, 1);

	retval = device_register(dev);
	if (retval)
		goto err_put;

	if (!(driver->flags & TTY_DRIVER_DYNAMIC_ALLOC)) {
		if (driver->flags & TTY_DRIVER_RESET_SAVED_TERMIOS)
			/*
			 * Free any saved termios data so that the termios
			 * state is reset when reusing a minor number.
			 */
			tty_drv_clear_termios(driver, index);

		retval = tty_cdev_add(driver, devt, index, 1);
		if (retval)
			goto err_del;
	}

	tty_dev_set_uevent_suppress(dev, 0);
	kobject_uevent(&dev->kobj, KOBJ_ADD);

	return dev;

err_del:
	device_del(dev);
err_put:
	put_device(dev);

	return tty_drv_err_dev(driver, retval);
}

struct device *tty_register_device_attr(struct tty_driver *driver,
				   unsigned index, struct device *device,
				   void *drvdata,
				   const struct attribute_group *_Unchecked *__safec_nullable attr_grp)
{
	return tty_register_device_attr_impl(driver, index, device, drvdata, attr_grp);
}
EXPORT_SYMBOL_GPL(tty_register_device_attr);

/**
 * tty_unregister_device - unregister a tty device
 * @driver: the tty driver that describes the tty device
 * @index: the index in the tty driver for this tty device
 *
 * If a tty device is registered with a call to tty_register_device() then
 * this function must be called when the tty device is gone.
 *
 * Locking: ??
 */
void tty_unregister_device(struct tty_driver *driver, unsigned index)
{
	device_destroy(&tty_class, MKDEV(driver->major, driver->minor_start) + index);
	if (!(driver->flags & TTY_DRIVER_DYNAMIC_ALLOC)) {
		struct cdev *__single __safec_nullable cdev = tty_drv_cdev_get(driver, index);

		if (cdev) {
			cdev_del(cdev);
			tty_drv_cdev_set(driver, index, NULL);
		}
	}
}
EXPORT_SYMBOL(tty_unregister_device);

/**
 * __tty_alloc_driver - allocate tty driver
 * @lines: count of lines this driver can handle at most
 * @owner: module which is responsible for this driver
 * @flags: some of enum tty_driver_flag, will be set in driver->flags
 *
 * This should not be called directly, tty_alloc_driver() should be used
 * instead.
 *
 * Returns: struct tty_driver or a PTR-encoded error (use IS_ERR() and friends).
 */
__unsafe static struct tty_driver *__safec_nullable
tty_kzalloc_driver_obj(unsigned int lines,
		       struct module *__safec_nullable owner,
		       unsigned long flags)
{
	struct tty_driver *__single __safec_nullable driver =
		kzalloc_obj(struct tty_driver);

	if (driver) {
		kref_init(&driver->kref);
		driver->num = lines;
		driver->owner = owner;
		driver->flags = flags;
	}
	return driver;
}

__unsafe static int
tty_alloc_driver_arrays(struct tty_driver *driver, unsigned int lines,
			unsigned long flags, unsigned int cdevs)
{
	if (!(flags & TTY_DRIVER_DEVPTS_MEM)) {
		driver->ttys = kzalloc_objs(*driver->ttys, lines);
		driver->termios = kzalloc_objs(*driver->termios, lines);
		if (!driver->ttys || !driver->termios)
			return -ENOMEM;
	}

	if (!(flags & TTY_DRIVER_DYNAMIC_ALLOC)) {
		driver->ports = kzalloc_objs(*driver->ports, lines);
		if (!driver->ports)
			return -ENOMEM;
	}

	driver->cdevs = kzalloc_objs(*driver->cdevs, cdevs);
	if (!driver->cdevs)
		return -ENOMEM;

	return 0;
}

__unsafe static void tty_free_driver_mem(struct tty_driver *driver)
{
	kfree(driver->cdevs);
	kfree(driver->ports);
	kfree(driver->termios);
	kfree(driver->ttys);
	kfree(driver);
}

struct tty_driver *__tty_alloc_driver(unsigned int lines,
		struct module *__safec_nullable owner,
		unsigned long flags)
{
	struct tty_driver *driver;
	unsigned int cdevs = 1;
	int err;

	if (!lines || (flags & TTY_DRIVER_UNNUMBERED_NODE && lines > 1))
		return tty_mod_err_drv(owner, -EINVAL);

	driver = tty_kzalloc_driver_obj(lines, owner, flags);
	if (!driver)
		return tty_mod_err_drv(owner, -ENOMEM);

	if (!(flags & TTY_DRIVER_DYNAMIC_ALLOC))
		cdevs = lines;

	err = tty_alloc_driver_arrays(driver, lines, flags, cdevs);
	if (err)
		goto err_free_all;

	return driver;
err_free_all:
	tty_free_driver_mem(driver);
	return tty_mod_err_drv(owner, err);
}
EXPORT_SYMBOL(__tty_alloc_driver);

static void destruct_tty_driver(struct kref *kref)
{
	struct tty_driver *driver = tty_drv_from_kref(kref);
	int i;
	struct ktermios *__single __safec_nullable tp;

	if (driver->flags & TTY_DRIVER_INSTALLED) {
		for (i = 0; i < driver->num; i++) {
			tty_drv_clear_termios(driver, i);
			if (!(driver->flags & TTY_DRIVER_DYNAMIC_DEV))
				tty_unregister_device(driver, i);
		}
		proc_tty_unregister_driver(driver);
		if (driver->flags & TTY_DRIVER_DYNAMIC_ALLOC) {
			struct cdev *__single __safec_nullable cdev0 = tty_drv_cdev_get(driver, 0);

			if (cdev0)
				cdev_del(cdev0);
		}
	}
	tty_free_driver_mem(driver);
}

/**
 * tty_driver_kref_put - drop a reference to a tty driver
 * @driver: driver of which to drop the reference
 *
 * The final put will destroy and free up the driver.
 */
void tty_driver_kref_put(struct tty_driver *driver)
{
	kref_put(&driver->kref, destruct_tty_driver);
}
EXPORT_SYMBOL(tty_driver_kref_put);

__unsafe static struct device *tty_register_device_root(struct tty_driver *driver,
		unsigned int i)
{
#ifdef __SAFE_C__
	return tty_register_device(driver, i, __unsafe_forge_single(struct device *, 0));
#else
	return tty_register_device(driver, i, NULL);
#endif
}

/**
 * tty_register_driver - register a tty driver
 * @driver: driver to register
 *
 * Called by a tty driver to register itself.
 */
int tty_register_driver(struct tty_driver *driver)
{
	int error;
	int i;
	dev_t dev;
	struct device *d;
	struct workqueue_struct *__safec_nullable wq;

	if (!driver->major) {
		error = alloc_chrdev_region(&dev, driver->minor_start,
						driver->num, tty_drv_name_str(driver));
		if (!error) {
			driver->major = MAJOR(dev);
			driver->minor_start = MINOR(dev);
		}
	} else {
		dev = MKDEV(driver->major, driver->minor_start);
		error = register_chrdev_region(dev, driver->num, tty_drv_name_str(driver));
	}
	if (error < 0)
		goto err;

	/*
	 * Drivers that do not define driver_name are potentially in-memory devices
	 * like vty, which generally do not require special workqueue settings.
	 */
	error = tty_setup_driver_flip_wq(driver);
	if (error)
		goto err_unreg_char;

	if (driver->flags & TTY_DRIVER_DYNAMIC_ALLOC) {
		error = tty_cdev_add(driver, dev, 0, driver->num);
		if (error)
			goto err_destroy_wq;
	}

	mutex_lock(&tty_mutex);
	list_add(&driver->tty_drivers, &tty_drivers);
	mutex_unlock(&tty_mutex);

	if (!(driver->flags & TTY_DRIVER_DYNAMIC_DEV)) {
		for (i = 0; i < driver->num; i++) {
			d = tty_register_device_root(driver, i);
			if (IS_ERR(d)) {
				error = PTR_ERR(d);
				goto err_unreg_devs;
			}
		}
	}
	proc_tty_register_driver(driver);
	driver->flags |= TTY_DRIVER_INSTALLED;
	return 0;

err_unreg_devs:
	for (i--; i >= 0; i--)
		tty_unregister_device(driver, i);

	mutex_lock(&tty_mutex);
	list_del(&driver->tty_drivers);
	mutex_unlock(&tty_mutex);

err_destroy_wq:
	wq = tty_drv_flip_wq(driver);
	if (wq)
		destroy_workqueue(wq);

err_unreg_char:
	unregister_chrdev_region(dev, driver->num);
err:
	return error;
}
EXPORT_SYMBOL(tty_register_driver);

/**
 * tty_unregister_driver - unregister a tty driver
 * @driver: driver to unregister
 *
 * Called by a tty driver to unregister itself.
 */
void tty_unregister_driver(struct tty_driver *driver)
{
	struct workqueue_struct *__safec_nullable wq;

	unregister_chrdev_region(MKDEV(driver->major, driver->minor_start),
				driver->num);
	mutex_lock(&tty_mutex);
	list_del(&driver->tty_drivers);
	mutex_unlock(&tty_mutex);
	wq = tty_drv_flip_wq(driver);
	if (wq)
		destroy_workqueue(wq);
}
EXPORT_SYMBOL(tty_unregister_driver);

dev_t tty_devnum(struct tty_struct *tty)
{
	struct tty_driver *driver = tty_drv_get(tty);

	return MKDEV(driver->major, driver->minor_start) + tty->index;
}
EXPORT_SYMBOL(tty_devnum);

void tty_default_fops(struct file_operations *fops)
{
	*fops = tty_fops;
}

__unsafe static char *tty_devnode_null(const struct device *dev)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(char *, 0);
#else
	return NULL;
#endif
}

static char *tty_devnode(const struct device *dev, umode_t *mode)
{
	if (!mode)
		return tty_devnode_null(dev);
	if (dev->devt == MKDEV(TTYAUX_MAJOR, 0) ||
	    dev->devt == MKDEV(TTYAUX_MAJOR, 2))
		*mode = 0666;
	return tty_devnode_null(dev);
}

const struct class tty_class = {
	.name		= "tty",
	.devnode	= tty_devnode,
};

static int __init tty_class_init(void)
{
	return class_register(&tty_class);
}

postcore_initcall(tty_class_init);

/* 3/2004 jmc: why do these devices exist? */
__unsafe static struct cdev tty_cdev, console_cdev;

__unsafe static ssize_t tty_format_cons_active(char *buf)
{
	struct console *cs[16];
	int i = 0;
	struct console *c;
	ssize_t count = 0;
#ifdef __SAFE_C__
	char *__bidi_indexable b = __unsafe_forge_bidi_indexable(char *, buf, PAGE_SIZE);
#else
	char *b = buf;
#endif

	/*
	 * Hold the console_list_lock to guarantee that no consoles are
	 * unregistered until all console processing is complete.
	 * This also allows safe traversal of the console list and
	 * race-free reading of @flags.
	 */
	console_list_lock();

	for_each_console(c) {
		if (!c->device)
			continue;
		if (!(c->flags & CON_NBCON) && !c->write)
			continue;
		if ((c->flags & CON_ENABLED) == 0)
			continue;
		cs[i++] = c;
		if (i >= ARRAY_SIZE(cs))
			break;
	}

	/*
	 * Take console_lock to serialize device() callback with
	 * other console operations. For example, fg_console is
	 * modified under console_lock when switching vt.
	 */
	console_lock();
	while (i--) {
		int index = cs[i]->index;
#ifdef __SAFE_C__
		struct tty_driver *__single __safec_nullable drv =
			cs[i]->device ? cs[i]->device(cs[i], &index) : NULL;
#else
		struct tty_driver *drv = cs[i]->device(cs[i], &index);
#endif

		/* don't resolve tty0 as some programs depend on it */
		if (drv && (cs[i]->index > 0 || drv->major != TTY_MAJOR))
			count += tty_line_name(drv, index, b + count);
		else {
			count += sprintf(b + count, "%s%d",
					 cs[i]->name, cs[i]->index);
		}

		count += sprintf(b + count, "%c", i ? ' ':'\n');
	}
	console_unlock();

	console_list_unlock();

	return count;
}

static ssize_t show_cons_active(struct device *dev,
				struct device_attribute *attr, char *buf)
{
	return tty_format_cons_active(buf);
}
__unsafe static DEVICE_ATTR(active, S_IRUGO, show_cons_active, NULL);

static const struct {
	const struct attribute *_Unchecked __safec_nullable attrs[2];
} cons_dev_attrs_box = {
	.attrs = {
		&dev_attr_active.attr,
		NULL
	}
};

static const struct attribute_group cons_dev_group = {
	.attrs_const = cons_dev_attrs_box.attrs,
};

__unsafe static struct {
	const struct attribute_group *_Unchecked __safec_nullable groups[2];
} cons_dev_groups_box = {
	.groups = {
		&cons_dev_group,
		NULL
	}
};

struct tty_consdev_state {
	struct device *_Unchecked __safec_nullable dev;
};
__unsafe static struct tty_consdev_state tty_consdev;

void console_sysfs_notify(void)
{
	__unsafe {
		if (tty_consdev.dev)
			sysfs_notify(&tty_consdev.dev->kobj, NULL, "active");
	}
}

#ifdef __SAFE_C__
__unsafe static struct ctl_table tty_table[] = {
	{
		.procname	= "legacy_tiocsti",
		.maxlen		= sizeof(tty_legacy_tiocsti),
		.mode		= 0644,
		.proc_handler	= proc_dobool,
	},
	{
		.procname	= "ldisc_autoload",
		.data		= &tty_ldisc_autoload,
		.maxlen		= sizeof(tty_ldisc_autoload),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
	},
};
#else
static const struct ctl_table tty_table[] = {
	{
		.procname	= "legacy_tiocsti",
		.data		= &tty_legacy_tiocsti,
		.maxlen		= sizeof(tty_legacy_tiocsti),
		.mode		= 0644,
		.proc_handler	= proc_dobool,
	},
	{
		.procname	= "ldisc_autoload",
		.data		= &tty_ldisc_autoload,
		.maxlen		= sizeof(tty_ldisc_autoload),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= SYSCTL_ZERO,
		.extra2		= SYSCTL_ONE,
	},
};
#endif

/*
 * Ok, now we can initialize the rest of the tty devices and can count
 * on memory allocations, interrupts etc..
 */
__unsafe static __always_inline void tty_init_sysctl_impl(void)
{
#ifdef __SAFE_C__
	tty_table[0].data = &tty_legacy_tiocsti;
	tty_table[1].extra1 = __unsafe_forge_single(void *, SYSCTL_ZERO);
	tty_table[1].extra2 = __unsafe_forge_single(void *, SYSCTL_ONE);
#endif
	register_sysctl_init("dev/tty", tty_table);
}

static void __init tty_init_sysctl(void)
{
	tty_init_sysctl_impl();
}

__unsafe static __always_inline void tty_init_devices_impl(void)
{
#ifdef __SAFE_C__
	device_create(&tty_class, 0, MKDEV(TTYAUX_MAJOR, 0), NULL, "tty");
#else
	device_create(&tty_class, NULL, MKDEV(TTYAUX_MAJOR, 0), NULL, "tty");
#endif

	cdev_init(&console_cdev, &console_fops);
	if (cdev_add(&console_cdev, MKDEV(TTYAUX_MAJOR, 1), 1) ||
	    register_chrdev_region(MKDEV(TTYAUX_MAJOR, 1), 1, "/dev/console") < 0)
		panic("Couldn't register /dev/console driver\n");
#ifdef __SAFE_C__
	tty_consdev.dev = device_create_with_groups(&tty_class, 0,
					    MKDEV(TTYAUX_MAJOR, 1), NULL,
					    cons_dev_groups_box.groups,
					    "console");
#else
	tty_consdev.dev = device_create_with_groups(&tty_class, NULL,
					    MKDEV(TTYAUX_MAJOR, 1), NULL,
					    cons_dev_groups_box.groups,
					    "console");
#endif
	if (IS_ERR(tty_consdev.dev))
		tty_consdev.dev = NULL;
}

static void __init tty_init_devices(void)
{
	tty_init_devices_impl();
}

int __init tty_init(void)
{
	tty_init_sysctl();
	cdev_init(&tty_cdev, &tty_fops);
	if (cdev_add(&tty_cdev, MKDEV(TTYAUX_MAJOR, 0), 1) ||
	    register_chrdev_region(MKDEV(TTYAUX_MAJOR, 0), 1, "/dev/tty") < 0)
		panic("Couldn't register /dev/tty driver\n");
	tty_init_devices();

#ifdef CONFIG_VT
	vty_init(&console_fops);
#endif
	return 0;
}
