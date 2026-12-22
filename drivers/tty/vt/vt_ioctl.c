// SPDX-License-Identifier: GPL-2.0
/*
 *  Copyright (C) 1992 obz under the linux copyright
 *
 *  Dynamic diacritical handling - aeb@cwi.nl - Dec 1993
 *  Dynamic keymap and string allocation - aeb@cwi.nl - May 1994
 *  Restrict VT switching via ioctl() - grif@cs.ucr.edu - Dec 1995
 *  Some code moved for less code duplication - Andi Kleen - Mar 1997
 *  Check put/get_user, cleanups - acme@conectiva.com.br - Jun 2001
 */

#include <linux/types.h>
#include <linux/errno.h>
#include <linux/sched/signal.h>
#include <linux/tty.h>
#include <linux/timer.h>
#include <linux/kernel.h>
#include <linux/compat.h>
#include <linux/module.h>
#include <linux/kd.h>
#include <linux/vt.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/major.h>
#include <linux/fs.h>
#include <linux/console.h>
#include <linux/consolemap.h>
#include <linux/signal.h>
#include <linux/suspend.h>
#include <linux/timex.h>

#include <asm/io.h>
#include <linux/uaccess.h>

#include <linux/nospec.h>

#include <linux/kbd_kern.h>
#include <linux/vt_kern.h>
#include <linux/kbd_diacr.h>
#include <linux/selection.h>

bool vt_dont_switch;

#ifdef __SAFE_C__
#define vt_forge(T, x)	__unsafe_forge_single(T, (x))
#else
#define vt_forge(T, x)	((T)(x))
#endif

__unsafe static __always_inline unsigned long
vt_nospec(unsigned long idx, unsigned long sz)
{
	return array_index_nospec(idx, sz);
}

__unsafe static __always_inline struct vc_data *_Unchecked __safec_nullable
vt_vc_deallocate(unsigned int vc_num)
{
	return vc_deallocate(vc_num);
}

static __always_inline void
vt_tty_port_put_vc(struct vc_data *_Unchecked vc)
{
	__unsafe { tty_port_put(&vc->port); }
}

__unsafe static __always_inline void
vt_set_spawn_con(int sig)
{
	put_pid(vt_spawn_con.pid);
	vt_spawn_con.pid = get_pid(task_pid(current));
	vt_spawn_con.sig = sig;
}

__unsafe static __always_inline void
vt_setactivate_vc(struct vc_data *nvc, const struct vt_mode *mode)
{
	nvc->vt_mode = *mode;
	nvc->vt_mode.frsig = 0;
	put_pid(nvc->vt_pid);
	nvc->vt_pid = get_pid(task_pid(current));
}

static __always_inline int
vt_resizex_vc(struct vc_data *vcp, const struct vt_consize *v)
{
	int save_scan_lines = vcp->vc_scan_lines;
	int save_cell_height = vcp->vc_cell_height;
	int ret;

	if (v->v_vlin)
		vcp->vc_scan_lines = v->v_vlin;
	if (v->v_clin)
		vcp->vc_cell_height = v->v_clin;
	ret = __vc_resize(vcp, v->v_cols, v->v_rows, true);
	if (ret) {
		vcp->vc_scan_lines = save_scan_lines;
		vcp->vc_cell_height = save_cell_height;
	}
	return ret;
}

static __always_inline void
vt_reset_vc_pid(struct vc_data *vc)
{
	__unsafe { put_pid(vc->vt_pid); }
	vc->vt_pid = NULL;
}

__unsafe static __always_inline struct tty_struct *__safec_nullable
vt_vc_port_tty(struct vc_data *vc)
{
	return vc->port.tty;
}

static __always_inline int
vt_change_console_sig(struct vc_data *vc, unsigned short new_num)
{
	bool dead;

	vc->vt_newvt = new_num;
	__unsafe {
		dead = !vc->vt_pid ||
		       kill_pid(vc->vt_pid, vc->vt_mode.relsig, 1) != 0;
	}
	return dead ? -1 : 0;
}

__unsafe static __always_inline bool
vt_is_current_tty(const struct tty_struct *tty)
{
	return current->signal->tty == tty;
}

__unsafe static __always_inline struct vc_data *__safec_nullable
vt_sak_vc(struct work_struct *work)
{
	struct vc *vc_con = container_of(work, struct vc, SAK_work);

	return vc_con->d;
}

__unsafe static __always_inline int
vt_put_user_char_arg(char v, unsigned long arg)
{
	return put_user(v, vt_forge(char __user *, arg));
}

__unsafe static __always_inline int
vt_put_user_int_arg(int v, unsigned long arg)
{
	return put_user(v, vt_forge(int __user *, arg));
}

__unsafe static __always_inline int
vt_put_user_ushort_arg(unsigned short v, unsigned long arg)
{
	return put_user(v, vt_forge(unsigned short __user *, arg));
}

__unsafe static __always_inline int
vt_do_kbkeycode_arg(unsigned int cmd, unsigned long arg, bool perm)
{
	return vt_do_kbkeycode_ioctl(cmd, vt_forge(struct kbkeycode __user *, arg), perm);
}

__unsafe static __always_inline int
vt_do_kdsk_arg(unsigned int cmd, unsigned long arg, bool perm, unsigned int console)
{
	return vt_do_kdsk_ioctl(cmd, vt_forge(struct kbentry __user *, arg), perm, console);
}

__unsafe static __always_inline int
vt_do_kdgkb_arg(unsigned int cmd, unsigned long arg, bool perm)
{
	return vt_do_kdgkb_ioctl(cmd, vt_forge(struct kbsentry __user *, arg), perm);
}

__unsafe static __always_inline int
vt_do_diacrit_arg(unsigned int cmd, unsigned long arg, bool perm)
{
	return vt_do_diacrit(cmd, vt_forge(void __user *, arg), perm);
}

__unsafe static __always_inline int
vt_con_set_cmap_arg(unsigned long arg)
{
	return con_set_cmap(vt_forge(unsigned char __user *, arg));
}

__unsafe static __always_inline int
vt_con_get_cmap_arg(unsigned long arg)
{
	return con_get_cmap(vt_forge(unsigned char __user *, arg));
}

__unsafe static __always_inline int
vt_con_set_trans_old_arg(unsigned long arg)
{
	return con_set_trans_old(vt_forge(unsigned char __user *, arg));
}

__unsafe static __always_inline int
vt_con_get_trans_old_arg(unsigned long arg)
{
	return con_get_trans_old(vt_forge(unsigned char __user *, arg));
}

__unsafe static __always_inline int
vt_con_set_trans_new_arg(unsigned long arg)
{
	return con_set_trans_new(vt_forge(unsigned short __user *, arg));
}

__unsafe static __always_inline int
vt_con_get_trans_new_arg(unsigned long arg)
{
	return con_get_trans_new(vt_forge(unsigned short __user *, arg));
}

__unsafe static __always_inline int
vt_do_unimap_arg(int cmd, unsigned long arg, bool perm, struct vc_data *vc)
{
	struct unimapdesc __user *user_ud = vt_forge(struct unimapdesc __user *, arg);
	struct unimapdesc tmp;

	if (copy_from_user(&tmp, user_ud, sizeof(tmp)))
		return -EFAULT;
	switch (cmd) {
	case PIO_UNIMAP:
		if (!perm)
			return -EPERM;
		return con_set_unimap(vc, tmp.entry_ct, tmp.entries);
	case GIO_UNIMAP:
		if (!perm && fg_console != vc->vc_num)
			return -EPERM;
		return con_get_unimap(vc, tmp.entry_ct, &user_ud->entry_ct, tmp.entries);
	}
	return 0;
}

__unsafe static __always_inline int
vt_put_stat_active_arg(unsigned long arg, unsigned short val)
{
	struct vt_stat __user *vtstat = vt_forge(struct vt_stat __user *, arg);

	return put_user(val, &vtstat->v_active);
}

__unsafe static __always_inline int
vt_put_stat_state_arg(unsigned long arg, unsigned short val)
{
	struct vt_stat __user *vtstat = vt_forge(struct vt_stat __user *, arg);

	return put_user(val, &vtstat->v_state);
}

__unsafe static __always_inline unsigned long
vt_copy_font_op_from_user(struct console_font_op *op, unsigned long arg)
{
	return copy_from_user(op, vt_forge(const void __user *, arg), sizeof(*op));
}

__unsafe static __always_inline unsigned long
vt_copy_font_op_to_user(unsigned long arg, const struct console_font_op *op)
{
	return copy_to_user(vt_forge(void __user *, arg), op, sizeof(*op));
}

__unsafe static __always_inline unsigned long
vt_copy_from_user_arg(void *dst, unsigned long arg, size_t sz)
{
	return copy_from_user(dst, vt_forge(const void __user *, arg), sz);
}

__unsafe static __always_inline unsigned long
vt_copy_to_user_arg(unsigned long arg, const void *src, size_t sz)
{
	return copy_to_user(vt_forge(void __user *, arg), src, sz);
}

__unsafe static __always_inline int
vt_get_sizes_arg(unsigned long arg, ushort *rows, ushort *cols)
{
	struct vt_sizes __user *vtsizes = vt_forge(struct vt_sizes __user *, arg);

	if (get_user(*rows, &vtsizes->v_rows) ||
	    get_user(*cols, &vtsizes->v_cols))
		return -EFAULT;
	return 0;
}

__unsafe static __always_inline int vt_waitevent_arg(unsigned long arg);
__unsafe static __always_inline int vt_setactivate_arg(unsigned long arg);
__unsafe static __always_inline int vt_resizex_arg(struct vc_data *vc, unsigned long arg);

static inline bool vt_in_use(unsigned int i)
{
	const struct vc_data *__safec_nullable vc;

	__unsafe { vc = vc_cons[i].d; }

	/*
	 * console_lock must be held to prevent the vc from being deallocated
	 * while we're checking whether it's in-use.
	 */
	WARN_CONSOLE_UNLOCKED();

	return vc && kref_read(&vc->port.kref) > 1;
}

static inline bool vt_busy(int i)
{
	if (vt_in_use(i))
		return true;
	if (i == fg_console)
		return true;
	__unsafe {
		if (vc_is_sel(vc_cons[i].d))
			return true;
	}

	return false;
}

/*
 * Console (vt and kd) routines, as defined by USL SVR4 manual, and by
 * experimentation and study of X386 SYSV handling.
 *
 * One point of difference: SYSV vt's are /dev/vtX, which X >= 0, and
 * /dev/console is a separate ttyp. Under Linux, /dev/tty0 is /dev/console,
 * and the vc start at /dev/ttyX, X >= 1. We maintain that here, so we will
 * always treat our set of vt as numbered 1..MAX_NR_CONSOLES (corresponding to
 * ttys 0..MAX_NR_CONSOLES-1). Explicitly naming VT 0 is illegal, but using
 * /dev/tty0 (fg_console) as a target is legal, since an implicit aliasing
 * to the current console is done by the main ioctl code.
 */

#ifdef CONFIG_X86
#include <asm/syscalls.h>
#endif

static void complete_change_console(struct vc_data *vc);

/*
 *	User space VT_EVENT handlers
 */

struct vt_event_wait {
	struct list_head list;
	struct vt_event event;
	int done;
};

__unsafe static LIST_HEAD(vt_events);
__unsafe static DEFINE_SPINLOCK(vt_event_lock);
__unsafe static DECLARE_WAIT_QUEUE_HEAD(vt_event_waitqueue);

/**
 *	vt_event_post
 *	@event: the event that occurred
 *	@old: old console
 *	@new: new console
 *
 *	Post an VT event to interested VT handlers
 */

__unsafe static int vt_event_post_walk(unsigned int event, unsigned int old,
				     unsigned int new)
{
	struct list_head *pos, *head;
	int wake = 0;

	head = &vt_events;

	list_for_each(pos, head) {
		struct vt_event_wait *ve = list_entry(pos,
						struct vt_event_wait, list);
		if (!(ve->event.event & event))
			continue;
		ve->event.event = event;
		/* kernel view is consoles 0..n-1, user space view is
		   console 1..n with 0 meaning current, so we must bias */
		ve->event.oldev = old + 1;
		ve->event.newev = new + 1;
		wake = 1;
		ve->done = 1;
	}
	return wake;
}

void vt_event_post(unsigned int event, unsigned int old, unsigned int new)
{
	unsigned long flags;
	int wake;

	spin_lock_irqsave(&vt_event_lock, flags);
	wake = vt_event_post_walk(event, old, new);
	spin_unlock_irqrestore(&vt_event_lock, flags);
	if (wake)
		wake_up_interruptible(&vt_event_waitqueue);
}

static void __vt_event_queue(struct vt_event_wait *vw)
{
	unsigned long flags;
	/* Prepare the event */
	INIT_LIST_HEAD(&vw->list);
	vw->done = 0;
	/* Queue our event */
	spin_lock_irqsave(&vt_event_lock, flags);
	list_add(&vw->list, &vt_events);
	spin_unlock_irqrestore(&vt_event_lock, flags);
}

static void __vt_event_wait(struct vt_event_wait *vw)
{
	/* Wait for it to pass */
	wait_event_interruptible(vt_event_waitqueue, vw->done);
}

static void __vt_event_dequeue(struct vt_event_wait *vw)
{
	unsigned long flags;

	/* Dequeue it */
	spin_lock_irqsave(&vt_event_lock, flags);
	list_del(&vw->list);
	spin_unlock_irqrestore(&vt_event_lock, flags);
}

/**
 *	vt_event_wait		-	wait for an event
 *	@vw: our event
 *
 *	Waits for an event to occur which completes our vt_event_wait
 *	structure. On return the structure has wv->done set to 1 for success
 *	or 0 if some event such as a signal ended the wait.
 */

static void vt_event_wait(struct vt_event_wait *vw)
{
	__vt_event_queue(vw);
	__vt_event_wait(vw);
	__vt_event_dequeue(vw);
}

/**
 *	vt_event_wait_ioctl	-	event ioctl handler
 *	@event: argument to ioctl (the event)
 *
 *	Implement the VT_WAITEVENT ioctl using the VT event interface
 */

static int vt_event_wait_ioctl(struct vt_event __user *event)
{
	struct vt_event_wait vw;

	if (copy_from_user(&vw.event, event, sizeof(struct vt_event)))
		return -EFAULT;
	/* Highest supported event for now */
	if (vw.event.event & ~VT_MAX_EVENT)
		return -EINVAL;

	vt_event_wait(&vw);
	/* If it occurred report it */
	if (vw.done) {
		if (copy_to_user(event, &vw.event, sizeof(struct vt_event)))
			return -EFAULT;
		return 0;
	}
	return -EINTR;
}

__unsafe static __always_inline int
vt_waitevent_arg(unsigned long arg)
{
	return vt_event_wait_ioctl(vt_forge(struct vt_event __user *, arg));
}

/**
 *	vt_waitactive	-	active console wait
 *	@n: new console
 *
 *	Helper for event waits. Used to implement the legacy
 *	event waiting ioctls in terms of events
 */

int vt_waitactive(int n)
{
	struct vt_event_wait vw;
	do {
		vw.event.event = VT_EVENT_SWITCH;
		__vt_event_queue(&vw);
		if (n == fg_console + 1) {
			__vt_event_dequeue(&vw);
			break;
		}
		__vt_event_wait(&vw);
		__vt_event_dequeue(&vw);
		if (vw.done == 0)
			return -EINTR;
	} while (vw.event.newev != n);
	return 0;
}

/*
 * these are the valid i/o ports we're allowed to change. they map all the
 * video ports
 */
#define GPFIRST 0x3b4
#define GPLAST 0x3df
#define GPNUM (GPLAST - GPFIRST + 1)

/*
 * currently, setting the mode from KD_TEXT to KD_GRAPHICS doesn't do a whole
 * lot. i'm not sure if it should do any restoration of modes or what...
 *
 * XXX It should at least call into the driver, fbdev's definitely need to
 * restore their engine state. --BenH
 *
 * Called with the console lock held.
 */
static int vt_kdsetmode(struct vc_data *vc, unsigned long mode)
{
	switch (mode) {
	case KD_GRAPHICS:
		break;
	case KD_TEXT0:
	case KD_TEXT1:
		mode = KD_TEXT;
		fallthrough;
	case KD_TEXT:
		break;
	default:
		return -EINVAL;
	}

	if (vc->vc_mode == mode)
		return 0;

	vc->vc_mode = mode;
	if (vc->vc_num != fg_console)
		return 0;

	/* explicitly blank/unblank the screen if switching modes */
	if (mode == KD_TEXT)
		do_unblank_screen(1);
	else
		do_blank_screen(1);

	return 0;
}

__unsafe static inline struct vc_data *vt_tty_vc(struct tty_struct *tty)
{
	return __unsafe_forge_single(struct vc_data *, tty->driver_data);
}

static int vt_k_ioctl(struct tty_struct *tty, unsigned int cmd,
		unsigned long arg, bool perm)
{
	struct vc_data *vc = vt_tty_vc(tty);
	unsigned int console = vc->vc_num;
	int ret;

	switch (cmd) {
	case KIOCSOUND:
		if (!perm)
			return -EPERM;
		/*
		 * The use of PIT_TICK_RATE is historic, it used to be
		 * the platform-dependent CLOCK_TICK_RATE between 2.6.12
		 * and 2.6.36, which was a minor but unfortunate ABI
		 * change. kd_mksound is locked by the input layer.
		 */
		if (arg)
			arg = PIT_TICK_RATE / arg;
		kd_mksound(arg, 0);
		break;

	case KDMKTONE:
		if (!perm)
			return -EPERM;
	{
		unsigned int ticks, count;

		/*
		 * Generate the tone for the appropriate number of ticks.
		 * If the time is zero, turn off sound ourselves.
		 */
		ticks = msecs_to_jiffies((arg >> 16) & 0xffff);
		count = ticks ? (arg & 0xffff) : 0;
		if (count)
			count = PIT_TICK_RATE / count;
		kd_mksound(count, ticks);
		break;
	}

	case KDGKBTYPE:
		/*
		 * this is naïve.
		 */
		return vt_put_user_char_arg(KB_101, arg);

		/*
		 * These cannot be implemented on any machine that implements
		 * ioperm() in user level (such as Alpha PCs) or not at all.
		 *
		 * XXX: you should never use these, just call ioperm directly..
		 */
#ifdef CONFIG_X86
	case KDADDIO:
	case KDDELIO:
		/*
		 * KDADDIO and KDDELIO may be able to add ports beyond what
		 * we reject here, but to be safe...
		 *
		 * These are locked internally via sys_ioperm
		 */
		if (arg < GPFIRST || arg > GPLAST)
			return -EINVAL;

		return ksys_ioperm(arg, 1, (cmd == KDADDIO)) ? -ENXIO : 0;

	case KDENABIO:
	case KDDISABIO:
		return ksys_ioperm(GPFIRST, GPNUM,
				  (cmd == KDENABIO)) ? -ENXIO : 0;
#endif

	/* Linux m68k/i386 interface for setting the keyboard delay/repeat rate */

	case KDKBDREP:
	{
		struct kbd_repeat kbrep;

		if (!capable(CAP_SYS_TTY_CONFIG))
			return -EPERM;

		if (vt_copy_from_user_arg(&kbrep, arg, sizeof(struct kbd_repeat)))
			return -EFAULT;

		ret = kbd_rate(&kbrep);
		if (ret)
			return ret;
		if (vt_copy_to_user_arg(arg, &kbrep, sizeof(struct kbd_repeat)))
			return -EFAULT;
		break;
	}

	case KDSETMODE: {
		if (!perm)
			return -EPERM;

		console_lock();
		ret = vt_kdsetmode(vc, arg);
		console_unlock();
		return ret;
	}
	case KDGETMODE:
		return vt_put_user_int_arg(vc->vc_mode, arg);

	case KDMAPDISP:
	case KDUNMAPDISP:
		/*
		 * these work like a combination of mmap and KDENABIO.
		 * this could be easily finished.
		 */
		return -EINVAL;

	case KDSKBMODE:
		if (!perm)
			return -EPERM;
		ret = vt_do_kdskbmode(console, arg);
		if (ret)
			return ret;
		tty_ldisc_flush(tty);
		break;

	case KDGKBMODE:
		return vt_put_user_int_arg(vt_do_kdgkbmode(console), arg);

	/* this could be folded into KDSKBMODE, but for compatibility
	   reasons it is not so easy to fold KDGKBMETA into KDGKBMODE */
	case KDSKBMETA:
		if (!perm)
			return -EPERM;
		return vt_do_kdskbmeta(console, arg);

	case KDGKBMETA:
		/* FIXME: should review whether this is worth locking */
		return vt_put_user_int_arg(vt_do_kdgkbmeta(console), arg);

	case KDGETKEYCODE:
	case KDSETKEYCODE:
		if(!capable(CAP_SYS_TTY_CONFIG))
			perm = 0;
		return vt_do_kbkeycode_arg(cmd, arg, perm);

	case KDGKBENT:
	case KDSKBENT:
		return vt_do_kdsk_arg(cmd, arg, perm, console);

	case KDGKBSENT:
	case KDSKBSENT:
		return vt_do_kdgkb_arg(cmd, arg, perm);

	/* Diacritical processing. Handled in keyboard.c as it has
	   to operate on the keyboard locks and structures */
	case KDGKBDIACR:
	case KDGKBDIACRUC:
	case KDSKBDIACR:
	case KDSKBDIACRUC:
		return vt_do_diacrit_arg(cmd, arg, perm);

	/* the ioctls below read/set the flags usually shown in the leds */
	/* don't use them - they will go away without warning */
	case KDGKBLED:
	case KDSKBLED:
	case KDGETLED:
	case KDSETLED:
		return vt_do_kdskled(console, cmd, arg, perm);

	/*
	 * A process can indicate its willingness to accept signals
	 * generated by pressing an appropriate key combination.
	 * Thus, one can have a daemon that e.g. spawns a new console
	 * upon a keypress and then changes to it.
	 * See also the kbrequest field of inittab(5).
	 */
	case KDSIGACCEPT:
		if (!perm || !capable(CAP_KILL))
			return -EPERM;
		if (!valid_signal(arg) || arg < 1 || arg == SIGKILL)
			return -EINVAL;

		spin_lock_irq(&vt_spawn_con.lock);
		vt_set_spawn_con(arg);
		spin_unlock_irq(&vt_spawn_con.lock);
		break;

	case KDFONTOP: {
		struct console_font_op op;

		if (vt_copy_font_op_from_user(&op, arg))
			return -EFAULT;
		if (!perm && op.op != KD_FONT_OP_GET)
			return -EPERM;
		ret = con_font_op(vc, &op);
		if (ret)
			return ret;
		if (vt_copy_font_op_to_user(arg, &op))
			return -EFAULT;
		break;
	}

	default:
		return -ENOIOCTLCMD;
	}

	return 0;
}

static int vt_io_ioctl(struct vc_data *vc, unsigned int cmd, unsigned long arg,
		bool perm)
{
	switch (cmd) {
	case PIO_CMAP:
		if (!perm)
			return -EPERM;
		return vt_con_set_cmap_arg(arg);

	case GIO_CMAP:
		return vt_con_get_cmap_arg(arg);

	case PIO_SCRNMAP:
		if (!perm)
			return -EPERM;
		return vt_con_set_trans_old_arg(arg);

	case GIO_SCRNMAP:
		return vt_con_get_trans_old_arg(arg);

	case PIO_UNISCRNMAP:
		if (!perm)
			return -EPERM;
		return vt_con_set_trans_new_arg(arg);

	case GIO_UNISCRNMAP:
		return vt_con_get_trans_new_arg(arg);

	case PIO_UNIMAPCLR:
		if (!perm)
			return -EPERM;
		con_clear_unimap(vc);
		break;

	case PIO_UNIMAP:
	case GIO_UNIMAP:
		return vt_do_unimap_arg(cmd, arg, perm, vc);

	default:
		return -ENOIOCTLCMD;
	}

	return 0;
}

static int vt_reldisp(struct vc_data *vc, unsigned int swtch)
{
	int newvt, ret;

	if (vc->vt_mode.mode != VT_PROCESS)
		return -EINVAL;

	/* Switched-to response */
	if (vc->vt_newvt < 0) {
		 /* If it's just an ACK, ignore it */
		return swtch == VT_ACKACQ ? 0 : -EINVAL;
	}

	/* Switching-from response */
	if (swtch == 0) {
		/* Switch disallowed, so forget we were trying to do it. */
		vc->vt_newvt = -1;
		return 0;
	}

	/* The current vt has been released, so complete the switch. */
	newvt = vc->vt_newvt;
	vc->vt_newvt = -1;
	ret = vc_allocate(newvt);
	if (ret)
		return ret;

	/*
	 * When we actually do the console switch, make sure we are atomic with
	 * respect to other console switches..
	 */
	{
		struct vc_data *__safec_nullable new_vc;

		__unsafe { new_vc = vc_cons[newvt].d; }
		if (!new_vc)
			return -ENXIO;
		complete_change_console(new_vc);
	}

	return 0;
}

static int vt_setactivate(struct vt_setactivate __user *sa)
{
	struct vt_setactivate vsa;
	struct vc_data *__safec_nullable nvc;
	int ret;

	if (copy_from_user(&vsa, sa, sizeof(vsa)))
		return -EFAULT;
	if (vsa.console == 0 || vsa.console > MAX_NR_CONSOLES)
		return -ENXIO;
	if (vsa.mode.mode != VT_AUTO && vsa.mode.mode != VT_PROCESS)
		return -EINVAL;

	vsa.console--;
	vsa.console = vt_nospec(vsa.console, MAX_NR_CONSOLES);
	console_lock();
	ret = vc_allocate(vsa.console);
	if (ret) {
		console_unlock();
		return ret;
	}

	/*
	 * This is safe providing we don't drop the console sem between
	 * vc_allocate and finishing referencing nvc.
	 */
	__unsafe { nvc = vc_cons[vsa.console].d; }
	if (!nvc) {
		console_unlock();
		return -ENXIO;
	}
	vt_setactivate_vc(nvc, &vsa.mode);
	console_unlock();

	/* Commence switch and lock */
	/* Review set_console locks */
	set_console(vsa.console);

	return 0;
}

__unsafe static __always_inline int vt_setactivate_arg(unsigned long arg)
{
	return vt_setactivate(vt_forge(struct vt_setactivate __user *, arg));
}

/* deallocate a single console, if possible (leave 0) */
static int vt_disallocate(unsigned int vc_num)
{
	struct vc_data *_Unchecked __safec_nullable vc = NULL;

	console_lock();
	if (vt_busy(vc_num)) {
		console_unlock();
		return -EBUSY;
	}
	if (vc_num)
		vc = vt_vc_deallocate(vc_num);
	console_unlock();

	if (vc && vc_num >= MIN_NR_CONSOLES)
		vt_tty_port_put_vc(vc);

	return 0;
}

__unsafe static __always_inline void
vt_disallocate_all_body(void)
{
	struct vc_data *vc[MAX_NR_CONSOLES];
	int i;

	console_lock();
	for (i = 1; i < MAX_NR_CONSOLES; i++)
		if (!vt_busy(i))
			vc[i] = vc_deallocate(i);
		else
			vc[i] = NULL;
	console_unlock();

	for (i = 1; i < MAX_NR_CONSOLES; i++)
		if (vc[i] && i >= MIN_NR_CONSOLES)
			tty_port_put(&vc[i]->port);
}

/* deallocate all unused consoles, but leave 0 */
static void vt_disallocate_all(void)
{
	vt_disallocate_all_body();
}

static int vt_resizex(struct vc_data *vc, struct vt_consize __user *cs)
{
	struct vt_consize v;
	int i;

	if (copy_from_user(&v, cs, sizeof(struct vt_consize)))
		return -EFAULT;

	/* FIXME: Should check the copies properly */
	if (!v.v_vlin)
		v.v_vlin = vc->vc_scan_lines;

	if (v.v_clin) {
		int rows = v.v_vlin / v.v_clin;
		if (v.v_rows != rows) {
			if (v.v_rows) /* Parameters don't add up */
				return -EINVAL;
			v.v_rows = rows;
		}
	}

	if (v.v_vcol && v.v_ccol) {
		int cols = v.v_vcol / v.v_ccol;
		if (v.v_cols != cols) {
			if (v.v_cols)
				return -EINVAL;
			v.v_cols = cols;
		}
	}

	if (v.v_clin > 32)
		return -EINVAL;

	for (i = 0; i < MAX_NR_CONSOLES; i++) {
		struct vc_data *__safec_nullable vcp;

		__unsafe { vcp = vc_cons[i].d; }
		if (!vcp)
			continue;
		console_lock();
		__unsafe { vcp = vc_cons[i].d; }
		if (vcp) {
			int ret = vt_resizex_vc(vcp, &v);

			if (ret) {
				console_unlock();
				return ret;
			}
		}
		console_unlock();
	}

	return 0;
}

__unsafe static __always_inline int vt_resizex_arg(struct vc_data *vc, unsigned long arg)
{
	return vt_resizex(vc, vt_forge(struct vt_consize __user *, arg));
}

/*
 * We handle the console-specific ioctl's here.  We allow the
 * capability to modify any console, not just the fg_console.
 */
int vt_ioctl(struct tty_struct *tty,
	     unsigned int cmd, unsigned long arg)
{
	struct vc_data *vc;
	int i, perm;
	int ret;

	/*
	 * To have permissions to do most of the vt ioctls, we either have
	 * to be the owner of the tty, or have CAP_SYS_TTY_CONFIG.
	 */
	perm = 0;
	if (vt_is_current_tty(tty) || capable(CAP_SYS_TTY_CONFIG))
		perm = 1;

	ret = vt_k_ioctl(tty, cmd, arg, perm);
	if (ret != -ENOIOCTLCMD)
		return ret;

	vc = vt_tty_vc(tty);
	ret = vt_io_ioctl(vc, cmd, arg, perm);
	if (ret != -ENOIOCTLCMD)
		return ret;

	switch (cmd) {
	case TIOCLINUX:
		return tioclinux(tty, arg);
	case VT_SETMODE:
	{
		struct vt_mode tmp;

		if (!perm)
			return -EPERM;
		if (vt_copy_from_user_arg(&tmp, arg, sizeof(struct vt_mode)))
			return -EFAULT;
		if (tmp.mode != VT_AUTO && tmp.mode != VT_PROCESS)
			return -EINVAL;

		console_lock();
		vt_setactivate_vc(vc, &tmp);
		/* no switch is required -- saw@shade.msu.ru */
		vc->vt_newvt = -1;
		console_unlock();
		break;
	}

	case VT_GETMODE:
	{
		struct vt_mode tmp;
		int rc;

		console_lock();
		memcpy(&tmp, &vc->vt_mode, sizeof(struct vt_mode));
		console_unlock();

		rc = vt_copy_to_user_arg(arg, &tmp, sizeof(struct vt_mode));
		if (rc)
			return -EFAULT;
		break;
	}

	/*
	 * Returns global vt state. Note that VT 0 is always open, since
	 * it's an alias for the current VT, and people can't use it here.
	 * We cannot return state for more than 16 VTs, since v_state is short.
	 */
	case VT_GETSTATE:
	{
		unsigned short state, mask;

		if (vt_put_stat_active_arg(arg, fg_console + 1))
			return -EFAULT;

		state = 1;	/* /dev/tty0 is always open */
		console_lock(); /* required by vt_in_use() */
		for (i = 0, mask = 2; i < MAX_NR_CONSOLES && mask; ++i, mask <<= 1)
			if (vt_in_use(i))
				state |= mask;
		console_unlock();
		return vt_put_stat_state_arg(arg, state);
	}

	/*
	 * Returns the first available (non-opened) console.
	 */
	case VT_OPENQRY:
		console_lock(); /* required by vt_in_use() */
		for (i = 0; i < MAX_NR_CONSOLES; ++i)
			if (!vt_in_use(i))
				break;
		console_unlock();
		i = i < MAX_NR_CONSOLES ? (i+1) : -1;
		return vt_put_user_int_arg(i, arg);

	/*
	 * ioctl(fd, VT_ACTIVATE, num) will cause us to switch to vt # num,
	 * with num >= 1 (switches to vt 0, our console, are not allowed, just
	 * to preserve sanity).
	 */
	case VT_ACTIVATE:
		if (!perm)
			return -EPERM;
		if (arg == 0 || arg > MAX_NR_CONSOLES)
			return -ENXIO;

		arg--;
		arg = vt_nospec(arg, MAX_NR_CONSOLES);
		console_lock();
		ret = vc_allocate(arg);
		console_unlock();
		if (ret)
			return ret;
		set_console(arg);
		break;

	case VT_SETACTIVATE:
		if (!perm)
			return -EPERM;

		return vt_setactivate_arg(arg);

	/*
	 * wait until the specified VT has been activated
	 */
	case VT_WAITACTIVE:
		if (!perm)
			return -EPERM;
		if (arg == 0 || arg > MAX_NR_CONSOLES)
			return -ENXIO;
		return vt_waitactive(arg);

	/*
	 * If a vt is under process control, the kernel will not switch to it
	 * immediately, but postpone the operation until the process calls this
	 * ioctl, allowing the switch to complete.
	 *
	 * According to the X sources this is the behavior:
	 *	0:	pending switch-from not OK
	 *	1:	pending switch-from OK
	 *	2:	completed switch-to OK
	 */
	case VT_RELDISP:
	{
		if (!perm)
			return -EPERM;

		console_lock();
		ret = vt_reldisp(vc, arg);
		console_unlock();
		return ret;
	}

	 /*
	  * Disallocate memory associated to VT (but leave VT1)
	  */
	 case VT_DISALLOCATE:
		if (arg > MAX_NR_CONSOLES)
			return -ENXIO;

		if (arg == 0) {
			vt_disallocate_all();
			break;
		}

		arg = vt_nospec(arg - 1, MAX_NR_CONSOLES);
		return vt_disallocate(arg);

	case VT_RESIZE:
	{
		struct vc_data *__safec_nullable vcp;
		ushort ll, cc;

		if (!perm)
			return -EPERM;
		if (vt_get_sizes_arg(arg, &ll, &cc))
			return -EFAULT;

		console_lock();
		for (i = 0; i < MAX_NR_CONSOLES; i++) {
			__unsafe { vcp = vc_cons[i].d; }

			if (vcp) {
				/* FIXME: review v tty lock */
				ret = __vc_resize(vcp, cc, ll, true);
				if (ret) {
					console_unlock();
					return ret;
				}
			}
		}
		console_unlock();
		break;
	}

	case VT_RESIZEX:
		if (!perm)
			return -EPERM;

		return vt_resizex_arg(vc, arg);

	case VT_LOCKSWITCH:
		if (!capable(CAP_SYS_TTY_CONFIG))
			return -EPERM;
		vt_dont_switch = true;
		break;
	case VT_UNLOCKSWITCH:
		if (!capable(CAP_SYS_TTY_CONFIG))
			return -EPERM;
		vt_dont_switch = false;
		break;
	case VT_GETHIFONTMASK:
		return vt_put_user_ushort_arg(vc->vc_hi_font_mask, arg);
	case VT_WAITEVENT:
		return vt_waitevent_arg(arg);

	case VT_GETCONSIZECSRPOS:
	{
		struct vt_consizecsrpos concsr;

		console_lock();
		concsr.con_cols = vc->vc_cols;
		concsr.con_rows = vc->vc_rows;
		concsr.csr_col = vc->state.x;
		concsr.csr_row = vc->state.y;
		console_unlock();
		if (vt_copy_to_user_arg(arg, &concsr, sizeof(concsr)))
			return -EFAULT;
		return 0;
	}

	default:
		return -ENOIOCTLCMD;
	}

	return 0;
}

void reset_vc(struct vc_data *vc)
{
	vc->vc_mode = KD_TEXT;
	vt_reset_unicode(vc->vc_num);
	vc->vt_mode.mode = VT_AUTO;
	vc->vt_mode.waitv = 0;
	vc->vt_mode.relsig = 0;
	vc->vt_mode.acqsig = 0;
	vc->vt_mode.frsig = 0;
	vt_reset_vc_pid(vc);
	vc->vt_newvt = -1;
	reset_palette(vc);
}

void vc_SAK(struct work_struct *work)
{
	struct vc_data *__safec_nullable vc;
	struct tty_struct *__safec_nullable tty;

	console_lock();
	vc = vt_sak_vc(work);
	if (!vc) {
		console_unlock();
		return;
	}

	/* FIXME: review tty ref counting */
	tty = vt_vc_port_tty(vc);
	/* SAK should also work in all raw modes and reset them properly. */
	if (tty)
		__do_SAK(tty);
	reset_vc(vc);
	console_unlock();
}

#ifdef CONFIG_COMPAT

struct compat_console_font_op {
	compat_uint_t op;        /* operation code KD_FONT_OP_* */
	compat_uint_t flags;     /* KD_FONT_FLAG_* */
	compat_uint_t width, height;     /* font size */
	compat_uint_t charcount;
	compat_caddr_t data;    /* font data with height fixed to 32 */
};

static inline int
compat_kdfontop_ioctl(struct compat_console_font_op __user *fontop,
			 int perm, struct console_font_op *op, struct vc_data *vc)
{
	int i;

	if (copy_from_user(op, fontop, sizeof(struct compat_console_font_op)))
		return -EFAULT;
	if (!perm && op->op != KD_FONT_OP_GET)
		return -EPERM;
	op->data = compat_ptr(((struct compat_console_font_op *)op)->data);
	i = con_font_op(vc, op);
	if (i)
		return i;
	((struct compat_console_font_op *)op)->data = (unsigned long)op->data;
	if (copy_to_user(fontop, op, sizeof(struct compat_console_font_op)))
		return -EFAULT;
	return 0;
}

struct compat_unimapdesc {
	unsigned short entry_ct;
	compat_caddr_t entries;
};

static inline int
compat_unimap_ioctl(unsigned int cmd, struct compat_unimapdesc __user *user_ud,
			 int perm, struct vc_data *vc)
{
	struct compat_unimapdesc tmp;
	struct unipair __user *tmp_entries;

	if (copy_from_user(&tmp, user_ud, sizeof tmp))
		return -EFAULT;
	tmp_entries = compat_ptr(tmp.entries);
	switch (cmd) {
	case PIO_UNIMAP:
		if (!perm)
			return -EPERM;
		return con_set_unimap(vc, tmp.entry_ct, tmp_entries);
	case GIO_UNIMAP:
		if (!perm && fg_console != vc->vc_num)
			return -EPERM;
		return con_get_unimap(vc, tmp.entry_ct, &(user_ud->entry_ct), tmp_entries);
	}
	return 0;
}

long vt_compat_ioctl(struct tty_struct *tty,
	     unsigned int cmd, unsigned long arg)
{
	struct vc_data *vc = tty->driver_data;
	struct console_font_op op;	/* used in multiple places here */
	void __user *up = compat_ptr(arg);
	int perm;

	/*
	 * To have permissions to do most of the vt ioctls, we either have
	 * to be the owner of the tty, or have CAP_SYS_TTY_CONFIG.
	 */
	perm = 0;
	if (vt_is_current_tty(tty) || capable(CAP_SYS_TTY_CONFIG))
		perm = 1;

	switch (cmd) {
	/*
	 * these need special handlers for incompatible data structures
	 */

	case KDFONTOP:
		return compat_kdfontop_ioctl(up, perm, &op, vc);

	case PIO_UNIMAP:
	case GIO_UNIMAP:
		return compat_unimap_ioctl(cmd, up, perm, vc);

	/*
	 * all these treat 'arg' as an integer
	 */
	case KIOCSOUND:
	case KDMKTONE:
#ifdef CONFIG_X86
	case KDADDIO:
	case KDDELIO:
#endif
	case KDSETMODE:
	case KDMAPDISP:
	case KDUNMAPDISP:
	case KDSKBMODE:
	case KDSKBMETA:
	case KDSKBLED:
	case KDSETLED:
	case KDSIGACCEPT:
	case VT_ACTIVATE:
	case VT_WAITACTIVE:
	case VT_RELDISP:
	case VT_DISALLOCATE:
		return vt_ioctl(tty, cmd, arg);

	/*
	 * the rest has a compatible data structure behind arg,
	 * but we have to convert it to a proper 64 bit pointer.
	 */
	default:
		return vt_ioctl(tty, cmd, (unsigned long)up);
	}
}


#endif /* CONFIG_COMPAT */


/*
 * Performs the back end of a vt switch. Called under the console
 * semaphore.
 */
static void complete_change_console(struct vc_data *vc)
{
	unsigned char old_vc_mode;
	int old = fg_console;

	last_console = fg_console;

	/*
	 * If we're switching, we could be going from KD_GRAPHICS to
	 * KD_TEXT mode or vice versa, which means we need to blank or
	 * unblank the screen later.
	 */
	{
		struct vc_data *__safec_nullable fg_vc;

		__unsafe { fg_vc = vc_cons[fg_console].d; }
		old_vc_mode = fg_vc ? fg_vc->vc_mode : KD_TEXT;
	}
	switch_screen(vc);

	/*
	 * This can't appear below a successful kill_pid().  If it did,
	 * then the *blank_screen operation could occur while X, having
	 * received acqsig, is waking up on another processor.  This
	 * condition can lead to overlapping accesses to the VGA range
	 * and the framebuffer (causing system lockups).
	 *
	 * To account for this we duplicate this code below only if the
	 * controlling process is gone and we've called reset_vc.
	 */
	if (old_vc_mode != vc->vc_mode) {
		if (vc->vc_mode == KD_TEXT)
			do_unblank_screen(1);
		else
			do_blank_screen(1);
	}

	/*
	 * If this new console is under process control, send it a signal
	 * telling it that it has acquired. Also check if it has died and
	 * clean up (similar to logic employed in change_console())
	 */
	if (vc->vt_mode.mode == VT_PROCESS) {
		bool dead;

		/*
		 * Send the signal as privileged - kill_pid() will
		 * tell us if the process has gone or something else
		 * is awry
		 */
		__unsafe {
			dead = !vc->vt_pid ||
			       kill_pid(vc->vt_pid, vc->vt_mode.acqsig, 1) != 0;
		}
		if (dead) {
		/*
		 * The controlling process has died, so we revert back to
		 * normal operation. In this case, we'll also change back
		 * to KD_TEXT mode. I'm not sure if this is strictly correct
		 * but it saves the agony when the X server dies and the screen
		 * remains blanked due to KD_GRAPHICS! It would be nice to do
		 * this outside of VT_PROCESS but there is no single process
		 * to account for and tracking tty count may be undesirable.
		 */
			reset_vc(vc);

			if (old_vc_mode != vc->vc_mode) {
				if (vc->vc_mode == KD_TEXT)
					do_unblank_screen(1);
				else
					do_blank_screen(1);
			}
		}
	}

	/*
	 * Wake anyone waiting for their VT to activate
	 */
	vt_event_post(VT_EVENT_SWITCH, old, vc->vc_num);
	return;
}

/*
 * Performs the front-end of a vt switch
 */
void change_console(struct vc_data *new_vc)
{
	struct vc_data *__safec_nullable vc;

	if (!new_vc || new_vc->vc_num == fg_console || vt_dont_switch)
		return;

	/*
	 * If this vt is in process mode, then we need to handshake with
	 * that process before switching. Essentially, we store where that
	 * vt wants to switch to and wait for it to tell us when it's done
	 * (via VT_RELDISP ioctl).
	 *
	 * We also check to see if the controlling process still exists.
	 * If it doesn't, we reset this vt to auto mode and continue.
	 * This is a cheap way to track process control. The worst thing
	 * that can happen is: we send a signal to a process, it dies, and
	 * the switch gets "lost" waiting for a response; hopefully, the
	 * user will try again, we'll detect the process is gone (unless
	 * the user waits just the right amount of time :-) and revert the
	 * vt to auto control.
	 */
	__unsafe { vc = vc_cons[fg_console].d; }
	if (!vc) {
		complete_change_console(new_vc);
		return;
	}
	if (vc->vt_mode.mode == VT_PROCESS) {
		/*
		 * Send the signal as privileged - kill_pid() will
		 * tell us if the process has gone or something else
		 * is awry.
		 *
		 * We need to set vt_newvt *before* sending the signal or we
		 * have a race.
		 */
		if (vt_change_console_sig(vc, new_vc->vc_num) != 0) {
			/*
			 * The controlling process has died, so we revert back to
			 * normal operation. In this case, we'll also change back
			 * to KD_TEXT mode. I'm not sure if this is strictly correct
			 * but it saves the agony when the X server dies and the screen
			 * remains blanked due to KD_GRAPHICS! It would be nice to do
			 * this outside of VT_PROCESS but there is no single process
			 * to account for and tracking tty count may be undesirable.
			 */
			reset_vc(vc);
		} else {
			/*
			 * It worked. Mark the vt to switch to and
			 * return. The process needs to send us a
			 * VT_RELDISP ioctl to complete the switch.
			 */
			return;
		}

		/*
		 * Fall through to normal (VT_AUTO) handling of the switch...
		 */
	}

	/*
	 * Ignore all switches in KD_GRAPHICS+VT_AUTO mode
	 */
	if (vc->vc_mode == KD_GRAPHICS)
		return;

	complete_change_console(new_vc);
}

/* Perform a kernel triggered VT switch for suspend/resume */

__unsafe static int disable_vt_switch;

int vt_move_to_console(unsigned int vt, int alloc)
{
	int prev;

	console_lock();
	/* Graphics mode - up to X */
	if (disable_vt_switch) {
		console_unlock();
		return 0;
	}

	prev = fg_console;

	if (alloc && vc_allocate(vt)) {
		/*
		 * We can't have a free VC for now. Too bad, we don't want to mess the
		 * screen for now.
		 */
		console_unlock();
		return -ENOSPC;
	}

	if (set_console(vt)) {
		/*
		 * We're unable to switch to the SUSPEND_CONSOLE. Let the calling function
		 * know so it can decide what to do.
		 */
		console_unlock();
		return -EIO;
	}
	console_unlock();
	if (vt_waitactive(vt + 1)) {
		pr_debug("Suspend: Can't switch VCs.");
		return -EINTR;
	}
	return prev;
}

/*
 * Normally during a suspend, we allocate a new console and switch to it.
 * When we resume, we switch back to the original console.  This switch
 * can be slow, so on systems where the framebuffer can handle restoration
 * of video registers anyways, there's little point in doing the console
 * switch.  This function allows you to disable it by passing it '0'.
 */
void pm_set_vt_switch(int do_switch)
{
	console_lock();
	disable_vt_switch = !do_switch;
	console_unlock();
}
EXPORT_SYMBOL(pm_set_vt_switch);
