// SPDX-License-Identifier: GPL-2.0
#include <linux/types.h>
#include <linux/errno.h>
#include <linux/kmod.h>
#include <linux/sched.h>
#include <linux/interrupt.h>
#include <linux/tty.h>
#include <linux/tty_driver.h>
#include <linux/file.h>
#include <linux/mm.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/poll.h>
#include <linux/proc_fs.h>
#include <linux/module.h>
#include <linux/device.h>
#include <linux/wait.h>
#include <linux/bitops.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/ratelimit.h>
#include "tty.h"

#undef LDISC_DEBUG_HANGUP

#ifdef LDISC_DEBUG_HANGUP
#define tty_ldisc_debug(tty, f, args...)	tty_debug(tty, f, ##args)
#else
#define tty_ldisc_debug(tty, f, args...)
#endif

/* lockdep nested classes for tty->ldisc_sem */
enum {
	LDISC_SEM_NORMAL,
	LDISC_SEM_OTHER,
};


/*
 *	This guards the refcounted line discipline lists. The lock
 *	must be taken with irqs off because there are hangup path
 *	callers who will do ldisc lookups and cannot sleep.
 */

#ifdef __SAFE_C__
__unsafe static raw_spinlock_t tty_ldiscs_lock =
	__RAW_SPIN_LOCK_INITIALIZER(tty_ldiscs_lock);
#else
static DEFINE_RAW_SPINLOCK(tty_ldiscs_lock);
#endif
/* Line disc dispatch table */
struct tty_ldiscs_table {
	const struct tty_ldisc_ops *_Unchecked __safec_nullable ops[NR_LDISCS];
};
__unsafe static struct tty_ldiscs_table tty_ldiscs_tbl;

#ifdef __SAFE_C__
__unsafe static __always_inline const struct tty_ldisc_ops *_Static
ldops_err_ptr(long err)
{
	return ERR_PTR(err);
}

static __always_inline const struct tty_ldisc_ops *_Static __safec_nullable
tty_ldiscs_get(int disc)
{
	__unsafe { return tty_ldiscs_tbl.ops[disc]; }
}

static __always_inline void
tty_ldiscs_set(int disc, const struct tty_ldisc_ops *__safec_nullable ops)
{
	__unsafe { tty_ldiscs_tbl.ops[disc] = ops; }
}

__unsafe static __always_inline bool
tty_ldisc_try_module_get(const struct tty_ldisc_ops *ldops)
{
	return try_module_get(ldops->owner);
}

__unsafe static __always_inline void
tty_ldisc_module_put(const struct tty_ldisc_ops *ldops)
{
	module_put(ldops->owner);
}

__unsafe static __always_inline void
tty_ldisc_request_module(int disc)
{
	request_module("tty-ldisc-%d", disc);
}

__unsafe static __always_inline bool
ldops_is_err(const struct tty_ldisc_ops *ldops)
{
	return IS_ERR(ldops);
}

__unsafe static __always_inline long
ldops_ptr_err(const struct tty_ldisc_ops *ldops)
{
	return PTR_ERR(ldops);
}

__unsafe static __always_inline struct tty_ldisc *
tty_ldisc_err_ptr(struct tty_struct *tty, long err)
{
	return ERR_PTR(err);
}

__unsafe static __always_inline struct tty_ldisc *
tty_ldisc_alloc(struct tty_struct *tty, const struct tty_ldisc_ops *ldops)
{
	struct tty_ldisc *ld = kmalloc_obj(struct tty_ldisc, GFP_KERNEL | __GFP_NOFAIL);

	ld->ops = ldops;
	ld->tty = tty;
	return ld;
}

__unsafe static __always_inline void
tty_ldisc_kfree(struct tty_ldisc *ld)
{
	kfree(ld);
}

static __always_inline int
tty_ldisc_attach(struct tty_struct *tty, const struct tty_ldisc_ops *ldops)
{
	__unsafe { tty->ldisc = tty_ldisc_alloc(tty, ldops); }
	return 0;
}

__unsafe static __always_inline void
tty_ldisc_drop_cur(struct tty_struct *tty)
{
	if (tty->ldisc) {
		tty_ldisc_module_put(tty->ldisc->ops);
		kfree(tty->ldisc);
		tty->ldisc = NULL;
	}
}

__unsafe static __always_inline void
tty_ldisc_kfree_cur(struct tty_struct *tty)
{
	kfree(tty->ldisc);
	tty->ldisc = NULL;
}

__unsafe static __always_inline void
tty_ldisc_seq_print(struct seq_file *m, const struct tty_ldisc_ops *ldops, void *v)
{
	int i = *(loff_t *)v;

	seq_printf(m, "%-10s %2d\n", ldops->name ? ldops->name : "???", i);
}

__unsafe static __always_inline int
tty_ldisc_seq_idx(void *v)
{
	return *(loff_t *)v;
}

static __always_inline struct tty_ldisc *__safec_nullable
tty_get_ldisc_field(struct tty_struct *tty)
{
	__unsafe { return tty->ldisc; }
}

static __always_inline struct tty_struct *
tty_ldisc_tty_field(struct tty_ldisc *ld)
{
	__unsafe { return ld->tty; }
}

static __always_inline bool tty_has_ldisc(const struct tty_struct *tty)
{
	__unsafe { return tty->ldisc != NULL; }
}

static __always_inline const struct tty_ldisc_ops *_Static __safec_nullable
tty_ldisc_cur_ops(const struct tty_struct *tty)
{
	__unsafe { return tty->ldisc ? tty->ldisc->ops : NULL; }
}

static __always_inline int tty_ldisc_cur_num(const struct tty_struct *tty)
{
	__unsafe { return tty->ldisc ? tty->ldisc->ops->num : -1; }
}

__unsafe static __always_inline int
tty_ldisc_ops_open_cur(struct tty_struct *tty)
{
	return tty->ldisc->ops->open ? tty->ldisc->ops->open(tty) : 0;
}

__unsafe static __always_inline void
tty_ldisc_ops_close_cur(struct tty_struct *tty)
{
	if (tty->ldisc->ops->close)
		tty->ldisc->ops->close(tty);
}

static __always_inline int
tty_ldisc_driver_ok(struct tty_struct *tty, int disc)
{
	__unsafe {
		return tty->ops->ldisc_ok ? tty->ops->ldisc_ok(tty, disc) : 0;
	}
}

static __always_inline void
tty_ldisc_driver_set(struct tty_struct *tty)
{
	bool has_cb;

	__unsafe { has_cb = tty->ops->set_ldisc != NULL; }
	if (has_cb) {
		down_read(&tty->termios_rwsem);
		__unsafe { tty->ops->set_ldisc(tty); }
		up_read(&tty->termios_rwsem);
	}
}

static __always_inline void
tty_ldisc_clear_disc_data(struct tty_struct *tty)
{
	__unsafe { tty->disc_data = NULL; }
}

static __always_inline struct tty_port *__safec_nullable
tty_ldisc_port(struct tty_struct *tty)
{
	__unsafe { return tty->port; }
}

static __always_inline void
tty_ldisc_copy_init_termios(struct tty_struct *tty)
{
	__unsafe { tty->termios = tty->driver->init_termios; }
}

__unsafe static __always_inline void
tty_ldisc_bug_on(bool cond)
{
	BUG_ON(cond);
}

__unsafe static __always_inline void
tty_ldisc_hangup_ops_cur(struct tty_struct *tty, struct tty_ldisc *ld)
{
	if (ld->ops->flush_buffer)
		ld->ops->flush_buffer(tty);
	tty_driver_flush_buffer(tty);
	if (test_bit(TTY_DO_WRITE_WAKEUP, &tty->flags) &&
	    ld->ops->write_wakeup)
		ld->ops->write_wakeup(tty);
	if (ld->ops->hangup)
		ld->ops->hangup(tty);
}

__unsafe static __always_inline void
tty_ldisc_hangup_cur(struct tty_struct *tty)
{
	struct tty_ldisc *ld = tty_ldisc_ref(tty);

	if (ld != NULL) {
		tty_ldisc_hangup_ops_cur(tty, ld);
		tty_ldisc_deref(ld);
	}
}

__unsafe static __always_inline void
tty_ldisc_flush_cur(struct tty_struct *tty)
{
	struct tty_ldisc *ld = tty_ldisc_ref(tty);

	tty_buffer_flush(tty, ld);
	if (ld)
		tty_ldisc_deref(ld);
}

__unsafe static __always_inline void
tty_ldisc_wake_poll(struct tty_struct *tty)
{
	__wake_up(&tty->write_wait, TASK_INTERRUPTIBLE, 1,
		  __unsafe_forge_single(void *, (__force unsigned long)EPOLLOUT));
	__wake_up(&tty->read_wait, TASK_INTERRUPTIBLE, 1,
		  __unsafe_forge_single(void *, (__force unsigned long)EPOLLIN));
}

static __always_inline bool
tty_ldisc_reset_termios_needed(struct tty_struct *tty)
{
	__unsafe { return tty->driver->flags & TTY_DRIVER_RESET_TERMIOS; }
}

static __always_inline struct tty_struct *__safec_nullable
tty_ldisc_link(struct tty_struct *tty)
{
	__unsafe { return tty->link; }
}

__unsafe static __always_inline struct tty_ldisc *
tty_ldisc_ret_nonnull(struct tty_ldisc *__safec_nullable ld)
{
	return __unsafe_forge_single(struct tty_ldisc *, ld);
}
#else
static inline const struct tty_ldisc_ops *__safec_nullable
tty_ldiscs_get(int disc)
{
	return tty_ldiscs_tbl.ops[disc];
}

static inline void
tty_ldiscs_set(int disc, const struct tty_ldisc_ops *__safec_nullable ops)
{
	tty_ldiscs_tbl.ops[disc] = ops;
}
#endif

/**
 * tty_register_ldisc	-	install a line discipline
 * @new_ldisc: pointer to the ldisc object
 *
 * Installs a new line discipline into the kernel. The discipline is set up as
 * unreferenced and then made available to the kernel from this point onwards.
 *
 * Locking: takes %tty_ldiscs_lock to guard against ldisc races
 */
int tty_register_ldisc(const struct tty_ldisc_ops *new_ldisc)
{
	unsigned long flags;

	if (new_ldisc->num < N_TTY || new_ldisc->num >= NR_LDISCS)
		return -EINVAL;

	raw_spin_lock_irqsave(&tty_ldiscs_lock, flags);
	tty_ldiscs_set(new_ldisc->num, new_ldisc);
	raw_spin_unlock_irqrestore(&tty_ldiscs_lock, flags);

	return 0;
}
EXPORT_SYMBOL(tty_register_ldisc);

/**
 * tty_unregister_ldisc	-	unload a line discipline
 * @ldisc: ldisc number
 *
 * Remove a line discipline from the kernel providing it is not currently in
 * use.
 *
 * Locking: takes %tty_ldiscs_lock to guard against ldisc races
 */

void tty_unregister_ldisc(const struct tty_ldisc_ops *ldisc)
{
	unsigned long flags;

	raw_spin_lock_irqsave(&tty_ldiscs_lock, flags);
	tty_ldiscs_set(ldisc->num, NULL);
	raw_spin_unlock_irqrestore(&tty_ldiscs_lock, flags);
}
EXPORT_SYMBOL(tty_unregister_ldisc);

#ifdef __SAFE_C__
static const struct tty_ldisc_ops *_Static get_ldops(int disc)
#else
static const struct tty_ldisc_ops *get_ldops(int disc)
#endif
{
	unsigned long flags;
#ifdef __SAFE_C__
	const struct tty_ldisc_ops *_Static __safec_nullable ldops;
	const struct tty_ldisc_ops *_Static ret;

	raw_spin_lock_irqsave(&tty_ldiscs_lock, flags);
	ret = ldops_err_ptr(-EINVAL);
	ldops = tty_ldiscs_get(disc);
	if (ldops) {
		ret = ldops_err_ptr(-EAGAIN);
		if (tty_ldisc_try_module_get(ldops))
			ret = ldops;
	}
	raw_spin_unlock_irqrestore(&tty_ldiscs_lock, flags);
	return ret;
#else
	const struct tty_ldisc_ops *ldops, *ret;

	raw_spin_lock_irqsave(&tty_ldiscs_lock, flags);
	ret = ERR_PTR(-EINVAL);
	ldops = tty_ldiscs_get(disc);
	if (ldops) {
		ret = ERR_PTR(-EAGAIN);
		if (try_module_get(ldops->owner))
			ret = ldops;
	}
	raw_spin_unlock_irqrestore(&tty_ldiscs_lock, flags);
	return ret;
#endif
}

static void put_ldops(const struct tty_ldisc_ops *ldops)
{
	unsigned long flags;

	raw_spin_lock_irqsave(&tty_ldiscs_lock, flags);
#ifdef __SAFE_C__
	tty_ldisc_module_put(ldops);
#else
	module_put(ldops->owner);
#endif
	raw_spin_unlock_irqrestore(&tty_ldiscs_lock, flags);
}

__unsafe int tty_ldisc_autoload = IS_BUILTIN(CONFIG_LDISC_AUTOLOAD);

#ifdef __SAFE_C__
static const struct tty_ldisc_ops *_Static
tty_ldisc_get_ldops(int disc)
{
	const struct tty_ldisc_ops *_Static ldops;

	if (disc < N_TTY || disc >= NR_LDISCS)
		return ldops_err_ptr(-EINVAL);

	ldops = get_ldops(disc);
	if (ldops_is_err(ldops)) {
		if (!capable(CAP_SYS_MODULE) && !tty_ldisc_autoload)
			return ldops_err_ptr(-EPERM);
		tty_ldisc_request_module(disc);
		ldops = get_ldops(disc);
	}
	return ldops;
}
#endif

/**
 * tty_ldisc_get	-	take a reference to an ldisc
 * @tty: tty device
 * @disc: ldisc number
 *
 * Takes a reference to a line discipline. Deals with refcounts and module
 * locking counts. If the discipline is not available, its module loaded, if
 * possible.
 *
 * Returns:
 * * -%EINVAL if the discipline index is not [%N_TTY .. %NR_LDISCS] or if the
 *   discipline is not registered
 * * -%EAGAIN if request_module() failed to load or register the discipline
 * * -%ENOMEM if allocation failure
 * * Otherwise, returns a pointer to the discipline and bumps the ref count
 *
 * Locking: takes %tty_ldiscs_lock to guard against ldisc races
 */
static struct tty_ldisc *tty_ldisc_get(struct tty_struct *tty, int disc)
{
	const struct tty_ldisc_ops *ldops;

#ifdef __SAFE_C__
	ldops = tty_ldisc_get_ldops(disc);
	if (ldops_is_err(ldops))
		return tty_ldisc_err_ptr(tty, ldops_ptr_err(ldops));

	return tty_ldisc_alloc(tty, ldops);
#else
	struct tty_ldisc *ld;

	if (disc < N_TTY || disc >= NR_LDISCS)
		return ERR_PTR(-EINVAL);

	/*
	 * Get the ldisc ops - we may need to request them to be loaded
	 * dynamically and try again.
	 */
	ldops = get_ldops(disc);
	if (IS_ERR(ldops)) {
		if (!capable(CAP_SYS_MODULE) && !tty_ldisc_autoload)
			return ERR_PTR(-EPERM);
		request_module("tty-ldisc-%d", disc);
		ldops = get_ldops(disc);
		if (IS_ERR(ldops))
			return ERR_CAST(ldops);
	}

	/*
	 * There is no way to handle allocation failure of only 16 bytes.
	 * Let's simplify error handling and save more memory.
	 */
	ld = kmalloc_obj(struct tty_ldisc, GFP_KERNEL | __GFP_NOFAIL);
	ld->ops = ldops;
	ld->tty = tty;

	return ld;
#endif
}

/**
 * tty_ldisc_put	-	release the ldisc
 * @ld: lisdsc to release
 *
 * Complement of tty_ldisc_get().
 */
static void tty_ldisc_put(struct tty_ldisc *ld)
{
	if (WARN_ON_ONCE(!ld))
		return;

#ifdef __SAFE_C__
	__unsafe { put_ldops(ld->ops); }
	tty_ldisc_kfree(ld);
#else
	put_ldops(ld->ops);
	kfree(ld);
#endif
}

#ifdef __SAFE_C__
__unsafe static void *tty_ldiscs_seq_start(struct seq_file *m, loff_t *pos)
{
	return (*pos < NR_LDISCS) ? pos : NULL;
}

__unsafe static void *tty_ldiscs_seq_next(struct seq_file *m, void *v, loff_t *pos)
{
	(*pos)++;
	return (*pos < NR_LDISCS) ? pos : NULL;
}
#else
static void *tty_ldiscs_seq_start(struct seq_file *m, loff_t *pos)
{
	return (*pos < NR_LDISCS) ? pos : NULL;
}

static void *tty_ldiscs_seq_next(struct seq_file *m, void *v, loff_t *pos)
{
	(*pos)++;
	return (*pos < NR_LDISCS) ? pos : NULL;
}
#endif

static void tty_ldiscs_seq_stop(struct seq_file *m, void *v)
{
}

static int tty_ldiscs_seq_show(struct seq_file *m, void *v)
{
#ifdef __SAFE_C__
	int i = tty_ldisc_seq_idx(v);
	const struct tty_ldisc_ops *ldops = get_ldops(i);

	if (ldops_is_err(ldops))
		return 0;
	tty_ldisc_seq_print(m, ldops, v);
#else
	int i = *(loff_t *)v;
	const struct tty_ldisc_ops *ldops;

	ldops = get_ldops(i);
	if (IS_ERR(ldops))
		return 0;
	seq_printf(m, "%-10s %2d\n", ldops->name ? ldops->name : "???", i);
#endif
	put_ldops(ldops);
	return 0;
}

const struct seq_operations tty_ldiscs_seq_ops = {
	.start	= tty_ldiscs_seq_start,
	.next	= tty_ldiscs_seq_next,
	.stop	= tty_ldiscs_seq_stop,
	.show	= tty_ldiscs_seq_show,
};

/**
 * tty_ldisc_ref_wait	-	wait for the tty ldisc
 * @tty: tty device
 *
 * Dereference the line discipline for the terminal and take a reference to it.
 * If the line discipline is in flux then wait patiently until it changes.
 *
 * Returns: %NULL if the tty has been hungup and not re-opened with a new file
 * descriptor, otherwise valid ldisc reference
 *
 * Note 1: Must not be called from an IRQ/timer context. The caller must also
 * be careful not to hold other locks that will deadlock against a discipline
 * change, such as an existing ldisc reference (which we check for).
 *
 * Note 2: a file_operations routine (read/poll/write) should use this function
 * to wait for any ldisc lifetime events to finish.
 */
struct tty_ldisc *tty_ldisc_ref_wait(struct tty_struct *tty)
{
	struct tty_ldisc *__safec_nullable ld;

	ldsem_down_read(&tty->ldisc_sem, MAX_SCHEDULE_TIMEOUT);
#ifdef __SAFE_C__
	ld = tty_get_ldisc_field(tty);
	if (ld)
		return tty_ldisc_ret_nonnull(ld);
	ldsem_up_read(&tty->ldisc_sem);
	return tty_ldisc_err_ptr(tty, 0);
#else
	ld = tty->ldisc;
	if (!ld)
		ldsem_up_read(&tty->ldisc_sem);
	return ld;
#endif
}
EXPORT_SYMBOL_GPL(tty_ldisc_ref_wait);

/**
 * tty_ldisc_ref	-	get the tty ldisc
 * @tty: tty device
 *
 * Dereference the line discipline for the terminal and take a reference to it.
 * If the line discipline is in flux then return %NULL. Can be called from IRQ
 * and timer functions.
 */
struct tty_ldisc *tty_ldisc_ref(struct tty_struct *tty)
{
#ifdef __SAFE_C__
	if (ldsem_down_read_trylock(&tty->ldisc_sem)) {
		struct tty_ldisc *__safec_nullable ld = tty_get_ldisc_field(tty);

		if (ld)
			return tty_ldisc_ret_nonnull(ld);
		ldsem_up_read(&tty->ldisc_sem);
	}
	return tty_ldisc_err_ptr(tty, 0);
#else
	struct tty_ldisc *__safec_nullable ld = NULL;

	if (ldsem_down_read_trylock(&tty->ldisc_sem)) {
		ld = tty->ldisc;
		if (!ld)
			ldsem_up_read(&tty->ldisc_sem);
	}
	return ld;
#endif
}
EXPORT_SYMBOL_GPL(tty_ldisc_ref);

/**
 * tty_ldisc_deref	-	free a tty ldisc reference
 * @ld: reference to free up
 *
 * Undoes the effect of tty_ldisc_ref() or tty_ldisc_ref_wait(). May be called
 * in IRQ context.
 */
void tty_ldisc_deref(struct tty_ldisc *ld)
{
#ifdef __SAFE_C__
	struct tty_struct *tty = tty_ldisc_tty_field(ld);

	ldsem_up_read(&tty->ldisc_sem);
#else
	ldsem_up_read(&ld->tty->ldisc_sem);
#endif
}
EXPORT_SYMBOL_GPL(tty_ldisc_deref);


static inline int
__tty_ldisc_lock(struct tty_struct *tty, unsigned long timeout)
{
	return ldsem_down_write(&tty->ldisc_sem, timeout);
}

static inline int
__tty_ldisc_lock_nested(struct tty_struct *tty, unsigned long timeout)
{
	return ldsem_down_write_nested(&tty->ldisc_sem,
				       LDISC_SEM_OTHER, timeout);
}

static inline void __tty_ldisc_unlock(struct tty_struct *tty)
{
	ldsem_up_write(&tty->ldisc_sem);
}

int tty_ldisc_lock(struct tty_struct *tty, unsigned long timeout)
{
	int ret;

	/* Kindly asking blocked readers to release the read side */
	set_bit(TTY_LDISC_CHANGING, &tty->flags);
	wake_up_interruptible_all(&tty->read_wait);
	wake_up_interruptible_all(&tty->write_wait);

	ret = __tty_ldisc_lock(tty, timeout);
	if (!ret)
		return -EBUSY;
	set_bit(TTY_LDISC_HALTED, &tty->flags);
	return 0;
}

void tty_ldisc_unlock(struct tty_struct *tty)
{
	clear_bit(TTY_LDISC_HALTED, &tty->flags);
	/* Can be cleared here - ldisc_unlock will wake up writers firstly */
	clear_bit(TTY_LDISC_CHANGING, &tty->flags);
	__tty_ldisc_unlock(tty);
}

static int
tty_ldisc_lock_pair_timeout(struct tty_struct *tty,
			    struct tty_struct *__safec_nullable tty2,
			    unsigned long timeout)
{
	int ret;

	if (tty2 && tty < tty2) {
		ret = __tty_ldisc_lock(tty, timeout);
		if (ret) {
			ret = __tty_ldisc_lock_nested(tty2, timeout);
			if (!ret)
				__tty_ldisc_unlock(tty);
		}
	} else {
		/* if this is possible, it has lots of implications */
		WARN_ON_ONCE(tty == tty2);
		if (tty2 && tty != tty2) {
			ret = __tty_ldisc_lock(tty2, timeout);
			if (ret) {
				ret = __tty_ldisc_lock_nested(tty, timeout);
				if (!ret)
					__tty_ldisc_unlock(tty2);
			}
		} else
			ret = __tty_ldisc_lock(tty, timeout);
	}

	if (!ret)
		return -EBUSY;

	set_bit(TTY_LDISC_HALTED, &tty->flags);
	if (tty2)
		set_bit(TTY_LDISC_HALTED, &tty2->flags);
	return 0;
}

static void tty_ldisc_lock_pair(struct tty_struct *tty,
				struct tty_struct *__safec_nullable tty2)
{
	tty_ldisc_lock_pair_timeout(tty, tty2, MAX_SCHEDULE_TIMEOUT);
}

static void tty_ldisc_unlock_pair(struct tty_struct *tty,
				  struct tty_struct *__safec_nullable tty2)
{
	__tty_ldisc_unlock(tty);
	if (tty2)
		__tty_ldisc_unlock(tty2);
}

#ifdef __SAFE_C__
static __always_inline void tty_ldisc_lock_pair_tty(struct tty_struct *tty)
{
	struct tty_struct *__safec_nullable tty2;

	__unsafe { tty2 = tty->link; }
	tty_ldisc_lock_pair(tty, tty2);
}

static __always_inline void tty_ldisc_unlock_pair_tty(struct tty_struct *tty)
{
	struct tty_struct *__safec_nullable tty2;

	__unsafe { tty2 = tty->link; }
	tty_ldisc_unlock_pair(tty, tty2);
}
#endif

/**
 * tty_ldisc_flush		-	flush line discipline queue
 * @tty: tty to flush ldisc for
 *
 * Flush the line discipline queue (if any) and the tty flip buffers for this
 * @tty.
 */
void tty_ldisc_flush(struct tty_struct *tty)
{
#ifdef __SAFE_C__
	tty_ldisc_flush_cur(tty);
#else
	struct tty_ldisc *ld = tty_ldisc_ref(tty);

	tty_buffer_flush(tty, ld);
	if (ld)
		tty_ldisc_deref(ld);
#endif
}
EXPORT_SYMBOL_GPL(tty_ldisc_flush);

/**
 * tty_set_termios_ldisc	-	set ldisc field
 * @tty: tty structure
 * @disc: line discipline number
 *
 * This is probably overkill for real world processors but they are not on hot
 * paths so a little discipline won't do any harm.
 *
 * The line discipline-related tty_struct fields are reset to prevent the ldisc
 * driver from re-using stale information for the new ldisc instance.
 *
 * Locking: takes termios_rwsem
 */
static void tty_set_termios_ldisc(struct tty_struct *tty, int disc)
{
	down_write(&tty->termios_rwsem);
	tty->termios.c_line = disc;
	up_write(&tty->termios_rwsem);

#ifdef __SAFE_C__
	tty_ldisc_clear_disc_data(tty);
#else
	tty->disc_data = NULL;
#endif
	tty->receive_room = 0;
}

/**
 * tty_ldisc_open		-	open a line discipline
 * @tty: tty we are opening the ldisc on
 * @ld: discipline to open
 *
 * A helper opening method. Also a convenient debugging and check point.
 *
 * Locking: always called with BTM already held.
 */
#ifdef __SAFE_C__
static int tty_ldisc_open_cur(struct tty_struct *tty)
{
	int ret;

	WARN_ON(test_and_set_bit(TTY_LDISC_OPEN, &tty->flags));
	ret = tty_ldisc_ops_open_cur(tty);
	if (ret)
		clear_bit(TTY_LDISC_OPEN, &tty->flags);

	tty_ldisc_debug(tty, "%p: opened\n", tty_get_ldisc_field(tty));
	return ret;
}

static void tty_ldisc_close_cur(struct tty_struct *tty)
{
	lockdep_assert_held_write(&tty->ldisc_sem);
	WARN_ON(!test_bit(TTY_LDISC_OPEN, &tty->flags));
	clear_bit(TTY_LDISC_OPEN, &tty->flags);
	tty_ldisc_ops_close_cur(tty);
	tty_ldisc_debug(tty, "%p: closed\n", tty_get_ldisc_field(tty));
}
#else
static int tty_ldisc_open(struct tty_struct *tty, struct tty_ldisc *ld)
{
	int ret;

	WARN_ON(test_and_set_bit(TTY_LDISC_OPEN, &tty->flags));
	ret = ld->ops->open ? ld->ops->open(tty) : 0;
	if (ret)
		clear_bit(TTY_LDISC_OPEN, &tty->flags);

	tty_ldisc_debug(tty, "%p: opened\n", ld);
	return ret;
}

/**
 * tty_ldisc_close		-	close a line discipline
 * @tty: tty we are opening the ldisc on
 * @ld: discipline to close
 *
 * A helper close method. Also a convenient debugging and check point.
 */
static void tty_ldisc_close(struct tty_struct *tty, struct tty_ldisc *ld)
{
	lockdep_assert_held_write(&tty->ldisc_sem);
	WARN_ON(!test_bit(TTY_LDISC_OPEN, &tty->flags));
	clear_bit(TTY_LDISC_OPEN, &tty->flags);
	if (ld->ops->close)
		ld->ops->close(tty);
	tty_ldisc_debug(tty, "%p: closed\n", ld);
}
#endif

/**
 * tty_ldisc_failto	-	helper for ldisc failback
 * @tty: tty to open the ldisc on
 * @ld: ldisc we are trying to fail back to
 *
 * Helper to try and recover a tty when switching back to the old ldisc fails
 * and we need something attached.
 */
static int tty_ldisc_failto(struct tty_struct *tty, int ld)
{
#ifdef __SAFE_C__
	const struct tty_ldisc_ops *_Static ldops = tty_ldisc_get_ldops(ld);
	int r;

	lockdep_assert_held_write(&tty->ldisc_sem);
	if (ldops_is_err(ldops))
		return ldops_ptr_err(ldops);
	tty_ldisc_attach(tty, ldops);
	tty_set_termios_ldisc(tty, ld);
	r = tty_ldisc_open_cur(tty);
	if (r < 0)
		tty_ldisc_drop_cur(tty);
	return r;
#else
	struct tty_ldisc *disc = tty_ldisc_get(tty, ld);
	int r;

	lockdep_assert_held_write(&tty->ldisc_sem);
	if (IS_ERR(disc))
		return PTR_ERR(disc);
	tty->ldisc = disc;
	tty_set_termios_ldisc(tty, ld);
	r = tty_ldisc_open(tty, disc);
	if (r < 0)
		tty_ldisc_put(disc);
	return r;
#endif
}

/**
 * tty_ldisc_restore	-	helper for tty ldisc change
 * @tty: tty to recover
 * @old: previous ldisc
 *
 * Restore the previous line discipline or %N_TTY when a line discipline change
 * fails due to an open error
 */
#ifdef __SAFE_C__
static void tty_ldisc_restore(struct tty_struct *tty, int old_num)
{
	/* There is an outstanding reference here so this is safe */
	if (tty_ldisc_failto(tty, old_num) < 0) {
		pr_warn("Falling back ldisc for %s.\n", tty_name(tty));
		/*
		 * The traditional behaviour is to fall back to N_TTY, we
		 * want to avoid falling back to N_NULL unless we have no
		 * choice to avoid the risk of breaking anything
		 */
		if (tty_ldisc_failto(tty, N_TTY) < 0 &&
		    tty_ldisc_failto(tty, N_NULL) < 0)
			panic("Couldn't open N_NULL ldisc for %s.",
			      tty_name(tty));
	}
}
#else
static void tty_ldisc_restore(struct tty_struct *tty, struct tty_ldisc *old)
{
	/* There is an outstanding reference here so this is safe */
	int old_num = old->ops->num;

	if (tty_ldisc_failto(tty, old_num) < 0) {
		const char *name = tty_name(tty);

		pr_warn("Falling back ldisc for %s.\n", name);
		/*
		 * The traditional behaviour is to fall back to N_TTY, we
		 * want to avoid falling back to N_NULL unless we have no
		 * choice to avoid the risk of breaking anything
		 */
		if (tty_ldisc_failto(tty, N_TTY) < 0 &&
		    tty_ldisc_failto(tty, N_NULL) < 0)
			panic("Couldn't open N_NULL ldisc for %s.", name);
	}
}
#endif

/**
 * tty_set_ldisc		-	set line discipline
 * @tty: the terminal to set
 * @disc: the line discipline number
 *
 * Set the discipline of a tty line. Must be called from a process context. The
 * ldisc change logic has to protect itself against any overlapping ldisc
 * change (including on the other end of pty pairs), the close of one side of a
 * tty/pty pair, and eventually hangup.
 */
int tty_set_ldisc(struct tty_struct *tty, int disc)
{
	int retval;
#ifdef __SAFE_C__
	const struct tty_ldisc_ops *_Static new_ldops;
	const struct tty_ldisc_ops *_Static __safec_nullable old_ldops;
	const struct tty_ldisc_ops *_Static drop_ops;
	struct tty_port *__safec_nullable port;
	int old_num, cur_num;

	new_ldops = tty_ldisc_get_ldops(disc);
	if (ldops_is_err(new_ldops))
		return ldops_ptr_err(new_ldops);

	drop_ops = new_ldops;
	tty_lock(tty);
	retval = tty_ldisc_lock(tty, 5 * HZ);
	if (retval)
		goto err;

	if (!tty_has_ldisc(tty)) {
		retval = -EIO;
		goto out;
	}

	old_num = tty_ldisc_cur_num(tty);
	/* Check the no-op case */
	if (old_num == disc)
		goto out;

	if (test_bit(TTY_HUPPED, &tty->flags)) {
		/* We were raced by hangup */
		retval = -EIO;
		goto out;
	}

	retval = tty_ldisc_driver_ok(tty, disc);
	if (retval)
		goto out;

	old_ldops = tty_ldisc_cur_ops(tty);

	/* Shutdown the old discipline. */
	tty_ldisc_close_cur(tty);
	tty_ldisc_kfree_cur(tty);

	/* Now set up the new line discipline. */
	tty_ldisc_attach(tty, new_ldops);
	tty_set_termios_ldisc(tty, disc);

	retval = tty_ldisc_open_cur(tty);
	if (retval < 0) {
		/* Back to the old one or N_TTY if we can't */
		tty_ldisc_drop_cur(tty);
		tty_ldisc_restore(tty, old_num);
	}

	cur_num = tty_ldisc_cur_num(tty);
	if (cur_num >= 0 && cur_num != old_num)
		tty_ldisc_driver_set(tty);

	drop_ops = old_ldops;
out:
	tty_ldisc_unlock(tty);

	/*
	 * Restart the work queue in case no characters kick it off. Safe if
	 * already running
	 */
	port = tty_ldisc_port(tty);
	if (port)
		tty_buffer_restart_work(port);
err:
	if (drop_ops)
		put_ldops(drop_ops);	/* drop the extra reference */
	tty_unlock(tty);
	return retval;
#else
	struct tty_ldisc *__safec_nullable old_ldisc, *new_ldisc;

	new_ldisc = tty_ldisc_get(tty, disc);
	if (IS_ERR(new_ldisc))
		return PTR_ERR(new_ldisc);

	tty_lock(tty);
	retval = tty_ldisc_lock(tty, 5 * HZ);
	if (retval)
		goto err;

	if (!tty->ldisc) {
		retval = -EIO;
		goto out;
	}

	/* Check the no-op case */
	if (tty->ldisc->ops->num == disc)
		goto out;

	if (test_bit(TTY_HUPPED, &tty->flags)) {
		/* We were raced by hangup */
		retval = -EIO;
		goto out;
	}

	if (tty->ops->ldisc_ok) {
		retval = tty->ops->ldisc_ok(tty, disc);
		if (retval)
			goto out;
	}

	old_ldisc = tty->ldisc;

	/* Shutdown the old discipline. */
	tty_ldisc_close(tty, old_ldisc);

	/* Now set up the new line discipline. */
	tty->ldisc = new_ldisc;
	tty_set_termios_ldisc(tty, disc);

	retval = tty_ldisc_open(tty, new_ldisc);
	if (retval < 0) {
		/* Back to the old one or N_TTY if we can't */
		tty_ldisc_put(new_ldisc);
		tty_ldisc_restore(tty, old_ldisc);
	}

	if (tty->ldisc->ops->num != old_ldisc->ops->num && tty->ops->set_ldisc) {
		down_read(&tty->termios_rwsem);
		tty->ops->set_ldisc(tty);
		up_read(&tty->termios_rwsem);
	}

	/*
	 * At this point we hold a reference to the new ldisc and a
	 * reference to the old ldisc, or we hold two references to
	 * the old ldisc (if it was restored as part of error cleanup
	 * above). In either case, releasing a single reference from
	 * the old ldisc is correct.
	 */
	new_ldisc = old_ldisc;
out:
	tty_ldisc_unlock(tty);

	/*
	 * Restart the work queue in case no characters kick it off. Safe if
	 * already running
	 */
	{
		struct tty_port *__safec_nullable port = tty->port;

		if (port)
			tty_buffer_restart_work(port);
	}
err:
	tty_ldisc_put(new_ldisc);	/* drop the extra reference */
	tty_unlock(tty);
	return retval;
#endif
}
EXPORT_SYMBOL_GPL(tty_set_ldisc);

/**
 * tty_ldisc_kill	-	teardown ldisc
 * @tty: tty being released
 *
 * Perform final close of the ldisc and reset @tty->ldisc
 */
static void tty_ldisc_kill(struct tty_struct *tty)
{
#ifdef __SAFE_C__
	lockdep_assert_held_write(&tty->ldisc_sem);
	if (!tty_has_ldisc(tty))
		return;
	tty_ldisc_close_cur(tty);
	tty_ldisc_drop_cur(tty);
#else
	lockdep_assert_held_write(&tty->ldisc_sem);
	if (!tty->ldisc)
		return;
	/*
	 * Now kill off the ldisc
	 */
	tty_ldisc_close(tty, tty->ldisc);
	tty_ldisc_put(tty->ldisc);
	/* Force an oops if we mess this up */
	tty->ldisc = NULL;
#endif
}

/**
 * tty_reset_termios	-	reset terminal state
 * @tty: tty to reset
 *
 * Restore a terminal to the driver default state.
 */
static void tty_reset_termios(struct tty_struct *tty)
{
	down_write(&tty->termios_rwsem);
#ifdef __SAFE_C__
	tty_ldisc_copy_init_termios(tty);
#else
	tty->termios = tty->driver->init_termios;
#endif
	tty->termios.c_ispeed = tty_termios_input_baud_rate(&tty->termios);
	tty->termios.c_ospeed = tty_termios_baud_rate(&tty->termios);
	up_write(&tty->termios_rwsem);
}


/**
 * tty_ldisc_reinit	-	reinitialise the tty ldisc
 * @tty: tty to reinit
 * @disc: line discipline to reinitialize
 *
 * Completely reinitialize the line discipline state, by closing the current
 * instance, if there is one, and opening a new instance. If an error occurs
 * opening the new non-%N_TTY instance, the instance is dropped and @tty->ldisc
 * reset to %NULL. The caller can then retry with %N_TTY instead.
 *
 * Returns: 0 if successful, otherwise error code < 0
 */
int tty_ldisc_reinit(struct tty_struct *tty, int disc)
{
#ifdef __SAFE_C__
	const struct tty_ldisc_ops *_Static ldops;
	int retval;

	lockdep_assert_held_write(&tty->ldisc_sem);
	ldops = tty_ldisc_get_ldops(disc);
	if (ldops_is_err(ldops)) {
		tty_ldisc_bug_on(disc == N_TTY);
		return ldops_ptr_err(ldops);
	}

	if (tty_has_ldisc(tty)) {
		tty_ldisc_close_cur(tty);
		tty_ldisc_drop_cur(tty);
	}

	/* switch the line discipline */
	tty_ldisc_attach(tty, ldops);
	tty_set_termios_ldisc(tty, disc);
	retval = tty_ldisc_open_cur(tty);
	if (retval)
		tty_ldisc_drop_cur(tty);
	return retval;
#else
	struct tty_ldisc *ld;
	int retval;

	lockdep_assert_held_write(&tty->ldisc_sem);
	ld = tty_ldisc_get(tty, disc);
	if (IS_ERR(ld)) {
		BUG_ON(disc == N_TTY);
		return PTR_ERR(ld);
	}

	if (tty->ldisc) {
		tty_ldisc_close(tty, tty->ldisc);
		tty_ldisc_put(tty->ldisc);
	}

	/* switch the line discipline */
	tty->ldisc = ld;
	tty_set_termios_ldisc(tty, disc);
	retval = tty_ldisc_open(tty, tty->ldisc);
	if (retval) {
		tty_ldisc_put(tty->ldisc);
		tty->ldisc = NULL;
	}
	return retval;
#endif
}

/**
 * tty_ldisc_hangup	-	hangup ldisc reset
 * @tty: tty being hung up
 * @reinit: whether to re-initialise the tty
 *
 * Some tty devices reset their termios when they receive a hangup event. In
 * that situation we must also switch back to %N_TTY properly before we reset
 * the termios data.
 *
 * Locking: We can take the ldisc mutex as the rest of the code is careful to
 * allow for this.
 *
 * In the pty pair case this occurs in the close() path of the tty itself so we
 * must be careful about locking rules.
 */
void tty_ldisc_hangup(struct tty_struct *tty, bool reinit)
{
#ifdef __SAFE_C__
	tty_ldisc_debug(tty, "%p: hangup\n", tty_get_ldisc_field(tty));

	tty_ldisc_hangup_cur(tty);

	tty_ldisc_wake_poll(tty);

	/*
	 * Shutdown the current line discipline, and reset it to
	 * N_TTY if need be.
	 *
	 * Avoid racing set_ldisc or tty_ldisc_release
	 */
	tty_ldisc_lock(tty, MAX_SCHEDULE_TIMEOUT);

	if (tty_ldisc_reset_termios_needed(tty))
		tty_reset_termios(tty);

	if (tty_has_ldisc(tty)) {
		if (reinit) {
			if (tty_ldisc_reinit(tty, tty->termios.c_line) < 0 &&
			    tty_ldisc_reinit(tty, N_TTY) < 0)
				WARN_ON(tty_ldisc_reinit(tty, N_NULL) < 0);
		} else
			tty_ldisc_kill(tty);
	}
	tty_ldisc_unlock(tty);
#else
	struct tty_ldisc *__safec_nullable ld;

	tty_ldisc_debug(tty, "%p: hangup\n", tty->ldisc);

	ld = tty_ldisc_ref(tty);
	if (ld != NULL) {
		if (ld->ops->flush_buffer)
			ld->ops->flush_buffer(tty);
		tty_driver_flush_buffer(tty);
		if ((test_bit(TTY_DO_WRITE_WAKEUP, &tty->flags)) &&
		    ld->ops->write_wakeup)
			ld->ops->write_wakeup(tty);
		if (ld->ops->hangup)
			ld->ops->hangup(tty);
		tty_ldisc_deref(ld);
	}

	wake_up_interruptible_poll(&tty->write_wait, EPOLLOUT);
	wake_up_interruptible_poll(&tty->read_wait, EPOLLIN);

	/*
	 * Shutdown the current line discipline, and reset it to
	 * N_TTY if need be.
	 *
	 * Avoid racing set_ldisc or tty_ldisc_release
	 */
	tty_ldisc_lock(tty, MAX_SCHEDULE_TIMEOUT);

	if (tty->driver->flags & TTY_DRIVER_RESET_TERMIOS)
		tty_reset_termios(tty);

	if (tty->ldisc) {
		if (reinit) {
			if (tty_ldisc_reinit(tty, tty->termios.c_line) < 0 &&
			    tty_ldisc_reinit(tty, N_TTY) < 0)
				WARN_ON(tty_ldisc_reinit(tty, N_NULL) < 0);
		} else
			tty_ldisc_kill(tty);
	}
	tty_ldisc_unlock(tty);
#endif
}

/**
 * tty_ldisc_setup	-	open line discipline
 * @tty: tty being shut down
 * @o_tty: pair tty for pty/tty pairs
 *
 * Called during the initial open of a tty/pty pair in order to set up the line
 * disciplines and bind them to the @tty. This has no locking issues as the
 * device isn't yet active.
 */
int tty_ldisc_setup(struct tty_struct *tty,
		    struct tty_struct *__safec_nullable o_tty)
{
#ifdef __SAFE_C__
	int retval;

	if (!tty_has_ldisc(tty))
		return -EINVAL;
	retval = tty_ldisc_open_cur(tty);
	if (retval)
		return retval;

	if (o_tty) {
		if (!tty_has_ldisc(o_tty)) {
			tty_ldisc_close_cur(tty);
			return -EINVAL;
		}
		retval = tty_ldisc_open_cur(o_tty);
		if (retval) {
			tty_ldisc_close_cur(tty);
			return retval;
		}
	}
#else
	int retval = tty_ldisc_open(tty, tty->ldisc);

	if (retval)
		return retval;

	if (o_tty) {
		/*
		 * Called without o_tty->ldisc_sem held, as o_tty has been
		 * just allocated and no one has a reference to it.
		 */
		retval = tty_ldisc_open(o_tty, o_tty->ldisc);
		if (retval) {
			tty_ldisc_close(tty, tty->ldisc);
			return retval;
		}
	}
#endif
	return 0;
}

/**
 * tty_ldisc_release	-	release line discipline
 * @tty: tty being shut down (or one end of pty pair)
 *
 * Called during the final close of a tty or a pty pair in order to shut down
 * the line discpline layer. On exit, each tty's ldisc is %NULL.
 */
void tty_ldisc_release(struct tty_struct *tty)
{
#ifdef __SAFE_C__
	struct tty_struct *__safec_nullable o_tty;

	tty_ldisc_lock_pair_tty(tty);
	tty_ldisc_kill(tty);
	o_tty = tty_ldisc_link(tty);
	if (o_tty)
		tty_ldisc_kill(o_tty);
	tty_ldisc_unlock_pair_tty(tty);
#else
	struct tty_struct *o_tty = tty->link;

	/*
	 * Shutdown this line discipline. As this is the final close,
	 * it does not race with the set_ldisc code path.
	 */

	tty_ldisc_lock_pair(tty, o_tty);
	tty_ldisc_kill(tty);
	if (o_tty)
		tty_ldisc_kill(o_tty);
	tty_ldisc_unlock_pair(tty, o_tty);
#endif

	/*
	 * And the memory resources remaining (buffers, termios) will be
	 * disposed of when the kref hits zero
	 */

	tty_ldisc_debug(tty, "released\n");
}

/**
 * tty_ldisc_init	-	ldisc setup for new tty
 * @tty: tty being allocated
 *
 * Set up the line discipline objects for a newly allocated tty. Note that the
 * tty structure is not completely set up when this call is made.
 */
int tty_ldisc_init(struct tty_struct *tty)
{
#ifdef __SAFE_C__
	const struct tty_ldisc_ops *_Static ldops = tty_ldisc_get_ldops(N_TTY);

	if (ldops_is_err(ldops))
		return ldops_ptr_err(ldops);
	tty_ldisc_attach(tty, ldops);
#else
	struct tty_ldisc *ld = tty_ldisc_get(tty, N_TTY);

	if (IS_ERR(ld))
		return PTR_ERR(ld);
	tty->ldisc = ld;
#endif
	return 0;
}

/**
 * tty_ldisc_deinit	-	ldisc cleanup for new tty
 * @tty: tty that was allocated recently
 *
 * The tty structure must not be completely set up (tty_ldisc_setup()) when
 * this call is made.
 */
void tty_ldisc_deinit(struct tty_struct *tty)
{
	/* no ldisc_sem, tty is being destroyed */
#ifdef __SAFE_C__
	tty_ldisc_drop_cur(tty);
#else
	if (tty->ldisc)
		tty_ldisc_put(tty->ldisc);
	tty->ldisc = NULL;
#endif
}
