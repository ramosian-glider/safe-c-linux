// SPDX-License-Identifier: GPL-2.0
/*
 * This file contains the procedures for the handling of select and poll
 *
 * Created for Linux based loosely upon Mathius Lattner's minix
 * patches by Peter MacDonald. Heavily edited by Linus.
 *
 *  4 February 1994
 *     COFF/ELF binary emulation. If the process has the STICKY_TIMEOUTS
 *     flag set in its personality we do *not* modify the given timeout
 *     parameter to reflect time remaining.
 *
 *  24 January 2000
 *     Changed sys_poll()/do_poll() to use PAGE_SIZE chunk-based allocation 
 *     of fds to overcome nfds < 16390 descriptors limit (Tigran Aivazian).
 */

#include <linux/compat.h>
#include <linux/kernel.h>
#include <linux/sched/signal.h>
#include <linux/sched/rt.h>
#include <linux/syscalls.h>
#include <linux/export.h>
#include <linux/slab.h>
#include <linux/poll.h>
#include <linux/personality.h> /* for STICKY_TIMEOUTS */
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/fs.h>
#include <linux/rcupdate.h>
#include <linux/hrtimer.h>
#include <linux/freezer.h>
#include <net/busy_poll.h>
#include <linux/vmalloc.h>

#include <linux/uaccess.h>

__unsafe static __always_inline void select_bug(void)
{
	BUG();
}

__unsafe static __always_inline int select_current_task_nice(void)
{
	return task_nice(current);
}

__unsafe static __always_inline u64 select_current_timer_slack_ns(void)
{
	return current->timer_slack_ns;
}

__unsafe static __always_inline unsigned int select_current_personality(void)
{
	return current->personality;
}

__unsafe static __always_inline int select_current_signal_pending(void)
{
	return signal_pending(current);
}

__unsafe static __always_inline void select_set_current_state(int state)
{
	set_current_state(state);
}

__unsafe static __always_inline void select_set_current_running(void)
{
	__set_current_state(TASK_RUNNING);
}

__unsafe static __always_inline int select_current_max_fds(void)
{
	return files_fdtable(current->files)->max_fds;
}


/*
 * Estimate expected accuracy in ns from a timeval.
 *
 * After quite a bit of churning around, we've settled on
 * a simple thing of taking 0.1% of the timeout as the
 * slack, with a cap of 100 msec.
 * "nice" tasks get a 0.5% slack instead.
 *
 * Consider this comment an open invitation to come up with even
 * better solutions..
 */

#define MAX_SLACK	(100 * NSEC_PER_MSEC)

static long __estimate_accuracy(struct timespec64 *tv)
{
	long slack;
	int divfactor = 1000;

	if (tv->tv_sec < 0)
		return 0;

	if (select_current_task_nice() > 0)
		divfactor = divfactor / 5;

	if (tv->tv_sec > MAX_SLACK / (NSEC_PER_SEC/divfactor))
		return MAX_SLACK;

	slack = tv->tv_nsec / divfactor;
	slack += tv->tv_sec * (NSEC_PER_SEC/divfactor);

	if (slack > MAX_SLACK)
		return MAX_SLACK;

	return slack;
}

u64 select_estimate_accuracy(struct timespec64 *tv)
{
	u64 ret;
	struct timespec64 now;
	u64 slack = select_current_timer_slack_ns();

	if (slack == 0)
		return 0;

	ktime_get_ts64(&now);
	now = timespec64_sub(*tv, now);
	ret = __estimate_accuracy(&now);
	if (ret < slack)
		return slack;
	return ret;
}



#ifdef __SAFE_C__
#define POLL_TABLE_ENTRIES \
	((PAGE_SIZE - sizeof(struct poll_table_page *) - \
	  sizeof(struct poll_table_entry *)) / sizeof(struct poll_table_entry))
#endif

struct poll_table_page {
	struct poll_table_page *__safec_nullable _Unchecked next;
#ifdef __SAFE_C__
	struct poll_table_entry *__unsafe_indexable _Unchecked entry;
	struct poll_table_entry entries[POLL_TABLE_ENTRIES];
#else
	struct poll_table_entry * entry;
	struct poll_table_entry entries[];
#endif
};

#define POLL_TABLE_FULL(table) \
	((unsigned long)((table)->entry+1) > PAGE_SIZE + (unsigned long)(table))

/*
 * Ok, Peter made a complicated, but straightforward multiple_wait() function.
 * I have rewritten this, taking some shortcuts: This code may not be easy to
 * follow, but it should be free of race-conditions, and it's practical. If you
 * understand what I'm doing here, then you understand how the linux
 * sleep/wakeup mechanism works.
 *
 * Two very simple procedures, poll_wait() and poll_freewait() make all the
 * work.  poll_wait() is an inline-function defined in <linux/poll.h>,
 * as all select/poll functions have to call it to add an entry to the
 * poll table.
 */
static void __pollwait(struct file *filp, wait_queue_head_t *wait_address,
		       poll_table *p);

__unsafe static __always_inline void
select_init_pwq_task(struct poll_wqueues *pwq)
{
	pwq->polling_task = current;
	pwq->table = NULL;
}

void poll_initwait(struct poll_wqueues *pwq)
{
	init_poll_funcptr(&pwq->pt, __pollwait);
	pwq->triggered = 0;
	pwq->error = 0;
	pwq->inline_index = 0;
	select_init_pwq_task(pwq);
}
EXPORT_SYMBOL(poll_initwait);

__unsafe static void free_poll_entry(struct poll_table_entry *entry)
{
	remove_wait_queue(entry->wait_address, &entry->wait);
	fput(entry->filp);
}

__unsafe static __always_inline struct poll_table_page *__safec_nullable
select_pwq_table(const struct poll_wqueues *pwq)
{
	return pwq->table;
}

__unsafe static __always_inline struct poll_table_page *__safec_nullable
select_free_poll_page(struct poll_table_page *p)
{
	struct poll_table_entry *__unsafe_indexable entry = p->entry;
	struct poll_table_page *__safec_nullable next = p->next;

	do {
		entry--;
		free_poll_entry(__unsafe_forge_single(
			struct poll_table_entry *, entry));
	} while (entry > p->entries);
	kfree(p);
	return next;
}

void poll_freewait(struct poll_wqueues *pwq)
{
	struct poll_table_page *__safec_nullable p = select_pwq_table(pwq);
	int i;

	for (i = 0; i < pwq->inline_index; i++)
		free_poll_entry(pwq->inline_entries + i);
#ifdef __SAFE_C__
	p = select_pwq_table(pwq);
#endif
	while (p)
		p = select_free_poll_page(p);
}
EXPORT_SYMBOL(poll_freewait);

__unsafe static struct poll_table_entry *__safec_nullable
select_poll_get_table_entry(struct poll_wqueues *p)
{
	struct poll_table_page *__safec_nullable table = p->table;

	if (!table || POLL_TABLE_FULL(table)) {
		struct poll_table_page *__safec_nullable new_table;

		new_table = kmalloc(PAGE_SIZE, GFP_KERNEL);
		if (!new_table) {
			p->error = -ENOMEM;
			return NULL;
		}
		new_table->entry = new_table->entries;
		new_table->next = table;
		p->table = new_table;
		table = new_table;
	}

	return __unsafe_forge_single(struct poll_table_entry *,
				     table->entry++);
}

static struct poll_table_entry *__safec_nullable poll_get_entry(struct poll_wqueues *p)
{
	if (p->inline_index < N_INLINE_POLL_ENTRIES)
		return p->inline_entries + p->inline_index++;

	return select_poll_get_table_entry(p);
}

__unsafe static __always_inline struct poll_wqueues *__safec_nullable
select_wait_pwq(wait_queue_entry_t *wait)
{
	return wait->private;
}

__unsafe static __always_inline struct task_struct *
select_pwq_task(const struct poll_wqueues *pwq)
{
	return pwq->polling_task;
}

static int __pollwake(wait_queue_entry_t *wait, unsigned mode, int sync, void *key)
{
#ifdef __SAFE_C__
	struct poll_wqueues *__safec_nullable __single pwq =
		select_wait_pwq(wait);
	wait_queue_entry_t dummy_wait;

	if (!pwq)
		return 0;
	INIT_LIST_HEAD(&dummy_wait.entry);
	init_waitqueue_entry(&dummy_wait, select_pwq_task(pwq));
#else
	struct poll_wqueues *pwq = wait->private;
	DECLARE_WAITQUEUE(dummy_wait, pwq->polling_task);
#endif

	/*
	 * Although this function is called under waitqueue lock, LOCK
	 * doesn't imply write barrier and the users expect write
	 * barrier semantics on wakeup functions.  The following
	 * smp_wmb() is equivalent to smp_wmb() in try_to_wake_up()
	 * and is paired with smp_store_mb() in poll_schedule_timeout.
	 */
	smp_wmb();
	WRITE_ONCE(pwq->triggered, 1);

	/*
	 * Perform the default wake up operation using a dummy
	 * waitqueue.
	 *
	 * TODO: This is hacky but there currently is no interface to
	 * pass in @sync.  @sync is scheduled to be removed and once
	 * that happens, wake_up_process() can be used directly.
	 */
	return default_wake_function(&dummy_wait, mode, sync, key);
}

__unsafe static __always_inline struct poll_table_entry *
select_wait_entry(wait_queue_entry_t *wait)
{
	return container_of(wait, struct poll_table_entry, wait);
}

__unsafe static __always_inline __poll_t select_key_to_poll(void *key)
{
	return key_to_poll(key);
}

__unsafe static __always_inline struct poll_wqueues *
select_pt_to_pwq(poll_table *p)
{
	return container_of(p, struct poll_wqueues, pt);
}

static int pollwake(wait_queue_entry_t *wait, unsigned mode, int sync, void *key)
{
	struct poll_table_entry *entry = select_wait_entry(wait);

	if (key && !(select_key_to_poll(key) & entry->key))
		return 0;
	return __pollwake(wait, mode, sync, key);
}

__unsafe static __always_inline void
select_entry_set_file(struct poll_table_entry *entry, struct file *filp,
		      wait_queue_head_t *wait_address)
{
	entry->filp = get_file(filp);
	entry->wait_address = wait_address;
}

__unsafe static __always_inline struct poll_table_entry *__safec_nullable
select_pollwait_entry(struct file *filp, wait_queue_head_t *wait_address,
		      poll_table *p)
{
	struct poll_wqueues *pwq = select_pt_to_pwq(p);
	struct poll_table_entry *entry = poll_get_entry(pwq);

	if (!entry)
		return NULL;
	select_entry_set_file(entry, filp, wait_address);
	entry->key = p->_key;
	init_waitqueue_func_entry(&entry->wait, pollwake);
	entry->wait.private = pwq;
	add_wait_queue(wait_address, &entry->wait);
	return entry;
}

/* Add a new entry */
static void __pollwait(struct file *filp, wait_queue_head_t *wait_address,
				poll_table *p)
{
	select_pollwait_entry(filp, wait_address, p);
}

static int poll_schedule_timeout(struct poll_wqueues *pwq, int state,
			  ktime_t *__safec_nullable expires, unsigned long slack)
{
	int rc = -EINTR;

	select_set_current_state(state);
	if (!READ_ONCE(pwq->triggered)) {
		__unsafe {
			rc = schedule_hrtimeout_range(expires, slack, HRTIMER_MODE_ABS);
		}
	}
	select_set_current_running();

	/*
	 * Prepare for the next iteration.
	 *
	 * The following smp_store_mb() serves two purposes.  First, it's
	 * the counterpart rmb of the wmb in pollwake() such that data
	 * written before wake up is always visible after wake up.
	 * Second, the full barrier guarantees that triggered clearing
	 * doesn't pass event check of the next iteration.  Note that
	 * this problem doesn't exist for the first iteration as
	 * add_wait_queue() has full barrier semantics.
	 */
	smp_store_mb(pwq->triggered, 0);

	return rc;
}

/**
 * poll_select_set_timeout - helper function to setup the timeout value
 * @to:		pointer to timespec64 variable for the final timeout
 * @sec:	seconds (from user space)
 * @nsec:	nanoseconds (from user space)
 *
 * Note, we do not use a timespec for the user space value here, That
 * way we can use the function for timeval and compat interfaces as well.
 *
 * Returns -EINVAL if sec/nsec are not normalized. Otherwise 0.
 */
int poll_select_set_timeout(struct timespec64 *to, time64_t sec, long nsec)
{
	struct timespec64 ts = {.tv_sec = sec, .tv_nsec = nsec};

	if (!timespec64_valid(&ts))
		return -EINVAL;

	/* Optimize for the zero timeout value here */
	if (!sec && !nsec) {
		to->tv_sec = to->tv_nsec = 0;
	} else {
		ktime_get_ts64(to);
		*to = timespec64_add_safe(*to, ts);
	}
	return 0;
}

enum poll_time_type {
	PT_TIMEVAL = 0,
	PT_OLD_TIMEVAL = 1,
	PT_TIMESPEC = 2,
	PT_OLD_TIMESPEC = 3,
};

__unsafe static __always_inline int
select_put_timespec64(const struct timespec64 *rts, void __user *p)
{
	return put_timespec64(rts, p);
}

static int poll_select_finish(struct timespec64 *end_time,
			      void __user *__safec_nullable p,
			      enum poll_time_type pt_type, int ret)
{
	struct timespec64 rts;

	restore_saved_sigmask_unless(ret == -ERESTARTNOHAND);

	if (!p)
		return ret;

	if (select_current_personality() & STICKY_TIMEOUTS)
		goto sticky;

	/* No update for zero timeout */
	if (!end_time->tv_sec && !end_time->tv_nsec)
		return ret;

	ktime_get_ts64(&rts);
	rts = timespec64_sub(*end_time, rts);
	if (rts.tv_sec < 0)
		rts.tv_sec = rts.tv_nsec = 0;


	switch (pt_type) {
	case PT_TIMEVAL:
		{
			struct __kernel_old_timeval rtv;

			if (sizeof(rtv) > sizeof(rtv.tv_sec) + sizeof(rtv.tv_usec))
				memset(&rtv, 0, sizeof(rtv));
			rtv.tv_sec = rts.tv_sec;
			rtv.tv_usec = rts.tv_nsec / NSEC_PER_USEC;
			if (!copy_to_user(p, &rtv, sizeof(rtv)))
				return ret;
		}
		break;
	case PT_OLD_TIMEVAL:
		{
			struct old_timeval32 rtv;

			rtv.tv_sec = rts.tv_sec;
			rtv.tv_usec = rts.tv_nsec / NSEC_PER_USEC;
			if (!copy_to_user(p, &rtv, sizeof(rtv)))
				return ret;
		}
		break;
	case PT_TIMESPEC:
		if (!select_put_timespec64(&rts, p))
			return ret;
		break;
	case PT_OLD_TIMESPEC:
		if (!put_old_timespec32(&rts, p))
			return ret;
		break;
	default:
		select_bug();
	}
	/*
	 * If an application puts its timeval in read-only memory, we
	 * don't want the Linux-specific update to the timeval to
	 * cause a fault after the select has completed
	 * successfully. However, because we're not updating the
	 * timeval, we can't restart the system call.
	 */

sticky:
	if (ret == -ERESTARTNOHAND)
		ret = -EINTR;
	return ret;
}

/*
 * Scalable version of the fd_set.
 */

typedef struct {
#ifdef __SAFE_C__
	size_t nr_longs;
	unsigned long *_Unchecked in;
	unsigned long *_Unchecked out;
	unsigned long *_Unchecked ex;
	unsigned long *_Unchecked res_in;
	unsigned long *_Unchecked res_out;
	unsigned long *_Unchecked res_ex;
#else
	unsigned long *in, *out, *ex;
	unsigned long *res_in, *res_out, *res_ex;
#endif
} fd_set_bits;

#ifdef __SAFE_C__
__unsafe static inline unsigned long *__bidi_indexable
__safec_fds_in(const fd_set_bits *fds)
{
	return __unsafe_forge_bidi_indexable(unsigned long *, fds->in,
					     fds->nr_longs * sizeof(unsigned long));
}

__unsafe static inline unsigned long *__bidi_indexable
__safec_fds_out(const fd_set_bits *fds)
{
	return __unsafe_forge_bidi_indexable(unsigned long *, fds->out,
					     fds->nr_longs * sizeof(unsigned long));
}

__unsafe static inline unsigned long *__bidi_indexable
__safec_fds_ex(const fd_set_bits *fds)
{
	return __unsafe_forge_bidi_indexable(unsigned long *, fds->ex,
					     fds->nr_longs * sizeof(unsigned long));
}

__unsafe static inline unsigned long *__bidi_indexable
__safec_fds_res_in(const fd_set_bits *fds)
{
	return __unsafe_forge_bidi_indexable(unsigned long *, fds->res_in,
					     fds->nr_longs * sizeof(unsigned long));
}

__unsafe static inline unsigned long *__bidi_indexable
__safec_fds_res_out(const fd_set_bits *fds)
{
	return __unsafe_forge_bidi_indexable(unsigned long *, fds->res_out,
					     fds->nr_longs * sizeof(unsigned long));
}

__unsafe static inline unsigned long *__bidi_indexable
__safec_fds_res_ex(const fd_set_bits *fds)
{
	return __unsafe_forge_bidi_indexable(unsigned long *, fds->res_ex,
					     fds->nr_longs * sizeof(unsigned long));
}
#else
#define __safec_fds_in(fds)		((fds)->in)
#define __safec_fds_out(fds)		((fds)->out)
#define __safec_fds_ex(fds)		((fds)->ex)
#define __safec_fds_res_in(fds)		((fds)->res_in)
#define __safec_fds_res_out(fds)	((fds)->res_out)
#define __safec_fds_res_ex(fds)		((fds)->res_ex)
#endif

/*
 * How many longwords for "nr" bits?
 */
#define FDS_BITPERLONG	(8*sizeof(long))
#define FDS_LONGS(nr)	(((nr)+FDS_BITPERLONG-1)/FDS_BITPERLONG)
#define FDS_BYTES(nr)	(FDS_LONGS(nr)*sizeof(long))

/*
 * Use "unsigned long" accesses to let user-mode fd_set's be long-aligned.
 */
static inline
int get_fd_set(unsigned long nr, void __user *__safec_nullable ufdset,
	       unsigned long *__safec_counted_by(FDS_LONGS(nr)) fdset)
{
	size_t bytes = FDS_BYTES(nr);
	if (ufdset)
		return copy_from_user(fdset, ufdset, bytes) ? -EFAULT : 0;

	memset(fdset, 0, bytes);
	return 0;
}

static inline unsigned long __must_check
set_fd_set(unsigned long nr, void __user *__safec_nullable ufdset,
	   unsigned long *__safec_counted_by(FDS_LONGS(nr)) fdset)
{
	if (ufdset)
		return __copy_to_user(ufdset, fdset, FDS_BYTES(nr));
	return 0;
}

static inline
void zero_fd_set(unsigned long nr,
		 unsigned long *__safec_counted_by(FDS_LONGS(nr)) fdset)
{
	memset(fdset, 0, FDS_BYTES(nr));
}

#define FDS_IN(fds, n)		(__safec_fds_in(fds) + n)
#define FDS_OUT(fds, n)		(__safec_fds_out(fds) + n)
#define FDS_EX(fds, n)		(__safec_fds_ex(fds) + n)

#define BITS(fds, n)	(*FDS_IN(fds, n)|*FDS_OUT(fds, n)|*FDS_EX(fds, n))

__unsafe static int max_select_fd(unsigned long n, fd_set_bits *fds)
{
	unsigned long *open_fds;
	unsigned long set;
	int max;
	struct fdtable *fdt;

	/* handle last in-complete long-word first */
	set = ~(~0UL << (n & (BITS_PER_LONG-1)));
	n /= BITS_PER_LONG;
	fdt = files_fdtable(current->files);
#ifdef __SAFE_C__
	open_fds = __unsafe_forge_bidi_indexable(unsigned long *,
		fdt->open_fds,
		(size_t)BITS_TO_LONGS(fdt->max_fds) * sizeof(unsigned long)) + n;
#else
	open_fds = fdt->open_fds + n;
#endif
	max = 0;
	if (set) {
		set &= BITS(fds, n);
		if (set) {
			if (!(set & ~*open_fds))
				goto get_max;
			return -EBADF;
		}
	}
	while (n) {
		open_fds--;
		n--;
		set = BITS(fds, n);
		if (!set)
			continue;
		if (set & ~*open_fds)
			return -EBADF;
		if (max)
			continue;
get_max:
		do {
			max++;
			set >>= 1;
		} while (set);
		max += n * BITS_PER_LONG;
	}

	return max;
}

#define POLLIN_SET (EPOLLRDNORM | EPOLLRDBAND | EPOLLIN | EPOLLHUP | EPOLLERR |\
			EPOLLNVAL)
#define POLLOUT_SET (EPOLLWRBAND | EPOLLWRNORM | EPOLLOUT | EPOLLERR |\
			 EPOLLNVAL)
#define POLLEX_SET (EPOLLPRI | EPOLLNVAL)

__unsafe static inline __poll_t select_poll_one(int fd, poll_table *wait, unsigned long in,
				unsigned long out, unsigned long bit,
				__poll_t ll_flag)
{
	CLASS(fd, f)(fd);

	if (fd_empty(f))
		return EPOLLNVAL;

	wait->_key = POLLEX_SET | ll_flag;
	if (in & bit)
		wait->_key |= POLLIN_SET;
	if (out & bit)
		wait->_key |= POLLOUT_SET;

	return vfs_poll(fd_file(f), wait);
}

static inline void poll_table_clear_qproc(poll_table *pt)
{
	pt->_qproc = NULL;
}

static noinline_for_stack int do_select(int n, fd_set_bits *fds, struct timespec64 *__safec_nullable end_time)
{
	ktime_t expire, *to = NULL;
	struct poll_wqueues table;
	poll_table *wait;
	int retval, i, timed_out = 0;
	u64 slack = 0;
	__poll_t busy_flag = net_busy_loop_on() ? POLL_BUSY_LOOP : 0;
	unsigned long busy_start = 0;

	rcu_read_lock();
	retval = max_select_fd(n, fds);
	rcu_read_unlock();

	if (retval < 0)
		return retval;
	n = retval;

	poll_initwait(&table);
	wait = &table.pt;
	if (end_time && !end_time->tv_sec && !end_time->tv_nsec) {
		poll_table_clear_qproc(&table.pt);
		timed_out = 1;
	}

	if (end_time && !timed_out)
		slack = select_estimate_accuracy(end_time);

	retval = 0;
	for (;;) {
		unsigned long *rinp, *routp, *rexp, *inp, *outp, *exp;
		bool can_busy_loop = false;

		inp = __safec_fds_in(fds); outp = __safec_fds_out(fds); exp = __safec_fds_ex(fds);
		rinp = __safec_fds_res_in(fds); routp = __safec_fds_res_out(fds); rexp = __safec_fds_res_ex(fds);

		for (i = 0; i < n; ++rinp, ++routp, ++rexp) {
			unsigned long in, out, ex, all_bits, bit = 1, j;
			unsigned long res_in = 0, res_out = 0, res_ex = 0;
			__poll_t mask;

			in = *inp++; out = *outp++; ex = *exp++;
			all_bits = in | out | ex;
			if (all_bits == 0) {
				i += BITS_PER_LONG;
				continue;
			}

			for (j = 0; j < BITS_PER_LONG; ++j, ++i, bit <<= 1) {
				if (i >= n)
					break;
				if (!(bit & all_bits))
					continue;
				mask = select_poll_one(i, &table.pt, in, out, bit,
						       busy_flag);
				if ((mask & POLLIN_SET) && (in & bit)) {
					res_in |= bit;
					retval++;
					poll_table_clear_qproc(&table.pt);
				}
				if ((mask & POLLOUT_SET) && (out & bit)) {
					res_out |= bit;
					retval++;
					poll_table_clear_qproc(&table.pt);
				}
				if ((mask & POLLEX_SET) && (ex & bit)) {
					res_ex |= bit;
					retval++;
					poll_table_clear_qproc(&table.pt);
				}
				/* got something, stop busy polling */
				if (retval) {
					can_busy_loop = false;
					busy_flag = 0;

				/*
				 * only remember a returned
				 * POLL_BUSY_LOOP if we asked for it
				 */
				} else if (busy_flag & mask)
					can_busy_loop = true;

			}
			if (res_in)
				*rinp = res_in;
			if (res_out)
				*routp = res_out;
			if (res_ex)
				*rexp = res_ex;
			cond_resched();
		}
		poll_table_clear_qproc(&table.pt);
		if (retval || timed_out || select_current_signal_pending())
			break;
		if (table.error) {
			retval = table.error;
			break;
		}

		/* only if found POLL_BUSY_LOOP sockets && not out of time */
		if (can_busy_loop && !need_resched()) {
			if (!busy_start) {
				busy_start = busy_loop_current_time();
				continue;
			}
			if (!busy_loop_timeout(busy_start))
				continue;
		}
		busy_flag = 0;

		/*
		 * If this is the first loop and we have a timeout
		 * given, then we convert to ktime_t and set the to
		 * pointer to the expiry value.
		 */
		if (end_time && !to) {
			expire = timespec64_to_ktime(*end_time);
			to = &expire;
		}

		if (!poll_schedule_timeout(&table, TASK_INTERRUPTIBLE,
					   to, slack))
			timed_out = 1;
	}

	poll_freewait(&table);

	return retval;
}

/*
 * We can actually return ERESTARTSYS instead of EINTR, but I'd
 * like to be certain this leads to no problems. So I return
 * EINTR just for safety.
 *
 * Update: ERESTARTSYS breaks at least the xview clock binary, so
 * I'm trying ERESTARTNOHAND which restart only when you want to.
 */
__unsafe static __always_inline void
select_init_fd_set_bits(fd_set_bits *fds, void *bits, unsigned long n, size_t size)
{
#ifdef __SAFE_C__
	size_t longs = FDS_LONGS(n);
	unsigned long base = (unsigned long)bits;

	*fds = (fd_set_bits){
		.nr_longs = longs,
		.in      = __unsafe_forge_bidi_indexable(unsigned long *, (void *)base, size),
		.out     = __unsafe_forge_bidi_indexable(unsigned long *, (void *)(base +   size), size),
		.ex      = __unsafe_forge_bidi_indexable(unsigned long *, (void *)(base + 2*size), size),
		.res_in  = __unsafe_forge_bidi_indexable(unsigned long *, (void *)(base + 3*size), size),
		.res_out = __unsafe_forge_bidi_indexable(unsigned long *, (void *)(base + 4*size), size),
		.res_ex  = __unsafe_forge_bidi_indexable(unsigned long *, (void *)(base + 5*size), size),
	};
#else
	fds->in      = bits;
	fds->out     = bits +   size;
	fds->ex      = bits + 2*size;
	fds->res_in  = bits + 3*size;
	fds->res_out = bits + 4*size;
	fds->res_ex  = bits + 5*size;
#endif
}

__unsafe static __always_inline void
select_kvfree_owned(void *__safec_nullable _Owned ptr)
{
	kvfree(ptr);
}

int core_sys_select(int n, fd_set __user *inp, fd_set __user *outp,
			   fd_set __user *exp, struct timespec64 *end_time)
{
	fd_set_bits fds;
	void *__safec_nullable _Owned kbits = NULL;
	int ret, max_fds;
	size_t size, alloc_size;
	/* Allocate small arguments on the stack to save memory and be faster */
	long stack_fds[SELECT_STACK_ALLOC/sizeof(long)];

	ret = -EINVAL;
	if (unlikely(n < 0))
		goto out_nofds;

	/* max_fds can increase, so grab it once to avoid race */
	rcu_read_lock();
	max_fds = select_current_max_fds();
	rcu_read_unlock();
	if (n > max_fds)
		n = max_fds;

	/*
	 * We need 6 bitmaps (in/out/ex for both incoming and outgoing),
	 * since we used fdset we need to allocate memory in units of
	 * long-words. 
	 */
	size = FDS_BYTES(n);
	if (size > sizeof(stack_fds) / 6) {
		/* Not enough space in on-stack array; must use kmalloc */
		ret = -ENOMEM;
		if (size > (SIZE_MAX / 6))
			goto out_nofds;

		alloc_size = 6 * size;
		kbits = kvmalloc(alloc_size, GFP_KERNEL);
		if (!kbits)
			goto out_nofds;
		select_init_fd_set_bits(&fds, kbits, n, size);
	} else {
		select_init_fd_set_bits(&fds, stack_fds, n, size);
	}

	if ((ret = get_fd_set(n, inp, __safec_fds_in(&fds))) ||
	    (ret = get_fd_set(n, outp, __safec_fds_out(&fds))) ||
	    (ret = get_fd_set(n, exp, __safec_fds_ex(&fds))))
		goto out;
	zero_fd_set(n, __safec_fds_res_in(&fds));
	zero_fd_set(n, __safec_fds_res_out(&fds));
	zero_fd_set(n, __safec_fds_res_ex(&fds));

	ret = do_select(n, &fds, end_time);

	if (ret < 0)
		goto out;
	if (!ret) {
		ret = -ERESTARTNOHAND;
		if (select_current_signal_pending())
			goto out;
		ret = 0;
	}

	if (set_fd_set(n, inp, __safec_fds_res_in(&fds)) ||
	    set_fd_set(n, outp, __safec_fds_res_out(&fds)) ||
	    set_fd_set(n, exp, __safec_fds_res_ex(&fds)))
		ret = -EFAULT;

out:
	select_kvfree_owned(kbits);
out_nofds:
	return ret;
}

static int kern_select(int n, fd_set __user *inp, fd_set __user *outp,
		       fd_set __user *exp, struct __kernel_old_timeval __user *tvp)
{
	struct timespec64 end_time, *to = NULL;
	struct __kernel_old_timeval tv;
	int ret;

	if (tvp) {
		if (copy_from_user(&tv, tvp, sizeof(tv)))
			return -EFAULT;

		/*
		 * Reject negative components before normalisation. The seconds
		 * sum below is performed in signed long and a crafted negative
		 * timeval can wrap to a positive value that passes
		 * timespec64_valid() and turns into an effectively-infinite
		 * deadline via timespec64_add_safe()'s saturation, instead of
		 * the -EINVAL POSIX requires for negative timeouts.
		 */
		if (tv.tv_sec < 0 || tv.tv_usec < 0)
			return -EINVAL;

		to = &end_time;
		if (poll_select_set_timeout(to,
				tv.tv_sec + (tv.tv_usec / USEC_PER_SEC),
				(tv.tv_usec % USEC_PER_SEC) * NSEC_PER_USEC))
			return -EINVAL;
	}

	__unsafe { ret = core_sys_select(n, inp, outp, exp, to); }
	return poll_select_finish(&end_time, tvp, PT_TIMEVAL, ret);
}

SYSCALL_DEFINE5(select, int, n, fd_set __user *, inp, fd_set __user *, outp,
		fd_set __user *, exp, struct __kernel_old_timeval __user *, tvp)
{
	return kern_select(n, inp, outp, exp, tvp);
}

__unsafe static __always_inline int
select_get_timespec64(struct timespec64 *ts, const void __user *tsp)
{
	return get_timespec64(ts, tsp);
}

static long do_pselect(int n, fd_set __user *inp, fd_set __user *outp,
		       fd_set __user *exp, void __user *tsp,
		       const sigset_t __user *__safec_nullable sigmask, size_t sigsetsize,
		       enum poll_time_type type)
{
	struct timespec64 ts, end_time, *to = NULL;
	int ret;

	if (tsp) {
		switch (type) {
		case PT_TIMESPEC:
			if (select_get_timespec64(&ts, tsp))
				return -EFAULT;
			break;
		case PT_OLD_TIMESPEC:
			if (get_old_timespec32(&ts, tsp))
				return -EFAULT;
			break;
		default:
			select_bug();
		}

		to = &end_time;
		if (poll_select_set_timeout(to, ts.tv_sec, ts.tv_nsec))
			return -EINVAL;
	}

	if (sigmask) {
		ret = set_user_sigmask(sigmask, sigsetsize);
		if (ret)
			return ret;
	}

	__unsafe { ret = core_sys_select(n, inp, outp, exp, to); }
	return poll_select_finish(&end_time, tsp, type, ret);
}

/*
 * Most architectures can't handle 7-argument syscalls. So we provide a
 * 6-argument version where the sixth argument is a pointer to a structure
 * which has a pointer to the sigset_t itself followed by a size_t containing
 * the sigset size.
 */
struct sigset_argpack {
	sigset_t __user *_Unchecked __safec_nullable p;
	size_t size;
};

__unsafe static inline int get_sigset_argpack(struct sigset_argpack *to,
						void __user *__safec_nullable ufrom)
{
	// the path is hot enough for overhead of copy_from_user() to matter
	if (ufrom) {
#ifdef __SAFE_C__
		struct sigset_argpack __user *__single from =
			__unsafe_forge_single(struct sigset_argpack __user *,
					      ufrom);
#else
		struct sigset_argpack __user *from = ufrom;
#endif
		scoped_user_read_access(from, Efault) {
			unsafe_get_user(to->p, &from->p, Efault);
			unsafe_get_user(to->size, &from->size, Efault);
		}
	}
	return 0;
Efault:
	return -EFAULT;
}

SYSCALL_DEFINE6(pselect6, int, n, fd_set __user *, inp, fd_set __user *, outp,
		fd_set __user *, exp, struct __kernel_timespec __user *, tsp,
		void __user *, sig)
{
	struct sigset_argpack x = {NULL, 0};
	sigset_t __user *p;

	if (get_sigset_argpack(&x, sig))
		return -EFAULT;

	__unsafe { p = x.p; }
	return do_pselect(n, inp, outp, exp, tsp, p, x.size, PT_TIMESPEC);
}

#if defined(CONFIG_COMPAT_32BIT_TIME) && !defined(CONFIG_64BIT)

SYSCALL_DEFINE6(pselect6_time32, int, n, fd_set __user *, inp, fd_set __user *, outp,
		fd_set __user *, exp, struct old_timespec32 __user *, tsp,
		void __user *, sig)
{
	struct sigset_argpack x = {NULL, 0};
	sigset_t __user *p;

	if (get_sigset_argpack(&x, sig))
		return -EFAULT;

	__unsafe { p = x.p; }
	return do_pselect(n, inp, outp, exp, tsp, p, x.size, PT_OLD_TIMESPEC);
}

#endif

#ifdef __ARCH_WANT_SYS_OLD_SELECT
struct sel_arg_struct {
	unsigned long n;
	fd_set __user *inp, *outp, *exp;
	struct __kernel_old_timeval __user *tvp;
};

SYSCALL_DEFINE1(old_select, struct sel_arg_struct __user *, arg)
{
	struct sel_arg_struct a;

	if (copy_from_user(&a, arg, sizeof(a)))
		return -EFAULT;
	return kern_select(a.n, a.inp, a.outp, a.exp, a.tvp);
}
#endif

struct poll_list {
	struct poll_list *__safec_nullable _Unchecked next;
	unsigned int len;
	struct pollfd entries[] __counted_by(len);
};

static inline struct poll_list *__safec_nullable
__safec_poll_list_next(const struct poll_list *p)
{
	__unsafe {
		return p->next;
	}
}

#define POLLFD_PER_PAGE  ((PAGE_SIZE-sizeof(struct poll_list)) / sizeof(struct pollfd))

/*
 * Fish for pollable events on the pollfd->fd file descriptor. We're only
 * interested in events matching the pollfd->events mask, and the result
 * matching that mask is both recorded in pollfd->revents and returned. The
 * pwait poll_table will be used by the fd-provided poll handler for waiting,
 * if pwait->_qproc is non-NULL.
 */
__unsafe static inline __poll_t do_pollfd(struct pollfd *pollfd, poll_table *pwait,
				     bool *can_busy_poll,
				     __poll_t busy_flag)
{
	int fd = pollfd->fd;
	__poll_t mask, filter;

	if (unlikely(fd < 0))
		return 0;

	CLASS(fd, f)(fd);
	if (fd_empty(f))
		return EPOLLNVAL;

	/* userland u16 ->events contains POLL... bitmap */
	filter = demangle_poll(pollfd->events) | EPOLLERR | EPOLLHUP;
	pwait->_key = filter | busy_flag;
	mask = vfs_poll(fd_file(f), pwait);
	if (mask & busy_flag)
		*can_busy_poll = true;
	return mask & filter;		/* Mask out unneeded events. */
}

static int do_poll(struct poll_list *list, struct poll_wqueues *wait,
		   struct timespec64 *__safec_nullable end_time)
{
	poll_table* pt = &wait->pt;
	ktime_t expire, *to = NULL;
	int timed_out = 0, count = 0;
	u64 slack = 0;
	__poll_t busy_flag = net_busy_loop_on() ? POLL_BUSY_LOOP : 0;
	unsigned long busy_start = 0;

	/* Optimise the no-wait case */
	if (end_time && !end_time->tv_sec && !end_time->tv_nsec) {
		poll_table_clear_qproc(&wait->pt);
		timed_out = 1;
	}

	if (end_time && !timed_out)
		slack = select_estimate_accuracy(end_time);

	for (;;) {
		struct poll_list *__safec_nullable walk;
		bool can_busy_loop = false;

		for (walk = list; walk != NULL; walk = __safec_poll_list_next(walk)) {
			struct pollfd * pfd, * pfd_end;

			pfd = walk->entries;
			pfd_end = pfd + walk->len;
			for (; pfd != pfd_end; pfd++) {
				__poll_t mask;
				/*
				 * Fish for events. If we found one, record it
				 * and kill poll_table->_qproc, so we don't
				 * needlessly register any other waiters after
				 * this. They'll get immediately deregistered
				 * when we break out and return.
				 */
				mask = do_pollfd(pfd, &wait->pt, &can_busy_loop, busy_flag);
				pfd->revents = mangle_poll(mask);
				if (mask) {
					count++;
					poll_table_clear_qproc(&wait->pt);
					/* found something, stop busy polling */
					busy_flag = 0;
					can_busy_loop = false;
				}
			}
		}
		/*
		 * All waiters have already been registered, so don't provide
		 * a poll_table->_qproc to them on the next loop iteration.
		 */
		poll_table_clear_qproc(&wait->pt);
		if (!count) {
			count = wait->error;
			if (select_current_signal_pending())
				count = -ERESTARTNOHAND;
		}
		if (count || timed_out)
			break;

		/* only if found POLL_BUSY_LOOP sockets && not out of time */
		if (can_busy_loop && !need_resched()) {
			if (!busy_start) {
				busy_start = busy_loop_current_time();
				continue;
			}
			if (!busy_loop_timeout(busy_start))
				continue;
		}
		busy_flag = 0;

		/*
		 * If this is the first loop and we have a timeout
		 * given, then we convert to ktime_t and set the to
		 * pointer to the expiry value.
		 */
		if (end_time && !to) {
			expire = timespec64_to_ktime(*end_time);
			to = &expire;
		}

		if (!poll_schedule_timeout(wait, TASK_INTERRUPTIBLE, to, slack))
			timed_out = 1;
	}
	return count;
}

#define N_STACK_PPS ((sizeof(stack_pps) - sizeof(struct poll_list))  / \
			sizeof(struct pollfd))

__unsafe static __always_inline struct poll_list *__safec_bidi_indexable
select_stack_poll_head(long *stack_pps)
{
	return __unsafe_forge_bidi_indexable(struct poll_list *, stack_pps,
					     POLL_STACK_ALLOC);
}

__unsafe static __always_inline unsigned long
select_copy_from_user_pollfds(struct pollfd *dst,
			      const struct pollfd __user *ufds,
			      unsigned int offset, unsigned int count)
{
#ifdef __SAFE_C__
	return copy_from_user(dst,
			      __unsafe_forge_bidi_indexable(
				      const struct pollfd __user *,
				      (const void __user *)((unsigned long)ufds +
							    (size_t)offset * sizeof(*ufds)),
				      (size_t)count * sizeof(*ufds)),
			      (size_t)count * sizeof(*dst));
#else
	return copy_from_user(dst, ufds + offset,
			      sizeof(struct pollfd) * count);
#endif
}

__unsafe static inline int
select_poll_copy_out(struct pollfd __user *ufds, unsigned int nfds,
		     const struct poll_list *head)
{
	const struct poll_list *__safec_nullable cur;

	scoped_user_write_access_size(ufds, nfds * sizeof(*ufds), out_fds) {
#ifdef __SAFE_C__
		struct pollfd __user *_ufds = __unsafe_forge_bidi_indexable(
			struct pollfd __user *, ufds,
			(size_t)nfds * sizeof(*ufds));
#else
		struct pollfd __user *_ufds = ufds;
#endif

		for (cur = head; cur; cur = cur->next) {
			const struct pollfd *fds = cur->entries;
			unsigned int j;

			for (j = cur->len; j; fds++, _ufds++, j--)
				unsafe_put_user(fds->revents, &_ufds->revents,
						out_fds);
		}
	}
	return 0;
out_fds:
	return -EFAULT;
}

__unsafe static __always_inline struct poll_list *__safec_nullable
select_append_poll_list(struct poll_list *walk, unsigned int len)
{
	struct poll_list *__safec_nullable next =
		kmalloc_flex(*walk, entries, len);

	walk->next = next;
	return walk->next;
}

__unsafe static __always_inline void
select_free_poll_chain(struct poll_list *head)
{
	struct poll_list *__safec_nullable cur = head->next;

	while (cur) {
		struct poll_list *pos = cur;

		cur = cur->next;
		kfree(pos);
	}
}

static int do_sys_poll(struct pollfd __user *ufds, unsigned int nfds,
		struct timespec64 *__safec_nullable end_time)
{
	struct poll_wqueues table;
	int err = -EFAULT, fdcount;
	/* Allocate small arguments on the stack to save memory and be
	   faster - use long to make sure the buffer is aligned properly
	   on 64 bit archs to avoid unaligned access */
	long stack_pps[POLL_STACK_ALLOC/sizeof(long)];
#ifdef __SAFE_C__
	struct poll_list *head = select_stack_poll_head(stack_pps);
	struct poll_list *walk = head;
#else
	struct poll_list *const head = (struct poll_list *)stack_pps;
 	struct poll_list *walk = head;
#endif
	unsigned int todo = nfds;
	unsigned int len;

	if (nfds > rlimit(RLIMIT_NOFILE))
		return -EINVAL;

	len = min_t(unsigned int, nfds, N_STACK_PPS);
	for (;;) {
		struct poll_list *__safec_nullable next;

		__unsafe { walk->next = NULL; }
		walk->len = len;
		if (!len)
			break;

		if (select_copy_from_user_pollfds(walk->entries, ufds,
						  nfds - todo, walk->len))
			goto out_fds;

		if (walk->len >= todo)
			break;
		todo -= walk->len;

		len = min(todo, POLLFD_PER_PAGE);
		next = select_append_poll_list(walk, len);
		if (!next) {
			err = -ENOMEM;
			goto out_fds;
		}
		walk = next;
	}

	poll_initwait(&table);
	fdcount = do_poll(head, &table, end_time);
	poll_freewait(&table);

	if (select_poll_copy_out(ufds, nfds, head) == 0)
		err = fdcount;
out_fds:
	select_free_poll_chain(head);

	return err;
}

static long do_restart_poll(struct restart_block *restart_block);

__unsafe static __always_inline long
select_restart_poll(struct pollfd __user *ufds, unsigned int nfds,
		    int timeout_msecs, struct timespec64 end_time)
{
	struct restart_block *restart_block = &current->restart_block;

	restart_block->poll.ufds = ufds;
	restart_block->poll.nfds = nfds;

	if (timeout_msecs >= 0) {
		restart_block->poll.end_time = end_time;
		restart_block->poll.has_timeout = 1;
	} else {
		restart_block->poll.has_timeout = 0;
	}

	return set_restart_fn(restart_block, do_restart_poll);
}

static long do_restart_poll(struct restart_block *restart_block)
{
	struct pollfd __user *ufds;
	int nfds;
	struct timespec64 *to = NULL;
	int ret;

	__unsafe {
		ufds = restart_block->poll.ufds;
		nfds = restart_block->poll.nfds;
		if (restart_block->poll.has_timeout)
			to = &restart_block->poll.end_time;
	}

	ret = do_sys_poll(ufds, nfds, to);

	if (ret == -ERESTARTNOHAND)
		ret = set_restart_fn(restart_block, do_restart_poll);

	return ret;
}

SYSCALL_DEFINE3(poll, struct pollfd __user *, ufds, unsigned int, nfds,
		int, timeout_msecs)
{
	struct timespec64 end_time = {}, *to = NULL;
	int ret;

	if (timeout_msecs >= 0) {
		to = &end_time;
		poll_select_set_timeout(to, timeout_msecs / MSEC_PER_SEC,
			NSEC_PER_MSEC * (timeout_msecs % MSEC_PER_SEC));
	}

	ret = do_sys_poll(ufds, nfds, to);

	if (ret == -ERESTARTNOHAND)
		ret = select_restart_poll(ufds, nfds, timeout_msecs, end_time);
	return ret;
}

SYSCALL_DEFINE5(ppoll, struct pollfd __user *, ufds, unsigned int, nfds,
		struct __kernel_timespec __user *, tsp, const sigset_t __user *, sigmask,
		size_t, sigsetsize)
{
	struct timespec64 ts, end_time, *to = NULL;
	int ret;

	if (tsp) {
		if (get_timespec64(&ts, tsp))
			return -EFAULT;

		to = &end_time;
		if (poll_select_set_timeout(to, ts.tv_sec, ts.tv_nsec))
			return -EINVAL;
	}

	if (sigmask) {
		ret = set_user_sigmask(sigmask, sigsetsize);
		if (ret)
			return ret;
	}

	ret = do_sys_poll(ufds, nfds, to);
	return poll_select_finish(&end_time, tsp, PT_TIMESPEC, ret);
}

#if defined(CONFIG_COMPAT_32BIT_TIME) && !defined(CONFIG_64BIT)

SYSCALL_DEFINE5(ppoll_time32, struct pollfd __user *, ufds, unsigned int, nfds,
		struct old_timespec32 __user *, tsp, const sigset_t __user *, sigmask,
		size_t, sigsetsize)
{
	struct timespec64 ts, end_time, *to = NULL;
	int ret;

	if (tsp) {
		if (get_old_timespec32(&ts, tsp))
			return -EFAULT;

		to = &end_time;
		if (poll_select_set_timeout(to, ts.tv_sec, ts.tv_nsec))
			return -EINVAL;
	}

	if (sigmask) {
		ret = set_user_sigmask(sigmask, sigsetsize);
		if (ret)
			return ret;
	}

	ret = do_sys_poll(ufds, nfds, to);
	return poll_select_finish(&end_time, tsp, PT_OLD_TIMESPEC, ret);
}
#endif

#ifdef CONFIG_COMPAT
#define __COMPAT_NFDBITS       (8 * sizeof(compat_ulong_t))

/*
 * Ooo, nasty.  We need here to frob 32-bit unsigned longs to
 * 64-bit unsigned longs.
 */
static
int compat_get_fd_set(unsigned long nr, compat_ulong_t __user *ufdset,
			unsigned long *fdset)
{
	if (ufdset) {
		return compat_get_bitmap(fdset, ufdset, nr);
	} else {
		zero_fd_set(nr, fdset);
		return 0;
	}
}

static
int compat_set_fd_set(unsigned long nr, compat_ulong_t __user *ufdset,
		      unsigned long *fdset)
{
	if (!ufdset)
		return 0;
	return compat_put_bitmap(ufdset, fdset, nr);
}


/*
 * This is a virtual copy of sys_select from fs/select.c and probably
 * should be compared to it from time to time
 */

/*
 * We can actually return ERESTARTSYS instead of EINTR, but I'd
 * like to be certain this leads to no problems. So I return
 * EINTR just for safety.
 *
 * Update: ERESTARTSYS breaks at least the xview clock binary, so
 * I'm trying ERESTARTNOHAND which restart only when you want to.
 */
static int compat_core_sys_select(int n, compat_ulong_t __user *inp,
	compat_ulong_t __user *outp, compat_ulong_t __user *exp,
	struct timespec64 *end_time)
{
	fd_set_bits fds;
	void *bits;
	int size, max_fds, ret = -EINVAL;
	struct fdtable *fdt;
	long stack_fds[SELECT_STACK_ALLOC/sizeof(long)];

	if (n < 0)
		goto out_nofds;

	/* max_fds can increase, so grab it once to avoid race */
	rcu_read_lock();
	fdt = files_fdtable(current->files);
	max_fds = fdt->max_fds;
	rcu_read_unlock();
	if (n > max_fds)
		n = max_fds;

	/*
	 * We need 6 bitmaps (in/out/ex for both incoming and outgoing),
	 * since we used fdset we need to allocate memory in units of
	 * long-words.
	 */
	size = FDS_BYTES(n);
	bits = stack_fds;
	if (size > sizeof(stack_fds) / 6) {
		bits = kmalloc_array(6, size, GFP_KERNEL);
		ret = -ENOMEM;
		if (!bits)
			goto out_nofds;
	}
#ifdef __SAFE_C__
	__unsafe {
		size_t longs = FDS_LONGS(n);

		fds = (fd_set_bits){
			.nr_longs = longs,
			.in      = __unsafe_forge_bidi_indexable(unsigned long *, bits, size),
			.out     = __unsafe_forge_bidi_indexable(unsigned long *, (char *)bits +   size, size),
			.ex      = __unsafe_forge_bidi_indexable(unsigned long *, (char *)bits + 2*size, size),
			.res_in  = __unsafe_forge_bidi_indexable(unsigned long *, (char *)bits + 3*size, size),
			.res_out = __unsafe_forge_bidi_indexable(unsigned long *, (char *)bits + 4*size, size),
			.res_ex  = __unsafe_forge_bidi_indexable(unsigned long *, (char *)bits + 5*size, size),
		};
	}
#else
	fds.in      = (unsigned long *)  bits;
	fds.out     = (unsigned long *) (bits +   size);
	fds.ex      = (unsigned long *) (bits + 2*size);
	fds.res_in  = (unsigned long *) (bits + 3*size);
	fds.res_out = (unsigned long *) (bits + 4*size);
	fds.res_ex  = (unsigned long *) (bits + 5*size);
#endif

	if ((ret = compat_get_fd_set(n, inp, __safec_fds_in(&fds))) ||
	    (ret = compat_get_fd_set(n, outp, __safec_fds_out(&fds))) ||
	    (ret = compat_get_fd_set(n, exp, __safec_fds_ex(&fds))))
		goto out;
	zero_fd_set(n, __safec_fds_res_in(&fds));
	zero_fd_set(n, __safec_fds_res_out(&fds));
	zero_fd_set(n, __safec_fds_res_ex(&fds));

	ret = do_select(n, &fds, end_time);

	if (ret < 0)
		goto out;
	if (!ret) {
		ret = -ERESTARTNOHAND;
		if (signal_pending(current))
			goto out;
		ret = 0;
	}

	if (compat_set_fd_set(n, inp, __safec_fds_res_in(&fds)) ||
	    compat_set_fd_set(n, outp, __safec_fds_res_out(&fds)) ||
	    compat_set_fd_set(n, exp, __safec_fds_res_ex(&fds)))
		ret = -EFAULT;
out:
	if (bits != stack_fds)
		kfree(bits);
out_nofds:
	return ret;
}

static int do_compat_select(int n, compat_ulong_t __user *inp,
	compat_ulong_t __user *outp, compat_ulong_t __user *exp,
	struct old_timeval32 __user *tvp)
{
	struct timespec64 end_time, *to = NULL;
	struct old_timeval32 tv;
	int ret;

	if (tvp) {
		if (copy_from_user(&tv, tvp, sizeof(tv)))
			return -EFAULT;

		to = &end_time;
		if (poll_select_set_timeout(to,
				tv.tv_sec + (tv.tv_usec / USEC_PER_SEC),
				(tv.tv_usec % USEC_PER_SEC) * NSEC_PER_USEC))
			return -EINVAL;
	}

	ret = compat_core_sys_select(n, inp, outp, exp, to);
	return poll_select_finish(&end_time, tvp, PT_OLD_TIMEVAL, ret);
}

COMPAT_SYSCALL_DEFINE5(select, int, n, compat_ulong_t __user *, inp,
	compat_ulong_t __user *, outp, compat_ulong_t __user *, exp,
	struct old_timeval32 __user *, tvp)
{
	return do_compat_select(n, inp, outp, exp, tvp);
}

struct compat_sel_arg_struct {
	compat_ulong_t n;
	compat_uptr_t inp;
	compat_uptr_t outp;
	compat_uptr_t exp;
	compat_uptr_t tvp;
};

COMPAT_SYSCALL_DEFINE1(old_select, struct compat_sel_arg_struct __user *, arg)
{
	struct compat_sel_arg_struct a;

	if (copy_from_user(&a, arg, sizeof(a)))
		return -EFAULT;
	return do_compat_select(a.n, compat_ptr(a.inp), compat_ptr(a.outp),
				compat_ptr(a.exp), compat_ptr(a.tvp));
}

static long do_compat_pselect(int n, compat_ulong_t __user *inp,
	compat_ulong_t __user *outp, compat_ulong_t __user *exp,
	void __user *tsp, compat_sigset_t __user *sigmask,
	compat_size_t sigsetsize, enum poll_time_type type)
{
	struct timespec64 ts, end_time, *to = NULL;
	int ret;

	if (tsp) {
		switch (type) {
		case PT_OLD_TIMESPEC:
			if (get_old_timespec32(&ts, tsp))
				return -EFAULT;
			break;
		case PT_TIMESPEC:
			__unsafe {
				if (get_timespec64(&ts, tsp))
					return -EFAULT;
			}
			break;
		default:
			BUG();
		}

		to = &end_time;
		if (poll_select_set_timeout(to, ts.tv_sec, ts.tv_nsec))
			return -EINVAL;
	}

	ret = set_compat_user_sigmask(sigmask, sigsetsize);
	if (ret)
		return ret;

	ret = compat_core_sys_select(n, inp, outp, exp, to);
	return poll_select_finish(&end_time, tsp, type, ret);
}

struct compat_sigset_argpack {
	compat_uptr_t p;
	compat_size_t size;
};
static inline int get_compat_sigset_argpack(struct compat_sigset_argpack *to,
					    struct compat_sigset_argpack __user *from)
{
	if (from) {
		scoped_user_read_access(from, efault) {
			unsafe_get_user(to->p, &from->p, efault);
			unsafe_get_user(to->size, &from->size, efault);
		}
	}
	return 0;
efault:
	return -EFAULT;
}

COMPAT_SYSCALL_DEFINE6(pselect6_time64, int, n, compat_ulong_t __user *, inp,
	compat_ulong_t __user *, outp, compat_ulong_t __user *, exp,
	struct __kernel_timespec __user *, tsp, void __user *, sig)
{
	struct compat_sigset_argpack x = {0, 0};

	if (get_compat_sigset_argpack(&x, sig))
		return -EFAULT;

	return do_compat_pselect(n, inp, outp, exp, tsp, compat_ptr(x.p),
				 x.size, PT_TIMESPEC);
}

#if defined(CONFIG_COMPAT_32BIT_TIME)

COMPAT_SYSCALL_DEFINE6(pselect6_time32, int, n, compat_ulong_t __user *, inp,
	compat_ulong_t __user *, outp, compat_ulong_t __user *, exp,
	struct old_timespec32 __user *, tsp, void __user *, sig)
{
	struct compat_sigset_argpack x = {0, 0};

	if (get_compat_sigset_argpack(&x, sig))
		return -EFAULT;

	return do_compat_pselect(n, inp, outp, exp, tsp, compat_ptr(x.p),
				 x.size, PT_OLD_TIMESPEC);
}

#endif

#if defined(CONFIG_COMPAT_32BIT_TIME)
COMPAT_SYSCALL_DEFINE5(ppoll_time32, struct pollfd __user *, ufds,
	unsigned int,  nfds, struct old_timespec32 __user *, tsp,
	const compat_sigset_t __user *, sigmask, compat_size_t, sigsetsize)
{
	struct timespec64 ts, end_time, *to = NULL;
	int ret;

	if (tsp) {
		if (get_old_timespec32(&ts, tsp))
			return -EFAULT;

		to = &end_time;
		if (poll_select_set_timeout(to, ts.tv_sec, ts.tv_nsec))
			return -EINVAL;
	}

	ret = set_compat_user_sigmask(sigmask, sigsetsize);
	if (ret)
		return ret;

	ret = do_sys_poll(ufds, nfds, to);
	return poll_select_finish(&end_time, tsp, PT_OLD_TIMESPEC, ret);
}
#endif

/* New compat syscall for 64 bit time_t*/
COMPAT_SYSCALL_DEFINE5(ppoll_time64, struct pollfd __user *, ufds,
	unsigned int,  nfds, struct __kernel_timespec __user *, tsp,
	const compat_sigset_t __user *, sigmask, compat_size_t, sigsetsize)
{
	struct timespec64 ts, end_time, *to = NULL;
	int ret;

	if (tsp) {
		if (get_timespec64(&ts, tsp))
			return -EFAULT;

		to = &end_time;
		if (poll_select_set_timeout(to, ts.tv_sec, ts.tv_nsec))
			return -EINVAL;
	}

	ret = set_compat_user_sigmask(sigmask, sigsetsize);
	if (ret)
		return ret;

	ret = do_sys_poll(ufds, nfds, to);
	return poll_select_finish(&end_time, tsp, PT_TIMESPEC, ret);
}

#endif
