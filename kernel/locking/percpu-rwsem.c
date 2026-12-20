// SPDX-License-Identifier: GPL-2.0-only
#include <linux/atomic.h>
#include <linux/percpu.h>
#include <linux/wait.h>
#include <linux/lockdep.h>
#include <linux/percpu-rwsem.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/sched/debug.h>
#include <linux/errno.h>
#include <trace/events/lock.h>

__unsafe static inline bool
__safec_percpu_rwsem_alloc(struct percpu_rw_semaphore *sem)
{
	sem->read_count = alloc_percpu(int);
	return sem->read_count != NULL;
}

static inline void
__safec_percpu_rwsem_free(struct percpu_rw_semaphore *sem)
{
	__unsafe {
		if (!sem->read_count)
			return;
		free_percpu(sem->read_count);
		sem->read_count = NULL;
	}
}

static inline bool
__safec_percpu_rwsem_has_rc(const struct percpu_rw_semaphore *sem)
{
	return sem->read_count != NULL;
}

__unsafe static inline void
__safec_percpu_rwsem_inc(struct percpu_rw_semaphore *sem)
{
	unsigned int __percpu *rc = sem->read_count;

	if (likely(rc))
		this_cpu_inc(*rc);
}

__unsafe static inline void
__safec_percpu_rwsem_dec(struct percpu_rw_semaphore *sem)
{
	unsigned int __percpu *rc = sem->read_count;

	if (likely(rc))
		this_cpu_dec(*rc);
}

int __percpu_init_rwsem(struct percpu_rw_semaphore *sem,
			const char *name, struct lock_class_key *key)
{
	if (unlikely(!__safec_percpu_rwsem_alloc(sem)))
		return -ENOMEM;

	rcu_sync_init(&sem->rss);
	rcuwait_init(&sem->writer);
	init_waitqueue_head(&sem->waiters);
	atomic_set(&sem->block, 0);
#ifdef CONFIG_DEBUG_LOCK_ALLOC
	debug_check_no_locks_freed((void *)sem, sizeof(*sem));
	lockdep_init_map(&sem->dep_map, name, key, 0);
#endif
	return 0;
}
EXPORT_SYMBOL_GPL(__percpu_init_rwsem);

void percpu_free_rwsem(struct percpu_rw_semaphore *sem)
{
	/*
	 * XXX: temporary kludge. The error path in alloc_super()
	 * assumes that percpu_free_rwsem() is safe after kzalloc().
	 */
	if (!__safec_percpu_rwsem_has_rc(sem))
		return;

	rcu_sync_dtor(&sem->rss);
	__safec_percpu_rwsem_free(sem); /* catch use after free bugs */
}
EXPORT_SYMBOL_GPL(percpu_free_rwsem);

static bool __percpu_down_read_trylock(struct percpu_rw_semaphore *sem)
{
	if (unlikely(!__safec_percpu_rwsem_has_rc(sem)))
		return false;
	__safec_percpu_rwsem_inc(sem);

	/*
	 * Due to having preemption disabled the decrement happens on
	 * the same CPU as the increment, avoiding the
	 * increment-on-one-CPU-and-decrement-on-another problem.
	 *
	 * If the reader misses the writer's assignment of sem->block, then the
	 * writer is guaranteed to see the reader's increment.
	 *
	 * Conversely, any readers that increment their sem->read_count after
	 * the writer looks are guaranteed to see the sem->block value, which
	 * in turn means that they are guaranteed to immediately decrement
	 * their sem->read_count, so that it doesn't matter that the writer
	 * missed them.
	 */

	smp_mb(); /* A matches D */

	/*
	 * If !sem->block the critical section starts here, matched by the
	 * release in percpu_up_write().
	 */
	if (likely(!atomic_read_acquire(&sem->block)))
		return true;

	__safec_percpu_rwsem_dec(sem);

	/* Prod writer to re-evaluate readers_active_check() */
	rcuwait_wake_up(&sem->writer);

	return false;
}

static inline bool __percpu_down_write_trylock(struct percpu_rw_semaphore *sem)
{
	if (atomic_read(&sem->block))
		return false;

	return atomic_xchg(&sem->block, 1) == 0;
}

static bool __percpu_rwsem_trylock(struct percpu_rw_semaphore *sem, bool reader)
{
	if (reader) {
		bool ret;

		preempt_disable();
		ret = __percpu_down_read_trylock(sem);
	#ifdef __SAFE_C__
	__safec_preempt_enable();
#else
	preempt_enable();
#endif

		return ret;
	}
	return __percpu_down_write_trylock(sem);
}

/*
 * The return value of wait_queue_entry::func means:
 *
 *  <0 - error, wakeup is terminated and the error is returned
 *   0 - no wakeup, a next waiter is tried
 *  >0 - woken, if EXCLUSIVE, counted towards @nr_exclusive.
 *
 * We use EXCLUSIVE for both readers and writers to preserve FIFO order,
 * and play games with the return value to allow waking multiple readers.
 *
 * Specifically, we wake readers until we've woken a single writer, or until a
 * trylock fails.
 */
#ifdef __SAFE_C__
__unsafe static inline void *__safec_task_to_wait_private(struct task_struct *t)
{
	return (void *)t;
}

__unsafe static inline struct task_struct *__safec_nullable
__safec_wait_private_to_task(void *_Unchecked __safec_nullable p)
{
	return (struct task_struct *__safec_nullable)p;
}

__unsafe static inline struct percpu_rw_semaphore *__single
__safec_key_to_percpu_rwsem(void *key)
{
	return (struct percpu_rw_semaphore *__single)key;
}

__unsafe static inline void *__safec_percpu_rwsem_to_key(struct percpu_rw_semaphore *sem)
{
	return (void *)sem;
}

__unsafe static inline void __safec_percpu_rwsem_wake(struct percpu_rw_semaphore *sem)
{
	__wake_up(&sem->waiters, TASK_NORMAL, 1, (void *)sem);
}
#else
static inline void *__safec_task_to_wait_private(struct task_struct *t)
{
	return t;
}

static inline struct task_struct *__safec_wait_private_to_task(void *p)
{
	return p;
}

static inline struct percpu_rw_semaphore *__safec_key_to_percpu_rwsem(void *key)
{
	return key;
}

static inline void *__safec_percpu_rwsem_to_key(struct percpu_rw_semaphore *sem)
{
	return sem;
}

static inline void __safec_percpu_rwsem_wake(struct percpu_rw_semaphore *sem)
{
	__wake_up(&sem->waiters, TASK_NORMAL, 1, sem);
}
#endif

__unsafe static inline struct task_struct *__safec_nullable
__safec_wq_entry_task(const struct wait_queue_entry *wq_entry)
{
	return (struct task_struct *__safec_nullable)wq_entry->private;
}

__unsafe static inline void
__safec_wq_wake_task(struct wait_queue_entry *wq_entry)
{
	struct task_struct *__safec_nullable priv = __safec_wq_entry_task(wq_entry);
	struct task_struct *p;

	if (!priv)
		return;

	p = get_task_struct(priv);
	list_del_init(&wq_entry->entry);
	smp_store_release(&wq_entry->private, NULL);

	wake_up_process(p);
	put_task_struct(p);
}

__unsafe static inline void __safec_set_current_state(unsigned int state)
{
	set_current_state(state);
}

__unsafe static inline void __safec_set_running_state(void)
{
	__set_current_state(TASK_RUNNING);
}

__unsafe static inline void
__safec_wq_entry_clear(struct wait_queue_entry *wq_entry)
{
	smp_store_release(&wq_entry->private, NULL);
}

__unsafe static inline void *_Unchecked __safec_nullable __safec_cur_wait_private(void)
{
	return __safec_task_to_wait_private(current);
}

__unsafe static inline bool
__safec_wq_entry_cleared(struct wait_queue_entry *wq_entry)
{
	return !smp_load_acquire(&wq_entry->private);
}

static int percpu_rwsem_wake_function(struct wait_queue_entry *wq_entry,
				      unsigned int mode, int wake_flags,
				      void *key)
{
	bool reader = wq_entry->flags & WQ_FLAG_CUSTOM;
	struct percpu_rw_semaphore *__single sem = __safec_key_to_percpu_rwsem(key);

	/* concurrent against percpu_down_write(), can get stolen */
	if (!__percpu_rwsem_trylock(sem, reader))
		return 1;

	__safec_wq_wake_task(wq_entry);

	return !reader; /* wake (readers until) 1 writer */
}

static void percpu_rwsem_wait(struct percpu_rw_semaphore *sem, bool reader,
			      bool freeze)
{
	struct wait_queue_entry wq_entry = {
		.private	= __safec_cur_wait_private(),
		.func		= percpu_rwsem_wake_function,
		.entry		= LIST_HEAD_INIT(wq_entry.entry),
	};
	bool wait;

	spin_lock_irq(&sem->waiters.lock);
	/*
	 * Serialize against the wakeup in percpu_up_write(), if we fail
	 * the trylock, the wakeup must see us on the list.
	 */
	wait = !__percpu_rwsem_trylock(sem, reader);
	if (wait) {
		wq_entry.flags |= WQ_FLAG_EXCLUSIVE | reader * WQ_FLAG_CUSTOM;
		__add_wait_queue_entry_tail(&sem->waiters, &wq_entry);
	}
	spin_unlock_irq(&sem->waiters.lock);

	while (wait) {
		__safec_set_current_state(TASK_UNINTERRUPTIBLE |
					  (freeze ? TASK_FREEZABLE : 0));
		if (__safec_wq_entry_cleared(&wq_entry))
			break;
		schedule();
	}
	__safec_set_running_state();
}

bool __sched __percpu_down_read(struct percpu_rw_semaphore *sem, bool try,
				bool freeze)
{
	if (__percpu_down_read_trylock(sem))
		return true;

	if (try)
		return false;

	trace_contention_begin(__safec_percpu_rwsem_to_key(sem),
			       LCB_F_PERCPU | LCB_F_READ);
#ifdef __SAFE_C__
	__safec_preempt_enable();
#else
	preempt_enable();
#endif
	percpu_rwsem_wait(sem, /* .reader = */ true, freeze);
	preempt_disable();
	trace_contention_end(__safec_percpu_rwsem_to_key(sem), 0);

	return true;
}
EXPORT_SYMBOL_GPL(__percpu_down_read);

#define per_cpu_sum(var)						\
({									\
	TYPEOF_UNQUAL(var) __sum = 0;					\
	int cpu;							\
	compiletime_assert_atomic_type(__sum);				\
	for_each_possible_cpu(cpu)					\
		__sum += per_cpu(var, cpu);				\
	__sum;								\
})

__unsafe static inline unsigned int
__safec_percpu_rwsem_sum(struct percpu_rw_semaphore *sem, bool racy)
{
	unsigned int __percpu *rc = sem->read_count;

	if (unlikely(!rc))
		return 0;
	if (racy)
		return data_race(per_cpu_sum(*rc));
	return per_cpu_sum(*rc);
}

bool percpu_is_read_locked(struct percpu_rw_semaphore *sem)
{
	if (unlikely(!__safec_percpu_rwsem_has_rc(sem)))
		return false;
	return __safec_percpu_rwsem_sum(sem, false) != 0 && !atomic_read(&sem->block);
}
EXPORT_SYMBOL_GPL(percpu_is_read_locked);

/*
 * Return true if the modular sum of the sem->read_count per-CPU variable is
 * zero.  If this sum is zero, then it is stable due to the fact that if any
 * newly arriving readers increment a given counter, they will immediately
 * decrement that same counter.
 *
 * Assumes sem->block is set.
 */
static bool readers_active_check(struct percpu_rw_semaphore *sem)
{
	if (likely(__safec_percpu_rwsem_has_rc(sem)) &&
	    __safec_percpu_rwsem_sum(sem, true) != 0)
		return false;

	/*
	 * If we observed the decrement; ensure we see the entire critical
	 * section.
	 */

	smp_mb(); /* C matches B */

	return true;
}

void __sched percpu_down_write(struct percpu_rw_semaphore *sem)
{
	bool contended = false;

	might_sleep();
	rwsem_acquire(&sem->dep_map, 0, 0, _RET_IP_);

	/* Notify readers to take the slow path. */
	rcu_sync_enter(&sem->rss);

	/*
	 * Try set sem->block; this provides writer-writer exclusion.
	 * Having sem->block set makes new readers block.
	 */
	if (!__percpu_down_write_trylock(sem)) {
		trace_contention_begin(__safec_percpu_rwsem_to_key(sem),
				       LCB_F_PERCPU | LCB_F_WRITE);
		percpu_rwsem_wait(sem, /* .reader = */ false, false);
		contended = true;
	}

	/* smp_mb() implied by __percpu_down_write_trylock() on success -- D matches A */

	/*
	 * If they don't see our store of sem->block, then we are guaranteed to
	 * see their sem->read_count increment, and therefore will wait for
	 * them.
	 */

	/* Wait for all active readers to complete. */
	rcuwait_wait_event(&sem->writer, readers_active_check(sem), TASK_UNINTERRUPTIBLE);
	if (contended)
		trace_contention_end(__safec_percpu_rwsem_to_key(sem), 0);
}
EXPORT_SYMBOL_GPL(percpu_down_write);

void percpu_up_write(struct percpu_rw_semaphore *sem)
{
	rwsem_release(&sem->dep_map, _RET_IP_);

	if (trace_contended_release_enabled() && wq_has_sleeper(&sem->waiters))
		trace_call__contended_release(__safec_percpu_rwsem_to_key(sem));

	/*
	 * Signal the writer is done, no fast path yet.
	 *
	 * One reason that we cannot just immediately flip to readers_fast is
	 * that new readers might fail to see the results of this writer's
	 * critical section.
	 *
	 * Therefore we force it through the slow path which guarantees an
	 * acquire and thereby guarantees the critical section's consistency.
	 */
	atomic_set_release(&sem->block, 0);

	/*
	 * Prod any pending reader/writer to make progress.
	 */
	__safec_percpu_rwsem_wake(sem);

	/*
	 * Once this completes (at least one RCU-sched grace period hence) the
	 * reader fast path will be available again. Safe to use outside the
	 * exclusive write lock because its counting.
	 */
	rcu_sync_exit(&sem->rss);
}
EXPORT_SYMBOL_GPL(percpu_up_write);

void __percpu_up_read(struct percpu_rw_semaphore *sem)
{
	lockdep_assert_preemption_disabled();
	/*
	 * After percpu_up_write() completes, rcu_sync_is_idle() can still
	 * return false during the grace period, forcing readers into this
	 * slowpath. Only trace when a writer is actually waiting for
	 * readers to drain.
	 */
	if (trace_contended_release_enabled() && rcuwait_active(&sem->writer))
		trace_call__contended_release(__safec_percpu_rwsem_to_key(sem));
	/*
	 * slowpath; reader will only ever wake a single blocked
	 * writer.
	 */
	smp_mb(); /* B matches C */
	/*
	 * In other words, if they see our decrement (presumably to
	 * aggregate zero, as that is the only time it matters) they
	 * will also see our critical section.
	 */
	__safec_percpu_rwsem_dec(sem);
	rcuwait_wake_up(&sem->writer);
}
EXPORT_SYMBOL_GPL(__percpu_up_read);
