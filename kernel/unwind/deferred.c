// SPDX-License-Identifier: GPL-2.0
/*
 * Deferred user space unwinding
 */
#include <linux/sched/task_stack.h>
#include <linux/unwind_deferred.h>
#include <linux/sched/clock.h>
#include <linux/task_work.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/mm.h>

/*
 * For requesting a deferred user space stack trace from NMI context
 * the architecture must support a safe cmpxchg in NMI context.
 * For those architectures that do not have that, then it cannot ask
 * for a deferred user space stack trace from an NMI context. If it
 * does, then it will get -EINVAL.
 */
#if defined(CONFIG_ARCH_HAVE_NMI_SAFE_CMPXCHG)
# define CAN_USE_IN_NMI		1
static inline bool try_assign_cnt(struct unwind_task_info *info, u32 cnt)
{
	u32 old = 0;

	__unsafe {
		return try_cmpxchg(&info->id.cnt, &old, cnt);
	}
}
#else
# define CAN_USE_IN_NMI		0
/* When NMIs are not allowed, this always succeeds */
static inline bool try_assign_cnt(struct unwind_task_info *info, u32 cnt)
{
	info->id.cnt = cnt;
	return true;
}
#endif

/* Make the cache fit in a 4K page */
#define UNWIND_MAX_ENTRIES					\
	((SZ_4K - sizeof(struct unwind_cache)) / sizeof(long))

/* Guards adding to or removing from the list of callbacks */
#if defined(__SAFE_C__) && !defined(CONFIG_PREEMPT_RT)
__unsafe static struct mutex callback_mutex = {
	.owner = ATOMIC_LONG_INIT(0),
	.wait_lock = __RAW_SPIN_LOCK_INITIALIZER(callback_mutex.wait_lock),
};
#else
__unsafe static DEFINE_MUTEX(callback_mutex);
#endif
__unsafe static LIST_HEAD(callbacks);

#define RESERVED_BITS	(UNWIND_PENDING | UNWIND_USED)

/* Zero'd bits are available for assigning callback users */
__unsafe static unsigned long unwind_mask = RESERVED_BITS;
#if defined(__SAFE_C__) && defined(CONFIG_TINY_SRCU)
__unsafe __unsafe static struct srcu_struct unwind_srcu = {
	.srcu_wq = {
		.lock = __RAW_SPIN_LOCK_INITIALIZER(unwind_srcu.srcu_wq.lock),
		.task_list = LIST_HEAD_INIT(unwind_srcu.srcu_wq.task_list),
	},
	.srcu_cb_tail = &unwind_srcu.srcu_cb_head,
	.srcu_work = __WORK_INITIALIZER(unwind_srcu.srcu_work, srcu_drive_gp),
	.srcu_irq_work = { .func = srcu_tiny_irq_work },
	.defer_cbs = LLIST_HEAD_INIT(unwind_srcu.defer_cbs),
	.defer_iw = { .node = { .u_flags = IRQ_WORK_HARD_IRQ },
		      .func = srcu_defer_drain },
	__SRCU_DEP_MAP_INIT(unwind_srcu)
};
#elif defined(__SAFE_C__) && !defined(CONFIG_TINY_SRCU)
static void safec_unwind_srcu_noop_work(struct work_struct *w) {}
static DEFINE_PER_CPU(struct srcu_data, unwind_srcu_srcu_data);
__unsafe static struct srcu_usage unwind_srcu_srcu_usage = {
	.lock = __RAW_SPIN_LOCK_INITIALIZER(unwind_srcu_srcu_usage.lock),
	.srcu_gp_seq = SRCU_GP_SEQ_INITIAL_VAL,
	.srcu_gp_seq_needed = SRCU_GP_SEQ_INITIAL_VAL_WITH_STATE,
	.srcu_gp_seq_needed_exp = SRCU_GP_SEQ_INITIAL_VAL,
	.work = __DELAYED_WORK_INITIALIZER(unwind_srcu_srcu_usage.work,
					   safec_unwind_srcu_noop_work, 0),
};
__unsafe static struct srcu_struct unwind_srcu =
	__SRCU_STRUCT_INIT(unwind_srcu, unwind_srcu_srcu_usage,
			   unwind_srcu_srcu_data, 0);
#else
__unsafe DEFINE_STATIC_SRCU(unwind_srcu);
#endif

static inline bool unwind_pending(struct unwind_task_info *info)
{
	return atomic_long_read(&info->unwind_mask) & UNWIND_PENDING;
}

/*
 * This is a unique percpu identifier for a given task entry context.
 * Conceptually, it's incremented every time the CPU enters the kernel from
 * user space, so that each "entry context" on the CPU gets a unique ID.  In
 * reality, as an optimization, it's only incremented on demand for the first
 * deferred unwind request after a given entry-from-user.
 *
 * It's combined with the CPU id to make a systemwide-unique "context cookie".
 */
static DEFINE_PER_CPU(u32, unwind_ctx_ctr);

/*
 * The context cookie is a unique identifier that is assigned to a user
 * space stacktrace. As the user space stacktrace remains the same while
 * the task is in the kernel, the cookie is an identifier for the stacktrace.
 * Although it is possible for the stacktrace to get another cookie if another
 * request is made after the cookie was cleared and before reentering user
 * space.
 */
__unsafe static __always_inline u32 __safec_unwind_ctx_ctr_next(u32 cnt)
{
	return cnt | (__this_cpu_read(unwind_ctx_ctr) + 2);
}

__unsafe static __always_inline void __safec_unwind_ctx_ctr_write(u32 cnt)
{
	__this_cpu_write(unwind_ctx_ctr, cnt);
}

static u64 get_cookie(struct unwind_task_info *info)
{
	u32 cnt = 1;

	lockdep_assert_irqs_disabled();

	if (info->id.cpu)
		return info->id.id;

	/* LSB is always set to ensure 0 is an invalid value */
	cnt = __safec_unwind_ctx_ctr_next(cnt);
	if (try_assign_cnt(info, cnt)) {
		/* Update the per cpu counter */
		__safec_unwind_ctx_ctr_write(cnt);
	}
	/* Interrupts are disabled, the CPU will always be same */
	info->id.cpu = smp_processor_id() + 1; /* Must be non zero */

	return info->id.id;
}

__unsafe static __always_inline int
__safec_unwind_user_faultable_cur(struct unwind_stacktrace *trace)
{
	struct unwind_task_info *info = &current->unwind_info;
	struct unwind_cache *cache;

	if (!current->mm)
		return -EINVAL;

	if (!info->cache) {
		info->cache = kzalloc_flex(*cache, entries, UNWIND_MAX_ENTRIES);
		if (!info->cache)
			return -ENOMEM;
	}

	cache = info->cache;
	trace->entries = cache->entries;
	trace->nr = cache->nr_entries;
	/*
	 * The user stack has already been previously unwound in this
	 * entry context.  Skip the unwind and use the cache.
	 */
	if (trace->nr)
		return 0;

	unwind_user(trace, UNWIND_MAX_ENTRIES);

	cache->nr_entries = trace->nr;

	/* Clear nr_entries on way back to user space */
	atomic_long_or(UNWIND_USED, &info->unwind_mask);

	return 0;
}

int unwind_user_faultable(struct unwind_stacktrace *trace)
{
	/* Should always be called from faultable context */
	might_fault();

	return __safec_unwind_user_faultable_cur(trace);
}

__unsafe static __always_inline void
__safec_process_unwind_callbacks(struct unwind_task_info *info,
				 struct unwind_stacktrace *trace,
				 unsigned long bits, u64 cookie)
{
	struct unwind_work *work;
	int idx = srcu_read_lock(&unwind_srcu);

	list_for_each_entry_srcu(work, &callbacks, list,
				 srcu_read_lock_held(&unwind_srcu)) {
		if (test_bit(work->bit, &bits)) {
			work->func(work, trace, cookie);
			if (info->cache)
				info->cache->unwind_completed |= BIT(work->bit);
		}
	}
	srcu_read_unlock(&unwind_srcu, idx);
}

static void process_unwind_deferred(struct task_struct *task)
{
	struct unwind_task_info *info = &task->unwind_info;
	struct unwind_stacktrace trace;
	unsigned long bits;
	u64 cookie;

	if (WARN_ON_ONCE(!unwind_pending(info)))
		return;

	/* Clear pending bit but make sure to have the current bits */
	bits = atomic_long_fetch_andnot(UNWIND_PENDING,
					&info->unwind_mask);
	/*
	 * From here on out, the callback must always be called, even if it's
	 * just an empty trace.
	 */
	trace.nr = 0;
	trace.entries = NULL;

	unwind_user_faultable(&trace);

	__unsafe {
		if (info->cache)
			bits &= ~(info->cache->unwind_completed);
	}

	cookie = info->id.id;

	__safec_process_unwind_callbacks(info, &trace, bits, cookie);
}

__unsafe static __always_inline void __safec_unwind_deferred_cur(void)
{
	process_unwind_deferred(current);
}

static void unwind_deferred_task_work(struct callback_head *head)
{
	__safec_unwind_deferred_cur();
}

__unsafe static __always_inline bool __safec_cur_unwind_pending(void)
{
	return unwind_pending(&current->unwind_info);
}

__unsafe static __always_inline void
__safec_cur_unwind_cancel_tw(struct task_struct *task)
{
	task_work_cancel(task, &current->unwind_info.work);
}

void unwind_deferred_task_exit(struct task_struct *task)
{
	if (!__safec_cur_unwind_pending())
		return;

	process_unwind_deferred(task);

	__safec_cur_unwind_cancel_tw(task);
}

__unsafe static __always_inline bool __safec_cur_can_unwind_user(void)
{
	return !(current->flags & (PF_KTHREAD | PF_EXITING)) &&
	       user_mode(task_pt_regs(current));
}

__unsafe static __always_inline int
__safec_cur_unwind_req_locked(unsigned long bit, int twa_mode, u64 *cookie)
{
	struct unwind_task_info *info = &current->unwind_info;
	unsigned long old, bits, flags;
	int ret;

	local_irq_save(flags);

	*cookie = get_cookie(info);

	old = atomic_long_read(&info->unwind_mask);

	/* Is this already queued or executed */
	if (old & bit) {
		ret = 1;
		goto out;
	}

	/*
	 * This work's bit hasn't been set yet. Now set it with the PENDING
	 * bit and fetch the current value of unwind_mask. If ether the
	 * work's bit or PENDING was already set, then this is already queued
	 * to have a callback.
	 */
	bits = UNWIND_PENDING | bit;
	old = atomic_long_fetch_or(bits, &info->unwind_mask);
	if (old & bits) {
		/*
		 * If the work's bit was set, whatever set it had better
		 * have also set pending and queued a callback.
		 */
		WARN_ON_ONCE(!(old & UNWIND_PENDING));
		ret = old & bit;
		goto out;
	}

	/* The work has been claimed, now schedule it. */
	ret = task_work_add(current, &info->work, twa_mode);

	if (WARN_ON_ONCE(ret))
		atomic_long_set(&info->unwind_mask, 0);

out:
	local_irq_restore(flags);
	return ret;
}

int unwind_deferred_request(struct unwind_work *work, u64 *cookie)
{
	int twa_mode = TWA_RESUME;
	unsigned long bit;

	*cookie = 0;

	if (!__safec_cur_can_unwind_user())
		return -EINVAL;

	/*
	 * NMI requires having safe cmpxchg operations.
	 * Trigger a warning to make it obvious that an architecture
	 * is using this in NMI when it should not be.
	 */
	if (in_nmi()) {
		if (WARN_ON_ONCE(!CAN_USE_IN_NMI))
			return -EINVAL;
		twa_mode = TWA_NMI_CURRENT;
	}

	/* Do not allow cancelled works to request again */
	bit = READ_ONCE(work->bit);
	if (WARN_ON_ONCE(bit < 0))
		return -EINVAL;

	/* Only need the mask now */
	bit = BIT(bit);

	return __safec_cur_unwind_req_locked(bit, twa_mode, cookie);
}

__unsafe static __always_inline void
__safec_unwind_clear_bit_all_threads(int bit)
{
	struct task_struct *g, *t;

	rcu_read_lock();
	/* Clear this bit from all threads */
	for_each_process_thread(g, t) {
		atomic_long_andnot(BIT(bit),
				   &t->unwind_info.unwind_mask);
		if (t->unwind_info.cache)
			clear_bit(bit, &t->unwind_info.cache->unwind_completed);
	}
	rcu_read_unlock();
}

__unsafe static __always_inline void __safec_unwind_sync_srcu(void)
{
	synchronize_srcu(&unwind_srcu);
}

void unwind_deferred_cancel(struct unwind_work *work)
{
	int bit;

	if (!work)
		return;

	bit = work->bit;

	/* No work should be using a reserved bit */
	if (WARN_ON_ONCE(BIT(bit) & RESERVED_BITS))
		return;

	mutex_lock(&callback_mutex);
	list_del_rcu(&work->list);

	/* Do not allow any more requests and prevent callbacks */
	work->bit = -1;

	__clear_bit(bit, &unwind_mask);

	__safec_unwind_sync_srcu();

	__safec_unwind_clear_bit_all_threads(bit);
	mutex_unlock(&callback_mutex);
}

__unsafe static __always_inline void __safec_zero_unwind_work(struct unwind_work *work)
{
	memset(work, 0, sizeof(*work));
}

__unsafe static __always_inline void __safec_zero_unwind_info(struct unwind_task_info *info)
{
	memset(info, 0, sizeof(*info));
}

static __always_inline void __safec_free_unwind_cache(struct unwind_task_info *info)
{
	__unsafe { kfree(info->cache); }
}

__unsafe static __always_inline void __safec_task_unwind_cancel(struct task_struct *task)
{
	task_work_cancel(task, &task->unwind_info.work);
}

int unwind_deferred_init(struct unwind_work *work, unwind_callback_t func)
{
	__safec_zero_unwind_work(work);

	mutex_lock(&callback_mutex);

	/* See if there's a bit in the mask available */
	if (unwind_mask == ~0UL) {
		mutex_unlock(&callback_mutex);
		return -EBUSY;
	}

	work->bit = ffz(unwind_mask);
	__set_bit(work->bit, &unwind_mask);

	list_add_rcu(&work->list, &callbacks);
	work->func = func;
	mutex_unlock(&callback_mutex);
	return 0;
}

void unwind_task_init(struct task_struct *task)
{
	struct unwind_task_info *info = &task->unwind_info;

	__safec_zero_unwind_info(info);
	init_task_work(&info->work, unwind_deferred_task_work);
	atomic_long_set(&info->unwind_mask, 0);
}

void unwind_task_free(struct task_struct *task)
{
	struct unwind_task_info *info = &task->unwind_info;

	__safec_free_unwind_cache(info);
	__safec_task_unwind_cancel(task);
}
