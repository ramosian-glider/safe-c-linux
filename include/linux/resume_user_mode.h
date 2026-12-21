/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef LINUX_RESUME_USER_MODE_H
#define LINUX_RESUME_USER_MODE_H

#include <linux/sched.h>
#include <linux/task_work.h>
#include <linux/memcontrol.h>
#include <linux/rseq.h>
#include <linux/blk-cgroup.h>

/**
 * set_notify_resume - cause resume_user_mode_work() to be called
 * @task:		task that will call resume_user_mode_work()
 *
 * Calling this arranges that @task will call resume_user_mode_work()
 * before returning to user mode.  If it's already running in user mode,
 * it will enter the kernel and call resume_user_mode_work() soon.
 * If it's blocked, it will not be woken.
 */
static inline void set_notify_resume(struct task_struct *task)
{
	if (!test_and_set_tsk_thread_flag(task, TIF_NOTIFY_RESUME))
		kick_process(task);
}


/**
 * resume_user_mode_work - Perform work before returning to user mode
 * @regs:		user-mode registers of @current task
 *
 * This is called when %TIF_NOTIFY_RESUME has been set.  Now we are
 * about to return to user mode, and the user state in @regs can be
 * inspected or adjusted.  The caller in arch code has cleared
 * %TIF_NOTIFY_RESUME before the call.  If the flag gets set again
 * asynchronously, this will be called again before we return to
 * user mode.
 *
 * Called without locks.
 */
#ifdef __SAFE_C__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-unsafe"
__unsafe static __always_inline void __safec_clear_tif_notify_resume(void)
{
	clear_thread_flag(TIF_NOTIFY_RESUME);
}

__unsafe static __always_inline bool __safec_task_work_pending(void)
{
	return task_work_pending(current);
}

#ifdef CONFIG_KEYS_REQUEST_CACHE
__unsafe static __always_inline void __safec_put_cached_requested_key(void)
{
	if (unlikely(current->cached_requested_key)) {
		key_put(current->cached_requested_key);
		current->cached_requested_key = NULL;
	}
}
#endif
#pragma clang diagnostic pop
#else
#define __safec_clear_tif_notify_resume() clear_thread_flag(TIF_NOTIFY_RESUME)
#define __safec_task_work_pending() task_work_pending(current)
#ifdef CONFIG_KEYS_REQUEST_CACHE
#define __safec_put_cached_requested_key() do {				\
	if (unlikely(current->cached_requested_key)) {			\
		key_put(current->cached_requested_key);			\
		current->cached_requested_key = NULL;			\
	}								\
} while (0)
#endif
#endif

static inline void resume_user_mode_work(struct pt_regs *regs)
{
	__safec_clear_tif_notify_resume();
	/*
	 * This barrier pairs with task_work_add()->set_notify_resume() after
	 * hlist_add_head(task->task_works);
	 */
	smp_mb__after_atomic();
	if (unlikely(__safec_task_work_pending()))
		task_work_run();

#ifdef CONFIG_KEYS_REQUEST_CACHE
	__safec_put_cached_requested_key();
#endif

	mem_cgroup_handle_over_high(GFP_KERNEL);
	blkcg_maybe_throttle_current();

	rseq_handle_slowpath(regs);
}

#endif /* LINUX_RESUME_USER_MODE_H */
