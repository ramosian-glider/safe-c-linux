/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_RCUWAIT_H_
#define _LINUX_RCUWAIT_H_

#include <linux/rcupdate.h>
#include <linux/sched/signal.h>
#include <linux/types.h>

#ifdef __SAFE_C__
#define __RCUWAIT_INITIALIZER(name)		\
	{ .task = (struct task_struct __rcu *_Unchecked __safec_nullable)0, }
#else
#define __RCUWAIT_INITIALIZER(name)		\
	{ .task = NULL, }
#endif

static inline void rcuwait_init(struct rcuwait *w)
{
#ifdef __SAFE_C__
	w->task = (struct task_struct __rcu *_Unchecked __safec_nullable)0;
#else
	w->task = NULL;
#endif
}

/*
 * Note: this provides no serialization and, just as with waitqueues,
 * requires care to estimate as to whether or not the wait is active.
 */
__unsafe static inline int rcuwait_active(struct rcuwait *w)
{
	return !!rcu_access_pointer(w->task);
}

extern int rcuwait_wake_up(struct rcuwait *w);

/*
 * The caller is responsible for locking around rcuwait_wait_event(),
 * and [prepare_to/finish]_rcuwait() such that writes to @task are
 * properly serialized.
 */

__unsafe static inline void prepare_to_rcuwait(struct rcuwait *w)
{
	rcu_assign_pointer(w->task, current);
}

#ifdef __SAFE_C__
__unsafe static __always_inline void
__safec_rcuwait_set_current_state(unsigned int state)
{
	set_current_state(state);
}

__unsafe static __always_inline bool
__safec_rcuwait_signal_pending_state(unsigned int state)
{
	return signal_pending_state(state, current);
}
#else
#define __safec_rcuwait_set_current_state(state) set_current_state(state)
#define __safec_rcuwait_signal_pending_state(state) signal_pending_state(state, current)
#endif

extern void finish_rcuwait(struct rcuwait *w);

#define ___rcuwait_wait_event(w, condition, state, ret, cmd)		\
({									\
	long __ret = ret;						\
	prepare_to_rcuwait(w);						\
	for (;;) {							\
		/*							\
		 * Implicit barrier (A) pairs with (B) in		\
		 * rcuwait_wake_up().					\
		 */							\
		__safec_rcuwait_set_current_state(state);		\
		if (condition)						\
			break;						\
									\
		if (__safec_rcuwait_signal_pending_state(state)) {	\
			__ret = -EINTR;					\
			break;						\
		}							\
									\
		cmd;							\
	}								\
	finish_rcuwait(w);						\
	__ret;								\
})

#define rcuwait_wait_event(w, condition, state)				\
	___rcuwait_wait_event(w, condition, state, 0, schedule())

#define __rcuwait_wait_event_timeout(w, condition, state, timeout)	\
	___rcuwait_wait_event(w, ___wait_cond_timeout(condition),	\
			      state, timeout,				\
			      __ret = schedule_timeout(__ret))

#define rcuwait_wait_event_timeout(w, condition, state, timeout)	\
({									\
	long __ret = timeout;						\
	if (!___wait_cond_timeout(condition))				\
		__ret = __rcuwait_wait_event_timeout(w, condition,	\
						     state, timeout);	\
	__ret;								\
})

#endif /* _LINUX_RCUWAIT_H_ */
