/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_SCHED_WAKE_Q_H
#define _LINUX_SCHED_WAKE_Q_H

/*
 * Wake-queues are lists of tasks with a pending wakeup, whose
 * callers have already marked the task as woken internally,
 * and can thus carry on. A common use case is being able to
 * do the wakeups once the corresponding user lock as been
 * released.
 *
 * We hold reference to each task in the list across the wakeup,
 * thus guaranteeing that the memory is still valid by the time
 * the actual wakeups are performed in wake_up_q().
 *
 * One per task suffices, because there's never a need for a task to be
 * in two wake queues simultaneously; it is forbidden to abandon a task
 * in a wake queue (a call to wake_up_q() _must_ follow), so if a task is
 * already in a wake queue, the wakeup will happen soon and the second
 * waker can just skip it.
 *
 * The DEFINE_WAKE_Q macro declares and initializes the list head.
 * wake_up_q() does NOT reinitialize the list; it's expected to be
 * called near the end of a function. Otherwise, the list can be
 * re-initialized for later re-use by wake_q_init().
 *
 * NOTE that this can cause spurious wakeups. schedule() callers
 * must ensure the call is done inside a loop, confirming that the
 * wakeup condition has in fact occurred.
 *
 * NOTE that there is no guarantee the wakeup will happen any later than the
 * wake_q_add() location. Therefore task must be ready to be woken at the
 * location of the wake_q_add().
 */

#include <linux/sched.h>

struct wake_q_head;

struct __safec_wake_q_cursor {
#ifdef __SAFE_C__
	struct wake_q_node *_Unchecked __safec_nullable node;
#else
	struct wake_q_node *node;
#endif
};

#ifdef __SAFE_C__
__unsafe static __always_inline struct wake_q_node *_Unchecked
__safec_wake_q_tail(void)
{
	return __unsafe_forge_single(struct wake_q_node *_Unchecked, 0x01);
}
#define WAKE_Q_TAIL __safec_wake_q_tail()

__unsafe static inline void __safec_wake_q_init_legacy(struct wake_q_head *head);
__unsafe static inline bool __safec_wake_q_empty_legacy(struct wake_q_head *head);
__unsafe static inline bool
__safec_wake_q_try_add_legacy(struct wake_q_head *head, struct wake_q_node *node);
__unsafe static inline void
__safec_wake_q_begin_legacy(struct __safec_wake_q_cursor *cursor,
			    const struct wake_q_head *head);
__unsafe static inline struct task_struct *__safec_nullable
__safec_wake_q_pop_task_legacy(struct __safec_wake_q_cursor *cursor);

__unsafe static inline void wake_q_init(struct wake_q_head *head)
{
	__safec_wake_q_init_legacy(head);
}

__unsafe static inline bool wake_q_empty(struct wake_q_head *head)
{
	return __safec_wake_q_empty_legacy(head);
}

__unsafe static inline bool
__safec_wake_q_try_add(struct wake_q_head *head, struct wake_q_node *node)
{
	return __safec_wake_q_try_add_legacy(head, node);
}

__unsafe static inline void
__safec_wake_q_begin(struct __safec_wake_q_cursor *cursor,
		     const struct wake_q_head *head)
{
	__safec_wake_q_begin_legacy(cursor, head);
}

__unsafe static inline struct task_struct *__safec_nullable
__safec_wake_q_pop_task(struct __safec_wake_q_cursor *cursor)
{
	return __safec_wake_q_pop_task_legacy(cursor);
}
#else
#define WAKE_Q_TAIL ((struct wake_q_node *) 0x01)
static inline void wake_q_init(struct wake_q_head *head);
#endif

extern void wake_q_add(struct wake_q_head *head, struct task_struct *task);
extern void wake_q_add_safe(struct wake_q_head *head, struct task_struct *task);
extern void wake_up_q(struct wake_q_head *head);

/* Spin unlock helpers to unlock and call wake_up_q with preempt disabled */
__unsafe static inline
void raw_spin_unlock_wake(raw_spinlock_t *lock,
			  struct wake_q_head *__safec_nullable wake_q)
	__releases(lock)
{
	guard(preempt)();
	raw_spin_unlock(lock);
	if (wake_q) {
		wake_up_q(wake_q);
		wake_q_init(wake_q);
	}
}

__unsafe static inline
void raw_spin_unlock_irq_wake(raw_spinlock_t *lock,
			      struct wake_q_head *__safec_nullable wake_q)
	__releases(lock)
{
	guard(preempt)();
	raw_spin_unlock_irq(lock);
	if (wake_q) {
		wake_up_q(wake_q);
		wake_q_init(wake_q);
	}
}

__unsafe static inline
void raw_spin_unlock_irqrestore_wake(raw_spinlock_t *lock, unsigned long flags,
				     struct wake_q_head *__safec_nullable wake_q)
	__releases(lock)
{
	guard(preempt)();
	raw_spin_unlock_irqrestore(lock, flags);
	if (wake_q) {
		wake_up_q(wake_q);
		wake_q_init(wake_q);
	}
}

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

struct wake_q_head {
	struct wake_q_node *first;
	struct wake_q_node **lastp;
};

#define WAKE_Q_HEAD_INITIALIZER(name)				\
	{ WAKE_Q_TAIL, &name.first }

#ifdef __SAFE_C__
#define DEFINE_WAKE_Q(name)					\
	struct wake_q_head name;				\
	wake_q_init(&name)
#else
#define DEFINE_WAKE_Q(name)					\
	struct wake_q_head name = WAKE_Q_HEAD_INITIALIZER(name)
#endif

#ifdef __SAFE_C__
__unsafe static inline void __safec_wake_q_init_legacy(struct wake_q_head *head)
{
	head->first = WAKE_Q_TAIL;
	head->lastp = &head->first;
}

__unsafe static inline bool __safec_wake_q_empty_legacy(struct wake_q_head *head)
{
	return head->first == WAKE_Q_TAIL;
}

__unsafe static inline bool
__safec_wake_q_try_add_legacy(struct wake_q_head *head, struct wake_q_node *node)
{
	smp_mb__before_atomic();
	if (unlikely(cmpxchg_relaxed(&node->next, NULL, WAKE_Q_TAIL)))
		return false;

	*head->lastp = node;
	head->lastp = &node->next;
	return true;
}

__unsafe static inline void
__safec_wake_q_begin_legacy(struct __safec_wake_q_cursor *cursor,
			    const struct wake_q_head *head)
{
	cursor->node = head->first;
}

__unsafe static inline struct task_struct *__safec_nullable
__safec_wake_q_pop_task_legacy(struct __safec_wake_q_cursor *cursor)
{
	struct wake_q_node *__safec_nullable node = cursor->node;
	struct task_struct *task;

	if (!node || node == WAKE_Q_TAIL)
		return NULL;

	task = container_of(node, struct task_struct, wake_q);
	cursor->node = node->next;
	/* pairs with cmpxchg_relaxed() in __wake_q_add() */
	WRITE_ONCE(task->wake_q.next, NULL);
	return task;
}
#else
static inline void wake_q_init(struct wake_q_head *head)
{
	head->first = WAKE_Q_TAIL;
	head->lastp = &head->first;
}

static inline bool wake_q_empty(struct wake_q_head *head)
{
	return head->first == WAKE_Q_TAIL;
}

static inline bool
__safec_wake_q_try_add(struct wake_q_head *head, struct wake_q_node *node)
{
	smp_mb__before_atomic();
	if (unlikely(cmpxchg_relaxed(&node->next, NULL, WAKE_Q_TAIL)))
		return false;

	*head->lastp = node;
	head->lastp = &node->next;
	return true;
}

static inline void
__safec_wake_q_begin(struct __safec_wake_q_cursor *cursor,
		     const struct wake_q_head *head)
{
	cursor->node = head->first;
}

static inline struct task_struct *
__safec_wake_q_pop_task(struct __safec_wake_q_cursor *cursor)
{
	struct wake_q_node *node = cursor->node;
	struct task_struct *task;

	if (!node || node == WAKE_Q_TAIL)
		return NULL;

	task = container_of(node, struct task_struct, wake_q);
	cursor->node = node->next;
	/* pairs with cmpxchg_relaxed() in __wake_q_add() */
	WRITE_ONCE(task->wake_q.next, NULL);
	return task;
}
#endif
#endif /* _LINUX_SCHED_WAKE_Q_H */
