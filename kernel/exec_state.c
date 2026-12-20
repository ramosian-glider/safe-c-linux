// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Christian Brauner <brauner@kernel.org> */
#include <linux/init.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/sched/coredump.h>
#include <linux/sched/exec_state.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/user_namespace.h>

#ifdef __SAFE_C__
static unsigned long task_exec_state_cachep_addr __unsafe;

static __always_inline void
__safec_set_exec_state_cachep(struct kmem_cache *__safec_nullable s)
{
	__unsafe { task_exec_state_cachep_addr = (unsigned long)s; }
}

__unsafe static __always_inline void
__safec_free_exec_state(struct task_exec_state *p)
{
	struct kmem_cache *__safec_nullable s =
		__unsafe_forge_single(struct kmem_cache *__safec_nullable,
				      task_exec_state_cachep_addr);

	if (likely(s))
		kmem_cache_free(s, p);
}

__unsafe static __always_inline struct task_exec_state *__safec_nullable
__safec_alloc_exec_state(struct user_namespace *user_ns)
{
	struct kmem_cache *__safec_nullable s =
		__unsafe_forge_single(struct kmem_cache *__safec_nullable,
				      task_exec_state_cachep_addr);
	struct task_exec_state *__safec_nullable __single exec_state;

	if (unlikely(!s))
		return NULL;
	exec_state = kmem_cache_alloc(s, GFP_KERNEL);
	if (!exec_state)
		return NULL;
	refcount_set(&exec_state->count, 1);
	exec_state->dumpable = TASK_DUMPABLE_OFF;
	exec_state->user_ns = get_user_ns(user_ns);
	return exec_state;
}
#else
static struct kmem_cache *task_exec_state_cachep;
#define __safec_set_exec_state_cachep(s) (task_exec_state_cachep = (s))
#define __safec_free_exec_state(p)					\
	do {								\
		if (likely(task_exec_state_cachep))			\
			kmem_cache_free(task_exec_state_cachep, (p));	\
	} while (0)
static __always_inline struct task_exec_state *
__safec_alloc_exec_state(struct user_namespace *user_ns)
{
	struct task_exec_state *exec_state;

	if (unlikely(!task_exec_state_cachep))
		return NULL;
	exec_state = kmem_cache_alloc(task_exec_state_cachep, GFP_KERNEL);
	if (!exec_state)
		return NULL;
	refcount_set(&exec_state->count, 1);
	exec_state->dumpable = TASK_DUMPABLE_OFF;
	exec_state->user_ns = get_user_ns(user_ns);
	return exec_state;
}
#endif

__unsafe static __always_inline struct task_exec_state *
__safec_rcu_to_exec_state(struct rcu_head *rcu)
{
	return container_of(rcu, struct task_exec_state, rcu);
}

__unsafe static __always_inline struct task_exec_state *
__safec_exec_state_rcu_check(const struct task_struct *tsk)
{
	struct task_exec_state *exec_state;

	exec_state = rcu_dereference_check(tsk->exec_state,
					   lockdep_is_held(&tsk->alloc_lock));
	if (!exec_state) {
		WARN_ON_ONCE(1);
		return __unsafe_forge_single(struct task_exec_state *, 0);
	}
	return exec_state;
}

__unsafe static __always_inline struct task_exec_state *
__safec_exec_state_replace(struct task_struct *tsk,
			   struct task_exec_state *exec_state)
{
	return rcu_replace_pointer(tsk->exec_state, exec_state, true);
}

__unsafe static __always_inline struct task_exec_state *__safec_nullable
__safec_exec_state_deref_protected(struct task_struct *tsk)
{
	return rcu_dereference_protected(tsk->exec_state, true);
}

__unsafe static __always_inline void
__safec_exec_state_assign(struct task_struct *tsk, struct task_exec_state *dst)
{
	rcu_assign_pointer(tsk->exec_state, dst);
}

__unsafe static __always_inline struct task_exec_state *__safec_nullable
__safec_exec_state_deref(struct task_struct *task)
{
	return rcu_dereference(task->exec_state);
}

static void __free_task_exec_state(struct rcu_head *rcu)
{
	struct task_exec_state *exec_state = __safec_rcu_to_exec_state(rcu);

	__unsafe { put_user_ns(exec_state->user_ns); }
	__safec_free_exec_state(exec_state);
}

void put_task_exec_state(struct task_exec_state *exec_state)
{
	if (exec_state && refcount_dec_and_test(&exec_state->count))
		call_rcu(&exec_state->rcu, __free_task_exec_state);
}

struct task_exec_state *__safec_nullable alloc_task_exec_state(struct user_namespace *user_ns)
{
	return __safec_alloc_exec_state(user_ns);
}

struct task_exec_state *task_exec_state_rcu(const struct task_struct *tsk)
{
	return __safec_exec_state_rcu_check(tsk);
}

struct task_exec_state *task_exec_state_replace(struct task_struct *tsk,
						struct task_exec_state *exec_state)
{
	/*
	 * Updates must hold both locks so callers needing a consistent
	 * snapshot of mm + dumpability are covered.
	 */
	lockdep_assert_held(&tsk->alloc_lock);
	lockdep_assert_held_write(&tsk->signal->exec_update_lock);

	return __safec_exec_state_replace(tsk, exec_state);
}

/*
 * The non-CLONE_VM clone path: allocate a fresh exec_state and
 * inherit the parent's dumpable mode and user_ns reference.  CLONE_VM
 * siblings refcount-share via copy_exec_state() in fork.c; only this
 * path and execve() ever allocate.
 */
__unsafe static __always_inline int
__safec_copy_current_exec_state(struct task_struct *tsk)
{
	struct task_exec_state *__safec_nullable src;
	struct task_exec_state *__safec_nullable dst;

	src = __safec_exec_state_deref_protected(current);
	if (!src)
		return -ENOMEM;
	dst = alloc_task_exec_state(src->user_ns);
	if (!dst)
		return -ENOMEM;
	dst->dumpable = READ_ONCE(src->dumpable);
	__safec_exec_state_assign(tsk, dst);
	return 0;
}

__unsafe static __always_inline void
__safec_set_current_dumpable(enum task_dumpable value)
{
	struct task_exec_state *__safec_nullable __single exec_state;

	exec_state = __safec_exec_state_deref_protected(current);
	/* mm-less tasks share init_task's exec_state; never mutate it */
	if (!exec_state || WARN_ON_ONCE(exec_state == &init_task_exec_state))
		return;
	WRITE_ONCE(exec_state->dumpable, value);
}

int task_exec_state_copy(struct task_struct *tsk)
{
	return __safec_copy_current_exec_state(tsk);
}

/*
 * Store TASK_DUMPABLE_* on current->exec_state.  All callers
 * (commit_creds, begin_new_exec, prctl(PR_SET_DUMPABLE)) act on the
 * running task, which guarantees ->exec_state is allocated and cannot
 * be replaced under us.
 */
void task_exec_state_set_dumpable(enum task_dumpable value)
{
	if (WARN_ON_ONCE(value > TASK_DUMPABLE_ROOT))
		value = TASK_DUMPABLE_OFF;

	__safec_set_current_dumpable(value);
}

enum task_dumpable task_exec_state_get_dumpable(struct task_struct *task)
{
	struct task_exec_state *__safec_nullable __single exec_state;
	enum task_dumpable dumpable;

	rcu_read_lock();
	exec_state = __safec_exec_state_deref(task);
	dumpable = exec_state ? READ_ONCE(exec_state->dumpable) : TASK_DUMPABLE_OFF;
	rcu_read_unlock();
	return dumpable;
}

void __init exec_state_init(void)
{
	__safec_set_exec_state_cachep(kmem_cache_create("task_exec_state",
			sizeof(struct task_exec_state), 0,
			SLAB_HWCACHE_ALIGN | SLAB_PANIC | SLAB_ACCOUNT,
			NULL));
}
