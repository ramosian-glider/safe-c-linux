// SPDX-License-Identifier: GPL-2.0-only
/*
 * Common SMP CPU bringup/teardown functions
 */
#include <linux/cpu.h>
#include <linux/err.h>
#include <linux/smp.h>
#include <linux/delay.h>
#include <linux/init.h>
#include <linux/list.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/export.h>
#include <linux/percpu.h>
#include <linux/kthread.h>
#include <linux/smpboot.h>

#include "smpboot.h"

#ifdef CONFIG_GENERIC_SMP_IDLE_THREAD
/*
 * For the hotplug case we keep the task structs around and reuse
 * them.
 */
#ifdef __SAFE_C__
struct safec_idle_thread_box {
	struct task_struct *_Unchecked __safec_nullable tsk;
};

__unsafe static __always_inline struct task_struct *__safec_err_task(long err)
{
	return ERR_PTR(err);
}

__unsafe static __always_inline struct smpboot_thread_data *
__safec_data_to_td(void *data)
{
	return data;
}

__unsafe static __always_inline void *
__safec_td_to_data(struct smpboot_thread_data *td)
{
	return td;
}

static DEFINE_PER_CPU(struct safec_idle_thread_box, idle_threads);

__unsafe static __always_inline void
__safec_idle_thread_set_boot_cpu(unsigned int cpu)
{
	per_cpu(idle_threads, cpu).tsk = current;
}

__unsafe static __always_inline void
__safec_idle_init(unsigned int cpu)
{
	struct task_struct *__safec_nullable __single tsk =
		__unsafe_forge_single(struct task_struct *__safec_nullable,
				      per_cpu(idle_threads, cpu).tsk);

	if (!tsk) {
		tsk = fork_idle(cpu);
		if (IS_ERR(tsk))
			pr_err("SMP: fork_idle() failed for CPU %u\n", cpu);
		else
			per_cpu(idle_threads, cpu).tsk = tsk;
	}
}
#else
typedef struct task_struct *__idle_thread_t;
#define __safec_err_task(err) ERR_PTR(err)
#define __safec_data_to_td(data) ((struct smpboot_thread_data *)(data))
#define __safec_td_to_data(td) ((void *)(td))
static DEFINE_PER_CPU(__idle_thread_t, idle_threads);
#define __safec_idle_thread_set_boot_cpu(cpu) (per_cpu(idle_threads, cpu) = current)
static __always_inline void __safec_idle_init(unsigned int cpu)
{
	struct task_struct *tsk = per_cpu(idle_threads, cpu);

	if (!tsk) {
		tsk = fork_idle(cpu);
		if (IS_ERR(tsk))
			pr_err("SMP: fork_idle() failed for CPU %u\n", cpu);
		else
			per_cpu(idle_threads, cpu) = tsk;
	}
}
#endif

__unsafe struct task_struct *idle_thread_get(unsigned int cpu)
{
#ifdef __SAFE_C__
	struct task_struct *__safec_nullable __single tsk =
		__unsafe_forge_single(struct task_struct *__safec_nullable,
				      per_cpu(idle_threads, cpu).tsk);
#else
	struct task_struct *tsk = per_cpu(idle_threads, cpu);
#endif

	if (!tsk)
		return __safec_err_task(-ENOMEM);
	return tsk;
}

void __init idle_thread_set_boot_cpu(void)
{
	__safec_idle_thread_set_boot_cpu(smp_processor_id());
}

/**
 * idle_init - Initialize the idle thread for a cpu
 * @cpu:	The cpu for which the idle thread should be initialized
 *
 * Creates the thread if it does not exist.
 */
static __always_inline void idle_init(unsigned int cpu)
{
	__safec_idle_init(cpu);
}

/**
 * idle_threads_init - Initialize idle threads for all cpus
 */
void __init idle_threads_init(void)
{
	unsigned int cpu, boot_cpu;

	boot_cpu = smp_processor_id();

	for_each_possible_cpu(cpu) {
		if (cpu != boot_cpu)
			idle_init(cpu);
	}
}
#endif

__unsafe static LIST_HEAD(hotplug_threads);
#if defined(__SAFE_C__) && !defined(CONFIG_PREEMPT_RT)
__unsafe static struct mutex smpboot_threads_lock = {
	.owner = ATOMIC_LONG_INIT(0),
	.wait_lock = __RAW_SPIN_LOCK_INITIALIZER(smpboot_threads_lock.wait_lock),
	.first_waiter = NULL
	__DEBUG_MUTEX_INITIALIZER(smpboot_threads_lock)
	__DEP_MAP_MUTEX_INITIALIZER(smpboot_threads_lock)
};
#else
__unsafe static DEFINE_MUTEX(smpboot_threads_lock);
#endif

struct smpboot_thread_data {
	unsigned int			cpu;
	unsigned int			status;
	struct smp_hotplug_thread	*_Unchecked ht;
};

__unsafe static __always_inline struct smp_hotplug_thread *
__safec_td_ht(const struct smpboot_thread_data *td)
{
	return __unsafe_forge_single(struct smp_hotplug_thread *, td->ht);
}

__unsafe static __always_inline struct smpboot_thread_data *__safec_nullable
__safec_alloc_td(struct smp_hotplug_thread *ht, unsigned int cpu)
{
	struct smpboot_thread_data *td;

	td = kzalloc_node(sizeof(*td), GFP_KERNEL, cpu_to_node(cpu));
	if (!td)
		return NULL;
	td->cpu = cpu;
	td->ht = ht;
	return td;
}

__unsafe static __always_inline void
__safec_free_td(struct smpboot_thread_data *td)
{
	kfree(td);
}

__unsafe static __always_inline struct task_struct *__safec_nullable
__safec_ht_get_tsk(struct smp_hotplug_thread *ht, unsigned int cpu)
{
	return *per_cpu_ptr(ht->store, cpu);
}

__unsafe static __always_inline void
__safec_ht_set_tsk(const struct smp_hotplug_thread *ht, unsigned int cpu,
		   const struct task_struct *tsk)
{
	*per_cpu_ptr(ht->store, cpu) = (struct task_struct *)tsk;
}

__unsafe static __always_inline void
__safec_ht_clear_tsk(struct smp_hotplug_thread *ht, unsigned int cpu)
{
	*per_cpu_ptr(ht->store, cpu) = NULL;
}

__unsafe static __always_inline bool
__safec_ht_has_create(const struct smp_hotplug_thread *ht)
{
	return ht->create != NULL;
}

__unsafe static __always_inline void
__safec_ht_call_create(struct smp_hotplug_thread *ht, unsigned int cpu)
{
	if (ht->create)
		ht->create(cpu);
}

__unsafe static __always_inline struct smp_hotplug_thread *__safec_nullable
__safec_ht_next(struct list_head *head, struct smp_hotplug_thread *__safec_nullable cur)
{
	struct list_head *pos = cur ? cur->list.next : head->next;

	if (pos == head)
		return NULL;
	return list_entry(pos, struct smp_hotplug_thread, list);
}

__unsafe static __always_inline struct smp_hotplug_thread *__safec_nullable
__safec_ht_prev(struct list_head *head, struct smp_hotplug_thread *__safec_nullable cur)
{
	struct list_head *pos = cur ? cur->list.prev : head->prev;

	if (pos == head)
		return NULL;
	return list_entry(pos, struct smp_hotplug_thread, list);
}

enum {
	HP_THREAD_NONE = 0,
	HP_THREAD_ACTIVE,
	HP_THREAD_PARKED,
};

/**
 * smpboot_thread_fn - percpu hotplug thread loop function
 * @data:	thread data pointer
 *
 * Checks for thread stop and park conditions. Calls the necessary
 * setup, cleanup, park and unpark functions for the registered
 * thread.
 *
 * Returns 1 when the thread should exit, 0 otherwise.
 */
__unsafe static __always_inline void __safec_set_current_interruptible(void)
{
	set_current_state(TASK_INTERRUPTIBLE);
}

__unsafe static __always_inline void __safec_set_current_running(void)
{
	__set_current_state(TASK_RUNNING);
}

__unsafe static __always_inline void __safec_smpboot_preempt_enable(void)
{
	preempt_enable();
}

__unsafe static __always_inline void __safec_bug_on_cpu_mismatch(int cpu)
{
	BUG_ON(cpu != smp_processor_id());
}

__unsafe static __always_inline bool
__safec_ht_should_run(const struct smp_hotplug_thread *ht, unsigned int cpu)
{
	return ht->thread_should_run(cpu);
}

__unsafe static __always_inline void
__safec_ht_thread_fn(const struct smp_hotplug_thread *ht, unsigned int cpu)
{
	ht->thread_fn(cpu);
}

__unsafe static __always_inline void
__safec_ht_cleanup(const struct smp_hotplug_thread *ht, unsigned int cpu, bool online)
{
	if (ht->cleanup)
		ht->cleanup(cpu, online);
}

__unsafe static __always_inline bool
__safec_ht_park(const struct smp_hotplug_thread *ht, unsigned int cpu)
{
	if (!ht->park)
		return false;
	ht->park(cpu);
	return true;
}

__unsafe static __always_inline void
__safec_ht_setup(const struct smp_hotplug_thread *ht, unsigned int cpu)
{
	if (ht->setup)
		ht->setup(cpu);
}

__unsafe static __always_inline void
__safec_ht_unpark(const struct smp_hotplug_thread *ht, unsigned int cpu)
{
	if (ht->unpark)
		ht->unpark(cpu);
}

static int smpboot_thread_fn(void *data)
{
#ifdef __SAFE_C__
	struct smpboot_thread_data *__single td = __safec_data_to_td(data);
#else
	struct smpboot_thread_data *td = data;
#endif
	struct smp_hotplug_thread *ht = __safec_td_ht(td);
	bool should_run;

	while (1) {
		__safec_set_current_interruptible();
		preempt_disable();
		if (kthread_should_stop()) {
			__safec_set_current_running();
			__safec_smpboot_preempt_enable();
			/* cleanup must mirror setup */
			if (td->status != HP_THREAD_NONE)
				__safec_ht_cleanup(ht, td->cpu, cpu_online(td->cpu));
			__safec_free_td(td);
			return 0;
		}

		should_run = td->status == HP_THREAD_ACTIVE && __safec_ht_should_run(ht, td->cpu);
		if (kthread_should_park() && !should_run) {
			__safec_set_current_running();
			__safec_smpboot_preempt_enable();
			if (td->status == HP_THREAD_ACTIVE) {
				__safec_bug_on_cpu_mismatch(td->cpu);
				if (__safec_ht_park(ht, td->cpu))
					td->status = HP_THREAD_PARKED;
			}
			kthread_parkme();
			/* We might have been woken for stop */
			continue;
		}

		__safec_bug_on_cpu_mismatch(td->cpu);

		/* Check for state change setup */
		switch (td->status) {
		case HP_THREAD_NONE:
		{
			__safec_set_current_running();
			__safec_smpboot_preempt_enable();
			__safec_ht_setup(ht, td->cpu);
			td->status = HP_THREAD_ACTIVE;
			continue;
		}

		case HP_THREAD_PARKED:
		{
			__safec_set_current_running();
			__safec_smpboot_preempt_enable();
			__safec_ht_unpark(ht, td->cpu);
			td->status = HP_THREAD_ACTIVE;
			continue;
		}
		}

		if (!should_run) {
			preempt_enable_no_resched();
			schedule();
		} else {
			__safec_set_current_running();
			__safec_smpboot_preempt_enable();
			__safec_ht_thread_fn(ht, td->cpu);
		}
	}
}

__unsafe static __always_inline bool
__safec_is_err(const struct task_struct *ptr)
{
	return IS_ERR(ptr);
}

__unsafe static __always_inline long
__safec_ptr_err(const struct task_struct *ptr)
{
	return PTR_ERR(ptr);
}

__unsafe static __always_inline struct task_struct *
__safec_kthread_create(struct smpboot_thread_data *td, unsigned int cpu)
{
	return kthread_create_on_cpu(smpboot_thread_fn, td, cpu, td->ht->thread_comm);
}

static int
__smpboot_create_thread(struct smp_hotplug_thread *ht, unsigned int cpu)
{
	struct task_struct *tsk;
	struct smpboot_thread_data *td;

	if (__safec_ht_get_tsk(ht, cpu))
		return 0;

	td = __safec_alloc_td(ht, cpu);
	if (!td)
		return -ENOMEM;

	tsk = __safec_kthread_create(td, cpu);
	if (__safec_is_err(tsk)) {
		long err = __safec_ptr_err(tsk);

		__safec_free_td(td);
		return err;
	}
	kthread_set_per_cpu(tsk, cpu);
	/*
	 * Park the thread so that it could start right on the CPU
	 * when it is available.
	 */
	kthread_park(tsk);
	get_task_struct(tsk);
	__safec_ht_set_tsk(ht, cpu, tsk);
	if (__safec_ht_has_create(ht)) {
		/*
		 * Make sure that the task has actually scheduled out
		 * into park position, before calling the create
		 * callback. At least the migration thread callback
		 * requires that the task is off the runqueue.
		 */
		if (!wait_task_inactive(tsk, TASK_PARKED))
			WARN_ON(1);
		else
			__safec_ht_call_create(ht, cpu);
	}
	return 0;
}

int smpboot_create_threads(unsigned int cpu)
{
	struct smp_hotplug_thread *cur;
	int ret = 0;

	mutex_lock(&smpboot_threads_lock);
	for (cur = __safec_ht_next(&hotplug_threads, NULL); cur;
	     cur = __safec_ht_next(&hotplug_threads, cur)) {
		ret = __smpboot_create_thread(cur, cpu);
		if (ret)
			break;
	}
	mutex_unlock(&smpboot_threads_lock);
	return ret;
}

static void smpboot_unpark_thread(struct smp_hotplug_thread *ht, unsigned int cpu)
{
	struct task_struct *__safec_nullable tsk = __safec_ht_get_tsk(ht, cpu);

	if (tsk && !ht->selfparking)
		kthread_unpark(tsk);
}

int smpboot_unpark_threads(unsigned int cpu)
{
	struct smp_hotplug_thread *cur;

	mutex_lock(&smpboot_threads_lock);
	for (cur = __safec_ht_next(&hotplug_threads, NULL); cur;
	     cur = __safec_ht_next(&hotplug_threads, cur))
		smpboot_unpark_thread(cur, cpu);
	mutex_unlock(&smpboot_threads_lock);
	return 0;
}

static void smpboot_park_thread(struct smp_hotplug_thread *ht, unsigned int cpu)
{
	struct task_struct *__safec_nullable tsk = __safec_ht_get_tsk(ht, cpu);

	if (tsk && !ht->selfparking)
		kthread_park(tsk);
}

int smpboot_park_threads(unsigned int cpu)
{
	struct smp_hotplug_thread *cur;

	mutex_lock(&smpboot_threads_lock);
	for (cur = __safec_ht_prev(&hotplug_threads, NULL); cur;
	     cur = __safec_ht_prev(&hotplug_threads, cur))
		smpboot_park_thread(cur, cpu);
	mutex_unlock(&smpboot_threads_lock);
	return 0;
}

static void smpboot_destroy_threads(struct smp_hotplug_thread *ht)
{
	unsigned int cpu;

	/* We need to destroy also the parked threads of offline cpus */
	for_each_possible_cpu(cpu) {
		struct task_struct *__safec_nullable tsk = __safec_ht_get_tsk(ht, cpu);

		if (tsk) {
			kthread_stop_put(tsk);
			__safec_ht_clear_tsk(ht, cpu);
		}
	}
}

/**
 * smpboot_register_percpu_thread - Register a per_cpu thread related
 * 					    to hotplug
 * @plug_thread:	Hotplug thread descriptor
 *
 * Creates and starts the threads on all online cpus.
 */
int smpboot_register_percpu_thread(struct smp_hotplug_thread *plug_thread)
{
	unsigned int cpu;
	int ret = 0;

	cpus_read_lock();
	mutex_lock(&smpboot_threads_lock);
	for_each_online_cpu(cpu) {
		ret = __smpboot_create_thread(plug_thread, cpu);
		if (ret) {
			smpboot_destroy_threads(plug_thread);
			goto out;
		}
		smpboot_unpark_thread(plug_thread, cpu);
	}
	list_add(&plug_thread->list, &hotplug_threads);
out:
	mutex_unlock(&smpboot_threads_lock);
	cpus_read_unlock();
	return ret;
}
EXPORT_SYMBOL_GPL(smpboot_register_percpu_thread);

/**
 * smpboot_unregister_percpu_thread - Unregister a per_cpu thread related to hotplug
 * @plug_thread:	Hotplug thread descriptor
 *
 * Stops all threads on all possible cpus.
 */
void smpboot_unregister_percpu_thread(struct smp_hotplug_thread *plug_thread)
{
	cpus_read_lock();
	mutex_lock(&smpboot_threads_lock);
	list_del(&plug_thread->list);
	smpboot_destroy_threads(plug_thread);
	mutex_unlock(&smpboot_threads_lock);
	cpus_read_unlock();
}
EXPORT_SYMBOL_GPL(smpboot_unregister_percpu_thread);
