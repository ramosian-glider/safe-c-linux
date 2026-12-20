// SPDX-License-Identifier: GPL-2.0
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/once.h>
#include <linux/random.h>
#include <linux/module.h>

struct once_work {
	struct work_struct work;
	struct static_key_true *_Unchecked key;
	struct module *_Unchecked __safec_nullable module;
};

static void once_deferred(struct work_struct *w);

__unsafe static inline void once_work_schedule(struct once_work *_Owned w,
					       struct static_key_true *key,
					       struct module *__safec_nullable mod)
{
	INIT_WORK(&w->work, once_deferred);
	w->key = key;
	w->module = mod;
	if (mod)
		__module_get(mod);
	schedule_work(&w->work);
}

__unsafe static inline void once_work_finish(struct once_work *work)
{
	BUG_ON(!static_key_enabled(work->key));
	static_branch_disable(work->key);
	if (work->module)
		module_put(work->module);
}

__unsafe static inline struct once_work *to_once_work(struct work_struct *w)
{
	return container_of(w, struct once_work, work);
}

__unsafe static inline void once_work_free(struct once_work *work)
{
	kfree(work);
}

static void once_deferred(struct work_struct *w)
{
	struct once_work *work;

	__unsafe {
		work = to_once_work(w);
		once_work_finish(work);
		once_work_free(work);
	}
}

__unsafe static inline struct once_work *_Owned __safec_nullable once_work_alloc(void)
{
	return kzalloc(sizeof(struct once_work), GFP_ATOMIC);
}

static void once_disable_jump(struct static_key_true *key,
			      struct module *__safec_nullable mod)
{
	struct once_work *_Owned __safec_nullable w;

	__unsafe {
		w = once_work_alloc();
	}
	if (!w)
		return;

	__unsafe {
		once_work_schedule(w, key, mod);
	}
}

#ifndef CONFIG_PREEMPT_RT
__unsafe static spinlock_t once_lock = __SPIN_LOCK_INITIALIZER(once_lock);
#else
__unsafe static DEFINE_SPINLOCK(once_lock);
#endif

bool __do_once_start(bool *done, unsigned long *flags)
	__acquires(once_lock)
{
	spin_lock_irqsave(&once_lock, *flags);
	if (*done) {
		spin_unlock_irqrestore(&once_lock, *flags);
		/* Keep sparse happy by restoring an even lock count on
		 * this lock. In case we return here, we don't call into
		 * __do_once_done but return early in the DO_ONCE() macro.
		 */
		__acquire(once_lock);
		return false;
	}

	return true;
}
EXPORT_SYMBOL(__do_once_start);

void __do_once_done(bool *done, struct static_key_true *once_key,
		    unsigned long *flags, struct module *__safec_nullable mod)
	__releases(once_lock)
{
	*done = true;
	spin_unlock_irqrestore(&once_lock, *flags);
	once_disable_jump(once_key, mod);
}
EXPORT_SYMBOL(__do_once_done);

#ifndef CONFIG_PREEMPT_RT
__unsafe static struct mutex once_mutex = {
	.owner = ATOMIC_LONG_INIT(0),
	.wait_lock = __RAW_SPIN_LOCK_INITIALIZER(once_mutex.wait_lock),
	.first_waiter = NULL
	__DEBUG_MUTEX_INITIALIZER(once_mutex)
	__DEP_MAP_MUTEX_INITIALIZER(once_mutex)
};
#else
__unsafe static DEFINE_MUTEX(once_mutex);
#endif

bool __do_once_sleepable_start(bool *done)
	__acquires(once_mutex)
{
	mutex_lock(&once_mutex);
	if (*done) {
		mutex_unlock(&once_mutex);
		/* Keep sparse happy by restoring an even lock count on
		 * this mutex. In case we return here, we don't call into
		 * __do_once_done but return early in the DO_ONCE_SLEEPABLE() macro.
		 */
		__acquire(once_mutex);
		return false;
	}

	return true;
}
EXPORT_SYMBOL(__do_once_sleepable_start);

void __do_once_sleepable_done(bool *done, struct static_key_true *once_key,
			 struct module *__safec_nullable mod)
	__releases(once_mutex)
{
	*done = true;
	mutex_unlock(&once_mutex);
	once_disable_jump(once_key, mod);
}
EXPORT_SYMBOL(__do_once_sleepable_done);
