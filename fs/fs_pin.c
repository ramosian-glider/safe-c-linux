// SPDX-License-Identifier: GPL-2.0
#include <linux/fs.h>
#include <linux/rculist.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include "internal.h"
#include "mount.h"

__unsafe static DEFINE_SPINLOCK(pin_lock);

void pin_remove(struct fs_pin *pin)
{
	spin_lock(&pin_lock);
	hlist_del_init(&pin->m_list);
	hlist_del_init(&pin->s_list);
	spin_unlock(&pin_lock);
	spin_lock_irq(&pin->wait.lock);
	pin->done = 1;
	wake_up_locked(&pin->wait);
	spin_unlock_irq(&pin->wait.lock);
}

__unsafe static __always_inline void
__fspin_add_lists(struct fs_pin *pin, struct vfsmount *m)
{
	hlist_add_head_rcu(&pin->s_list, &m->mnt_sb->s_pins);
	hlist_add_head_rcu(&pin->m_list, &real_mount(m)->mnt_pins);
}

__unsafe static __always_inline struct fs_pin *__safec_nullable
__fspin_first_mnt_pin(struct mount *m)
{
	struct hlist_node *__safec_nullable p =
		rcu_dereference(hlist_first_rcu(&m->mnt_pins));

	return p ? hlist_entry(p, struct fs_pin, m_list) : NULL;
}

__unsafe static __always_inline struct fs_pin *__safec_nullable
__fspin_first_group_pin(struct hlist_head *head)
{
	struct hlist_node *__safec_nullable q =
		rcu_dereference(hlist_first_rcu(head));

	return q ? hlist_entry(q, struct fs_pin, s_list) : NULL;
}

void pin_insert(struct fs_pin *pin, struct vfsmount *m)
{
	spin_lock(&pin_lock);
	__fspin_add_lists(pin, m);
	spin_unlock(&pin_lock);
}

/*
 * Unlike autoremove_wake_function(), dequeue even if the waiter was already
 * running: pin_kill() trusts @p only while its entry is still queued.
 */
static int pin_kill_wake_function(struct wait_queue_entry *wait,
				  unsigned int mode, int sync, void *key)
{
	int ret = default_wake_function(wait, mode, sync, key);

	list_del_init_careful(&wait->entry);
	return ret;
}

__unsafe static __always_inline void
__fspin_init_wait_entry(wait_queue_entry_t *wait)
{
	init_wait_func(wait, pin_kill_wake_function);
}

__unsafe static __always_inline void __fspin_set_uninterruptible(void)
{
	set_current_state(TASK_UNINTERRUPTIBLE);
}

void pin_kill(struct fs_pin *p)
{
	wait_queue_entry_t wait;

	if (!p) {
		rcu_read_unlock();
		return;
	}
	__fspin_init_wait_entry(&wait);
	spin_lock_irq(&p->wait.lock);
	if (likely(!p->done)) {
		p->done = -1;
		spin_unlock_irq(&p->wait.lock);
		rcu_read_unlock();
		p->kill(p);
		return;
	}
	if (p->done > 0) {
		spin_unlock_irq(&p->wait.lock);
		rcu_read_unlock();
		return;
	}
	__add_wait_queue(&p->wait, &wait);
	while (1) {
		__fspin_set_uninterruptible();
		spin_unlock_irq(&p->wait.lock);
		rcu_read_unlock();
		schedule();
		rcu_read_lock();
		if (likely(list_empty(&wait.entry)))
			break;
		/* OK, we know p couldn't have been freed yet */
		spin_lock_irq(&p->wait.lock);
		if (p->done > 0) {
			spin_unlock_irq(&p->wait.lock);
			break;
		}
	}
	rcu_read_unlock();
}

void mnt_pin_kill(struct mount *m)
{
	while (1) {
		struct fs_pin *__safec_nullable pin;
		rcu_read_lock();
		pin = __fspin_first_mnt_pin(m);
		if (!pin) {
			rcu_read_unlock();
			break;
		}
		pin_kill(pin);
	}
}

void group_pin_kill(struct hlist_head *p)
{
	while (1) {
		struct fs_pin *__safec_nullable pin;
		rcu_read_lock();
		pin = __fspin_first_group_pin(p);
		if (!pin) {
			rcu_read_unlock();
			break;
		}
		pin_kill(pin);
	}
}
