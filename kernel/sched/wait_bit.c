// SPDX-License-Identifier: GPL-2.0-only

#include <linux/sched/debug.h>
#include "sched.h"

/*
 * The implementation of the wait_bit*() and related waiting APIs:
 */

#define WAIT_TABLE_BITS 8
#define WAIT_TABLE_SIZE (1 << WAIT_TABLE_BITS)

__unsafe static wait_queue_head_t bit_wait_table[WAIT_TABLE_SIZE]
#ifndef __SAFE_C__
__cacheline_aligned
#else
____cacheline_aligned
#endif
;

wait_queue_head_t *bit_waitqueue(unsigned long *word, int bit)
{
	const int shift = BITS_PER_LONG == 32 ? 5 : 6;
	unsigned long val = (unsigned long)word << shift | bit;

	return bit_wait_table + hash_long(val, WAIT_TABLE_BITS);
}
EXPORT_SYMBOL(bit_waitqueue);

__unsafe static __always_inline struct wait_bit_queue_entry *
safec_wb_entry(struct wait_queue_entry *wq_entry)
{
	return container_of(wq_entry, struct wait_bit_queue_entry, wq_entry);
}

static __always_inline bool
safec_wb_key_match(struct wait_bit_queue_entry *wbq, struct wait_bit_key *key)
{
	__unsafe {
		return wbq->key.flags == key->flags && wbq->key.bit_nr == key->bit_nr;
	}
}

__unsafe static __always_inline struct wait_bit_key *
safec_void_to_wb_key(void *arg)
{
	return arg;
}

static __always_inline bool
safec_wbq_test_bit(const struct wait_bit_queue_entry *wbq)
{
	__unsafe {
		return test_bit(wbq->key.bit_nr, wbq->key.flags);
	}
}

static __always_inline bool
safec_wbq_test_bit_acquire(const struct wait_bit_queue_entry *wbq)
{
	__unsafe {
		return test_bit_acquire(wbq->key.bit_nr, wbq->key.flags);
	}
}

static __always_inline bool
safec_wbq_test_and_set_bit(struct wait_bit_queue_entry *wbq)
{
	__unsafe {
		return test_and_set_bit(wbq->key.bit_nr, wbq->key.flags);
	}
}

__unsafe static __always_inline void
safec_init_wait_bit_entry(struct wait_bit_queue_entry *wbq,
			  unsigned long *word, int bit, unsigned long timeout)
{
	wbq->key.flags = word;
	wbq->key.bit_nr = bit;
	wbq->key.timeout = timeout;
	wbq->wq_entry.private = current;
	wbq->wq_entry.func = wake_bit_function;
	INIT_LIST_HEAD(&wbq->wq_entry.entry);
}

__unsafe static __always_inline void
safec_wake_up_bit_key(struct wait_queue_head *wq_head, struct wait_bit_key *key)
{
	__wake_up(wq_head, TASK_NORMAL, 1, key);
}

__unsafe static __always_inline int
safec_autoremove_wake_fn(struct wait_queue_entry *wq_entry, unsigned mode,
			 int sync, struct wait_bit_key *key)
{
	return autoremove_wake_function(wq_entry, mode, sync, key);
}

__unsafe static __always_inline int
safec_signal_pending_current(int mode)
{
	return signal_pending_state(mode, current);
}

__unsafe static __always_inline void
safec_wake_up_bit_word(unsigned long *word, int bit)
{
	__wake_up_bit(bit_waitqueue(word, bit), word, bit);
}

__unsafe static __always_inline void
safec_wake_up_var_wq(void *var)
{
	__wake_up_bit(__var_waitqueue(var), var, -1);
}

__unsafe static __always_inline void
safec_init_wait_var_entry_fields(struct wait_bit_queue_entry *wbq_entry, void *var)
{
	wbq_entry->key.flags = var;
	wbq_entry->wq_entry.private = current;
}

int wake_bit_function(struct wait_queue_entry *wq_entry, unsigned mode, int sync, void *arg)
{
	struct wait_bit_key *key = safec_void_to_wb_key(arg);
	struct wait_bit_queue_entry *wait_bit = safec_wb_entry(wq_entry);

	if (!safec_wb_key_match(wait_bit, key) ||
	    safec_wbq_test_bit(wait_bit))
		return 0;

	return safec_autoremove_wake_fn(wq_entry, mode, sync, key);
}
EXPORT_SYMBOL(wake_bit_function);

/*
 * To allow interruptible waiting and asynchronous (i.e. non-blocking)
 * waiting, the actions of __wait_on_bit() and __wait_on_bit_lock() are
 * permitted return codes. Nonzero return codes halt waiting and return.
 */
int __sched
__wait_on_bit(struct wait_queue_head *wq_head, struct wait_bit_queue_entry *wbq_entry,
	      wait_bit_action_f *action, unsigned mode)
{
	int ret = 0;

	do {
		prepare_to_wait(wq_head, &wbq_entry->wq_entry, mode);
		if (safec_wbq_test_bit(wbq_entry))
			ret = (*action)(&wbq_entry->key, mode);
	} while (safec_wbq_test_bit_acquire(wbq_entry) && !ret);

	finish_wait(wq_head, &wbq_entry->wq_entry);

	return ret;
}
EXPORT_SYMBOL(__wait_on_bit);

int __sched out_of_line_wait_on_bit(unsigned long *word, int bit,
				    wait_bit_action_f *action, unsigned mode)
{
	struct wait_queue_head *wq_head = bit_waitqueue(word, bit);
	struct wait_bit_queue_entry wq_entry;

	safec_init_wait_bit_entry(&wq_entry, word, bit, 0);
	return __wait_on_bit(wq_head, &wq_entry, action, mode);
}
EXPORT_SYMBOL(out_of_line_wait_on_bit);

int __sched out_of_line_wait_on_bit_timeout(
	unsigned long *word, int bit, wait_bit_action_f *action,
	unsigned mode, unsigned long timeout)
{
	struct wait_queue_head *wq_head = bit_waitqueue(word, bit);
	struct wait_bit_queue_entry wq_entry;

	safec_init_wait_bit_entry(&wq_entry, word, bit, jiffies + timeout);
	return __wait_on_bit(wq_head, &wq_entry, action, mode);
}
EXPORT_SYMBOL_GPL(out_of_line_wait_on_bit_timeout);

int __sched
__wait_on_bit_lock(struct wait_queue_head *wq_head, struct wait_bit_queue_entry *wbq_entry,
			wait_bit_action_f *action, unsigned mode)
{
	int ret = 0;

	for (;;) {
		prepare_to_wait_exclusive(wq_head, &wbq_entry->wq_entry, mode);
		if (safec_wbq_test_bit(wbq_entry)) {
			ret = action(&wbq_entry->key, mode);
			/*
			 * See the comment in prepare_to_wait_event().
			 * finish_wait() does not necessarily takes wwq_head->lock,
			 * but test_and_set_bit() implies mb() which pairs with
			 * smp_mb__after_atomic() before wake_up_page().
			 */
			if (ret)
				finish_wait(wq_head, &wbq_entry->wq_entry);
		}
		if (!safec_wbq_test_and_set_bit(wbq_entry)) {
			if (!ret)
				finish_wait(wq_head, &wbq_entry->wq_entry);
			return 0;
		} else if (ret) {
			return ret;
		}
	}
}
EXPORT_SYMBOL(__wait_on_bit_lock);

int __sched out_of_line_wait_on_bit_lock(unsigned long *word, int bit,
					 wait_bit_action_f *action, unsigned mode)
{
	struct wait_queue_head *wq_head = bit_waitqueue(word, bit);
	struct wait_bit_queue_entry wq_entry;

	safec_init_wait_bit_entry(&wq_entry, word, bit, 0);
	return __wait_on_bit_lock(wq_head, &wq_entry, action, mode);
}
EXPORT_SYMBOL(out_of_line_wait_on_bit_lock);

void __wake_up_bit(struct wait_queue_head *wq_head, unsigned long *word, int bit)
{
	struct wait_bit_key key = __WAIT_BIT_KEY_INITIALIZER(word, bit);

	if (waitqueue_active(wq_head))
		safec_wake_up_bit_key(wq_head, &key);
}
EXPORT_SYMBOL(__wake_up_bit);

/**
 * wake_up_bit - wake up waiters on a bit
 * @word: the address containing the bit being waited on
 * @bit: the bit at that address being waited on
 *
 * Wake up any process waiting in wait_on_bit() or similar for the
 * given bit to be cleared.
 *
 * The wake-up is sent to tasks in a waitqueue selected by hash from a
 * shared pool.  Only those tasks on that queue which have requested
 * wake_up on this specific address and bit will be woken, and only if the
 * bit is clear.
 *
 * In order for this to function properly there must be a full memory
 * barrier after the bit is cleared and before this function is called.
 * If the bit was cleared atomically, such as a by clear_bit() then
 * smb_mb__after_atomic() can be used, othwewise smb_mb() is needed.
 * If the bit was cleared with a fully-ordered operation, no further
 * barrier is required.
 *
 * Normally the bit should be cleared by an operation with RELEASE
 * semantics so that any changes to memory made before the bit is
 * cleared are guaranteed to be visible after the matching wait_on_bit()
 * completes.
 */
void wake_up_bit(unsigned long *word, int bit)
{
	safec_wake_up_bit_word(word, bit);
}
EXPORT_SYMBOL(wake_up_bit);

wait_queue_head_t *__var_waitqueue(void *p)
{
	return bit_wait_table + hash_ptr(p, WAIT_TABLE_BITS);
}
EXPORT_SYMBOL(__var_waitqueue);

__unsafe struct wait_bit_key *__safec_nullable
__var_wake_key(struct wait_queue_entry *wq_entry, void *arg)
{
	struct wait_bit_key *key = safec_void_to_wb_key(arg);
	struct wait_bit_queue_entry *wbq_entry = safec_wb_entry(wq_entry);

	if (!safec_wb_key_match(wbq_entry, key))
		return NULL;

	return key;
}

static int var_wake_function(struct wait_queue_entry *wq_entry, unsigned int mode,
			     int sync, void *arg)
{
	struct wait_bit_key *key = safec_void_to_wb_key(arg);
	struct wait_bit_queue_entry *wbq_entry = safec_wb_entry(wq_entry);

	if (!safec_wb_key_match(wbq_entry, key))
		return 0;

	return safec_autoremove_wake_fn(wq_entry, mode, sync, key);
}

void init_wait_var_entry(struct wait_bit_queue_entry *wbq_entry, void *var, int flags)
{
	safec_init_wait_var_entry_fields(wbq_entry, var);
	wbq_entry->key.bit_nr = -1;
	wbq_entry->key.timeout = 0;
	wbq_entry->wq_entry.flags = flags;
	wbq_entry->wq_entry.func = var_wake_function;
	INIT_LIST_HEAD(&wbq_entry->wq_entry.entry);
}
EXPORT_SYMBOL(init_wait_var_entry);

/**
 * wake_up_var - wake up waiters on a variable (kernel address)
 * @var: the address of the variable being waited on
 *
 * Wake up any process waiting in wait_var_event() or similar for the
 * given variable to change.  wait_var_event() can be waiting for an
 * arbitrary condition to be true and associates that condition with an
 * address.  Calling wake_up_var() suggests that the condition has been
 * made true, but does not strictly require the condtion to use the
 * address given.
 *
 * The wake-up is sent to tasks in a waitqueue selected by hash from a
 * shared pool.  Only those tasks on that queue which have requested
 * wake_up on this specific address will be woken.
 *
 * In order for this to function properly there must be a full memory
 * barrier after the variable is updated (or more accurately, after the
 * condition waited on has been made to be true) and before this function
 * is called.  If the variable was updated atomically, such as a by
 * atomic_dec() then smb_mb__after_atomic() can be used.  If the
 * variable was updated by a fully ordered operation such as
 * atomic_dec_and_test() then no extra barrier is required.  Otherwise
 * smb_mb() is needed.
 *
 * Normally the variable should be updated (the condition should be made
 * to be true) by an operation with RELEASE semantics such as
 * smp_store_release() so that any changes to memory made before the
 * variable was updated are guaranteed to be visible after the matching
 * wait_var_event() completes.
 */
void wake_up_var(void *var)
{
	safec_wake_up_var_wq(var);
}
EXPORT_SYMBOL(wake_up_var);

__sched int bit_wait(struct wait_bit_key *word, int mode)
{
	schedule();
	if (safec_signal_pending_current(mode))
		return -EINTR;

	return 0;
}
EXPORT_SYMBOL(bit_wait);

__sched int bit_wait_io(struct wait_bit_key *word, int mode)
{
	io_schedule();
	if (safec_signal_pending_current(mode))
		return -EINTR;

	return 0;
}
EXPORT_SYMBOL(bit_wait_io);

__sched int bit_wait_timeout(struct wait_bit_key *word, int mode)
{
	unsigned long now = READ_ONCE(jiffies);

	if (time_after_eq(now, word->timeout))
		return -EAGAIN;
	schedule_timeout(word->timeout - now);
	if (safec_signal_pending_current(mode))
		return -EINTR;

	return 0;
}
EXPORT_SYMBOL_GPL(bit_wait_timeout);

void __init wait_bit_init(void)
{
	int i;

	for (i = 0; i < WAIT_TABLE_SIZE; i++)
		init_waitqueue_head(bit_wait_table + i);
}
