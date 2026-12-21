// SPDX-License-Identifier: GPL-2.0
/*
* Generic interfaces for unwinding user space
*/
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/task_stack.h>
#include <linux/unwind_user.h>
#include <linux/uaccess.h>

#define for_each_user_frame(state) \
	for (unwind_user_start(state); !(state)->done; unwind_user_next(state))

__unsafe static __always_inline int
__safec_get_user_word(unsigned long *word, unsigned long base, int off,
		      unsigned int ws)
{
	unsigned long __user *addr = __unsafe_forge_single(unsigned long __user *,
							   (void __user *)base + off);
#ifdef CONFIG_COMPAT
	if (ws == sizeof(int)) {
		unsigned int data;
		int ret = get_user(data, (unsigned int __user *)addr);

		*word = data;
		return ret;
	}
#endif
	return get_user(*word, addr);
}

static inline int
get_user_word(unsigned long *word, unsigned long base, int off, unsigned int ws)
{
	return __safec_get_user_word(word, base, off, ws);
}

static int unwind_user_next_common(struct unwind_user_state *state,
				   const struct unwind_user_frame *frame)
{
	unsigned long cfa, fp = 0, ra;

	/* Get the Canonical Frame Address (CFA) */
	if (frame->use_fp) {
		if (state->fp < state->sp)
			return -EINVAL;
		cfa = state->fp;
	} else {
		cfa = state->sp;
	}
	cfa += frame->cfa_off;

	/* Make sure that stack is not going in wrong direction */
	if (cfa <= state->sp)
		return -EINVAL;

	/* Make sure that the address is word aligned */
	if (cfa & (state->ws - 1))
		return -EINVAL;

	/* Get the Return Address (RA) */
	if (get_user_word(&ra, cfa, frame->ra_off, state->ws))
		return -EINVAL;

	/* Get the Frame Pointer (FP) */
	if (frame->fp_off && get_user_word(&fp, cfa, frame->fp_off, state->ws))
		return -EINVAL;

	state->ip = ra;
	state->sp = cfa;
	if (frame->fp_off)
		state->fp = fp;
	state->topmost = false;
	return 0;
}

#ifdef __SAFE_C__
__unsafe static __always_inline bool
__safec_current_is_kthread(void)
{
	return current->flags & PF_KTHREAD;
}

__unsafe static __always_inline bool
__safec_current_at_function_start(void)
{
	return unwind_user_at_function_start(task_pt_regs(current));
}

static __always_inline int
__safec_current_next_common(struct unwind_user_state *state,
			    const struct unwind_user_frame *frame)
{
	return unwind_user_next_common(state, frame);
}

__unsafe static __always_inline int
__safec_unwind_user_init_regs(struct unwind_user_state *state)
{
	struct pt_regs *regs = task_pt_regs(current);

	if ((current->flags & PF_KTHREAD) || !user_mode(regs))
		return -EINVAL;

	state->ip = instruction_pointer(regs);
	state->sp = user_stack_pointer(regs);
	state->fp = frame_pointer(regs);
	state->ws = unwind_user_word_size(regs);
	return 0;
}
#endif

static int unwind_user_next_fp(struct unwind_user_state *state)
{
#ifdef __SAFE_C__
	if (state->topmost && __safec_current_at_function_start()) {
		const struct unwind_user_frame fp_entry_frame = {
			ARCH_INIT_USER_FP_ENTRY_FRAME(state->ws)
		};
		return __safec_current_next_common(state, &fp_entry_frame);
	}

	const struct unwind_user_frame fp_frame = {
		ARCH_INIT_USER_FP_FRAME(state->ws)
	};
	return __safec_current_next_common(state, &fp_frame);
#else
	struct pt_regs *regs = task_pt_regs(current);

	if (state->topmost && unwind_user_at_function_start(regs)) {
		const struct unwind_user_frame fp_entry_frame = {
			ARCH_INIT_USER_FP_ENTRY_FRAME(state->ws)
		};
		return unwind_user_next_common(state, &fp_entry_frame);
	}

	const struct unwind_user_frame fp_frame = {
		ARCH_INIT_USER_FP_FRAME(state->ws)
	};
	return unwind_user_next_common(state, &fp_frame);
#endif
}

static int unwind_user_next(struct unwind_user_state *state)
{
	unsigned long iter_mask = state->available_types;
	unsigned int bit;

	if (state->done)
		return -EINVAL;

	for_each_set_bit(bit, &iter_mask, NR_UNWIND_USER_TYPE_BITS) {
		enum unwind_user_type type = BIT(bit);

		state->current_type = type;
		switch (type) {
		case UNWIND_USER_TYPE_FP:
			if (!unwind_user_next_fp(state))
				return 0;
			continue;
		default:
			WARN_ONCE(1, "Undefined unwind bit %d", bit);
			break;
		}
		break;
	}

	/* No successful unwind method. */
	state->current_type = UNWIND_USER_TYPE_NONE;
	state->done = true;
	return -EINVAL;
}

static int unwind_user_start(struct unwind_user_state *state)
{
#ifdef __SAFE_C__
	memset(state, 0, sizeof(*state));

	if (__safec_unwind_user_init_regs(state)) {
		state->done = true;
		return -EINVAL;
	}

	if (IS_ENABLED(CONFIG_HAVE_UNWIND_USER_FP))
		state->available_types |= UNWIND_USER_TYPE_FP;
#else
	struct pt_regs *regs = task_pt_regs(current);

	memset(state, 0, sizeof(*state));

	if ((current->flags & PF_KTHREAD) || !user_mode(regs)) {
		state->done = true;
		return -EINVAL;
	}

	if (IS_ENABLED(CONFIG_HAVE_UNWIND_USER_FP))
		state->available_types |= UNWIND_USER_TYPE_FP;

	state->ip = instruction_pointer(regs);
	state->sp = user_stack_pointer(regs);
	state->fp = frame_pointer(regs);
	state->ws = unwind_user_word_size(regs);
#endif
	if (!state->ws) {
		state->done = true;
		return -EINVAL;
	}
	state->topmost = true;

	return 0;
}

#ifdef __SAFE_C__
__unsafe static inline unsigned long *__bidi_indexable
unwind_forge_entries(struct unwind_stacktrace *trace, unsigned int max_entries)
{
	return __unsafe_forge_bidi_indexable(unsigned long *, trace->entries,
					     max_entries * sizeof(*trace->entries));
}
#endif

int unwind_user(struct unwind_stacktrace *trace, unsigned int max_entries)
{
	struct unwind_user_state state;

#ifdef __SAFE_C__
	trace->nr = 0;
	trace->entries = trace->entries;
#else
	trace->nr = 0;
#endif

	if (!max_entries)
		return -EINVAL;

#ifdef __SAFE_C__
	if (__safec_current_is_kthread())
		return 0;
#else
	if (current->flags & PF_KTHREAD)
		return 0;
#endif

#ifdef __SAFE_C__
	{
		unsigned long *__bidi_indexable entries;
		unsigned int nr = 0;

		if (!trace->entries)
			return -EINVAL;
		entries = unwind_forge_entries(trace, max_entries);
		for_each_user_frame(&state) {
			entries[nr++] = state.ip;
			if (nr >= max_entries)
				break;
		}
		trace->entries = entries;
		trace->nr = nr;
	}
#else
	for_each_user_frame(&state) {
		trace->entries[trace->nr++] = state.ip;
		if (trace->nr >= max_entries)
			break;
	}
#endif

	return 0;
}
