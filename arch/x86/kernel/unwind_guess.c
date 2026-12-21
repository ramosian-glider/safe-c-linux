// SPDX-License-Identifier: GPL-2.0-only
#include <linux/sched.h>
#include <linux/ftrace.h>
#include <asm/ptrace.h>
#include <asm/bitops.h>
#include <asm/stacktrace.h>
#include <asm/unwind.h>

unsigned long unwind_get_return_address(struct unwind_state *state)
{
	unsigned long addr;

	if (unwind_done(state))
		return 0;

	__unsafe {
		addr = READ_ONCE_NOCHECK(*state->sp);
		return unwind_recover_ret_addr(state, addr, state->sp);
	}
}
EXPORT_SYMBOL_GPL(unwind_get_return_address);

unsigned long *__safec_nullable unwind_get_return_address_ptr(struct unwind_state *state)
{
	return NULL;
}

#ifdef __SAFE_C__
__unsafe static __always_inline bool
__unwind_guess_scan_stack(struct unwind_state *state)
{
	struct stack_info *info = &state->stack_info;
	unsigned long *__unsafe_indexable sp = state->sp;

	for (sp++; sp < info->end; sp++) {
		unsigned long addr = READ_ONCE_NOCHECK(
			*__unsafe_forge_single(unsigned long *, sp));

		if (__kernel_text_address(addr)) {
			state->sp = __unsafe_forge_single(unsigned long *, sp);
			return true;
		}
	}

	state->sp = __unsafe_forge_single(unsigned long *,
					  ALIGN((unsigned long)info->next_sp,
						sizeof(long)));
	return false;
}

static __always_inline bool
__unwind_guess_next_stack(struct unwind_state *state)
{
#ifdef __SAFE_C__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-unsafe"
#endif
	__unsafe {
		return !get_stack_info(state->sp, state->task, &state->stack_info,
				       &state->stack_mask);
	}
#ifdef __SAFE_C__
#pragma clang diagnostic pop
#endif
}

__unsafe static __always_inline void
__unwind_guess_init_state(struct unwind_state *state, struct task_struct *task,
			  unsigned long *first_frame)
{
	memset(state, 0, sizeof(*state));
	state->task = task;
	state->sp = __unsafe_forge_single(unsigned long *,
					  ALIGN((unsigned long)first_frame,
						sizeof(long)));
}

__unsafe static __always_inline bool
__unwind_guess_on_stack(struct stack_info *info, void *addr, size_t len)
{
	return on_stack(info, addr, len);
}
#endif

bool unwind_next_frame(struct unwind_state *state)
{
	if (unwind_done(state))
		return false;

#ifdef __SAFE_C__
	do {
		if (__unwind_guess_scan_stack(state))
			return true;
	} while (__unwind_guess_next_stack(state));
#else
	struct stack_info *info = &state->stack_info;

	do {
		for (state->sp++; state->sp < info->end; state->sp++) {
			unsigned long addr = READ_ONCE_NOCHECK(*state->sp);

			if (__kernel_text_address(addr))
				return true;
		}

		state->sp = PTR_ALIGN(info->next_sp, sizeof(long));

	} while (!get_stack_info(state->sp, state->task, info,
				 &state->stack_mask));
#endif

	return false;
}
EXPORT_SYMBOL_GPL(unwind_next_frame);

void __unwind_start(struct unwind_state *state, struct task_struct *task,
		    struct pt_regs *regs, unsigned long *first_frame)
{
#ifdef __SAFE_C__
	__unwind_guess_init_state(state, task, first_frame);
#else
	memset(state, 0, sizeof(*state));

	state->task = task;
	state->sp   = PTR_ALIGN(first_frame, sizeof(long));
#endif

	get_stack_info(first_frame, task, &state->stack_info,
		       &state->stack_mask);

	/*
	 * The caller can provide the address of the first frame directly
	 * (first_frame) or indirectly (regs->sp) to indicate which stack frame
	 * to start unwinding at.  Skip ahead until we reach it.
	 */
#ifdef __SAFE_C__
	if (!unwind_done(state) &&
	    (!__unwind_guess_on_stack(&state->stack_info, first_frame, sizeof(long)) ||
	    !__kernel_text_address(*first_frame)))
		unwind_next_frame(state);
#else
	if (!unwind_done(state) &&
	    (!on_stack(&state->stack_info, first_frame, sizeof(long)) ||
	    !__kernel_text_address(*first_frame)))
		unwind_next_frame(state);
#endif
}
EXPORT_SYMBOL_GPL(__unwind_start);
