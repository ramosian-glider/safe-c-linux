/*
 *  Copyright (C) 1991, 1992  Linus Torvalds
 *  Copyright (C) 2000, 2001, 2002 Andi Kleen, SuSE Labs
 */
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/uaccess.h>
#include <linux/utsname.h>
#include <linux/hardirq.h>
#include <linux/kdebug.h>
#include <linux/module.h>
#include <linux/ptrace.h>
#include <linux/sched/debug.h>
#include <linux/sched/task_stack.h>
#include <linux/ftrace.h>
#include <linux/kexec.h>
#include <linux/bug.h>
#include <linux/nmi.h>
#include <linux/sysfs.h>
#include <linux/kasan.h>

#include <asm/cpu_entry_area.h>
#include <asm/stacktrace.h>
#include <asm/unwind.h>

__unsafe static int die_counter;

__unsafe static struct pt_regs exec_summary_regs;

__unsafe static __always_inline void
__safec_fill_task_stack_info(struct stack_info *info, unsigned long begin,
			     unsigned long end)
{
	info->type	= STACK_TYPE_TASK;
	info->begin	= __unsafe_forge_single(unsigned long *, begin);
	info->end	= __unsafe_forge_single(unsigned long *, end);
	info->next_sp	= NULL;
}

__unsafe static __always_inline void
__safec_fill_entry_stack_info(struct stack_info *info, unsigned long begin,
			      unsigned long end)
{
	info->type	= STACK_TYPE_ENTRY;
	info->begin	= __unsafe_forge_single(unsigned long *, begin);
	info->end	= __unsafe_forge_single(unsigned long *, end);
	info->next_sp	= NULL;
}

__unsafe static __always_inline void
__safec_printk_stack_addr(const char *log_lvl,
			  const char *__null_terminated marker,
			  unsigned long address)
{
	printk("%s %s%pBb\n", log_lvl, marker, (void *)address);
}

__unsafe static __always_inline int
__safec_copy_from_kernel_nofault_addr(u8 *buf, unsigned long src,
				      unsigned int nbytes)
{
	return copy_from_kernel_nofault(buf,
					__unsafe_forge_single(const void *, src),
					nbytes);
}

__unsafe static __always_inline bool
__safec_is_current_pt_regs(const struct pt_regs *regs)
{
	return regs == task_pt_regs(current);
}

__unsafe static __always_inline int
__safec_copy_from_user_nmi_addr(u8 *buf, unsigned long src,
				  unsigned int nbytes)
{
	return copy_from_user_nmi(buf,
				  __unsafe_forge_single(const void __user *, src),
				  nbytes);
}

bool noinstr in_task_stack(unsigned long *stack, struct task_struct *task,
			   struct stack_info *info)
{
	unsigned long begin = (unsigned long)task_stack_page(task);
	unsigned long end = begin + THREAD_SIZE;
	unsigned long stk = (unsigned long)stack;

	if (stk < begin || stk >= end)
		return false;

	__safec_fill_task_stack_info(info, begin, end);

	return true;
}

/* Called from get_stack_info_noinstr - so must be noinstr too */
bool noinstr in_entry_stack(unsigned long *stack, struct stack_info *info)
{
	unsigned long begin = (unsigned long)cpu_entry_stack(smp_processor_id());
	unsigned long end = begin + sizeof(struct entry_stack);
	unsigned long stk = (unsigned long)stack;

	if (stk < begin || stk >= end)
		return false;

	__safec_fill_entry_stack_info(info, begin, end);

	return true;
}

static void printk_stack_address(unsigned long address, int reliable,
				 const char *log_lvl)
{
	const char *__null_terminated marker = reliable ? "" : "? ";

	touch_nmi_watchdog();
	__safec_printk_stack_addr(log_lvl, marker, address);
}

static int copy_code(struct pt_regs *regs, u8 *buf, unsigned long src,
		     unsigned int nbytes)
{
	if (!user_mode(regs))
		return __safec_copy_from_kernel_nofault_addr(buf, src, nbytes);

	/* The user space code from other tasks cannot be accessed. */
	if (!__safec_is_current_pt_regs(regs))
		return -EPERM;

	/*
	 * Even if named copy_from_user_nmi() this can be invoked from
	 * other contexts and will not try to resolve a pagefault, which is
	 * the correct thing to do here as this code can be called from any
	 * context.
	 */
	return __safec_copy_from_user_nmi_addr(buf, src, nbytes);
}

/*
 * There are a couple of reasons for the 2/3rd prologue, courtesy of Linus:
 *
 * In case where we don't have the exact kernel image (which, if we did, we can
 * simply disassemble and navigate to the RIP), the purpose of the bigger
 * prologue is to have more context and to be able to correlate the code from
 * the different toolchains better.
 *
 * In addition, it helps in recreating the register allocation of the failing
 * kernel and thus make sense of the register dump.
 *
 * What is more, the additional complication of a variable length insn arch like
 * x86 warrants having longer byte sequence before rIP so that the disassembler
 * can "sync" up properly and find instruction boundaries when decoding the
 * opcode bytes.
 *
 * Thus, the 2/3rds prologue and 64 byte OPCODE_BUFSIZE is just a random
 * guesstimate in attempt to achieve all of the above.
 */
void show_opcodes(struct pt_regs *regs, const char *loglvl)
{
#define PROLOGUE_SIZE 42
#define EPILOGUE_SIZE 21
#define OPCODE_BUFSIZE (PROLOGUE_SIZE + 1 + EPILOGUE_SIZE)
	u8 opcodes[OPCODE_BUFSIZE];
	unsigned long prologue = regs->ip - PROLOGUE_SIZE;

	switch (copy_code(regs, opcodes, prologue, sizeof(opcodes))) {
	case 0:
		printk("%sCode: %" __stringify(PROLOGUE_SIZE) "ph <%02x> %"
		       __stringify(EPILOGUE_SIZE) "ph\n", loglvl, opcodes,
		       opcodes[PROLOGUE_SIZE], opcodes + PROLOGUE_SIZE + 1);
		break;
	case -EPERM:
		/* No access to the user space stack of other tasks. Ignore. */
		break;
	default:
		printk("%sCode: Unable to access opcode bytes at 0x%lx.\n",
		       loglvl, prologue);
		break;
	}
}

__unsafe static __always_inline void
__safec_printk_ip(struct pt_regs *regs, const char *loglvl)
{
#ifdef CONFIG_X86_32
	printk("%sEIP: %pS\n", loglvl, (void *)regs->ip);
#else
	printk("%sRIP: %04x:%pS\n", loglvl, (int)regs->cs, (void *)regs->ip);
#endif
}

__unsafe static __always_inline bool
__safec_regs_on_stack(struct stack_info *info, struct pt_regs *regs)
{
	return on_stack(info, regs, sizeof(*regs));
}

__unsafe static __always_inline bool
__safec_iret_on_stack(struct stack_info *info, struct pt_regs *regs)
{
	return on_stack(info,
			__unsafe_forge_single(void *, (unsigned long)regs + IRET_FRAME_OFFSET),
			IRET_FRAME_SIZE);
}

__unsafe static __always_inline unsigned long
__safec_init_stack_addr(struct task_struct *task,
			struct pt_regs *__safec_nullable regs,
			unsigned long *__safec_nullable stack)
{
	return (unsigned long)(stack ?: get_stack_pointer(task, regs));
}

__unsafe static __always_inline int
__safec_get_stack_info(unsigned long stack_addr, struct task_struct *task,
		       struct stack_info *info, unsigned long *visit_mask)
{
	return get_stack_info(__unsafe_forge_single(unsigned long *, stack_addr),
			      task, info, visit_mask);
}

__unsafe static __always_inline unsigned long
__safec_read_stack_word(unsigned long addr)
{
	return READ_ONCE_NOCHECK(*__unsafe_forge_single(unsigned long *, addr));
}

__unsafe static __always_inline unsigned long
__safec_ftrace_graph_ret_addr(struct task_struct *task, int *graph_idx,
			      unsigned long addr, unsigned long scan_addr)
{
	return ftrace_graph_ret_addr(task, graph_idx, addr,
				     __unsafe_forge_single(unsigned long *, scan_addr));
}

__unsafe static __always_inline void
__safec_print_stack_tag(const char *log_lvl, enum stack_type type, bool close)
{
	const char *__null_terminated stack_name = stack_type_name(type);

	if (stack_name)
		printk("%s <%s%s>\n", log_lvl, close ? "/" : "", stack_name);
}

__unsafe static __always_inline unsigned long
__safec_stack_info_next_addr(const struct stack_info *info)
{
	return (unsigned long)info->next_sp;
}

__unsafe static __always_inline unsigned long
__safec_stack_info_end_addr(const struct stack_info *info)
{
	return (unsigned long)info->end;
}

static __always_inline unsigned long
__safec_unwind_entry_regs_addr(struct unwind_state *state, bool *partial)
{
	return (unsigned long)unwind_get_entry_regs(state, partial);
}

void show_ip(struct pt_regs *regs, const char *loglvl)
{
	__safec_printk_ip(regs, loglvl);
	show_opcodes(regs, loglvl);
}

void show_iret_regs(struct pt_regs *regs, const char *log_lvl)
{
	show_ip(regs, log_lvl);
	printk("%sRSP: %04x:%016lx EFLAGS: %08lx", log_lvl, (int)regs->ss,
		regs->sp, regs->flags);
}

static void show_regs_if_on_stack(struct stack_info *info, struct pt_regs *regs,
				  bool partial, const char *log_lvl)
{
	/*
	 * These on_stack() checks aren't strictly necessary: the unwind code
	 * has already validated the 'regs' pointer.  The checks are done for
	 * ordering reasons: if the registers are on the next stack, we don't
	 * want to print them out yet.  Otherwise they'll be shown as part of
	 * the wrong stack.  Later, when show_trace_log_lvl() switches to the
	 * next stack, this function will be called again with the same regs so
	 * they can be printed in the right context.
	 */
	if (!partial && __safec_regs_on_stack(info, regs)) {
		__show_regs(regs, SHOW_REGS_SHORT, log_lvl);

	} else if (partial) {
		/*
		 * When an interrupt or exception occurs in entry code, the
		 * full pt_regs might not have been saved yet.  In that case
		 * just print the iret frame.
		 */
		if (__safec_iret_on_stack(info, regs))
			show_iret_regs(regs, log_lvl);
	}
}

__unsafe static __always_inline void
__safec_show_regs_if_on_stack(struct stack_info *info, unsigned long regs_addr,
			      bool partial, const char *log_lvl)
{
	show_regs_if_on_stack(info, __unsafe_forge_single(struct pt_regs *, regs_addr),
			      partial, log_lvl);
}

/*
 * This function reads pointers from the stack and dereferences them. The
 * pointers may not have their KMSAN shadow set up properly, which may result
 * in false positive reports. Disable instrumentation to avoid those.
 */
__no_kmsan_checks
static void __show_trace_log_lvl(struct task_struct *task,
				 struct pt_regs *__safec_nullable regs,
				 unsigned long *__safec_nullable stack_arg,
				 const char *log_lvl)
{
	struct unwind_state state;
	struct stack_info stack_info = {0};
	unsigned long entry_regs_addr;
	unsigned long stack_addr;
	unsigned long visit_mask = 0;
	int graph_idx = 0;
	bool partial = false;

	printk("%sCall Trace:\n", log_lvl);

	unwind_start(&state, task, regs, stack_arg);
	stack_addr = __safec_init_stack_addr(task, regs, stack_arg);
	entry_regs_addr = __safec_unwind_entry_regs_addr(&state, &partial);

	/*
	 * Iterate through the stacks, starting with the current stack pointer.
	 * Each stack has a pointer to the next one.
	 *
	 * x86-64 can have several stacks:
	 * - task stack
	 * - interrupt stack
	 * - HW exception stacks (double fault, nmi, debug, mce)
	 * - entry stack
	 *
	 * x86-32 can have up to four stacks:
	 * - task stack
	 * - softirq stack
	 * - hardirq stack
	 * - entry stack
	 */
	for (; stack_addr; stack_addr = __safec_stack_info_next_addr(&stack_info)) {
		unsigned long scan_addr;
		unsigned long end_addr;

		stack_addr = ALIGN(stack_addr, sizeof(long));

		if (__safec_get_stack_info(stack_addr, task, &stack_info, &visit_mask)) {
			/*
			 * We weren't on a valid stack.  It's possible that
			 * we overflowed a valid stack into a guard page.
			 * See if the next page up is valid so that we can
			 * generate some kind of backtrace if this happens.
			 */
			stack_addr = PAGE_ALIGN(stack_addr);
			if (__safec_get_stack_info(stack_addr, task, &stack_info, &visit_mask))
				break;
		}

		__safec_print_stack_tag(log_lvl, stack_info.type, false);

		if (entry_regs_addr)
			__safec_show_regs_if_on_stack(&stack_info, entry_regs_addr,
						      partial, log_lvl);

		/*
		 * Scan the stack, printing any text addresses we find.  At the
		 * same time, follow proper stack frames with the unwinder.
		 *
		 * Addresses found during the scan which are not reported by
		 * the unwinder are considered to be additional clues which are
		 * sometimes useful for debugging and are prefixed with '?'.
		 * This also serves as a failsafe option in case the unwinder
		 * goes off in the weeds.
		 */
		scan_addr = stack_addr;
		end_addr = __safec_stack_info_end_addr(&stack_info);
		for (; scan_addr < end_addr; scan_addr += sizeof(unsigned long)) {
			unsigned long real_addr;
			int reliable = 0;
			unsigned long addr = __safec_read_stack_word(scan_addr);
			unsigned long *__safec_nullable ret_addr_p =
				unwind_get_return_address_ptr(&state);

			if (!__kernel_text_address(addr))
				continue;

			/*
			 * Don't print regs->ip again if it was already printed
			 * by show_regs_if_on_stack().
			 */
			if (entry_regs_addr &&
			    scan_addr == entry_regs_addr + offsetof(struct pt_regs, ip))
				goto next;

			if (scan_addr == (unsigned long)ret_addr_p)
				reliable = 1;

			/*
			 * When function graph tracing is enabled for a
			 * function, its return address on the stack is
			 * replaced with the address of an ftrace handler
			 * (return_to_handler).  In that case, before printing
			 * the "real" address, we want to print the handler
			 * address as an "unreliable" hint that function graph
			 * tracing was involved.
			 */
			real_addr = __safec_ftrace_graph_ret_addr(task, &graph_idx,
								  addr, scan_addr);
			if (real_addr != addr)
				printk_stack_address(addr, 0, log_lvl);
			printk_stack_address(real_addr, reliable, log_lvl);

			if (!reliable)
				continue;

next:
			/*
			 * Get the next frame from the unwinder.  No need to
			 * check for an error: if anything goes wrong, the rest
			 * of the addresses will just be printed as unreliable.
			 */
			unwind_next_frame(&state);

			/* if the frame has entry regs, print them */
			entry_regs_addr = __safec_unwind_entry_regs_addr(&state, &partial);
			if (entry_regs_addr)
				__safec_show_regs_if_on_stack(&stack_info, entry_regs_addr,
							      partial, log_lvl);
		}

		__safec_print_stack_tag(log_lvl, stack_info.type, true);
	}
}

__unsafe static __always_inline bool
__safec_is_current_task(const struct task_struct *task)
{
	return task == current;
}

__unsafe static __always_inline bool
__safec_kexec_should_crash_current(void)
{
	return kexec_should_crash(current);
}

__unsafe static __always_inline void
__safec_kasan_unpoison_current_task_stack(void)
{
	kasan_unpoison_task_stack(current);
}

__unsafe static __always_inline unsigned long
__safec_current_trap_nr(void)
{
	return current->thread.trap_nr;
}

static void show_trace_log_lvl(struct task_struct *task,
			       struct pt_regs *__safec_nullable regs,
			       unsigned long *__safec_nullable stack,
			       const char *log_lvl)
{
	/*
	 * Disable KASAN to avoid false positives during walking another
	 * task's stacks, as values on these stacks may change concurrently
	 * with task execution.
	 */
	bool disable_kasan = task && !__safec_is_current_task(task);

	if (disable_kasan)
		kasan_disable_current();

	__show_trace_log_lvl(task, regs, stack, log_lvl);

	if (disable_kasan)
		kasan_enable_current();
}

__unsafe static __always_inline void
__safec_show_current_stack(unsigned long *__safec_nullable sp,
			   const char *loglvl)
{
	struct task_struct *curr = current;

	if (!sp)
		sp = get_stack_pointer(curr, NULL);

	show_trace_log_lvl(curr, NULL, sp, loglvl);
}

__unsafe static __always_inline void
__safec_show_current_stack_regs(struct pt_regs *regs)
{
	show_trace_log_lvl(current, regs, NULL, KERN_DEFAULT);
}

void show_stack(struct task_struct *task, unsigned long *sp,
		       const char *loglvl)
{
	if (!task) {
		__safec_show_current_stack(sp, loglvl);
		return;
	}

	/*
	 * Stack frames below this one aren't interesting.  Don't show them
	 * if we're printing for %current.
	 */
	if (!sp && __safec_is_current_task(task))
		__safec_show_current_stack(NULL, loglvl);
	else
		show_trace_log_lvl(task, NULL, sp, loglvl);
}

void show_stack_regs(struct pt_regs *regs)
{
	__safec_show_current_stack_regs(regs);
}

__unsafe static arch_spinlock_t die_lock = __ARCH_SPIN_LOCK_UNLOCKED;
__unsafe static int die_owner = -1;
__unsafe static unsigned int die_nest_count;

unsigned long oops_begin(void)
{
	int cpu;
	unsigned long flags;

	oops_enter();

	/* racy, but better than risking deadlock. */
	raw_local_irq_save(flags);
	cpu = smp_processor_id();
	if (!arch_spin_trylock(&die_lock)) {
		if (cpu == die_owner)
			/* nested oops. should stop eventually */;
		else
			arch_spin_lock(&die_lock);
	}
	die_nest_count++;
	die_owner = cpu;
	console_verbose();
	bust_spinlocks(1);
	return flags;
}
NOKPROBE_SYMBOL(oops_begin);

void __noreturn rewind_stack_and_make_dead(int signr);

void oops_end(unsigned long flags, struct pt_regs *regs, int signr)
{
	if (regs && __safec_kexec_should_crash_current())
		crash_kexec(regs);

	bust_spinlocks(0);
	die_owner = -1;
	add_taint(TAINT_DIE, LOCKDEP_NOW_UNRELIABLE);
	die_nest_count--;
	if (!die_nest_count)
		/* Nest count reaches zero, release the lock. */
		arch_spin_unlock(&die_lock);
	raw_local_irq_restore(flags);
	oops_exit();

	/* Executive summary in case the oops scrolled away */
	__show_regs(&exec_summary_regs, SHOW_REGS_ALL, KERN_DEFAULT);

	if (!signr)
		return;
	if (in_interrupt())
		panic("Fatal exception in interrupt");
	if (panic_on_oops)
		panic("Fatal exception");

	/*
	 * We're not going to return, but we might be on an IST stack or
	 * have very little stack space left.  Rewind the stack and kill
	 * the task.
	 * Before we rewind the stack, we have to tell KASAN that we're going to
	 * reuse the task stack and that existing poisons are invalid.
	 */
	__safec_kasan_unpoison_current_task_stack();
	rewind_stack_and_make_dead(signr);
}
NOKPROBE_SYMBOL(oops_end);

static void __die_header(const char *str, struct pt_regs *regs, long err)
{
	const char *__null_terminated smp_str =
		IS_ENABLED(CONFIG_SMP) ? " SMP" : "";
	const char *__null_terminated dpa_str =
		debug_pagealloc_enabled() ? " DEBUG_PAGEALLOC" : "";
	const char *__null_terminated kasan_str =
		IS_ENABLED(CONFIG_KASAN) ? " KASAN" : "";
	const char *__null_terminated pti_str =
		IS_ENABLED(CONFIG_MITIGATION_PAGE_TABLE_ISOLATION) ?
		(boot_cpu_has(X86_FEATURE_PTI) ? " PTI" : " NOPTI") : "";
	/* Save the regs of the first oops for the executive summary later. */
	if (!die_counter)
		exec_summary_regs = *regs;

	printk(KERN_DEFAULT
	       "Oops: %s: %04lx [#%d]%s%s%s%s\n", str, err & 0xffff,
	       ++die_counter, smp_str, dpa_str, kasan_str, pti_str);
}
NOKPROBE_SYMBOL(__die_header);

static int __die_body(const char *str, struct pt_regs *regs, long err)
{
	show_regs(regs);
	print_modules();

	if (notify_die(DIE_OOPS, str, regs, err,
			__safec_current_trap_nr(), SIGSEGV) == NOTIFY_STOP)
		return 1;

	return 0;
}
NOKPROBE_SYMBOL(__die_body);

int __die(const char *str, struct pt_regs *regs, long err)
{
	__die_header(str, regs, err);
	return __die_body(str, regs, err);
}
NOKPROBE_SYMBOL(__die);

/*
 * This is gone through when something in the kernel has done something bad
 * and is about to be terminated:
 */
void die(const char *str, struct pt_regs *regs, long err)
{
	unsigned long flags = oops_begin();
	int sig = SIGSEGV;

	if (__die(str, regs, err))
		sig = 0;
	oops_end(flags, regs, sig);
}

void die_addr(const char *str, struct pt_regs *regs, long err, long gp_addr)
{
	unsigned long flags = oops_begin();
	int sig = SIGSEGV;

	__die_header(str, regs, err);
	if (gp_addr)
		kasan_non_canonical_hook(gp_addr);
	if (__die_body(str, regs, err))
		sig = 0;
	oops_end(flags, regs, sig);
}

void show_regs(struct pt_regs *regs)
{
	enum show_regs_mode print_kernel_regs;

	show_regs_print_info(KERN_DEFAULT);

	print_kernel_regs = user_mode(regs) ? SHOW_REGS_USER : SHOW_REGS_ALL;
	__show_regs(regs, print_kernel_regs, KERN_DEFAULT);

	/*
	 * When in-kernel, we also print out the stack at the time of the fault..
	 */
	if (!user_mode(regs))
		__safec_show_current_stack_regs(regs);
}
