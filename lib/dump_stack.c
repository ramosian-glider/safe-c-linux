// SPDX-License-Identifier: GPL-2.0
/*
 * Provide a default dump_stack() function for architectures
 * which don't implement their own.
 */

#include <linux/kernel.h>
#include <linux/buildid.h>
#include <linux/export.h>
#include <linux/sched.h>
#include <linux/sched/debug.h>
#include <linux/smp.h>
#include <linux/atomic.h>
#include <linux/kexec.h>
#include <linux/utsname.h>
#include <linux/stop_machine.h>

__unsafe static char dump_stack_arch_desc_str[128];

/**
 * dump_stack_set_arch_desc - set arch-specific str to show with task dumps
 * @fmt: printf-style format string
 * @...: arguments for the format string
 *
 * The configured string will be printed right after utsname during task
 * dumps.  Usually used to add arch-specific system identifiers.  If an
 * arch wants to make use of such an ID string, it should initialize this
 * as soon as possible during boot.
 */
#ifdef __SAFE_C__
__unsafe void dump_stack_set_arch_desc(const char *fmt, ...)
#else
void __init dump_stack_set_arch_desc(const char *fmt, ...)
#endif
{
	va_list args;

	va_start(args, fmt);
	vsnprintf(dump_stack_arch_desc_str, sizeof(dump_stack_arch_desc_str),
		  fmt, args);
	va_end(args);
}

#if IS_ENABLED(CONFIG_STACKTRACE_BUILD_ID)
#define BUILD_ID_FMT " %20phN"
#define BUILD_ID_VAL vmlinux_build_id
#else
#define BUILD_ID_FMT "%s"
#define BUILD_ID_VAL ""
#endif

/**
 * dump_stack_print_info - print generic debug info for dump_stack()
 * @log_lvl: log level
 *
 * Arch-specific dump_stack() implementations can use this function to
 * print out the same debug information as the generic dump_stack().
 */
__unsafe static __always_inline uid_t __safec_current_euid(void)
{
	return __kuid_val(current_real_cred()->euid);
}

__unsafe static __always_inline pid_t
__safec_copy_current_comm_pid(char *__bidi_indexable comm_buf, size_t comm_sz)
{
	memcpy(comm_buf, current->comm, comm_sz - 1);
	comm_buf[comm_sz - 1] = '\0';
	return current->pid;
}

__unsafe static __always_inline void
__safec_copy_uts_release_version(char *__bidi_indexable rel_buf, size_t rel_sz,
				   char *__bidi_indexable ver_buf, size_t ver_sz)
{
	struct new_utsname *uts = init_utsname();

	memcpy(rel_buf, uts->release, rel_sz - 1);
	rel_buf[rel_sz - 1] = '\0';
	memcpy(ver_buf, uts->version, ver_sz - 1);
	ver_buf[ver_sz - 1] = '\0';
}

__unsafe static __always_inline void
__safec_printk_dump_stack_info(const char *log_lvl, pid_t pid, uid_t euid,
			       const char *__null_terminated comm_nt,
			       const char *__null_terminated kdump_nt,
			       const char *__null_terminated rel_nt,
			       const char *__null_terminated ver_nt)
{
	const char *__null_terminated tainted_nt = print_tainted();
	const char *__null_terminated preempt_nt = preempt_model_str();

	printk("%sCPU: %d UID: %u PID: %d Comm: %.20s %s%s %s %.*s %s " BUILD_ID_FMT "\n",
	       log_lvl, raw_smp_processor_id(), euid, pid, comm_nt,
	       kdump_nt, tainted_nt, rel_nt,
	       (int)strcspn(ver_nt, " "), ver_nt, preempt_nt, BUILD_ID_VAL);
}

__unsafe static __always_inline void
__safec_print_tainted_verbose(const char *log_lvl)
{
	if (get_taint())
		printk("%s%s\n", log_lvl, print_tainted_verbose());
}

__unsafe static __always_inline void
__safec_print_current_info(const char *log_lvl)
{
	print_worker_info(log_lvl, current);
	print_stop_info(log_lvl, current);
	print_scx_info(log_lvl, current);
}

void dump_stack_print_info(const char *log_lvl)
{
#ifdef __SAFE_C__
	char comm_buf[TASK_COMM_LEN];
	char rel_buf[sizeof(init_utsname()->release)];
	char ver_buf[sizeof(init_utsname()->version)];
	const char *__null_terminated comm_nt;
	const char *__null_terminated rel_nt;
	const char *__null_terminated ver_nt;
	const char *__null_terminated kdump_nt;
	pid_t pid;

	pid = __safec_copy_current_comm_pid(comm_buf, sizeof(comm_buf));
	__safec_copy_uts_release_version(rel_buf, sizeof(rel_buf),
					 ver_buf, sizeof(ver_buf));
	__unsafe {
		comm_nt = __unsafe_null_terminated_from_indexable(comm_buf);
		rel_nt = __unsafe_null_terminated_from_indexable(rel_buf);
		ver_nt = __unsafe_null_terminated_from_indexable(ver_buf);
	}
	kdump_nt = kexec_crash_loaded() ? "Kdump: loaded " : "";
	__safec_printk_dump_stack_info(log_lvl, pid, __safec_current_euid(),
				       comm_nt, kdump_nt, rel_nt, ver_nt);
#else
	printk("%sCPU: %d UID: %u PID: %d Comm: %.20s %s%s %s %.*s %s " BUILD_ID_FMT "\n",
	       log_lvl, raw_smp_processor_id(),
	       __kuid_val(current_real_cred()->euid),
	       current->pid, current->comm,
	       kexec_crash_loaded() ? "Kdump: loaded " : "",
	       print_tainted(),
	       init_utsname()->release,
	       (int)strcspn(init_utsname()->version, " "),
	       init_utsname()->version, preempt_model_str(), BUILD_ID_VAL);
#endif

	__safec_print_tainted_verbose(log_lvl);

	if (dump_stack_arch_desc_str[0] != '\0') {
#ifdef __SAFE_C__
		char desc_buf[sizeof(dump_stack_arch_desc_str)];
		const char *__null_terminated desc_nt;

		memcpy(desc_buf, dump_stack_arch_desc_str, sizeof(desc_buf) - 1);
		desc_buf[sizeof(desc_buf) - 1] = '\0';
		__unsafe {
			desc_nt = __unsafe_null_terminated_from_indexable(desc_buf);
		}
		printk("%sHardware name: %s\n", log_lvl, desc_nt);
#else
		printk("%sHardware name: %s\n",
		       log_lvl, dump_stack_arch_desc_str);
#endif
	}

	__safec_print_current_info(log_lvl);
}

/**
 * show_regs_print_info - print generic debug info for show_regs()
 * @log_lvl: log level
 *
 * show_regs() implementations can use this function to print out generic
 * debug information.
 */
void show_regs_print_info(const char *log_lvl)
{
	dump_stack_print_info(log_lvl);
}

static void __dump_stack(const char *log_lvl)
{
	dump_stack_print_info(log_lvl);
	show_stack(0, NULL, log_lvl);
}

/**
 * dump_stack_lvl - dump the current task information and its stack trace
 * @log_lvl: log level
 *
 * Architectures can override this implementation by implementing its own.
 */
asmlinkage __visible void dump_stack_lvl(const char *log_lvl)
{
	bool in_panic = panic_on_this_cpu();
	unsigned long flags = 0;

	/*
	 * Permit this cpu to perform nested stack dumps while serialising
	 * against other CPUs, unless this CPU is in panic.
	 *
	 * When in panic, non-panic CPUs are not permitted to store new
	 * printk messages so there is no need to synchronize the output.
	 * This avoids potential deadlock in panic() if another CPU is
	 * holding and unable to release the printk_cpu_sync.
	 */
	if (!in_panic)
		printk_cpu_sync_get_irqsave(flags);

	__dump_stack(log_lvl);

	if (!in_panic)
		printk_cpu_sync_put_irqrestore(flags);
}
EXPORT_SYMBOL(dump_stack_lvl);

asmlinkage __visible void dump_stack(void)
{
	dump_stack_lvl(KERN_DEFAULT);
}
EXPORT_SYMBOL(dump_stack);
