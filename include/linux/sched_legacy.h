/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_SCHED_LEGACY_H
#define _LINUX_SCHED_LEGACY_H

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

extern struct pid __rcu *__safec_nullable cad_pid;

union thread_union {
	struct task_struct task;
#ifndef CONFIG_THREAD_INFO_IN_TASK
	struct thread_info thread_info;
#endif
	unsigned long stack[THREAD_SIZE/sizeof(long)];
};

#endif /* _LINUX_SCHED_LEGACY_H */
