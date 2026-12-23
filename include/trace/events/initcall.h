/* SPDX-License-Identifier: GPL-2.0 */
#undef TRACE_SYSTEM
#define TRACE_SYSTEM initcall

#if !defined(_TRACE_INITCALL_H) || defined(TRACE_HEADER_MULTI_READ)
#ifndef _TRACE_INITCALL_H
#define _TRACE_INITCALL_H
#endif

#include <linux/tracepoint.h>

TRACE_EVENT(initcall_level,

	TP_PROTO(const char *level),

	TP_ARGS(level),

	TP_STRUCT__entry(
		__string(level, level)
	),

	TP_fast_assign(
		__assign_str(level);
	),

	TP_printk("level=%s", __get_str(level))
);

TRACE_EVENT(initcall_start,

	TP_PROTO(const void *func),

	TP_ARGS(func),

	TP_STRUCT__entry(
		__field(const void *, func)
	),

	TP_fast_assign(
		__entry->func = func;
	),

	TP_printk("func=%pS", __entry->func)
);

TRACE_EVENT(initcall_finish,

	TP_PROTO(const void *func, int ret),

	TP_ARGS(func, ret),

	TP_STRUCT__entry(
		__field(const void *,	func)
		__field(int,		ret)
	),

	TP_fast_assign(
		__entry->func = func;
		__entry->ret = ret;
	),

	TP_printk("func=%pS ret=%d", __entry->func, __entry->ret)
);

#ifndef _TRACE_INITCALL_H_SAFEC_WRAPPERS
#define _TRACE_INITCALL_H_SAFEC_WRAPPERS
__unsafe static inline void __safec_trace_initcall_start(initcall_t func)
{
	trace_initcall_start(__unsafe_forge_single(const void *, func));
}
#define trace_initcall_start(func) __safec_trace_initcall_start(func)

__unsafe static inline void
__safec_trace_initcall_finish(initcall_t func, int ret)
{
	trace_initcall_finish(__unsafe_forge_single(const void *, func), ret);
}
#define trace_initcall_finish(func, ret) \
	__safec_trace_initcall_finish(func, ret)
#endif

#endif /* if !defined(_TRACE_GPIO_H) || defined(TRACE_HEADER_MULTI_READ) */

/* This part must be outside protection */
#include <trace/define_trace.h>
