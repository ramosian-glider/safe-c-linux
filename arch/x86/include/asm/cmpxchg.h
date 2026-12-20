/* SPDX-License-Identifier: GPL-2.0 */
#ifndef ASM_X86_CMPXCHG_H
#define ASM_X86_CMPXCHG_H

#include <linux/compiler.h>
#include <asm/cpufeatures.h>
#include <asm/alternative.h> /* Provides LOCK_PREFIX */

/*
 * Non-existent functions to indicate usage errors at link time
 * (or compile-time if the compiler implements __compiletime_error().
 */
extern void __xchg_wrong_size(void)
	__compiletime_error("Bad argument size for xchg");
extern void __cmpxchg_wrong_size(void)
	__compiletime_error("Bad argument size for cmpxchg");
extern void __xadd_wrong_size(void)
	__compiletime_error("Bad argument size for xadd");
extern void __add_wrong_size(void)
	__compiletime_error("Bad argument size for add");

/*
 * Constants for operation sizes. On 32-bit, the 64-bit size it set to
 * -1 because sizeof will never return -1, thereby making those switch
 * case statements guaranteed dead code which the compiler will
 * eliminate, and allowing the "missing symbol in the default case" to
 * indicate a usage error.
 */
#define __X86_CASE_B	1
#define __X86_CASE_W	2
#define __X86_CASE_L	4
#ifdef CONFIG_64BIT
#define __X86_CASE_Q	8
#else
#define	__X86_CASE_Q	-1		/* sizeof will never return -1 */
#endif

/* 
 * An exchange-type operation, which takes a value and a pointer, and
 * returns the old value.
 */
#ifdef __SAFE_C__
#define __DEFINE_X86_XCHG_OP(op, sfx, lock)				\
__unsafe static __always_inline void					\
__safec_##op##8_mem_##sfx(unsigned long ptr_addr,			\
			  unsigned long arg_addr,			\
			  unsigned long out_addr)			\
{									\
	u8 ret = *(const u8 *)arg_addr;					\
	asm_inline volatile (lock #op "b %b0, %1"			\
		      : "+q" (ret), "+m" (*(volatile u8 *)ptr_addr)	\
		      : : "memory", "cc");				\
	*(u8 *)out_addr = ret;						\
}									\
__unsafe static __always_inline void					\
__safec_##op##16_mem_##sfx(unsigned long ptr_addr,			\
			   unsigned long arg_addr,			\
			   unsigned long out_addr)			\
{									\
	u16 ret = *(const u16 *)arg_addr;				\
	asm_inline volatile (lock #op "w %w0, %1"			\
		      : "+r" (ret), "+m" (*(volatile u16 *)ptr_addr)	\
		      : : "memory", "cc");				\
	*(u16 *)out_addr = ret;						\
}									\
__unsafe static __always_inline void					\
__safec_##op##32_mem_##sfx(unsigned long ptr_addr,			\
			   unsigned long arg_addr,			\
			   unsigned long out_addr)			\
{									\
	u32 ret = *(const u32 *)arg_addr;				\
	asm_inline volatile (lock #op "l %0, %1"			\
		      : "+r" (ret), "+m" (*(volatile u32 *)ptr_addr)	\
		      : : "memory", "cc");				\
	*(u32 *)out_addr = ret;						\
}

#ifdef CONFIG_64BIT
#define __DEFINE_X86_XCHG_OP64(op, sfx, lock)				\
__unsafe static __always_inline void					\
__safec_##op##64_mem_##sfx(unsigned long ptr_addr,			\
			   unsigned long arg_addr,			\
			   unsigned long out_addr)			\
{									\
	u64 ret = *(const u64 *)arg_addr;				\
	asm_inline volatile (lock #op "q %q0, %1"			\
		      : "+r" (ret), "+m" (*(volatile u64 *)ptr_addr)	\
		      : : "memory", "cc");				\
	*(u64 *)out_addr = ret;						\
}
#else
#define __DEFINE_X86_XCHG_OP64(op, sfx, lock)
#endif

__DEFINE_X86_XCHG_OP(xchg, local, "")
__DEFINE_X86_XCHG_OP64(xchg, local, "")
__DEFINE_X86_XCHG_OP(xadd, lock, LOCK_PREFIX)
__DEFINE_X86_XCHG_OP64(xadd, lock, LOCK_PREFIX)

#ifdef CONFIG_64BIT
#define __xchg_op_case64(_ret, _arg, ptr, op, sfx)			\
	case __X86_CASE_Q:						\
		__safec_##op##64_mem_##sfx((unsigned long)(ptr),	\
					   (unsigned long)&(_arg),	\
					   (unsigned long)&(_ret));	\
		break;
#else
#define __xchg_op_case64(_ret, _arg, ptr, op, sfx)
#endif

#define __xchg_op_id(_ret, _arg, ptr, arg, op, sfx)			\
	({								\
		__typeof__(*(ptr)) _ret;				\
		__typeof__(*(ptr)) _arg = (arg);			\
		switch (sizeof(*(ptr))) {				\
		case __X86_CASE_B:					\
			__safec_##op##8_mem_##sfx((unsigned long)(ptr),	\
						  (unsigned long)&(_arg),\
						  (unsigned long)&(_ret));\
			break;						\
		case __X86_CASE_W:					\
			__safec_##op##16_mem_##sfx((unsigned long)(ptr),\
						   (unsigned long)&(_arg),\
						   (unsigned long)&(_ret));\
			break;						\
		case __X86_CASE_L:					\
			__safec_##op##32_mem_##sfx((unsigned long)(ptr),\
						   (unsigned long)&(_arg),\
						   (unsigned long)&(_ret));\
			break;						\
		__xchg_op_case64(_ret, _arg, ptr, op, sfx)		\
		default:						\
			__ ## op ## _wrong_size();			\
		}							\
		_ret;							\
	})

#define __xchg_op_sfx(ptr, arg, op, sfx)				\
	__xchg_op_id(__UNIQUE_ID(__xchg_ret_),				\
		     __UNIQUE_ID(__xchg_arg_),				\
		     ptr, arg, op, sfx)
#else
#define __xchg_op(ptr, arg, op, lock)					\
	({								\
	        __typeof__ (*(ptr)) __ret = (arg);			\
		switch (sizeof(*(ptr))) {				\
		case __X86_CASE_B:					\
			asm_inline volatile (lock #op "b %b0, %1"	\
				      : "+q" (__ret), "+m" (*(ptr))	\
				      : : "memory", "cc");		\
			break;						\
		case __X86_CASE_W:					\
			asm_inline volatile (lock #op "w %w0, %1"	\
				      : "+r" (__ret), "+m" (*(ptr))	\
				      : : "memory", "cc");		\
			break;						\
		case __X86_CASE_L:					\
			asm_inline volatile (lock #op "l %0, %1"	\
				      : "+r" (__ret), "+m" (*(ptr))	\
				      : : "memory", "cc");		\
			break;						\
		case __X86_CASE_Q:					\
			asm_inline volatile (lock #op "q %q0, %1"	\
				      : "+r" (__ret), "+m" (*(ptr))	\
				      : : "memory", "cc");		\
			break;						\
		default:						\
			__ ## op ## _wrong_size();			\
		}							\
		__ret;							\
	})
#endif

/*
 * Note: no "lock" prefix even on SMP: xchg always implies lock anyway.
 * Since this is generally used to protect other memory information, we
 * use "asm volatile" and "memory" clobbers to prevent gcc from moving
 * information around.
 */
#ifdef __SAFE_C__
#define arch_xchg(ptr, v)	__xchg_op_sfx((ptr), (v), xchg, local)
#else
#define arch_xchg(ptr, v)	__xchg_op((ptr), (v), xchg, "")
#endif

/*
 * Atomic compare and exchange.  Compare OLD with MEM, if identical,
 * store NEW in MEM.  Return the initial value in MEM.  Success is
 * indicated by comparing RETURN with OLD.
 */
#ifdef __SAFE_C__
#define __DEFINE_X86_CMPXCHG(sfx, lock)					\
__unsafe static __always_inline void					\
__safec_cmpxchg8_mem_##sfx(unsigned long ptr_addr,			\
			   unsigned long old_addr,			\
			   unsigned long new_addr,			\
			   unsigned long out_addr)			\
{									\
	u8 ret;								\
	u8 old = *(const u8 *)old_addr;					\
	u8 new = *(const u8 *)new_addr;					\
	asm_inline volatile(lock "cmpxchgb %2, %1"			\
			    : "=a" (ret), "+m" (*(volatile u8 *)ptr_addr) \
			    : "q" (new), "0" (old)			\
			    : "memory");				\
	*(u8 *)out_addr = ret;						\
}									\
__unsafe static __always_inline void					\
__safec_cmpxchg16_mem_##sfx(unsigned long ptr_addr,			\
			    unsigned long old_addr,			\
			    unsigned long new_addr,			\
			    unsigned long out_addr)			\
{									\
	u16 ret;							\
	u16 old = *(const u16 *)old_addr;				\
	u16 new = *(const u16 *)new_addr;				\
	asm_inline volatile(lock "cmpxchgw %2, %1"			\
			    : "=a" (ret), "+m" (*(volatile u16 *)ptr_addr) \
			    : "r" (new), "0" (old)			\
			    : "memory");				\
	*(u16 *)out_addr = ret;						\
}									\
__unsafe static __always_inline void					\
__safec_cmpxchg32_mem_##sfx(unsigned long ptr_addr,			\
			    unsigned long old_addr,			\
			    unsigned long new_addr,			\
			    unsigned long out_addr)			\
{									\
	u32 ret;							\
	u32 old = *(const u32 *)old_addr;				\
	u32 new = *(const u32 *)new_addr;				\
	asm_inline volatile(lock "cmpxchgl %2, %1"			\
			    : "=a" (ret), "+m" (*(volatile u32 *)ptr_addr) \
			    : "r" (new), "0" (old)			\
			    : "memory");				\
	*(u32 *)out_addr = ret;						\
}

#ifdef CONFIG_64BIT
#define __DEFINE_X86_CMPXCHG64(sfx, lock)				\
__unsafe static __always_inline void					\
__safec_cmpxchg64_mem_##sfx(unsigned long ptr_addr,			\
			    unsigned long old_addr,			\
			    unsigned long new_addr,			\
			    unsigned long out_addr)			\
{									\
	u64 ret;							\
	u64 old = *(const u64 *)old_addr;				\
	u64 new = *(const u64 *)new_addr;				\
	asm_inline volatile(lock "cmpxchgq %2, %1"			\
			    : "=a" (ret), "+m" (*(volatile u64 *)ptr_addr) \
			    : "r" (new), "0" (old)			\
			    : "memory");				\
	*(u64 *)out_addr = ret;						\
}
#else
#define __DEFINE_X86_CMPXCHG64(sfx, lock)
#endif

__DEFINE_X86_CMPXCHG(lock, LOCK_PREFIX)
__DEFINE_X86_CMPXCHG64(lock, LOCK_PREFIX)
__DEFINE_X86_CMPXCHG(sync, "lock ")
__DEFINE_X86_CMPXCHG64(sync, "lock ")
__DEFINE_X86_CMPXCHG(local, "")
__DEFINE_X86_CMPXCHG64(local, "")

#ifdef CONFIG_64BIT
#define __raw_cmpxchg_case64(_ret, _old, _new, ptr, sfx)		\
	case __X86_CASE_Q:						\
		__safec_cmpxchg64_mem_##sfx((unsigned long)(ptr),	\
					    (unsigned long)&(_old),	\
					    (unsigned long)&(_new),	\
					    (unsigned long)&(_ret));	\
		break;
#else
#define __raw_cmpxchg_case64(_ret, _old, _new, ptr, sfx)
#endif

#define __raw_cmpxchg_id(_ret, _old, _new, ptr, old, new, size, sfx)	\
({									\
	__typeof__(*(ptr)) _ret;					\
	__typeof__(*(ptr)) _old = (old);				\
	__typeof__(*(ptr)) _new = (new);				\
	switch (size) {							\
	case __X86_CASE_B:						\
		__safec_cmpxchg8_mem_##sfx((unsigned long)(ptr),	\
					   (unsigned long)&(_old),	\
					   (unsigned long)&(_new),	\
					   (unsigned long)&(_ret));	\
		break;							\
	case __X86_CASE_W:						\
		__safec_cmpxchg16_mem_##sfx((unsigned long)(ptr),	\
					    (unsigned long)&(_old),	\
					    (unsigned long)&(_new),	\
					    (unsigned long)&(_ret));	\
		break;							\
	case __X86_CASE_L:						\
		__safec_cmpxchg32_mem_##sfx((unsigned long)(ptr),	\
					    (unsigned long)&(_old),	\
					    (unsigned long)&(_new),	\
					    (unsigned long)&(_ret));	\
		break;							\
	__raw_cmpxchg_case64(_ret, _old, _new, ptr, sfx)		\
	default:							\
		__cmpxchg_wrong_size();					\
	}								\
	_ret;								\
})

#define __raw_cmpxchg_sfx(ptr, old, new, size, sfx)			\
	__raw_cmpxchg_id(__UNIQUE_ID(__cmpxchg_ret_),			\
			 __UNIQUE_ID(__cmpxchg_old_),			\
			 __UNIQUE_ID(__cmpxchg_new_),			\
			 ptr, old, new, size, sfx)
#else
#define __raw_cmpxchg(ptr, old, new, size, lock)			\
({									\
	__typeof__(*(ptr)) __ret;					\
	__typeof__(*(ptr)) __old = (old);				\
	__typeof__(*(ptr)) __new = (new);				\
	switch (size) {							\
	case __X86_CASE_B:						\
	{								\
		volatile u8 *__ptr = (volatile u8 *)(ptr);		\
		asm_inline volatile(lock "cmpxchgb %2, %1"		\
			     : "=a" (__ret), "+m" (*__ptr)		\
			     : "q" (__new), "0" (__old)			\
			     : "memory");				\
		break;							\
	}								\
	case __X86_CASE_W:						\
	{								\
		volatile u16 *__ptr = (volatile u16 *)(ptr);		\
		asm_inline volatile(lock "cmpxchgw %2, %1"		\
			     : "=a" (__ret), "+m" (*__ptr)		\
			     : "r" (__new), "0" (__old)			\
			     : "memory");				\
		break;							\
	}								\
	case __X86_CASE_L:						\
	{								\
		volatile u32 *__ptr = (volatile u32 *)(ptr);		\
		asm_inline volatile(lock "cmpxchgl %2, %1"		\
			     : "=a" (__ret), "+m" (*__ptr)		\
			     : "r" (__new), "0" (__old)			\
			     : "memory");				\
		break;							\
	}								\
	case __X86_CASE_Q:						\
	{								\
		volatile u64 *__ptr = (volatile u64 *)(ptr);		\
		asm_inline volatile(lock "cmpxchgq %2, %1"		\
			     : "=a" (__ret), "+m" (*__ptr)		\
			     : "r" (__new), "0" (__old)			\
			     : "memory");				\
		break;							\
	}								\
	default:							\
		__cmpxchg_wrong_size();					\
	}								\
	__ret;								\
})
#endif

#ifdef __SAFE_C__
#define __cmpxchg(ptr, old, new, size)					\
	__raw_cmpxchg_sfx((ptr), (old), (new), (size), lock)

#define __sync_cmpxchg(ptr, old, new, size)				\
	__raw_cmpxchg_sfx((ptr), (old), (new), (size), sync)

#define __cmpxchg_local(ptr, old, new, size)				\
	__raw_cmpxchg_sfx((ptr), (old), (new), (size), local)
#else
#define __cmpxchg(ptr, old, new, size)					\
	__raw_cmpxchg((ptr), (old), (new), (size), LOCK_PREFIX)

#define __sync_cmpxchg(ptr, old, new, size)				\
	__raw_cmpxchg((ptr), (old), (new), (size), "lock ")

#define __cmpxchg_local(ptr, old, new, size)				\
	__raw_cmpxchg((ptr), (old), (new), (size), "")
#endif

#ifdef CONFIG_X86_32
# include <asm/cmpxchg_32.h>
#else
# include <asm/cmpxchg_64.h>
#endif

#define arch_cmpxchg(ptr, old, new)					\
	__cmpxchg(ptr, old, new, sizeof(*(ptr)))

#define arch_sync_cmpxchg(ptr, old, new)				\
	__sync_cmpxchg(ptr, old, new, sizeof(*(ptr)))

#define arch_cmpxchg_local(ptr, old, new)				\
	__cmpxchg_local(ptr, old, new, sizeof(*(ptr)))


#ifdef __SAFE_C__
#define __DEFINE_X86_TRY_CMPXCHG(sfx, lock)				\
__unsafe static __always_inline bool					\
__safec_try_cmpxchg8_mem_##sfx(unsigned long ptr_addr,			\
			       unsigned long oldp_addr,			\
			       unsigned long new_addr)			\
{									\
	bool success;							\
	u8 old = *(u8 *)oldp_addr;					\
	u8 new = *(const u8 *)new_addr;					\
	asm_inline volatile(lock "cmpxchgb %[new], %[ptr]"		\
			    : "=@ccz" (success),			\
			      [ptr] "+m" (*(volatile u8 *)ptr_addr),	\
			      [old] "+a" (old)				\
			    : [new] "q" (new)				\
			    : "memory");				\
	if (unlikely(!success))						\
		*(u8 *)oldp_addr = old;					\
	return likely(success);						\
}									\
__unsafe static __always_inline bool					\
__safec_try_cmpxchg16_mem_##sfx(unsigned long ptr_addr,			\
				unsigned long oldp_addr,		\
				unsigned long new_addr)			\
{									\
	bool success;							\
	u16 old = *(u16 *)oldp_addr;					\
	u16 new = *(const u16 *)new_addr;				\
	asm_inline volatile(lock "cmpxchgw %[new], %[ptr]"		\
			    : "=@ccz" (success),			\
			      [ptr] "+m" (*(volatile u16 *)ptr_addr),	\
			      [old] "+a" (old)				\
			    : [new] "r" (new)				\
			    : "memory");				\
	if (unlikely(!success))						\
		*(u16 *)oldp_addr = old;				\
	return likely(success);						\
}									\
__unsafe static __always_inline bool					\
__safec_try_cmpxchg32_mem_##sfx(unsigned long ptr_addr,			\
				unsigned long oldp_addr,		\
				unsigned long new_addr)			\
{									\
	bool success;							\
	u32 old = *(u32 *)oldp_addr;					\
	u32 new = *(const u32 *)new_addr;				\
	asm_inline volatile(lock "cmpxchgl %[new], %[ptr]"		\
			    : "=@ccz" (success),			\
			      [ptr] "+m" (*(volatile u32 *)ptr_addr),	\
			      [old] "+a" (old)				\
			    : [new] "r" (new)				\
			    : "memory");				\
	if (unlikely(!success))						\
		*(u32 *)oldp_addr = old;				\
	return likely(success);						\
}

#ifdef CONFIG_64BIT
#define __DEFINE_X86_TRY_CMPXCHG64(sfx, lock)				\
__unsafe static __always_inline bool					\
__safec_try_cmpxchg64_mem_##sfx(unsigned long ptr_addr,			\
				unsigned long oldp_addr,		\
				unsigned long new_addr)			\
{									\
	bool success;							\
	u64 old = *(u64 *)oldp_addr;					\
	u64 new = *(const u64 *)new_addr;				\
	asm_inline volatile(lock "cmpxchgq %[new], %[ptr]"		\
			    : "=@ccz" (success),			\
			      [ptr] "+m" (*(volatile u64 *)ptr_addr),	\
			      [old] "+a" (old)				\
			    : [new] "r" (new)				\
			    : "memory");				\
	if (unlikely(!success))						\
		*(u64 *)oldp_addr = old;				\
	return likely(success);						\
}
#else
#define __DEFINE_X86_TRY_CMPXCHG64(sfx, lock)
#endif

__DEFINE_X86_TRY_CMPXCHG(lock, LOCK_PREFIX)
__DEFINE_X86_TRY_CMPXCHG64(lock, LOCK_PREFIX)
__DEFINE_X86_TRY_CMPXCHG(sync, "lock ")
__DEFINE_X86_TRY_CMPXCHG64(sync, "lock ")
__DEFINE_X86_TRY_CMPXCHG(local, "")
__DEFINE_X86_TRY_CMPXCHG64(local, "")

#ifdef CONFIG_64BIT
#define __raw_try_cmpxchg_case64(_oldp, _newv, _ok, _ptr, sfx)		\
	case __X86_CASE_Q:						\
		_ok = __safec_try_cmpxchg64_mem_##sfx(			\
			(unsigned long)(_ptr),				\
			(unsigned long)(_oldp),				\
			(unsigned long)&(_newv));			\
		break;
#else
#define __raw_try_cmpxchg_case64(_oldp, _newv, _ok, _ptr, sfx)
#endif

#define __raw_try_cmpxchg_id(_oldp, _newv, _ok, _ptr, _pold, _new, size, sfx) \
({									\
	bool _ok;							\
	__typeof__(_ptr) _oldp = (__typeof__(_ptr))(_pold);		\
	__typeof__(*(_ptr)) _newv = (_new);				\
	switch (size) {							\
	case __X86_CASE_B:						\
		_ok = __safec_try_cmpxchg8_mem_##sfx(			\
			(unsigned long)(_ptr),				\
			(unsigned long)(_oldp),				\
			(unsigned long)&(_newv));			\
		break;							\
	case __X86_CASE_W:						\
		_ok = __safec_try_cmpxchg16_mem_##sfx(			\
			(unsigned long)(_ptr),				\
			(unsigned long)(_oldp),				\
			(unsigned long)&(_newv));			\
		break;							\
	case __X86_CASE_L:						\
		_ok = __safec_try_cmpxchg32_mem_##sfx(			\
			(unsigned long)(_ptr),				\
			(unsigned long)(_oldp),				\
			(unsigned long)&(_newv));			\
		break;							\
	__raw_try_cmpxchg_case64(_oldp, _newv, _ok, _ptr, sfx)		\
	default:							\
		__cmpxchg_wrong_size();					\
	}								\
	likely(_ok);							\
})

#define __raw_try_cmpxchg_sfx(_ptr, _pold, _new, size, sfx)		\
	__raw_try_cmpxchg_id(__UNIQUE_ID(__cmpxchg_oldp_),		\
			     __UNIQUE_ID(__cmpxchg_newv_),		\
			     __UNIQUE_ID(__cmpxchg_ok_),		\
			     _ptr, _pold, _new, size, sfx)
#else
#define __raw_try_cmpxchg(_ptr, _pold, _new, size, lock)		\
({									\
	bool success;							\
	__typeof__(_ptr) _old = (__typeof__(_ptr))(_pold);		\
	__typeof__(*(_ptr)) __old = *_old;				\
	__typeof__(*(_ptr)) __new = (_new);				\
	switch (size) {							\
	case __X86_CASE_B:						\
	{								\
		volatile u8 *__ptr = (volatile u8 *)(_ptr);		\
		asm_inline volatile(lock "cmpxchgb %[new], %[ptr]"	\
			     : "=@ccz" (success),			\
			       [ptr] "+m" (*__ptr),			\
			       [old] "+a" (__old)			\
			     : [new] "q" (__new)			\
			     : "memory");				\
		break;							\
	}								\
	case __X86_CASE_W:						\
	{								\
		volatile u16 *__ptr = (volatile u16 *)(_ptr);		\
		asm_inline volatile(lock "cmpxchgw %[new], %[ptr]"	\
			     : "=@ccz" (success),			\
			       [ptr] "+m" (*__ptr),			\
			       [old] "+a" (__old)			\
			     : [new] "r" (__new)			\
			     : "memory");				\
		break;							\
	}								\
	case __X86_CASE_L:						\
	{								\
		volatile u32 *__ptr = (volatile u32 *)(_ptr);		\
		asm_inline volatile(lock "cmpxchgl %[new], %[ptr]"	\
			     : "=@ccz" (success),			\
			       [ptr] "+m" (*__ptr),			\
			       [old] "+a" (__old)			\
			     : [new] "r" (__new)			\
			     : "memory");				\
		break;							\
	}								\
	case __X86_CASE_Q:						\
	{								\
		volatile u64 *__ptr = (volatile u64 *)(_ptr);		\
		asm_inline volatile(lock "cmpxchgq %[new], %[ptr]"	\
			     : "=@ccz" (success),			\
			       [ptr] "+m" (*__ptr),			\
			       [old] "+a" (__old)			\
			     : [new] "r" (__new)			\
			     : "memory");				\
		break;							\
	}								\
	default:							\
		__cmpxchg_wrong_size();					\
	}								\
	if (unlikely(!success))						\
		*_old = __old;						\
	likely(success);						\
})
#endif

#ifdef __SAFE_C__
#define __try_cmpxchg(ptr, pold, new, size)				\
	__raw_try_cmpxchg_sfx((ptr), (pold), (new), (size), lock)

#define __sync_try_cmpxchg(ptr, pold, new, size)			\
	__raw_try_cmpxchg_sfx((ptr), (pold), (new), (size), sync)

#define __try_cmpxchg_local(ptr, pold, new, size)			\
	__raw_try_cmpxchg_sfx((ptr), (pold), (new), (size), local)
#else
#define __try_cmpxchg(ptr, pold, new, size)				\
	__raw_try_cmpxchg((ptr), (pold), (new), (size), LOCK_PREFIX)

#define __sync_try_cmpxchg(ptr, pold, new, size)			\
	__raw_try_cmpxchg((ptr), (pold), (new), (size), "lock ")

#define __try_cmpxchg_local(ptr, pold, new, size)			\
	__raw_try_cmpxchg((ptr), (pold), (new), (size), "")
#endif

#define arch_try_cmpxchg(ptr, pold, new) 				\
	__try_cmpxchg((ptr), (pold), (new), sizeof(*(ptr)))

#define arch_sync_try_cmpxchg(ptr, pold, new) 				\
	__sync_try_cmpxchg((ptr), (pold), (new), sizeof(*(ptr)))

#define arch_try_cmpxchg_local(ptr, pold, new)				\
	__try_cmpxchg_local((ptr), (pold), (new), sizeof(*(ptr)))

/*
 * xadd() adds "inc" to "*ptr" and atomically returns the previous
 * value of "*ptr".
 *
 * xadd() is locked when multiple CPUs are online
 */
#ifdef __SAFE_C__
#define xadd(ptr, inc)		__xchg_op_sfx((ptr), (inc), xadd, lock)
#else
#define __xadd(ptr, inc, lock)	__xchg_op((ptr), (inc), xadd, lock)
#define xadd(ptr, inc)		__xadd((ptr), (inc), LOCK_PREFIX)
#endif

#endif	/* ASM_X86_CMPXCHG_H */
