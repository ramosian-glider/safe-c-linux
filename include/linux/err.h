/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_ERR_H
#define _LINUX_ERR_H

#include <linux/compiler.h>
#include <linux/types.h>

#include <asm/errno.h>

/*
 * Kernel pointers have redundant information, so we can use a
 * scheme where we can return either an error code or a normal
 * pointer with the same return value.
 *
 * This should be a per-architecture thing, to allow different
 * error and pointer decisions.
 */
#define MAX_ERRNO	4095

#ifndef __ASSEMBLY__

/**
 * IS_ERR_VALUE - Detect an error pointer.
 * @x: The pointer to check.
 *
 * Like IS_ERR(), but does not generate a compiler warning if result is unused.
 */
#ifdef __SAFE_C__
#define IS_ERR_VALUE(x) unlikely((unsigned long)(x) >= (unsigned long)-MAX_ERRNO)
#else
#define IS_ERR_VALUE(x) unlikely((unsigned long)(void *)(x) >= (unsigned long)-MAX_ERRNO)
#endif

/**
 * ERR_PTR - Create an error pointer.
 * @error: A negative error code.
 *
 * Encodes @error into a pointer value. Users should consider the result
 * opaque and not assume anything about how the error is encoded.
 *
 * Return: A pointer with @error encoded within its value.
 */
__unsafe static __always_inline void * __must_check ERR_PTR(long error)
{
	return __unsafe_forge_single(void *, error);
}

/**
 * INIT_ERR_PTR - Init a const error pointer.
 * @error: A negative error code.
 *
 * Like ERR_PTR(), but usable to initialize static variables.
 */
#define INIT_ERR_PTR(error) ((void *)(error))

/* Return the pointer in the percpu address space. */
#define ERR_PTR_PCPU(error) ((void __percpu *)(unsigned long)ERR_PTR(error))

/* Cast an error pointer to __iomem. */
#define IOMEM_ERR_PTR(error) (__force void __iomem *)ERR_PTR(error)

/**
 * PTR_ERR - Extract the error code from an error pointer.
 * @ptr: An error pointer.
 * Return: The error code within @ptr.
 */
#ifdef __SAFE_C__
static __always_inline long __must_check __safec_ptr_err_ulong(unsigned long ptr)
{
	return (long)ptr;
}

static __always_inline bool __must_check __safec_is_err_ulong(unsigned long ptr)
{
	return IS_ERR_VALUE(ptr);
}

static __always_inline bool __must_check __safec_is_err_or_null_ulong(unsigned long ptr)
{
	return unlikely(!ptr) || IS_ERR_VALUE(ptr);
}

static __always_inline int __must_check __safec_ptr_err_or_zero_ulong(unsigned long ptr)
{
	if (IS_ERR_VALUE(ptr))
		return (long)ptr;
	else
		return 0;
}

/*
 * Check pointer values via unsigned long rather than converting typed struct
 * pointers to `const void *`: in ownership mode `struct T * -> void *` has no
 * ownership rule, and wrapping IS_ERR/PTR_ERR in a typed helper triggers a
 * -fbounds-safety wraparound panic on ERR_PTR(-errno) with |errno| < sizeof(T).
 */
#define PTR_ERR(ptr) ({ \
	_Static_assert(__builtin_classify_type(ptr) == 5, \
		       "PTR_ERR() expects a pointer"); \
	__safec_ptr_err_ulong((unsigned long)(ptr)); \
})

#define PTR_ERR_PCPU(ptr) ({ \
	_Static_assert(__builtin_classify_type(ptr) == 5, \
		       "PTR_ERR_PCPU() expects a pointer"); \
	__safec_ptr_err_ulong((__force unsigned long)(ptr)); \
})

#define IS_ERR(ptr) ({ \
	_Static_assert(__builtin_classify_type(ptr) == 5, \
		       "IS_ERR() expects a pointer"); \
	__safec_is_err_ulong((unsigned long)(ptr)); \
})

#define IS_ERR_PCPU(ptr) ({ \
	_Static_assert(__builtin_classify_type(ptr) == 5, \
		       "IS_ERR_PCPU() expects a pointer"); \
	__safec_is_err_ulong((__force unsigned long)(ptr)); \
})

#define IS_ERR_OR_NULL(ptr) ({ \
	_Static_assert(__builtin_classify_type(ptr) == 5, \
		       "IS_ERR_OR_NULL() expects a pointer"); \
	__safec_is_err_or_null_ulong((unsigned long)(ptr)); \
})
#else
static __always_inline long __must_check PTR_ERR(__force const void *__safec_nullable ptr)
{
	return (long) ptr;
}

/* Read an error pointer from the percpu address space. */
#define PTR_ERR_PCPU(ptr) (PTR_ERR((const void *)(__force const unsigned long)(ptr)))

/**
 * IS_ERR - Detect an error pointer.
 * @ptr: The pointer to check.
 * Return: true if @ptr is an error pointer, false otherwise.
 */
static __always_inline bool __must_check IS_ERR(__force const void *__safec_nullable ptr)
{
	return IS_ERR_VALUE((unsigned long)ptr);
}

/* Read an error pointer from the percpu address space. */
#define IS_ERR_PCPU(ptr) (IS_ERR((const void *)(__force const unsigned long)(ptr)))

/**
 * IS_ERR_OR_NULL - Detect an error pointer or a null pointer.
 * @ptr: The pointer to check.
 *
 * Like IS_ERR(), but also returns true for a null pointer.
 */
static __always_inline bool __must_check IS_ERR_OR_NULL(__force const void *__safec_nullable ptr)
{
	return unlikely(!ptr) || IS_ERR_VALUE((unsigned long)ptr);
}
#endif

/**
 * ERR_CAST - Explicitly cast an error-valued pointer to another pointer type
 * @ptr: The pointer to cast.
 *
 * Explicitly cast an error-valued pointer to another pointer type in such a
 * way as to make it clear that's what's going on.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline void * __must_check ERR_CAST(__force const void *__safec_nullable ptr)
{
	return __unsafe_forge_single(void *, (unsigned long)ptr);
}
#else
static __always_inline void * __must_check ERR_CAST(__force const void *ptr)
{
	/* cast away the const */
	return (void *) ptr;
}
#endif

/**
 * PTR_ERR_OR_ZERO - Extract the error code from a pointer if it has one.
 * @ptr: A potential error pointer.
 *
 * Convenience function that can be used inside a function that returns
 * an error code to propagate errors received as error pointers.
 * For example, ``return PTR_ERR_OR_ZERO(ptr);`` replaces:
 *
 * .. code-block:: c
 *
 *	if (IS_ERR(ptr))
 *		return PTR_ERR(ptr);
 *	else
 *		return 0;
 *
 * Return: The error code within @ptr if it is an error pointer; 0 otherwise.
 */
#ifdef __SAFE_C__
#define PTR_ERR_OR_ZERO(ptr) ({ \
	_Static_assert(__builtin_classify_type(ptr) == 5, \
		       "PTR_ERR_OR_ZERO() expects a pointer"); \
	__safec_ptr_err_or_zero_ulong((unsigned long)(ptr)); \
})
#else
static __always_inline int __must_check PTR_ERR_OR_ZERO(__force const void *ptr)
{
	if (IS_ERR(ptr))
		return PTR_ERR(ptr);
	else
		return 0;
}
#endif

#endif

#endif /* _LINUX_ERR_H */
