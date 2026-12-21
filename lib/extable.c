// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Derived from arch/ppc/mm/extable.c and arch/i386/mm/extable.c.
 *
 * Copyright (C) 2004 Paul Mackerras, IBM Corp.
 */

#include <linux/bsearch.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/sort.h>
#include <linux/uaccess.h>
#include <linux/extable.h>

#ifndef ARCH_HAS_RELATIVE_EXTABLE
#define ex_to_insn(x)	((x)->insn)
#else
static inline unsigned long ex_to_insn(const struct exception_table_entry *x)
{
	return (unsigned long)&x->insn + x->insn;
}
#endif

#ifndef ARCH_HAS_RELATIVE_EXTABLE
#define swap_ex		NULL
#else
#ifdef __SAFE_C__
__unsafe static __always_inline struct exception_table_entry *__single
__safec_ex_entry(void *p)
{
	return __unsafe_forge_single(struct exception_table_entry *, p);
}

__unsafe static __always_inline const struct exception_table_entry *__single
__safec_const_ex_entry(const void *p)
{
	return __unsafe_forge_single(const struct exception_table_entry *, p);
}

static __always_inline int __safec_ptr_delta(void *a, void *b)
{
	return b - a;
}

static __always_inline size_t
__safec_ex_count(struct exception_table_entry *start,
		 struct exception_table_entry *finish)
{
	return ((unsigned long)finish - (unsigned long)start) / sizeof(*start);
}

__unsafe static __always_inline struct exception_table_entry *__bidi_indexable
__safec_ex_arr(struct exception_table_entry *start, size_t count)
{
	return __unsafe_forge_bidi_indexable(struct exception_table_entry *,
					     start, count * sizeof(*start));
}

__unsafe static __always_inline unsigned long __safec_deref_ulong(const void *key)
{
	return *(const unsigned long *)key;
}

__unsafe static __always_inline const struct exception_table_entry *__bidi_indexable
__safec_const_ex_arr(const struct exception_table_entry *base, size_t num)
{
	return __unsafe_forge_bidi_indexable(
		const struct exception_table_entry *, base, num * sizeof(*base));
}

__unsafe static __always_inline const struct exception_table_entry *__single
__safec_res_to_ex(const void *res)
{
	return __unsafe_forge_single(const struct exception_table_entry *, res);
}
#endif

static void swap_ex(void *a, void *b, int size)
{
#ifdef __SAFE_C__
	struct exception_table_entry *__single x = __safec_ex_entry(a);
	struct exception_table_entry *__single y = __safec_ex_entry(b);
	struct exception_table_entry tmp;
	int delta = __safec_ptr_delta(a, b);
#else
	struct exception_table_entry *x = a, *y = b, tmp;
	int delta = b - a;
#endif

	tmp = *x;
	x->insn = y->insn + delta;
	y->insn = tmp.insn - delta;

#ifdef swap_ex_entry_fixup
	swap_ex_entry_fixup(x, y, tmp, delta);
#else
	x->fixup = y->fixup + delta;
	y->fixup = tmp.fixup - delta;
#endif
}
#endif /* ARCH_HAS_RELATIVE_EXTABLE */

/*
 * The exception table needs to be sorted so that the binary
 * search that we use to find entries in it works properly.
 * This is used both for the kernel exception table and for
 * the exception tables of modules that get loaded.
 */
static int cmp_ex_sort(const void *a, const void *b)
{
#ifdef __SAFE_C__
	const struct exception_table_entry *__single x = __safec_const_ex_entry(a);
	const struct exception_table_entry *__single y = __safec_const_ex_entry(b);
#else
	const struct exception_table_entry *x = a, *y = b;
#endif

	/* avoid overflow */
	if (ex_to_insn(x) > ex_to_insn(y))
		return 1;
	if (ex_to_insn(x) < ex_to_insn(y))
		return -1;
	return 0;
}

void sort_extable(struct exception_table_entry *start,
		  struct exception_table_entry *finish)
{
#ifdef __SAFE_C__
	size_t count = __safec_ex_count(start, finish);
	struct exception_table_entry *__bidi_indexable arr =
		__safec_ex_arr(start, count);
	sort(arr, count, sizeof(struct exception_table_entry),
	     cmp_ex_sort, swap_ex);
#else
	sort(start, finish - start, sizeof(struct exception_table_entry),
	     cmp_ex_sort, swap_ex);
#endif
}

#ifdef CONFIG_MODULES
/*
 * If the exception table is sorted, any referring to the module init
 * will be at the beginning or the end.
 */
void trim_init_extable(struct module *m)
{
	/*trim the beginning*/
	while (m->num_exentries &&
	       within_module_init(ex_to_insn(&m->extable[0]), m)) {
		m->extable++;
		m->num_exentries--;
	}
	/*trim the end*/
	while (m->num_exentries &&
	       within_module_init(ex_to_insn(&m->extable[m->num_exentries - 1]),
				  m))
		m->num_exentries--;
}
#endif /* CONFIG_MODULES */

static int cmp_ex_search(const void *key, const void *elt)
{
#ifdef __SAFE_C__
	const struct exception_table_entry *__single _elt =
		__safec_const_ex_entry(elt);
	unsigned long _key = __safec_deref_ulong(key);
#else
	const struct exception_table_entry *_elt = elt;
	unsigned long _key = *(unsigned long *)key;
#endif

	/* avoid overflow */
	if (_key > ex_to_insn(_elt))
		return 1;
	if (_key < ex_to_insn(_elt))
		return -1;
	return 0;
}

/*
 * Search one exception table for an entry corresponding to the
 * given instruction address, and return the address of the entry,
 * or NULL if none is found.
 * We use a binary search, and thus we assume that the table is
 * already sorted.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline const struct exception_table_entry *__safec_nullable
__safec_bsearch_ex(const struct exception_table_entry *__bidi_indexable arr,
		   const unsigned long *key,
		   size_t num)
{
	return bsearch(key, arr, num, sizeof(struct exception_table_entry),
		       cmp_ex_search);
}
#endif

const struct exception_table_entry *
search_extable(const struct exception_table_entry *base,
	       const size_t num,
	       unsigned long value)
{
#ifdef __SAFE_C__
	const struct exception_table_entry *__bidi_indexable arr =
		__safec_const_ex_arr(base, num);

	return __safec_bsearch_ex(arr, &value, num);
#else
	return bsearch(&value, base, num,
		       sizeof(struct exception_table_entry), cmp_ex_search);
#endif
}
