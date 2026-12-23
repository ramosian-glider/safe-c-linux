// SPDX-License-Identifier: GPL-2.0

#include <linux/slab.h>

/*
 * Merge two NULL-terminated pointer arrays into a newly allocated
 * array, which is also NULL-terminated. Nomenclature is inspired by
 * memset_p() and memcat() found elsewhere in the kernel source tree.
 */
__unsafe void **__memcat_p(void *_Unchecked *a, void *_Unchecked *b)
{
#ifdef __SAFE_C__
	__unsafe {
		void *_Unchecked __safec_nullable *__unsafe_indexable p;
		void *_Unchecked __safec_nullable *__unsafe_indexable new;
		void *_Unchecked __safec_nullable *__unsafe_indexable ua =
			(void *_Unchecked __safec_nullable *__unsafe_indexable)a;
		void *_Unchecked __safec_nullable *__unsafe_indexable ub =
			(void *_Unchecked __safec_nullable *__unsafe_indexable)b;
		int nr;

		/* count the elements in both arrays */
		for (nr = 0, p = ua; *p; nr++, p++)
			;
		for (p = ub; *p; nr++, p++)
			;
		/* one for the NULL-terminator */
		nr++;

		new = kmalloc_array(nr, sizeof(void *), GFP_KERNEL);
		if (!new)
			return __unsafe_forge_single(void **, NULL);

		/* nr -> last index; p points to NULL in b[] */
		for (nr--; nr >= 0; nr--, p = p == ub ? &ua[nr] : p - 1)
			new[nr] = *p;

		return __unsafe_forge_single(void **, new);
	}
#else
	void **p = a, **new;
	int nr;

	/* count the elements in both arrays */
	for (nr = 0, p = a; *p; nr++, p++)
		;
	for (p = b; *p; nr++, p++)
		;
	/* one for the NULL-terminator */
	nr++;

	new = kmalloc_array(nr, sizeof(void *), GFP_KERNEL);
	if (!new)
		return NULL;

	/* nr -> last index; p points to NULL in b[] */
	for (nr--; nr >= 0; nr--, p = p == b ? &a[nr] : p - 1)
		new[nr] = *p;

	return new;
#endif
}
EXPORT_SYMBOL_GPL(__memcat_p);

