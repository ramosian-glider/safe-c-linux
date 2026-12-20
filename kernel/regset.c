// SPDX-License-Identifier: GPL-2.0-only
#include <linux/export.h>
#include <linux/slab.h>
#include <linux/regset.h>

struct __regset_buf {
	void *_Unchecked __safec_nullable p;
};

__unsafe static __always_inline bool
__safec_regset_has_get(const struct user_regset *regset)
{
	return regset->regset_get != NULL;
}

__unsafe static __always_inline int
__safec_call_regset_get(struct task_struct *target,
			const struct user_regset *regset,
			void *p, unsigned int size)
{
	void *__bidi_indexable mp = __unsafe_forge_bidi_indexable(void *, p, size);

	return regset->regset_get(target, regset,
				  (struct membuf){.p = mp, .left = size});
}

__unsafe static __always_inline const struct user_regset *
__safec_view_regset(const struct user_regset_view *view, unsigned int setno)
{
	return &view->regsets[setno];
}

__unsafe static __always_inline void
__safec_free_owned(const void *_Owned __safec_nullable p)
{
	kvfree(p);
}

__unsafe static __always_inline void
__safec_store_owned_buf(struct __regset_buf *buf,
			void *_Owned __safec_nullable alloc_p,
			void *__safec_nullable p)
{
	if (alloc_p)
		buf->p = alloc_p;
	else
		buf->p = p;
}

static int __regset_get(struct task_struct *target,
			const struct user_regset *regset,
			unsigned int size,
			struct __regset_buf *buf)
{
	int res;
#ifdef __SAFE_C__
	void *__safec_nullable __single p = NULL;
	void *_Owned __safec_nullable alloc_p = NULL;

	__unsafe { p = buf->p; }
#else
	void *p = buf->p;
	void *alloc_p = NULL;
#endif

	if (!__safec_regset_has_get(regset))
		return -EOPNOTSUPP;
	if (size > regset->n * regset->size)
		size = regset->n * regset->size;
	if (!p) {
		alloc_p = kvzalloc(size, GFP_KERNEL);
		if (!alloc_p)
			return -ENOMEM;
		res = __safec_call_regset_get(target, regset, alloc_p, size);
	} else {
		res = __safec_call_regset_get(target, regset, p, size);
	}
	if (res < 0) {
		__safec_free_owned(alloc_p);
		return res;
	}
	__safec_store_owned_buf(buf, alloc_p, p);
	return size - res;
}

int regset_get(struct task_struct *target,
	       const struct user_regset *regset,
	       unsigned int size,
	       void *data)
{
	struct __regset_buf buf;

	__unsafe { buf.p = data; }
	return __regset_get(target, regset, size, &buf);
}
EXPORT_SYMBOL(regset_get);

int regset_get_alloc(struct task_struct *target,
		     const struct user_regset *regset,
		     unsigned int size,
		     void *_Unchecked __safec_nullable *data)
{
	struct __regset_buf buf = { .p = NULL };
	int ret;

	ret = __regset_get(target, regset, size, &buf);
	*data = buf.p;
	return ret;
}
EXPORT_SYMBOL(regset_get_alloc);

/**
 * copy_regset_to_user - fetch a thread's user_regset data into user memory
 * @target:	thread to be examined
 * @view:	&struct user_regset_view describing user thread machine state
 * @setno:	index in @view->regsets
 * @offset:	offset into the regset data, in bytes
 * @size:	amount of data to copy, in bytes
 * @data:	user-mode pointer to copy into
 */
int copy_regset_to_user(struct task_struct *target,
			const struct user_regset_view *view,
			unsigned int setno,
			unsigned int offset, unsigned int size,
			void __user *data)
{
	const struct user_regset *regset = __safec_view_regset(view, setno);
	void *_Unchecked __safec_nullable __single buf = NULL;
	int ret;

	ret = regset_get_alloc(target, regset, size, &buf);
	if (ret > 0)
		__unsafe { ret = copy_to_user(data, buf, ret) ? -EFAULT : 0; }
	__unsafe { kvfree(buf); }
	return ret;
}
