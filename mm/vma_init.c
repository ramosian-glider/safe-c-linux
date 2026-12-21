// SPDX-License-Identifier: GPL-2.0-or-later

/*
 * Functions for initializing, allocating, freeing and duplicating VMAs. Shared
 * between CONFIG_MMU and non-CONFIG_MMU kernel configurations.
 */

/*
 * To allow for userland testing we place internal dependencies in
 * vma_internal.h and external VMA API declarations in vma.h.
 */
#include "vma_internal.h"
#include "vma.h"

/* SLAB cache for vm_area_struct structures */
#ifdef __SAFE_C__
struct __vma_cache_box {
	struct kmem_cache *_Unchecked __safec_nullable ptr;
};
__unsafe static struct __vma_cache_box __vma_cachep_box;

__unsafe static __always_inline void
__vma_cachep_set(struct kmem_cache *__safec_nullable s)
{
	__vma_cachep_box.ptr =
		__unsafe_forge_single(struct kmem_cache *_Unchecked __safec_nullable, s);
}

__unsafe static __always_inline struct kmem_cache *_Static __safec_nullable
__vma_cachep_get(void)
{
	return __unsafe_forge_single(struct kmem_cache *__safec_nullable,
				     __vma_cachep_box.ptr);
}
#else
static struct kmem_cache *vm_area_cachep;
#endif

#ifdef __SAFE_C__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-unsafe"
__unsafe static inline struct vm_area_struct *__single __safec_nullable
__vma_cache_alloc(struct kmem_cache *s)
{
	void *__single p = kmem_cache_alloc(s, GFP_KERNEL);

	return __unsafe_forge_single(struct vm_area_struct *__safec_nullable, p);
}

__unsafe static __always_inline struct vm_area_struct *
__vma_alloc_null(struct mm_struct *mm)
{
	(void)mm;
	return __unsafe_forge_single(struct vm_area_struct *, 0);
}

__unsafe static __always_inline struct vm_area_struct *
__vma_dup_null(struct vm_area_struct *orig)
{
	(void)orig;
	return __unsafe_forge_single(struct vm_area_struct *, 0);
}

__unsafe static __always_inline void
__vma_init_vma(struct vm_area_struct *vma, struct mm_struct *mm)
{
	vma_init(vma, mm);
}

__unsafe static __always_inline void
__vma_assert_dup_orig(struct vm_area_struct *orig)
{
	ASSERT_EXCLUSIVE_WRITER(orig->vm_flags);
	ASSERT_EXCLUSIVE_WRITER(orig->vm_file);
}

__unsafe static __always_inline void
__vma_copy_uffd_ctx(struct vm_area_struct *dest,
		    const struct vm_area_struct *src)
{
	dest->vm_userfaultfd_ctx = src->vm_userfaultfd_ctx;
}

static __always_inline struct pfnmap_track_ctx *__safec_nullable
__vma_get_pfnmap_ctx(const struct vm_area_struct *vma)
{
	__unsafe { return vma->pfnmap_track_ctx; }
}

static __always_inline void
__vma_set_pfnmap_ctx(struct vm_area_struct *vma,
		     struct pfnmap_track_ctx *__safec_nullable ctx)
{
	__unsafe { vma->pfnmap_track_ctx = ctx; }
}

__unsafe static __always_inline void
__vma_init_copy_shared(struct vm_area_struct *dest,
		       const struct vm_area_struct *src)
{
	data_race(memcpy(__unsafe_forge_bidi_indexable(void *, &dest->shared,
						       sizeof(dest->shared)),
			 __unsafe_forge_bidi_indexable(const void *, &src->shared,
						       sizeof(src->shared)),
			 sizeof(dest->shared)));
}
#endif

#ifdef __SAFE_C__
__unsafe
#endif
static inline void __vma_cache_free(struct kmem_cache *s,
				    struct vm_area_struct *vma)
{
	kmem_cache_free(s, vma);
}
#ifdef __SAFE_C__
#pragma clang diagnostic pop
#endif

void __init vma_state_init(void)
{
	struct kmem_cache_args args = {
		.use_freeptr_offset = true,
		.freeptr_offset = offsetof(struct vm_area_struct, vm_freeptr),
		.sheaf_capacity = 32,
	};

#ifdef __SAFE_C__
	__vma_cachep_set(__kmem_cache_create_args("vm_area_struct",
			sizeof(struct vm_area_struct), &args,
			SLAB_HWCACHE_ALIGN|SLAB_PANIC|SLAB_TYPESAFE_BY_RCU|
			SLAB_ACCOUNT));
#else
	vm_area_cachep = kmem_cache_create("vm_area_struct",
			sizeof(struct vm_area_struct), &args,
			SLAB_HWCACHE_ALIGN|SLAB_PANIC|SLAB_TYPESAFE_BY_RCU|
			SLAB_ACCOUNT);
#endif
}

struct vm_area_struct *vm_area_alloc(struct mm_struct *mm)
{
#ifdef __SAFE_C__
	struct kmem_cache *__safec_nullable cachep = __vma_cachep_get();
	struct vm_area_struct *__single __safec_nullable vma;

	if (!cachep)
		__unsafe { return __vma_alloc_null(mm); }
	vma = __vma_cache_alloc(cachep);
	if (!vma)
		__unsafe { return __vma_alloc_null(mm); }
#else
	struct kmem_cache *cachep = vm_area_cachep;
	struct vm_area_struct *vma;

	vma = kmem_cache_alloc(cachep, GFP_KERNEL);
	if (!vma)
		return NULL;
#endif

#ifdef __SAFE_C__
	__unsafe { __vma_init_vma(vma, mm); }
#else
	vma_init(vma, mm);
#endif

	return vma;
}

static void vm_area_init_from(const struct vm_area_struct *src,
			      struct vm_area_struct *dest)
{
	dest->vm_mm = src->vm_mm;
	dest->vm_ops = src->vm_ops;
	dest->vm_start = src->vm_start;
	dest->vm_end = src->vm_end;
	dest->anon_vma = src->anon_vma;
	dest->vm_pgoff = vma_start_pgoff(src);
	__vma_set_anon_pgoff(dest, vma_start_anon_pgoff(src));
	dest->vm_file = src->vm_file;
	dest->vm_private_data = src->vm_private_data;
	vm_flags_init(dest, src->vm_flags);
	memcpy(&dest->vm_page_prot, &src->vm_page_prot,
	       sizeof(dest->vm_page_prot));
	/*
	 * src->shared.rb may be modified concurrently when called from
	 * dup_mmap(), but the clone will reinitialize it.
	 */
#ifdef __SAFE_C__
	__unsafe { __vma_init_copy_shared(dest, src); }
#else
	data_race(memcpy(&dest->shared, &src->shared, sizeof(dest->shared)));
#endif
#ifdef __SAFE_C__
	__unsafe { __vma_copy_uffd_ctx(dest, src); }
#else
	dest->vm_userfaultfd_ctx = src->vm_userfaultfd_ctx;
#endif
#ifdef CONFIG_ANON_VMA_NAME
	dest->anon_name = src->anon_name;
#endif
#ifdef CONFIG_SWAP
	memcpy(&dest->swap_readahead_info, &src->swap_readahead_info,
	       sizeof(dest->swap_readahead_info));
#endif
#ifndef CONFIG_MMU
	dest->vm_region = src->vm_region;
#endif
#ifdef CONFIG_NUMA
	dest->vm_policy = src->vm_policy;
#endif
#ifdef __HAVE_PFNMAP_TRACKING
	dest->pfnmap_track_ctx = NULL;
#endif
}

#ifdef __HAVE_PFNMAP_TRACKING
static inline int vma_pfnmap_track_ctx_dup(struct vm_area_struct *orig,
		struct vm_area_struct *new)
{
#ifdef __SAFE_C__
	struct pfnmap_track_ctx *__safec_nullable ctx;

	__unsafe { ctx = __vma_get_pfnmap_ctx(orig); }
#else
	struct pfnmap_track_ctx *__safec_nullable ctx = orig->pfnmap_track_ctx;
#endif

	if (likely(!ctx))
		return 0;

	/*
	 * We don't expect to ever hit this. If ever required, we would have
	 * to duplicate the tracking.
	 */
	if (unlikely(kref_read(&ctx->kref) >= REFCOUNT_MAX))
		return -ENOMEM;
	kref_get(&ctx->kref);
#ifdef __SAFE_C__
	__unsafe { __vma_set_pfnmap_ctx(new, ctx); }
#else
	new->pfnmap_track_ctx = ctx;
#endif
	return 0;
}

static inline void vma_pfnmap_track_ctx_release(struct vm_area_struct *vma)
{
#ifdef __SAFE_C__
	struct pfnmap_track_ctx *__safec_nullable ctx;

	__unsafe { ctx = __vma_get_pfnmap_ctx(vma); }
#else
	struct pfnmap_track_ctx *__safec_nullable ctx = vma->pfnmap_track_ctx;
#endif

	if (likely(!ctx))
		return;

	kref_put(&ctx->kref, pfnmap_track_ctx_release);
#ifdef __SAFE_C__
	__unsafe { __vma_set_pfnmap_ctx(vma, NULL); }
#else
	vma->pfnmap_track_ctx = NULL;
#endif
}
#else
static inline int vma_pfnmap_track_ctx_dup(struct vm_area_struct *orig,
		struct vm_area_struct *new)
{
	return 0;
}
static inline void vma_pfnmap_track_ctx_release(struct vm_area_struct *vma)
{
}
#endif

struct vm_area_struct *vm_area_dup(struct vm_area_struct *orig)
{
#ifdef __SAFE_C__
	struct kmem_cache *__safec_nullable cachep = __vma_cachep_get();
	struct vm_area_struct *__single __safec_nullable new;

	/* Must hold a write lock to stabilise atomic VMA flags. */
	vma_assert_write_locked(orig);

	if (!cachep)
		__unsafe { return __vma_dup_null(orig); }
	new = __vma_cache_alloc(cachep);
	if (!new)
		__unsafe { return __vma_dup_null(orig); }
#else
	struct kmem_cache *cachep = vm_area_cachep;
	struct vm_area_struct *new = kmem_cache_alloc(cachep, GFP_KERNEL);

	/* Must hold a write lock to stabilise atomic VMA flags. */
	vma_assert_write_locked(orig);

	if (!new)
		return NULL;
#endif

#ifdef __SAFE_C__
	__unsafe { __vma_assert_dup_orig(orig); }
#else
	ASSERT_EXCLUSIVE_WRITER(orig->vm_flags);
	ASSERT_EXCLUSIVE_WRITER(orig->vm_file);
#endif
	vm_area_init_from(orig, new);

	if (vma_pfnmap_track_ctx_dup(orig, new)) {
		__unsafe { __vma_cache_free(cachep, new); }
#ifdef __SAFE_C__
		__unsafe { return __vma_dup_null(orig); }
#else
		return NULL;
#endif
	}
	vma_lock_init(new, true);
	INIT_LIST_HEAD(&new->anon_vma_chain);
	vma_numab_state_init(new);
	dup_anon_vma_name(orig, new);

	return new;
}

void vm_area_free(struct vm_area_struct *vma)
{
#ifdef __SAFE_C__
	struct kmem_cache *__safec_nullable cachep = __vma_cachep_get();
#else
	struct kmem_cache *cachep = vm_area_cachep;
#endif

	/* The vma should be detached while being destroyed. */
	vma_assert_detached(vma);
	vma_numab_state_free(vma);
	free_anon_vma_name(vma);
	vma_pfnmap_track_ctx_release(vma);
	if (cachep)
		__unsafe { __vma_cache_free(cachep, vma); }
}
