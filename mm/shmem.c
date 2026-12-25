// SPDX-License-Identifier: GPL-2.0
/*
 * Resizable virtual memory filesystem for Linux.
 *
 * Copyright (C) 2000 Linus Torvalds.
 *		 2000 Transmeta Corp.
 *		 2000-2001 Christoph Rohland
 *		 2000-2001 SAP AG
 *		 2002 Red Hat Inc.
 * Copyright (C) 2002-2011 Hugh Dickins.
 * Copyright (C) 2011 Google Inc.
 * Copyright (C) 2002-2005 VERITAS Software Corporation.
 * Copyright (C) 2004 Andi Kleen, SuSE Labs
 *
 * Extended attribute support for tmpfs:
 * Copyright (c) 2004, Luke Kenneth Casson Leighton <lkcl@lkcl.net>
 * Copyright (c) 2004 Red Hat, Inc., James Morris <jmorris@redhat.com>
 *
 * tiny-shmem:
 * Copyright (c) 2004, 2008 Matt Mackall <mpm@selenic.com>
 */

#include <linux/fs.h>
#include <linux/init.h>
#include <linux/vfs.h>
#include <linux/mount.h>
#include <linux/ramfs.h>
#include <linux/pagemap.h>
#include <linux/file.h>
#include <linux/fileattr.h>
#include <linux/filelock.h>
#include <linux/mm.h>
#include <linux/random.h>
#include <linux/sched/signal.h>
#include <linux/export.h>
#include <linux/shmem_fs.h>
#include <linux/swap.h>
#include <linux/uio.h>
#include <linux/hugetlb.h>
#include <linux/fs_parser.h>
#include <linux/swapfile.h>
#include <linux/iversion.h>
#include <linux/unicode.h>
#include <linux/swap_ops.h>
#include "swap.h"

#ifdef __SAFE_C__
struct __shmem_mnt_box {
	struct vfsmount *_Unchecked __safec_nullable ptr;
};
__unsafe static struct __shmem_mnt_box __shm_mnt_box __ro_after_init;

__unsafe static inline struct vfsmount *_Static __safec_nullable __shmem_mnt(void)
{
	unsigned long p = (unsigned long)__shm_mnt_box.ptr;

	return p ? __unsafe_forge_single(struct vfsmount *, p) : NULL;
}
__unsafe static inline struct vfsmount *_Static __shmem_mnt_nonnull(void)
{
	return __unsafe_forge_single(struct vfsmount *,
				     (unsigned long)__shm_mnt_box.ptr);
}
static inline void __shmem_set_mnt(struct vfsmount *__safec_nullable m)
{
	__unsafe { __shm_mnt_box.ptr = m; }
}
#else
static struct vfsmount *__safec_nullable shm_mnt __ro_after_init;
#define __shmem_mnt() (shm_mnt)
#define __shmem_mnt_nonnull() (shm_mnt)
#define __shmem_set_mnt(m) (shm_mnt = (m))
#endif

#ifdef CONFIG_SHMEM
/*
 * This virtual memory filesystem is heavily based on the ramfs. It
 * extends ramfs by the ability to use swap and honor resource limits
 * which makes it a completely usable filesystem.
 */

#include <linux/xattr.h>
#include <linux/exportfs.h>
#include <linux/posix_acl.h>
#if !defined(__SAFE_C__) || defined(CONFIG_FS_POSIX_ACL)
#include <linux/posix_acl_xattr.h>
#endif
#include <linux/mman.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/backing-dev.h>
#include <linux/writeback.h>
#include <linux/folio_batch.h>
#include <linux/percpu_counter.h>
#include <linux/falloc.h>
#include <linux/splice.h>
#include <linux/security.h>
#include <linux/leafops.h>
#include <linux/mempolicy.h>
#include <linux/namei.h>
#include <linux/ctype.h>
#include <linux/migrate.h>
#include <linux/highmem.h>
#include <linux/seq_file.h>
#include <linux/magic.h>
#include <linux/syscalls.h>
#include <linux/fcntl.h>
#include <linux/memfd.h>
#include <uapi/linux/memfd.h>
#include <linux/rmap.h>
#include <linux/uuid.h>
#include <linux/quotaops.h>
#include <linux/rcupdate_wait.h>

#include <linux/uaccess.h>

#include "internal.h"

#ifdef __SAFE_C__
static inline struct address_space *__safec_nullable __shmem_folio_mapping(
		const struct folio *folio)
{
	__unsafe { return folio->mapping; }
}
__unsafe static inline void __shmem_folio_set_mapping(struct folio *folio,
		struct address_space *__safec_nullable mapping)
{
	struct address_space *__safec_nullable *__unsafe_indexable slot =
		(struct address_space *__safec_nullable *__unsafe_indexable)&folio->mapping;
	*slot = mapping;
}
static inline pgoff_t __shmem_folio_index(const struct folio *folio)
{
	__unsafe { return folio->index; }
}
static inline void __shmem_folio_set_index(struct folio *folio, pgoff_t index)
{
	__unsafe { folio->index = index; }
}
static inline swp_entry_t __shmem_folio_swap(const struct folio *folio)
{
	__unsafe { return folio->swap; }
}
static inline void __shmem_folio_set_swap(struct folio *folio, swp_entry_t swap)
{
	__unsafe { folio->swap = swap; }
}
__unsafe static inline void __shmem_folio_clear_private(struct folio *folio)
{
	void *__safec_nullable *__unsafe_indexable slot =
		(void *__safec_nullable *__unsafe_indexable)&folio->private;
	*slot = 0;
}
static inline struct page *__shmem_folio_page_0(struct folio *folio)
{
	__unsafe { return &folio->page; }
}
__unsafe static inline void *__shmem_folio_to_ptr(const struct folio *folio)
{
	return __unsafe_forge_single(void *, folio);
}
__unsafe static inline void *__safec_nullable __shmem_nullable_folio_to_ptr(
		const struct folio *__safec_nullable folio)
{
	return __unsafe_forge_single(void *, folio);
}
__unsafe static inline void __shmem_xas_store_folio(struct xa_state *xas, struct folio *folio)
{
	xas_store(xas, __unsafe_forge_single(void *, folio));
}
__unsafe static inline void __shmem_xas_clear(struct xa_state *xas)
{
	((void *__safec_nullable (*)(struct xa_state *, void *__safec_nullable))xas_store)(xas, 0);
}
__unsafe static inline struct folio *_Static __shmem_err_folio(long err)
{
	return __unsafe_forge_single(struct folio *, ERR_PTR(err));
}
__unsafe static inline struct inode *_Static __shmem_err_inode(long err)
{
	return __unsafe_forge_single(struct inode *, ERR_PTR(err));
}
__unsafe static inline struct file *_Static __shmem_err_file(long err)
{
	return __unsafe_forge_single(struct file *, ERR_PTR(err));
}
__unsafe static inline struct dentry *_Static __shmem_err_dentry(long err)
{
	return __unsafe_forge_single(struct dentry *, ERR_PTR(err));
}
__unsafe static inline struct dentry *_Static __shmem_null_dentry(void)
{
	unsigned long p = 0;

	return __unsafe_forge_single(struct dentry *, p);
}
__unsafe static inline struct page *_Static __shmem_err_page(long err)
{
	return __unsafe_forge_single(struct page *, ERR_PTR(err));
}
__unsafe static inline struct vfsmount *_Static __safec_nullable __shmem_err_vfsmount(long err)
{
	return __unsafe_forge_single(struct vfsmount *, ERR_PTR(err));
}
__unsafe static inline const char *_Static __null_terminated __shmem_err_cstr(long err)
{
	return __unsafe_forge_null_terminated(const char *, ERR_PTR(err));
}
__unsafe static inline const char *_Static __null_terminated __shmem_folio_addr_cstr(struct folio *folio)
{
	return __unsafe_forge_null_terminated(const char *, folio_address(folio));
}
__unsafe static inline const struct file_operations *__shmem_inode_i_fop(const struct inode *inode)
{
	return inode->i_fop;
}
__unsafe static inline void __shmem_inode_set_i_fop(struct inode *inode,
		const struct file_operations *fop)
{
	inode->i_fop = fop;
}
__unsafe static inline char *__safec_nullable __shmem_inode_i_link(const struct inode *inode)
{
	return inode->i_link;
}
static inline const struct qstr *__shmem_dentry_name(const struct dentry *dentry)
{
	__unsafe { return &dentry->d_name; }
}
static inline size_t __shmem_iter_count(const struct iov_iter *i)
{
	__unsafe { return i->count; }
}
__unsafe static inline char *__shmem_param_str(const struct fs_parameter *param)
{
	return param->string;
}
struct __shmem_cstr_box {
	char *_Unchecked __null_terminated __safec_nullable p;
};
__unsafe static inline unsigned long long
__shmem_memparse(const struct fs_parameter *param, struct __shmem_cstr_box *rest_box)
{
	const char *__null_terminated nt =
		__unsafe_forge_null_terminated(const char *, param->string);
	char *_Unchecked __single end = 0;
	unsigned long long res = memparse(nt, &end);

	rest_box->p = __unsafe_forge_null_terminated(char *, end);
	return res;
}
static inline char __shmem_cstr_first(const struct __shmem_cstr_box *box)
{
	__unsafe { return box->p ? *box->p : '\0'; }
}
__unsafe static inline void __shmem_cstr_advance(struct __shmem_cstr_box *box)
{
	if (box->p)
		box->p = __unsafe_forge_null_terminated(char *,
			(unsigned long)box->p + 1);
}
__unsafe static inline __u32 __shmem_fid_u32(const struct fid *fid, unsigned int idx)
{
	const __u32 *__bidi_indexable raw =
		__unsafe_forge_bidi_indexable(const __u32 *, fid->raw, 3 * sizeof(__u32));
	return raw[idx];
}
__unsafe static inline void *__shmem_fid_raw_ptr(struct fid *fid)
{
	return __unsafe_forge_single(void *, fid->raw);
}
__unsafe static inline __u32 *__bidi_indexable __shmem_fh_bidi(void *vfh)
{
	return __unsafe_forge_bidi_indexable(__u32 *, vfh, 3 * sizeof(__u32));
}
struct __shmem_folio_box {
	struct folio *_Unchecked __safec_nullable folio;
};
__unsafe static inline struct folio *__safec_nullable
__shmem_box_folio(const struct __shmem_folio_box *box)
{
	unsigned long p = (unsigned long)box->folio;

	return p ? __unsafe_forge_single(struct folio *, p) : NULL;
}
__unsafe static inline struct folio *__shmem_box_folio_nonnull(const struct __shmem_folio_box *box)
{
	return __unsafe_forge_single(struct folio *,
				     (unsigned long)box->folio);
}
static inline void __shmem_box_set_folio(struct __shmem_folio_box *box,
					 struct folio *__safec_nullable folio)
{
	__unsafe { box->folio = folio; }
}
__unsafe static inline void __shmem_box_set_raw(struct __shmem_folio_box *box,
						const void *__safec_nullable p)
{
	box->folio = (struct folio *_Unchecked __safec_nullable)p;
}
__unsafe static inline bool __shmem_box_has_swap_entry(const struct __shmem_folio_box *box)
{
	return box->folio && xa_is_value((const void *)box->folio);
}
__unsafe static inline swp_entry_t __shmem_box_swp_entry(const struct __shmem_folio_box *box)
{
	return radix_to_swp_entry((const void *)box->folio);
}
static inline void
__shmem_store_folio_slot(struct folio *_Unchecked *foliop,
			 const struct __shmem_folio_box *box)
{
	__unsafe { *foliop = box->folio; }
}
static inline void
__shmem_store_folio_direct(struct folio *_Unchecked *foliop,
			   struct folio *__safec_nullable folio)
{
	__unsafe { *foliop = folio; }
}
__unsafe static inline struct shmem_inode_info *__shmem_i(struct inode *inode)
{
	return SHMEM_I(inode);
}
__unsafe static inline struct address_space *__shmem_inode_mapping(struct inode *inode)
{
	return inode->i_mapping;
}
__unsafe static inline struct inode *__shmem_mapping_host(struct address_space *mapping)
{
	return mapping->host;
}
__unsafe static inline const struct address_space_operations *
__shmem_mapping_aops(const struct address_space *mapping)
{
	return mapping->a_ops;
}
__unsafe static inline void
__shmem_mapping_set_aops(struct address_space *mapping,
		       const struct address_space_operations *aops)
{
	mapping->a_ops = aops;
}
__unsafe static inline struct super_block *__shmem_inode_sb(const struct inode *inode)
{
	return inode->i_sb;
}
__unsafe static inline struct inode *__shmem_dentry_inode(const struct dentry *dentry)
{
	return d_inode(dentry);
}
static inline struct super_block *__shmem_dentry_sb(const struct dentry *dentry)
{
	__unsafe { return dentry->d_sb; }
}
static inline struct dentry *__shmem_dentry_parent(const struct dentry *dentry)
{
	__unsafe { return dentry->d_parent; }
}
__unsafe static inline struct inode *__shmem_file_inode(const struct file *file)
{
	return file_inode(file);
}
__unsafe static inline struct address_space *__shmem_file_mapping(const struct file *file)
{
	return file->f_mapping;
}
static inline struct file *__safec_nullable __shmem_vma_file(const struct vm_area_struct *vma)
{
	__unsafe { return vma->vm_file; }
}
static inline struct mm_struct *__shmem_vma_mm(const struct vm_area_struct *vma)
{
	__unsafe { return vma->vm_mm; }
}
static inline void __shmem_set_vma_file(struct vm_area_struct *vma, struct file *file)
{
	__unsafe { vma->vm_file = file; }
}
__unsafe static inline struct vm_area_struct *__shmem_vmf_vma(const struct vm_fault *vmf)
{
	return vmf->vma;
}
__unsafe static inline struct file *__safec_nullable __shmem_vmf_file(const struct vm_fault *vmf)
{
	return vmf->vma->vm_file;
}
__unsafe static inline struct dentry *__safec_nullable __shmem_path_dentry(const struct path *path)
{
	return path->dentry;
}
__unsafe static inline struct file *__safec_nullable __shmem_desc_file(const struct vm_area_desc *desc)
{
	return desc->file;
}
__unsafe static inline void __shmem_set_desc_file(struct vm_area_desc *desc, struct file *file)
{
	desc->vm_file = file;
}
__unsafe static inline struct file *__shmem_iocb_filp(const struct kiocb *iocb)
{
	return iocb->ki_filp;
}
__unsafe static inline struct super_block *__shmem_mnt_sb(const struct vfsmount *mnt)
{
	return mnt->mnt_sb;
}
static inline struct dentry *__safec_nullable __shmem_fc_root(const struct fs_context *fc)
{
	__unsafe { return fc->root; }
}
__unsafe static inline int __shmem_acct_mm(long pages)
{
	return security_vm_enough_memory_mm(current->mm, pages);
}
__unsafe static inline void *_Static __shmem_swp_to_radix(swp_entry_t swp)
{
	return swp_to_radix_entry(swp);
}
static inline unsigned long __shmem_ptr_bits(const void *__safec_nullable p)
{
	__unsafe { return (unsigned long)p; }
}
__unsafe static inline bool __shmem_bits_is_value(unsigned long bits)
{
	return xa_is_value(__unsafe_forge_single(const void *, bits));
}
__unsafe static inline swp_entry_t __shmem_bits_swp_entry(unsigned long bits)
{
	return radix_to_swp_entry(__unsafe_forge_single(void *, bits));
}
__unsafe static inline bool __shmem_xas_retry_bits(struct xa_state *xas, unsigned long bits)
{
	return xas_retry(xas, __unsafe_forge_single(const void *, bits));
}
__unsafe static inline void __shmem_folio_batch_init(struct folio_batch *fbatch)
{
	folio_batch_init(fbatch);
}
__unsafe static inline unsigned int __shmem_folio_batch_add_bits(struct folio_batch *fbatch, unsigned long bits)
{
	return folio_batch_add(fbatch, __unsafe_forge_single(struct folio *, bits));
}
__unsafe static inline void
__shmem_xas_try_split_bits(struct xa_state *xas, unsigned long bits, int cur_order)
{
	xas_try_split(xas, __unsafe_forge_single(void *, bits), cur_order);
}
__unsafe static inline int __shmem_confirm_swap_xas(struct xa_state *xas, void *radswap)
{
	int ret = -1;
	void *__single entry;

	do {
		entry = xas_load(xas);
		if (entry == radswap)
			ret = xas_get_order(xas);
	} while (entry && xas_retry(xas, entry));
	return ret;
}
__unsafe static inline struct folio *__safec_nullable __shmem_entry_to_folio(void *__safec_nullable entry)
{
	return entry ? __unsafe_forge_single(struct folio *, entry) : NULL;
}
__unsafe static inline void __shmem_folio_put_raw(void *entry)
{
	folio_put(__unsafe_forge_single(struct folio *, entry));
}
__unsafe static inline struct folio *__shmem_arg_to_folio(void *arg)
{
	return __unsafe_forge_single(struct folio *, arg);
}
__unsafe static inline struct folio *__safec_nullable
__shmem_box_folio_for_inode(struct inode *inode, const struct __shmem_folio_box *box)
{
	unsigned long p = (unsigned long)box->folio;

	return p ? __unsafe_forge_single(struct folio *, p) : NULL;
}
__unsafe static inline struct folio *__safec_nullable
__shmem_box_folio_for_mapping(struct address_space *mapping, const struct __shmem_folio_box *box)
{
	unsigned long p = (unsigned long)box->folio;

	return p ? __unsafe_forge_single(struct folio *, p) : NULL;
}
__unsafe static inline struct page *__shmem_folio_page(struct folio *folio, unsigned long n)
{
	return folio_page(folio, n);
}
__unsafe static inline struct page *__safec_nullable __shmem_vmf_page(const struct vm_fault *vmf)
{
	return vmf->page;
}
__unsafe static inline void __shmem_set_vmf_page(struct vm_fault *vmf, struct page *page)
{
	vmf->page = page;
}
__unsafe static inline loff_t __shmem_i_size_read(const struct inode *inode)
{
	return i_size_read(inode);
}
__unsafe static inline void __shmem_i_size_write(struct inode *inode, loff_t i_size)
{
	i_size_write(inode, i_size);
}
__unsafe static inline void __shmem_inode_lock(struct inode *inode)
{
	inode_lock(inode);
}
__unsafe static inline void __shmem_inode_unlock(struct inode *inode)
{
	inode_unlock(inode);
}
__unsafe static inline struct timespec64 __shmem_inode_get_mtime(const struct inode *inode)
{
	return inode_get_mtime(inode);
}
__unsafe static inline void __shmem_file_accessed(struct file *file)
{
	file_accessed(file);
}
__unsafe static inline unsigned int __shmem_folio_batch_count(const struct folio_batch *fbatch)
{
	return folio_batch_count(fbatch);
}
__unsafe static inline void __shmem_folio_batch_release(struct folio_batch *fbatch)
{
	folio_batch_release(fbatch);
}
__unsafe static inline bool __shmem_signal_pending(void)
{
	return signal_pending(current);
}
__unsafe static inline bool __shmem_fatal_signal_pending(void)
{
	return fatal_signal_pending(current);
}
__unsafe static inline bool __shmem_d_really_is_positive(const struct dentry *dentry)
{
	return d_really_is_positive(dentry);
}
__unsafe static inline char *__safec_nullable
__shmem_kmemdup_cstr(struct inode *inode, const char *symname, size_t len)
{
	return kmemdup(__unsafe_null_terminated_to_indexable(symname), len, GFP_KERNEL);
}
__unsafe static inline void
__shmem_splice_zero_buf(struct pipe_inode_info *pipe,
			const struct pipe_buf_operations *ops,
			size_t offset, size_t size)
{
	struct pipe_buffer *buf = pipe_head_buf(pipe);

	*buf = (struct pipe_buffer) {
		.ops	= ops,
		.page	= ZERO_PAGE(0),
		.offset	= offset,
		.len	= size,
	};
	pipe->head++;
}
struct __shmem_ci_box {
	struct swap_cluster_info *_Unchecked __safec_nullable ci;
};
static inline void __shmem_swap_cluster_lock(struct folio *old, struct __shmem_ci_box *cbox)
{
	__unsafe { cbox->ci = swap_cluster_get_and_lock_irq(old); }
}
static inline void __shmem_swap_cache_replace_boxed(const struct __shmem_ci_box *cbox,
						    struct folio *old, struct folio *new)
{
	__unsafe { __swap_cache_replace_folio(cbox->ci, old, new); }
}
static inline void __shmem_swap_cluster_unlock(struct __shmem_ci_box *cbox)
{
	__unsafe {
		swap_cluster_unlock_irq(cbox->ci);
		cbox->ci = NULL;
	}
}
struct __shmem_si_box {
	struct swap_info_struct *_Unchecked __safec_nullable si;
};
__unsafe static inline bool __shmem_get_swap_device(struct __shmem_si_box *sbox,
						    swp_entry_t entry)
{
	struct swap_info_struct *si = get_swap_device(entry);

	if (!si || IS_ERR(si)) {
		sbox->si = NULL;
		return false;
	}
	sbox->si = si;
	return true;
}
static inline bool __shmem_si_is_synchronous(const struct __shmem_si_box *sbox)
{
	__unsafe { return sbox->si && data_race(sbox->si->flags & SWP_SYNCHRONOUS_IO); }
}
__unsafe static inline void __shmem_put_swap_device(struct __shmem_si_box *sbox)
{
	if (sbox->si) {
		put_swap_device(sbox->si);
		sbox->si = NULL;
	}
}
__unsafe static inline pgoff_t __shmem_fallocend(struct inode *inode,
						 pgoff_t end)
{
	return shmem_fallocend(inode, end);
}
__unsafe static inline bool __shmem_xa_is_value_folio(const struct folio *f)
{
	return xa_is_value(__unsafe_forge_single(const void *, f));
}
static inline void
__shmem_box_set_fbatch_item(struct __shmem_folio_box *box,
			    const struct folio_batch *fbatch, int i)
{
	__unsafe { box->folio = fbatch->folios[i]; }
}
__unsafe static inline bool
__shmem_i_uid_needs_update(const struct mnt_idmap *idmap, struct iattr *attr,
			   struct inode *inode)
{
	return i_uid_needs_update(idmap, attr, inode);
}
__unsafe static inline bool
__shmem_i_gid_needs_update(const struct mnt_idmap *idmap, struct iattr *attr,
			   struct inode *inode)
{
	return i_gid_needs_update(idmap, attr, inode);
}
__unsafe static inline struct folio *__safec_nullable
__shmem_swap_cache_get_folio(struct inode *inode, swp_entry_t swap)
{
	return swap_cache_get_folio(swap);
}
__unsafe static inline struct folio *__safec_nullable
__shmem_swap_cluster_readahead(struct shmem_inode_info *info, swp_entry_t swap,
			       gfp_t gfp,
			       struct mempolicy *__safec_nullable mpol,
			       pgoff_t ilx)
{
	return swap_cluster_readahead(swap, gfp, mpol, ilx);
}
__unsafe static inline bool
__shmem_mapping_writably_mapped(struct address_space *mapping)
{
	return mapping_writably_mapped(mapping);
}
__unsafe static inline int __shmem_finish_open_simple(struct file *file, int err)
{
	return finish_open_simple(file, err);
}
static inline bool
__shmem_kuid_has_mapping(const struct fs_context *fc, kuid_t kuid)
{
	__unsafe { return kuid_has_mapping(fc->user_ns, kuid); }
}
static inline bool
__shmem_kgid_has_mapping(const struct fs_context *fc, kgid_t kgid)
{
	__unsafe { return kgid_has_mapping(fc->user_ns, kgid); }
}
__unsafe static inline size_t
__shmem_copy_zero_page_to_iter(size_t offset, size_t nr, struct iov_iter *to)
{
	return copy_page_to_iter(ZERO_PAGE(0), offset, nr, to);
}
__unsafe static inline void
__shmem_set_desc_vm_ops(struct vm_area_desc *desc,
			const struct vm_operations_struct *ops)
{
	desc->vm_ops = ops;
}
static inline void
__shmem_set_vma_vm_ops(struct vm_area_struct *vma,
		       const struct vm_operations_struct *ops)
{
	__unsafe { vma->vm_ops = ops; }
}
__unsafe static inline struct folio *__safec_nullable
__shmem_swapin_sync(struct inode *inode, swp_entry_t entry, gfp_t gfp,
		    unsigned long orders,
		    struct vm_fault *__safec_nullable vmf,
		    struct mempolicy *__safec_nullable mpol, pgoff_t ilx)
{
	return swapin_sync(entry, gfp, orders, vmf, mpol, ilx);
}
__unsafe static inline void __shmem_simple_offset_init(struct inode *inode)
{
	simple_offset_init(&SHMEM_I(inode)->dir_offsets, inode);
}
__unsafe static inline bool __shmem_user_backed_iter(const struct iov_iter *to)
{
	return user_backed_iter(to);
}
__unsafe static inline void
__shmem_inode_set_cached_link(struct inode *inode, char *link, int linklen)
{
	inode_set_cached_link(inode, link, linklen);
}
__unsafe static inline int __shmem_invalfc_msg(struct fs_context *fc,
					       const char *__null_terminated msg)
{
	return invalfc(fc, "%s", msg);
}
__unsafe static inline int __shmem_invalfc_unsup(struct fs_context *fc,
						 const struct fs_parameter *param)
{
	return invalfc(fc, "Unsupported parameter '%s'", param->key);
}
__unsafe static inline int __shmem_invalfc_bad(struct fs_context *fc,
					       const struct fs_parameter *param)
{
	return invalfc(fc, "Bad value for '%s'", param->key);
}
__unsafe static inline void __shmem_super_set_random_uuid(struct super_block *sb)
{
	uuid_t uuid;

	uuid_gen(&uuid);
	super_set_uuid(sb, uuid.b, sizeof(uuid));
}
__unsafe static inline unsigned int __shmem_inode_fsflags(const struct inode *dir)
{
	return SHMEM_I(dir)->fsflags;
}
__unsafe static inline bool __shmem_sb_make_root(struct super_block *sb,
						 struct inode *inode)
{
	sb->s_root = d_make_root(inode);
	return sb->s_root != NULL;
}
struct __shmem_inode_box {
	struct inode *_Unchecked __safec_nullable inode;
};
static inline void __shmem_ibox_set(struct __shmem_inode_box *box,
				    struct inode *__safec_nullable inode)
{
	__unsafe { box->inode = inode; }
}
__unsafe static inline struct inode *
__shmem_ibox_get(struct inode *dir, const struct __shmem_inode_box *box)
{
	return __unsafe_forge_single(struct inode *, (unsigned long)box->inode);
}
__unsafe static inline void
__shmem_set_inode_i_op(struct inode *inode, const struct inode_operations *ops)
{
	inode->i_op = ops;
}
__unsafe static inline void
__shmem_set_sb_s_op(struct super_block *sb, const struct super_operations *ops)
{
	sb->s_op = ops;
}
__unsafe static inline void
__shmem_set_sb_export_op(struct super_block *sb, const struct export_operations *ops)
{
	sb->s_export_op = ops;
}
__unsafe static inline struct folio *__safec_nullable
__shmem_folio_alloc_mpol(struct shmem_inode_info *info, gfp_t gfp,
			 unsigned int order,
			 struct mempolicy *__safec_nullable mpol,
			 pgoff_t ilx, int nid)
{
	return folio_alloc_mpol(gfp, order, mpol, ilx, nid);
}
__unsafe static inline void __shmem_inode_set_mtime_ctime_now(struct inode *inode)
{
	inode_set_mtime_to_ts(inode, inode_set_ctime_current(inode));
}
__unsafe static inline void __shmem_inode_set_mtime_ctime(struct inode *inode)
{
	inode_set_mtime_to_ts(inode, inode_get_ctime(inode));
}
__unsafe static inline bool __shmem_has_falloc(const struct inode *inode)
{
	return READ_ONCE(inode->i_private) != NULL;
}
__unsafe static inline void __shmem_bug_on(bool cond)
{
	BUG_ON(cond);
}
__unsafe static inline void __shmem_init_wait_func(wait_queue_entry_t *wq,
						   wait_queue_func_t fn)
{
	init_wait_func(wq, fn);
}
__unsafe static inline unsigned long __shmem_task_size(void)
{
	return TASK_SIZE;
}
__unsafe static inline struct pipe_buffer *__shmem_pipe_head_buf(struct pipe_inode_info *pipe)
{
	return pipe_head_buf(pipe);
}
__unsafe static inline bool __shmem_ci_validate_name(struct inode *dir, struct dentry *dentry)
{
	return generic_ci_validate_strict_name(dir, &dentry->d_name);
}
__unsafe static inline bool __shmem_inode_unhashed(struct inode *inode)
{
	return inode_unhashed(inode);
}
__unsafe static inline void __shmem_copy_folio_str(struct folio *folio,
						   const char *symname, size_t len)
{
	memcpy(__unsafe_forge_bidi_indexable(void *, folio_address(folio), len),
	       __unsafe_null_terminated_to_indexable(symname), len);
}
__unsafe static inline void __shmem_encode_fh_raw(__u32 *fh, u32 gen, u64 ino)
{
	__u32 *__bidi_indexable fh_buf =
		__unsafe_forge_bidi_indexable(__u32 *, fh, 3 * sizeof(__u32));

	fh_buf[0] = gen;
	fh_buf[1] = ino;
	fh_buf[2] = ino >> 32;
}
#define __shmem_invalfc(fc, fmt, ...)					\
	({								\
		int __ret;						\
		__unsafe { __ret = invalfc((fc), fmt, ##__VA_ARGS__); } \
		__ret;							\
	})
#else
struct __shmem_cstr_box {
	char *p;
};
struct __shmem_folio_box {
	struct folio *folio;
};
#define __shmem_folio_mapping(f)		((f)->mapping)
#define __shmem_folio_set_mapping(f, m)		((f)->mapping = (m))
#define __shmem_folio_index(f)			((f)->index)
#define __shmem_folio_set_index(f, idx)		((f)->index = (idx))
#define __shmem_folio_swap(f)			((f)->swap)
#define __shmem_folio_set_swap(f, swp)		((f)->swap = (swp))
#define __shmem_folio_clear_private(f)		((f)->private = NULL)
#define __shmem_folio_page_0(f)			(&(f)->page)
#define __shmem_folio_to_ptr(f)			((void *)(f))
#define __shmem_nullable_folio_to_ptr(f)	((void *)(f))
#define __shmem_xas_store_folio(xas, f)		xas_store((xas), (f))
#define __shmem_xas_clear(xas)			xas_store((xas), NULL)
#define __shmem_err_folio(err)			ERR_PTR(err)
#define __shmem_err_inode(err)			ERR_PTR(err)
#define __shmem_err_file(err)			ERR_PTR(err)
#define __shmem_err_dentry(err)			ERR_PTR(err)
#define __shmem_null_dentry()			NULL
#define __shmem_err_page(err)			ERR_PTR(err)
#define __shmem_err_vfsmount(err)		ERR_PTR(err)
#define __shmem_err_cstr(err)			ERR_PTR(err)
#define __shmem_folio_addr_cstr(f)		folio_address(f)
#define __shmem_inode_i_fop(inode)		((inode)->i_fop)
#define __shmem_inode_set_i_fop(inode, fop)	((inode)->i_fop = (fop))
#define __shmem_inode_i_link(inode)		((inode)->i_link)
#define __shmem_dentry_name(d)			(&(d)->d_name)
#define __shmem_iter_count(i)			((i)->count)
#define __shmem_param_str(p)			((p)->string)
#define __shmem_memparse(param_arg, rest_box)	memparse((param_arg)->string, &(rest_box)->p)
#define __shmem_cstr_first(box)			(*(box)->p)
#define __shmem_cstr_advance(box)		((box)->p++)
#define __shmem_fid_u32(fid, idx)		((fid)->raw[(idx)])
#define __shmem_fid_raw_ptr(fid)		((fid)->raw)
#define __shmem_fh_bidi(vfh)			((__u32 *)(vfh))
#define __shmem_box_folio(box)			((box)->folio)
#define __shmem_box_folio_nonnull(box)		((box)->folio)
#define __shmem_box_set_folio(box, f)		((box)->folio = (f))
#define __shmem_box_set_raw(box, p)		((box)->folio = (void *)(p))
#define __shmem_box_has_swap_entry(box)		((box)->folio && xa_is_value((box)->folio))
#define __shmem_box_swp_entry(box)		radix_to_swp_entry((box)->folio)
#define __shmem_store_folio_slot(foliop, box)	(*(foliop) = (box)->folio)
#define __shmem_store_folio_direct(foliop, f)	(*(foliop) = (f))
#define __shmem_i(inode)			SHMEM_I(inode)
#define __shmem_inode_mapping(inode)		((inode)->i_mapping)
#define __shmem_mapping_host(m)			((m)->host)
#define __shmem_mapping_aops(m)			((m)->a_ops)
#define __shmem_mapping_set_aops(m, a)		((m)->a_ops = (a))
#define __shmem_inode_sb(inode)			((inode)->i_sb)
#define __shmem_dentry_inode(d)			d_inode(d)
#define __shmem_dentry_sb(d)			((d)->d_sb)
#define __shmem_dentry_parent(d)		((d)->d_parent)
#define __shmem_file_inode(f)			file_inode(f)
#define __shmem_file_mapping(f)			((f)->f_mapping)
#define __shmem_vma_file(vma)			((vma)->vm_file)
#define __shmem_vma_mm(vma)			((vma)->vm_mm)
#define __shmem_set_vma_file(vma, f)		((vma)->vm_file = (f))
#define __shmem_vmf_vma(vmf)			((vmf)->vma)
#define __shmem_vmf_file(vmf)			((vmf)->vma->vm_file)
#define __shmem_path_dentry(p)			((p)->dentry)
#define __shmem_desc_file(d)			((d)->file)
#define __shmem_set_desc_file(d, f)		((d)->vm_file = (f))
#define __shmem_iocb_filp(i)			((i)->ki_filp)
#define __shmem_mnt_sb(m)			((m)->mnt_sb)
#define __shmem_fc_root(fc)			((fc)->root)
#define __shmem_acct_mm(pages)			security_vm_enough_memory_mm(current->mm, (pages))
#define __shmem_swp_to_radix(swp)		swp_to_radix_entry(swp)
#define __shmem_ptr_bits(p)			((unsigned long)(p))
#define __shmem_bits_is_value(b)		xa_is_value((const void *)(b))
#define __shmem_bits_swp_entry(b)		radix_to_swp_entry((void *)(b))
#define __shmem_xas_retry_bits(xas, b)		xas_retry((xas), (const void *)(b))
#define __shmem_folio_batch_init(fb)		folio_batch_init(fb)
#define __shmem_folio_batch_add_bits(fb, b)	folio_batch_add((fb), (struct folio *)(b))
#define __shmem_xas_try_split_bits(xas, b, o)	xas_try_split((xas), (void *)(b), (o))
#define __shmem_confirm_swap_xas(xas, r)	\
	({					\
		int __ret = -1;			\
		void *__e;			\
		do {				\
			__e = xas_load(xas);	\
			if (__e == (r))		\
				__ret = xas_get_order(xas); \
		} while (__e && xas_retry((xas), __e)); \
		__ret;				\
	})
#define __shmem_evict_xattrs(inode, freed)	\
	simple_xattrs_free(&SHMEM_SB((inode)->i_sb)->xa_cache, \
			   &SHMEM_I(inode)->xattrs, \
			   SHMEM_SB((inode)->i_sb)->max_inodes ? (freed) : NULL)
#define __shmem_entry_to_folio(e)		((struct folio *)(e))
#define __shmem_folio_put_raw(e)		folio_put((struct folio *)(e))
#define __shmem_arg_to_folio(a)			((struct folio *)(a))
#define __shmem_box_folio_for_inode(i, box)	((box)->folio)
#define __shmem_box_folio_for_mapping(m, box)	((box)->folio)
#define __shmem_folio_page(f, n)		folio_page((f), (n))
#define __shmem_vmf_page(vmf)			((vmf)->page)
#define __shmem_set_vmf_page(vmf, p)		((vmf)->page = (p))
#define __shmem_i_size_read(i)			i_size_read(i)
#define __shmem_i_size_write(i, s)		i_size_write((i), (s))
#define __shmem_inode_lock(i)			inode_lock(i)
#define __shmem_inode_unlock(i)			inode_unlock(i)
#define __shmem_inode_get_mtime(i)		inode_get_mtime(i)
#define __shmem_file_accessed(f)		file_accessed(f)
#define __shmem_folio_batch_count(fb)		folio_batch_count(fb)
#define __shmem_folio_batch_release(fb)		folio_batch_release(fb)
#define __shmem_signal_pending()		signal_pending(current)
#define __shmem_fatal_signal_pending()		fatal_signal_pending(current)
#define __shmem_d_really_is_positive(d)		d_really_is_positive(d)
#define __shmem_kmemdup_cstr(i, s, l)		kmemdup((s), (l), GFP_KERNEL)
#define __shmem_splice_zero_buf(_pipe, _ops, _off, _sz) \
	do {					\
		struct pipe_buffer *__b = pipe_head_buf(_pipe); \
		*__b = (struct pipe_buffer) {	\
			.ops = (_ops),		\
			.page = ZERO_PAGE(0),	\
			.offset = (_off),	\
			.len = (_sz),		\
		};				\
		(_pipe)->head++;		\
	} while (0)
struct __shmem_ci_box {
	struct swap_cluster_info *ci;
};
#define __shmem_swap_cluster_lock(o, cbox)	((cbox)->ci = swap_cluster_get_and_lock_irq(o))
#define __shmem_swap_cache_replace_boxed(cbox, o, n) __swap_cache_replace_folio((cbox)->ci, (o), (n))
#define __shmem_swap_cluster_unlock(cbox)	swap_cluster_unlock_irq((cbox)->ci)
struct __shmem_si_box {
	struct swap_info_struct *si;
};
#define __shmem_get_swap_device(sbox, entry)	\
	({					\
		(sbox)->si = get_swap_device(entry); \
		(sbox)->si && !IS_ERR((sbox)->si); \
	})
#define __shmem_si_is_synchronous(sbox)		\
	((sbox)->si && data_race((sbox)->si->flags & SWP_SYNCHRONOUS_IO))
#define __shmem_put_swap_device(sbox)		\
	do { if ((sbox)->si) put_swap_device((sbox)->si); } while (0)
#define __shmem_free_ctx(ctx)			kfree(ctx)
#define __shmem_alloc_sbinfo(sb)		\
	({					\
		struct shmem_sb_info *__sb =	\
			kzalloc(max((int)sizeof(struct shmem_sb_info), L1_CACHE_BYTES), GFP_KERNEL); \
		if (__sb)			\
			(sb)->s_fs_info = __sb;	\
		__sb;				\
	})
#define __shmem_free_sbinfo(sb)			\
	do { kfree((sb)->s_fs_info); (sb)->s_fs_info = NULL; } while (0)
#define __shmem_folio_alloc_mpol(info, gfp, o, mpol, ilx, nid) \
	folio_alloc_mpol((gfp), (o), (mpol), (ilx), (nid))
#define __shmem_inode_set_mtime_ctime_now(i)	inode_set_mtime_to_ts((i), inode_set_ctime_current(i))
#define __shmem_inode_set_mtime_ctime(i)	inode_set_mtime_to_ts((i), inode_get_ctime(i))
#define __shmem_has_falloc(i)			(READ_ONCE((i)->i_private) != NULL)
#define __shmem_fallocend(i, e)			shmem_fallocend((i), (e))
#define __shmem_bug_on(c)			BUG_ON(c)
#define __shmem_init_wait_func(w, fn)		init_wait_func((w), (fn))
#define __shmem_task_size()			TASK_SIZE
#define __shmem_pipe_head_buf(p)		pipe_head_buf(p)
#define __shmem_ci_validate_name(d, de)		generic_ci_validate_strict_name((d), &(de)->d_name)
#define __shmem_inode_unhashed(i)		inode_unhashed(i)
#define __shmem_copy_folio_str(f, s, l)		memcpy(folio_address(f), (s), (l))
#define __shmem_encode_fh_raw(fh, gen, ino)	\
	do {					\
		(fh)[0] = (gen);		\
		(fh)[1] = (ino);		\
		(fh)[2] = (ino) >> 32;		\
	} while (0)
#define __shmem_invalfc(fc, fmt, ...)		invalfc((fc), fmt, ##__VA_ARGS__)
#define __shmem_xa_is_value_folio(f)		xa_is_value(f)
#define __shmem_box_set_fbatch_item(b, fb, i)	((b)->folio = (fb)->folios[(i)])
#define __shmem_i_uid_needs_update(id, a, in)	i_uid_needs_update((id), (a), (in))
#define __shmem_i_gid_needs_update(id, a, in)	i_gid_needs_update((id), (a), (in))
#define __shmem_swap_cache_get_folio(in, swp)	swap_cache_get_folio(swp)
#define __shmem_swap_cluster_readahead(info, swp, gfp, mpol, ilx) \
	swap_cluster_readahead((swp), (gfp), (mpol), (ilx))
#define __shmem_mapping_writably_mapped(m)	mapping_writably_mapped(m)
#define __shmem_finish_open_simple(f, e)	finish_open_simple((f), (e))
#define __shmem_kuid_has_mapping(fc, k)		kuid_has_mapping((fc)->user_ns, (k))
#define __shmem_kgid_has_mapping(fc, k)		kgid_has_mapping((fc)->user_ns, (k))
#define __shmem_copy_zero_page_to_iter(o, n, t)	copy_page_to_iter(ZERO_PAGE(0), (o), (n), (t))
#define __shmem_set_desc_vm_ops(d, ops)		((d)->vm_ops = (ops))
#define __shmem_set_vma_vm_ops(v, ops)		((v)->vm_ops = (ops))
#define __shmem_set_inode_i_op(i, ops)		((i)->i_op = (ops))
#define __shmem_set_sb_s_op(sb, ops)		((sb)->s_op = (ops))
#define __shmem_set_sb_export_op(sb, ops)	((sb)->s_export_op = (ops))
#define __shmem_swapin_sync(in, e, gfp, o, vmf, mpol, ilx) \
	swapin_sync((e), (gfp), (o), (vmf), (mpol), (ilx))
#define __shmem_simple_offset_init(in)		simple_offset_init(shmem_get_offset_ctx(in), (in))
#define __shmem_user_backed_iter(to)		user_backed_iter(to)
#define __shmem_inode_set_cached_link(in, l, n)	inode_set_cached_link((in), (l), (n))
#define __shmem_invalfc_msg(fc, msg)		invalfc((fc), "%s", (msg))
#define __shmem_invalfc_unsup(fc, p)		invalfc((fc), "Unsupported parameter '%s'", (p)->key)
#define __shmem_invalfc_bad(fc, p)		invalfc((fc), "Bad value for '%s'", (p)->key)
#define __shmem_super_set_random_uuid(sb)	\
	do {					\
		uuid_t __uuid;			\
		uuid_gen(&__uuid);		\
		super_set_uuid((sb), __uuid.b, sizeof(__uuid)); \
	} while (0)
#define __shmem_inode_fsflags(dir)		(SHMEM_I((struct inode *)(dir))->fsflags)
#define __shmem_sb_make_root(sb, in)		(((sb)->s_root = d_make_root(in)) != NULL)
struct __shmem_inode_box {
	struct inode *__single inode;
};
#define __shmem_ibox_set(box, in)		((box)->inode = (in))
#define __shmem_ibox_get(dir, box)		((box)->inode)
#endif

#define VM_ACCT(size)    (PAGE_ALIGN(size) >> PAGE_SHIFT)

/* Pretend that each entry is of this size in directory's i_size */
#define BOGO_DIRENT_SIZE 20

/* Pretend that one inode + its dentry occupy this much memory */
#define BOGO_INODE_SIZE 1024

/* Symlink up to this size is kmalloc'ed instead of using a swappable page */
#define SHORT_SYMLINK_LEN 128

/*
 * shmem_fallocate communicates with shmem_fault or shmem_writeout via
 * inode->i_private (with i_rwsem making sure that it has only one user at
 * a time): we would prefer not to enlarge the shmem inode just for that.
 */
struct shmem_falloc {
#ifdef __SAFE_C__
	wait_queue_head_t *_Unchecked __safec_nullable waitq; /* faults into hole wait for punch to end */
#else
	wait_queue_head_t *__safec_nullable waitq; /* faults into hole wait for punch to end */
#endif
	pgoff_t start;		/* start of range currently being fallocated */
	pgoff_t next;		/* the next page offset to be fallocated */
	pgoff_t nr_falloced;	/* how many new pages have been fallocated */
	pgoff_t nr_unswapped;	/* how often writeout refused to swap out */
};

struct shmem_options {
	unsigned long long blocks;
	unsigned long long inodes;
#ifdef __SAFE_C__
	struct mempolicy *_Unchecked __safec_nullable mpol;
#else
	struct mempolicy *__safec_nullable mpol;
#endif
	kuid_t uid;
	kgid_t gid;
	umode_t mode;
	bool full_inums;
	int huge;
	int seen;
	bool noswap;
	unsigned short quota_types;
	struct shmem_quota_limits qlimits;
#if IS_ENABLED(CONFIG_UNICODE)
	struct unicode_map *encoding;
	bool strict_encoding;
#endif
#define SHMEM_SEEN_BLOCKS 1
#define SHMEM_SEEN_INODES 2
#define SHMEM_SEEN_HUGE 4
#define SHMEM_SEEN_INUMS 8
#define SHMEM_SEEN_QUOTA 16
};

#ifdef CONFIG_TRANSPARENT_HUGEPAGE
static unsigned long huge_shmem_orders_always __read_mostly;
static unsigned long huge_shmem_orders_madvise __read_mostly;
static unsigned long huge_shmem_orders_inherit __read_mostly;
static unsigned long huge_shmem_orders_within_size __read_mostly;
static bool shmem_orders_configured __initdata;
#endif

#ifdef CONFIG_TMPFS
static unsigned long shmem_default_max_blocks(void)
{
	return totalram_pages() / 2;
}

static unsigned long shmem_default_max_inodes(void)
{
	unsigned long nr_pages = totalram_pages();

	return min3(nr_pages - totalhigh_pages(), nr_pages / 2,
			ULONG_MAX / BOGO_INODE_SIZE);
}
#endif

static int shmem_swapin_folio(struct inode *inode, pgoff_t index,
			struct __shmem_folio_box *fbox,
			enum sgp_type sgp, gfp_t gfp,
			struct vm_fault *__safec_nullable vmf,
			vm_fault_t *__safec_nullable fault_type);

__unsafe static inline struct shmem_sb_info *SHMEM_SB(struct super_block *sb)
{
	return sb->s_fs_info;
}
#ifdef __SAFE_C__
__unsafe static inline void __shmem_set_sb_info(struct super_block *sb,
		struct shmem_sb_info *__safec_nullable sbinfo)
{
	sb->s_fs_info = sbinfo;
}
#else
#define __shmem_set_sb_info(sb, sbinfo)		((sb)->s_fs_info = (sbinfo))
#endif

#ifdef __SAFE_C__
__unsafe static inline wait_queue_head_t *__safec_nullable
__shmem_falloc_waitq(const struct shmem_falloc *sf)
{
	unsigned long p = (unsigned long)sf->waitq;

	return p ? __unsafe_forge_single(wait_queue_head_t *, p) : NULL;
}
static inline void __shmem_falloc_set_waitq(struct shmem_falloc *sf,
					    wait_queue_head_t *__safec_nullable wq)
{
	__unsafe { sf->waitq = wq; }
}
__unsafe static inline struct mempolicy *__safec_nullable
__shmem_ctx_mpol(const struct shmem_options *ctx)
{
	unsigned long p = (unsigned long)ctx->mpol;

	return p ? __unsafe_forge_single(struct mempolicy *, p) : NULL;
}
static inline struct mempolicy *__safec_nullable
__shmem_ctx_take_mpol(struct shmem_options *ctx)
{
	struct mempolicy *__safec_nullable mpol = __shmem_ctx_mpol(ctx);

	__unsafe { ctx->mpol = NULL; }
	return mpol;
}
__unsafe static inline int __shmem_ctx_parse_mpol(struct shmem_options *ctx,
						  char *str)
{
	struct mempolicy *__single m = NULL;
	int err = mpol_parse_str(str, &m);

	ctx->mpol = m;
	return err;
}
static inline struct list_head *__shmem_info_swaplist(struct shmem_inode_info *info)
{
	__unsafe { return &info->swaplist; }
}
static inline struct list_head *__shmem_info_shrinklist(struct shmem_inode_info *info)
{
	__unsafe { return &info->shrinklist; }
}
__unsafe static inline struct shmem_inode_info *__shmem_swaplist_entry(struct list_head *pos)
{
	return list_entry(pos, struct shmem_inode_info, swaplist);
}
__unsafe static inline void *__shmem_info_to_ptr(struct shmem_inode_info *info)
{
	return __unsafe_forge_single(void *, info);
}
__unsafe static inline void __shmem_zero_info(struct shmem_inode_info *info)
{
	memset(info, 0, offsetof(struct shmem_inode_info, vfs_inode));
}
__unsafe static inline struct shmem_falloc *__single __safec_nullable __shmem_get_falloc(
		struct inode *inode)
{
	return __unsafe_forge_single(struct shmem_falloc *, inode->i_private);
}
__unsafe static inline void __shmem_set_falloc(struct inode *inode,
		struct shmem_falloc *__safec_nullable sf)
{
	void *__safec_nullable *__unsafe_indexable slot =
		(void *__safec_nullable *__unsafe_indexable)&inode->i_private;
	*(volatile void *__safec_nullable *__unsafe_indexable)slot =
		__unsafe_forge_single(void *, sf);
}
__unsafe static inline struct shmem_options *
__shmem_fc_options(const struct fs_context *fc)
{
	return __unsafe_forge_single(struct shmem_options *, fc->fs_private);
}
__unsafe static inline void __shmem_evict_xattrs(struct inode *inode, size_t *freed)
{
	struct shmem_inode_info *info = SHMEM_I(inode);
	struct shmem_sb_info *sbinfo = SHMEM_SB(inode->i_sb);

	simple_xattrs_free(&sbinfo->xa_cache, &info->xattrs,
			   sbinfo->max_inodes ? freed : NULL);
}
__unsafe static inline void __shmem_free_ctx(struct shmem_options *__safec_nullable ctx)
{
	kfree(ctx);
}
__unsafe static inline struct shmem_sb_info *__safec_nullable
__shmem_alloc_sbinfo(struct super_block *sb)
{
	struct shmem_sb_info *__single sbinfo =
		kcalloc(1, max((int)sizeof(struct shmem_sb_info), L1_CACHE_BYTES),
			GFP_KERNEL);

	if (!sbinfo)
		return NULL;
	sb->s_fs_info = sbinfo;
	return sbinfo;
}
__unsafe static inline struct mempolicy *__safec_nullable
__shmem_reconf_finish_unlock(struct fs_context *fc)
{
	struct dentry *__single root = __unsafe_forge_single(struct dentry *, fc->root);
	struct shmem_sb_info *sbinfo = SHMEM_SB(root->d_sb);
	struct shmem_options *__single ctx =
		__unsafe_forge_single(struct shmem_options *, fc->fs_private);
	struct mempolicy *mpol = NULL;

	if (ctx->mpol) {
		mpol = sbinfo->mpol;
		sbinfo->mpol = ctx->mpol;
		ctx->mpol = NULL;
	}
	if (ctx->noswap)
		sbinfo->noswap = true;
	raw_spin_unlock(&sbinfo->stat_lock);
	return mpol;
}
__unsafe static inline void __shmem_free_sbinfo(struct super_block *sb)
{
	kfree(sb->s_fs_info);
	sb->s_fs_info = NULL;
}
__unsafe static inline struct shmem_options *__safec_nullable
__shmem_fc_options_nullable(const struct fs_context *fc)
{
	return __unsafe_forge_single(struct shmem_options *__safec_nullable,
				     fc->fs_private);
}
__unsafe static inline struct shmem_options *__safec_nullable
__shmem_alloc_fc_options(struct fs_context *fc)
{
	struct shmem_options *ctx = kzalloc_obj(struct shmem_options);

	if (ctx) {
		ctx->uid = current_fsuid();
		ctx->gid = current_fsgid();
	}
	fc->fs_private = ctx;
	return ctx;
}
__unsafe static inline int __shmem_alloc_ino_batch(struct shmem_sb_info *sbinfo)
{
	sbinfo->ino_batch = alloc_percpu(ino_t);
	return sbinfo->ino_batch ? 0 : -ENOMEM;
}
static inline void __shmem_free_ino_batch(struct shmem_sb_info *sbinfo)
{
	__unsafe { free_percpu(sbinfo->ino_batch); }
}
__unsafe static inline ino_t __shmem_next_ino_batched(struct shmem_sb_info *sbinfo)
{
	ino_t *next_ino = per_cpu_ptr(sbinfo->ino_batch, get_cpu());
	ino_t ino = *next_ino;

	if (unlikely(ino % 1024 == 0)) {
		raw_spin_lock(&sbinfo->stat_lock);
		ino = sbinfo->next_ino;
		sbinfo->next_ino += 1024;
		raw_spin_unlock(&sbinfo->stat_lock);
		if (unlikely(is_zero_ino(ino)))
			ino++;
	}
	*next_ino = ino + 1;
	put_cpu();
	return ino;
}
#else
#define __shmem_falloc_waitq(sf)	((sf)->waitq)
#define __shmem_falloc_set_waitq(sf, wq) ((sf)->waitq = (wq))
#define __shmem_ctx_mpol(ctx)		((ctx)->mpol)
#define __shmem_ctx_take_mpol(ctx)	({ struct mempolicy *__m = (ctx)->mpol; (ctx)->mpol = NULL; __m; })
#define __shmem_ctx_parse_mpol(ctx, s)	mpol_parse_str((s), &(ctx)->mpol)
#define __shmem_info_swaplist(info)	(&(info)->swaplist)
#define __shmem_info_shrinklist(info)	(&(info)->shrinklist)
#define __shmem_swaplist_entry(pos)	list_entry((pos), struct shmem_inode_info, swaplist)
#define __shmem_info_to_ptr(info)	((void *)(info))
#define __shmem_zero_info(info)		\
	memset((info), 0, offsetof(struct shmem_inode_info, vfs_inode))
#define __shmem_get_falloc(inode)	((struct shmem_falloc *)((inode)->i_private))
#define __shmem_set_falloc(inode, sf)	WRITE_ONCE((inode)->i_private, (sf))
#define __shmem_fc_options(fc)		((struct shmem_options *)((fc)->fs_private))
#define __shmem_fc_options_nullable(fc)	((struct shmem_options *)((fc)->fs_private))
#define __shmem_alloc_fc_options(fc)					\
	({								\
		struct shmem_options *__ctx = kzalloc_obj(struct shmem_options); \
		if (__ctx) {						\
			__ctx->uid = current_fsuid();			\
			__ctx->gid = current_fsgid();			\
		}							\
		(fc)->fs_private = __ctx;				\
		__ctx;							\
	})
#define __shmem_alloc_ino_batch(sbinfo)					\
	(((sbinfo)->ino_batch = alloc_percpu(ino_t)) ? 0 : -ENOMEM)
#define __shmem_free_ino_batch(sbinfo)	free_percpu((sbinfo)->ino_batch)
static inline struct mempolicy *__shmem_reconf_finish_unlock(struct fs_context *fc)
{
	struct shmem_sb_info *sbinfo = SHMEM_SB(fc->root->d_sb);
	struct shmem_options *ctx = fc->fs_private;
	struct mempolicy *mpol = NULL;

	if (ctx->mpol) {
		mpol = sbinfo->mpol;
		sbinfo->mpol = ctx->mpol;
		ctx->mpol = NULL;
	}
	if (ctx->noswap)
		sbinfo->noswap = true;
	raw_spin_unlock(&sbinfo->stat_lock);
	return mpol;
}
#endif

/*
 * shmem_file_setup pre-accounts the whole fixed size of a VM object,
 * for shared memory and for shared anonymous (/dev/zero) mappings
 * (unless MAP_NORESERVE and sysctl_overcommit_memory <= 1),
 * consistent with the pre-accounting of private mappings ...
 */
static inline int shmem_acct_size(unsigned long flags, loff_t size)
{
	return (flags & SHMEM_F_NORESERVE) ?
		0 : __shmem_acct_mm(VM_ACCT(size));
}

static inline void shmem_unacct_size(unsigned long flags, loff_t size)
{
	if (!(flags & SHMEM_F_NORESERVE))
		vm_unacct_memory(VM_ACCT(size));
}

static inline int shmem_reacct_size(unsigned long flags,
		loff_t oldsize, loff_t newsize)
{
	if (!(flags & SHMEM_F_NORESERVE)) {
		if (VM_ACCT(newsize) > VM_ACCT(oldsize))
			return __shmem_acct_mm(VM_ACCT(newsize) - VM_ACCT(oldsize));
		else if (VM_ACCT(newsize) < VM_ACCT(oldsize))
			vm_unacct_memory(VM_ACCT(oldsize) - VM_ACCT(newsize));
	}
	return 0;
}

/*
 * ... whereas tmpfs objects are accounted incrementally as
 * pages are allocated, in order to allow large sparse files.
 * shmem_get_folio reports shmem_acct_blocks failure as -ENOSPC not -ENOMEM,
 * so that a failure on a sparse tmpfs mapping will give SIGBUS not OOM.
 */
static inline int shmem_acct_blocks(unsigned long flags, long pages)
{
	if (!(flags & SHMEM_F_NORESERVE))
		return 0;

	return __shmem_acct_mm(pages * VM_ACCT(PAGE_SIZE));
}

static inline void shmem_unacct_blocks(unsigned long flags, long pages)
{
	if (flags & SHMEM_F_NORESERVE)
		vm_unacct_memory(pages * VM_ACCT(PAGE_SIZE));
}

int shmem_inode_acct_blocks(struct inode *inode, long pages)
{
	struct shmem_inode_info *info = __shmem_i(inode);
	unsigned long info_flags = info->flags;
	struct shmem_sb_info *sbinfo = SHMEM_SB(__shmem_inode_sb(inode));
	int err = -ENOSPC;

	if (shmem_acct_blocks(info_flags, pages))
		return err;

	might_sleep();	/* when quotas */
	if (sbinfo->max_blocks) {
		if (!percpu_counter_limited_add(&sbinfo->used_blocks,
						sbinfo->max_blocks, pages))
			goto unacct;

		err = dquot_alloc_block_nodirty(inode, pages);
		if (err) {
			sbinfo = SHMEM_SB(__shmem_inode_sb(inode));
			percpu_counter_sub(&sbinfo->used_blocks, pages);
			goto unacct;
		}
	} else {
		err = dquot_alloc_block_nodirty(inode, pages);
		if (err)
			goto unacct;
	}

	return 0;

unacct:
	shmem_unacct_blocks(info_flags, pages);
	return err;
}

static void shmem_inode_unacct_blocks(struct inode *inode, long pages)
{
	struct shmem_inode_info *info = __shmem_i(inode);
	struct shmem_sb_info *sbinfo = SHMEM_SB(__shmem_inode_sb(inode));

	might_sleep();	/* when quotas */
	dquot_free_block_nodirty(inode, pages);

	info = __shmem_i(inode);
	{
		unsigned long info_flags = info->flags;

		sbinfo = SHMEM_SB(__shmem_inode_sb(inode));
		if (sbinfo->max_blocks)
			percpu_counter_sub(&sbinfo->used_blocks, pages);
		shmem_unacct_blocks(info_flags, pages);
	}
}

static const struct super_operations shmem_ops;
static const struct address_space_operations shmem_aops;
static const struct file_operations shmem_file_operations;
static const struct inode_operations shmem_inode_operations;
static const struct inode_operations shmem_dir_inode_operations;
static const struct inode_operations shmem_special_inode_operations;
static const struct vm_operations_struct shmem_vm_ops;
static const struct vm_operations_struct shmem_anon_vm_ops;
__unsafe static struct file_system_type shmem_fs_type;

bool shmem_file(struct file *file)
{
	return file && __shmem_inode_i_fop(__shmem_file_inode(file)) == &shmem_file_operations;
}

bool shmem_mapping(const struct address_space *mapping)
{
	return __shmem_mapping_aops(mapping) == &shmem_aops;
}
EXPORT_SYMBOL_GPL(shmem_mapping);

bool vma_is_anon_shmem(const struct vm_area_struct *vma)
{
	return vma->vm_ops == &shmem_anon_vm_ops;
}

bool vma_is_shmem(const struct vm_area_struct *vma)
{
	return vma_is_anon_shmem(vma) || vma->vm_ops == &shmem_vm_ops;
}

__unsafe static LIST_HEAD(shmem_swaplist);
__unsafe static DEFINE_SPINLOCK(shmem_swaplist_lock);

#ifdef __SAFE_C__
struct __shmem_list_cursor {
	struct list_head *_Unchecked __safec_nullable pos;
	struct list_head *_Unchecked __safec_nullable tmp;
};
static inline bool __shmem_swaplist_empty(void)
{
	__unsafe { return list_empty(&shmem_swaplist); }
}
static inline void __shmem_swaplist_begin(struct __shmem_list_cursor *cur)
{
	__unsafe {
		cur->pos = shmem_swaplist.next;
		cur->tmp = cur->pos->next;
	}
}
__unsafe static inline struct shmem_inode_info *__safec_nullable
__shmem_swaplist_cur(const struct __shmem_list_cursor *cur)
{
	if (!cur->pos || cur->pos == &shmem_swaplist)
		return NULL;
	return list_entry(cur->pos, struct shmem_inode_info, swaplist);
}
static inline void __shmem_swaplist_advance(struct __shmem_list_cursor *cur)
{
	__unsafe {
		cur->pos = cur->tmp;
		cur->tmp = cur->pos->next;
	}
}
static inline void __shmem_swaplist_refresh_tmp(struct __shmem_list_cursor *cur,
						bool drop_empty)
{
	__unsafe {
		cur->tmp = cur->pos->next;
		if (drop_empty)
			list_del_init(cur->pos);
	}
}
#endif

#ifdef CONFIG_TMPFS_QUOTA

static int shmem_enable_quotas(struct super_block *sb,
			       unsigned short quota_types)
{
	int type, err = 0;

	sb_dqopt(sb)->flags |= DQUOT_QUOTA_SYS_FILE | DQUOT_NOLIST_DIRTY;
	for (type = 0; type < SHMEM_MAXQUOTAS; type++) {
		if (!(quota_types & (1 << type)))
			continue;
		err = dquot_load_quota_sb(sb, type, QFMT_SHMEM,
					  DQUOT_USAGE_ENABLED |
					  DQUOT_LIMITS_ENABLED);
		if (err)
			goto out_err;
	}
	return 0;

out_err:
	pr_warn("tmpfs: failed to enable quota tracking (type=%d, err=%d)\n",
		type, err);
	for (type--; type >= 0; type--)
		dquot_quota_off(sb, type);
	return err;
}

static void shmem_disable_quotas(struct super_block *sb)
{
	int type;

	for (type = 0; type < SHMEM_MAXQUOTAS; type++)
		dquot_quota_off(sb, type);
}

static struct dquot __rcu **shmem_get_dquots(struct inode *inode)
{
	return __shmem_i(inode)->i_dquot;
}
#endif /* CONFIG_TMPFS_QUOTA */

/*
 * shmem_reserve_inode() performs bookkeeping to reserve a shmem inode, and
 * produces a novel ino for the newly allocated inode.
 *
 * It may also be called when making a hard link to permit the space needed by
 * each dentry. However, in that case, no new inode number is needed since that
 * internally draws from another pool of inode numbers (currently global
 * get_next_ino()). This case is indicated by passing NULL as inop.
 */
#define SHMEM_INO_BATCH 1024
static int shmem_reserve_inode(struct super_block *sb, ino_t *inop)
{
	struct shmem_sb_info *sbinfo = SHMEM_SB(sb);
	ino_t ino;

	if (!(sb->s_flags & SB_KERNMOUNT)) {
		raw_spin_lock(&sbinfo->stat_lock);
		if (sbinfo->max_inodes) {
			if (sbinfo->free_ispace < BOGO_INODE_SIZE) {
				raw_spin_unlock(&sbinfo->stat_lock);
				return -ENOSPC;
			}
			sbinfo->free_ispace -= BOGO_INODE_SIZE;
		}
		if (inop) {
			ino = sbinfo->next_ino++;
			if (unlikely(is_zero_ino(ino)))
				ino = sbinfo->next_ino++;
			if (unlikely(!sbinfo->full_inums &&
				     ino > UINT_MAX)) {
				/*
				 * Emulate get_next_ino uint wraparound for
				 * compatibility
				 */
				if (IS_ENABLED(CONFIG_64BIT))
					pr_warn("%s: inode number overflow on device %d, consider using inode64 mount option\n",
						(const char *__null_terminated)__func__,
						MINOR(sb->s_dev));
				sbinfo->next_ino = 1;
				ino = sbinfo->next_ino++;
			}
			*inop = ino;
		}
		raw_spin_unlock(&sbinfo->stat_lock);
	} else if (inop) {
		/*
		 * __shmem_file_setup, one of our callers, is lock-free: it
		 * doesn't hold stat_lock in shmem_reserve_inode since
		 * max_inodes is always 0, and is called from potentially
		 * unknown contexts. As such, use a per-cpu batched allocator
		 * which doesn't require the per-sb stat_lock unless we are at
		 * the batch boundary.
		 *
		 * We don't need to worry about inode{32,64} since SB_KERNMOUNT
		 * shmem mounts are not exposed to userspace, so we don't need
		 * to worry about things like glibc compatibility.
		 */
#ifdef __SAFE_C__
		*inop = __shmem_next_ino_batched(sbinfo);
#else
		ino_t *next_ino;

		next_ino = per_cpu_ptr(sbinfo->ino_batch, get_cpu());
		ino = *next_ino;
		if (unlikely(ino % SHMEM_INO_BATCH == 0)) {
			raw_spin_lock(&sbinfo->stat_lock);
			ino = sbinfo->next_ino;
			sbinfo->next_ino += SHMEM_INO_BATCH;
			raw_spin_unlock(&sbinfo->stat_lock);
			if (unlikely(is_zero_ino(ino)))
				ino++;
		}
		*inop = ino;
		*next_ino = ++ino;
		put_cpu();
#endif
	}

	return 0;
}

static void shmem_free_inode(struct super_block *sb, size_t freed_ispace)
{
	struct shmem_sb_info *sbinfo = SHMEM_SB(sb);
	if (sbinfo->max_inodes) {
		raw_spin_lock(&sbinfo->stat_lock);
		sbinfo->free_ispace += BOGO_INODE_SIZE + freed_ispace;
		raw_spin_unlock(&sbinfo->stat_lock);
	}
}

/**
 * shmem_recalc_inode - recalculate the block usage of an inode
 * @inode: inode to recalc
 * @alloced: the change in number of pages allocated to inode
 * @swapped: the change in number of pages swapped from inode
 *
 * We have to calculate the free blocks since the mm can drop
 * undirtied hole pages behind our back.
 *
 * But normally   info->alloced == inode->i_mapping->nrpages + info->swapped
 * So mm freed is info->alloced - (inode->i_mapping->nrpages + info->swapped)
 *
 * Return: true if swapped was incremented from 0, for shmem_writeout().
 */
bool shmem_recalc_inode(struct inode *inode, long alloced, long swapped)
{
	struct shmem_inode_info *info = __shmem_i(inode);
	bool first_swapped = false;
	long freed;

	spin_lock(&info->lock);
	info->alloced += alloced;
	info->swapped += swapped;
	{
		bool is_first_swapped = (swapped > 0 && info->swapped == swapped);

		freed = info->alloced - info->swapped -
			READ_ONCE(__shmem_inode_mapping(inode)->nrpages);
		info = __shmem_i(inode);
		if (swapped > 0) {
			if (is_first_swapped)
				first_swapped = true;
			freed += swapped;
		}
		if (freed > 0)
			info->alloced -= freed;
	}
	spin_unlock(&info->lock);

	/* The quota case may block */
	if (freed > 0)
		shmem_inode_unacct_blocks(inode, freed);
	return first_swapped;
}

bool shmem_charge(struct inode *inode, long pages)
{
	struct address_space *mapping = __shmem_inode_mapping(inode);

	if (shmem_inode_acct_blocks(inode, pages))
		return false;

	mapping = __shmem_inode_mapping(inode);
	/* nrpages adjustment first, then shmem_recalc_inode() when balanced */
	xa_lock_irq(&mapping->i_pages);
	mapping->nrpages += pages;
	xa_unlock_irq(&mapping->i_pages);

	shmem_recalc_inode(inode, pages, 0);
	return true;
}

void shmem_uncharge(struct inode *inode, long pages)
{
	/* pages argument is currently unused: keep it to help debugging */
	/* nrpages adjustment done by __filemap_remove_folio() or caller */

	shmem_recalc_inode(inode, 0, 0);
}

/*
 * Replace item expected in xarray by a new item, while holding xa_lock.
 */
static int shmem_replace_entry(struct address_space *mapping,
			pgoff_t index, void *expected, void *replacement)
{
	XA_STATE(xas, &mapping->i_pages, index);
	void *__single __safec_nullable item;

	VM_BUG_ON(!expected);
	VM_BUG_ON(!replacement);
	item = xas_load(&xas);
	if (item != expected)
		return -ENOENT;
	xas_store(&xas, replacement);
	return 0;
}

/*
 * Sometimes, before we decide whether to proceed or to fail, we must check
 * that an entry was not already brought back or split by a racing thread.
 *
 * Checking folio is not enough: by the time a swapcache folio is locked, it
 * might be reused, and again be swapcache, using the same swap as before.
 * Returns the swap entry's order if it still presents, else returns -1.
 */
static int shmem_confirm_swap(struct address_space *mapping, pgoff_t index,
			      swp_entry_t swap)
{
	XA_STATE(xas, &mapping->i_pages, index);
	int ret;

	rcu_read_lock();
	ret = __shmem_confirm_swap_xas(&xas, __shmem_swp_to_radix(swap));
	rcu_read_unlock();
	return ret;
}

/*
 * Definitions for "huge tmpfs": tmpfs mounted with the huge= option
 *
 * SHMEM_HUGE_NEVER:
 *	disables huge pages for the mount;
 * SHMEM_HUGE_ALWAYS:
 *	enables huge pages for the mount;
 * SHMEM_HUGE_WITHIN_SIZE:
 *	only allocate huge pages if the page will be fully within i_size,
 *	also respect madvise() hints;
 * SHMEM_HUGE_ADVISE:
 *	only allocate huge pages if requested with madvise();
 */

#define SHMEM_HUGE_NEVER	0
#define SHMEM_HUGE_ALWAYS	1
#define SHMEM_HUGE_WITHIN_SIZE	2
#define SHMEM_HUGE_ADVISE	3

/*
 * Special values.
 * Only can be set via /sys/kernel/mm/transparent_hugepage/shmem_enabled:
 *
 * SHMEM_HUGE_DENY:
 *	disables huge on shm_mnt and all mounts, for emergency use;
 * SHMEM_HUGE_FORCE:
 *	enables huge on shm_mnt and all mounts, w/o needing option, for testing;
 *
 */
#define SHMEM_HUGE_DENY		(-1)
#define SHMEM_HUGE_FORCE	(-2)

#ifdef CONFIG_TRANSPARENT_HUGEPAGE
/* ifdef here to avoid bloating shmem.o when not necessary */

#if defined(CONFIG_TRANSPARENT_HUGEPAGE_SHMEM_HUGE_NEVER)
#define SHMEM_HUGE_DEFAULT SHMEM_HUGE_NEVER
#elif defined(CONFIG_TRANSPARENT_HUGEPAGE_SHMEM_HUGE_ALWAYS)
#define SHMEM_HUGE_DEFAULT SHMEM_HUGE_ALWAYS
#elif defined(CONFIG_TRANSPARENT_HUGEPAGE_SHMEM_HUGE_WITHIN_SIZE)
#define SHMEM_HUGE_DEFAULT SHMEM_HUGE_WITHIN_SIZE
#elif defined(CONFIG_TRANSPARENT_HUGEPAGE_SHMEM_HUGE_ADVISE)
#define SHMEM_HUGE_DEFAULT SHMEM_HUGE_ADVISE
#else
#define SHMEM_HUGE_DEFAULT SHMEM_HUGE_NEVER
#endif

static int shmem_huge __read_mostly = SHMEM_HUGE_DEFAULT;

#undef SHMEM_HUGE_DEFAULT

#if defined(CONFIG_TRANSPARENT_HUGEPAGE_TMPFS_HUGE_NEVER)
#define TMPFS_HUGE_DEFAULT SHMEM_HUGE_NEVER
#elif defined(CONFIG_TRANSPARENT_HUGEPAGE_TMPFS_HUGE_ALWAYS)
#define TMPFS_HUGE_DEFAULT SHMEM_HUGE_ALWAYS
#elif defined(CONFIG_TRANSPARENT_HUGEPAGE_TMPFS_HUGE_WITHIN_SIZE)
#define TMPFS_HUGE_DEFAULT SHMEM_HUGE_WITHIN_SIZE
#elif defined(CONFIG_TRANSPARENT_HUGEPAGE_TMPFS_HUGE_ADVISE)
#define TMPFS_HUGE_DEFAULT SHMEM_HUGE_ADVISE
#else
#define TMPFS_HUGE_DEFAULT SHMEM_HUGE_NEVER
#endif

static int tmpfs_huge __read_mostly = TMPFS_HUGE_DEFAULT;

#undef TMPFS_HUGE_DEFAULT

static unsigned int shmem_get_orders_within_size(struct inode *inode,
		unsigned long within_size_orders, pgoff_t index,
		loff_t write_end)
{
	pgoff_t aligned_index;
	unsigned long order;
	loff_t i_size;

	order = highest_order(within_size_orders);
	while (within_size_orders) {
		aligned_index = round_up(index + 1, 1 << order);
		i_size = max(write_end, __shmem_i_size_read(inode));
		i_size = round_up(i_size, PAGE_SIZE);
		if (i_size >> PAGE_SHIFT >= aligned_index)
			return within_size_orders;

		order = next_order(&within_size_orders, order);
	}

	return 0;
}

static unsigned int shmem_huge_global_enabled(struct inode *inode, pgoff_t index,
					      loff_t write_end, bool shmem_huge_force,
					      struct vm_area_struct *__safec_nullable vma,
					      vm_flags_t vm_flags)
{
	unsigned int maybe_pmd_order = HPAGE_PMD_ORDER > MAX_PAGECACHE_ORDER ?
		0 : BIT(HPAGE_PMD_ORDER);
	unsigned long within_size_orders;

	if (!S_ISREG(inode->i_mode))
		return 0;
	if (shmem_huge == SHMEM_HUGE_DENY)
		return 0;
	if (shmem_huge_force || shmem_huge == SHMEM_HUGE_FORCE)
		return maybe_pmd_order;

	/*
	 * The huge order allocation for anon shmem is controlled through
	 * the mTHP interface, so we still use PMD-sized huge order to
	 * check whether global control is enabled.
	 *
	 * For tmpfs with 'huge=always' or 'huge=within_size' mount option,
	 * we will always try PMD-sized order first. If that failed, it will
	 * fall back to small large folios.
	 */
	switch (SHMEM_SB(__shmem_inode_sb(inode))->huge) {
	case SHMEM_HUGE_ALWAYS:
		return THP_ORDERS_ALL_FILE_DEFAULT;
	case SHMEM_HUGE_WITHIN_SIZE:
		within_size_orders = shmem_get_orders_within_size(inode,
				THP_ORDERS_ALL_FILE_DEFAULT, index, write_end);
		if (within_size_orders > 0)
			return within_size_orders;

		fallthrough;
	case SHMEM_HUGE_ADVISE:
		if (vm_flags & VM_HUGEPAGE)
			return THP_ORDERS_ALL_FILE_DEFAULT;
		fallthrough;
	default:
		return 0;
	}
}

static int shmem_parse_huge(const char *str)
{
	int huge;

	if (!str)
		return -EINVAL;

	if (!strcmp(str, "never"))
		huge = SHMEM_HUGE_NEVER;
	else if (!strcmp(str, "always"))
		huge = SHMEM_HUGE_ALWAYS;
	else if (!strcmp(str, "within_size"))
		huge = SHMEM_HUGE_WITHIN_SIZE;
	else if (!strcmp(str, "advise"))
		huge = SHMEM_HUGE_ADVISE;
	else if (!strcmp(str, "deny"))
		huge = SHMEM_HUGE_DENY;
	else if (!strcmp(str, "force"))
		huge = SHMEM_HUGE_FORCE;
	else
		return -EINVAL;

	if (!has_transparent_hugepage() &&
	    huge != SHMEM_HUGE_NEVER && huge != SHMEM_HUGE_DENY)
		return -EINVAL;

	/* Do not override huge allocation policy with non-PMD sized mTHP */
	if (huge == SHMEM_HUGE_FORCE &&
	    huge_shmem_orders_inherit != BIT(HPAGE_PMD_ORDER))
		return -EINVAL;

	return huge;
}

#if defined(CONFIG_SYSFS) || defined(CONFIG_TMPFS)
static const char *shmem_format_huge(int huge)
{
	switch (huge) {
	case SHMEM_HUGE_NEVER:
		return "never";
	case SHMEM_HUGE_ALWAYS:
		return "always";
	case SHMEM_HUGE_WITHIN_SIZE:
		return "within_size";
	case SHMEM_HUGE_ADVISE:
		return "advise";
	case SHMEM_HUGE_DENY:
		return "deny";
	case SHMEM_HUGE_FORCE:
		return "force";
	default:
		VM_BUG_ON(1);
		return "bad_val";
	}
}
#endif

static bool is_shmem_unused_huge_isolated(struct shmem_inode_info *info)
{

	return info->shrinklist_nid == -1;
}

static void set_shmem_unused_huge_isolated(struct shmem_inode_info *info)
{
	info->shrinklist_nid = -1;
}

static struct obj_cgroup *shmem_get_and_clear_objcg(struct shmem_inode_info *info)
{
	struct obj_cgroup *objcg = info->shrinklist_objcg;

	info->shrinklist_objcg = NULL;

	return objcg;
}

#ifdef CONFIG_MEMCG
static struct obj_cgroup *
shmem_unused_huge_alloc_lru(struct shmem_sb_info *sbinfo, struct folio *folio,
			    gfp_t gfp)
{
	int ret;

	/*
	 * A migration target is in the page cache before it is charged. Once
	 * charged, its objcg can't change while we hold a folio reference.
	 */
	if (!mem_cgroup_disabled() && !folio_memcg_charged(folio))
		return ERR_PTR(-EAGAIN);

	ret = folio_memcg_list_lru_alloc(folio, &sbinfo->shrinklist, gfp);
	if (ret)
		return ERR_PTR(ret);

	return get_obj_cgroup_from_folio(folio);
}
#else
static struct obj_cgroup *
shmem_unused_huge_alloc_lru(struct shmem_sb_info *sbinfo, struct folio *folio,
			    gfp_t gfp)
{
	return NULL;
}
#endif

static void shmem_unused_huge_lru_add(struct shmem_sb_info *sbinfo,
				      struct list_head *item, int nid,
				      struct obj_cgroup *objcg)
{
	struct mem_cgroup *memcg;

	rcu_read_lock();
	memcg = obj_cgroup_memcg(objcg);
	list_lru_add(&sbinfo->shrinklist, item, nid, memcg);
	rcu_read_unlock();
}

static void shmem_unused_huge_lru_del(struct shmem_sb_info *sbinfo,
				      struct list_head *item, int nid,
				      struct obj_cgroup *objcg)
{
	struct mem_cgroup *memcg;

	rcu_read_lock();
	memcg = obj_cgroup_memcg(objcg);
	list_lru_del(&sbinfo->shrinklist, item, nid, memcg);
	rcu_read_unlock();
}

static void shmem_unused_huge_add(struct inode *inode, struct folio *folio,
				  gfp_t gfp)
{
	struct shmem_inode_info *info = __shmem_i(inode);
	struct shmem_sb_info *sbinfo = SHMEM_SB(__shmem_inode_sb(inode));
	int nid = folio_nid(folio);
	struct obj_cgroup *objcg = NULL, *old_objcg = NULL;

	objcg = shmem_unused_huge_alloc_lru(sbinfo, folio, gfp);
	if (IS_ERR(objcg))
		return;

	spin_lock(&info->lock);
	if (!list_empty(&info->shrinklist)) {
		/* isolated on scan list, let shrink handle it */
		if (is_shmem_unused_huge_isolated(info))
			goto unlock;

		if (info->shrinklist_nid == nid &&
		    info->shrinklist_objcg == objcg)
			goto unlock;

		shmem_unused_huge_lru_del(sbinfo, &info->shrinklist,
					  info->shrinklist_nid,
					  info->shrinklist_objcg);
		old_objcg = shmem_get_and_clear_objcg(info);
	}

	info->shrinklist_objcg = objcg;
	info->shrinklist_nid = nid;
	shmem_unused_huge_lru_add(sbinfo, &info->shrinklist, nid, objcg);
	objcg = NULL;
unlock:
	spin_unlock(&info->lock);
	obj_cgroup_put(old_objcg);
	obj_cgroup_put(objcg);
}

static void shmem_unused_huge_del(struct inode *inode)
{
	struct shmem_inode_info *info = __shmem_i(inode);
	struct shmem_sb_info *sbinfo = SHMEM_SB(__shmem_inode_sb(inode));
	struct obj_cgroup *objcg = NULL;

	spin_lock(&info->lock);
	if (!list_empty(&info->shrinklist)) {
		shmem_unused_huge_lru_del(sbinfo, &info->shrinklist,
					  info->shrinklist_nid,
					  info->shrinklist_objcg);
		objcg = shmem_get_and_clear_objcg(info);
	}
	spin_unlock(&info->lock);

	obj_cgroup_put(objcg);
}

struct shmem_unused_huge_scan {
	struct list_head list;
	struct shrink_control *sc;
};

static enum lru_status shmem_unused_huge_isolate(struct list_head *item,
						 struct list_lru_one *lru,
						 void *arg)
{
	struct shmem_unused_huge_scan *scan = arg;
	struct shmem_inode_info *info;
	struct inode *__single inode;
	struct obj_cgroup *objcg = NULL;

	info = list_entry(item, struct shmem_inode_info, shrinklist);

	/*
	 * Use trylock to avoid ABBA deadlock: add/del path takes info->lock
	 * before the list_lru bucket lock, while here the order is reversed.
	 */
	if (!spin_trylock(&info->lock))
		return LRU_SKIP;

	/* pin the inode */
	inode = igrab(&info->vfs_inode);
	/* inode is about to be evicted */
	if (!inode) {
		list_lru_isolate(lru, item);
		objcg = shmem_get_and_clear_objcg(info);
		spin_unlock(&info->lock);
		obj_cgroup_put(objcg);
		return LRU_REMOVED;
	}

	/* keep shrinklist_objcg, requeue may need it */
	list_lru_isolate(lru, item);
	set_shmem_unused_huge_isolated(info);
	list_add_tail(&info->shrinklist, &scan->list);
	spin_unlock(&info->lock);

	return LRU_REMOVED;
}

static bool is_shmem_unused_huge_match(struct folio *folio,
				       struct shrink_control *sc)
{
	struct mem_cgroup *memcg = NULL;
	bool match;

	/* shmem quota reclaim has no NUMA node or memcg restriction */
	if (!sc)
		return true;

	if (folio_nid(folio) != sc->nid)
		return false;

	/*
	 * Only non-root memcg reclaim needs to match the folio charge against
	 * sc->memcg. Skip the folio memcg check for global shrinker reclaim and
	 * root memcg reclaim.
	 */
	if (!sc->memcg || mem_cgroup_is_root(sc->memcg))
		return true;

	memcg = get_mem_cgroup_from_folio(folio);
	match = memcg == sc->memcg;
	mem_cgroup_put(memcg);

	return match;
}

static void shmem_unused_huge_drop(struct inode *inode)
{
	struct shmem_inode_info *info = __shmem_i(inode);
	struct obj_cgroup *objcg;

	spin_lock(&info->lock);
	list_del_init(&info->shrinklist);
	objcg = shmem_get_and_clear_objcg(info);
	spin_unlock(&info->lock);

	obj_cgroup_put(objcg);
}

static void shmem_unused_huge_requeue_locked(struct shmem_inode_info *info,
					     struct shmem_sb_info *sbinfo,
					     int nid)
{
	lockdep_assert_held(&info->lock);

	list_del_init(&info->shrinklist);
	shmem_unused_huge_lru_add(sbinfo, &info->shrinklist, nid,
				  info->shrinklist_objcg);
	info->shrinklist_nid = nid;
}

static void shmem_unused_huge_requeue(struct inode *inode, struct folio *folio)
{
	struct shmem_inode_info *info = __shmem_i(inode);
	struct shmem_sb_info *sbinfo = SHMEM_SB(__shmem_inode_sb(inode));
	struct obj_cgroup *objcg;
	int nid = folio_nid(folio);

	objcg = shmem_unused_huge_alloc_lru(sbinfo, folio, GFP_NOWAIT);
	if (IS_ERR(objcg)) {
		spin_lock(&info->lock);
		shmem_unused_huge_requeue_locked(info, sbinfo, nid);
		spin_unlock(&info->lock);
		return;
	}

	spin_lock(&info->lock);
	swap(info->shrinklist_objcg, objcg);
	shmem_unused_huge_requeue_locked(info, sbinfo, nid);
	spin_unlock(&info->lock);

	obj_cgroup_put(objcg);
}

static unsigned long shmem_unused_huge_shrink(struct shmem_sb_info *sbinfo,
		struct shrink_control *__safec_nullable sc, unsigned long nr_to_free)
{
	struct shmem_unused_huge_scan scan;
	struct inode *__single inode;
	struct shmem_inode_info *info;
	struct folio *folio;
	struct list_head *pos, *next;
	unsigned long split = 0, freed = 0;

	INIT_LIST_HEAD(&scan.list);
	scan.sc = sc;
	if (sc)
		list_lru_shrink_walk(&sbinfo->shrinklist, sc,
				     shmem_unused_huge_isolate, &scan);
	else
		list_lru_walk(&sbinfo->shrinklist, shmem_unused_huge_isolate,
			      &scan, 128);

	list_for_each_safe(pos, next, &scan.list) {
		pgoff_t folio_end, end;
		loff_t i_size;
		int ret;

		info = list_entry(pos, struct shmem_inode_info, shrinklist);
		inode = &info->vfs_inode;

		i_size = __shmem_i_size_read(inode);
		folio = filemap_get_entry(__shmem_inode_mapping(inode), i_size / PAGE_SIZE);
		if (!folio || xa_is_value(folio))
			goto drop;

		/* No large folio at the end of the file: nothing to split */
		if (!folio_test_large(folio)) {
			folio_put(folio);
			goto drop;
		}

		/* Check if there is anything to gain from splitting */
		folio_end = folio_next_index(folio);
		end = shmem_fallocend(inode, DIV_ROUND_UP(i_size, PAGE_SIZE));
		if (end <= folio->index || end >= folio_end) {
			folio_put(folio);
			goto drop;
		}

		if (!is_shmem_unused_huge_match(folio, scan.sc))
			goto move_back;

		if (nr_to_free && freed >= nr_to_free)
			goto move_back;

		/*
		 * Move the inode on the list back to shrinklist if we failed
		 * to lock the page at this time.
		 *
		 * Waiting for the lock may lead to deadlock in the
		 * reclaim path.
		 */
		if (!folio_trylock(folio))
			goto move_back;

		if (!is_shmem_unused_huge_match(folio, scan.sc)) {
			folio_unlock(folio);
			goto move_back;
		}

		ret = split_folio(folio);
		folio_unlock(folio);

		/* If split failed move the inode on the list back to shrinklist */
		if (ret)
			goto move_back;

		freed += folio_end - end;
		split++;
		folio_put(folio);
drop:
		shmem_unused_huge_drop(inode);
		goto put;
move_back:
		shmem_unused_huge_requeue(inode, folio);
		folio_put(folio);
put:
		iput(inode);
	}

	return split;
}

static long shmem_unused_huge_scan(struct super_block *sb,
		struct shrink_control *sc)
{
	struct shmem_sb_info *sbinfo = SHMEM_SB(sb);

	if (!list_lru_shrink_count(&sbinfo->shrinklist, sc))
		return SHRINK_STOP;

	return shmem_unused_huge_shrink(sbinfo, sc, 0);
}

static long shmem_unused_huge_count(struct super_block *sb,
		struct shrink_control *sc)
{
	struct shmem_sb_info *sbinfo = SHMEM_SB(sb);

	return list_lru_shrink_count(&sbinfo->shrinklist, sc);
}
#else /* !CONFIG_TRANSPARENT_HUGEPAGE */

#define shmem_huge SHMEM_HUGE_DENY

static void shmem_unused_huge_add(struct inode *inode, struct folio *folio,
				  gfp_t gfp)
{
}

static void shmem_unused_huge_del(struct inode *inode)
{
}

static unsigned long shmem_unused_huge_shrink(struct shmem_sb_info *sbinfo,
		struct shrink_control *__safec_nullable sc, unsigned long nr_to_free)
{
	return 0;
}

static unsigned int shmem_huge_global_enabled(struct inode *inode, pgoff_t index,
					      loff_t write_end, bool shmem_huge_force,
					      struct vm_area_struct *__safec_nullable vma,
					      vm_flags_t vm_flags)
{
	return 0;
}
#endif /* CONFIG_TRANSPARENT_HUGEPAGE */

static void shmem_update_stats(struct folio *folio, int nr_pages)
{
	if (folio_test_pmd_mappable(folio))
		lruvec_stat_mod_folio(folio, NR_SHMEM_THPS, nr_pages);
	lruvec_stat_mod_folio(folio, NR_FILE_PAGES, nr_pages);
	lruvec_stat_mod_folio(folio, NR_SHMEM, nr_pages);
}

/*
 * Somewhat like filemap_add_folio, but error if expected item has gone.
 */
int shmem_add_to_page_cache(struct folio *folio,
			    struct address_space *mapping,
			    pgoff_t index, void *expected, gfp_t gfp)
{
	XA_STATE_ORDER(xas, &mapping->i_pages, index, folio_order(folio));
	unsigned long nr = folio_nr_pages(folio);
	swp_entry_t iter, swap;
	void *__single __safec_nullable entry;

	VM_BUG_ON_FOLIO(index != round_down(index, nr), folio);
	VM_BUG_ON_FOLIO(!folio_test_locked(folio), folio);
	VM_BUG_ON_FOLIO(!folio_test_swapbacked(folio), folio);

	folio_ref_add(folio, nr);
	__shmem_folio_set_mapping(folio, mapping);
	__shmem_folio_set_index(folio, index);

	gfp &= GFP_RECLAIM_MASK;
	folio_throttle_swaprate(folio, gfp);
	swap = radix_to_swp_entry(expected);

	do {
		iter = swap;
		xas_lock_irq(&xas);
		xas_for_each_conflict(&xas, entry) {
			/*
			 * The range must either be empty, or filled with
			 * expected swap entries. Shmem swap entries are never
			 * partially freed without split of both entry and
			 * folio, so there shouldn't be any holes.
			 */
			if (!expected || entry != __shmem_swp_to_radix(iter)) {
				xas_set_err(&xas, -EEXIST);
				goto unlock;
			}
			iter.val += 1 << xas_get_order(&xas);
		}
		if (expected && iter.val - nr != swap.val) {
			xas_set_err(&xas, -EEXIST);
			goto unlock;
		}
		__shmem_xas_store_folio(&xas, folio);
		if (xas_error(&xas))
			goto unlock;
		shmem_update_stats(folio, nr);
		mapping->nrpages += nr;
unlock:
		xas_unlock_irq(&xas);
	} while (xas_nomem(&xas, gfp));

	if (xas_error(&xas)) {
		__shmem_folio_set_mapping(folio, NULL);
		folio_ref_sub(folio, nr);
		return xas_error(&xas);
	}

	return 0;
}

/*
 * Somewhat like filemap_remove_folio, but substitutes swap for @folio.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline int
__shmem_replace_swap_folio(struct folio *folio, void *radswap, long nr)
{
	struct address_space *mapping = __shmem_folio_mapping(folio);
	int error = shmem_replace_entry(mapping, __shmem_folio_index(folio),
					__shmem_folio_to_ptr(folio), radswap);

	__shmem_folio_set_mapping(folio, NULL);
	mapping->nrpages -= nr;
	shmem_update_stats(folio, -nr);
	xa_unlock_irq(&mapping->i_pages);
	return error;
}

__unsafe static __always_inline int
__shmem_replace_entry_folio(struct folio *folio, void *radswap)
{
	return shmem_replace_entry(__shmem_folio_mapping(folio),
				   __shmem_folio_index(folio),
				   __shmem_folio_to_ptr(folio), radswap);
}
#endif

static void shmem_delete_from_page_cache(struct folio *folio, void *radswap)
{
	struct address_space *mapping = __shmem_folio_mapping(folio);
	long nr = folio_nr_pages(folio);
	int error;

	if (unlikely(!mapping)) {
		WARN_ON_ONCE(1);
		return;
	}

	xa_lock_irq(&mapping->i_pages);
#ifdef __SAFE_C__
	error = __shmem_replace_swap_folio(folio, radswap, nr);
#else
	error = shmem_replace_entry(mapping, __shmem_folio_index(folio),
				    __shmem_folio_to_ptr(folio), radswap);
	__shmem_folio_set_mapping(folio, NULL);
	mapping->nrpages -= nr;
	shmem_update_stats(folio, -nr);
	xa_unlock_irq(&mapping->i_pages);
#endif
	folio_put_refs(folio, nr);
	__shmem_bug_on(error);
}

/*
 * Remove a swap entry or swapin-error marker wholly within [index, end].
 * Return whether it was removed, counting freed swap pages in nr_swaps_freed.
 */
static bool shmem_free_swap(struct address_space *mapping,
		pgoff_t index, pgoff_t end, void *radswap, long *nr_swaps_freed)
{
	XA_STATE(xas, &mapping->i_pages, index);
	const softleaf_t swp = radix_to_swp_entry(radswap);
	unsigned int nr_pages = 0;
	pgoff_t base;
	void *__single __safec_nullable entry;

	xas_lock_irq(&xas);
	entry = xas_load(&xas);
	if (entry == radswap) {
		nr_pages = 1 << xas_get_order(&xas);
		base = round_down(xas.xa_index, nr_pages);
		if (base < index || base + nr_pages - 1 > end)
			nr_pages = 0;
		else
			__shmem_xas_clear(&xas);
	}
	xas_unlock_irq(&xas);

	/* A swapin-error marker holds no swap slot, so just drop it. */
	if (nr_pages && softleaf_is_swap(swp)) {
		swap_put_entries_direct(swp, nr_pages);
		*nr_swaps_freed += nr_pages;
	}

	return nr_pages;
}

/*
 * Determine (in bytes) how many of the shmem object's pages mapped by the
 * given offsets are swapped out.
 *
 * This is safe to call without i_rwsem or the i_pages lock thanks to RCU,
 * as long as the inode doesn't go away and racy results are not a problem.
 */
unsigned long shmem_partial_swap_usage(struct address_space *mapping,
						pgoff_t start, pgoff_t end)
{
	XA_STATE(xas, &mapping->i_pages, start);
#ifdef __SAFE_C__
	void *__single __safec_nullable folio;
#else
	struct folio *folio;
#endif
	unsigned long swapped = 0;
	unsigned long max = end - 1;

	rcu_read_lock();
	xas_for_each(&xas, folio, max) {
		unsigned long bits = __shmem_ptr_bits(folio);
		bool is_val = __shmem_bits_is_value(bits);

		if (__shmem_xas_retry_bits(&xas, bits))
			continue;
		if (is_val)
			swapped += 1 << xas_get_order(&xas);
		if (xas.xa_index == max)
			break;
		if (need_resched()) {
			xas_pause(&xas);
			cond_resched_rcu();
		}
	}
	rcu_read_unlock();

	return swapped << PAGE_SHIFT;
}

/*
 * Determine (in bytes) how many of the shmem object's pages mapped by the
 * given vma is swapped out.
 *
 * This is safe to call without i_rwsem or the i_pages lock thanks to RCU,
 * as long as the inode doesn't go away and racy results are not a problem.
 */
unsigned long shmem_swap_usage(struct vm_area_struct *vma)
{
	struct file *__safec_nullable file = __shmem_vma_file(vma);
	struct inode *__single inode;
	struct shmem_inode_info *info;
	struct address_space *mapping;
	const pgoff_t pgoff = vma_start_pgoff(vma);
	const pgoff_t pgoff_end = vma_end_pgoff(vma);
	unsigned long swapped;

	if (unlikely(!file)) {
		WARN_ON_ONCE(1);
		return 0;
	}

	inode = __shmem_file_inode(file);
	info = __shmem_i(inode);
	/* Be careful as we don't hold info->lock */
	swapped = READ_ONCE(info->swapped);
	mapping = __shmem_inode_mapping(inode);

	/*
	 * The easier cases are when the shmem object has nothing in swap, or
	 * the vma maps it whole. Then we can simply use the stats that we
	 * already track.
	 */
	if (!swapped)
		return 0;

	if (!pgoff && vma->vm_end - vma->vm_start >= inode->i_size)
		return swapped << PAGE_SHIFT;

	/* Here comes the more involved part */
	return shmem_partial_swap_usage(mapping, pgoff, pgoff_end);
}

/*
 * SysV IPC SHM_UNLOCK restore Unevictable pages to their evictable lists.
 */
void shmem_unlock_mapping(struct address_space *mapping)
{
	struct folio_batch fbatch;
	pgoff_t index = 0;

	__shmem_folio_batch_init(&fbatch);
	/*
	 * Minor point, but we might as well stop if someone else SHM_LOCKs it.
	 */
	while (!mapping_unevictable(mapping) &&
	       filemap_get_folios(mapping, &index, ~0UL, &fbatch)) {
		check_move_unevictable_folios(&fbatch);
		__shmem_folio_batch_release(&fbatch);
		cond_resched();
	}
}

#ifdef __SAFE_C__
__unsafe static __always_inline bool
__shmem_folio_matches_inode(const struct folio *folio, const struct inode *inode)
{
	return __shmem_folio_mapping(folio) == __shmem_inode_mapping((struct inode *)inode);
}
#endif

static struct folio *__safec_nullable shmem_get_partial_folio(struct inode *inode, pgoff_t index)
{
	const gfp_t gfp = mapping_gfp_mask(__shmem_inode_mapping(inode));
#ifdef __SAFE_C__
	void *__single __safec_nullable entry;
	struct __shmem_folio_box fbox = { };
	struct folio *__single __safec_nullable folio;
#else
	struct __shmem_folio_box fbox = { };
	struct folio *folio;
#endif

retry:
#ifdef __SAFE_C__
	entry = filemap_get_entry(__shmem_inode_mapping(inode), index);
	if (!entry)
		return NULL;
	folio = __shmem_entry_to_folio(entry);
	if (!folio)
		return NULL;
	if (!xa_is_value(entry)) {
#else
	folio = filemap_get_entry(__shmem_inode_mapping(inode), index);
	if (!folio)
		return folio;
	if (!xa_is_value(folio)) {
#endif
		folio_lock(folio);
#ifdef __SAFE_C__
		if (__shmem_folio_matches_inode(folio, inode))
			return folio;
#else
		{
			struct address_space *fm = __shmem_folio_mapping(folio);
			struct address_space *im = __shmem_inode_mapping(inode);

			if (fm == im)
				return folio;
		}
#endif
		/* The folio has been swapped out */
		folio_unlock(folio);
		folio_put(folio);
		goto retry;
	}
	/*
	 * Truncation can look up a large swap entry at or beyond i_size.
	 * Swap it in directly to bypass the size check in shmem_get_folio().
	 */
#ifdef __SAFE_C__
	__shmem_box_set_raw(&fbox, entry);
#else
	__shmem_box_set_folio(&fbox, folio);
#endif
	if (shmem_swapin_folio(inode, index, &fbox, SGP_READ, gfp, NULL, NULL) == -EEXIST)
		goto retry;
	return __shmem_box_folio_for_inode(inode, &fbox);
}

/*
 * Remove range of pages and swap entries from page cache, and free them.
 * If !unfalloc, truncate or punch hole; if unfalloc, undo failed fallocate.
 */
static void shmem_undo_range(struct inode *inode, loff_t lstart, uoff_t lend,
								 bool unfalloc)
{
	struct address_space *mapping = __shmem_inode_mapping(inode);
	struct shmem_inode_info *info = __shmem_i(inode);
	pgoff_t start = (lstart + PAGE_SIZE - 1) >> PAGE_SHIFT;
	pgoff_t end = (lend + 1) >> PAGE_SHIFT;
	struct folio_batch fbatch;
	pgoff_t indices[FOLIO_BATCH_SIZE];
	struct folio *folio;
	bool same_folio;
	long nr_swaps_freed = 0;
	pgoff_t index;
	int i;

	if (lend == -1)
		end = -1;	/* unsigned, so actually very big */

	if (info->fallocend > start && info->fallocend <= end && !unfalloc)
		info->fallocend = start;

	__shmem_folio_batch_init(&fbatch);
	index = start;
	mapping = __shmem_inode_mapping(inode);
	while (index < end && find_lock_entries(mapping, &index, end - 1,
			&fbatch, indices)) {
		for (i = 0; i < __shmem_folio_batch_count(&fbatch); i++) {
			folio = fbatch.folios[i];

			if (__shmem_xa_is_value_folio(folio)) {
				if (unfalloc)
					continue;
				shmem_free_swap(mapping, indices[i], end - 1,
						__shmem_folio_to_ptr(folio), &nr_swaps_freed);
				continue;
			}

			if (!unfalloc || !folio_test_uptodate(folio))
				truncate_inode_folio(mapping, folio);
			folio_unlock(folio);
		}
		folio_batch_remove_exceptionals(&fbatch);
		__shmem_folio_batch_release(&fbatch);
		cond_resched_tasks_rcu_qs();
	}

	/*
	 * When undoing a failed fallocate, we want none of the partial folio
	 * zeroing and splitting below, but shall want to truncate the whole
	 * folio when !uptodate indicates that it was added by this fallocate,
	 * even when [lstart, lend] covers only a part of the folio.
	 */
	if (unfalloc)
		goto whole_folios;

	same_folio = (lstart >> PAGE_SHIFT) == (lend >> PAGE_SHIFT);
	folio = shmem_get_partial_folio(inode, lstart >> PAGE_SHIFT);
	if (folio) {
		same_folio = lend < folio_next_pos(folio);
		folio_mark_dirty(folio);
		if (same_folio)
			truncate_inode_partial_folio(folio, lstart, lend,
						     &start, &end);
		else
			truncate_inode_partial_folio(folio, lstart, lend,
						     &start, NULL);
		folio_unlock(folio);
		folio_put(folio);
		folio = NULL;
	}

	if (!same_folio)
		folio = shmem_get_partial_folio(inode, lend >> PAGE_SHIFT);
	if (folio) {
		folio_mark_dirty(folio);
		truncate_inode_partial_folio(folio, lstart, lend, NULL, &end);
		folio_unlock(folio);
		folio_put(folio);
	}

whole_folios:
	mapping = __shmem_inode_mapping(inode);
	index = start;
	while (index < end) {
		cond_resched_tasks_rcu_qs();

		if (!find_get_entries(mapping, &index, end - 1, &fbatch,
				indices)) {
			/* If all gone or hole-punch or unfalloc, we're done */
			if (index == start || end != -1)
				break;
			/* But if truncating, restart to make sure all gone */
			index = start;
			continue;
		}
		for (i = 0; i < __shmem_folio_batch_count(&fbatch); i++) {
			folio = fbatch.folios[i];

			if (__shmem_xa_is_value_folio(folio)) {
				int order;

				if (unfalloc)
					continue;
				if (!shmem_free_swap(mapping, indices[i], end - 1,
						     __shmem_folio_to_ptr(folio), &nr_swaps_freed)) {
					pgoff_t base = indices[i];

					order = shmem_confirm_swap(mapping, indices[i],
								   radix_to_swp_entry(__shmem_folio_to_ptr(folio)));
					/*
					 * Skip boundary entries when restarting
					 * the scan to avoid endless loops after
					 * swapin failure.
					 */
					if (order > 0) {
						base = round_down(base, 1 << order);
						if (base < start || base + (1 << order) > end) {
							start = max(start, base + (1 << order));
							continue;
						}
					}
					/* Swap was replaced by page or extended, retry */
					index = base;
					break;
				}
				continue;
			}

			folio_lock(folio);

			if (!unfalloc || !folio_test_uptodate(folio)) {
				if (folio_mapping(folio) != mapping) {
					/* Page was replaced by swap: retry */
					folio_unlock(folio);
					index = indices[i];
					break;
				}
				VM_BUG_ON_FOLIO(folio_test_writeback(folio),
						folio);

				/*
				 * A shared mapping can have dirty PTEs while
				 * the folio is still clean. Mark the folio
				 * dirty so a failed split cannot discard data
				 * outside the range.
				 */
				if (!unfalloc && folio_test_large(folio))
					folio_mark_dirty(folio);

				if (unfalloc || !folio_test_large(folio)) {
					truncate_inode_folio(mapping, folio);
				} else if (truncate_inode_partial_folio(folio,
						lstart, lend, NULL, NULL)) {
					/*
					 * The folio was split. Retry the scan
					 * to find the split folios.
					 */
					folio_unlock(folio);
					index = start;
					break;
				} else if (__shmem_folio_mapping(folio)) {
					/*
					 * Splitting failed, but the part in the
					 * range is already zeroed. The folio
					 * was not dropped, so skip it when
					 * restarting the scan to avoid retrying
					 * it forever.
					 */
					start = max(start, folio_next_index(folio));
				}
			}
			folio_unlock(folio);
		}
		folio_batch_remove_exceptionals(&fbatch);
		__shmem_folio_batch_release(&fbatch);
	}

	shmem_recalc_inode(inode, 0, -nr_swaps_freed);
}

void shmem_truncate_range(struct inode *inode, loff_t lstart, uoff_t lend)
{
	shmem_undo_range(inode, lstart, lend, false);
	__shmem_inode_set_mtime_ctime_now(inode);
	inode_inc_iversion(inode);
}
EXPORT_SYMBOL_GPL(shmem_truncate_range);

#ifdef __SAFE_C__
__unsafe static __always_inline void
__shmem_generic_fillattr(const struct mnt_idmap *idmap, u32 request_mask,
			 const struct inode *inode, struct kstat *stat)
{
	generic_fillattr(idmap, request_mask, (struct inode *)inode, stat);
}

__unsafe static __always_inline bool
__shmem_getattr_huge_enabled(const struct inode *inode)
{
	return shmem_huge_global_enabled((struct inode *)inode, 0, 0, false,
					 NULL, 0);
}

__unsafe static __always_inline void
__shmem_getattr_maybe_recalc(const struct inode *inode)
{
	struct shmem_inode_info *info = __shmem_i((struct inode *)inode);

	if (data_race(info->alloced - info->swapped !=
		      __shmem_inode_mapping((struct inode *)inode)->nrpages))
		shmem_recalc_inode((struct inode *)inode, 0, 0);
}

__unsafe static __always_inline struct shmem_inode_info *
__shmem_getattr_info(const struct inode *inode)
{
	return __shmem_i((struct inode *)inode);
}
#endif

static int shmem_getattr(const struct mnt_idmap *idmap,
			 const struct path *path, struct kstat *stat,
			 u32 request_mask, unsigned int query_flags)
{
	struct dentry *__safec_nullable dentry = __shmem_path_dentry(path);
	struct inode *__single inode;
	struct shmem_inode_info *info;

	if (!dentry)
		return -ENOENT;
	inode = __shmem_dentry_inode(dentry);
#ifdef __SAFE_C__
	info = __shmem_getattr_info(inode);
#else
	info = __shmem_i(inode);
#endif

	/* Fast-path hint; recalc under info->lock corrects any stale read. */
#ifdef __SAFE_C__
	__shmem_getattr_maybe_recalc(inode);
#else
	if (data_race(info->alloced - info->swapped != __shmem_inode_mapping(inode)->nrpages))
		shmem_recalc_inode(inode, 0, 0);
#endif

	if (info->fsflags & FS_APPEND_FL)
		stat->attributes |= STATX_ATTR_APPEND;
	if (info->fsflags & FS_IMMUTABLE_FL)
		stat->attributes |= STATX_ATTR_IMMUTABLE;
	if (info->fsflags & FS_NODUMP_FL)
		stat->attributes |= STATX_ATTR_NODUMP;
	stat->attributes_mask |= (STATX_ATTR_APPEND |
			STATX_ATTR_IMMUTABLE |
			STATX_ATTR_NODUMP);
#ifdef __SAFE_C__
	__shmem_generic_fillattr(idmap, request_mask, inode, stat);
#else
	generic_fillattr(idmap, request_mask, inode, stat);
#endif

#ifdef __SAFE_C__
	if (__shmem_getattr_huge_enabled(inode))
		stat->blksize = HPAGE_PMD_SIZE;
#else
	if (shmem_huge_global_enabled(inode, 0, 0, false, NULL, 0))
		stat->blksize = HPAGE_PMD_SIZE;
#endif

	if (request_mask & STATX_BTIME) {
		stat->result_mask |= STATX_BTIME;
		stat->btime.tv_sec = info->i_crtime.tv_sec;
		stat->btime.tv_nsec = info->i_crtime.tv_nsec;
	}

	return 0;
}

static int shmem_setattr(const struct mnt_idmap *idmap,
			 struct dentry *dentry, struct iattr *attr)
{
	struct inode *inode = __shmem_dentry_inode(dentry);
	struct shmem_inode_info *info = __shmem_i(inode);
	int error;
	bool update_mtime = false;
	bool update_ctime = true;

	error = setattr_prepare(idmap, dentry, attr);
	if (error)
		return error;

	if (attr->ia_valid & ATTR_MODE) {
		inode = __shmem_dentry_inode(dentry);
		info = __shmem_i(inode);
		error = memfd_check_seals_mode(info->seals, inode->i_mode,
					       attr->ia_mode);
		if (error)
			return error;
	}
	inode = __shmem_dentry_inode(dentry);
	if (S_ISREG(inode->i_mode) && (attr->ia_valid & ATTR_SIZE)) {
		loff_t oldsize = inode->i_size;
		loff_t newsize = attr->ia_size;

		/* protected by i_rwsem */
		info = __shmem_i(inode);
		if ((newsize < oldsize && (info->seals & F_SEAL_SHRINK)) ||
		    (newsize > oldsize && (info->seals & F_SEAL_GROW)))
			return -EPERM;

		if (newsize != oldsize) {
			if (info->flags & SHMEM_F_MAPPING_FROZEN)
				return -EPERM;
			error = shmem_reacct_size(__shmem_i(inode)->flags,
					oldsize, newsize);
			if (error)
				return error;
			__shmem_i_size_write(inode, newsize);
			update_mtime = true;
		} else {
			update_ctime = false;
		}
		if (newsize <= oldsize) {
			loff_t holebegin = round_up(newsize, PAGE_SIZE);
			if (oldsize > holebegin)
				unmap_mapping_range(__shmem_inode_mapping(inode),
							holebegin, 0, 1);
			/* Swapin-error markers are not counted in alloced. */
			info = __shmem_i(inode);
			if (info->alloced || !mapping_empty(__shmem_inode_mapping(inode)))
				shmem_truncate_range(inode,
							newsize, (loff_t)-1);
			/* unmap again to remove racily COWed private pages */
			if (oldsize > holebegin)
				unmap_mapping_range(__shmem_inode_mapping(inode),
							holebegin, 0, 1);
		}
	}

	if (is_quota_modification(idmap, inode, attr)) {
		error = dquot_initialize(inode);
		if (error)
			return error;
	}

	/* Transfer quota accounting */
	if (__shmem_i_uid_needs_update(idmap, attr, inode) ||
	    __shmem_i_gid_needs_update(idmap, attr, inode)) {
		error = dquot_transfer(idmap, inode, attr);
		if (error)
			return error;
	}

	setattr_copy(idmap, inode, attr);
	if (attr->ia_valid & ATTR_MODE)
		error = posix_acl_chmod(idmap, dentry, inode->i_mode);
	if (!error && update_ctime) {
		inode = __shmem_dentry_inode(dentry);
		inode_set_ctime_current(inode);
		if (update_mtime)
			__shmem_inode_set_mtime_ctime(inode);
		inode_inc_iversion(inode);
	}
	return error;
}

static void shmem_disallow_eviction(struct shmem_inode_info *info)
{
	atomic_inc(&info->stop_eviction);
}

static void shmem_allow_eviction(struct shmem_inode_info *info)
{
	if (atomic_dec_and_test(&info->stop_eviction))
		wake_up_var(&info->stop_eviction);
}

static void shmem_evict_inode(struct inode *inode)
{
	struct shmem_inode_info *info = __shmem_i(inode);
	size_t freed = 0;

	if (shmem_mapping(__shmem_inode_mapping(inode))) {
		info = __shmem_i(inode);
		shmem_unacct_size(info->flags, inode->i_size);
		inode->i_size = 0;
		mapping_set_exiting(__shmem_inode_mapping(inode));
		shmem_truncate_range(inode, 0, (loff_t)-1);
		shmem_unused_huge_del(inode);
		info = __shmem_i(inode);
		/*
		 * Writeout may still use the inode after swapoff has removed it
		 * from the swaplist, so always wait at least once.
		 */
		do {
			wait_var_event(&info->stop_eviction,
				       !atomic_read(&info->stop_eviction));
			if (list_empty(__shmem_info_swaplist(info)))
				break;
			spin_lock(&shmem_swaplist_lock);
			/* ...but beware of the race if we peeked too early */
			if (!atomic_read(&info->stop_eviction))
				list_del_init(__shmem_info_swaplist(info));
			spin_unlock(&shmem_swaplist_lock);
		} while (!list_empty(__shmem_info_swaplist(info)));
	}

	__shmem_evict_xattrs(inode, &freed);

	shmem_free_inode(__shmem_inode_sb(inode), freed);
	info = __shmem_i(inode);
	if (inode->i_blocks)
		pr_warn("%s: ino=%llu i_blocks=%llu alloced=%lu swapped=%lu nrpages=%lu\n",
			(const char *__null_terminated)__func__,
			inode->i_ino, inode->i_blocks,
			info->alloced, info->swapped, __shmem_inode_mapping(inode)->nrpages);
	clear_inode(inode);
#ifdef CONFIG_TMPFS_QUOTA
	dquot_free_inode(inode);
	dquot_drop(inode);
#endif
}

static unsigned int shmem_find_swap_entries(struct address_space *mapping,
				pgoff_t start, struct folio_batch *fbatch,
				pgoff_t *__safec_counted_by(FOLIO_BATCH_SIZE) indices,
				unsigned int type)
{
	XA_STATE(xas, &mapping->i_pages, start);
#ifdef __SAFE_C__
	void *__single __safec_nullable folio;
#else
	struct folio *folio;
#endif
	swp_entry_t entry;

	rcu_read_lock();
	xas_for_each(&xas, folio, ULONG_MAX) {
		unsigned long bits = __shmem_ptr_bits(folio);

		if (__shmem_xas_retry_bits(&xas, bits))
			continue;

		if (!__shmem_bits_is_value(bits))
			continue;

		entry = __shmem_bits_swp_entry(bits);
		/*
		 * swapin error entries can be found in the mapping. But they're
		 * deliberately ignored here as we've done everything we can do.
		 */
		if (swp_type(entry) != type)
			continue;

		indices[__shmem_folio_batch_count(fbatch)] = xas.xa_index;
		if (!__shmem_folio_batch_add_bits(fbatch, bits))
			break;

		if (need_resched()) {
			xas_pause(&xas);
			cond_resched_rcu();
		}
	}
	rcu_read_unlock();

	return __shmem_folio_batch_count(fbatch);
}

/*
 * Move the swapped pages for an inode to page cache. Returns the count
 * of pages swapped in, or the error in case of failure.
 */
static int shmem_unuse_swap_entries(struct inode *inode,
		struct folio_batch *fbatch,
		pgoff_t *__safec_counted_by(FOLIO_BATCH_SIZE) indices)
{
	int i = 0;
	int ret = 0;
	int error = 0;
	struct address_space *mapping = __shmem_inode_mapping(inode);

	for (i = 0; i < __shmem_folio_batch_count(fbatch); i++) {
		struct __shmem_folio_box fbox = { };
		struct folio *__single __safec_nullable folio;

		__shmem_box_set_fbatch_item(&fbox, fbatch, i);
		error = shmem_swapin_folio(inode, indices[i], &fbox, SGP_CACHE,
					mapping_gfp_mask(__shmem_inode_mapping(inode)), NULL, NULL);
		folio = __shmem_box_folio(&fbox);
		if (error == 0 && folio) {
			folio_unlock(folio);
			folio_put(folio);
			ret++;
		}
		if (error == -ENOMEM)
			break;
		error = 0;
	}
	return error ? error : ret;
}

/*
 * If swap found in inode, free it and move page from swapcache to filecache.
 */
static int shmem_unuse_inode(struct inode *inode, unsigned int type)
{
	struct address_space *mapping = __shmem_inode_mapping(inode);
	pgoff_t start = 0;
	struct folio_batch fbatch;
	pgoff_t indices[FOLIO_BATCH_SIZE];
	int ret = 0;

	do {
		__shmem_folio_batch_init(&fbatch);
		mapping = __shmem_inode_mapping(inode);
		if (!shmem_find_swap_entries(mapping, start, &fbatch,
					     indices, type)) {
			ret = 0;
			break;
		}

		ret = shmem_unuse_swap_entries(inode, &fbatch, indices);
		if (ret < 0)
			break;

		if (__shmem_signal_pending()) {
			ret = -ERESTARTSYS;
			break;
		}
		start = indices[__shmem_folio_batch_count(&fbatch) - 1];
	} while (true);

	return ret;
}

/*
 * Read all the shared memory data that resides in the swap
 * device 'type' back into memory, so the swap device can be
 * unused.
 */
int shmem_unuse(unsigned int type)
{
	struct shmem_inode_info *__safec_nullable info;
#ifdef __SAFE_C__
	struct __shmem_list_cursor cur = { };
#else
	struct shmem_inode_info *next;
#endif
	int error = 0;

#ifdef __SAFE_C__
	if (__shmem_swaplist_empty())
		return 0;

	spin_lock(&shmem_swaplist_lock);
start_over:
	for (__shmem_swaplist_begin(&cur);
	     (info = __shmem_swaplist_cur(&cur)) != NULL;
	     __shmem_swaplist_advance(&cur)) {
		if (!info->swapped) {
			list_del_init(__shmem_info_swaplist(info));
			continue;
		}
		shmem_disallow_eviction(info);
		spin_unlock(&shmem_swaplist_lock);

		error = shmem_unuse_inode(&info->vfs_inode, type);
		cond_resched();

		spin_lock(&shmem_swaplist_lock);
		shmem_allow_eviction(info);
		if (error)
			break;
		if (list_empty(__shmem_info_swaplist(info)))
			goto start_over;
		__shmem_swaplist_refresh_tmp(&cur, !info->swapped);
	}
#else
	if (list_empty(&shmem_swaplist))
		return 0;

	spin_lock(&shmem_swaplist_lock);
start_over:
	list_for_each_entry_safe(info, next, &shmem_swaplist, swaplist) {
		if (!info->swapped) {
			list_del_init(__shmem_info_swaplist(info));
			continue;
		}
		/*
		 * Drop the swaplist mutex while searching the inode for swap;
		 * but before doing so, make sure shmem_evict_inode() will not
		 * remove placeholder inode from swaplist, nor let it be freed
		 * (igrab() would protect from unlink, but not from unmount).
		 */
		shmem_disallow_eviction(info);
		spin_unlock(&shmem_swaplist_lock);

		error = shmem_unuse_inode(&info->vfs_inode, type);
		cond_resched();

		spin_lock(&shmem_swaplist_lock);
		shmem_allow_eviction(info);
		if (error)
			break;
		if (list_empty(__shmem_info_swaplist(info)))
			goto start_over;
		next = list_next_entry(info, swaplist);
		if (!info->swapped)
			list_del_init(__shmem_info_swaplist(info));
	}
#endif
	spin_unlock(&shmem_swaplist_lock);

	return error;
}

/**
 * shmem_writeout - Write the folio to swap
 * @ctx: swap I/O context
 * @folio: The folio to write
 * @folio_list: list to put back folios on split
 *
 * Move the folio from the page cache to the swap cache.
 */
#if defined(__SAFE_C__) && defined(CONFIG_SWAP)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-unsafe"
__unsafe
#endif
int shmem_writeout(struct swap_io_ctx *ctx, struct folio *folio,
		struct list_head *__safec_nullable folio_list)
{
	struct address_space *mapping = __shmem_folio_mapping(folio);
	struct inode *__single inode;
	struct shmem_inode_info *info;
	struct shmem_sb_info *sbinfo;

	if (unlikely(!mapping)) {
		WARN_ON_ONCE(1);
		return 0;
	}
	inode = __shmem_mapping_host(mapping);
	info = __shmem_i(inode);
	unsigned int info_flags = info->flags;
	sbinfo = SHMEM_SB(__shmem_inode_sb(inode));
	pgoff_t index;
	int nr_pages, ret;
	bool split = false;

	if ((info_flags & SHMEM_F_LOCKED) || sbinfo->noswap)
		goto redirty;

	if (!total_swap_pages)
		goto redirty;

	/*
	 * If CONFIG_THP_SWAP is not enabled, the large folio should be
	 * split when swapping.
	 *
	 * And shrinkage of pages beyond i_size does not split swap, so
	 * swapout of a large folio crossing i_size needs to split too
	 * (unless fallocate has been used to preallocate beyond EOF).
	 */
	if (folio_test_large(folio)) {
		index = __shmem_fallocend(inode,
			DIV_ROUND_UP(__shmem_i_size_read(inode), PAGE_SIZE));
		if ((index > __shmem_folio_index(folio) &&
		     index < folio_next_index(folio)) ||
		    !IS_ENABLED(CONFIG_THP_SWAP))
			split = true;
	}

	if (split) {
		int order;

try_split:
		order = folio_order(folio);
		/* Ensure the subpages are still dirty */
		folio_test_set_dirty(folio);
		__unsafe {
			if (split_folio_to_list(folio, folio_list))
				goto redirty;
		}

#ifdef CONFIG_TRANSPARENT_HUGEPAGE
		if (order >= HPAGE_PMD_ORDER) {
			count_memcg_folio_events(folio, THP_SWPOUT_FALLBACK, 1);
			count_vm_event(THP_SWPOUT_FALLBACK);
		}
#endif
		count_mthp_stat(order, MTHP_STAT_SWPOUT_FALLBACK);

		folio_clear_dirty(folio);
	}

	index = __shmem_folio_index(folio);
	nr_pages = folio_nr_pages(folio);

	/*
	 * This is somewhat ridiculous, but without plumbing a SWAP_MAP_FALLOC
	 * value into swapfile.c, the only way we can correctly account for a
	 * fallocated folio arriving here is now to initialize it and write it.
	 *
	 * That's okay for a folio already fallocated earlier, but if we have
	 * not yet completed the fallocation, then (a) we want to keep track
	 * of this folio in case we have to undo it, and (b) it may not be a
	 * good idea to continue anyway, once we're pushing into swap.  So
	 * reactivate the folio, and let shmem_fallocate() quit when too many.
	 */
	if (!folio_test_uptodate(folio)) {
		if (__shmem_has_falloc(inode)) {
	struct shmem_falloc *__single __safec_nullable shmem_falloc;
			spin_lock(&inode->i_lock);
			shmem_falloc = __shmem_get_falloc(inode);
			if (shmem_falloc &&
			    !__shmem_falloc_waitq(shmem_falloc) &&
			    index >= shmem_falloc->start &&
			    index < shmem_falloc->next)
				shmem_falloc->nr_unswapped += nr_pages;
			else
				shmem_falloc = NULL;
			spin_unlock(&inode->i_lock);
			if (shmem_falloc)
				goto redirty;
		}
		folio_zero_range(folio, 0, folio_size(folio));
		flush_dcache_folio(folio);
		folio_mark_uptodate(folio);
	}

	ret = folio_alloc_swap(folio);
	if (!ret) {
		bool first_swapped = shmem_recalc_inode(inode, 0, nr_pages);
		int error;

		/*
		 * Add inode to shmem_unuse()'s list of swapped-out inodes,
		 * if it's not already there.  Do it now before the folio is
		 * removed from page cache, when its pagelock no longer
		 * protects the inode from eviction.  And do it now, after
		 * we've incremented swapped, because shmem_unuse() will
		 * prune a !swapped inode from the swaplist.
		 */
		if (first_swapped) {
			spin_lock(&shmem_swaplist_lock);
			if (list_empty(__shmem_info_swaplist(info)))
				list_add(__shmem_info_swaplist(info), &shmem_swaplist);
			spin_unlock(&shmem_swaplist_lock);
		}

		/*
		 * Once the folio has left the page cache, its lock no longer
		 * keeps the inode from being evicted and freed: hold eviction
		 * off, in case the folio has to be put back below.
		 */
		shmem_disallow_eviction(info);

		folio_dup_swap(folio, NULL);
		shmem_delete_from_page_cache(folio, __shmem_swp_to_radix(__shmem_folio_swap(folio)));

		__shmem_bug_on(folio_mapped(folio));
		error = swap_writeout(ctx, folio);
		if (error != AOP_WRITEPAGE_ACTIVATE) {
			/* folio has been unlocked */
			shmem_allow_eviction(info);
			return error;
		}

		/*
		 * The intention here is to avoid holding on to the swap when
		 * zswap was unable to compress and unable to writeback; but
		 * it will be appropriate if other reactivate cases are added.
		 */
		error = shmem_add_to_page_cache(folio, mapping, index,
				__shmem_swp_to_radix(__shmem_folio_swap(folio)),
				__GFP_HIGH | __GFP_NOMEMALLOC | __GFP_NOWARN);
		/* Swap entry might be erased by racing shmem_free_swap() */
		if (!error) {
			shmem_recalc_inode(inode, 0, -nr_pages);
			folio_put_swap(folio, NULL);
		}
		shmem_allow_eviction(info);

		/*
		 * The swap_cache_del_folio() below could be left for
		 * shrink_folio_list()'s folio_free_swap() to dispose of;
		 * but I'm a little nervous about letting this folio out of
		 * shmem_writeout() in a hybrid half-tmpfs-half-swap state
		 * e.g. folio_mapping(folio) might give an unexpected answer.
		 */
		swap_cache_del_folio(folio);
		goto redirty;
	}
	if (nr_pages > 1 && ret == -E2BIG)
		goto try_split;
redirty:
	folio_mark_dirty(folio);
	return AOP_WRITEPAGE_ACTIVATE;	/* Return with folio locked */
}
#if defined(__SAFE_C__) && defined(CONFIG_SWAP)
#pragma clang diagnostic pop
#endif

int shmem_write_folio(struct folio *folio)
{
	struct swap_io_ctx ctx = {};
	int err;

	err = shmem_writeout(&ctx, folio, NULL);
	swap_write_submit(&ctx);
	return err;
}
EXPORT_SYMBOL_GPL(shmem_write_folio);

#if defined(CONFIG_NUMA) && defined(CONFIG_TMPFS)
static void shmem_show_mpol(struct seq_file *seq,
			    struct mempolicy *__safec_nullable mpol)
{
	char buffer[64];

	if (!mpol || mpol->mode == MPOL_DEFAULT)
		return;		/* show nothing */

	mpol_to_str(buffer, sizeof(buffer), mpol);

	seq_printf(seq, ",mpol=%s", buffer);
}

static struct mempolicy *__safec_nullable shmem_get_sbmpol(struct shmem_sb_info *sbinfo)
{
	struct mempolicy *mpol = NULL;
	if (sbinfo->mpol) {
		raw_spin_lock(&sbinfo->stat_lock);	/* prevent replace/use races */
		mpol = sbinfo->mpol;
		mpol_get(mpol);
		raw_spin_unlock(&sbinfo->stat_lock);
	}
	return mpol;
}
#else /* !CONFIG_NUMA || !CONFIG_TMPFS */
static inline void shmem_show_mpol(struct seq_file *seq,
				   struct mempolicy *__safec_nullable mpol)
{
}
static inline struct mempolicy *__safec_nullable shmem_get_sbmpol(struct shmem_sb_info *sbinfo)
{
	return NULL;
}
#endif /* CONFIG_NUMA && CONFIG_TMPFS */

static struct mempolicy *__safec_nullable shmem_get_pgoff_policy(
			struct shmem_inode_info *info,
			pgoff_t index, unsigned int order, pgoff_t *ilx);

#ifdef __SAFE_C__
__unsafe static __always_inline struct folio *__safec_nullable
__shmem_swap_cluster_ra_wrap(struct shmem_inode_info *info, swp_entry_t swap,
			     gfp_t gfp, struct mempolicy *__safec_nullable mpol,
			     pgoff_t ilx)
{
	return __shmem_swap_cluster_readahead(info, swap, gfp, mpol, ilx);
}
#else
#define __shmem_swap_cluster_ra_wrap __shmem_swap_cluster_readahead
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline struct folio *__safec_nullable
__shmem_swapin_cluster_impl(struct shmem_inode_info *info, swp_entry_t swap,
			    gfp_t gfp, pgoff_t index)
{
	pgoff_t ilx;
	struct mempolicy *mpol = shmem_get_pgoff_policy(info, index, 0, &ilx);
	struct folio *folio =
		__shmem_swap_cluster_readahead(info, swap, gfp, mpol, ilx);

	mpol_cond_put(mpol);
	return folio;
}
#endif

static struct folio *__safec_nullable shmem_swapin_cluster(
			struct shmem_inode_info *info, swp_entry_t swap,
			gfp_t gfp, pgoff_t index)
{
#ifdef __SAFE_C__
	return __shmem_swapin_cluster_impl(info, swap, gfp, index);
#else
	struct mempolicy *mpol;
	pgoff_t ilx;
	struct folio *folio;

	mpol = shmem_get_pgoff_policy(info, index, 0, &ilx);
	folio = __shmem_swap_cluster_ra_wrap(info, swap, gfp, mpol, ilx);
	mpol_cond_put(mpol);

	return folio;
#endif
}

#ifdef CONFIG_TRANSPARENT_HUGEPAGE
bool shmem_hpage_pmd_enabled(void)
{
	if (shmem_huge == SHMEM_HUGE_DENY)
		return false;
	if (test_bit(HPAGE_PMD_ORDER, &huge_shmem_orders_always))
		return true;
	if (test_bit(HPAGE_PMD_ORDER, &huge_shmem_orders_madvise))
		return true;
	if (test_bit(HPAGE_PMD_ORDER, &huge_shmem_orders_within_size))
		return true;
	if (test_bit(HPAGE_PMD_ORDER, &huge_shmem_orders_inherit) &&
	    shmem_huge != SHMEM_HUGE_NEVER)
		return true;

	return false;
}

unsigned long shmem_allowable_huge_orders(struct inode *inode,
				struct vm_area_struct *vma, pgoff_t index,
				loff_t write_end, bool shmem_huge_force)
{
	unsigned long mask = READ_ONCE(huge_shmem_orders_always);
	unsigned long within_size_orders = READ_ONCE(huge_shmem_orders_within_size);
	vm_flags_t vm_flags = vma ? vma->vm_flags : 0;
	unsigned int global_orders;

	if (thp_disabled_by_hw() || (vma && vma_thp_disabled(vma, vm_flags, shmem_huge_force)))
		return 0;

	global_orders = shmem_huge_global_enabled(inode, index, write_end,
						  shmem_huge_force, vma, vm_flags);
	/*
	 * Tmpfs huge pages allocation or forced collapse ignores
	 * sysfs configs.
	 */
	if (!vma || !vma_is_anon_shmem(vma) || shmem_huge_force)
		return global_orders;

	/*
	 * Following the 'deny' semantics of the top level, force the huge
	 * option off from all mounts.
	 */
	if (shmem_huge == SHMEM_HUGE_DENY)
		return 0;

	/*
	 * Only allow inherit orders if the top-level value is 'force', which
	 * means non-PMD sized THP can not override 'huge' mount option now.
	 */
	if (shmem_huge == SHMEM_HUGE_FORCE)
		return READ_ONCE(huge_shmem_orders_inherit);

	/* Allow mTHP that will be fully within i_size. */
	mask |= shmem_get_orders_within_size(inode, within_size_orders, index, 0);

	if (vm_flags & VM_HUGEPAGE)
		mask |= READ_ONCE(huge_shmem_orders_madvise);

	if (global_orders > 0)
		mask |= READ_ONCE(huge_shmem_orders_inherit);

	return THP_ORDERS_ALL_FILE_DEFAULT & mask;
}

static unsigned long shmem_suitable_orders(struct inode *inode,
					   struct vm_fault *__safec_nullable vmf,
					   pgoff_t index,
					   unsigned long orders)
{
	struct address_space *mapping = __shmem_inode_mapping(inode);
	struct vm_area_struct *vma = vmf ? __shmem_vmf_vma(vmf) : NULL;
	pgoff_t aligned_index;
	unsigned long pages;
	int order;

	if (vmf && vma) {
		orders = thp_vma_suitable_orders(vma, vmf->address, orders);
		if (!orders)
			return 0;
	}

	/* Find the highest order that can add into the page cache */
	order = highest_order(orders);
	while (orders) {
		pages = 1UL << order;
		aligned_index = round_down(index, pages);
		/*
		 * Check for conflict before waiting on a huge allocation.
		 * Conflict might be that a huge page has just been allocated
		 * and added to page cache by a racing thread, or that there
		 * is already at least one small page in the huge extent.
		 * Be careful to retry when appropriate, but not forever!
		 * Elsewhere -EEXIST would be the right code, but not here.
		 */
		if (!xa_find(&mapping->i_pages, &aligned_index,
			     aligned_index + pages - 1, XA_PRESENT))
			break;
		order = next_order(&orders, order);
	}

	return orders;
}
#else
static unsigned long shmem_suitable_orders(struct inode *inode,
					   struct vm_fault *__safec_nullable vmf,
					   pgoff_t index,
					   unsigned long orders)
{
	return 0;
}
#endif /* CONFIG_TRANSPARENT_HUGEPAGE */

#ifdef __SAFE_C__
__unsafe static __always_inline struct folio *__safec_nullable
__shmem_folio_alloc_mpol_wrap(struct shmem_inode_info *info, gfp_t gfp,
			      int order, struct mempolicy *__safec_nullable mpol,
			      pgoff_t ilx, int nid)
{
	return __shmem_folio_alloc_mpol(info, gfp, order, mpol, ilx, nid);
}
#else
#define __shmem_folio_alloc_mpol_wrap __shmem_folio_alloc_mpol
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline struct folio *__safec_nullable
__shmem_alloc_folio_impl(gfp_t gfp, int order,
			 struct shmem_inode_info *info, pgoff_t index)
{
	pgoff_t ilx;
	struct mempolicy *mpol = shmem_get_pgoff_policy(info, index, order, &ilx);
	struct folio *folio =
		__shmem_folio_alloc_mpol(info, gfp, order, mpol, ilx, numa_node_id());

	mpol_cond_put(mpol);
	return folio;
}
#endif

static struct folio *__safec_nullable shmem_alloc_folio(gfp_t gfp, int order,
		struct shmem_inode_info *info, pgoff_t index)
{
#ifdef __SAFE_C__
	return __shmem_alloc_folio_impl(gfp, order, info, index);
#else
	struct mempolicy *mpol;
	pgoff_t ilx;
	struct folio *folio;

	mpol = shmem_get_pgoff_policy(info, index, order, &ilx);
	folio = __shmem_folio_alloc_mpol_wrap(info, gfp, order, mpol, ilx, numa_node_id());
	mpol_cond_put(mpol);

	return folio;
#endif
}

#ifdef __SAFE_C__
__unsafe static __always_inline int
__shmem_add_box_folio_to_cache(struct inode *inode,
			       const struct __shmem_folio_box *box,
			       pgoff_t index, void *__safec_nullable expected,
			       gfp_t gfp)
{
	struct address_space *mapping = __shmem_inode_mapping(inode);
	struct folio *__safec_nullable folio = __shmem_box_folio_for_inode(inode, box);

	if (!folio)
		return -ENOMEM;
	return shmem_add_to_page_cache(folio, mapping, index, expected, gfp);
}
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline long
__shmem_recalc_freed_locked(struct inode *inode, long pages)
{
	struct shmem_inode_info *info = __shmem_i(inode);
	struct address_space *mapping = __shmem_inode_mapping(inode);
	long freed;

	spin_lock(&info->lock);
	freed = pages + info->alloced - info->swapped -
		READ_ONCE(mapping->nrpages);
	if (freed > 0)
		info->alloced -= freed;
	spin_unlock(&info->lock);
	return freed;
}
#endif

static struct folio *shmem_alloc_and_add_folio(struct inode *inode, pgoff_t index,
		gfp_t gfp, struct vm_fault *__safec_nullable vmf,
		unsigned long orders)
{
	struct address_space *mapping = __shmem_inode_mapping(inode);
	struct shmem_inode_info *info = __shmem_i(inode);
	struct vm_area_struct *vma = vmf ? __shmem_vmf_vma(vmf) : NULL;
	struct mm_struct *fault_mm = vma ? __shmem_vma_mm(vma) : NULL;
	struct __shmem_folio_box fbox = { };
	unsigned long suitable_orders = 0;
	struct folio *__single __safec_nullable folio = NULL;
	pgoff_t aligned_index;
	long pages = 1;
	int error, order;

	if (!IS_ENABLED(CONFIG_TRANSPARENT_HUGEPAGE))
		orders = 0;

	if (orders > 0) {
		suitable_orders = shmem_suitable_orders(inode, vmf,
							index, orders);

		order = highest_order(suitable_orders);
		while (suitable_orders) {
			pages = 1UL << order;
			aligned_index = round_down(index, pages);
			info = __shmem_i(inode);
			folio = shmem_alloc_folio(gfp, order, info, aligned_index);
			if (folio) {
				index = aligned_index;
				goto allocated;
			}

			if (pages == HPAGE_PMD_NR)
				count_vm_event(THP_FILE_FALLBACK);
			count_mthp_stat(order, MTHP_STAT_SHMEM_FALLBACK);
			order = next_order(&suitable_orders, order);
		}
		return __shmem_err_folio(-ENOMEM);
	} else {
		pages = 1;
		folio = shmem_alloc_folio(gfp, 0, info, index);
	}
	if (!folio)
		return __shmem_err_folio(-ENOMEM);

allocated:
	__folio_set_locked(folio);
	__folio_set_swapbacked(folio);
	__shmem_box_set_folio(&fbox, folio);

	gfp &= GFP_RECLAIM_MASK;
	fault_mm = (vmf && __shmem_vmf_vma(vmf)) ?
		   __shmem_vma_mm(__shmem_vmf_vma(vmf)) : NULL;
	error = mem_cgroup_charge(folio, fault_mm, gfp);
	if (error) {
		mapping = __shmem_inode_mapping(inode);
		if (xa_find(&mapping->i_pages, &index,
				index + pages - 1, XA_PRESENT)) {
			error = -EEXIST;
		} else if (pages > 1) {
			if (pages == HPAGE_PMD_NR) {
				count_vm_event(THP_FILE_FALLBACK);
				count_vm_event(THP_FILE_FALLBACK_CHARGE);
			}
			count_mthp_stat(folio_order(folio), MTHP_STAT_SHMEM_FALLBACK);
			count_mthp_stat(folio_order(folio), MTHP_STAT_SHMEM_FALLBACK_CHARGE);
		}
		goto unlock;
	}

#ifdef __SAFE_C__
	error = __shmem_add_box_folio_to_cache(inode, &fbox, index, NULL, gfp);
#else
	mapping = __shmem_inode_mapping(inode);
	error = shmem_add_to_page_cache(folio, mapping, index, NULL, gfp);
#endif
	if (error)
		goto unlock;

	error = shmem_inode_acct_blocks(inode, pages);
	if (error) {
		struct shmem_sb_info *sbinfo = SHMEM_SB(__shmem_inode_sb(inode));
		long freed;

		/*
		 * Try to reclaim some space by splitting a few
		 * large folios beyond i_size on the filesystem.
		 */
		shmem_unused_huge_shrink(sbinfo, NULL, pages);
		/*
		 * And do a shmem_recalc_inode() to account for freed pages:
		 * except our folio is there in cache, so not quite balanced.
		 */
#ifdef __SAFE_C__
		freed = __shmem_recalc_freed_locked(inode, pages);
#else
		folio = __shmem_box_folio_for_inode(inode, &fbox);
		if (!folio)
			return __shmem_err_folio(-ENOMEM);
		mapping = __shmem_inode_mapping(inode);
		info = __shmem_i(inode);
		spin_lock(&info->lock);
		freed = pages + info->alloced - info->swapped -
			READ_ONCE(mapping->nrpages);
		if (freed > 0)
			info->alloced -= freed;
		spin_unlock(&info->lock);
#endif
		if (freed > 0)
			shmem_inode_unacct_blocks(inode, freed);
		error = shmem_inode_acct_blocks(inode, pages);
		if (error) {
			folio = __shmem_box_folio_for_inode(inode, &fbox);
			if (folio)
				filemap_remove_folio(folio);
			goto unlock;
		}
	}

	shmem_recalc_inode(inode, pages, 0);
#ifdef __SAFE_C__
	folio = __shmem_box_folio_for_inode(inode, &fbox);
	if (!folio)
		return __shmem_err_folio(-ENOMEM);
#endif
	folio_add_lru(folio);
	return folio;

unlock:
	folio = __shmem_box_folio_for_inode(inode, &fbox);
	if (folio) {
		folio_unlock(folio);
		folio_put(folio);
	}
	return __shmem_err_folio(error);
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct folio *
__shmem_swapin_sync_wrap(struct inode *inode, swp_entry_t entry, gfp_t gfp,
			 unsigned long orders, struct vm_fault *__safec_nullable vmf,
			 struct mempolicy *__safec_nullable mpol, pgoff_t ilx)
{
	return __shmem_swapin_sync(inode, entry, gfp, orders, vmf, mpol, ilx);
}
#else
#define __shmem_swapin_sync_wrap __shmem_swapin_sync
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline struct folio *
__shmem_swapin_sync_impl(struct inode *inode, swp_entry_t entry, gfp_t gfp,
			 unsigned long orders, struct vm_fault *__safec_nullable vmf,
			 pgoff_t index, int order)
{
	pgoff_t ilx;
	struct mempolicy *mpol = shmem_get_pgoff_policy(__shmem_i(inode), index,
							order, &ilx);
	struct folio *folio = __shmem_swapin_sync(inode, entry, gfp, orders,
						  vmf, mpol, ilx);

	mpol_cond_put(mpol);
	return folio;
}
#endif

static struct folio *__safec_nullable shmem_swap_alloc_folio(struct inode *inode,
		struct vm_fault *__safec_nullable vmf, pgoff_t index,
		swp_entry_t entry, int order, gfp_t gfp)
{
	pgoff_t ilx;
	struct folio *folio;
	struct mempolicy *mpol;
	struct shmem_inode_info *info = __shmem_i(inode);

	if ((vmf && unlikely(userfaultfd_armed(__shmem_vmf_vma(vmf)))) ||
	     !zswap_never_enabled())
		order = 0;

again:
#ifdef __SAFE_C__
	folio = __shmem_swapin_sync_impl(inode, entry, gfp, BIT(order), vmf,
					 index, order);
#else
	mpol = shmem_get_pgoff_policy(info, index, order, &ilx);
	folio = __shmem_swapin_sync_wrap(inode, entry, gfp, BIT(order), vmf, mpol, ilx);
	mpol_cond_put(mpol);
#endif

	if (!IS_ERR(folio))
		return folio;

	if (order) {
		order = 0;
		goto again;
	}

	return folio;
}

/*
 * When a page is moved from swapcache to shmem filecache (either by the
 * usual swapin of shmem_get_folio_gfp(), or by the less common swapoff of
 * shmem_unuse_inode()), it may have been read in earlier from swap, in
 * ignorance of the mapping it belongs to.  If that mapping has special
 * constraints (like the gma500 GEM driver, which requires RAM below 4GB),
 * we may need to copy to a suitable page before moving to filecache.
 *
 * In a future release, this may well be extended to respect cpuset and
 * NUMA mempolicy, and applied also to anonymous pages in do_swap_page();
 * but for now it is a simple matter of zone.
 */
static bool shmem_should_replace_folio(struct folio *folio, gfp_t gfp)
{
	return folio_zonenum(folio) > gfp_zone(gfp);
}

static int shmem_replace_folio(struct __shmem_folio_box *fbox, gfp_t gfp,
				struct shmem_inode_info *info, pgoff_t index,
				struct vm_area_struct *__safec_nullable vma)
{
	struct __shmem_ci_box cbox = { };
	struct folio *new, *old = __shmem_box_folio_nonnull(fbox);
	swp_entry_t entry = __shmem_folio_swap(old);
	int nr_pages = folio_nr_pages(old);
	int error = 0;

	/*
	 * We have arrived here because our zones are constrained, so don't
	 * limit chance of success by further cpuset and node constraints.
	 */
	gfp &= ~GFP_CONSTRAINT_MASK;
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	if (nr_pages > 1) {
		gfp_t huge_gfp = vma_thp_gfp_mask(vma);

		gfp = thp_shmem_limit_gfp_mask(huge_gfp, gfp);
	}
#endif

	new = shmem_alloc_folio(gfp, folio_order(old), info, index);
	if (!new)
		return -ENOMEM;

	folio_ref_add(new, nr_pages);
	folio_copy(new, old);
	flush_dcache_folio(new);

	__folio_set_locked(new);
	__folio_set_swapbacked(new);
	folio_mark_uptodate(new);
	__shmem_folio_set_swap(new, entry);
	folio_set_swapcache(new);

	__shmem_swap_cluster_lock(old, &cbox);
	__shmem_swap_cache_replace_boxed(&cbox, old, new);
	mem_cgroup_replace_folio(old, new);
	shmem_update_stats(new, nr_pages);
	shmem_update_stats(old, -nr_pages);
	__shmem_swap_cluster_unlock(&cbox);

	folio_add_lru(new);

	folio_clear_swapcache(old);
	__shmem_folio_clear_private(old);

	folio_unlock(old);
	/*
	 * The old folio are removed from swap cache, drop the 'nr_pages'
	 * reference, as well as one temporary reference getting from swap
	 * cache.
	 */
	folio_put_refs(old, nr_pages + 1);
	__shmem_box_set_folio(fbox, new);
	return error;
}

static void shmem_set_folio_swapin_error(struct inode *inode, pgoff_t index,
					 struct folio *folio, swp_entry_t swap)
{
	struct address_space *mapping = __shmem_inode_mapping(inode);
	swp_entry_t swapin_error;
	void *__single __safec_nullable old;
	int nr_pages;

	swapin_error = make_poisoned_swp_entry();
	old = xa_cmpxchg_irq(&mapping->i_pages, index,
			     __shmem_swp_to_radix(swap),
			     __shmem_swp_to_radix(swapin_error), 0);
	if (old != __shmem_swp_to_radix(swap))
		return;

	nr_pages = folio_nr_pages(folio);
	folio_wait_writeback(folio);
	folio_put_swap(folio, NULL);
	swap_cache_del_folio(folio);
	/*
	 * Let shmem_recalc_inode() reduce alloced and release the block charge
	 * for the freed swap pages.
	 */
	shmem_recalc_inode(inode, 0, -nr_pages);
}

static int shmem_split_large_entry(struct inode *inode, pgoff_t index,
				   swp_entry_t swap, gfp_t gfp)
{
	struct address_space *mapping = __shmem_inode_mapping(inode);
	XA_STATE_ORDER(xas, &mapping->i_pages, index, 0);
	int split_order = 0;
	int i;

	/* Convert user data gfp flags to xarray node gfp flags */
	gfp &= GFP_RECLAIM_MASK;

	for (;;) {
		void *__single __safec_nullable old = NULL;
		unsigned long old_bits;
		int cur_order;
		pgoff_t swap_index;

		xas_lock_irq(&xas);
		old = xas_load(&xas);
		if (!old || !xa_is_value(old) || __shmem_swp_to_radix(swap) != old) {
			xas_set_err(&xas, -EEXIST);
			goto unlock;
		}
		old_bits = __shmem_ptr_bits(old);

		cur_order = xas_get_order(&xas);
		if (!cur_order)
			goto unlock;

		/* Try to split large swap entry in pagecache */
		swap_index = round_down(index, 1 << cur_order);
		split_order = xas_try_split_min_order(cur_order);

		while (cur_order > 0) {
			pgoff_t aligned_index =
				round_down(index, 1 << cur_order);
			pgoff_t swap_offset = aligned_index - swap_index;

			xas_set_order(&xas, index, split_order);
			__shmem_xas_try_split_bits(&xas, old_bits, cur_order);
			if (xas_error(&xas))
				goto unlock;

			/*
			 * Re-set the swap entry after splitting, and the swap
			 * offset of the original large entry must be continuous.
			 */
			for (i = 0; i < 1 << cur_order;
			     i += (1 << split_order)) {
				swp_entry_t tmp;

				tmp = swp_entry(swp_type(swap),
						swp_offset(swap) + swap_offset +
							i);
				__xa_store(&mapping->i_pages, aligned_index + i,
					   __shmem_swp_to_radix(tmp), 0);
			}
			cur_order = split_order;
			split_order = xas_try_split_min_order(split_order);
		}

unlock:
		xas_unlock_irq(&xas);

		if (!xas_nomem(&xas, gfp))
			break;
	}

	if (xas_error(&xas))
		return xas_error(&xas);

	return 0;
}

/*
 * Swap in the folio pointed to by *foliop.
 * Caller has to make sure that *foliop contains a valid swapped folio.
 * Returns 0 and the folio in foliop if success. On failure, returns the
 * error code and NULL in *foliop.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline void
__shmem_set_box_folio_swapin_error(struct inode *inode, pgoff_t index,
				   const struct __shmem_folio_box *box,
				   swp_entry_t swap)
{
	struct folio *__safec_nullable folio = __shmem_box_folio_for_inode(inode, box);

	if (folio)
		shmem_set_folio_swapin_error(inode, index, folio, swap);
}
#endif

static int shmem_swapin_folio(struct inode *inode, pgoff_t index,
			     struct __shmem_folio_box *fbox,
			     enum sgp_type sgp, gfp_t gfp,
			     struct vm_fault *__safec_nullable vmf,
			     vm_fault_t *__safec_nullable fault_type)
{
	struct address_space *mapping = __shmem_inode_mapping(inode);
	struct vm_area_struct *vma = vmf ? __shmem_vmf_vma(vmf) : NULL;
	struct mm_struct *fault_mm = vma ? __shmem_vma_mm(vma) : NULL;
	struct shmem_inode_info *info = __shmem_i(inode);
	swp_entry_t swap;
	softleaf_t index_entry;
	struct __shmem_si_box si_box = { };
	struct __shmem_folio_box swap_fbox = { };
	struct __shmem_folio_box repl_box = { };
	bool si_ok;
	struct folio *folio = NULL;
	int error, nr_pages, order;
	pgoff_t offset;

	if (!__shmem_box_has_swap_entry(fbox))
		return -EINVAL;
	index_entry = __shmem_box_swp_entry(fbox);
	swap = index_entry;
	__shmem_box_set_folio(fbox, NULL);

	if (softleaf_is_poison_marker(index_entry))
		return -EIO;

	si_ok = __shmem_get_swap_device(&si_box, index_entry);
	mapping = __shmem_inode_mapping(inode);
	order = shmem_confirm_swap(mapping, index, index_entry);
	if (!si_ok) {
		if (order < 0)
			return -EEXIST;
		else
			return -EINVAL;
	}
	if (unlikely(order < 0)) {
		__shmem_put_swap_device(&si_box);
		return -EEXIST;
	}

	/* index may point to the middle of a large entry, get the sub entry */
	if (order) {
		offset = index - round_down(index, 1 << order);
		swap = swp_entry(swp_type(swap), swp_offset(swap) + offset);
	}

	/* Look it up and read it in.. */
	folio = __shmem_swap_cache_get_folio(inode, swap);
	if (!folio) {
		if (__shmem_si_is_synchronous(&si_box)) {
			/* Direct swapin skipping swap cache & readahead */
			folio = shmem_swap_alloc_folio(inode, vmf, index,
						       swap, order, gfp);
		} else {
			/* Cached swapin only supports order 0 folio */
			info = __shmem_i(inode);
			folio = shmem_swapin_cluster(info, swap, gfp, index);
		}
		if (!folio || IS_ERR(folio)) {
			if (folio && IS_ERR(folio))
				error = PTR_ERR(folio);
			else
				error = -ENOMEM;
			folio = NULL;
			/* Make sure to validate the original value. */
			swap = index_entry;
			goto failed;
		}
		if (fault_type) {
			*fault_type |= VM_FAULT_MAJOR;
			count_vm_event(PGMAJFAULT);
			if (vmf) {
				struct vm_area_struct *vma_cur = __shmem_vmf_vma(vmf);

				count_memcg_event_mm(__shmem_vma_mm(vma_cur), PGMAJFAULT);
			}
		}
	} else {
		swap_update_readahead(folio, NULL, 0);
	}

	nr_pages = folio_nr_pages(folio);
	__shmem_box_set_folio(&swap_fbox, folio);
	if (order > folio_order(folio)) {
		/*
		 * Swapin may get smaller folios due to various reasons:
		 * It may fallback to order 0 due to memory pressure or race,
		 * swap readahead may swap in order 0 folios into swapcache
		 * asynchronously, while the shmem mapping can still stores
		 * large swap entries. In such cases, we should split the
		 * large swap entry to prevent possible data corruption.
		 */
		error = shmem_split_large_entry(inode, index, index_entry, gfp);
		if (error) {
			folio = __shmem_box_folio_nonnull(&swap_fbox);
			goto failed_nolock;
		}
	}
	folio = __shmem_box_folio_nonnull(&swap_fbox);

	/*
	 * If the folio is large, round down swap and index by folio size.
	 * No matter what race occurs, the swap layer ensures we either get
	 * a valid folio that has its swap entry aligned by size, or a
	 * temporarily invalid one which we'll abort very soon and retry.
	 *
	 * shmem_add_to_page_cache ensures the whole range contains expected
	 * entries and prevents any corruption, so any race split is fine
	 * too, it will succeed as long as the entries are still there.
	 */
	if (nr_pages > 1) {
		swap.val = round_down(swap.val, nr_pages);
		index = round_down(index, nr_pages);
	}

	/*
	 * We have to do this with the folio locked to prevent races.
	 * The shmem_confirm_swap below only checks if the first swap
	 * entry matches the folio, that's enough to ensure the folio
	 * is not used outside of shmem, as shmem swap entries
	 * and swap cache folios are never partially freed.
	 */
	folio_lock(folio);
	if (!folio_matches_swap_entry(folio, swap)) {
		error = -EEXIST;
		goto unlock;
	}
	mapping = __shmem_inode_mapping(inode);
	mapping = __shmem_inode_mapping(inode);
	if (shmem_confirm_swap(mapping, index, swap) < 0) {
		error = -EEXIST;
		goto failed;
	}
	if (!folio_test_uptodate(folio)) {
		error = -EIO;
		goto failed;
	}
	folio_wait_writeback(folio);

	/*
	 * Some architectures may have to restore extra metadata to the
	 * folio after reading from swap.
	 */
	arch_swap_restore(folio_swap(swap, folio), folio);

	{
		__shmem_box_set_folio(&repl_box, folio);
		if (shmem_should_replace_folio(folio, gfp)) {
			info = __shmem_i(inode);
			vma = vmf ? __shmem_vmf_vma(vmf) : NULL;
			error = shmem_replace_folio(&repl_box, gfp, info, index, vma);
			folio = __shmem_box_folio_for_inode(inode, &repl_box);
			__shmem_box_set_folio(&swap_fbox, folio);
			if (error || !folio)
				goto failed;
		}
		folio = __shmem_box_folio_for_inode(inode, &repl_box);
		if (!folio) {
			error = -ENOMEM;
			goto failed;
		}
		__shmem_box_set_folio(&swap_fbox, folio);
	}

#ifdef __SAFE_C__
	error = __shmem_add_box_folio_to_cache(inode, &repl_box, index,
					       __shmem_swp_to_radix(swap), gfp);
	folio = __shmem_box_folio_for_inode(inode, &repl_box);
	if (!folio) {
		error = -ENOMEM;
		goto failed;
	}
#else
	error = shmem_add_to_page_cache(folio, mapping, index,
					__shmem_swp_to_radix(swap), gfp);
#endif
	if (error)
		goto failed;

	shmem_recalc_inode(inode, 0, -nr_pages);

#ifdef __SAFE_C__
	folio = __shmem_box_folio_for_inode(inode, &repl_box);
	if (!folio) {
		error = -ENOMEM;
		goto failed;
	}
#endif
	if (sgp == SGP_WRITE)
		folio_mark_accessed(folio);

	folio_put_swap(folio, NULL);
	swap_cache_del_folio(folio);
	folio_mark_dirty(folio);
	__shmem_put_swap_device(&si_box);

	__shmem_box_set_folio(fbox, folio);
	return 0;
failed:
	mapping = __shmem_inode_mapping(inode);
	if (shmem_confirm_swap(mapping, index, swap) < 0)
		error = -EEXIST;
#ifdef __SAFE_C__
	if (error == -EIO)
		__shmem_set_box_folio_swapin_error(inode, index, &repl_box, swap);
	folio = __shmem_box_folio_for_inode(inode, &repl_box);
#else
	folio = __shmem_box_folio_for_inode(inode, &repl_box);
	if (error == -EIO && folio)
		shmem_set_folio_swapin_error(inode, index, folio, swap);
#endif
	/*
	 * A large folio that does not fit the mapping, e.g. because its swap
	 * entries were freed and reused, would be found again on every retry.
	 * Drop it from the swap cache so the retry can swap in a fitting one.
	 * A failed swap write sets dirty and then ends writeback without the
	 * folio lock, so test writeback before dirty.
	 */
	if (error == -EEXIST && folio && folio_test_large(folio) &&
	    !folio_test_anon(folio) && !folio_test_writeback(folio) &&
	    !folio_test_dirty(folio))
		swap_cache_del_folio(folio);
unlock:
	folio = __shmem_box_folio_for_inode(inode, &swap_fbox);
	if (folio)
		folio_unlock(folio);
failed_nolock:
	folio = __shmem_box_folio(fbox);
	if (folio)
		folio_put(folio);
	__shmem_put_swap_device(&si_box);

	return error;
}

/*
 * shmem_get_folio_gfp - find page in cache, or get from swap, or allocate
 *
 * If we allocate a new one we do not mark it dirty. That's up to the
 * vm. If we swap it in we mark it dirty since we also free the swap
 * entry since a page cannot live in both the swap and page cache.
 *
 * vmf and fault_type are only supplied by shmem_fault: otherwise they are NULL.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline void
__shmem_unused_huge_add_folio(struct folio *folio, gfp_t gfp)
{
	shmem_unused_huge_add(__shmem_mapping_host(__shmem_folio_mapping(folio)),
			      folio, gfp);
}
#endif

static int shmem_get_folio_gfp(struct inode *inode, pgoff_t index,
		loff_t write_end,
		struct __shmem_folio_box *fbox,
		enum sgp_type sgp, gfp_t gfp,
		struct vm_fault *__safec_nullable vmf,
		vm_fault_t *__safec_nullable fault_type)
{
	struct vm_area_struct *vma = vmf ? __shmem_vmf_vma(vmf) : NULL;
#ifdef __SAFE_C__
	void *__single __safec_nullable entry;
	struct folio *__single __safec_nullable folio = NULL;
#else
	struct folio *folio;
#endif
	int error;
	bool alloced;
	unsigned long orders = 0;

	if (WARN_ON_ONCE(!shmem_mapping(__shmem_inode_mapping(inode))))
		return -EINVAL;

	if (index > (MAX_LFS_FILESIZE >> PAGE_SHIFT))
		return -EFBIG;
repeat:
	if (sgp <= SGP_CACHE &&
	    ((loff_t)index << PAGE_SHIFT) >= __shmem_i_size_read(inode))
		return -EINVAL;

	alloced = false;

#ifdef __SAFE_C__
	entry = filemap_get_entry(__shmem_inode_mapping(inode), index);
	vma = vmf ? __shmem_vmf_vma(vmf) : NULL;
	if (entry && vma && userfaultfd_minor(vma)) {
		if (!xa_is_value(entry))
			__shmem_folio_put_raw(entry);
		{
			vm_fault_t uf_ret = handle_userfault(vmf, VM_UFFD_MINOR);
			if (fault_type)
				*fault_type = uf_ret;
		}
		return 0;
	}
	folio = __shmem_entry_to_folio(entry);
	if (entry && xa_is_value(entry)) {
		__shmem_box_set_raw(fbox, entry);
#else
	folio = filemap_get_entry(__shmem_inode_mapping(inode), index);
	if (folio && vma && userfaultfd_minor(vma)) {
		if (!xa_is_value(folio))
			folio_put(folio);
		*fault_type = handle_userfault(vmf, VM_UFFD_MINOR);
		return 0;
	}

	if (xa_is_value(folio)) {
		__shmem_box_set_folio(fbox, folio);
#endif
		error = shmem_swapin_folio(inode, index, fbox,
					   sgp, gfp, vmf, fault_type);
		if (error == -EEXIST)
			goto repeat;

		return error;
	}

	if (folio) {
		folio_lock(folio);

		/* Has the folio been truncated or swapped out? */
#ifdef __SAFE_C__
		if (unlikely(!__shmem_folio_matches_inode(folio, inode))) {
#else
		if (unlikely(__shmem_folio_mapping(folio) != __shmem_inode_mapping(inode))) {
#endif
			folio_unlock(folio);
			folio_put(folio);
			goto repeat;
		}
		if (sgp == SGP_WRITE)
			folio_mark_accessed(folio);
		if (folio_test_uptodate(folio))
			goto out;
		/* fallocated folio */
		if (sgp != SGP_READ)
			goto clear;
		folio_unlock(folio);
		folio_put(folio);
	}

	/*
	 * SGP_READ: succeed on hole, with NULL folio, letting caller zero.
	 * SGP_NOALLOC: fail on hole, with NULL folio, letting caller fail.
	 */
	__shmem_box_set_folio(fbox, NULL);
	if (sgp == SGP_READ)
		return 0;
	if (sgp == SGP_NOALLOC)
		return -ENOENT;

	/*
	 * Fast cache lookup and swap lookup did not find it: allocate.
	 */

	if (vma && userfaultfd_missing(vma)) {
		vm_fault_t uf_ret = handle_userfault(vmf, VM_UFFD_MISSING);
		if (fault_type)
			*fault_type = uf_ret;
		return 0;
	}

	/* Find hugepage orders that are allowed for anonymous shmem and tmpfs. */
	orders = shmem_allowable_huge_orders(inode, vma, index, write_end, false);
	if (orders > 0) {
		gfp_t huge_gfp;
		struct folio *__single hfolio;

		huge_gfp = vma_thp_gfp_mask(vma);
		huge_gfp = thp_shmem_limit_gfp_mask(huge_gfp, gfp);
		hfolio = shmem_alloc_and_add_folio(inode, index, huge_gfp,
				vmf, orders);
		if (!IS_ERR(hfolio)) {
			if (folio_test_pmd_mappable(hfolio))
				count_vm_event(THP_FILE_ALLOC);
			count_mthp_stat(folio_order(hfolio), MTHP_STAT_SHMEM_ALLOC);
			folio = hfolio;
			goto alloced;
		}
		if (PTR_ERR(hfolio) == -EEXIST)
			goto repeat;
	}

	folio = shmem_alloc_and_add_folio(inode, index, gfp, vmf, 0);
	if (IS_ERR(folio)) {
		error = PTR_ERR(folio);
		if (error == -EEXIST)
			goto repeat;
		folio = NULL;
		goto unlock;
	}

alloced:
	alloced = true;
	if (unlikely(!folio))
		return -ENOMEM;

	if (sgp == SGP_WRITE)
		folio_set_referenced(folio);
	/*
	 * Let SGP_FALLOC use the SGP_WRITE optimization on a new folio.
	 */
	if (sgp == SGP_FALLOC)
		sgp = SGP_WRITE;
clear:
	if (unlikely(!folio))
		return -ENOMEM;
	/*
	 * Let SGP_WRITE caller clear ends if write does not fill folio;
	 * but SGP_FALLOC on a folio fallocated earlier must initialize
	 * it now, lest undo on failure cancel our earlier guarantee.
	 */
	if (sgp != SGP_WRITE && !folio_test_uptodate(folio)) {
		long i, n = folio_nr_pages(folio);

		for (i = 0; i < n; i++)
			clear_highpage(__shmem_folio_page(folio, i));
		flush_dcache_folio(folio);
		folio_mark_uptodate(folio);
	}

	/* Perhaps the file has been truncated since we checked */
	if (sgp <= SGP_CACHE &&
	    ((loff_t)index << PAGE_SHIFT) >= __shmem_i_size_read(inode)) {
		error = -EINVAL;
		goto unlock;
	}

	/*
	 * Queue the inode on the shrink list only after all checks that might
	 * remove the folio have passed. Otherwise the inode could be left on
	 * the shrinker list with a stale folio.
	 */
	if (alloced && folio_test_large(folio) &&
	    DIV_ROUND_UP(__shmem_i_size_read(inode), PAGE_SIZE) < folio_next_index(folio)) {
		/*
		 * Part of the large folio is beyond i_size: subject
		 * to shrink under memory pressure.
		 */
#ifdef __SAFE_C__
		__shmem_unused_huge_add_folio(folio, gfp);
#else
		shmem_unused_huge_add(inode, folio, gfp);
#endif
	}
out:
	__shmem_box_set_folio(fbox, folio);
	return 0;

	/*
	 * Error recovery.
	 */
unlock:
	if (alloced)
		if (folio)
			filemap_remove_folio(folio);
	if (folio) {
		folio_unlock(folio);
		folio_put(folio);
	}
	shmem_recalc_inode(inode, 0, 0);
	return error;
}

/**
 * shmem_get_folio - find, and lock a shmem folio.
 * @inode:	inode to search
 * @index:	the page index.
 * @write_end:	end of a write, could extend inode size
 * @foliop:	pointer to the folio if found
 * @sgp:	SGP_* flags to control behavior
 *
 * Looks up the page cache entry at @inode & @index.  If a folio is
 * present, it is returned locked with an increased refcount.
 *
 * If the caller modifies data in the folio, it must call folio_mark_dirty()
 * before unlocking the folio to ensure that the folio is not reclaimed.
 * There is no need to reserve space before calling folio_mark_dirty().
 *
 * When no folio is found, the behavior depends on @sgp:
 *  - for SGP_READ, *@foliop is %NULL and 0 is returned
 *  - for SGP_NOALLOC, *@foliop is %NULL and -ENOENT is returned
 *  - for all other flags a new folio is allocated, inserted into the
 *    page cache and returned locked in @foliop.
 *
 * Context: May sleep.
 * Return: 0 if successful, else a negative error code.
 */
int shmem_get_folio(struct inode *inode, pgoff_t index, loff_t write_end,
		    struct folio *_Unchecked *foliop, enum sgp_type sgp)
{
	struct __shmem_folio_box fbox = { };
	int err;

	err = shmem_get_folio_gfp(inode, index, write_end, &fbox, sgp,
				  mapping_gfp_mask(__shmem_inode_mapping(inode)), NULL, NULL);
	__shmem_store_folio_slot(foliop, &fbox);
	return err;
}
EXPORT_SYMBOL_GPL(shmem_get_folio);

/*
 * This is like autoremove_wake_function, but it removes the wait queue
 * entry unconditionally - even if something else had already woken the
 * target.
 */
static int synchronous_wake_function(wait_queue_entry_t *wait,
			unsigned int mode, int sync, void *key)
{
	int ret = default_wake_function(wait, mode, sync, key);
	list_del_init(&wait->entry);
	return ret;
}

/*
 * Trinity finds that probing a hole which tmpfs is punching can
 * prevent the hole-punch from ever completing: which in turn
 * locks writers out with its hold on i_rwsem.  So refrain from
 * faulting pages into the hole while it's being punched.  Although
 * shmem_undo_range() does remove the additions, it may be unable to
 * keep up, as each new page needs its own unmap_mapping_range() call,
 * and the i_mmap tree grows ever slower to scan if new vmas are added.
 *
 * It does not matter if we sometimes reach this check just before the
 * hole-punch begins, so that one fault then races with the punch:
 * we just need to make racing faults a rare case.
 *
 * The implementation below would be much simpler if we just used a
 * standard mutex or completion: but we cannot take i_rwsem in fault,
 * and bloating every shmem inode for this unlikely case would be sad.
 */
static vm_fault_t shmem_falloc_wait(struct vm_fault *vmf, struct inode *inode)
{
	struct shmem_falloc *__single __safec_nullable shmem_falloc;
	struct file *fpin = NULL;
	vm_fault_t ret = 0;

	spin_lock(&inode->i_lock);
	shmem_falloc = __shmem_get_falloc(inode);
	if (shmem_falloc &&
	    __shmem_falloc_waitq(shmem_falloc) &&
	    vmf->pgoff >= shmem_falloc->start &&
	    vmf->pgoff < shmem_falloc->next) {
		wait_queue_head_t *__safec_nullable shmem_falloc_waitq;
		wait_queue_entry_t shmem_fault_wait;

		__shmem_init_wait_func(&shmem_fault_wait, synchronous_wake_function);

		ret = VM_FAULT_NOPAGE;
		fpin = maybe_unlock_mmap_for_io(vmf, NULL);
		shmem_falloc_waitq = __shmem_falloc_waitq(shmem_falloc);
		if (shmem_falloc_waitq)
			prepare_to_wait(shmem_falloc_waitq, &shmem_fault_wait,
					TASK_UNINTERRUPTIBLE);
		spin_unlock(&inode->i_lock);
		schedule();

		/*
		 * shmem_falloc_waitq points into the shmem_fallocate()
		 * stack of the hole-punching task: shmem_falloc_waitq
		 * is usually invalid by the time we reach here, but
		 * finish_wait() does not dereference it in that case;
		 * though i_lock needed lest racing with wake_up_all().
		 */
		spin_lock(&inode->i_lock);
		if (shmem_falloc_waitq)
			finish_wait(shmem_falloc_waitq, &shmem_fault_wait);
	}
	spin_unlock(&inode->i_lock);
	if (fpin) {
		fput(fpin);
		ret = VM_FAULT_RETRY;
	}
	return ret;
}

#ifdef __SAFE_C__
__unsafe static __always_inline vm_fault_t
__shmem_falloc_wait_wrap(struct vm_fault *vmf)
{
	return shmem_falloc_wait(vmf, __shmem_file_inode(__shmem_vmf_file(vmf)));
}
#else
#define __shmem_falloc_wait_wrap(vmf) \
	shmem_falloc_wait((vmf), __shmem_file_inode(__shmem_vmf_file(vmf)))
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline int
__shmem_fault_get_folio(struct vm_fault *vmf, struct __shmem_folio_box *fbox,
			gfp_t gfp, vm_fault_t *retp)
{
	struct file *f_cur = __shmem_vmf_file(vmf);

	if (!f_cur)
		return -EINVAL;
	return shmem_get_folio_gfp(__shmem_file_inode(f_cur), vmf->pgoff, 0,
				   fbox, SGP_CACHE, gfp, vmf, retp);
}
#endif

static vm_fault_t shmem_fault(struct vm_fault *vmf)
{
	struct file *__safec_nullable file = __shmem_vmf_file(vmf);
	struct inode *__single inode;
	gfp_t gfp;
	struct __shmem_folio_box fbox = { };
	struct folio *__single __safec_nullable folio = NULL;
	vm_fault_t ret = 0;
	int err;

	if (unlikely(!file)) {
		WARN_ON_ONCE(1);
		return VM_FAULT_SIGBUS;
	}

	inode = __shmem_file_inode(file);
	gfp = mapping_gfp_mask(__shmem_inode_mapping(inode));

	/*
	 * Trinity finds that probing a hole which tmpfs is punching can
	 * prevent the hole-punch from ever completing: noted in i_private.
	 */
	if (unlikely(__shmem_has_falloc(inode))) {
		ret = __shmem_falloc_wait_wrap(vmf);
		if (ret)
			return ret;
	}

	WARN_ON_ONCE(__shmem_vmf_page(vmf) != NULL);
#ifdef __SAFE_C__
	err = __shmem_fault_get_folio(vmf, &fbox, gfp, &ret);
#else
	file = __shmem_vmf_file(vmf);
	if (unlikely(!file))
		return VM_FAULT_SIGBUS;
	inode = __shmem_file_inode(file);
	err = shmem_get_folio_gfp(inode, vmf->pgoff, 0, &fbox, SGP_CACHE,
				  gfp, vmf, &ret);
#endif
	if (err)
		return vmf_error(err);
	folio = __shmem_box_folio(&fbox);
	if (folio) {
		__shmem_set_vmf_page(vmf, folio_file_page(folio, vmf->pgoff));
		ret |= VM_FAULT_LOCKED;
	}
	return ret;
}

unsigned long shmem_get_unmapped_area(struct file *__safec_nullable file,
				      unsigned long uaddr, unsigned long len,
				      unsigned long pgoff, unsigned long flags)
{
	unsigned long addr;
	unsigned long offset;
	unsigned long inflated_len;
	unsigned long inflated_addr;
	unsigned long inflated_offset;
	unsigned long hpage_size;

	if (len > __shmem_task_size())
		return -ENOMEM;

	addr = mm_get_unmapped_area(file, uaddr, len, pgoff, flags);

	if (!IS_ENABLED(CONFIG_TRANSPARENT_HUGEPAGE))
		return addr;
	if (IS_ERR_VALUE(addr))
		return addr;
	if (addr & ~PAGE_MASK)
		return addr;
	if (addr > __shmem_task_size() - len)
		return addr;

	if (shmem_huge == SHMEM_HUGE_DENY)
		return addr;
	if (flags & MAP_FIXED)
		return addr;
	/*
	 * Our priority is to support MAP_SHARED mapped hugely;
	 * and support MAP_PRIVATE mapped hugely too, until it is COWed.
	 * But if caller specified an address hint and we allocated area there
	 * successfully, respect that as before.
	 */
	if (uaddr == addr)
		return addr;

	hpage_size = HPAGE_PMD_SIZE;
	if (shmem_huge != SHMEM_HUGE_FORCE) {
		struct super_block *sb;
		unsigned long __maybe_unused hpage_orders;
		int order = 0;

		if (file) {
			VM_BUG_ON(file->f_op != &shmem_file_operations);
			sb = __shmem_file_inode(file)->i_sb;
		} else {
			/*
			 * Called directly from mm/mmap.c, or mm/char-mem.c
			 * for "/dev/zero", to create a shared anonymous object.
			 */
			if (IS_ERR(__shmem_mnt()))
				return addr;
			sb = __shmem_mnt_sb(__shmem_mnt_nonnull());

			/*
			 * Find the highest mTHP order used for anonymous shmem to
			 * provide a suitable alignment address.
			 */
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
			hpage_orders = READ_ONCE(huge_shmem_orders_always);
			hpage_orders |= READ_ONCE(huge_shmem_orders_within_size);
			hpage_orders |= READ_ONCE(huge_shmem_orders_madvise);
			if (SHMEM_SB(sb)->huge != SHMEM_HUGE_NEVER)
				hpage_orders |= READ_ONCE(huge_shmem_orders_inherit);

			if (hpage_orders > 0) {
				order = highest_order(hpage_orders);
				hpage_size = PAGE_SIZE << order;
			}
#endif
		}
		if (SHMEM_SB(sb)->huge == SHMEM_HUGE_NEVER && !order)
			return addr;
	}

	if (len < hpage_size)
		return addr;

	offset = (pgoff << PAGE_SHIFT) & (hpage_size - 1);
	if (offset && offset + len < 2 * hpage_size)
		return addr;
	if ((addr & (hpage_size - 1)) == offset)
		return addr;

	inflated_len = len + hpage_size - PAGE_SIZE;
	if (inflated_len > __shmem_task_size())
		return addr;
	if (inflated_len < len)
		return addr;

	inflated_addr = mm_get_unmapped_area(NULL, uaddr, inflated_len, 0, flags);
	if (IS_ERR_VALUE(inflated_addr))
		return addr;
	if (inflated_addr & ~PAGE_MASK)
		return addr;

	inflated_offset = inflated_addr & (hpage_size - 1);
	inflated_addr += offset - inflated_offset;
	if (inflated_offset > offset)
		inflated_addr += hpage_size;

	if (inflated_addr > __shmem_task_size() - len)
		return addr;
	return inflated_addr;
}

#ifdef CONFIG_NUMA
static int shmem_set_policy(struct vm_area_struct *vma, struct mempolicy *mpol)
{
	struct inode *inode = __shmem_file_inode(__shmem_vma_file(vma));
	return mpol_set_shared_policy(&__shmem_i(inode)->policy, vma, mpol);
}

static struct mempolicy *shmem_get_policy(struct vm_area_struct *vma,
					  unsigned long addr, pgoff_t *ilx)
{
	struct inode *inode = __shmem_file_inode(__shmem_vma_file(vma));
	pgoff_t index;

	/*
	 * Bias interleave by inode number to distribute better across nodes;
	 * but this interface is independent of which page order is used, so
	 * supplies only that bias, letting caller apply the offset (adjusted
	 * by page order, as in shmem_get_pgoff_policy() and get_vma_policy()).
	 */
	*ilx = inode->i_ino;
	index = linear_page_index(vma, addr);
	return mpol_shared_policy_lookup(&__shmem_i(inode)->policy, index);
}

static struct mempolicy *__safec_nullable shmem_get_pgoff_policy(
			struct shmem_inode_info *info,
			pgoff_t index, unsigned int order, pgoff_t *ilx)
{
	struct mempolicy *mpol;

	/* Bias interleave by inode number to distribute better across nodes */
	*ilx = info->vfs_inode.i_ino + (index >> order);

	mpol = mpol_shared_policy_lookup(&info->policy, index);
	return mpol ? mpol : get_task_policy(current);
}
#else
static struct mempolicy *__safec_nullable shmem_get_pgoff_policy(
			struct shmem_inode_info *info,
			pgoff_t index, unsigned int order, pgoff_t *ilx)
{
	*ilx = 0;
	return NULL;
}
#endif /* CONFIG_NUMA */

int shmem_lock(struct file *file, int lock, struct ucounts *ucounts)
{
	struct inode *inode = __shmem_file_inode(file);
	struct shmem_inode_info *info = __shmem_i(inode);
	int retval = -ENOMEM;

	/*
	 * What serializes the accesses to info->flags?
	 * ipc_lock_object() when called from shmctl_do_lock(),
	 * no serialization needed when called from shm_destroy().
	 */
	if (lock && !(info->flags & SHMEM_F_LOCKED)) {
		if (!user_shm_lock(inode->i_size, ucounts))
			goto out_nomem;
		info->flags |= SHMEM_F_LOCKED;
		mapping_set_unevictable(__shmem_file_mapping(file));
		inode = __shmem_file_inode(file);
		info = __shmem_i(inode);
	}
	if (!lock && (info->flags & SHMEM_F_LOCKED) && ucounts) {
		user_shm_unlock(inode->i_size, ucounts);
		info->flags &= ~SHMEM_F_LOCKED;
		mapping_clear_unevictable(__shmem_file_mapping(file));
	}
	retval = 0;

out_nomem:
	return retval;
}

static int shmem_mmap_prepare(struct vm_area_desc *desc)
{
	struct file *__safec_nullable file = __shmem_desc_file(desc);
	struct inode *__single inode;

	if (!file)
		return -EINVAL;
	inode = __shmem_file_inode(file);

	__shmem_file_accessed(file);
	inode = __shmem_file_inode(file);
	/* This is anonymous shared memory if it is unlinked at the time of mmap */
	if (inode->i_nlink)
		__shmem_set_desc_vm_ops(desc, &shmem_vm_ops);
	else
		__shmem_set_desc_vm_ops(desc, &shmem_anon_vm_ops);
	return 0;
}

static int shmem_file_open(struct inode *inode, struct file *file)
{
	file->f_mode |= FMODE_CAN_ODIRECT;
	return generic_file_open(inode, file);
}

#ifdef CONFIG_TMPFS_XATTR
static int shmem_initxattrs(struct inode *, const struct xattr *, void *);

#if IS_ENABLED(CONFIG_UNICODE)
/*
 * shmem_inode_casefold_flags - Deal with casefold file attribute flag
 *
 * The casefold file attribute needs some special checks. I can just be added to
 * an empty dir, and can't be removed from a non-empty dir.
 */
static int shmem_inode_casefold_flags(struct inode *inode, unsigned int fsflags,
				      struct dentry *dentry, unsigned int *i_flags)
{
	unsigned int old = inode->i_flags;
	struct super_block *sb = __shmem_inode_sb(inode);

	if (fsflags & FS_CASEFOLD_FL) {
		if (!(old & S_CASEFOLD)) {
			if (!sb->s_encoding)
				return -EOPNOTSUPP;

			if (!S_ISDIR(inode->i_mode))
				return -ENOTDIR;

			if (dentry && !simple_empty(dentry))
				return -ENOTEMPTY;
		}

		*i_flags = *i_flags | S_CASEFOLD;
	} else if (old & S_CASEFOLD) {
		if (dentry && !simple_empty(dentry))
			return -ENOTEMPTY;
	}

	return 0;
}
#else
static int shmem_inode_casefold_flags(struct inode *inode, unsigned int fsflags,
				      struct dentry *dentry, unsigned int *i_flags)
{
	if (fsflags & FS_CASEFOLD_FL)
		return -EOPNOTSUPP;

	return 0;
}
#endif

/*
 * chattr's fsflags are unrelated to extended attributes,
 * but tmpfs has chosen to enable them under the same config option.
 */
static int shmem_set_inode_flags(struct inode *inode, unsigned int fsflags,
				 struct dentry *__safec_nullable dentry)
{
	unsigned int i_flags = 0;
	int ret;

	ret = shmem_inode_casefold_flags(inode, fsflags, dentry, &i_flags);
	if (ret)
		return ret;

	if (fsflags & FS_NOATIME_FL)
		i_flags |= S_NOATIME;
	if (fsflags & FS_APPEND_FL)
		i_flags |= S_APPEND;
	if (fsflags & FS_IMMUTABLE_FL)
		i_flags |= S_IMMUTABLE;
	/*
	 * But FS_NODUMP_FL does not require any action in i_flags.
	 */
	inode_set_flags(inode, i_flags, S_NOATIME | S_APPEND | S_IMMUTABLE | S_CASEFOLD);

	return 0;
}
#else
static void shmem_set_inode_flags(struct inode *inode, unsigned int fsflags,
				  struct dentry *__safec_nullable dentry)
{
}
#define shmem_initxattrs NULL
#endif

static struct offset_ctx *shmem_get_offset_ctx(struct inode *inode)
{
	__unsafe { return &__shmem_i(inode)->dir_offsets; }
}

static struct inode *__shmem_get_inode(struct super_block *sb,
				       const struct mnt_idmap *idmap,
				       const struct inode *__safec_nullable dir,
				       umode_t mode, dev_t dev,
				       vma_flags_t flags)
{
	struct inode *__single inode;
	struct shmem_inode_info *info;
	struct shmem_sb_info *sbinfo;
	ino_t ino;
	int err;

	err = shmem_reserve_inode(sb, &ino);
	if (err)
		return __shmem_err_inode(err);

	inode = new_inode(sb);
	if (!inode) {
		shmem_free_inode(sb, 0);
		return __shmem_err_inode(-ENOSPC);
	}

	inode->i_ino = ino;
	inode_init_owner(idmap, inode, dir, mode);
	inode->i_blocks = 0;
	simple_inode_init_ts(inode);
	inode->i_generation = get_random_u32();
	info = __shmem_i(inode);
	__shmem_zero_info(info);
	INIT_LIST_HEAD_RCU(&info->xattrs);
	spin_lock_init(&info->lock);
	atomic_set(&info->stop_eviction, 0);
	info->seals = F_SEAL_SEAL;
	info->flags = vma_flags_test(&flags, VMA_NORESERVE_BIT)
		? SHMEM_F_NORESERVE : 0;
	info->i_crtime = __shmem_inode_get_mtime(inode);
	info->fsflags = (dir == NULL) ? 0 :
		__shmem_inode_fsflags(dir) & SHMEM_FL_INHERITED;
	if (info->fsflags) {
		shmem_set_inode_flags(inode, info->fsflags, NULL);
		info = __shmem_i(inode);
	}
	INIT_LIST_HEAD(__shmem_info_shrinklist(info));
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	info->shrinklist_objcg = NULL;
	info->shrinklist_nid = -1;
#endif
	INIT_LIST_HEAD(__shmem_info_swaplist(info));
	cache_no_acl(inode);
#ifdef __SAFE_C__
	__unsafe {
		struct shmem_sb_info *sbinfo_u = SHMEM_SB(__shmem_inode_sb(inode));

		if (sbinfo_u->noswap)
			mapping_set_unevictable(__shmem_inode_mapping(inode));
		mapping_set_large_folios(__shmem_inode_mapping(inode));
	}
#else
	sbinfo = SHMEM_SB(sb);
	if (sbinfo->noswap)
		mapping_set_unevictable(__shmem_inode_mapping(inode));
	mapping_set_large_folios(__shmem_inode_mapping(inode));
#endif

	switch (mode & S_IFMT) {
	default:
		__shmem_set_inode_i_op(inode, &shmem_special_inode_operations);
		init_special_inode(inode, mode, dev);
		break;
	case S_IFREG:
		__shmem_mapping_set_aops(__shmem_inode_mapping(inode), &shmem_aops);
		__shmem_set_inode_i_op(inode, &shmem_inode_operations);
		__shmem_inode_set_i_fop(inode, &shmem_file_operations);
#ifdef CONFIG_NUMA
		mpol_shared_policy_init(&info->policy,
					 shmem_get_sbmpol(sbinfo));
#endif
		break;
	case S_IFDIR:
		inc_nlink(inode);
		/* Some things misbehave if size == 0 on a directory */
		inode->i_size = 2 * BOGO_DIRENT_SIZE;
		__shmem_set_inode_i_op(inode, &shmem_dir_inode_operations);
		__shmem_inode_set_i_fop(inode, &simple_offset_dir_operations);
		__shmem_simple_offset_init(inode);
		break;
	case S_IFLNK:
		/*
		 * Must not load anything in the rbtree,
		 * mpol_free_shared_policy will not be called.
		 */
#ifdef CONFIG_NUMA
		mpol_shared_policy_init(&info->policy, NULL);
#endif
		break;
	}

	lockdep_annotate_inode_mutex_key(inode);
	return inode;
}

#ifdef CONFIG_TMPFS_QUOTA
static struct inode *shmem_get_inode(struct super_block *sb,
				     const struct mnt_idmap *idmap,
				     const struct inode *__safec_nullable dir,
				     umode_t mode, dev_t dev, vma_flags_t flags)
{
	int err;
	struct inode *__single inode;

	inode = __shmem_get_inode(sb, idmap, dir, mode, dev, flags);
	if (IS_ERR(inode))
		return inode;

	err = dquot_initialize(inode);
	if (err)
		goto errout;

	err = dquot_alloc_inode(inode);
	if (err) {
		dquot_drop(inode);
		goto errout;
	}
	return inode;

errout:
	inode->i_flags |= S_NOQUOTA;
	iput(inode);
	return ERR_PTR(err);
}
#else
static struct inode *shmem_get_inode(struct super_block *sb,
				     const struct mnt_idmap *idmap,
				     const struct inode *__safec_nullable dir,
				     umode_t mode, dev_t dev, vma_flags_t flags)
{
	return __shmem_get_inode(sb, idmap, dir, mode, dev, flags);
}
#endif /* CONFIG_TMPFS_QUOTA */

#ifdef __SAFE_C__
__unsafe static inline struct inode *
__shmem_get_nop_inode(struct super_block *sb, umode_t mode, dev_t dev,
		      vma_flags_t flags)
{
	return shmem_get_inode(sb, &nop_mnt_idmap, NULL, mode, dev, flags);
}
#else
#define __shmem_get_nop_inode(sb, mode, dev, flags) \
	shmem_get_inode((sb), &nop_mnt_idmap, NULL, (mode), (dev), (flags))
#endif

#ifdef CONFIG_USERFAULTFD
static struct folio *shmem_mfill_folio_alloc(struct vm_area_struct *vma,
					     unsigned long addr)
{
	struct inode *inode = __shmem_file_inode(__shmem_vma_file(vma));
	struct address_space *mapping = __shmem_inode_mapping(inode);
	struct shmem_inode_info *info = __shmem_i(inode);
	pgoff_t pgoff = linear_page_index(vma, addr);
	gfp_t gfp = mapping_gfp_mask(mapping);
	struct folio *folio;

	if (unlikely(pgoff >= DIV_ROUND_UP(__shmem_i_size_read(inode), PAGE_SIZE)))
		return NULL;

	folio = shmem_alloc_folio(gfp, 0, info, pgoff);
	if (!folio)
		return NULL;

	if (mem_cgroup_charge(folio, __shmem_vma_mm(vma), GFP_KERNEL)) {
		folio_put(folio);
		return NULL;
	}

	return folio;
}

static int shmem_mfill_filemap_add(struct folio *folio,
				   struct vm_area_struct *vma,
				   unsigned long addr)
{
	struct inode *inode = __shmem_file_inode(__shmem_vma_file(vma));
	struct address_space *mapping = __shmem_inode_mapping(inode);
	pgoff_t pgoff = linear_page_index(vma, addr);
	gfp_t gfp = mapping_gfp_mask(mapping);
	int err;

	__folio_set_locked(folio);
	__folio_set_swapbacked(folio);

	err = shmem_add_to_page_cache(folio, mapping, pgoff, NULL, gfp);
	if (err)
		goto err_unlock;

	if (shmem_inode_acct_blocks(inode, 1)) {
		err = -ENOMEM;
		goto err_delete_from_cache;
	}

	folio_add_lru(folio);
	shmem_recalc_inode(inode, 1, 0);

	return 0;

err_delete_from_cache:
	filemap_remove_folio(folio);
err_unlock:
	folio_unlock(folio);
	return err;
}

static void shmem_mfill_filemap_remove(struct folio *folio,
				       struct vm_area_struct *vma)
{
	struct inode *inode = __shmem_file_inode(__shmem_vma_file(vma));

	filemap_remove_folio(folio);
	shmem_recalc_inode(inode, 0, 0);
	folio_unlock(folio);
}

static struct folio *shmem_get_folio_noalloc(struct inode *inode, pgoff_t pgoff)
{
	struct folio *folio;
	int err;

	err = shmem_get_folio(inode, pgoff, 0, &folio, SGP_NOALLOC);
	if (err)
		return ERR_PTR(err);

	return folio;
}

static bool shmem_can_userfault(struct vm_area_struct *vma, vm_flags_t vm_flags)
{
	return true;
}

static const struct vm_uffd_ops shmem_uffd_ops = {
	.can_userfault		= shmem_can_userfault,
	.get_folio_noalloc	= shmem_get_folio_noalloc,
	.alloc_folio		= shmem_mfill_folio_alloc,
	.filemap_add		= shmem_mfill_filemap_add,
	.filemap_remove		= shmem_mfill_filemap_remove,
};
#endif /* CONFIG_USERFAULTFD */

#ifdef CONFIG_TMPFS
static const struct inode_operations shmem_symlink_inode_operations;
static const struct inode_operations shmem_short_symlink_operations;

static int
__shmem_write_begin(const struct kiocb *iocb, struct address_space *mapping,
		    loff_t pos, unsigned len,
		    struct folio *_Unchecked *foliop, void *_Unchecked *fsdata)
{
	struct inode *inode = __shmem_mapping_host(mapping);
	struct shmem_inode_info *info = __shmem_i(inode);
	pgoff_t index = pos >> PAGE_SHIFT;
	struct __shmem_folio_box fbox = { };
	struct folio *__single __safec_nullable folio;
	int ret = 0;

	/* i_rwsem is held by caller */
	if (unlikely(info->seals & (F_SEAL_GROW |
				   F_SEAL_WRITE | F_SEAL_FUTURE_WRITE))) {
		if (info->seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE))
			return -EPERM;
		if ((info->seals & F_SEAL_GROW) && pos + len > inode->i_size)
			return -EPERM;
	}

	if (unlikely((info->flags & SHMEM_F_MAPPING_FROZEN) &&
		     pos + len > inode->i_size))
		return -EPERM;

	ret = shmem_get_folio_gfp(inode, index, pos + len, &fbox, SGP_WRITE,
				  mapping_gfp_mask(__shmem_inode_mapping(inode)), NULL, NULL);
	if (ret)
		return ret;
	folio = __shmem_box_folio(&fbox);
	if (!folio)
		return -ENOMEM;

	if (folio_contain_hwpoisoned_page(folio)) {
		folio_unlock(folio);
		folio_put(folio);
		return -EIO;
	}

	__shmem_store_folio_direct(foliop, folio);
	return 0;
}

__unsafe static int
shmem_write_begin(const struct kiocb *iocb, struct address_space *mapping,
		  loff_t pos, unsigned len,
		  struct folio **foliop, void **fsdata)
{
	return __shmem_write_begin(iocb, mapping, pos, len, foliop, fsdata);
}

static int
shmem_write_end(const struct kiocb *iocb, struct address_space *mapping,
		loff_t pos, unsigned len, unsigned copied,
		struct folio *folio, void *fsdata)
{
	struct inode *inode = __shmem_mapping_host(mapping);

	if (pos + copied > inode->i_size)
		__shmem_i_size_write(inode, pos + copied);

	if (!folio_test_uptodate(folio)) {
		if (copied < folio_size(folio)) {
			size_t from = offset_in_folio(folio, pos);
			folio_zero_segments(folio, 0, from,
					from + copied, folio_size(folio));
		}
		folio_mark_uptodate(folio);
	}
	folio_mark_dirty(folio);
	folio_unlock(folio);
	folio_put(folio);

	return copied;
}

#ifdef __SAFE_C__
__unsafe static __always_inline void
__shmem_flush_dcache_if_mapped(struct folio *folio, bool fallback,
			       bool has_page, unsigned long page_off)
{
	if (__shmem_mapping_writably_mapped(__shmem_folio_mapping(folio))) {
		if (likely(!fallback))
			flush_dcache_folio(folio);
		else if (has_page)
			flush_dcache_page(__shmem_folio_page(folio, page_off));
	}
}
#endif

static ssize_t shmem_file_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
	struct file *file = __shmem_iocb_filp(iocb);
	struct inode *inode = __shmem_file_inode(file);
	struct address_space *mapping = __shmem_inode_mapping(inode);
	pgoff_t index;
	unsigned long offset;
	int error = 0;
	ssize_t retval = 0;

	for (;;) {
		struct __shmem_folio_box fbox = { };
		struct folio *__single __safec_nullable folio = NULL;
		struct page *__single __safec_nullable page = NULL;
		unsigned long nr, ret = 0;
		loff_t end_offset, i_size = __shmem_i_size_read(inode);
		bool fallback_page_copy = false;
		size_t fsize;

		if (unlikely(iocb->ki_pos >= i_size))
			break;

		index = iocb->ki_pos >> PAGE_SHIFT;
		error = shmem_get_folio_gfp(inode, index, 0, &fbox, SGP_READ,
					    mapping_gfp_mask(__shmem_inode_mapping(inode)),
					    NULL, NULL);
		if (error) {
			if (error == -EINVAL)
				error = 0;
			break;
		}
		folio = __shmem_box_folio_for_inode(inode, &fbox);
		if (folio) {
			folio_unlock(folio);

			page = folio_file_page(folio, index);
			if (page && PageHWPoison(page)) {
				folio_put(folio);
				error = -EIO;
				break;
			}

			if (folio_test_large(folio) &&
			    folio_test_has_hwpoisoned(folio))
				fallback_page_copy = true;
		}

		/*
		 * We must evaluate after, since reads (unlike writes)
		 * are called without i_rwsem protection against truncate
		 */
		i_size = __shmem_i_size_read(inode);
		if (unlikely(iocb->ki_pos >= i_size)) {
			if (folio)
				folio_put(folio);
			break;
		}
		end_offset = min_t(loff_t, i_size, iocb->ki_pos + __shmem_iter_count(to));
		if (folio && likely(!fallback_page_copy))
			fsize = folio_size(folio);
		else
			fsize = PAGE_SIZE;
		offset = iocb->ki_pos & (fsize - 1);
		nr = min_t(loff_t, end_offset - iocb->ki_pos, fsize - offset);

		if (folio) {
			/*
			 * If users can be writing to this page using arbitrary
			 * virtual addresses, take care about potential aliasing
			 * before reading the page on the kernel side.
			 */
#ifdef __SAFE_C__
			bool has_page = !!page;
			unsigned long page_off =
				page ? page_to_pfn(page) - folio_pfn(folio) : 0;

			__shmem_flush_dcache_if_mapped(folio, fallback_page_copy,
						       has_page, page_off);
#else
			if (__shmem_mapping_writably_mapped(__shmem_inode_mapping(inode))) {
				if (likely(!fallback_page_copy))
					flush_dcache_folio(folio);
				else if (page)
					flush_dcache_page(page);
			}
#endif

			/*
			 * Mark the folio accessed if we read the beginning.
			 */
			if (!offset)
				folio_mark_accessed(folio);
			/*
			 * Ok, we have the page, and it's up-to-date, so
			 * now we can copy it to user space...
			 */
			if (likely(!fallback_page_copy))
				ret = copy_folio_to_iter(folio, offset, nr, to);
#ifdef __SAFE_C__
			else if (has_page)
				ret = copy_page_to_iter(__shmem_folio_page(folio, page_off),
							offset, nr, to);
#else
			else if (page)
				ret = copy_page_to_iter(page, offset, nr, to);
#endif
			folio_put(folio);
		} else if (__shmem_user_backed_iter(to)) {
			/*
			 * Copy to user tends to be so well optimized, but
			 * clear_user() not so much, that it is noticeably
			 * faster to copy the zero page instead of clearing.
			 */
			ret = __shmem_copy_zero_page_to_iter(offset, nr, to);
		} else {
			/*
			 * But submitting the same page twice in a row to
			 * splice() - or others? - can result in confusion:
			 * so don't attempt that optimization on pipes etc.
			 */
			ret = iov_iter_zero(nr, to);
		}

		retval += ret;
		iocb->ki_pos += ret;

		if (!__shmem_iter_count(to))
			break;
		if (ret < nr) {
			error = -EFAULT;
			break;
		}
		cond_resched();
	}

	__shmem_file_accessed(file);
	return retval ? retval : error;
}

static ssize_t shmem_file_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	struct file *file = __shmem_iocb_filp(iocb);
	struct inode *inode = __shmem_mapping_host(__shmem_file_mapping(file));
	ssize_t ret;

	__shmem_inode_lock(inode);
	ret = generic_write_checks(iocb, from);
	if (ret <= 0)
		goto unlock;
	file = __shmem_iocb_filp(iocb);
	ret = file_remove_privs(file);
	if (ret)
		goto unlock;
	ret = file_update_time(file);
	if (ret)
		goto unlock;
	ret = generic_perform_write(iocb, from);
unlock:
	inode = __shmem_mapping_host(__shmem_file_mapping(__shmem_iocb_filp(iocb)));
	__shmem_inode_unlock(inode);
	return ret;
}

static bool zero_pipe_buf_get(struct pipe_inode_info *pipe,
			      struct pipe_buffer *buf)
{
	return true;
}

static void zero_pipe_buf_release(struct pipe_inode_info *pipe,
				  struct pipe_buffer *buf)
{
}

static const struct pipe_buf_operations zero_pipe_buf_ops = {
	.release	= zero_pipe_buf_release,
	.get		= zero_pipe_buf_get,
};

static size_t splice_zeropage_into_pipe(struct pipe_inode_info *pipe,
					loff_t fpos, size_t size)
{
	size_t offset = fpos & ~PAGE_MASK;

	size = min_t(size_t, size, PAGE_SIZE - offset);

	if (!pipe_is_full(pipe))
		__shmem_splice_zero_buf(pipe, &zero_pipe_buf_ops, offset, size);

	return size;
}

static ssize_t shmem_file_splice_read(struct file *in, loff_t *ppos,
				      struct pipe_inode_info *pipe,
				      size_t len, unsigned int flags)
{
	struct inode *inode = __shmem_file_inode(in);
	struct address_space *mapping = __shmem_inode_mapping(inode);
	struct folio *__single __safec_nullable folio = NULL;
	size_t total_spliced = 0, used, npages, part;
	ssize_t n;
	loff_t isize;
	int error = 0;

	/* Work out how much data we can actually add into the pipe */
	used = pipe_buf_usage(pipe);
	npages = max_t(ssize_t, pipe->max_usage - used, 0);
	len = min_t(size_t, len, npages * PAGE_SIZE);

	do {
		struct __shmem_folio_box fbox = { };
		bool fallback_page_splice = false;
		struct page *__single __safec_nullable page = NULL;
		pgoff_t index;
		size_t size;

		if (*ppos >= __shmem_i_size_read(inode))
			break;

		index = *ppos >> PAGE_SHIFT;
		folio = NULL;
		error = shmem_get_folio_gfp(inode, index, 0, &fbox, SGP_READ,
					    mapping_gfp_mask(__shmem_inode_mapping(inode)),
					    NULL, NULL);
		if (error) {
			if (error == -EINVAL)
				error = 0;
			break;
		}
		folio = __shmem_box_folio_for_inode(inode, &fbox);
		if (folio) {
			folio_unlock(folio);

			page = folio_file_page(folio, index);
			if (page && PageHWPoison(page)) {
				error = -EIO;
				break;
			}

			if (folio_test_large(folio) &&
			    folio_test_has_hwpoisoned(folio))
				fallback_page_splice = true;
		}

		/*
		 * i_size must be checked after we know the pages are Uptodate.
		 *
		 * Checking i_size after the check allows us to calculate
		 * the correct value for "nr", which means the zero-filled
		 * part of the page is not copied back to userspace (unless
		 * another truncate extends the file - this is desired though).
		 */
		isize = __shmem_i_size_read(inode);
		if (unlikely(*ppos >= isize))
			break;
		/*
		 * Fallback to PAGE_SIZE splice if the large folio has hwpoisoned
		 * pages.
		 */
		size = len;
		if (unlikely(fallback_page_splice)) {
			size_t offset = *ppos & ~PAGE_MASK;

			size = umin(size, PAGE_SIZE - offset);
		}
		part = min_t(loff_t, isize - *ppos, size);

		if (folio) {
			/*
			 * If users can be writing to this page using arbitrary
			 * virtual addresses, take care about potential aliasing
			 * before reading the page on the kernel side.
			 */
#ifdef __SAFE_C__
			__shmem_flush_dcache_if_mapped(folio, fallback_page_splice,
						       !!page,
						       page ? page_to_pfn(page) - folio_pfn(folio) : 0);
#else
			if (__shmem_mapping_writably_mapped(__shmem_inode_mapping(inode))) {
				if (likely(!fallback_page_splice))
					flush_dcache_folio(folio);
				else if (page)
					flush_dcache_page(page);
			}
#endif
			folio_mark_accessed(folio);
			/*
			 * Ok, we have the page, and it's up-to-date, so we can
			 * now splice it into the pipe.
			 */
			n = splice_folio_into_pipe(pipe, folio, *ppos, part);
			folio_put(folio);
			folio = NULL;
		} else {
			n = splice_zeropage_into_pipe(pipe, *ppos, part);
		}

		if (n <= 0) {
			error = n;
			break;
		}
		len -= n;
		total_spliced += n;
		*ppos += n;
		in->f_ra.prev_pos = *ppos;
		if (pipe_is_full(pipe))
			break;

		cond_resched();
	} while (len);

	if (folio)
		folio_put(folio);

	__shmem_file_accessed(in);
	return total_spliced ? total_spliced : error;
}

static loff_t shmem_file_llseek(struct file *file, loff_t offset, int whence)
{
	struct address_space *mapping = __shmem_file_mapping(file);
	struct inode *inode = __shmem_mapping_host(mapping);

	if (whence != SEEK_DATA && whence != SEEK_HOLE)
		return generic_file_llseek_size(file, offset, whence,
					MAX_LFS_FILESIZE, __shmem_i_size_read(inode));
	if (offset < 0)
		return -ENXIO;

	__shmem_inode_lock(inode);
	/* We're holding i_rwsem so we can access i_size directly */
	offset = mapping_seek_hole_data(mapping, offset, inode->i_size, whence);
	if (offset >= 0)
		offset = vfs_setpos(file, offset, MAX_LFS_FILESIZE);
	__shmem_inode_unlock(__shmem_file_inode(file));
	return offset;
}

static long shmem_fallocate(struct file *file, int mode, loff_t offset,
							 loff_t len)
{
	struct inode *inode = __shmem_file_inode(file);
	struct shmem_sb_info *sbinfo = SHMEM_SB(__shmem_inode_sb(inode));
	struct shmem_inode_info *info = __shmem_i(inode);
	struct shmem_falloc shmem_falloc;
	pgoff_t start, index, end, undo_fallocend;
	loff_t aligned_end;
	int error;

	if (mode & ~(FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE))
		return -EOPNOTSUPP;

	__shmem_inode_lock(inode);
	info = __shmem_i(inode);

	if (info->flags & SHMEM_F_MAPPING_FROZEN) {
		error = -EPERM;
		goto out;
	}

	if (mode & FALLOC_FL_PUNCH_HOLE) {
		struct address_space *mapping = __shmem_file_mapping(file);
		loff_t unmap_start = round_up(offset, PAGE_SIZE);
		loff_t unmap_end = round_down(offset + len, PAGE_SIZE) - 1;
		DECLARE_WAIT_QUEUE_HEAD_ONSTACK(shmem_falloc_waitq);

		/* protected by i_rwsem */
		if (info->seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) {
			error = -EPERM;
			goto out;
		}

		__shmem_falloc_set_waitq(&shmem_falloc, &shmem_falloc_waitq);
		shmem_falloc.start = (u64)unmap_start >> PAGE_SHIFT;
		shmem_falloc.next = (unmap_end + 1) >> PAGE_SHIFT;
		spin_lock(&inode->i_lock);
		__shmem_set_falloc(inode, &shmem_falloc);
		spin_unlock(&inode->i_lock);

		if ((u64)unmap_end > (u64)unmap_start) {
			mapping = __shmem_inode_mapping(inode);
			unmap_mapping_range(mapping, unmap_start,
					    1 + unmap_end - unmap_start, 0);
		}
		shmem_truncate_range(inode, offset, offset + len - 1);
		/* No need to unmap again: hole-punching leaves COWed pages */

		spin_lock(&inode->i_lock);
		__shmem_set_falloc(inode, NULL);
		wake_up_all(&shmem_falloc_waitq);
		WARN_ON_ONCE(!list_empty(&shmem_falloc_waitq.head));
		spin_unlock(&inode->i_lock);
		error = 0;
		goto out;
	}

	/* We need to check rlimit even when FALLOC_FL_KEEP_SIZE */
	error = inode_newsize_ok(inode, offset + len);
	if (error)
		goto out;

	if ((info->seals & F_SEAL_GROW) && offset + len > inode->i_size) {
		error = -EPERM;
		goto out;
	}

	/* Check for wraparound */
	if (check_add_overflow(offset + len, (loff_t)PAGE_SIZE - 1,
			       &aligned_end)) {
		error = -EFBIG;
		goto out;
	}

	start = offset >> PAGE_SHIFT;
	end = aligned_end >> PAGE_SHIFT;
	/* Try to avoid a swapstorm if len is impossible to satisfy */
	sbinfo = SHMEM_SB(__shmem_inode_sb(inode));
	if (sbinfo->max_blocks && end - start > sbinfo->max_blocks) {
		error = -ENOSPC;
		goto out;
	}

	__shmem_falloc_set_waitq(&shmem_falloc, NULL);
	shmem_falloc.start = start;
	shmem_falloc.next  = start;
	shmem_falloc.nr_falloced = 0;
	shmem_falloc.nr_unswapped = 0;
	spin_lock(&inode->i_lock);
	__shmem_set_falloc(inode, &shmem_falloc);
	spin_unlock(&inode->i_lock);

	/*
	 * info->fallocend is only relevant when huge pages might be
	 * involved: to prevent split_huge_page() freeing fallocated
	 * pages when FALLOC_FL_KEEP_SIZE committed beyond i_size.
	 */
	info = __shmem_i(inode);
	undo_fallocend = info->fallocend;
	if (info->fallocend < end)
		info->fallocend = end;

	for (index = start; index < end; ) {
		struct __shmem_folio_box fbox = { };
		struct folio *__single __safec_nullable folio = NULL;

		/*
		 * Check for fatal signal so that we abort early in OOM
		 * situations. We don't want to abort in case of non-fatal
		 * signals as large fallocate can take noticeable time and
		 * e.g. periodic timers may result in fallocate constantly
		 * restarting.
		 */
		if (__shmem_fatal_signal_pending())
			error = -EINTR;
		else if (shmem_falloc.nr_unswapped > shmem_falloc.nr_falloced)
			error = -ENOMEM;
		else {
			error = shmem_get_folio_gfp(inode, index, offset + len,
						    &fbox, SGP_FALLOC,
						    mapping_gfp_mask(__shmem_inode_mapping(inode)),
						    NULL, NULL);
			folio = __shmem_box_folio(&fbox);
		}
		if (error || !folio) {
			if (!error)
				error = -EIO;
			info = __shmem_i(inode);
			info->fallocend = undo_fallocend;
			/* Remove the !uptodate folios we added */
			if (index > start) {
				shmem_undo_range(inode,
				    (loff_t)start << PAGE_SHIFT,
				    ((loff_t)index << PAGE_SHIFT) - 1, true);
			}
			goto undone;
		}

		/*
		 * Here is a more important optimization than it appears:
		 * a second SGP_FALLOC on the same large folio will clear it,
		 * making it uptodate and un-undoable if we fail later.
		 */
		index = folio_next_index(folio);
		/* Beware 32-bit wraparound */
		if (!index)
			index--;

		/*
		 * Inform shmem_writeout() how far we have reached.
		 * No need for lock or barrier: we have the page lock.
		 */
		if (!folio_test_uptodate(folio))
			shmem_falloc.nr_falloced += index - shmem_falloc.next;
		shmem_falloc.next = index;

		/*
		 * If !uptodate, leave it that way so that freeable folios
		 * can be recognized if we need to rollback on error later.
		 * But mark it dirty so that memory pressure will swap rather
		 * than free the folios we are allocating (and SGP_CACHE folios
		 * might still be clean: we now need to mark those dirty too).
		 */
		folio_mark_dirty(folio);
		folio_unlock(folio);
		folio_put(folio);
		cond_resched();
	}

	if (!(mode & FALLOC_FL_KEEP_SIZE) && offset + len > inode->i_size)
		__shmem_i_size_write(inode, offset + len);
undone:
	spin_lock(&inode->i_lock);
	__shmem_set_falloc(inode, NULL);
	spin_unlock(&inode->i_lock);
out:
	if (!error)
		file_modified(file);
	inode = __shmem_mapping_host(__shmem_file_mapping(file));
	__shmem_inode_unlock(inode);
	return error;
}

static int shmem_statfs(struct dentry *dentry, struct kstatfs *buf)
{
	struct shmem_sb_info *sbinfo = SHMEM_SB(__shmem_dentry_sb(dentry));

	buf->f_type = TMPFS_MAGIC;
	buf->f_bsize = PAGE_SIZE;
	buf->f_namelen = NAME_MAX;
	if (sbinfo->max_blocks) {
		buf->f_blocks = sbinfo->max_blocks;
		buf->f_bavail =
		buf->f_bfree  = sbinfo->max_blocks -
				percpu_counter_sum(&sbinfo->used_blocks);
	}
	if (sbinfo->max_inodes) {
		buf->f_files = sbinfo->max_inodes;
		buf->f_ffree = sbinfo->free_ispace / BOGO_INODE_SIZE;
	}
	/* else leave those fields 0 like simple_statfs */

	buf->f_fsid = uuid_to_fsid(__shmem_dentry_sb(dentry)->s_uuid.b);

	return 0;
}

/*
 * File creation. Allocate an inode, and we're done..
 */
#ifdef __SAFE_C__
__unsafe static __always_inline int
__shmem_simple_acl_create(struct inode *dir, struct inode *inode)
{
	return simple_acl_create(dir, inode);
}

__unsafe static __always_inline int
__shmem_init_security_dentry(struct inode *inode, struct inode *dir,
			     const struct qstr *__safec_nullable name)
{
	return security_inode_init_security(inode, dir, name,
					    shmem_initxattrs, NULL);
}

__unsafe static __always_inline struct inode *
__shmem_get_inode_for_dir(struct inode *dir, unsigned long idmap_raw,
			  umode_t mode, dev_t dev, vma_flags_t vm_flags)
{
	return shmem_get_inode(__shmem_inode_sb(dir),
			       __unsafe_forge_single(const struct mnt_idmap *, idmap_raw),
			       dir, mode, dev, vm_flags);
}

__unsafe static __always_inline struct dentry *__safec_nullable
__shmem_d_alloc_whiteout(struct dentry *old_dentry)
{
	return d_alloc(__shmem_dentry_parent(old_dentry),
		       __shmem_dentry_name(old_dentry));
}
#else
#define __shmem_simple_acl_create simple_acl_create
#define __shmem_init_security_dentry(inode, dir, name) \
	security_inode_init_security((inode), (dir), (name), shmem_initxattrs, NULL)
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline int
__shmem_new_inode_init(const struct mnt_idmap *idmap, struct inode *dir,
		       const struct qstr *__safec_nullable name,
		       umode_t mode, dev_t dev, bool acl_first,
		       struct __shmem_inode_box *ibox)
{
	struct inode *inode = shmem_get_inode(__shmem_inode_sb(dir), idmap, dir,
					      mode, dev,
					      mk_vma_flags(VMA_NORESERVE_BIT));
	int error;

	if (IS_ERR(inode))
		return PTR_ERR(inode);
	__shmem_ibox_set(ibox, inode);
	if (acl_first) {
		error = simple_acl_create(dir, inode);
		if (!error) {
			error = security_inode_init_security(inode, dir, name,
							     shmem_initxattrs,
							     NULL);
			if (error == -EOPNOTSUPP)
				error = 0;
		}
	} else {
		error = security_inode_init_security(inode, dir, name,
						     shmem_initxattrs, NULL);
		if (error == -EOPNOTSUPP)
			error = 0;
		if (!error && dev == 0 && !S_ISLNK(mode))
			error = simple_acl_create(dir, inode);
	}
	return error;
}
#endif

static int
shmem_mknod(const struct mnt_idmap *idmap, struct inode *dir,
	    struct dentry *dentry, umode_t mode, dev_t dev)
{
#ifdef __SAFE_C__
	struct inode *__single inode;
	struct __shmem_inode_box ibox = { };
	int error;

	if (!__shmem_ci_validate_name(dir, dentry))
		return -EINVAL;
	error = __shmem_new_inode_init(idmap, dir, __shmem_dentry_name(dentry),
				       mode, dev, true, &ibox);
	if (error && !ibox.inode)
		return error;
	if (error)
		goto out_iput;
#else
	struct inode *__single inode;
	struct __shmem_inode_box ibox = { };
	int error;

	if (!__shmem_ci_validate_name(dir, dentry))
		return -EINVAL;

	inode = shmem_get_inode(__shmem_inode_sb(dir), idmap, dir, mode, dev,
				mk_vma_flags(VMA_NORESERVE_BIT));
	if (IS_ERR(inode))
		return PTR_ERR(inode);
	__shmem_ibox_set(&ibox, inode);

	error = __shmem_simple_acl_create(dir, inode);
	if (error)
		goto out_iput;
	error = __shmem_init_security_dentry(inode, dir, __shmem_dentry_name(dentry));
	if (error && error != -EOPNOTSUPP)
		goto out_iput;
#endif

	error = simple_offset_add(shmem_get_offset_ctx(dir), dentry);
	if (error)
		goto out_iput;

	dir->i_size += BOGO_DIRENT_SIZE;
	__shmem_inode_set_mtime_ctime_now(dir);
	inode_inc_iversion(dir);

	inode = __shmem_ibox_get(dir, &ibox);
	d_make_persistent(dentry, inode);
	return error;

out_iput:
	inode = __shmem_ibox_get(dir, &ibox);
	iput(inode);
	return error;
}

static int
shmem_tmpfile(const struct mnt_idmap *idmap, struct inode *dir,
	      struct file *file, umode_t mode)
{
	struct inode *__single inode;
	int error;

#ifdef __SAFE_C__
	{
		struct __shmem_inode_box ibox = { };

		error = __shmem_new_inode_init(idmap, dir, NULL, mode, 0, false,
					       &ibox);
		if (error && !ibox.inode)
			goto err_out;
		inode = __shmem_ibox_get(dir, &ibox);
	}
	if (error)
		goto out_iput;
#else
	inode = shmem_get_inode(__shmem_inode_sb(dir), idmap, dir, mode, 0,
				mk_vma_flags(VMA_NORESERVE_BIT));
	if (IS_ERR(inode)) {
		error = PTR_ERR(inode);
		goto err_out;
	}
	error = __shmem_init_security_dentry(inode, dir, NULL);
	if (error && error != -EOPNOTSUPP)
		goto out_iput;
	error = __shmem_simple_acl_create(dir, inode);
	if (error)
		goto out_iput;
#endif
	d_tmpfile(file, inode);

err_out:
	return __shmem_finish_open_simple(file, error);
out_iput:
	iput(inode);
	return error;
}

static struct dentry *shmem_mkdir(const struct mnt_idmap *idmap,
				  struct inode *dir,
				  struct dentry *dentry, umode_t mode)
{
	int error;

	error = shmem_mknod(idmap, dir, dentry, mode | S_IFDIR, 0);
	if (error)
		return __shmem_err_dentry(error);
	inc_nlink(dir);
	return __shmem_null_dentry();
}

static int shmem_create(const struct mnt_idmap *idmap, struct inode *dir,
			struct dentry *dentry, umode_t mode)
{
	return shmem_mknod(idmap, dir, dentry, mode | S_IFREG, 0);
}

/*
 * Link a file..
 */
static int shmem_link(struct dentry *old_dentry, struct inode *dir,
		      struct dentry *dentry)
{
	struct inode *inode = __shmem_dentry_inode(old_dentry);
	int ret;

	/*
	 * No ordinary (disk based) filesystem counts links as inodes;
	 * but each new link needs a new dentry, pinning lowmem, and
	 * tmpfs dentries cannot be pruned until they are unlinked.
	 * But if an O_TMPFILE file is linked into the tmpfs, the
	 * first link must skip that, to get the accounting right.
	 */
	if (inode->i_nlink) {
		ret = shmem_reserve_inode(__shmem_inode_sb(inode), NULL);
		if (ret)
			return ret;
	}

	ret = simple_offset_add(shmem_get_offset_ctx(dir), dentry);
	if (ret) {
		if (inode->i_nlink)
			shmem_free_inode(__shmem_inode_sb(inode), 0);
		return ret;
	}

	dir->i_size += BOGO_DIRENT_SIZE;
	inode_inc_iversion(dir);
	return simple_link(old_dentry, dir, dentry);
}

static int shmem_unlink(struct inode *dir, struct dentry *dentry)
{
	struct inode *inode = __shmem_dentry_inode(dentry);

	if (inode->i_nlink > 1 && !S_ISDIR(inode->i_mode))
		shmem_free_inode(__shmem_inode_sb(inode), 0);

	simple_offset_remove(shmem_get_offset_ctx(dir), dentry);

	dir->i_size -= BOGO_DIRENT_SIZE;
	inode_inc_iversion(dir);
	simple_unlink(dir, dentry);

	/*
	 * For now, VFS can't deal with case-insensitive negative dentries, so
	 * we invalidate them
	 */
	if (IS_ENABLED(CONFIG_UNICODE) && IS_CASEFOLDED(dir))
		d_invalidate(dentry);

	return 0;
}

static int shmem_rmdir(struct inode *dir, struct dentry *dentry)
{
	if (!simple_empty(dentry))
		return -ENOTEMPTY;

	drop_nlink(__shmem_dentry_inode(dentry));
	drop_nlink(dir);
	return shmem_unlink(dir, dentry);
}

static int shmem_whiteout(const struct mnt_idmap *idmap,
			  struct inode *old_dir, struct dentry *old_dentry)
{
	struct dentry *whiteout;
	int error;

#ifdef __SAFE_C__
	whiteout = __shmem_d_alloc_whiteout(old_dentry);
#else
	whiteout = d_alloc(__shmem_dentry_parent(old_dentry), __shmem_dentry_name(old_dentry));
#endif
	if (!whiteout)
		return -ENOMEM;
	error = shmem_mknod(idmap, old_dir, whiteout,
			    S_IFCHR | WHITEOUT_MODE, WHITEOUT_DEV);
	dput(whiteout);
	return error;
}

/*
 * The VFS layer already does all the dentry stuff for rename,
 * we just have to decrement the usage count for the target if
 * it exists so that the VFS layer correctly free's it when it
 * gets overwritten.
 */
static int shmem_rename2(const struct mnt_idmap *idmap,
			 struct inode *old_dir, struct dentry *old_dentry,
			 struct inode *new_dir, struct dentry *new_dentry,
			 unsigned int flags)
{
	struct inode *inode = __shmem_dentry_inode(old_dentry);
	int they_are_dirs = S_ISDIR(inode->i_mode);
	bool had_offset = false;
	int error;

	if (flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT))
		return -EINVAL;

	if (flags & RENAME_EXCHANGE)
		return simple_offset_rename_exchange(old_dir, old_dentry,
						     new_dir, new_dentry);

	if (!simple_empty(new_dentry))
		return -ENOTEMPTY;

	error = simple_offset_add(shmem_get_offset_ctx(new_dir), new_dentry);
	if (error == -EBUSY)
		had_offset = true;
	else if (unlikely(error))
		return error;

	if (flags & RENAME_WHITEOUT) {
		error = shmem_whiteout(idmap, old_dir, old_dentry);
		if (error) {
			if (!had_offset)
				simple_offset_remove(shmem_get_offset_ctx(new_dir),
						     new_dentry);
			return error;
		}
	}

	simple_offset_rename(old_dir, old_dentry, new_dir, new_dentry);
	if (__shmem_d_really_is_positive(new_dentry)) {
		(void) shmem_unlink(new_dir, new_dentry);
		if (they_are_dirs) {
			drop_nlink(__shmem_dentry_inode(new_dentry));
			drop_nlink(old_dir);
		}
	} else if (they_are_dirs) {
		drop_nlink(old_dir);
		inc_nlink(new_dir);
	}

	old_dir->i_size -= BOGO_DIRENT_SIZE;
	new_dir->i_size += BOGO_DIRENT_SIZE;
	simple_rename_timestamp(old_dir, old_dentry, new_dir, new_dentry);
	inode_inc_iversion(old_dir);
	inode_inc_iversion(new_dir);
	return 0;
}

#ifdef __SAFE_C__
__unsafe static __always_inline int
__shmem_set_short_symlink(struct inode *inode, const char *symname, int len)
{
	char *link = __shmem_kmemdup_cstr(inode, symname, len);

	if (!link)
		return -ENOMEM;
	__shmem_inode_set_cached_link(inode, link, len - 1);
	__shmem_set_inode_i_op(inode, &shmem_short_symlink_operations);
	return 0;
}
#endif

static int shmem_symlink(const struct mnt_idmap *idmap, struct inode *dir,
			 struct dentry *dentry, const char *symname)
{
	int error;
	int len;
	struct inode *__single inode;
	struct __shmem_inode_box ibox = { };
	struct __shmem_folio_box fbox = { };
	struct folio *__single __safec_nullable folio;
	char *link;

	len = strlen(symname) + 1;
	if (len > PAGE_SIZE)
		return -ENAMETOOLONG;

#ifdef __SAFE_C__
	error = __shmem_new_inode_init(idmap, dir, __shmem_dentry_name(dentry),
				       S_IFLNK | 0777, 0, false, &ibox);
	if (error && !ibox.inode)
		return error;
	if (error)
		goto out_iput;
#else
	inode = shmem_get_inode(__shmem_inode_sb(dir), idmap, dir,
				S_IFLNK | 0777, 0,
				mk_vma_flags(VMA_NORESERVE_BIT));
	if (IS_ERR(inode))
		return PTR_ERR(inode);
	__shmem_ibox_set(&ibox, inode);

	error = __shmem_init_security_dentry(inode, dir, __shmem_dentry_name(dentry));
	if (error && error != -EOPNOTSUPP)
		goto out_iput;
#endif

	error = simple_offset_add(shmem_get_offset_ctx(dir), dentry);
	if (error)
		goto out_iput;

	inode = __shmem_ibox_get(dir, &ibox);
	inode->i_size = len-1;
	if (len <= SHORT_SYMLINK_LEN) {
#ifdef __SAFE_C__
		error = __shmem_set_short_symlink(inode, symname, len);
		if (error)
			goto out_remove_offset;
#else
		link = __shmem_kmemdup_cstr(inode, symname, len);
		if (!link) {
			error = -ENOMEM;
			goto out_remove_offset;
		}
		__shmem_inode_set_cached_link(inode, link, len - 1);
		__shmem_set_inode_i_op(inode, &shmem_short_symlink_operations);
#endif
	} else {
		inode_nohighmem(inode);
		__shmem_mapping_set_aops(__shmem_inode_mapping(inode), &shmem_aops);
		error = shmem_get_folio_gfp(inode, 0, 0, &fbox, SGP_WRITE,
					    mapping_gfp_mask(__shmem_inode_mapping(inode)),
					    NULL, NULL);
		if (error)
			goto out_remove_offset;
		folio = __shmem_box_folio_for_inode(inode, &fbox);
		if (!folio) {
			error = -ENOMEM;
			goto out_remove_offset;
		}
		__shmem_copy_folio_str(folio, symname, len);
		folio_zero_range(folio, len, folio_size(folio) - len);
		folio_mark_uptodate(folio);
		folio_mark_dirty(folio);
		folio_unlock(folio);
		folio_put(folio);
		__shmem_set_inode_i_op(inode, &shmem_symlink_inode_operations);
	}
	dir->i_size += BOGO_DIRENT_SIZE;
	__shmem_inode_set_mtime_ctime_now(dir);
	inode_inc_iversion(dir);
	inode = __shmem_ibox_get(dir, &ibox);
	d_make_persistent(dentry, inode);
	return 0;

out_remove_offset:
	simple_offset_remove(shmem_get_offset_ctx(dir), dentry);
out_iput:
	inode = __shmem_ibox_get(dir, &ibox);
	iput(inode);
	return error;
}

static void shmem_put_link(void *arg)
{
	struct folio *folio = __shmem_arg_to_folio(arg);

	folio_mark_accessed(folio);
	folio_put(folio);
}

static const char *shmem_get_link(struct dentry *dentry, struct inode *inode,
				  struct delayed_call *done)
{
	struct folio *__single __safec_nullable folio = NULL;
	int error;

	if (!dentry) {
		folio = filemap_get_folio(__shmem_inode_mapping(inode), 0);
		if (!folio || IS_ERR(folio))
			return __shmem_err_cstr(-ECHILD);
		if (PageHWPoison(__shmem_folio_page(folio, 0)) ||
		    !folio_test_uptodate(folio)) {
			folio_put(folio);
			return __shmem_err_cstr(-ECHILD);
		}
	} else {
		struct __shmem_folio_box fbox = { };

		error = shmem_get_folio_gfp(inode, 0, 0, &fbox, SGP_READ,
					    mapping_gfp_mask(__shmem_inode_mapping(inode)),
					    NULL, NULL);
		if (error)
			return __shmem_err_cstr(error);
		folio = __shmem_box_folio_for_inode(inode, &fbox);
		if (!folio)
			return __shmem_err_cstr(-ECHILD);
		if (PageHWPoison(__shmem_folio_page(folio, 0))) {
			folio_unlock(folio);
			folio_put(folio);
			return __shmem_err_cstr(-ECHILD);
		}
		folio_unlock(folio);
	}
	if (!folio)
		return __shmem_err_cstr(-ECHILD);
	set_delayed_call(done, shmem_put_link, __shmem_folio_to_ptr(folio));
	return __shmem_folio_addr_cstr(folio);
}

#ifdef CONFIG_TMPFS_XATTR

static int shmem_fileattr_get(struct dentry *dentry, struct file_kattr *fa)
{
	struct shmem_inode_info *info = __shmem_i(__shmem_dentry_inode(dentry));

	fileattr_fill_flags(fa, info->fsflags & SHMEM_FL_USER_VISIBLE);

	return 0;
}

static int shmem_fileattr_set(const struct mnt_idmap *idmap,
			      struct dentry *dentry, struct file_kattr *fa)
{
	struct inode *inode = __shmem_dentry_inode(dentry);
	struct shmem_inode_info *info = __shmem_i(inode);
	int ret, flags;

	if (fileattr_has_fsx(fa))
		return -EOPNOTSUPP;
	if (fa->flags & ~SHMEM_FL_USER_MODIFIABLE)
		return -EOPNOTSUPP;

	flags = (info->fsflags & ~SHMEM_FL_USER_MODIFIABLE) |
		(fa->flags & SHMEM_FL_USER_MODIFIABLE);

	ret = shmem_set_inode_flags(inode, flags, dentry);

	if (ret)
		return ret;

	info->fsflags = flags;

	inode_set_ctime_current(inode);
	inode_inc_iversion(inode);
	return 0;
}

/*
 * Superblocks without xattr inode operations may get some security.* xattr
 * support from the LSM "for free". As soon as we have any other xattrs
 * like ACLs, we also need to implement the security.* handlers at
 * filesystem level, though.
 */

/*
 * Callback for security_inode_init_security() for acquiring xattrs.
 */
static int shmem_initxattrs(struct inode *inode,
			    const struct xattr *xattr_array, void *fs_info)
{
	struct shmem_inode_info *info = __shmem_i(inode);
	struct shmem_sb_info *sbinfo = SHMEM_SB(__shmem_inode_sb(inode));
	const struct xattr *xattr;
	size_t ispace = 0;

	if (sbinfo->max_inodes) {
		for (xattr = xattr_array; xattr->name != NULL; xattr++) {
			ispace += simple_xattr_space(xattr->name,
				xattr->value_len + XATTR_SECURITY_PREFIX_LEN);
		}
		if (ispace) {
			raw_spin_lock(&sbinfo->stat_lock);
			if (sbinfo->free_ispace < ispace)
				ispace = 0;
			else
				sbinfo->free_ispace -= ispace;
			raw_spin_unlock(&sbinfo->stat_lock);
			if (!ispace)
				return -ENOSPC;
		}
	}

	for (xattr = xattr_array; xattr->name != NULL; xattr++) {
		CLASS(simple_xattr, new_xattr)(xattr->value, xattr->value_len);
		if (IS_ERR(new_xattr))
			break;

		new_xattr->name = kasprintf(GFP_KERNEL_ACCOUNT,
					XATTR_SECURITY_PREFIX "%s", xattr->name);
		if (!new_xattr->name)
			break;

		if (simple_xattr_add(&sbinfo->xa_cache, &info->xattrs, new_xattr))
			break;

		if (sbinfo->max_inodes)
			ispace -= simple_xattr_space(new_xattr->name, new_xattr->size);
		retain_and_null_ptr(new_xattr);
	}

	if (xattr->name != NULL) {
		if (ispace) {
			raw_spin_lock(&sbinfo->stat_lock);
			sbinfo->free_ispace += ispace;
			raw_spin_unlock(&sbinfo->stat_lock);
		}
		return -ENOMEM;
	}
	WARN_ON(ispace);

	return 0;
}

static int shmem_xattr_handler_get(const struct xattr_handler *handler,
				   struct dentry *unused, struct inode *inode,
				   const char *name, void *buffer, size_t size)
{
	struct shmem_sb_info *sbinfo = SHMEM_SB(__shmem_inode_sb(inode));
	struct shmem_inode_info *info = __shmem_i(inode);

	name = xattr_full_name(handler, name);
	return simple_xattr_get(&sbinfo->xa_cache, &info->xattrs, name, buffer, size);
}

static int shmem_xattr_handler_set(const struct xattr_handler *handler,
				   const struct mnt_idmap *idmap,
				   struct dentry *unused, struct inode *inode,
				   const char *name, const void *value,
				   size_t size, int flags)
{
	struct shmem_inode_info *info = __shmem_i(inode);
	struct shmem_sb_info *sbinfo = SHMEM_SB(__shmem_inode_sb(inode));
	struct simple_xattr *old_xattr;
	size_t ispace = 0;

	name = xattr_full_name(handler, name);

	if (value && sbinfo->max_inodes) {
		ispace = simple_xattr_space(name, size);
		raw_spin_lock(&sbinfo->stat_lock);
		if (sbinfo->free_ispace < ispace)
			ispace = 0;
		else
			sbinfo->free_ispace -= ispace;
		raw_spin_unlock(&sbinfo->stat_lock);
		if (!ispace)
			return -ENOSPC;
	}

	old_xattr = simple_xattr_set(&sbinfo->xa_cache, &info->xattrs, name, value, size, flags);
	if (!IS_ERR(old_xattr)) {
		ispace = 0;
		if (old_xattr && sbinfo->max_inodes)
			ispace = simple_xattr_space(old_xattr->name,
						    old_xattr->size);
		simple_xattr_free_rcu(old_xattr);
		old_xattr = NULL;
		inode_set_ctime_current(inode);
		inode_inc_iversion(inode);
	}
	if (ispace) {
		raw_spin_lock(&sbinfo->stat_lock);
		sbinfo->free_ispace += ispace;
		raw_spin_unlock(&sbinfo->stat_lock);
	}
	return PTR_ERR(old_xattr);
}

static const struct xattr_handler shmem_security_xattr_handler = {
	.prefix = XATTR_SECURITY_PREFIX,
	.get = shmem_xattr_handler_get,
	.set = shmem_xattr_handler_set,
};

static const struct xattr_handler shmem_trusted_xattr_handler = {
	.prefix = XATTR_TRUSTED_PREFIX,
	.get = shmem_xattr_handler_get,
	.set = shmem_xattr_handler_set,
};

static const struct xattr_handler shmem_user_xattr_handler = {
	.prefix = XATTR_USER_PREFIX,
	.get = shmem_xattr_handler_get,
	.set = shmem_xattr_handler_set,
};

static const struct xattr_handler * const shmem_xattr_handlers[] = {
	&shmem_security_xattr_handler,
	&shmem_trusted_xattr_handler,
	&shmem_user_xattr_handler,
	NULL
};

static ssize_t shmem_listxattr(struct dentry *dentry, char *buffer, size_t size)
{
	struct shmem_inode_info *info = __shmem_i(__shmem_dentry_inode(dentry));

	return simple_xattr_list(__shmem_dentry_inode(dentry), &info->xattrs, buffer, size);
}
#endif /* CONFIG_TMPFS_XATTR */

static const struct inode_operations shmem_short_symlink_operations = {
	.getattr	= shmem_getattr,
	.setattr	= shmem_setattr,
	.get_link	= simple_get_link,
#ifdef CONFIG_TMPFS_XATTR
	.listxattr	= shmem_listxattr,
#endif
};

static const struct inode_operations shmem_symlink_inode_operations = {
	.getattr	= shmem_getattr,
	.setattr	= shmem_setattr,
	.get_link	= shmem_get_link,
#ifdef CONFIG_TMPFS_XATTR
	.listxattr	= shmem_listxattr,
#endif
};

static struct dentry *shmem_get_parent(struct dentry *child)
{
	return __shmem_err_dentry(-ESTALE);
}

static int shmem_match(struct inode *ino, void *vfh)
{
#ifdef __SAFE_C__
	__u32 *__bidi_indexable fh = __shmem_fh_bidi(vfh);
#else
	__u32 *fh = vfh;
#endif
	__u64 inum = fh[2];
	inum = (inum << 32) | fh[1];
	return ino->i_ino == inum && fh[0] == ino->i_generation;
}

/* Find any alias of inode, but prefer a hashed alias */
static struct dentry *shmem_find_alias(struct inode *inode)
{
	struct dentry *alias = d_find_alias(inode);

	return alias ?: d_find_any_alias(inode);
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct dentry *__safec_nullable
__shmem_find_alias_and_iput(struct inode *inode)
{
	struct dentry *__safec_nullable dentry = shmem_find_alias(inode);

	iput(inode);
	return dentry;
}
#endif

static struct dentry *__safec_nullable shmem_fh_to_dentry(struct super_block *sb,
		struct fid *fid, int fh_len, int fh_type)
{
	struct inode *__single inode;
	struct dentry *dentry = NULL;
	u64 inum;

	if (fh_len < 3)
		return NULL;

	inum = __shmem_fid_u32(fid, 2);
	inum = (inum << 32) | __shmem_fid_u32(fid, 1);

	inode = ilookup5(sb, (unsigned long)(inum + __shmem_fid_u32(fid, 0)),
			shmem_match, __shmem_fid_raw_ptr(fid));
	if (inode) {
#ifdef __SAFE_C__
		dentry = __shmem_find_alias_and_iput(inode);
#else
		dentry = shmem_find_alias(inode);
		iput(inode);
#endif
	}

	return dentry;
}

static int shmem_encode_fh(struct inode *inode, __u32 *fh, int *len,
				struct inode *parent)
{
	if (*len < 3) {
		*len = 3;
		return FILEID_INVALID;
	}

	if (__shmem_inode_unhashed(inode)) {
		/* Unfortunately insert_inode_hash is not idempotent,
		 * so as we hash inodes here rather than at creation
		 * time, we need a lock to ensure we only try
		 * to do it once
		 */
		__unsafe static DEFINE_SPINLOCK(lock);
		spin_lock(&lock);
		if (__shmem_inode_unhashed(inode))
			__insert_inode_hash(inode,
					    inode->i_ino + inode->i_generation);
		spin_unlock(&lock);
	}

	__shmem_encode_fh_raw(fh, inode->i_generation, inode->i_ino);

	*len = 3;
	return 1;
}

static const struct export_operations shmem_export_ops = {
	.get_parent     = shmem_get_parent,
	.encode_fh      = shmem_encode_fh,
	.fh_to_dentry	= shmem_fh_to_dentry,
};

enum shmem_param {
	Opt_gid,
	Opt_huge,
	Opt_mode,
	Opt_mpol,
	Opt_nr_blocks,
	Opt_nr_inodes,
	Opt_size,
	Opt_uid,
	Opt_inode32,
	Opt_inode64,
	Opt_noswap,
	Opt_quota,
	Opt_usrquota,
	Opt_grpquota,
	Opt_usrquota_block_hardlimit,
	Opt_usrquota_inode_hardlimit,
	Opt_grpquota_block_hardlimit,
	Opt_grpquota_inode_hardlimit,
	Opt_casefold_version,
	Opt_casefold,
	Opt_strict_encoding,
};

static const struct constant_table shmem_param_enums_huge[] = {
	{"never",	SHMEM_HUGE_NEVER },
	{"always",	SHMEM_HUGE_ALWAYS },
	{"within_size",	SHMEM_HUGE_WITHIN_SIZE },
	{"advise",	SHMEM_HUGE_ADVISE },
	{}
};

const struct fs_parameter_spec shmem_fs_parameters[] = {
	fsparam_gid   ("gid",		Opt_gid),
	fsparam_enum  ("huge",		Opt_huge,  shmem_param_enums_huge),
	fsparam_u32oct("mode",		Opt_mode),
	fsparam_string("mpol",		Opt_mpol),
	fsparam_string("nr_blocks",	Opt_nr_blocks),
	fsparam_string("nr_inodes",	Opt_nr_inodes),
	fsparam_string("size",		Opt_size),
	fsparam_uid   ("uid",		Opt_uid),
	fsparam_flag  ("inode32",	Opt_inode32),
	fsparam_flag  ("inode64",	Opt_inode64),
	fsparam_flag  ("noswap",	Opt_noswap),
#ifdef CONFIG_TMPFS_QUOTA
	fsparam_flag  ("quota",		Opt_quota),
	fsparam_flag  ("usrquota",	Opt_usrquota),
	fsparam_flag  ("grpquota",	Opt_grpquota),
	fsparam_string("usrquota_block_hardlimit", Opt_usrquota_block_hardlimit),
	fsparam_string("usrquota_inode_hardlimit", Opt_usrquota_inode_hardlimit),
	fsparam_string("grpquota_block_hardlimit", Opt_grpquota_block_hardlimit),
	fsparam_string("grpquota_inode_hardlimit", Opt_grpquota_inode_hardlimit),
#endif
	fsparam_string("casefold",	Opt_casefold_version),
	fsparam_flag  ("casefold",	Opt_casefold),
	fsparam_flag  ("strict_encoding", Opt_strict_encoding),
	{}
};

#if IS_ENABLED(CONFIG_UNICODE)
static int shmem_parse_opt_casefold(struct fs_context *fc, struct fs_parameter *param,
				    bool latest_version)
{
#ifdef __SAFE_C__
	struct shmem_options *__single ctx;

	__unsafe { ctx = __unsafe_forge_single(struct shmem_options *, fc->fs_private); }
#else
	struct shmem_options *ctx = fc->fs_private;
#endif
	int version = UTF8_LATEST;
	struct unicode_map *encoding;
	char *version_str = param->string + 5;

	if (ctx->encoding)
		return __shmem_invalfc(fc, "casefold parameter cannot be specified twice\n");

	if (!latest_version) {
		if (strncmp(param->string, "utf8-", 5))
			return __shmem_invalfc(fc, "Only UTF-8 encodings are supported "
				       "in the format: utf8-<version number>");

		version = utf8_parse_version(version_str);
		if (version < 0)
			return __shmem_invalfc(fc, "Invalid UTF-8 version: %s", version_str);
	}

	encoding = utf8_load(version);

	if (IS_ERR(encoding)) {
		return __shmem_invalfc(fc, "Failed loading UTF-8 version: utf8-%u.%u.%u\n",
			       unicode_major(version), unicode_minor(version),
			       unicode_rev(version));
	}

	pr_info("tmpfs: Using encoding : utf8-%u.%u.%u\n",
		unicode_major(version), unicode_minor(version), unicode_rev(version));

	ctx->encoding = encoding;

	return 0;
}
#else
static int shmem_parse_opt_casefold(struct fs_context *fc, struct fs_parameter *param,
				    bool latest_version)
{
	return __shmem_invalfc(fc, "tmpfs: Kernel not built with CONFIG_UNICODE\n");
}
#endif

static int shmem_parse_one(struct fs_context *fc, struct fs_parameter *param)
{
	struct shmem_options *__single ctx;
	struct fs_parse_result result;
	unsigned long long size;
	struct __shmem_cstr_box rest_box = { };
	int opt;
	kuid_t kuid;
	kgid_t kgid;

	opt = fs_parse(fc, shmem_fs_parameters, param, &result);
	if (opt < 0)
		return opt;
	ctx = __shmem_fc_options(fc);

	switch (opt) {
	case Opt_size:
		size = __shmem_memparse(param, &rest_box);
		if (__shmem_cstr_first(&rest_box) == '%') {
			size <<= PAGE_SHIFT;
			size *= totalram_pages();
			do_div(size, 100);
			__shmem_cstr_advance(&rest_box);
		}
		if (__shmem_cstr_first(&rest_box))
			goto bad_value;
		ctx->blocks = DIV_ROUND_UP(size, PAGE_SIZE);
		ctx->seen |= SHMEM_SEEN_BLOCKS;
		break;
	case Opt_nr_blocks:
		ctx->blocks = __shmem_memparse(param, &rest_box);
		if (__shmem_cstr_first(&rest_box) || ctx->blocks > LONG_MAX)
			goto bad_value;
		ctx->seen |= SHMEM_SEEN_BLOCKS;
		break;
	case Opt_nr_inodes:
		ctx->inodes = __shmem_memparse(param, &rest_box);
		if (__shmem_cstr_first(&rest_box) || ctx->inodes > ULONG_MAX / BOGO_INODE_SIZE)
			goto bad_value;
		ctx->seen |= SHMEM_SEEN_INODES;
		break;
	case Opt_mode:
		ctx->mode = result.uint_32 & 07777;
		break;
	case Opt_uid:
		kuid = result.uid;

		/*
		 * The requested uid must be representable in the
		 * filesystem's idmapping.
		 */
		if (!__shmem_kuid_has_mapping(fc, kuid))
			goto bad_value;

		ctx->uid = kuid;
		break;
	case Opt_gid:
		kgid = result.gid;

		/*
		 * The requested gid must be representable in the
		 * filesystem's idmapping.
		 */
		if (!__shmem_kgid_has_mapping(fc, kgid))
			goto bad_value;

		ctx->gid = kgid;
		break;
	case Opt_huge:
		ctx->huge = result.uint_32;
		if (ctx->huge != SHMEM_HUGE_NEVER &&
		    !(IS_ENABLED(CONFIG_TRANSPARENT_HUGEPAGE) &&
		      has_transparent_hugepage()))
			goto unsupported_parameter;
		ctx->seen |= SHMEM_SEEN_HUGE;
		break;
	case Opt_mpol:
		if (IS_ENABLED(CONFIG_NUMA)) {
			mpol_put(__shmem_ctx_take_mpol(ctx));
			if (__shmem_ctx_parse_mpol(ctx, __shmem_param_str(param)))
				goto bad_value;
			break;
		}
		goto unsupported_parameter;
	case Opt_inode32:
		ctx->full_inums = false;
		ctx->seen |= SHMEM_SEEN_INUMS;
		break;
	case Opt_inode64:
		if (sizeof(ino_t) < 8) {
			return __shmem_invalfc(fc,
				       "Cannot use inode64 with <64bit inums in kernel\n");
		}
		ctx->full_inums = true;
		ctx->seen |= SHMEM_SEEN_INUMS;
		break;
	case Opt_noswap:
		if ((fc->user_ns != &init_user_ns) || !capable(CAP_SYS_ADMIN)) {
			return __shmem_invalfc(fc,
				       "Turning off swap in unprivileged tmpfs mounts unsupported");
		}
		ctx->noswap = true;
		break;
	case Opt_quota:
		if (fc->user_ns != &init_user_ns)
			return __shmem_invalfc(fc, "Quotas in unprivileged tmpfs mounts are unsupported");
		ctx->seen |= SHMEM_SEEN_QUOTA;
		ctx->quota_types |= (QTYPE_MASK_USR | QTYPE_MASK_GRP);
		break;
	case Opt_usrquota:
		if (fc->user_ns != &init_user_ns)
			return __shmem_invalfc(fc, "Quotas in unprivileged tmpfs mounts are unsupported");
		ctx->seen |= SHMEM_SEEN_QUOTA;
		ctx->quota_types |= QTYPE_MASK_USR;
		break;
	case Opt_grpquota:
		if (fc->user_ns != &init_user_ns)
			return __shmem_invalfc(fc, "Quotas in unprivileged tmpfs mounts are unsupported");
		ctx->seen |= SHMEM_SEEN_QUOTA;
		ctx->quota_types |= QTYPE_MASK_GRP;
		break;
	case Opt_usrquota_block_hardlimit:
		size = __shmem_memparse(param, &rest_box);
		if (__shmem_cstr_first(&rest_box) || !size)
			goto bad_value;
		if (size > SHMEM_QUOTA_MAX_SPC_LIMIT)
			return __shmem_invalfc(fc,
				       "User quota block hardlimit too large.");
		ctx->qlimits.usrquota_bhardlimit = size;
		break;
	case Opt_grpquota_block_hardlimit:
		size = __shmem_memparse(param, &rest_box);
		if (__shmem_cstr_first(&rest_box) || !size)
			goto bad_value;
		if (size > SHMEM_QUOTA_MAX_SPC_LIMIT)
			return __shmem_invalfc(fc,
				       "Group quota block hardlimit too large.");
		ctx->qlimits.grpquota_bhardlimit = size;
		break;
	case Opt_usrquota_inode_hardlimit:
		size = __shmem_memparse(param, &rest_box);
		if (__shmem_cstr_first(&rest_box) || !size)
			goto bad_value;
		if (size > SHMEM_QUOTA_MAX_INO_LIMIT)
			return __shmem_invalfc(fc,
				       "User quota inode hardlimit too large.");
		ctx->qlimits.usrquota_ihardlimit = size;
		break;
	case Opt_grpquota_inode_hardlimit:
		size = __shmem_memparse(param, &rest_box);
		if (__shmem_cstr_first(&rest_box) || !size)
			goto bad_value;
		if (size > SHMEM_QUOTA_MAX_INO_LIMIT)
			return __shmem_invalfc(fc,
				       "Group quota inode hardlimit too large.");
		ctx->qlimits.grpquota_ihardlimit = size;
		break;
	case Opt_casefold_version:
		return shmem_parse_opt_casefold(fc, param, false);
	case Opt_casefold:
		return shmem_parse_opt_casefold(fc, param, true);
	case Opt_strict_encoding:
#if IS_ENABLED(CONFIG_UNICODE)
		ctx->strict_encoding = true;
		break;
#else
		return __shmem_invalfc(fc, "tmpfs: Kernel not built with CONFIG_UNICODE\n");
#endif
	}
	return 0;

unsupported_parameter:
	return __shmem_invalfc_unsup(fc, param);
bad_value:
	return __shmem_invalfc_bad(fc, param);
}

__unsafe static char *shmem_next_opt(char *_Unchecked *s)
{
#ifdef __SAFE_C__
	__unsafe {
		char *__null_terminated sbegin =
			__unsafe_forge_null_terminated(char *, *s);
		char *__null_terminated p;

		if (!sbegin)
			return __unsafe_forge_single(char *, 0);

		/*
		 * NUL-terminate this option: unfortunately,
		 * mount options form a comma-separated list,
		 * but mpol's nodelist may also contain commas.
		 */
		for (;;) {
			p = strchr(__unsafe_forge_null_terminated(const char *, *s), ',');
			if (!p)
				break;
			*s = __unsafe_forge_single(char *, p + 1);
			if (!isdigit(*(p + 1))) {
				*p = '\0';
				return __unsafe_forge_single(char *, sbegin);
			}
		}

		*s = __unsafe_forge_single(char *, 0);
		return __unsafe_forge_single(char *, sbegin);
	}
#else
	char *sbegin = *s;
	char *p;

	if (sbegin == NULL)
		return NULL;

	/*
	 * NUL-terminate this option: unfortunately,
	 * mount options form a comma-separated list,
	 * but mpol's nodelist may also contain commas.
	 */
	for (;;) {
		p = strchr(*s, ',');
		if (p == NULL)
			break;
		*s = p + 1;
		if (!isdigit(*(p+1))) {
			*p = '\0';
			return sbegin;
		}
	}

	*s = NULL;
	return sbegin;
#endif
}

#ifdef __SAFE_C__
__unsafe static inline int __shmem_parse_monolithic_sep(struct fs_context *f, void *d)
{
	return vfs_parse_monolithic_sep(f, d, shmem_next_opt);
}
#endif

static int shmem_parse_monolithic(struct fs_context *fc, void *data)
{
#ifdef __SAFE_C__
	return __shmem_parse_monolithic_sep(fc, data);
#else
	return vfs_parse_monolithic_sep(fc, data, shmem_next_opt);
#endif
}

/*
 * Reconfigure a shmem filesystem.
 */
static int shmem_reconfigure(struct fs_context *fc)
{
	struct shmem_options *__single ctx = __shmem_fc_options(fc);
	struct dentry *__safec_nullable root = __shmem_fc_root(fc);
	struct shmem_sb_info *sbinfo;
	unsigned long used_isp;
	struct mempolicy *mpol = NULL;
	const char *__null_terminated err;

	if (!root)
		return -EINVAL;
	{
		unsigned int ctx_seen = ctx->seen;
		u64 ctx_blocks = ctx->blocks;
		u64 ctx_inodes = ctx->inodes;
		bool ctx_full_inums = ctx->full_inums;

		sbinfo = SHMEM_SB(__shmem_dentry_sb(root));

		raw_spin_lock(&sbinfo->stat_lock);
		used_isp = sbinfo->max_inodes * BOGO_INODE_SIZE - sbinfo->free_ispace;

		if ((ctx_seen & SHMEM_SEEN_BLOCKS) && ctx_blocks) {
			if (!sbinfo->max_blocks) {
				err = "Cannot retroactively limit size";
				goto out;
			}
			if (percpu_counter_compare(&sbinfo->used_blocks,
						   ctx_blocks) > 0) {
				err = "Too small a size for current use";
				goto out;
			}
		}
		if ((ctx_seen & SHMEM_SEEN_INODES) && ctx_inodes) {
			if (!sbinfo->max_inodes) {
				err = "Cannot retroactively limit inodes";
				goto out;
			}
			if (ctx_inodes * BOGO_INODE_SIZE < used_isp) {
				err = "Too few inodes for current use";
				goto out;
			}
		}
		if ((ctx_seen & SHMEM_SEEN_INUMS) && !ctx_full_inums &&
		    sbinfo->next_ino > UINT_MAX) {
			err = "Current inum too high to switch to 32-bit inums";
			goto out;
		}
	}

	/*
	 * "noswap" doesn't use fsparam_flag_no, i.e. there's no "swap"
	 * counterpart for (re-)enabling swap.
	 */
	ctx = __shmem_fc_options(fc);
	if (ctx->noswap && !sbinfo->noswap) {
		err = "Cannot disable swap on remount";
		goto out;
	}

	if (ctx->seen & SHMEM_SEEN_QUOTA &&
	    !sb_any_quota_loaded(__shmem_dentry_sb(root))) {
		err = "Cannot enable quota on remount";
		goto out;
	}
	sbinfo = SHMEM_SB(__shmem_dentry_sb(root));
	ctx = __shmem_fc_options(fc);

#ifdef CONFIG_TMPFS_QUOTA
#define CHANGED_LIMIT(name)						\
	(ctx->qlimits.name## hardlimit &&				\
	(ctx->qlimits.name## hardlimit != sbinfo->qlimits.name## hardlimit))

	if (CHANGED_LIMIT(usrquota_b) || CHANGED_LIMIT(usrquota_i) ||
	    CHANGED_LIMIT(grpquota_b) || CHANGED_LIMIT(grpquota_i)) {
		err = "Cannot change global quota limit on remount";
		goto out;
	}
#endif /* CONFIG_TMPFS_QUOTA */

	if (ctx->seen & SHMEM_SEEN_HUGE)
		sbinfo->huge = ctx->huge;
	if (ctx->seen & SHMEM_SEEN_INUMS)
		sbinfo->full_inums = ctx->full_inums;
	if (ctx->seen & SHMEM_SEEN_BLOCKS)
		sbinfo->max_blocks  = ctx->blocks;
	if (ctx->seen & SHMEM_SEEN_INODES) {
		sbinfo->max_inodes  = ctx->inodes;
		sbinfo->free_ispace = ctx->inodes * BOGO_INODE_SIZE - used_isp;
	}

	/*
	 * Preserve previous mempolicy unless mpol remount option was specified.
	 */
	mpol = __shmem_reconf_finish_unlock(fc);
	mpol_put(mpol);
	return 0;
out:
	sbinfo = SHMEM_SB(__shmem_dentry_sb(root));
	raw_spin_unlock(&sbinfo->stat_lock);
	return __shmem_invalfc_msg(fc, err);
}

#ifdef __SAFE_C__
__unsafe
#endif
static int shmem_show_options(struct seq_file *seq, struct dentry *root)
{
	struct shmem_sb_info *sbinfo = SHMEM_SB(__shmem_dentry_sb(root));
	struct mempolicy *mpol;

	if (sbinfo->max_blocks != shmem_default_max_blocks())
		seq_printf(seq, ",size=%luk", K(sbinfo->max_blocks));
	if (sbinfo->max_inodes != shmem_default_max_inodes())
		seq_printf(seq, ",nr_inodes=%lu", sbinfo->max_inodes);
	if (sbinfo->mode != (0777 | S_ISVTX))
		seq_printf(seq, ",mode=%03ho", sbinfo->mode);
	if (!uid_eq(sbinfo->uid, GLOBAL_ROOT_UID))
		seq_printf(seq, ",uid=%u",
				from_kuid_munged(&init_user_ns, sbinfo->uid));
	if (!gid_eq(sbinfo->gid, GLOBAL_ROOT_GID))
		seq_printf(seq, ",gid=%u",
				from_kgid_munged(&init_user_ns, sbinfo->gid));

	/*
	 * Showing inode{64,32} might be useful even if it's the system default,
	 * since then people don't have to resort to checking both here and
	 * /proc/config.gz to confirm 64-bit inums were successfully applied
	 * (which may not even exist if IKCONFIG_PROC isn't enabled).
	 *
	 * We hide it when inode64 isn't the default and we are using 32-bit
	 * inodes, since that probably just means the feature isn't even under
	 * consideration.
	 *
	 * As such:
	 *
	 *                     +-----------------+-----------------+
	 *                     | TMPFS_INODE64=y | TMPFS_INODE64=n |
	 *  +------------------+-----------------+-----------------+
	 *  | full_inums=true  | show            | show            |
	 *  | full_inums=false | show            | hide            |
	 *  +------------------+-----------------+-----------------+
	 *
	 */
	if (IS_ENABLED(CONFIG_TMPFS_INODE64) || sbinfo->full_inums)
		seq_printf(seq, ",inode%d", (sbinfo->full_inums ? 64 : 32));
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	/* Rightly or wrongly, show huge mount option unmasked by shmem_huge */
	if (sbinfo->huge)
		seq_printf(seq, ",huge=%s", shmem_format_huge(sbinfo->huge));
#endif
	mpol = shmem_get_sbmpol(sbinfo);
	shmem_show_mpol(seq, mpol);
	mpol_put(mpol);
	if (sbinfo->noswap)
		seq_printf(seq, ",noswap");
#ifdef CONFIG_TMPFS_QUOTA
	if (sb_has_quota_active(__shmem_dentry_sb(root), USRQUOTA))
		seq_printf(seq, ",usrquota");
	if (sb_has_quota_active(__shmem_dentry_sb(root), GRPQUOTA))
		seq_printf(seq, ",grpquota");
	if (sbinfo->qlimits.usrquota_bhardlimit)
		seq_printf(seq, ",usrquota_block_hardlimit=%lld",
			   sbinfo->qlimits.usrquota_bhardlimit);
	if (sbinfo->qlimits.grpquota_bhardlimit)
		seq_printf(seq, ",grpquota_block_hardlimit=%lld",
			   sbinfo->qlimits.grpquota_bhardlimit);
	if (sbinfo->qlimits.usrquota_ihardlimit)
		seq_printf(seq, ",usrquota_inode_hardlimit=%lld",
			   sbinfo->qlimits.usrquota_ihardlimit);
	if (sbinfo->qlimits.grpquota_ihardlimit)
		seq_printf(seq, ",grpquota_inode_hardlimit=%lld",
			   sbinfo->qlimits.grpquota_ihardlimit);
#endif
	return 0;
}

#endif /* CONFIG_TMPFS */

static void shmem_put_super(struct super_block *sb)
{
	struct shmem_sb_info *sbinfo = SHMEM_SB(sb);

#if IS_ENABLED(CONFIG_UNICODE)
	if (sb->s_encoding)
		utf8_unload(sb->s_encoding);
#endif

#ifdef CONFIG_TMPFS_QUOTA
	shmem_disable_quotas(sb);
#endif
	__shmem_free_ino_batch(sbinfo);
	percpu_counter_destroy(&sbinfo->used_blocks);
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	list_lru_destroy(&sbinfo->shrinklist);
#endif
	__unsafe { mpol_put(sbinfo->mpol); }
#ifdef CONFIG_TMPFS_XATTR
	simple_xattr_cache_cleanup(&sbinfo->xa_cache);
#endif
	__shmem_free_sbinfo(sb);
}

#if IS_ENABLED(CONFIG_UNICODE) && defined(CONFIG_TMPFS)
static const struct dentry_operations shmem_ci_dentry_ops = {
	.d_hash = generic_ci_d_hash,
	.d_compare = generic_ci_d_compare,
};
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline void
__shmem_init_root_uid_gid(struct inode *inode)
{
	struct shmem_sb_info *sbinfo_u = SHMEM_SB(__shmem_inode_sb(inode));

	inode->i_uid = sbinfo_u->uid;
	inode->i_gid = sbinfo_u->gid;
}
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline int
__shmem_fill_super_root(struct super_block *sb)
{
	struct shmem_sb_info *sbinfo_u = SHMEM_SB(sb);
	struct inode *inode = __shmem_get_nop_inode(sb, S_IFDIR | sbinfo_u->mode,
						    0,
						    mk_vma_flags(VMA_NORESERVE_BIT));

	if (IS_ERR(inode))
		return PTR_ERR(inode);
	inode->i_uid = sbinfo_u->uid;
	inode->i_gid = sbinfo_u->gid;
	if (!__shmem_sb_make_root(sb, inode))
		return -ENOMEM;
	return 0;
}
#endif

static int shmem_fill_super(struct super_block *sb, struct fs_context *fc)
{
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	static struct lock_class_key shmem_unused_huge_lock_key;
#endif
	struct shmem_options *__single ctx = __shmem_fc_options(fc);
	struct inode *__single inode;
	struct shmem_sb_info *sbinfo;
	int error = -ENOMEM;

	sbinfo = __shmem_alloc_sbinfo(sb);
	if (!sbinfo)
		return error;

#ifdef CONFIG_TMPFS
	/*
	 * Per default we only allow half of the physical ram per
	 * tmpfs instance, limiting inodes to one per page of lowmem;
	 * but the internal instance is left unlimited.
	 */
	if (!(sb->s_flags & SB_KERNMOUNT)) {
		if (!(ctx->seen & SHMEM_SEEN_BLOCKS))
			ctx->blocks = shmem_default_max_blocks();
		if (!(ctx->seen & SHMEM_SEEN_INODES))
			ctx->inodes = shmem_default_max_inodes();
		if (!(ctx->seen & SHMEM_SEEN_INUMS))
			ctx->full_inums = IS_ENABLED(CONFIG_TMPFS_INODE64);
		sbinfo->noswap = ctx->noswap;
	} else {
		sb->s_flags |= SB_NOUSER;
	}
	__shmem_set_sb_export_op(sb, &shmem_export_ops);
	sb->s_flags |= SB_NOSEC;

#if IS_ENABLED(CONFIG_UNICODE)
	if (!ctx->encoding && ctx->strict_encoding) {
		pr_err("tmpfs: strict_encoding option without encoding is forbidden\n");
		error = -EINVAL;
		goto failed;
	}

	if (ctx->encoding) {
		sb->s_encoding = ctx->encoding;
		ctx->encoding = NULL;
		set_default_d_op(sb, &shmem_ci_dentry_ops);
		if (ctx->strict_encoding)
			sb->s_encoding_flags = SB_ENC_STRICT_MODE_FL;
	}
#endif

#else
	sb->s_flags |= SB_NOUSER;
#endif /* CONFIG_TMPFS */
	sb->s_d_flags |= DCACHE_DONTCACHE;
	sbinfo = SHMEM_SB(sb);
	sbinfo->max_blocks = ctx->blocks;
	sbinfo->max_inodes = ctx->inodes;
	sbinfo->free_ispace = sbinfo->max_inodes * BOGO_INODE_SIZE;
	if (sb->s_flags & SB_KERNMOUNT) {
		if (__shmem_alloc_ino_batch(sbinfo))
			goto failed;
	}
	sbinfo->uid = ctx->uid;
	sbinfo->gid = ctx->gid;
	sbinfo->full_inums = ctx->full_inums;
	sbinfo->mode = ctx->mode;
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	if (ctx->seen & SHMEM_SEEN_HUGE)
		sbinfo->huge = ctx->huge;
	else
		sbinfo->huge = tmpfs_huge;
#endif
	if (__shmem_ctx_mpol(ctx))
		sbinfo->mpol = __shmem_ctx_take_mpol(ctx);

	raw_spin_lock_init(&sbinfo->stat_lock);
	if (percpu_counter_init(&sbinfo->used_blocks, 0, GFP_KERNEL))
		goto failed;

#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	if (list_lru_init_memcg_key(&sbinfo->shrinklist, sb->s_shrink,
				    &shmem_unused_huge_lock_key))
		goto failed;
#endif

	sb->s_maxbytes = MAX_LFS_FILESIZE;
	sb->s_blocksize = PAGE_SIZE;
	sb->s_blocksize_bits = PAGE_SHIFT;
	sb->s_magic = TMPFS_MAGIC;
	__shmem_set_sb_s_op(sb, &shmem_ops);
	sb->s_time_gran = 1;
#ifdef CONFIG_TMPFS_XATTR
	sb->s_xattr = shmem_xattr_handlers;
#endif
#ifdef CONFIG_TMPFS_POSIX_ACL
	sb->s_flags |= SB_POSIXACL;
#endif
	__shmem_super_set_random_uuid(sb);

#ifdef CONFIG_TMPFS_QUOTA
	if (ctx->seen & SHMEM_SEEN_QUOTA) {
		sb->dq_op = &shmem_quota_operations;
		sb->s_qcop = &dquot_quotactl_sysfile_ops;
		sb->s_quota_types = QTYPE_MASK_USR | QTYPE_MASK_GRP;

		/* Copy the default limits from ctx into sbinfo */
		memcpy(&sbinfo->qlimits, &ctx->qlimits,
		       sizeof(struct shmem_quota_limits));

		if (shmem_enable_quotas(sb, ctx->quota_types))
			goto failed;
	}
#endif /* CONFIG_TMPFS_QUOTA */

#ifdef __SAFE_C__
	error = __shmem_fill_super_root(sb);
	if (error)
		goto failed;
	return 0;
#else
	inode = __shmem_get_nop_inode(sb, S_IFDIR | SHMEM_SB(sb)->mode, 0,
				      mk_vma_flags(VMA_NORESERVE_BIT));
	if (IS_ERR(inode)) {
		error = PTR_ERR(inode);
		goto failed;
	}
	sbinfo = SHMEM_SB(sb);
	inode->i_uid = sbinfo->uid;
	inode->i_gid = sbinfo->gid;
	if (!__shmem_sb_make_root(sb, inode))
		goto failed;
	return 0;
#endif

failed:
	shmem_put_super(sb);
	return error;
}

static int shmem_get_tree(struct fs_context *fc)
{
	return get_tree_nodev(fc, shmem_fill_super);
}

static void shmem_free_fc(struct fs_context *fc)
{
	struct shmem_options *__safec_nullable __single ctx =
		__shmem_fc_options_nullable(fc);

	if (ctx) {
#if IS_ENABLED(CONFIG_UNICODE)
		utf8_unload(ctx->encoding);
#endif
		mpol_put(__shmem_ctx_take_mpol(ctx));
		__shmem_free_ctx(ctx);
	}
}

static const struct fs_context_operations shmem_fs_context_ops = {
	.free			= shmem_free_fc,
	.get_tree		= shmem_get_tree,
#ifdef CONFIG_TMPFS
	.parse_monolithic	= shmem_parse_monolithic,
	.parse_param		= shmem_parse_one,
	.reconfigure		= shmem_reconfigure,
#endif
};

#ifdef __SAFE_C__
struct __shmem_kmem_cache_box {
	struct kmem_cache *_Unchecked __safec_nullable ptr;
};
__unsafe static struct __shmem_kmem_cache_box __shmem_inode_cachep_box __ro_after_init;

__unsafe static inline struct shmem_inode_info *__safec_nullable
__shmem_alloc_inode_sb(struct super_block *sb)
{
	if (!__shmem_inode_cachep_box.ptr)
		return NULL;
	return alloc_inode_sb(sb, __shmem_inode_cachep_box.ptr, GFP_KERNEL);
}
static inline void __shmem_free_inode_cache(struct shmem_inode_info *info)
{
	__unsafe {
		if (__shmem_inode_cachep_box.ptr)
			kmem_cache_free(__shmem_inode_cachep_box.ptr,
					__shmem_info_to_ptr(info));
	}
}
__unsafe static inline struct shmem_inode_info *__shmem_void_to_info(void *foo)
{
	return __unsafe_forge_single(struct shmem_inode_info *, foo);
}
static inline void __shmem_create_inode_cache(void (*ctor)(void *))
{
	__unsafe {
		__shmem_inode_cachep_box.ptr = kmem_cache_create("shmem_inode_cache",
					sizeof(struct shmem_inode_info),
					0, SLAB_PANIC|SLAB_ACCOUNT, ctor);
	}
}
static inline void __shmem_destroy_inode_cache(void)
{
	__unsafe {
		if (__shmem_inode_cachep_box.ptr)
			kmem_cache_destroy(__shmem_inode_cachep_box.ptr);
	}
}
#else
static struct kmem_cache *__safec_nullable shmem_inode_cachep __ro_after_init;
#define __shmem_alloc_inode_sb(sb)	alloc_inode_sb((sb), shmem_inode_cachep, GFP_KERNEL)
#define __shmem_free_inode_cache(info)	kmem_cache_free(shmem_inode_cachep, __shmem_info_to_ptr(info))
#define __shmem_void_to_info(foo)	((struct shmem_inode_info *)(foo))
#define __shmem_create_inode_cache(ctor) \
	(shmem_inode_cachep = kmem_cache_create("shmem_inode_cache", \
		sizeof(struct shmem_inode_info), 0, SLAB_PANIC|SLAB_ACCOUNT, (ctor)))
#define __shmem_destroy_inode_cache() \
	do { if (shmem_inode_cachep) kmem_cache_destroy(shmem_inode_cachep); } while (0)
#endif

static struct inode *__safec_nullable shmem_alloc_inode(struct super_block *sb)
{
	struct shmem_inode_info *__single __safec_nullable info =
		__shmem_alloc_inode_sb(sb);

	if (!info)
		return NULL;
	return &info->vfs_inode;
}

static void shmem_free_in_core_inode(struct inode *inode)
{
	if (S_ISLNK(inode->i_mode))
		kfree(__shmem_inode_i_link(inode));
	__shmem_free_inode_cache(__shmem_i(inode));
}

static void shmem_destroy_inode(struct inode *inode)
{
#ifdef CONFIG_NUMA
	if (S_ISREG(inode->i_mode))
		mpol_free_shared_policy(&__shmem_i(inode)->policy);
#endif
	if (S_ISDIR(inode->i_mode))
		simple_offset_destroy(shmem_get_offset_ctx(inode));
}

static void shmem_init_inode(void *foo)
{
	struct shmem_inode_info *__single info = __shmem_void_to_info(foo);

	inode_init_once(&info->vfs_inode);
}

static void __init shmem_init_inodecache(void)
{
	__shmem_create_inode_cache(shmem_init_inode);
}

static void __init shmem_destroy_inodecache(void)
{
	__shmem_destroy_inode_cache();
}

/* Keep the page in page cache instead of truncating it */
static int shmem_error_remove_folio(struct address_space *mapping,
				   struct folio *folio)
{
	return MF_DELAYED;
}

static const struct address_space_operations shmem_aops = {
	.dirty_folio	= noop_dirty_folio,
#ifdef CONFIG_TMPFS
	.write_begin	= shmem_write_begin,
	.write_end	= shmem_write_end,
#endif
#ifdef CONFIG_MIGRATION
	.migrate_folio	= migrate_folio,
#endif
	.error_remove_folio = shmem_error_remove_folio,
};

static const struct file_operations shmem_file_operations = {
	.mmap_prepare	= shmem_mmap_prepare,
	.open		= shmem_file_open,
	.get_unmapped_area = shmem_get_unmapped_area,
#ifdef CONFIG_TMPFS
	.llseek		= shmem_file_llseek,
	.read_iter	= shmem_file_read_iter,
	.write_iter	= shmem_file_write_iter,
	.fsync		= noop_fsync,
	.splice_read	= shmem_file_splice_read,
	.splice_write	= iter_file_splice_write,
	.fallocate	= shmem_fallocate,
	.setlease	= generic_setlease,
#endif
};

#ifdef CONFIG_TMPFS_POSIX_ACL
static int shmem_set_acl(const struct mnt_idmap *idmap, struct dentry *dentry,
		struct posix_acl *acl, int type)
{
	struct inode *inode = __shmem_dentry_inode(dentry);
	umode_t mode = inode->i_mode;
	int error;

	if (type == ACL_TYPE_ACCESS) {
		error = posix_acl_equiv_mode(acl, &mode);
		if (error < 0)
			return error;
		error = memfd_check_seals_mode(__shmem_i(inode)->seals,
					       inode->i_mode, mode);
		if (error)
			return error;
	}
	return simple_set_acl(idmap, dentry, acl, type);
}
#else
#define shmem_set_acl simple_set_acl
#endif

static const struct inode_operations shmem_inode_operations = {
	.getattr	= shmem_getattr,
	.setattr	= shmem_setattr,
#ifdef CONFIG_TMPFS_XATTR
	.listxattr	= shmem_listxattr,
	.set_acl	= shmem_set_acl,
	.fileattr_get	= shmem_fileattr_get,
	.fileattr_set	= shmem_fileattr_set,
#endif
};

static const struct inode_operations shmem_dir_inode_operations = {
#ifdef CONFIG_TMPFS
	.getattr	= shmem_getattr,
	.create		= shmem_create,
	.lookup		= simple_lookup,
	.link		= shmem_link,
	.unlink		= shmem_unlink,
	.symlink	= shmem_symlink,
	.mkdir		= shmem_mkdir,
	.rmdir		= shmem_rmdir,
	.mknod		= shmem_mknod,
	.rename		= shmem_rename2,
	.tmpfile	= shmem_tmpfile,
	.get_offset_ctx	= shmem_get_offset_ctx,
#endif
#ifdef CONFIG_TMPFS_XATTR
	.listxattr	= shmem_listxattr,
	.fileattr_get	= shmem_fileattr_get,
	.fileattr_set	= shmem_fileattr_set,
#endif
#ifdef CONFIG_TMPFS_POSIX_ACL
	.setattr	= shmem_setattr,
	.set_acl	= simple_set_acl,
#endif
};

static const struct inode_operations shmem_special_inode_operations = {
	.getattr	= shmem_getattr,
#ifdef CONFIG_TMPFS_XATTR
	.listxattr	= shmem_listxattr,
#endif
#ifdef CONFIG_TMPFS_POSIX_ACL
	.setattr	= shmem_setattr,
	.set_acl	= simple_set_acl,
#endif
};

static const struct super_operations shmem_ops = {
	.alloc_inode	= shmem_alloc_inode,
	.free_inode	= shmem_free_in_core_inode,
	.destroy_inode	= shmem_destroy_inode,
#ifdef CONFIG_TMPFS
	.statfs		= shmem_statfs,
	.show_options	= shmem_show_options,
#endif
#ifdef CONFIG_TMPFS_QUOTA
	.get_dquots	= shmem_get_dquots,
#endif
	.evict_inode	= shmem_evict_inode,
	.drop_inode	= inode_just_drop,
	.put_super	= shmem_put_super,
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	.nr_cached_objects	= shmem_unused_huge_count,
	.free_cached_objects	= shmem_unused_huge_scan,
#endif
};

static const struct vm_operations_struct shmem_vm_ops = {
	.fault		= shmem_fault,
	.map_pages	= filemap_map_pages,
#ifdef CONFIG_NUMA
	.set_policy     = shmem_set_policy,
	.get_policy     = shmem_get_policy,
#endif
#ifdef CONFIG_USERFAULTFD
	.uffd_ops	= &shmem_uffd_ops,
#endif
};

static const struct vm_operations_struct shmem_anon_vm_ops = {
	.fault		= shmem_fault,
	.map_pages	= filemap_map_pages,
#ifdef CONFIG_NUMA
	.set_policy     = shmem_set_policy,
	.get_policy     = shmem_get_policy,
#endif
#ifdef CONFIG_USERFAULTFD
	.uffd_ops	= &shmem_uffd_ops,
#endif
};

int shmem_init_fs_context(struct fs_context *fc)
{
	struct shmem_options *ctx;

	ctx = __shmem_alloc_fc_options(fc);
	if (!ctx)
		return -ENOMEM;

	ctx->mode = 0777 | S_ISVTX;

#if IS_ENABLED(CONFIG_UNICODE)
	ctx->encoding = NULL;
#endif

	fc->ops = &shmem_fs_context_ops;
#ifdef CONFIG_TMPFS
	fc->sb_flags |= SB_I_VERSION;
#endif
	return 0;
}

__unsafe static struct file_system_type shmem_fs_type = {
	.owner		= THIS_MODULE,
	.name		= "tmpfs",
	.init_fs_context = shmem_init_fs_context,
#ifdef CONFIG_TMPFS
	.parameters	= shmem_fs_parameters,
#endif
	.kill_sb	= kill_anon_super,
	.fs_flags	= FS_USERNS_MOUNT | FS_ALLOW_IDMAP | FS_MGTIME,
};

#if defined(CONFIG_SYSFS) && defined(CONFIG_TMPFS)

#define __INIT_KOBJ_ATTR(_name, _mode, _show, _store)			\
{									\
	.attr	= { .name = __stringify(_name), .mode = _mode },	\
	.show	= _show,						\
	.store	= _store,						\
}

#define TMPFS_ATTR_W(_name, _store)				\
	static struct kobj_attribute tmpfs_attr_##_name =	\
			__INIT_KOBJ_ATTR(_name, 0200, NULL, _store)

#define TMPFS_ATTR_RW(_name, _show, _store)			\
	static struct kobj_attribute tmpfs_attr_##_name =	\
			__INIT_KOBJ_ATTR(_name, 0644, _show, _store)

#define TMPFS_ATTR_RO(_name, _show)				\
	static struct kobj_attribute tmpfs_attr_##_name =	\
			__INIT_KOBJ_ATTR(_name, 0444, _show, NULL)

#if IS_ENABLED(CONFIG_UNICODE)
static ssize_t casefold_show(struct kobject *kobj, struct kobj_attribute *a,
			char *buf)
{
		return sysfs_emit(buf, "supported\n");
}
TMPFS_ATTR_RO(casefold, casefold_show);
#endif

#ifdef __SAFE_C__
static const struct {
	const struct attribute *_Unchecked __safec_nullable attrs[2];
} tmpfs_attrs_box = {
	{
#if IS_ENABLED(CONFIG_UNICODE)
		&tmpfs_attr_casefold.attr,
#endif
		NULL,
	}
};

__unsafe static struct attribute_group tmpfs_attribute_group = {
	.name = "features"
};

__unsafe static inline void shmem_bind_tmpfs_attrs(void)
{
	tmpfs_attribute_group.attrs_const =
		(const struct attribute *const *)tmpfs_attrs_box.attrs;
}
#else
static struct attribute *tmpfs_attributes[] = {
#if IS_ENABLED(CONFIG_UNICODE)
	&tmpfs_attr_casefold.attr,
#endif
	NULL
};

static const struct attribute_group tmpfs_attribute_group = {
	.attrs = tmpfs_attributes,
	.name = "features"
};

#define shmem_bind_tmpfs_attrs() do { } while (0)
#endif

#ifdef __SAFE_C__
struct __shmem_kobj_box {
	struct kobject *_Unchecked __safec_nullable ptr;
};
__unsafe static struct __shmem_kobj_box __tmpfs_kobj_box;
static inline void __shmem_set_tmpfs_kobj(struct kobject *__safec_nullable k)
{
	__unsafe { __tmpfs_kobj_box.ptr = k; }
}
__unsafe static inline struct kobject *__safec_nullable __shmem_tmpfs_kobj(void)
{
	unsigned long p = (unsigned long)__tmpfs_kobj_box.ptr;

	return p ? __unsafe_forge_single(struct kobject *, p) : NULL;
}
__unsafe static __always_inline int __shmem_tmpfs_sysfs_init(void)
{
	struct kobject *__safec_nullable kobj;
	int ret;

	kobj = kobject_create_and_add("tmpfs", fs_kobj);
	__shmem_set_tmpfs_kobj(kobj);
	if (!kobj)
		return -ENOMEM;

	shmem_bind_tmpfs_attrs();
	ret = sysfs_create_group(kobj, &tmpfs_attribute_group);
	if (ret)
		kobject_put(kobj);

	return ret;
}
#else
static struct kobject *__safec_nullable tmpfs_kobj;
#define __shmem_set_tmpfs_kobj(k) (tmpfs_kobj = (k))
#define __shmem_tmpfs_kobj() (tmpfs_kobj)
static inline int __init __shmem_tmpfs_sysfs_init(void)
{
	struct kobject *__safec_nullable kobj;
	int ret;

	kobj = kobject_create_and_add("tmpfs", fs_kobj);
	__shmem_set_tmpfs_kobj(kobj);
	if (!kobj)
		return -ENOMEM;

	shmem_bind_tmpfs_attrs();
	ret = sysfs_create_group(kobj, &tmpfs_attribute_group);
	if (ret)
		kobject_put(kobj);

	return ret;
}
#endif

static int __init tmpfs_sysfs_init(void)
{
	return __shmem_tmpfs_sysfs_init();
}
#endif /* CONFIG_SYSFS && CONFIG_TMPFS */

#ifdef __SAFE_C__
__unsafe static __always_inline int __shmem_register_fs(void)
{
	return register_filesystem(&shmem_fs_type);
}
#else
#define __shmem_register_fs() register_filesystem(&shmem_fs_type)
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline void __shmem_kern_mount_init(void)
{
	__shmem_set_mnt(kern_mount(&shmem_fs_type));
}

__unsafe static __always_inline void __shmem_unregister_fs(void)
{
	unregister_filesystem(&shmem_fs_type);
}
#endif

void __init shmem_init(void)
{
	int error;

	shmem_init_inodecache();

#ifdef CONFIG_TMPFS_QUOTA
	register_quota_format(&shmem_quota_format);
#endif

	error = __shmem_register_fs();
	if (error) {
		pr_err("Could not register tmpfs\n");
		goto out2;
	}

#ifdef __SAFE_C__
	__shmem_kern_mount_init();
#else
	__shmem_set_mnt(kern_mount(&shmem_fs_type));
#endif
	if (IS_ERR(__shmem_mnt())) {
		error = PTR_ERR(__shmem_mnt());
		pr_err("Could not kern_mount tmpfs\n");
		goto out1;
	}

#if defined(CONFIG_SYSFS) && defined(CONFIG_TMPFS)
	error = tmpfs_sysfs_init();
	if (error) {
		pr_err("Could not init tmpfs sysfs\n");
		goto out1;
	}
#endif

#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	if (has_transparent_hugepage() && shmem_huge > SHMEM_HUGE_DENY)
		SHMEM_SB(__shmem_mnt_sb(__shmem_mnt_nonnull()))->huge = shmem_huge;
	else
		shmem_huge = SHMEM_HUGE_NEVER; /* just in case it was patched */

	/*
	 * Default to setting PMD-sized THP to inherit the global setting and
	 * disable all other multi-size THPs.
	 */
	if (!shmem_orders_configured)
		huge_shmem_orders_inherit = BIT(HPAGE_PMD_ORDER);
#endif
	return;

out1:
#ifdef __SAFE_C__
	__shmem_unregister_fs();
#else
	unregister_filesystem(&shmem_fs_type);
#endif
out2:
#ifdef CONFIG_TMPFS_QUOTA
	unregister_quota_format(&shmem_quota_format);
#endif
	shmem_destroy_inodecache();
	__shmem_set_mnt(__shmem_err_vfsmount(error));
}

#if defined(CONFIG_TRANSPARENT_HUGEPAGE) && defined(CONFIG_SYSFS)
static ssize_t shmem_enabled_show(struct kobject *kobj,
				  struct kobj_attribute *attr, char *buf)
{
	static const int values[] = {
		SHMEM_HUGE_ALWAYS,
		SHMEM_HUGE_WITHIN_SIZE,
		SHMEM_HUGE_ADVISE,
		SHMEM_HUGE_NEVER,
		SHMEM_HUGE_DENY,
		SHMEM_HUGE_FORCE,
	};
	int len = 0;
	int i;

	for (i = 0; i < ARRAY_SIZE(values); i++) {
		len += sysfs_emit_at(buf, len,
				shmem_huge == values[i] ? "%s[%s]" : "%s%s",
				i ? " " : "", shmem_format_huge(values[i]));
	}
	len += sysfs_emit_at(buf, len, "\n");

	return len;
}

static ssize_t shmem_enabled_store(struct kobject *kobj,
		struct kobj_attribute *attr, const char *buf, size_t count)
{
	char tmp[16];
	int huge, err;

	if (count + 1 > sizeof(tmp))
		return -EINVAL;
	memcpy(tmp, buf, count);
	tmp[count] = '\0';
	if (count && tmp[count - 1] == '\n')
		tmp[count - 1] = '\0';

	huge = shmem_parse_huge(tmp);
	if (huge == -EINVAL)
		return huge;

	shmem_huge = huge;
	if (shmem_huge > SHMEM_HUGE_DENY)
		SHMEM_SB(__shmem_mnt_sb(__shmem_mnt_nonnull()))->huge = shmem_huge;

	err = start_stop_khugepaged();
	return err ? err : count;
}

struct kobj_attribute shmem_enabled_attr = __ATTR_RW(shmem_enabled);
static DEFINE_SPINLOCK(huge_shmem_orders_lock);

enum huge_mode {
	HUGE_SHMEM_ENABLED_ALWAYS = 0,
	HUGE_SHMEM_ENABLED_INHERIT,
	HUGE_SHMEM_ENABLED_WITHIN_SIZE,
	HUGE_SHMEM_ENABLED_ADVISE,
	HUGE_SHMEM_ENABLED_NEVER,
};

static const char * const huge_mode_strings[] = {
	[HUGE_SHMEM_ENABLED_ALWAYS]      = "always",
	[HUGE_SHMEM_ENABLED_INHERIT]     = "inherit",
	[HUGE_SHMEM_ENABLED_WITHIN_SIZE] = "within_size",
	[HUGE_SHMEM_ENABLED_ADVISE]      = "advise",
	[HUGE_SHMEM_ENABLED_NEVER]       = "never",
};

static unsigned long * const huge_mode_orders[] = {
	[HUGE_SHMEM_ENABLED_ALWAYS]      = &huge_shmem_orders_always,
	[HUGE_SHMEM_ENABLED_INHERIT]     = &huge_shmem_orders_inherit,
	[HUGE_SHMEM_ENABLED_WITHIN_SIZE] = &huge_shmem_orders_within_size,
	[HUGE_SHMEM_ENABLED_ADVISE]      = &huge_shmem_orders_madvise,
};

static ssize_t thpsize_shmem_enabled_show(struct kobject *kobj,
					  struct kobj_attribute *attr, char *buf)
{
	int order = to_thpsize(kobj)->order;
	int active = HUGE_SHMEM_ENABLED_NEVER;
	int len = 0;
	int i;

	for (i = 0; i < ARRAY_SIZE(huge_mode_orders); i++) {
		if (test_bit(order, huge_mode_orders[i])) {
			active = i;
			break;
		}
	}

	for (i = 0; i < ARRAY_SIZE(huge_mode_strings); i++) {
		if (i == active)
			len += sysfs_emit_at(buf, len, "[%s] ",
					     huge_mode_strings[i]);
		else
			len += sysfs_emit_at(buf, len, "%s ",
					     huge_mode_strings[i]);
	}

	/* Replace trailing space with newline */
	buf[len - 1] = '\n';

	return len;
}

static bool set_shmem_enabled_mode(int order, enum huge_mode mode)
{
	bool changed = false;
	enum huge_mode idx;

	spin_lock(&huge_shmem_orders_lock);
	for (idx = 0; idx < ARRAY_SIZE(huge_mode_orders); idx++) {
		if (idx == mode)
			changed |= !__test_and_set_bit(order, huge_mode_orders[idx]);
		else
			changed |= __test_and_clear_bit(order, huge_mode_orders[idx]);
	}
	spin_unlock(&huge_shmem_orders_lock);

	return changed;
}

static ssize_t thpsize_shmem_enabled_store(struct kobject *kobj,
					   struct kobj_attribute *attr,
					   const char *buf, size_t count)
{
	int order = to_thpsize(kobj)->order;
	int mode;

	mode = sysfs_match_string(huge_mode_strings, buf);
	if (mode < 0)
		return mode;

	/* Do not override huge allocation policy with non-PMD sized mTHP */
	if (mode == HUGE_SHMEM_ENABLED_INHERIT &&
	    shmem_huge == SHMEM_HUGE_FORCE && !is_pmd_order(order))
		return -EINVAL;

	if (set_shmem_enabled_mode(order, mode)) {
		int err = start_stop_khugepaged();
		if (err)
			return err;
	} else {
		/*
		 * Recalculate watermarks even when the mode hasn't changed
		 * to preserve the legacy behavior, as this is always called
		 * inside start_stop_khugepaged().
		 */
		set_recommended_min_free_kbytes();
	}

	return count;
}

struct kobj_attribute thpsize_shmem_enabled_attr =
	__ATTR(shmem_enabled, 0644, thpsize_shmem_enabled_show, thpsize_shmem_enabled_store);
#endif /* CONFIG_TRANSPARENT_HUGEPAGE && CONFIG_SYSFS */

#if defined(CONFIG_TRANSPARENT_HUGEPAGE)

static int __init setup_transparent_hugepage_shmem(char *str)
{
	int huge;

	huge = shmem_parse_huge(str);
	if (huge == -EINVAL) {
		pr_warn("transparent_hugepage_shmem= cannot parse, ignored\n");
		return huge;
	}

	shmem_huge = huge;
	return 1;
}
__setup("transparent_hugepage_shmem=", setup_transparent_hugepage_shmem);

static int __init setup_transparent_hugepage_tmpfs(char *str)
{
	int huge;

	huge = shmem_parse_huge(str);
	if (huge < 0) {
		pr_warn("transparent_hugepage_tmpfs= cannot parse, ignored\n");
		return huge;
	}

	tmpfs_huge = huge;
	return 1;
}
__setup("transparent_hugepage_tmpfs=", setup_transparent_hugepage_tmpfs);

static char str_dup[PAGE_SIZE] __initdata;
static int __init setup_thp_shmem(char *str)
{
	char *token, *range, *policy, *subtoken;
	unsigned long always, inherit, madvise, within_size;
	char *start_size, *end_size;
	int start, end, nr;
	char *p;

	if (!str || strlen(str) + 1 > PAGE_SIZE)
		goto err;
	strscpy(str_dup, str);

	always = huge_shmem_orders_always;
	inherit = huge_shmem_orders_inherit;
	madvise = huge_shmem_orders_madvise;
	within_size = huge_shmem_orders_within_size;
	p = str_dup;
	while ((token = strsep(&p, ";")) != NULL) {
		range = strsep(&token, ":");
		policy = token;

		if (!policy)
			goto err;

		while ((subtoken = strsep(&range, ",")) != NULL) {
			if (strchr(subtoken, '-')) {
				start_size = strsep(&subtoken, "-");
				end_size = subtoken;

				start = get_order_from_str(start_size,
							   THP_ORDERS_ALL_FILE_DEFAULT);
				end = get_order_from_str(end_size,
							 THP_ORDERS_ALL_FILE_DEFAULT);
			} else {
				start_size = end_size = subtoken;
				start = end = get_order_from_str(subtoken,
								 THP_ORDERS_ALL_FILE_DEFAULT);
			}

			if (start < 0) {
				pr_err("invalid size %s in thp_shmem boot parameter\n",
				       start_size);
				goto err;
			}

			if (end < 0) {
				pr_err("invalid size %s in thp_shmem boot parameter\n",
				       end_size);
				goto err;
			}

			if (start > end)
				goto err;

			nr = end - start + 1;
			if (!strcmp(policy, "always")) {
				bitmap_set(&always, start, nr);
				bitmap_clear(&inherit, start, nr);
				bitmap_clear(&madvise, start, nr);
				bitmap_clear(&within_size, start, nr);
			} else if (!strcmp(policy, "advise")) {
				bitmap_set(&madvise, start, nr);
				bitmap_clear(&inherit, start, nr);
				bitmap_clear(&always, start, nr);
				bitmap_clear(&within_size, start, nr);
			} else if (!strcmp(policy, "inherit")) {
				bitmap_set(&inherit, start, nr);
				bitmap_clear(&madvise, start, nr);
				bitmap_clear(&always, start, nr);
				bitmap_clear(&within_size, start, nr);
			} else if (!strcmp(policy, "within_size")) {
				bitmap_set(&within_size, start, nr);
				bitmap_clear(&inherit, start, nr);
				bitmap_clear(&madvise, start, nr);
				bitmap_clear(&always, start, nr);
			} else if (!strcmp(policy, "never")) {
				bitmap_clear(&inherit, start, nr);
				bitmap_clear(&madvise, start, nr);
				bitmap_clear(&always, start, nr);
				bitmap_clear(&within_size, start, nr);
			} else {
				pr_err("invalid policy %s in thp_shmem boot parameter\n", policy);
				goto err;
			}
		}
	}

	huge_shmem_orders_always = always;
	huge_shmem_orders_madvise = madvise;
	huge_shmem_orders_inherit = inherit;
	huge_shmem_orders_within_size = within_size;
	shmem_orders_configured = true;
	return 1;

err:
	pr_warn("thp_shmem=%s: error parsing string, ignoring setting\n", str);
	return 0;
}
__setup("thp_shmem=", setup_thp_shmem);

#endif /* CONFIG_TRANSPARENT_HUGEPAGE */

#else /* !CONFIG_SHMEM */

/*
 * tiny-shmem: simple shmemfs and tmpfs using ramfs code
 *
 * This is intended for small system where the benefits of the full
 * shmem code (swap-backed and resource-limited) are outweighed by
 * their complexity. On systems without swap this code should be
 * effectively equivalent, but much lighter weight.
 */

__unsafe static struct file_system_type shmem_fs_type = {
	.name		= "tmpfs",
	.init_fs_context = ramfs_init_fs_context,
	.parameters	= ramfs_fs_parameters,
	.kill_sb	= ramfs_kill_sb,
	.fs_flags	= FS_USERNS_MOUNT,
};

void __init shmem_init(void)
{
	__shmem_bug_on(register_filesystem(&shmem_fs_type) != 0);

	__shmem_set_mnt(kern_mount(&shmem_fs_type));
	__shmem_bug_on(IS_ERR(__shmem_mnt()));
}

int shmem_unuse(unsigned int type)
{
	return 0;
}

int shmem_lock(struct file *file, int lock, struct ucounts *ucounts)
{
	return 0;
}

void shmem_unlock_mapping(struct address_space *mapping)
{
}

#ifdef CONFIG_MMU
unsigned long shmem_get_unmapped_area(struct file *__safec_nullable file,
				      unsigned long addr, unsigned long len,
				      unsigned long pgoff, unsigned long flags)
{
	return mm_get_unmapped_area(file, addr, len, pgoff, flags);
}
#endif

void shmem_truncate_range(struct inode *inode, loff_t lstart, uoff_t lend)
{
	truncate_inode_pages_range(__shmem_inode_mapping(inode), lstart, lend);
}
EXPORT_SYMBOL_GPL(shmem_truncate_range);

#define shmem_vm_ops				generic_file_vm_ops
#define shmem_anon_vm_ops			generic_file_vm_ops
#define shmem_file_operations			ramfs_file_operations

static inline int shmem_acct_size(unsigned long flags, loff_t size)
{
	return 0;
}

static inline void shmem_unacct_size(unsigned long flags, loff_t size)
{
}

static inline struct inode *shmem_get_inode(struct super_block *sb,
				const struct mnt_idmap *idmap,
				const struct inode *__safec_nullable dir,
				umode_t mode, dev_t dev, vma_flags_t flags)
{
	struct inode *inode = ramfs_get_inode(sb, (struct inode *)dir, mode, dev);
	return inode ? inode : ERR_PTR(-ENOSPC);
}

#endif /* CONFIG_SHMEM */

/* common code */

#ifdef __SAFE_C__
__unsafe static __always_inline struct file *
__shmem_alloc_file_pseudo_wrap(struct inode *inode, struct vfsmount *mnt,
			       const char *name, int flags,
			       const struct file_operations *fops)
{
	return alloc_file_pseudo(inode, mnt, name, flags, fops);
}
#else
#define __shmem_alloc_file_pseudo_wrap alloc_file_pseudo
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline struct file *
__shmem_file_setup_impl(struct vfsmount *mnt, const char *name,
			loff_t size, vma_flags_t flags,
			unsigned int i_flags, unsigned long shmem_flags)
{
	struct inode *inode = __shmem_get_nop_inode(__shmem_mnt_sb(mnt),
						    S_IFREG | S_IRWXUGO, 0,
						    flags);
	struct file *res;
	int err;

	if (IS_ERR(inode)) {
		shmem_unacct_size(shmem_flags, size);
		return __shmem_err_file(PTR_ERR(inode));
	}
	inode->i_flags |= i_flags;
	inode->i_size = size;
	clear_nlink(inode);
	err = ramfs_nommu_expand_for_mapping(inode, size);
	if (err)
		res = __shmem_err_file(err);
	else
		res = alloc_file_pseudo(inode, mnt, name, O_RDWR,
					&shmem_file_operations);
	if (IS_ERR(res))
		iput(inode);
	return res;
}
#endif

static struct file *__shmem_file_setup(struct vfsmount *__safec_nullable mnt,
				       const char *name,
				       loff_t size, vma_flags_t flags,
				       unsigned int i_flags)
{
	const unsigned long shmem_flags =
		vma_flags_test(&flags, VMA_NORESERVE_BIT) ? SHMEM_F_NORESERVE : 0;
	struct inode *__single inode;
	struct file *__single res;

	int err;

	if (!mnt)
		return __shmem_err_file(-EINVAL);

	if (IS_ERR(mnt))
		return __shmem_err_file(PTR_ERR(mnt));

	if (size < 0 || size > MAX_LFS_FILESIZE)
		return __shmem_err_file(-EINVAL);

	if (is_idmapped_mnt(mnt))
		return __shmem_err_file(-EINVAL);

	if (shmem_acct_size(shmem_flags, size))
		return __shmem_err_file(-ENOMEM);

#ifdef __SAFE_C__
	return __shmem_file_setup_impl(mnt, name, size, flags, i_flags,
				       shmem_flags);
#else
	inode = __shmem_get_nop_inode(__shmem_mnt_sb(mnt),
				      S_IFREG | S_IRWXUGO, 0, flags);
	if (IS_ERR(inode)) {
		shmem_unacct_size(shmem_flags, size);
		return __shmem_err_file(PTR_ERR(inode));
	}
	inode->i_flags |= i_flags;
	inode->i_size = size;
	clear_nlink(inode);	/* It is unlinked */
	err = ramfs_nommu_expand_for_mapping(inode, size);
	if (err)
		res = __shmem_err_file(err);
	else
		res = __shmem_alloc_file_pseudo_wrap(inode, mnt, name, O_RDWR,
						     &shmem_file_operations);
	if (IS_ERR(res))
		iput(inode);
	return res;
#endif
}

/**
 * shmem_kernel_file_setup - get an unlinked file living in tmpfs which must be
 * 	kernel internal.  There will be NO LSM permission checks against the
 * 	underlying inode.  So users of this interface must do LSM checks at a
 *	higher layer.  The users are the big_key and shm implementations.  LSM
 *	checks are provided at the key or shm level rather than the inode.
 * @name: name for dentry (to be seen in /proc/<pid>/maps)
 * @size: size to be set for the file
 * @flags: VMA_NORESERVE_BIT suppresses pre-accounting of the entire object size
 */
struct file *shmem_kernel_file_setup(const char *name, loff_t size,
				     vma_flags_t flags)
{
	return __shmem_file_setup(__shmem_mnt_nonnull(), name, size, flags, S_PRIVATE);
}
EXPORT_SYMBOL_GPL(shmem_kernel_file_setup);

/**
 * shmem_file_setup - get an unlinked file living in tmpfs
 * @name: name for dentry (to be seen in /proc/<pid>/maps)
 * @size: size to be set for the file
 * @flags: VMA_NORESERVE_BIT suppresses pre-accounting of the entire object size
 */
struct file *shmem_file_setup(const char *name, loff_t size, vma_flags_t flags)
{
	return __shmem_file_setup(__shmem_mnt_nonnull(), name, size, flags, 0);
}
EXPORT_SYMBOL_GPL(shmem_file_setup);

/**
 * shmem_file_setup_with_mnt - get an unlinked file living in tmpfs
 * @mnt: the tmpfs mount where the file will be created
 * @name: name for dentry (to be seen in /proc/<pid>/maps)
 * @size: size to be set for the file
 * @flags: VMA_NORESERVE_BIT suppresses pre-accounting of the entire object size
 */
struct file *shmem_file_setup_with_mnt(struct vfsmount *mnt, const char *name,
				       loff_t size, vma_flags_t flags)
{
	return __shmem_file_setup(mnt, name, size, flags, 0);
}
EXPORT_SYMBOL_GPL(shmem_file_setup_with_mnt);

static struct file *_Static __shmem_zero_setup(unsigned long start, unsigned long end,
		vma_flags_t flags)
{
	loff_t size = end - start;

	/*
	 * Cloning a new file under mmap_lock leads to a lock ordering conflict
	 * between XFS directory reading and selinux: since this file is only
	 * accessible to the user through its mapping, use S_PRIVATE flag to
	 * bypass file security, in the same way as shmem_kernel_file_setup().
	 */
	return shmem_kernel_file_setup("dev/zero", size, flags);
}

/**
 * shmem_zero_setup - setup a shared anonymous mapping
 * @vma: the vma to be mmapped is prepared by do_mmap
 * Returns: 0 on success, or error
 */
int shmem_zero_setup(struct vm_area_struct *vma)
{
	struct file *file = __shmem_zero_setup(vma->vm_start, vma->vm_end, vma->flags);
	struct file *__safec_nullable old_file;

	if (IS_ERR(file))
		return PTR_ERR(file);

	old_file = __shmem_vma_file(vma);
	if (old_file)
		fput(old_file);
	__shmem_set_vma_file(vma, file);
	__shmem_set_vma_vm_ops(vma, &shmem_anon_vm_ops);

	return 0;
}

/**
 * shmem_zero_setup_desc - same as shmem_zero_setup, but determined by VMA
 * descriptor for convenience.
 * @desc: Describes VMA
 * Returns: 0 on success, or error
 */
int shmem_zero_setup_desc(struct vm_area_desc *desc)
{
	struct file *file = __shmem_zero_setup(desc->start, desc->end, desc->vma_flags);

	if (IS_ERR(file))
		return PTR_ERR(file);

	__shmem_set_desc_file(desc, file);
	__shmem_set_desc_vm_ops(desc, &shmem_anon_vm_ops);

	return 0;
}

/**
 * shmem_read_folio_gfp - read into page cache, using specified page allocation flags.
 * @mapping:	the folio's address_space
 * @index:	the folio index
 * @gfp:	the page allocator flags to use if allocating
 *
 * This behaves as a tmpfs "read_cache_page_gfp(mapping, index, gfp)",
 * with any new page allocations done using the specified allocation flags.
 * But read_cache_page_gfp() uses the ->read_folio() method: which does not
 * suit tmpfs, since it may have pages in swapcache, and needs to find those
 * for itself; although drivers/gpu/drm i915 and ttm rely upon this support.
 *
 * i915_gem_object_get_pages_gtt() mixes __GFP_NORETRY | __GFP_NOWARN in
 * with the mapping_gfp_mask(), to avoid OOMing the machine unnecessarily.
 */
struct folio *shmem_read_folio_gfp(struct address_space *mapping,
		pgoff_t index, gfp_t gfp)
{
#ifdef CONFIG_SHMEM
	struct inode *inode = __shmem_mapping_host(mapping);
	struct __shmem_folio_box fbox = { };
	struct folio *__single __safec_nullable folio;
	int error;

	error = shmem_get_folio_gfp(inode, index, __shmem_i_size_read(inode),
				    &fbox, SGP_CACHE, gfp, NULL, NULL);
	if (error)
		return __shmem_err_folio(error);
	folio = __shmem_box_folio_for_mapping(mapping, &fbox);
	if (!folio)
		return __shmem_err_folio(-EIO);

	folio_unlock(folio);
	return folio;
#else
	/*
	 * The tiny !SHMEM case uses ramfs without swap
	 */
	return mapping_read_folio_gfp(mapping, index, gfp);
#endif
}
EXPORT_SYMBOL_GPL(shmem_read_folio_gfp);

struct page *shmem_read_mapping_page_gfp(struct address_space *mapping,
					 pgoff_t index, gfp_t gfp)
{
	struct folio *folio = shmem_read_folio_gfp(mapping, index, gfp);
	struct page *page;

	if (IS_ERR(folio))
		return __shmem_err_page(PTR_ERR(folio));

	page = folio_file_page(folio, index);
	if (PageHWPoison(page)) {
		folio_put(folio);
		return __shmem_err_page(-EIO);
	}

	return page;
}
EXPORT_SYMBOL_GPL(shmem_read_mapping_page_gfp);
