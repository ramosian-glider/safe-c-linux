// SPDX-License-Identifier: GPL-2.0-only
/*
 *	linux/mm/filemap.c
 *
 * Copyright (C) 1994-1999  Linus Torvalds
 */

/*
 * This file handles the generic file mmap semantics used by
 * most "normal" filesystems (but you don't /have/ to use this:
 * the NFS filesystem used to do this differently, for example)
 */
#include <linux/export.h>
#include <linux/compiler.h>
#include <linux/dax.h>
#include <linux/fs.h>
#include <linux/sched/signal.h>
#include <linux/uaccess.h>
#include <linux/capability.h>
#include <linux/kernel_stat.h>
#include <linux/gfp.h>
#include <linux/mm.h>
#include <linux/swap.h>
#include <linux/leafops.h>
#include <linux/syscalls.h>
#include <linux/mman.h>
#include <linux/pagemap.h>
#include <linux/file.h>
#include <linux/uio.h>
#include <linux/error-injection.h>
#include <linux/hash.h>
#include <linux/writeback.h>
#include <linux/backing-dev.h>
#include <linux/folio_batch.h>
#include <linux/security.h>
#include <linux/cpuset.h>
#include <linux/hugetlb.h>
#include <linux/memcontrol.h>
#include <linux/shmem_fs.h>
#include <linux/rmap.h>
#include <linux/delayacct.h>
#include <linux/psi.h>
#include <linux/ramfs.h>
#include <linux/page_idle.h>
#include <linux/migrate.h>
#include <linux/pipe_fs_i.h>
#include <linux/splice.h>
#include <linux/rcupdate_wait.h>
#include <linux/sched/mm.h>
#include <linux/sysctl.h>
#include <linux/pgalloc.h>

#include <asm/tlbflush.h>
#include "internal.h"

#define CREATE_TRACE_POINTS
#include <trace/events/filemap.h>

/*
 * FIXME: remove all knowledge of the buffer layer from the core VM
 */
#include <linux/buffer_head.h> /* for try_to_free_buffers */

#include <asm/mman.h>

#include "swap.h"

/*
 * Shared mappings implemented 30.11.1994. It's not fully working yet,
 * though.
 *
 * Shared mappings now work. 15.8.1995  Bruno.
 *
 * finished 'unifying' the page and buffer cache and SMP-threaded the
 * page-cache, 21.05.1999, Ingo Molnar <mingo@redhat.com>
 *
 * SMP-threaded pagemap-LRU 1999, Andrea Arcangeli <andrea@suse.de>
 */

/*
 * Lock ordering:
 *
 *  ->i_mmap_rwsem		(truncate_pagecache)
 *    ->private_lock		(__free_pte->block_dirty_folio)
 *      ->swap_lock		(exclusive_swap_page, others)
 *        ->i_pages lock
 *
 *  ->i_rwsem
 *    ->invalidate_lock		(acquired by fs in truncate path)
 *      ->i_mmap_rwsem		(truncate->unmap_mapping_range)
 *
 *  ->mmap_lock
 *    ->i_mmap_rwsem
 *      ->page_table_lock or pte_lock	(various, mainly in memory.c)
 *        ->i_pages lock	(arch-dependent flush_dcache_mmap_lock)
 *
 *  ->mmap_lock
 *    ->invalidate_lock		(filemap_fault)
 *      ->lock_page		(filemap_fault, access_process_vm)
 *
 *  ->i_rwsem			(generic_perform_write)
 *    ->mmap_lock		(fault_in_readable->do_page_fault)
 *
 *  bdi->wb.list_lock
 *    sb_lock			(fs/fs-writeback.c)
 *    ->i_pages lock		(__sync_single_inode)
 *
 *  ->i_mmap_rwsem
 *    ->anon_vma.lock		(vma_merge)
 *
 *  ->anon_vma.lock
 *    ->page_table_lock or pte_lock	(anon_vma_prepare and various)
 *
 *  ->page_table_lock or pte_lock
 *    ->swap_lock		(try_to_unmap_one)
 *    ->private_lock		(try_to_unmap_one)
 *    ->i_pages lock		(try_to_unmap_one)
 *    ->lruvec->lru_lock	(follow_page_mask->mark_page_accessed)
 *    ->lruvec->lru_lock	(check_pte_range->folio_isolate_lru)
 *    ->private_lock		(folio_remove_rmap_pte->set_page_dirty)
 *    ->i_pages lock		(folio_remove_rmap_pte->set_page_dirty)
 *    bdi.wb->list_lock		(folio_remove_rmap_pte->set_page_dirty)
 *    ->inode->i_lock		(folio_remove_rmap_pte->set_page_dirty)
 *    bdi.wb->list_lock		(zap_pte_range->set_page_dirty)
 *    ->inode->i_lock		(zap_pte_range->set_page_dirty)
 *    ->private_lock		(zap_pte_range->block_dirty_folio)
 */

#ifdef __SAFE_C__
#define __fm_single __single
static inline pgoff_t __filemap_folio_index(const struct folio *folio)
{
	pgoff_t ret;

	__unsafe { ret = folio->index; }
	return ret;
}

static inline void __filemap_folio_set_index(struct folio *folio, pgoff_t index)
{
	__unsafe { folio->index = index; }
}

static __always_inline struct address_space *__safec_nullable
__filemap_folio_mapping(const struct folio *folio)
{
	__unsafe { return folio->mapping; }
}

static inline struct address_space *
__filemap_require_mapping(struct address_space *__safec_nullable mapping)
{
	if (unlikely(!mapping))
		__builtin_trap();
	return mapping;
}

static __always_inline void __filemap_folio_set_mapping(struct folio *folio,
		struct address_space *mapping)
{
	__unsafe { folio->mapping = mapping; }
}

static __always_inline void __filemap_folio_clear_mapping(struct folio *folio)
{
	__unsafe { folio->mapping = NULL; }
}

static inline void __filemap_folio_reset_mapcount(struct folio *folio)
{
	__unsafe { atomic_set(&folio->_mapcount, -1); }
}

__unsafe static __always_inline void __filemap_xas_store_folio(struct xa_state *xas,
		struct folio *folio)
{
	xas_store(xas, (void *)folio);
}

__unsafe static __always_inline void __filemap_xas_store_raw(struct xa_state *xas,
		void *__safec_nullable entry)
{
	xas_store(xas, __unsafe_forge_single(void *, (unsigned long)entry));
}

__unsafe static __always_inline struct folio *__fm_single __safec_nullable
__filemap_entry_to_folio(void *__safec_nullable entry)
{
	if (!entry)
		return 0;
	return __unsafe_forge_single(struct folio *, (unsigned long)entry);
}

__unsafe static __always_inline struct folio *_Static
__filemap_err_folio(long err)
{
	return __unsafe_forge_single(struct folio *_Static,
				     (unsigned long)ERR_PTR(err));
}

__unsafe static __always_inline struct page *_Static
__filemap_err_page(long err)
{
	return __unsafe_forge_single(struct page *_Static,
				     (unsigned long)ERR_PTR(err));
}

__unsafe static __always_inline struct wait_page_key *__filemap_wait_page_key(void *arg)
{
	return __unsafe_forge_single(struct wait_page_key *,
				     (unsigned long)arg);
}

__unsafe static __always_inline void
__filemap_wake_up_state(const wait_queue_entry_t *wait, unsigned int mode)
{
	if (!wait->private)
		return;
	wake_up_state((struct task_struct *)wait->private, mode);
}

__unsafe static __always_inline void __filemap_wake_up_key(wait_queue_head_t *q,
		unsigned int mode, struct wait_page_key *key)
{
	__wake_up_locked_key(q, mode, (void *)key);
}

__unsafe static __always_inline pte_t *__filemap_pte_add(pte_t *pte, long delta)
{
	return __unsafe_forge_single(pte_t *,
			(unsigned long)pte + delta * (long)sizeof(pte_t));
}

static inline pte_t *__filemap_pte_sub(pte_t *pte, unsigned long delta)
{
	return __filemap_pte_add(pte, -(long)delta);
}

__unsafe static __always_inline const char *_Static __null_terminated
__filemap_task_comm(void)
{
	return __unsafe_forge_null_terminated(const char *_Static, current->comm);
}

__unsafe static __always_inline struct page *
__filemap_folio_page(struct folio *folio, unsigned long n)
{
	return folio_page(folio, n);
}

__unsafe static __always_inline struct page *__safec_bidi_indexable
__filemap_folio_pages(struct folio *folio, unsigned long n)
{
	struct page *__safec_bidi_indexable pages =
		__unsafe_forge_bidi_indexable(struct page *,
			folio_page(folio, 0),
			folio_nr_pages(folio) * sizeof(struct page));

	return pages + n;
}

__unsafe static __always_inline void __filemap_bug_on(bool cond)
{
	BUG_ON(cond);
}

__unsafe static __always_inline unsigned int
__filemap_folio_batch_count(const struct folio_batch *fbatch)
{
	return folio_batch_count((struct folio_batch *)fbatch);
}

__unsafe static __always_inline void
__filemap_folio_batch_init(struct folio_batch *fbatch)
{
	folio_batch_init(fbatch);
}

__unsafe static __always_inline unsigned int
__filemap_folio_batch_add(struct folio_batch *fbatch, struct folio *folio)
{
	return folio_batch_add(fbatch, folio);
}

__unsafe static __always_inline bool
__filemap_mapping_tagged(const struct address_space *mapping, xa_mark_t tag)
{
	return mapping_tagged((struct address_space *)mapping, tag);
}

__unsafe static __always_inline void
__filemap_release_fault_lock(struct vm_fault *vmf)
{
	release_fault_lock(vmf);
}

__unsafe static __always_inline bool
__filemap_invalidate_trylock_shared(struct address_space *mapping)
{
	return filemap_invalidate_trylock_shared(mapping);
}

__unsafe static __always_inline size_t
__filemap_iov_iter_count(const struct iov_iter *i)
{
	return iov_iter_count(i);
}

__unsafe static __always_inline void
__filemap_init_wait(wait_queue_entry_t *wait)
{
	init_wait(wait);
}

__unsafe static __always_inline bool
__filemap_signal_pending_state(unsigned int state)
{
	return signal_pending_state(state, current);
}

__unsafe static __always_inline bool __filemap_fatal_signal_pending(void)
{
	return fatal_signal_pending(current);
}

static __always_inline bool
__filemap_entry_is_zero(const void *_Unchecked __safec_nullable entry)
{
	__unsafe { return xa_is_zero(entry); }
}

static __always_inline bool
__filemap_entry_is_retry(const void *_Unchecked __safec_nullable entry)
{
	__unsafe { return xa_is_retry(entry); }
}

__unsafe static __always_inline bool
__filemap_xas_reload_ne(const struct xa_state *xas,
			const void *_Unchecked __safec_nullable entry)
{
	return xas_reload((struct xa_state *)xas) != entry;
}

__unsafe static __always_inline bool
__filemap_xas_reload_folio_ne(const struct xa_state *xas,
			      const struct folio *_Unchecked __safec_nullable folio)
{
	return xas_reload((struct xa_state *)xas) != folio;
}

__unsafe static __always_inline bool
__filemap_folio_is_zero(const struct folio *_Unchecked __safec_nullable folio)
{
	return xa_is_zero(folio);
}

__unsafe static __always_inline bool
__filemap_folio_is_retry(const struct folio *_Unchecked __safec_nullable folio)
{
	return xa_is_retry(folio);
}

__unsafe static __always_inline int
__filemap_xas_get_order(const struct xa_state *xas)
{
	return xas_get_order((struct xa_state *)xas);
}

__unsafe static __always_inline void
__filemap_folio_batch_release(struct folio_batch *fbatch)
{
	folio_batch_release(fbatch);
}

__unsafe static __always_inline void
__filemap_set_current_state(unsigned int state)
{
	set_current_state(state);
}

__unsafe static __always_inline bool
__filemap_wake_page_match(struct wait_page_queue *wait_page,
			  struct wait_page_key *key)
{
	return wake_page_match(wait_page, key);
}

__unsafe static __always_inline void
__filemap_invalidate_lock_shared(struct address_space *mapping)
{
	filemap_invalidate_lock_shared(mapping);
}

__unsafe static __always_inline void
__filemap_invalidate_unlock_shared(struct address_space *mapping)
{
	filemap_invalidate_unlock_shared(mapping);
}

__unsafe static __always_inline void
__filemap_invalidate_lock(struct address_space *mapping)
{
	filemap_invalidate_lock(mapping);
}

__unsafe static __always_inline void
__filemap_invalidate_unlock(struct address_space *mapping)
{
	filemap_invalidate_unlock(mapping);
}

__unsafe static __always_inline struct folio *
__filemap_wpk_folio(const struct wait_page_key *key)
{
	return key->folio;
}

__unsafe static __always_inline void
__filemap_iov_iter_truncate(struct iov_iter *iter, u64 count)
{
	iov_iter_truncate(iter, count);
}

__unsafe static __always_inline void
__filemap_file_accessed(struct file *file)
{
	file_accessed(file);
}

__unsafe static __always_inline void
__filemap_pipe_push_page(struct pipe_inode_info *pipe, struct page *page,
			 unsigned int offset, unsigned int len)
{
	struct pipe_buffer *buf = pipe_head_buf(pipe);

	*buf = (struct pipe_buffer) {
		.ops	= &page_cache_pipe_buf_ops,
		.page	= page,
		.offset	= offset,
		.len	= len,
	};
	pipe->head++;
}

__unsafe static __always_inline void
__filemap_init_sync_kiocb(struct kiocb *kiocb, struct file *filp)
{
	init_sync_kiocb(kiocb, filp);
}

__unsafe static __always_inline unsigned int
__filemap_i_blocksize(const struct inode *inode)
{
	return i_blocksize(inode);
}

__unsafe static __always_inline loff_t
__filemap_i_size_read(const struct inode *inode)
{
	return i_size_read(inode);
}

__unsafe static __always_inline void
__filemap_inode_lock(struct inode *inode)
{
	inode_lock(inode);
}

__unsafe static __always_inline void
__filemap_inode_unlock(struct inode *inode)
{
	inode_unlock(inode);
}

__unsafe static __always_inline void
__filemap_i_size_write(struct inode *inode, loff_t val)
{
	i_size_write(inode, val);
}

__unsafe static __always_inline bool
__filemap_mapping_writably_mapped(const struct address_space *mapping)
{
	return mapping_writably_mapped((struct address_space *)mapping);
}

static int __folio_lock_async(struct folio *folio, struct wait_page_queue *wait);

__unsafe static __always_inline int
__filemap_folio_lock_async(struct folio *folio, const struct kiocb *iocb)
{
	return __folio_lock_async(folio, iocb->ki_waitq);
}

__unsafe static __always_inline void
__filemap_folio_put_owned(struct folio *_Owned __safec_nullable folio)
{
	if (folio)
		folio_put(folio);
}

__unsafe static __always_inline unsigned int
__filemap_folio_batch_add_owned(struct folio_batch *fbatch,
				struct folio *_Owned folio)
{
	return folio_batch_add(fbatch, folio);
}

__unsafe static __always_inline struct folio *__fm_single
__filemap_to_cache_folio(const struct address_space *mapping,
			 struct folio *_Owned folio)
{
	(void)mapping;
	return __unsafe_forge_single(struct folio *, folio);
}

__unsafe static __always_inline ssize_t
__filemap_generic_write_sync(struct kiocb *iocb, ssize_t count)
{
	return generic_write_sync(iocb, count);
}

__unsafe static __always_inline bool
__filemap_folio_within_vmf_vma(struct folio *folio, const struct vm_fault *vmf)
{
	return folio_within_vma(folio, vmf->vma);
}

__unsafe static __always_inline void *__fm_single
__filemap_entry_from_mapping(const struct address_space *mapping,
			     const void *_Unchecked __safec_nullable entry)
{
	(void)mapping;
	return __unsafe_forge_single(void *, entry);
}

__unsafe static __always_inline struct file *__safec_nullable
__filemap_maybe_unlock(struct file *__safec_nullable fpin,
		       struct vm_fault *vmf)
{
	return maybe_unlock_mmap_for_io(vmf, fpin);
}

static __always_inline void
__filemap_add_mm_counter(const struct vm_area_struct *vma, int type, long val)
{
	__unsafe { add_mm_counter(vma->vm_mm, type, val); }
}

__unsafe static __always_inline bool
__filemap_folio_is_value(const struct folio *_Unchecked __safec_nullable folio)
{
	return xa_is_value(folio);
}

__unsafe static __always_inline size_t
__filemap_folio_size_u(const struct folio *_Unchecked folio)
{
	return folio_size((struct folio *)folio);
}

__unsafe static __always_inline unsigned long
__filemap_hash_folio(const struct folio *folio, unsigned int bits)
{
	return hash_ptr(folio, bits);
}

__unsafe static __always_inline struct wait_page_queue *
__filemap_wait_page_queue(wait_queue_entry_t *wait)
{
	return container_of(wait, struct wait_page_queue, wait);
}

static __always_inline unsigned long
__filemap_folio_id(const struct folio *folio)
{
	__unsafe { return (unsigned long)folio; }
}

__unsafe static __always_inline bool
__filemap_wake_up_folio_key(wait_queue_head_t *q, unsigned long folio_id,
			    int bit_nr)
{
	struct wait_page_key key = {
		.folio = __unsafe_forge_single(struct folio *, folio_id),
		.bit_nr = bit_nr,
		.page_match = 0,
	};

	__wake_up_locked_key(q, TASK_NORMAL, &key);
	return key.page_match;
}

__unsafe static __always_inline void
__filemap_wpq_set_folio(struct wait_page_queue *wait, struct folio *folio)
{
	wait->folio = folio;
}

__unsafe static __always_inline void
__filemap_sync_ra(struct file *file, pgoff_t index,
		  bool dropbehind, unsigned long req_count)
{
	struct address_space *mapping = file->f_mapping;
	DEFINE_READAHEAD(ractl, file, &file->f_ra, mapping, index);

	ractl.dropbehind = dropbehind;
	page_cache_sync_ra(&ractl, req_count);
}

__unsafe static __always_inline void
__filemap_async_ra(struct file *file, struct address_space *mapping,
		   pgoff_t index, bool dropbehind, struct folio *folio,
		   unsigned long req_count)
{
	DEFINE_READAHEAD(ractl, file, &file->f_ra, mapping, index);

	ractl.dropbehind = dropbehind;
	page_cache_async_ra(&ractl, folio, req_count);
}

__unsafe static __always_inline void
__filemap_ra_order(struct file *file, struct address_space *mapping,
		   pgoff_t index, struct file_ra_state *ra)
{
	DEFINE_READAHEAD(ractl, file, &file->f_ra, mapping, index);

	page_cache_ra_order(&ractl, ra);
}

__unsafe static __always_inline struct address_space *
__filemap_file_mapping(const struct file *file)
{
	return file->f_mapping;
}

__unsafe static __always_inline struct file *
__filemap_ki_filp(const struct kiocb *iocb)
{
	return iocb->ki_filp;
}

__unsafe static __always_inline struct address_space *
__filemap_ki_mapping(const struct kiocb *iocb)
{
	return iocb->ki_filp->f_mapping;
}

__unsafe static __always_inline struct file *
__filemap_desc_file(const struct vm_area_desc *desc)
{
	return desc->file;
}

__unsafe static __always_inline struct vm_area_struct *
__filemap_vmf_vma(const struct vm_fault *vmf)
{
	return vmf->vma;
}

__unsafe static __always_inline struct file *__safec_nullable
__filemap_vmf_vm_file(const struct vm_fault *vmf)
{
	return vmf->vma->vm_file;
}

__unsafe static __always_inline struct mm_struct *
__filemap_vmf_vm_mm(const struct vm_fault *vmf)
{
	return vmf->vma->vm_mm;
}

__unsafe static __always_inline pmd_t *__safec_nullable
__filemap_vmf_pmd(const struct vm_fault *vmf)
{
	return vmf->pmd;
}

__unsafe static __always_inline pte_t *__safec_nullable
__filemap_vmf_pte(const struct vm_fault *vmf)
{
	return vmf->pte;
}

__unsafe static __always_inline void
__filemap_vmf_sub_pte(struct vm_fault *vmf, unsigned long start)
{
	vmf->pte = __filemap_pte_sub(vmf->pte, start);
}

__unsafe static __always_inline struct file_ra_state *
__filemap_file_ra(struct file *file)
{
	return &file->f_ra;
}

__unsafe static __always_inline void
__filemap_vmf_set_pte(struct vm_fault *vmf, pte_t *__safec_nullable pte)
{
	vmf->pte = pte;
}

__unsafe static __always_inline void
__filemap_vmf_set_folio_page(struct vm_fault *vmf, struct folio *folio,
			     pgoff_t index)
{
	vmf->page = folio_file_page(folio, index);
}

static __always_inline struct file *__safec_nullable
__filemap_vma_file(const struct vm_area_struct *vma)
{
	__unsafe { return vma->vm_file; }
}

__unsafe static __always_inline struct file *
__filemap_vmf_must_file(const struct vm_fault *vmf)
{
	return vmf->vma->vm_file;
}

__unsafe static __always_inline pte_t *__safec_nullable
__filemap_pte_offset_map_ro_nolock(struct vm_fault *vmf, pmd_t *pmd)
{
	return pte_offset_map_ro_nolock(vmf->vma->vm_mm, pmd, vmf->address,
					 &vmf->ptl);
}

__unsafe static __always_inline void
__filemap_vmf_ptl_lock(struct vm_fault *vmf)
{
	spin_lock(vmf->ptl);
}

__unsafe static __always_inline void
__filemap_vmf_ptl_unlock(struct vm_fault *vmf)
{
	spin_unlock(vmf->ptl);
}

__unsafe static __always_inline void
__filemap_count_memcg_pgmajfault(const struct vm_fault *vmf)
{
	count_memcg_event_mm(vmf->vma->vm_mm, PGMAJFAULT);
}

__unsafe static __always_inline void
__filemap_vmf_pmd_install(struct vm_fault *vmf)
{
	pmd_t *__safec_nullable pmd = vmf->pmd;

	if (pmd && vmf->prealloc_pte)
		pmd_install(vmf->vma->vm_mm, pmd, &vmf->prealloc_pte);
}

__unsafe static __always_inline bool
__filemap_pte_offset_map_lock_install(struct vm_fault *vmf, unsigned long addr)
{
	pte_t *__safec_nullable ptep =
		pte_offset_map_lock(vmf->vma->vm_mm, vmf->pmd, addr, &vmf->ptl);

	vmf->pte = ptep;
	return ptep != NULL;
}

__unsafe static __always_inline void
__filemap_vmf_add_pte(struct vm_fault *vmf, unsigned long off)
{
	vmf->pte = __filemap_pte_add(vmf->pte, off);
}

__unsafe static __always_inline void
__filemap_pte_unmap_unlock_self(struct vm_fault *vmf)
{
	if (vmf->pte)
		pte_unmap_unlock(vmf->pte, vmf->ptl);
}

__unsafe static __always_inline pte_t *__safec_nullable
__filemap_pte_offset_map_lock(struct vm_fault *vmf, unsigned long addr)
{
	return pte_offset_map_lock(vmf->vma->vm_mm, vmf->pmd, addr, &vmf->ptl);
}

__unsafe static __always_inline void
__filemap_pte_unmap_unlock(pte_t *ptep, struct vm_fault *vmf)
{
	pte_unmap_unlock(ptep, vmf->ptl);
}

__unsafe static __always_inline void
__filemap_desc_set_vm_ops(struct vm_area_desc *desc,
			  const struct vm_operations_struct *ops)
{
	desc->vm_ops = ops;
}

__unsafe static __always_inline struct folio *
__filemap_vmf_folio(const struct vm_fault *vmf)
{
	return page_folio(vmf->page);
}

__unsafe static __always_inline struct inode *
__filemap_mapping_host(const struct address_space *mapping)
{
	return mapping->host;
}

__unsafe static __always_inline struct super_block *
__filemap_inode_sb(const struct inode *inode)
{
	return inode->i_sb;
}

__unsafe static __always_inline loff_t
__filemap_mapping_s_maxbytes(const struct address_space *mapping)
{
	return mapping->host->i_sb->s_maxbytes;
}

static __always_inline errseq_t *
__filemap_mapping_wb_err(struct address_space *mapping)
{
	__unsafe { return &mapping->wb_err; }
}

__unsafe static __always_inline struct address_space *__safec_nullable
__filemap_inode_mapping(const struct inode *inode)
{
	return inode->i_mapping;
}

typedef void (__filemap_free_folio_t)(struct folio *);

__unsafe static __always_inline unsigned long
__filemap_get_free_folio_cb(const struct address_space *mapping)
{
	return (unsigned long)mapping->a_ops->free_folio;
}

__unsafe static __always_inline void
__filemap_call_free_folio_cb(unsigned long cb, struct folio *folio)
{
	if (cb) {
		__filemap_free_folio_t *fn =
			__unsafe_forge_single(__filemap_free_folio_t *, cb);

		fn(folio);
	}
}

static int filemap_read_folio(struct file *__safec_nullable file, filler_t filler,
		struct folio *folio);

__unsafe static __always_inline bool
__filemap_has_read_folio(const struct address_space *mapping)
{
	return mapping->a_ops->read_folio != NULL;
}

__unsafe static __always_inline int
__filemap_call_aops_read_folio(struct file *__safec_nullable file,
			       const struct address_space *mapping,
			       struct folio *folio)
{
	return filemap_read_folio(file, mapping->a_ops->read_folio, folio);
}

__unsafe static __always_inline bool
__filemap_has_partially_uptodate(const struct address_space *mapping)
{
	return mapping->a_ops->is_partially_uptodate != NULL;
}

__unsafe static __always_inline bool
__filemap_partially_uptodate(const struct address_space *mapping,
			     struct folio *folio, size_t from, size_t count)
{
	return mapping->a_ops->is_partially_uptodate(folio, from, count);
}

__unsafe static __always_inline bool
__filemap_has_direct_io(const struct address_space *mapping)
{
	return mapping->a_ops->direct_IO != NULL;
}

__unsafe static __always_inline ssize_t
__filemap_direct_io(const struct address_space *mapping, struct kiocb *iocb,
		    struct iov_iter *iter)
{
	return mapping->a_ops->direct_IO(iocb, iter);
}

__unsafe static __always_inline bool
__filemap_has_write_begin(const struct address_space *mapping)
{
	return mapping->a_ops->write_begin != NULL;
}

__unsafe static __always_inline bool
__filemap_has_write_end(const struct address_space *mapping)
{
	return mapping->a_ops->write_end != NULL;
}

struct __filemap_write_fsdata {
	unsigned long val;
};

__unsafe static __always_inline struct folio *__fm_single __safec_nullable
__filemap_write_begin(const struct address_space *mapping,
		      const struct kiocb *iocb, struct address_space *m,
		      loff_t pos, unsigned len,
		      struct __filemap_write_fsdata *fsd, int *errp)
{
	struct folio *__fm_single folio = NULL;
	void *__fm_single fsdata = NULL;
	int err;

	err = mapping->a_ops->write_begin(iocb, m, pos, len, &folio, &fsdata);
	fsd->val = (unsigned long)fsdata;
	*errp = err;
	if (err < 0)
		return NULL;
	return folio;
}

#ifdef __SAFE_C__
struct __filemap_folio_box {
	struct folio *_Unchecked __safec_nullable folio;
};

struct __filemap_file_box {
	struct file *_Unchecked __safec_nullable file;
};

static __always_inline void
__filemap_filebox_set(struct __filemap_file_box *box,
		      struct file *__safec_nullable file)
{
	__unsafe { box->file = file; }
}

__unsafe static __always_inline struct file *__safec_nullable
__filemap_filebox_get(const struct __filemap_file_box *box)
{
	unsigned long p = (unsigned long)box->file;

	return p ? __unsafe_forge_single(struct file *, p) : NULL;
}

__unsafe static __always_inline void
__filemap_ra_order_file(struct file *file, pgoff_t index)
{
	struct address_space *mapping = __filemap_file_mapping(file);
	struct file_ra_state *ra = __filemap_file_ra(file);

	__filemap_ra_order(file, mapping, index, ra);
}

static __always_inline void
__filemap_fbox_set(struct __filemap_folio_box *box, struct folio *folio)
{
	__unsafe { box->folio = folio; }
}

__unsafe static __always_inline struct file *__safec_nullable
__filemap_filebox_get_for_vmf(struct vm_fault *vmf,
			      const struct __filemap_file_box *box)
{
	unsigned long p = (unsigned long)box->file;

	return p ? __unsafe_forge_single(struct file *, p) : NULL;
}

__unsafe static __always_inline struct folio *
__filemap_fbox_get_for_mapping(struct address_space *mapping,
			       const struct __filemap_folio_box *box)
{
	return __unsafe_forge_single(struct folio *, (unsigned long)box->folio);
}

__unsafe static __always_inline struct folio *
__filemap_fbox_get_for_vmf(struct vm_fault *vmf,
			   const struct __filemap_folio_box *box)
{
	return __unsafe_forge_single(struct folio *, (unsigned long)box->folio);
}

__unsafe static __always_inline void
__filemap_vmf_set_folio_page_box(struct vm_fault *vmf,
				 const struct __filemap_folio_box *fbox,
				 pgoff_t index)
{
	struct folio *folio =
		__unsafe_forge_single(struct folio *, (unsigned long)fbox->folio);

	vmf->page = folio_file_page(folio, index);
}

__unsafe static __always_inline struct folio *
__filemap_fbox_get(const struct __filemap_folio_box *box)
{
	return __unsafe_forge_single(struct folio *, (unsigned long)box->folio);
}

__unsafe static __always_inline int
__filemap_write_end_iocb_box(const struct kiocb *iocb, loff_t pos,
			     unsigned len, unsigned copied,
			     const struct __filemap_folio_box *fbox,
			     const struct __filemap_write_fsdata *fsd)
{
	struct address_space *mapping =
		__filemap_file_mapping(__filemap_ki_filp(iocb));
	struct folio *folio =
		__unsafe_forge_single(struct folio *, (unsigned long)fbox->folio);

	return mapping->a_ops->write_end(iocb, mapping, pos, len, copied, folio,
					 __unsafe_forge_single(void *,
							       fsd->val));
}
#endif

__unsafe static __always_inline int
__filemap_write_end_iocb(const struct kiocb *iocb, loff_t pos, unsigned len,
			 unsigned copied, struct folio *folio,
			 const struct __filemap_write_fsdata *fsd)
{
	struct address_space *mapping =
		__filemap_file_mapping(__filemap_ki_filp(iocb));

	return mapping->a_ops->write_end(iocb, mapping, pos, len, copied, folio,
					 __unsafe_forge_single(void *,
							       fsd->val));
}

__unsafe static __always_inline int
__filemap_write_end(const struct address_space *mapping,
		    const struct kiocb *iocb, struct address_space *m,
		    loff_t pos, unsigned len, unsigned copied,
		    struct folio *folio,
		    const struct __filemap_write_fsdata *fsd)
{
	return mapping->a_ops->write_end(iocb, m, pos, len, copied, folio,
					 __unsafe_forge_single(void *,
							       fsd->val));
}

__unsafe static __always_inline bool
__filemap_try_release_folio_op(struct address_space *mapping,
			       struct folio *folio, gfp_t gfp)
{
	if (mapping->a_ops->release_folio)
		return mapping->a_ops->release_folio(folio, gfp);
	return try_to_free_buffers(folio);
}

__unsafe static void __filemap_dio_warn_log(struct file *filp)
{
	__unsafe static DEFINE_RATELIMIT_STATE(_rs, 86400 * HZ, DEFAULT_RATELIMIT_BURST);
	char pathname[128];
	const char *path;

	if (__ratelimit(&_rs)) {
		path = file_path(filp, pathname, sizeof(pathname));
		if (IS_ERR(path))
			path = "(unknown)";
		pr_crit("Page cache invalidation failure on direct I/O.  Possible data corruption due to collision with buffered I/O!\n");
		pr_crit("File: %s PID: %d Comm: %.20s\n", path, current->pid,
			current->comm);
	}
}
#else
#define __fm_single
#define __filemap_folio_index(f)		((f)->index)
#define __filemap_folio_set_index(f, idx)	((f)->index = (idx))
#define __filemap_folio_mapping(f)		((f)->mapping)
#define __filemap_require_mapping(m)		(m)
#define __filemap_folio_set_mapping(f, m)	((f)->mapping = (m))
#define __filemap_folio_clear_mapping(f)	((f)->mapping = NULL)
#define __filemap_folio_reset_mapcount(f)	atomic_set(&(f)->_mapcount, -1)
#define __filemap_xas_store_folio(xas, f)	xas_store((xas), (f))
#define __filemap_xas_store_raw(xas, e)		xas_store((xas), (e))
#define __filemap_entry_to_folio(e)		((struct folio *)(e))
#define __filemap_err_folio(err)		((struct folio *)ERR_PTR(err))
#define __filemap_err_page(err)			((struct page *)ERR_PTR(err))
#define __filemap_wait_page_key(arg)		((struct wait_page_key *)(arg))
#define __filemap_wake_up_state(w, mode)	wake_up_state((w)->private, (mode))
#define __filemap_wake_up_key(q, mode, key)	__wake_up_locked_key((q), (mode), (key))
#define __filemap_pte_add(pte, delta)		((pte) + (delta))
#define __filemap_pte_sub(pte, delta)		((pte) - (delta))
#define __filemap_task_comm()			(current->comm)
#define __filemap_folio_page(f, n)		folio_page((f), (n))
#define __filemap_folio_pages(f, n)		folio_page((f), (n))
#define __filemap_bug_on(cond)			BUG_ON(cond)
#define __filemap_folio_batch_count(fb)		folio_batch_count(fb)
#define __filemap_folio_batch_init(fb)		folio_batch_init(fb)
#define __filemap_folio_batch_add(fb, f)	folio_batch_add((fb), (f))
#define __filemap_mapping_tagged(m, t)		mapping_tagged((m), (t))
#define __filemap_release_fault_lock(vmf)	release_fault_lock(vmf)
#define __filemap_invalidate_trylock_shared(m)	filemap_invalidate_trylock_shared(m)
#define __filemap_iov_iter_count(i)		iov_iter_count(i)
#define __filemap_init_wait(w)			init_wait(w)
#define __filemap_signal_pending_state(s)	signal_pending_state((s), current)
#define __filemap_fatal_signal_pending()	fatal_signal_pending(current)
#define __filemap_entry_is_zero(e)		xa_is_zero(e)
#define __filemap_entry_is_retry(e)		xa_is_retry(e)
#define __filemap_folio_is_zero(f)		xa_is_zero(f)
#define __filemap_folio_is_retry(f)		xa_is_retry(f)
#define __filemap_xas_reload_ne(xas, e)		((e) != xas_reload(xas))
#define __filemap_xas_reload_folio_ne(xas, f)	(__filemap_entry_to_folio(xas_reload(xas)) != (f))
#define __filemap_xas_get_order(xas)		xas_get_order((struct xa_state *)(xas))
#define __filemap_folio_batch_release(fb)	folio_batch_release(fb)
#define __filemap_set_current_state(s)		set_current_state(s)
#define __filemap_wake_page_match(wp, k)	wake_page_match((wp), (k))
#define __filemap_invalidate_lock_shared(m)	filemap_invalidate_lock_shared(m)
#define __filemap_invalidate_unlock_shared(m)	filemap_invalidate_unlock_shared(m)
#define __filemap_invalidate_lock(m)		filemap_invalidate_lock(m)
#define __filemap_invalidate_unlock(m)		filemap_invalidate_unlock(m)
#define __filemap_wpk_folio(k)			((k)->folio)
#define __filemap_iov_iter_truncate(it, c)	iov_iter_truncate((it), (c))
#define __filemap_file_accessed(f)		file_accessed(f)
static inline void __filemap_pipe_push_page(struct pipe_inode_info *pipe,
		struct page *page, unsigned int offset, unsigned int len)
{
	struct pipe_buffer *buf = pipe_head_buf(pipe);

	*buf = (struct pipe_buffer) {
		.ops	= &page_cache_pipe_buf_ops,
		.page	= page,
		.offset	= offset,
		.len	= len,
	};
	pipe->head++;
}
#define __filemap_init_sync_kiocb(kc, f)	init_sync_kiocb((kc), (f))
#define __filemap_i_blocksize(in)		i_blocksize(in)
#define __filemap_i_size_read(in)		i_size_read(in)
#define __filemap_inode_lock(in)		inode_lock(in)
#define __filemap_inode_unlock(in)		inode_unlock(in)
#define __filemap_i_size_write(in, v)		i_size_write((in), (v))
#define __filemap_mapping_writably_mapped(m)	mapping_writably_mapped(m)
#define __filemap_folio_lock_async(f, kc)	__folio_lock_async((f), (kc)->ki_waitq)
#define __filemap_folio_put_owned(f)		folio_put(f)
#define __filemap_folio_batch_add_owned(fb, f)	folio_batch_add((fb), (f))
#define __filemap_to_cache_folio(m, f)		(f)
#define __filemap_generic_write_sync(kc, r)	generic_write_sync((kc), (r))
#define __filemap_folio_within_vmf_vma(f, v)	folio_within_vma((f), (v)->vma)
#define __filemap_entry_from_mapping(m, e)	(e)
#define __filemap_maybe_unlock(fp, v)		maybe_unlock_mmap_for_io((v), (fp))
#define __filemap_add_mm_counter(v, t, val)	add_mm_counter((v)->vm_mm, (t), (val))
#define __filemap_folio_is_value(f)		xa_is_value(f)
#define __filemap_folio_size_u(f)		folio_size(f)
#define __filemap_hash_folio(f, bits)		hash_ptr((f), (bits))
#define __filemap_wait_page_queue(w)		container_of((w), struct wait_page_queue, wait)
#define __filemap_folio_id(f)			((unsigned long)(f))
static inline bool __filemap_wake_up_folio_key(wait_queue_head_t *q,
					       unsigned long folio_id, int bit_nr)
{
	struct wait_page_key key = {
		.folio = (struct folio *)folio_id,
		.bit_nr = bit_nr,
		.page_match = 0,
	};

	__wake_up_locked_key(q, TASK_NORMAL, &key);
	return key.page_match;
}
#define __filemap_wpq_set_folio(w, f)		((w)->folio = (f))
static inline void __filemap_sync_ra(struct file *file, pgoff_t index,
		bool dropbehind, unsigned long req_count)
{
	struct address_space *mapping = file->f_mapping;
	DEFINE_READAHEAD(ractl, file, &file->f_ra, mapping, index);

	ractl.dropbehind = dropbehind;
	page_cache_sync_ra(&ractl, req_count);
}
static inline void __filemap_async_ra(struct file *file,
		struct address_space *mapping, pgoff_t index,
		bool dropbehind, struct folio *folio, unsigned long req_count)
{
	DEFINE_READAHEAD(ractl, file, &file->f_ra, mapping, index);

	ractl.dropbehind = dropbehind;
	page_cache_async_ra(&ractl, folio, req_count);
}
static inline void __filemap_ra_order(struct file *file,
		struct address_space *mapping, pgoff_t index,
		struct file_ra_state *ra)
{
	DEFINE_READAHEAD(ractl, file, &file->f_ra, mapping, index);

	page_cache_ra_order(&ractl, ra);
}
#define __filemap_file_mapping(f)		((f)->f_mapping)
#define __filemap_ki_filp(i)			((i)->ki_filp)
#define __filemap_ki_mapping(i)			((i)->ki_filp->f_mapping)
#define __filemap_desc_file(d)			((d)->file)
#define __filemap_vmf_vma(v)			((v)->vma)
#define __filemap_vmf_vm_file(v)		((v)->vma->vm_file)
#define __filemap_vmf_vm_mm(v)			((v)->vma->vm_mm)
#define __filemap_vmf_pmd(v)			((v)->pmd)
#define __filemap_vmf_pte(v)			((v)->pte)
#define __filemap_vmf_set_pte(v, p)		((v)->pte = (p))
#define __filemap_vmf_sub_pte(v, s)		((v)->pte -= (s))
#define __filemap_file_ra(f)			(&(f)->f_ra)
#define __filemap_vmf_set_folio_page(v, f, idx)	((v)->page = folio_file_page((f), (idx)))
#define __filemap_vma_file(v)			((v)->vm_file)
#define __filemap_vmf_must_file(v)		((v)->vma->vm_file)
#define __filemap_pte_offset_map_ro_nolock(v, p) pte_offset_map_ro_nolock((v)->vma->vm_mm, (p), (v)->address, &(v)->ptl)
#define __filemap_vmf_ptl_lock(v)		spin_lock((v)->ptl)
#define __filemap_vmf_ptl_unlock(v)		spin_unlock((v)->ptl)
#define __filemap_count_memcg_pgmajfault(v)	count_memcg_event_mm((v)->vma->vm_mm, PGMAJFAULT)
#define __filemap_vmf_pmd_install(v)		do { if ((v)->pmd && (v)->prealloc_pte) pmd_install((v)->vma->vm_mm, (v)->pmd, &(v)->prealloc_pte); } while (0)
#define __filemap_pte_offset_map_lock(v, a)	pte_offset_map_lock((v)->vma->vm_mm, (v)->pmd, (a), &(v)->ptl)
#define __filemap_pte_unmap_unlock(pt, v)	pte_unmap_unlock((pt), (v)->ptl)
#define __filemap_desc_set_vm_ops(d, ops)	((d)->vm_ops = (ops))
#define __filemap_vmf_folio(v)			page_folio((v)->page)
#define __filemap_mapping_host(m)		((m)->host)
#define __filemap_inode_sb(i)			((i)->i_sb)
#define __filemap_mapping_s_maxbytes(m)		((m)->host->i_sb->s_maxbytes)
#define __filemap_mapping_wb_err(m)		(&(m)->wb_err)
#define __filemap_inode_mapping(i)		((i)->i_mapping)
#define __filemap_get_free_folio_cb(m)		((unsigned long)(m)->a_ops->free_folio)
#define __filemap_call_free_folio_cb(cb, f)	do { if (cb) ((void (*)(struct folio *))(cb))(f); } while (0)
static int filemap_read_folio(struct file *__safec_nullable file, filler_t filler,
		struct folio *folio);
#define __filemap_has_read_folio(m)		((m)->a_ops->read_folio != NULL)
#define __filemap_call_aops_read_folio(f, m, fo) filemap_read_folio((f), (m)->a_ops->read_folio, (fo))
#define __filemap_has_partially_uptodate(m)	((m)->a_ops->is_partially_uptodate != NULL)
#define __filemap_partially_uptodate(m, f, fr, c) ((m)->a_ops->is_partially_uptodate((f), (fr), (c)))
#define __filemap_has_direct_io(m)		((m)->a_ops->direct_IO != NULL)
#define __filemap_direct_io(m, i, it)		((m)->a_ops->direct_IO((i), (it)))
#define __filemap_has_write_begin(m)		((m)->a_ops->write_begin != NULL)
#define __filemap_has_write_end(m)		((m)->a_ops->write_end != NULL)
struct __filemap_write_fsdata { void *ptr; };
static inline struct folio *__filemap_write_begin(const struct address_space *m1,
		const struct kiocb *iocb, struct address_space *m2,
		loff_t pos, unsigned len, struct __filemap_write_fsdata *fsd,
		int *errp)
{
	struct folio *folio = NULL;
	int err = m1->a_ops->write_begin(iocb, m2, pos, len, &folio, &fsd->ptr);

	*errp = err;
	if (err < 0)
		return NULL;
	return folio;
}
#define __filemap_write_end(m1, i, m2, p, l, c, fo, fsd) ((m1)->a_ops->write_end((i), (m2), (p), (l), (c), (fo), (fsd)->ptr))
#define __filemap_try_release_folio_op(m, f, g)	((m)->a_ops->release_folio ? (m)->a_ops->release_folio((f), (g)) : try_to_free_buffers(f))
static inline void __filemap_dio_warn_log(struct file *filp)
{
	static DEFINE_RATELIMIT_STATE(_rs, 86400 * HZ, DEFAULT_RATELIMIT_BURST);
	char pathname[128];
	const char *path;

	if (__ratelimit(&_rs)) {
		path = file_path(filp, pathname, sizeof(pathname));
		if (IS_ERR(path))
			path = "(unknown)";
		pr_crit("Page cache invalidation failure on direct I/O.  Possible data corruption due to collision with buffered I/O!\n");
		pr_crit("File: %s PID: %d Comm: %.20s\n", path, current->pid,
			current->comm);
	}
}
#endif

static void page_cache_delete(struct address_space *mapping,
				   struct folio *folio,
				   void *__safec_nullable shadow)
{
	XA_STATE(xas, &mapping->i_pages, __filemap_folio_index(folio));
	long nr = 1;

	__unsafe { mapping_set_update(&xas, mapping); }

	xas_set_order(&xas, __filemap_folio_index(folio), folio_order(folio));
	nr = folio_nr_pages(folio);

	VM_BUG_ON_FOLIO(!folio_test_locked(folio), folio);

	__filemap_xas_store_raw(&xas, shadow);
	xas_init_marks(&xas);

	__filemap_folio_clear_mapping(folio);
	/* Leave folio->index set: truncation lookup relies upon it */
	mapping->nrpages -= nr;
}

static void filemap_unaccount_folio(struct address_space *mapping,
		struct folio *folio)
{
	long nr;

	VM_BUG_ON_FOLIO(folio_mapped(folio), folio);
	if (!IS_ENABLED(CONFIG_DEBUG_VM) && unlikely(folio_mapped(folio))) {
		pr_alert("BUG: Bad page cache in process %s  pfn:%05lx\n",
			 __filemap_task_comm(), folio_pfn(folio));
		dump_page(__filemap_folio_page(folio, 0),
			  "still mapped when deleted");
		dump_stack();
		add_taint(TAINT_BAD_PAGE, LOCKDEP_NOW_UNRELIABLE);

		if (mapping_exiting(mapping) && !folio_test_large(folio)) {
			int mapcount = folio_mapcount(folio);

			if (folio_ref_count(folio) >= mapcount + 2) {
				/*
				 * All vmas have already been torn down, so it's
				 * a good bet that actually the page is unmapped
				 * and we'd rather not leak it: if we're wrong,
				 * another bad page check should catch it later.
				 */
				__filemap_folio_reset_mapcount(folio);
				folio_ref_sub(folio, mapcount);
			}
		}
	}

	/* hugetlb folios do not participate in page cache accounting. */
	if (folio_test_hugetlb(folio))
		return;

	nr = folio_nr_pages(folio);

	lruvec_stat_mod_folio(folio, NR_FILE_PAGES, -nr);
	if (folio_test_swapbacked(folio)) {
		lruvec_stat_mod_folio(folio, NR_SHMEM, -nr);
		if (folio_test_pmd_mappable(folio))
			lruvec_stat_mod_folio(folio, NR_SHMEM_THPS, -nr);
	} else if (folio_test_pmd_mappable(folio)) {
		lruvec_stat_mod_folio(folio, NR_FILE_THPS, -nr);
	}
	if (test_bit(AS_KERNEL_FILE, &mapping->flags))
		mod_node_page_state(folio_pgdat(folio),
				    NR_KERNEL_FILE_PAGES, -nr);

	/*
	 * At this point folio must be either written or cleaned by
	 * truncate.  Dirty folio here signals a bug and loss of
	 * unwritten data - on ordinary filesystems.
	 *
	 * But it's harmless on in-memory filesystems like tmpfs; and can
	 * occur when a driver which did get_user_pages() sets page dirty
	 * before putting it, while the inode is being finally evicted.
	 *
	 * Below fixes dirty accounting after removing the folio entirely
	 * but leaves the dirty flag set: it has no effect for truncated
	 * folio and anyway will be cleared before returning folio to
	 * buddy allocator.
	 */
	if (WARN_ON_ONCE(folio_test_dirty(folio) &&
			 mapping_can_writeback(mapping)))
		folio_account_cleaned(folio,
				      inode_to_wb(__filemap_mapping_host(mapping)));
}

/*
 * Delete a page from the page cache and free it. Caller has to make
 * sure the page is locked and that nobody else uses it - or that usage
 * is safe.  The caller must hold the i_pages lock.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline void
__filemap_unaccount_folio_self(struct folio *folio)
{
	filemap_unaccount_folio(__filemap_require_mapping(__filemap_folio_mapping(folio)),
				folio);
}

__unsafe static __always_inline void
__filemap_folio_unmap_invalidate_self(struct folio *folio)
{
	struct address_space *__safec_nullable mapping = __filemap_folio_mapping(folio);

	if (mapping && !folio_mapped(folio))
		folio_unmap_invalidate(mapping, folio, 0);
}
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline void
__filemap_page_cache_delete_folio(struct folio *folio,
				  void *__safec_nullable shadow)
{
	struct address_space *mapping =
		__filemap_require_mapping(__filemap_folio_mapping(folio));

	page_cache_delete(mapping, folio, shadow);
}
#endif

void __filemap_remove_folio(struct folio *folio, void *__safec_nullable shadow)
{
	struct address_space *mapping =
		__filemap_require_mapping(__filemap_folio_mapping(folio));

	trace_mm_filemap_delete_from_page_cache(folio);
	mapping = __filemap_require_mapping(__filemap_folio_mapping(folio));
#ifdef __SAFE_C__
	__filemap_unaccount_folio_self(folio);
	__filemap_page_cache_delete_folio(folio, shadow);
#else
	filemap_unaccount_folio(mapping, folio);
	page_cache_delete(mapping, folio, shadow);
#endif
}

/**
 * filemap_remove_folio - Remove folio from page cache.
 * @folio: The folio.
 *
 * This must be called only on folios that are locked and have been
 * verified to be in the page cache.  It will never put the folio into
 * the free list because the caller has a reference on the page.
 */
void filemap_remove_folio(struct folio *folio)
{
	struct address_space *mapping =
		__filemap_require_mapping(__filemap_folio_mapping(folio));
	unsigned long free_cb;
	struct inode *host = __filemap_mapping_host(mapping);

	__filemap_bug_on(!folio_test_locked(folio));
	spin_lock(&host->i_lock);
	xa_lock_irq(&mapping->i_pages);
	__filemap_remove_folio(folio, NULL);
	mapping = __filemap_require_mapping(__filemap_folio_mapping(folio));
	xa_unlock_irq(&mapping->i_pages);
	if (mapping_shrinkable(mapping)) {
		host = __filemap_mapping_host(mapping);
		inode_lru_list_add(host);
	}
	free_cb = __filemap_get_free_folio_cb(mapping);
	host = __filemap_mapping_host(mapping);
	spin_unlock(&host->i_lock);

	__filemap_call_free_folio_cb(free_cb, folio);
	folio_put_refs(folio, folio_nr_pages(folio));
}

/*
 * page_cache_delete_batch - delete several folios from page cache
 * @mapping: the mapping to which folios belong
 * @fbatch: batch of folios to delete
 *
 * The function walks over mapping->i_pages and removes folios passed in
 * @fbatch from the mapping. The function expects @fbatch to be sorted
 * by page index and is optimised for it to be dense.
 * It tolerates holes in @fbatch (mapping entries at those indices are not
 * modified).
 *
 * The function expects the i_pages lock to be held.
 */
static void page_cache_delete_batch(struct address_space *mapping,
			     struct folio_batch *fbatch)
{
	XA_STATE(xas, &mapping->i_pages, __filemap_folio_index(fbatch->folios[0]));
	long total_pages = 0;
	int i = 0;
	struct folio *__fm_single folio;
	void *__fm_single entry;

	__unsafe { mapping_set_update(&xas, mapping); }
	xas_for_each(&xas, entry, ULONG_MAX) {
		struct folio *__fm_single __safec_nullable f;

		if (i >= __filemap_folio_batch_count(fbatch))
			break;

		/* A swap/dax/shadow entry got inserted? Skip it. */
		if (xa_is_value(entry))
			continue;
		f = __filemap_entry_to_folio(entry);
		if (!f)
			continue;
		folio = f;
		/*
		 * A page got inserted in our range? Skip it. We have our
		 * pages locked so they are protected from being removed.
		 * If we see a page whose index is higher than ours, it
		 * means our page has been removed, which shouldn't be
		 * possible because we're holding the PageLock.
		 */
		if (folio != fbatch->folios[i]) {
			VM_BUG_ON_FOLIO(__filemap_folio_index(folio) >
					__filemap_folio_index(fbatch->folios[i]),
					folio);
			continue;
		}

		WARN_ON_ONCE(!folio_test_locked(folio));

		__filemap_folio_clear_mapping(folio);
		/* Leave folio->index set: truncation lookup relies on it */

		i++;
		total_pages += folio_nr_pages(folio);
		__filemap_xas_store_raw(&xas, NULL);
	}
	mapping->nrpages -= total_pages;
}

void delete_from_page_cache_batch(struct address_space *mapping,
				  struct folio_batch *fbatch)
{
	unsigned long free_cb;
	struct inode *host;
	int i;

	if (!__filemap_folio_batch_count(fbatch))
		return;

	host = __filemap_mapping_host(mapping);
	spin_lock(&host->i_lock);
	xa_lock_irq(&mapping->i_pages);
	for (i = 0; i < __filemap_folio_batch_count(fbatch); i++) {
		struct folio *folio = fbatch->folios[i];

		trace_mm_filemap_delete_from_page_cache(folio);
		filemap_unaccount_folio(mapping, folio);
	}
	page_cache_delete_batch(mapping, fbatch);
	xa_unlock_irq(&mapping->i_pages);
	host = __filemap_mapping_host(mapping);
	if (mapping_shrinkable(mapping)) {
		host = __filemap_mapping_host(mapping);
		inode_lru_list_add(host);
	}
	free_cb = __filemap_get_free_folio_cb(mapping);
	host = __filemap_mapping_host(mapping);
	spin_unlock(&host->i_lock);

	for (i = 0; i < __filemap_folio_batch_count(fbatch); i++) {
		struct folio *folio = fbatch->folios[i];

		__filemap_call_free_folio_cb(free_cb, folio);
		folio_put_refs(folio, folio_nr_pages(folio));
	}
}

int filemap_check_errors(struct address_space *mapping)
{
	int ret = 0;
	/* Check for outstanding write errors */
	if (test_bit(AS_ENOSPC, &mapping->flags) &&
	    test_and_clear_bit(AS_ENOSPC, &mapping->flags))
		ret = -ENOSPC;
	if (test_bit(AS_EIO, &mapping->flags) &&
	    test_and_clear_bit(AS_EIO, &mapping->flags))
		ret = -EIO;
	return ret;
}
EXPORT_SYMBOL(filemap_check_errors);

static int filemap_check_and_keep_errors(struct address_space *mapping)
{
	/* Check for outstanding write errors */
	if (test_bit(AS_EIO, &mapping->flags))
		return -EIO;
	if (test_bit(AS_ENOSPC, &mapping->flags))
		return -ENOSPC;
	return 0;
}

static int filemap_writeback(struct address_space *mapping, loff_t start,
		loff_t end, enum writeback_sync_modes sync_mode,
		long *nr_to_write)
{
	struct writeback_control wbc = {
		.sync_mode	= sync_mode,
		.nr_to_write	= nr_to_write ? *nr_to_write : LONG_MAX,
		.range_start	= start,
		.range_end	= end,
	};
	int ret;

	if (!mapping_can_writeback(mapping) ||
	    !__filemap_mapping_tagged(mapping, PAGECACHE_TAG_DIRTY))
		return 0;

	wbc_attach_fdatawrite_inode(&wbc, __filemap_mapping_host(mapping));
	ret = do_writepages(mapping, &wbc);
	wbc_detach_inode(&wbc);

	if (!ret && nr_to_write)
		*nr_to_write = wbc.nr_to_write;
	return ret;
}

/**
 * filemap_fdatawrite_range - start writeback on mapping dirty pages in range
 * @mapping:	address space structure to write
 * @start:	offset in bytes where the range starts
 * @end:	offset in bytes where the range ends (inclusive)
 *
 * Start writeback against all of a mapping's dirty pages that lie
 * within the byte offsets <start, end> inclusive.
 *
 * This is a data integrity operation that waits upon dirty or in writeback
 * pages.
 *
 * Return: %0 on success, negative error code otherwise.
 */
int filemap_fdatawrite_range(struct address_space *mapping, loff_t start,
		loff_t end)
{
	return filemap_writeback(mapping, start, end, WB_SYNC_ALL, NULL);
}
EXPORT_SYMBOL(filemap_fdatawrite_range);

int filemap_fdatawrite(struct address_space *mapping)
{
	return filemap_fdatawrite_range(mapping, 0, LLONG_MAX);
}
EXPORT_SYMBOL(filemap_fdatawrite);

/**
 * filemap_flush_range - start writeback on a range
 * @mapping:	target address_space
 * @start:	index to start writeback on
 * @end:	last (inclusive) index for writeback
 *
 * This is a non-integrity writeback helper, to start writing back folios
 * for the indicated range.
 *
 * Return: %0 on success, negative error code otherwise.
 */
int filemap_flush_range(struct address_space *mapping, loff_t start,
				  loff_t end)
{
	return filemap_writeback(mapping, start, end, WB_SYNC_NONE, NULL);
}
EXPORT_SYMBOL_GPL(filemap_flush_range);

/**
 * filemap_flush - mostly a non-blocking flush
 * @mapping:	target address_space
 *
 * This is a mostly non-blocking flush.  Not suitable for data-integrity
 * purposes - I/O may not be started against all dirty pages.
 *
 * Return: %0 on success, negative error code otherwise.
 */
int filemap_flush(struct address_space *mapping)
{
	return filemap_flush_range(mapping, 0, LLONG_MAX);
}
EXPORT_SYMBOL(filemap_flush);

/*
 * Start writeback on @nr_to_write pages from @mapping.  No one but the existing
 * btrfs caller should be using this.  Talk to linux-mm if you think adding a
 * new caller is a good idea.
 */
int filemap_flush_nr(struct address_space *mapping, long *nr_to_write)
{
	return filemap_writeback(mapping, 0, LLONG_MAX, WB_SYNC_NONE,
			nr_to_write);
}
EXPORT_SYMBOL_FOR_MODULES(filemap_flush_nr, "btrfs");

/**
 * filemap_range_has_page - check if a page exists in range.
 * @mapping:           address space within which to check
 * @start_byte:        offset in bytes where the range starts
 * @end_byte:          offset in bytes where the range ends (inclusive)
 *
 * Find at least one page in the range supplied, usually used to check if
 * direct writing in this range will trigger a writeback.
 *
 * Return: %true if at least one page exists in the specified range,
 * %false otherwise.
 */
bool filemap_range_has_page(struct address_space *mapping,
			   loff_t start_byte, loff_t end_byte)
{
	void *__fm_single entry;
	XA_STATE(xas, &mapping->i_pages, start_byte >> PAGE_SHIFT);
	pgoff_t max = end_byte >> PAGE_SHIFT;

	if (end_byte < start_byte)
		return false;

	rcu_read_lock();
	for (;;) {
		entry = xas_find(&xas, max);
		if (__filemap_entry_is_zero(entry))
			continue;
		if (__filemap_entry_is_retry(entry)) {
			xas_reset(&xas);
			continue;
		}
		/* Shadow entries don't count */
		if (xa_is_value(entry))
			continue;
		/*
		 * We don't need to try to pin this page; we're about to
		 * release the RCU lock anyway.  It is enough to know that
		 * there was a page here recently.
		 */
		break;
	}
	rcu_read_unlock();

	return entry != NULL;
}
EXPORT_SYMBOL(filemap_range_has_page);

static void __filemap_fdatawait_range(struct address_space *mapping,
				     loff_t start_byte, loff_t end_byte)
{
	pgoff_t index = start_byte >> PAGE_SHIFT;
	pgoff_t end = end_byte >> PAGE_SHIFT;
	struct folio_batch fbatch;
	unsigned nr_folios;

	__filemap_folio_batch_init(&fbatch);

	while (index <= end) {
		unsigned i;

		nr_folios = filemap_get_folios_tag(mapping, &index, end,
				PAGECACHE_TAG_WRITEBACK, &fbatch);

		if (!nr_folios)
			break;

		for (i = 0; i < nr_folios; i++) {
			struct folio *folio = fbatch.folios[i];

			folio_wait_writeback(folio);
		}
		__filemap_folio_batch_release(&fbatch);
		cond_resched();
	}
}

/**
 * filemap_fdatawait_range - wait for writeback to complete
 * @mapping:		address space structure to wait for
 * @start_byte:		offset in bytes where the range starts
 * @end_byte:		offset in bytes where the range ends (inclusive)
 *
 * Walk the list of under-writeback pages of the given address space
 * in the given range and wait for all of them.  Check error status of
 * the address space and return it.
 *
 * Since the error status of the address space is cleared by this function,
 * callers are responsible for checking the return value and handling and/or
 * reporting the error.
 *
 * Return: error status of the address space.
 */
int filemap_fdatawait_range(struct address_space *mapping, loff_t start_byte,
			    loff_t end_byte)
{
	__filemap_fdatawait_range(mapping, start_byte, end_byte);
	return filemap_check_errors(mapping);
}
EXPORT_SYMBOL(filemap_fdatawait_range);

/**
 * filemap_fdatawait_range_keep_errors - wait for writeback to complete
 * @mapping:		address space structure to wait for
 * @start_byte:		offset in bytes where the range starts
 * @end_byte:		offset in bytes where the range ends (inclusive)
 *
 * Walk the list of under-writeback pages of the given address space in the
 * given range and wait for all of them.  Unlike filemap_fdatawait_range(),
 * this function does not clear error status of the address space.
 *
 * Use this function if callers don't handle errors themselves.  Expected
 * call sites are system-wide / filesystem-wide data flushers: e.g. sync(2),
 * fsfreeze(8)
 */
int filemap_fdatawait_range_keep_errors(struct address_space *mapping,
		loff_t start_byte, loff_t end_byte)
{
	__filemap_fdatawait_range(mapping, start_byte, end_byte);
	return filemap_check_and_keep_errors(mapping);
}
EXPORT_SYMBOL(filemap_fdatawait_range_keep_errors);

/**
 * file_fdatawait_range - wait for writeback to complete
 * @file:		file pointing to address space structure to wait for
 * @start_byte:		offset in bytes where the range starts
 * @end_byte:		offset in bytes where the range ends (inclusive)
 *
 * Walk the list of under-writeback pages of the address space that file
 * refers to, in the given range and wait for all of them.  Check error
 * status of the address space vs. the file->f_wb_err cursor and return it.
 *
 * Since the error status of the file is advanced by this function,
 * callers are responsible for checking the return value and handling and/or
 * reporting the error.
 *
 * Return: error status of the address space vs. the file->f_wb_err cursor.
 */
int file_fdatawait_range(struct file *file, loff_t start_byte, loff_t end_byte)
{
	struct address_space *mapping = __filemap_file_mapping(file);

	__filemap_fdatawait_range(mapping, start_byte, end_byte);
	return file_check_and_advance_wb_err(file);
}
EXPORT_SYMBOL(file_fdatawait_range);

/**
 * filemap_fdatawait_keep_errors - wait for writeback without clearing errors
 * @mapping: address space structure to wait for
 *
 * Walk the list of under-writeback pages of the given address space
 * and wait for all of them.  Unlike filemap_fdatawait(), this function
 * does not clear error status of the address space.
 *
 * Use this function if callers don't handle errors themselves.  Expected
 * call sites are system-wide / filesystem-wide data flushers: e.g. sync(2),
 * fsfreeze(8)
 *
 * Return: error status of the address space.
 */
int filemap_fdatawait_keep_errors(struct address_space *mapping)
{
	__filemap_fdatawait_range(mapping, 0, LLONG_MAX);
	return filemap_check_and_keep_errors(mapping);
}
EXPORT_SYMBOL(filemap_fdatawait_keep_errors);

/* Returns true if writeback might be needed or already in progress. */
static bool mapping_needs_writeback(struct address_space *mapping)
{
	return mapping->nrpages;
}

bool filemap_range_has_writeback(struct address_space *mapping,
				 loff_t start_byte, loff_t end_byte)
{
	XA_STATE(xas, &mapping->i_pages, start_byte >> PAGE_SHIFT);
	pgoff_t max = end_byte >> PAGE_SHIFT;
	void *__fm_single entry;

	if (end_byte < start_byte)
		return false;

	rcu_read_lock();
	xas_for_each(&xas, entry, max) {
		struct folio *__fm_single __safec_nullable folio;

		if (__filemap_entry_is_zero(entry))
			continue;
		if (__filemap_entry_is_retry(entry)) {
			xas_reset(&xas);
			continue;
		}
		if (xa_is_value(entry))
			continue;
		folio = __filemap_entry_to_folio(entry);
		if (!folio)
			continue;
		if (folio_test_dirty(folio) || folio_test_locked(folio) ||
				folio_test_writeback(folio))
			break;
	}
	rcu_read_unlock();
	return entry != NULL;
}
EXPORT_SYMBOL_GPL(filemap_range_has_writeback);

/**
 * filemap_write_and_wait_range - write out & wait on a file range
 * @mapping:	the address_space for the pages
 * @lstart:	offset in bytes where the range starts
 * @lend:	offset in bytes where the range ends (inclusive)
 *
 * Write out and wait upon file offsets lstart->lend, inclusive.
 *
 * Note that @lend is inclusive (describes the last byte to be written) so
 * that this function can be used to write to the very end-of-file (end = -1).
 *
 * Return: error status of the address space.
 */
int filemap_write_and_wait_range(struct address_space *mapping,
				 loff_t lstart, loff_t lend)
{
	int err = 0, err2;

	if (lend < lstart)
		return 0;

	if (mapping_needs_writeback(mapping)) {
		err = filemap_fdatawrite_range(mapping, lstart, lend);
		/*
		 * Even if the above returned error, the pages may be
		 * written partially (e.g. -ENOSPC), so we wait for it.
		 * But the -EIO is special case, it may indicate the worst
		 * thing (e.g. bug) happened, so we avoid waiting for it.
		 */
		if (err != -EIO)
			__filemap_fdatawait_range(mapping, lstart, lend);
	}
	err2 = filemap_check_errors(mapping);
	if (!err)
		err = err2;
	return err;
}
EXPORT_SYMBOL(filemap_write_and_wait_range);

void __filemap_set_wb_err(struct address_space *mapping, int err)
{
	errseq_t eseq = errseq_set(&mapping->wb_err, err);

	trace_filemap_set_wb_err(mapping, eseq);
}
EXPORT_SYMBOL(__filemap_set_wb_err);

/**
 * file_check_and_advance_wb_err - report wb error (if any) that was previously
 * 				   and advance wb_err to current one
 * @file: struct file on which the error is being reported
 *
 * When userland calls fsync (or something like nfsd does the equivalent), we
 * want to report any writeback errors that occurred since the last fsync (or
 * since the file was opened if there haven't been any).
 *
 * Grab the wb_err from the mapping. If it matches what we have in the file,
 * then just quickly return 0. The file is all caught up.
 *
 * If it doesn't match, then take the mapping value, set the "seen" flag in
 * it and try to swap it into place. If it works, or another task beat us
 * to it with the new value, then update the f_wb_err and return the error
 * portion. The error at this point must be reported via proper channels
 * (a'la fsync, or NFS COMMIT operation, etc.).
 *
 * While we handle mapping->wb_err with atomic operations, the f_wb_err
 * value is protected by the f_lock since we must ensure that it reflects
 * the latest value swapped in for this file descriptor.
 *
 * Return: %0 on success, negative error code otherwise.
 */
int file_check_and_advance_wb_err(struct file *file)
{
	int err = 0;
	errseq_t old = READ_ONCE(file->f_wb_err);
	struct address_space *mapping = __filemap_file_mapping(file);

	/* Locklessly handle the common case where nothing has changed */
	if (errseq_check(__filemap_mapping_wb_err(mapping), old)) {
		/* Something changed, must use slow path */
		spin_lock(&file->f_lock);
		old = file->f_wb_err;
		err = errseq_check_and_advance(__filemap_mapping_wb_err(mapping),
					       &file->f_wb_err);
		trace_file_check_and_advance_wb_err(file, old);
		spin_unlock(&file->f_lock);
	}

	mapping = __filemap_file_mapping(file);
	/*
	 * We're mostly using this function as a drop in replacement for
	 * filemap_check_errors. Clear AS_EIO/AS_ENOSPC to emulate the effect
	 * that the legacy code would have had on these flags.
	 */
	clear_bit(AS_EIO, &mapping->flags);
	clear_bit(AS_ENOSPC, &mapping->flags);
	return err;
}
EXPORT_SYMBOL(file_check_and_advance_wb_err);

/**
 * file_write_and_wait_range - write out & wait on a file range
 * @file:	file pointing to address_space with pages
 * @lstart:	offset in bytes where the range starts
 * @lend:	offset in bytes where the range ends (inclusive)
 *
 * Write out and wait upon file offsets lstart->lend, inclusive.
 *
 * Note that @lend is inclusive (describes the last byte to be written) so
 * that this function can be used to write to the very end-of-file (end = -1).
 *
 * After writing out and waiting on the data, we check and advance the
 * f_wb_err cursor to the latest value, and return any errors detected there.
 *
 * Return: %0 on success, negative error code otherwise.
 */
int file_write_and_wait_range(struct file *file, loff_t lstart, loff_t lend)
{
	int err = 0, err2;
	struct address_space *mapping = __filemap_file_mapping(file);

	if (lend < lstart)
		return 0;

	if (mapping_needs_writeback(mapping)) {
		err = filemap_fdatawrite_range(mapping, lstart, lend);
		/* See comment of filemap_write_and_wait() */
		if (err != -EIO)
			__filemap_fdatawait_range(mapping, lstart, lend);
	}
	err2 = file_check_and_advance_wb_err(file);
	if (!err)
		err = err2;
	return err;
}
EXPORT_SYMBOL(file_write_and_wait_range);

/**
 * replace_page_cache_folio - replace a pagecache folio with a new one
 * @old:	folio to be replaced
 * @new:	folio to replace with
 *
 * This function replaces a folio in the pagecache with a new one.  On
 * success it acquires the pagecache reference for the new folio and
 * drops it for the old folio.  Both the old and new folios must be
 * locked.  This function does not add the new folio to the LRU, the
 * caller must do that.
 *
 * The remove + add is atomic.  This function cannot fail.
 */
void replace_page_cache_folio(struct folio *old, struct folio *new)
{
	struct address_space *mapping =
		__filemap_require_mapping(__filemap_folio_mapping(old));
	unsigned long free_cb = __filemap_get_free_folio_cb(mapping);
	pgoff_t offset = __filemap_folio_index(old);
	XA_STATE(xas, &mapping->i_pages, offset);

	VM_BUG_ON_FOLIO(!folio_test_locked(old), old);
	VM_BUG_ON_FOLIO(!folio_test_locked(new), new);
	VM_BUG_ON_FOLIO(__filemap_folio_mapping(new), new);

	folio_get(new);
	__filemap_folio_set_mapping(new, mapping);
	__filemap_folio_set_index(new, offset);

	mem_cgroup_replace_folio(old, new);

	xas_lock_irq(&xas);
	__filemap_xas_store_folio(&xas, new);

	__filemap_folio_clear_mapping(old);
	/* hugetlb pages do not participate in page cache accounting. */
	if (!folio_test_hugetlb(old))
		lruvec_stat_sub_folio(old, NR_FILE_PAGES);
	if (!folio_test_hugetlb(new))
		lruvec_stat_add_folio(new, NR_FILE_PAGES);
	if (folio_test_swapbacked(old))
		lruvec_stat_sub_folio(old, NR_SHMEM);
	if (folio_test_swapbacked(new))
		lruvec_stat_add_folio(new, NR_SHMEM);
	xas_unlock_irq(&xas);
	__filemap_call_free_folio_cb(free_cb, old);
	folio_put(old);
}
EXPORT_SYMBOL_GPL(replace_page_cache_folio);

noinline int __filemap_add_folio(struct address_space *mapping,
		struct folio *folio, pgoff_t index, gfp_t gfp,
		void *_Unchecked __safec_nullable *__safec_nullable shadowp)
{
	XA_STATE_ORDER(xas, &mapping->i_pages, index, folio_order(folio));
	bool huge;
	long nr;
	unsigned int forder = folio_order(folio);

	VM_BUG_ON_FOLIO(!folio_test_locked(folio), folio);
	VM_BUG_ON_FOLIO(folio_test_swapbacked(folio), folio);
	VM_BUG_ON_FOLIO(folio_order(folio) < mapping_min_folio_order(mapping),
			folio);
	__unsafe { mapping_set_update(&xas, mapping); }

	VM_BUG_ON_FOLIO(index & (folio_nr_pages(folio) - 1), folio);
	huge = folio_test_hugetlb(folio);
	nr = folio_nr_pages(folio);

	gfp &= GFP_RECLAIM_MASK;
	folio_ref_add(folio, nr);
	__filemap_folio_set_mapping(folio, mapping);
	__filemap_folio_set_index(folio, xas.xa_index);

	for (;;) {
		int order = -1;
		void *__fm_single entry;
		void *__fm_single _Unchecked __safec_nullable old = NULL;

		xas_lock_irq(&xas);
		xas_for_each_conflict(&xas, entry) {
			old = entry;
			if (!xa_is_value(entry)) {
				xas_set_err(&xas, -EEXIST);
				goto unlock;
			}
			/*
			 * If a larger entry exists,
			 * it will be the first and only entry iterated.
			 */
			if (order == -1)
				order = xas_get_order(&xas);
		}

		if (old) {
			if (order > 0 && order > forder) {
				unsigned int split_order = max(forder,
						xas_try_split_min_order(order));

				/* How to handle large swap entries? */
				__filemap_bug_on(shmem_mapping(mapping));

				while (order > forder) {
					xas_set_order(&xas, index, split_order);
					__unsafe { xas_try_split(&xas, old, order); }
					if (xas_error(&xas))
						goto unlock;
					order = split_order;
					split_order =
						max(xas_try_split_min_order(
							    split_order),
						    forder);
				}
				xas_reset(&xas);
			}
			if (shadowp)
				*shadowp = old;
		}

		__filemap_xas_store_folio(&xas, folio);
		if (xas_error(&xas))
			goto unlock;

		mapping->nrpages += nr;

unlock:
		xas_unlock_irq(&xas);

		if (!xas_nomem(&xas, gfp))
			break;

		/*
		 * Lock has been dropped: start again with the original index
		 * and order (but now with the memory reserved by xas_nomem()).
		 */
		xas_set_order(&xas, index, forder);
	}

	if (xas_error(&xas))
		goto error;

	/* hugetlb pages do not participate in page cache accounting */
	if (!huge) {
		lruvec_stat_mod_folio(folio, NR_FILE_PAGES, nr);
		if (folio_test_pmd_mappable(folio))
			lruvec_stat_mod_folio(folio, NR_FILE_THPS, nr);
	}

	trace_mm_filemap_add_to_page_cache(folio);
	return 0;
error:
	__filemap_folio_clear_mapping(folio);
	/* Leave folio->index set: truncation relies upon it */
	folio_put_refs(folio, nr);
	return xas_error(&xas);
}
ALLOW_ERROR_INJECTION(__filemap_add_folio, ERRNO);

int filemap_add_folio(struct address_space *mapping, struct folio *folio,
				pgoff_t index, gfp_t gfp)
{
#ifdef __SAFE_C__
	void *_Unchecked __single __safec_nullable shadow = 0;
#else
	void *shadow = NULL;
#endif
	int ret;
	struct mem_cgroup *tmp = NULL;
	bool kernel_file = test_bit(AS_KERNEL_FILE, &mapping->flags);

	if (kernel_file)
		tmp = set_active_memcg(root_mem_cgroup);
	ret = mem_cgroup_charge(folio, NULL, gfp);
	if (kernel_file)
		set_active_memcg(tmp);
	if (ret)
		return ret;

	__folio_set_locked(folio);
	ret = __filemap_add_folio(mapping, folio, index, gfp, &shadow);
	if (unlikely(ret)) {
		mem_cgroup_uncharge(folio);
		__folio_clear_locked(folio);
	} else {
		/*
		 * The folio might have been evicted from cache only
		 * recently, in which case it should be activated like
		 * any other repeatedly accessed folio.
		 * The exception is folios getting rewritten; evicting other
		 * data from the working set, only to cache data that will
		 * get overwritten with something else, is a waste of memory.
		 */
		WARN_ON_ONCE(folio_test_active(folio));
		if (!(gfp & __GFP_WRITE) && shadow) {
			__unsafe {
				workingset_refault(folio, shadow);
			}
		}
		folio_add_lru(folio);
		if (kernel_file)
			mod_node_page_state(folio_pgdat(folio),
					    NR_KERNEL_FILE_PAGES,
					    folio_nr_pages(folio));
	}
	return ret;
}
EXPORT_SYMBOL_GPL(filemap_add_folio);

#ifdef CONFIG_NUMA
struct folio *filemap_alloc_folio_noprof(gfp_t gfp, unsigned int order,
		struct mempolicy *policy)
{
	int n;
	struct folio *folio;

	if (policy)
		return folio_alloc_mpol_noprof(gfp, order, policy,
				NO_INTERLEAVE_INDEX, numa_node_id());

	if (cpuset_do_page_mem_spread()) {
		unsigned int cpuset_mems_cookie;
		do {
			cpuset_mems_cookie = read_mems_allowed_begin();
			n = cpuset_mem_spread_node();
			folio = __folio_alloc_node_noprof(gfp, order, n);
		} while (!folio && read_mems_allowed_retry(cpuset_mems_cookie));

		return folio;
	}
	return folio_alloc_noprof(gfp, order);
}
EXPORT_SYMBOL(filemap_alloc_folio_noprof);
#endif

/*
 * filemap_invalidate_lock_two - lock invalidate_lock for two mappings
 *
 * Lock exclusively invalidate_lock of any passed mapping that is not NULL.
 *
 * @mapping1: the first mapping to lock
 * @mapping2: the second mapping to lock
 */
void filemap_invalidate_lock_two(struct address_space *mapping1,
				 struct address_space *mapping2)
{
	if (mapping1 > mapping2) {
		if (mapping2)
			down_write(&mapping2->invalidate_lock);
		if (mapping1 && mapping1 != mapping2)
			down_write_nested(&mapping1->invalidate_lock, 1);
		return;
	}
	if (mapping1)
		down_write(&mapping1->invalidate_lock);
	if (mapping2 && mapping1 != mapping2)
		down_write_nested(&mapping2->invalidate_lock, 1);
}
EXPORT_SYMBOL(filemap_invalidate_lock_two);

/*
 * filemap_invalidate_unlock_two - unlock invalidate_lock for two mappings
 *
 * Unlock exclusive invalidate_lock of any passed mapping that is not NULL.
 *
 * @mapping1: the first mapping to unlock
 * @mapping2: the second mapping to unlock
 */
void filemap_invalidate_unlock_two(struct address_space *mapping1,
				   struct address_space *mapping2)
{
	if (mapping1)
		up_write(&mapping1->invalidate_lock);
	if (mapping2 && mapping1 != mapping2)
		up_write(&mapping2->invalidate_lock);
}
EXPORT_SYMBOL(filemap_invalidate_unlock_two);

/*
 * In order to wait for pages to become available there must be
 * waitqueues associated with pages. By using a hash table of
 * waitqueues where the bucket discipline is to maintain all
 * waiters on the same queue and wake all when any of the pages
 * become available, and for the woken contexts to check to be
 * sure the appropriate page became available, this saves space
 * at a cost of "thundering herd" phenomena during rare hash
 * collisions.
 */
#define PAGE_WAIT_TABLE_BITS 8
#define PAGE_WAIT_TABLE_SIZE (1 << PAGE_WAIT_TABLE_BITS)
__unsafe static wait_queue_head_t folio_wait_table[PAGE_WAIT_TABLE_SIZE] __cacheline_aligned;

static wait_queue_head_t *folio_waitqueue(struct folio *folio)
{
	return &folio_wait_table[__filemap_hash_folio(folio,
			PAGE_WAIT_TABLE_SIZE ? PAGE_WAIT_TABLE_BITS : 0)];
}

/* How many times do we accept lock stealing from under a waiter? */
__unsafe static int sysctl_page_lock_unfairness = 5;
static const struct ctl_table filemap_sysctl_table[] = {
	{
		.procname	= "page_lock_unfairness",
		.data		= &sysctl_page_lock_unfairness,
		.maxlen		= sizeof(sysctl_page_lock_unfairness),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= SYSCTL_ZERO,
	}
};

void __init pagecache_init(void)
{
	int i;

	for (i = 0; i < PAGE_WAIT_TABLE_SIZE; i++)
		init_waitqueue_head(&folio_wait_table[i]);

	page_writeback_init();
	register_sysctl_init("vm", filemap_sysctl_table);
}

/*
 * The page wait code treats the "wait->flags" somewhat unusually, because
 * we have multiple different kinds of waits, not just the usual "exclusive"
 * one.
 *
 * We have:
 *
 *  (a) no special bits set:
 *
 *	We're just waiting for the bit to be released, and when a waker
 *	calls the wakeup function, we set WQ_FLAG_WOKEN and wake it up,
 *	and remove it from the wait queue.
 *
 *	Simple and straightforward.
 *
 *  (b) WQ_FLAG_EXCLUSIVE:
 *
 *	The waiter is waiting to get the lock, and only one waiter should
 *	be woken up to avoid any thundering herd behavior. We'll set the
 *	WQ_FLAG_WOKEN bit, wake it up, and remove it from the wait queue.
 *
 *	This is the traditional exclusive wait.
 *
 *  (c) WQ_FLAG_EXCLUSIVE | WQ_FLAG_CUSTOM:
 *
 *	The waiter is waiting to get the bit, and additionally wants the
 *	lock to be transferred to it for fair lock behavior. If the lock
 *	cannot be taken, we stop walking the wait queue without waking
 *	the waiter.
 *
 *	This is the "fair lock handoff" case, and in addition to setting
 *	WQ_FLAG_WOKEN, we set WQ_FLAG_DONE to let the waiter easily see
 *	that it now has the lock.
 */
static int wake_page_function(wait_queue_entry_t *wait, unsigned mode, int sync, void *arg)
{
	unsigned int flags;
#ifdef __SAFE_C__
	struct wait_page_key *__single key = __filemap_wait_page_key(arg);
#else
	struct wait_page_key *key = arg;
#endif
	struct wait_page_queue *wait_page = __filemap_wait_page_queue(wait);

	if (!__filemap_wake_page_match(wait_page, key))
		return 0;

	/*
	 * If it's a lock handoff wait, we get the bit for it, and
	 * stop walking (and do not wake it up) if we can't.
	 */
	flags = wait->flags;
	if (flags & WQ_FLAG_EXCLUSIVE) {
		if (test_bit(key->bit_nr,
			     folio_flags(__filemap_wpk_folio(key), 0)))
			return -1;
		if (flags & WQ_FLAG_CUSTOM) {
			if (test_and_set_bit(key->bit_nr,
					     folio_flags(__filemap_wpk_folio(key), 0)))
				return -1;
			flags |= WQ_FLAG_DONE;
		}
	}

	/*
	 * We are holding the wait-queue lock, but the waiter that
	 * is waiting for this will be checking the flags without
	 * any locking.
	 *
	 * So update the flags atomically, and wake up the waiter
	 * afterwards to avoid any races. This store-release pairs
	 * with the load-acquire in folio_wait_bit_common().
	 */
	smp_store_release(&wait->flags, flags | WQ_FLAG_WOKEN);
	__filemap_wake_up_state(wait, mode);

	/*
	 * Ok, we have successfully done what we're waiting for,
	 * and we can unconditionally remove the wait entry.
	 *
	 * Note that this pairs with the "finish_wait()" in the
	 * waiter, and has to be the absolute last thing we do.
	 * After this list_del_init(&wait->entry) the wait entry
	 * might be de-allocated and the process might even have
	 * exited.
	 */
	list_del_init_careful(&wait->entry);
	return (flags & WQ_FLAG_EXCLUSIVE) != 0;
}

static void folio_wake_bit(struct folio *folio, int bit_nr)
{
	wait_queue_head_t *q = folio_waitqueue(folio);
	unsigned long flags;
	bool page_match;

	spin_lock_irqsave(&q->lock, flags);
	page_match = __filemap_wake_up_folio_key(q, __filemap_folio_id(folio),
						 bit_nr);

	/*
	 * It's possible to miss clearing waiters here, when we woke our page
	 * waiters, but the hashed waitqueue has waiters for other pages on it.
	 * That's okay, it's a rare case. The next waker will clear it.
	 *
	 * Note that, depending on the page pool (buddy, hugetlb, ZONE_DEVICE,
	 * other), the flag may be cleared in the course of freeing the page;
	 * but that is not required for correctness.
	 */
	if (!waitqueue_active(q) || !page_match)
		folio_clear_waiters(folio);

	q = folio_waitqueue(folio);
	spin_unlock_irqrestore(&q->lock, flags);
}

/*
 * A choice of three behaviors for folio_wait_bit_common():
 */
enum behavior {
	EXCLUSIVE,	/* Hold ref to page and take the bit when woken, like
			 * __folio_lock() waiting on then setting PG_locked.
			 */
	SHARED,		/* Hold ref to page and check the bit when woken, like
			 * folio_wait_writeback() waiting on PG_writeback.
			 */
	DROP,		/* Drop ref to page before wait, no check when woken,
			 * like folio_put_wait_locked() on PG_locked.
			 */
};

/*
 * Attempt to check (or get) the folio flag, and mark us done
 * if successful.
 */
static inline bool folio_trylock_flag(struct folio *folio, int bit_nr,
					struct wait_queue_entry *wait)
{
	if (wait->flags & WQ_FLAG_EXCLUSIVE) {
		if (test_and_set_bit(bit_nr, folio_flags(folio, 0)))
			return false;
	} else if (test_bit(bit_nr, folio_flags(folio, 0)))
		return false;

	wait->flags |= WQ_FLAG_WOKEN | WQ_FLAG_DONE;
	return true;
}

static inline int folio_wait_bit_common(struct folio *folio, int bit_nr,
		int state, enum behavior behavior)
{
	wait_queue_head_t *q = folio_waitqueue(folio);
	int unfairness = sysctl_page_lock_unfairness;
	struct wait_page_queue wait_page;
	wait_queue_entry_t *wait = &wait_page.wait;
	bool thrashing = false;
	unsigned long pflags;
	bool in_thrashing;

	if (bit_nr == PG_locked &&
	    !folio_test_uptodate(folio) && folio_test_workingset(folio)) {
		delayacct_thrashing_start(&in_thrashing);
		psi_memstall_enter(&pflags);
		thrashing = true;
	}

	__filemap_init_wait(wait);
	wait->func = wake_page_function;
	wait_page.bit_nr = bit_nr;
	__filemap_wpq_set_folio(&wait_page, folio);

repeat:
	wait = &wait_page.wait;
	wait->flags = 0;
	if (behavior == EXCLUSIVE) {
		wait->flags = WQ_FLAG_EXCLUSIVE;
		if (--unfairness < 0)
			wait->flags |= WQ_FLAG_CUSTOM;
	}

	/*
	 * Do one last check whether we can get the
	 * page bit synchronously.
	 *
	 * Do the folio_set_waiters() marking before that
	 * to let any waker we _just_ missed know they
	 * need to wake us up (otherwise they'll never
	 * even go to the slow case that looks at the
	 * page queue), and add ourselves to the wait
	 * queue if we need to sleep.
	 *
	 * This part needs to be done under the queue
	 * lock to avoid races.
	 */
	q = folio_waitqueue(folio);
	spin_lock_irq(&q->lock);
	folio_set_waiters(folio);
	if (!folio_trylock_flag(folio, bit_nr, wait)) {
		q = folio_waitqueue(folio);
		__add_wait_queue_entry_tail(q, wait);
	}
	q = folio_waitqueue(folio);
	spin_unlock_irq(&q->lock);

	/*
	 * From now on, all the logic will be based on
	 * the WQ_FLAG_WOKEN and WQ_FLAG_DONE flag, to
	 * see whether the page bit testing has already
	 * been done by the wake function.
	 *
	 * We can drop our reference to the folio.
	 */
	if (behavior == DROP)
		folio_put(folio);

	/*
	 * Note that until the "finish_wait()", or until
	 * we see the WQ_FLAG_WOKEN flag, we need to
	 * be very careful with the 'wait->flags', because
	 * we may race with a waker that sets them.
	 */
	for (;;) {
		unsigned int flags;

		__filemap_set_current_state(state);

		/* Loop until we've been woken or interrupted */
		flags = smp_load_acquire(&wait->flags);
		if (!(flags & WQ_FLAG_WOKEN)) {
			if (__filemap_signal_pending_state(state))
				break;

			io_schedule();
			continue;
		}

		/* If we were non-exclusive, we're done */
		if (behavior != EXCLUSIVE)
			break;

		/* If the waker got the lock for us, we're done */
		if (flags & WQ_FLAG_DONE)
			break;

		/*
		 * Otherwise, if we're getting the lock, we need to
		 * try to get it ourselves.
		 *
		 * And if that fails, we'll have to retry this all.
		 */
		if (unlikely(test_and_set_bit(bit_nr, folio_flags(folio, 0))))
			goto repeat;

		wait->flags |= WQ_FLAG_DONE;
		break;
	}

	/*
	 * If a signal happened, this 'finish_wait()' may remove the last
	 * waiter from the wait-queues, but the folio waiters bit will remain
	 * set. That's ok. The next wakeup will take care of it, and trying
	 * to do it here would be difficult and prone to races.
	 */
	q = folio_waitqueue(folio);
	finish_wait(q, wait);

	if (thrashing) {
		delayacct_thrashing_end(&in_thrashing);
		psi_memstall_leave(&pflags);
	}

	/*
	 * NOTE! The wait->flags weren't stable until we've done the
	 * 'finish_wait()', and we could have exited the loop above due
	 * to a signal, and had a wakeup event happen after the signal
	 * test but before the 'finish_wait()'.
	 *
	 * So only after the finish_wait() can we reliably determine
	 * if we got woken up or not, so we can now figure out the final
	 * return value based on that state without races.
	 *
	 * Also note that WQ_FLAG_WOKEN is sufficient for a non-exclusive
	 * waiter, but an exclusive one must also acquire the bit.
	 */
	if (behavior == EXCLUSIVE) {
		if (wait->flags & WQ_FLAG_DONE)
			return 0;
		/*
		 * We might have just been woken up and the waker will not
		 * wake up anybody else. If we ignore that now, the remaining
		 * waiters may not get woken up: take the bit now if it is
		 * still free.
		 */
		if ((wait->flags & WQ_FLAG_WOKEN) &&
		    !test_and_set_bit(bit_nr, folio_flags(folio, 0)))
			return 0;
		return -EINTR;
	}

	return wait->flags & WQ_FLAG_WOKEN ? 0 : -EINTR;
}

#ifdef CONFIG_MIGRATION
/**
 * softleaf_entry_wait_on_locked - Wait for a migration entry or
 * device_private entry to be removed.
 * @entry: migration or device_private swap entry.
 * @ptl: already locked ptl. This function will drop the lock.
 *
 * Wait for a migration entry referencing the given page, or device_private
 * entry referencing a dvice_private page to be unlocked. This is
 * equivalent to folio_put_wait_locked(folio, TASK_UNINTERRUPTIBLE) except
 * this can be called without taking a reference on the page. Instead this
 * should be called while holding the ptl for @entry referencing
 * the page.
 *
 * Returns after unlocking the ptl.
 *
 * This follows the same logic as folio_wait_bit_common() so see the comments
 * there.
 */
void softleaf_entry_wait_on_locked(softleaf_t entry, spinlock_t *ptl)
	__releases(ptl)
{
	struct wait_page_queue wait_page;
	wait_queue_entry_t *wait = &wait_page.wait;
	bool thrashing = false;
	unsigned long pflags;
	bool in_thrashing;
	wait_queue_head_t *q;
	struct folio *folio = softleaf_to_folio(entry);

	q = folio_waitqueue(folio);
	if (!folio_test_uptodate(folio) && folio_test_workingset(folio)) {
		delayacct_thrashing_start(&in_thrashing);
		psi_memstall_enter(&pflags);
		thrashing = true;
	}

	__filemap_init_wait(wait);
	wait->func = wake_page_function;
	__filemap_wpq_set_folio(&wait_page, folio);
	wait_page.bit_nr = PG_locked;
	wait->flags = 0;

	spin_lock_irq(&q->lock);
	folio_set_waiters(folio);
	if (!folio_trylock_flag(folio, PG_locked, wait))
		__add_wait_queue_entry_tail(q, wait);
	spin_unlock_irq(&q->lock);

	/*
	 * If a migration entry exists for the page the migration path must hold
	 * a valid reference to the page, and it must take the ptl to remove the
	 * migration entry. So the page is valid until the ptl is dropped.
	 * Similarly any path attempting to drop the last reference to a
	 * device-private page needs to grab the ptl to remove the device-private
	 * entry.
	 */
	spin_unlock(ptl);

	for (;;) {
		unsigned int flags;

		__filemap_set_current_state(TASK_UNINTERRUPTIBLE);

		/* Loop until we've been woken or interrupted */
		flags = smp_load_acquire(&wait->flags);
		if (!(flags & WQ_FLAG_WOKEN)) {
			if (__filemap_signal_pending_state(TASK_UNINTERRUPTIBLE))
				break;

			io_schedule();
			continue;
		}
		break;
	}

	q = folio_waitqueue(folio);
	finish_wait(q, wait);

	if (thrashing) {
		delayacct_thrashing_end(&in_thrashing);
		psi_memstall_leave(&pflags);
	}
}
#endif

void folio_wait_bit(struct folio *folio, int bit_nr)
{
	folio_wait_bit_common(folio, bit_nr, TASK_UNINTERRUPTIBLE, SHARED);
}
EXPORT_SYMBOL(folio_wait_bit);

int folio_wait_bit_killable(struct folio *folio, int bit_nr)
{
	return folio_wait_bit_common(folio, bit_nr, TASK_KILLABLE, SHARED);
}
EXPORT_SYMBOL(folio_wait_bit_killable);

/**
 * folio_put_wait_locked - Drop a reference and wait for it to be unlocked
 * @folio: The folio to wait for.
 * @state: The sleep state (TASK_KILLABLE, TASK_UNINTERRUPTIBLE, etc).
 *
 * The caller should hold a reference on @folio.  They expect the page to
 * become unlocked relatively soon, but do not wish to hold up migration
 * (for example) by holding the reference while waiting for the folio to
 * come unlocked.  After this function returns, the caller should not
 * dereference @folio.
 *
 * Return: 0 if the folio was unlocked or -EINTR if interrupted by a signal.
 */
static int folio_put_wait_locked(struct folio *folio, int state)
{
	return folio_wait_bit_common(folio, PG_locked, state, DROP);
}

/**
 * folio_unlock - Unlock a locked folio.
 * @folio: The folio.
 *
 * Unlocks the folio and wakes up any thread sleeping on the page lock.
 *
 * Context: May be called from interrupt or process context.  May not be
 * called from NMI context.
 */
void folio_unlock(struct folio *folio)
{
	/* Bit 7 allows x86 to check the byte's sign bit */
	BUILD_BUG_ON(PG_waiters != 7);
	BUILD_BUG_ON(PG_locked > 7);
	VM_BUG_ON_FOLIO(!folio_test_locked(folio), folio);
	if (folio_xor_flags_has_waiters(folio, 1 << PG_locked))
		folio_wake_bit(folio, PG_locked);
}
EXPORT_SYMBOL(folio_unlock);

/**
 * folio_end_read - End read on a folio.
 * @folio: The folio.
 * @success: True if all reads completed successfully.
 *
 * When all reads against a folio have completed, filesystems should
 * call this function to let the pagecache know that no more reads
 * are outstanding.  This will unlock the folio and wake up any thread
 * sleeping on the lock.  The folio will also be marked uptodate if all
 * reads succeeded.
 *
 * Context: May be called from interrupt or process context.  May not be
 * called from NMI context.
 */
void folio_end_read(struct folio *folio, bool success)
{
	unsigned long mask = 1 << PG_locked;

	/* Must be in bottom byte for x86 to work */
	BUILD_BUG_ON(PG_uptodate > 7);
	VM_BUG_ON_FOLIO(!folio_test_locked(folio), folio);
	VM_BUG_ON_FOLIO(success && folio_test_uptodate(folio), folio);

	if (likely(success))
		mask |= 1 << PG_uptodate;
	if (folio_xor_flags_has_waiters(folio, mask))
		folio_wake_bit(folio, PG_locked);
}
EXPORT_SYMBOL(folio_end_read);

/**
 * folio_end_private_2 - Clear PG_private_2 and wake any waiters.
 * @folio: The folio.
 *
 * Clear the PG_private_2 bit on a folio and wake up any sleepers waiting for
 * it.  The folio reference held for PG_private_2 being set is released.
 *
 * This is, for example, used when a netfs folio is being written to a local
 * disk cache, thereby allowing writes to the cache for the same folio to be
 * serialised.
 */
void folio_end_private_2(struct folio *folio)
{
	VM_BUG_ON_FOLIO(!folio_test_private_2(folio), folio);
	clear_bit_unlock(PG_private_2, folio_flags(folio, 0));
	folio_wake_bit(folio, PG_private_2);
	folio_put(folio);
}
EXPORT_SYMBOL(folio_end_private_2);

/**
 * folio_wait_private_2 - Wait for PG_private_2 to be cleared on a folio.
 * @folio: The folio to wait on.
 *
 * Wait for PG_private_2 to be cleared on a folio.
 */
void folio_wait_private_2(struct folio *folio)
{
	while (folio_test_private_2(folio))
		folio_wait_bit(folio, PG_private_2);
}
EXPORT_SYMBOL(folio_wait_private_2);

/**
 * folio_wait_private_2_killable - Wait for PG_private_2 to be cleared on a folio.
 * @folio: The folio to wait on.
 *
 * Wait for PG_private_2 to be cleared on a folio or until a fatal signal is
 * received by the calling task.
 *
 * Return:
 * - 0 if successful.
 * - -EINTR if a fatal signal was encountered.
 */
int folio_wait_private_2_killable(struct folio *folio)
{
	int ret = 0;

	while (folio_test_private_2(folio)) {
		ret = folio_wait_bit_killable(folio, PG_private_2);
		if (ret < 0)
			break;
	}

	return ret;
}
EXPORT_SYMBOL(folio_wait_private_2_killable);

static void filemap_end_dropbehind(struct folio *folio)
{
	struct address_space *__safec_nullable mapping = __filemap_folio_mapping(folio);

	VM_BUG_ON_FOLIO(!folio_test_locked(folio), folio);

	if (folio_test_writeback(folio) || folio_test_dirty(folio))
		return;
	if (!folio_test_clear_dropbehind(folio))
		return;
#ifdef __SAFE_C__
	if (!folio_mapped(folio))
		__filemap_folio_unmap_invalidate_self(folio);
#else
	mapping = __filemap_folio_mapping(folio);
	if (mapping && !folio_mapped(folio))
		folio_unmap_invalidate(mapping, folio, 0);
#endif
}

/*
 * If folio was marked as dropbehind, then pages should be dropped when writeback
 * completes. Do that now. If we fail, it's likely because of a big folio -
 * just reset dropbehind for that case and latter completions should invalidate.
 */
void folio_end_dropbehind(struct folio *folio)
{
	if (!folio_test_dropbehind(folio))
		return;

	/*
	 * Hitting !in_task() should not happen off RWF_DONTCACHE writeback,
	 * but can happen if normal writeback just happens to find dirty folios
	 * that were created as part of uncached writeback, and that writeback
	 * would otherwise not need non-IRQ handling. Just skip the
	 * invalidation in that case.
	 */
	if (in_task() && folio_trylock(folio)) {
		filemap_end_dropbehind(folio);
		folio_unlock(folio);
	}
}
EXPORT_SYMBOL_GPL(folio_end_dropbehind);

/**
 * folio_end_writeback_no_dropbehind - End writeback against a folio.
 * @folio: The folio.
 *
 * The folio must actually be under writeback.
 * This call is intended for filesystems that need to defer dropbehind.
 *
 * Context: May be called from process or interrupt context.
 */
void folio_end_writeback_no_dropbehind(struct folio *folio)
{
	VM_BUG_ON_FOLIO(!folio_test_writeback(folio), folio);

	/*
	 * folio_test_clear_reclaim() could be used here but it is an
	 * atomic operation and overkill in this particular case. Failing
	 * to shuffle a folio marked for immediate reclaim is too mild
	 * a gain to justify taking an atomic operation penalty at the
	 * end of every folio writeback.
	 */
	if (folio_test_reclaim(folio)) {
		folio_clear_reclaim(folio);
		folio_rotate_reclaimable(folio);
	}

	if (__folio_end_writeback(folio))
		folio_wake_bit(folio, PG_writeback);

	acct_reclaim_writeback(folio);
}
EXPORT_SYMBOL_GPL(folio_end_writeback_no_dropbehind);

/**
 * folio_end_writeback - End writeback against a folio.
 * @folio: The folio.
 *
 * The folio must actually be under writeback.
 *
 * Context: May be called from process or interrupt context.
 */
void folio_end_writeback(struct folio *folio)
{
	bool swap_dropbehind;

	VM_BUG_ON_FOLIO(!folio_test_writeback(folio), folio);

	/*
	 * Writeback does not hold a folio reference of its own, relying
	 * on truncation to wait for the clearing of PG_writeback.
	 * But here we must make sure that the folio is not freed and
	 * reused before the folio_wake_bit().
	 */
	folio_get(folio);

	/*
	 * Sample this before folio_end_writeback_no_dropbehind() clears
	 * PG_writeback: until then a racing swapin cannot remove the folio from
	 * the swap cache. Afterwards it can, and the drop below then finds a
	 * non-swapcache folio and puts it back on the LRU instead. The
	 * reference taken above keeps the folio alive across that window.
	 */
	swap_dropbehind = folio_test_swapcache(folio) &&
			  folio_test_dropbehind(folio);

	folio_end_writeback_no_dropbehind(folio);

	if (swap_dropbehind) {
		swap_writeback_dropbehind_folio(folio);
		return;
	}

	folio_end_dropbehind(folio);
	folio_put(folio);
}
EXPORT_SYMBOL(folio_end_writeback);

/**
 * __folio_lock - Get a lock on the folio, assuming we need to sleep to get it.
 * @folio: The folio to lock
 */
void __folio_lock(struct folio *folio)
{
	folio_wait_bit_common(folio, PG_locked, TASK_UNINTERRUPTIBLE,
				EXCLUSIVE);
}
EXPORT_SYMBOL(__folio_lock);

int __folio_lock_killable(struct folio *folio)
{
	return folio_wait_bit_common(folio, PG_locked, TASK_KILLABLE,
					EXCLUSIVE);
}
EXPORT_SYMBOL_GPL(__folio_lock_killable);

static int __folio_lock_async(struct folio *folio, struct wait_page_queue *wait)
{
	struct wait_queue_head *q = folio_waitqueue(folio);
	int ret;

	wait->bit_nr = PG_locked;
	__filemap_wpq_set_folio(wait, folio);

	q = folio_waitqueue(folio);
	spin_lock_irq(&q->lock);
	__add_wait_queue_entry_tail(q, &wait->wait);
	folio_set_waiters(folio);
	ret = !folio_trylock(folio);
	/*
	 * If we were successful now, we know we're still on the
	 * waitqueue as we're still under the lock. This means it's
	 * safe to remove and return success, we know the callback
	 * isn't going to trigger.
	 */
	if (!ret) {
		q = folio_waitqueue(folio);
		__remove_wait_queue(q, &wait->wait);
	} else
		ret = -EIOCBQUEUED;
	q = folio_waitqueue(folio);
	spin_unlock_irq(&q->lock);
	return ret;
}

/*
 * Return values:
 * 0 - folio is locked.
 * non-zero - folio is not locked.
 *     mmap_lock or per-VMA lock has been released (mmap_read_unlock() or
 *     vma_end_read()), unless flags had both FAULT_FLAG_ALLOW_RETRY and
 *     FAULT_FLAG_RETRY_NOWAIT set, in which case the lock is still held.
 *
 * If neither ALLOW_RETRY nor KILLABLE are set, will always return 0
 * with the folio locked and the mmap_lock/per-VMA lock is left unperturbed.
 */
vm_fault_t __folio_lock_or_retry(struct folio *folio, struct vm_fault *vmf)
{
	unsigned int flags = vmf->flags;

	if (fault_flag_allow_retry_first(flags)) {
		/*
		 * CAUTION! In this case, mmap_lock/per-VMA lock is not
		 * released even though returning VM_FAULT_RETRY.
		 */
		if (flags & FAULT_FLAG_RETRY_NOWAIT)
			return VM_FAULT_RETRY;

		__filemap_release_fault_lock(vmf);
		if (flags & FAULT_FLAG_KILLABLE)
			folio_wait_locked_killable(folio);
		else
			folio_wait_locked(folio);
		return VM_FAULT_RETRY;
	}
	if (flags & FAULT_FLAG_KILLABLE) {
		bool ret;

		ret = __folio_lock_killable(folio);
		if (ret) {
			__filemap_release_fault_lock(vmf);
			return VM_FAULT_RETRY;
		}
	} else {
		__folio_lock(folio);
	}

	return 0;
}

/**
 * page_cache_next_miss() - Find the next gap in the page cache.
 * @mapping: Mapping.
 * @index: Index.
 * @max_scan: Maximum range to search.
 *
 * Search the range [index, min(index + max_scan - 1, ULONG_MAX)] for the
 * gap with the lowest index.
 *
 * This function may be called under the rcu_read_lock.  However, this will
 * not atomically search a snapshot of the cache at a single point in time.
 * For example, if a gap is created at index 5, then subsequently a gap is
 * created at index 10, page_cache_next_miss covering both indices may
 * return 10 if called under the rcu_read_lock.
 *
 * Return: The index of the gap if found, otherwise an index outside the
 * range specified (in which case 'return - index >= max_scan' will be true).
 * In the rare case of index wrap-around, 0 will be returned.
 */
pgoff_t page_cache_next_miss(struct address_space *mapping,
			     pgoff_t index, unsigned long max_scan)
{
	XA_STATE(xas, &mapping->i_pages, index);

	while (max_scan--) {
		void *__fm_single entry = xas_next(&xas);
		if (!entry || xa_is_value(entry))
			return xas.xa_index;
		if (xas.xa_index == 0)
			return 0;
	}

	/* Return end of the range + 1 when no hole is found */
	return xas.xa_index + 1;
}
EXPORT_SYMBOL(page_cache_next_miss);

/**
 * page_cache_prev_miss() - Find the previous gap in the page cache.
 * @mapping: Mapping.
 * @index: Index.
 * @max_scan: Maximum range to search.
 *
 * Search the range [max(index - max_scan + 1, 0), index] for the
 * gap with the highest index.
 *
 * This function may be called under the rcu_read_lock.  However, this will
 * not atomically search a snapshot of the cache at a single point in time.
 * For example, if a gap is created at index 10, then subsequently a gap is
 * created at index 5, page_cache_prev_miss() covering both indices may
 * return 5 if called under the rcu_read_lock.
 *
 * Return: The index of the gap if found, otherwise an index outside the
 * range specified (in which case 'index - return >= max_scan' will be true).
 * In the rare case of wrap-around, ULONG_MAX will be returned.
 */
pgoff_t page_cache_prev_miss(struct address_space *mapping,
			     pgoff_t index, unsigned long max_scan)
{
	XA_STATE(xas, &mapping->i_pages, index);

	while (max_scan--) {
		void *__fm_single entry = xas_prev(&xas);
		if (!entry || xa_is_value(entry))
			return xas.xa_index;
		if (xas.xa_index == ULONG_MAX)
			return ULONG_MAX;
	}

	/* Return start of the range - 1 when no hole is found */
	return xas.xa_index - 1;
}
EXPORT_SYMBOL(page_cache_prev_miss);

/*
 * Lockless page cache protocol:
 * On the lookup side:
 * 1. Load the folio from i_pages
 * 2. Increment the refcount if it's not zero
 * 3. If the folio is not found by xas_reload(), put the refcount and retry
 *
 * On the removal side:
 * A. Freeze the page (by zeroing the refcount if nobody else has a reference)
 * B. Remove the page from i_pages
 * C. Return the page to the page allocator
 *
 * This means that any page may have its reference count temporarily
 * increased by a speculative page cache (or GUP-fast) lookup as it can
 * be allocated by another user before the RCU grace period expires.
 * Because the refcount temporarily acquired here may end up being the
 * last refcount on the page, any page allocation must be freeable by
 * folio_put().
 */

/*
 * filemap_get_entry - Get a page cache entry.
 * @mapping: the address_space to search
 * @index: The page cache index.
 *
 * Looks up the page cache entry at @mapping & @index.  If it is a folio,
 * it is returned with an increased refcount.  If it is a shadow entry
 * of a previously evicted folio, or a swap entry from shmem/tmpfs,
 * it is returned without further action.
 *
 * Return: The folio, swap or shadow entry, %NULL if nothing is found.
 */
void *filemap_get_entry(struct address_space *mapping, pgoff_t index)
{
	XA_STATE(xas, &mapping->i_pages, index);
	struct folio *folio;
	void *__fm_single entry;

	rcu_read_lock();
repeat:
	xas_reset(&xas);
	entry = xas_load(&xas);
	if (__filemap_entry_is_zero(entry))
		goto repeat;
	if (__filemap_entry_is_retry(entry)) {
		xas_reset(&xas);
		goto repeat;
	}
	/*
	 * A shadow entry of a recently evicted page, or a swap entry from
	 * shmem/tmpfs.  Return it without attempting to raise page count.
	 */
	if (!entry || xa_is_value(entry))
		goto out;

	folio = __filemap_entry_to_folio(entry);
	if (!folio || !folio_try_get(folio))
		goto repeat;

	if (unlikely(__filemap_xas_reload_ne(&xas, entry))) {
		folio_put(folio);
		goto repeat;
	}
out:
	rcu_read_unlock();

	return __filemap_entry_from_mapping(mapping, entry);
}

/**
 * __filemap_get_folio_mpol - Find and get a reference to a folio.
 * @mapping: The address_space to search.
 * @index: The page index.
 * @fgp_flags: %FGP flags modify how the folio is returned.
 * @gfp: Memory allocation flags to use if %FGP_CREAT is specified.
 * @policy: NUMA memory allocation policy to follow.
 *
 * Looks up the page cache entry at @mapping & @index.
 *
 * If %FGP_LOCK or %FGP_CREAT are specified then the function may sleep even
 * if the %GFP flags specified for %FGP_CREAT are atomic.
 *
 * If this function returns a folio, it is returned with an increased refcount.
 *
 * Return: The found folio or an ERR_PTR() otherwise.
 */
struct folio *__filemap_get_folio_mpol(struct address_space *mapping,
		pgoff_t index, fgf_t fgp_flags, gfp_t gfp, struct mempolicy *policy)
{
	struct folio *__single __safec_nullable folio;
#ifdef __SAFE_C__
	struct __filemap_folio_box wb_fbox = { };
#endif

repeat:
	folio = __filemap_entry_to_folio(filemap_get_entry(mapping, index));
	if (folio && __filemap_folio_is_value(folio))
		folio = 0;
	if (!folio)
		goto no_page;

	if (fgp_flags & FGP_LOCK) {
		if (fgp_flags & FGP_NOWAIT) {
			if (!folio_trylock(folio)) {
				folio_put(folio);
				return __filemap_err_folio(-EAGAIN);
			}
		} else {
			folio_lock(folio);
		}

		/* Has the page been truncated? */
		if (unlikely(__filemap_folio_mapping(folio) != mapping)) {
			folio_unlock(folio);
			folio_put(folio);
			goto repeat;
		}
		VM_BUG_ON_FOLIO(!folio_contains(folio, index), folio);
	}

	if (fgp_flags & FGP_ACCESSED)
		folio_mark_accessed(folio);
	else if (fgp_flags & FGP_WRITE) {
		/* Clear idle flag for buffer write */
		if (folio_test_idle(folio))
			folio_clear_idle(folio);
	}

	if (fgp_flags & FGP_STABLE)
		folio_wait_stable(folio);
no_page:
	if (!folio && (fgp_flags & FGP_CREAT)) {
		unsigned int min_order = mapping_min_folio_order(mapping);
		unsigned int order = max(min_order, FGF_GET_ORDER(fgp_flags));
		int err;
		folio = NULL;
		index = mapping_align_index(mapping, index);

		if ((fgp_flags & FGP_WRITE) && mapping_can_writeback(mapping))
			gfp |= __GFP_WRITE;
		if (fgp_flags & FGP_NOFS)
			gfp &= ~__GFP_FS;
		if (fgp_flags & FGP_NOWAIT) {
			gfp &= ~GFP_KERNEL;
			gfp |= GFP_NOWAIT;
		}
		if (WARN_ON_ONCE(!(fgp_flags & (FGP_LOCK | FGP_FOR_MMAP))))
			fgp_flags |= FGP_LOCK;

		if (order > mapping_max_folio_order(mapping))
			order = mapping_max_folio_order(mapping);
		/* If we're not aligned, allocate a smaller folio */
		if (index & ((1UL << order) - 1))
			order = __ffs(index);

		do {
			gfp_t alloc_gfp = gfp;
			struct folio *_Owned __safec_nullable new_folio;

			err = -ENOMEM;
			if (order > min_order)
				alloc_gfp |= __GFP_NORETRY | __GFP_NOWARN;
			new_folio = filemap_alloc_folio(alloc_gfp, order,
							policy);
			if (!new_folio)
				continue;

			/* Init accessed so avoid atomic mark_page_accessed later */
			if (fgp_flags & FGP_ACCESSED)
				__folio_set_referenced(new_folio);
			if (fgp_flags & FGP_DONTCACHE)
				__folio_set_dropbehind(new_folio);

			folio = NULL;
			err = filemap_add_folio(mapping, new_folio, index, gfp);
			if (!err) {
				folio = __filemap_to_cache_folio(mapping,
								 new_folio);
				if (folio && (fgp_flags & FGP_FOR_MMAP))
					folio_unlock(folio);
				break;
			}
			__filemap_folio_put_owned(new_folio);
		} while (order-- > min_order);

		if (err == -EEXIST)
			goto repeat;
		if (err) {
			/*
			 * When NOWAIT I/O fails to allocate folios this could
			 * be due to a nonblocking memory allocation and not
			 * because the system actually is out of memory.
			 * Return -EAGAIN so that there caller retries in a
			 * blocking fashion instead of propagating -ENOMEM
			 * to the application.
			 */
			if ((fgp_flags & FGP_NOWAIT) && err == -ENOMEM)
				err = -EAGAIN;
			return __filemap_err_folio(err);
		}
		/*
		 * filemap_add_folio locks the page, and for mmap
		 * we expect an unlocked page.
		 */
	}

	if (!folio)
		return __filemap_err_folio(-ENOENT);
	/* not an uncached lookup, clear uncached if set */
#ifdef __SAFE_C__
	__filemap_fbox_set(&wb_fbox, folio);
#endif
	if (!(fgp_flags & FGP_DONTCACHE) && folio_test_clear_dropbehind(folio)) {
		long nr = folio_nr_pages(folio);

		if (folio_test_dirty(folio) &&
		    mapping_can_writeback(mapping)) {
			struct inode *inode = __filemap_mapping_host(mapping);
			struct bdi_writeback *wb;
			struct wb_lock_cookie cookie = {};

#ifdef __SAFE_C__
			wb = unlocked_inode_to_wb_begin(inode, &cookie);
			wb_stat_mod(wb, WB_DONTCACHE_DIRTY, -nr);
			unlocked_inode_to_wb_end(inode, &cookie);
#else
			wb = unlocked_inode_to_wb_begin(inode, &cookie);
			wb_stat_mod(wb, WB_DONTCACHE_DIRTY, -nr);
			unlocked_inode_to_wb_end(inode, &cookie);
#endif
		}
	}
#ifdef __SAFE_C__
	folio = __filemap_fbox_get_for_mapping(mapping, &wb_fbox);
	if (!folio)
		return __filemap_err_folio(-ENOENT);
#endif
	return folio;
}
EXPORT_SYMBOL(__filemap_get_folio_mpol);

static inline struct folio *__safec_nullable
find_get_entry(struct xa_state *xas, pgoff_t max, xa_mark_t mark)
{
	struct folio *__single __safec_nullable folio;

retry:
	if (mark == XA_PRESENT)
		folio = __filemap_entry_to_folio(xas_find(xas, max));
	else
		folio = __filemap_entry_to_folio(xas_find_marked(xas, max, mark));

	if (!folio)
		return 0;
	if (__filemap_folio_is_zero(folio))
		goto retry;
	if (__filemap_folio_is_retry(folio)) {
		xas_reset(xas);
		goto retry;
	}
	/*
	 * A shadow entry of a recently evicted page, a swap
	 * entry from shmem/tmpfs or a DAX entry.  Return it
	 * without attempting to raise page count.
	 */
	if (__filemap_folio_is_value(folio))
		return folio;

	if (!folio_try_get(folio))
		goto reset;

	if (unlikely(__filemap_xas_reload_folio_ne(xas, folio))) {
		folio_put(folio);
		goto reset;
	}

	return folio;
reset:
	xas_reset(xas);
	goto retry;
}

/**
 * find_get_entries - gang pagecache lookup
 * @mapping:	The address_space to search
 * @start:	The starting page cache index
 * @end:	The final page index (inclusive).
 * @fbatch:	Where the resulting entries are placed.
 * @indices:	The cache indices corresponding to the entries in @entries
 *
 * find_get_entries() will search for and return a batch of entries in
 * the mapping.  The entries are placed in @fbatch.  find_get_entries()
 * takes a reference on any actual folios it returns.
 *
 * The entries have ascending indexes.  The indices may not be consecutive
 * due to not-present entries or large folios.
 *
 * Any shadow entries of evicted folios, or swap entries from
 * shmem/tmpfs, are included in the returned array.
 *
 * Return: The number of entries which were found.
 */
unsigned find_get_entries(struct address_space *mapping, pgoff_t *start,
		pgoff_t end, struct folio_batch *fbatch,
		pgoff_t *__safec_counted_by(FOLIO_BATCH_SIZE) indices)
{
	XA_STATE(xas, &mapping->i_pages, *start);
	struct folio *folio;

	rcu_read_lock();
	while ((folio = find_get_entry(&xas, end, XA_PRESENT)) != NULL) {
		indices[fbatch->nr] = xas.xa_index;
		if (!__filemap_folio_batch_add(fbatch, folio))
			break;
	}

	if (__filemap_folio_batch_count(fbatch)) {
		unsigned long nr;
		int idx = __filemap_folio_batch_count(fbatch) - 1;

		folio = fbatch->folios[idx];
		if (!__filemap_folio_is_value(folio))
			nr = folio_nr_pages(folio);
		else
			nr = 1 << xa_get_order(&mapping->i_pages, indices[idx]);
		*start = round_down(indices[idx] + nr, nr);
	}
	rcu_read_unlock();

	return __filemap_folio_batch_count(fbatch);
}

/**
 * find_lock_entries - Find a batch of pagecache entries.
 * @mapping:	The address_space to search.
 * @start:	The starting page cache index.
 * @end:	The final page index (inclusive).
 * @fbatch:	Where the resulting entries are placed.
 * @indices:	The cache indices of the entries in @fbatch.
 *
 * find_lock_entries() will return a batch of entries from @mapping.
 * Swap, shadow and DAX entries are included.  Folios are returned
 * locked and with an incremented refcount.  Folios which are locked
 * by somebody else or under writeback are skipped.  Folios which are
 * partially outside the range are not returned.
 *
 * The entries have ascending indexes.  The indices may not be consecutive
 * due to not-present entries, large folios, folios which could not be
 * locked or folios under writeback.
 *
 * Return: The number of entries which were found.
 */
unsigned find_lock_entries(struct address_space *mapping, pgoff_t *start,
		pgoff_t end, struct folio_batch *fbatch,
		pgoff_t *__safec_counted_by(FOLIO_BATCH_SIZE) indices)
{
	XA_STATE(xas, &mapping->i_pages, *start);
	struct folio *folio;

	rcu_read_lock();
	while ((folio = find_get_entry(&xas, end, XA_PRESENT))) {
		unsigned long base;
		unsigned long nr;

		if (!__filemap_folio_is_value(folio)) {
			nr = folio_nr_pages(folio);
			base = __filemap_folio_index(folio);
			/* Omit large folio which begins before the start */
			if (base < *start)
				goto put;
			/* Omit large folio which extends beyond the end */
			if (base + nr - 1 > end)
				goto put;
			if (!folio_trylock(folio))
				goto put;
			if (__filemap_folio_mapping(folio) != mapping ||
			    folio_test_writeback(folio))
				goto unlock;
			VM_BUG_ON_FOLIO(!folio_contains(folio, xas.xa_index),
					folio);
		} else {
			nr = 1 << __filemap_xas_get_order(&xas);
			base = xas.xa_index & ~(nr - 1);
			/* Omit order>0 value which begins before the start */
			if (base < *start)
				continue;
			/* Omit order>0 value which extends beyond the end */
			if (base + nr - 1 > end)
				break;
		}

		/* Update start now so that last update is correct on return */
		*start = base + nr;
		indices[fbatch->nr] = xas.xa_index;
		if (!__filemap_folio_batch_add(fbatch, folio))
			break;
		continue;
unlock:
		folio_unlock(folio);
put:
		folio_put(folio);
	}
	rcu_read_unlock();

	return __filemap_folio_batch_count(fbatch);
}

/**
 * filemap_get_folios - Get a batch of folios
 * @mapping:	The address_space to search
 * @start:	The starting page index
 * @end:	The final page index (inclusive)
 * @fbatch:	The batch to fill.
 *
 * Search for and return a batch of folios in the mapping starting at
 * index @start and up to index @end (inclusive).  The folios are returned
 * in @fbatch with an elevated reference count.
 *
 * Return: The number of folios which were found.
 * We also update @start to index the next folio for the traversal.
 */
unsigned filemap_get_folios(struct address_space *mapping, pgoff_t *start,
		pgoff_t end, struct folio_batch *fbatch)
{
	return filemap_get_folios_tag(mapping, start, end, XA_PRESENT, fbatch);
}
EXPORT_SYMBOL(filemap_get_folios);

/**
 * filemap_get_folios_contig - Get a batch of contiguous folios
 * @mapping:	The address_space to search
 * @start:	The starting page index
 * @end:	The final page index (inclusive)
 * @fbatch:	The batch to fill
 *
 * filemap_get_folios_contig() works exactly like filemap_get_folios(),
 * except the returned folios are guaranteed to be contiguous. This may
 * not return all contiguous folios if the batch gets filled up.
 *
 * Return: The number of folios found.
 * Also update @start to be positioned for traversal of the next folio.
 */

unsigned filemap_get_folios_contig(struct address_space *mapping,
		pgoff_t *start, pgoff_t end, struct folio_batch *fbatch)
{
	XA_STATE(xas, &mapping->i_pages, *start);
	unsigned long nr;
	struct folio *__fm_single folio;
	void *__fm_single entry;

	if (*start > end)
		return 0;

	rcu_read_lock();
	for (entry = xas_load(&xas); entry; entry = xas_next(&xas)) {
		struct folio *__fm_single __safec_nullable f;

		if (__filemap_entry_is_zero(entry))
			continue;
		if (__filemap_entry_is_retry(entry)) {
			xas_reset(&xas);
			continue;
		}
		/*
		 * If the entry has been swapped out, we can stop looking.
		 * No current caller is looking for DAX entries.
		 */
		if (xa_is_value(entry))
			break;

		/* If we landed in the middle of a THP, continue at its end. */
		if (xa_is_sibling(entry))
			break;

		f = __filemap_entry_to_folio(entry);
		if (!f)
			continue;
		folio = f;

		if (!folio_try_get(folio))
			goto retry;

		if (unlikely(__filemap_xas_reload_folio_ne(&xas, folio)))
			goto put_folio;

		if (!__filemap_folio_batch_add(fbatch, folio))
			break;

		xas_advance(&xas, folio_next_index(folio) - 1);
		if (xas.xa_index >= end)
			break;
		continue;

put_folio:
		folio_put(folio);
retry:
		xas_reset(&xas);
	}
	rcu_read_unlock();

	nr = __filemap_folio_batch_count(fbatch);
	if (nr) {
		folio = fbatch->folios[nr - 1];
		*start = folio_next_index(folio);
	}
	return nr;
}
EXPORT_SYMBOL(filemap_get_folios_contig);

/**
 * filemap_get_folios_tag - Get a batch of folios matching @tag
 * @mapping:    The address_space to search
 * @start:      The starting page index
 * @end:        The final page index (inclusive)
 * @tag:        The tag index
 * @fbatch:     The batch to fill
 *
 * The first folio may start before @start; if it does, it will contain
 * @start.  The final folio may extend beyond @end; if it does, it will
 * contain @end.  The folios have ascending indices.  There may be gaps
 * between the folios if there are indices which have no folio in the
 * page cache.  If folios are added to or removed from the page cache
 * while this is running, they may or may not be found by this call.
 * Only returns folios that are tagged with @tag.
 *
 * Return: The number of folios found.
 * Also update @start to index the next folio for traversal.
 */
unsigned filemap_get_folios_tag(struct address_space *mapping, pgoff_t *start,
			pgoff_t end, xa_mark_t tag, struct folio_batch *fbatch)
{
	XA_STATE(xas, &mapping->i_pages, *start);
	struct folio *folio;

	rcu_read_lock();
	while ((folio = find_get_entry(&xas, end, tag)) != NULL) {
		/*
		 * Shadow entries should never be tagged, but this iteration
		 * is lockless so there is a window for page reclaim to evict
		 * a page we saw tagged. Skip over it.
		 */
		if (__filemap_folio_is_value(folio))
			continue;
		if (!__filemap_folio_batch_add(fbatch, folio)) {
			*start = folio_next_index(folio);
			goto out;
		}
	}
	/*
	 * We come here when there is no page beyond @end. We take care to not
	 * overflow the index @start as it confuses some of the callers. This
	 * breaks the iteration when there is a page at index -1 but that is
	 * already broke anyway.
	 */
	if (end == (pgoff_t)-1)
		*start = (pgoff_t)-1;
	else
		*start = end + 1;
out:
	rcu_read_unlock();

	return __filemap_folio_batch_count(fbatch);
}
EXPORT_SYMBOL(filemap_get_folios_tag);

/**
 * filemap_get_folios_dirty - Get a batch of dirty folios
 * @mapping:	The address_space to search
 * @start:	The starting folio index
 * @end:	The final folio index (inclusive)
 * @fbatch:	The batch to fill
 *
 * filemap_get_folios_dirty() works exactly like filemap_get_folios(), except
 * the returned folios are presumed to be dirty or undergoing writeback. Dirty
 * state is presumed because we don't block on folio lock nor want to miss
 * folios. Callers that need to can recheck state upon locking the folio.
 *
 * This may not return all dirty folios if the batch gets filled up.
 *
 * Return: The number of folios found.
 * Also update @start to be positioned for traversal of the next folio.
 */
unsigned filemap_get_folios_dirty(struct address_space *mapping, pgoff_t *start,
			pgoff_t end, struct folio_batch *fbatch)
{
	XA_STATE(xas, &mapping->i_pages, *start);
	struct folio *folio;

	rcu_read_lock();
	while ((folio = find_get_entry(&xas, end, XA_PRESENT)) != NULL) {
		if (__filemap_folio_is_value(folio))
			continue;
		if (folio_trylock(folio)) {
			bool clean = !folio_test_dirty(folio) &&
				     !folio_test_writeback(folio);
			folio_unlock(folio);
			if (clean) {
				folio_put(folio);
				continue;
			}
		}
		if (!__filemap_folio_batch_add(fbatch, folio)) {
			*start = folio_next_index(folio);
			goto out;
		}
	}
	/*
	 * We come here when there is no folio beyond @end. We take care to not
	 * overflow the index @start as it confuses some of the callers. This
	 * breaks the iteration when there is a folio at index -1 but that is
	 * already broke anyway.
	 */
	if (end == (pgoff_t)-1)
		*start = (pgoff_t)-1;
	else
		*start = end + 1;
out:
	rcu_read_unlock();

	return __filemap_folio_batch_count(fbatch);
}

/*
 * CD/DVDs are error prone. When a medium error occurs, the driver may fail
 * a _large_ part of the i/o request. Imagine the worst scenario:
 *
 *      ---R__________________________________________B__________
 *         ^ reading here                             ^ bad block(assume 4k)
 *
 * read(R) => miss => readahead(R...B) => media error => frustrating retries
 * => failing the whole request => read(R) => read(R+1) =>
 * readahead(R+1...B+1) => bang => read(R+2) => read(R+3) =>
 * readahead(R+3...B+2) => bang => read(R+3) => read(R+4) =>
 * readahead(R+4...B+3) => bang => read(R+4) => read(R+5) => ......
 *
 * It is going insane. Fix it by quickly scaling down the readahead size.
 */
static void shrink_readahead_size_eio(struct file_ra_state *ra)
{
	ra->ra_pages /= 4;
}

/*
 * filemap_get_read_batch - Get a batch of folios for read
 *
 * Get a batch of folios which represent a contiguous range of bytes in
 * the file.  No exceptional entries will be returned.  If @index is in
 * the middle of a folio, the entire folio will be returned.  The last
 * folio in the batch may have the readahead flag set or the uptodate flag
 * clear so that the caller can take the appropriate action.
 */
static void filemap_get_read_batch(struct address_space *mapping,
		pgoff_t index, pgoff_t max, struct folio_batch *fbatch)
{
	XA_STATE(xas, &mapping->i_pages, index);
	struct folio *__fm_single folio;
	void *__fm_single entry;

	if (index > max)
		return;

	rcu_read_lock();
	for (entry = xas_load(&xas); entry; entry = xas_next(&xas)) {
		struct folio *__fm_single __safec_nullable f;

		if (__filemap_entry_is_zero(entry))
			continue;
		if (__filemap_entry_is_retry(entry)) {
			xas_reset(&xas);
			continue;
		}
		if (xa_is_value(entry))
			break;
		if (xa_is_sibling(entry))
			break;

		f = __filemap_entry_to_folio(entry);
		if (!f)
			continue;
		folio = f;

		if (!folio_try_get(folio))
			goto retry;

		if (unlikely(__filemap_xas_reload_folio_ne(&xas, folio)))
			goto put_folio;

		if (!__filemap_folio_batch_add(fbatch, folio))
			break;
		if (!folio_test_uptodate(folio))
			break;
		if (folio_test_readahead(folio))
			break;
		xas_advance(&xas, folio_next_index(folio) - 1);
		if (xas.xa_index >= max)
			break;
		continue;
put_folio:
		folio_put(folio);
retry:
		xas_reset(&xas);
	}
	rcu_read_unlock();
}

static int filemap_read_folio(struct file *__safec_nullable file, filler_t filler,
		struct folio *folio)
{
	bool workingset = folio_test_workingset(folio);
	unsigned long pflags;
	int error;

	/* Start the actual read. The read will unlock the page. */
	if (unlikely(workingset))
		psi_memstall_enter(&pflags);
#ifdef __SAFE_C__
	__unsafe { error = filler(file, folio); }
#else
	error = filler(file, folio);
#endif
	if (unlikely(workingset))
		psi_memstall_leave(&pflags);
	if (error)
		return error;

	error = folio_wait_locked_killable(folio);
	if (error)
		return error;
	if (folio_test_uptodate(folio))
		return 0;
	if (file)
		__unsafe { shrink_readahead_size_eio(&file->f_ra); }
	return -EIO;
}

static bool filemap_range_uptodate(struct address_space *mapping,
		loff_t pos, size_t count, struct folio *folio,
		bool need_uptodate)
{
	if (folio_test_uptodate(folio))
		return true;
	/* pipes can't handle partially uptodate pages */
	if (need_uptodate)
		return false;
	if (!__filemap_has_partially_uptodate(mapping))
		return false;
	if (__filemap_mapping_host(mapping)->i_blkbits >= folio_shift(folio))
		return false;

	if (folio_pos(folio) > pos) {
		count -= folio_pos(folio) - pos;
		pos = 0;
	} else {
		pos -= folio_pos(folio);
	}

	if (pos == 0 && count >= folio_size(folio))
		return false;

	return __filemap_partially_uptodate(mapping, folio, pos, count);
}

#ifdef __SAFE_C__
__unsafe static __always_inline int
__filemap_call_read_folio_wrap(struct file *file, struct folio *folio)
{
	struct address_space *__safec_nullable mapping = __filemap_folio_mapping(folio);

	return mapping ? __filemap_call_aops_read_folio(file, mapping, folio)
		       : AOP_TRUNCATED_PAGE;
}
#else
#define __filemap_call_read_folio_wrap(file, folio) \
	__filemap_call_aops_read_folio((file), __filemap_folio_mapping(folio), (folio))
#endif

static int filemap_update_page(struct kiocb *iocb,
		struct address_space *mapping, size_t count,
		struct folio *folio, bool need_uptodate)
{
	int error;

	if (iocb->ki_flags & IOCB_NOWAIT) {
		if (!__filemap_invalidate_trylock_shared(mapping))
			return -EAGAIN;
	} else {
		__filemap_invalidate_lock_shared(mapping);
	}

	if (!folio_trylock(folio)) {
		error = -EAGAIN;
		if (iocb->ki_flags & (IOCB_NOWAIT | IOCB_NOIO))
			goto unlock_mapping;
		if (!(iocb->ki_flags & IOCB_WAITQ)) {
			__filemap_invalidate_unlock_shared(__filemap_file_mapping(__filemap_ki_filp(iocb)));
			/*
			 * This is where we usually end up waiting for a
			 * previously submitted readahead to finish.
			 */
			folio_put_wait_locked(folio, TASK_KILLABLE);
			return AOP_TRUNCATED_PAGE;
		}
		error = __filemap_folio_lock_async(folio, iocb);
		if (error)
			goto unlock_mapping;
	}

	error = AOP_TRUNCATED_PAGE;
	if (!__filemap_folio_mapping(folio))
		goto unlock;

	error = 0;
	if (filemap_range_uptodate(mapping, iocb->ki_pos, count, folio,
				   need_uptodate))
		goto unlock;

	error = -EAGAIN;
	if (iocb->ki_flags & (IOCB_NOIO | IOCB_NOWAIT | IOCB_WAITQ))
		goto unlock;

	if (!__filemap_has_read_folio(mapping)) {
		error = -EIO;
		goto unlock;
	}
	error = __filemap_call_read_folio_wrap(__filemap_ki_filp(iocb), folio);
	goto unlock_mapping;
unlock:
	folio_unlock(folio);
unlock_mapping:
	__filemap_invalidate_unlock_shared(__filemap_file_mapping(__filemap_ki_filp(iocb)));
	if (error == AOP_TRUNCATED_PAGE)
		folio_put(folio);
	return error;
}

static int filemap_create_folio(struct kiocb *iocb, struct folio_batch *fbatch)
{
	struct address_space *mapping = __filemap_ki_mapping(iocb);
	struct folio *_Owned __safec_nullable folio;
	int error;
	unsigned int min_order = mapping_min_folio_order(mapping);
	pgoff_t index;

	if (iocb->ki_flags & (IOCB_NOWAIT | IOCB_WAITQ))
		return -EAGAIN;

	folio = filemap_alloc_folio(mapping_gfp_mask(mapping), min_order, NULL);
	if (!folio)
		return -ENOMEM;
	if (iocb->ki_flags & IOCB_DONTCACHE)
		__folio_set_dropbehind(folio);

	/*
	 * Protect against truncate / hole punch. Grabbing invalidate_lock
	 * here assures we cannot instantiate and bring uptodate new
	 * pagecache folios after evicting page cache during truncate
	 * and before actually freeing blocks.	Note that we could
	 * release invalidate_lock after inserting the folio into
	 * the page cache as the locked folio would then be enough to
	 * synchronize with hole punching. But there are code paths
	 * such as filemap_update_page() filling in partially uptodate
	 * pages or ->readahead() that need to hold invalidate_lock
	 * while mapping blocks for IO so let's hold the lock here as
	 * well to keep locking rules simple.
	 */
	__filemap_invalidate_lock_shared(mapping);
	index = (iocb->ki_pos >> (PAGE_SHIFT + min_order)) << min_order;
	error = filemap_add_folio(mapping, folio, index,
			mapping_gfp_constraint(mapping, GFP_KERNEL));
	if (error == -EEXIST)
		error = AOP_TRUNCATED_PAGE;
	if (error)
		goto error;

	if (!__filemap_has_read_folio(mapping)) {
		folio_unlock(folio);
		error = -EIO;
		goto error;
	}
	error = __filemap_call_read_folio_wrap(__filemap_ki_filp(iocb), folio);
	if (error)
		goto error;

	__filemap_invalidate_unlock_shared(__filemap_file_mapping(__filemap_ki_filp(iocb)));
	__filemap_folio_batch_add_owned(fbatch, folio);
	return 0;
error:
	__filemap_invalidate_unlock_shared(__filemap_file_mapping(__filemap_ki_filp(iocb)));
	__filemap_folio_put_owned(folio);
	return error;
}

static int filemap_readahead(struct kiocb *iocb, struct file *file,
		struct address_space *mapping, struct folio *folio,
		pgoff_t last_index)
{
	if (iocb->ki_flags & IOCB_NOIO)
		return -EAGAIN;
	__filemap_async_ra(file, mapping, __filemap_folio_index(folio),
			   (iocb->ki_flags & IOCB_DONTCACHE) != 0, folio,
			   last_index - __filemap_folio_index(folio));
	return 0;
}

#ifdef __SAFE_C__
__unsafe static __always_inline int
__filemap_readahead_box(struct kiocb *iocb,
			const struct __filemap_folio_box *fbox,
			pgoff_t last_index)
{
	struct file *file = __filemap_ki_filp(iocb);
	struct address_space *mapping = __filemap_file_mapping(file);
	struct folio *folio =
		__unsafe_forge_single(struct folio *, (unsigned long)fbox->folio);

	return filemap_readahead(iocb, file, mapping, folio, last_index);
}

__unsafe static __always_inline int
__filemap_update_page_box(struct kiocb *iocb, size_t count,
			  const struct __filemap_folio_box *fbox,
			  bool need_uptodate)
{
	struct file *file = __filemap_ki_filp(iocb);
	struct address_space *mapping = __filemap_file_mapping(file);
	struct folio *folio =
		__unsafe_forge_single(struct folio *, (unsigned long)fbox->folio);

	return filemap_update_page(iocb, mapping, count, folio, need_uptodate);
}
#endif

static int filemap_get_pages(struct kiocb *iocb, size_t count,
		struct folio_batch *fbatch, bool need_uptodate)
{
	struct file *filp = __filemap_ki_filp(iocb);
	struct address_space *mapping = __filemap_file_mapping(filp);
	pgoff_t index = iocb->ki_pos >> PAGE_SHIFT;
	pgoff_t last_index;
	struct folio *folio;
	unsigned int flags = 0;
	int err = 0;

	/* "last_index" is the index of the folio beyond the end of the read */
	last_index = round_up(iocb->ki_pos + count,
			mapping_min_folio_nrbytes(mapping)) >> PAGE_SHIFT;
retry:
	if (__filemap_fatal_signal_pending())
		return -EINTR;

	filp = __filemap_ki_filp(iocb);
	mapping = __filemap_file_mapping(filp);
	filemap_get_read_batch(mapping, index, last_index - 1, fbatch);
	if (!__filemap_folio_batch_count(fbatch)) {
		if (iocb->ki_flags & IOCB_NOIO)
			return -EAGAIN;
		if (iocb->ki_flags & IOCB_NOWAIT)
			flags = memalloc_noio_save();
#ifdef __SAFE_C__
		__filemap_sync_ra(filp, index,
				  (iocb->ki_flags & IOCB_DONTCACHE) != 0,
				  last_index - index);
#else
		__filemap_sync_ra(filp, index,
				  (iocb->ki_flags & IOCB_DONTCACHE) != 0,
				  last_index - index);
#endif
		if (iocb->ki_flags & IOCB_NOWAIT)
			memalloc_noio_restore(flags);
		mapping = __filemap_file_mapping(__filemap_ki_filp(iocb));
		filemap_get_read_batch(mapping, index, last_index - 1, fbatch);
	}
	if (!__filemap_folio_batch_count(fbatch)) {
		err = filemap_create_folio(iocb, fbatch);
		if (err == AOP_TRUNCATED_PAGE)
			goto retry;
		return err;
	}

	folio = fbatch->folios[__filemap_folio_batch_count(fbatch) - 1];
	if (folio_test_readahead(folio)) {
#ifdef __SAFE_C__
		{
			struct __filemap_folio_box ra_box = { };

			__filemap_fbox_set(&ra_box, folio);
			err = __filemap_readahead_box(iocb, &ra_box, last_index);
		}
#else
		filp = __filemap_ki_filp(iocb);
		mapping = __filemap_file_mapping(filp);
		err = filemap_readahead(iocb, filp, mapping, folio, last_index);
#endif
		if (err)
			goto err;
	}
	if (!folio_test_uptodate(folio)) {
		if (__filemap_folio_batch_count(fbatch) > 1) {
			err = -EAGAIN;
			goto err;
		}
		mapping = __filemap_file_mapping(__filemap_ki_filp(iocb));
#ifdef __SAFE_C__
		{
			struct __filemap_folio_box up_box = { };

			__filemap_fbox_set(&up_box, folio);
			err = __filemap_update_page_box(iocb, count, &up_box,
							need_uptodate);
		}
#else
		err = filemap_update_page(iocb, mapping, count, folio,
					  need_uptodate);
#endif
		if (err)
			goto err;
	}

	mapping = __filemap_file_mapping(__filemap_ki_filp(iocb));
	trace_mm_filemap_get_pages(mapping, index, last_index - 1);
	return 0;
err:
	if (err < 0)
		folio_put(folio);
	if (likely(--fbatch->nr))
		return 0;
	if (err == AOP_TRUNCATED_PAGE)
		goto retry;
	return err;
}

static inline bool pos_same_folio(loff_t pos1, loff_t pos2, struct folio *folio)
{
	unsigned int shift = folio_shift(folio);

	return (pos1 >> shift == pos2 >> shift);
}

static void filemap_end_dropbehind_read(struct folio *folio)
{
	if (!folio_test_dropbehind(folio))
		return;
	if (folio_test_writeback(folio) || folio_test_dirty(folio))
		return;
	if (folio_trylock(folio)) {
		filemap_end_dropbehind(folio);
		folio_unlock(folio);
	}
}

/**
 * filemap_read - Read data from the page cache.
 * @iocb: The iocb to read.
 * @iter: Destination for the data.
 * @already_read: Number of bytes already read by the caller.
 *
 * Copies data from the page cache.  If the data is not currently present,
 * uses the readahead and read_folio address_space operations to fetch it.
 *
 * Return: Total number of bytes copied, including those already read by
 * the caller.  If an error happens before any bytes are copied, returns
 * a negative error number.
 */
ssize_t filemap_read(struct kiocb *iocb, struct iov_iter *iter,
		ssize_t already_read)
{
	struct file *filp = __filemap_ki_filp(iocb);
	struct file_ra_state *ra;
	__unsafe { ra = &filp->f_ra; }
	struct address_space *mapping = __filemap_file_mapping(filp);
	struct inode *inode = __filemap_mapping_host(mapping);
	struct folio_batch fbatch;
	int i, error = 0;
	bool writably_mapped;
	loff_t isize, end_offset;
	loff_t last_pos = ra->prev_pos;

	if (unlikely(iocb->ki_pos < 0))
		return -EINVAL;
	if (unlikely(iocb->ki_pos >= __filemap_inode_sb(inode)->s_maxbytes))
		return 0;
	if (unlikely(!__filemap_iov_iter_count(iter)))
		return 0;

	__filemap_iov_iter_truncate(iter,
				    __filemap_inode_sb(inode)->s_maxbytes -
				    iocb->ki_pos);
	__filemap_folio_batch_init(&fbatch);

	do {
		cond_resched();

		/*
		 * If we've already successfully copied some data, then we
		 * can no longer safely return -EIOCBQUEUED. Hence mark
		 * an async read NOWAIT at that point.
		 */
		if ((iocb->ki_flags & IOCB_WAITQ) && already_read)
			iocb->ki_flags |= IOCB_NOWAIT;

		inode = __filemap_mapping_host(__filemap_file_mapping(__filemap_ki_filp(iocb)));
		if (unlikely(iocb->ki_pos >= __filemap_i_size_read(inode)))
			break;

		error = filemap_get_pages(iocb, __filemap_iov_iter_count(iter),
					  &fbatch, false);
		if (error < 0)
			break;

		/*
		 * i_size must be checked after we know the pages are Uptodate.
		 *
		 * Checking i_size after the check allows us to calculate
		 * the correct value for "nr", which means the zero-filled
		 * part of the page is not copied back to userspace (unless
		 * another truncate extends the file - this is desired though).
		 */
		mapping = __filemap_file_mapping(__filemap_ki_filp(iocb));
		isize = __filemap_i_size_read(__filemap_mapping_host(mapping));
		if (unlikely(iocb->ki_pos >= isize))
			goto put_folios;
		end_offset = min_t(loff_t, isize,
				   iocb->ki_pos + __filemap_iov_iter_count(iter));

		/*
		 * Once we start copying data, we don't want to be touching any
		 * cachelines that might be contended:
		 */
		writably_mapped = __filemap_mapping_writably_mapped(mapping);

		/*
		 * When a read accesses the same folio several times, only
		 * mark it as accessed the first time.
		 */
		if (!pos_same_folio(iocb->ki_pos, last_pos - 1,
				    fbatch.folios[0]))
			folio_mark_accessed(fbatch.folios[0]);

		for (i = 0; i < __filemap_folio_batch_count(&fbatch); i++) {
			struct folio *folio = fbatch.folios[i];
			size_t fsize = folio_size(folio);
			size_t offset = iocb->ki_pos & (fsize - 1);
			size_t bytes = min_t(loff_t, end_offset - iocb->ki_pos,
					     fsize - offset);
			size_t copied;

			if (end_offset < folio_pos(folio))
				break;
			if (i > 0)
				folio_mark_accessed(folio);
			/*
			 * If users can be writing to this folio using arbitrary
			 * virtual addresses, take care of potential aliasing
			 * before reading the folio on the kernel side.
			 */
			if (writably_mapped)
				flush_dcache_folio(folio);

			copied = copy_folio_to_iter(folio, offset, bytes, iter);

			already_read += copied;
			iocb->ki_pos += copied;
			last_pos = iocb->ki_pos;

			if (copied < bytes) {
				error = -EFAULT;
				break;
			}
		}
put_folios:
		for (i = 0; i < __filemap_folio_batch_count(&fbatch); i++) {
			struct folio *folio = fbatch.folios[i];

			filemap_end_dropbehind_read(folio);
			folio_put(folio);
		}
		__filemap_folio_batch_init(&fbatch);
	} while (__filemap_iov_iter_count(iter) && iocb->ki_pos < isize && !error);

	filp = __filemap_ki_filp(iocb);
	__filemap_file_accessed(filp);
	ra = __filemap_file_ra(filp);
	ra->prev_pos = last_pos;
	return already_read ? already_read : error;
}
EXPORT_SYMBOL_GPL(filemap_read);

int kiocb_write_and_wait(struct kiocb *iocb, size_t count)
{
	struct address_space *mapping = __filemap_ki_mapping(iocb);
	loff_t pos = iocb->ki_pos;
	loff_t end = pos + count - 1;

	if (iocb->ki_flags & IOCB_NOWAIT) {
		if (filemap_range_needs_writeback(mapping, pos, end))
			return -EAGAIN;
		return 0;
	}

	return filemap_write_and_wait_range(mapping, pos, end);
}
EXPORT_SYMBOL_GPL(kiocb_write_and_wait);

int filemap_invalidate_pages(struct address_space *mapping,
			     loff_t pos, loff_t end, bool nowait)
{
	int ret;

	if (nowait) {
		/* we could block if there are any pages in the range */
		if (filemap_range_has_page(mapping, pos, end))
			return -EAGAIN;
	} else {
		ret = filemap_write_and_wait_range(mapping, pos, end);
		if (ret)
			return ret;
	}

	/*
	 * After a write we want buffered reads to be sure to go to disk to get
	 * the new data.  We invalidate clean cached page from the region we're
	 * about to write.  We do this *before* the write so that we can return
	 * without clobbering -EIOCBQUEUED from ->direct_IO().
	 */
	return invalidate_inode_pages2_range(mapping, pos >> PAGE_SHIFT,
					     end >> PAGE_SHIFT);
}

int kiocb_invalidate_pages(struct kiocb *iocb, size_t count)
{
	struct address_space *mapping = __filemap_ki_mapping(iocb);

	return filemap_invalidate_pages(mapping, iocb->ki_pos,
					iocb->ki_pos + count - 1,
					iocb->ki_flags & IOCB_NOWAIT);
}
EXPORT_SYMBOL_GPL(kiocb_invalidate_pages);

/**
 * generic_file_read_iter - generic filesystem read routine
 * @iocb:	kernel I/O control block
 * @iter:	destination for the data read
 *
 * This is the "read_iter()" routine for all filesystems
 * that can use the page cache directly.
 *
 * The IOCB_NOWAIT flag in iocb->ki_flags indicates that -EAGAIN shall
 * be returned when no data can be read without waiting for I/O requests
 * to complete; it doesn't prevent readahead.
 *
 * The IOCB_NOIO flag in iocb->ki_flags indicates that no new I/O
 * requests shall be made for the read or for readahead.  When no data
 * can be read, -EAGAIN shall be returned.  When readahead would be
 * triggered, a partial, possibly empty read shall be returned.
 *
 * Return:
 * * number of bytes copied, even for partial reads
 * * negative error code (or 0 if IOCB_NOIO) if nothing was read
 */
#ifdef __SAFE_C__
__unsafe static __always_inline ssize_t
__filemap_direct_io_kiocb(struct kiocb *iocb, struct iov_iter *from)
{
	return __filemap_direct_io(__filemap_file_mapping(__filemap_ki_filp(iocb)),
				   iocb, from);
}
#else
#define __filemap_direct_io_kiocb(iocb, from) \
	__filemap_direct_io(__filemap_file_mapping(__filemap_ki_filp(iocb)), \
			    (iocb), (from))
#endif

ssize_t
generic_file_read_iter(struct kiocb *iocb, struct iov_iter *iter)
{
	size_t count = __filemap_iov_iter_count(iter);
	ssize_t retval = 0;

	if (!count)
		return 0; /* skip atime */

	if (iocb->ki_flags & IOCB_DIRECT) {
		struct file *file = __filemap_ki_filp(iocb);
		struct address_space *mapping = __filemap_file_mapping(file);
		struct inode *inode = __filemap_mapping_host(__filemap_file_mapping(__filemap_ki_filp(iocb)));

		retval = kiocb_write_and_wait(iocb, count);
		if (retval < 0)
			return retval;
		file = __filemap_ki_filp(iocb);
		__filemap_file_accessed(file);

		mapping = __filemap_file_mapping(file);
		if (!__filemap_has_direct_io(mapping))
			return -EINVAL;
		retval = __filemap_direct_io_kiocb(iocb, iter);
		if (retval >= 0) {
			iocb->ki_pos += retval;
			count -= retval;
		}
		if (retval != -EIOCBQUEUED)
			iov_iter_revert(iter,
					count - __filemap_iov_iter_count(iter));

		/*
		 * Btrfs can have a short DIO read if we encounter
		 * compressed extents, so if there was an error, or if
		 * we've already read everything we wanted to, or if
		 * there was a short read because we hit EOF, go ahead
		 * and return.  Otherwise fallthrough to buffered io for
		 * the rest of the read.  Buffered reads will not work for
		 * DAX files, so don't bother trying.
		 */
		inode = __filemap_mapping_host(__filemap_file_mapping(__filemap_ki_filp(iocb)));
		if (retval < 0 || !count || IS_DAX(inode))
			return retval;
		if (iocb->ki_pos >= __filemap_i_size_read(inode))
			return retval;
	}

	return filemap_read(iocb, iter, retval);
}
EXPORT_SYMBOL(generic_file_read_iter);

/*
 * Splice subpages from a folio into a pipe. Return the number of bytes spliced,
 * or -EFAULT if we cannot splice from the folio.
 */
ssize_t splice_folio_into_pipe(struct pipe_inode_info *pipe,
			       struct folio *folio, loff_t fpos, size_t size)
{
	struct page *page;
	size_t spliced = 0, offset = offset_in_folio(folio, fpos);
	size_t page_off = offset / PAGE_SIZE;

	page = __filemap_folio_pages(folio, page_off);
	size = min(size, folio_size(folio) - offset);
	offset %= PAGE_SIZE;

	while (spliced < size && !pipe_is_full(pipe)) {
		size_t part = min_t(size_t, PAGE_SIZE - offset, size - spliced);

		if (!folio_get_checked(folio))
			return spliced ? spliced : -EFAULT;

		__filemap_pipe_push_page(pipe, __filemap_folio_pages(folio, page_off), offset, part);
		page_off++;
		spliced += part;
		offset = 0;
	}

	return spliced;
}

/**
 * filemap_splice_read -  Splice data from a file's pagecache into a pipe
 * @in: The file to read from
 * @ppos: Pointer to the file position to read from
 * @pipe: The pipe to splice into
 * @len: The amount to splice
 * @flags: The SPLICE_F_* flags
 *
 * This function gets folios from a file's pagecache and splices them into the
 * pipe.  Readahead will be called as necessary to fill more folios.  This may
 * be used for blockdevs also.
 *
 * Return: On success, the number of bytes read will be returned and *@ppos
 * will be updated if appropriate; 0 will be returned if there is no more data
 * to be read; -EAGAIN will be returned if the pipe had no space, and some
 * other negative error code will be returned on error; -EFAULT will be returned
 * if acquiring a folio reference fails and no data has been spliced.
 * A short read may occur if the pipe has insufficient space, we reach the
 * end of the data, hit a hole or hit a folio refcount limit.
 */
ssize_t filemap_splice_read(struct file *in, loff_t *ppos,
			    struct pipe_inode_info *pipe,
			    size_t len, unsigned int flags)
{
	struct folio_batch fbatch;
	struct kiocb iocb;
	struct address_space *mapping = __filemap_file_mapping(in);
	size_t total_spliced = 0, used, npages;
	loff_t isize, end_offset;
	bool writably_mapped;
	int i, error = 0;

	if (unlikely(*ppos >= __filemap_mapping_s_maxbytes(mapping)))
		return 0;

	__filemap_init_sync_kiocb(&iocb, in);
	iocb.ki_pos = *ppos;
	mapping = __filemap_file_mapping(in);

	/* Work out how much data we can actually add into the pipe */
	used = pipe_buf_usage(pipe);
	npages = max_t(ssize_t, pipe->max_usage - used, 0);
	len = min_t(size_t, len, npages * PAGE_SIZE);

	__filemap_folio_batch_init(&fbatch);

	do {
		cond_resched();

		if (*ppos >= __filemap_i_size_read(__filemap_mapping_host(mapping)))
			break;

		iocb.ki_pos = *ppos;
		error = filemap_get_pages(&iocb, len, &fbatch, true);
		if (error < 0)
			break;

		/*
		 * i_size must be checked after we know the pages are Uptodate.
		 *
		 * Checking i_size after the check allows us to calculate
		 * the correct value for "nr", which means the zero-filled
		 * part of the page is not copied back to userspace (unless
		 * another truncate extends the file - this is desired though).
		 */
		mapping = __filemap_file_mapping(in);
		isize = __filemap_i_size_read(__filemap_mapping_host(mapping));
		if (unlikely(*ppos >= isize))
			break;
		end_offset = min_t(loff_t, isize, *ppos + len);

		/*
		 * Once we start copying data, we don't want to be touching any
		 * cachelines that might be contended:
		 */
		writably_mapped = __filemap_mapping_writably_mapped(mapping);

		for (i = 0; i < __filemap_folio_batch_count(&fbatch); i++) {
			struct folio *folio = fbatch.folios[i];
			ssize_t n;

			if (folio_pos(folio) >= end_offset)
				goto out;
			folio_mark_accessed(folio);

			/*
			 * If users can be writing to this folio using arbitrary
			 * virtual addresses, take care of potential aliasing
			 * before reading the folio on the kernel side.
			 */
			if (writably_mapped)
				flush_dcache_folio(folio);

			n = min_t(loff_t, len, isize - *ppos);
			n = splice_folio_into_pipe(pipe, folio, *ppos, n);
			if (n <= 0) {
				error = n;
				goto out;
			}
			len -= n;
			total_spliced += n;
			*ppos += n;
			in->f_ra.prev_pos = *ppos;
			if (pipe_is_full(pipe) || *ppos < folio_next_pos(folio))
				goto out;
		}

		__filemap_folio_batch_release(&fbatch);
	} while (len);

out:
	__filemap_folio_batch_release(&fbatch);
	__filemap_file_accessed(in);

	return total_spliced ? total_spliced : error;
}
EXPORT_SYMBOL(filemap_splice_read);

static inline loff_t folio_seek_hole_data(struct xa_state *xas,
		struct address_space *mapping, struct folio *folio,
		loff_t start, loff_t end, bool seek_data)
{
	size_t offset, bsz = __filemap_i_blocksize(__filemap_mapping_host(mapping));

	if (__filemap_folio_is_value(folio) || folio_test_uptodate(folio))
		return seek_data ? start : end;
	if (!__filemap_has_partially_uptodate(mapping))
		return seek_data ? end : start;

	xas_pause(xas);
	rcu_read_unlock();
	folio_lock(folio);
	if (unlikely(__filemap_folio_mapping(folio) != mapping))
		goto unlock;

	offset = offset_in_folio(folio, start) & ~(bsz - 1);

	do {
		if (__filemap_partially_uptodate(mapping, folio, offset,
						 bsz) == seek_data)
			break;
		start = (start + bsz) & ~((u64)bsz - 1);
		offset += bsz;
	} while (offset < folio_size(folio));
unlock:
	folio_unlock(folio);
	rcu_read_lock();
	return start;
}

static inline size_t seek_folio_size(const struct xa_state *xas,
				     const struct folio *_Unchecked folio)
{
	if (__filemap_folio_is_value(folio))
		return PAGE_SIZE << __filemap_xas_get_order(xas);
	return __filemap_folio_size_u(folio);
}

#ifdef __SAFE_C__
__unsafe static inline loff_t __filemap_seek_loop(struct xa_state *xas,
		pgoff_t max, loff_t start, loff_t end, bool seek_data)
{
	struct address_space *mapping =
		container_of(xas->xa, struct address_space, i_pages);
	struct folio *folio;

	rcu_read_lock();
	while ((folio = find_get_entry(xas, max, XA_PRESENT))) {
		loff_t pos = (u64)xas->xa_index << PAGE_SHIFT;
		size_t seek_size;
		u64 next;

		if (start < pos) {
			if (!seek_data)
				goto unlock;
			start = pos;
		}

		seek_size = seek_folio_size(xas, folio);
		next = round_up((u64)pos + 1, seek_size);
		if (next > (u64)end)
			pos = end;
		else
			pos = next;
		start = folio_seek_hole_data(xas, mapping, folio, start, pos,
				seek_data);
		if (!__filemap_folio_is_value(folio))
			folio_put(folio);
		if (start < pos)
			goto unlock;
		if (start >= end)
			break;
		if (seek_size > PAGE_SIZE)
			xas_set(xas, pos >> PAGE_SHIFT);
	}
	if (seek_data)
		start = -ENXIO;
unlock:
	rcu_read_unlock();
	if (folio && !xa_is_value(folio))
		folio_put(folio);
	return start;
}
#endif

/**
 * mapping_seek_hole_data - Seek for SEEK_DATA / SEEK_HOLE in the page cache.
 * @mapping: Address space to search.
 * @start: First byte to consider.
 * @end: Limit of search (exclusive).
 * @whence: Either SEEK_HOLE or SEEK_DATA.
 *
 * If the page cache knows which blocks contain holes and which blocks
 * contain data, your filesystem can use this function to implement
 * SEEK_HOLE and SEEK_DATA.  This is useful for filesystems which are
 * entirely memory-based such as tmpfs, and filesystems which support
 * unwritten extents.
 *
 * Return: The requested offset on success, or -ENXIO if @whence specifies
 * SEEK_DATA and there is no data after @start.  There is an implicit hole
 * after @end - 1, so SEEK_HOLE returns @end if all the bytes between @start
 * and @end contain data.
 */
loff_t mapping_seek_hole_data(struct address_space *mapping, loff_t start,
		loff_t end, int whence)
{
	XA_STATE(xas, &mapping->i_pages, start >> PAGE_SHIFT);
	pgoff_t max = (end - 1) >> PAGE_SHIFT;
	bool seek_data = (whence == SEEK_DATA);

	if (end <= start)
		return -ENXIO;

#ifdef __SAFE_C__
	start = __filemap_seek_loop(&xas, max, start, end, seek_data);
#else
	{
		struct folio *folio;

		rcu_read_lock();
		while ((folio = find_get_entry(&xas, max, XA_PRESENT))) {
			loff_t pos = (u64)xas.xa_index << PAGE_SHIFT;
			size_t seek_size;
			u64 next;

			if (start < pos) {
				if (!seek_data)
					goto unlock;
				start = pos;
			}

			seek_size = seek_folio_size(&xas, folio);
			next = round_up((u64)pos + 1, seek_size);
			if (next > (u64)end)
				pos = end;
			else
				pos = next;
			start = folio_seek_hole_data(&xas, mapping, folio,
					start, pos, seek_data);
			if (!__filemap_folio_is_value(folio))
				folio_put(folio);
			if (start < pos)
				goto unlock;
			if (start >= end)
				break;
			if (seek_size > PAGE_SIZE)
				xas_set(&xas, pos >> PAGE_SHIFT);
		}
		if (seek_data)
			start = -ENXIO;
unlock:
		rcu_read_unlock();
		if (folio && !xa_is_value(folio))
			folio_put(folio);
	}
#endif
	if (start > end)
		return end;
	return start;
}

#ifdef CONFIG_MMU
#define MMAP_LOTSAMISS  (100)
/*
 * lock_folio_maybe_drop_mmap - lock the page, possibly dropping the mmap_lock
 * @vmf - the vm_fault for this fault.
 * @folio - the folio to lock.
 * @fpin - the pointer to the file we may pin (or is already pinned).
 *
 * Returns 1 with the folio locked, or 0 if locking failed.
 *
 * On both entry and return, a non-NULL *fpin means the fault lock has
 * already been dropped and the caller must eventually fput() the file.
 * Otherwise the fault lock is still held, including on failure.
 */
static struct file *__safec_nullable
lock_folio_maybe_drop_mmap(struct file *__safec_nullable fpin,
			   struct vm_fault *vmf, struct folio *folio,
			   int *lockedp)
{
	if (folio_trylock(folio)) {
		*lockedp = 1;
		return fpin;
	}

	/*
	 * NOTE! This will make us return with VM_FAULT_RETRY, but with
	 * the fault lock still held. That's how FAULT_FLAG_RETRY_NOWAIT
	 * is supposed to work. We have way too many special cases..
	 */
	if (vmf->flags & FAULT_FLAG_RETRY_NOWAIT) {
		*lockedp = 0;
		return fpin;
	}

	fpin = __filemap_maybe_unlock(fpin, vmf);
	if (vmf->flags & FAULT_FLAG_KILLABLE) {
		*lockedp = !__folio_lock_killable(folio);
	} else {
		__folio_lock(folio);
		*lockedp = 1;
	}

	return fpin;
}

/*
 * Synchronous readahead happens when we don't even find a page in the page
 * cache at all.  We don't want to perform IO under the mmap sem, so if we have
 * to drop the mmap sem we return the file that was pinned in order for us to do
 * that.  If we didn't pin a file then we return NULL.  The file that is
 * returned needs to be fput()'ed when we're done with it.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline struct file *__safec_nullable
__filemap_unlock_and_sync_ra(struct vm_fault *vmf, struct file *__safec_nullable fpin,
			     unsigned long ra_pages)
{
	struct file *file = __filemap_vmf_must_file(vmf);
	struct address_space *mapping = __filemap_file_mapping(file);

	fpin = maybe_unlock_mmap_for_io(vmf, fpin);
	__filemap_sync_ra(file, vmf->pgoff, false, ra_pages);
	return fpin;
}

__unsafe static __always_inline struct file *__safec_nullable
__filemap_unlock_and_async_ra(struct vm_fault *vmf, struct file *__safec_nullable fpin,
			      struct folio *folio, unsigned long ra_pages)
{
	struct file *file = __filemap_vmf_must_file(vmf);
	struct address_space *mapping = __filemap_file_mapping(file);

	fpin = maybe_unlock_mmap_for_io(vmf, fpin);
	__filemap_async_ra(file, mapping, vmf->pgoff, false, folio, ra_pages);
	return fpin;
}

__unsafe static __always_inline vm_fault_t
__filemap_check_pte_none_locked(struct vm_fault *vmf)
{
	pte_t *__safec_nullable ptep = __filemap_vmf_pte(vmf);
	vm_fault_t ret = 0;

	if (!ptep)
		return 0;
	__filemap_vmf_ptl_lock(vmf);
	if (unlikely(!pte_none(ptep_get(ptep))))
		ret = VM_FAULT_NOPAGE;
	__filemap_vmf_ptl_unlock(vmf);
	return ret;
}
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline struct file *__safec_nullable
__filemap_do_force_thp_ra(struct vm_fault *vmf,
			  struct file *__safec_nullable fpin,
			  unsigned long thp_order, vm_flags_t vm_flags)
{
	unsigned long folio_nr_pages = 1UL << thp_order;
	struct file *file;
	struct address_space *mapping;
	struct file_ra_state *ra;

	fpin = maybe_unlock_mmap_for_io(vmf, fpin);
	file = fpin ? fpin : __filemap_vmf_must_file(vmf);
	mapping = __filemap_file_mapping(file);
	ra = __filemap_file_ra(file);
	ra->size = folio_nr_pages;
	if (!(vm_flags & VM_RAND_READ))
		ra->size *= 2;
	ra->async_size = folio_nr_pages;
	ra->order = thp_order;
	__filemap_ra_order(file, mapping,
			   vmf->pgoff & ~(folio_nr_pages - 1), ra);
	return fpin;
}
#endif

static struct file *__safec_nullable do_sync_mmap_readahead(struct vm_fault *vmf)
{
	struct file *__safec_nullable vm_file = __filemap_vmf_vm_file(vmf);
	struct file *file;
	struct file_ra_state *ra;
	struct address_space *mapping;
#ifdef __SAFE_C__
	struct file *__single __safec_nullable fpin = 0;
#else
	struct file *fpin = NULL;
#endif
	vm_flags_t vm_flags = __filemap_vmf_vma(vmf)->vm_flags;
	bool force_thp_readahead = false;
	unsigned int thp_order = 0;
	unsigned short mmap_miss;

	if (unlikely(!vm_file))
		return NULL;
	file = vm_file;
	__unsafe { ra = &file->f_ra; }
	mapping = __filemap_file_mapping(file);

	/* Use the readahead code, even if readahead is disabled */
	if (IS_ENABLED(CONFIG_TRANSPARENT_HUGEPAGE) && (vm_flags & VM_HUGEPAGE)) {
		/*
		 * Cap max THP order at 2MB: this is the common PMD-sized
		 * hugepage size, and it avoids memory pressure from very
		 * large forced readahead when mapping_max_folio_order() is
		 * high (for example, 128MB with 64K base pages on arm64).
		 */
		if (mapping_large_folio_support(mapping)) {
			force_thp_readahead = true;
			thp_order = min_t(unsigned int,
					  mapping_max_folio_order(mapping),
					  get_order(SZ_2M));
		}
	}

	if (!force_thp_readahead) {
		/*
		 * If we don't want any read-ahead, don't bother.
		 * VM_EXEC case below is already intended for random access.
		 */
		if ((vm_flags & (VM_RAND_READ | VM_EXEC)) == VM_RAND_READ)
			return fpin;

		if (!ra->ra_pages)
			return fpin;

		if (vm_flags & VM_SEQ_READ) {
			unsigned long ra_pages = ra->ra_pages;

#ifdef __SAFE_C__
			return __filemap_unlock_and_sync_ra(vmf, fpin, ra_pages);
#else
			fpin = maybe_unlock_mmap_for_io(vmf, fpin);
			__filemap_sync_ra(file, vmf->pgoff, false,
					  ra_pages);
			return fpin;
#endif
		}
	}

	if (!(vm_flags & (VM_SEQ_READ | VM_EXEC))) {
		/* Avoid banging the cache line if not needed */
		mmap_miss = READ_ONCE(ra->mmap_miss);
		if (mmap_miss < MMAP_LOTSAMISS * 10)
			WRITE_ONCE(ra->mmap_miss, ++mmap_miss);

		/*
		 * Do we miss much more than hit in this file? If so,
		 * stop bothering with read-ahead. It will only hurt.
		 */
		if (mmap_miss > MMAP_LOTSAMISS)
			return fpin;
	}

	if (force_thp_readahead) {
#ifdef __SAFE_C__
		return __filemap_do_force_thp_ra(vmf, fpin, thp_order,
						 vm_flags);
#else
		unsigned long folio_nr_pages = 1UL << thp_order;

		fpin = maybe_unlock_mmap_for_io(vmf, fpin);
		ra = __filemap_file_ra(fpin ? fpin : __filemap_vmf_must_file(vmf));
		ra->size = folio_nr_pages;
		/*
		 * Fetch two folios so we get the chance to actually
		 * readahead, unless we've been told not to.
		 */
		if (!(vm_flags & VM_RAND_READ))
			ra->size *= 2;
		ra->async_size = folio_nr_pages;
		ra->order = thp_order;
		file = fpin ? fpin : __filemap_vmf_must_file(vmf);
		mapping = __filemap_file_mapping(file);
		ra = __filemap_file_ra(file);
		__filemap_ra_order(file, mapping,
				   vmf->pgoff & ~(folio_nr_pages - 1), ra);
		return fpin;
#endif
	}

	if (vm_flags & VM_EXEC) {
		/*
		 * Allow arch to request a preferred minimum folio order for
		 * executable memory. This can often be beneficial to
		 * performance if (e.g.) arm64 can contpte-map the folio.
		 * Executable memory rarely benefits from readahead, due to its
		 * random access nature, so set async_size to 0.
		 *
		 * Limit to the boundaries of the VMA to avoid reading in any
		 * pad that might exist between sections, which would be a waste
		 * of memory.
		 */
		struct vm_area_struct *vma = __filemap_vmf_vma(vmf);
		const unsigned long start = vma_start_pgoff(vma);
		const unsigned long end = vma_end_pgoff(vma);
		unsigned long ra_end;

		ra->order = exec_folio_order();
		ra->start = round_down(vmf->pgoff, 1UL << ra->order);
		ra->start = max(ra->start, start);
		ra_end = round_up(ra->start + ra->ra_pages, 1UL << ra->order);
		ra_end = min(ra_end, end);
		ra->size = ra_end - ra->start;
		ra->async_size = 0;
	} else {
		/*
		 * mmap read-around
		 */
		ra->start = max_t(long, 0, vmf->pgoff - ra->ra_pages / 2);
		ra->size = ra->ra_pages;
		ra->async_size = ra->ra_pages / 4;
		ra->order = 0;
	}

	{
		unsigned long ra_start = ra->start;

		fpin = maybe_unlock_mmap_for_io(vmf, fpin);
#ifdef __SAFE_C__
		{
			struct __filemap_file_box fpin_box = { };

			__filemap_filebox_set(&fpin_box, fpin);
			file = fpin ? fpin : __filemap_vmf_must_file(vmf);
			__filemap_ra_order_file(file, ra_start);
			return __filemap_filebox_get_for_vmf(vmf, &fpin_box);
		}
#else
		file = fpin ? fpin : __filemap_vmf_must_file(vmf);
		mapping = __filemap_file_mapping(file);
		ra = __filemap_file_ra(file);
		__filemap_ra_order(file, mapping, ra_start, ra);
		return fpin;
#endif
	}
}

/*
 * Asynchronous readahead happens when we find the page and PG_readahead,
 * so we want to possibly extend the readahead further.  We return the file that
 * was pinned if we have to drop the mmap_lock in order to do IO.
 */
static struct file *__safec_nullable
do_async_mmap_readahead(struct vm_fault *vmf, struct folio *folio)
{
	struct file *__safec_nullable vm_file = __filemap_vmf_vm_file(vmf);
	struct file *file;
	struct file_ra_state *ra;
	struct address_space *mapping;
#ifdef __SAFE_C__
	struct file *__single __safec_nullable fpin = 0;
#else
	struct file *fpin = NULL;
#endif
	unsigned short mmap_miss;

	if (unlikely(!vm_file))
		return NULL;
	file = vm_file;
	__unsafe { ra = &file->f_ra; }
	mapping = __filemap_file_mapping(file);

	/* If we don't want any read-ahead, don't bother */
	if (__filemap_vmf_vma(vmf)->vm_flags & VM_RAND_READ || !ra->ra_pages)
		return fpin;

	/*
	 * If the folio is locked, we're likely racing against another fault.
	 * Don't touch the mmap_miss counter to avoid decreasing it multiple
	 * times for a single folio and break the balance with mmap_miss
	 * increase in do_sync_mmap_readahead().
	 *
	 * VM_SEQ_READ and VM_EXEC mappings skip the mmap_miss increment in
	 * do_sync_mmap_readahead(), so skip the decrement here as well to
	 * keep the counter symmetric.
	 */
	if (likely(!folio_test_locked(folio)) &&
	    !(__filemap_vmf_vma(vmf)->vm_flags & (VM_SEQ_READ | VM_EXEC))) {
		mmap_miss = READ_ONCE(ra->mmap_miss);
		if (mmap_miss)
			WRITE_ONCE(ra->mmap_miss, --mmap_miss);
	}

	if (folio_test_readahead(folio)) {
		unsigned long ra_pages = ra->ra_pages;

#ifdef __SAFE_C__
		fpin = __filemap_unlock_and_async_ra(vmf, fpin, folio, ra_pages);
#else
		fpin = maybe_unlock_mmap_for_io(vmf, fpin);
		__filemap_async_ra(file, mapping, vmf->pgoff, false, folio,
				   ra_pages);
#endif
	}
	return fpin;
}

#ifdef __SAFE_C__
__unsafe static __always_inline pte_t *__safec_nullable
__filemap_pte_offset_map_ro_vmf(struct vm_fault *vmf)
{
	pmd_t *__safec_nullable pmd = __filemap_vmf_pmd(vmf);

	if (unlikely(!pmd))
		return NULL;
	return __filemap_pte_offset_map_ro_nolock(vmf, pmd);
}
#endif

static vm_fault_t filemap_fault_recheck_pte_none(struct vm_fault *vmf)
{
	struct vm_area_struct *vma = __filemap_vmf_vma(vmf);
	vm_fault_t ret = 0;
	pte_t *ptep;
	pmd_t *__safec_nullable pmd_maybe;
	pmd_t *pmd;

	/*
	 * We might have COW'ed a pagecache folio and might now have an mlocked
	 * anon folio mapped. The original pagecache folio is not mlocked and
	 * might have been evicted. During a read+clear/modify/write update of
	 * the PTE, such as done in do_numa_page()/change_pte_range(), we
	 * temporarily clear the PTE under PT lock and might detect it here as
	 * "none" when not holding the PT lock.
	 *
	 * Not rechecking the PTE under PT lock could result in an unexpected
	 * major fault in an mlock'ed region. Recheck only for this special
	 * scenario while holding the PT lock, to not degrade non-mlocked
	 * scenarios. Recheck the PTE without PT lock firstly, thereby reducing
	 * the number of times we hold PT lock.
	 */
	if (!(vma->vm_flags & VM_LOCKED))
		return 0;

	if (!(vmf->flags & FAULT_FLAG_ORIG_PTE_VALID))
		return 0;

	pmd_maybe = __filemap_vmf_pmd(vmf);
	if (unlikely(!pmd_maybe))
		return 0;
	pmd = pmd_maybe;

#ifdef __SAFE_C__
	ptep = __filemap_pte_offset_map_ro_vmf(vmf);
#else
	ptep = __filemap_pte_offset_map_ro_nolock(vmf, pmd);
#endif
	if (unlikely(!ptep))
		return VM_FAULT_NOPAGE;

	if (unlikely(!pte_none(ptep_get_lockless(ptep)))) {
		ret = VM_FAULT_NOPAGE;
	} else {
#ifdef __SAFE_C__
		ret = __filemap_check_pte_none_locked(vmf);
#else
		__filemap_vmf_ptl_lock(vmf);
		if (unlikely(!pte_none(ptep_get(ptep))))
			ret = VM_FAULT_NOPAGE;
		__filemap_vmf_ptl_unlock(vmf);
#endif
	}
	ptep = __filemap_vmf_pte(vmf);
	if (ptep)
		pte_unmap(ptep);
	return ret;
}

/**
 * filemap_fault - read in file data for page fault handling
 * @vmf:	struct vm_fault containing details of the fault
 *
 * filemap_fault() is invoked via the vma operations vector for a
 * mapped memory region to read in file data during a page fault.
 *
 * The goto's are kind of ugly, but this streamlines the normal case of having
 * it in the page cache, and handles the special cases reasonably without
 * having a lot of duplicated code.
 *
 * vma->vm_mm->mmap_lock must be held on entry.
 *
 * If our return value has VM_FAULT_RETRY set, it's because the mmap_lock
 * may be dropped before doing I/O or when aborting an interrupted wait.
 *
 * If our return value does not have VM_FAULT_RETRY set, the mmap_lock
 * has not been released.
 *
 * We never return with VM_FAULT_RETRY and a bit from VM_FAULT_ERROR set.
 *
 * Return: bitwise-OR of %VM_FAULT_ codes.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline bool
__filemap_folio_truncated_box(struct vm_fault *vmf,
			      const struct __filemap_file_box *fpin_box,
			      const struct __filemap_folio_box *ra_fbox)
{
	struct file *__safec_nullable fp = __filemap_filebox_get(fpin_box);
	struct file *f = fp ? fp : __filemap_vmf_must_file(vmf);
	struct address_space *m = __filemap_file_mapping(f);
	struct folio *folio =
		__unsafe_forge_single(struct folio *,
				      (unsigned long)ra_fbox->folio);

	return __filemap_folio_mapping(folio) != m;
}

__unsafe static __always_inline int
__filemap_call_aops_read_folio_box(struct vm_fault *vmf,
				   const struct __filemap_file_box *fpin_box,
				   const struct __filemap_folio_box *ra_fbox)
{
	struct file *__safec_nullable fp = __filemap_filebox_get(fpin_box);
	struct file *file = fp ? fp : __filemap_vmf_must_file(vmf);
	struct address_space *mapping = __filemap_file_mapping(file);
	struct folio *folio =
		__unsafe_forge_single(struct folio *,
				      (unsigned long)ra_fbox->folio);

	return __filemap_call_aops_read_folio(file, mapping, folio);
}

__unsafe static __always_inline void
__filemap_maybe_unlock_mmap_box(struct vm_fault *vmf,
				struct __filemap_file_box *fpin_box)
{
	struct file *__safec_nullable fpin = __filemap_filebox_get(fpin_box);

	fpin = maybe_unlock_mmap_for_io(vmf, fpin);
	fpin_box->file = fpin;
}

__unsafe static __always_inline struct file *__safec_nullable
__filemap_lock_folio_box(struct __filemap_file_box *fpin_box,
			 struct vm_fault *vmf,
			 const struct __filemap_folio_box *folio_box,
			 int *locked)
{
	struct file *__safec_nullable fpin =
		__filemap_filebox_get(fpin_box);
	struct folio *folio =
		__unsafe_forge_single(struct folio *,
				      (unsigned long)folio_box->folio);

	fpin = lock_folio_maybe_drop_mmap(fpin, vmf, folio, locked);
	fpin_box->file = fpin;
	return fpin;
}

__unsafe static __always_inline struct file *__safec_nullable
__filemap_do_async_ra_box(struct vm_fault *vmf,
			  const struct __filemap_folio_box *box)
{
	return do_async_mmap_readahead(vmf,
				       __unsafe_forge_single(struct folio *,
							     (unsigned long)box->folio));
}
#else
#define __filemap_do_async_ra_wrap do_async_mmap_readahead
#endif

vm_fault_t filemap_fault(struct vm_fault *vmf)
{
	int error;
	struct file *__safec_nullable vm_file = __filemap_vmf_vm_file(vmf);
	struct file *file;
#ifdef __SAFE_C__
	struct file *__single __safec_nullable fpin = 0;
#else
	struct file *fpin = NULL;
#endif
	struct address_space *mapping;
	struct inode *inode;
	pgoff_t max_idx, index = vmf->pgoff;
	struct folio *folio;
	vm_fault_t ret = 0;
	bool mapping_locked = false;
#ifdef __SAFE_C__
	struct __filemap_folio_box ra_fbox = { };
	struct __filemap_file_box fpin_box = { };
#endif

	if (unlikely(!vm_file))
		return VM_FAULT_SIGBUS;
	file = vm_file;
	mapping = __filemap_file_mapping(file);
	inode = __filemap_mapping_host(mapping);

	max_idx = DIV_ROUND_UP(__filemap_i_size_read(inode), PAGE_SIZE);
	if (unlikely(index >= max_idx))
		return VM_FAULT_SIGBUS;

	trace_mm_filemap_fault(mapping, index);

	/*
	 * Do we have something in the page cache already?
	 */
	folio = filemap_get_folio(mapping, index);
	if (likely(!IS_ERR(folio))) {
		/*
		 * We found the page, so try async readahead before waiting for
		 * the lock.
		 */
#ifdef __SAFE_C__
		__filemap_fbox_set(&ra_fbox, folio);
		if (!(vmf->flags & FAULT_FLAG_TRIED)) {
			fpin = __filemap_do_async_ra_box(vmf, &ra_fbox);
			file = fpin ? fpin : __filemap_vmf_must_file(vmf);
			mapping = __filemap_file_mapping(file);
			inode = __filemap_mapping_host(mapping);
		}
		__filemap_filebox_set(&fpin_box, fpin);
		folio = __filemap_fbox_get(&ra_fbox);
#else
		if (!(vmf->flags & FAULT_FLAG_TRIED)) {
			fpin = __filemap_do_async_ra_wrap(vmf, folio);
			file = fpin ? fpin : __filemap_vmf_must_file(vmf);
			mapping = __filemap_file_mapping(file);
			inode = __filemap_mapping_host(mapping);
		}
#endif
		if (unlikely(!folio_test_uptodate(folio))) {
			mapping = __filemap_file_mapping(fpin ? fpin : __filemap_vmf_must_file(vmf));
			__filemap_invalidate_lock_shared(mapping);
			mapping_locked = true;
		}
	} else {
		ret = filemap_fault_recheck_pte_none(vmf);
		if (unlikely(ret))
			return ret;

		/* No page in the page cache at all */
		count_vm_event(PGMAJFAULT);
		__filemap_count_memcg_pgmajfault(vmf);
		ret = VM_FAULT_MAJOR;
		fpin = do_sync_mmap_readahead(vmf);
#ifdef __SAFE_C__
		__filemap_filebox_set(&fpin_box, fpin);
#endif
		file = fpin ? fpin : __filemap_vmf_must_file(vmf);
		mapping = __filemap_file_mapping(file);
		inode = __filemap_mapping_host(mapping);
retry_find:
		/*
		 * See comment in filemap_create_folio() why we need
		 * invalidate_lock
		 */
#ifdef __SAFE_C__
		{
			struct file *__safec_nullable fp =
				__filemap_filebox_get_for_vmf(vmf, &fpin_box);

			mapping = __filemap_file_mapping(
				fp ? fp : __filemap_vmf_must_file(vmf));
		}
#endif
		if (!mapping_locked) {
			__filemap_invalidate_lock_shared(mapping);
			mapping_locked = true;
		}
		folio = __filemap_get_folio(mapping, index,
					  FGP_CREAT|FGP_FOR_MMAP,
					  vmf->gfp_mask);
#ifdef __SAFE_C__
		fpin = __filemap_filebox_get(&fpin_box);
#endif
		if (IS_ERR(folio)) {
			if (fpin)
				goto out_retry;
			__filemap_invalidate_unlock_shared(mapping);
			return VM_FAULT_OOM;
		}
#ifdef __SAFE_C__
		__filemap_fbox_set(&ra_fbox, folio);
#endif
	}

	{
		int locked;

#ifdef __SAFE_C__
		__filemap_lock_folio_box(&fpin_box, vmf, &ra_fbox, &locked);
		{
			struct file *__safec_nullable fp =
				__filemap_filebox_get_for_vmf(vmf, &fpin_box);

			file = fp ? fp : __filemap_vmf_must_file(vmf);
		}
		mapping = __filemap_file_mapping(file);
		inode = __filemap_mapping_host(mapping);
		folio = __filemap_fbox_get_for_vmf(vmf, &ra_fbox);
		if (!locked) {
			fpin = __filemap_filebox_get_for_vmf(vmf, &fpin_box);
			goto out_retry;
		}
#else
		fpin = lock_folio_maybe_drop_mmap(fpin, vmf, folio, &locked);
		file = fpin ? fpin : __filemap_vmf_must_file(vmf);
		mapping = __filemap_file_mapping(file);
		inode = __filemap_mapping_host(mapping);
		if (!locked)
			goto out_retry;
#endif
	}

	/* Did it get truncated? */
#ifdef __SAFE_C__
	if (unlikely(__filemap_folio_truncated_box(vmf, &fpin_box, &ra_fbox))) {
		folio = __filemap_fbox_get_for_vmf(vmf, &ra_fbox);
		folio_unlock(folio);
		folio_put(folio);
		goto retry_find;
	}
	folio = __filemap_fbox_get_for_vmf(vmf, &ra_fbox);
#else
	if (unlikely(__filemap_folio_mapping(folio) != mapping)) {
		folio_unlock(folio);
		folio_put(folio);
		goto retry_find;
	}
#endif
	VM_BUG_ON_FOLIO(!folio_contains(folio, index), folio);

	/*
	 * We have a locked folio in the page cache, now we need to check
	 * that it's up-to-date. If not, it is going to be due to an error,
	 * or because readahead was otherwise unable to retrieve it.
	 */
	if (unlikely(!folio_test_uptodate(folio))) {
		/*
		 * If the invalidate lock is not held, the folio was in cache
		 * and uptodate and now it is not. Strange but possible since we
		 * didn't hold the page lock all the time. Let's drop
		 * everything, get the invalidate lock and try again.
		 */
		if (!mapping_locked) {
			folio_unlock(folio);
			folio_put(folio);
			goto retry_find;
		}

		/*
		 * OK, the folio is really not uptodate. This can be because the
		 * VMA has the VM_RAND_READ flag set, or because an error
		 * arose. Let's read it in directly.
		 */
		goto page_not_uptodate;
	}

	/*
	 * We've made it this far and we had to drop our mmap_lock, now is the
	 * time to return to the upper layer and have it re-find the vma and
	 * redo the fault.
	 */
#ifdef __SAFE_C__
	fpin = __filemap_filebox_get_for_vmf(vmf, &fpin_box);
	if (fpin) {
		folio = __filemap_fbox_get_for_vmf(vmf, &ra_fbox);
		folio_unlock(folio);
		fpin = __filemap_filebox_get_for_vmf(vmf, &fpin_box);
		goto out_retry;
	}
	mapping = __filemap_file_mapping(__filemap_vmf_must_file(vmf));
	if (mapping_locked)
		__filemap_invalidate_unlock_shared(mapping);
	inode = __filemap_mapping_host(__filemap_file_mapping(__filemap_vmf_must_file(vmf)));
#else
	if (fpin) {
		folio_unlock(folio);
		goto out_retry;
	}
	if (mapping_locked)
		__filemap_invalidate_unlock_shared(mapping);
#endif

	/*
	 * Found the page and have a reference on it.
	 * We must recheck i_size under page lock.
	 */
	max_idx = DIV_ROUND_UP(__filemap_i_size_read(inode), PAGE_SIZE);
#ifdef __SAFE_C__
	folio = __filemap_fbox_get_for_vmf(vmf, &ra_fbox);
#endif
	if (unlikely(index >= max_idx)) {
		folio_unlock(folio);
		folio_put(folio);
		return VM_FAULT_SIGBUS;
	}

#ifdef __SAFE_C__
	__filemap_vmf_set_folio_page_box(vmf, &ra_fbox, index);
#else
	__filemap_vmf_set_folio_page(vmf, folio, index);
#endif
	return ret | VM_FAULT_LOCKED;

page_not_uptodate:
	/*
	 * Umm, take care of errors if the page isn't up-to-date.
	 * Try to re-read it _once_. We do this synchronously,
	 * because there really aren't any performance issues here
	 * and we need to check for errors.
	 */
#ifdef __SAFE_C__
	__filemap_maybe_unlock_mmap_box(vmf, &fpin_box);
	file = __filemap_filebox_get_for_vmf(vmf, &fpin_box);
	if (!file)
		file = __filemap_vmf_must_file(vmf);
	mapping = __filemap_file_mapping(file);
	if (!__filemap_has_read_folio(mapping)) {
		folio = __filemap_fbox_get_for_vmf(vmf, &ra_fbox);
		folio_unlock(folio);
		fpin = __filemap_filebox_get_for_vmf(vmf, &fpin_box);
		if (fpin)
			goto out_retry;
		folio = __filemap_fbox_get_for_vmf(vmf, &ra_fbox);
		folio_put(folio);
		mapping = __filemap_file_mapping(__filemap_vmf_must_file(vmf));
		__filemap_invalidate_unlock_shared(mapping);
		return VM_FAULT_SIGBUS;
	}
	error = __filemap_call_aops_read_folio_box(vmf, &fpin_box, &ra_fbox);
	fpin = __filemap_filebox_get_for_vmf(vmf, &fpin_box);
	if (fpin)
		goto out_retry;
	folio = __filemap_fbox_get_for_vmf(vmf, &ra_fbox);
	folio_put(folio);

	if (!error || error == AOP_TRUNCATED_PAGE)
		goto retry_find;
	mapping = __filemap_file_mapping(__filemap_vmf_must_file(vmf));
	__filemap_invalidate_unlock_shared(mapping);

	return VM_FAULT_SIGBUS;

out_retry:
	/*
	 * With fpin set, the fault lock was already dropped. Otherwise it is
	 * still held. Release invalidate_lock before dropping either protection.
	 */
	if (ra_fbox.folio) {
		folio = __filemap_fbox_get_for_vmf(vmf, &ra_fbox);
		folio_put(folio);
	}
	if (mapping_locked) {
		struct file *__safec_nullable fp =
			__filemap_filebox_get_for_vmf(vmf, &fpin_box);

		mapping = __filemap_file_mapping(
			fp ? fp : __filemap_vmf_must_file(vmf));
		__filemap_invalidate_unlock_shared(mapping);
	}
	fpin = __filemap_filebox_get_for_vmf(vmf, &fpin_box);
	if (fpin)
		fput(fpin);
	else if (!(vmf->flags & FAULT_FLAG_RETRY_NOWAIT))
		__filemap_release_fault_lock(vmf);
	return ret | VM_FAULT_RETRY;
#else
	fpin = maybe_unlock_mmap_for_io(vmf, fpin);
	file = fpin ? fpin : __filemap_vmf_must_file(vmf);
	mapping = __filemap_file_mapping(file);
	inode = __filemap_mapping_host(mapping);
	if (!__filemap_has_read_folio(mapping)) {
		folio_unlock(folio);
		if (fpin)
			goto out_retry;
		folio_put(folio);
		__filemap_invalidate_unlock_shared(mapping);
		return VM_FAULT_SIGBUS;
	}
	error = __filemap_call_aops_read_folio(file, mapping, folio);
	if (fpin)
		goto out_retry;
	folio_put(folio);

	if (!error || error == AOP_TRUNCATED_PAGE)
		goto retry_find;
	__filemap_invalidate_unlock_shared(mapping);

	return VM_FAULT_SIGBUS;

out_retry:
	/*
	 * With fpin set, the fault lock was already dropped. Otherwise it is
	 * still held. Release invalidate_lock before dropping either protection.
	 */
	if (!IS_ERR(folio))
		folio_put(folio);
	if (mapping_locked)
		__filemap_invalidate_unlock_shared(mapping);
	if (fpin)
		fput(fpin);
	else if (!(vmf->flags & FAULT_FLAG_RETRY_NOWAIT))
		__filemap_release_fault_lock(vmf);
	return ret | VM_FAULT_RETRY;
#endif
}
EXPORT_SYMBOL(filemap_fault);

#ifdef __SAFE_C__
__unsafe static __always_inline vm_fault_t
__filemap_do_set_pmd_wrap(struct vm_fault *vmf, struct folio *folio,
			  pgoff_t start)
{
	return do_set_pmd(vmf, folio, folio_file_page(folio, start));
}
#else
#define __filemap_do_set_pmd_wrap(vmf, folio, start) \
	do_set_pmd((vmf), (folio), folio_file_page((folio), (start)))
#endif

static bool filemap_map_pmd(struct vm_fault *vmf, struct folio *folio,
		pgoff_t start)
{
	struct mm_struct *mm = __filemap_vmf_vm_mm(vmf);
	pmd_t *__safec_nullable pmd_maybe = __filemap_vmf_pmd(vmf);
	pmd_t *pmd;

	if (unlikely(!pmd_maybe))
		return false;
	pmd = pmd_maybe;

	/* Huge page is mapped? No need to proceed. */
	if (pmd_trans_huge(*pmd)) {
		folio_unlock(folio);
		folio_put(folio);
		return true;
	}

	if (pmd_none(*pmd) && folio_test_pmd_mappable(folio)) {
		vm_fault_t ret = __filemap_do_set_pmd_wrap(vmf, folio, start);
		if (!ret) {
			/* The page is mapped successfully, reference consumed. */
			folio_unlock(folio);
			return true;
		}
	}

	pmd = __filemap_vmf_pmd(vmf);
	if (pmd && pmd_none(*pmd))
		__filemap_vmf_pmd_install(vmf);

	return false;
}

static struct folio *__safec_nullable next_uptodate_folio(struct xa_state *xas,
		struct address_space *mapping, pgoff_t end_pgoff)
{
	struct folio *__single __safec_nullable folio;
	unsigned long max_idx;

	folio = __filemap_entry_to_folio(xas_next_entry(xas, end_pgoff));
	do {
		if (!folio)
			return 0;
		if (__filemap_folio_is_zero(folio))
			continue;
		if (__filemap_folio_is_retry(folio)) {
			xas_reset(xas);
			continue;
		}
		if (__filemap_folio_is_value(folio))
			continue;
		if (!folio_try_get(folio))
			continue;
		if (unlikely(folio_ref_count_over_limit(folio)))
			goto skip;
		if (folio_test_locked(folio))
			goto skip;
		/* Has the page moved or been split? */
		if (unlikely(__filemap_xas_reload_folio_ne(xas, folio)))
			goto skip;
		if (!folio_test_uptodate(folio) || folio_test_readahead(folio))
			goto skip;
		if (!folio_trylock(folio))
			goto skip;
		if (__filemap_folio_mapping(folio) != mapping)
			goto unlock;
		if (!folio_test_uptodate(folio))
			goto unlock;
		max_idx = DIV_ROUND_UP(__filemap_i_size_read(__filemap_mapping_host(mapping)),
				       PAGE_SIZE);
		if (xas->xa_index >= max_idx)
			goto unlock;
		return folio;
unlock:
		folio_unlock(folio);
skip:
		folio_put(folio);
	} while ((folio = __filemap_entry_to_folio(xas_next_entry(xas, end_pgoff))) != 0);

	return 0;
}

/*
 * Map page range [start_page, start_page + nr_pages) of folio.
 * start_page is gotten from start by folio_page(folio, start)
 */
#ifdef __SAFE_C__
__unsafe static __always_inline void
__filemap_set_pte_range_box(struct vm_fault *vmf,
			    const struct __filemap_folio_box *fbox,
			    unsigned long page_idx, unsigned int count,
			    unsigned long addr)
{
	struct folio *folio =
		__unsafe_forge_single(struct folio *, (unsigned long)fbox->folio);

	set_pte_range(vmf, folio, __filemap_folio_page(folio, page_idx),
		      count, addr);
}
#endif

static vm_fault_t filemap_map_folio_range(struct vm_fault *vmf,
			struct folio *folio, unsigned long start,
			unsigned long addr, unsigned int nr_pages,
			unsigned long *rss, pgoff_t file_end)
{
	struct address_space *mapping =
		__filemap_require_mapping(__filemap_folio_mapping(folio));
	unsigned int ref_from_caller = 1;
	vm_fault_t ret = 0;
#ifdef __SAFE_C__
	struct __filemap_folio_box range_fbox = { };
	unsigned long cur_idx = start;
	unsigned long pte_delta = 0;
#endif
	struct page *page = __filemap_folio_pages(folio, start);
	unsigned int count = 0;
	pte_t *__safec_nullable old_ptep_maybe = __filemap_vmf_pte(vmf);
	pte_t *old_ptep;
	pte_t *cur_ptep;
	unsigned long addr0;

	if (unlikely(!old_ptep_maybe))
		goto out;
	old_ptep = old_ptep_maybe;
	cur_ptep = old_ptep;

	/*
	 * Map the large folio fully where possible:
	 *
	 *  - The folio is fully within size of the file or belong
	 *    to shmem/tmpfs;
	 *  - The folio doesn't cross VMA boundary;
	 *  - The folio doesn't cross page table boundary;
	 */
	addr0 = addr - start * PAGE_SIZE;
	mapping = __filemap_require_mapping(__filemap_folio_mapping(folio));
	if ((file_end >= folio_next_index(folio) || shmem_mapping(mapping)) &&
	    __filemap_folio_within_vmf_vma(folio, vmf) &&
	    (addr0 & PMD_MASK) == ((addr0 + folio_size(folio) - 1) & PMD_MASK)) {
#ifdef __SAFE_C__
		__filemap_vmf_sub_pte(vmf, start);
		pte_delta = start;
		cur_idx = 0;
		page = __filemap_folio_page(folio, 0);
#else
		cur_ptep = __filemap_pte_sub(cur_ptep, start);
		__filemap_vmf_set_pte(vmf, cur_ptep);
		page -= start;
#endif
		addr = addr0;
		nr_pages = folio_nr_pages(folio);
	}
#ifdef __SAFE_C__
	else {
		page = __filemap_folio_page(folio, start);
	}
	__filemap_fbox_set(&range_fbox, folio);
	folio = __filemap_fbox_get_for_vmf(vmf, &range_fbox);
	page = __filemap_folio_page(folio, cur_idx);
	cur_ptep = __filemap_vmf_pte(vmf);
	if (!cur_ptep)
		return 0;
#endif

	do {
		if (PageHWPoison(page + count))
			goto skip;

		/*
		 * NOTE: If there're PTE markers, we'll leave them to be
		 * handled in the specific fault path, and it'll prohibit the
		 * fault-around logic.
		 */
		if (!pte_none(ptep_get(__filemap_pte_add(cur_ptep, count))))
			goto skip;

		count++;
		continue;
skip:
		if (count) {
#ifdef __SAFE_C__
			__filemap_set_pte_range_box(vmf, &range_fbox, cur_idx,
						    count, addr);
			folio = __filemap_fbox_get_for_vmf(vmf, &range_fbox);
#else
			set_pte_range(vmf, folio, page, count, addr);
#endif
			*rss += count;
			folio_ref_add(folio, count - ref_from_caller);
			ref_from_caller = 0;
			if (in_range(vmf->address, addr, count * PAGE_SIZE))
				ret = VM_FAULT_NOPAGE;
		}

		count++;
#ifdef __SAFE_C__
		cur_idx += count;
		__filemap_vmf_add_pte(vmf, count);
		pte_delta += count;
		folio = __filemap_fbox_get_for_vmf(vmf, &range_fbox);
		page = __filemap_folio_page(folio, cur_idx);
		cur_ptep = __filemap_vmf_pte(vmf);
		if (!cur_ptep)
			return ret;
#else
		page += count;
		cur_ptep = __filemap_pte_add(cur_ptep, count);
		__filemap_vmf_set_pte(vmf, cur_ptep);
#endif
		addr += count * PAGE_SIZE;
		count = 0;
	} while (--nr_pages > 0);

	if (count) {
#ifdef __SAFE_C__
		__filemap_set_pte_range_box(vmf, &range_fbox, cur_idx, count,
					    addr);
		folio = __filemap_fbox_get_for_vmf(vmf, &range_fbox);
#else
		set_pte_range(vmf, folio, page, count, addr);
#endif
		*rss += count;
		folio_ref_add(folio, count - ref_from_caller);
		ref_from_caller = 0;
		if (in_range(vmf->address, addr, count * PAGE_SIZE))
			ret = VM_FAULT_NOPAGE;
	}

#ifdef __SAFE_C__
	__filemap_vmf_sub_pte(vmf, pte_delta);
	folio = __filemap_fbox_get_for_vmf(vmf, &range_fbox);
#else
	__filemap_vmf_set_pte(vmf, old_ptep);
#endif
	if (ref_from_caller)
		/* Locked folios cannot get truncated. */
		folio_ref_dec(folio);

	return ret;
out:
	folio_ref_dec(folio);
	return ret;
}

#ifdef __SAFE_C__
__unsafe static __always_inline void
__filemap_set_pte_range_wrap(struct vm_fault *vmf, struct folio *folio,
			     unsigned long page_off, unsigned int nr,
			     unsigned long addr)
{
	set_pte_range(vmf, folio, __filemap_folio_pages(folio, page_off), nr, addr);
}
#else
#define __filemap_set_pte_range_wrap(vmf, folio, off, nr, addr) \
	set_pte_range((vmf), (folio), folio_page((folio), (off)), (nr), (addr))
#endif

static vm_fault_t filemap_map_order0_folio(struct vm_fault *vmf,
		struct folio *folio, unsigned long addr,
		unsigned long *rss)
{
	vm_fault_t ret = 0;
	struct page *page = __filemap_folio_page(folio, 0);
	pte_t *__safec_nullable ptep_maybe = __filemap_vmf_pte(vmf);
	pte_t *ptep;

	if (unlikely(!ptep_maybe))
		goto out;
	ptep = ptep_maybe;

	if (PageHWPoison(page))
		goto out;

	/*
	 * NOTE: If there're PTE markers, we'll leave them to be
	 * handled in the specific fault path, and it'll prohibit
	 * the fault-around logic.
	 */
	if (!pte_none(ptep_get(ptep)))
		goto out;

	if (vmf->address == addr)
		ret = VM_FAULT_NOPAGE;

	__filemap_set_pte_range_wrap(vmf, folio,
				     page_to_pfn(page) - folio_pfn(folio),
				     1, addr);
	(*rss)++;
	return ret;

out:
	/* Locked folios cannot get truncated. */
	folio_ref_dec(folio);
	return ret;
}

static vm_fault_t filemap_map_pages_file(struct vm_fault *vmf,
					 pgoff_t start_pgoff,
					 pgoff_t end_pgoff)
{
	struct vm_area_struct *vma = __filemap_vmf_vma(vmf);
	struct file *__safec_nullable vm_file = __filemap_vma_file(vma);
	struct file *file;
	struct address_space *mapping;
	pgoff_t file_end, last_pgoff = start_pgoff;
	unsigned long addr;
	pmd_t *__safec_nullable pmd_maybe;
	pmd_t *pmd;
	pte_t *__safec_nullable ptep_alloc;
	pte_t *ptep;
	vm_fault_t ret = 0;
	unsigned long rss = 0;
	unsigned int nr_pages = 0, folio_type;

	if (unlikely(!vm_file))
		return 0;
	file = vm_file;
	mapping = __filemap_file_mapping(file);

	{
		XA_STATE(xas, &mapping->i_pages, start_pgoff);
		struct folio *folio;

	/*
	 * Recalculate end_pgoff based on file_end before calling
	 * next_uptodate_folio() to avoid races with concurrent
	 * truncation.
	 */
	file_end = DIV_ROUND_UP(__filemap_i_size_read(__filemap_mapping_host(mapping)),
				PAGE_SIZE) - 1;
	end_pgoff = min(end_pgoff, file_end);

	rcu_read_lock();
	folio = next_uptodate_folio(&xas, mapping, end_pgoff);
	if (!folio)
		goto out;

	/*
	 * Do not allow to map with PMD across i_size to preserve
	 * SIGBUS semantics.
	 *
	 * Make an exception for shmem/tmpfs that for long time
	 * intentionally mapped with PMDs across i_size.
	 */
	if ((file_end >= folio_next_index(folio) || shmem_mapping(mapping)) &&
	    filemap_map_pmd(vmf, folio, start_pgoff)) {
		ret = VM_FAULT_NOPAGE;
		goto out;
	}

	pmd_maybe = __filemap_vmf_pmd(vmf);
	if (unlikely(!pmd_maybe)) {
		folio_unlock(folio);
		folio_put(folio);
		goto out;
	}
	pmd = pmd_maybe;

	vma = __filemap_vmf_vma(vmf);
	addr = vma->vm_start +
		((start_pgoff - vma_start_pgoff(vma)) << PAGE_SHIFT);
#ifdef __SAFE_C__
	if (!__filemap_pte_offset_map_lock_install(vmf, addr)) {
		folio_unlock(folio);
		folio_put(folio);
		goto out;
	}
#else
	ptep_alloc = __filemap_pte_offset_map_lock(vmf, addr);
	if (!ptep_alloc) {
		folio_unlock(folio);
		folio_put(folio);
		goto out;
	}
	ptep = ptep_alloc;
	__filemap_vmf_set_pte(vmf, ptep);
#endif

	folio_type = mm_counter_file(folio);
	do {
		unsigned long end;
		vm_fault_t map_ret;

		/* A lower index could move vmf->pte out of its page table. */
		if (unlikely(xas.xa_index < last_pgoff)) {
			folio_unlock(folio);
			folio_put(folio);
			break;
		}

		addr += (xas.xa_index - last_pgoff) << PAGE_SHIFT;
#ifdef __SAFE_C__
		__filemap_vmf_add_pte(vmf, xas.xa_index - last_pgoff);
#else
		ptep = __filemap_pte_add(ptep, xas.xa_index - last_pgoff);
		__filemap_vmf_set_pte(vmf, ptep);
#endif
		last_pgoff = xas.xa_index;
		end = folio_next_index(folio) - 1;
		nr_pages = min(end, end_pgoff) - xas.xa_index + 1;

		if (!folio_test_large(folio)) {
			map_ret = filemap_map_order0_folio(vmf, folio, addr,
							   &rss);
		} else {
			unsigned long start = xas.xa_index - __filemap_folio_index(folio);

			map_ret = filemap_map_folio_range(vmf, folio, start,
							  addr, nr_pages, &rss,
							  file_end);
		}
		ret |= map_ret;

		/*
		 * If there are too many folios that are recently evicted
		 * in a file, they will probably continue to be evicted.
		 * In such situation, read-ahead is only a waste of IO.
		 * Don't decrease mmap_miss in this scenario to make sure
		 * we can stop read-ahead.
		 *
		 * VM_SEQ_READ and VM_EXEC mappings skip the mmap_miss
		 * increment in do_sync_mmap_readahead(), so skip the
		 * decrement here as well to keep the counter symmetric.
		 */
		vma = __filemap_vmf_vma(vmf);
		if ((map_ret & VM_FAULT_NOPAGE) &&
		    !(vmf->flags & FAULT_FLAG_TRIED) &&
		    !folio_test_workingset(folio) &&
		    !(vma->vm_flags & (VM_SEQ_READ | VM_EXEC))) {
			unsigned short mmap_miss;

			__unsafe {
				file = __filemap_vmf_must_file(vmf);
				mmap_miss = READ_ONCE(file->f_ra.mmap_miss);
				if (mmap_miss)
					WRITE_ONCE(file->f_ra.mmap_miss,
						   mmap_miss - 1);
			}
		}

		folio_unlock(folio);
		mapping = __filemap_file_mapping(__filemap_vmf_must_file(vmf));
	} while ((folio = next_uptodate_folio(&xas, mapping, end_pgoff)) != NULL);
	vma = __filemap_vmf_vma(vmf);
	__filemap_add_mm_counter(vma, folio_type, rss);
#ifdef __SAFE_C__
	__filemap_pte_unmap_unlock_self(vmf);
#else
	__filemap_pte_unmap_unlock(ptep, vmf);
#endif
	mapping = __filemap_file_mapping(__filemap_vmf_must_file(vmf));
	trace_mm_filemap_map_pages(mapping, start_pgoff, end_pgoff);
out:
	rcu_read_unlock();
	}

	return ret;
}

vm_fault_t filemap_map_pages(struct vm_fault *vmf,
			     pgoff_t start_pgoff, pgoff_t end_pgoff)
{
	return filemap_map_pages_file(vmf, start_pgoff, end_pgoff);
}
EXPORT_SYMBOL(filemap_map_pages);

vm_fault_t filemap_page_mkwrite(struct vm_fault *vmf)
{
	struct file *__safec_nullable vm_file = __filemap_vmf_vm_file(vmf);
	struct file *file;
	struct address_space *mapping;
	struct folio *folio = __filemap_vmf_folio(vmf);
	vm_fault_t ret = VM_FAULT_LOCKED;

	if (unlikely(!vm_file))
		return VM_FAULT_SIGBUS;
	file = vm_file;
	mapping = __filemap_file_mapping(file);

	sb_start_pagefault(__filemap_inode_sb(__filemap_mapping_host(mapping)));
	file_update_time(file);
	folio = __filemap_vmf_folio(vmf);
	folio_lock(folio);
	file = __filemap_vmf_must_file(vmf);
	mapping = __filemap_file_mapping(file);
	if (__filemap_folio_mapping(folio) != mapping) {
		folio_unlock(folio);
		ret = VM_FAULT_NOPAGE;
		goto out;
	}
	/*
	 * We mark the folio dirty already here so that when freeze is in
	 * progress, we are guaranteed that writeback during freezing will
	 * see the dirty folio and writeprotect it again.
	 */
	folio_mark_dirty(folio);
	folio_wait_stable(folio);
out:
	mapping = __filemap_file_mapping(__filemap_vmf_must_file(vmf));
	sb_end_pagefault(__filemap_inode_sb(__filemap_mapping_host(mapping)));
	return ret;
}

const struct vm_operations_struct generic_file_vm_ops = {
	.fault		= filemap_fault,
	.map_pages	= filemap_map_pages,
	.page_mkwrite	= filemap_page_mkwrite,
};

/* This is used for a general mmap of a disk file */

int generic_file_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct address_space *mapping = __filemap_file_mapping(file);

	if (!__filemap_has_read_folio(mapping))
		return -ENOEXEC;
	__filemap_file_accessed(file);
	vma->vm_ops = &generic_file_vm_ops;
	return 0;
}

int generic_file_mmap_prepare(struct vm_area_desc *desc)
{
	struct file *file = __filemap_desc_file(desc);
	struct address_space *mapping = __filemap_file_mapping(file);

	if (!__filemap_has_read_folio(mapping))
		return -ENOEXEC;
	__filemap_file_accessed(file);
	__filemap_desc_set_vm_ops(desc, &generic_file_vm_ops);
	return 0;
}

/*
 * This is for filesystems which do not implement ->writepage.
 */
int generic_file_readonly_mmap(struct file *file, struct vm_area_struct *vma)
{
	if (vma_is_shared_maywrite(vma))
		return -EINVAL;
	return generic_file_mmap(file, vma);
}

int generic_file_readonly_mmap_prepare(struct vm_area_desc *desc)
{
	if (is_shared_maywrite(&desc->vma_flags))
		return -EINVAL;
	return generic_file_mmap_prepare(desc);
}
#else
vm_fault_t filemap_page_mkwrite(struct vm_fault *vmf)
{
	return VM_FAULT_SIGBUS;
}
int generic_file_mmap(struct file *file, struct vm_area_struct *vma)
{
	return -ENOSYS;
}
int generic_file_mmap_prepare(struct vm_area_desc *desc)
{
	return -ENOSYS;
}
int generic_file_readonly_mmap(struct file *file, struct vm_area_struct *vma)
{
	return -ENOSYS;
}
int generic_file_readonly_mmap_prepare(struct vm_area_desc *desc)
{
	return -ENOSYS;
}
#endif /* CONFIG_MMU */

EXPORT_SYMBOL(filemap_page_mkwrite);
EXPORT_SYMBOL(generic_file_mmap);
EXPORT_SYMBOL(generic_file_mmap_prepare);
EXPORT_SYMBOL(generic_file_readonly_mmap);
EXPORT_SYMBOL(generic_file_readonly_mmap_prepare);

#ifdef __SAFE_C__
static struct folio *do_read_cache_folio(struct address_space *mapping,
		pgoff_t index, filler_t *__safec_nullable filler,
		struct file *__safec_nullable file, gfp_t gfp)
#else
static struct folio *do_read_cache_folio(struct address_space *mapping,
		pgoff_t index, filler_t filler, struct file *file, gfp_t gfp)
#endif
{
	struct folio *folio;
	int err;

repeat:
	folio = filemap_get_folio(mapping, index);
	if (IS_ERR(folio)) {
		struct folio *_Owned __safec_nullable new_folio;

		new_folio = filemap_alloc_folio(gfp,
					mapping_min_folio_order(mapping),
					NULL);
		if (!new_folio)
			return __filemap_err_folio(-ENOMEM);
		index = mapping_align_index(mapping, index);
		err = filemap_add_folio(mapping, new_folio, index, gfp);
		if (unlikely(err)) {
			__filemap_folio_put_owned(new_folio);
			if (err == -EEXIST)
				goto repeat;
			/* Presumably ENOMEM for xarray node */
			return __filemap_err_folio(err);
		}
		folio = __filemap_to_cache_folio(mapping, new_folio);
		goto filler;
	}
	if (folio_test_uptodate(folio))
		goto out;

	if (!folio_trylock(folio)) {
		folio_put_wait_locked(folio, TASK_UNINTERRUPTIBLE);
		goto repeat;
	}

	/* Folio was truncated from mapping */
	if (!__filemap_folio_mapping(folio)) {
		folio_unlock(folio);
		folio_put(folio);
		goto repeat;
	}

	/* Someone else locked and filled the page in a very small window */
	if (folio_test_uptodate(folio)) {
		folio_unlock(folio);
		goto out;
	}

filler:
	if (filler) {
		err = filemap_read_folio(file, filler, folio);
	} else if (__filemap_has_read_folio(mapping)) {
#ifdef __SAFE_C__
		if (!file) {
			folio_unlock(folio);
			folio_put(folio);
			return __filemap_err_folio(-EINVAL);
		}
#endif
		err = __filemap_call_read_folio_wrap(file, folio);
	} else {
		folio_unlock(folio);
		folio_put(folio);
		return __filemap_err_folio(-ENOEXEC);
	}
	if (err) {
		folio_put(folio);
		if (err == AOP_TRUNCATED_PAGE)
			goto repeat;
		return __filemap_err_folio(err);
	}

out:
	folio_mark_accessed(folio);
	return folio;
}

/**
 * read_cache_folio - Read into page cache, fill it if needed.
 * @mapping: The address_space to read from.
 * @index: The index to read.
 * @filler: Function to perform the read, or NULL to use aops->read_folio().
 * @file: Passed to filler function, may be NULL if not required.
 *
 * Read one page into the page cache.  If it succeeds, the folio returned
 * will contain @index, but it may not be the first page of the folio.
 *
 * If the filler function returns an error, it will be returned to the
 * caller.
 *
 * Context: May sleep.  Expects mapping->invalidate_lock to be held.
 * Return: An uptodate folio on success, ERR_PTR() on failure.
 */
#ifdef __SAFE_C__
struct folio *read_cache_folio(struct address_space *mapping, pgoff_t index,
		filler_t *__safec_nullable filler, struct file *__safec_nullable file)
#else
struct folio *read_cache_folio(struct address_space *mapping, pgoff_t index,
		filler_t filler, struct file *file)
#endif
{
	return do_read_cache_folio(mapping, index, filler, file,
			mapping_gfp_mask(mapping));
}
EXPORT_SYMBOL(read_cache_folio);

/**
 * mapping_read_folio_gfp - Read into page cache, using specified allocation flags.
 * @mapping:	The address_space for the folio.
 * @index:	The index that the allocated folio will contain.
 * @gfp:	The page allocator flags to use if allocating.
 *
 * This is the same as "read_cache_folio(mapping, index, NULL, NULL)", but with
 * any new memory allocations done using the specified allocation flags.
 *
 * The most likely error from this function is EIO, but ENOMEM is
 * possible and so is EINTR.  If ->read_folio returns another error,
 * that will be returned to the caller.
 *
 * The function expects mapping->invalidate_lock to be already held.
 *
 * Return: Uptodate folio on success, ERR_PTR() on failure.
 */
struct folio *mapping_read_folio_gfp(struct address_space *mapping,
		pgoff_t index, gfp_t gfp)
{
	return do_read_cache_folio(mapping, index, NULL, NULL, gfp);
}
EXPORT_SYMBOL(mapping_read_folio_gfp);

static struct page *do_read_cache_page(struct address_space *mapping,
		pgoff_t index, filler_t *__safec_nullable filler,
		struct file *__safec_nullable file, gfp_t gfp)
{
	struct folio *folio;

	folio = do_read_cache_folio(mapping, index, filler, file, gfp);
	if (IS_ERR(folio))
		return __filemap_err_page(PTR_ERR(folio));
	return folio_file_page(folio, index);
}

struct page *read_cache_page(struct address_space *mapping,
			pgoff_t index, filler_t *__safec_nullable filler,
			struct file *__safec_nullable file)
{
	return do_read_cache_page(mapping, index, filler, file,
			mapping_gfp_mask(mapping));
}
EXPORT_SYMBOL(read_cache_page);

/**
 * read_cache_page_gfp - read into page cache, using specified page allocation flags.
 * @mapping:	the page's address_space
 * @index:	the page index
 * @gfp:	the page allocator flags to use if allocating
 *
 * This is the same as "read_mapping_page(mapping, index, NULL)", but with
 * any new page allocations done using the specified allocation flags.
 *
 * If the page does not get brought uptodate, return -EIO.
 *
 * The function expects mapping->invalidate_lock to be already held.
 *
 * Return: up to date page on success, ERR_PTR() on failure.
 */
struct page *read_cache_page_gfp(struct address_space *mapping,
				pgoff_t index,
				gfp_t gfp)
{
	return do_read_cache_page(mapping, index, NULL, NULL, gfp);
}
EXPORT_SYMBOL(read_cache_page_gfp);

/*
 * Warn about a page cache invalidation failure during a direct I/O write.
 */
static void dio_warn_stale_pagecache(struct file *filp)
{
	errseq_set(__filemap_mapping_wb_err(__filemap_file_mapping(filp)),
		   -EIO);
	__filemap_dio_warn_log(filp);
}

void kiocb_invalidate_post_direct_write(struct kiocb *iocb, size_t count)
{
	struct address_space *mapping = __filemap_ki_mapping(iocb);

	if (mapping->nrpages &&
	    invalidate_inode_pages2_range(mapping,
			iocb->ki_pos >> PAGE_SHIFT,
			(iocb->ki_pos + count - 1) >> PAGE_SHIFT))
		dio_warn_stale_pagecache(__filemap_ki_filp(iocb));
}

ssize_t
generic_file_direct_write(struct kiocb *iocb, struct iov_iter *from)
{
	struct address_space *mapping = __filemap_ki_mapping(iocb);
	size_t write_len = __filemap_iov_iter_count(from);
	ssize_t written;

	/*
	 * If a page can not be invalidated, return 0 to fall back
	 * to buffered write.
	 */
	written = kiocb_invalidate_pages(iocb, write_len);
	if (written) {
		if (written == -EBUSY)
			return 0;
		return written;
	}

	mapping = __filemap_file_mapping(__filemap_ki_filp(iocb));
	if (!__filemap_has_direct_io(mapping))
		return -EINVAL;
#ifdef __SAFE_C__
	written = __filemap_direct_io_kiocb(iocb, from);
#else
	written = __filemap_direct_io(mapping, iocb, from);
#endif

	/*
	 * Finally, try again to invalidate clean pages which might have been
	 * cached by non-direct readahead, or faulted in by get_user_pages()
	 * if the source of the write was an mmap'ed region of the file
	 * we're writing.  Either one is a pretty crazy thing to do,
	 * so we don't support it 100%.  If this invalidation
	 * fails, tough, the write still worked...
	 *
	 * Most of the time we do not need this since dio_complete() will do
	 * the invalidation for us. However there are some file systems that
	 * do not end up with dio_complete() being called, so let's not break
	 * them by removing it completely.
	 *
	 * Noticeable example is a blkdev_direct_IO().
	 *
	 * Skip invalidation for async writes or if mapping has no pages.
	 */
	if (written > 0) {
		struct inode *inode = __filemap_mapping_host(__filemap_file_mapping(__filemap_ki_filp(iocb)));
		loff_t pos = iocb->ki_pos;

		kiocb_invalidate_post_direct_write(iocb, written);
		pos += written;
		write_len -= written;
		inode = __filemap_mapping_host(__filemap_file_mapping(__filemap_ki_filp(iocb)));
		if (pos > __filemap_i_size_read(inode) && !S_ISBLK(inode->i_mode)) {
			__filemap_i_size_write(inode, pos);
			mark_inode_dirty(inode);
		}
		iocb->ki_pos = pos;
	}
	if (written != -EIOCBQUEUED)
		iov_iter_revert(from,
				write_len - __filemap_iov_iter_count(from));
	return written;
}
EXPORT_SYMBOL(generic_file_direct_write);

#ifdef __SAFE_C__
__unsafe static __always_inline struct folio *__safec_nullable
__filemap_write_begin_self(struct kiocb *iocb, loff_t pos, unsigned int len,
			   struct __filemap_write_fsdata *fsdata,
			   int *err)
{
	struct address_space *mapping =
		__filemap_file_mapping(__filemap_ki_filp(iocb));

	return __filemap_write_begin(mapping, iocb, mapping, pos, len, fsdata,
				     err);
}
#endif

ssize_t generic_perform_write(struct kiocb *iocb, struct iov_iter *i)
{
	struct file *file = __filemap_ki_filp(iocb);
	loff_t pos = iocb->ki_pos;
	struct address_space *mapping = __filemap_file_mapping(file);
	size_t chunk = mapping_max_folio_size(mapping);
	long status = 0;
	ssize_t written = 0;
#ifdef __SAFE_C__
	struct __filemap_folio_box we_fbox = { };
#endif

	do {
		struct folio *__single folio;
		size_t offset;		/* Offset into folio */
		size_t bytes;		/* Bytes to write to folio */
		size_t copied;		/* Bytes copied from user */
		struct __filemap_write_fsdata fsdata = {};
		int write_begin_err = 0;

		bytes = __filemap_iov_iter_count(i);
retry:
		offset = pos & (chunk - 1);
		bytes = min(chunk - offset, bytes);
		mapping = __filemap_file_mapping(__filemap_ki_filp(iocb));
		balance_dirty_pages_ratelimited(mapping);

		if (__filemap_fatal_signal_pending()) {
			status = -EINTR;
			break;
		}

		/*
		 * Some filesystems can extend i_size even when nothing was copied.
		 * Prefault writes beyond EOF to catch unreadable source buffers.
		 */
		if (unlikely(pos > __filemap_i_size_read(__filemap_mapping_host(mapping))) &&
		    fault_in_iov_iter_readable(i, bytes) == bytes) {
			status = -EFAULT;
			break;
		}

		if (unlikely(!__filemap_has_write_begin(mapping))) {
			status = -EINVAL;
			break;
		}
		if (unlikely(!__filemap_has_write_end(mapping))) {
			status = -EINVAL;
			break;
		}

#ifdef __SAFE_C__
		folio = __filemap_write_begin_self(iocb, pos, bytes,
						   &fsdata, &write_begin_err);
#else
		folio = __filemap_write_begin(mapping, iocb, mapping, pos,
					      bytes, &fsdata, &write_begin_err);
#endif
		if (unlikely(!folio)) {
			status = write_begin_err < 0 ? write_begin_err : -ENOMEM;
			break;
		}

		offset = offset_in_folio(folio, pos);
		if (bytes > folio_size(folio) - offset)
			bytes = folio_size(folio) - offset;

		mapping = __filemap_file_mapping(__filemap_ki_filp(iocb));
		if (__filemap_mapping_writably_mapped(mapping))
			flush_dcache_folio(folio);

		/*
		 * Faults here on mmap()s can recurse into arbitrary
		 * filesystem code. Lots of locks are held that can
		 * deadlock. Use an atomic copy to avoid deadlocking
		 * in page fault handling.
		 */
		copied = copy_folio_from_iter_atomic(folio, offset, bytes, i);
		flush_dcache_folio(folio);

#ifdef __SAFE_C__
		__filemap_fbox_set(&we_fbox, folio);
		status = __filemap_write_end_iocb_box(iocb, pos, bytes, copied,
						      &we_fbox, &fsdata);
#else
		mapping = __filemap_file_mapping(__filemap_ki_filp(iocb));
		status = __filemap_write_end(mapping, iocb, mapping, pos, bytes,
					     copied, folio, &fsdata);
#endif
		if (unlikely(status != copied)) {
			iov_iter_revert(i, copied - max(status, 0L));
			if (unlikely(status < 0))
				break;
		}
		cond_resched();

		if (unlikely(status == 0)) {
			/*
			 * A short copy made ->write_end() reject the
			 * thing entirely.  Might be memory poisoning
			 * halfway through, might be a race with munmap,
			 * might be severe memory pressure.
			 */
			if (chunk > PAGE_SIZE)
				chunk /= 2;
			if (copied) {
				bytes = copied;
				goto retry;
			}

			/*
			 * 'folio' is now unlocked and faults on it can be
			 * handled. Ensure forward progress by trying to
			 * fault it in now.
			 */
			if (fault_in_iov_iter_readable(i, bytes) == bytes) {
				status = -EFAULT;
				break;
			}
		} else {
			pos += status;
			written += status;
		}
	} while (__filemap_iov_iter_count(i));

	if (!written)
		return status;
	iocb->ki_pos += written;
	return written;
}
EXPORT_SYMBOL(generic_perform_write);

/**
 * __generic_file_write_iter - write data to a file
 * @iocb:	IO state structure (file, offset, etc.)
 * @from:	iov_iter with data to write
 *
 * This function does all the work needed for actually writing data to a
 * file. It does all basic checks, removes SUID from the file, updates
 * modification times and calls proper subroutines depending on whether we
 * do direct IO or a standard buffered write.
 *
 * It expects i_rwsem to be grabbed unless we work on a block device or similar
 * object which does not need locking at all.
 *
 * This function does *not* take care of syncing data in case of O_SYNC write.
 * A caller has to handle it. This is mainly due to the fact that we want to
 * avoid syncing under i_rwsem.
 *
 * Return:
 * * number of bytes written, even for truncated writes
 * * negative error code if no data has been written at all
 */
ssize_t __generic_file_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	struct file *file = __filemap_ki_filp(iocb);
	struct address_space *mapping = __filemap_file_mapping(file);
	struct inode *inode = __filemap_mapping_host(mapping);
	ssize_t ret;

	ret = file_remove_privs(file);
	if (ret)
		return ret;

	ret = file_update_time(file);
	if (ret)
		return ret;

	if (iocb->ki_flags & IOCB_DIRECT) {
		ret = generic_file_direct_write(iocb, from);
		/*
		 * If the write stopped short of completing, fall back to
		 * buffered writes.  Some filesystems do this for writes to
		 * holes, for example.  For DAX files, a buffered write will
		 * not succeed (even if it did, DAX does not handle dirty
		 * page-cache pages correctly).
		 */
		inode = __filemap_mapping_host(__filemap_file_mapping(__filemap_ki_filp(iocb)));
		if (ret < 0 || !__filemap_iov_iter_count(from) || IS_DAX(inode))
			return ret;
		return direct_write_fallback(iocb, from, ret,
				generic_perform_write(iocb, from));
	}

	return generic_perform_write(iocb, from);
}
EXPORT_SYMBOL(__generic_file_write_iter);

/**
 * generic_file_write_iter - write data to a file
 * @iocb:	IO state structure
 * @from:	iov_iter with data to write
 *
 * This is a wrapper around __generic_file_write_iter() to be used by most
 * filesystems. It takes care of syncing the file in case of O_SYNC file
 * and acquires i_rwsem as needed.
 * Return:
 * * negative error code if no data has been written at all of
 *   vfs_fsync_range() failed for a synchronous write
 * * number of bytes written, even for truncated writes
 */
ssize_t generic_file_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	struct file *file = __filemap_ki_filp(iocb);
	struct inode *inode =
		__filemap_mapping_host(__filemap_file_mapping(file));
	ssize_t ret;

	__filemap_inode_lock(inode);
	ret = generic_write_checks(iocb, from);
	if (ret > 0)
		ret = __generic_file_write_iter(iocb, from);
	inode = __filemap_mapping_host(__filemap_file_mapping(__filemap_ki_filp(iocb)));
	__filemap_inode_unlock(inode);

	if (ret > 0)
		ret = __filemap_generic_write_sync(iocb, ret);
	return ret;
}
EXPORT_SYMBOL(generic_file_write_iter);

/**
 * filemap_release_folio() - Release fs-specific metadata on a folio.
 * @folio: The folio which the kernel is trying to free.
 * @gfp: Memory allocation flags (and I/O mode).
 *
 * The address_space is trying to release any data attached to a folio
 * (presumably at folio->private).
 *
 * This will also be called if the private_2 flag is set on a page,
 * indicating that the folio has other metadata associated with it.
 *
 * The @gfp argument specifies whether I/O may be performed to release
 * this page (__GFP_IO), and whether the call may block
 * (__GFP_RECLAIM & __GFP_FS).
 *
 * Return: %true if the release was successful, otherwise %false.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline bool
__filemap_try_release_folio_self(struct folio *folio, gfp_t gfp)
{
	struct address_space *__safec_nullable mapping =
		__filemap_folio_mapping(folio);

	return mapping ? __filemap_try_release_folio_op(mapping, folio, gfp)
		       : try_to_free_buffers(folio);
}
#endif

bool filemap_release_folio(struct folio *folio, gfp_t gfp)
{
	struct address_space *__safec_nullable const mapping =
		__filemap_folio_mapping(folio);

	__filemap_bug_on(!folio_test_locked(folio));
	if (!folio_needs_release(folio))
		return true;
	if (folio_test_writeback(folio))
		return false;

#ifdef __SAFE_C__
	return __filemap_try_release_folio_self(folio, gfp);
#else
	{
		struct address_space *mapping = __filemap_folio_mapping(folio);

		if (mapping)
			return __filemap_try_release_folio_op(mapping, folio, gfp);
	}
	return try_to_free_buffers(folio);
#endif
}
EXPORT_SYMBOL(filemap_release_folio);

/**
 * filemap_invalidate_inode - Invalidate/forcibly write back a range of an inode's pagecache
 * @inode: The inode to flush
 * @flush: Set to write back rather than simply invalidate.
 * @start: First byte to in range.
 * @end: Last byte in range (inclusive), or LLONG_MAX for everything from start
 *       onwards.
 *
 * Invalidate all the folios on an inode that contribute to the specified
 * range, possibly writing them back first.  Whilst the operation is
 * undertaken, the invalidate lock is held to prevent new folios from being
 * installed.
 */
int filemap_invalidate_inode(struct inode *inode, bool flush,
			     loff_t start, loff_t end)
{
	struct address_space *mapping = __filemap_inode_mapping(inode);
	pgoff_t first = start >> PAGE_SHIFT;
	pgoff_t last = end >> PAGE_SHIFT;
	pgoff_t nr = end == LLONG_MAX ? ULONG_MAX : last - first + 1;

	if (!mapping)
		return 0;
	if (!mapping->nrpages || end < start)
		goto out;

	/* Prevent new folios from being added to the inode. */
	__filemap_invalidate_lock(mapping);

	if (!mapping->nrpages)
		goto unlock;

	unmap_mapping_pages(mapping, first, nr, false);

	/* Write back the data if we're asked to. */
	if (flush)
		filemap_fdatawrite_range(mapping, start, end);

	/* Wait for writeback to complete on all folios and discard. */
	invalidate_inode_pages2_range(mapping, start / PAGE_SIZE, end / PAGE_SIZE);

unlock:
	__filemap_invalidate_unlock(mapping);
out:
	return filemap_check_errors(mapping);
}
EXPORT_SYMBOL_GPL(filemap_invalidate_inode);

#ifdef CONFIG_CACHESTAT_SYSCALL
/**
 * filemap_cachestat() - compute the page cache statistics of a mapping
 * @mapping:	The mapping to compute the statistics for.
 * @first_index:	The starting page cache index.
 * @last_index:	The final page index (inclusive).
 * @cs:	the cachestat struct to write the result to.
 *
 * This will query the page cache statistics of a mapping in the
 * page range of [first_index, last_index] (inclusive). The statistics
 * queried include: number of dirty pages, number of pages marked for
 * writeback, and the number of (recently) evicted pages.
 */
static void filemap_cachestat(struct address_space *mapping,
		pgoff_t first_index, pgoff_t last_index, struct cachestat *cs)
{
	XA_STATE(xas, &mapping->i_pages, first_index);
	struct folio *folio;

	/* Flush stats (and potentially sleep) outside the RCU read section. */
	mem_cgroup_flush_stats_ratelimited(NULL);

	rcu_read_lock();
	xas_for_each(&xas, folio, last_index) {
		int order;
		unsigned long nr_pages;
		pgoff_t folio_first_index, folio_last_index;

		/*
		 * Don't deref the folio. It is not pinned, and might
		 * get freed (and reused) underneath us.
		 *
		 * We *could* pin it, but that would be expensive for
		 * what should be a fast and lightweight syscall.
		 *
		 * Instead, derive all information of interest from
		 * the rcu-protected xarray.
		 */

		if (__filemap_xas_retry(&xas, folio))
			continue;

		order = xas_get_order(&xas);
		nr_pages = 1 << order;
		folio_first_index = round_down(xas.xa_index, 1 << order);
		folio_last_index = folio_first_index + nr_pages - 1;

		/* Folios might straddle the range boundaries, only count covered pages */
		if (folio_first_index < first_index)
			nr_pages -= first_index - folio_first_index;

		if (folio_last_index > last_index)
			nr_pages -= folio_last_index - last_index;

		if (__filemap_folio_is_value(folio)) {
			/* page is evicted */
			void *shadow = (void *)folio;
			bool workingset; /* not used */

			cs->nr_evicted += nr_pages;

#ifdef CONFIG_SWAP /* implies CONFIG_MMU */
			if (shmem_mapping(mapping)) {
				/* shmem file - in swap cache */
				swp_entry_t swp = radix_to_swp_entry(folio);

				/* swapin error results in poisoned entry */
				if (!softleaf_is_swap(swp))
					goto resched;

				/*
				 * Getting a swap entry from the shmem
				 * inode means we beat
				 * shmem_unuse(). rcu_read_lock()
				 * ensures swapoff waits for us before
				 * freeing the swapper space. However,
				 * we can race with swapping and
				 * invalidation, so there might not be
				 * a shadow in the swapcache (yet).
				 */
				shadow = swap_cache_get_shadow(swp);
				if (!shadow)
					goto resched;
			}
#endif
			if (workingset_test_recent(shadow, true, &workingset, false))
				cs->nr_recently_evicted += nr_pages;

			goto resched;
		}

		/* page is in cache */
		cs->nr_cache += nr_pages;

		if (xas_get_mark(&xas, PAGECACHE_TAG_DIRTY))
			cs->nr_dirty += nr_pages;

		if (xas_get_mark(&xas, PAGECACHE_TAG_WRITEBACK))
			cs->nr_writeback += nr_pages;

resched:
		if (need_resched()) {
			xas_pause(&xas);
			cond_resched_rcu();
		}
	}
	rcu_read_unlock();
}

/*
 * See mincore: reveal pagecache information only for files
 * that the calling process has write access to, or could (if
 * tried) open for writing.
 */
static inline bool can_do_cachestat(struct file *f)
{
	if (f->f_mode & FMODE_WRITE)
		return true;
	if (file_owner_or_capable(f))
		return true;
	return file_permission(f, MAY_WRITE) == 0;
}

/*
 * The cachestat(2) system call.
 *
 * cachestat() returns the page cache statistics of a file in the
 * bytes range specified by `off` and `len`: number of cached pages,
 * number of dirty pages, number of pages marked for writeback,
 * number of evicted pages, and number of recently evicted pages.
 *
 * An evicted page is a page that is previously in the page cache
 * but has been evicted since. A page is recently evicted if its last
 * eviction was recent enough that its reentry to the cache would
 * indicate that it is actively being used by the system, and that
 * there is memory pressure on the system.
 *
 * `off` and `len` must be non-negative integers. If `len` > 0,
 * the queried range is [`off`, `off` + `len`]. If `len` == 0,
 * we will query in the range from `off` to the end of the file.
 *
 * The `flags` argument is unused for now, but is included for future
 * extensibility. User should pass 0 (i.e no flag specified).
 *
 * Currently, hugetlbfs is not supported.
 *
 * Because the status of a page can change after cachestat() checks it
 * but before it returns to the application, the returned values may
 * contain stale information.
 *
 * return values:
 *  zero        - success
 *  -EFAULT     - cstat or cstat_range points to an illegal address
 *  -EINVAL     - invalid flags
 *  -EBADF      - invalid file descriptor
 *  -EOPNOTSUPP - file descriptor is of a hugetlbfs file
 */
SYSCALL_DEFINE4(cachestat, unsigned int, fd,
		struct cachestat_range __user *, cstat_range,
		struct cachestat __user *, cstat, unsigned int, flags)
{
	CLASS(fd, f)(fd);
	struct address_space *mapping;
	struct cachestat_range csr;
	struct cachestat cs;
	pgoff_t first_index, last_index;

	if (fd_empty(f))
		return -EBADF;

	if (copy_from_user(&csr, cstat_range,
			sizeof(struct cachestat_range)))
		return -EFAULT;

	/* hugetlbfs is not supported */
	if (is_file_hugepages(fd_file(f)))
		return -EOPNOTSUPP;

	if (!can_do_cachestat(fd_file(f)))
		return -EPERM;

	if (flags != 0)
		return -EINVAL;

	first_index = csr.off >> PAGE_SHIFT;
	last_index =
		csr.len == 0 ? ULONG_MAX : (csr.off + csr.len - 1) >> PAGE_SHIFT;
	memset(&cs, 0, sizeof(struct cachestat));
	mapping = __filemap_file_mapping(fd_file(f));
	filemap_cachestat(mapping, first_index, last_index, &cs);

	if (copy_to_user(cstat, &cs, sizeof(struct cachestat)))
		return -EFAULT;

	return 0;
}
#endif /* CONFIG_CACHESTAT_SYSCALL */
