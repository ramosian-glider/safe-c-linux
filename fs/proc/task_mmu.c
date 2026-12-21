// SPDX-License-Identifier: GPL-2.0
#include <linux/pagewalk.h>
#include <linux/mm_inline.h>
#include <linux/hugetlb.h>
#include <linux/huge_mm.h>
#include <linux/mount.h>
#include <linux/ksm.h>
#include <linux/seq_file.h>
#include <linux/highmem.h>
#include <linux/ptrace.h>
#include <linux/slab.h>
#include <linux/pagemap.h>
#include <linux/mempolicy.h>
#include <linux/rmap.h>
#include <linux/swap.h>
#include <linux/sched/mm.h>
#include <linux/leafops.h>
#include <linux/mmu_notifier.h>
#include <linux/page_idle.h>
#include <linux/shmem_fs.h>
#include <linux/uaccess.h>
#include <linux/pkeys.h>
#include <linux/minmax.h>
#include <linux/overflow.h>
#include <linux/buildid.h>

#include <asm/elf.h>
#include <asm/tlb.h>
#include <asm/tlbflush.h>
#include "internal.h"

#define SENTINEL_VMA_END	-1
#define SENTINEL_VMA_GATE	-2

#ifdef __SAFE_C__
__unsafe static inline struct page *__tm_page_next(struct page *page)
{
	return __unsafe_forge_single(struct page *,
		(unsigned long)page + sizeof(*page));
}

__unsafe static inline pte_t *__tm_pte_next(pte_t *pte)
{
	return __unsafe_forge_single(pte_t *,
		(unsigned long)pte + sizeof(*pte));
}

__unsafe static inline pte_t *__tm_pte_prev(pte_t *pte)
{
	return __unsafe_forge_single(pte_t *,
		(unsigned long)pte - sizeof(*pte));
}

__unsafe static inline void __user *_Static __tm_u64_to_user_ptr(u64 addr)
{
	return __unsafe_forge_single(void __user *, u64_to_user_ptr(addr));
}
#else
static inline struct page *__tm_page_next(struct page *page)
{
	return page + 1;
}

static inline pte_t *__tm_pte_next(pte_t *pte)
{
	return pte + 1;
}

static inline pte_t *__tm_pte_prev(pte_t *pte)
{
	return pte - 1;
}

#define __tm_u64_to_user_ptr(addr) u64_to_user_ptr(addr)
#endif

static __always_inline struct mm_struct *__safec_nullable
tm_ctx_mm(const struct proc_maps_locking_ctx *ctx)
{
	__unsafe { return ctx->mm; }
}

static __always_inline void
tm_set_ctx_vma(struct proc_maps_locking_ctx *ctx,
	       struct vm_area_struct *__safec_nullable vma)
{
	__unsafe { ctx->locked_vma = vma; }
}

static __always_inline void
tm_unlock_ctx_vma(struct proc_maps_locking_ctx *ctx)
{
	__unsafe {
		if (ctx->locked_vma) {
			vma_end_read(ctx->locked_vma);
			ctx->locked_vma = NULL;
		}
	}
}

static __always_inline void
tm_reset_lock_ctx(struct proc_maps_locking_ctx *ctx)
{
	__unsafe {
		ctx->locked_vma = NULL;
		ctx->mmap_locked = false;
	}
}

static __always_inline void
tm_reacquire_rcu_iter(struct proc_maps_private *priv)
{
	__unsafe {
		rcu_read_lock();
		vma_iter_set(&priv->iter, priv->lock_ctx.locked_vma->vm_end);
	}
}

__unsafe static __always_inline struct proc_maps_private *
tm_seq_priv(const struct seq_file *m)
{
	return m->private;
}

__unsafe static __always_inline struct proc_maps_private *
tm_file_seq_priv(const struct file *file)
{
	struct seq_file *__single seq = file->private_data;

	return seq->private;
}

__unsafe static __always_inline struct proc_maps_private *__safec_nullable
tm_seq_open_priv(struct file *file, const struct seq_operations *ops, int psize)
{
	return __seq_open_private(file, ops, psize);
}

__unsafe static __always_inline struct mm_struct *__safec_nullable
tm_file_mm(const struct file *file)
{
	return file->private_data;
}

__unsafe static __always_inline void
tm_set_file_mm(struct file *file, struct mm_struct *mm)
{
	file->private_data = mm;
}

__unsafe static __always_inline struct inode *
tm_file_inode(const struct file *file)
{
	return file_inode(file);
}

__unsafe static __always_inline struct task_struct *__safec_nullable
tm_priv_get_task(struct proc_maps_private *priv)
{
	struct task_struct *t = get_proc_task(priv->inode);

	priv->task = t;
	return t;
}

static __always_inline struct task_struct *__safec_nullable
tm_priv_task(const struct proc_maps_private *priv)
{
	__unsafe { return priv->task; }
}

static __always_inline void
tm_priv_put_task(struct proc_maps_private *priv)
{
	__unsafe {
		if (priv->task) {
			put_task_struct(priv->task);
			priv->task = NULL;
		}
	}
}

__unsafe static __always_inline struct proc_maps_private *_Owned __safec_nullable
tm_alloc_maps_priv(void)
{
	return kzalloc_obj(struct proc_maps_private, GFP_KERNEL_ACCOUNT);
}

__unsafe static __always_inline void
tm_free_maps_priv(struct proc_maps_private *_Owned __safec_nullable priv)
{
	kfree(priv);
}

__unsafe static __always_inline void
tm_handoff_maps_priv(struct proc_maps_private *_Owned priv)
{
}

__unsafe static __always_inline void
tm_free_maps_priv_borrow(struct proc_maps_private *priv)
{
	kfree(priv);
}

__unsafe static __always_inline int
tm_single_open_priv(struct file *file, int (*show)(struct seq_file *, void *),
		    struct proc_maps_private *priv)
{
	return single_open(file, show, priv);
}

static __always_inline struct mm_struct *__safec_nullable
tm_proc_mem_open(struct inode *inode, unsigned int mode)
{
	__unsafe { return proc_mem_open(inode, mode); }
}

__unsafe static __always_inline struct task_struct *__safec_nullable
tm_get_proc_task(struct inode *inode)
{
	return get_proc_task(inode);
}

__unsafe static __always_inline bool
tm_vma_is_err(const struct vm_area_struct *__safec_nullable vma)
{
	return IS_ERR(vma);
}

__unsafe static __always_inline long
tm_vma_err(const struct vm_area_struct *__safec_nullable vma)
{
	return PTR_ERR(vma);
}

__unsafe static __always_inline bool
tm_mm_is_err(const struct mm_struct *__safec_nullable mm)
{
	return IS_ERR(mm);
}

__unsafe static __always_inline long
tm_mm_err(const struct mm_struct *__safec_nullable mm)
{
	return PTR_ERR(mm);
}

struct tm_ptl_box {
	spinlock_t *_Unchecked __safec_nullable ptl;
};

__unsafe static __always_inline pte_t *__single __safec_nullable
tm_pte_offset_map_lock(pmd_t *pmd, struct mm_struct *mm, unsigned long addr,
		       struct tm_ptl_box *box)
{
	spinlock_t *__single ptl = NULL;
	pte_t *__single __safec_nullable pte = pte_offset_map_lock(mm, pmd, addr, &ptl);

	if (pte)
		box->ptl = ptl;
	return pte;
}

static __always_inline void
tm_pte_unmap_unlock(pte_t *pte, struct tm_ptl_box *box)
{
	__unsafe { pte_unmap_unlock(pte, box->ptl); }
}

__unsafe static __always_inline struct vm_area_struct *
tm_err_vma(const struct proc_maps_locking_ctx *anchor, long err)
{
	return ERR_PTR(err);
}

__unsafe static __always_inline void *_Static
tm_err_void(long err)
{
	return ERR_PTR(err);
}

static __always_inline void *_Static tm_null_void(void)
{
	__unsafe { return NULL; }
}

__unsafe static __always_inline void *_Static
tm_gate_vma_void(struct mm_struct *mm)
{
	return get_gate_vma(mm);
}

__unsafe static __always_inline void *_Static
tm_vma_to_void(struct vm_area_struct *vma)
{
	return vma;
}

__unsafe static __always_inline struct vm_area_struct *
tm_vma_from_void(void *v)
{
	return v;
}

static __always_inline struct mm_struct *__safec_nullable
tm_vma_mm(const struct vm_area_struct *vma)
{
	__unsafe { return vma->vm_mm; }
}

static __always_inline struct file *__safec_nullable
tm_vma_file(const struct vm_area_struct *vma)
{
	__unsafe { return vma->vm_file; }
}

__unsafe static __always_inline bool
tm_vma_shmem_mapping(const struct vm_area_struct *vma)
{
	return vma->vm_file && shmem_mapping(vma->vm_file->f_mapping);
}

__unsafe static __always_inline const struct path *
tm_vma_user_path(const struct vm_area_struct *vma)
{
	return file_user_path(vma->vm_file);
}

__unsafe static __always_inline struct file *_Owned __safec_nullable
tm_vma_get_file(const struct vm_area_struct *vma)
{
	return vma->vm_file ? get_file(vma->vm_file) : NULL;
}

__unsafe static __always_inline void
tm_put_file(struct file *_Owned __safec_nullable f)
{
	if (f)
		fput(f);
}

__unsafe static __always_inline const struct inode *
tm_vma_user_inode(const struct vm_area_struct *vma)
{
	return file_user_inode(vma->vm_file);
}

__unsafe static __always_inline dev_t tm_inode_sdev(const struct inode *inode)
{
	return inode->i_sb->s_dev;
}

__unsafe static __always_inline unsigned long
tm_vma_kernel_pagesize(struct vm_area_struct *vma)
{
	return vma_kernel_pagesize(vma);
}

static __always_inline unsigned long
tm_vma_mmu_pagesize(struct vm_area_struct *vma)
{
	__unsafe { return vma_mmu_pagesize(vma); }
}

__unsafe static __always_inline void
tm_seq_print_smap_tail(struct seq_file *m, struct vm_area_struct *vma)
{
	seq_printf(m, "THPeligible:    %8u\n",
		   !!thp_vma_allowable_orders(vma, vma->vm_flags, TVA_SMAPS,
					      THP_ORDERS_ALL));

	if (arch_pkeys_enabled())
		seq_printf(m, "ProtectionKey:  %8u\n", vma_pkey(vma));
}

static __always_inline struct mm_struct *__safec_nullable
tm_walk_mm(const struct mm_walk *walk)
{
	__unsafe { return walk->mm; }
}

static __always_inline struct vm_area_struct *__safec_nullable
tm_walk_vma(const struct mm_walk *walk)
{
	__unsafe { return walk->vma; }
}

__unsafe static __always_inline struct mem_size_stats *
tm_walk_mss(const struct mm_walk *walk)
{
	return walk->private;
}

__unsafe static __always_inline struct clear_refs_private *
tm_walk_cp(const struct mm_walk *walk)
{
	return walk->private;
}

__unsafe static __always_inline struct pagemapread *
tm_walk_pm(const struct mm_walk *walk)
{
	return walk->private;
}

__unsafe static __always_inline struct pagemap_scan_private *
tm_walk_ps(const struct mm_walk *walk)
{
	return walk->private;
}

static __always_inline bool
tm_walk_has_pte_hole(const struct mm_walk *walk)
{
	__unsafe { return !!walk->ops->pte_hole; }
}

static __always_inline struct anon_vma_name *__safec_nullable
tm_anon_vma_name(struct vm_area_struct *vma)
{
	__unsafe { return vma->vm_mm ? anon_vma_name(vma) : NULL; }
}

__unsafe static __always_inline const struct path *
tm_file_user_path(struct file *f)
{
	return file_user_path(f);
}

__unsafe static __always_inline const struct inode *
tm_file_user_inode(struct file *f)
{
	return file_user_inode(f);
}

__unsafe static __always_inline void
tm_seq_setwidth(struct seq_file *m, unsigned int width)
{
	seq_setwidth(m, width);
}

static __always_inline void
tm_seq_put_hex_ll0(struct seq_file *m, unsigned long long val)
{
	__unsafe { seq_put_hex_ll(m, NULL, val, 8); }
}

__unsafe static __always_inline void
tm_seq_printf_flag(struct seq_file *m, char c0, char c1)
{
	char flag[3] = { c0, c1, '\0' };

	seq_printf(m, "%s ", flag);
}

__unsafe static __always_inline bool tm_fatal_signal_pending(void)
{
	return fatal_signal_pending(current);
}

__unsafe static __always_inline bool
tm_access_ok_u(unsigned long addr, unsigned long len)
{
#ifdef __SAFE_C__
	return access_ok(__unsafe_forge_single(const void __user *, addr), len);
#else
	return access_ok((const void __user *)addr, len);
#endif
}

static __always_inline unsigned long
tm_copy_from_user_u(void *dst, const void __user *src, unsigned long len)
{
	__unsafe { return copy_from_user(dst, src, len); }
}

__unsafe static __always_inline int
tm_copy_pm_scan_arg(struct pm_scan_arg *arg, unsigned long uarg)
{
#ifdef __SAFE_C__
	if (copy_from_user(arg,
			   __unsafe_forge_single(const void __user *, uarg),
			   sizeof(*arg)))
		return -EFAULT;
#else
	if (copy_from_user(arg, (const void __user *)uarg, sizeof(*arg)))
		return -EFAULT;
#endif
	return 0;
}

__unsafe static __always_inline int
tm_parse_clear_refs_arg(const char __user *ubuf, size_t count, int *itype)
{
	char buffer[PROC_NUMBUF] = {};

#ifdef __SAFE_C__
	if (copy_from_user(buffer,
			   __unsafe_forge_single(const void __user *, ubuf),
			   count))
		return -EFAULT;
	return kstrtoint(__unsafe_forge_null_terminated(const char *,
							strstrip(buffer)),
			 10, itype);
#else
	if (copy_from_user(buffer, ubuf, count))
		return -EFAULT;
	return kstrtoint(strstrip(buffer), 10, itype);
#endif
}

#define SEQ_PUT_DEC(str, val) \
		seq_put_decimal_ull_width(m, str, (val) << (PAGE_SHIFT-10), 8)
void task_mem(struct seq_file *m, struct mm_struct *mm)
{
	unsigned long text, lib, swap, anon, file, shmem;
	unsigned long hiwater_vm, total_vm, hiwater_rss, total_rss;

	anon = get_mm_counter_sum(mm, MM_ANONPAGES);
	file = get_mm_counter_sum(mm, MM_FILEPAGES);
	shmem = get_mm_counter_sum(mm, MM_SHMEMPAGES);

	/*
	 * Note: to minimize their overhead, mm maintains hiwater_vm and
	 * hiwater_rss only when about to *lower* total_vm or rss.  Any
	 * collector of these hiwater stats must therefore get total_vm
	 * and rss too, which will usually be the higher.  Barriers? not
	 * worth the effort, such snapshots can always be inconsistent.
	 */
	hiwater_vm = total_vm = mm->total_vm;
	if (hiwater_vm < mm->hiwater_vm)
		hiwater_vm = mm->hiwater_vm;
	hiwater_rss = total_rss = anon + file + shmem;
	if (hiwater_rss < mm->hiwater_rss)
		hiwater_rss = mm->hiwater_rss;

	/* split executable areas between text and lib */
	text = PAGE_ALIGN(mm->end_code) - (mm->start_code & PAGE_MASK);
	text = min(text, mm->exec_vm << PAGE_SHIFT);
	lib = (mm->exec_vm << PAGE_SHIFT) - text;

	swap = get_mm_counter_sum(mm, MM_SWAPENTS);
	SEQ_PUT_DEC("VmPeak:\t", hiwater_vm);
	SEQ_PUT_DEC(" kB\nVmSize:\t", total_vm);
	SEQ_PUT_DEC(" kB\nVmLck:\t", mm->locked_vm);
	SEQ_PUT_DEC(" kB\nVmPin:\t", atomic64_read(&mm->pinned_vm));
	SEQ_PUT_DEC(" kB\nVmHWM:\t", hiwater_rss);
	SEQ_PUT_DEC(" kB\nVmRSS:\t", total_rss);
	SEQ_PUT_DEC(" kB\nRssAnon:\t", anon);
	SEQ_PUT_DEC(" kB\nRssFile:\t", file);
	SEQ_PUT_DEC(" kB\nRssShmem:\t", shmem);
	SEQ_PUT_DEC(" kB\nVmData:\t", mm->data_vm);
	SEQ_PUT_DEC(" kB\nVmStk:\t", mm->stack_vm);
	seq_put_decimal_ull_width(m,
		    " kB\nVmExe:\t", text >> 10, 8);
	seq_put_decimal_ull_width(m,
		    " kB\nVmLib:\t", lib >> 10, 8);
	seq_put_decimal_ull_width(m,
		    " kB\nVmPTE:\t", mm_pgtables_bytes(mm) >> 10, 8);
	SEQ_PUT_DEC(" kB\nVmSwap:\t", swap);
	seq_puts(m, " kB\n");
	hugetlb_report_usage(m, mm);
}
#undef SEQ_PUT_DEC

unsigned long task_vsize(struct mm_struct *mm)
{
	return PAGE_SIZE * mm->total_vm;
}

unsigned long task_statm(struct mm_struct *mm,
			 unsigned long *shared, unsigned long *text,
			 unsigned long *data, unsigned long *resident)
{
	*shared = get_mm_counter_sum(mm, MM_FILEPAGES) +
			get_mm_counter_sum(mm, MM_SHMEMPAGES);
	*text = (PAGE_ALIGN(mm->end_code) - (mm->start_code & PAGE_MASK))
								>> PAGE_SHIFT;
	*data = mm->data_vm + mm->stack_vm;
	*resident = *shared + get_mm_counter_sum(mm, MM_ANONPAGES);
	return mm->total_vm;
}

#ifdef CONFIG_NUMA
/*
 * Save get_task_policy() for show_numa_map().
 */
static void hold_task_mempolicy(struct proc_maps_private *priv)
{
	struct task_struct *task = priv->task;

	task_lock(task);
	priv->task_mempolicy = get_task_policy(task);
	mpol_get(priv->task_mempolicy);
	task_unlock(task);
}
static void release_task_mempolicy(struct proc_maps_private *priv)
{
	mpol_put(priv->task_mempolicy);
}
#else
static void hold_task_mempolicy(struct proc_maps_private *priv)
{
}
static void release_task_mempolicy(struct proc_maps_private *priv)
{
}
#endif

static void unlock_ctx_mm(struct proc_maps_locking_ctx *lock_ctx)
{
	struct mm_struct *__safec_nullable mm = tm_ctx_mm(lock_ctx);

	if (mm)
		mmap_read_unlock(mm);
	lock_ctx->mmap_locked = false;
}

static void unlock_ctx_vma(struct proc_maps_locking_ctx *lock_ctx)
{
	tm_unlock_ctx_vma(lock_ctx);
}

static void reset_lock_ctx(struct proc_maps_locking_ctx *lock_ctx)
{
	tm_reset_lock_ctx(lock_ctx);
}

static struct vm_area_struct *__safec_nullable get_next_vma(struct proc_maps_private *priv,
							    loff_t last_pos)
{
	struct proc_maps_locking_ctx *lock_ctx = &priv->lock_ctx;
	struct vm_area_struct *__safec_nullable vma;

	if (lock_ctx->mmap_locked)
		return vma_next(&priv->iter);

	unlock_ctx_vma(lock_ctx);
	vma = lock_next_vma(&priv->rvmi, last_pos);
	if (vma && !tm_vma_is_err(vma))
		tm_set_ctx_vma(lock_ctx, vma);

	return vma;
}

static bool fallback_to_mmap_lock(struct proc_maps_private *priv,
		loff_t pos)
{
	struct proc_maps_locking_ctx *lock_ctx = &priv->lock_ctx;
	struct mm_struct *__safec_nullable mm;

	if (lock_ctx->mmap_locked)
		return false;

	rcu_read_unlock();
	mm = tm_ctx_mm(lock_ctx);
	if (mm)
		mmap_read_lock(mm);
	/* Reinitialize the iterator after taking mmap_lock */
	vma_iter_set(&priv->iter, pos);
	lock_ctx->mmap_locked = true;

	return true;
}

#if defined(CONFIG_PROC_PAGE_MONITOR) || defined(CONFIG_NUMA)
static void drop_rcu(struct proc_maps_private *priv)
{
	if (priv->lock_ctx.mmap_locked)
		return;

	rcu_read_unlock();
}

static void reacquire_rcu(struct proc_maps_private *priv)
{
	if (priv->lock_ctx.mmap_locked)
		return;

	tm_reacquire_rcu_iter(priv);
}
#endif

static struct vm_area_struct *__safec_nullable proc_get_vma(struct seq_file *m, loff_t *ppos)
{
	struct proc_maps_private *priv = tm_seq_priv(m);
	struct vm_area_struct *__safec_nullable vma;

retry:
	vma = get_next_vma(priv, *ppos);
	/* EINTR of EAGAIN is possible */
	if (tm_vma_is_err(vma)) {
		long err = tm_vma_err(vma);

		if (err == -EAGAIN && fallback_to_mmap_lock(priv, *ppos))
			goto retry;

		return tm_err_vma(&priv->lock_ctx, err);
	}

	/* Store previous position to be able to restart if needed */
	priv->last_pos = *ppos;
	if (vma) {
		/*
		 * Track the end of the reported vma to ensure position changes
		 * even if previous vma was merged with the next vma and we
		 * found the extended vma with the same vm_start.
		 */
		*ppos = vma->vm_end;
	}

	return vma;
}

static void *m_start(struct seq_file *m, loff_t *ppos)
{
	struct proc_maps_private *priv = tm_seq_priv(m);
	struct vm_area_struct *__safec_nullable vma;
	struct proc_maps_locking_ctx *lock_ctx;
	loff_t last_addr = *ppos;
	struct mm_struct *__safec_nullable mm;

	/* See m_next(). Zero at the start or after lseek. */
	if (last_addr == SENTINEL_VMA_END)
		return tm_null_void();

	if (!tm_priv_get_task(priv))
		return tm_err_void(-ESRCH);

	lock_ctx = &priv->lock_ctx;
	mm = tm_ctx_mm(lock_ctx);
	if (!mm || !mmget_not_zero(mm)) {
		tm_priv_put_task(priv);
		return tm_null_void();
	}

	rcu_read_lock();
	reset_lock_ctx(lock_ctx);
	mm = tm_ctx_mm(lock_ctx);
	if (!mm)
		return tm_null_void();
	/*
	 * Reset current position if last_addr was set before
	 * and it's not a sentinel.
	 */
	if (last_addr > 0)
		*ppos = last_addr = priv->last_pos;
	vma_rcu_iter_init(&priv->rvmi, mm, &priv->iter, (unsigned long)last_addr);
	hold_task_mempolicy(priv);
	/*
	 * If seq_file had to flush its collected data right after m_next() set
	 * position to SENTINEL_VMA_GATE, m_start() will get that sentinel and
	 * should return gate_vma without calling proc_get_vma().
	 */
	lock_ctx = &priv->lock_ctx;
	mm = tm_ctx_mm(lock_ctx);
	if (!mm)
		return tm_null_void();
	if (last_addr == SENTINEL_VMA_GATE)
		return tm_gate_vma_void(mm);

	vma = proc_get_vma(m, ppos);
	if (vma)
		return tm_vma_to_void(vma);

	/* Return gate VMA at the end */
	*ppos = SENTINEL_VMA_GATE;
	priv = tm_seq_priv(m);
	mm = tm_ctx_mm(&priv->lock_ctx);
	return mm ? tm_gate_vma_void(mm) : tm_null_void();
}

static void *m_next(struct seq_file *m, void *v, loff_t *ppos)
{
	struct proc_maps_private *priv = tm_seq_priv(m);
	struct vm_area_struct *__safec_nullable vma;
	struct mm_struct *__safec_nullable mm;

	if (*ppos == SENTINEL_VMA_GATE) {
		*ppos = SENTINEL_VMA_END;
		return tm_null_void();
	}
	vma = proc_get_vma(m, ppos);
	if (vma)
		return tm_vma_to_void(vma);

	/* Return gate VMA at the end */
	*ppos = SENTINEL_VMA_GATE;
	mm = tm_ctx_mm(&priv->lock_ctx);
	return mm ? tm_gate_vma_void(mm) : tm_null_void();
}

static void m_stop(struct seq_file *m, void *v)
{
	struct proc_maps_private *priv = tm_seq_priv(m);
	struct mm_struct *__safec_nullable mm;

	if (!tm_priv_task(priv))
		return;

	release_task_mempolicy(priv);
	if (priv->lock_ctx.mmap_locked) {
		unlock_ctx_mm(&priv->lock_ctx);
	} else {
		unlock_ctx_vma(&priv->lock_ctx);
		rcu_read_unlock();
	}
	mm = tm_ctx_mm(&priv->lock_ctx);
	if (mm)
		mmput(mm);
	tm_priv_put_task(priv);
}

__unsafe static __always_inline int
tm_open_ctx_mm(struct proc_maps_private *priv, struct inode *inode)
{
	struct mm_struct *mm = proc_mem_open(inode, PTRACE_MODE_READ);

	priv->inode = inode;
	priv->lock_ctx.mm = mm;
	if (IS_ERR(mm))
		return PTR_ERR(mm);
	return 0;
}

static int proc_maps_open(struct inode *inode, struct file *file,
			const struct seq_operations *ops, int psize)
{
	struct proc_maps_private *__safec_nullable priv;
	int err;

	priv = tm_seq_open_priv(file, ops, psize);
	if (!priv)
		return -ENOMEM;

	err = tm_open_ctx_mm(priv, inode);
	if (err) {
		seq_release_private(inode, file);
		return err;
	}

	return 0;
}

static int proc_map_release(struct inode *inode, struct file *file)
{
	struct proc_maps_private *priv = tm_file_seq_priv(file);
	struct mm_struct *__safec_nullable mm = tm_ctx_mm(&priv->lock_ctx);

	if (mm)
		mmdrop(mm);

	return seq_release_private(inode, file);
}

static int do_maps_open(struct inode *inode, struct file *file,
			const struct seq_operations *ops)
{
	return proc_maps_open(inode, file, ops,
				sizeof(struct proc_maps_private));
}

struct vma_name_out {
	const struct path *_Unchecked __safec_nullable path;
	const char *__null_terminated _Unchecked __safec_nullable name;
	const char *__null_terminated _Unchecked __safec_nullable name_fmt;
};

static __always_inline char *_Owned __safec_nullable
tm_alloc_name_buf(size_t sz)
{
	return kmalloc(sz, GFP_KERNEL);
}

__unsafe static __always_inline void
tm_free_name_buf(char *_Owned __safec_nullable buf)
{
	kfree(buf);
}

static __always_inline int
tm_format_vma_name(const struct vma_name_out *vn, char *name_buf,
		   size_t name_buf_sz, size_t *name_off, size_t *name_sz)
{
	__unsafe {
		if (vn->path) {
			char *dname = d_path(vn->path, name_buf, name_buf_sz);

			if (IS_ERR(dname))
				return PTR_ERR(dname);
			*name_off = (unsigned long)dname - (unsigned long)name_buf;
			*name_sz = (unsigned long)name_buf + name_buf_sz -
				   (unsigned long)dname;
			return 0;
		}
		*name_off = 0;
		*name_sz = 1 + snprintf(name_buf, name_buf_sz,
					vn->name_fmt ?: "%s", vn->name);
		return 0;
	}
}

__unsafe static __always_inline bool
tm_copy_vma_name_to_user(__u64 addr, const char *__safec_noescape buf,
			 size_t off, size_t sz)
{
#ifdef __SAFE_C__
	return copy_to_user(__tm_u64_to_user_ptr(addr),
			    __unsafe_forge_single(const void *,
						  (unsigned long)buf + off),
			    sz) != 0;
#else
	return copy_to_user(__tm_u64_to_user_ptr(addr), buf + off, sz) != 0;
#endif
}

__unsafe static __always_inline bool
tm_copy_build_id_to_user(__u64 addr, const char *__safec_noescape buf,
			 size_t sz)
{
#ifdef __SAFE_C__
	return copy_to_user(__tm_u64_to_user_ptr(addr),
			    __unsafe_forge_single(const void *, buf),
			    sz) != 0;
#else
	return copy_to_user(__tm_u64_to_user_ptr(addr), buf, sz) != 0;
#endif
}

static __always_inline bool
tm_copy_karg_to_user(void __user *uarg, const struct procmap_query *karg,
		     size_t sz)
{
	__unsafe { return copy_to_user(uarg, karg, sz) != 0; }
}

static __always_inline void
tm_set_anon_vma_name(struct vma_name_out *out, const char *fmt,
		     struct anon_vma_name *anon_name)
{
	__unsafe {
		out->name_fmt = fmt;
		out->name = anon_name->name;
	}
}

__unsafe static __always_inline void
tm_print_vma_name(struct seq_file *m, const struct vma_name_out *vn)
{
	if (vn->path) {
		seq_pad(m, ' ');
		seq_path(m, vn->path, "\n");
	} else if (vn->name_fmt) {
		seq_pad(m, ' ');
		seq_printf(m, vn->name_fmt, vn->name);
	} else if (vn->name) {
		seq_pad(m, ' ');
		seq_puts(m, vn->name);
	}
}

__unsafe static __always_inline bool
tm_set_vma_ops_name(struct vm_area_struct *vma, struct vma_name_out *out)
{
	if (vma->vm_ops && vma->vm_ops->name) {
		out->name = vma->vm_ops->name(vma);
		if (out->name)
			return true;
	}
	return false;
}

static void get_vma_name(struct vm_area_struct *vma, struct vma_name_out *out)
{
	struct anon_vma_name *__safec_nullable anon_name = tm_anon_vma_name(vma);

	out->name = NULL;
	out->path = NULL;
	out->name_fmt = NULL;

	/*
	 * Print the dentry name for named mappings, and a
	 * special [heap] marker for the heap:
	 */
	if (vma->vm_file) {
		/*
		 * If user named this anon shared memory via
		 * prctl(PR_SET_VMA ..., use the provided name.
		 */
		if (anon_name)
			tm_set_anon_vma_name(out, "[anon_shmem:%s]", anon_name);
		else
			out->path = tm_vma_user_path(vma);
		return;
	}

	if (tm_set_vma_ops_name(vma, out))
		return;

	out->name = arch_vma_name(vma);
	if (out->name)
		return;

	if (!tm_vma_mm(vma)) {
		out->name = "[vdso]";
		return;
	}

	if (vma_is_initial_heap(vma)) {
		out->name = "[heap]";
		return;
	}

	if (vma_is_initial_stack(vma)) {
		out->name = "[stack]";
		return;
	}

	anon_name = tm_anon_vma_name(vma);
	if (anon_name) {
		tm_set_anon_vma_name(out, "[anon:%s]", anon_name);
		return;
	}
}

static void show_vma_header_prefix(struct seq_file *m,
				   unsigned long start, unsigned long end,
				   vm_flags_t flags, unsigned long long pgoff,
				   dev_t dev, u64 ino)
{
	tm_seq_setwidth(m, 25 + sizeof(void *) * 6 - 1);
	tm_seq_put_hex_ll0(m, start);
	seq_put_hex_ll(m, "-", end, 8);
	seq_putc(m, ' ');
	seq_putc(m, flags & VM_READ ? 'r' : '-');
	seq_putc(m, flags & VM_WRITE ? 'w' : '-');
	seq_putc(m, flags & VM_EXEC ? 'x' : '-');
	seq_putc(m, flags & VM_MAYSHARE ? 's' : 'p');
	seq_put_hex_ll(m, " ", pgoff, 8);
	seq_put_hex_ll(m, " ", MAJOR(dev), 2);
	seq_put_hex_ll(m, ":", MINOR(dev), 2);
	seq_put_decimal_ull(m, " ", ino);
	seq_putc(m, ' ');
}

static void
show_map_vma(struct seq_file *m, struct vm_area_struct *vma)
{
	struct vma_name_out vma_name;
	vm_flags_t flags = vma->vm_flags;
	u64 ino = 0;
	unsigned long long pgoff = 0;
	unsigned long start, end;
	dev_t dev = 0;

	if (vma->vm_file) {
		const struct inode *inode = tm_vma_user_inode(vma);

		dev = tm_inode_sdev(inode);
		ino = inode->i_ino;
		pgoff = ((loff_t)vma->vm_pgoff) << PAGE_SHIFT;
	}

	start = vma->vm_start;
	end = vma->vm_end;
	show_vma_header_prefix(m, start, end, flags, pgoff, dev, ino);

	get_vma_name(vma, &vma_name);
	tm_print_vma_name(m, &vma_name);
	seq_putc(m, '\n');
}

static int show_map(struct seq_file *m, void *v)
{
	show_map_vma(m, tm_vma_from_void(v));
	return 0;
}

static const struct seq_operations proc_pid_maps_op = {
	.start	= m_start,
	.next	= m_next,
	.stop	= m_stop,
	.show	= show_map
};

static int pid_maps_open(struct inode *inode, struct file *file)
{
	return do_maps_open(inode, file, &proc_pid_maps_op);
}

#define PROCMAP_QUERY_VMA_FLAGS (				\
		PROCMAP_QUERY_VMA_READABLE |			\
		PROCMAP_QUERY_VMA_WRITABLE |			\
		PROCMAP_QUERY_VMA_EXECUTABLE |			\
		PROCMAP_QUERY_VMA_SHARED			\
)

#define PROCMAP_QUERY_VALID_FLAGS_MASK (			\
		PROCMAP_QUERY_COVERING_OR_NEXT_VMA |		\
		PROCMAP_QUERY_FILE_BACKED_VMA |			\
		PROCMAP_QUERY_VMA_FLAGS				\
)

__unsafe static __always_inline struct vm_area_struct *__safec_nullable
tm_lock_next_vma(struct proc_maps_locking_ctx *lock_ctx, unsigned long addr)
{
	struct mm_struct *__safec_nullable mm = lock_ctx->mm;
	struct vma_iterator vmi;
	struct vma_rcu_iter rvmi;
	struct vm_area_struct *__safec_nullable vma;

	if (!mm)
		return ERR_PTR(-ESRCH);

	rcu_read_lock();
	vma_rcu_iter_init(&rvmi, mm, &vmi, addr);
	vma = lock_next_vma(&rvmi, addr);
	rcu_read_unlock();

	if (!vma)
		return NULL;
	if (!IS_ERR(vma)) {
		lock_ctx->locked_vma = vma;
		return vma;
	}
	if (PTR_ERR(vma) == -EAGAIN) {
		/* Fallback to mmap_lock on vma->vm_refcnt overflow */
		mmap_read_lock(mm);
		vma = find_vma(mm, addr);
		lock_ctx->mmap_locked = true;
	}
	return vma;
}

static struct vm_area_struct *__safec_nullable query_vma_find_by_addr(struct proc_maps_locking_ctx *lock_ctx,
								      unsigned long addr)
{
	struct mm_struct *__safec_nullable mm = tm_ctx_mm(lock_ctx);

	if (!mm)
		return tm_err_vma(lock_ctx, -ESRCH);

	if (lock_ctx->mmap_locked)
		return find_vma(mm, addr);

	/* Unlock previously locked VMA and find the next one under RCU */
	unlock_ctx_vma(lock_ctx);
	return tm_lock_next_vma(lock_ctx, addr);
}

static struct vm_area_struct *query_matching_vma(struct proc_maps_locking_ctx *lock_ctx,
						 unsigned long addr, u32 flags)
{
	struct vm_area_struct *__safec_nullable vma;

next_vma:
	vma = query_vma_find_by_addr(lock_ctx, addr);
	if (!vma)
		goto no_vma;

	if (tm_vma_is_err(vma))
		return vma;

	/* user requested only file-backed VMA, keep iterating */
	if ((flags & PROCMAP_QUERY_FILE_BACKED_VMA) && !vma->vm_file)
		goto skip_vma;

	/* VMA permissions should satisfy query flags */
	if (flags & PROCMAP_QUERY_VMA_FLAGS) {
		u32 perm = 0;

		if (flags & PROCMAP_QUERY_VMA_READABLE)
			perm |= VM_READ;
		if (flags & PROCMAP_QUERY_VMA_WRITABLE)
			perm |= VM_WRITE;
		if (flags & PROCMAP_QUERY_VMA_EXECUTABLE)
			perm |= VM_EXEC;
		if (flags & PROCMAP_QUERY_VMA_SHARED)
			perm |= VM_MAYSHARE;

		if ((vma->vm_flags & perm) != perm)
			goto skip_vma;
	}

	/* found covering VMA or user is OK with the matching next VMA */
	if ((flags & PROCMAP_QUERY_COVERING_OR_NEXT_VMA) || vma->vm_start <= addr)
		return vma;

skip_vma:
	/*
	 * If the user needs closest matching VMA, keep iterating.
	 */
	addr = vma->vm_end;
	if (flags & PROCMAP_QUERY_COVERING_OR_NEXT_VMA)
		goto next_vma;

no_vma:
	return tm_err_vma(lock_ctx, -ENOENT);
}

static int do_procmap_query(struct mm_struct *mm, void __user *uarg)
{
	struct proc_maps_locking_ctx lock_ctx = { .mm = mm };
	struct procmap_query karg;
	struct vm_area_struct *vma;
	struct file *_Owned __safec_nullable vm_file = NULL;
	char build_id_buf[BUILD_ID_SIZE_MAX];
	char *_Owned __safec_nullable name_buf = NULL;
	size_t name_off = 0;
	bool has_name = false;
	__u64 usize;
	int err;

	if (tm_copy_from_user_u(&usize, uarg, sizeof(usize)))
		return -EFAULT;
	/* argument struct can never be that large, reject abuse */
	if (usize > PAGE_SIZE)
		return -E2BIG;
	/* argument struct should have at least query_flags and query_addr fields */
	if (usize < offsetofend(struct procmap_query, query_addr))
		return -EINVAL;
	err = copy_struct_from_user(&karg, sizeof(karg), uarg, usize);
	if (err)
		return err;

	/* reject unknown flags */
	if (karg.query_flags & ~PROCMAP_QUERY_VALID_FLAGS_MASK)
		return -EINVAL;
	/* either both buffer address and size are set, or both should be zero */
	if (!!karg.vma_name_size != !!karg.vma_name_addr)
		return -EINVAL;
	if (!!karg.build_id_size != !!karg.build_id_addr)
		return -EINVAL;

	if (!mm || !mmget_not_zero(mm))
		return -ESRCH;

	reset_lock_ctx(&lock_ctx);
	vma = query_matching_vma(&lock_ctx, karg.query_addr, karg.query_flags);
	if (tm_vma_is_err(vma)) {
		err = tm_vma_err(vma);
		goto out;
	}

	karg.vma_start = vma->vm_start;
	karg.vma_end = vma->vm_end;

	karg.vma_flags = 0;
	if (vma->vm_flags & VM_READ)
		karg.vma_flags |= PROCMAP_QUERY_VMA_READABLE;
	if (vma->vm_flags & VM_WRITE)
		karg.vma_flags |= PROCMAP_QUERY_VMA_WRITABLE;
	if (vma->vm_flags & VM_EXEC)
		karg.vma_flags |= PROCMAP_QUERY_VMA_EXECUTABLE;
	if (vma->vm_flags & VM_MAYSHARE)
		karg.vma_flags |= PROCMAP_QUERY_VMA_SHARED;

	karg.vma_page_size = tm_vma_kernel_pagesize(vma);

	if (vma->vm_file) {
		const struct inode *inode = tm_vma_user_inode(vma);
		dev_t sdev = tm_inode_sdev(inode);

		karg.vma_offset = ((__u64)vma->vm_pgoff) << PAGE_SHIFT;
		karg.dev_major = MAJOR(sdev);
		karg.dev_minor = MINOR(sdev);
		karg.inode = inode->i_ino;
	} else {
		karg.vma_offset = 0;
		karg.dev_major = 0;
		karg.dev_minor = 0;
		karg.inode = 0;
	}

	if (karg.vma_name_size) {
		size_t name_buf_sz = min_t(size_t, PATH_MAX, karg.vma_name_size);
		struct vma_name_out vma_name;
		size_t name_sz = 0;

		get_vma_name(vma, &vma_name);

		if (vma_name.path || vma_name.name_fmt || vma_name.name) {
			name_buf = tm_alloc_name_buf(name_buf_sz);
			if (!name_buf) {
				err = -ENOMEM;
				goto out;
			}
			err = tm_format_vma_name(&vma_name, name_buf,
						 name_buf_sz, &name_off,
						 &name_sz);
			if (err)
				goto out;
			has_name = true;
		}
		if (name_sz > name_buf_sz) {
			err = -ENAMETOOLONG;
			goto out;
		}
		karg.vma_name_size = name_sz;
	}

	if (karg.build_id_size)
		vm_file = tm_vma_get_file(vma);

	/* unlock vma or mmap_lock, and put mm_struct before copying data to user */
	if (lock_ctx.mmap_locked)
		unlock_ctx_mm(&lock_ctx);
	else
		unlock_ctx_vma(&lock_ctx);
	mmput(mm);

	if (karg.build_id_size) {
		__u32 build_id_sz = 0;

		if (vm_file)
			err = build_id_parse_file(vm_file, build_id_buf, &build_id_sz);
		else
			err = -ENOENT;
		if (err) {
			karg.build_id_size = 0;
		} else {
			if (karg.build_id_size < build_id_sz) {
				err = -ENAMETOOLONG;
				goto out_file;
			}
			karg.build_id_size = build_id_sz;
		}
	}

	tm_put_file(vm_file);

	if (karg.vma_name_size && has_name && name_buf &&
	    tm_copy_vma_name_to_user(karg.vma_name_addr, name_buf, name_off,
				     karg.vma_name_size)) {
		tm_free_name_buf(name_buf);
		return -EFAULT;
	}
	tm_free_name_buf(name_buf);

	if (karg.build_id_size &&
	    tm_copy_build_id_to_user(karg.build_id_addr, build_id_buf,
				     karg.build_id_size))
		return -EFAULT;

	if (tm_copy_karg_to_user(uarg, &karg, min_t(size_t, sizeof(karg), usize)))
		return -EFAULT;

	return 0;

out:
	if (lock_ctx.mmap_locked)
		unlock_ctx_mm(&lock_ctx);
	else
		unlock_ctx_vma(&lock_ctx);
	mmput(mm);
out_file:
	tm_put_file(vm_file);
	tm_free_name_buf(name_buf);
	return err;
}

static long procfs_procmap_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct proc_maps_private *priv = tm_file_seq_priv(file);
	struct mm_struct *__safec_nullable mm = tm_ctx_mm(&priv->lock_ctx);

	switch (cmd) {
	case PROCMAP_QUERY:
		if (!mm)
			return -ESRCH;
		/* priv->lock_ctx.mm is set during file open operation */
		return do_procmap_query(mm, __tm_u64_to_user_ptr(arg));
	default:
		return -ENOIOCTLCMD;
	}
}

const struct file_operations proc_pid_maps_operations = {
	.open		= pid_maps_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= proc_map_release,
	.unlocked_ioctl = procfs_procmap_ioctl,
	.compat_ioctl	= compat_ptr_ioctl,
};

/*
 * Proportional Set Size(PSS): my share of RSS.
 *
 * PSS of a process is the count of pages it has in memory, where each
 * page is divided by the number of processes sharing it.  So if a
 * process has 1000 pages all to itself, and 1000 shared with one other
 * process, its PSS will be 1500.
 *
 * To keep (accumulated) division errors low, we adopt a 64bit
 * fixed-point pss counter to minimize division errors. So (pss >>
 * PSS_SHIFT) would be the real byte count.
 *
 * A shift of 12 before division means (assuming 4K page size):
 * 	- 1M 3-user-pages add up to 8KB errors;
 * 	- supports mapcount up to 2^24, or 16M;
 * 	- supports PSS up to 2^52 bytes, or 4PB.
 */
#define PSS_SHIFT 12

#ifdef CONFIG_PROC_PAGE_MONITOR
struct mem_size_stats {
	unsigned long resident;
	unsigned long shared_clean;
	unsigned long shared_dirty;
	unsigned long private_clean;
	unsigned long private_dirty;
	unsigned long referenced;
	unsigned long anonymous;
	unsigned long lazyfree;
	unsigned long anonymous_thp;
	unsigned long shmem_thp;
	unsigned long file_thp;
	unsigned long swap;
	unsigned long shared_hugetlb;
	unsigned long private_hugetlb;
	unsigned long ksm;
	u64 pss;
	u64 pss_anon;
	u64 pss_file;
	u64 pss_shmem;
	u64 pss_dirty;
	u64 pss_locked;
	u64 swap_pss;
};

static void smaps_page_accumulate(struct mem_size_stats *mss,
		struct folio *folio, unsigned long size, unsigned long pss,
		bool dirty, bool locked, bool private)
{
	mss->pss += pss;

	if (folio_test_anon(folio))
		mss->pss_anon += pss;
	else if (folio_test_swapbacked(folio))
		mss->pss_shmem += pss;
	else
		mss->pss_file += pss;

	if (locked)
		mss->pss_locked += pss;

	if (dirty || folio_test_dirty(folio)) {
		mss->pss_dirty += pss;
		if (private)
			mss->private_dirty += size;
		else
			mss->shared_dirty += size;
	} else {
		if (private)
			mss->private_clean += size;
		else
			mss->shared_clean += size;
	}
}

static void smaps_account(struct mem_size_stats *mss, struct page *page,
		bool compound, bool young, bool dirty, bool locked,
		bool present)
{
	struct folio *folio = page_folio(page);
	int i, nr = compound ? compound_nr(page) : 1;
	unsigned long size = nr * PAGE_SIZE;
	bool exclusive;
	int mapcount;

	/*
	 * First accumulate quantities that depend only on |size| and the type
	 * of the compound page.
	 */
	if (folio_test_anon(folio)) {
		mss->anonymous += size;
		if (!folio_test_swapbacked(folio) && !dirty &&
		    !folio_test_dirty(folio))
			mss->lazyfree += size;
	}

	if (folio_test_ksm(folio))
		mss->ksm += size;

	mss->resident += size;
	/* Accumulate the size in pages that have been accessed. */
	if (young || folio_test_young(folio) || folio_test_referenced(folio))
		mss->referenced += size;

	/*
	 * Then accumulate quantities that may depend on sharing, or that may
	 * differ page-by-page.
	 *
	 * refcount == 1 for present entries guarantees that the folio is mapped
	 * exactly once. For large folios this implies that exactly one
	 * PTE/PMD/... maps (a part of) this folio.
	 *
	 * Treat all non-present entries (where relying on the mapcount and
	 * refcount doesn't make sense) as "maybe shared, but not sure how
	 * often". We treat device private entries as being fake-present.
	 *
	 * Note that it would not be safe to read the mapcount especially for
	 * pages referenced by migration entries, even with the PTL held.
	 */
	if (folio_ref_count(folio) == 1 || !present) {
		smaps_page_accumulate(mss, folio, size, size << PSS_SHIFT,
				      dirty, locked, present);
		return;
	}

	if (IS_ENABLED(CONFIG_NO_PAGE_MAPCOUNT)) {
		mapcount = folio_average_page_mapcount(folio);
		exclusive = !folio_maybe_mapped_shared(folio);
	}

	/*
	 * We obtain a snapshot of the mapcount. Without holding the folio lock
	 * this snapshot can be slightly wrong as we cannot always read the
	 * mapcount atomically.
	 */
	for (i = 0; i < nr; i++) {
		unsigned long pss = PAGE_SIZE << PSS_SHIFT;

		if (IS_ENABLED(CONFIG_PAGE_MAPCOUNT)) {
			mapcount = folio_precise_page_mapcount(folio, page);
			exclusive = mapcount < 2;
		}

		if (mapcount >= 2)
			pss /= mapcount;
		smaps_page_accumulate(mss, folio, PAGE_SIZE, pss,
				dirty, locked, exclusive);
		page = __tm_page_next(page);
	}
}

__unsafe static __always_inline void
tm_smaps_account_present(struct mm_walk *walk, unsigned long addr,
			 pte_t ptent, bool locked)
{
	struct vm_area_struct *__safec_nullable vma = walk->vma;
	struct page *__safec_nullable page;

	if (!vma)
		return;
	page = vm_normal_page(vma, addr, ptent);
	if (!page)
		return;
	smaps_account(walk->private, page, false, pte_young(ptent),
		      pte_dirty(ptent), locked, true);
}

__unsafe static __always_inline void
tm_smaps_account_walk(struct mm_walk *walk, const struct page *page,
		      bool young, bool dirty, bool locked, bool present)
{
	smaps_account(walk->private, (struct page *)page, false, young, dirty,
		      locked, present);
}

#ifdef CONFIG_SHMEM
__unsafe static __always_inline unsigned long
tm_shmem_partial_swap_usage(struct vm_area_struct *vma,
			    unsigned long addr, unsigned long end)
{
	if (!vma->vm_file)
		return 0;
	return shmem_partial_swap_usage(vma->vm_file->f_mapping,
					linear_page_index(vma, addr),
					linear_page_index(vma, end));
}

static int smaps_pte_hole(unsigned long addr, unsigned long end,
			  __always_unused int depth, struct mm_walk *walk)
{
	struct vm_area_struct *__safec_nullable vma = tm_walk_vma(walk);
	unsigned long swap;

	if (vma) {
		swap = tm_shmem_partial_swap_usage(vma, addr, end);
		tm_walk_mss(walk)->swap += swap;
	}

	return 0;
}
#else
#define smaps_pte_hole		NULL
#endif /* CONFIG_SHMEM */

static void smaps_pte_hole_lookup(unsigned long addr, struct mm_walk *walk)
{
#ifdef CONFIG_SHMEM
	if (tm_walk_has_pte_hole(walk)) {
		/* depth is not used */
		smaps_pte_hole(addr, addr + PAGE_SIZE, 0, walk);
	}
#endif
}

static void smaps_pte_entry(pte_t ptent, unsigned long addr,
		struct mm_walk *walk)
{
	struct vm_area_struct *__safec_nullable vma = tm_walk_vma(walk);
	bool locked;
	struct page *__safec_nullable page = NULL;
	bool present = false, young = false, dirty = false;

	if (!vma)
		return;
	locked = !!(vma->vm_flags & VM_LOCKED);

	if (pte_present(ptent)) {
		tm_smaps_account_present(walk, addr, ptent, locked);
		return;
	} else if (pte_none(ptent)) {
		smaps_pte_hole_lookup(addr, walk);
		return;
	} else {
		const softleaf_t entry = softleaf_from_pte(ptent);

		if (softleaf_is_swap(entry)) {
			struct mem_size_stats *mss = tm_walk_mss(walk);
			int mapcount;

			mss->swap += PAGE_SIZE;
			mapcount = swp_swapcount(entry);
			if (mapcount >= 2) {
				u64 pss_delta = (u64)PAGE_SIZE << PSS_SHIFT;

				do_div(pss_delta, mapcount);
				mss->swap_pss += pss_delta;
			} else {
				mss->swap_pss += (u64)PAGE_SIZE << PSS_SHIFT;
			}
		} else if (softleaf_has_pfn(entry)) {
			if (softleaf_is_device_private(entry))
				present = true;
			page = softleaf_to_page(entry);
		}
	}

	if (!page)
		return;

	tm_smaps_account_walk(walk, page, young, dirty, locked, present);
}

#ifdef CONFIG_TRANSPARENT_HUGEPAGE
static void smaps_pmd_entry(pmd_t *pmd, unsigned long addr,
		struct mm_walk *walk)
{
	struct mem_size_stats *mss = walk->private;
	struct vm_area_struct *vma = walk->vma;
	bool locked = !!(vma->vm_flags & VM_LOCKED);
	struct page *page = NULL;
	bool present = false;
	struct folio *folio;

	if (pmd_none(*pmd))
		return;
	if (pmd_present(*pmd)) {
		page = vm_normal_page_pmd(vma, addr, *pmd);
		present = true;
	} else if (unlikely(thp_migration_supported())) {
		const softleaf_t entry = softleaf_from_pmd(*pmd);

		if (softleaf_has_pfn(entry))
			page = softleaf_to_page(entry);
	}
	if (IS_ERR_OR_NULL(page))
		return;
	folio = page_folio(page);
	if (folio_test_anon(folio))
		mss->anonymous_thp += HPAGE_PMD_SIZE;
	else if (folio_test_swapbacked(folio))
		mss->shmem_thp += HPAGE_PMD_SIZE;
	else if (folio_is_zone_device(folio))
		/* pass */;
	else
		mss->file_thp += HPAGE_PMD_SIZE;

	smaps_account(mss, page, true, pmd_young(*pmd), pmd_dirty(*pmd),
		      locked, present);
}
#else
static void smaps_pmd_entry(pmd_t *pmd, unsigned long addr,
		struct mm_walk *walk)
{
}
#endif

static int smaps_pte_range(pmd_t *pmd, unsigned long addr, unsigned long end,
			   struct mm_walk *walk)
{
	struct vm_area_struct *__safec_nullable vma = tm_walk_vma(walk);
	struct mm_struct *__safec_nullable mm;
	pte_t *__single __safec_nullable opt_pte;
	pte_t *__single pte;
	spinlock_t *__single thp_ptl;
	struct tm_ptl_box ptl_box = {};

	if (!vma)
		return 0;
	thp_ptl = pmd_trans_huge_lock(pmd, vma);
	if (thp_ptl) {
		smaps_pmd_entry(pmd, addr, walk);
		spin_unlock(thp_ptl);
		goto out;
	}

	mm = tm_vma_mm(vma);
	if (!mm)
		return 0;
	opt_pte = tm_pte_offset_map_lock(pmd, mm, addr, &ptl_box);
	if (!opt_pte || !ptl_box.ptl) {
		walk->action = ACTION_AGAIN;
		return 0;
	}
	pte = opt_pte;
	for (; addr != end; addr += PAGE_SIZE) {
		smaps_pte_entry(ptep_get(pte), addr, walk);
		pte = __tm_pte_next(pte);
	}
	tm_pte_unmap_unlock(__tm_pte_prev(pte), &ptl_box);
out:
	cond_resched();
	return 0;
}

static void show_smap_vma_flags(struct seq_file *m, struct vm_area_struct *vma)
{
	/*
	 * Don't forget to update Documentation/ on changes.
	 *
	 * The length of the second argument of mnemonics[]
	 * needs to be 3 instead of previously set 2
	 * (i.e. from [BITS_PER_LONG][2] to [BITS_PER_LONG][3])
	 * to avoid spurious
	 * -Werror=unterminated-string-initialization warning
	 *  with GCC 15
	 */
	static const char mnemonics[BITS_PER_LONG][3] = {
		/*
		 * In case if we meet a flag we don't know about.
		 */
		[0 ... (BITS_PER_LONG-1)] = "??",

		[ilog2(VM_READ)]	= "rd",
		[ilog2(VM_WRITE)]	= "wr",
		[ilog2(VM_EXEC)]	= "ex",
		[ilog2(VM_SHARED)]	= "sh",
		[ilog2(VM_MAYREAD)]	= "mr",
		[ilog2(VM_MAYWRITE)]	= "mw",
		[ilog2(VM_MAYEXEC)]	= "me",
		[ilog2(VM_MAYSHARE)]	= "ms",
		[ilog2(VM_GROWSDOWN)]	= "gd",
		[ilog2(VM_PFNMAP)]	= "pf",
		[ilog2(VM_MAYBE_GUARD)]	= "gu",
		[ilog2(VM_LOCKED)]	= "lo",
		[ilog2(VM_IO)]		= "io",
		[ilog2(VM_SEQ_READ)]	= "sr",
		[ilog2(VM_RAND_READ)]	= "rr",
		[ilog2(VM_DONTCOPY)]	= "dc",
		[ilog2(VM_DONTEXPAND)]	= "de",
		[ilog2(VM_LOCKONFAULT)]	= "lf",
		[ilog2(VM_ACCOUNT)]	= "ac",
		[ilog2(VM_NORESERVE)]	= "nr",
		[ilog2(VM_HUGETLB)]	= "ht",
		[ilog2(VM_SYNC)]	= "sf",
		[ilog2(VM_ARCH_1)]	= "ar",
		[ilog2(VM_WIPEONFORK)]	= "wf",
		[ilog2(VM_DONTDUMP)]	= "dd",
#ifdef CONFIG_ARM64_BTI
		[ilog2(VM_ARM64_BTI)]	= "bt",
#endif
#ifdef CONFIG_MEM_SOFT_DIRTY
		[ilog2(VM_SOFTDIRTY)]	= "sd",
#endif
		[ilog2(VM_MIXEDMAP)]	= "mm",
		[ilog2(VM_HUGEPAGE)]	= "hg",
		[ilog2(VM_NOHUGEPAGE)]	= "nh",
		[ilog2(VM_MERGEABLE)]	= "mg",
		[ilog2(VM_UFFD_MISSING)]= "um",
		[ilog2(VM_UFFD_WP)]	= "uw",
#ifdef CONFIG_ARM64_MTE
		[ilog2(VM_MTE)]		= "mt",
		[ilog2(VM_MTE_ALLOWED)]	= "",
#endif
#ifdef CONFIG_ARCH_HAS_PKEYS
		/* These come out via ProtectionKey: */
		[ilog2(VM_PKEY_BIT0)]	= "",
		[ilog2(VM_PKEY_BIT1)]	= "",
		[ilog2(VM_PKEY_BIT2)]	= "",
#if CONFIG_ARCH_PKEY_BITS > 3
		[ilog2(VM_PKEY_BIT3)]	= "",
#endif
#if CONFIG_ARCH_PKEY_BITS > 4
		[ilog2(VM_PKEY_BIT4)]	= "",
#endif
#endif /* CONFIG_ARCH_HAS_PKEYS */
#ifdef CONFIG_HAVE_ARCH_USERFAULTFD_MINOR
		[ilog2(VM_UFFD_MINOR)]	= "ui",
#endif /* CONFIG_HAVE_ARCH_USERFAULTFD_MINOR */
#ifdef CONFIG_USERFAULTFD_RWP
		[ilog2(VM_UFFD_RWP)]	= "ur",
#endif
#ifdef CONFIG_ARCH_HAS_USER_SHADOW_STACK
		[ilog2(VM_SHADOW_STACK)] = "ss",
#endif
#if defined(CONFIG_64BIT) || defined(CONFIG_PPC32)
		[ilog2(VM_DROPPABLE)] = "dp",
#endif
#ifdef CONFIG_64BIT
		[ilog2(VM_SEALED)] = "sl",
#endif
	};
	size_t i;

	seq_puts(m, "VmFlags: ");
	for (i = 0; i < BITS_PER_LONG; i++) {
		if (!mnemonics[i][0])
			continue;
		if (vma->vm_flags & (1UL << i))
			tm_seq_printf_flag(m, mnemonics[i][0], mnemonics[i][1]);
	}
	seq_putc(m, '\n');
}

#ifdef CONFIG_HUGETLB_PAGE
static int smaps_hugetlb_range(pte_t *pte, unsigned long hmask,
				 unsigned long addr, unsigned long end,
				 struct mm_walk *walk)
{
	struct mem_size_stats *mss = walk->private;
	struct vm_area_struct *vma = walk->vma;
	struct folio *folio = NULL;
	bool present = false;
	spinlock_t *ptl;
	pte_t ptent;

	ptl = huge_pte_lock(hstate_vma(vma), walk->mm, pte);
	ptent = huge_ptep_get(walk->mm, addr, pte);
	if (pte_present(ptent)) {
		folio = page_folio(pte_page(ptent));
		present = true;
	} else {
		const softleaf_t entry = softleaf_from_pte(ptent);

		if (softleaf_has_pfn(entry))
			folio = softleaf_to_folio(entry);
	}

	if (folio) {
		/* We treat non-present entries as "maybe shared". */
		if (!present || folio_maybe_mapped_shared(folio) ||
		    hugetlb_pmd_shared(pte))
			mss->shared_hugetlb += huge_page_size(hstate_vma(vma));
		else
			mss->private_hugetlb += huge_page_size(hstate_vma(vma));
	}
	spin_unlock(ptl);
	return 0;
}
#else
#define smaps_hugetlb_range	NULL
#endif /* HUGETLB_PAGE */

static const struct mm_walk_ops smaps_walk_ops = {
	.pmd_entry		= smaps_pte_range,
	.hugetlb_entry		= smaps_hugetlb_range,
	.walk_lock		= PGWALK_RDLOCK,
};

static const struct mm_walk_ops smaps_shmem_walk_ops = {
	.pmd_entry		= smaps_pte_range,
	.hugetlb_entry		= smaps_hugetlb_range,
	.pte_hole		= smaps_pte_hole,
	.walk_lock		= PGWALK_RDLOCK,
};

static const struct mm_walk_ops smaps_walk_vma_lock_ops = {
	.pmd_entry		= smaps_pte_range,
	.hugetlb_entry		= smaps_hugetlb_range,
	.walk_lock		= PGWALK_VMA_RDLOCK_VERIFY,
};

static const struct mm_walk_ops smaps_shmem_walk_vma_lock_ops = {
	.pmd_entry		= smaps_pte_range,
	.hugetlb_entry		= smaps_hugetlb_range,
	.pte_hole		= smaps_pte_hole,
	.walk_lock		= PGWALK_VMA_RDLOCK_VERIFY,
};

static const struct mm_walk_ops *
get_smaps_walk_ops(struct proc_maps_private *priv)
{
	if (priv->lock_ctx.mmap_locked)
		return &smaps_walk_ops;
	return &smaps_walk_vma_lock_ops;
}

static const struct mm_walk_ops *
get_smaps_shmem_walk_ops(struct proc_maps_private *priv)
{
	if (priv->lock_ctx.mmap_locked)
		return  &smaps_shmem_walk_ops;
	return &smaps_shmem_walk_vma_lock_ops;
}

/**
 * smap_gather_stats_range() - Gather mem stats from a portion of the @vma.
 * @priv: proc maps private state.
 * @vma: The VMA to gather stats for.
 * @mss: The accumulated stats.
 * @start: The address from which to start.
 *
 * This gathers stats for the portion of the VMA starting at the @start
 * address.
 */
static __always_inline bool tm_vma_is_gate(struct vm_area_struct *vma)
{
	__unsafe { return !vma->vm_mm || vma == get_gate_vma(vma->vm_mm); }
}

static __always_inline void tm_rcu_read_unlock(void)
{
	__unsafe { rcu_read_unlock(); }
}

static bool smap_gather_stats_vma(bool mmap_locked,
		struct vm_area_struct *vma,
		struct mem_size_stats *mss,
		unsigned long start)
{
	const struct mm_walk_ops *ops;
	const bool is_partial = start > vma->vm_start;
	bool use_shmem_ops = false;

	/* Invalid start */
	if (start < vma->vm_start || start >= vma->vm_end)
		return false;

	if (tm_vma_is_gate(vma))
		return false;

	/* Might sleep. Drop RCU read lock but keep the VMA locked. */
	if (!mmap_locked)
		tm_rcu_read_unlock();

	if (tm_vma_shmem_mapping(vma)) {
		/*
		 * CoW mappings might map anon folios that do not belong to
		 * shmem. Perform a less efficient page table walk in this
		 * situation, unless we know that the shmem object (or the
		 * part mapped by our VMA) has no swapped out pages at all.
		 */
		const unsigned long shmem_swapped = shmem_swap_usage(vma);
		const bool is_cow = vma_is_cow_mapping(vma);

		if (is_partial || (shmem_swapped && is_cow))
			use_shmem_ops = true;
		else
			mss->swap += shmem_swapped;
	}

	ops = mmap_locked
		? (use_shmem_ops ? &smaps_shmem_walk_ops : &smaps_walk_ops)
		: (use_shmem_ops ? &smaps_shmem_walk_vma_lock_ops
				 : &smaps_walk_vma_lock_ops);
	walk_page_range_vma(vma, start, vma->vm_end, ops, mss);
	return true;
}

static void smap_gather_stats_range(struct proc_maps_private *priv,
		struct vm_area_struct *vma,
		struct mem_size_stats *mss,
		unsigned long start)
{
	if (smap_gather_stats_vma(priv->lock_ctx.mmap_locked, vma, mss, start))
		reacquire_rcu(priv);
}

/**
 * smap_gather_stats() - Gather mem stats from the entire @vma.
 * @priv: proc maps private state.
 * @vma: The VMA to gather stats for.
 * @mss: The accumulated stats.
 *
 * This gathers stats for the whole of the VMA.
 */
static void smap_gather_stats(struct proc_maps_private *priv,
		struct vm_area_struct *vma, struct mem_size_stats *mss)
{
	smap_gather_stats_range(priv, vma, mss, vma->vm_start);
}

#define SEQ_PUT_DEC(str, val) \
		seq_put_decimal_ull_width(m, str, (val) >> 10, 8)

/* Show the contents common for smaps and smaps_rollup */
static void __show_smap(struct seq_file *m, const struct mem_size_stats *mss,
	bool rollup_mode)
{
	SEQ_PUT_DEC("Rss:            ", mss->resident);
	SEQ_PUT_DEC(" kB\nPss:            ", mss->pss >> PSS_SHIFT);
	SEQ_PUT_DEC(" kB\nPss_Dirty:      ", mss->pss_dirty >> PSS_SHIFT);
	if (rollup_mode) {
		/*
		 * These are meaningful only for smaps_rollup, otherwise two of
		 * them are zero, and the other one is the same as Pss.
		 */
		SEQ_PUT_DEC(" kB\nPss_Anon:       ",
			mss->pss_anon >> PSS_SHIFT);
		SEQ_PUT_DEC(" kB\nPss_File:       ",
			mss->pss_file >> PSS_SHIFT);
		SEQ_PUT_DEC(" kB\nPss_Shmem:      ",
			mss->pss_shmem >> PSS_SHIFT);
	}
	SEQ_PUT_DEC(" kB\nShared_Clean:   ", mss->shared_clean);
	SEQ_PUT_DEC(" kB\nShared_Dirty:   ", mss->shared_dirty);
	SEQ_PUT_DEC(" kB\nPrivate_Clean:  ", mss->private_clean);
	SEQ_PUT_DEC(" kB\nPrivate_Dirty:  ", mss->private_dirty);
	SEQ_PUT_DEC(" kB\nReferenced:     ", mss->referenced);
	SEQ_PUT_DEC(" kB\nAnonymous:      ", mss->anonymous);
	SEQ_PUT_DEC(" kB\nKSM:            ", mss->ksm);
	SEQ_PUT_DEC(" kB\nLazyFree:       ", mss->lazyfree);
	SEQ_PUT_DEC(" kB\nAnonHugePages:  ", mss->anonymous_thp);
	SEQ_PUT_DEC(" kB\nShmemPmdMapped: ", mss->shmem_thp);
	SEQ_PUT_DEC(" kB\nFilePmdMapped:  ", mss->file_thp);
	SEQ_PUT_DEC(" kB\nShared_Hugetlb: ", mss->shared_hugetlb);
	seq_put_decimal_ull_width(m, " kB\nPrivate_Hugetlb: ",
				  mss->private_hugetlb >> 10, 7);
	SEQ_PUT_DEC(" kB\nSwap:           ", mss->swap);
	SEQ_PUT_DEC(" kB\nSwapPss:        ",
					mss->swap_pss >> PSS_SHIFT);
	SEQ_PUT_DEC(" kB\nLocked:         ",
					mss->pss_locked >> PSS_SHIFT);
	seq_puts(m, " kB\n");
}

static int show_smap(struct seq_file *m, void *v)
{
	struct proc_maps_private *priv = tm_seq_priv(m);
	struct vm_area_struct *vma = tm_vma_from_void(v);
	struct mem_size_stats mss = {};

	smap_gather_stats(priv, vma, &mss);

	show_map_vma(m, vma);

	SEQ_PUT_DEC("Size:           ", vma->vm_end - vma->vm_start);
	SEQ_PUT_DEC(" kB\nKernelPageSize: ", tm_vma_kernel_pagesize(vma));
	SEQ_PUT_DEC(" kB\nMMUPageSize:    ", tm_vma_mmu_pagesize(vma));
	seq_puts(m, " kB\n");

	__show_smap(m, &mss, false);

	tm_seq_print_smap_tail(m, vma);
	show_smap_vma_flags(m, vma);

	return 0;
}

static int show_smaps_rollup(struct seq_file *m, void *v)
{
	struct proc_maps_private *priv = tm_seq_priv(m);
	struct vm_area_struct *__safec_nullable vma;
	struct proc_maps_locking_ctx *lock_ctx;
	struct mm_struct *__safec_nullable mm;
	struct mem_size_stats mss = {};
	unsigned long last_vma_end = 0;
	unsigned long vma_start = 0;
	loff_t pos = 0;
	int ret = 0;

	if (!tm_priv_get_task(priv))
		return -ESRCH;

	lock_ctx = &priv->lock_ctx;
	mm = tm_ctx_mm(lock_ctx);
	if (!mm || !mmget_not_zero(mm)) {
		ret = -ESRCH;
		goto out_put_task;
	}

	hold_task_mempolicy(priv);
	rcu_read_lock();
	lock_ctx = &priv->lock_ctx;
	reset_lock_ctx(lock_ctx);

	mm = tm_ctx_mm(lock_ctx);
	if (!mm) {
		ret = -ESRCH;
		goto out_unlock;
	}
	vma_rcu_iter_init(&priv->rvmi, mm, &priv->iter, 0);
	vma = proc_get_vma(m, &pos);
	if (unlikely(!vma))
		goto empty_set;

	if (!tm_vma_is_err(vma))
		vma_start = vma->vm_start;

	while (vma) {
		struct mm_struct *__safec_nullable cont_mm;

		if (tm_vma_is_err(vma)) {
			ret = tm_vma_err(vma);
			goto out_unlock;
		}

		{
			unsigned long start = vma->vm_start < last_vma_end
					      ? last_vma_end : vma->vm_start;
			bool mmap_locked = lock_ctx->mmap_locked;

			last_vma_end = vma->vm_end;
			if (smap_gather_stats_vma(mmap_locked, vma, &mss, start)) {
				priv = tm_seq_priv(m);
				reacquire_rcu(priv);
			}
		}
		priv = tm_seq_priv(m);
		lock_ctx = &priv->lock_ctx;

		/*
		 * If the VMA lock is not taken, we hold the often contended
		 * mmap lock. This can happen if we had to fall back to the
		 * mmap lock.
		 *
		 * To relieve pressure, check if it is indeed contended, then
		 * temporarily release it.
		 */
		cont_mm = tm_ctx_mm(lock_ctx);
		if (lock_ctx->mmap_locked && cont_mm &&
		    mmap_lock_is_contended(cont_mm)) {
			unlock_ctx_mm(lock_ctx);
			/*
			 * Even though we previously fell back to mmap lock,
			 * we try taking VMA lock for the next VMA, since it
			 * might not be under modification. In the worst case
			 * we will fall back to mmap lock again.
			 */
			rcu_read_lock();
			reset_lock_ctx(lock_ctx);
			/* Resume from the last position. */
			pos = last_vma_end;
			mm = tm_ctx_mm(lock_ctx);
			if (!mm) {
				ret = -ESRCH;
				goto out_unlock;
			}
			vma_rcu_iter_init(&priv->rvmi, mm, &priv->iter, pos);
		}
		vma = proc_get_vma(m, &pos);
	}

empty_set:
	show_vma_header_prefix(m, vma_start, last_vma_end, 0, 0, 0, 0);
	seq_pad(m, ' ');
	seq_puts(m, "[rollup]\n");

	__show_smap(m, &mss, true);

out_unlock:
	priv = tm_seq_priv(m);
	lock_ctx = &priv->lock_ctx;
	if (lock_ctx->mmap_locked) {
		unlock_ctx_mm(lock_ctx);
	} else {
		unlock_ctx_vma(lock_ctx);
		rcu_read_unlock();
	}
	release_task_mempolicy(priv);
	priv = tm_seq_priv(m);
	mm = tm_ctx_mm(&priv->lock_ctx);
	if (mm)
		mmput(mm);
out_put_task:
	tm_priv_put_task(priv);

	return ret;
}
#undef SEQ_PUT_DEC

static const struct seq_operations proc_pid_smaps_op = {
	.start	= m_start,
	.next	= m_next,
	.stop	= m_stop,
	.show	= show_smap
};

static int pid_smaps_open(struct inode *inode, struct file *file)
{
	return do_maps_open(inode, file, &proc_pid_smaps_op);
}

static int smaps_rollup_open(struct inode *inode, struct file *file)
{
	int ret;
	struct proc_maps_private *_Owned __safec_nullable priv;

	priv = tm_alloc_maps_priv();
	if (!priv)
		return -ENOMEM;

	ret = tm_single_open_priv(file, show_smaps_rollup, priv);
	if (ret)
		goto out_free;

	ret = tm_open_ctx_mm(priv, inode);
	if (ret) {
		single_release(inode, file);
		goto out_free;
	}
	if (!tm_ctx_mm(&priv->lock_ctx)) {
		ret = -ESRCH;
		single_release(inode, file);
		goto out_free;
	}

	tm_handoff_maps_priv(priv);
	return 0;

out_free:
	tm_free_maps_priv(priv);
	return ret;
}

static int smaps_rollup_release(struct inode *inode, struct file *file)
{
	struct proc_maps_private *priv = tm_file_seq_priv(file);
	struct mm_struct *__safec_nullable mm = tm_ctx_mm(&priv->lock_ctx);

	if (mm)
		mmdrop(mm);

	tm_free_maps_priv_borrow(priv);
	return single_release(inode, file);
}

const struct file_operations proc_pid_smaps_operations = {
	.open		= pid_smaps_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= proc_map_release,
};

const struct file_operations proc_pid_smaps_rollup_operations = {
	.open		= smaps_rollup_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= smaps_rollup_release,
};

enum clear_refs_types {
	CLEAR_REFS_ALL = 1,
	CLEAR_REFS_ANON,
	CLEAR_REFS_MAPPED,
	CLEAR_REFS_SOFT_DIRTY,
	CLEAR_REFS_MM_HIWATER_RSS,
	CLEAR_REFS_LAST,
};

struct clear_refs_private {
	enum clear_refs_types type;
};

static bool pte_is_pinned(struct vm_area_struct *vma, unsigned long addr, pte_t pte)
{
	struct folio *folio;

	struct mm_struct *__safec_nullable mm = tm_vma_mm(vma);

	if (!pte_write(pte))
		return false;
	if (!vma_is_cow_mapping(vma))
		return false;
	if (!mm || likely(!mm_flags_test(MMF_HAS_PINNED, mm)))
		return false;
	folio = vm_normal_folio(vma, addr, pte);
	if (!folio)
		return false;
	return folio_maybe_dma_pinned(folio);
}

static void clear_soft_dirty(struct vm_area_struct *vma, unsigned long addr,
		pte_t *pte)
{
	if (!pgtable_supports_soft_dirty())
		return;
	/*
	 * The soft-dirty tracker uses #PF-s to catch writes
	 * to pages, so write-protect the pte as well. See the
	 * Documentation/admin-guide/mm/soft-dirty.rst for full description
	 * of how soft-dirty works.
	 */
	pte_t ptent = ptep_get(pte);

	if (pte_none(ptent))
		return;

	if (pte_present(ptent)) {
		pte_t old_pte;

		if (pte_is_pinned(vma, addr, ptent))
			return;
		old_pte = ptep_modify_prot_start(vma, addr, pte);
		ptent = pte_wrprotect(old_pte);
		ptent = pte_clear_soft_dirty(ptent);
		ptep_modify_prot_commit(vma, addr, pte, old_pte, ptent);
	} else {
		ptent = pte_swp_clear_soft_dirty(ptent);
		set_pte_at(vma->vm_mm, addr, pte, ptent);
	}
}

#if defined(CONFIG_TRANSPARENT_HUGEPAGE)
static void clear_soft_dirty_pmd(struct vm_area_struct *vma,
		unsigned long addr, pmd_t *pmdp)
{
	pmd_t old, pmd = *pmdp;

	if (!pgtable_supports_soft_dirty())
		return;

	if (pmd_present(pmd)) {
		/* See comment in change_huge_pmd() */
		old = pmdp_invalidate(vma, addr, pmdp);
		if (pmd_dirty(old))
			pmd = pmd_mkdirty(pmd);
		if (pmd_young(old))
			pmd = pmd_mkyoung(pmd);

		pmd = pmd_wrprotect(pmd);
		pmd = pmd_clear_soft_dirty(pmd);

		set_pmd_at(vma->vm_mm, addr, pmdp, pmd);
	} else if (pmd_is_migration_entry(pmd)) {
		pmd = pmd_swp_clear_soft_dirty(pmd);
		set_pmd_at(vma->vm_mm, addr, pmdp, pmd);
	}
}
#else
static void clear_soft_dirty_pmd(struct vm_area_struct *vma,
		unsigned long addr, pmd_t *pmdp)
{
}
#endif

static int clear_refs_pte_range(pmd_t *pmd, unsigned long addr,
				unsigned long end, struct mm_walk *walk);

__unsafe static __always_inline void
tm_clear_pmd_young(struct vm_area_struct *vma, unsigned long addr, pmd_t *pmd)
{
	struct folio *__safec_nullable folio = vm_normal_folio_pmd(vma, addr, *pmd);

	if (!folio)
		return;
	/* Clear accessed and referenced bits. */
	pmdp_test_and_clear_young(vma, addr, pmd);
	folio_test_clear_young(folio);
	folio_clear_referenced(folio);
}

__unsafe static __always_inline void
tm_clear_pte_young(struct vm_area_struct *vma, unsigned long addr,
		   pte_t *pte, pte_t ptent)
{
	struct folio *__safec_nullable folio = vm_normal_folio(vma, addr, ptent);

	if (!folio)
		return;
	/* Clear accessed and referenced bits. */
	ptep_test_and_clear_young(vma, addr, pte);
	folio_test_clear_young(folio);
	folio_clear_referenced(folio);
}

static int clear_refs_pte_range(pmd_t *pmd, unsigned long addr,
				unsigned long end, struct mm_walk *walk)
{
	struct clear_refs_private *cp;
	struct vm_area_struct *__safec_nullable vma = tm_walk_vma(walk);
	struct mm_struct *__safec_nullable mm;
	pte_t *__single __safec_nullable opt_pte;
	pte_t *__single pte;
	pte_t ptent;
	spinlock_t *__single thp_ptl;
	struct tm_ptl_box ptl_box = {};

	if (!vma)
		return 0;
	thp_ptl = pmd_trans_huge_lock(pmd, vma);
	if (thp_ptl) {
		cp = tm_walk_cp(walk);
		if (cp->type == CLEAR_REFS_SOFT_DIRTY) {
			clear_soft_dirty_pmd(vma, addr, pmd);
			goto out;
		}

		if (!pmd_present(*pmd))
			goto out;

		tm_clear_pmd_young(vma, addr, pmd);
out:
		spin_unlock(thp_ptl);
		return 0;
	}

	mm = tm_vma_mm(vma);
	if (!mm)
		return 0;
	opt_pte = tm_pte_offset_map_lock(pmd, mm, addr, &ptl_box);
	if (!opt_pte || !ptl_box.ptl) {
		walk->action = ACTION_AGAIN;
		return 0;
	}
	{
		enum clear_refs_types type = tm_walk_cp(walk)->type;

		pte = opt_pte;
		for (; addr != end; addr += PAGE_SIZE) {
			ptent = ptep_get(pte);

			if (type == CLEAR_REFS_SOFT_DIRTY)
				clear_soft_dirty(vma, addr, pte);
			else if (pte_present(ptent))
				tm_clear_pte_young(vma, addr, pte, ptent);
			pte = __tm_pte_next(pte);
		}
	}
	tm_pte_unmap_unlock(__tm_pte_prev(pte), &ptl_box);
	cond_resched();
	return 0;
}

static int clear_refs_test_walk(unsigned long start, unsigned long end,
				struct mm_walk *walk)
{
	struct clear_refs_private *cp = tm_walk_cp(walk);
	struct vm_area_struct *__safec_nullable vma = tm_walk_vma(walk);

	if (!vma || (vma->vm_flags & VM_PFNMAP))
		return 1;

	/*
	 * Writing 1 to /proc/pid/clear_refs affects all pages.
	 * Writing 2 to /proc/pid/clear_refs only affects anonymous pages.
	 * Writing 3 to /proc/pid/clear_refs only affects file mapped pages.
	 * Writing 4 to /proc/pid/clear_refs affects all pages.
	 */
	if (cp->type == CLEAR_REFS_ANON && vma->vm_file)
		return 1;
	if (cp->type == CLEAR_REFS_MAPPED && !vma->vm_file)
		return 1;
	return 0;
}

static const struct mm_walk_ops clear_refs_walk_ops = {
	.pmd_entry		= clear_refs_pte_range,
	.test_walk		= clear_refs_test_walk,
	.walk_lock		= PGWALK_WRLOCK,
};

__unsafe static __always_inline void tm_clear_soft_dirty_vmas(struct mm_struct *mm)
{
	VMA_ITERATOR(vmi, mm, 0);
	struct vm_area_struct *vma;

	for_each_vma(vmi, vma) {
		if (!(vma->vm_flags & VM_SOFTDIRTY))
			continue;
		vm_flags_clear(vma, VM_SOFTDIRTY);
		vma_set_page_prot(vma);
	}
}

static ssize_t clear_refs_write(struct file *file, const char __user *buf,
				size_t count, loff_t *ppos)
{
	struct task_struct *__safec_nullable task;
	struct mm_struct *__safec_nullable mm;
	enum clear_refs_types type;
	int itype;
	int rv;

	if (count > PROC_NUMBUF - 1)
		count = PROC_NUMBUF - 1;
	rv = tm_parse_clear_refs_arg(buf, count, &itype);
	if (rv < 0)
		return rv;
	type = (enum clear_refs_types)itype;
	if (type < CLEAR_REFS_ALL || type >= CLEAR_REFS_LAST)
		return -EINVAL;

	task = tm_get_proc_task(tm_file_inode(file));
	if (!task)
		return -ESRCH;
	mm = get_task_mm(task);
	if (mm) {
		struct mmu_notifier_range range;
		struct clear_refs_private cp = {
			.type = type,
		};

		if (mmap_write_lock_killable(mm)) {
			count = -EINTR;
			goto out_mm;
		}
		if (type == CLEAR_REFS_MM_HIWATER_RSS) {
			/*
			 * Writing 5 to /proc/pid/clear_refs resets the peak
			 * resident set size to this mm's current rss value.
			 */
			reset_mm_hiwater_rss(mm);
			goto out_unlock;
		}

		if (type == CLEAR_REFS_SOFT_DIRTY) {
			tm_clear_soft_dirty_vmas(mm);

			inc_tlb_flush_pending(mm);
			mmu_notifier_range_init(&range, MMU_NOTIFY_SOFT_DIRTY,
						0, mm, 0, -1UL);
			mmu_notifier_invalidate_range_start(&range);
		}
		walk_page_range(mm, 0, -1, &clear_refs_walk_ops, &cp);
		if (type == CLEAR_REFS_SOFT_DIRTY) {
			mmu_notifier_invalidate_range_end(&range);
			flush_tlb_mm(mm);
			dec_tlb_flush_pending(mm);
		}
out_unlock:
		mmap_write_unlock(mm);
out_mm:
		mmput(mm);
	}
	put_task_struct(task);

	return count;
}

const struct file_operations proc_clear_refs_operations = {
	.write		= clear_refs_write,
	.llseek		= noop_llseek,
};

typedef struct {
	u64 pme;
} pagemap_entry_t;

struct pagemapread {
	int pos, len;		/* units: PM_ENTRY_BYTES, not bytes */
	pagemap_entry_t *_Owned __safec_counted_by(len) buffer;
	bool show_pfn;
};

#define PAGEMAP_WALK_SIZE	(PMD_SIZE)
#define PAGEMAP_WALK_MASK	(PMD_MASK)

#define PM_ENTRY_BYTES		sizeof(pagemap_entry_t)
#define PM_PFRAME_BITS		55
#define PM_PFRAME_MASK		GENMASK_ULL(PM_PFRAME_BITS - 1, 0)
#define PM_SOFT_DIRTY		BIT_ULL(55)
#define PM_MMAP_EXCLUSIVE	BIT_ULL(56)
#define PM_UFFD_WP		BIT_ULL(57)
#define PM_GUARD_REGION		BIT_ULL(58)
#define PM_FILE			BIT_ULL(61)
#define PM_SWAP			BIT_ULL(62)
#define PM_PRESENT		BIT_ULL(63)

#define PM_END_OF_BUFFER    1

static pagemap_entry_t make_pme(u64 frame, u64 flags)
{
	return (pagemap_entry_t) { .pme = (frame & PM_PFRAME_MASK) | flags };
}

static int add_to_pagemap(pagemap_entry_t *pme, struct pagemapread *pm)
{
	pm->buffer[pm->pos++] = *pme;
	if (pm->pos >= pm->len)
		return PM_END_OF_BUFFER;
	return 0;
}

static bool __folio_page_mapped_exclusively(struct folio *folio, struct page *page)
{
	if (IS_ENABLED(CONFIG_PAGE_MAPCOUNT))
		return folio_precise_page_mapcount(folio, page) == 1;
	return !folio_maybe_mapped_shared(folio);
}

static int pagemap_pte_hole(unsigned long start, unsigned long end,
			    __always_unused int depth, struct mm_walk *walk)
{
	unsigned long addr = start;
	int err = 0;

	while (addr < end) {
		struct mm_struct *__safec_nullable mm = tm_walk_mm(walk);
		struct vm_area_struct *__safec_nullable vma;
		pagemap_entry_t pme = make_pme(0, 0);
		/* End of address space hole, which we mark as non-present. */
		unsigned long hole_end;
		bool has_vma;
		unsigned long vma_end;
		unsigned long vm_flags;

		if (!mm)
			return 0;
		vma = find_vma(mm, addr);
		has_vma = !!vma;
		vma_end = vma ? vma->vm_end : 0;
		vm_flags = vma ? vma->vm_flags : 0;

		if (vma)
			hole_end = min(end, vma->vm_start);
		else
			hole_end = end;

		for (; addr < hole_end; addr += PAGE_SIZE) {
			err = add_to_pagemap(&pme, tm_walk_pm(walk));
			if (err)
				goto out;
		}

		if (!has_vma)
			break;

		/* Addresses in the VMA. */
		if (vm_flags & VM_SOFTDIRTY)
			pme = make_pme(0, PM_SOFT_DIRTY);
		for (; addr < min(end, vma_end); addr += PAGE_SIZE) {
			err = add_to_pagemap(&pme, tm_walk_pm(walk));
			if (err)
				goto out;
		}
	}
out:
	return err;
}

static pagemap_entry_t pte_to_pagemap_entry(bool show_pfn,
		struct vm_area_struct *vma, unsigned long addr, pte_t pte)
{
	u64 frame = 0, flags = 0;
	struct page *page = NULL;
	struct folio *folio;

	if (pte_none(pte))
		goto out;

	if (pte_present(pte)) {
		if (show_pfn)
			frame = pte_pfn(pte);
		flags |= PM_PRESENT;
		page = vm_normal_page(vma, addr, pte);
		if (pte_soft_dirty(pte))
			flags |= PM_SOFT_DIRTY;
		if (pte_uffd(pte))
			flags |= PM_UFFD_WP;
	} else {
		softleaf_t entry;

		if (pte_swp_soft_dirty(pte))
			flags |= PM_SOFT_DIRTY;
		if (pte_swp_uffd(pte))
			flags |= PM_UFFD_WP;
		entry = softleaf_from_pte(pte);
		if (show_pfn) {
			pgoff_t offset;

			/*
			 * For PFN swap offsets, keeping the offset field
			 * to be PFN only to be compatible with old smaps.
			 */
			if (softleaf_has_pfn(entry))
				offset = softleaf_to_pfn(entry);
			else
				offset = swp_offset(entry);
			frame = swp_type(entry) |
			    (offset << MAX_SWAPFILES_SHIFT);
		}
		flags |= PM_SWAP;
		if (softleaf_has_pfn(entry))
			page = softleaf_to_page(entry);
		if (softleaf_is_uffd_wp_marker(entry))
			flags |= PM_UFFD_WP;
		if (softleaf_is_guard_marker(entry))
			flags |=  PM_GUARD_REGION;
	}

	if (page) {
		folio = page_folio(page);
		if (!folio_test_anon(folio))
			flags |= PM_FILE;
		if ((flags & PM_PRESENT) &&
		    __folio_page_mapped_exclusively(folio, page))
			flags |= PM_MMAP_EXCLUSIVE;
	}

out:
	if (vma->vm_flags & VM_SOFTDIRTY)
		flags |= PM_SOFT_DIRTY;

	return make_pme(frame, flags);
}

#ifdef CONFIG_TRANSPARENT_HUGEPAGE
static int pagemap_pmd_range_thp(pmd_t *pmdp, unsigned long addr,
		unsigned long end, struct vm_area_struct *vma,
		struct pagemapread *pm)
{
	unsigned int idx = (addr & ~PMD_MASK) >> PAGE_SHIFT;
	u64 flags = 0, frame = 0;
	pmd_t pmd = *pmdp;
	struct page *page = NULL;
	struct folio *folio = NULL;
	int err = 0;

	if (vma->vm_flags & VM_SOFTDIRTY)
		flags |= PM_SOFT_DIRTY;

	if (pmd_none(pmd))
		goto populate_pagemap;

	if (pmd_present(pmd)) {
		page = vm_normal_page_pmd(vma, addr, pmd);

		flags |= PM_PRESENT;
		if (pmd_soft_dirty(pmd))
			flags |= PM_SOFT_DIRTY;
		if (pmd_uffd(pmd))
			flags |= PM_UFFD_WP;
		if (pm->show_pfn)
			frame = pmd_pfn(pmd) + idx;
	} else if (thp_migration_supported()) {
		const softleaf_t entry = softleaf_from_pmd(pmd);
		unsigned long offset;

		if (pm->show_pfn) {
			if (softleaf_has_pfn(entry))
				offset = softleaf_to_pfn(entry) + idx;
			else
				offset = swp_offset(entry) + idx;
			frame = swp_type(entry) |
				(offset << MAX_SWAPFILES_SHIFT);
		}
		flags |= PM_SWAP;
		if (pmd_swp_soft_dirty(pmd))
			flags |= PM_SOFT_DIRTY;
		if (pmd_swp_uffd(pmd))
			flags |= PM_UFFD_WP;
		if (softleaf_has_pfn(entry))
			page = softleaf_to_page(entry);
	}

	if (page) {
		folio = page_folio(page);
		if (!folio_test_anon(folio))
			flags |= PM_FILE;
	}

populate_pagemap:
	for (; addr != end; addr += PAGE_SIZE, idx++) {
		u64 cur_flags = flags;
		pagemap_entry_t pme;

		if (folio && (flags & PM_PRESENT) &&
		    __folio_page_mapped_exclusively(folio, page))
			cur_flags |= PM_MMAP_EXCLUSIVE;

		pme = make_pme(frame, cur_flags);
		err = add_to_pagemap(&pme, pm);
		if (err)
			break;
		if (pm->show_pfn) {
			if (flags & PM_PRESENT)
				frame++;
			else if (flags & PM_SWAP)
				frame += (1 << MAX_SWAPFILES_SHIFT);
		}
	}
	return err;
}
#endif /* CONFIG_TRANSPARENT_HUGEPAGE */

static int pagemap_pmd_range(pmd_t *pmdp, unsigned long addr, unsigned long end,
			     struct mm_walk *walk)
{
	struct vm_area_struct *__safec_nullable vma = tm_walk_vma(walk);
	struct pagemapread *pm;
	struct mm_struct *__safec_nullable mm;
	spinlock_t *__single thp_ptl;
	struct tm_ptl_box ptl_box = {};
	pte_t *__single __safec_nullable opt_pte;
	pte_t *__single pte, *__single orig_pte;
	int err = 0;

	if (!vma)
		return 0;

#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	thp_ptl = pmd_trans_huge_lock(pmdp, vma);
	if (thp_ptl) {
		err = pagemap_pmd_range_thp(pmdp, addr, end, vma,
					    tm_walk_pm(walk));
		spin_unlock(thp_ptl);
		return err;
	}
#endif

	/*
	 * We can assume that @vma always points to a valid one and @end never
	 * goes beyond vma->vm_end.
	 */
	mm = tm_walk_mm(walk);
	if (!mm)
		return 0;
	opt_pte = tm_pte_offset_map_lock(pmdp, mm, addr, &ptl_box);
	if (!opt_pte || !ptl_box.ptl) {
		walk->action = ACTION_AGAIN;
		return err;
	}
	{
		bool show_pfn = tm_walk_pm(walk)->show_pfn;

		orig_pte = pte = opt_pte;
		for (; addr < end; addr += PAGE_SIZE) {
			pagemap_entry_t pme;

			vma = tm_walk_vma(walk);
			if (!vma)
				break;
			pme = pte_to_pagemap_entry(show_pfn, vma, addr,
						   ptep_get(pte));
			err = add_to_pagemap(&pme, tm_walk_pm(walk));
			if (err)
				break;
			pte = __tm_pte_next(pte);
		}
	}
	tm_pte_unmap_unlock(orig_pte, &ptl_box);

	cond_resched();

	return err;
}

#ifdef CONFIG_HUGETLB_PAGE
/* This function walks within one hugetlb entry in the single call */
static int pagemap_hugetlb_range(pte_t *ptep, unsigned long hmask,
				 unsigned long addr, unsigned long end,
				 struct mm_walk *walk)
{
	struct pagemapread *pm = walk->private;
	struct vm_area_struct *vma = walk->vma;
	u64 flags = 0, frame = 0;
	spinlock_t *ptl;
	int err = 0;
	pte_t pte;

	if (vma->vm_flags & VM_SOFTDIRTY)
		flags |= PM_SOFT_DIRTY;

	ptl = huge_pte_lock(hstate_vma(vma), walk->mm, ptep);
	pte = huge_ptep_get(walk->mm, addr, ptep);
	if (pte_present(pte)) {
		struct folio *folio = page_folio(pte_page(pte));

		if (!folio_test_anon(folio))
			flags |= PM_FILE;

		if (!folio_maybe_mapped_shared(folio) &&
		    !hugetlb_pmd_shared(ptep))
			flags |= PM_MMAP_EXCLUSIVE;

		if (huge_pte_uffd(pte))
			flags |= PM_UFFD_WP;

		flags |= PM_PRESENT;
		if (pm->show_pfn)
			frame = pte_pfn(pte) +
				((addr & ~hmask) >> PAGE_SHIFT);
	} else if (pte_swp_uffd_any(pte)) {
		flags |= PM_UFFD_WP;
	}

	for (; addr != end; addr += PAGE_SIZE) {
		pagemap_entry_t pme = make_pme(frame, flags);

		err = add_to_pagemap(&pme, pm);
		if (err)
			break;
		if (pm->show_pfn && (flags & PM_PRESENT))
			frame++;
	}

	spin_unlock(ptl);
	cond_resched();

	return err;
}
#else
#define pagemap_hugetlb_range	NULL
#endif /* HUGETLB_PAGE */

static const struct mm_walk_ops pagemap_ops = {
	.pmd_entry	= pagemap_pmd_range,
	.pte_hole	= pagemap_pte_hole,
	.hugetlb_entry	= pagemap_hugetlb_range,
	.walk_lock	= PGWALK_RDLOCK,
};

/*
 * /proc/pid/pagemap - an array mapping virtual pages to pfns
 *
 * For each page in the address space, this file contains one 64-bit entry
 * consisting of the following:
 *
 * Bits 0-54  page frame number (PFN) if present
 * Bits 0-4   swap type if swapped
 * Bits 5-54  swap offset if swapped
 * Bit  55    pte is soft-dirty (see Documentation/admin-guide/mm/soft-dirty.rst)
 * Bit  56    page exclusively mapped
 * Bit  57    pte is tracked by userfaultfd (uffd-wp or RWP)
 * Bit  58    pte is a guard region
 * Bits 59-60 zero
 * Bit  61    page is file-page or shared-anon
 * Bit  62    page swapped
 * Bit  63    page present
 *
 * If the page is not present but in swap, then the PFN contains an
 * encoding of the swap file number and the page's offset into the
 * swap. Unmapped pages return a null PFN. This allows determining
 * precisely which pages are mapped (or in swap) and comparing mapped
 * pages between processes.
 *
 * Efficient users of this interface will use /proc/pid/maps to
 * determine which areas of memory are actually mapped and llseek to
 * skip over unmapped regions.
 */
__unsafe static __always_inline bool
tm_pagemap_alloc_buf(struct pagemapread *pm)
{
	size_t buflen = PAGEMAP_WALK_SIZE >> PAGE_SHIFT;
	pagemap_entry_t *__single raw = kmalloc_array(buflen, PM_ENTRY_BYTES,
						      GFP_KERNEL);

	if (!raw)
		return false;
#ifdef __SAFE_C__
	__safec_set(pm->buffer, pm->len,
		    __unsafe_forge_bidi_indexable(pagemap_entry_t *, raw,
						  buflen * sizeof(*raw)),
		    buflen);
#else
	pm->len = buflen;
	pm->buffer = raw;
#endif
	return true;
}

__unsafe static __always_inline void
tm_pagemap_free_buf(struct pagemapread *_Empties pm)
{
	kfree(pm->buffer);
	pm->buffer = NULL;
	pm->len = 0;
}

__unsafe static __always_inline int
tm_pagemap_walk(struct mm_struct *mm, unsigned long start, unsigned long end,
		struct pagemapread *pm)
{
	return walk_page_range(mm, start, end, &pagemap_ops, pm);
}

__unsafe static __always_inline bool
tm_pagemap_copy_out(char __user *buf, int offset,
		    const struct pagemapread *pm, int len)
{
#ifdef __SAFE_C__
	void __user *__single dst = __unsafe_forge_single(void __user *,
		(unsigned long)buf + offset);

	return copy_to_user(dst, pm->buffer, len) != 0;
#else
	return copy_to_user(buf + offset, pm->buffer, len) != 0;
#endif
}

static ssize_t pagemap_read(struct file *file, char __user *buf,
			    size_t count, loff_t *ppos)
{
	struct mm_struct *__safec_nullable mm = tm_file_mm(file);
	struct pagemapread pm = { 0 };
	unsigned long src;
	unsigned long svpfn;
	unsigned long start_vaddr;
	unsigned long end_vaddr;
	int ret = 0, copied = 0;

	if (!mm || !mmget_not_zero(mm))
		goto out;

	ret = -EINVAL;
	/* file position must be aligned */
	if ((*ppos % PM_ENTRY_BYTES) || (count % PM_ENTRY_BYTES))
		goto out_mm;

	ret = 0;
	if (!count)
		goto out_mm;

	/* do not disclose physical addresses: attack vector */
	pm.show_pfn = file_ns_capable(file, &init_user_ns, CAP_SYS_ADMIN);

	if (!tm_pagemap_alloc_buf(&pm)) {
		ret = -ENOMEM;
		goto out_mm;
	}

	src = *ppos;
	svpfn = src / PM_ENTRY_BYTES;
	end_vaddr = mm->task_size;

	/* watch out for wraparound */
	start_vaddr = end_vaddr;
	if (svpfn <= (ULONG_MAX >> PAGE_SHIFT)) {
		unsigned long end;

		ret = mmap_read_lock_killable(mm);
		if (ret)
			goto out_mm;
		start_vaddr = untagged_addr_remote(mm, svpfn << PAGE_SHIFT);
		mmap_read_unlock(mm);

		end = start_vaddr + ((count / PM_ENTRY_BYTES) << PAGE_SHIFT);
		if (end >= start_vaddr && end < mm->task_size)
			end_vaddr = end;
	}

	/* Ensure the address is inside the task */
	if (start_vaddr > mm->task_size)
		start_vaddr = end_vaddr;

	ret = 0;
	while (count && (start_vaddr < end_vaddr)) {
		int len;
		unsigned long end;

		pm.pos = 0;
		end = (start_vaddr + PAGEMAP_WALK_SIZE) & PAGEMAP_WALK_MASK;
		/* overflow ? */
		if (end < start_vaddr || end > end_vaddr)
			end = end_vaddr;
		ret = mmap_read_lock_killable(mm);
		if (ret)
			goto out_mm;
		ret = tm_pagemap_walk(mm, start_vaddr, end, &pm);
		mmap_read_unlock(mm);
		start_vaddr = end;

		len = min(count, PM_ENTRY_BYTES * pm.pos);
		if (tm_pagemap_copy_out(buf, copied, &pm, len)) {
			ret = -EFAULT;
			goto out_mm;
		}
		copied += len;
		count -= len;
	}
	*ppos += copied;
	if (!ret || ret == PM_END_OF_BUFFER)
		ret = copied;

out_mm:
	tm_pagemap_free_buf(&pm);
	mmput(mm);
out:
	return ret;
}

static int pagemap_open(struct inode *inode, struct file *file)
{
	struct mm_struct *__safec_nullable mm;

	mm = tm_proc_mem_open(inode, PTRACE_MODE_READ);
	if (!mm)
		return -ESRCH;
	if (tm_mm_is_err(mm))
		return tm_mm_err(mm);
	tm_set_file_mm(file, mm);
	return 0;
}

static int pagemap_release(struct inode *inode, struct file *file)
{
	struct mm_struct *__safec_nullable mm = tm_file_mm(file);

	if (mm)
		mmdrop(mm);
	return 0;
}

#define PM_SCAN_CATEGORIES	(PAGE_IS_WPALLOWED | PAGE_IS_WRITTEN |	\
				 PAGE_IS_FILE |	PAGE_IS_PRESENT |	\
				 PAGE_IS_SWAPPED | PAGE_IS_PFNZERO |	\
				 PAGE_IS_HUGE | PAGE_IS_SOFT_DIRTY |	\
				 PAGE_IS_GUARD | PAGE_IS_ACCESSED)
#define PM_SCAN_FLAGS		(PM_SCAN_WP_MATCHING | PM_SCAN_CHECK_WPASYNC)

struct pagemap_scan_private {
	struct pm_scan_arg arg;
	unsigned long masks_of_interest, cur_vma_category;
	struct page_region *_Owned __safec_nullable __safec_counted_by_or_null(vec_buf_len) vec_buf;
	unsigned long vec_buf_len, vec_buf_index, found_pages;
	struct page_region __user *_Unchecked __safec_nullable vec_out;
};

static unsigned long pagemap_page_category(unsigned long masks_of_interest,
					   struct vm_area_struct *vma,
					   unsigned long addr, pte_t pte)
{
	unsigned long categories;

	if (pte_none(pte)) {
		/*
		 * An unpopulated pte carries no uffd bit, i.e. it is not
		 * write-protected. The PAGE_IS_WRITTEN fast path in
		 * pagemap_scan_pmd_entry() is now gated on a VM_UFFD_WP VMA;
		 * gate the pte_none report here the same way so the two paths
		 * still agree. RWP has no such fast path and an unpopulated
		 * page is not part of the RWP working set, so it is reported as
		 * neither.
		 */
		if (userfaultfd_wp(vma))
			return PAGE_IS_WRITTEN;
		return 0;
	}

	if (pte_present(pte)) {
		struct page *page;

		categories = PAGE_IS_PRESENT;

		if (!pte_uffd(pte)) {
			if (userfaultfd_wp(vma))
				categories |= PAGE_IS_WRITTEN;
			if (userfaultfd_rwp(vma))
				categories |= PAGE_IS_ACCESSED;
		}

		if (masks_of_interest & PAGE_IS_FILE) {
			page = vm_normal_page(vma, addr, pte);
			if (page && !PageAnon(page))
				categories |= PAGE_IS_FILE;
		}

		if (is_zero_pfn(pte_pfn(pte)))
			categories |= PAGE_IS_PFNZERO;
		if (pte_soft_dirty(pte))
			categories |= PAGE_IS_SOFT_DIRTY;
	} else {
		softleaf_t entry;

		categories = PAGE_IS_SWAPPED;

		if (!pte_swp_uffd_any(pte)) {
			if (userfaultfd_wp(vma))
				categories |= PAGE_IS_WRITTEN;
			if (userfaultfd_rwp(vma))
				categories |= PAGE_IS_ACCESSED;
		}

		entry = softleaf_from_pte(pte);
		if (softleaf_is_guard_marker(entry))
			categories |= PAGE_IS_GUARD;
		else if ((masks_of_interest & PAGE_IS_FILE) &&
			 softleaf_has_pfn(entry) &&
			 !folio_test_anon(softleaf_to_folio(entry)))
			categories |= PAGE_IS_FILE;

		if (pte_swp_soft_dirty(pte))
			categories |= PAGE_IS_SOFT_DIRTY;
	}

	return categories;
}

static void make_uffd_wp_pte(struct vm_area_struct *vma,
			     unsigned long addr, pte_t *pte, pte_t ptent)
{
	struct mm_struct *__safec_nullable mm = tm_vma_mm(vma);

	if (pte_present(ptent)) {
		pte_t old_pte;

		old_pte = ptep_modify_prot_start(vma, addr, pte);
		ptent = pte_mkuffd(old_pte);
		ptep_modify_prot_commit(vma, addr, pte, old_pte, ptent);
	} else if (pte_none(ptent)) {
		if (mm)
			set_pte_at(mm, addr, pte,
				   make_pte_marker(PTE_MARKER_UFFD_WP));
	} else if (mm) {
		ptent = pte_swp_mkuffd(ptent);
		set_pte_at(mm, addr, pte, ptent);
	}
}

#ifdef CONFIG_TRANSPARENT_HUGEPAGE
static unsigned long pagemap_thp_category(struct pagemap_scan_private *p,
					  struct vm_area_struct *vma,
					  unsigned long addr, pmd_t pmd)
{
	unsigned long categories = PAGE_IS_HUGE;

	if (pmd_none(pmd))
		return categories;

	if (pmd_present(pmd)) {
		struct page *page;

		categories |= PAGE_IS_PRESENT;
		if (!pmd_uffd(pmd)) {
			if (userfaultfd_wp(vma))
				categories |= PAGE_IS_WRITTEN;
			if (userfaultfd_rwp(vma))
				categories |= PAGE_IS_ACCESSED;
		}

		if (masks_of_interest & PAGE_IS_FILE) {
			page = vm_normal_page_pmd(vma, addr, pmd);
			if (page && !PageAnon(page))
				categories |= PAGE_IS_FILE;
		}

		if (is_huge_zero_pmd(pmd))
			categories |= PAGE_IS_PFNZERO;
		if (pmd_soft_dirty(pmd))
			categories |= PAGE_IS_SOFT_DIRTY;
	} else {
		categories |= PAGE_IS_SWAPPED;
		if (!pmd_swp_uffd(pmd)) {
			if (userfaultfd_wp(vma))
				categories |= PAGE_IS_WRITTEN;
			if (userfaultfd_rwp(vma))
				categories |= PAGE_IS_ACCESSED;
		}
		if (pmd_swp_soft_dirty(pmd))
			categories |= PAGE_IS_SOFT_DIRTY;

		if (masks_of_interest & PAGE_IS_FILE) {
			const softleaf_t entry = softleaf_from_pmd(pmd);

			if (softleaf_has_pfn(entry) &&
			    !folio_test_anon(softleaf_to_folio(entry)))
				categories |= PAGE_IS_FILE;
		}
	}

	return categories;
}

static void make_uffd_wp_pmd(struct vm_area_struct *vma,
			     unsigned long addr, pmd_t *pmdp)
{
	pmd_t old, pmd = *pmdp;

	if (pmd_present(pmd)) {
		old = pmdp_invalidate_ad(vma, addr, pmdp);
		pmd = pmd_mkuffd(old);
		set_pmd_at(vma->vm_mm, addr, pmdp, pmd);
	} else if (pmd_is_migration_entry(pmd)) {
		pmd = pmd_swp_mkuffd(pmd);
		set_pmd_at(vma->vm_mm, addr, pmdp, pmd);
	}
}
#endif /* CONFIG_TRANSPARENT_HUGEPAGE */

#ifdef CONFIG_HUGETLB_PAGE
static unsigned long pagemap_hugetlb_category(struct vm_area_struct *vma,
					      pte_t pte)
{
	unsigned long categories = PAGE_IS_HUGE;

	if (pte_none(pte))
		return categories;

	/*
	 * According to pagemap_hugetlb_range(), file-backed HugeTLB
	 * page cannot be swapped. So PAGE_IS_FILE is not checked for
	 * swapped pages.
	 */
	if (pte_present(pte)) {
		categories |= PAGE_IS_PRESENT;

		if (!huge_pte_uffd(pte)) {
			if (userfaultfd_wp(vma))
				categories |= PAGE_IS_WRITTEN;
			if (userfaultfd_rwp(vma))
				categories |= PAGE_IS_ACCESSED;
		}
		if (!PageAnon(pte_page(pte)))
			categories |= PAGE_IS_FILE;
		if (is_zero_pfn(pte_pfn(pte)))
			categories |= PAGE_IS_PFNZERO;
		if (pte_soft_dirty(pte))
			categories |= PAGE_IS_SOFT_DIRTY;
	} else {
		categories |= PAGE_IS_SWAPPED;

		if (!pte_swp_uffd_any(pte)) {
			if (userfaultfd_wp(vma))
				categories |= PAGE_IS_WRITTEN;
			if (userfaultfd_rwp(vma))
				categories |= PAGE_IS_ACCESSED;
		}
		if (pte_swp_soft_dirty(pte))
			categories |= PAGE_IS_SOFT_DIRTY;
	}

	return categories;
}

static void make_uffd_wp_huge_pte(struct vm_area_struct *vma,
				  unsigned long addr, pte_t *ptep,
				  pte_t ptent)
{
	const unsigned long psize = huge_page_size(hstate_vma(vma));
	softleaf_t entry;

	if (huge_pte_none(ptent)) {
		set_huge_pte_at(vma->vm_mm, addr, ptep,
				make_pte_marker(PTE_MARKER_UFFD_WP), psize);
		return;
	}

	entry = softleaf_from_pte(ptent);
	if (softleaf_is_hwpoison(entry) || softleaf_is_marker(entry))
		return;

	if (softleaf_is_migration(entry)) {
		set_huge_pte_at(vma->vm_mm, addr, ptep,
				pte_swp_mkuffd(ptent), psize);
	} else {
		pte_t old_pte, new_pte;

		old_pte = huge_ptep_modify_prot_start(vma, addr, ptep);
		new_pte = huge_pte_mkuffd(old_pte);
		huge_ptep_modify_prot_commit(vma, addr, ptep, old_pte, new_pte);
	}
}
#endif /* CONFIG_HUGETLB_PAGE */

#if defined(CONFIG_TRANSPARENT_HUGEPAGE) || defined(CONFIG_HUGETLB_PAGE)
static void pagemap_scan_backout_range(struct pagemap_scan_private *p,
				       unsigned long addr, unsigned long end)
{
	struct page_region *cur_buf = &p->vec_buf[p->vec_buf_index];

	if (!p->vec_buf)
		return;

	if (cur_buf->start != addr)
		cur_buf->end = addr;
	else
		cur_buf->start = cur_buf->end = 0;

	p->found_pages -= (end - addr) / PAGE_SIZE;
}
#endif

static bool pagemap_scan_is_interesting_page(unsigned long categories,
					     const struct pagemap_scan_private *p)
{
	categories ^= p->arg.category_inverted;
	if ((categories & p->arg.category_mask) != p->arg.category_mask)
		return false;
	if (p->arg.category_anyof_mask && !(categories & p->arg.category_anyof_mask))
		return false;

	return true;
}

static bool pagemap_scan_is_interesting_vma(unsigned long categories,
					    const struct pagemap_scan_private *p)
{
	unsigned long required = p->arg.category_mask & PAGE_IS_WPALLOWED;

	categories ^= p->arg.category_inverted;
	if ((categories & required) != required)
		return false;

	return true;
}

static int pagemap_scan_test_walk(unsigned long start, unsigned long end,
				  struct mm_walk *walk)
{
	struct pagemap_scan_private *p;
	struct vm_area_struct *__safec_nullable vma = tm_walk_vma(walk);
	unsigned long vma_category = 0;
	bool wp_allowed;

	if (!vma)
		return 1;
	wp_allowed = userfaultfd_wp_async(vma) && userfaultfd_wp_use_markers(vma);
	p = tm_walk_ps(walk);

	if (!wp_allowed) {
		/* User requested explicit failure over wp-async capability */
		if (p->arg.flags & PM_SCAN_CHECK_WPASYNC)
			return -EPERM;
		/*
		 * User requires wr-protect, and allows silently skipping
		 * unsupported vmas.
		 */
		if (p->arg.flags & PM_SCAN_WP_MATCHING)
			return 1;
		/*
		 * Then the request doesn't involve wr-protects at all,
		 * fall through to the rest checks, and allow vma walk.
		 */
	}

	if (vma->vm_flags & VM_PFNMAP)
		return 1;

	if (wp_allowed)
		vma_category |= PAGE_IS_WPALLOWED;

	if (vma->vm_flags & VM_SOFTDIRTY)
		vma_category |= PAGE_IS_SOFT_DIRTY;

	if (!pagemap_scan_is_interesting_vma(vma_category, p))
		return 1;

	p->cur_vma_category = vma_category;

	return 0;
}

static bool pagemap_scan_push_range(unsigned long categories,
				    struct pagemap_scan_private *p,
				    unsigned long addr, unsigned long end)
{
	struct page_region *cur_buf;

	if (!p->vec_buf)
		return false;

	cur_buf = &p->vec_buf[p->vec_buf_index];

	/*
	 * When there is no output buffer provided at all, the sentinel values
	 * won't match here. There is no other way for `cur_buf->end` to be
	 * non-zero other than it being non-empty.
	 */
	if (addr == cur_buf->end && categories == cur_buf->categories) {
		cur_buf->end = end;
		return true;
	}

	if (cur_buf->end) {
		if (p->vec_buf_index >= p->vec_buf_len - 1)
			return false;

		cur_buf = &p->vec_buf[++p->vec_buf_index];
	}

	cur_buf->start = addr;
	cur_buf->end = end;
	cur_buf->categories = categories;

	return true;
}

static int pagemap_scan_output(unsigned long categories,
			       struct pagemap_scan_private *p,
			       unsigned long addr, unsigned long *end)
{
	unsigned long n_pages, total_pages;
	int ret = 0;

	if (!p->vec_buf)
		return 0;

	categories &= p->arg.return_mask;

	n_pages = (*end - addr) / PAGE_SIZE;
	if (check_add_overflow(p->found_pages, n_pages, &total_pages) ||
	    total_pages > p->arg.max_pages) {
		size_t n_too_much = total_pages - p->arg.max_pages;
		*end -= n_too_much * PAGE_SIZE;
		n_pages -= n_too_much;
		ret = -ENOSPC;
	}

	if (!pagemap_scan_push_range(categories, p, addr, *end)) {
		*end = addr;
		n_pages = 0;
		ret = -ENOSPC;
	}

	p->found_pages += n_pages;
	if (ret)
		p->arg.walk_end = *end;

	return ret;
}

static int pagemap_scan_thp_entry(pmd_t *pmd, unsigned long start,
				  unsigned long end, struct mm_walk *walk)
{
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	struct pagemap_scan_private *p = walk->private;
	struct vm_area_struct *vma = walk->vma;
	unsigned long categories;
	spinlock_t *ptl;
	int ret = 0;

	ptl = pmd_trans_huge_lock(pmd, vma);
	if (!ptl)
		return -ENOENT;

	categories = p->cur_vma_category |
		     pagemap_thp_category(p, vma, start, *pmd);

	if (!pagemap_scan_is_interesting_page(categories, p))
		goto out_unlock;

	ret = pagemap_scan_output(categories, p, start, &end);
	if (start == end)
		goto out_unlock;

	if (~p->arg.flags & PM_SCAN_WP_MATCHING)
		goto out_unlock;
	if (~categories & PAGE_IS_WRITTEN)
		goto out_unlock;

	/*
	 * Break huge page into small pages if the WP operation
	 * needs to be performed on a portion of the huge page.
	 */
	if (end != start + HPAGE_SIZE) {
		spin_unlock(ptl);
		split_huge_pmd(vma, pmd, start);
		pagemap_scan_backout_range(p, start, end);
		/* Report as if there was no THP */
		return -ENOENT;
	}

	make_uffd_wp_pmd(vma, start, pmd);
	flush_tlb_range(vma, start, end);
out_unlock:
	spin_unlock(ptl);
	return ret;
#else /* !CONFIG_TRANSPARENT_HUGEPAGE */
	return -ENOENT;
#endif
}

__unsafe static __always_inline void
tm_flush_tlb_range(struct vm_area_struct *vma, unsigned long start,
		   unsigned long end)
{
	flush_tlb_range(vma, start, end);
}

static int pagemap_scan_pmd_entry(pmd_t *pmd, unsigned long start,
				  unsigned long end, struct mm_walk *walk)
{
	struct pagemap_scan_private *p;
	pte_t *__single __safec_nullable opt_pte;
	pte_t *__single pte, *__single start_pte;
	struct tm_ptl_box ptl_box = {};
	struct vm_area_struct *__safec_nullable vma = tm_walk_vma(walk);
	struct mm_struct *__safec_nullable mm;
	unsigned long addr, flush_end = 0;
	int ret;

	unsigned long cur_cat, masks;
	bool wp_matching;

	if (!vma)
		return 0;

	ret = pagemap_scan_thp_entry(pmd, start, end, walk);
	if (ret != -ENOENT)
		return ret;

	vma = tm_walk_vma(walk);
	if (!vma)
		return 0;
	mm = tm_vma_mm(vma);
	if (!mm)
		return 0;
	ret = 0;
	opt_pte = tm_pte_offset_map_lock(pmd, mm, start, &ptl_box);
	if (!opt_pte || !ptl_box.ptl) {
		walk->action = ACTION_AGAIN;
		return 0;
	}
	p = tm_walk_ps(walk);
	cur_cat = p->cur_vma_category;
	masks = p->masks_of_interest;
	wp_matching = p->arg.flags & PM_SCAN_WP_MATCHING;
	start_pte = pte = opt_pte;

	lazy_mmu_mode_enable();

	if (wp_matching && !p->vec_out) {
		/* Fast path for performing exclusive WP */
		for (addr = start; addr != end; addr += PAGE_SIZE) {
			pte_t ptent = ptep_get(pte);

			if (!((pte_present(ptent) && pte_uffd(ptent)) ||
			      pte_swp_uffd_any(ptent))) {
				make_uffd_wp_pte(vma, addr, pte, ptent);
				if (!flush_end)
					start = addr;
				flush_end = addr + PAGE_SIZE;
			}
			pte = __tm_pte_next(pte);
		}
		goto flush_and_return;
	}

	if (userfaultfd_wp(vma)) {
		p = tm_walk_ps(walk);
		if (!p->arg.category_anyof_mask &&
		    !p->arg.category_inverted &&
		    p->arg.category_mask == PAGE_IS_WRITTEN &&
		    p->arg.return_mask == PAGE_IS_WRITTEN) {
			for (addr = start; addr < end; addr += PAGE_SIZE) {
				unsigned long next = addr + PAGE_SIZE;
				pte_t ptent = ptep_get(pte);

				if (!((pte_present(ptent) && pte_uffd(ptent)) ||
				      pte_swp_uffd_any(ptent))) {
					ret = pagemap_scan_output(cur_cat | PAGE_IS_WRITTEN,
								  tm_walk_ps(walk), addr, &next);
					if (next == addr)
						break;
					if (wp_matching) {
						vma = tm_walk_vma(walk);
						if (!vma)
							break;
						make_uffd_wp_pte(vma, addr, pte, ptent);
						if (!flush_end)
							start = addr;
						flush_end = next;
					}
				}
				pte = __tm_pte_next(pte);
			}
			goto flush_and_return;
		}
	}

	for (addr = start; addr != end; addr += PAGE_SIZE) {
		pte_t ptent = ptep_get(pte);
		unsigned long categories;
		unsigned long next = addr + PAGE_SIZE;

		vma = tm_walk_vma(walk);
		if (!vma)
			break;
		categories = cur_cat | pagemap_page_category(masks, vma, addr, ptent);

		if (pagemap_scan_is_interesting_page(categories, tm_walk_ps(walk))) {
			ret = pagemap_scan_output(categories, tm_walk_ps(walk), addr, &next);
			if (next == addr)
				break;

			if (wp_matching && (categories & PAGE_IS_WRITTEN)) {
				vma = tm_walk_vma(walk);
				if (!vma)
					break;
				make_uffd_wp_pte(vma, addr, pte, ptent);
				if (!flush_end)
					start = addr;
				flush_end = next;
			}
		}
		pte = __tm_pte_next(pte);
	}

flush_and_return:
	if (flush_end) {
		vma = tm_walk_vma(walk);
		if (vma)
			tm_flush_tlb_range(vma, start, addr);
	}

	lazy_mmu_mode_disable();
	tm_pte_unmap_unlock(start_pte, &ptl_box);

	cond_resched();
	return ret;
}

#ifdef CONFIG_HUGETLB_PAGE
static int pagemap_scan_hugetlb_entry(pte_t *ptep, unsigned long hmask,
				      unsigned long start, unsigned long end,
				      struct mm_walk *walk)
{
	struct pagemap_scan_private *p = walk->private;
	struct vm_area_struct *vma = walk->vma;
	unsigned long categories;
	spinlock_t *ptl;
	int ret = 0;
	pte_t pte;

	if (~p->arg.flags & PM_SCAN_WP_MATCHING) {
		/* Go the short route when not write-protecting pages. */

		pte = huge_ptep_get(walk->mm, start, ptep);
		categories = p->cur_vma_category |
			     pagemap_hugetlb_category(vma, pte);

		if (!pagemap_scan_is_interesting_page(categories, p))
			return 0;

		return pagemap_scan_output(categories, p, start, &end);
	}

	i_mmap_lock_write(vma->vm_file->f_mapping);
	ptl = huge_pte_lock(hstate_vma(vma), vma->vm_mm, ptep);

	pte = huge_ptep_get(walk->mm, start, ptep);
	categories = p->cur_vma_category | pagemap_hugetlb_category(vma, pte);

	if (!pagemap_scan_is_interesting_page(categories, p))
		goto out_unlock;

	ret = pagemap_scan_output(categories, p, start, &end);
	if (start == end)
		goto out_unlock;

	if (~categories & PAGE_IS_WRITTEN)
		goto out_unlock;

	if (end != start + huge_page_size(hstate_vma(vma))) {
		/* Partial HugeTLB page WP isn't possible. */
		pagemap_scan_backout_range(p, start, end);
		p->arg.walk_end = start;
		ret = 0;
		goto out_unlock;
	}

	make_uffd_wp_huge_pte(vma, start, ptep, pte);
	flush_hugetlb_tlb_range(vma, start, end);

out_unlock:
	spin_unlock(ptl);
	i_mmap_unlock_write(vma->vm_file->f_mapping);

	return ret;
}

/*
 * Write-protect the unpopulated hugetlb entries covering [addr, end) by
 * installing uffd-wp markers inline, exactly as pagemap_scan_hugetlb_entry()
 * does for populated entries.
 *
 * walk_hugetlb_range() currently calls ->pte_hole() once per huge page, so the
 * loop normally runs a single iteration; it is written to cover the full range
 * in case the walker ever coalesces adjacent holes.
 *
 * The obvious route -- uffd_wp_range() -> hugetlb_change_protection() --
 * cannot be used here: it takes hugetlb_vma_lock_write(), but the page-table
 * walker (walk_hugetlb_range()) already holds hugetlb_vma_lock_read() on the
 * same VMA, so the scanning thread would deadlock against itself. PMD sharing
 * is disabled on uffd-wp VMAs (hugetlb_unshare_all_pmds() at registration), so
 * the vma lock guards nothing that matters for these entries anyway.
 */
static int pagemap_scan_hugetlb_hole_wp(struct vm_area_struct *vma,
					unsigned long addr, unsigned long end)
{
	struct hstate *h = hstate_vma(vma);
	unsigned long psize = huge_page_size(h);
	struct mm_struct *mm = vma->vm_mm;
	spinlock_t *ptl;
	pte_t *ptep;
	pte_t pte;

	for (addr = ALIGN_DOWN(addr, psize); addr < end; addr += psize) {
		ptep = huge_pte_alloc(mm, vma, addr, psize);
		if (!ptep)
			return -ENOMEM;

		i_mmap_lock_write(vma->vm_file->f_mapping);
		ptl = huge_pte_lock(h, mm, ptep);
		pte = huge_ptep_get(mm, addr, ptep);
		make_uffd_wp_huge_pte(vma, addr, ptep, pte);
		/*
		 * A none entry has no cached translation, so installing the
		 * marker needs no TLB flush. Flush only if a fault populated
		 * the entry between huge_pte_alloc() and the page table lock.
		 */
		if (!huge_pte_none(pte))
			flush_hugetlb_tlb_range(vma, addr, addr + psize);
		spin_unlock(ptl);
		i_mmap_unlock_write(vma->vm_file->f_mapping);
	}

	return 0;
}
#else
#define pagemap_scan_hugetlb_entry NULL
static int pagemap_scan_hugetlb_hole_wp(struct vm_area_struct *vma,
					unsigned long addr, unsigned long end)
{
	return 0;
}
#endif

static int pagemap_scan_pte_hole(unsigned long addr, unsigned long end,
				 int depth, struct mm_walk *walk)
{
	struct pagemap_scan_private *p;
	struct vm_area_struct *__safec_nullable vma = tm_walk_vma(walk);
	unsigned long categories;
	bool has_wp;
	int ret, err;

	if (!vma)
		return 0;

	has_wp = userfaultfd_wp(vma) && !vma_is_hugetlb(vma);
	p = tm_walk_ps(walk);

	/*
	 * In a uffd-wp VMA an unpopulated range is treated as written:
	 * uffd-wp registration populates page tables and installs markers
	 * with WP_UNPOPULATED, so a missing marker means the range was
	 * zapped. See the pte_none() handling in pagemap_page_category().
	 *
	 * hugetlb differs, see pagemap_hugetlb_category().
	 */
	categories = p->cur_vma_category;
	if (has_wp)
		categories |= PAGE_IS_WRITTEN;

	if (!pagemap_scan_is_interesting_page(categories, p))
		return 0;

	ret = pagemap_scan_output(categories, p, addr, &end);
	if (addr == end)
		return ret;

	if (~p->arg.flags & PM_SCAN_WP_MATCHING)
		return ret;

	vma = tm_walk_vma(walk);
	if (!vma)
		return ret;
	if (vma_is_hugetlb(vma))
		err = pagemap_scan_hugetlb_hole_wp(vma, addr, end);
	else
		err = uffd_wp_range(vma, addr, end - addr, true);
	if (err < 0)
		ret = err;

	return ret;
}

static const struct mm_walk_ops pagemap_scan_ops = {
	.test_walk = pagemap_scan_test_walk,
	.pmd_entry = pagemap_scan_pmd_entry,
	.pte_hole = pagemap_scan_pte_hole,
	.hugetlb_entry = pagemap_scan_hugetlb_entry,
};

static int pagemap_scan_get_args(struct pm_scan_arg *arg,
				 unsigned long uarg)
{
	if (tm_copy_pm_scan_arg(arg, uarg))
		return -EFAULT;

	if (arg->size != sizeof(struct pm_scan_arg))
		return -EINVAL;

	/* Validate requested features */
	if (arg->flags & ~PM_SCAN_FLAGS)
		return -EINVAL;
	if ((arg->category_inverted | arg->category_mask |
	     arg->category_anyof_mask | arg->return_mask) & ~PM_SCAN_CATEGORIES)
		return -EINVAL;

	arg->start = untagged_addr((unsigned long)arg->start);
	arg->end = untagged_addr((unsigned long)arg->end);
	arg->vec = untagged_addr((unsigned long)arg->vec);

	/* Validate memory pointers */
	if (!IS_ALIGNED(arg->start, PAGE_SIZE))
		return -EINVAL;
	if (!tm_access_ok_u((long)arg->start, arg->end - arg->start))
		return -EFAULT;
	if (!arg->vec && arg->vec_len)
		return -EINVAL;
	if (UINT_MAX == SIZE_MAX && arg->vec_len > SIZE_MAX)
		return -EINVAL;
	if (arg->vec &&
	    !tm_access_ok_u((long)arg->vec,
			    size_mul(arg->vec_len, sizeof(struct page_region))))
		return -EFAULT;

	/* Fixup default values */
	arg->end = ALIGN(arg->end, PAGE_SIZE);
	arg->walk_end = 0;
	if (!arg->max_pages)
		arg->max_pages = ULONG_MAX;

	return 0;
}

__unsafe static __always_inline int
tm_writeback_walk_end(unsigned long uargl, __u64 walk_end)
{
#ifdef __SAFE_C__
	struct pm_scan_arg __user *__single uarg =
		__unsafe_forge_single(struct pm_scan_arg __user *, uargl);
#else
	struct pm_scan_arg __user *uarg = (struct pm_scan_arg __user *)uargl;
#endif

	if (copy_to_user(&uarg->walk_end, &walk_end, sizeof(walk_end)))
		return -EFAULT;
	return 0;
}

static int pagemap_scan_writeback_args(struct pm_scan_arg *arg,
				       unsigned long uargl)
{
	return tm_writeback_walk_end(uargl, arg->walk_end);
}

__unsafe static __always_inline int
tm_scan_init_bounce_buffer(struct pagemap_scan_private *p, unsigned long len)
{
	struct page_region *vec_buf = kmalloc_objs(struct page_region, len);

	if (!vec_buf)
		return -ENOMEM;
#ifdef __SAFE_C__
	__safec_set(p->vec_buf, p->vec_buf_len,
		    __unsafe_forge_bidi_indexable(struct page_region *, vec_buf,
						  len * sizeof(*vec_buf)),
		    len);
	p->vec_out = __unsafe_forge_single(struct page_region __user *,
					   (long)p->arg.vec);
#else
	p->vec_buf_len = len;
	p->vec_buf = vec_buf;
	p->vec_out = (struct page_region __user *)(long)p->arg.vec;
#endif
	return 0;
}

static int pagemap_scan_init_bounce_buffer(struct pagemap_scan_private *p)
{
	unsigned long len;
	int err;

	if (!p->arg.vec_len)
		return 0;

	len = min_t(size_t, PAGEMAP_WALK_SIZE >> PAGE_SHIFT,
		    p->arg.vec_len);
	err = tm_scan_init_bounce_buffer(p, len);
	if (err)
		return err;

	if (p->vec_buf)
		p->vec_buf->start = p->vec_buf->end = 0;

	return 0;
}

__unsafe static __always_inline bool
tm_scan_copy_vec_out(struct pagemap_scan_private *p, long n)
{
	if (copy_to_user(p->vec_out, p->vec_buf, n * sizeof(*p->vec_buf)))
		return false;
#ifdef __SAFE_C__
	p->vec_out = __unsafe_forge_single(struct page_region __user *,
		(unsigned long)p->vec_out + n * sizeof(*p->vec_out));
#else
	p->vec_out += n;
#endif
	return true;
}

__unsafe static __always_inline void
tm_scan_free_vec_buf(struct pagemap_scan_private *_Empties p)
{
	if (p->vec_buf) {
		kfree(p->vec_buf);
		p->vec_buf = NULL;
		p->vec_buf_len = 0;
	}
}

__unsafe static __always_inline int
tm_scan_walk_range(struct mm_struct *mm, unsigned long start,
		   unsigned long end, struct pagemap_scan_private *p)
{
	return walk_page_range(mm, start, end, &pagemap_scan_ops, p);
}

__unsafe static __always_inline void
tm_scan_trim_vec_len(struct pagemap_scan_private *p, unsigned long new_len)
{
#ifdef __SAFE_C__
	p->vec_buf = p->vec_buf;
#endif
	p->vec_buf_len = new_len;
}

static long pagemap_scan_flush_buffer(struct pagemap_scan_private *p)
{
	const struct page_region *__bidi_indexable buf = p->vec_buf;
	long n = p->vec_buf_index;

	if (!p->vec_buf || !buf)
		return 0;

	if (buf[n].end != buf[n].start)
		n++;

	if (!n)
		return 0;

	if (!tm_scan_copy_vec_out(p, n))
		return -EFAULT;

	p->arg.vec_len -= n;
	p->vec_buf_index = 0;
	p->vec_buf->start = p->vec_buf->end = 0;
	tm_scan_trim_vec_len(p, min_t(size_t, p->vec_buf_len,
				      p->arg.vec_len));

	return n;
}

static long do_pagemap_scan(struct mm_struct *mm, unsigned long uarg)
{
	struct pagemap_scan_private p = {0};
	unsigned long walk_start;
	size_t n_ranges_out = 0;
	int ret;

	if (!mmget_not_zero(mm))
		return -ESRCH;

	ret = pagemap_scan_get_args(&p.arg, uarg);
	if (ret)
		goto out_mmput;

	p.masks_of_interest = p.arg.category_mask | p.arg.category_anyof_mask |
			      p.arg.return_mask;
	ret = pagemap_scan_init_bounce_buffer(&p);
	if (ret)
		goto out_mmput;

	for (walk_start = p.arg.start; walk_start < p.arg.end;
			walk_start = p.arg.walk_end) {
		struct mmu_notifier_range range;
		long n_out;

		if (tm_fatal_signal_pending()) {
			ret = -EINTR;
			break;
		}

		ret = mmap_read_lock_killable(mm);
		if (ret)
			break;

		/* Protection change for the range is going to happen. */
		if (p.arg.flags & PM_SCAN_WP_MATCHING) {
			mmu_notifier_range_init(&range, MMU_NOTIFY_PROTECTION_VMA, 0,
						mm, walk_start, p.arg.end);
			mmu_notifier_invalidate_range_start(&range);
		}

		ret = tm_scan_walk_range(mm, walk_start, p.arg.end, &p);

		if (p.arg.flags & PM_SCAN_WP_MATCHING)
			mmu_notifier_invalidate_range_end(&range);

		mmap_read_unlock(mm);

		n_out = pagemap_scan_flush_buffer(&p);
		if (n_out < 0)
			ret = n_out;
		else
			n_ranges_out += n_out;

		if (ret != -ENOSPC)
			break;

		if (p.arg.vec_len == 0 || p.found_pages == p.arg.max_pages)
			break;
	}

	/* ENOSPC signifies early stop (buffer full) from the walk. */
	if (!ret || ret == -ENOSPC)
		ret = n_ranges_out;

	/* The walk_end isn't set when ret is zero */
	if (!p.arg.walk_end)
		p.arg.walk_end = p.arg.end;
	if (pagemap_scan_writeback_args(&p.arg, uarg))
		ret = -EFAULT;

out_mmput:
	tm_scan_free_vec_buf(&p);
	mmput(mm);
	return ret;
}

static long do_pagemap_cmd(struct file *file, unsigned int cmd,
			   unsigned long arg)
{
	struct mm_struct *__safec_nullable mm = tm_file_mm(file);

	switch (cmd) {
	case PAGEMAP_SCAN:
		if (!mm)
			return -ESRCH;
		return do_pagemap_scan(mm, arg);

	default:
		return -ENOIOCTLCMD;
	}
}

const struct file_operations proc_pagemap_operations = {
	.llseek		= mem_lseek, /* borrow this */
	.read		= pagemap_read,
	.open		= pagemap_open,
	.release	= pagemap_release,
	.unlocked_ioctl = do_pagemap_cmd,
	.compat_ioctl	= do_pagemap_cmd,
};
#endif /* CONFIG_PROC_PAGE_MONITOR */

#ifdef CONFIG_NUMA

struct numa_maps {
	unsigned long pages;
	unsigned long anon;
	unsigned long active;
	unsigned long writeback;
	unsigned long mapcount_max;
	unsigned long dirty;
	unsigned long swapcache;
	unsigned long node[MAX_NUMNODES];
};

struct numa_maps_private {
	struct proc_maps_private proc_maps;
	struct numa_maps md;
};

static void gather_stats(struct page *page, struct numa_maps *md, int pte_dirty,
			unsigned long nr_pages)
{
	struct folio *folio = page_folio(page);
	int count;

	if (IS_ENABLED(CONFIG_PAGE_MAPCOUNT))
		count = folio_precise_page_mapcount(folio, page);
	else
		count = folio_average_page_mapcount(folio);

	md->pages += nr_pages;
	if (pte_dirty || folio_test_dirty(folio))
		md->dirty += nr_pages;

	if (folio_test_swapcache(folio))
		md->swapcache += nr_pages;

	if (folio_test_active(folio) || folio_test_unevictable(folio))
		md->active += nr_pages;

	if (folio_test_writeback(folio))
		md->writeback += nr_pages;

	if (folio_test_anon(folio))
		md->anon += nr_pages;

	if (count > md->mapcount_max)
		md->mapcount_max = count;

	md->node[folio_nid(folio)] += nr_pages;
}

static struct page *can_gather_numa_stats(pte_t pte, struct vm_area_struct *vma,
		unsigned long addr)
{
	struct page *page;
	int nid;

	if (!pte_present(pte))
		return NULL;

	page = vm_normal_page(vma, addr, pte);
	if (!page || is_zone_device_page(page))
		return NULL;

	if (PageReserved(page))
		return NULL;

	nid = page_to_nid(page);
	if (!node_isset(nid, node_states[N_MEMORY]))
		return NULL;

	return page;
}

#ifdef CONFIG_TRANSPARENT_HUGEPAGE
static struct page *can_gather_numa_stats_pmd(pmd_t pmd,
					      struct vm_area_struct *vma,
					      unsigned long addr)
{
	struct page *page;
	int nid;

	if (!pmd_present(pmd))
		return NULL;

	page = vm_normal_page_pmd(vma, addr, pmd);
	if (!page)
		return NULL;

	if (PageReserved(page))
		return NULL;

	nid = page_to_nid(page);
	if (!node_isset(nid, node_states[N_MEMORY]))
		return NULL;

	return page;
}
#endif

static int gather_pte_stats(pmd_t *pmd, unsigned long addr,
		unsigned long end, struct mm_walk *walk)
{
	struct numa_maps *md = walk->private;
	struct vm_area_struct *vma = walk->vma;
	spinlock_t *ptl;
	pte_t *orig_pte;
	pte_t *pte;

#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	ptl = pmd_trans_huge_lock(pmd, vma);
	if (ptl) {
		struct page *page;

		page = can_gather_numa_stats_pmd(*pmd, vma, addr);
		if (page)
			gather_stats(page, md, pmd_dirty(*pmd),
				     HPAGE_PMD_SIZE/PAGE_SIZE);
		spin_unlock(ptl);
		return 0;
	}
#endif
	orig_pte = pte = pte_offset_map_lock(walk->mm, pmd, addr, &ptl);
	if (!pte) {
		walk->action = ACTION_AGAIN;
		return 0;
	}
	do {
		pte_t ptent = ptep_get(pte);
		struct page *page = can_gather_numa_stats(ptent, vma, addr);
		if (!page)
			continue;
		gather_stats(page, md, pte_dirty(ptent), 1);

	} while (pte++, addr += PAGE_SIZE, addr != end);
	pte_unmap_unlock(orig_pte, ptl);
	cond_resched();
	return 0;
}
#ifdef CONFIG_HUGETLB_PAGE
static int gather_hugetlb_stats(pte_t *pte, unsigned long hmask,
		unsigned long addr, unsigned long end, struct mm_walk *walk)
{
	pte_t huge_pte;
	struct numa_maps *md;
	struct page *page;
	spinlock_t *ptl;

	ptl = huge_pte_lock(hstate_vma(walk->vma), walk->mm, pte);
	huge_pte = huge_ptep_get(walk->mm, addr, pte);
	if (!pte_present(huge_pte))
		goto out;

	page = pte_page(huge_pte);

	md = walk->private;
	gather_stats(page, md, pte_dirty(huge_pte), 1);
out:
	spin_unlock(ptl);
	return 0;
}

#else
static int gather_hugetlb_stats(pte_t *pte, unsigned long hmask,
		unsigned long addr, unsigned long end, struct mm_walk *walk)
{
	return 0;
}
#endif

static const struct mm_walk_ops show_numa_ops = {
	.hugetlb_entry = gather_hugetlb_stats,
	.pmd_entry = gather_pte_stats,
	.walk_lock = PGWALK_RDLOCK,
};

static const struct mm_walk_ops show_numa_vma_lock_ops = {
	.hugetlb_entry = gather_hugetlb_stats,
	.pmd_entry = gather_pte_stats,
	.walk_lock = PGWALK_VMA_RDLOCK_VERIFY,
};

static const struct mm_walk_ops *
get_show_numa_ops(struct proc_maps_private *priv)
{
	if (priv->lock_ctx.mmap_locked)
		return &show_numa_ops;
	return &show_numa_vma_lock_ops;
}

/*
 * Display pages allocated per node and memory policy via /proc.
 */
static int show_numa_map(struct seq_file *m, void *v)
{
	struct numa_maps_private *numa_priv = m->private;
	struct proc_maps_private *proc_priv = &numa_priv->proc_maps;
	struct vm_area_struct *vma = v;
	struct numa_maps *md = &numa_priv->md;
	struct file *file = vma->vm_file;
	struct mm_struct *mm = vma->vm_mm;
	char buffer[64];
	struct mempolicy *pol;
	pgoff_t ilx;
	int nid;

	if (!mm)
		return 0;

	/* Ensure we start with an empty set of numa_maps statistics. */
	memset(md, 0, sizeof(*md));

	pol = __get_vma_policy(vma, vma->vm_start, &ilx);
	if (pol) {
		mpol_to_str(buffer, sizeof(buffer), pol);
		mpol_cond_put(pol);
	} else {
		mpol_to_str(buffer, sizeof(buffer), proc_priv->task_mempolicy);
	}

	seq_printf(m, "%08lx %s", vma->vm_start, buffer);

	if (file) {
		seq_puts(m, " file=");
		seq_path(m, file_user_path(file), "\n\t= ");
	} else if (vma_is_initial_heap(vma)) {
		seq_puts(m, " heap");
	} else if (vma_is_initial_stack(vma)) {
		seq_puts(m, " stack");
	}

	if (vma_is_hugetlb(vma))
		seq_puts(m, " huge");

	/* Skip walking pages if gate VMA */
	if (vma != get_gate_vma(proc_priv->lock_ctx.mm)) {
		/* Might sleep. Drop RCU read lock but keep the VMA locked. */
		drop_rcu(proc_priv);
		walk_page_vma(vma, get_show_numa_ops(proc_priv), md);
		reacquire_rcu(proc_priv);
	}

	if (!md->pages)
		goto out;

	if (md->anon)
		seq_printf(m, " anon=%lu", md->anon);

	if (md->dirty)
		seq_printf(m, " dirty=%lu", md->dirty);

	if (md->pages != md->anon && md->pages != md->dirty)
		seq_printf(m, " mapped=%lu", md->pages);

	if (md->mapcount_max > 1)
		seq_printf(m, " mapmax=%lu", md->mapcount_max);

	if (md->swapcache)
		seq_printf(m, " swapcache=%lu", md->swapcache);

	if (md->active < md->pages && !vma_is_hugetlb(vma))
		seq_printf(m, " active=%lu", md->active);

	if (md->writeback)
		seq_printf(m, " writeback=%lu", md->writeback);

	for_each_node_state(nid, N_MEMORY)
		if (md->node[nid])
			seq_printf(m, " N%d=%lu", nid, md->node[nid]);

	seq_printf(m, " kernelpagesize_kB=%lu", vma_kernel_pagesize(vma) >> 10);
out:
	seq_putc(m, '\n');
	return 0;
}

static const struct seq_operations proc_pid_numa_maps_op = {
	.start  = m_start,
	.next   = m_next,
	.stop   = m_stop,
	.show   = show_numa_map,
};

static int pid_numa_maps_open(struct inode *inode, struct file *file)
{
	return proc_maps_open(inode, file, &proc_pid_numa_maps_op,
				sizeof(struct numa_maps_private));
}

const struct file_operations proc_pid_numa_maps_operations = {
	.open		= pid_numa_maps_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= proc_map_release,
};

#endif /* CONFIG_NUMA */
