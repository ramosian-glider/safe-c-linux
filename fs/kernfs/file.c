// SPDX-License-Identifier: GPL-2.0-only
/*
 * fs/kernfs/file.c - kernfs file implementation
 *
 * Copyright (c) 2001-3 Patrick Mochel
 * Copyright (c) 2007 SUSE Linux Products GmbH
 * Copyright (c) 2007, 2013 Tejun Heo <tj@kernel.org>
 */

#include <linux/fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/poll.h>
#include <linux/pagemap.h>
#include <linux/sched/mm.h>
#include <linux/fsnotify.h>
#include <linux/uio.h>

#include "kernfs-internal.h"

struct kernfs_open_node {
	struct rcu_head		rcu_head;
	atomic_t		event;
	wait_queue_head_t	poll;
	struct list_head	files; /* goes through kernfs_open_file.list */
	unsigned int		nr_mmapped;
	unsigned int		nr_to_release;
};

/*
 * kernfs_notify() may be called from any context and bounces notifications
 * through a work item.  To minimize space overhead in kernfs_node, the
 * pending queue is implemented as a singly linked list of kernfs_nodes.
 * The list is terminated with the self pointer so that whether a
 * kernfs_node is on the list or not can be determined by testing the next
 * pointer for %NULL.
 */
#ifdef __SAFE_C__
__unsafe static struct kernfs_node kernfs_notify_eol;
#define KERNFS_NOTIFY_EOL			(&kernfs_notify_eol)

__unsafe static DEFINE_SPINLOCK(kernfs_notify_lock);
struct kernfs_notify_list_box {
	struct kernfs_node *_Unchecked ptr;
};
__unsafe static struct kernfs_notify_list_box __safec_kernfs_notify_list = {
	.ptr = KERNFS_NOTIFY_EOL,
};
#define kernfs_notify_list (__safec_kernfs_notify_list.ptr)
#else
#define KERNFS_NOTIFY_EOL			((void *)&kernfs_notify_list)

static DEFINE_SPINLOCK(kernfs_notify_lock);
static struct kernfs_node *kernfs_notify_list = KERNFS_NOTIFY_EOL;
#endif

/* Compatibility wrappers - use the common hashed node lock */
static inline struct mutex *kernfs_open_file_mutex_ptr(struct kernfs_node *kn)
{
	return kernfs_node_lock_ptr(kn);
}

static inline struct mutex *kernfs_open_file_mutex_lock(struct kernfs_node *kn)
{
	return kernfs_node_lock(kn);
}

static __always_inline struct kernfs_node *
kf_of_kn(const struct kernfs_open_file *of)
{
	__unsafe { return of->kn; }
}

static __always_inline struct file *
kf_of_file(const struct kernfs_open_file *of)
{
	__unsafe { return of->file; }
}

__unsafe static __always_inline struct file *
kf_iocb_file(const struct kiocb *iocb)
{
	return iocb->ki_filp;
}

__unsafe static __always_inline size_t kf_iov_iter_count(const struct iov_iter *i)
{
	return iov_iter_count(i);
}

__unsafe static __always_inline struct kernfs_open_file *
kf_sf_of(const struct seq_file *sf)
{
	return sf->private;
}

__unsafe static __always_inline void *_Static kf_err_void(long err)
{
	return ERR_PTR(err);
}

static __always_inline void *_Static kf_null_void(void)
{
	__unsafe { return NULL; }
}

__unsafe static __always_inline bool kf_is_enodev_ptr(const void *p)
{
	return p == ERR_PTR(-ENODEV);
}

__unsafe static __always_inline int
kf_seq_show_call(struct seq_file *sf, void *v)
{
	struct kernfs_open_file *__single of = sf->private;

	of->event = atomic_read(&rcu_dereference_protected(of->kn->attr.open,
							    !list_empty(&of->list))->event);
	return of->kn->attr.ops->seq_show(sf, v);
}

static __always_inline struct file *__safec_nullable
kf_vma_file(const struct vm_area_struct *vma)
{
	__unsafe { return vma->vm_file; }
}

__unsafe static __always_inline bool kf_vma_has_close(const struct vm_area_struct *vma)
{
	return vma->vm_ops && vma->vm_ops->close;
}

static __always_inline bool
kf_of_released(const struct kernfs_open_file *_Unchecked of)
{
	__unsafe { return of->released; }
}

static __always_inline bool
kf_of_mmapped(const struct kernfs_open_file *_Unchecked of)
{
	__unsafe { return of->mmapped; }
}

__unsafe static __always_inline struct file *__safec_nullable
kf_vmf_file(const struct vm_fault *vmf)
{
	return vmf->vma->vm_file;
}

__unsafe static __always_inline struct kernfs_node *
kf_inode_private(const struct inode *inode)
{
	return inode->i_private;
}

__unsafe static __always_inline struct dentry *__safec_nullable
kf_file_dentry(const struct file *filp)
{
	return filp->f_path.dentry;
}

/**
 * of_on - Get the kernfs_open_node of the specified kernfs_open_file
 * @of: target kernfs_open_file
 *
 * Return: the kernfs_open_node of the kernfs_open_file
 */
__unsafe static struct kernfs_open_node *of_on(struct kernfs_open_file *of)
{
	return rcu_dereference_protected(of->kn->attr.open,
					 !list_empty(&of->list));
}

/* Get active reference to kernfs node for an open file */
static struct kernfs_open_file *__safec_nullable kernfs_get_active_of(struct kernfs_open_file *of)
{
	/* Skip if file was already released */
	if (unlikely(of->released))
		return NULL;

	if (!kernfs_get_active(kf_of_kn(of)))
		return NULL;

	return of;
}

static void kernfs_put_active_of(struct kernfs_open_file *of)
{
	return kernfs_put_active(kf_of_kn(of));
}

/**
 * kernfs_deref_open_node_locked - Get kernfs_open_node corresponding to @kn
 *
 * @kn: target kernfs_node.
 *
 * Fetch and return ->attr.open of @kn when caller holds the
 * kernfs_open_file_mutex_ptr(kn).
 *
 * Update of ->attr.open happens under kernfs_open_file_mutex_ptr(kn). So when
 * the caller guarantees that this mutex is being held, other updaters can't
 * change ->attr.open and this means that we can safely deref ->attr.open
 * outside RCU read-side critical section.
 *
 * The caller needs to make sure that kernfs_open_file_mutex is held.
 *
 * Return: @kn->attr.open when kernfs_open_file_mutex is held.
 */
__unsafe static struct kernfs_open_node *__safec_nullable
kernfs_deref_open_node_locked(struct kernfs_node *kn)
{
	return rcu_dereference_protected(kn->attr.open,
				lockdep_is_held(kernfs_open_file_mutex_ptr(kn)));
}

__unsafe static struct kernfs_open_file *kernfs_of(struct file *file)
{
	struct seq_file *__single sf = file->private_data;

	return sf->private;
}

__unsafe static __always_inline void
kf_vma_ops_open(struct vm_area_struct *vma)
{
	struct file *__safec_nullable file = vma->vm_file;
	struct kernfs_open_file *of;

	if (!file)
		return;
	of = kernfs_of(file);
	if (of->vm_ops && of->vm_ops->open)
		of->vm_ops->open(vma);
}

__unsafe static __always_inline vm_fault_t
kf_vmf_ops_fault(struct vm_fault *vmf)
{
	struct file *__safec_nullable file = vmf->vma->vm_file;
	struct kernfs_open_file *of;

	if (!file)
		return VM_FAULT_SIGBUS;
	of = kernfs_of(file);
	if (of->vm_ops && of->vm_ops->fault)
		return of->vm_ops->fault(vmf);
	return VM_FAULT_SIGBUS;
}

__unsafe static __always_inline vm_fault_t
kf_vmf_ops_mkwrite(struct vm_fault *vmf)
{
	struct file *__safec_nullable file = vmf->vma->vm_file;
	struct kernfs_open_file *of;

	if (!file)
		return VM_FAULT_SIGBUS;
	of = kernfs_of(file);
	if (of->vm_ops && of->vm_ops->page_mkwrite)
		return of->vm_ops->page_mkwrite(vmf);
	file_update_time(file);
	return 0;
}

__unsafe static __always_inline int
kf_vma_ops_access(struct vm_area_struct *vma, unsigned long addr, void *buf,
		  int len, int write)
{
	struct file *__safec_nullable file = vma->vm_file;
	struct kernfs_open_file *of;

	if (!file)
		return -EINVAL;
	of = kernfs_of(file);
	if (of->vm_ops && of->vm_ops->access)
		return of->vm_ops->access(vma, addr, buf, len, write);
	return -EINVAL;
}

static __always_inline void
kf_vma_put_active(struct vm_area_struct *vma)
{
	struct file *__safec_nullable file = kf_vma_file(vma);

	if (file)
		kernfs_put_active_of(kernfs_of(file));
}

static __always_inline void
kf_vmf_put_active(struct vm_fault *vmf)
{
	struct file *__safec_nullable file = kf_vmf_file(vmf);

	if (file)
		kernfs_put_active_of(kernfs_of(file));
}

/*
 * Determine the kernfs_ops for the given kernfs_node.  This function must
 * be called while holding an active reference.
 */
static const struct kernfs_ops *kernfs_ops(struct kernfs_node *kn)
{
	if (kn->flags & KERNFS_LOCKDEP)
		lockdep_assert_held(kn);
	__unsafe {
		return kn->attr.ops;
	}
}

/*
 * As kernfs_seq_stop() is also called after kernfs_seq_start() or
 * kernfs_seq_next() failure, it needs to distinguish whether it's stopping
 * a seq_file iteration which is fully initialized with an active reference
 * or an aborted kernfs_seq_start() due to get_active failure.  The
 * position pointer is the only context for each seq_file iteration and
 * thus the stop condition should be encoded in it.  As the return value is
 * directly visible to userland, ERR_PTR(-ENODEV) is the only acceptable
 * choice to indicate get_active failure.
 *
 * Unfortunately, this is complicated due to the optional custom seq_file
 * operations which may return ERR_PTR(-ENODEV) too.  kernfs_seq_stop()
 * can't distinguish whether ERR_PTR(-ENODEV) is from get_active failure or
 * custom seq_file operations and thus can't decide whether put_active
 * should be performed or not only on ERR_PTR(-ENODEV).
 *
 * This is worked around by factoring out the custom seq_stop() and
 * put_active part into kernfs_seq_stop_active(), skipping it from
 * kernfs_seq_stop() if ERR_PTR(-ENODEV) while invoking it directly after
 * custom seq_file operations fail with ERR_PTR(-ENODEV) - this ensures
 * that kernfs_seq_stop_active() is skipped only after get_active failure.
 */
static void kernfs_seq_stop_active(struct seq_file *sf, void *v)
{
	struct kernfs_open_file *__single of = kf_sf_of(sf);
	const struct kernfs_ops *ops = kernfs_ops(kf_of_kn(of));

	if (ops->seq_stop)
		ops->seq_stop(sf, v);
	kernfs_put_active_of(kf_sf_of(sf));
}

__unsafe static __always_inline void *__safec_nullable
kf_seq_start_call(struct seq_file *sf, loff_t *ppos)
{
	const struct kernfs_ops *ops = kernfs_ops(kf_of_kn(kf_sf_of(sf)));
	void *__single next = ops->seq_start(sf, ppos);

	if (kf_is_enodev_ptr(next))
		kernfs_seq_stop_active(sf, next);
	return next;
}

__unsafe static __always_inline void *__safec_nullable
kf_seq_next_call(struct seq_file *sf, void *v, loff_t *ppos)
{
	const struct kernfs_ops *ops = kernfs_ops(kf_of_kn(kf_sf_of(sf)));
	void *__single next = ops->seq_next(sf, v, ppos);

	if (kf_is_enodev_ptr(next))
		kernfs_seq_stop_active(sf, next);
	return next;
}

__unsafe static __always_inline struct kernfs_open_file *
kf_iocb_of(const struct kiocb *iocb)
{
	return kernfs_of(iocb->ki_filp);
}

static void *__safec_nullable kernfs_seq_start(struct seq_file *sf, loff_t *ppos)
{
	struct kernfs_open_file *__single of = kf_sf_of(sf);
	const struct kernfs_ops *ops;

	/*
	 * @of->mutex nests outside active ref and is primarily to ensure that
	 * the ops aren't called concurrently for the same open file.
	 */
	mutex_lock(&of->mutex);
	if (!kernfs_get_active_of(of))
		return kf_err_void(-ENODEV);

	ops = kernfs_ops(kf_of_kn(of));
	if (ops->seq_start)
		return kf_seq_start_call(sf, ppos);
	return single_start(sf, ppos);
}

static void *__safec_nullable kernfs_seq_next(struct seq_file *sf, void *v, loff_t *ppos)
{
	struct kernfs_open_file *__single of = kf_sf_of(sf);
	const struct kernfs_ops *ops = kernfs_ops(kf_of_kn(of));

	if (ops->seq_next) {
		return kf_seq_next_call(sf, v, ppos);
	} else {
		/*
		 * The same behavior and code as single_open(), always
		 * terminate after the initial read.
		 */
		++*ppos;
		return kf_null_void();
	}
}

static void kernfs_seq_stop(struct seq_file *sf, void *v)
{
	struct kernfs_open_file *__single of = kf_sf_of(sf);

	if (!kf_is_enodev_ptr(v))
		kernfs_seq_stop_active(sf, v);
	mutex_unlock(&kf_sf_of(sf)->mutex);
}

static int kernfs_seq_show(struct seq_file *sf, void *v)
{
	return kf_seq_show_call(sf, v);
}

static const struct seq_operations kernfs_seq_ops = {
	.start = kernfs_seq_start,
	.next = kernfs_seq_next,
	.stop = kernfs_seq_stop,
	.show = kernfs_seq_show,
};

/*
 * As reading a bin file can have side-effects, the exact offset and bytes
 * specified in read(2) call should be passed to the read callback making
 * it difficult to use seq_file.  Implement simplistic custom buffering for
 * bin files.
 */
__unsafe static __always_inline char *_Owned __bidi_indexable __safec_nullable
kf_alloc_io_buf(struct kernfs_open_file *of, size_t len, bool *used_prealloc)
{
	char *raw;
	size_t bsz;

	if (of->prealloc_buf) {
		mutex_lock(&of->prealloc_mutex);
		*used_prealloc = true;
		bsz = of->atomic_write_len ?: PAGE_SIZE;
		return __unsafe_forge_bidi_indexable(char *, of->prealloc_buf,
						     bsz);
	}
	*used_prealloc = false;
	raw = kmalloc(len, GFP_KERNEL);
	if (!raw)
		return NULL;
	return __unsafe_forge_bidi_indexable(char *, raw, len);
}

__unsafe static __always_inline void
kf_drop_owned_buf(char *_Owned __safec_nullable buf)
{
}

__unsafe static __always_inline void
kf_kfree_owned_buf(char *_Owned __safec_nullable buf)
{
	kfree(buf);
}

static __always_inline void
kf_free_io_buf(struct kernfs_open_file *of,
	       char *_Owned __safec_nullable buf, bool used_prealloc)
{
	if (used_prealloc) {
		kf_drop_owned_buf(buf);
		__unsafe { mutex_unlock(&of->prealloc_mutex); }
	} else {
		kf_kfree_owned_buf(buf);
	}
}

static ssize_t kernfs_file_read_iter(struct kiocb *iocb, struct iov_iter *iter)
{
	struct kernfs_open_file *of = kernfs_of(kf_iocb_file(iocb));
	ssize_t len = min_t(size_t, kf_iov_iter_count(iter), PAGE_SIZE);
	const struct kernfs_ops *ops;
	char *_Owned __bidi_indexable __safec_nullable buf;
	bool used_prealloc = false;

	buf = kf_alloc_io_buf(of, len, &used_prealloc);
	if (!buf)
		return -ENOMEM;

	/*
	 * @of->mutex nests outside active ref and is used both to ensure that
	 * the ops aren't called concurrently for the same open file.
	 */
	mutex_lock(&of->mutex);
	if (!kernfs_get_active_of(of)) {
		len = -ENODEV;
		mutex_unlock(&of->mutex);
		goto out_free;
	}

	of->event = atomic_read(&of_on(of)->event);

	ops = kernfs_ops(kf_of_kn(of));
	if (ops->read)
		len = ops->read(of, buf, len, iocb->ki_pos);
	else
		len = -EINVAL;

	kernfs_put_active_of(kf_iocb_of(iocb));
	mutex_unlock(&kf_iocb_of(iocb)->mutex);

	if (len < 0)
		goto out_free;

	if (copy_to_iter(buf, len, iter) != len) {
		len = -EFAULT;
		goto out_free;
	}

	iocb->ki_pos += len;

 out_free:
	kf_free_io_buf(kf_iocb_of(iocb), buf, used_prealloc);
	return len;
}

static ssize_t kernfs_fop_read_iter(struct kiocb *iocb, struct iov_iter *iter)
{
	if (kf_of_kn(kernfs_of(kf_iocb_file(iocb)))->flags & KERNFS_HAS_SEQ_SHOW)
		return seq_read_iter(iocb, iter);
	return kernfs_file_read_iter(iocb, iter);
}

/*
 * Copy data in from userland and pass it to the matching kernfs write
 * operation.
 *
 * There is no easy way for us to know if userspace is only doing a partial
 * write, so we don't support them. We expect the entire buffer to come on
 * the first write.  Hint: if you're writing a value, first read the file,
 * modify only the value you're changing, then write entire buffer
 * back.
 */
static ssize_t kernfs_fop_write_iter(struct kiocb *iocb, struct iov_iter *iter)
{
	struct kernfs_open_file *of = kernfs_of(kf_iocb_file(iocb));
	ssize_t len = kf_iov_iter_count(iter);
	const struct kernfs_ops *ops;
	char *_Owned __bidi_indexable __safec_nullable buf;
	bool used_prealloc = false;

	if (of->atomic_write_len) {
		if (len > of->atomic_write_len)
			return -E2BIG;
	} else {
		len = min_t(size_t, len, PAGE_SIZE);
	}

	buf = kf_alloc_io_buf(of, len + 1, &used_prealloc);
	if (!buf)
		return -ENOMEM;

	if (copy_from_iter(buf, len, iter) != len) {
		len = -EFAULT;
		goto out_free;
	}
	buf[len] = '\0';	/* guarantee string termination */

	/*
	 * @of->mutex nests outside active ref and is used both to ensure that
	 * the ops aren't called concurrently for the same open file.
	 */
	mutex_lock(&of->mutex);
	if (!kernfs_get_active_of(of)) {
		mutex_unlock(&of->mutex);
		len = -ENODEV;
		goto out_free;
	}

	ops = kernfs_ops(kf_of_kn(of));
	if (ops->write)
		len = ops->write(of, buf, len, iocb->ki_pos);
	else
		len = -EINVAL;

	kernfs_put_active_of(kf_iocb_of(iocb));
	mutex_unlock(&kf_iocb_of(iocb)->mutex);

	if (len > 0)
		iocb->ki_pos += len;

out_free:
	kf_free_io_buf(kf_iocb_of(iocb), buf, used_prealloc);
	return len;
}

static void kernfs_vma_open(struct vm_area_struct *vma)
{
	struct file *__safec_nullable file = kf_vma_file(vma);
	struct kernfs_open_file *of;

	if (unlikely(!file)) {
		WARN_ON_ONCE(1);
		return;
	}
	of = kernfs_of(file);

	if (!of->vm_ops)
		return;

	if (!kernfs_get_active_of(of))
		return;

	kf_vma_ops_open(vma);

	kf_vma_put_active(vma);
}

static vm_fault_t kernfs_vma_fault(struct vm_fault *vmf)
{
	struct file *__safec_nullable file = kf_vmf_file(vmf);
	struct kernfs_open_file *of;
	vm_fault_t ret;

	if (unlikely(!file)) {
		WARN_ON_ONCE(1);
		return VM_FAULT_SIGBUS;
	}
	of = kernfs_of(file);

	if (!of->vm_ops)
		return VM_FAULT_SIGBUS;

	if (!kernfs_get_active_of(of))
		return VM_FAULT_SIGBUS;

	ret = kf_vmf_ops_fault(vmf);

	kf_vmf_put_active(vmf);
	return ret;
}

static vm_fault_t kernfs_vma_page_mkwrite(struct vm_fault *vmf)
{
	struct file *__safec_nullable file = kf_vmf_file(vmf);
	struct kernfs_open_file *of;
	vm_fault_t ret;

	if (unlikely(!file)) {
		WARN_ON_ONCE(1);
		return VM_FAULT_SIGBUS;
	}
	of = kernfs_of(file);

	if (!of->vm_ops)
		return VM_FAULT_SIGBUS;

	if (!kernfs_get_active_of(of))
		return VM_FAULT_SIGBUS;

	ret = kf_vmf_ops_mkwrite(vmf);

	kf_vmf_put_active(vmf);
	return ret;
}

static int kernfs_vma_access(struct vm_area_struct *vma, unsigned long addr,
			     void *buf, int len, int write)
{
	struct file *__safec_nullable file = kf_vma_file(vma);
	struct kernfs_open_file *of;
	int ret;

	if (unlikely(!file)) {
		WARN_ON_ONCE(1);
		return -EINVAL;
	}
	of = kernfs_of(file);

	if (!of->vm_ops)
		return -EINVAL;

	if (!kernfs_get_active_of(of))
		return -EINVAL;

	ret = kf_vma_ops_access(vma, addr, buf, len, write);

	kf_vma_put_active(vma);
	return ret;
}

static const struct vm_operations_struct kernfs_vm_ops = {
	.open		= kernfs_vma_open,
	.fault		= kernfs_vma_fault,
	.page_mkwrite	= kernfs_vma_page_mkwrite,
	.access		= kernfs_vma_access,
};

static int kernfs_fop_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct kernfs_open_file *of = kernfs_of(file);
	const struct kernfs_ops *ops;
	int rc;

	/*
	 * mmap path and of->mutex are prone to triggering spurious lockdep
	 * warnings and we don't want to add spurious locking dependency
	 * between the two.  Check whether mmap is actually implemented
	 * without grabbing @of->mutex by testing HAS_MMAP flag.  See the
	 * comment in kernfs_fop_open() for more details.
	 */
	if (!(kf_of_kn(of)->flags & KERNFS_HAS_MMAP))
		return -ENODEV;

	mutex_lock(&of->mutex);

	rc = -ENODEV;
	if (!kernfs_get_active_of(of))
		goto out_unlock;

	ops = kernfs_ops(kf_of_kn(of));
	if (!ops->mmap) {
		rc = -ENODEV;
		goto out_put;
	}
	rc = ops->mmap(of, vma);
	if (rc)
		goto out_put;

	/*
	 * PowerPC's pci_mmap of legacy_mem uses shmem_zero_setup()
	 * to satisfy versions of X which crash if the mmap fails: that
	 * substitutes a new vm_file, and we don't then want bin_vm_ops.
	 */
	if (kf_vma_file(vma) != file)
		goto out_put;

	rc = -EINVAL;
	if (of->mmapped && of->vm_ops != vma->vm_ops)
		goto out_put;

	/*
	 * It is not possible to successfully wrap close.
	 * So error if someone is trying to use close.
	 */
	if (kf_vma_has_close(vma))
		goto out_put;

	rc = 0;
	if (!of->mmapped) {
		of->mmapped = true;
		of_on(of)->nr_mmapped++;
		__unsafe {
			of->vm_ops = vma->vm_ops;
		}
	}
	vma->vm_ops = &kernfs_vm_ops;
out_put:
	kernfs_put_active_of(of);
out_unlock:
	mutex_unlock(&of->mutex);

	return rc;
}

__unsafe static __always_inline bool kf_has_open_node(const struct kernfs_node *kn)
{
	return !!rcu_access_pointer(kn->attr.open);
}

__unsafe static __always_inline struct kernfs_open_node *_Owned __safec_nullable
kf_alloc_open_node(void)
{
	return kzalloc_obj(struct kernfs_open_node);
}

__unsafe static __always_inline void
kf_free_open_node(struct kernfs_open_node *_Owned __safec_nullable on)
{
	kfree(on);
}

__unsafe static __always_inline struct kernfs_open_node *__safec_nullable
kf_attach_open_node(struct kernfs_node *kn,
		    struct kernfs_open_node *_Owned __safec_nullable new_on)
{
	struct kernfs_open_node *on = kernfs_deref_open_node_locked(kn);

	if (!on) {
		on = new_on;
		new_on = NULL;
		if (!on) {
			on = kzalloc_obj(*on);
			if (!on)
				return NULL;
		}
		atomic_set(&on->event, 1);
		init_waitqueue_head(&on->poll);
		INIT_LIST_HEAD(&on->files);
		rcu_assign_pointer(kn->attr.open, on);
	}
	if (new_on)
		kfree(new_on);
	return on;
}

static __always_inline void
kf_link_open_file(struct kernfs_open_node *on, struct kernfs_open_file *of)
{
	__unsafe { list_add_tail(&of->list, &on->files); }
}

__unsafe static __always_inline void
kf_unlink_open_node(struct kernfs_node *kn,
		    struct kernfs_open_file *_Unchecked of)
{
	struct kernfs_open_node *__safec_nullable on =
		kernfs_deref_open_node_locked(kn);

	if (!on)
		return;
	list_del(&of->list);
	if (list_empty(&on->files)) {
		rcu_assign_pointer(kn->attr.open, NULL);
		kfree_rcu(on, rcu_head);
	}
}

__unsafe static __always_inline void
kf_detach_empty_open_node(struct kernfs_node *kn)
{
	struct kernfs_open_node *__safec_nullable on =
		kernfs_deref_open_node_locked(kn);

	if (on && list_empty(&on->files)) {
		rcu_assign_pointer(kn->attr.open, NULL);
		kfree_rcu(on, rcu_head);
	}
}

/**
 *	kernfs_get_open_node - get or create kernfs_open_node
 *	@kn: target kernfs_node
 *	@of: kernfs_open_file for this instance of open
 *
 *	If @kn->attr.open exists, increment its reference count; otherwise,
 *	create one.  @of is chained to the files list.
 *
 *	Locking:
 *	Kernel thread context (may sleep).
 *
 *	Return:
 *	%0 on success, -errno on failure.
 */
static int kernfs_get_open_node(struct kernfs_node *kn,
				struct kernfs_open_file *of)
{
	struct kernfs_open_node *_Owned __safec_nullable new_on = NULL;
	struct kernfs_open_node *__safec_nullable on;

	/*
	 * Peek without the mutex: if nothing has this open, we will need a
	 * node and can allocate before taking a mutex shared by every node
	 * hashing to it.
	 */
	if (!kf_has_open_node(kn))
		new_on = kf_alloc_open_node();

	kernfs_open_file_mutex_lock(kn);
	on = kf_attach_open_node(kn, new_on);
	if (!on) {
		mutex_unlock(kernfs_open_file_mutex_ptr(kn));
		return -ENOMEM;
	}

	kf_link_open_file(on, of);
	if (kn->flags & KERNFS_HAS_RELEASE)
		on->nr_to_release++;

	mutex_unlock(kernfs_open_file_mutex_ptr(kn));
	return 0;
}

/**
 *	kernfs_unlink_open_file - Unlink @of from @kn.
 *
 *	@kn: target kernfs_node
 *	@of: associated kernfs_open_file
 *	@open_failed: ->open() failed, cancel ->release()
 *
 *	Unlink @of from list of @kn's associated open files. If list of
 *	associated open files becomes empty, disassociate and free
 *	kernfs_open_node.
 *
 *	LOCKING:
 *	None.
 */
static void kernfs_unlink_open_file(struct kernfs_node *kn,
				    struct kernfs_open_file *_Unchecked __safec_nullable of,
				    bool open_failed)
{
	struct kernfs_open_node *__safec_nullable on;

	kernfs_open_file_mutex_lock(kn);

	on = kernfs_deref_open_node_locked(kn);
	if (!on) {
		mutex_unlock(kernfs_open_file_mutex_ptr(kn));
		return;
	}

	if (of) {
		if (kn->flags & KERNFS_HAS_RELEASE) {
			WARN_ON_ONCE(kf_of_released(of) == open_failed);
			if (open_failed)
				on->nr_to_release--;
		}
		if (kf_of_mmapped(of))
			on->nr_mmapped--;
		kf_unlink_open_node(kn, of);
	} else {
		kf_detach_empty_open_node(kn);
	}

	mutex_unlock(kernfs_open_file_mutex_ptr(kn));
}

__unsafe static __always_inline struct kernfs_open_file *_Owned __safec_nullable
kf_alloc_of(void)
{
	return kzalloc_obj(struct kernfs_open_file);
}

__unsafe static __always_inline void
kf_free_of(struct kernfs_open_file *_Owned __safec_nullable of)
{
	if (of) {
		kfree(of->prealloc_buf);
		kfree(of);
	}
}

__unsafe static __always_inline int
kf_setup_of_open(struct kernfs_open_file *of, struct file *file,
		 const struct kernfs_ops *ops)
{
	int error;

	if (ops->prealloc) {
		int len = of->atomic_write_len ?: PAGE_SIZE;

		of->prealloc_buf = kmalloc(len + 1, GFP_KERNEL);
		if (!of->prealloc_buf)
			return -ENOMEM;
		mutex_init(&of->prealloc_mutex);
	}

	if (ops->seq_show)
		error = seq_open(file, &kernfs_seq_ops);
	else
		error = seq_open(file, NULL);
	if (error)
		return error;

	of->seq_file = file->private_data;
	of->seq_file->private = of;
	return 0;
}

__unsafe static __always_inline void
kf_handoff_of(struct kernfs_open_file *_Owned of)
{
}

static int kernfs_fop_open(struct inode *inode, struct file *file)
{
	struct kernfs_node *__single kn = kf_inode_private(inode);
	struct kernfs_root *root;
	const struct kernfs_ops *ops;
	struct kernfs_open_file *_Owned __safec_nullable of;
	bool has_read, has_write, has_mmap;
	int error = -EACCES;

	if (!kernfs_get_active(kn))
		return -ENODEV;

	ops = kernfs_ops(kn);

	has_read = ops->seq_show || ops->read || ops->mmap;
	has_write = ops->write || ops->mmap;
	has_mmap = ops->mmap;

	/* see the flag definition for details */
	root = kernfs_root(kn);
	if (root->flags & KERNFS_ROOT_EXTRA_OPEN_PERM_CHECK) {
		if ((file->f_mode & FMODE_WRITE) &&
		    (!(inode->i_mode & S_IWUGO) || !has_write))
			goto err_out;

		if ((file->f_mode & FMODE_READ) &&
		    (!(inode->i_mode & S_IRUGO) || !has_read))
			goto err_out;
	}

	/* allocate a kernfs_open_file for the file */
	error = -ENOMEM;
	of = kf_alloc_of();
	if (!of)
		goto err_out;

	/*
	 * The following is done to give a different lockdep key to
	 * @of->mutex for files which implement mmap.  This is a rather
	 * crude way to avoid false positive lockdep warning around
	 * mm->mmap_lock - mmap nests @of->mutex under mm->mmap_lock and
	 * reading /sys/block/sda/trace/act_mask grabs sr_mutex, under
	 * which mm->mmap_lock nests, while holding @of->mutex.  As each
	 * open file has a separate mutex, it's okay as long as those don't
	 * happen on the same file.  At this point, we can't easily give
	 * each file a separate locking class.  Let's differentiate on
	 * whether the file has mmap or not for now.
	 *
	 * For similar reasons, writable and readonly files are given different
	 * lockdep key, because the writable file /sys/power/resume may call vfs
	 * lookup helpers for arbitrary paths and readonly files can be read by
	 * overlayfs from vfs helpers when sysfs is a lower layer of overalyfs.
	 *
	 * All three cases look the same.  They're supposed to
	 * look that way and give @of->mutex different static lockdep keys.
	 */
	__unsafe {
		if (has_mmap)
			mutex_init(&of->mutex);
		else if (file->f_mode & FMODE_WRITE)
			mutex_init(&of->mutex);
		else
			mutex_init(&of->mutex);
	}

	of->kn = kn;
	of->file = file;

	/*
	 * Write path needs to atomic_write_len outside active reference.
	 * Cache it in open_file.  See kernfs_fop_write_iter() for details.
	 */
	of->atomic_write_len = ops->atomic_write_len;

	error = -EINVAL;
	/*
	 * ->seq_show is incompatible with ->prealloc,
	 * as seq_read does its own allocation.
	 * ->read must be used instead.
	 */
	if (ops->prealloc && ops->seq_show)
		goto err_free;

	error = kf_setup_of_open(of, file, ops);
	if (error)
		goto err_free;

	/* seq_file clears PWRITE unconditionally, restore it if WRITE */
	if (file->f_mode & FMODE_WRITE)
		file->f_mode |= FMODE_PWRITE;

	/* make sure we have open node struct */
	error = kernfs_get_open_node(kn, of);
	if (error)
		goto err_seq_release;

	ops = kernfs_ops(kn);
	if (ops->open) {
		/* nobody has access to @of yet, skip @of->mutex */
		error = ops->open(of);
		if (error)
			goto err_put_node;
	}

	kf_handoff_of(of);
	/* open succeeded, put active references */
	kernfs_put_active(kn);
	return 0;

err_put_node:
	kernfs_unlink_open_file(kn, of, true);
err_seq_release:
	seq_release(inode, file);
err_free:
	kf_free_of(of);
err_out:
	kernfs_put_active(kf_inode_private(inode));
	return error;
}

/* used from release/drain to ensure that ->release() is called exactly once */
static void kernfs_release_file(struct kernfs_node *kn,
				struct kernfs_open_file *of)
{
	/*
	 * @of is guaranteed to have no other file operations in flight and
	 * we just want to synchronize release and drain paths.
	 * @kernfs_open_file_mutex_ptr(kn) is enough. @of->mutex can't be used
	 * here because drain path may be called from places which can
	 * cause circular dependency.
	 */
	lockdep_assert_held(kernfs_open_file_mutex_ptr(kn));

	if (!of->released) {
		/*
		 * A file is never detached without being released and we
		 * need to be able to release files which are deactivated
		 * and being drained.  Don't use kernfs_ops().
		 */
		__unsafe {
			kn->attr.ops->release(of);
		}
		of->released = true;
		of_on(of)->nr_to_release--;
	}
}

__unsafe static __always_inline void
kf_destroy_of(struct kernfs_open_file *of)
{
	kfree(of->prealloc_buf);
	kfree(of);
}

__unsafe static __always_inline void
kf_release_of(struct inode *inode, struct file *filp)
{
	struct kernfs_open_file *of = kernfs_of(filp);

	seq_release(inode, filp);
	kf_destroy_of(of);
}

static int kernfs_fop_release(struct inode *inode, struct file *filp)
{
	struct kernfs_node *__single kn = kf_inode_private(inode);
	struct kernfs_open_file *of = kernfs_of(filp);

	if (kn->flags & KERNFS_HAS_RELEASE) {
		mutex_lock(kernfs_open_file_mutex_ptr(kn));
		kernfs_release_file(kn, of);
		mutex_unlock(kernfs_open_file_mutex_ptr(kn));
	}

	kernfs_unlink_open_file(kn, of, false);
	kf_release_of(inode, filp);

	return 0;
}

__unsafe static __always_inline struct kernfs_open_node *__safec_nullable
kf_rcu_deref_open_node(struct kernfs_node *kn)
{
	return rcu_dereference(kn->attr.open);
}

bool kernfs_should_drain_open_files(struct kernfs_node *kn)
{
	struct kernfs_open_node *__safec_nullable on;
	bool ret;

	/*
	 * @kn being deactivated guarantees that @kn->attr.open can't change
	 * beneath us making the lockless test below safe.
	 * Callers post kernfs_unbreak_active_protection may be counted in
	 * kn->active by now, do not WARN_ON because of them.
	 */

	rcu_read_lock();
	on = kf_rcu_deref_open_node(kn);
	ret = on && (on->nr_mmapped || on->nr_to_release);
	rcu_read_unlock();

	return ret;
}

__unsafe static __always_inline void
kf_drain_open_node_files(struct kernfs_node *kn)
{
	struct kernfs_open_node *on = kernfs_deref_open_node_locked(kn);
	struct kernfs_open_file *of;

	if (!on)
		return;

	list_for_each_entry(of, &on->files, list) {
		struct inode *inode = file_inode(of->file);

		if (of->mmapped) {
			unmap_mapping_range(inode->i_mapping, 0, 0, 1);
			of->mmapped = false;
			on->nr_mmapped--;
		}

		if (kn->flags & KERNFS_HAS_RELEASE)
			kernfs_release_file(kn, of);
	}

	WARN_ON_ONCE(on->nr_mmapped || on->nr_to_release);
}

void kernfs_drain_open_files(struct kernfs_node *kn)
{
	kernfs_open_file_mutex_lock(kn);
	kf_drain_open_node_files(kn);
	mutex_unlock(kernfs_open_file_mutex_ptr(kn));
}

/*
 * Kernfs attribute files are pollable.  The idea is that you read
 * the content and then you use 'poll' or 'select' to wait for
 * the content to change.  When the content changes (assuming the
 * manager for the kobject supports notification), poll will
 * return EPOLLERR|EPOLLPRI, and select will return the fd whether
 * it is waiting for read, write, or exceptions.
 * Once poll/select indicates that the value has changed, you
 * need to close and re-open the file, or seek to 0 and read again.
 * Reminder: this only works for attributes which actively support
 * it, and it is not possible to test an attribute from userspace
 * to see if it supports poll (Neither 'poll' nor 'select' return
 * an appropriate error code).  When in doubt, set a suitable timeout value.
 */
static __always_inline void
kf_poll_wait_on(struct kernfs_open_file *of, poll_table *wait)
{
	__unsafe { poll_wait(of->file, &of_on(of)->poll, wait); }
}

__poll_t kernfs_generic_poll(struct kernfs_open_file *of, poll_table *wait)
{
	struct kernfs_open_node *on = of_on(of);

	kf_poll_wait_on(of, wait);
	on = of_on(of);

	if (of->event != atomic_read(&on->event))
		return DEFAULT_POLLMASK|EPOLLERR|EPOLLPRI;

	return DEFAULT_POLLMASK;
}

static __poll_t kernfs_fop_poll(struct file *filp, poll_table *wait)
{
	struct kernfs_open_file *of = kernfs_of(filp);
	struct dentry *__safec_nullable dentry;
	struct kernfs_node *__safec_nullable kn;
	__poll_t ret;

	if (!kernfs_get_active_of(of))
		return DEFAULT_POLLMASK|EPOLLERR|EPOLLPRI;

	dentry = kf_file_dentry(filp);
	kn = dentry ? kernfs_dentry_node(dentry) : NULL;
	if (!kn) {
		kernfs_put_active_of(kernfs_of(filp));
		return DEFAULT_POLLMASK|EPOLLERR|EPOLLPRI;
	}

	of = kernfs_of(filp);
	__unsafe {
		struct kernfs_node *__single of_kn = kf_of_kn(of);

		if (of_kn->attr.ops->poll)
			ret = of_kn->attr.ops->poll(of, wait);
		else
			ret = kernfs_generic_poll(of, wait);
	}

	kernfs_put_active_of(kernfs_of(filp));
	return ret;
}

static loff_t kernfs_fop_llseek(struct file *file, loff_t offset, int whence)
{
	struct kernfs_open_file *of = kernfs_of(file);
	const struct kernfs_ops *ops;
	loff_t ret;

	/*
	 * @of->mutex nests outside active ref and is primarily to ensure that
	 * the ops aren't called concurrently for the same open file.
	 */
	mutex_lock(&of->mutex);
	if (!kernfs_get_active_of(of)) {
		mutex_unlock(&of->mutex);
		return -ENODEV;
	}

	ops = kernfs_ops(kf_of_kn(of));
	if (ops->llseek)
		ret = ops->llseek(of, offset, whence);
	else
		ret = generic_file_llseek(file, offset, whence);

	kernfs_put_active_of(kernfs_of(file));
	mutex_unlock(&kernfs_of(file)->mutex);
	return ret;
}

__unsafe static __always_inline struct kernfs_node *_Owned __safec_nullable
kf_pop_notify_node(void)
{
	struct kernfs_node *kn;

	spin_lock_irq(&kernfs_notify_lock);
	kn = kernfs_notify_list;
	if (kn == KERNFS_NOTIFY_EOL) {
		spin_unlock_irq(&kernfs_notify_lock);
		return NULL;
	}
	kernfs_notify_list = kn->attr.notify_next;
	kn->attr.notify_next = NULL;
	spin_unlock_irq(&kernfs_notify_lock);
	return kn;
}

__unsafe static __always_inline void
kf_put_notify_node(struct kernfs_node *_Owned kn)
{
	kernfs_put(kn);
}

__unsafe static __always_inline void
kf_notify_root_supers(struct kernfs_node *kn)
{
	struct kernfs_root *root = kernfs_root(kn);
	struct kernfs_super_info *info;
	char name_buf[NAME_MAX + 1];
	struct qstr name;
	bool have_name;

	/*
	 * Sample the name once so kernfs_rwsem need not be held across the
	 * loop.  A name that does not fit is reported without one; fsnotify()
	 * takes the name as optional, so a watcher loses the name and not the
	 * event.
	 */
	have_name = kernfs_name(kn, name_buf, sizeof(name_buf)) >= 0;
	name = QSTR(name_buf);

	down_read(&root->kernfs_supers_rwsem);
	list_for_each_entry(info, &root->supers, node) {
		struct kernfs_node *parent;
		struct inode *p_inode = NULL;
		struct inode *inode;

		inode = ilookup(info->sb, kernfs_ino(kn));
		if (!inode)
			continue;

		parent = kernfs_get_parent(kn);
		if (parent) {
			p_inode = ilookup(info->sb, kernfs_ino(parent));
			if (p_inode) {
				fsnotify(FS_MODIFY | FS_EVENT_ON_CHILD,
					 inode, FSNOTIFY_EVENT_INODE,
					 p_inode, have_name ? &name : NULL,
					 inode, 0);
				iput(p_inode);
			}

			kernfs_put(parent);
		}

		if (!p_inode)
			fsnotify_inode(inode, FS_MODIFY);

		iput(inode);
	}
	up_read(&root->kernfs_supers_rwsem);
}

static void kernfs_notify_workfn(struct work_struct *work)
{
	struct kernfs_node *_Owned __safec_nullable kn;
repeat:
	/* pop one off the notify_list */
	kn = kf_pop_notify_node();
	if (!kn)
		return;

	/* kick fsnotify */
	kf_notify_root_supers(kn);

	kf_put_notify_node(kn);
	goto repeat;
}

__unsafe static __always_inline void
kf_kick_open_poll(struct kernfs_node *kn)
{
	struct kernfs_open_node *on;

	rcu_read_lock();
	on = rcu_dereference(kn->attr.open);
	if (on) {
		atomic_inc(&on->event);
		wake_up_interruptible(&on->poll);
	}
	rcu_read_unlock();
}

static __always_inline void
kf_schedule_notify_node(struct kernfs_node *kn, struct work_struct *w)
{
	unsigned long flags;

	spin_lock_irqsave(&kernfs_notify_lock, flags);
	__unsafe {
		if (!kn->attr.notify_next) {
			kernfs_get(kn);
			kn->attr.notify_next = kernfs_notify_list;
			kernfs_notify_list = kn;
			schedule_work(w);
		}
	}
	spin_unlock_irqrestore(&kernfs_notify_lock, flags);
}

/**
 * kernfs_notify - notify a kernfs file
 * @kn: file to notify
 *
 * Notify @kn such that poll(2) on @kn wakes up.  Maybe be called from any
 * context.
 */
void kernfs_notify(struct kernfs_node *kn)
{
	__unsafe static DECLARE_WORK(kernfs_notify_work, kernfs_notify_workfn);

	if (WARN_ON(kernfs_type(kn) != KERNFS_FILE))
		return;

	/* kick poll immediately */
	kf_kick_open_poll(kn);

	/* schedule work to kick fsnotify */
	kf_schedule_notify_node(kn, &kernfs_notify_work);
}
EXPORT_SYMBOL_GPL(kernfs_notify);

const struct file_operations kernfs_file_fops = {
	.read_iter	= kernfs_fop_read_iter,
	.write_iter	= kernfs_fop_write_iter,
	.llseek		= kernfs_fop_llseek,
	.mmap		= kernfs_fop_mmap,
	.open		= kernfs_fop_open,
	.release	= kernfs_fop_release,
	.poll		= kernfs_fop_poll,
	.fsync		= noop_fsync,
	.splice_read	= copy_splice_read,
	.splice_write	= iter_file_splice_write,
};

/**
 * __kernfs_create_file - kernfs internal function to create a file
 * @parent: directory to create the file in
 * @name: name of the file
 * @mode: mode of the file
 * @uid: uid of the file
 * @gid: gid of the file
 * @size: size of the file
 * @ops: kernfs operations for the file
 * @priv: private data for the file
 * @ns: optional namespace tag of the file
 * @key: lockdep key for the file's active_ref, %NULL to disable lockdep
 *
 * Return: the created node on success, ERR_PTR() value on error.
 */
__unsafe static __always_inline struct kernfs_node *
kf_err_kn(const struct kernfs_node *anchor, long err)
{
	return ERR_PTR(err);
}

struct kernfs_node *__kernfs_create_file(struct kernfs_node *parent,
					 const char *name,
					 umode_t mode, kuid_t uid, kgid_t gid,
					 loff_t size,
					 const struct kernfs_ops *ops,
					 void *priv, const struct ns_common *ns,
					 struct lock_class_key *key)
{
	struct kernfs_node *__safec_nullable kn;
	unsigned flags;
	int rc;

	flags = KERNFS_FILE;

	kn = kernfs_new_node(parent, name, (mode & S_IALLUGO) | S_IFREG,
			     uid, gid, flags);
	if (!kn)
		return kf_err_kn(parent, -ENOMEM);

	__unsafe {
		kn->attr.ops = ops;
		kn->attr.size = size;
	}
	kn->ns = ns;
	kn->priv = priv;

#ifdef CONFIG_DEBUG_LOCK_ALLOC
	if (key) {
		lockdep_init_map(&kn->dep_map, "kn->active", key, 0);
		kn->flags |= KERNFS_LOCKDEP;
	}
#endif

	/*
	 * kn->attr.ops is accessible only while holding active ref.  We
	 * need to know whether some ops are implemented outside active
	 * ref.  Cache their existence in flags.
	 */
	if (ops->seq_show)
		kn->flags |= KERNFS_HAS_SEQ_SHOW;
	if (ops->mmap)
		kn->flags |= KERNFS_HAS_MMAP;
	if (ops->release)
		kn->flags |= KERNFS_HAS_RELEASE;

	rc = kernfs_add_one(kn);
	if (rc) {
		kernfs_put(kn);
		return kf_err_kn(parent, rc);
	}
	return kn;
}
