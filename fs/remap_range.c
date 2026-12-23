// SPDX-License-Identifier: GPL-2.0-only
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/sched/xacct.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/uio.h>
#include <linux/fsnotify.h>
#include <linux/security.h>
#include <linux/export.h>
#include <linux/syscalls.h>
#include <linux/pagemap.h>
#include <linux/splice.h>
#include <linux/compat.h>
#include <linux/mount.h>
#include <linux/fs.h>
#include <linux/dax.h>
#include <linux/overflow.h>
#include "internal.h"

#include <linux/uaccess.h>
#include <asm/unistd.h>

__unsafe static __always_inline struct inode *
remap_file_inode(struct file *file)
{
	return file_inode(file);
}

__unsafe static __always_inline struct inode *
remap_file_mapping_host(struct file *file)
{
	return file->f_mapping->host;
}

__unsafe static __always_inline const struct mnt_idmap *
remap_file_mnt_idmap(struct file *file)
{
	return file_mnt_idmap(file);
}

__unsafe static __always_inline unsigned int
remap_i_blocksize(const struct inode *inode)
{
	return i_blocksize(inode);
}

__unsafe static __always_inline loff_t
remap_i_size_read(const struct inode *inode)
{
	return i_size_read(inode);
}

__unsafe static __always_inline struct super_block *
remap_inode_sb(const struct inode *inode)
{
	return inode->i_sb;
}

__unsafe static __always_inline vfsuid_t
remap_i_uid_into_vfsuid(const struct mnt_idmap *idmap,
			const struct inode *inode)
{
	return i_uid_into_vfsuid(idmap, inode);
}

__unsafe static __always_inline bool
remap_has_remap_op(const struct file *file)
{
	return file->f_op->remap_file_range != NULL;
}

__unsafe static __always_inline loff_t
remap_call_remap_op(struct file *file_in, loff_t pos_in,
		    struct file *file_out, loff_t pos_out,
		    loff_t len, unsigned int remap_flags)
{
	return file_in->f_op->remap_file_range(file_in, pos_in,
					       file_out, pos_out,
					       len, remap_flags);
}

__unsafe static __always_inline int
remap_filemap_write_and_wait_range(struct inode *inode, loff_t lstart,
				   loff_t lend)
{
	return filemap_write_and_wait_range(inode->i_mapping, lstart, lend);
}

__unsafe static __always_inline loff_t
remap_write_and_clone_op(struct file *file_in, loff_t pos_in,
			 struct file *file_out, loff_t pos_out,
			 loff_t len, unsigned int remap_flags)
{
	loff_t ret;

	file_start_write(file_out);
	ret = file_in->f_op->remap_file_range(file_in, pos_in,
					      file_out, pos_out,
					      len, remap_flags);
	file_end_write(file_out);
	return ret;
}

__unsafe static __always_inline kuid_t
remap_current_fsuid(void)
{
	return current_fsuid();
}

__unsafe static __always_inline bool
remap_fatal_signal_pending(void)
{
	return fatal_signal_pending(current);
}

__unsafe static __always_inline struct folio *_Owned
remap_read_folio(struct file *file, loff_t pos)
{
	return read_mapping_folio(file->f_mapping, pos >> PAGE_SHIFT, file);
}

__unsafe static __always_inline void
remap_folio_put(struct folio *_Owned folio)
{
	if (!IS_ERR(folio))
		folio_put(folio);
}

__unsafe static __always_inline int
remap_compare_folio_bytes(struct folio *src_folio, struct file *src,
			  loff_t srcoff, struct folio *dst_folio,
			  struct file *dest, loff_t dstoff, loff_t cmp_len,
			  bool *same)
{
	void *__single src_addr, *__single dst_addr;

	if (!folio_test_uptodate(src_folio) || !folio_test_uptodate(dst_folio) ||
	    src_folio->mapping != src->f_mapping ||
	    dst_folio->mapping != dest->f_mapping) {
		*same = false;
		return 0;
	}

	src_addr = kmap_local_folio(src_folio, offset_in_folio(src_folio, srcoff));
	dst_addr = kmap_local_folio(dst_folio, offset_in_folio(dst_folio, dstoff));

	flush_dcache_folio(src_folio);
	flush_dcache_folio(dst_folio);

	if (memcmp(__unsafe_forge_bidi_indexable(const void *, src_addr, cmp_len),
		   __unsafe_forge_bidi_indexable(const void *, dst_addr, cmp_len),
		   cmp_len))
		*same = false;

	kunmap_local(dst_addr);
	kunmap_local(src_addr);
	return 0;
}

__unsafe static __always_inline struct file_dedupe_range_info *__bidi_indexable
remap_dedupe_info_arr(struct file_dedupe_range *same, u16 count)
{
	return __unsafe_forge_bidi_indexable(struct file_dedupe_range_info *,
					     same->info,
					     (size_t)count *
					     sizeof(struct file_dedupe_range_info));
}

__unsafe static __always_inline void
remap_dedupe_fd_entry(struct file *file, u64 off, u64 len,
		      struct file_dedupe_range_info *info)
{
	CLASS(fd, dst_fd)(info->dest_fd);
	loff_t deduped;

	if (fd_empty(dst_fd)) {
		info->status = -EBADF;
		return;
	}

	if (info->reserved) {
		info->status = -EINVAL;
		return;
	}

	deduped = vfs_dedupe_file_range_one(file, off, fd_file(dst_fd),
					    info->dest_offset, len,
					    REMAP_FILE_CAN_SHORTEN);
	if (deduped == -EBADE)
		info->status = FILE_DEDUPE_RANGE_DIFFERS;
	else if (deduped < 0)
		info->status = deduped;
	else
		info->bytes_deduped = len;
}

/*
 * Performs necessary checks before doing a clone.
 *
 * Can adjust amount of bytes to clone via @req_count argument.
 * Returns appropriate error code that caller should return or
 * zero in case the clone should be allowed.
 */
static int generic_remap_checks(struct file *file_in, loff_t pos_in,
				struct file *file_out, loff_t pos_out,
				loff_t *req_count, unsigned int remap_flags)
{
	struct inode *inode_in = remap_file_mapping_host(file_in);
	struct inode *inode_out = remap_file_mapping_host(file_out);
	uint64_t count = *req_count;
	uint64_t bcount;
	loff_t size_in, size_out;
	loff_t bs = remap_inode_sb(inode_out)->s_blocksize;
	int ret;

	/* The start of both ranges must be aligned to an fs block. */
	if (!IS_ALIGNED(pos_in, bs) || !IS_ALIGNED(pos_out, bs))
		return -EINVAL;

	/* Ensure offsets don't wrap. */
	if (pos_in + count < pos_in || pos_out + count < pos_out)
		return -EINVAL;

	size_in = remap_i_size_read(inode_in);
	size_out = remap_i_size_read(inode_out);

	/* Dedupe requires both ranges to be within EOF. */
	if ((remap_flags & REMAP_FILE_DEDUP) &&
	    (pos_in >= size_in || pos_in + count > size_in ||
	     pos_out >= size_out || pos_out + count > size_out))
		return -EINVAL;

	/* Ensure the infile range is within the infile. */
	if (pos_in >= size_in)
		return -EINVAL;
	count = min(count, size_in - (uint64_t)pos_in);

	ret = generic_write_check_limits(file_out, pos_out, &count);
	if (ret)
		return ret;

	/*
	 * If the user wanted us to link to the infile's EOF, round up to the
	 * next block boundary for this check.
	 *
	 * Otherwise, make sure the count is also block-aligned, having
	 * already confirmed the starting offsets' block alignment.
	 */
	if (pos_in + count == size_in &&
	    (!(remap_flags & REMAP_FILE_DEDUP) || pos_out + count == size_out)) {
		bcount = ALIGN(size_in, bs) - pos_in;
	} else {
		if (!IS_ALIGNED(count, bs))
			count = ALIGN_DOWN(count, bs);
		bcount = count;
	}

	/* Don't allow overlapped cloning within the same file. */
#ifdef __SAFE_C__
	inode_in = remap_file_mapping_host(file_in);
	inode_out = remap_file_mapping_host(file_out);
#endif
	if (inode_in == inode_out &&
	    pos_out + bcount > pos_in &&
	    pos_out < pos_in + bcount)
		return -EINVAL;

	/*
	 * We shortened the request but the caller can't deal with that, so
	 * bounce the request back to userspace.
	 */
	if (*req_count != count && !(remap_flags & REMAP_FILE_CAN_SHORTEN))
		return -EINVAL;

	*req_count = count;
	return 0;
}

int remap_verify_area(struct file *file, loff_t pos, loff_t len, bool write)
{
	int mask = write ? MAY_WRITE : MAY_READ;
	loff_t tmp;
	int ret;

	if (unlikely(pos < 0 || len < 0))
		return -EINVAL;

	if (unlikely(check_add_overflow(pos, len, &tmp)))
		return -EINVAL;

	ret = security_file_permission(file, mask);
	if (ret)
		return ret;

	return fsnotify_file_area_perm(file, mask, &pos, len);
}
EXPORT_SYMBOL_GPL(remap_verify_area);

/*
 * Ensure that we don't remap a partial EOF block in the middle of something
 * else.  Assume that the offsets have already been checked for block
 * alignment.
 *
 * For clone we only link a partial EOF block above or at the destination file's
 * EOF.  For deduplication we accept a partial EOF block only if it ends at the
 * destination file's EOF (can not link it into the middle of a file).
 *
 * Shorten the request if possible.
 */
static int generic_remap_check_len(struct inode *inode_in,
				   struct inode *inode_out,
				   loff_t pos_out,
				   loff_t *len,
				   unsigned int remap_flags)
{
	u64 blkmask = remap_i_blocksize(inode_in) - 1;
	loff_t new_len = *len;

	if ((*len & blkmask) == 0)
		return 0;

	if (pos_out + *len < remap_i_size_read(inode_out))
		new_len &= ~blkmask;

	if (new_len == *len)
		return 0;

	if (remap_flags & REMAP_FILE_CAN_SHORTEN) {
		*len = new_len;
		return 0;
	}

	return (remap_flags & REMAP_FILE_DEDUP) ? -EBADE : -EINVAL;
}

/* Read a page's worth of file data into the page cache. */
static struct folio *_Owned vfs_dedupe_get_folio(struct file *file, loff_t pos)
{
	return remap_read_folio(file, pos);
}

/*
 * Lock two folios, ensuring that we lock in offset order if the folios
 * are from the same file.
 */
static void vfs_lock_two_folios(struct folio *folio1, struct folio *folio2)
{
	bool swap_order;

	/* Always lock in order of increasing index. */
	__unsafe { swap_order = folio1->index > folio2->index; }
	if (swap_order) {
		folio_lock(folio2);
		if (folio1 != folio2)
			folio_lock(folio1);
	} else {
		folio_lock(folio1);
		if (folio1 != folio2)
			folio_lock(folio2);
	}
}

/* Unlock two folios, being careful not to unlock the same folio twice. */
static void vfs_unlock_two_folios(struct folio *folio1, struct folio *folio2)
{
	folio_unlock(folio1);
	if (folio1 != folio2)
		folio_unlock(folio2);
}

/*
 * Compare extents of two files to see if they are the same.
 * Caller must have locked both inodes to prevent write races.
 */
static int vfs_dedupe_file_range_compare(struct file *src, loff_t srcoff,
					 struct file *dest, loff_t dstoff,
					 loff_t len, bool *is_same)
{
	bool same = true;
	int error = -EINVAL;

	while (len) {
		struct folio *_Owned src_folio, *_Owned dst_folio;
		long err;
		loff_t cmp_len = min(PAGE_SIZE - offset_in_page(srcoff),
				     PAGE_SIZE - offset_in_page(dstoff));

		cmp_len = min(cmp_len, len);
		if (cmp_len <= 0)
			goto out_error;

		src_folio = vfs_dedupe_get_folio(src, srcoff);
		err = PTR_ERR_OR_ZERO(src_folio);
		if (err) {
			error = err;
			remap_folio_put(src_folio);
			goto out_error;
		}
		dst_folio = vfs_dedupe_get_folio(dest, dstoff);
		err = PTR_ERR_OR_ZERO(dst_folio);
		if (err) {
			error = err;
			remap_folio_put(dst_folio);
			remap_folio_put(src_folio);
			goto out_error;
		}

		vfs_lock_two_folios(src_folio, dst_folio);

		/*
		 * Now that we've locked both folios, make sure they're still
		 * mapped to the file data we're interested in.  If not,
		 * someone is invalidating pages on us and we lose.
		 */
		remap_compare_folio_bytes(src_folio, src, srcoff,
					  dst_folio, dest, dstoff,
					  cmp_len, &same);

		vfs_unlock_two_folios(src_folio, dst_folio);
		remap_folio_put(dst_folio);
		remap_folio_put(src_folio);

		if (!same)
			break;

		srcoff += cmp_len;
		dstoff += cmp_len;
		len -= cmp_len;
	}

	*is_same = same;
	return 0;

out_error:
	return error;
}

/*
 * Check that the two inodes are eligible for cloning, the ranges make
 * sense, and then flush all dirty data.  Caller must ensure that the
 * inodes have been locked against any other modifications.
 *
 * If there's an error, then the usual negative error code is returned.
 * Otherwise returns 0 with *len set to the request length.
 */
int
__generic_remap_file_range_prep(struct file *file_in, loff_t pos_in,
				struct file *file_out, loff_t pos_out,
				loff_t *len, unsigned int remap_flags,
				iomap_iter_next_fn dax_read_next)
{
	struct inode *inode_in = remap_file_inode(file_in);
	struct inode *inode_out = remap_file_inode(file_out);
	bool same_inode = (inode_in == inode_out);
	int ret;

	/* Don't touch certain kinds of inodes */
	if (IS_IMMUTABLE(inode_out))
		return -EPERM;

	if (IS_SWAPFILE(inode_in) || IS_SWAPFILE(inode_out))
		return -ETXTBSY;

	/* Don't reflink dirs, pipes, sockets... */
	if (S_ISDIR(inode_in->i_mode) || S_ISDIR(inode_out->i_mode))
		return -EISDIR;
	if (!S_ISREG(inode_in->i_mode) || !S_ISREG(inode_out->i_mode))
		return -EINVAL;

	/* Zero length dedupe exits immediately; reflink goes to EOF. */
	if (*len == 0) {
		loff_t isize = remap_i_size_read(inode_in);

		if ((remap_flags & REMAP_FILE_DEDUP) || pos_in == isize)
			return 0;
		if (pos_in > isize)
			return -EINVAL;
		*len = isize - pos_in;
		if (*len == 0)
			return 0;
	}

	/* Check that we don't violate system file offset limits. */
	ret = generic_remap_checks(file_in, pos_in, file_out, pos_out, len,
			remap_flags);
	if (ret || *len == 0)
		return ret;

	/* Wait for the completion of any pending IOs on both files */
#ifdef __SAFE_C__
	inode_in = remap_file_inode(file_in);
	inode_out = remap_file_inode(file_out);
#endif
	inode_dio_wait(inode_in);
	if (!same_inode)
		inode_dio_wait(inode_out);

	ret = remap_filemap_write_and_wait_range(inode_in, pos_in,
						 pos_in + *len - 1);
	if (ret)
		return ret;

	ret = remap_filemap_write_and_wait_range(inode_out, pos_out,
						 pos_out + *len - 1);
	if (ret)
		return ret;

	/*
	 * Check that the extents are the same.
	 */
	if (remap_flags & REMAP_FILE_DEDUP) {
		bool		is_same = false;

		if (!IS_DAX(inode_in))
			ret = vfs_dedupe_file_range_compare(file_in, pos_in,
					file_out, pos_out, *len, &is_same);
		else if (dax_read_next)
			ret = dax_dedupe_file_range_compare(inode_in, pos_in,
					inode_out, pos_out, *len, &is_same,
					dax_read_next);
		else
			return -EINVAL;
		if (ret)
			return ret;
		if (!is_same)
			return -EBADE;
	}

	ret = generic_remap_check_len(remap_file_inode(file_in),
				      remap_file_inode(file_out), pos_out, len,
				      remap_flags);
	if (ret || *len == 0)
		return ret;

	/* If can't alter the file contents, we're done. */
	if (!(remap_flags & REMAP_FILE_DEDUP))
		ret = file_modified(file_out);

	return ret;
}

int generic_remap_file_range_prep(struct file *file_in, loff_t pos_in,
				  struct file *file_out, loff_t pos_out,
				  loff_t *len, unsigned int remap_flags)
{
	return __generic_remap_file_range_prep(file_in, pos_in, file_out,
					       pos_out, len, remap_flags, NULL);
}
EXPORT_SYMBOL(generic_remap_file_range_prep);

loff_t vfs_clone_file_range(struct file *file_in, loff_t pos_in,
			    struct file *file_out, loff_t pos_out,
			    loff_t len, unsigned int remap_flags)
{
	loff_t ret;

	WARN_ON_ONCE(remap_flags & REMAP_FILE_DEDUP);

	if (remap_inode_sb(remap_file_inode(file_in)) !=
	    remap_inode_sb(remap_file_inode(file_out)))
		return -EXDEV;

	ret = generic_file_rw_checks(file_in, file_out);
	if (ret < 0)
		return ret;

	if (!remap_has_remap_op(file_in))
		return -EOPNOTSUPP;

	ret = remap_verify_area(file_in, pos_in, len, false);
	if (ret)
		return ret;

	ret = remap_verify_area(file_out, pos_out, len, true);
	if (ret)
		return ret;

	ret = remap_write_and_clone_op(file_in, pos_in, file_out, pos_out,
				       len, remap_flags);
	if (ret < 0)
		return ret;

	fsnotify_access(file_in);
	fsnotify_modify(file_out);
	return ret;
}
EXPORT_SYMBOL(vfs_clone_file_range);

__unsafe static __always_inline vfsuid_t
remap_file_uid_into_vfsuid(struct file *file)
{
	return remap_i_uid_into_vfsuid(remap_file_mnt_idmap(file),
				       remap_file_inode(file));
}

__unsafe static __always_inline int
remap_file_inode_permission(struct file *file, int mask)
{
	return inode_permission(file_mnt_idmap(file), file_inode(file), mask);
}

/* Check whether we are allowed to dedupe the destination file */
static bool may_dedupe_file(struct file *file)
{
	const struct mnt_idmap *idmap = remap_file_mnt_idmap(file);
	struct inode *inode = remap_file_inode(file);

	if (capable(CAP_SYS_ADMIN))
		return true;
	if (file->f_mode & FMODE_WRITE)
		return true;
	if (vfsuid_eq_kuid(remap_file_uid_into_vfsuid(file),
			   remap_current_fsuid()))
		return true;
	if (!remap_file_inode_permission(file, MAY_WRITE))
		return true;
	return false;
}

loff_t vfs_dedupe_file_range_one(struct file *src_file, loff_t src_pos,
				 struct file *dst_file, loff_t dst_pos,
				 loff_t len, unsigned int remap_flags)
{
	loff_t ret;

	WARN_ON_ONCE(remap_flags & ~(REMAP_FILE_DEDUP |
				     REMAP_FILE_CAN_SHORTEN));

	/*
	 * This is redundant if called from vfs_dedupe_file_range(), but other
	 * callers need it and it's not performance sesitive...
	 */
	ret = remap_verify_area(src_file, src_pos, len, false);
	if (ret)
		return ret;

	ret = remap_verify_area(dst_file, dst_pos, len, true);
	if (ret)
		return ret;

	/*
	 * This needs to be called after remap_verify_area() because of
	 * sb_start_write() and before may_dedupe_file() because the mount's
	 * MAY_WRITE need to be checked with mnt_get_write_access_file() held.
	 */
	ret = mnt_want_write_file(dst_file);
	if (ret)
		return ret;

	ret = -EPERM;
	if (!may_dedupe_file(dst_file))
		goto out_drop_write;

	ret = -EXDEV;
	if (remap_inode_sb(remap_file_inode(src_file)) !=
	    remap_inode_sb(remap_file_inode(dst_file)))
		goto out_drop_write;

	ret = -EISDIR;
	if (S_ISDIR(remap_file_inode(dst_file)->i_mode))
		goto out_drop_write;

	ret = -EINVAL;
	if (!remap_has_remap_op(dst_file))
		goto out_drop_write;

	if (len == 0) {
		ret = 0;
		goto out_drop_write;
	}

	ret = remap_call_remap_op(src_file, src_pos, dst_file, dst_pos, len,
				  remap_flags | REMAP_FILE_DEDUP);
out_drop_write:
	mnt_drop_write_file(dst_file);

	return ret;
}
EXPORT_SYMBOL(vfs_dedupe_file_range_one);

int vfs_dedupe_file_range(struct file *file, struct file_dedupe_range *same)
{
	struct file_dedupe_range_info *info;
	struct inode *src = remap_file_inode(file);
	u64 off;
	u64 len;
	int i;
	int ret;
	u16 count = same->dest_count;

	if (!(file->f_mode & FMODE_READ))
		return -EINVAL;

	if (same->reserved1 || same->reserved2)
		return -EINVAL;

	off = same->src_offset;
	len = same->src_length;

	if (S_ISDIR(src->i_mode))
		return -EISDIR;

	if (!S_ISREG(src->i_mode))
		return -EINVAL;

	if (!remap_has_remap_op(file))
		return -EOPNOTSUPP;

	ret = remap_verify_area(file, off, len, false);
	if (ret < 0)
		return ret;
	ret = 0;

	if (off + len > remap_i_size_read(remap_file_inode(file)))
		return -EINVAL;

	/* Arbitrary 1G limit on a single dedupe request, can be raised. */
	len = min_t(u64, len, 1 << 30);

	/* pre-format output fields to sane values */
	{
		struct file_dedupe_range_info *__bidi_indexable info_arr =
			remap_dedupe_info_arr(same, count);

		for (i = 0; i < count; i++) {
			info_arr[i].bytes_deduped = 0ULL;
			info_arr[i].status = FILE_DEDUPE_RANGE_SAME;
		}
		info = info_arr;
	}
	for (i = 0; i < count; i++, info++) {
		remap_dedupe_fd_entry(file, off, len, info);
		if (remap_fatal_signal_pending())
			break;
	}
	return ret;
}
EXPORT_SYMBOL(vfs_dedupe_file_range);
