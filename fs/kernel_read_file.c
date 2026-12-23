// SPDX-License-Identifier: GPL-2.0-only
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/kernel_read_file.h>
#include <linux/security.h>
#include <linux/vmalloc.h>

#ifdef __SAFE_C__
__unsafe static __always_inline umode_t __safec_file_imode(const struct file *f)
{
	return file_inode(f)->i_mode;
}

__unsafe static __always_inline loff_t __safec_file_isize(const struct file *f)
{
	return i_size_read(file_inode(f));
}

__unsafe static __always_inline ssize_t
__safec_kernel_read_loop(struct file *file, void *_Unchecked buf,
			 size_t buf_size, loff_t i_size, loff_t pos,
			 enum kernel_read_file_id id, bool whole_file,
			 bool allocated, void *_Unchecked __safec_nullable *bufp)
{
	char *__bidi_indexable cur = __unsafe_forge_bidi_indexable(char *, buf, buf_size);
	ssize_t copied = 0;
	int ret = 0;

	while (copied < buf_size) {
		ssize_t bytes;
		size_t wanted = min_t(size_t, buf_size - copied, i_size - pos);

		bytes = kernel_read(file, cur + copied, wanted, &pos);
		if (bytes < 0) {
			ret = bytes;
			goto out_free;
		}
		if (bytes == 0)
			break;
		copied += bytes;
	}

	if (whole_file) {
		if (pos != i_size) {
			ret = -EIO;
			goto out_free;
		}

		ret = security_kernel_post_read_file(file, buf, i_size, id);
	}

out_free:
	if (ret < 0) {
		if (allocated) {
			vfree(buf);
			*bufp = NULL;
		}
		return ret;
	}
	return copied;
}

__unsafe static __always_inline bool
__safec_vmalloc_buf(void *_Unchecked __safec_nullable *buf, loff_t i_size)
{
	*buf = vmalloc(i_size);
	return *buf != NULL;
}

__unsafe static __always_inline int __safec_deny_write_access(struct file *f)
{
	return deny_write_access(f);
}

__unsafe static __always_inline void __safec_allow_write_access(struct file *f)
{
	allow_write_access(f);
}
#endif

/**
 * kernel_read_file() - read file contents into a kernel buffer
 *
 * @file:	file to read from
 * @offset:	where to start reading from (see below).
 * @buf:	pointer to a "void *" buffer for reading into (if
 *		*@buf is NULL, a buffer will be allocated, and
 *		@buf_size will be ignored)
 * @buf_size:	size of buf, if already allocated. If @buf not
 *		allocated, this is the largest size to allocate.
 * @file_size:	if non-NULL, the full size of @file will be
 *		written here.
 * @id:		the kernel_read_file_id identifying the type of
 *		file contents being read (for LSMs to examine)
 *
 * @offset must be 0 unless both @buf and @file_size are non-NULL
 * (i.e. the caller must be expecting to read partial file contents
 * via an already-allocated @buf, in at most @buf_size chunks, and
 * will be able to determine when the entire file was read by
 * checking @file_size). This isn't a recommended way to read a
 * file, though, since it is possible that the contents might
 * change between calls to kernel_read_file().
 *
 * Returns number of bytes read (no single read will be bigger
 * than SSIZE_MAX), or negative on error.
 *
 */
ssize_t kernel_read_file(struct file *file, loff_t offset,
			 void *_Unchecked __safec_nullable *buf,
			 size_t buf_size, size_t *file_size,
			 enum kernel_read_file_id id)
{
	loff_t i_size, pos;
	ssize_t copied = 0;
#ifdef __SAFE_C__
	bool allocated = false;
#else
	void *allocated = NULL;
#endif
	bool whole_file;
	int ret;

	if (offset != 0 && (!*buf || !file_size))
		return -EINVAL;

#ifdef __SAFE_C__
	if (!S_ISREG(__safec_file_imode(file)))
		return -EINVAL;
#else
	if (!S_ISREG(file_inode(file)->i_mode))
		return -EINVAL;
#endif

#ifdef __SAFE_C__
	ret = __safec_deny_write_access(file);
#else
	ret = deny_write_access(file);
#endif
	if (ret)
		return ret;

#ifdef __SAFE_C__
	i_size = __safec_file_isize(file);
#else
	i_size = i_size_read(file_inode(file));
#endif
	if (i_size <= 0) {
		ret = -EINVAL;
		goto out;
	}
	/* The file is too big for sane activities. */
	if (i_size > SSIZE_MAX) {
		ret = -EFBIG;
		goto out;
	}
	/* The entire file cannot be read in one buffer. */
	if (!file_size && offset == 0 && i_size > buf_size) {
		ret = -EFBIG;
		goto out;
	}

	whole_file = (offset == 0 && i_size <= buf_size);
	ret = security_kernel_read_file(file, id, whole_file);
	if (ret)
		goto out;

	if (file_size)
		*file_size = i_size;

#ifdef __SAFE_C__
	if (!*buf)
		allocated = __safec_vmalloc_buf(buf, i_size);
#else
	if (!*buf)
		*buf = allocated = vmalloc(i_size);
#endif
	if (!*buf) {
		ret = -ENOMEM;
		goto out;
	}

	pos = offset;
	copied = 0;
#ifdef __SAFE_C__
	copied = __safec_kernel_read_loop(file, *buf, buf_size, i_size, pos,
					  id, whole_file, allocated, buf);
	if (copied < 0)
		ret = copied;
	else
		ret = 0;
#else
	while (copied < buf_size) {
		ssize_t bytes;
		size_t wanted = min_t(size_t, buf_size - copied,
					      i_size - pos);

		bytes = kernel_read(file, *buf + copied, wanted, &pos);
		if (bytes < 0) {
			ret = bytes;
			goto out_free;
		}

		if (bytes == 0)
			break;
		copied += bytes;
	}

	if (whole_file) {
		if (pos != i_size) {
			ret = -EIO;
			goto out_free;
		}

		ret = security_kernel_post_read_file(file, *buf, i_size, id);
	}

out_free:
	if (ret < 0) {
		if (allocated) {
			vfree(*buf);
			*buf = NULL;
		}
	}
#endif

out:
#ifdef __SAFE_C__
	__safec_allow_write_access(file);
#else
	allow_write_access(file);
#endif
	return ret == 0 ? copied : ret;
}
EXPORT_SYMBOL_GPL(kernel_read_file);

__unsafe static __always_inline ssize_t
__safec_krf_from_file(struct file *file, loff_t offset,
		      void *_Unchecked __safec_nullable *buf,
		      size_t buf_size, size_t *file_size,
		      enum kernel_read_file_id id)
{
	return kernel_read_file(file, offset, buf, buf_size, file_size, id);
}

__unsafe static __always_inline ssize_t
__safec_krf_open_and_read(const char *path, loff_t offset,
			  void *_Unchecked __safec_nullable *buf,
			  size_t buf_size, size_t *file_size,
			  enum kernel_read_file_id id)
{
	struct file *file;
	ssize_t ret;

	file = filp_open(path, O_RDONLY, 0);
	if (IS_ERR(file))
		return PTR_ERR(file);

	ret = kernel_read_file(file, offset, buf, buf_size, file_size, id);
	fput(file);
	return ret;
}

ssize_t kernel_read_file_from_path(const char *path, loff_t offset,
				   void *_Unchecked __safec_nullable *buf,
				   size_t buf_size, size_t *file_size,
				   enum kernel_read_file_id id)
{
	if (!path || !*path)
		return -EINVAL;

	return __safec_krf_open_and_read(path, offset, buf, buf_size, file_size,
					 id);
}
EXPORT_SYMBOL_GPL(kernel_read_file_from_path);

#ifdef __SAFE_C__
__unsafe
#endif
ssize_t kernel_read_file_from_path_initns(const char *path, loff_t offset,
					  void *_Unchecked __safec_nullable *buf,
					  size_t buf_size,
					  size_t *file_size,
					  enum kernel_read_file_id id)
{
	struct file *file;
	ssize_t ret;

	if (!path || !*path)
		return -EINVAL;

	scoped_with_init_fs()
		file = filp_open(path, O_RDONLY, 0);
	if (IS_ERR(file))
		return PTR_ERR(file);

	ret = __safec_krf_from_file(file, offset, buf, buf_size, file_size, id);
	fput(file);
	return ret;
}
EXPORT_SYMBOL_GPL(kernel_read_file_from_path_initns);

#ifdef __SAFE_C__
__unsafe
#endif
ssize_t kernel_read_file_from_fd(int fd, loff_t offset,
				 void *_Unchecked __safec_nullable *buf,
				 size_t buf_size, size_t *file_size,
				 enum kernel_read_file_id id)
{
	CLASS(fd, f)(fd);

	if (fd_empty(f) || !(fd_file(f)->f_mode & FMODE_READ))
		return -EBADF;

	return kernel_read_file(fd_file(f), offset, buf, buf_size, file_size, id);
}
EXPORT_SYMBOL_GPL(kernel_read_file_from_fd);
