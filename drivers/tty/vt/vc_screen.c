// SPDX-License-Identifier: GPL-2.0
/*
 * Provide access to virtual console memory.
 * /dev/vcs: the screen as it is being viewed right now (possibly scrolled)
 * /dev/vcsN: the screen of /dev/ttyN (1 <= N <= 63)
 *            [minor: N]
 *
 * /dev/vcsaN: idem, but including attributes, and prefixed with
 *	the 4 bytes lines,columns,x,y (as screendump used to give).
 *	Attribute/character pair is in native endianity.
 *            [minor: N+128]
 *
 * /dev/vcsuN: similar to /dev/vcsaN but using 4-byte unicode values
 *	instead of 1-byte screen glyph values.
 *            [minor: N+64]
 *
 * /dev/vcsuaN: same idea as /dev/vcsaN for unicode (not yet implemented).
 *
 * This replaces screendump and part of selection, so that the system
 * administrator can control access using file system permissions.
 *
 * aeb@cwi.nl - efter Friedas begravelse - 950211
 *
 * machek@k332.feld.cvut.cz - modified not to send characters to wrong console
 *	 - fixed some fatal off-by-one bugs (0-- no longer == -1 -> looping and looping and looping...)
 *	 - making it shorter - scr_readw are macros which expand in PRETTY long code
 */

#include <linux/kernel.h>
#include <linux/major.h>
#include <linux/errno.h>
#include <linux/export.h>
#include <linux/tty.h>
#include <linux/interrupt.h>
#include <linux/mm.h>
#include <linux/init.h>
#include <linux/vt_kern.h>
#include <linux/selection.h>
#include <linux/kbd_kern.h>
#include <linux/console.h>
#include <linux/device.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/poll.h>
#include <linux/signal.h>
#include <linux/slab.h>
#include <linux/notifier.h>

#include <linux/uaccess.h>
#include <asm/byteorder.h>
#include <linux/unaligned.h>

#define HEADER_SIZE	4u
#define CON_BUF_SIZE (IS_ENABLED(CONFIG_BASE_SMALL) ? 256 : PAGE_SIZE)

/*
 * Our minor space:
 *
 *   0 ... 63	glyph mode without attributes
 *  64 ... 127	unicode mode without attributes
 * 128 ... 191	glyph mode with attributes
 * 192 ... 255	unused (reserved for unicode with attributes)
 *
 * This relies on MAX_NR_CONSOLES being  <= 63, meaning 63 actual consoles
 * with minors 0, 64, 128 and 192 being proxies for the foreground console.
 */
#if MAX_NR_CONSOLES > 63
#warning "/dev/vcs* devices may not accommodate more than 63 consoles"
#endif

#define console(inode)		(iminor(inode) & 63)
#define use_unicode(inode)	(iminor(inode) & 64)
#define use_attributes(inode)	(iminor(inode) & 128)

struct vcs_poll_data {
	struct notifier_block notifier;
	unsigned int cons_num;
	int event;
	wait_queue_head_t waitq;
	struct fasync_struct *_Unchecked __safec_nullable fasync;
};

#ifdef __SAFE_C__
__unsafe static __always_inline struct inode *
vcs_file_inode(const struct file *file)
{
	return file_inode(file);
}

__unsafe static __always_inline unsigned int
vcs_console(const struct inode *inode)
{
	return console(inode);
}

__unsafe static __always_inline struct vc_data *
vcs_notifier_vc(void *_param)
{
	struct vt_notifier_param *__single param = _param;

	return param->vc;
}

__unsafe static __always_inline struct vcs_poll_data *
vcs_poll_from_nb(struct notifier_block *nb)
{
	return container_of(nb, struct vcs_poll_data, notifier);
}

__unsafe static __always_inline bool
vcs_use_unicode(const struct inode *inode)
{
	return use_unicode(inode);
}

__unsafe static __always_inline bool
vcs_use_attributes(const struct inode *inode)
{
	return use_attributes(inode);
}

__unsafe static __always_inline void
vcs_kill_fasync(struct vcs_poll_data *poll, int fa_band)
{
	kill_fasync(&poll->fasync, SIGIO, fa_band);
}

__unsafe static __always_inline void
vcs_poll_kfree_owned(struct vcs_poll_data *_Owned __safec_nullable poll)
{
	kfree(poll);
}

__unsafe static __always_inline struct vcs_poll_data *_Owned __safec_nullable
vcs_poll_kzalloc(void)
{
	return kzalloc_obj(struct vcs_poll_data);
}

__unsafe static __always_inline void
vcs_kfree_con_mem(void *__single _Owned __safec_nullable mem)
{
	kfree(mem);
}

__unsafe static __always_inline void
vcs_update_region(struct vc_data *vc, unsigned long org0, ptrdiff_t count)
{
	__unsafe { update_region(vc, org0, count); }
}

__unsafe static __always_inline u8 *__bidi_indexable
vcs_forge_con_buf(void *__single mem)
{
	return __unsafe_forge_bidi_indexable(u8 *, mem, PAGE_SIZE);
}

__unsafe static __always_inline u8 *__bidi_indexable
vcs_forge_rw_buf(u8 *buf, size_t len)
{
	return __unsafe_forge_bidi_indexable(u8 *, buf, len);
}

__unsafe static __always_inline const u8 *__bidi_indexable
vcs_forge_ro_buf(const u8 *buf, size_t len)
{
	return __unsafe_forge_bidi_indexable(const u8 *, buf, len);
}

__unsafe static __always_inline u8 __user *__bidi_indexable
vcs_user_rw_buf(char __user *buf, size_t count)
{
	return __unsafe_forge_bidi_indexable(u8 __user *, buf, count);
}

__unsafe static __always_inline const u8 __user *__bidi_indexable
vcs_user_ro_buf(const char __user *buf, size_t count)
{
	return __unsafe_forge_bidi_indexable(const u8 __user *, buf, count);
}

__unsafe static __always_inline int
vcs_poll_wait_file(struct file *file, poll_table *wait)
{
	struct vcs_poll_data *__single poll;

	poll = file->private_data;
	poll_wait(file, &poll->waitq, wait);
	return poll->event;
}

__unsafe static __always_inline int
vcs_fasync_file(int fd, struct file *file, int on)
{
	struct vcs_poll_data *__single poll;

	poll = file->private_data;
	return fasync_helper(fd, file, on, &poll->fasync);
}
#else
#define vcs_file_inode(file)		file_inode(file)
#define vcs_console(inode)		console(inode)
#define vcs_use_unicode(inode)		use_unicode(inode)
#define vcs_use_attributes(inode)	use_attributes(inode)
#define vcs_kill_fasync(poll, band)	kill_fasync(&(poll)->fasync, SIGIO, band)
#define vcs_poll_kfree_owned(poll)	kfree(poll)
#define vcs_poll_kzalloc()		kzalloc_obj(struct vcs_poll_data)
#define vcs_fasync_file(fd, f, o)	fasync_helper(fd, f, o, &vcs_file_poll(f)->fasync)
static __always_inline struct vc_data *vcs_notifier_vc(void *_param)
{
	struct vt_notifier_param *param = _param;

	return param->vc;
}

static __always_inline struct vcs_poll_data *
vcs_poll_from_nb(struct notifier_block *nb)
{
	return container_of(nb, struct vcs_poll_data, notifier);
}
#endif

__unsafe static inline struct vcs_poll_data *__safec_nullable
vcs_file_poll(const struct file *file)
{
	return __unsafe_forge_single(struct vcs_poll_data *, file->private_data);
}

__unsafe static inline u16 *
__bidi_indexable
vcs_screen_pos(const struct vc_data *vc, unsigned int w_offset, bool viewed,
	       unsigned int maxcol, unsigned int col);

__unsafe static __always_inline u16 *__bidi_indexable
vcs_write_noattr_loop(struct vc_data *vc, const u8 *__bidi_indexable cbuf,
		      unsigned int pos, unsigned int count, bool viewed,
		      u16 *_Unchecked *org0)
{
	unsigned int col, maxcol = vc->vc_cols;
	u16 *__bidi_indexable org;

	col = pos % maxcol;
	*org0 = org = vcs_screen_pos(vc, pos, viewed, maxcol, col);
	pos += maxcol - col;

	while (count > 0) {
		unsigned char c = *cbuf++;

		count--;
		vcs_scr_writew(vc,
			       (vcs_scr_readw(vc, org) & 0xff00) | c, org);
		org++;
		if (++col == maxcol) {
			org = vcs_screen_pos(vc, pos, viewed, maxcol, 0);
			col = 0;
			pos += maxcol;
		}
	}

	return org;
}

static inline u16 vc_compile_le16(u8 hi, u8 lo);

__unsafe static __always_inline u16 *__bidi_indexable
vcs_write_odd_pos(struct vc_data *vc, unsigned char c,
		  unsigned int *posp, unsigned int *colp, unsigned int *countp,
		  bool viewed, unsigned int maxcol, u16 *_Unchecked *org0)
{
	unsigned int pos = *posp - HEADER_SIZE;
	unsigned int col = (pos / 2) % maxcol;
	u16 *__bidi_indexable org;

	*org0 = org = vcs_screen_pos(vc, pos / 2, viewed, maxcol, col);
	if (pos & 1) {
		(*countp)--;
		vcs_scr_writew(vc, vc_compile_le16(c, vcs_scr_readw(vc, org)),
			       org);
		org++;
		pos++;
		if (++col == maxcol) {
			org = vcs_screen_pos(vc, pos / 2, viewed, maxcol, 0);
			col = 0;
		}
	}
	*colp = col;
	*posp = (pos / 2) + (maxcol - col);
	return org;
}

__unsafe static inline u16 *
__bidi_indexable
vcs_screen_pos(const struct vc_data *vc, unsigned int w_offset, bool viewed,
	       unsigned int maxcol, unsigned int col)
{
	u16 *p = screen_pos(vc, w_offset, viewed);

	return __unsafe_forge_bidi_indexable(u16 *, p,
			(size_t)(col < maxcol ? maxcol - col : 1) * sizeof(*p));
}

static int
vcs_notifier(struct notifier_block *nb, unsigned long code, void *_param)
{
	struct vc_data *vc = vcs_notifier_vc(_param);
	struct vcs_poll_data *poll = vcs_poll_from_nb(nb);
	int currcons = poll->cons_num;
	int fa_band;

	switch (code) {
	case VT_UPDATE:
		fa_band = POLL_PRI;
		break;
	case VT_DEALLOCATE:
		fa_band = POLL_HUP;
		break;
	default:
		return NOTIFY_DONE;
	}

	if (currcons == 0)
		currcons = fg_console;
	else
		currcons--;
	if (currcons != vc->vc_num)
		return NOTIFY_DONE;

	poll->event = code;
	wake_up_interruptible(&poll->waitq);
	vcs_kill_fasync(poll, fa_band);
	return NOTIFY_OK;
}

__unsafe static __always_inline void
vcs_poll_kfree(struct vcs_poll_data *__safec_nullable poll)
{
	kfree(poll);
}

__unsafe static __always_inline struct vcs_poll_data *__safec_nullable
vcs_install_file_poll(struct file *file, struct vcs_poll_data *_Owned poll);

static void
vcs_poll_data_free(struct vcs_poll_data *poll)
{
	unregister_vt_notifier(&poll->notifier);
	vcs_poll_kfree(poll);
}

__unsafe static __always_inline struct vcs_poll_data *__safec_nullable
vcs_install_file_poll(struct file *file, struct vcs_poll_data *_Owned poll)
{
	struct vcs_poll_data *kill = NULL;

	spin_lock(&file->f_lock);
	if (!file->private_data) {
		file->private_data = poll;
	} else {
		kill = poll;
		poll = vcs_file_poll(file);
	}
	spin_unlock(&file->f_lock);
	if (kill)
		vcs_poll_data_free(kill);

	return poll;
}

static struct vcs_poll_data *__safec_nullable
vcs_poll_data_get(struct file *file)
{
#ifdef __SAFE_C__
	struct vcs_poll_data *__single __safec_nullable poll = vcs_file_poll(file);
	struct vcs_poll_data *_Owned __safec_nullable new_poll;
#else
	struct vcs_poll_data *poll = vcs_file_poll(file), *new_poll;
#endif

	if (poll)
		return poll;

	new_poll = vcs_poll_kzalloc();
	if (!new_poll)
		return NULL;
	new_poll->cons_num = vcs_console(vcs_file_inode(file));
	init_waitqueue_head(&new_poll->waitq);
	new_poll->notifier.notifier_call = vcs_notifier;
	/*
	 * In order not to lose any update event, we must pretend one might
	 * have occurred before we have a chance to register our notifier.
	 * This is also how user space has come to detect which kernels
	 * support POLLPRI on /dev/vcs* devices i.e. using poll() with
	 * POLLPRI and a zero timeout.
	 */
	new_poll->event = VT_UPDATE;

	if (register_vt_notifier(&new_poll->notifier) != 0) {
		vcs_poll_kfree_owned(new_poll);
		return NULL;
	}

	return vcs_install_file_poll(file, new_poll);
}

/**
 * vcs_vc - return VC for @inode
 * @inode: inode for which to return a VC
 * @viewed: returns whether this console is currently foreground (viewed)
 *
 * Must be called with console_lock.
 */
static struct vc_data *__safec_nullable vcs_vc(struct inode *inode, bool *viewed)
{
	unsigned int currcons = vcs_console(inode);

	WARN_CONSOLE_UNLOCKED();

	if (currcons == 0) {
		currcons = fg_console;
		if (viewed)
			*viewed = true;
	} else {
		currcons--;
		if (viewed)
			*viewed = false;
	}
	__unsafe { return vc_cons[currcons].d; }
}

/**
 * vcs_size - return size for a VC in @vc
 * @vc: which VC
 * @attr: does it use attributes?
 * @unicode: is it unicode?
 *
 * Must be called with console_lock.
 */
static int vcs_size(const struct vc_data *vc, bool attr, bool unicode)
{
	int size;

	WARN_CONSOLE_UNLOCKED();

	size = vc->vc_rows * vc->vc_cols;

	if (attr) {
		if (unicode)
			return -EOPNOTSUPP;

		size = 2 * size + HEADER_SIZE;
	} else if (unicode)
		size *= 4;

	return size;
}

static loff_t vcs_lseek(struct file *file, loff_t offset, int orig)
{
	struct inode *inode = vcs_file_inode(file);
	struct vc_data *vc;
	int size;

	console_lock();
	vc = vcs_vc(inode, NULL);
	if (!vc) {
		console_unlock();
		return -ENXIO;
	}

	size = vcs_size(vc, vcs_use_attributes(inode), vcs_use_unicode(inode));
	console_unlock();
	if (size < 0)
		return size;
	return fixed_size_llseek(file, offset, orig, size);
}

static int vcs_read_buf_uni(struct vc_data *vc, u8 *con_buf,
		unsigned int pos, unsigned int count, bool viewed)
{
	unsigned int nr, row, col, maxcol = vc->vc_cols;
	int ret;
#ifdef __SAFE_C__
	u8 *__bidi_indexable cbuf = vcs_forge_rw_buf(con_buf, count);
#else
	u8 *cbuf = con_buf;
#endif

	ret = vc_uniscr_check(vc);
	if (ret)
		return ret;

	pos /= 4;
	row = pos / maxcol;
	col = pos % maxcol;
	nr = maxcol - col;
	do {
		if (nr > count / 4)
			nr = count / 4;
		vc_uniscr_copy_line(vc, cbuf, viewed, row, col, nr);
		cbuf += nr * 4;
		count -= nr * 4;
		row++;
		col = 0;
		nr = maxcol;
	} while (count);

	return 0;
}

static void vcs_read_buf_noattr(const struct vc_data *vc, u8 *con_buf,
		unsigned int pos, unsigned int count, bool viewed)
{
	unsigned int col, maxcol = vc->vc_cols;
#ifdef __SAFE_C__
	u16 *__bidi_indexable org;
	u8 *__bidi_indexable cbuf = vcs_forge_rw_buf(con_buf, count);
#else
	u16 *org;
	u8 *cbuf = con_buf;
#endif

	col = pos % maxcol;
	org = vcs_screen_pos(vc, pos, viewed, maxcol, col);
	pos += maxcol - col;

	while (count-- > 0) {
		*cbuf++ = (vcs_scr_readw(vc, org++) & 0xff);
		if (++col == maxcol) {
			org = vcs_screen_pos(vc, pos, viewed, maxcol, 0);
			col = 0;
			pos += maxcol;
		}
	}
}

static unsigned int vcs_read_buf(const struct vc_data *vc, u8 *con_buf,
		unsigned int pos, unsigned int count, bool viewed,
		unsigned int *skip)
{
	unsigned int col, maxcol = vc->vc_cols;
	unsigned int filled = count;
#ifdef __SAFE_C__
	u16 *__bidi_indexable org;
	u8 *__bidi_indexable cbuf = vcs_forge_rw_buf(con_buf, PAGE_SIZE);
#else
	u16 *org;
	u8 *cbuf = con_buf;
#endif

	if (pos < HEADER_SIZE) {
		/* clamp header values if they don't fit */
		cbuf[0] = min(vc->vc_rows, 0xFFu);
		cbuf[1] = min(vc->vc_cols, 0xFFu);
		getconsxy(vc, cbuf + 2);

		*skip += pos;
		count += pos;
		if (count > CON_BUF_SIZE) {
			count = CON_BUF_SIZE;
			filled = count - pos;
		}

		/* Advance state pointers and move on. */
		count -= min(HEADER_SIZE, count);
		pos = HEADER_SIZE;
		cbuf += HEADER_SIZE;
		/* If count >= 0, then pos is even... */
	} else if (pos & 1) {
		/*
		 * Skip first byte for output if start address is odd. Update
		 * region sizes up/down depending on free space in buffer.
		 */
		(*skip)++;
		if (count < CON_BUF_SIZE)
			count++;
		else
			filled--;
	}

	if (!count)
		return filled;

	pos -= HEADER_SIZE;
	pos /= 2;
	col = pos % maxcol;

	org = vcs_screen_pos(vc, pos, viewed, maxcol, col);
	pos += maxcol - col;

	/*
	 * Buffer has even length, so we can always copy character + attribute.
	 * We do not copy last byte to userspace if count is odd.
	 */
	count = (count + 1) / 2;

	while (count) {
		u16 w = vcs_scr_readw(vc, org++);

		memcpy(cbuf, &w, sizeof(w));
		cbuf += sizeof(w);
		count--;
		if (++col == maxcol) {
			org = vcs_screen_pos(vc, pos, viewed, maxcol, 0);
			col = 0;
			pos += maxcol;
		}
	}

	return filled;
}

static ssize_t
vcs_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
	struct inode *inode = vcs_file_inode(file);
	struct vc_data *vc;
#ifdef __SAFE_C__
	struct vcs_poll_data *__single __safec_nullable poll;
	u8 __user *__bidi_indexable ubuf;
	void *__single _Owned __safec_nullable con_mem = kmalloc(PAGE_SIZE, GFP_KERNEL);
	u8 *__bidi_indexable con_buf;
#else
	struct vcs_poll_data *poll;
	char __user *ubuf = buf;
	u8 *con_buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
#endif
	unsigned int read;
	ssize_t ret;
	loff_t pos;
	bool viewed, attr, uni_mode;

#ifdef __SAFE_C__
	if (!con_mem)
		return -ENOMEM;
	con_buf = vcs_forge_con_buf(con_mem);
	ubuf = vcs_user_rw_buf(buf, count);
#else
	if (!con_buf)
		return -ENOMEM;
#endif

	pos = *ppos;

	/* Select the proper current console and verify
	 * sanity of the situation under the console lock.
	 */
	console_lock();

	uni_mode = vcs_use_unicode(inode);
	attr = vcs_use_attributes(inode);

	if (pos < 0) {
		ret = -EINVAL;
		goto out_unlock;
	}
	/* we enforce 32-bit alignment for pos and count in unicode mode */
	if (uni_mode && (pos | count) & 3) {
		ret = -EINVAL;
		goto out_unlock;
	}

	poll = vcs_file_poll(file);
	if (count && poll)
		poll->event = 0;
	read = 0;
	ret = 0;
	while (count) {
		unsigned int this_round, skip = 0;
		int size;

		vc = vcs_vc(inode, &viewed);
		if (!vc) {
			ret = -ENXIO;
			break;
		}

		/* Check whether we are above size each round,
		 * as copy_to_user at the end of this loop
		 * could sleep.
		 */
		size = vcs_size(vc, attr, uni_mode);
		if (size < 0) {
			ret = size;
			break;
		}
		if (pos >= size)
			break;
		if (count > size - pos)
			count = size - pos;

		this_round = count;
		if (this_round > CON_BUF_SIZE)
			this_round = CON_BUF_SIZE;

		/* Perform the whole read into the local con_buf.
		 * Then we can drop the console spinlock and safely
		 * attempt to move it to userspace.
		 */

		if (uni_mode) {
			ret = vcs_read_buf_uni(vc, con_buf, pos, this_round,
					viewed);
			if (ret)
				break;
		} else if (!attr) {
			vcs_read_buf_noattr(vc, con_buf, pos, this_round,
					viewed);
		} else {
			this_round = vcs_read_buf(vc, con_buf, pos, this_round,
					viewed, &skip);
		}

		/* Finally, release the console semaphore while we push
		 * all the data to userspace from our temporary buffer.
		 *
		 * AKPM: Even though it's a semaphore, we should drop it because
		 * the pagefault handling code may want to call printk().
		 */

		console_unlock();
		ret = copy_to_user(ubuf, con_buf + skip, this_round);
		console_lock();

		if (ret) {
			read += this_round - ret;
			ret = -EFAULT;
			break;
		}
		ubuf += this_round;
		pos += this_round;
		read += this_round;
		count -= this_round;
	}
	*ppos += read;
	if (read)
		ret = read;

out_unlock:
	console_unlock();
#ifdef __SAFE_C__
	vcs_kfree_con_mem(con_mem);
#else
	kfree(con_buf);
#endif
	return ret;
}

static u16 *vcs_write_buf_noattr(struct vc_data *vc, const u8 *con_buf,
		unsigned int pos, unsigned int count, bool viewed, u16 *_Unchecked *org0)
{
	unsigned int col, maxcol = vc->vc_cols;
#ifdef __SAFE_C__
	u16 *__bidi_indexable org;
	const u8 *__bidi_indexable cbuf = vcs_forge_ro_buf(con_buf, count);
#else
	u16 *org;
	const u8 *cbuf = con_buf;
#endif

	return vcs_write_noattr_loop(vc, cbuf, pos, count, viewed, org0);
}

/*
 * Compilers (gcc 10) are unable to optimize the swap in cpu_to_le16. So do it
 * the poor man way.
 */
static inline u16 vc_compile_le16(u8 hi, u8 lo)
{
#ifdef __BIG_ENDIAN
	return (lo << 8u) | hi;
#else
	return (hi << 8u) | lo;
#endif
}

__unsafe static u16 *__safec_nullable vcs_write_buf(struct vc_data *vc, const u8 *con_buf,
		unsigned int pos, unsigned int count, bool viewed, u16 *_Unchecked *org0)
{
	unsigned int col, maxcol = vc->vc_cols;
	unsigned char c;
#ifdef __SAFE_C__
	u16 *__bidi_indexable org;
	const u8 *__bidi_indexable cbuf = vcs_forge_ro_buf(con_buf, count);
#else
	u16 *org;
	const u8 *cbuf = con_buf;
#endif

	/* header */
	if (pos < HEADER_SIZE) {
		u8 header[HEADER_SIZE];

		getconsxy(vc, header + 2);
		while (pos < HEADER_SIZE && count > 0) {
			count--;
			header[pos++] = *cbuf++;
		}
		if (!viewed)
			putconsxy(vc, header + 2);
	}

	if (!count)
		return NULL;

	c = ((pos - HEADER_SIZE) & 1) ? *cbuf++ : 0;
	org = vcs_write_odd_pos(vc, c, &pos, &col, &count, viewed, maxcol, org0);

	/* even pos -- handle attr+character pairs */
	while (count > 1) {
		unsigned short w;

		memcpy(&w, cbuf, sizeof(w));
		vcs_scr_writew(vc, w, org++);
		cbuf += 2;
		count -= 2;
		if (++col == maxcol) {
			org = vcs_screen_pos(vc, pos, viewed, maxcol, 0);
			col = 0;
			pos += maxcol;
		}
	}

	if (!count)
		return org;

	/* odd pos -- the remaining character */
	c = *cbuf++;
	vcs_scr_writew(vc, vc_compile_le16(vcs_scr_readw(vc, org) >> 8, c),
				org);

	return org;
}

static ssize_t
vcs_write(struct file *file, const char __user *buf, size_t count, loff_t *ppos)
{
	struct inode *inode = vcs_file_inode(file);
	struct vc_data *vc;
#ifdef __SAFE_C__
	u16 *__single _Unchecked __safec_nullable org0 = NULL;
	u16 *__single __safec_nullable org;
	const u8 __user *__bidi_indexable ubuf;
	void *__single _Owned __safec_nullable con_mem;
	u8 *__bidi_indexable con_buf;
#else
	u16 *org0, *org;
	const char __user *ubuf = buf;
	u8 *con_buf;
#endif
	unsigned int written;
	int size;
	ssize_t ret;
	loff_t pos;
	bool viewed, attr;

	if (vcs_use_unicode(inode))
		return -EOPNOTSUPP;

#ifdef __SAFE_C__
	con_mem = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!con_mem)
		return -ENOMEM;
	con_buf = vcs_forge_con_buf(con_mem);
	ubuf = vcs_user_ro_buf(buf, count);
#else
	con_buf = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!con_buf)
		return -ENOMEM;
#endif

	pos = *ppos;

	/* Select the proper current console and verify
	 * sanity of the situation under the console lock.
	 */
	console_lock();

	attr = vcs_use_attributes(inode);
	vc = vcs_vc(inode, &viewed);
	if (!vc) {
		ret = -ENXIO;
		goto out_unlock;
	}

	size = vcs_size(vc, attr, false);
	if (size < 0) {
		ret = size;
		goto out_unlock;
	}
	if (pos < 0 || pos > size) {
		ret = -EINVAL;
		goto out_unlock;
	}
	if (count > size - pos)
		count = size - pos;
	written = 0;
	while (count) {
		unsigned int this_round = count;

		if (this_round > CON_BUF_SIZE)
			this_round = CON_BUF_SIZE;

		/* Temporarily drop the console lock so that we can read
		 * in the write data from userspace safely.
		 */
		console_unlock();
		ret = copy_from_user(con_buf, ubuf, this_round);
		console_lock();

		/* The vc might have been freed or vcs_size might have changed
		 * while we slept to grab the user buffer; recheck here, before
		 * if (ret), so every break path below passes a fresh vc to the
		 * post-loop vcs_scr_updated(). Return data written so far.
		 */
		vc = vcs_vc(inode, &viewed);
		if (!vc) {
			if (written)
				break;
			ret = -ENXIO;
			goto out_unlock;
		}

		if (ret) {
			this_round -= ret;
			if (!this_round) {
				/* Abort loop if no data were copied. Otherwise
				 * fail with -EFAULT.
				 */
				if (written)
					break;
				ret = -EFAULT;
				goto out_unlock;
			}
		}
		size = vcs_size(vc, attr, false);
		if (size < 0) {
			if (written)
				break;
			ret = size;
			goto out_unlock;
		}
		if (pos >= size)
			break;
		if (this_round > size - pos)
			this_round = size - pos;

		/* OK, now actually push the write to the console
		 * under the lock using the local kernel buffer.
		 */

		if (attr)
			org = vcs_write_buf(vc, con_buf, pos, this_round,
					viewed, &org0);
		else
			org = vcs_write_buf_noattr(vc, con_buf, pos, this_round,
					viewed, &org0);

		count -= this_round;
		written += this_round;
		ubuf += this_round;
		pos += this_round;
		if (org && org0)
#ifdef __SAFE_C__
			__unsafe { vcs_update_region(vc, (unsigned long)org0, org - org0); }
#else
			update_region(vc, (unsigned long)(org0), org - org0);
#endif
	}
	*ppos += written;
	ret = written;
	if (written && vc)
		vcs_scr_updated(vc);

out_unlock:
	console_unlock();
#ifdef __SAFE_C__
	vcs_kfree_con_mem(con_mem);
#else
	kfree(con_buf);
#endif
	return ret;
}

static __poll_t
vcs_poll(struct file *file, poll_table *wait)
{
	struct vcs_poll_data *poll = vcs_poll_data_get(file);
	__poll_t ret = DEFAULT_POLLMASK|EPOLLERR;

	if (poll) {
		int event;
#ifdef __SAFE_C__
		event = vcs_poll_wait_file(file, wait);
#else
		poll_wait(file, &poll->waitq, wait);
		event = poll->event;
#endif
		switch (event) {
		case VT_UPDATE:
			ret = DEFAULT_POLLMASK|EPOLLPRI;
			break;
		case VT_DEALLOCATE:
			ret = DEFAULT_POLLMASK|EPOLLHUP|EPOLLERR;
			break;
		case 0:
			ret = DEFAULT_POLLMASK;
			break;
		}
	}
	return ret;
}

static int
vcs_fasync(int fd, struct file *file, int on)
{
	struct vcs_poll_data *__single __safec_nullable poll = vcs_file_poll(file);

	if (!poll) {
		/* don't allocate anything if all we want is disable fasync */
		if (!on)
			return 0;
		poll = vcs_poll_data_get(file);
		if (!poll)
			return -ENOMEM;
	}

	return vcs_fasync_file(fd, file, on);
}

static int
vcs_open(struct inode *inode, struct file *filp)
{
	unsigned int currcons = vcs_console(inode);
	bool attr = vcs_use_attributes(inode);
	bool uni_mode = vcs_use_unicode(inode);
	int ret = 0;

	/* we currently don't support attributes in unicode mode */
	if (attr && uni_mode)
		return -EOPNOTSUPP;

	console_lock();

	if (currcons && !vc_cons_allocated(currcons - 1))
		ret = -ENXIO;

	console_unlock();
	return ret;
}

static int vcs_release(struct inode *inode, struct file *file)
{
	struct vcs_poll_data *__single __safec_nullable poll = vcs_file_poll(file);

	if (poll)
		vcs_poll_data_free(poll);
	return 0;
}

static const struct file_operations vcs_fops = {
	.llseek		= vcs_lseek,
	.read		= vcs_read,
	.write		= vcs_write,
	.poll		= vcs_poll,
	.fasync		= vcs_fasync,
	.open		= vcs_open,
	.release	= vcs_release,
};

static const struct class vc_class = {
	.name = "vc",
};

__unsafe static void vcs_make_sysfs_devs(int index)
{
	device_create(&vc_class, NULL, MKDEV(VCS_MAJOR, index + 1), NULL, "vcs%u", index + 1);
	device_create(&vc_class, NULL, MKDEV(VCS_MAJOR, index + 65), NULL, "vcsu%u", index + 1);
	device_create(&vc_class, NULL, MKDEV(VCS_MAJOR, index + 129), NULL, "vcsa%u", index + 1);
}

void vcs_make_sysfs(int index)
{
	vcs_make_sysfs_devs(index);
}

void vcs_remove_sysfs(int index)
{
	device_destroy(&vc_class, MKDEV(VCS_MAJOR, index + 1));
	device_destroy(&vc_class, MKDEV(VCS_MAJOR, index + 65));
	device_destroy(&vc_class, MKDEV(VCS_MAJOR, index + 129));
}

static void vcs_init_devs(void)
{
	__unsafe {
		device_create(&vc_class, NULL, MKDEV(VCS_MAJOR, 0), NULL, "vcs");
		device_create(&vc_class, NULL, MKDEV(VCS_MAJOR, 64), NULL, "vcsu");
		device_create(&vc_class, NULL, MKDEV(VCS_MAJOR, 128), NULL, "vcsa");
	}
}

int __init vcs_init(void)
{
	unsigned int i;

	if (register_chrdev(VCS_MAJOR, "vcs", &vcs_fops))
		panic("unable to get major %d for vcs device", VCS_MAJOR);
	if (class_register(&vc_class))
		panic("unable to create vc_class");

	vcs_init_devs();
	for (i = 0; i < MIN_NR_CONSOLES; i++)
		vcs_make_sysfs(i);
	return 0;
}
