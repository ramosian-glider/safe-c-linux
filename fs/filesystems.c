// SPDX-License-Identifier: GPL-2.0
/*
 *  linux/fs/filesystems.c
 *
 *  Copyright (C) 1991, 1992  Linus Torvalds
 *
 *  table of configured filesystems
 */

#include <linux/syscalls.h>
#include <linux/fs.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/kmod.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/fs_parser.h>
#include <linux/rculist.h>

/*
 * Read-mostly filesystem drivers list.
 *
 * Readers walk under rcu_read_lock(); writers take file_systems_lock
 * and publish via _rcu hlist primitives.  unregister_filesystem()
 * synchronize_rcu()s after unlock so the embedded file_system_type
 * can't go away under a reader.  To keep using a filesystem after
 * the RCU section ends, take a module reference via try_module_get().
 */
__unsafe static HLIST_HEAD(file_systems);
#if defined(__SAFE_C__) && !defined(CONFIG_PREEMPT_RT)
__unsafe static spinlock_t file_systems_lock = __SPIN_LOCK_INITIALIZER(file_systems_lock);
#else
__unsafe static DEFINE_SPINLOCK(file_systems_lock);
#endif

#ifdef CONFIG_PROC_FS
/*
 * Cache a stringified version of the filesystem list.
 *
 * The fs list gets queried a lot by userspace because of libselinux, including
 * rather surprising programs (would you guess *sed* is on the list?). In order
 * to reduce the overhead we cache the resulting string, which normally hangs
 * around below 512 bytes in size.
 *
 * As the list almost never changes, its creation is not particularly optimized
 * to keep things simple.
 *
 * We sort it out on read in order to not introduce a failure point for fs
 * registration (in principle we may be unable to alloc memory for the list).
 */
struct file_systems_string {
	struct rcu_head rcu;
	unsigned long gen;
	size_t len;
#ifdef __SAFE_C__
	size_t alloc_len;
	char string[] __safec_counted_by(alloc_len);
#else
	char string[];
#endif
};

__unsafe static unsigned long file_systems_gen;
struct file_systems_string_slot {
	struct file_systems_string __rcu *__safec_nullable _Unchecked ptr;
};
__unsafe static struct file_systems_string_slot __read_mostly file_systems_string_slot;

static void invalidate_filesystems_string(void);
#else
static inline void invalidate_filesystems_string(void) { }
#endif

__unsafe static __always_inline void
__safec_fs_get_owner(const struct file_system_type *fs)
{
	__module_get(fs->owner);
}

__unsafe static __always_inline void
__safec_fs_put_owner(const struct file_system_type *fs)
{
	module_put(fs->owner);
}

__unsafe static __always_inline bool
__safec_fs_try_get_owner(const struct file_system_type *fs)
{
	return try_module_get(fs->owner);
}

__unsafe static __always_inline const char *_Static
__safec_fs_name(const struct file_system_type *fs)
{
	return fs->name;
}

__unsafe static __always_inline const struct fs_parameter_spec *__safec_nullable
__safec_fs_parameters(const struct file_system_type *fs)
{
	return fs->parameters;
}

static __always_inline int
__safec_fs_flags(const struct file_system_type *fs)
{
	return fs->fs_flags;
}

__unsafe static __always_inline void __noreturn
__safec_fs_bug(void)
{
	BUG();
}

static __always_inline bool
__safec_fs_unhashed_lockless(const struct file_system_type *fs)
{
	return hlist_unhashed_lockless(&fs->list);
}

static __always_inline bool
__safec_fs_unhashed(const struct file_system_type *fs)
{
	return hlist_unhashed(&fs->list);
}

static __always_inline void
__safec_fs_add_tail_rcu(struct file_system_type *fs)
{
	hlist_add_tail_rcu(&fs->list, &file_systems);
}

static __always_inline void
__safec_fs_del_init_rcu(struct file_system_type *fs)
{
	hlist_del_init_rcu(&fs->list);
}

__unsafe static __always_inline struct file_system_type *_Static __safec_nullable
__safec_fs_first_rcu(void)
{
	return hlist_entry_safe(
		rcu_dereference_check(hlist_first_rcu(&file_systems),
				      lockdep_is_held(&file_systems_lock) ||
				      rcu_read_lock_held()),
		struct file_system_type, list);
}

__unsafe static __always_inline struct file_system_type *_Static __safec_nullable
__safec_fs_next_rcu(const struct file_system_type *fs)
{
	return hlist_entry_safe(
		rcu_dereference_check(hlist_next_rcu(&fs->list),
				      lockdep_is_held(&file_systems_lock) ||
				      rcu_read_lock_held()),
		struct file_system_type, list);
}

/* WARNING: This can be used only if we _already_ own a reference */
struct file_system_type *get_filesystem(struct file_system_type *fs)
{
	__safec_fs_get_owner(fs);
	return fs;
}

void put_filesystem(struct file_system_type *fs)
{
	__safec_fs_put_owner(fs);
}

static struct file_system_type *_Static __safec_nullable
find_filesystem(const char *name, unsigned len)
{
	struct file_system_type *_Static __safec_nullable fs;

	for (fs = __safec_fs_first_rcu(); fs; fs = __safec_fs_next_rcu(fs)) {
		const char *fs_name = __safec_fs_name(fs);

		if (strlen(fs_name) == len && strncmp(fs_name, name, len) == 0)
			return fs;
	}
	return NULL;
}

/**
 *	register_filesystem - register a new filesystem
 *	@fs: the file system structure
 *
 *	Adds the file system passed to the list of file systems the kernel
 *	is aware of for mount and other syscalls. Returns 0 on success,
 *	or a negative errno code on an error.
 *
 *	The &struct file_system_type that is passed is linked into the kernel
 *	structures and must not be freed until the file system has been
 *	unregistered.
 */
int register_filesystem(struct file_system_type *fs)
{
	const struct fs_parameter_spec *__safec_nullable params =
		__safec_fs_parameters(fs);
	const char *name = __safec_fs_name(fs);
	int res = 0;

	if (params &&
	    !fs_validate_description(name, params))
		return -EINVAL;

	if (unlikely(strchr(name, '.')))
		__safec_fs_bug();
	if (!__safec_fs_unhashed_lockless(fs))
		return -EBUSY;

	spin_lock(&file_systems_lock);
	if (find_filesystem(name, strlen(name)))
		res = -EBUSY;
	else {
		__safec_fs_add_tail_rcu(fs);
		invalidate_filesystems_string();
	}
	spin_unlock(&file_systems_lock);
	return res;
}
EXPORT_SYMBOL(register_filesystem);

/**
 *	unregister_filesystem - unregister a file system
 *	@fs: filesystem to unregister
 *
 *	Remove a file system that was previously successfully registered
 *	with the kernel. An error is returned if the file system is not found.
 *	Zero is returned on a success.
 *
 *	Once this function has returned the &struct file_system_type structure
 *	may be freed or reused.
 */
int unregister_filesystem(struct file_system_type *fs)
{
	spin_lock(&file_systems_lock);
	if (__safec_fs_unhashed(fs)) {
		spin_unlock(&file_systems_lock);
		return -EINVAL;
	}
	__safec_fs_del_init_rcu(fs);
	invalidate_filesystems_string();
	spin_unlock(&file_systems_lock);
	synchronize_rcu();
	return 0;
}
EXPORT_SYMBOL(unregister_filesystem);

#ifdef CONFIG_SYSFS_SYSCALL
__unsafe static __always_inline long __safec_fs_str_err(const char *s)
{
	return IS_ERR(s) ? PTR_ERR(s) : 0;
}

__unsafe static __always_inline void __safec_fs_kfree_str(char *s)
{
	kfree(s);
}

static int fs_index(const char __user *__name)
{
	struct file_system_type *p;
	char *name = strndup_user(__name, PATH_MAX);
	long err;
	int index = 0;

	err = __safec_fs_str_err(name);
	if (err)
		return err;

	rcu_read_lock();
	for (p = __safec_fs_first_rcu(); p; p = __safec_fs_next_rcu(p)) {
		if (strcmp(__safec_fs_name(p), name) == 0) {
			rcu_read_unlock();
			__safec_fs_kfree_str(name);
			return index;
		}
		index++;
	}
	rcu_read_unlock();
	__safec_fs_kfree_str(name);
	return -EINVAL;
}

static int fs_name(unsigned int index, char __user *buf)
{
	struct file_system_type *p, *__safec_nullable found = NULL;
	const char *name;
	int len, res;

	rcu_read_lock();
	for (p = __safec_fs_first_rcu(); p; p = __safec_fs_next_rcu(p)) {
		if (index--)
			continue;
		if (__safec_fs_try_get_owner(p))
			found = p;
		break;
	}
	rcu_read_unlock();
	if (!found)
		return -EINVAL;

	/* OK, we got the reference, so we can safely block */
	name = __safec_fs_name(found);
	len = strlen(name) + 1;
	res = copy_to_user(buf, name, len) ? -EFAULT : 0;
	put_filesystem(found);
	return res;
}

static int fs_maxindex(void)
{
	struct file_system_type *p;
	int index = 0;

	rcu_read_lock();
	for (p = __safec_fs_first_rcu(); p; p = __safec_fs_next_rcu(p))
		index++;
	rcu_read_unlock();
	return index;
}

/*
 * Whee.. Weird sysv syscall.
 */
SYSCALL_DEFINE3(sysfs, int, option, unsigned long, arg1, unsigned long, arg2)
{
	int retval = -EINVAL;

	switch (option) {
	case 1:
		retval = fs_index((const char __user *) arg1);
		break;

	case 2:
		retval = fs_name(arg1, (char __user *) arg2);
		break;

	case 3:
		retval = fs_maxindex();
		break;
	}
	return retval;
}
#endif

__unsafe static __always_inline char *__bidi_indexable
__safec_bdev_buf_dst(char *buf, size_t size)
{
	return __unsafe_forge_bidi_indexable(char *, buf, size);
}

int __init list_bdev_fs_names(char *buf, size_t size)
{
	struct file_system_type *p;
	size_t len;
	int count = 0;
#ifdef __SAFE_C__
	char *__bidi_indexable dst = __safec_bdev_buf_dst(buf, size);
#endif

	rcu_read_lock();
	for (p = __safec_fs_first_rcu(); p; p = __safec_fs_next_rcu(p)) {
#ifdef __SAFE_C__
		const char *__null_terminated name;
#else
		const char *name;
#endif

		if (!(__safec_fs_flags(p) & FS_REQUIRES_DEV))
			continue;
		name = __safec_fs_name(p);
		len = strlen(name) + 1;
		if (len > size) {
			pr_warn("%s: truncating file system list\n",
				(const char *__null_terminated)__func__);
			break;
		}
#ifdef __SAFE_C__
		memcpy(dst, __unsafe_null_terminated_to_indexable(name), len);
		dst += len;
#else
		memcpy(buf, name, len);
		buf += len;
#endif
		size -= len;
		count++;
	}
	rcu_read_unlock();
	return count;
}

#ifdef CONFIG_PROC_FS
__unsafe static __always_inline void
__safec_invalidate_fss_slot(void)
{
	struct file_systems_string *__safec_nullable old;

#ifdef __SAFE_C__
	old = __unsafe_forge_single(
		struct file_systems_string *__safec_nullable,
		rcu_replace_pointer(
			file_systems_string_slot.ptr,
			(struct file_systems_string *__single __safec_nullable)NULL,
			lockdep_is_held(&file_systems_lock)));
#else
	old = rcu_replace_pointer(file_systems_string_slot.ptr, NULL,
				  lockdep_is_held(&file_systems_lock));
#endif
	if (old)
		kfree_rcu(old, rcu);
}

static __always_inline bool
__safec_fss_slot_matches_gen(unsigned long gen)
{
#ifdef __SAFE_C__
	__unsafe {
		struct file_systems_string *__safec_nullable old =
			file_systems_string_slot.ptr;

		return old && old->gen == gen;
	}
#else
	struct file_systems_string *old = file_systems_string_slot.ptr;

	return old && old->gen == gen;
#endif
}

__unsafe static __always_inline void
__safec_publish_and_retire_fss(struct file_systems_string *_Owned __safec_nullable new)
{
	struct file_systems_string *__safec_nullable old = file_systems_string_slot.ptr;

	rcu_assign_pointer(file_systems_string_slot.ptr, new);
	if (old)
		kfree_rcu(old, rcu);
}

__unsafe static __always_inline bool
__safec_try_show_fss_slot(struct seq_file *m)
{
	struct file_systems_string *__safec_nullable fss;

	rcu_read_lock();
	fss = rcu_dereference(file_systems_string_slot.ptr);
	if (likely(fss)) {
		seq_write(m, fss->string, fss->len);
		rcu_read_unlock();
		return true;
	}
	rcu_read_unlock();
	return false;
}

static void invalidate_filesystems_string(void)
{
	lockdep_assert_held_write(&file_systems_lock);
	file_systems_gen++;
	__safec_invalidate_fss_slot();
}

__unsafe static __always_inline struct file_systems_string *_Owned __safec_nullable
__safec_alloc_fss(size_t newlen)
{
	return kzalloc(offsetof(struct file_systems_string, string) + newlen + 1,
		       GFP_KERNEL);
}

__unsafe static __always_inline void
__safec_free_fss(struct file_systems_string *_Owned __safec_nullable new)
{
	kfree(new);
}

static __cold noinline int regen_filesystems_string(void)
{
	struct file_system_type *p;
#ifdef __SAFE_C__
	struct file_systems_string *_Owned __safec_nullable new;
#else
	struct file_systems_string *new;
#endif
	size_t newlen, usedlen;
	unsigned long gen;

retry:
	newlen = 0;

	/* pre-calc space for each fs */
	spin_lock(&file_systems_lock);
	gen = file_systems_gen;
	for (p = __safec_fs_first_rcu(); p; p = __safec_fs_next_rcu(p)) {
		if (!(__safec_fs_flags(p) & FS_REQUIRES_DEV))
			newlen += strlen("nodev");
		newlen += strlen("\t") + strlen(__safec_fs_name(p)) + strlen("\n");
	}
	spin_unlock(&file_systems_lock);

	new = __safec_alloc_fss(newlen);
	if (!new)
		return -ENOMEM;

	new->gen = gen;
	new->len = newlen;
#ifdef __SAFE_C__
	new->alloc_len = newlen + 1;
#endif
	new->string[newlen] = '\0';

	spin_lock(&file_systems_lock);

	/*
	 * Did someone beat us to it?
	 */
	if (__safec_fss_slot_matches_gen(file_systems_gen)) {
		spin_unlock(&file_systems_lock);
		__safec_free_fss(new);
		return 0;
	}

	/*
	 * Did the list change in the meantime?
	 */
	if (gen != file_systems_gen) {
		spin_unlock(&file_systems_lock);
		__safec_free_fss(new);
		goto retry;
	}

	/*
	 * Populate the string.
	 *
	 * We know we have just enough space because we calculated the right
	 * size the previous time we had the lock and confirmed the list has
	 * not changed after reacquiring it.
	 */
	usedlen = 0;
	for (p = __safec_fs_first_rcu(); p; p = __safec_fs_next_rcu(p)) {
		const char *__null_terminated tag =
			(__safec_fs_flags(p) & FS_REQUIRES_DEV) ? "" : "nodev";
		usedlen += sprintf(&new->string[usedlen], "%s\t%s\n",
				   tag, __safec_fs_name(p));
	}

#ifdef __SAFE_C__
	{
		bool mismatch;

		__unsafe {
			mismatch = new->len != strlen(
				__unsafe_null_terminated_from_indexable(new->string));
		}
		if (WARN_ON_ONCE(mismatch)) {
#else
	if (WARN_ON_ONCE(new->len != strlen(new->string))) {
#endif
		/*
		 * Should never happen of course, keep this in case someone changes string
		 * generation above and messes it up.
		 */
		spin_unlock(&file_systems_lock);
		__safec_free_fss(new);
		return -EINVAL;
	}
#ifdef __SAFE_C__
	}
#endif

	__safec_publish_and_retire_fss(new);
	spin_unlock(&file_systems_lock);
	return 0;
}

__unsafe static __always_inline void
__safec_seq_printf_fs(struct seq_file *m, const char *__null_terminated tag,
		      const char *__null_terminated name)
{
	seq_printf(m, "%s\t%s\n", tag, name);
}

static __cold noinline int filesystems_proc_show_fallback(struct seq_file *m, void *v)
{
	struct file_system_type *p;

	rcu_read_lock();
	for (p = __safec_fs_first_rcu(); p; p = __safec_fs_next_rcu(p)) {
		const char *__null_terminated tag =
			(__safec_fs_flags(p) & FS_REQUIRES_DEV) ? "" : "nodev";
		__safec_seq_printf_fs(m, tag, __safec_fs_name(p));
	}
	rcu_read_unlock();
	return 0;
}

static int filesystems_proc_show(struct seq_file *m, void *v)
{
	for (;;) {
		if (likely(__safec_try_show_fss_slot(m)))
			return 0;

		int err = regen_filesystems_string();
		if (unlikely(err))
			return filesystems_proc_show_fallback(m, v);
	}
}

static __always_inline struct proc_dir_entry *_Static __safec_nullable
__safec_proc_create_filesystems(void)
{
	return proc_create_single("filesystems", 0, NULL, filesystems_proc_show);
}

static int __init proc_filesystems_init(void)
{
	struct proc_dir_entry *pde;

	pde = __safec_proc_create_filesystems();
	if (!pde)
		return -ENOMEM;
	proc_make_permanent(pde);
	return 0;
}
module_init(proc_filesystems_init);
#endif

static struct file_system_type *_Static __safec_nullable
__get_fs_type(const char *name, int len)
{
	struct file_system_type *_Static __safec_nullable fs;

	rcu_read_lock();
	fs = find_filesystem(name, len);
	if (fs && !__safec_fs_try_get_owner(fs))
		fs = NULL;
	rcu_read_unlock();
	return fs;
}

__unsafe static __always_inline int
__safec_request_fs_module(int len, const char *name)
{
	return request_module("fs-%.*s", len, name);
}

__unsafe static __always_inline struct file_system_type *_Static
__safec_fs_ret_nonnull(struct file_system_type *__safec_nullable fs)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(struct file_system_type *, fs);
#else
	return fs;
#endif
}

struct file_system_type *get_fs_type(const char *name)
{
	struct file_system_type *_Static __safec_nullable fs;
	const char *__safec_nullable dot = strchr(name, '.');
	int len = dot ? dot - name : strlen(name);

	fs = __get_fs_type(name, len);
	if (!fs && (__safec_request_fs_module(len, name) == 0)) {
		fs = __get_fs_type(name, len);
		if (!fs)
			pr_warn_once("request_module fs-%.*s succeeded, but still no fs?\n",
				     len, name);
	}

	if (dot && fs && !(__safec_fs_flags(fs) & FS_HAS_SUBTYPE)) {
		put_filesystem(fs);
		fs = NULL;
	}
	return __safec_fs_ret_nonnull(fs);
}
EXPORT_SYMBOL(get_fs_type);
