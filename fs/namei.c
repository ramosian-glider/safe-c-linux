// SPDX-License-Identifier: GPL-2.0
/*
 *  linux/fs/namei.c
 *
 *  Copyright (C) 1991, 1992  Linus Torvalds
 */

/*
 * Some corrections by tytso.
 */

/* [Feb 1997 T. Schoebel-Theuer] Complete rewrite of the pathname
 * lookup logic.
 */
/* [Feb-Apr 2000, AV] Rewrite to the new namespace architecture.
 */

#include <linux/init.h>
#include <linux/export.h>
#include <linux/slab.h>
#include <linux/wordpart.h>
#include <linux/fs.h>
#include <linux/filelock.h>
#include <linux/namei.h>
#include <linux/pagemap.h>
#include <linux/sched/mm.h>
#include <linux/fsnotify.h>
#include <linux/personality.h>
#include <linux/security.h>
#include <linux/syscalls.h>
#include <linux/mount.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/file.h>
#include <linux/fcntl.h>
#include <linux/device_cgroup.h>
#include <linux/fs_struct.h>
#include <linux/posix_acl.h>
#include <linux/hash.h>
#include <linux/bitops.h>
#include <linux/init_task.h>
#include <linux/uaccess.h>

#include <asm/runtime-const.h>

#include "internal.h"
#include "mount.h"

#ifdef __SAFE_C__
__unsafe static __always_inline struct filename *_Static namei_filename_err(long err)
{
	return __unsafe_forge_single(struct filename *, ERR_PTR(err));
}

__unsafe static __always_inline struct dentry *_Static namei_dentry_err(long err)
{
	return __unsafe_forge_single(struct dentry *, ERR_PTR(err));
}

__unsafe static __always_inline struct file *_Static namei_file_err(long err)
{
	return __unsafe_forge_single(struct file *, ERR_PTR(err));
}

__unsafe static __always_inline const char *_Static __null_terminated namei_str_err(long err)
{
	return __unsafe_forge_null_terminated(const char *, ERR_PTR(err));
}

__unsafe static __always_inline struct file *_Static __namei_dentry_to_file_err(unsigned long p)
{
	return __unsafe_forge_single(struct file *, p);
}
#define namei_dentry_to_file_err(p) __namei_dentry_to_file_err((unsigned long)(p))

__unsafe static __always_inline const char *_Static __null_terminated __namei_dentry_to_str_err(unsigned long p)
{
	return __unsafe_forge_null_terminated(const char *, p);
}
#define namei_dentry_to_str_err(p) __namei_dentry_to_str_err((unsigned long)(p))

__unsafe static __always_inline struct file *_Static __namei_filename_to_file_err(unsigned long p)
{
	return __unsafe_forge_single(struct file *, p);
}
#define namei_filename_to_file_err(p) __namei_filename_to_file_err((unsigned long)(p))

#define namei_str_is_err(s)	IS_ERR(s)
#define namei_str_ptr_err(s)	PTR_ERR(s)

__unsafe static inline bool qstr_has_trailing_char(const struct qstr *q)
{
	const unsigned char *__bidi_indexable p =
		__unsafe_forge_bidi_indexable(const unsigned char *,
					      q->name, q->len + 1);
	return (bool)p[q->len];
}
#else
#define namei_filename_err(err)		ERR_PTR(err)
#define namei_dentry_err(err)		ERR_PTR(err)
#define namei_file_err(err)		ERR_PTR(err)
#define namei_str_err(err)		ERR_PTR(err)
#define namei_dentry_to_file_err(p)	ERR_CAST(p)
#define namei_dentry_to_str_err(p)	ERR_CAST(p)
#define namei_filename_to_file_err(p)	ERR_CAST(p)
#define namei_str_is_err(s)		IS_ERR(s)
#define namei_str_ptr_err(s)		PTR_ERR(s)
#define qstr_has_trailing_char(q)	((bool)(q)->name[(q)->len])
#endif

static __always_inline struct filename *_Static namei_null_filename(void)
{
	__unsafe { return 0; }
}

__unsafe static __always_inline void namei_kfree_cstr(const char *p)
{
	kfree(__unsafe_forge_single(const void *, p));
}

#define namei_filename_is_err(p)		IS_ERR(p)
#define namei_filename_ptr_err(p)		PTR_ERR(p)
#define namei_filename_is_err_or_null(p)	IS_ERR_OR_NULL(p)
#define namei_filename_ptr_err_or_zero(p)	PTR_ERR_OR_ZERO(p)

__unsafe static __always_inline struct filename *
namei_take_delayed_filename(struct delayed_filename *v)
{
	struct filename *res = v->__incomplete_filename;

	v->__incomplete_filename = 0;
	return res;
}

__unsafe static __always_inline void
namei_set_delayed_filename(struct delayed_filename *v,
			   const struct filename *name)
{
	v->__incomplete_filename = (struct filename *)name;
}

#define namei_dentry_is_err(p)			IS_ERR(p)
#define namei_dentry_ptr_err(p)			PTR_ERR(p)
#define namei_dentry_is_err_or_null(p)		IS_ERR_OR_NULL(p)
#define namei_file_is_err(p)			IS_ERR(p)
#define namei_file_ptr_err(p)			PTR_ERR(p)

__unsafe static __always_inline struct inode *namei_d_inode(const struct dentry *dentry)
{
	return d_inode(dentry);
}

__unsafe static __always_inline struct inode *__safec_nullable namei_d_inode_rcu(const struct dentry *dentry)
{
	return d_inode_rcu(dentry);
}

__unsafe static __always_inline struct inode *__safec_nullable namei_d_backing_inode(const struct dentry *dentry)
{
	return d_backing_inode(dentry);
}

static __always_inline struct dentry *namei_d_parent(const struct dentry *dentry)
{
	__unsafe { return dentry->d_parent; }
}

static __always_inline const struct dentry_operations *__safec_nullable namei_d_op(const struct dentry *dentry)
{
	__unsafe { return dentry->d_op; }
}

static __always_inline struct super_block *namei_d_sb(const struct dentry *dentry)
{
	__unsafe { return dentry->d_sb; }
}

__unsafe static __always_inline bool namei_d_managed(const struct dentry *dentry)
{
	return d_managed(dentry);
}

__unsafe static __always_inline struct super_block *namei_inode_sb(const struct inode *inode)
{
	return inode->i_sb;
}

__unsafe static __always_inline const struct inode_operations *namei_inode_op(const struct inode *inode)
{
	return inode->i_op;
}

__unsafe static __always_inline struct address_space *namei_inode_mapping(const struct inode *inode)
{
	return inode->i_mapping;
}

__unsafe static __always_inline struct vfsmount *__safec_nullable namei_path_mnt(const struct path *path)
{
	return path->mnt;
}

__unsafe static __always_inline struct dentry *__safec_nullable namei_path_dentry(const struct path *path)
{
	return path->dentry;
}

static __always_inline void namei_path_set(struct path *dst, const struct path *src)
{
	*dst = *src;
}

static __always_inline void namei_path_clear(struct path *path)
{
	path->mnt = 0;
	path->dentry = 0;
}

__unsafe static __always_inline bool namei_path_equal(const struct path *p1, const struct path *p2)
{
	return path_equal(p1, p2);
}

__unsafe static __always_inline void namei_path_init(struct path *dst, struct vfsmount *mnt, struct dentry *dentry)
{
	dst->mnt = mnt;
	dst->dentry = dentry;
}

__unsafe static __always_inline void namei_path_set_dentry(const struct path *path, const struct dentry *__safec_nullable dentry)
{
	((struct path *)path)->dentry = (struct dentry *)dentry;
}

#define namei_dentry_ptr_err_or_zero(p)		PTR_ERR_OR_ZERO(p)

__unsafe static __always_inline struct dentry *namei_d_parent_read_once(const struct dentry *dentry)
{
	return READ_ONCE(dentry->d_parent);
}

static __always_inline int
namei_vfs_create_no_deleg(const struct mnt_idmap *idmap, struct dentry *dentry, umode_t mode)
{
	__unsafe { return vfs_create(idmap, dentry, mode, 0); }
}

__unsafe static __always_inline struct inode *namei_file_inode(const struct file *file)
{
	return file_inode(file);
}

static __always_inline struct inode *__safec_nullable
namei_dentry_inode(const struct dentry *dentry)
{
	__unsafe { return dentry->d_inode; }
}

static __always_inline const struct path *namei_file_f_path(const struct file *file)
{
	return &file->f_path;
}

__unsafe static __always_inline void
namei_rd_init(struct renamedata *rd, struct dentry *old_parent,
	      const struct mnt_idmap *idmap, struct dentry *new_parent,
	      struct delegated_inode *di, unsigned int flags)
{
	rd->old_parent = old_parent;
	rd->mnt_idmap = idmap;
	rd->new_parent = new_parent;
	rd->delegated_inode = di;
	rd->flags = flags;
}

__unsafe static __always_inline bool
namei_inode_sb_has_rename_d_move(const struct inode *inode)
{
	return inode->i_sb->s_type->fs_flags & FS_RENAME_DOES_D_MOVE;
}

static __always_inline const struct qstr *
namei_dentry_d_name(const struct dentry *dentry)
{
	__unsafe { return &dentry->d_name; }
}

__unsafe static __always_inline const char *__safec_nullable _Static __null_terminated
namei_inode_ilink_read_once(const struct inode *inode)
{
	char *__safec_nullable ilink = READ_ONCE(inode->i_link);

	return ilink ? __unsafe_forge_null_terminated(const char *, ilink) : 0;
}

__unsafe static __always_inline const char *__null_terminated
namei_inode_cached_ilink(const struct inode *inode)
{
	return __unsafe_forge_null_terminated(const char *, inode->i_link);
}

__unsafe static __always_inline unsigned long
namei_copy_link_to_user(char __user *buffer, const char *link, int copylen)
{
	return copy_to_user(buffer,
			    __unsafe_forge_bidi_indexable(const void *, link, copylen),
			    copylen);
}

#define namei_folio_is_err(f)			IS_ERR(f)
#define namei_folio_ptr_err(f)			PTR_ERR(f)

__unsafe static __always_inline char *_Static __single namei_char_err(long err)
{
	return __unsafe_forge_single(char *, ERR_PTR(err));
}

__unsafe static __always_inline char *_Static __single __namei_folio_to_char_err(unsigned long p)
{
	return __unsafe_forge_single(char *, p);
}
#define namei_folio_to_char_err(f) __namei_folio_to_char_err((unsigned long)(f))

#define namei_char_is_err(p)			IS_ERR(p)

__unsafe static __always_inline const char *_Static __null_terminated __namei_char_to_cstr(unsigned long p)
{
	return __unsafe_forge_null_terminated(const char *, p);
}
#define namei_char_to_cstr(p) __namei_char_to_cstr((unsigned long)(p))

__unsafe static __always_inline void
namei_set_page_put_link(struct delayed_call *cb, struct folio *folio)
{
	set_delayed_call(cb, page_put_link, folio);
}

__unsafe static __always_inline char *__single
namei_folio_addr(struct folio *folio)
{
	return __unsafe_forge_single(char *, folio_address(folio));
}

__unsafe static __always_inline void namei_folio_put_void(void *arg)
{
	folio_put(__unsafe_forge_single(struct folio *, arg));
}

struct namei_symlink_state {
	struct folio *_Unchecked __single folio;
	void *_Unchecked __single __safec_nullable fsdata;
};

__unsafe static __always_inline int
namei_symlink_write_begin(const struct address_space_operations *aops,
			  const struct address_space *mapping, loff_t pos,
			  unsigned int len, struct namei_symlink_state *st)
{
	return aops->write_begin(0, (struct address_space *)mapping, pos, len,
				 &st->folio, &st->fsdata);
}

__unsafe static __always_inline int
namei_symlink_write_end(const struct address_space_operations *aops,
			const struct address_space *mapping, loff_t pos,
			unsigned int len, struct namei_symlink_state *st,
			const char *symname)
{
	memcpy(__unsafe_forge_bidi_indexable(void *, folio_address(st->folio), len),
	       __unsafe_forge_bidi_indexable(const void *, symname, len), len);
	return aops->write_end(0, (struct address_space *)mapping, pos, len, len,
			       st->folio, st->fsdata);
}

__unsafe static __always_inline void namei_inode_lock(struct inode *inode)
{
	inode_lock(inode);
}

__unsafe static __always_inline void
namei_inode_lock_nested(struct inode *inode, unsigned int subclass)
{
	inode_lock_nested(inode, subclass);
}

__unsafe static __always_inline void namei_inode_lock_shared(struct inode *inode)
{
	inode_lock_shared(inode);
}

__unsafe static __always_inline int
namei_inode_lock_shared_killable(struct inode *inode)
{
	return inode_lock_shared_killable(inode);
}

__unsafe static __always_inline void namei_inode_unlock(struct inode *inode)
{
	inode_unlock(inode);
}

__unsafe static __always_inline void namei_inode_unlock_shared(struct inode *inode)
{
	inode_unlock_shared(inode);
}

static __always_inline int
namei_inode_rwsem_down_write_killable_nested(struct inode *inode, unsigned int subclass)
{
	return down_write_killable_nested(&inode->i_rwsem, subclass);
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct dentry *_Static
__namei_dentry_static(unsigned long d)
{
	return __unsafe_forge_single(struct dentry *, d);
}
#define namei_dentry_static(d) __namei_dentry_static((unsigned long)(d))
#else
#define namei_dentry_static(d) ((struct dentry *)(d))
#endif

__unsafe static __always_inline struct dentry *__safec_nullable _Static
namei_dentry_nullable_static(struct dentry *__safec_nullable d)
{
	return d;
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct file *_Static
__namei_file_static(unsigned long f)
{
	return __unsafe_forge_single(struct file *, f);
}
#define namei_file_static(f) __namei_file_static((unsigned long)(f))
#else
#define namei_file_static(f) ((struct file *)(f))
#endif

__unsafe static __always_inline struct file *_Static
namei_fd_file(struct fd f)
{
	return fd_file(f);
}

__unsafe static __always_inline bool
namei_linkat_empty_cred_ok(const struct file *file)
{
	return file->f_cred == current_cred() ||
	       ns_capable(file->f_cred->user_ns, CAP_DAC_READ_SEARCH);
}

__unsafe static __always_inline struct vfsmount *_Static
namei_mnt_static(const struct vfsmount *m)
{
	return (struct vfsmount *)m;
}

__unsafe static __always_inline const char *__safec_nullable _Static __null_terminated
namei_str_nullable_static(const char *__safec_nullable __null_terminated s)
{
	return s;
}

__unsafe static __always_inline bool namei_d_is_positive(const struct dentry *dentry)
{
	return d_is_positive(dentry);
}

__unsafe static __always_inline bool namei_d_really_is_negative(const struct dentry *dentry)
{
	return d_really_is_negative(dentry);
}

__unsafe static __always_inline int namei_check_sticky(const struct mnt_idmap *idmap,
						     struct inode *dir, struct inode *inode)
{
	return check_sticky(idmap, dir, inode);
}

__unsafe static __always_inline void namei_inode_state_set(struct inode *inode,
							   unsigned long flags)
{
	inode_state_set(inode, flags);
}

__unsafe static __always_inline unsigned long namei_inode_state_read_once(struct inode *inode)
{
	return inode_state_read_once(inode);
}

__unsafe static __always_inline void namei_inode_state_clear(struct inode *inode,
							     unsigned long flags)
{
	inode_state_clear(inode, flags);
}

__unsafe static __always_inline bool namei_d_is_reg(const struct dentry *dentry)
{
	return d_is_reg(dentry);
}

__unsafe static __always_inline void namei_put_write_access(struct inode *inode)
{
	put_write_access(inode);
}

__unsafe static __always_inline bool namei_has_unmapped_id(const struct mnt_idmap *idmap,
							   struct inode *inode)
{
	return HAS_UNMAPPED_ID(idmap, inode);
}

__unsafe static __always_inline struct dentry *namei_dget(const struct dentry *dentry)
{
	return dget((struct dentry *)dentry);
}

__unsafe static __always_inline struct mount *namei_real_mount(struct vfsmount *mnt)
{
	return real_mount(mnt);
}

__unsafe static __always_inline bool namei_inode_is_locked(struct inode *inode)
{
	return inode_is_locked(inode);
}

__unsafe static __always_inline bool namei_d_unhashed(const struct dentry *dentry)
{
	return d_unhashed(dentry);
}

__unsafe static __always_inline bool namei_d_is_negative(const struct dentry *dentry)
{
	return d_is_negative(dentry);
}

__unsafe static __always_inline bool namei_d_is_symlink(const struct dentry *dentry)
{
	return d_is_symlink(dentry);
}

__unsafe static __always_inline bool namei_d_in_lookup(const struct dentry *dentry)
{
	return d_in_lookup(dentry);
}

__unsafe static __always_inline void namei_d_lookup_done(struct dentry *dentry)
{
	d_lookup_done(dentry);
}

__unsafe static __always_inline bool namei_d_can_lookup(const struct dentry *dentry)
{
	return d_can_lookup(dentry);
}

__unsafe static __always_inline bool namei_d_is_dir(const struct dentry *dentry)
{
	return d_is_dir(dentry);
}

__unsafe static __always_inline bool
namei_fsuidgid_has_mapping(const struct super_block *sb,
			   const struct mnt_idmap *idmap)
{
	return fsuidgid_has_mapping((struct super_block *)sb, idmap);
}

__unsafe static __always_inline const struct mnt_idmap *_Static
namei_mnt_idmap(const struct vfsmount *mnt)
{
	return mnt_idmap(mnt);
}

__unsafe static __always_inline const struct mnt_idmap *_Static namei_nop_mnt_idmap(void)
{
	return &nop_mnt_idmap;
}

__unsafe static __always_inline void namei_dont_mount(struct dentry *dentry)
{
	dont_mount(dentry);
}

__unsafe static __always_inline int
namei_get_write_access(const struct inode *inode)
{
	return get_write_access((struct inode *)inode);
}

static __always_inline struct file *
namei_alloc_empty_file_noaccount(int open_flag, const struct cred *cred)
{
	return alloc_empty_file_noaccount(open_flag, cred);
}

static __always_inline struct file *
namei_alloc_empty_file(int open_flag, const struct cred *cred)
{
	return alloc_empty_file(open_flag, cred);
}

__unsafe static __always_inline const struct address_space_operations *
namei_mapping_aops(const struct address_space *mapping)
{
	return mapping->a_ops;
}

__unsafe static __always_inline struct dentry *__safec_nullable
namei_lookup_pts(struct dentry *parent)
{
	return d_hash_and_lookup(parent, &QSTR("pts"));
}

__unsafe static __always_inline int
namei_lookup_noperm_hash_and_check(struct qstr *qname, struct dentry *base)
{
	u32 len = qname->len;
	const char *__safec_bidi_indexable name =
		__unsafe_forge_bidi_indexable(const char *, qname->name, len);

	qname->hash = full_name_hash(base,
				     __unsafe_forge_null_terminated(const char *,
								    qname->name),
				     len);
	if (!len)
		return -EACCES;

	if (name_is_dot_dotdot(name, len))
		return -EACCES;

	while (len--) {
		unsigned int c = *(const unsigned char *)name++;
		if (c == '/' || c == '\0')
			return -EACCES;
	}
	return 0;
}

__unsafe static __always_inline const char *__null_terminated
namei_cstr_advance(const char *p, unsigned long len)
{
	const char *__unsafe_indexable q = __unsafe_forge_single(const char *, p);

	return __unsafe_forge_null_terminated(const char *, q + len);
}

static __always_inline bool
namei_path_is_under(const struct path *p1, const struct path *p2)
{
	return path_is_under(p1, p2);
}

__unsafe static __always_inline void
namei_path_set_mnt(const struct path *path,
		   const struct vfsmount *__safec_nullable mnt)
{
	((struct path *)path)->mnt = (struct vfsmount *)mnt;
}

__unsafe static __always_inline struct dentry *namei_mnt_mountpoint(struct mount *mnt)
{
	return mnt->mnt_mountpoint;
}

__unsafe static __always_inline struct mount *namei_mnt_parent(struct mount *mnt)
{
	return mnt->mnt_parent;
}

static __always_inline struct vfsmount *namei_mnt_mnt(struct mount *mnt)
{
	return &mnt->mnt;
}

__unsafe static __always_inline struct dentry *__safec_nullable
namei_sb_root(const struct super_block *sb)
{
	return sb->s_root;
}

__unsafe static __always_inline struct super_block *namei_mnt_sb(const struct vfsmount *mnt)
{
	return mnt->mnt_sb;
}

__unsafe static __always_inline struct dentry *namei_mnt_root(const struct vfsmount *mnt)
{
	return mnt->mnt_root;
}

__unsafe static __always_inline bool namei_mnt_has_parent(struct mount *mnt)
{
	return mnt_has_parent(mnt);
}

__unsafe static __always_inline void namei_bug_on(bool cond)
{
	BUG_ON(cond);
}

__unsafe static __always_inline const struct cred *_Static namei_current_cred(void)
{
	return current_cred();
}

__unsafe static __always_inline kuid_t namei_current_fsuid(void)
{
	return current_fsuid();
}

__unsafe static __always_inline struct fs_struct *_Static namei_current_fs(void)
{
	return current->fs;
}

__unsafe static __always_inline int namei_get_user_char(char *c, const char __user *pathname)
{
	return get_user(*c, pathname);
}

__unsafe static __always_inline const char *__null_terminated
namei_filename_name(const struct filename *name)
{
	return name->name;
}

__unsafe static __always_inline bool
namei_filename_has_long_name(const struct filename *name)
{
	return name->name != name->iname;
}

__unsafe static __always_inline struct filename *
namei_delayed_filename(const struct delayed_filename *v)
{
	return v->__incomplete_filename;
}

__unsafe static __always_inline vfsuid_t
namei_i_uid_into_vfsuid(const struct mnt_idmap *idmap, const struct inode *inode)
{
	return i_uid_into_vfsuid(idmap, inode);
}

__unsafe static __always_inline vfsgid_t
namei_i_gid_into_vfsgid(const struct mnt_idmap *idmap, const struct inode *inode)
{
	return i_gid_into_vfsgid(idmap, inode);
}

__unsafe static __always_inline struct dentry *__safec_nullable
namei_file_dentry(const struct file *file)
{
	return file->f_path.dentry;
}

__unsafe static __always_inline void
namei_file_set_f_path(const struct file *file,
		      const struct vfsmount *__safec_nullable mnt,
		      const struct dentry *__safec_nullable dentry)
{
	struct file *mut_file = (struct file *)file;

	mut_file->__f_path.mnt = (struct vfsmount *)mnt;
	mut_file->__f_path.dentry = (struct dentry *)dentry;
}

__unsafe static __always_inline void
namei_file_set_path_dentry_not_set(struct file *file,
				   const struct vfsmount *__safec_nullable mnt)
{
	file->__f_path.dentry = __unsafe_forge_single(struct dentry *, -1UL);
	file->__f_path.mnt = (struct vfsmount *)mnt;
}

__unsafe static __always_inline void
namei_dput_c(const struct dentry *__safec_nullable dentry)
{
	dput((struct dentry *)dentry);
}

__unsafe static __always_inline struct vfsmount *
namei_mntget_c(const struct vfsmount *mnt)
{
	return mntget((struct vfsmount *)mnt);
}

__unsafe static __always_inline void
namei_mntput_c(const struct vfsmount *__safec_nullable mnt)
{
	mntput((struct vfsmount *)mnt);
}

__unsafe static __always_inline void
namei_mnt_drop_write_c(const struct vfsmount *mnt)
{
	mnt_drop_write((struct vfsmount *)mnt);
}

__unsafe static __always_inline void
namei_putname_c(const struct filename *__safec_nullable name)
{
	putname((struct filename *)name);
}

__unsafe static __always_inline int
namei_inode_permission_c(const struct mnt_idmap *idmap,
			 const struct inode *inode, int mask)
{
	return inode_permission(idmap, (struct inode *)inode, mask);
}

__unsafe static __always_inline void
namei_audit_inode_c(const struct filename *__safec_nullable name,
		    const struct dentry *dentry, unsigned int flags)
{
	audit_inode((struct filename *)name, dentry, flags);
}

__unsafe static __always_inline struct mount *__safec_nullable
namei_lookup_mnt_c(const struct vfsmount *mnt, const struct dentry *dentry)
{
	return __lookup_mnt((struct vfsmount *)mnt, (struct dentry *)dentry);
}

__unsafe static __always_inline void
namei_fsnotify_mkdir_c(const struct inode *dir, const struct dentry *dentry)
{
	fsnotify_mkdir((struct inode *)dir, (struct dentry *)dentry);
}

__unsafe static __always_inline const char *__null_terminated
namei_get_link_c(const struct inode_operations *op,
		 const struct dentry *__safec_nullable dentry,
		 const struct inode *inode, struct delayed_call *done)
{
	return op->get_link((struct dentry *)dentry, (struct inode *)inode, done);
}

__unsafe static __always_inline void
namei_fput_c(const struct file *file)
{
	fput((struct file *)file);
}

__unsafe static __always_inline struct dentry *__safec_nullable
namei_d_alloc_c(const struct dentry *parent, const struct qstr *name)
{
	return d_alloc((struct dentry *)parent, name);
}

__unsafe static __always_inline int
namei_security_inode_create_c(const struct mnt_idmap *idmap,
			      const struct inode *dir,
			      const struct dentry *dentry, umode_t mode)
{
	return security_inode_create(idmap, (struct inode *)dir,
				     (struct dentry *)dentry, mode);
}

__unsafe static __always_inline void
namei_audit_inode_child_c(const struct inode *parent,
			  const struct dentry *dentry,
			  const unsigned char type)
{
	audit_inode_child((struct inode *)parent, dentry, type);
}

__unsafe static __always_inline struct dentry *__safec_nullable
namei_lookup_fn_c(struct dentry *(*lookup)(struct inode *, struct dentry *, unsigned int),
		  const struct inode *dir, const struct dentry *dentry,
		  unsigned int flags)
{
	return lookup((struct inode *)dir, (struct dentry *)dentry, flags);
}

__unsafe static __always_inline struct dentry *__safec_nullable
namei_inode_lookup_c(const struct inode_operations *op,
		     const struct inode *dir, const struct dentry *dentry,
		     unsigned int flags)
{
	return op->lookup((struct inode *)dir, (struct dentry *)dentry, flags);
}

__unsafe static __always_inline int
namei_security_inode_follow_link_c(const struct dentry *dentry,
				   const struct inode *inode, bool rcu)
{
	return security_inode_follow_link((struct dentry *)dentry,
					  (struct inode *)inode, rcu);
}

__unsafe static __always_inline int
namei_inode_create_c(const struct inode_operations *op,
		     const struct mnt_idmap *idmap, const struct inode *dir,
		     const struct dentry *dentry, umode_t mode)
{
	return op->create(idmap, (struct inode *)dir, (struct dentry *)dentry,
			  mode);
}

__unsafe static __always_inline int
namei_do_truncate_c(const struct mnt_idmap *idmap, const struct dentry *dentry,
		    loff_t length, unsigned int time_attrs,
		    const struct file *filp)
{
	return do_truncate(idmap, (struct dentry *)dentry, length, time_attrs,
			   (struct file *)filp);
}

__unsafe static __always_inline struct dentry *
namei_path_set_mnt_and_dentry(const struct path *path,
			      const struct mount *mounted)
{
	struct path *mut_path = (struct path *)path;
	struct vfsmount *m = &((struct mount *)mounted)->mnt;
	struct dentry *root = m->mnt_root;

	mut_path->mnt = m;
	mut_path->dentry = root;
	return root;
}

__unsafe static __always_inline void
namei_fsnotify_create_c(const struct inode *dir, const struct dentry *dentry)
{
	fsnotify_create((struct inode *)dir, (struct dentry *)dentry);
}

__unsafe static __always_inline const char *__safec_nullable _Static __null_terminated
namei_call_get_link_c(const char *(*get)(struct dentry *, struct inode *, struct delayed_call *),
		      const struct dentry *__safec_nullable dentry,
		      const struct inode *inode, struct delayed_call *done)
{
	return get((struct dentry *)dentry, (struct inode *)inode, done);
}

__unsafe static __always_inline int
namei_inode_tmpfile_c(const struct inode_operations *op,
		      const struct mnt_idmap *idmap, const struct inode *dir,
		      const struct file *file, umode_t mode)
{
	return op->tmpfile(idmap, (struct inode *)dir, (struct file *)file,
			   mode);
}

__unsafe static __always_inline void
namei_end_dirop_and_iput(const struct dentry *dentry, const struct inode *inode)
{
	end_dirop((struct dentry *)dentry);
	iput((struct inode *)inode);
}

__unsafe static __always_inline struct dentry *__safec_nullable _Static
namei_lookup_done_and_finish(const struct dentry *dentry,
			     const struct dentry *__safec_nullable old)
{
	d_lookup_done((struct dentry *)dentry);
	if (unlikely(old)) {
		dput((struct dentry *)dentry);
		return (struct dentry *)old;
	}
	return NULL;
}

__unsafe static __always_inline struct dentry *_Static
namei_drop_write_and_put_ret_dentry(const struct path *path, bool drop_write,
				    const struct dentry *dentry)
{
	struct path *mut_path = (struct path *)path;

	if (drop_write && mut_path->mnt)
		mnt_drop_write(mut_path->mnt);
	path_put(mut_path);
	return (struct dentry *)dentry;
}

__unsafe static __always_inline int
namei_vfs_rmdir_c(const struct mnt_idmap *idmap, const struct inode *dir,
		  const struct dentry *dentry,
		  struct delegated_inode *delegated_inode)
{
	return vfs_rmdir(idmap, (struct inode *)dir, (struct dentry *)dentry,
			 delegated_inode);
}

__unsafe static __always_inline int
namei_vfs_unlink_c(const struct mnt_idmap *idmap, const struct inode *dir,
		   const struct dentry *dentry,
		   struct delegated_inode *delegated_inode)
{
	return vfs_unlink(idmap, (struct inode *)dir, (struct dentry *)dentry,
			  delegated_inode);
}

__unsafe static __always_inline struct dentry *_Static
namei_path_put_ret_dentry(const struct path *path, const struct dentry *dentry)
{
	path_put((struct path *)path);
	return (struct dentry *)dentry;
}

__unsafe static __always_inline void
namei_dput_and_set_path_dentry(const struct path *path,
			       const struct dentry *old_dentry,
			       const struct dentry *new_dentry)
{
	dput((struct dentry *)old_dentry);
	((struct path *)path)->dentry = (struct dentry *)new_dentry;
}

__unsafe static __always_inline void
namei_follow_up_replace(const struct path *path,
			const struct vfsmount *path_mnt,
			const struct mount *mnt)
{
	struct path *mut_path = (struct path *)path;
	struct mount *parent = ((struct mount *)mnt)->mnt_parent;
	struct dentry *mountpoint = ((struct mount *)mnt)->mnt_mountpoint;

	dput(mut_path->dentry);
	mut_path->dentry = mountpoint;
	mntput((struct vfsmount *)path_mnt);
	mut_path->mnt = &parent->mnt;
}

__unsafe static __always_inline void
namei_follow_mount_step(const struct path *path, const struct vfsmount *mounted,
			bool need_mntput)
{
	struct path *mut_path = (struct path *)path;

	dput(mut_path->dentry);
	if (need_mntput)
		mntput(mut_path->mnt);
	mut_path->mnt = (struct vfsmount *)mounted;
}

__unsafe static __always_inline void
namei_follow_down_put_old(struct path *path,
			  const struct vfsmount *__safec_nullable old_mnt)
{
	if (path->mnt != old_mnt)
		mntput((struct vfsmount *)old_mnt);
}

__unsafe static __always_inline struct dentry *__safec_nullable _Static
namei_lock_two_inodes_ret(const struct dentry *p2, const struct dentry *p1,
			  const struct dentry *p)
{
	inode_lock_nested(d_inode(p2), I_MUTEX_PARENT);
	inode_lock_nested(d_inode(p1), I_MUTEX_PARENT2);
	return (struct dentry *)p;
}

__unsafe static __always_inline int
namei_atomic_open_c(const struct inode_operations *op,
		    const struct inode *dir_inode, const struct dentry *dentry,
		    struct file *file, unsigned open_flag, umode_t mode)
{
	return op->atomic_open((struct inode *)dir_inode,
			       (struct dentry *)dentry, file, open_flag, mode);
}

__unsafe static __always_inline int
namei_vfs_tmpfile_c(const struct mnt_idmap *idmap,
		    const struct path *parentpath, const struct file *file,
		    umode_t mode)
{
	return vfs_tmpfile(idmap, parentpath, (struct file *)file, mode);
}

__unsafe static __always_inline int
namei_security_path_rmdir_c(const struct path *dir, const struct dentry *dentry)
{
	return security_path_rmdir(dir, (struct dentry *)dentry);
}

__unsafe static __always_inline int
namei_security_path_unlink_c(const struct path *dir, const struct dentry *dentry)
{
	return security_path_unlink(dir, (struct dentry *)dentry);
}

__unsafe static __always_inline int
namei_security_path_rename_c(const struct path *old_dir,
			     const struct dentry *old_dentry,
			     const struct path *new_dir,
			     const struct dentry *new_dentry,
			     unsigned int flags)
{
	return security_path_rename(old_dir, (struct dentry *)old_dentry,
				    new_dir, (struct dentry *)new_dentry, flags);
}

__unsafe static __always_inline int
namei_filename_lookup_c(int dfd, const struct filename *__safec_nullable name,
			unsigned int flags, struct path *path,
			struct path *__safec_nullable root)
{
	return filename_lookup(dfd, (struct filename *)name, flags, path, root);
}

__unsafe static __always_inline bool
namei_legitimize_dentry_get(struct path *path, unsigned int seq)
{
	struct dentry *__safec_nullable dentry = path->dentry;

	if (unlikely(!dentry || !lockref_get_not_dead(&dentry->d_lockref))) {
		path->dentry = NULL;
		return false;
	}
	return !read_seqcount_retry(&dentry->d_seq, seq);
}

__unsafe static __always_inline bool
namei_parent_get_not_dead(struct dentry *__safec_nullable parent)
{
	return parent && lockref_get_not_dead(&parent->d_lockref);
}

__unsafe static __always_inline bool
namei_d_unhashed_or_wrong_parent(const struct dentry *dentry,
				 const struct dentry *__safec_nullable old_parent)
{
	return d_unhashed(dentry) || (old_parent && old_parent != dentry->d_parent);
}

__unsafe static __always_inline bool
namei_file_dentry_is_not_set(const struct file *file)
{
	return file->f_path.dentry == __unsafe_forge_single(const struct dentry *, -1UL);
}

__unsafe static __always_inline const char *__null_terminated
namei_d_sb_fsname(const struct dentry *dentry)
{
	return dentry->d_sb->s_type->name;
}

__unsafe static __always_inline const struct mnt_idmap *
namei_rd_idmap(const struct renamedata *rd)
{
	return rd->mnt_idmap;
}

__unsafe static __always_inline struct dentry *namei_rd_old_parent(const struct renamedata *rd)
{
	return rd->old_parent;
}

__unsafe static __always_inline struct dentry *namei_rd_new_parent(const struct renamedata *rd)
{
	return rd->new_parent;
}

__unsafe static __always_inline struct dentry *namei_rd_old_dentry(const struct renamedata *rd)
{
	return rd->old_dentry;
}

__unsafe static __always_inline struct dentry *namei_rd_new_dentry(const struct renamedata *rd)
{
	return rd->new_dentry;
}

__unsafe static __always_inline struct delegated_inode *
namei_rd_delegated_inode(const struct renamedata *rd)
{
	return rd->delegated_inode;
}

__unsafe static __always_inline void
namei_rd_set(const struct renamedata *rd, const struct dentry *old_dentry,
	     const struct dentry *new_dentry, const struct dentry *old_parent)
{
	struct renamedata *mut_rd = (struct renamedata *)rd;

	mut_rd->old_dentry = (struct dentry *)old_dentry;
	mut_rd->new_dentry = (struct dentry *)new_dentry;
	mut_rd->old_parent = (struct dentry *)old_parent;
}

/* [Feb-1997 T. Schoebel-Theuer]
 * Fundamental changes in the pathname lookup mechanisms (namei)
 * were necessary because of omirr.  The reason is that omirr needs
 * to know the _real_ pathname, not the user-supplied one, in case
 * of symlinks (and also when transname replacements occur).
 *
 * The new code replaces the old recursive symlink resolution with
 * an iterative one (in case of non-nested symlink chains).  It does
 * this with calls to <fs>_follow_link().
 * As a side effect, dir_namei(), _namei() and follow_link() are now 
 * replaced with a single function lookup_dentry() that can handle all 
 * the special cases of the former code.
 *
 * With the new dcache, the pathname is stored at each inode, at least as
 * long as the refcount of the inode is positive.  As a side effect, the
 * size of the dcache depends on the inode cache and thus is dynamic.
 *
 * [29-Apr-1998 C. Scott Ananian] Updated above description of symlink
 * resolution to correspond with current state of the code.
 *
 * Note that the symlink resolution is not *completely* iterative.
 * There is still a significant amount of tail- and mid- recursion in
 * the algorithm.  Also, note that <fs>_readlink() is not used in
 * lookup_dentry(): lookup_dentry() on the result of <fs>_readlink()
 * may return different results than <fs>_follow_link().  Many virtual
 * filesystems (including /proc) exhibit this behavior.
 */

/* [24-Feb-97 T. Schoebel-Theuer] Side effects caused by new implementation:
 * New symlink semantics: when open() is called with flags O_CREAT | O_EXCL
 * and the name already exists in form of a symlink, try to create the new
 * name indicated by the symlink. The old code always complained that the
 * name already exists, due to not following the symlink even if its target
 * is nonexistent.  The new semantics affects also mknod() and link() when
 * the name is a symlink pointing to a non-existent name.
 *
 * I don't know which semantics is the right one, since I have no access
 * to standards. But I found by trial that HP-UX 9.0 has the full "new"
 * semantics implemented, while SunOS 4.1.1 and Solaris (SunOS 5.4) have the
 * "old" one. Personally, I think the new semantics is much more logical.
 * Note that "ln old new" where "new" is a symlink pointing to a non-existing
 * file does succeed in both HP-UX and SunOs, but not in Solaris
 * and in the old Linux semantics.
 */

/* [16-Dec-97 Kevin Buhr] For security reasons, we change some symlink
 * semantics.  See the comments in "open_namei" and "do_link" below.
 *
 * [10-Sep-98 Alan Modra] Another symlink change.
 */

/* [Feb-Apr 2000 AV] Complete rewrite. Rules for symlinks:
 *	inside the path - always follow.
 *	in the last component in creation/removal/renaming - never follow.
 *	if LOOKUP_FOLLOW passed - follow.
 *	if the pathname has trailing slashes - follow.
 *	otherwise - don't follow.
 * (applied in that order).
 *
 * [Jun 2000 AV] Inconsistent behaviour of open() in case if flags==O_CREAT
 * restored for 2.4. This is the last surviving part of old 4.2BSD bug.
 * During the 2.4 we need to fix the userland stuff depending on it -
 * hopefully we will be able to get rid of that wart in 2.5. So far only
 * XEmacs seems to be relying on it...
 */
/*
 * [Sep 2001 AV] Single-semaphore locking scheme (kudos to David Holland)
 * implemented.  Let's see if raised priority of ->s_vfs_rename_mutex gives
 * any extra contention...
 */

/* In order to reduce some races, while at the same time doing additional
 * checking and hopefully speeding things up, we copy filenames to the
 * kernel data space before using them..
 *
 * POSIX.1 2.4: an empty pathname is invalid (ENOENT).
 * PATH_MAX includes the nul terminator --RR.
 */

/* SLAB cache for struct filename instances */
struct __names_cache_box {
	struct kmem_cache *_Unchecked __safec_nullable __single ptr;
};
__unsafe static struct __names_cache_box __names_cache_box __ro_after_init;
#define __names_cache	(__names_cache_box.ptr)
#define names_cache	runtime_const_ptr(__names_cache)

/*
 * Type of the last component on LOOKUP_PARENT
 */
enum last_type {LAST_NORM, LAST_ROOT, LAST_DOT, LAST_DOTDOT};

__unsafe _No_bounds_checks
void __init filename_init(void)
{
#ifdef __SAFE_C__
	__names_cache = kmem_cache_create_usercopy("names_cache",
			sizeof(struct filename), 0,
			SLAB_HWCACHE_ALIGN|SLAB_PANIC,
			offsetof(struct filename, iname),
			EMBEDDED_NAME_MAX, 0);
	runtime_const_init(ptr, __names_cache);
#else
	__names_cache = kmem_cache_create_usercopy("names_cache", sizeof(struct filename), 0,
			 SLAB_HWCACHE_ALIGN|SLAB_PANIC, offsetof(struct filename, iname),
			 EMBEDDED_NAME_MAX, NULL);
	runtime_const_init(ptr, __names_cache);
#endif
}

__unsafe static inline struct filename *__safec_nullable alloc_filename(void)
{
	return kmem_cache_alloc(names_cache, GFP_KERNEL);
}

__unsafe static inline void free_filename(struct filename *p)
{
	kmem_cache_free(names_cache, p);
}

static inline void initname(struct filename *name)
{
	name->aname = NULL;
	name->refcnt = 1;
}

__unsafe static int getname_long(struct filename *name, const char __user *filename)
{
	int len;
	char *__safec_nullable p = kmalloc(PATH_MAX, GFP_KERNEL);
	if (unlikely(!p))
		return -ENOMEM;

	memcpy(p, &name->iname, EMBEDDED_NAME_MAX);
#ifdef __SAFE_C__
	len = strncpy_from_user(p + EMBEDDED_NAME_MAX,
		__unsafe_forge_null_terminated(const char __user *,
			(const char __user *__unsafe_indexable)filename +
			EMBEDDED_NAME_MAX),
		PATH_MAX - EMBEDDED_NAME_MAX);
#else
	len = strncpy_from_user(p + EMBEDDED_NAME_MAX,
				filename + EMBEDDED_NAME_MAX,
				PATH_MAX - EMBEDDED_NAME_MAX);
#endif
	if (unlikely(len < 0)) {
		kfree(p);
		return len;
	}
	if (unlikely(len == PATH_MAX - EMBEDDED_NAME_MAX)) {
		kfree(p);
		return -ENAMETOOLONG;
	}
	name->name = __unsafe_forge_null_terminated(const char *, p);
	return 0;
}

__unsafe static struct filename *
do_getname(const char __user *filename, int flags, bool incomplete)
{
	struct filename *result;
	char *kname;
	int len;

	result = alloc_filename();
	if (unlikely(!result))
		return namei_filename_err(-ENOMEM);

	/*
	 * First, try to embed the struct filename inside the names_cache
	 * allocation
	 */
	kname = __unsafe_forge_bidi_indexable(char *, (char *)result->iname,
					      EMBEDDED_NAME_MAX);
	result->name = __unsafe_forge_null_terminated(const char *, kname);

	len = strncpy_from_user(kname, filename, EMBEDDED_NAME_MAX);
	/*
	 * Handle both empty path and copy failure in one go.
	 */
	if (unlikely(len <= 0)) {
		/* The empty path is special. */
		if (!len && !(flags & LOOKUP_EMPTY))
			len = -ENOENT;
	}

	/*
	 * Uh-oh. We have a name that's approaching PATH_MAX. Allocate a
	 * separate struct filename so we can dedicate the entire
	 * names_cache allocation for the pathname, and re-do the copy from
	 * userland.
	 */
	if (unlikely(len == EMBEDDED_NAME_MAX))
		len = getname_long(result, filename);
	if (unlikely(len < 0)) {
		free_filename(result);
		return namei_filename_err(len);
	}

	initname(result);
	if (likely(!incomplete))
		audit_getname(result);
	return result;
}

struct filename *
getname_flags(const char __user *filename, int flags)
{
	return do_getname(filename, flags, false);
}

struct filename *getname_uflags(const char __user *filename, int uflags)
{
	int flags = (uflags & AT_EMPTY_PATH) ? LOOKUP_EMPTY : 0;

	return getname_flags(filename, flags);
}

struct filename *__getname_maybe_null(const char __user *pathname)
{
	struct filename *name;
	char c;

	/* try to save on allocations; loss on um, though */
	if (namei_get_user_char(&c, pathname))
		return namei_filename_err(-EFAULT);
	if (!c)
		return namei_null_filename();

	name = getname_flags(pathname, LOOKUP_EMPTY);
	/* empty pathname translates to NULL */
	if (!namei_filename_is_err(name) && !(namei_filename_name(name)[0])) {
		namei_putname_c(name);
		return namei_null_filename();
	}
	return name;
}

__unsafe static struct filename *do_getname_kernel(const char *filename, bool incomplete)
{
	struct filename *result;
	int len = strlen(filename) + 1;
	char *p;

	if (unlikely(len > PATH_MAX))
		return namei_filename_err(-ENAMETOOLONG);

	result = alloc_filename();
	if (unlikely(!result))
		return namei_filename_err(-ENOMEM);

	if (len <= EMBEDDED_NAME_MAX) {
		p = __unsafe_forge_bidi_indexable(char *, (char *)result->iname,
						  EMBEDDED_NAME_MAX);
		memcpy(p, __unsafe_forge_bidi_indexable(const void *, filename, len), len);
	} else {
		void *__safec_nullable dup;

		dup = kmemdup(__unsafe_forge_bidi_indexable(const void *, filename, len),
			      len, GFP_KERNEL);
		if (unlikely(!dup)) {
			free_filename(result);
			return namei_filename_err(-ENOMEM);
		}
		p = __unsafe_forge_bidi_indexable(char *, dup, len);
	}
	result->name = __unsafe_forge_null_terminated(const char *, p);
	initname(result);
	if (likely(!incomplete))
		audit_getname(result);
	return result;
}

struct filename *getname_kernel(const char *filename)
{
	return do_getname_kernel(filename, false);
}
EXPORT_SYMBOL(getname_kernel);

void putname(struct filename *name)
{
	int refcnt;

	if (namei_filename_is_err_or_null(name))
		return;

	refcnt = name->refcnt;
	if (unlikely(refcnt != 1)) {
		if (WARN_ON_ONCE(!refcnt))
			return;

		name->refcnt--;
		return;
	}

	if (namei_filename_has_long_name(name))
		namei_kfree_cstr(namei_filename_name(name));
	free_filename(name);
}
EXPORT_SYMBOL(putname);

static inline int __delayed_getname(struct delayed_filename *v,
			   const char __user *string, int flags)
{
	namei_set_delayed_filename(v, do_getname(string, flags, true));
	return namei_filename_ptr_err_or_zero(namei_delayed_filename(v));
}

int delayed_getname(struct delayed_filename *v, const char __user *string)
{
	return __delayed_getname(v, string, 0);
}

int delayed_getname_uflags(struct delayed_filename *v, const char __user *string,
			 int uflags)
{
	int flags = (uflags & AT_EMPTY_PATH) ? LOOKUP_EMPTY : 0;
	return __delayed_getname(v, string, flags);
}

int putname_to_delayed(struct delayed_filename *v, struct filename *name)
{
	if (likely(name->refcnt == 1)) {
		namei_set_delayed_filename(v, name);
		return 0;
	}
	name->refcnt--;
	namei_set_delayed_filename(v, do_getname_kernel(namei_filename_name(name), true));
	return namei_filename_ptr_err_or_zero(namei_delayed_filename(v));
}

void dismiss_delayed_filename(struct delayed_filename *v)
{
	putname(namei_take_delayed_filename(v));
}

struct filename *complete_getname(struct delayed_filename *v)
{
	struct filename *res = namei_take_delayed_filename(v);
	if (!namei_filename_is_err(res))
		audit_getname(res);
	return res;
}

/**
 * check_acl - perform ACL permission checking
 * @idmap:	idmap of the mount the inode was found from
 * @inode:	inode to check permissions on
 * @mask:	right to check for (%MAY_READ, %MAY_WRITE, %MAY_EXEC ...)
 *
 * This function performs the ACL permission checking. Since this function
 * retrieve POSIX acls it needs to know whether it is called from a blocking or
 * non-blocking context and thus cares about the MAY_NOT_BLOCK bit.
 *
 * If the inode has been found through an idmapped mount the idmap of
 * the vfsmount must be passed through @idmap. This function will then take
 * care to map the inode according to @idmap before checking permissions.
 * On non-idmapped mounts or if permission checking is to be performed on the
 * raw inode simply pass @nop_mnt_idmap.
 */
static int check_acl(const struct mnt_idmap *idmap,
		     struct inode *inode, int mask)
{
#ifdef CONFIG_FS_POSIX_ACL
	struct posix_acl *acl;

	if (mask & MAY_NOT_BLOCK) {
		acl = get_cached_acl_rcu(inode, ACL_TYPE_ACCESS);
	        if (!acl)
	                return -EAGAIN;
		/* no ->get_inode_acl() calls in RCU mode... */
		if (is_uncached_acl(acl))
			return -ECHILD;
	        return posix_acl_permission(idmap, inode, acl, mask);
	}

	acl = get_inode_acl(inode, ACL_TYPE_ACCESS);
	if (IS_ERR(acl))
		return PTR_ERR(acl);
	if (acl) {
	        int error = posix_acl_permission(idmap, inode, acl, mask);
	        posix_acl_release(acl);
	        return error;
	}
#endif

	return -EAGAIN;
}

/*
 * Very quick optimistic "we know we have no ACL's" check.
 *
 * Note that this is purely for ACL_TYPE_ACCESS, and purely
 * for the "we have cached that there are no ACLs" case.
 *
 * If this returns true, we know there are no ACLs. But if
 * it returns false, we might still not have ACLs (it could
 * be the is_uncached_acl() case).
 */
static inline bool no_acl_inode(struct inode *inode)
{
#ifdef CONFIG_FS_POSIX_ACL
	return likely(!READ_ONCE(inode->i_acl));
#else
	return true;
#endif
}

/**
 * acl_permission_check - perform basic UNIX permission checking
 * @idmap:	idmap of the mount the inode was found from
 * @inode:	inode to check permissions on
 * @mask:	right to check for (%MAY_READ, %MAY_WRITE, %MAY_EXEC ...)
 *
 * This function performs the basic UNIX permission checking. Since this
 * function may retrieve POSIX acls it needs to know whether it is called from a
 * blocking or non-blocking context and thus cares about the MAY_NOT_BLOCK bit.
 *
 * If the inode has been found through an idmapped mount the idmap of
 * the vfsmount must be passed through @idmap. This function will then take
 * care to map the inode according to @idmap before checking permissions.
 * On non-idmapped mounts or if permission checking is to be performed on the
 * raw inode simply pass @nop_mnt_idmap.
 */
static int acl_permission_check(const struct mnt_idmap *idmap,
				struct inode *inode, int mask)
{
	unsigned int mode = inode->i_mode;
	vfsuid_t vfsuid;

	/*
	 * Common cheap case: everybody has the requested
	 * rights, and there are no ACLs to check. No need
	 * to do any owner/group checks in that case.
	 *
	 *  - 'mask&7' is the requested permission bit set
	 *  - multiplying by 0111 spreads them out to all of ugo
	 *  - '& ~mode' looks for missing inode permission bits
	 *  - the '!' is for "no missing permissions"
	 *
	 * After that, we just need to check that there are no
	 * ACL's on the inode - do the 'IS_POSIXACL()' check last
	 * because it will dereference the ->i_sb pointer and we
	 * want to avoid that if at all possible.
	 */
	if (!((mask & 7) * 0111 & ~mode)) {
		if (no_acl_inode(inode))
			return 0;
		if (!IS_POSIXACL(inode))
			return 0;
	}

	/* Are we the owner? If so, ACL's don't matter */
	vfsuid = namei_i_uid_into_vfsuid(idmap, inode);
	if (likely(vfsuid_eq_kuid(vfsuid, namei_current_fsuid()))) {
		mask &= 7;
		mode >>= 6;
		return (mask & ~mode) ? -EACCES : 0;
	}

	/* Do we have ACL's? */
	if (IS_POSIXACL(inode) && (mode & S_IRWXG)) {
		int error = check_acl(idmap, inode, mask);
		if (error != -EAGAIN)
			return error;
	}

	/* Only RWX matters for group/other mode bits */
	mask &= 7;

	/*
	 * Are the group permissions different from
	 * the other permissions in the bits we care
	 * about? Need to check group ownership if so.
	 */
	if (mask & (mode ^ (mode >> 3))) {
		vfsgid_t vfsgid = namei_i_gid_into_vfsgid(idmap, inode);
		if (vfsgid_in_group_p(vfsgid))
			mode >>= 3;
	}

	/* Bits in 'mode' clear that we require? */
	return (mask & ~mode) ? -EACCES : 0;
}

/**
 * generic_permission -  check for access rights on a Posix-like filesystem
 * @idmap:	idmap of the mount the inode was found from
 * @inode:	inode to check access rights for
 * @mask:	right to check for (%MAY_READ, %MAY_WRITE, %MAY_EXEC,
 *		%MAY_NOT_BLOCK ...)
 *
 * Used to check for read/write/execute permissions on a file.
 * We use "fsuid" for this, letting us set arbitrary permissions
 * for filesystem access without changing the "normal" uids which
 * are used for other things.
 *
 * generic_permission is rcu-walk aware. It returns -ECHILD in case an rcu-walk
 * request cannot be satisfied (eg. requires blocking or too much complexity).
 * It would then be called again in ref-walk mode.
 *
 * If the inode has been found through an idmapped mount the idmap of
 * the vfsmount must be passed through @idmap. This function will then take
 * care to map the inode according to @idmap before checking permissions.
 * On non-idmapped mounts or if permission checking is to be performed on the
 * raw inode simply pass @nop_mnt_idmap.
 */
int generic_permission(const struct mnt_idmap *idmap, struct inode *inode,
		       int mask)
{
	int ret;

	/*
	 * Do the basic permission checks.
	 */
	ret = acl_permission_check(idmap, inode, mask);
	if (ret != -EACCES)
		return ret;

	if (S_ISDIR(inode->i_mode)) {
		/* DACs are overridable for directories */
		if (!(mask & MAY_WRITE))
			if (capable_wrt_inode_uidgid(idmap, inode,
						     CAP_DAC_READ_SEARCH))
				return 0;
		if (capable_wrt_inode_uidgid(idmap, inode,
					     CAP_DAC_OVERRIDE))
			return 0;
		return -EACCES;
	}

	/*
	 * Searching includes executable on directories, else just read.
	 */
	mask &= MAY_READ | MAY_WRITE | MAY_EXEC;
	if (mask == MAY_READ)
		if (capable_wrt_inode_uidgid(idmap, inode,
					     CAP_DAC_READ_SEARCH))
			return 0;
	/*
	 * Read/write DACs are always overridable.
	 * Executable DACs are overridable when there is
	 * at least one exec bit set.
	 */
	if (!(mask & MAY_EXEC) || (inode->i_mode & S_IXUGO))
		if (capable_wrt_inode_uidgid(idmap, inode,
					     CAP_DAC_OVERRIDE))
			return 0;

	return -EACCES;
}
EXPORT_SYMBOL(generic_permission);

/**
 * do_inode_permission - UNIX permission checking
 * @idmap:	idmap of the mount the inode was found from
 * @inode:	inode to check permissions on
 * @mask:	right to check for (%MAY_READ, %MAY_WRITE, %MAY_EXEC ...)
 *
 * We _really_ want to just do "generic_permission()" without
 * even looking at the inode->i_op values. So we keep a cache
 * flag in inode->i_opflags, that says "this has not special
 * permission function, use the fast case".
 */
static inline int do_inode_permission(const struct mnt_idmap *idmap,
				      struct inode *inode, int mask)
{
	if (unlikely(!(inode->i_opflags & IOP_FASTPERM))) {
		if (likely(namei_inode_op(inode)->permission))
			return namei_inode_op(inode)->permission(idmap, inode, mask);

		/* This gets set once for the inode lifetime */
		spin_lock(&inode->i_lock);
		inode->i_opflags |= IOP_FASTPERM;
		spin_unlock(&inode->i_lock);
	}
	return generic_permission(idmap, inode, mask);
}

/**
 * sb_permission - Check superblock-level permissions
 * @sb: Superblock of inode to check permission on
 * @inode: Inode to check permission on
 * @mask: Right to check for (%MAY_READ, %MAY_WRITE, %MAY_EXEC)
 *
 * Separate out file-system wide checks from inode-specific permission checks.
 *
 * Note: lookup_inode_permission_may_exec() does not call here. If you add
 * MAY_EXEC checks, adjust it.
 */
static int sb_permission(struct super_block *sb, struct inode *inode, int mask)
{
	if (mask & MAY_WRITE) {
		umode_t mode = inode->i_mode;

		/* Nobody gets write access to a read-only fs. */
		if (sb_rdonly(sb) && (S_ISREG(mode) || S_ISDIR(mode) || S_ISLNK(mode)))
			return -EROFS;
	}
	return 0;
}

__unsafe static __always_inline int
namei_sb_permission_c(const struct super_block *sb, const struct inode *inode,
		      int mask)
{
	return sb_permission((struct super_block *)sb, (struct inode *)inode, mask);
}

/**
 * inode_permission - Check for access rights to a given inode
 * @idmap:	idmap of the mount the inode was found from
 * @inode:	Inode to check permission on
 * @mask:	Right to check for (%MAY_READ, %MAY_WRITE, %MAY_EXEC)
 *
 * Check for read/write/execute permissions on an inode.  We use fs[ug]id for
 * this, letting us set arbitrary permissions for filesystem access without
 * changing the "normal" UIDs which are used for other things.
 *
 * When checking for MAY_APPEND, MAY_WRITE must also be set in @mask.
 */
int inode_permission(const struct mnt_idmap *idmap,
		     struct inode *inode, int mask)
{
	int retval;

	retval = namei_sb_permission_c(namei_inode_sb(inode), inode, mask);
	if (unlikely(retval))
		return retval;

	if (mask & MAY_WRITE) {
		/*
		 * Nobody gets write access to an immutable file.
		 */
		if (unlikely(IS_IMMUTABLE(inode)))
			return -EPERM;

		/*
		 * Updating mtime will likely cause i_uid and i_gid to be
		 * written back improperly if their true value is unknown
		 * to the vfs.
		 */
		if (unlikely(namei_has_unmapped_id(idmap, inode)))
			return -EACCES;
	}

	retval = do_inode_permission(idmap, inode, mask);
	if (unlikely(retval))
		return retval;

	retval = devcgroup_inode_permission(inode, mask);
	if (unlikely(retval))
		return retval;

	return security_inode_permission(idmap, inode, mask);
}
EXPORT_SYMBOL(inode_permission);

/*
 * lookup_inode_permission_may_exec - Check traversal right for given inode
 *
 * This is a special case routine for may_lookup() making assumptions specific
 * to path traversal. Use inode_permission() if you are doing something else.
 *
 * Work is shaved off compared to inode_permission() as follows:
 * - we know for a fact there is no MAY_WRITE to worry about
 * - it is an invariant the inode is a directory
 *
 * Since majority of real-world traversal happens on inodes which grant it for
 * everyone, we check it upfront and only resort to more expensive work if it
 * fails.
 *
 * Filesystems which have their own ->permission hook and consequently miss out
 * on IOP_FASTPERM can still get the optimization if they set IOP_FASTPERM_MAY_EXEC
 * on their directory inodes.
 */
static __always_inline int lookup_inode_permission_may_exec(const struct mnt_idmap *idmap,
	struct inode *inode, int mask)
{
	/*
	 * Lookup already checked this to return -ENOTDIR.  In rcu-walk that
	 * check looks at ->d_flags after ->d_seq had been validated, so it can
	 * see a dentry which went negative and then became a directory while
	 * nd->inode is still the old non-directory.  Any such walk fails the
	 * next ->d_seq check and gets redone in ref-walk.
	 */
	VFS_BUG_ON_INODE(!S_ISDIR(inode->i_mode) && !(mask & MAY_NOT_BLOCK), inode);
	VFS_BUG_ON((mask & ~MAY_NOT_BLOCK) != 0);

	mask |= MAY_EXEC;

	if (unlikely(!(inode->i_opflags & (IOP_FASTPERM | IOP_FASTPERM_MAY_EXEC))))
		return inode_permission(idmap, inode, mask);

	if (unlikely(((inode->i_mode & 0111) != 0111) || !no_acl_inode(inode)))
		return inode_permission(idmap, inode, mask);

	return security_inode_permission(idmap, inode, mask);
}

/**
 * path_get - get a reference to a path
 * @path: path to get the reference to
 *
 * Given a path increment the reference count to the dentry and the vfsmount.
 */
void path_get(const struct path *path)
{
	struct vfsmount *__safec_nullable mnt = namei_path_mnt(path);
	struct dentry *__safec_nullable dentry = namei_path_dentry(path);

	if (mnt)
		namei_mntget_c(mnt);
	if (dentry)
		namei_dget(dentry);
}
EXPORT_SYMBOL(path_get);

/**
 * path_put - put a reference to a path
 * @path: path to put the reference to
 *
 * Given a path decrement the reference count to the dentry and the vfsmount.
 */
void path_put(const struct path *path)
{
	namei_dput_c(namei_path_dentry(path));
	namei_mntput_c(namei_path_mnt(path));
}
EXPORT_SYMBOL(path_put);

#define EMBEDDED_LEVELS 2
struct nameidata {
	struct path	path;
	struct qstr	last;
	struct path	root;
	struct inode	*_Unchecked inode; /* path.dentry.d_inode */
	unsigned int	flags, state;
	unsigned	seq, next_seq, m_seq, r_seq;
	enum last_type	last_type;
	unsigned	depth;
	int		total_link_count;
	struct saved {
		struct path link;
		struct delayed_call done;
		const char *_Unchecked name;
		unsigned seq;
	} *_Unchecked stack, internal[EMBEDDED_LEVELS];
	struct filename	*_Unchecked name;
	const char *_Unchecked pathname;
	struct nameidata *_Unchecked __safec_nullable saved;
	unsigned	root_seq;
	int		dfd;
	vfsuid_t	dir_vfsuid;
	umode_t		dir_mode;
} __randomize_layout;

#define ND_ROOT_PRESET 1
#define ND_ROOT_GRABBED 2
#define ND_JUMPED 4

__unsafe static __always_inline unsigned long
namei_nd_salt(const struct nameidata *nd)
{
	return (unsigned long)nd->path.dentry;
}

static __always_inline struct inode *namei_nd_inode(const struct nameidata *nd)
{
	__unsafe { return nd->inode; }
}

static __always_inline void
namei_nd_set_inode(struct nameidata *nd, struct inode *inode)
{
	nd->inode = inode;
}

__unsafe static __always_inline void namei_nd_sync_inode_rcu(struct nameidata *nd)
{
	struct dentry *__safec_nullable d = nd->path.dentry;

	nd->inode = d ? d_inode_rcu(d) : 0;
}

__unsafe static __always_inline void namei_nd_sync_inode(struct nameidata *nd)
{
	struct dentry *__safec_nullable d = nd->path.dentry;

	nd->inode = d ? d_inode(d) : 0;
}

static __always_inline struct filename *namei_nd_name(const struct nameidata *nd)
{
	__unsafe { return nd->name; }
}

static __always_inline bool namei_nd_is_internal_stack(const struct nameidata *nd)
{
	return nd->stack == nd->internal;
}

__unsafe static __always_inline void
namei_nd_set_path_dentry(struct nameidata *nd, struct dentry *__safec_nullable dentry)
{
	nd->path.dentry = dentry;
}

__unsafe static __always_inline void
namei_nd_set_path_mnt(struct nameidata *nd, struct vfsmount *__safec_nullable mnt)
{
	nd->path.mnt = mnt;
}

static __always_inline void
namei_nd_clear_root_mnt(struct nameidata *nd)
{
	nd->root.mnt = 0;
}

static __always_inline void
namei_nd_set_fs_pwd(struct nameidata *nd, const struct fs_struct *fs)
{
	nd->path = fs->pwd;
}

static __always_inline void
namei_nd_set_fs_root(struct nameidata *nd, const struct fs_struct *fs)
{
	nd->root = fs->root;
}

static __always_inline const char *_Static __null_terminated
namei_nd_pathname(const struct nameidata *nd)
{
	__unsafe { return nd->pathname; }
}

__unsafe static __always_inline void
namei_nd_set_last_name(struct nameidata *nd, const char *__null_terminated name)
{
	nd->last.name = __unsafe_forge_single(const unsigned char *, name);
}

static __always_inline void
namei_nd_set_stack_internal(struct nameidata *nd)
{
	nd->stack = nd->internal;
}

__unsafe static __always_inline bool
namei_nd_alloc_and_copy_stack(struct nameidata *nd, gfp_t gfp)
{
	struct saved *p = kmalloc_objs(struct saved, MAXSYMLINKS, gfp);

	if (unlikely(!p))
		return false;
	memcpy(p, nd->internal, sizeof(nd->internal));
	nd->stack = p;
	return true;
}

static __always_inline void
namei_nd_set_pathname(struct nameidata *nd, const char *__null_terminated s)
{
	nd->pathname = s;
}

__unsafe static __always_inline struct dentry *__safec_nullable
namei_nd_first_link_dentry(const struct nameidata *nd)
{
	return nd->stack[0].link.dentry;
}

#ifdef __SAFE_C__
__unsafe static inline struct saved *nd_stack_slot(struct nameidata *nd, unsigned int idx)
{
	struct saved *__bidi_indexable s = __unsafe_forge_bidi_indexable(
		struct saved *, nd->stack,
		(nd->stack == nd->internal ? EMBEDDED_LEVELS : MAXSYMLINKS) *
		sizeof(struct saved));
	return &s[idx];
}
#else
#define nd_stack_slot(nd, idx) (&(nd)->stack[idx])
#endif

__unsafe static __always_inline const char *_Static __null_terminated
namei_nd_stack_get_name(struct nameidata *nd, unsigned int idx)
{
	return __unsafe_forge_null_terminated(const char *,
					      nd_stack_slot(nd, idx)->name);
}

static __always_inline void
namei_nd_stack_set_name(struct nameidata *nd, unsigned int idx,
			const char *__null_terminated name)
{
	nd_stack_slot(nd, idx)->name = name;
}

__unsafe static __always_inline void namei_push_nd(struct nameidata *p)
{
	struct nameidata *__safec_nullable old = current->nameidata;

	p->total_link_count = old ? old->total_link_count : 0;
	p->saved = old;
	current->nameidata = p;
}

__unsafe static __always_inline void namei_pop_nd(void)
{
	struct nameidata *__safec_nullable now = current->nameidata;
	struct nameidata *__safec_nullable old;

	if (unlikely(!now))
		return;
	old = now->saved;
	current->nameidata = old;
	if (old)
		old->total_link_count = now->total_link_count;
	if (now->stack != now->internal)
		kfree(now->stack);
}

static void __set_nameidata(struct nameidata *p, int dfd,
			    struct filename *__safec_nullable name)
{
	namei_nd_set_stack_internal(p);
	p->depth = 0;
	p->dfd = dfd;
	__unsafe { p->name = name; }
	namei_path_clear(&p->path);
	namei_nd_set_pathname(p, likely(name) ? namei_filename_name(name) : "");
	namei_push_nd(p);
}

static inline void set_nameidata(struct nameidata *p, int dfd,
				 struct filename *__safec_nullable name,
				 const struct path *__safec_nullable root)
{
	__set_nameidata(p, dfd, name);
	p->state = 0;
	if (unlikely(root)) {
		p->state = ND_ROOT_PRESET;
		namei_path_set(&p->root, root);
	}
}

__unsafe static __always_inline void
namei_set_nameidata_c(struct nameidata *p, int dfd,
		      const struct filename *__safec_nullable name,
		      const struct path *__safec_nullable root)
{
	set_nameidata(p, dfd, (struct filename *)name, root);
}

__unsafe static __always_inline void
namei_step_into_commit(struct nameidata *nd, struct dentry *dentry,
		       unsigned int next_seq)
{
	nd->path.dentry = dentry;
	nd->inode = dentry->d_inode;
	nd->seq = next_seq;
}

static void restore_nameidata(void)
{
	namei_pop_nd();
}

static bool nd_alloc_stack(struct nameidata *nd)
{
	return namei_nd_alloc_and_copy_stack(nd,
			nd->flags & LOOKUP_RCU ? GFP_ATOMIC : GFP_KERNEL);
}

/**
 * path_connected - Verify that a dentry is below mnt.mnt_root
 * @mnt: The mountpoint to check.
 * @dentry: The dentry to check.
 *
 * Rename can sometimes move a file or directory outside of a bind
 * mount, path_connected allows those cases to be detected.
 */
static bool path_connected(struct vfsmount *mnt, struct dentry *dentry)
{
	struct super_block *sb = namei_mnt_sb(mnt);

	/* Bind mounts can have disconnected paths */
	if (namei_mnt_root(mnt) == namei_sb_root(sb))
		return true;

	return is_subdir(dentry, namei_mnt_root(mnt));
}

__unsafe static __always_inline bool
namei_path_connected_c(const struct vfsmount *mnt, const struct dentry *dentry)
{
	return path_connected((struct vfsmount *)mnt, (struct dentry *)dentry);
}

static void drop_links(struct nameidata *nd)
{
	int i = nd->depth;
	while (i--) {
		struct saved *last = nd_stack_slot(nd, i);
		do_delayed_call(&last->done);
		clear_delayed_call(&last->done);
	}
}

static void leave_rcu(struct nameidata *nd)
{
	nd->flags &= ~LOOKUP_RCU;
	nd->seq = nd->next_seq = 0;
	rcu_read_unlock();
}

static void terminate_walk(struct nameidata *nd)
{
	if (unlikely(nd->depth))
		drop_links(nd);
	if (!(nd->flags & LOOKUP_RCU)) {
		int i;
		path_put(&nd->path);
		for (i = 0; i < nd->depth; i++)
			path_put(&nd_stack_slot(nd, i)->link);
		if (nd->state & ND_ROOT_GRABBED) {
			path_put(&nd->root);
			nd->state &= ~ND_ROOT_GRABBED;
		}
	} else {
		leave_rcu(nd);
	}
	nd->depth = 0;
	namei_path_clear(&nd->path);
}

/* path_put is needed afterwards regardless of success or failure */
static bool __legitimize_path(struct path *path, unsigned seq, unsigned mseq)
{
	struct vfsmount *__safec_nullable mnt = namei_path_mnt(path);
	struct dentry *__safec_nullable dentry = namei_path_dentry(path);
	int res;

	if (unlikely(!mnt))
		goto out_null;
	if (unlikely(!dentry))
		goto out_null;
	res = __legitimize_mnt(mnt, mseq);
	if (unlikely(res)) {
		if (res > 0)
			namei_path_set_mnt(path, 0);
		namei_path_set_dentry(path, 0);
		return false;
	}
	if (!namei_legitimize_dentry_get(path, seq))
		return false;
	return true;

out_null:
	namei_path_clear(path);
	return false;
}

static inline bool legitimize_path(const struct nameidata *nd,
			    struct path *path, unsigned seq)
{
	return __legitimize_path(path, seq, nd->m_seq);
}

__unsafe static __always_inline bool
namei_legitimize_path_c(const struct nameidata *nd, const struct path *path,
			unsigned seq)
{
	return legitimize_path(nd, (struct path *)path, seq);
}

static bool legitimize_links(struct nameidata *nd)
{
	int i;

	VFS_BUG_ON(nd->flags & LOOKUP_CACHED);

	for (i = 0; i < nd->depth; i++) {
		struct saved *last = nd_stack_slot(nd, i);
		if (unlikely(!namei_legitimize_path_c(nd, &last->link, last->seq))) {
			drop_links(nd);
			nd->depth = i + 1;
			return false;
		}
	}
	return true;
}

static bool legitimize_root(struct nameidata *nd)
{
	/* Nothing to do if nd->root is zero or is managed by the VFS user. */
	if (!namei_path_mnt(&nd->root) || (nd->state & ND_ROOT_PRESET))
		return true;
	nd->state |= ND_ROOT_GRABBED;
	return namei_legitimize_path_c(nd, &nd->root, nd->root_seq);
}

/*
 * Path walking has 2 modes, rcu-walk and ref-walk (see
 * Documentation/filesystems/path-lookup.txt).  In situations when we can't
 * continue in RCU mode, we attempt to drop out of rcu-walk mode and grab
 * normal reference counts on dentries and vfsmounts to transition to ref-walk
 * mode.  Refcounts are grabbed at the last known good point before rcu-walk
 * got stuck, so ref-walk may continue from there. If this is not successful
 * (eg. a seqcount has changed), then failure is returned and it's up to caller
 * to restart the path walk from the beginning in ref-walk mode.
 */

/**
 * try_to_unlazy - try to switch to ref-walk mode.
 * @nd: nameidata pathwalk data
 * Returns: true on success, false on failure
 *
 * try_to_unlazy attempts to legitimize the current nd->path and nd->root
 * for ref-walk mode.
 * Must be called from rcu-walk context.
 * Nothing should touch nameidata between try_to_unlazy() failure and
 * terminate_walk().
 */
static bool try_to_unlazy(struct nameidata *nd)
{
	struct dentry *__safec_nullable parent;

	VFS_BUG_ON(!(nd->flags & LOOKUP_RCU));

	if (unlikely(nd->flags & LOOKUP_CACHED)) {
		drop_links(nd);
		nd->depth = 0;
		goto out1;
	}
	if (unlikely(nd->depth && !legitimize_links(nd)))
		goto out1;
	parent = namei_path_dentry(&nd->path);
	if (unlikely(!parent))
		goto out1;
	if (unlikely(!namei_legitimize_path_c(nd, &nd->path, nd->seq)))
		goto out;
	if (unlikely(!legitimize_root(nd)))
		goto out;
	leave_rcu(nd);
	{
		struct dentry *__safec_nullable cur_dentry = namei_path_dentry(&nd->path);

		namei_bug_on(!cur_dentry ||
			     namei_nd_inode(nd) != namei_dentry_inode(cur_dentry));
	}
	return true;

out1:
	namei_path_clear(&nd->path);
out:
	leave_rcu(nd);
	return false;
}

/**
 * try_to_unlazy_next - try to switch to ref-walk mode.
 * @nd: nameidata pathwalk data
 * @dentry: next dentry to step into
 * Returns: true on success, false on failure
 *
 * Similar to try_to_unlazy(), but here we have the next dentry already
 * picked by rcu-walk and want to legitimize that in addition to the current
 * nd->path and nd->root for ref-walk mode.  Must be called from rcu-walk context.
 * Nothing should touch nameidata between try_to_unlazy_next() failure and
 * terminate_walk().
 */
static bool try_to_unlazy_next(struct nameidata *nd, struct dentry *dentry)
{
	struct vfsmount *__safec_nullable mnt;
	struct dentry *__safec_nullable parent;
	int res;

	VFS_BUG_ON(!(nd->flags & LOOKUP_RCU));

	if (unlikely(nd->flags & LOOKUP_CACHED)) {
		drop_links(nd);
		nd->depth = 0;
		goto out2;
	}
	if (unlikely(nd->depth && !legitimize_links(nd)))
		goto out2;
	mnt = namei_path_mnt(&nd->path);
	parent = namei_path_dentry(&nd->path);
	if (unlikely(!mnt))
		goto out2;
	res = __legitimize_mnt(mnt, nd->m_seq);
	if (unlikely(res)) {
		if (res > 0)
			goto out2;
		goto out1;
	}
	parent = namei_path_dentry(&nd->path);
	if (unlikely(!namei_parent_get_not_dead(parent)))
		goto out1;

	/*
	 * We need to move both the parent and the dentry from the RCU domain
	 * to be properly refcounted. And the sequence number in the dentry
	 * validates *both* dentry counters, since we checked the sequence
	 * number of the parent after we got the child sequence number. So we
	 * know the parent must still be valid if the child sequence number is
	 */
	if (unlikely(!lockref_get_not_dead(&dentry->d_lockref)))
		goto out;
	if (read_seqcount_retry(&dentry->d_seq, nd->next_seq))
		goto out_dput;
	/*
	 * Sequence counts matched. Now make sure that the root is
	 * still valid and get it if required.
	 */
	if (unlikely(!legitimize_root(nd)))
		goto out_dput;
	leave_rcu(nd);
	return true;

out2:
	namei_nd_set_path_mnt(nd, 0);
out1:
	namei_nd_set_path_dentry(nd, 0);
out:
	leave_rcu(nd);
	return false;
out_dput:
	leave_rcu(nd);
	dput(dentry);
	return false;
}

static inline int d_revalidate(struct inode *dir, const struct qstr *name,
			       struct dentry *dentry, unsigned int flags)
{
	if (unlikely(dentry->d_flags & DCACHE_OP_REVALIDATE)) {
		const struct dentry_operations *__safec_nullable d_op = namei_d_op(dentry);
		if (d_op && d_op->d_revalidate)
			return d_op->d_revalidate(dir, name, dentry, flags);
	}
	return 1;
}

/**
 * complete_walk - successful completion of path walk
 * @nd:  pointer nameidata
 *
 * If we had been in RCU mode, drop out of it and legitimize nd->path.
 * Revalidate the final result, unless we'd already done that during
 * the path walk or the filesystem doesn't ask for it.  Return 0 on
 * success, -error on failure.  In case of failure caller does not
 * need to drop nd->path.
 */
static int complete_walk(struct nameidata *nd)
{
	struct dentry *__safec_nullable dentry;
	int status;

	if (nd->flags & LOOKUP_RCU) {
		/*
		 * We don't want to zero nd->root for scoped-lookups or
		 * externally-managed nd->root.
		 */
		if (likely(!(nd->state & ND_ROOT_PRESET)))
			if (likely(!(nd->flags & LOOKUP_IS_SCOPED)))
				namei_nd_clear_root_mnt(nd);
		nd->flags &= ~LOOKUP_CACHED;
		if (!try_to_unlazy(nd))
			return -ECHILD;
	}

	if (unlikely(nd->flags & LOOKUP_IS_SCOPED)) {
		if (!namei_path_is_under(&nd->path, &nd->root))
			return -EXDEV;
	}

	if (likely(!(nd->state & ND_JUMPED)))
		return 0;

	dentry = namei_path_dentry(&nd->path);
	if (unlikely(!dentry))
		return -ENOENT;

	if (likely(!(dentry->d_flags & DCACHE_OP_WEAK_REVALIDATE)))
		return 0;
	{
		const struct dentry_operations *__safec_nullable d_op = namei_d_op(dentry);

		if (!d_op || !d_op->d_weak_revalidate)
			return 0;
		status = d_op->d_weak_revalidate(dentry, nd->flags);
	}
	if (status > 0)
		return 0;

	if (!status)
		status = -ESTALE;

	return status;
}

static int set_root(struct nameidata *nd)
{
	struct fs_struct *fs = namei_current_fs();

	/*
	 * Jumping to the real root in a scoped-lookup is a BUG in namei, but we
	 * still have to ensure it doesn't happen because it will cause a breakout
	 * from the dirfd.
	 */
	if (WARN_ON(nd->flags & LOOKUP_IS_SCOPED))
		return -ENOTRECOVERABLE;

	if (nd->flags & LOOKUP_RCU) {
		struct dentry *__safec_nullable dentry;
		unsigned seq;

		do {
			seq = read_seqbegin(&fs->seq);
			namei_nd_set_fs_root(nd, fs);
			dentry = namei_path_dentry(&nd->root);
			nd->root_seq = dentry ? __read_seqcount_begin(&dentry->d_seq) : 0;
		} while (read_seqretry(&fs->seq, seq));
		if (unlikely(!dentry))
			return -ENOENT;
	} else {
		get_fs_root(fs, &nd->root);
		nd->state |= ND_ROOT_GRABBED;
	}
	return 0;
}

static int nd_jump_root(struct nameidata *nd)
{
	if (unlikely(nd->flags & LOOKUP_BENEATH))
		return -EXDEV;
	if (unlikely(nd->flags & LOOKUP_NO_XDEV)) {
		/* Absolute path arguments to path_init() are allowed. */
		if (namei_path_mnt(&nd->path) != NULL &&
		    namei_path_mnt(&nd->path) != namei_path_mnt(&nd->root))
			return -EXDEV;
	}
	if (!namei_path_mnt(&nd->root)) {
		int error = set_root(nd);
		if (unlikely(error))
			return error;
	}
	if (nd->flags & LOOKUP_RCU) {
		struct dentry *__safec_nullable d;
		namei_path_set(&nd->path, &nd->root);
		d = namei_path_dentry(&nd->path);
		if (unlikely(!d))
			return -ENOENT;
		nd->seq = nd->root_seq;
		if (read_seqcount_retry(&d->d_seq, nd->seq))
			return -ECHILD;
		namei_nd_sync_inode_rcu(nd);
	} else {
		struct dentry *__safec_nullable d;
		path_put(&nd->path);
		namei_path_set(&nd->path, &nd->root);
		path_get(&nd->path);
		d = namei_path_dentry(&nd->path);
		if (unlikely(!d))
			return -ENOENT;
		namei_nd_sync_inode(nd);
	}
	nd->state |= ND_JUMPED;
	return 0;
}

/*
 * Helper to directly jump to a known parsed path from ->get_link,
 * caller must have taken a reference to path beforehand.
 */
__unsafe static __always_inline int __nd_jump_link(const struct path *path)
{
	int error = -ELOOP;
	struct nameidata *__safec_nullable nd = current->nameidata;
	struct dentry *__safec_nullable dentry;

	if (unlikely(!nd)) {
		error = -EINVAL;
		goto err;
	}
	if (unlikely(nd->flags & LOOKUP_NO_MAGICLINKS))
		goto err;

	error = -EXDEV;
	if (unlikely(nd->flags & LOOKUP_NO_XDEV)) {
		if (namei_path_mnt(&nd->path) != namei_path_mnt(path))
			goto err;
	}
	/* Not currently safe for scoped-lookups. */
	if (unlikely(nd->flags & LOOKUP_IS_SCOPED))
		goto err;

	dentry = namei_path_dentry(path);
	if (unlikely(!dentry)) {
		error = -ENOENT;
		goto err;
	}

	path_put(&nd->path);
	namei_path_set(&nd->path, path);
	namei_nd_set_inode(nd, namei_d_inode(dentry));
	nd->state |= ND_JUMPED;
	return 0;

err:
	path_put(path);
	return error;
}

int nd_jump_link(const struct path *path)
{
	return __nd_jump_link(path);
}

static inline void put_link(struct nameidata *nd)
{
	struct saved *last = nd_stack_slot(nd, --nd->depth);
	do_delayed_call(&last->done);
	if (!(nd->flags & LOOKUP_RCU))
		path_put(&last->link);
}

__unsafe static int sysctl_protected_symlinks __read_mostly;
__unsafe static int sysctl_protected_hardlinks __read_mostly;
__unsafe static int sysctl_protected_fifos __read_mostly;
__unsafe static int sysctl_protected_regular __read_mostly;

#ifdef CONFIG_SYSCTL
__unsafe static int namei_sysctl_zero = 0;
__unsafe static int namei_sysctl_one = 1;
__unsafe static int namei_sysctl_two = 2;
#define NAMEI_SYSCTL_ZERO	(&namei_sysctl_zero)
#define NAMEI_SYSCTL_ONE	(&namei_sysctl_one)
#define NAMEI_SYSCTL_TWO	(&namei_sysctl_two)

static const struct ctl_table namei_sysctls[] = {
	{
		.procname	= "protected_symlinks",
		.data		= &sysctl_protected_symlinks,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= NAMEI_SYSCTL_ZERO,
		.extra2		= NAMEI_SYSCTL_ONE,
	},
	{
		.procname	= "protected_hardlinks",
		.data		= &sysctl_protected_hardlinks,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= NAMEI_SYSCTL_ZERO,
		.extra2		= NAMEI_SYSCTL_ONE,
	},
	{
		.procname	= "protected_fifos",
		.data		= &sysctl_protected_fifos,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= NAMEI_SYSCTL_ZERO,
		.extra2		= NAMEI_SYSCTL_TWO,
	},
	{
		.procname	= "protected_regular",
		.data		= &sysctl_protected_regular,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= NAMEI_SYSCTL_ZERO,
		.extra2		= NAMEI_SYSCTL_TWO,
	},
};

static int __init init_fs_namei_sysctls(void)
{
	register_sysctl_init("fs", namei_sysctls);
	return 0;
}
fs_initcall(init_fs_namei_sysctls);

#endif /* CONFIG_SYSCTL */

/**
 * may_follow_link - Check symlink following for unsafe situations
 * @nd: nameidata pathwalk data
 * @inode: Used for idmapping.
 *
 * In the case of the sysctl_protected_symlinks sysctl being enabled,
 * CAP_DAC_OVERRIDE needs to be specifically ignored if the symlink is
 * in a sticky world-writable directory. This is to protect privileged
 * processes from failing races against path names that may change out
 * from under them by way of other users creating malicious symlinks.
 * It will permit symlinks to be followed only when outside a sticky
 * world-writable directory, or when the uid of the symlink and follower
 * match, or when the directory owner matches the symlink's owner.
 *
 * Returns 0 if following the symlink is allowed, -ve on error.
 */
static inline int may_follow_link(struct nameidata *nd, const struct inode *inode)
{
	const struct mnt_idmap *idmap;
	struct vfsmount *__safec_nullable mnt;
	struct dentry *__safec_nullable link_dentry;
	vfsuid_t vfsuid;

	if (!sysctl_protected_symlinks)
		return 0;

	mnt = namei_path_mnt(&nd->path);
	if (unlikely(!mnt))
		return -ENOENT;
	idmap = namei_mnt_idmap(mnt);
	vfsuid = namei_i_uid_into_vfsuid(idmap, inode);
	/* Allowed if owner and follower match. */
	if (vfsuid_eq_kuid(vfsuid, namei_current_fsuid()))
		return 0;

	/* Allowed if parent directory not sticky and world-writable. */
	if ((nd->dir_mode & (S_ISVTX|S_IWOTH)) != (S_ISVTX|S_IWOTH))
		return 0;

	/* Allowed if parent directory and link owner match. */
	if (vfsuid_valid(nd->dir_vfsuid) && vfsuid_eq(nd->dir_vfsuid, vfsuid))
		return 0;

	if (nd->flags & LOOKUP_RCU)
		return -ECHILD;

	link_dentry = namei_nd_first_link_dentry(nd);
	if (likely(link_dentry))
		namei_audit_inode_c(namei_nd_name(nd), link_dentry, 0);
	audit_log_path_denied(AUDIT_ANOM_LINK, "follow_link");
	return -EACCES;
}

/**
 * safe_hardlink_source - Check for safe hardlink conditions
 * @idmap: idmap of the mount the inode was found from
 * @inode: the source inode to hardlink from
 *
 * Return false if at least one of the following conditions:
 *    - inode is not a regular file
 *    - inode is setuid
 *    - inode is setgid and group-exec
 *    - access failure for read and write
 *
 * Otherwise returns true.
 */
static bool safe_hardlink_source(const struct mnt_idmap *idmap,
				 struct inode *inode)
{
	umode_t mode = inode->i_mode;

	/* Special files should not get pinned to the filesystem. */
	if (!S_ISREG(mode))
		return false;

	/* Setuid files should not get pinned to the filesystem. */
	if (mode & S_ISUID)
		return false;

	/* Executable setgid files should not get pinned to the filesystem. */
	if ((mode & (S_ISGID | S_IXGRP)) == (S_ISGID | S_IXGRP))
		return false;

	/* Hardlinking to unreadable or unwritable sources is dangerous. */
	if (inode_permission(idmap, inode, MAY_READ | MAY_WRITE))
		return false;

	return true;
}

/**
 * may_linkat - Check permissions for creating a hardlink
 * @idmap: idmap of the mount the inode was found from
 * @link:  the source to hardlink from
 *
 * Block hardlink when all of:
 *  - sysctl_protected_hardlinks enabled
 *  - fsuid does not match inode
 *  - hardlink source is unsafe (see safe_hardlink_source() above)
 *  - not CAP_FOWNER in a namespace with the inode owner uid mapped
 *
 * If the inode has been found through an idmapped mount the idmap of
 * the vfsmount must be passed through @idmap. This function will then take
 * care to map the inode according to @idmap before checking permissions.
 * On non-idmapped mounts or if permission checking is to be performed on the
 * raw inode simply pass @nop_mnt_idmap.
 *
 * Returns 0 if successful, -ve on error.
 */
__unsafe static __always_inline bool
namei_safe_hardlink_source_c(const struct mnt_idmap *idmap,
			     const struct inode *inode)
{
	return safe_hardlink_source(idmap, (struct inode *)inode);
}

int may_linkat(const struct mnt_idmap *idmap, const struct path *link)
{
	struct dentry *__safec_nullable dentry = namei_path_dentry(link);
	struct inode *inode;

	if (unlikely(!dentry))
		return -ENOENT;
	inode = namei_d_inode(dentry);

	/* Inode writeback is not safe when the uid or gid are invalid. */
	if (!vfsuid_valid(namei_i_uid_into_vfsuid(idmap, inode)) ||
	    !vfsgid_valid(namei_i_gid_into_vfsgid(idmap, inode)))
		return -EOVERFLOW;

	if (!sysctl_protected_hardlinks)
		return 0;

	/* Source inode owner (or CAP_FOWNER) can hardlink all they like,
	 * otherwise, it must be a safe source.
	 */
	if (namei_safe_hardlink_source_c(idmap, inode) ||
	    inode_owner_or_capable(idmap, inode))
		return 0;

	audit_log_path_denied(AUDIT_ANOM_LINK, "linkat");
	return -EPERM;
}

/**
 * may_create_in_sticky - Check whether an O_CREAT open in a sticky directory
 *			  should be allowed, or not, on files that already
 *			  exist.
 * @idmap: idmap of the mount the inode was found from
 * @nd: nameidata pathwalk data
 * @inode: the inode of the file to open
 *
 * Block an O_CREAT open of a FIFO (or a regular file) when:
 *   - sysctl_protected_fifos (or sysctl_protected_regular) is enabled
 *   - the file already exists
 *   - we are in a sticky directory
 *   - we don't own the file
 *   - the owner of the directory doesn't own the file
 *   - the directory is world writable
 * If the sysctl_protected_fifos (or sysctl_protected_regular) is set to 2
 * the directory doesn't have to be world writable: being group writable will
 * be enough.
 *
 * If the inode has been found through an idmapped mount the idmap of
 * the vfsmount must be passed through @idmap. This function will then take
 * care to map the inode according to @idmap before checking permissions.
 * On non-idmapped mounts or if permission checking is to be performed on the
 * raw inode simply pass @nop_mnt_idmap.
 *
 * Returns 0 if the open is allowed, -ve on error.
 */
static int may_create_in_sticky(const struct mnt_idmap *idmap,
				const struct nameidata *nd,
				const struct inode *inode)
{
	umode_t dir_mode = nd->dir_mode;
	vfsuid_t dir_vfsuid = nd->dir_vfsuid, i_vfsuid;

	if (likely(!(dir_mode & S_ISVTX)))
		return 0;

	if (S_ISREG(inode->i_mode) && !sysctl_protected_regular)
		return 0;

	if (S_ISFIFO(inode->i_mode) && !sysctl_protected_fifos)
		return 0;

	i_vfsuid = namei_i_uid_into_vfsuid(idmap, inode);

	if (vfsuid_eq(i_vfsuid, dir_vfsuid))
		return 0;

	if (vfsuid_eq_kuid(i_vfsuid, namei_current_fsuid()))
		return 0;

	if (likely(dir_mode & 0002)) {
		audit_log_path_denied(AUDIT_ANOM_CREAT, "sticky_create");
		return -EACCES;
	}

	if (dir_mode & 0020) {
		if (sysctl_protected_fifos >= 2 && S_ISFIFO(inode->i_mode)) {
			audit_log_path_denied(AUDIT_ANOM_CREAT,
					      "sticky_create_fifo");
			return -EACCES;
		}

		if (sysctl_protected_regular >= 2 && S_ISREG(inode->i_mode)) {
			audit_log_path_denied(AUDIT_ANOM_CREAT,
					      "sticky_create_regular");
			return -EACCES;
		}
	}

	return 0;
}

/*
 * follow_up - Find the mountpoint of path's vfsmount
 *
 * Given a path, find the mountpoint of its source file system.
 * Replace @path with the path of the mountpoint in the parent mount.
 * Up is towards /.
 *
 * Return 1 if we went up a level and 0 if we were already at the
 * root.
 */
int follow_up(struct path *path)
{
	struct vfsmount *__safec_nullable path_mnt = namei_path_mnt(path);
	struct mount *mnt;
	struct mount *parent;
	struct dentry *mountpoint;

	if (unlikely(!path_mnt))
		return 0;
	mnt = namei_real_mount(path_mnt);

	read_seqlock_excl(&mount_lock);
	parent = namei_mnt_parent(mnt);
	if (parent == mnt) {
		read_sequnlock_excl(&mount_lock);
		return 0;
	}
	mntget(namei_mnt_mnt(parent));
	mountpoint = namei_dget(namei_mnt_mountpoint(mnt));
	read_sequnlock_excl(&mount_lock);
	namei_follow_up_replace(path, path_mnt, mnt);
	return 1;
}
EXPORT_SYMBOL(follow_up);

__unsafe static __always_inline int
namei_choose_mountpoint_rcu_step(struct mount *m, const struct path *root,
				 struct path *path, unsigned *seqp)
{
	struct mount *pm = m->mnt_parent;
	struct dentry *mountpoint = m->mnt_mountpoint;

	if (unlikely(root->dentry == mountpoint && root->mnt == &pm->mnt))
		return 1;
	if (mountpoint != pm->mnt.mnt_root) {
		path->mnt = &pm->mnt;
		path->dentry = mountpoint;
		*seqp = read_seqcount_begin(&mountpoint->d_seq);
		return 2;
	}
	return 0;
}

static bool choose_mountpoint_rcu(struct mount *m, const struct path *root,
				  struct path *path, unsigned *seqp)
{
	while (namei_mnt_has_parent(m)) {
		int step = namei_choose_mountpoint_rcu_step(m, root, path, seqp);

		if (step == 1)
			break;
		if (step == 2)
			return true;
		m = namei_mnt_parent(m);
	}
	return false;
}

static bool choose_mountpoint(struct mount *m, const struct path *root,
			      struct path *path)
{
	bool found;

	rcu_read_lock();
	while (1) {
		unsigned seq, mseq = read_seqbegin(&mount_lock);

		found = choose_mountpoint_rcu(m, root, path, &seq);
		if (unlikely(!found)) {
			if (!read_seqretry(&mount_lock, mseq))
				break;
		} else {
			if (likely(__legitimize_path(path, seq, mseq)))
				break;
			rcu_read_unlock();
			path_put(path);
			rcu_read_lock();
		}
	}
	rcu_read_unlock();
	return found;
}

/*
 * Perform an automount
 * - return -EISDIR to tell follow_managed() to stop and return the path we
 *   were called with.
 */
__unsafe static __always_inline int
namei_follow_automount_call(const struct dentry_operations *d_op,
			    const struct path *path)
{
	return finish_automount(d_op->d_automount((struct path *)path),
				(struct path *)path);
}

static int follow_automount(struct path *path, int *__safec_nullable count, unsigned lookup_flags)
{
	struct dentry *__safec_nullable dentry = namei_path_dentry(path);
	const struct dentry_operations *__safec_nullable d_op;

	if (unlikely(!dentry))
		return -ENOENT;

	/* We don't want to mount if someone's just doing a stat -
	 * unless they're stat'ing a directory and appended a '/' to
	 * the name.
	 *
	 * We do, however, want to mount if someone wants to open or
	 * create a file of any type under the mountpoint, wants to
	 * traverse through the mountpoint or wants to open the
	 * mounted directory.  Also, autofs may mark negative dentries
	 * as being automount points.  These will need the attentions
	 * of the daemon to instantiate them before they can be used.
	 */
	if (!(lookup_flags & (LOOKUP_PARENT | LOOKUP_DIRECTORY |
			   LOOKUP_OPEN | LOOKUP_CREATE | LOOKUP_AUTOMOUNT)) &&
	    namei_dentry_inode(dentry))
		return -EISDIR;

	/* No need to trigger automounts if mountpoint crossing is disabled. */
	if (lookup_flags & LOOKUP_NO_XDEV)
		return -EXDEV;

	if (count && (*count)++ >= MAXSYMLINKS)
		return -ELOOP;

	d_op = namei_d_op(dentry);
	if (!d_op || !d_op->d_automount)
		return -EISDIR;

	return namei_follow_automount_call(d_op, path);
}

/*
 * mount traversal - out-of-line part.  One note on ->d_flags accesses -
 * dentries are pinned but not locked here, so negative dentry can go
 * positive right under us.  Use of smp_load_acquire() provides a barrier
 * sufficient for ->d_inode and ->d_flags consistency.
 */
__unsafe static __always_inline int
namei_traverse_mounts_impl(struct path *path, unsigned flags, bool *jumped,
			   int *__safec_nullable count, unsigned lookup_flags)
{
	struct vfsmount *__safec_nullable mnt = namei_path_mnt(path);
	bool need_mntput = false;
	int ret = 0;

	while (flags & DCACHE_MANAGED_DENTRY) {
		struct dentry *__safec_nullable dentry;
		/* Allow the filesystem to manage the transit without i_rwsem
		 * being held. */
		if (flags & DCACHE_MANAGE_TRANSIT) {
			const struct dentry_operations *__safec_nullable d_op;

			if (lookup_flags & LOOKUP_NO_XDEV) {
				ret = -EXDEV;
				break;
			}
			dentry = namei_path_dentry(path);
			if (unlikely(!dentry)) {
				ret = -ENOENT;
				break;
			}
			d_op = namei_d_op(dentry);
			if (d_op && d_op->d_manage)
				ret = d_op->d_manage(path, false);
			else
				ret = 0;
			dentry = namei_path_dentry(path);
			if (unlikely(!dentry)) {
				ret = -ENOENT;
				break;
			}
			flags = smp_load_acquire(&dentry->d_flags);
			if (ret < 0)
				break;
		}

		if (flags & DCACHE_MOUNTED) {	// something's mounted on it..
			struct vfsmount *mounted = lookup_mnt(path);
			if (mounted) {		// ... in our namespace
				struct dentry *root;

				namei_follow_mount_step(path, mounted, need_mntput);
				root = namei_dget(namei_mnt_root(mounted));
				namei_path_set_dentry(path, root);
				// here we know it's positive
				flags = root->d_flags;
				need_mntput = true;
				if (unlikely(lookup_flags & LOOKUP_NO_XDEV)) {
					ret = -EXDEV;
					break;
				}
				continue;
			}
		}

		if (!(flags & DCACHE_NEED_AUTOMOUNT))
			break;

		// uncovered automount point
		ret = follow_automount(path, count, lookup_flags);
		dentry = namei_path_dentry(path);
		if (unlikely(!dentry)) {
			if (ret >= 0 || ret == -EISDIR)
				ret = -ENOENT;
			break;
		}
		flags = smp_load_acquire(&dentry->d_flags);
		if (ret < 0)
			break;
	}

	if (ret == -EISDIR)
		ret = 0;
	// possible if you race with several mount --move
	if (need_mntput && namei_path_mnt(path) == mnt)
		mntput(namei_path_mnt(path));
	if (!ret && unlikely(d_flags_negative(flags)))
		ret = -ENOENT;
	*jumped = need_mntput;
	return ret;
}

static int __traverse_mounts(struct path *path, unsigned flags, bool *jumped,
			     int *__safec_nullable count, unsigned lookup_flags)
{
	return namei_traverse_mounts_impl(path, flags, jumped, count,
					  lookup_flags);
}

static inline int traverse_mounts(struct path *path, bool *jumped,
				  int *__safec_nullable count, unsigned lookup_flags)
{
	struct dentry *__safec_nullable dentry = namei_path_dentry(path);
	unsigned flags;

	if (unlikely(!dentry)) {
		*jumped = false;
		return -ENOENT;
	}
	flags = smp_load_acquire(&dentry->d_flags);

	/* fastpath */
	if (likely(!(flags & DCACHE_MANAGED_DENTRY))) {
		*jumped = false;
		if (unlikely(d_flags_negative(flags)))
			return -ENOENT;
		return 0;
	}
	return __traverse_mounts(path, flags, jumped, count, lookup_flags);
}

int follow_down_one(struct path *path)
{
	struct vfsmount *mounted;

	mounted = lookup_mnt(path);
	if (mounted) {
		namei_follow_mount_step(path, mounted, true);
		namei_path_set_dentry(path, namei_dget(namei_mnt_root(mounted)));
		return 1;
	}
	return 0;
}
EXPORT_SYMBOL(follow_down_one);

/*
 * Follow down to the covering mount currently visible to userspace.  At each
 * point, the filesystem owning that dentry may be queried as to whether the
 * caller is permitted to proceed or not.
 */
__unsafe static __always_inline int
namei_follow_down_impl(struct path *path, unsigned int flags)
{
	struct vfsmount *__safec_nullable mnt = path->mnt;
	bool jumped;
	int ret = traverse_mounts(path, &jumped, NULL, flags);

	if (path->mnt != mnt)
		mntput(mnt);
	return ret;
}

int follow_down(struct path *path, unsigned int flags)
{
	return namei_follow_down_impl(path, flags);
}
EXPORT_SYMBOL(follow_down);

/*
 * Try to skip to top of mountpoint pile in rcuwalk mode.  Fail if
 * we meet a managed dentry that would need blocking.
 */
static bool __follow_mount_rcu(struct nameidata *nd, struct path *path)
{
	struct dentry *__safec_nullable pdentry = namei_path_dentry(path);
	struct dentry *dentry;
	unsigned int flags;

	if (unlikely(!pdentry))
		return false;
	dentry = pdentry;
	flags = dentry->d_flags;

	if (unlikely(nd->flags & LOOKUP_NO_XDEV))
		return false;

	for (;;) {
		/*
		 * Don't forget we might have a non-mountpoint managed dentry
		 * that wants to block transit.
		 */
		if (unlikely(flags & DCACHE_MANAGE_TRANSIT)) {
			int res = 0;
			const struct dentry_operations *__safec_nullable d_op = namei_d_op(dentry);

			if (d_op && d_op->d_manage)
				res = d_op->d_manage(path, true);
			if (res)
				return res == -EISDIR;
			flags = dentry->d_flags;
		}

		if (flags & DCACHE_MOUNTED) {
			struct vfsmount *__safec_nullable mnt = namei_path_mnt(path);
			struct mount *mounted;

			if (unlikely(!mnt))
				return false;
			mounted = namei_lookup_mnt_c(mnt, dentry);
			if (mounted) {
				struct dentry *root = namei_path_set_mnt_and_dentry(path, mounted);

				dentry = root;
				nd->state |= ND_JUMPED;
				nd->next_seq = read_seqcount_begin(&root->d_seq);
				flags = root->d_flags;
				// makes sure that non-RCU pathwalk could reach
				// this state.
				if (read_seqretry(&mount_lock, nd->m_seq))
					return false;
				continue;
			}
			if (read_seqretry(&mount_lock, nd->m_seq))
				return false;
		}
		return !(flags & DCACHE_NEED_AUTOMOUNT);
	}
}

static inline int handle_mounts(struct nameidata *nd, struct dentry *dentry,
			  struct path *path)
{
	bool jumped;
	int ret;

	namei_path_set_mnt(path, namei_path_mnt(&nd->path));
	namei_path_set_dentry(path, dentry);
	if (nd->flags & LOOKUP_RCU) {
		unsigned int seq = nd->next_seq;
		if (likely(!namei_d_managed(dentry)))
			return 0;
		if (likely(__follow_mount_rcu(nd, path)))
			return 0;
		// *path and nd->next_seq might've been clobbered
		namei_path_set_mnt(path, namei_path_mnt(&nd->path));
		namei_path_set_dentry(path, dentry);
		nd->next_seq = seq;
		if (unlikely(!try_to_unlazy_next(nd, dentry)))
			return -ECHILD;
	}
	ret = traverse_mounts(path, &jumped, &nd->total_link_count, nd->flags);
	if (jumped)
		nd->state |= ND_JUMPED;
	if (unlikely(ret)) {
		dput(namei_path_dentry(path));
		if (namei_path_mnt(path) != namei_path_mnt(&nd->path))
			mntput(namei_path_mnt(path));
	}
	return ret;
}

/*
 * This looks up the name in dcache and possibly revalidates the found dentry.
 * NULL is returned if the dentry does not exist in the cache.
 */
__unsafe static __always_inline int
namei_d_revalidate_c(const struct inode *dir, const struct qstr *name,
		     const struct dentry *dentry, unsigned int flags)
{
	return d_revalidate((struct inode *)dir, name, (struct dentry *)dentry,
			    flags);
}

static struct dentry *__safec_nullable lookup_dcache(const struct qstr *name,
				    struct dentry *dir,
				    unsigned int flags)
{
	struct dentry *dentry = d_lookup(dir, name);
	if (dentry) {
		int error = namei_d_revalidate_c(namei_d_inode(dir), name, dentry, flags);
		if (unlikely(error <= 0)) {
			if (!error)
				d_invalidate(dentry);
			dput(dentry);
			return namei_dentry_err(error);
		}
	}
	return namei_dentry_nullable_static(dentry);
}

static struct dentry *_Static lookup_one_finish(struct dentry *dentry,
						unsigned int flags)
{
	if (namei_dentry_is_err(dentry))
		return namei_dentry_static(dentry);
	if (namei_d_is_negative(dentry) && !(flags & LOOKUP_CREATE)) {
		dput(dentry);
		return namei_dentry_err(-ENOENT);
	}
	if (namei_d_is_positive(dentry) && (flags & LOOKUP_EXCL)) {
		dput(dentry);
		return namei_dentry_err(-EEXIST);
	}
	return namei_dentry_static(dentry);
}

/*
 * Parent directory has inode locked exclusive.  This is one
 * and only case when ->lookup() gets called on non in-lookup
 * dentries - as the matter of fact, this only gets called
 * when directory is guaranteed to have no in-lookup children
 * at all.
 * Will return -ENOENT if name isn't found and LOOKUP_CREATE wasn't passed.
 * Will return -EEXIST if name is found and LOOKUP_EXCL was passed.
 */
__unsafe static __always_inline struct dentry *_Static
namei_lookup_one_finish_c(const struct dentry *dentry, unsigned int flags)
{
	return lookup_one_finish((struct dentry *)dentry, flags);
}

__unsafe static __always_inline struct dentry *_Static
namei_dput_and_finish_old(const struct dentry *dentry,
			  const struct dentry *old, unsigned int flags)
{
	dput((struct dentry *)dentry);
	return lookup_one_finish((struct dentry *)old, flags);
}

static struct dentry *lookup_one_qstr_excl(const struct qstr *name,
					   struct dentry *base, unsigned int flags)
{
	struct dentry *dentry;
	struct dentry *old;
	struct inode *dir;

	dentry = lookup_dcache(name, base, flags);
	if (dentry)
		return namei_lookup_one_finish_c(dentry, flags);

	/* Don't create child dentry for a dead directory. */
	dir = namei_d_inode(base);
	if (unlikely(IS_DEADDIR(dir)))
		return namei_dentry_err(-ENOENT);

	struct dentry *(*lookup)(struct inode *, struct dentry *, unsigned int) =
		namei_inode_op(dir)->lookup;
	if (unlikely(!lookup))
		return namei_dentry_err(-ENOTDIR);

	dentry = d_alloc(base, name);
	if (unlikely(!dentry))
		return namei_dentry_err(-ENOMEM);

	dir = namei_d_inode(base);
	old = namei_lookup_fn_c(lookup, dir, dentry, flags);
	if (unlikely(old))
		return namei_dput_and_finish_old(dentry, old, flags);
	return lookup_one_finish(dentry, flags);
}

/**
 * lookup_fast - do fast lockless (but racy) lookup of a dentry
 * @nd: current nameidata
 *
 * Do a fast, but racy lookup in the dcache for the given dentry, and
 * revalidate it. Returns a valid dentry pointer or NULL if one wasn't
 * found. On error, an ERR_PTR will be returned.
 *
 * If this function returns a valid dentry and the walk is no longer
 * lazy, the dentry will carry a reference that must later be put. If
 * RCU mode is still in force, then this is not the case and the dentry
 * must be legitimized before use. If this returns NULL, then the walk
 * will no longer be in RCU mode.
 */
static struct dentry *__safec_nullable _Static
lookup_fast_rcu(struct nameidata *nd, struct dentry *parent)
{
	struct dentry *dentry;
	int status;

	dentry = __d_lookup_rcu(parent, &nd->last, &nd->next_seq);
	if (unlikely(!dentry)) {
		if (!try_to_unlazy(nd))
			return namei_dentry_err(-ECHILD);
		return NULL;
	}

	/*
	 * This sequence count validates that the parent had no
	 * changes while we did the lookup of the dentry above.
	 */
	if (read_seqcount_retry(&parent->d_seq, nd->seq))
		return namei_dentry_err(-ECHILD);

	status = namei_d_revalidate_c(namei_nd_inode(nd), &nd->last, dentry, nd->flags);
	if (likely(status > 0))
		return namei_dentry_static(dentry);
	if (!try_to_unlazy_next(nd, dentry))
		return namei_dentry_err(-ECHILD);
	if (status == -ECHILD)
		/* we'd been told to redo it in non-rcu mode */
		status = namei_d_revalidate_c(namei_nd_inode(nd), &nd->last,
					      dentry, nd->flags);
	if (unlikely(status <= 0)) {
		if (!status)
			d_invalidate(dentry);
		dput(dentry);
		return namei_dentry_err(status);
	}
	return namei_dentry_static(dentry);
}

static struct dentry *__safec_nullable _Static lookup_fast(struct nameidata *nd)
{
	struct dentry *__safec_nullable parent = namei_path_dentry(&nd->path);
	struct dentry *dentry;
	int status = 1;

	if (unlikely(!parent))
		return namei_dentry_err(-ENOENT);

	/*
	 * Rename seqlock is not required here because in the off chance
	 * of a false negative due to a concurrent rename, the caller is
	 * going to fall back to non-racy lookup.
	 */
	if (nd->flags & LOOKUP_RCU)
		return lookup_fast_rcu(nd, namei_dentry_static(parent));

	dentry = __d_lookup(parent, &nd->last);
	if (unlikely(!dentry))
		return NULL;
	status = namei_d_revalidate_c(namei_nd_inode(nd), &nd->last, dentry, nd->flags);
	if (unlikely(status <= 0)) {
		if (!status)
			d_invalidate(dentry);
		dput(dentry);
		return namei_dentry_err(status);
	}
	return namei_dentry_static(dentry);
}

/* Fast lookup failed, do it the slow way */
static struct dentry *__lookup_slow(const struct qstr *name,
				    struct dentry *dir,
				    unsigned int flags)
{
	struct dentry *__single dentry, *__single old;
	struct inode *inode = namei_d_inode(dir);

	/* Don't go there if it's already dead */
	if (unlikely(IS_DEADDIR(inode)))
		return namei_dentry_err(-ENOENT);
again:
	dentry = d_alloc_parallel(dir, name);
	if (namei_dentry_is_err(dentry))
		return namei_dentry_static(dentry);
	if (unlikely(!namei_d_in_lookup(dentry))) {
		int error = namei_d_revalidate_c(namei_d_inode(dir), name, dentry, flags);
		if (unlikely(error <= 0)) {
			if (!error) {
				d_invalidate(dentry);
				dput(dentry);
				goto again;
			}
			dput(dentry);
			return namei_dentry_err(error);
		}
	} else if (unlikely(!namei_inode_op(namei_d_inode(dir))->lookup)) {
		namei_d_lookup_done(dentry);
		dput(dentry);
		return namei_dentry_err(-ENOTDIR);
	} else {
		inode = namei_d_inode(dir);
		old = namei_inode_lookup_c(namei_inode_op(inode), inode, dentry, flags);
		{
			struct dentry *__safec_nullable finished =
				namei_lookup_done_and_finish(dentry, old);

			if (unlikely(finished))
				return namei_dentry_static(finished);
		}
	}
	return namei_dentry_static(dentry);
}

static noinline struct dentry *_Static lookup_slow(const struct qstr *name,
				  struct dentry *dir,
				  unsigned int flags)
{
	struct inode *inode = namei_d_inode(dir);
	struct dentry *res;
	namei_inode_lock_shared(inode);
	res = __lookup_slow(name, dir, flags | LOOKUP_SHARED);
	namei_inode_unlock_shared(namei_d_inode(dir));
	return namei_dentry_static(res);
}

static struct dentry *lookup_slow_killable(const struct qstr *name,
					   struct dentry *dir,
					   unsigned int flags)
{
	struct inode *inode = namei_d_inode(dir);
	struct dentry *res;

	if (namei_inode_lock_shared_killable(inode))
		return namei_dentry_err(-EINTR);
	res = __lookup_slow(name, dir, flags | LOOKUP_SHARED);
	namei_inode_unlock_shared(namei_d_inode(dir));
	return namei_dentry_static(res);
}

#ifdef __SAFE_C__
static inline int may_lookup(const struct mnt_idmap *idmap,
			     struct nameidata *nd)
#else
static inline int may_lookup(const struct mnt_idmap *idmap,
			     struct nameidata *restrict nd)
#endif
{
	int err, mask;

	mask = nd->flags & LOOKUP_RCU ? MAY_NOT_BLOCK : 0;
	err = lookup_inode_permission_may_exec(idmap, namei_nd_inode(nd), mask);
	if (likely(!err))
		return 0;

	// If we failed, and we weren't in LOOKUP_RCU, it's final
	if (!(nd->flags & LOOKUP_RCU))
		return err;

	// Drop out of RCU mode to make sure it wasn't transient
	if (!try_to_unlazy(nd))
		return -ECHILD;	// redo it all non-lazy

	if (err != -ECHILD)	// hard error
		return err;

	return lookup_inode_permission_may_exec(idmap, namei_nd_inode(nd), 0);
}

static int reserve_stack(struct nameidata *nd, struct path *link)
{
	if (unlikely(nd->total_link_count++ >= MAXSYMLINKS))
		return -ELOOP;

	if (likely(nd->depth != EMBEDDED_LEVELS))
		return 0;
	if (likely(!namei_nd_is_internal_stack(nd)))
		return 0;
	if (likely(nd_alloc_stack(nd)))
		return 0;

	if (nd->flags & LOOKUP_RCU) {
		// we need to grab link before we do unlazy.  And we can't skip
		// unlazy even if we fail to grab the link - cleanup needs it
		bool grabbed_link = legitimize_path(nd, link, nd->next_seq);

		if (!try_to_unlazy(nd) || !grabbed_link)
			return -ECHILD;

		if (nd_alloc_stack(nd))
			return 0;
	}
	return -ENOMEM;
}

enum {WALK_TRAILING = 1, WALK_MORE = 2, WALK_NOFOLLOW = 4};

static noinline const char *__safec_nullable _Static pick_link(struct nameidata *nd, struct path *link,
		     struct inode *inode, int flags)
{
	struct saved *last;
	const char *__safec_nullable __null_terminated res;
	struct dentry *__safec_nullable dentry = namei_path_dentry(link);
	struct vfsmount *__safec_nullable mnt = namei_path_mnt(link);
	int error;

	if (nd->flags & LOOKUP_RCU) {
		if (unlikely(!dentry))
			return namei_str_err(-ENOENT);
		if (unlikely(!mnt))
			return namei_str_err(-ENOENT);
		/* make sure that d_is_symlink from step_into_slowpath() matches the inode */
		if (read_seqcount_retry(&dentry->d_seq, nd->next_seq))
			return namei_str_err(-ECHILD);
	} else {
		if (mnt && mnt == namei_path_mnt(&nd->path))
			mntget(mnt);
		dentry = namei_path_dentry(link);
		if (unlikely(!dentry)) {
			path_put(link);
			return namei_str_err(-ENOENT);
		}
		mnt = namei_path_mnt(link);
		if (unlikely(!mnt)) {
			path_put(link);
			return namei_str_err(-ENOENT);
		}
	}

	error = reserve_stack(nd, link);
	if (unlikely(error)) {
		if (!(nd->flags & LOOKUP_RCU))
			path_put(link);
		return namei_str_err(error);
	}
	last = nd_stack_slot(nd, nd->depth++);
	namei_path_set(&last->link, link);
	clear_delayed_call(&last->done);
	last->seq = nd->next_seq;

	if (flags & WALK_TRAILING) {
		error = may_follow_link(nd, inode);
		if (unlikely(error))
			return namei_str_err(error);
	}

	mnt = namei_path_mnt(link);
	if (unlikely(!mnt))
		return namei_str_err(-ENOENT);
	if (unlikely(nd->flags & LOOKUP_NO_SYMLINKS) ||
			unlikely(mnt->mnt_flags & MNT_NOSYMFOLLOW))
		return namei_str_err(-ELOOP);

	last = nd_stack_slot(nd, nd->depth - 1);
	if (unlikely(atime_needs_update(&last->link, inode))) {
		if (nd->flags & LOOKUP_RCU) {
			if (!try_to_unlazy(nd))
				return namei_str_err(-ECHILD);
			last = nd_stack_slot(nd, nd->depth - 1);
		}
		touch_atime(&last->link);
		cond_resched();
	}

	dentry = namei_path_dentry(link);
	if (unlikely(!dentry))
		return namei_str_err(-ENOENT);
	inode = namei_d_inode(dentry);
	error = namei_security_inode_follow_link_c(dentry, inode,
						   nd->flags & LOOKUP_RCU);
	if (unlikely(error))
		return namei_str_err(error);

	res = namei_inode_ilink_read_once(inode);
	if (!res) {
		const char * (*__safec_nullable get)(struct dentry *,
				struct inode *, struct delayed_call *);
		get = namei_inode_op(inode)->get_link;
		if (unlikely(!get))
			return namei_str_err(-EINVAL);
		if (nd->flags & LOOKUP_RCU) {
			bool is_echild;

			__unsafe { res = get(0, inode, &last->done); }
			res = namei_str_nullable_static(res);
			is_echild = (res == namei_str_err(-ECHILD));
			if (is_echild && try_to_unlazy(nd)) {
				last = nd_stack_slot(nd, nd->depth - 1);
				res = namei_str_nullable_static(namei_call_get_link_c(get, dentry, inode, &last->done));
			}
		} else {
			res = namei_str_nullable_static(namei_call_get_link_c(get, dentry, inode, &last->done));
		}
		if (!res)
			goto all_done;
		if (namei_str_is_err(res))
			return namei_str_nullable_static(res);
	}
	if (*res == '/') {
		error = nd_jump_root(nd);
		if (unlikely(error))
			return namei_str_err(error);
		while (unlikely(*++res == '/'))
			;
	}
	if (*res)
		return namei_str_nullable_static(res);
all_done: // pure jump
	put_link(nd);
	return NULL;
}

/*
 * Do we need to follow links? We _really_ want to be able
 * to do this check without having to look at inode->i_op,
 * so we keep a cache of "no, this doesn't need follow_link"
 * for the common case.
 *
 * NOTE: dentry must be what nd->next_seq had been sampled from.
 */
__unsafe static __always_inline const char *__safec_nullable _Static
namei_pick_link_c(const struct nameidata *nd, const struct path *link,
		  const struct inode *inode, int flags)
{
	return pick_link((struct nameidata *)nd, (struct path *)link,
			 (struct inode *)inode, flags);
}

static noinline const char *__safec_nullable _Static step_into_slowpath(struct nameidata *nd, int flags,
		     struct dentry *dentry)
{
	struct path path;
	struct dentry *__safec_nullable path_dentry;
	struct inode *__safec_nullable inode;
	int err;

	err = handle_mounts(nd, dentry, &path);
	if (unlikely(err < 0))
		return namei_str_err(err);
	path_dentry = namei_path_dentry(&path);
	if (unlikely(!path_dentry)) {
		if (!(nd->flags & LOOKUP_RCU)) {
			struct vfsmount *__safec_nullable path_mnt = namei_path_mnt(&path);
			if (path_mnt != namei_path_mnt(&nd->path))
				mntput(path_mnt);
		}
		return namei_str_err(-ENOENT);
	}
	inode = namei_dentry_inode(path_dentry);
	if (likely(!namei_d_is_symlink(path_dentry)) ||
	   ((flags & WALK_TRAILING) && !(nd->flags & LOOKUP_FOLLOW)) ||
	   (flags & WALK_NOFOLLOW)) {
		/* not a symlink or should not follow */
		if (nd->flags & LOOKUP_RCU) {
			if (read_seqcount_retry(&path_dentry->d_seq, nd->next_seq))
				return namei_str_err(-ECHILD);
			if (unlikely(!inode))
				return namei_str_err(-ENOENT);
		} else {
			struct vfsmount *__safec_nullable path_mnt = namei_path_mnt(&path);
			dput(namei_path_dentry(&nd->path));
			if (namei_path_mnt(&nd->path) != path_mnt)
				mntput(namei_path_mnt(&nd->path));
			inode = namei_d_inode(path_dentry);
		}
		namei_path_set(&nd->path, &path);
		if (unlikely(!inode))
			return namei_str_err(-ENOENT);
		namei_nd_set_inode(nd, inode);
		nd->seq = nd->next_seq;
		return NULL;
	}
	if (nd->flags & LOOKUP_RCU) {
		if (unlikely(!inode))
			return namei_str_err(-ECHILD);
	} else {
		inode = namei_d_inode(path_dentry);
		if (unlikely(!inode))
			return namei_str_err(-ENOENT);
	}
	return namei_pick_link_c(nd, &path, inode, flags);
}

static __always_inline const char *__safec_nullable _Static step_into(struct nameidata *nd, int flags,
                    struct dentry *dentry)
{
	/*
	 * In the common case we are in rcu-walk and traversing over a non-mounted on
	 * directory (as opposed to e.g., a symlink).
	 *
	 * We can handle that and negative entries with the checks below.
	 */
	if (likely((nd->flags & LOOKUP_RCU) &&
	    !namei_d_managed(dentry) && !namei_d_is_symlink(dentry))) {
		struct inode *__safec_nullable inode = namei_dentry_inode(dentry);
		if (read_seqcount_retry(&dentry->d_seq, nd->next_seq))
			return namei_str_err(-ECHILD);
		if (unlikely(!inode))
			return namei_str_err(-ENOENT);
		namei_step_into_commit(nd, dentry, nd->next_seq);
		return NULL;
	}
	return step_into_slowpath(nd, flags, dentry);
}

static struct dentry *_Static follow_dotdot_rcu(struct nameidata *nd)
{
	struct path path;
	struct dentry *__safec_nullable pd;
	struct vfsmount *__safec_nullable pm;
	struct dentry *dentry;
	struct vfsmount *mnt;
	struct dentry *parent, *old;

	if (namei_path_equal(&nd->path, &nd->root))
		goto in_root;
	pd = namei_path_dentry(&nd->path);
	pm = namei_path_mnt(&nd->path);
	if (unlikely(!pd))
		return namei_dentry_err(-ENOENT);
	if (unlikely(!pm))
		return namei_dentry_err(-ENOENT);
	dentry = namei_dentry_static(pd);
	pm = namei_path_mnt(&nd->path);
	if (unlikely(!pm))
		return namei_dentry_err(-ENOENT);
	mnt = namei_mnt_static(pm);
	if (unlikely(dentry == namei_mnt_root(mnt))) {
		struct dentry *__safec_nullable path_dentry;
		struct vfsmount *__safec_nullable path_mnt;
		struct inode *__safec_nullable path_inode;
		unsigned seq;
		if (!choose_mountpoint_rcu(namei_real_mount(mnt),
					   &nd->root, &path, &seq))
			goto in_root;
		if (unlikely(nd->flags & LOOKUP_NO_XDEV))
			return namei_dentry_err(-ECHILD);
		path_dentry = namei_path_dentry(&path);
		path_mnt = namei_path_mnt(&path);
		if (unlikely(!path_dentry))
			return namei_dentry_err(-ENOENT);
		if (unlikely(!path_mnt))
			return namei_dentry_err(-ENOENT);
		namei_path_set(&nd->path, &path);
		path_inode = namei_d_inode_rcu(path_dentry);
		if (path_inode)
			namei_nd_set_inode(nd, path_inode);
		nd->seq = seq;
		// makes sure that non-RCU pathwalk could reach this state
		if (read_seqretry(&mount_lock, nd->m_seq))
			return namei_dentry_err(-ECHILD);
		/* we know that mountpoint was pinned */
		dentry = namei_dentry_static(path_dentry);
		path_mnt = namei_path_mnt(&nd->path);
		if (unlikely(!path_mnt))
			return namei_dentry_err(-ENOENT);
		mnt = namei_mnt_static(path_mnt);
	}
	old = dentry;
	parent = namei_d_parent(old);
	nd->next_seq = read_seqcount_begin(&parent->d_seq);
	// makes sure that non-RCU pathwalk could reach this state
	if (read_seqcount_retry(&old->d_seq, nd->seq))
		return namei_dentry_err(-ECHILD);
	if (unlikely(!path_connected(mnt, parent)))
		return namei_dentry_err(-ECHILD);
	return namei_dentry_static(parent);
in_root:
	if (read_seqretry(&mount_lock, nd->m_seq))
		return namei_dentry_err(-ECHILD);
	if (unlikely(nd->flags & LOOKUP_BENEATH))
		return namei_dentry_err(-ECHILD);
	nd->next_seq = nd->seq;
	pd = namei_path_dentry(&nd->path);
	if (unlikely(!pd))
		return namei_dentry_err(-ENOENT);
	return namei_dentry_static(pd);
}

static struct dentry *_Static follow_dotdot(struct nameidata *nd)
{
	struct path path;
	struct dentry *__safec_nullable pd;
	struct vfsmount *__safec_nullable pm;
	struct dentry *dentry;
	struct vfsmount *mnt;
	struct dentry *parent;

	if (namei_path_equal(&nd->path, &nd->root))
		goto in_root;
	pd = namei_path_dentry(&nd->path);
	pm = namei_path_mnt(&nd->path);
	if (unlikely(!pd))
		return namei_dentry_err(-ENOENT);
	if (unlikely(!pm))
		return namei_dentry_err(-ENOENT);
	dentry = namei_dentry_static(pd);
	pm = namei_path_mnt(&nd->path);
	if (unlikely(!pm))
		return namei_dentry_err(-ENOENT);
	mnt = namei_mnt_static(pm);
	if (unlikely(dentry == namei_mnt_root(mnt))) {
		struct dentry *__safec_nullable path_dentry;
		struct vfsmount *__safec_nullable path_mnt;

		if (!choose_mountpoint(namei_real_mount(mnt),
				       &nd->root, &path))
			goto in_root;
		path_put(&nd->path);
		namei_path_set(&nd->path, &path);
		path_dentry = namei_path_dentry(&path);
		path_mnt = namei_path_mnt(&path);
		if (unlikely(!path_dentry))
			return namei_dentry_err(-ENOENT);
		if (unlikely(!path_mnt))
			return namei_dentry_err(-ENOENT);
		namei_nd_set_inode(nd, namei_d_inode(path_dentry));
		if (unlikely(nd->flags & LOOKUP_NO_XDEV))
			return namei_dentry_err(-EXDEV);
		dentry = namei_dentry_static(path_dentry);
		path_mnt = namei_path_mnt(&nd->path);
		if (unlikely(!path_mnt))
			return namei_dentry_err(-ENOENT);
		mnt = namei_mnt_static(path_mnt);
	}
	/* rare case of legitimate dget_parent()... */
	parent = dget_parent(dentry);
	if (unlikely(!path_connected(mnt, parent))) {
		dput(parent);
		return namei_dentry_err(-ENOENT);
	}
	return namei_dentry_static(parent);

in_root:
	if (unlikely(nd->flags & LOOKUP_BENEATH))
		return namei_dentry_err(-EXDEV);
	pd = namei_path_dentry(&nd->path);
	if (unlikely(!pd))
		return namei_dentry_err(-ENOENT);
	return namei_dentry_static(namei_dget(pd));
}

static const char *__safec_nullable _Static handle_dots(struct nameidata *nd, enum last_type type)
{
	if (type == LAST_DOTDOT) {
		const char *__safec_nullable __null_terminated error = NULL;
		struct dentry *parent;

		if (!namei_path_mnt(&nd->root)) {
			int err = set_root(nd);
			if (unlikely(err))
				return namei_str_err(err);
		}
		if (nd->flags & LOOKUP_RCU)
			parent = follow_dotdot_rcu(nd);
		else
			parent = follow_dotdot(nd);
		if (namei_dentry_is_err(parent))
			return namei_dentry_to_str_err(parent);
		error = step_into(nd, WALK_NOFOLLOW, parent);
		if (unlikely(error))
			return error;

		if (unlikely(nd->flags & LOOKUP_IS_SCOPED)) {
			/*
			 * If there was a racing rename or mount along our
			 * path, then we can't be sure that ".." hasn't jumped
			 * above nd->root (and so userspace should retry or use
			 * some fallback).
			 */
			smp_rmb();
			if (__read_seqcount_retry(&mount_lock.seqcount, nd->m_seq))
				return namei_str_err(-EAGAIN);
			if (__read_seqcount_retry(&rename_lock.seqcount, nd->r_seq))
				return namei_str_err(-EAGAIN);
		}
	}
	return NULL;
}

static __always_inline const char *__safec_nullable _Static walk_component(struct nameidata *nd, int flags)
{
	struct dentry *dentry;
	/*
	 * "." and ".." are special - ".." especially so because it has
	 * to be able to know about the current root directory and
	 * parent relationships.
	 */
	if (unlikely(nd->last_type != LAST_NORM)) {
		if (unlikely(nd->depth) && !(flags & WALK_MORE))
			put_link(nd);
		return handle_dots(nd, nd->last_type);
	}
	dentry = lookup_fast(nd);
	if (namei_dentry_is_err(dentry))
		return namei_dentry_to_str_err(dentry);
	if (unlikely(!dentry)) {
		struct dentry *__safec_nullable parent = namei_path_dentry(&nd->path);

		if (unlikely(!parent))
			return namei_str_err(-ENOENT);
		dentry = lookup_slow(&nd->last, parent, nd->flags);
		if (namei_dentry_is_err(dentry))
			return namei_dentry_to_str_err(dentry);
	}
	if (unlikely(nd->depth) && !(flags & WALK_MORE))
		put_link(nd);
	return step_into(nd, flags, dentry);
}

/*
 * We can do the critical dentry name comparison and hashing
 * operations one word at a time, but we are limited to:
 *
 * - Architectures with fast unaligned word accesses. We could
 *   do a "get_unaligned()" if this helps and is sufficiently
 *   fast.
 *
 * - non-CONFIG_DEBUG_PAGEALLOC configurations (so that we
 *   do not trap on the (extremely unlikely) case of a page
 *   crossing operation.
 *
 * - Furthermore, we need an efficient 64-bit compile for the
 *   64-bit case in order to generate the "number of bytes in
 *   the final mask". Again, that could be replaced with a
 *   efficient population count instruction or similar.
 */
#ifdef CONFIG_DCACHE_WORD_ACCESS

#include <asm/word-at-a-time.h>

#ifdef HASH_MIX

/* Architecture provides HASH_MIX and fold_hash() in <asm/hash.h> */

#elif defined(CONFIG_64BIT)
/*
 * Register pressure in the mixing function is an issue, particularly
 * on 32-bit x86, but almost any function requires one state value and
 * one temporary.  Instead, use a function designed for two state values
 * and no temporaries.
 *
 * This function cannot create a collision in only two iterations, so
 * we have two iterations to achieve avalanche.  In those two iterations,
 * we have six layers of mixing, which is enough to spread one bit's
 * influence out to 2^6 = 64 state bits.
 *
 * Rotate constants are scored by considering either 64 one-bit input
 * deltas or 64*63/2 = 2016 two-bit input deltas, and finding the
 * probability of that delta causing a change to each of the 128 output
 * bits, using a sample of random initial states.
 *
 * The Shannon entropy of the computed probabilities is then summed
 * to produce a score.  Ideally, any input change has a 50% chance of
 * toggling any given output bit.
 *
 * Mixing scores (in bits) for (12,45):
 * Input delta: 1-bit      2-bit
 * 1 round:     713.3    42542.6
 * 2 rounds:   2753.7   140389.8
 * 3 rounds:   5954.1   233458.2
 * 4 rounds:   7862.6   256672.2
 * Perfect:    8192     258048
 *            (64*128) (64*63/2 * 128)
 */
#define HASH_MIX(x, y, a)	\
	(	x ^= (a),	\
	y ^= x,	x = rol64(x,12),\
	x += y,	y = rol64(y,45),\
	y *= 9			)

/*
 * Fold two longs into one 32-bit hash value.  This must be fast, but
 * latency isn't quite as critical, as there is a fair bit of additional
 * work done before the hash value is used.
 */
static inline
#ifdef __SAFE_C__
__pure
#endif
unsigned int fold_hash(unsigned long x, unsigned long y)
{
	y ^= x * GOLDEN_RATIO_64;
	y *= GOLDEN_RATIO_64;
	return y >> 32;
}

#else	/* 32-bit case */

/*
 * Mixing scores (in bits) for (7,20):
 * Input delta: 1-bit      2-bit
 * 1 round:     330.3     9201.6
 * 2 rounds:   1246.4    25475.4
 * 3 rounds:   1907.1    31295.1
 * 4 rounds:   2042.3    31718.6
 * Perfect:    2048      31744
 *            (32*64)   (32*31/2 * 64)
 */
#define HASH_MIX(x, y, a)	\
	(	x ^= (a),	\
	y ^= x,	x = rol32(x, 7),\
	x += y,	y = rol32(y,20),\
	y *= 9			)

static inline
#ifdef __SAFE_C__
__pure
#endif
unsigned int fold_hash(unsigned long x, unsigned long y)
{
	/* Use arch-optimized multiply if one exists */
	return __hash_32(y ^ __hash_32(x));
}

#endif

/*
 * Return the hash of a string of known length.  This is carfully
 * designed to match hash_name(), which is the more critical function.
 * In particular, we must end by hashing a final word containing 0..7
 * payload bytes, to match the way that hash_name() iterates until it
 * finds the delimiter after the name.
 */
__unsafe
unsigned int full_name_hash(const void *salt, const char *name, unsigned int len)
{
	unsigned long a, x = 0, y = (unsigned long)salt;
#ifdef __SAFE_C__
	const char *__unsafe_indexable p = name;

	for (;;) {
		if (!len)
			goto done;
		a = load_unaligned_zeropad(__unsafe_forge_single(const void *, p));
		if (len < sizeof(unsigned long))
			break;
		HASH_MIX(x, y, a);
		p += sizeof(unsigned long);
		len -= sizeof(unsigned long);
	}
#else
	for (;;) {
		if (!len)
			goto done;
		a = load_unaligned_zeropad(name);
		if (len < sizeof(unsigned long))
			break;
		HASH_MIX(x, y, a);
		name += sizeof(unsigned long);
		len -= sizeof(unsigned long);
	}
#endif
	x ^= a & bytemask_from_count(len);
done:
	return fold_hash(x, y);
}
EXPORT_SYMBOL(full_name_hash);

/* Return the "hash_len" (hash and length) of a null-terminated string */
__unsafe
u64 hashlen_string(const void *salt, const char *name)
{
	unsigned long a = 0, x = 0, y = (unsigned long)salt;
	unsigned long adata, mask, len;
	const struct word_at_a_time constants = WORD_AT_A_TIME_CONSTANTS;
#ifdef __SAFE_C__
	const char *__unsafe_indexable p = name;
#endif

	len = 0;
	goto inside;

	do {
		HASH_MIX(x, y, a);
		len += sizeof(unsigned long);
inside:
#ifdef __SAFE_C__
		a = load_unaligned_zeropad(__unsafe_forge_single(const void *, p + len));
#else
		a = load_unaligned_zeropad(name+len);
#endif
	} while (!has_zero(a, &adata, &constants));

	adata = prep_zero_mask(a, adata, &constants);
	mask = create_zero_mask(adata);
	x ^= a & zero_bytemask(mask);

	return hashlen_create(fold_hash(x, y), len + find_zero(mask));
}
EXPORT_SYMBOL(hashlen_string);

__unsafe static __always_inline unsigned long
namei_load_unaligned_zeropad_at(const char *p, unsigned long off)
{
	const char *__unsafe_indexable q = __unsafe_forge_single(const char *, p);

	return load_unaligned_zeropad(__unsafe_forge_single(const void *, q + off));
}

/*
 * hash_name - Calculate the length and hash of the path component
 * @nd: the path resolution state
 * @name: the pathname to read the component from
 * @lastword: if the component fits in a single word, LAST_WORD_IS_DOT,
 * LAST_WORD_IS_DOTDOT, or some other value depending on whether the
 * component is '.', '..', or something else. Otherwise, @lastword is 0.
 *
 * Returns: a pointer to the terminating '/' or NUL character in @name.
 */
static inline const char *hash_name(const char *name,
				    struct nameidata *nd,
				    unsigned long *lastword)
{
	unsigned long a, b, x, y = namei_nd_salt(nd);
	unsigned long adata, bdata, mask, len;
	const struct word_at_a_time constants = WORD_AT_A_TIME_CONSTANTS;

	/*
	 * The first iteration is special, because it can result in
	 * '.' and '..' and has no mixing other than the final fold.
	 */
	a = namei_load_unaligned_zeropad_at(name, 0);
	b = a ^ REPEAT_BYTE('/');
	if (has_zero(a, &adata, &constants) | has_zero(b, &bdata, &constants)) {
		adata = prep_zero_mask(a, adata, &constants);
		bdata = prep_zero_mask(b, bdata, &constants);
		mask = create_zero_mask(adata | bdata);
		a &= zero_bytemask(mask);
		*lastword = a;
		len = find_zero(mask);
		nd->last.hash = fold_hash(a, y);
		nd->last.len = len;
		return namei_cstr_advance(name, len);
	}

	len = 0;
	x = 0;
	do {
		HASH_MIX(x, y, a);
		len += sizeof(unsigned long);
		a = namei_load_unaligned_zeropad_at(name, len);
		b = a ^ REPEAT_BYTE('/');
	} while (!(has_zero(a, &adata, &constants) | has_zero(b, &bdata, &constants)));

	adata = prep_zero_mask(a, adata, &constants);
	bdata = prep_zero_mask(b, bdata, &constants);
	mask = create_zero_mask(adata | bdata);
	a &= zero_bytemask(mask);
	x ^= a;
	len += find_zero(mask);
	*lastword = 0;		// Multi-word components cannot be DOT or DOTDOT

	nd->last.hash = fold_hash(x, y);
	nd->last.len = len;
	return namei_cstr_advance(name, len);
}

/*
 * Note that the 'last' word is always zero-masked, but
 * was loaded as a possibly big-endian word.
 */
#ifdef __BIG_ENDIAN
  #define LAST_WORD_IS_DOT	(0x2eul << (BITS_PER_LONG-8))
  #define LAST_WORD_IS_DOTDOT	(0x2e2eul << (BITS_PER_LONG-16))
#endif

#else	/* !CONFIG_DCACHE_WORD_ACCESS: Slow, byte-at-a-time version */

/* Return the hash of a string of known length */
unsigned int full_name_hash(const void *salt, const char *name, unsigned int len)
{
	unsigned long hash = init_name_hash(salt);
#ifdef __SAFE_C__
	__unsafe {
		const char *__unsafe_indexable p = name;
		while (len--)
			hash = partial_name_hash((unsigned char)*p++, hash);
	}
#else
	while (len--)
		hash = partial_name_hash((unsigned char)*name++, hash);
#endif
	return end_name_hash(hash);
}
EXPORT_SYMBOL(full_name_hash);

/* Return the "hash_len" (hash and length) of a null-terminated string */
u64 hashlen_string(const void *salt, const char *name)
{
	unsigned long hash = init_name_hash(salt);
	unsigned long len = 0, c;
#ifdef __SAFE_C__
	const char *__unsafe_indexable p = name;

	__unsafe {
		c = (unsigned char)*p;
		while (c) {
			len++;
			hash = partial_name_hash(c, hash);
			c = (unsigned char)p[len];
		}
	}
#else
	c = (unsigned char)*name;
	while (c) {
		len++;
		hash = partial_name_hash(c, hash);
		c = (unsigned char)name[len];
	}
#endif
	return hashlen_create(end_name_hash(hash), len);
}
EXPORT_SYMBOL(hashlen_string);

/*
 * We know there's a real path component here of at least
 * one character.
 */
__unsafe static inline const char *hash_name(const char *name, struct nameidata *nd, unsigned long *lastword)
{
	unsigned long hash = init_name_hash(namei_path_dentry(&nd->path));
	unsigned long len = 0, c, last = 0;

	c = (unsigned char)*name;
	do {
		last = (last << 8) + c;
		len++;
		hash = partial_name_hash(c, hash);
		c = (unsigned char)name[len];
	} while (c && c != '/');

	// This is reliable for DOT or DOTDOT, since the component
	// cannot contain NUL characters - top bits being zero means
	// we cannot have had any other pathnames.
	*lastword = last;
	nd->last.hash = end_name_hash(hash);
	nd->last.len = len;
	return namei_cstr_advance(name, len);
}

#endif

#ifndef LAST_WORD_IS_DOT
  #define LAST_WORD_IS_DOT	0x2e
  #define LAST_WORD_IS_DOTDOT	0x2e2e
#endif

/*
 * Name resolution.
 * This is the basic name resolution function, turning a pathname into
 * the final dentry. We expect 'base' to be positive and a directory.
 *
 * Returns 0 and nd will have valid dentry and mnt on success.
 * Returns error and drops reference to input namei data on failure.
 */
static int link_path_walk(const char *name, struct nameidata *nd)
{
	int depth = 0; // depth <= nd->depth
	int err;

	nd->last_type = LAST_ROOT;
	nd->flags |= LOOKUP_PARENT;
	if (namei_str_is_err(name))
		return namei_str_ptr_err(name);
	if (*name == '/') {
		do {
			name++;
		} while (unlikely(*name == '/'));
	}
	if (unlikely(!*name)) {
		nd->dir_mode = 0; // short-circuit the 'hardening' idiocy
		return 0;
	}

	/* At this point we know we have a real path component. */
	for(;;) {
		const struct mnt_idmap *idmap;
		struct vfsmount *__safec_nullable mnt = namei_path_mnt(&nd->path);
		const char *__safec_nullable __null_terminated link;
		unsigned long lastword;

		if (unlikely(!mnt))
			return -ENOENT;
		idmap = namei_mnt_idmap(mnt);
		err = may_lookup(idmap, nd);
		if (unlikely(err))
			return err;

		namei_nd_set_last_name(nd, name);
		name = hash_name(name, nd, &lastword);

		switch(lastword) {
		case LAST_WORD_IS_DOTDOT:
			nd->last_type = LAST_DOTDOT;
			nd->state |= ND_JUMPED;
			break;

		case LAST_WORD_IS_DOT:
			nd->last_type = LAST_DOT;
			break;

		default: {
			struct dentry *__safec_nullable parent = namei_path_dentry(&nd->path);

			nd->last_type = LAST_NORM;
			nd->state &= ~ND_JUMPED;

			if (unlikely(!parent))
				return -ENOENT;
			if (unlikely(parent->d_flags & DCACHE_OP_HASH)) {
				const struct dentry_operations *__safec_nullable d_op =
					namei_d_op(parent);
				if (d_op && d_op->d_hash) {
					err = d_op->d_hash(parent, &nd->last);
					if (err < 0)
						return err;
				}
			}
		}
		}

		if (!*name)
			goto OK;
		/*
		 * If it wasn't NUL, we know it was '/'. Skip that
		 * slash, and continue until no more slashes.
		 */
		do {
			name++;
		} while (unlikely(*name == '/'));
		if (unlikely(!*name)) {
OK:
			/* pathname or trailing symlink, done */
			if (likely(!depth)) {
				struct inode *inode = namei_nd_inode(nd);
				nd->dir_vfsuid = namei_i_uid_into_vfsuid(idmap, inode);
				nd->dir_mode = inode->i_mode;
				nd->flags &= ~LOOKUP_PARENT;
				return 0;
			}
			/* last component of nested symlink */
			name = namei_nd_stack_get_name(nd, --depth);
			link = walk_component(nd, 0);
		} else {
			/* not the last component */
			link = walk_component(nd, WALK_MORE);
		}
		if (unlikely(link)) {
			if (namei_str_is_err(link))
				return namei_str_ptr_err(link);
			/* a symlink to follow */
			namei_nd_stack_set_name(nd, depth++, name);
			name = link;
			continue;
		}
		{
			struct dentry *__safec_nullable dentry = namei_path_dentry(&nd->path);

			if (unlikely(!dentry))
				return -ENOENT;
			if (unlikely(!namei_d_can_lookup(dentry))) {
				if (nd->flags & LOOKUP_RCU) {
					if (!try_to_unlazy(nd))
						return -ECHILD;
				}
				return -ENOTDIR;
			}
		}
	}
}

/* must be paired with terminate_walk() */
static const char *path_init(struct nameidata *nd, unsigned flags)
{
	int error;
	const char *__null_terminated s = namei_nd_pathname(nd);

	/* LOOKUP_CACHED requires RCU, ask caller to retry */
	if (unlikely((flags & (LOOKUP_RCU | LOOKUP_CACHED)) == LOOKUP_CACHED))
		return namei_str_err(-EAGAIN);

	if (unlikely(!*s))
		flags &= ~LOOKUP_RCU;
	if (flags & LOOKUP_RCU)
		rcu_read_lock();
	else
		nd->seq = nd->next_seq = 0;

	nd->flags = flags;
	nd->state |= ND_JUMPED;

	nd->m_seq = __read_seqcount_begin(&mount_lock.seqcount);
	nd->r_seq = __read_seqcount_begin(&rename_lock.seqcount);
	smp_rmb();

	if (unlikely(nd->state & ND_ROOT_PRESET)) {
		struct dentry *__safec_nullable root = namei_path_dentry(&nd->root);
		unsigned seq;

		if (unlikely(!root))
			return namei_str_err(-ENOENT);
		if (*s && unlikely(!namei_d_can_lookup(root)))
			return namei_str_err(-ENOTDIR);
		seq = (flags & LOOKUP_RCU) ? read_seqcount_begin(&root->d_seq) : 0;
		namei_path_set(&nd->path, &nd->root);
		namei_nd_sync_inode(nd);
		if (flags & LOOKUP_RCU) {
			nd->seq = seq;
			nd->root_seq = nd->seq;
		} else {
			path_get(&nd->path);
		}
		return namei_nd_pathname(nd);
	}

	namei_nd_clear_root_mnt(nd);

	/* Absolute pathname -- fetch the root (LOOKUP_IN_ROOT uses nd->dfd). */
	if (*s == '/' && likely(!(flags & LOOKUP_IN_ROOT))) {
		error = nd_jump_root(nd);
		if (unlikely(error))
			return namei_str_err(error);
		return s;
	}

	/* Relative pathname -- get the starting-point it is relative to. */
	if (nd->dfd == AT_FDCWD) {
		if (flags & LOOKUP_RCU) {
			struct fs_struct *fs = namei_current_fs();
			bool has_dentry;
			unsigned seq;

			do {
				struct dentry *__safec_nullable dentry;

				seq = read_seqbegin(&fs->seq);
				namei_nd_set_fs_pwd(nd, fs);
				dentry = namei_path_dentry(&nd->path);
				has_dentry = (dentry != NULL);
				if (dentry) {
					nd->seq = __read_seqcount_begin(&dentry->d_seq);
					namei_nd_sync_inode_rcu(nd);
				}
			} while (read_seqretry(&fs->seq, seq));
			if (unlikely(!has_dentry))
				return namei_str_err(-ENOENT);
		} else {
			struct dentry *__safec_nullable dentry;

			get_fs_pwd(namei_current_fs(), &nd->path);
			dentry = namei_path_dentry(&nd->path);
			if (unlikely(!dentry))
				return namei_str_err(-ENOENT);
			namei_nd_sync_inode(nd);
		}
	} else {
		/* Caller must check execute permissions on the starting path component */
		struct fd f = fdget_raw(nd->dfd);
		struct file *file;
		struct dentry *__safec_nullable dentry;

		if (fd_empty(f))
			return namei_str_err(-EBADF);

		file = namei_fd_file(f);
		if (flags & LOOKUP_LINKAT_EMPTY) {
			if (!namei_linkat_empty_cred_ok(file)) {
				fdput(f);
				return namei_str_err(-ENOENT);
			}
		}

		dentry = namei_file_dentry(file);
		if (unlikely(!dentry)) {
			fdput(f);
			return namei_str_err(-ENOENT);
		}

		if (*s && unlikely(!namei_d_can_lookup(dentry))) {
			fdput(f);
			return namei_str_err(-ENOTDIR);
		}

		namei_path_set(&nd->path, namei_file_f_path(file));
		if (flags & LOOKUP_RCU) {
			namei_nd_sync_inode_rcu(nd);
			nd->seq = read_seqcount_begin(&dentry->d_seq);
		} else {
			path_get(&nd->path);
			namei_nd_sync_inode(nd);
		}
		fdput(f);
	}

	/* For scoped-lookups we need to set the root to the dirfd as well. */
	if (unlikely(flags & LOOKUP_IS_SCOPED)) {
		namei_path_set(&nd->root, &nd->path);
		if (flags & LOOKUP_RCU) {
			nd->root_seq = nd->seq;
		} else {
			path_get(&nd->root);
			nd->state |= ND_ROOT_GRABBED;
		}
	}
	return s;
}

static inline const char *__safec_nullable lookup_last(struct nameidata *nd)
{
	if (nd->last_type == LAST_NORM && qstr_has_trailing_char(&nd->last))
		nd->flags |= LOOKUP_FOLLOW | LOOKUP_DIRECTORY;

	return walk_component(nd, WALK_TRAILING);
}

__unsafe static int handle_lookup_down(struct nameidata *nd)
{
	struct dentry *__safec_nullable dentry = namei_path_dentry(&nd->path);

	if (unlikely(!dentry))
		return -ENOENT;
	if (!(nd->flags & LOOKUP_RCU))
		namei_dget(dentry);
	nd->next_seq = nd->seq;
	return namei_str_ptr_err(step_into(nd, WALK_NOFOLLOW, dentry));
}

__unsafe static __always_inline int namei_path_lookupat_walk(struct nameidata *nd)
{
	const char *__null_terminated cur = namei_nd_pathname(nd);
	int err;

	for (;;) {
		const char *__safec_nullable __null_terminated next;

		err = link_path_walk(cur, nd);
		if (err)
			break;
		next = lookup_last(nd);
		if (!next)
			break;
		cur = next;
	}
	return err;
}

/* Returns 0 and nd will be valid on success; Returns error, otherwise. */
static int path_lookupat(struct nameidata *nd, unsigned flags, struct path *path)
{
	const char *__null_terminated s = path_init(nd, flags);
	int err;

	if (namei_str_is_err(s)) {
		err = namei_str_ptr_err(s);
	} else {
		if (unlikely(flags & LOOKUP_DOWN))
			err = handle_lookup_down(nd);
		else
			err = 0;
		if (likely(err >= 0))
			err = namei_path_lookupat_walk(nd);
	}
	if (!err && unlikely(nd->flags & LOOKUP_MOUNTPOINT)) {
		err = handle_lookup_down(nd);
		nd->state &= ~ND_JUMPED; // no d_weak_revalidate(), please...
	}
	if (!err)
		err = complete_walk(nd);

	if (!err && nd->flags & LOOKUP_DIRECTORY) {
		struct dentry *__safec_nullable dentry = namei_path_dentry(&nd->path);

		if (unlikely(!dentry))
			err = -ENOENT;
		else if (!namei_d_can_lookup(dentry))
			err = -ENOTDIR;
	}
	if (!err) {
		namei_path_set(path, &nd->path);
		namei_path_clear(&nd->path);
	}
	terminate_walk(nd);
	return err;
}

int filename_lookup(int dfd, struct filename *__safec_nullable name, unsigned flags,
		    struct path *path, const struct path *__safec_nullable root)
{
	int retval;
	struct nameidata nd;
	if (namei_filename_is_err(name))
		return namei_filename_ptr_err(name);
	set_nameidata(&nd, dfd, name, root);
	retval = path_lookupat(&nd, flags | LOOKUP_RCU, path);
	if (unlikely(retval == -ECHILD))
		retval = path_lookupat(&nd, flags, path);
	if (unlikely(retval == -ESTALE))
		retval = path_lookupat(&nd, flags | LOOKUP_REVAL, path);

	if (likely(!retval)) {
		struct dentry *__safec_nullable dentry = namei_path_dentry(path);

		if (unlikely(!dentry)) {
			path_put(path);
			retval = -ENOENT;
		} else {
			__unsafe {
				audit_inode(name, dentry,
					    flags & LOOKUP_MOUNTPOINT ? AUDIT_INODE_NOEVAL : 0);
			}
		}
	}
	restore_nameidata();
	return retval;
}

__unsafe static __always_inline int
namei_path_parentat_walk(struct nameidata *nd, unsigned flags)
{
	const char *__null_terminated s = path_init(nd, flags);

	return link_path_walk(s, nd);
}

/* Returns 0 and nd will be valid on success; Returns error, otherwise. */
static int path_parentat(struct nameidata *nd, unsigned flags,
				struct path *parent)
{
	int err = namei_path_parentat_walk(nd, flags);
	if (!err)
		err = complete_walk(nd);
	if (!err) {
		namei_path_set(parent, &nd->path);
		namei_path_clear(&nd->path);
	}
	terminate_walk(nd);
	return err;
}

/* Note: this does not consume "name" */
static int __filename_parentat(int dfd, struct filename *name,
			       unsigned int flags, struct path *parent,
			       struct qstr *last, enum last_type *type,
			       const struct path *__safec_nullable root)
{
	int retval;
	struct nameidata nd;

	if (namei_filename_is_err(name))
		return namei_filename_ptr_err(name);
	set_nameidata(&nd, dfd, name, root);
	retval = path_parentat(&nd, flags | LOOKUP_RCU, parent);
	if (unlikely(retval == -ECHILD))
		retval = path_parentat(&nd, flags, parent);
	if (unlikely(retval == -ESTALE))
		retval = path_parentat(&nd, flags | LOOKUP_REVAL, parent);
	if (likely(!retval)) {
		struct dentry *__safec_nullable dentry = namei_path_dentry(parent);

		if (unlikely(!dentry)) {
			path_put(parent);
			retval = -ENOENT;
		} else {
			*last = nd.last;
			*type = nd.last_type;
			audit_inode(name, dentry, AUDIT_INODE_PARENT);
		}
	}
	restore_nameidata();
	return retval;
}

static int filename_parentat(int dfd, struct filename *name,
			     unsigned int flags, struct path *parent,
			     struct qstr *last, enum last_type *type)
{
	return __filename_parentat(dfd, name, flags, parent, last, type, NULL);
}

__unsafe static __always_inline int
namei_filename_parentat_c(int dfd, const struct filename *__safec_nullable name,
			  unsigned int flags, struct path *parent,
			  struct qstr *last, enum last_type *type)
{
	return filename_parentat(dfd, (struct filename *)name, flags, parent,
				 last, type);
}

static struct dentry *__start_dirop(struct dentry *parent, struct qstr *name,
				    unsigned int lookup_flags,
				    unsigned int state)
{
	struct dentry *dentry;
	struct inode *dir = namei_d_inode(parent);

	if (state == TASK_KILLABLE) {
		int ret = namei_inode_rwsem_down_write_killable_nested(dir,
								       I_MUTEX_PARENT);
		if (ret)
			return namei_dentry_err(ret);
	} else {
		namei_inode_lock_nested(dir, I_MUTEX_PARENT);
	}
	dentry = lookup_one_qstr_excl(name, parent, lookup_flags);
	if (namei_dentry_is_err(dentry)) {
		namei_inode_unlock(namei_d_inode(parent));
		return namei_dentry_err(namei_dentry_ptr_err(dentry));
	}
	return namei_dentry_static(dentry);
}

/**
 * start_dirop - begin a create or remove dirop, performing locking and lookup
 * @parent:       the dentry of the parent in which the operation will occur
 * @name:         a qstr holding the name within that parent
 * @lookup_flags: intent and other lookup flags.
 *
 * The lookup is performed and necessary locks are taken so that, on success,
 * the returned dentry can be operated on safely.
 * The qstr must already have the hash value calculated.
 *
 * Returns: a locked dentry, or an error.
 *
 */
struct dentry *start_dirop(struct dentry *parent, struct qstr *name,
			   unsigned int lookup_flags)
{
	return __start_dirop(parent, name, lookup_flags, TASK_NORMAL);
}

/**
 * end_dirop - signal completion of a dirop
 * @de: the dentry which was returned by start_dirop or similar.
 *
 * If the @de is an error, nothing happens. Otherwise any lock taken to
 * protect the dentry is dropped and the dentry itself is released (dput()).
 */
void end_dirop(struct dentry *de)
{
	if (!namei_dentry_is_err(de)) {
		namei_inode_unlock(namei_d_inode(namei_d_parent(de)));
		dput(de);
	}
}
EXPORT_SYMBOL(end_dirop);

/* does lookup, returns the object with parent locked */
struct dentry *start_removing_path(const char *name, struct path *path)
{
	struct filename *filename;
	struct path parent_path = {};
	struct vfsmount *__safec_nullable mnt;
	struct dentry *__safec_nullable parent;
	struct dentry *__single d;
	struct qstr last;
	enum last_type type;
	int error;

	filename = getname_kernel(name);
	error = namei_filename_parentat_c(AT_FDCWD, filename, 0, &parent_path, &last,
			&type);
	namei_putname_c(filename);
	if (error)
		return namei_dentry_err(error);
	if (unlikely(type != LAST_NORM)) {
		path_put(&parent_path);
		return namei_dentry_err(-EINVAL);
	}
	mnt = namei_path_mnt(&parent_path);
	parent = namei_path_dentry(&parent_path);
	if (unlikely(!mnt)) {
		path_put(&parent_path);
		return namei_dentry_err(-ENOENT);
	}
	if (unlikely(!parent)) {
		path_put(&parent_path);
		return namei_dentry_err(-ENOENT);
	}
	/* don't fail immediately if it's r/o, at least try to report other errors */
	error = mnt_want_write(mnt);
	parent = namei_path_dentry(&parent_path);
	if (unlikely(!parent)) {
		if (!error)
			mnt_drop_write(mnt);
		path_put(&parent_path);
		return namei_dentry_err(-ENOENT);
	}
	d = start_dirop(parent, &last, 0);
	if (namei_dentry_is_err(d)) {
		int err = namei_dentry_ptr_err(d);

		d = namei_dentry_err(err);
		goto drop;
	}
	if (error)
		goto fail;
	namei_path_set(path, &parent_path);
	return namei_dentry_static(d);

fail:
	end_dirop(d);
	d = namei_dentry_err(error);
drop:
	if (!error) {
		mnt = namei_path_mnt(&parent_path);
		if (likely(mnt))
			mnt_drop_write(mnt);
	}
	path_put(&parent_path);
	return d;
}

/**
 * kern_path_parent: lookup path returning parent and target
 * @name: path name
 * @path: path to store parent in
 *
 * The path @name should end with a normal component, not "." or ".." or "/".
 * A lookup is performed and if successful the parent information
 * is store in @parent and the dentry is returned.
 *
 * The dentry maybe negative, the parent will be positive.
 *
 * Returns:  dentry or error.
 */
struct dentry *kern_path_parent(const char *name, struct path *path)
{
	struct path parent_path = {};
	struct filename *filename;
	struct dentry *__safec_nullable parent;
	struct dentry *d;
	struct qstr last;
	enum last_type type;
	int error;

	filename = getname_kernel(name);
	error = namei_filename_parentat_c(AT_FDCWD, filename, 0, &parent_path, &last, &type);
	namei_putname_c(filename);
	if (error)
		return namei_dentry_err(error);
	if (unlikely(type != LAST_NORM)) {
		path_put(&parent_path);
		return namei_dentry_err(-EINVAL);
	}

	parent = namei_path_dentry(&parent_path);
	if (unlikely(!parent)) {
		path_put(&parent_path);
		return namei_dentry_err(-ENOENT);
	}
	d = lookup_noperm_unlocked(&last, parent);
	if (namei_dentry_is_err(d)) {
		int err = namei_dentry_ptr_err(d);

		path_put(&parent_path);
		return namei_dentry_err(err);
	}
	namei_path_set(path, &parent_path);
	return namei_dentry_static(d);
}

int kern_path(const char *name, unsigned int flags, struct path *path)
{
	struct filename *filename = getname_kernel(name);
	int err = namei_filename_lookup_c(AT_FDCWD, filename, flags, path, NULL);

	namei_putname_c(filename);
	return err;
}
EXPORT_SYMBOL(kern_path);

/**
 * vfs_path_parent_lookup - lookup a parent path relative to a dentry-vfsmount pair
 * @filename: filename structure
 * @flags: lookup flags
 * @parent: pointer to struct path to fill
 * @last: last component
 * @root: pointer to struct path of the base directory
 */
int vfs_path_parent_lookup(struct filename *filename, unsigned int flags,
			   struct path *parent, struct qstr *last,
			   const struct path *root)
{
	enum last_type type;
	int err =  __filename_parentat(AT_FDCWD, filename, flags, parent, last,
				       &type, root);
	if (err)
		return err;
	if (unlikely(type != LAST_NORM)) {
		path_put(parent);
		return -EINVAL;
	}
	return 0;
}
EXPORT_SYMBOL(vfs_path_parent_lookup);

/**
 * vfs_path_lookup - lookup a file path relative to a dentry-vfsmount pair
 * @dentry:  pointer to dentry of the base directory
 * @mnt: pointer to vfs mount of the base directory
 * @name: pointer to file name
 * @flags: lookup flags
 * @path: pointer to struct path to fill
 */
int vfs_path_lookup(struct dentry *dentry, struct vfsmount *mnt,
		    const char *name, unsigned int flags,
		    struct path *path)
{
	struct filename *filename = getname_kernel(name);
	struct path root = {};
	int err;

	namei_path_init(&root, mnt, dentry);
	/* the first argument of filename_lookup() is ignored with root */
	err = namei_filename_lookup_c(AT_FDCWD, filename, flags, path, &root);
	namei_putname_c(filename);
	return err;
}
EXPORT_SYMBOL(vfs_path_lookup);

int lookup_noperm_common(struct qstr *qname, struct dentry *base)
{
	int err = namei_lookup_noperm_hash_and_check(qname, base);

	if (err)
		return err;
	/*
	 * See if the low-level filesystem might want
	 * to use its own hash..
	 */
	if (base->d_flags & DCACHE_OP_HASH) {
		const struct dentry_operations *__safec_nullable d_op = namei_d_op(base);
		if (d_op && d_op->d_hash) {
			int err = d_op->d_hash(base, qname);
			if (err < 0)
				return err;
		}
	}
	return 0;
}

static int lookup_one_common(const struct mnt_idmap *idmap,
			     struct qstr *qname, struct dentry *base)
{
	int err;
	err = lookup_noperm_common(qname, base);
	if (err < 0)
		return err;
	return inode_permission(idmap, namei_d_inode(base), MAY_EXEC);
}

__unsafe static __always_inline int
namei_lookup_one_common_c(const struct mnt_idmap *idmap, struct qstr *name,
			  const struct dentry *base)
{
	return lookup_one_common(idmap, name, (struct dentry *)base);
}

/**
 * try_lookup_noperm - filesystem helper to lookup single pathname component
 * @name:	qstr storing pathname component to lookup
 * @base:	base directory to lookup from
 *
 * Look up a dentry by name in the dcache, returning NULL if it does not
 * currently exist or an error if there is a problem with the name.
 * The function does not try to create a dentry and if one
 * is found it doesn't try to revalidate it.
 *
 * Note that this routine is purely a helper for filesystem usage and should
 * not be called by generic code.  It does no permission checking.
 *
 * No locks need be held - only a counted reference to @base is needed.
 *
 * Returns:
 *   - ref-counted dentry on success, or
 *   - %NULL if name could not be found, or
 *   - ERR_PTR(-EACCES) if name is dot or dotdot or contains a slash or nul, or
 *   - ERR_PTR() if fs provide ->d_hash, and this returned an error.
 */
struct dentry *try_lookup_noperm(struct qstr *name, struct dentry *base)
{
	int err;

	err = lookup_noperm_common(name, base);
	if (err)
		return namei_dentry_err(err);

	return namei_dentry_static(d_lookup(base, name));
}
EXPORT_SYMBOL(try_lookup_noperm);

/**
 * lookup_noperm - filesystem helper to lookup single pathname component
 * @name:	qstr storing pathname component to lookup
 * @base:	base directory to lookup from
 *
 * Note that this routine is purely a helper for filesystem usage and should
 * not be called by generic code.  It does no permission checking.
 *
 * The caller must hold base->i_rwsem.
 */
struct dentry *lookup_noperm(struct qstr *name, struct dentry *base)
{
	struct dentry *dentry;
	int err;

	WARN_ON_ONCE(!namei_inode_is_locked(namei_d_inode(base)));

	err = lookup_noperm_common(name, base);
	if (err)
		return namei_dentry_err(err);

	dentry = lookup_dcache(name, base, 0);
	return namei_dentry_static(dentry ? dentry : __lookup_slow(name, base, 0));
}
EXPORT_SYMBOL(lookup_noperm);

/**
 * lookup_one - lookup single pathname component
 * @idmap:	idmap of the mount the lookup is performed from
 * @name:	qstr holding pathname component to lookup
 * @base:	base directory to lookup from
 *
 * This can be used for in-kernel filesystem clients such as file servers.
 *
 * The caller must hold base->i_rwsem.
 */
struct dentry *lookup_one(const struct mnt_idmap *idmap, struct qstr *name,
			  struct dentry *base)
{
	struct dentry *dentry;
	int err;

	WARN_ON_ONCE(!namei_inode_is_locked(namei_d_inode(base)));

	err = lookup_one_common(idmap, name, base);
	if (err)
		return namei_dentry_err(err);

	dentry = lookup_dcache(name, base, 0);
	return namei_dentry_static(dentry ? dentry : __lookup_slow(name, base, 0));
}
EXPORT_SYMBOL(lookup_one);

/**
 * lookup_one_unlocked - lookup single pathname component
 * @idmap:	idmap of the mount the lookup is performed from
 * @name:	qstr holding pathname component to lookup
 * @base:	base directory to lookup from
 *
 * This can be used for in-kernel filesystem clients such as file servers.
 *
 * Unlike lookup_one, it should be called without the parent
 * i_rwsem held, and will take the i_rwsem itself if necessary.
 *
 * Returns: - A dentry, possibly negative, or
 *	    - same errors as try_lookup_noperm() or
 *	    - ERR_PTR(-ENOENT) if parent has been removed, or
 *	    - ERR_PTR(-EACCES) if parent directory is not searchable.
 */
struct dentry *lookup_one_unlocked(const struct mnt_idmap *idmap, struct qstr *name,
				   struct dentry *base)
{
	int err;
	struct dentry *ret;

	err = lookup_one_common(idmap, name, base);
	if (err)
		return namei_dentry_err(err);

	ret = lookup_dcache(name, base, 0);
	if (!ret)
		ret = lookup_slow(name, base, 0);
	return namei_dentry_static(ret);
}
EXPORT_SYMBOL(lookup_one_unlocked);

/**
 * lookup_one_positive_killable - lookup single pathname component
 * @idmap:	idmap of the mount the lookup is performed from
 * @name:	qstr holding pathname component to lookup
 * @base:	base directory to lookup from
 *
 * This helper will yield ERR_PTR(-ENOENT) on negatives. The helper returns
 * known positive or ERR_PTR(). This is what most of the users want.
 *
 * Note that pinned negative with unlocked parent _can_ become positive at any
 * time, so callers of lookup_one_unlocked() need to be very careful; pinned
 * positives have >d_inode stable, so this one avoids such problems.
 *
 * This can be used for in-kernel filesystem clients such as file servers.
 *
 * It should be called without the parent i_rwsem held, and will take
 * the i_rwsem itself if necessary.  If a fatal signal is pending or
 * delivered, it will return %-EINTR if the lock is needed.
 *
 * Returns: A positive dentry, or
 *	   - same errors as lookup_one_unlocked() or
 *	   - ERR_PTR(-EINTR) if a fatal signal is pending.
 */
struct dentry *lookup_one_positive_killable(const struct mnt_idmap *idmap,
					    struct qstr *name,
					    struct dentry *base)
{
	int err;
	struct dentry *__single ret;

	err = lookup_one_common(idmap, name, base);
	if (err)
		return namei_dentry_err(err);

	ret = lookup_dcache(name, base, 0);
	if (!ret)
		ret = lookup_slow_killable(name, base, 0);
	if (!namei_dentry_is_err(ret) && d_flags_negative(smp_load_acquire(&ret->d_flags))) {
		namei_dput_c(ret);
		ret = namei_dentry_err(-ENOENT);
	}
	return namei_dentry_static(ret);
}
EXPORT_SYMBOL(lookup_one_positive_killable);

/**
 * lookup_one_positive_unlocked - lookup single pathname component
 * @idmap:	idmap of the mount the lookup is performed from
 * @name:	qstr holding pathname component to lookup
 * @base:	base directory to lookup from
 *
 * This helper will yield ERR_PTR(-ENOENT) on negatives. The helper returns
 * known positive or ERR_PTR(). This is what most of the users want.
 *
 * Note that pinned negative with unlocked parent _can_ become positive at any
 * time, so callers of lookup_one_unlocked() need to be very careful; pinned
 * positives have >d_inode stable, so this one avoids such problems.
 *
 * This can be used for in-kernel filesystem clients such as file servers.
 *
 * The helper should be called without i_rwsem held.
 *
 * Returns: A positive dentry, or
 *	   - ERR_PTR(-ENOENT) if the name could not be found, or
 *	   - same errors as lookup_one_unlocked().
 */
struct dentry *lookup_one_positive_unlocked(const struct mnt_idmap *idmap,
					    struct qstr *name,
					    struct dentry *base)
{
	struct dentry *__single ret = lookup_one_unlocked(idmap, name, base);

	if (!namei_dentry_is_err(ret) && d_flags_negative(smp_load_acquire(&ret->d_flags))) {
		namei_dput_c(ret);
		ret = namei_dentry_err(-ENOENT);
	}
	return namei_dentry_static(ret);
}
EXPORT_SYMBOL(lookup_one_positive_unlocked);

/**
 * lookup_noperm_unlocked - filesystem helper to lookup single pathname component
 * @name:	pathname component to lookup
 * @base:	base directory to lookup from
 *
 * Note that this routine is purely a helper for filesystem usage and should
 * not be called by generic code. It does no permission checking.
 *
 * Unlike lookup_noperm(), it should be called without the parent
 * i_rwsem held, and will take the i_rwsem itself if necessary.
 *
 * Unlike try_lookup_noperm() it *does* revalidate the dentry if it already
 * existed.
 *
 * Returns: A dentry, possibly negative, or
 *	   - ERR_PTR(-ENOENT) if parent has been removed, or
 *	   - same errors as try_lookup_noperm()
 */
struct dentry *lookup_noperm_unlocked(struct qstr *name, struct dentry *base)
{
	struct dentry *ret;
	int err;

	err = lookup_noperm_common(name, base);
	if (err)
		return namei_dentry_err(err);

	ret = lookup_dcache(name, base, 0);
	if (!ret)
		ret = lookup_slow(name, base, 0);
	return namei_dentry_static(ret);
}
EXPORT_SYMBOL(lookup_noperm_unlocked);

/*
 * Like lookup_noperm_unlocked(), except that it yields ERR_PTR(-ENOENT)
 * on negatives.  Returns known positive or ERR_PTR(); that's what
 * most of the users want.  Note that pinned negative with unlocked parent
 * _can_ become positive at any time, so callers of lookup_noperm_unlocked()
 * need to be very careful; pinned positives have ->d_inode stable, so
 * this one avoids such problems.
 *
 * Returns: A positive dentry, or
 *	   - ERR_PTR(-ENOENT) if name cannot be found or parent has been removed, or
 *	   - same errors as try_lookup_noperm()
 */
struct dentry *lookup_noperm_positive_unlocked(struct qstr *name,
					       struct dentry *base)
{
	struct dentry *__single ret;

	ret = lookup_noperm_unlocked(name, base);
	if (!namei_dentry_is_err(ret) && d_flags_negative(smp_load_acquire(&ret->d_flags))) {
		namei_dput_c(ret);
		ret = namei_dentry_err(-ENOENT);
	}
	return namei_dentry_static(ret);
}
EXPORT_SYMBOL(lookup_noperm_positive_unlocked);

/**
 * start_creating - prepare to access or create a given name with permission checking
 * @idmap:  idmap of the mount
 * @parent: directory in which to prepare to create the name
 * @name:   the name to be created
 *
 * Locks are taken and a lookup is performed prior to creating
 * an object in a directory.  Permission checking (MAY_EXEC) is performed
 * against @idmap.
 *
 * If the name already exists, a positive dentry is returned, so
 * behaviour is similar to O_CREAT without O_EXCL, which doesn't fail
 * with -EEXIST.
 *
 * Returns: a negative or positive dentry, or an error.
 */
struct dentry *start_creating(const struct mnt_idmap *idmap, struct dentry *parent,
			      struct qstr *name)
{
	int err = lookup_one_common(idmap, name, parent);

	if (err)
		return namei_dentry_err(err);
	return namei_dentry_static(start_dirop(parent, name, LOOKUP_CREATE));
}
EXPORT_SYMBOL(start_creating);

/**
 * start_removing - prepare to remove a given name with permission checking
 * @idmap:  idmap of the mount
 * @parent: directory in which to find the name
 * @name:   the name to be removed
 *
 * Locks are taken and a lookup is performed prior to removing an object
 * from a directory.  Permission checking (MAY_EXEC) is performed
 * against @idmap.
 *
 * If the name doesn't exist, an error is returned.
 *
 * end_removing() should be called when removal is complete, or aborted.
 *
 * Returns: a positive dentry, or an error.
 */
struct dentry *start_removing(const struct mnt_idmap *idmap, struct dentry *parent,
			      struct qstr *name)
{
	int err = lookup_one_common(idmap, name, parent);

	if (err)
		return namei_dentry_err(err);
	return namei_dentry_static(start_dirop(parent, name, 0));
}
EXPORT_SYMBOL(start_removing);

/**
 * start_creating_killable - prepare to create a given name with permission checking
 * @idmap:  idmap of the mount
 * @parent: directory in which to prepare to create the name
 * @name:   the name to be created
 *
 * Locks are taken and a lookup is performed prior to creating
 * an object in a directory.  Permission checking (MAY_EXEC) is performed
 * against @idmap.
 *
 * If the name already exists, a positive dentry is returned.
 *
 * If a signal is received or was already pending, the function aborts
 * with -EINTR;
 *
 * Returns: a negative or positive dentry, or an error.
 */
struct dentry *start_creating_killable(const struct mnt_idmap *idmap,
				       struct dentry *parent,
				       struct qstr *name)
{
	int err = lookup_one_common(idmap, name, parent);

	if (err)
		return namei_dentry_err(err);
	return namei_dentry_static(__start_dirop(parent, name, LOOKUP_CREATE, TASK_KILLABLE));
}
EXPORT_SYMBOL(start_creating_killable);

/**
 * start_removing_killable - prepare to remove a given name with permission checking
 * @idmap:  idmap of the mount
 * @parent: directory in which to find the name
 * @name:   the name to be removed
 *
 * Locks are taken and a lookup is performed prior to removing
 * an object from a directory.  Permission checking (MAY_EXEC) is performed
 * against @idmap.
 *
 * If the name doesn't exist, an error is returned.
 *
 * end_removing() should be called when removal is complete, or aborted.
 *
 * If a signal is received or was already pending, the function aborts
 * with -EINTR;
 *
 * Returns: a positive dentry, or an error.
 */
struct dentry *start_removing_killable(const struct mnt_idmap *idmap,
				       struct dentry *parent,
				       struct qstr *name)
{
	int err = lookup_one_common(idmap, name, parent);

	if (err)
		return namei_dentry_err(err);
	return namei_dentry_static(__start_dirop(parent, name, 0, TASK_KILLABLE));
}
EXPORT_SYMBOL(start_removing_killable);

/**
 * start_creating_noperm - prepare to create a given name without permission checking
 * @parent: directory in which to prepare to create the name
 * @name:   the name to be created
 *
 * Locks are taken and a lookup is performed prior to creating
 * an object in a directory.
 *
 * If the name already exists, a positive dentry is returned.
 *
 * Returns: a negative or positive dentry, or an error.
 */
struct dentry *start_creating_noperm(struct dentry *parent,
				     struct qstr *name)
{
	int err = lookup_noperm_common(name, parent);

	if (err)
		return namei_dentry_err(err);
	return start_dirop(parent, name, LOOKUP_CREATE);
}
EXPORT_SYMBOL(start_creating_noperm);

/**
 * start_removing_noperm - prepare to remove a given name without permission checking
 * @parent: directory in which to find the name
 * @name:   the name to be removed
 *
 * Locks are taken and a lookup is performed prior to removing
 * an object from a directory.
 *
 * If the name doesn't exist, an error is returned.
 *
 * end_removing() should be called when removal is complete, or aborted.
 *
 * Returns: a positive dentry, or an error.
 */
struct dentry *start_removing_noperm(struct dentry *parent,
				     struct qstr *name)
{
	int err = lookup_noperm_common(name, parent);

	if (err)
		return namei_dentry_err(err);
	return start_dirop(parent, name, 0);
}
EXPORT_SYMBOL(start_removing_noperm);

/**
 * start_creating_dentry - prepare to access or create a given dentry
 * @parent: directory of dentry
 * @child:  the dentry to be prepared
 *
 * A lock is taken to protect the dentry against other dirops and
 * the validity of the dentry is checked: correct parent and still hashed.
 *
 * If the dentry is valid and negative a reference is taken and
 * returned.  If not an error is returned.
 *
 * end_creating() should be called when creation is complete, or aborted.
 *
 * Returns: the valid dentry, or an error.
 */
struct dentry *start_creating_dentry(struct dentry *parent,
				     struct dentry *child)
{
	struct inode *dir = namei_d_inode(parent);

	namei_inode_lock_nested(dir, I_MUTEX_PARENT);
	if (unlikely(IS_DEADDIR(dir) ||
		     namei_d_parent(child) != parent ||
		     namei_d_unhashed(child))) {
		namei_inode_unlock(dir);
		return namei_dentry_err(-EINVAL);
	}
	if (namei_d_is_positive(child)) {
		namei_inode_unlock(dir);
		return namei_dentry_err(-EEXIST);
	}
	return namei_dentry_static(namei_dget(child));
}
EXPORT_SYMBOL(start_creating_dentry);

/**
 * start_removing_dentry - prepare to remove a given dentry
 * @parent: directory from which dentry should be removed
 * @child:  the dentry to be removed
 *
 * A lock is taken to protect the dentry against other dirops and
 * the validity of the dentry is checked: correct parent and still hashed.
 *
 * If the dentry is valid and positive, a reference is taken and
 * returned.  If not an error is returned.
 *
 * end_removing() should be called when removal is complete, or aborted.
 *
 * Returns: the valid dentry, or an error.
 */
struct dentry *start_removing_dentry(struct dentry *parent,
				     struct dentry *child)
{
	struct inode *dir = namei_d_inode(parent);

	namei_inode_lock_nested(dir, I_MUTEX_PARENT);
	if (unlikely(IS_DEADDIR(dir) ||
		     namei_d_parent(child) != parent ||
		     namei_d_unhashed(child))) {
		namei_inode_unlock(dir);
		return namei_dentry_err(-EINVAL);
	}
	if (namei_d_is_negative(child)) {
		namei_inode_unlock(dir);
		return namei_dentry_err(-ENOENT);
	}
	return namei_dentry_static(namei_dget(child));
}
EXPORT_SYMBOL(start_removing_dentry);

#ifdef CONFIG_UNIX98_PTYS
int path_pts(struct path *path)
{
	/* Find something mounted on "pts" in the same directory as
	 * the input path.
	 */
	struct dentry *__safec_nullable dentry = namei_path_dentry(path);
	struct vfsmount *__safec_nullable mnt = namei_path_mnt(path);
	struct dentry *parent;
	struct dentry *child;

	if (unlikely(!dentry))
		return -ENOENT;
	if (unlikely(!mnt))
		return -ENOENT;
	parent = dget_parent(dentry);
	mnt = namei_path_mnt(path);

	if (unlikely(!mnt || !namei_path_connected_c(mnt, parent))) {
		dput(parent);
		return -ENOENT;
	}
	namei_dput_and_set_path_dentry(path, dentry, parent);
	child = namei_lookup_pts(parent);
	if (namei_dentry_is_err_or_null(child))
		return -ENOENT;

	namei_path_set_dentry(path, child);
	dput(parent);
	follow_down(path, 0);
	return 0;
}
#endif

int user_path_at(int dfd, const char __user *name, unsigned flags,
		 struct path *path)
{
	struct filename *filename = getname_flags(name, flags);
	int err = namei_filename_lookup_c(dfd, filename, flags, path, NULL);

	namei_putname_c(filename);
	return err;
}
EXPORT_SYMBOL(user_path_at);

int __check_sticky(const struct mnt_idmap *idmap, struct inode *dir,
		   struct inode *inode)
{
	kuid_t fsuid = namei_current_fsuid();

	if (vfsuid_eq_kuid(namei_i_uid_into_vfsuid(idmap, inode), fsuid))
		return 0;
	if (vfsuid_eq_kuid(namei_i_uid_into_vfsuid(idmap, dir), fsuid))
		return 0;
	return !capable_wrt_inode_uidgid(idmap, inode, CAP_FOWNER);
}
EXPORT_SYMBOL(__check_sticky);

/*
 *	Check whether we can remove a link victim from directory dir, check
 *  whether the type of victim is right.
 *  1. We can't do it if dir is read-only (done in permission())
 *  2. We should have write and exec permissions on dir
 *  3. We can't remove anything from append-only dir
 *  4. We can't do anything with immutable dir (done in permission())
 *  5. If the sticky bit on dir is set we should either
 *	a. be owner of dir, or
 *	b. be owner of victim, or
 *	c. have CAP_FOWNER capability
 *  6. If the victim is append-only or immutable we can't do antyhing with
 *     links pointing to it.
 *  7. If the victim has an unknown uid or gid we can't change the inode.
 *  8. If we were asked to remove a directory and victim isn't one - ENOTDIR.
 *  9. If we were asked to remove a non-directory and victim isn't one - EISDIR.
 * 10. We can't remove a root or mountpoint.
 * 11. We don't allow removal of NFS sillyrenamed files; it's handled by
 *     nfs_async_unlink().
 */
int may_delete_dentry(const struct mnt_idmap *idmap, struct inode *dir,
		      struct dentry *victim, bool isdir)
{
	struct inode *__safec_nullable inode = namei_d_backing_inode(victim);
	int error;

	if (namei_d_is_negative(victim))
		return -ENOENT;
	if (unlikely(!inode)) {
		namei_bug_on(true);
		return -ENOENT;
	}

	namei_bug_on(namei_dentry_inode(namei_d_parent(victim)) != dir);

	/* Inode writeback is not safe when the uid or gid are invalid. */
	if (!vfsuid_valid(namei_i_uid_into_vfsuid(idmap, inode)) ||
	    !vfsgid_valid(namei_i_gid_into_vfsgid(idmap, inode)))
		return -EOVERFLOW;

	audit_inode_child(dir, victim, AUDIT_TYPE_CHILD_DELETE);

	error = inode_permission(idmap, dir, MAY_WRITE | MAY_EXEC);
	if (error)
		return error;
	if (IS_APPEND(dir))
		return -EPERM;

	if (namei_check_sticky(idmap, dir, inode) || IS_APPEND(inode) ||
	    IS_IMMUTABLE(inode) || IS_SWAPFILE(inode) ||
	    namei_has_unmapped_id(idmap, inode))
		return -EPERM;
	if (isdir) {
		if (!namei_d_is_dir(victim))
			return -ENOTDIR;
		if (IS_ROOT(victim))
			return -EBUSY;
	} else if (namei_d_is_dir(victim))
		return -EISDIR;
	if (IS_DEADDIR(dir))
		return -ENOENT;
	if (victim->d_flags & DCACHE_NFSFS_RENAMED)
		return -EBUSY;
	return 0;
}
EXPORT_SYMBOL(may_delete_dentry);

/*	Check whether we can create an object with dentry child in directory
 *  dir.
 *  1. We can't do it if child already exists (open has special treatment for
 *     this case, but since we are inlined it's OK)
 *  2. We can't do it if dir is read-only (done in permission())
 *  3. We can't do it if the fs can't represent the fsuid or fsgid.
 *  4. We should have write and exec permissions on dir
 *  5. We can't do it if dir is immutable (done in permission())
 */
int may_create_dentry(const struct mnt_idmap *idmap,
		      struct inode *dir, struct dentry *child)
{
	audit_inode_child(dir, child, AUDIT_TYPE_CHILD_CREATE);
	if (namei_dentry_inode(child))
		return -EEXIST;
	if (IS_DEADDIR(dir))
		return -ENOENT;
	if (!namei_fsuidgid_has_mapping(namei_inode_sb(dir), idmap))
		return -EOVERFLOW;

	return inode_permission(idmap, dir, MAY_WRITE | MAY_EXEC);
}
EXPORT_SYMBOL(may_create_dentry);

// p1 != p2, both are on the same filesystem, ->s_vfs_rename_mutex is held
static struct dentry *__safec_nullable lock_two_directories(struct dentry *p1, struct dentry *p2)
{
	struct dentry *p = p1, *q = p2, *r;

	while ((r = namei_d_parent(p)) != p2 && r != p)
		p = r;
	if (r == p2) {
		// p is a child of p2 and an ancestor of p1 or p1 itself
		return namei_lock_two_inodes_ret(p2, p1, p);
	}
	// p is the root of connected component that contains p1
	// p2 does not occur on the path from p to p1
	while ((r = namei_d_parent(q)) != p1 && r != p && r != q)
		q = r;
	if (r == p1) {
		// q is a child of p1 and an ancestor of p2 or p2 itself
		return namei_lock_two_inodes_ret(p1, p2, q);
	} else if (likely(r == p)) {
		// both p2 and p1 are descendents of p
		namei_inode_lock_nested(namei_d_inode(p1), I_MUTEX_PARENT);
		namei_inode_lock_nested(namei_d_inode(p2), I_MUTEX_PARENT2);
		return NULL;
	} else { // no common ancestor at the time we'd been called
		mutex_unlock(&namei_d_sb(p1)->s_vfs_rename_mutex);
		return namei_dentry_err(-EXDEV);
	}
}

/*
 * p1 and p2 should be directories on the same fs.
 */
static struct dentry *__safec_nullable lock_rename(struct dentry *p1, struct dentry *p2)
{
	if (p1 == p2) {
		namei_inode_lock_nested(namei_d_inode(p1), I_MUTEX_PARENT);
		return NULL;
	}

	mutex_lock(&namei_d_sb(p1)->s_vfs_rename_mutex);
	return lock_two_directories(p1, p2);
}

__unsafe static __always_inline struct dentry *__safec_nullable
namei_lock_rename_c(const struct dentry *p1, const struct dentry *p2)
{
	return lock_rename((struct dentry *)p1, (struct dentry *)p2);
}

/*
 * c1 and p2 should be on the same fs.
 */
static struct dentry *__safec_nullable lock_rename_child(struct dentry *c1, struct dentry *p2)
{
	if (namei_d_parent_read_once(c1) == p2) {
		/*
		 * hopefully won't need to touch ->s_vfs_rename_mutex at all.
		 */
		namei_inode_lock_nested(namei_d_inode(p2), I_MUTEX_PARENT);
		/*
		 * now that p2 is locked, nobody can move in or out of it,
		 * so the test below is safe.
		 */
		if (likely(namei_d_parent(c1) == p2))
			return NULL;

		/*
		 * c1 got moved out of p2 while we'd been taking locks;
		 * unlock and fall back to slow case.
		 */
		namei_inode_unlock(namei_d_inode(p2));
	}

	mutex_lock(&namei_d_sb(c1)->s_vfs_rename_mutex);
	/*
	 * nobody can move out of any directories on this fs.
	 */
	if (likely(namei_d_parent(c1) != p2))
		return lock_two_directories(namei_d_parent(c1), p2);

	/*
	 * c1 got moved into p2 while we were taking locks;
	 * we need p2 locked and ->s_vfs_rename_mutex unlocked,
	 * for consistency with lock_rename().
	 */
	namei_inode_lock_nested(namei_d_inode(p2), I_MUTEX_PARENT);
	mutex_unlock(&namei_d_sb(c1)->s_vfs_rename_mutex);
	return NULL;
}

static void unlock_rename(struct dentry *p1, struct dentry *p2)
{
	namei_inode_unlock(namei_d_inode(p1));
	if (p1 != p2) {
		namei_inode_unlock(namei_d_inode(p2));
		mutex_unlock(&namei_d_sb(p1)->s_vfs_rename_mutex);
	}
}

__unsafe static __always_inline void
namei_unlock_rename_c(const struct dentry *p1, const struct dentry *p2)
{
	unlock_rename((struct dentry *)p1, (struct dentry *)p2);
}

/**
 * __start_renaming - lookup and lock names for rename
 * @rd:           rename data containing parents and flags, and
 *                for receiving found dentries
 * @lookup_flags: extra flags to pass to ->lookup (e.g. LOOKUP_REVAL,
 *                LOOKUP_NO_SYMLINKS etc).
 * @old_last:     name of object in @rd.old_parent
 * @new_last:     name of object in @rd.new_parent
 *
 * Look up two names and ensure locks are in place for
 * rename.
 *
 * On success the found dentries are stored in @rd.old_dentry,
 * @rd.new_dentry and an extra ref is taken on @rd.old_parent.
 * These references and the lock are dropped by end_renaming().
 *
 * The passed in qstrs must have the hash calculated, and no permission
 * checking is performed.
 *
 * Returns: zero or an error.
 */
__unsafe static __always_inline int
namei_start_renaming_locked(struct renamedata *rd, int lookup_flags,
			    int target_flags, struct qstr *old_last,
			    struct qstr *new_last)
{
	struct dentry *__single __safec_nullable trap;
	struct dentry *old_parent = rd->old_parent;
	struct dentry *new_parent = rd->new_parent;
	struct dentry *d1, *d2;
	int err;

	trap = lock_rename(old_parent, new_parent);
	if (IS_ERR(trap))
		return PTR_ERR(trap);

	d1 = lookup_one_qstr_excl(old_last, old_parent, lookup_flags);
	err = PTR_ERR(d1);
	if (IS_ERR(d1))
		goto out_unlock;

	d2 = lookup_one_qstr_excl(new_last, new_parent,
				  lookup_flags | target_flags);
	err = PTR_ERR(d2);
	if (IS_ERR(d2))
		goto out_dput_d1;

	if (d1 == trap) {
		/* source is an ancestor of target */
		err = -EINVAL;
		goto out_dput_d2;
	}

	if (d2 == trap) {
		/* target is an ancestor of source */
		if (rd->flags & RENAME_EXCHANGE)
			err = -EINVAL;
		else
			err = -ENOTEMPTY;
		goto out_dput_d2;
	}

	rd->old_dentry = d1;
	rd->new_dentry = d2;
	rd->old_parent = dget(old_parent);
	return 0;

out_dput_d2:
	dput(d2);
out_dput_d1:
	dput(d1);
out_unlock:
	unlock_rename(old_parent, new_parent);
	return err;
}

static int
__start_renaming(struct renamedata *rd, int lookup_flags,
		 struct qstr *old_last, struct qstr *new_last)
{
	int target_flags = LOOKUP_RENAME_TARGET | LOOKUP_CREATE;

	if (rd->flags & RENAME_EXCHANGE)
		target_flags = 0;
	if (rd->flags & RENAME_NOREPLACE)
		target_flags |= LOOKUP_EXCL;

	return namei_start_renaming_locked(rd, lookup_flags, target_flags,
					   old_last, new_last);
}

/**
 * start_renaming - lookup and lock names for rename with permission checking
 * @rd:           rename data containing parents and flags, and
 *                for receiving found dentries
 * @lookup_flags: extra flags to pass to ->lookup (e.g. LOOKUP_REVAL,
 *                LOOKUP_NO_SYMLINKS etc).
 * @old_last:     name of object in @rd.old_parent
 * @new_last:     name of object in @rd.new_parent
 *
 * Look up two names and ensure locks are in place for
 * rename.
 *
 * On success the found dentries are stored in @rd.old_dentry,
 * @rd.new_dentry.  Also the refcount on @rd->old_parent is increased.
 * These references and the lock are dropped by end_renaming().
 *
 * The passed in qstrs need not have the hash calculated, and basic
 * eXecute permission checking is performed against @rd.mnt_idmap.
 *
 * Returns: zero or an error.
 */
int start_renaming(struct renamedata *rd, int lookup_flags,
		   struct qstr *old_last, struct qstr *new_last)
{
	int err;

	err = namei_lookup_one_common_c(namei_rd_idmap(rd), old_last, namei_rd_old_parent(rd));
	if (err)
		return err;
	err = namei_lookup_one_common_c(namei_rd_idmap(rd), new_last, namei_rd_new_parent(rd));
	if (err)
		return err;
	return __start_renaming(rd, lookup_flags, old_last, new_last);
}
EXPORT_SYMBOL(start_renaming);

static int
__start_renaming_dentry(struct renamedata *rd, int lookup_flags,
			struct dentry *old_dentry, struct qstr *new_last)
{
	struct dentry *__single __safec_nullable trap;
	struct dentry *old_parent = namei_rd_old_parent(rd);
	struct dentry *new_parent = namei_rd_new_parent(rd);
	struct dentry *d2;
	int target_flags = LOOKUP_RENAME_TARGET | LOOKUP_CREATE;
	int err;

	if (rd->flags & RENAME_EXCHANGE)
		target_flags = 0;
	if (rd->flags & RENAME_NOREPLACE)
		target_flags |= LOOKUP_EXCL;

	/* Already have the dentry - need to be sure to lock the correct parent */
	trap = lock_rename_child(old_dentry, new_parent);
	if (namei_dentry_is_err(trap))
		return namei_dentry_ptr_err(trap);
	if (namei_d_unhashed_or_wrong_parent(old_dentry, namei_rd_old_parent(rd))) {
		/* dentry was removed, or moved and explicit parent requested */
		err = -EINVAL;
		goto out_unlock;
	}

	new_parent = namei_rd_new_parent(rd);
	d2 = lookup_one_qstr_excl(new_last, new_parent,
				  lookup_flags | target_flags);
	err = namei_dentry_ptr_err(d2);
	if (namei_dentry_is_err(d2))
		goto out_unlock;

	if (old_dentry == trap) {
		/* source is an ancestor of target */
		err = -EINVAL;
		goto out_dput_d2;
	}

	if (d2 == trap) {
		/* target is an ancestor of source */
		if (rd->flags & RENAME_EXCHANGE)
			err = -EINVAL;
		else
			err = -ENOTEMPTY;
		goto out_dput_d2;
	}

	namei_rd_set(rd, namei_dget(old_dentry), d2,
		     namei_dget(namei_d_parent(old_dentry)));
	return 0;

out_dput_d2:
	dput(d2);
out_unlock:
	unlock_rename(namei_d_parent(old_dentry), new_parent);
	return err;
}

/**
 * start_renaming_dentry - lookup and lock name for rename with permission checking
 * @rd:           rename data containing parents and flags, and
 *                for receiving found dentries
 * @lookup_flags: extra flags to pass to ->lookup (e.g. LOOKUP_REVAL,
 *                LOOKUP_NO_SYMLINKS etc).
 * @old_dentry:   dentry of name to move
 * @new_last:     name of target in @rd.new_parent
 *
 * Look up target name and ensure locks are in place for
 * rename.
 *
 * On success the found dentry is stored in @rd.new_dentry and
 * @rd.old_parent is confirmed to be the parent of @old_dentry.  If it
 * was originally %NULL, it is set.  In either case a reference is taken
 * so that end_renaming() can have a stable reference to unlock.
 *
 * References and the lock can be dropped with end_renaming()
 *
 * The passed in qstr need not have the hash calculated, and basic
 * eXecute permission checking is performed against @rd.mnt_idmap.
 *
 * Returns: zero or an error.
 */
int start_renaming_dentry(struct renamedata *rd, int lookup_flags,
			  struct dentry *old_dentry, struct qstr *new_last)
{
	int err;

	err = namei_lookup_one_common_c(namei_rd_idmap(rd), new_last, namei_rd_new_parent(rd));
	if (err)
		return err;
	return __start_renaming_dentry(rd, lookup_flags, old_dentry, new_last);
}
EXPORT_SYMBOL(start_renaming_dentry);

int
start_renaming_two_dentries(struct renamedata *rd,
			    struct dentry *old_dentry, struct dentry *new_dentry)
{
	struct dentry *__single __safec_nullable trap;
	struct dentry *old_parent = namei_rd_old_parent(rd);
	struct dentry *new_parent = namei_rd_new_parent(rd);
	int err;

	/* Already have the dentry - need to be sure to lock the correct parent */
	trap = lock_rename_child(old_dentry, new_parent);
	if (namei_dentry_is_err(trap))
		return namei_dentry_ptr_err(trap);
	err = -EINVAL;
	if (namei_d_unhashed_or_wrong_parent(old_dentry, namei_rd_old_parent(rd)))
		/* old_dentry was removed, or moved and explicit parent requested */
		goto out_unlock;
	if (namei_d_unhashed(new_dentry) ||
	    new_parent != namei_d_parent(new_dentry))
		/* new_dentry was removed or moved */
		goto out_unlock;

	if (old_dentry == trap)
		/* source is an ancestor of target */
		goto out_unlock;

	if (new_dentry == trap) {
		/* target is an ancestor of source */
		if (rd->flags & RENAME_EXCHANGE)
			err = -EINVAL;
		else
			err = -ENOTEMPTY;
		goto out_unlock;
	}

	err = -EEXIST;
	if (namei_d_is_positive(new_dentry) && (rd->flags & RENAME_NOREPLACE))
		goto out_unlock;

	namei_rd_set(rd, namei_dget(old_dentry), namei_dget(new_dentry),
		     namei_dget(namei_d_parent(old_dentry)));
	return 0;

out_unlock:
	unlock_rename(namei_d_parent(old_dentry), new_parent);
	return err;
}
EXPORT_SYMBOL(start_renaming_two_dentries);

void end_renaming(struct renamedata *rd)
{
	namei_unlock_rename_c(namei_rd_old_parent(rd), namei_rd_new_parent(rd));
	dput(namei_rd_old_dentry(rd));
	dput(namei_rd_new_dentry(rd));
	dput(namei_rd_old_parent(rd));
}
EXPORT_SYMBOL(end_renaming);

/**
 * vfs_prepare_mode - prepare the mode to be used for a new inode
 * @idmap:	idmap of the mount the inode was found from
 * @dir:	parent directory of the new inode
 * @mode:	mode of the new inode
 * @mask_perms:	allowed permission by the vfs
 * @type:	type of file to be created
 *
 * This helper consolidates and enforces vfs restrictions on the @mode of a new
 * object to be created.
 *
 * Umask stripping depends on whether the filesystem supports POSIX ACLs (see
 * the kernel documentation for mode_strip_umask()). Moving umask stripping
 * after setgid stripping allows the same ordering for both non-POSIX ACL and
 * POSIX ACL supporting filesystems.
 *
 * Returns: mode to be passed to the filesystem
 */
static inline umode_t vfs_prepare_mode(const struct mnt_idmap *idmap,
				       const struct inode *dir, umode_t mode,
				       umode_t mask_perms, umode_t type)
{
	mode = mode_strip_sgid(idmap, dir, mode);
	mode = mode_strip_umask(dir, mode);

	/*
	 * Apply the vfs mandated allowed permission mask and set the type of
	 * file to be created before we call into the filesystem.
	 */
	mode &= (mask_perms & ~S_IFMT);
	mode |= (type & S_IFMT);

	return mode;
}

/**
 * vfs_create - create new file
 * @idmap:	idmap of the mount the inode was found from
 * @dentry:	dentry of the child file
 * @mode:	mode of the child file
 * @di:		returns parent inode, if the inode is delegated.
 *
 * Create a new file.
 *
 * If the inode has been found through an idmapped mount the idmap of
 * the vfsmount must be passed through @idmap. This function will then take
 * care to map the inode according to @idmap before checking permissions.
 * On non-idmapped mounts or if permission checking is to be performed on the
 * raw inode simply pass @nop_mnt_idmap.
 */
__unsafe static __always_inline int
namei_may_create_dentry_c(const struct mnt_idmap *idmap,
			  const struct inode *dir, const struct dentry *dentry)
{
	return may_create_dentry(idmap, (struct inode *)dir, (struct dentry *)dentry);
}

int vfs_create(const struct mnt_idmap *idmap, struct dentry *dentry, umode_t mode,
	       struct delegated_inode *di)
{
	struct inode *dir = namei_d_inode(namei_d_parent(dentry));
	int error;

	error = namei_may_create_dentry_c(idmap, dir, dentry);
	if (error)
		return error;

	if (!namei_inode_op(dir)->create)
		return -EACCES;	/* shouldn't it be ENOSYS? */

	mode = vfs_prepare_mode(idmap, dir, mode, S_IALLUGO, S_IFREG);
	error = namei_security_inode_create_c(idmap, dir, dentry, mode);
	if (error)
		return error;
	error = try_break_deleg(dir, LEASE_BREAK_DIR_CREATE, di);
	if (error)
		return error;
	error = namei_inode_create_c(namei_inode_op(dir), idmap, dir, dentry, mode);
	if (!error)
		namei_fsnotify_create_c(dir, dentry);
	return error;
}
EXPORT_SYMBOL(vfs_create);

int vfs_mkobj(struct dentry *dentry, umode_t mode,
		int (*f)(struct dentry *, umode_t, void *),
		void *arg)
{
	struct inode *dir = namei_d_inode(namei_d_parent(dentry));
	const struct mnt_idmap *idmap = namei_nop_mnt_idmap();
	int error = namei_may_create_dentry_c(idmap, dir, dentry);
	if (error)
		return error;

	mode &= S_IALLUGO;
	mode |= S_IFREG;
	error = namei_security_inode_create_c(idmap, dir, dentry, mode);
	if (error)
		return error;
	error = f(dentry, mode, arg);
	if (!error)
		namei_fsnotify_create_c(namei_d_inode(namei_d_parent(dentry)), dentry);
	return error;
}
EXPORT_SYMBOL(vfs_mkobj);

bool may_open_dev(const struct path *path)
{
	struct vfsmount *__safec_nullable mnt = namei_path_mnt(path);

	if (unlikely(!mnt))
		return false;
	return !(mnt->mnt_flags & MNT_NODEV) &&
		!(namei_mnt_sb(mnt)->s_iflags & SB_I_NODEV);
}

static int may_open(const struct mnt_idmap *idmap, const struct path *path,
		    int acc_mode, int flag)
{
	struct dentry *__safec_nullable dentry = namei_path_dentry(path);
	struct inode *__safec_nullable inode;
	int error;

	if (unlikely(!dentry))
		return -ENOENT;
	inode = namei_dentry_inode(dentry);

	if (!inode)
		return -ENOENT;

	switch (inode->i_mode & S_IFMT) {
	case S_IFLNK:
		return -ELOOP;
	case S_IFDIR:
		if (acc_mode & MAY_WRITE)
			return -EISDIR;
		if (acc_mode & MAY_EXEC)
			return -EACCES;
		break;
	case S_IFBLK:
	case S_IFCHR:
		if (!may_open_dev(path))
			return -EACCES;
		fallthrough;
	case S_IFIFO:
	case S_IFSOCK:
		if (acc_mode & MAY_EXEC)
			return -EACCES;
		flag &= ~O_TRUNC;
		break;
	case S_IFREG:
		if ((acc_mode & MAY_EXEC) && path_noexec(path))
			return -EACCES;
		break;
	default:
		VFS_BUG_ON_INODE(!IS_ANON_FILE(inode), inode);
	}

	error = namei_inode_permission_c(idmap, inode, MAY_OPEN | acc_mode);
	if (error)
		return error;

	/*
	 * An append-only file must be opened in append mode for writing.
	 */
	if (IS_APPEND(inode)) {
		if  ((flag & O_ACCMODE) != O_RDONLY && !(flag & O_APPEND))
			return -EPERM;
		if (flag & O_TRUNC)
			return -EPERM;
	}

	/* O_NOATIME can only be set by the owner or superuser */
	if (flag & O_NOATIME && !inode_owner_or_capable(idmap, inode))
		return -EPERM;

	return 0;
}

static int handle_truncate(const struct mnt_idmap *idmap, struct file *filp)
{
	const struct path *path = namei_file_f_path(filp);
	struct dentry *__safec_nullable dentry = namei_path_dentry(path);
	struct inode *inode;
	int error;

	if (unlikely(!dentry))
		return -ENOENT;
	inode = namei_d_inode(dentry);
	error = namei_get_write_access(inode);
	if (error)
		return error;

	error = security_file_truncate(filp);
	if (!error) {
		path = namei_file_f_path(filp);
		dentry = namei_path_dentry(path);
		if (unlikely(!dentry))
			error = -ENOENT;
		else
			error = namei_do_truncate_c(idmap, dentry, 0,
						    ATTR_MTIME|ATTR_CTIME|ATTR_OPEN,
						    filp);
	}
	dentry = namei_path_dentry(namei_file_f_path(filp));
	if (likely(dentry))
		namei_put_write_access(namei_d_inode(dentry));
	return error;
}

static inline int open_to_namei_flags(int flag)
{
	if ((flag & O_ACCMODE) == 3)
		flag--;
	return flag;
}

static int may_o_create(const struct mnt_idmap *idmap,
			const struct path *dir, struct dentry *dentry,
			umode_t mode)
{
	struct dentry *__safec_nullable dir_dentry = namei_path_dentry(dir);
	int error;

	if (unlikely(!dir_dentry))
		return -ENOENT;
	error = security_path_mknod(dir, dentry, mode, 0);
	if (error)
		return error;

	if (!namei_fsuidgid_has_mapping(namei_d_sb(dir_dentry), idmap))
		return -EOVERFLOW;

	error = namei_inode_permission_c(idmap, namei_d_inode(dir_dentry),
				 MAY_WRITE | MAY_EXEC);
	if (error)
		return error;

	return namei_security_inode_create_c(idmap, namei_d_inode(dir_dentry), dentry, mode);
}

__unsafe static __always_inline int
namei_may_o_create_c(const struct mnt_idmap *idmap, const struct path *dir,
		     const struct dentry *dentry, umode_t mode)
{
	return may_o_create(idmap, dir, (struct dentry *)dentry, mode);
}

/**
 * atomic_open() - atomically look up, create and open a file
 * @path:          parent directory path
 * @dentry:        child to ->atomic_open()
 * @file:          file to attach child to
 * @open_flag:     open flags
 * @mode:          create mode
 * @create_error:  return value from may_o_create()
 *
 * Attempt to look up, create and open @dentry, which must be negative, in a
 * single call into the filesystem.
 *
 * If a non-error dentry is returned then: when FMODE_OPENED is set,
 * the file will have been attached to @file by the filesystem calling
 * finish_open(). If FMODE_OPENED isn't set, the filesystem instead called
 * finish_no_open() and the caller will need to perform the open themselves.
 *
 * FMODE_CREATED is set when the call to ->atomic_open() actually created
 * the file.
 *
 * Returns: the opened or looked-up dentry, or ERR_PTR() on failure.  The
 * reference to @dentry is consumed in either case.
 */
static struct dentry *atomic_open(const struct path *path, struct dentry *dentry,
				  struct file *file,
				  int open_flag, umode_t mode, int create_error)
{
	struct dentry *__safec_nullable dir_dentry = namei_path_dentry(path);
	struct inode *dir_inode;
	int error;

	if (unlikely(!dir_dentry)) {
		dput(dentry);
		return namei_dentry_err(-ENOENT);
	}
	dir_inode = namei_d_inode(dir_dentry);

	if (unlikely(!namei_inode_op(dir_inode)->atomic_open))
		return namei_dentry_err(-EINVAL);

	namei_file_set_path_dentry_not_set(file, namei_path_mnt(path));
	error = namei_atomic_open_c(namei_inode_op(dir_inode), dir_inode,
				    dentry, file,
				    open_to_namei_flags(open_flag), mode);
	namei_d_lookup_done(dentry);

	if (!error) {
		if (file->f_mode & FMODE_OPENED) {
			/* finish_open() called */
			struct dentry *__safec_nullable opened = namei_file_dentry(file);

			if (unlikely(!opened)) {
				dput(dentry);
				return namei_dentry_err(-EIO);
			}
			if (unlikely(opened != dentry)) {
				dput(dentry);
				dentry = namei_dentry_static(namei_dget(opened));
			} else {
				dentry = namei_dentry_static(dentry);
			}
		} else if (likely(!namei_file_dentry_is_not_set(file))) {
			/* finish_no_open() called */
			struct dentry *__safec_nullable replaced = namei_file_dentry(file);

			if (replaced) {
				dput(dentry);
				if (unlikely(namei_d_is_negative(replaced)))
					error = -ENOENT;
				dentry = namei_dentry_static(replaced);
			} else {
				if (unlikely(namei_d_is_negative(dentry)))
					error = -ENOENT;
				dentry = namei_dentry_static(dentry);
			}
		} else {
			const char *fsname = namei_d_sb_fsname(dentry);

			WARN(1, "%s: ->atomic_open() left file->f_path.dentry unset!\n",
			     fsname);
			error = -EIO;
			dentry = namei_dentry_static(dentry);
		}
	} else {
		dentry = namei_dentry_static(dentry);
	}

	if (error) {
		if (unlikely(create_error) && error == -ENOENT) {
			/*
			 * Should have done a create, but errored before.
			 * Some filesystems return -ENOENT directly instead of
			 * calling finish_no_open() with a negative dentry;
			 * either way it should only mean the child doesn't exist,
			 * so a refused create is safe to record here.
			 */
			namei_audit_inode_child_c(dir_inode, dentry, AUDIT_TYPE_CHILD_CREATE);
			error = create_error;
		}
		dput(dentry);
		dentry = namei_dentry_err(error);
	}
	return dentry;
}

/*
 * Look up and maybe create and open the last component.
 *
 * Takes the parent inode lock itself, exclusive if O_CREAT was requested and
 * shared otherwise, and drops it again before returning.  The caller must not
 * hold it.
 *
 * On success returns the dentry of the last component.  If FMODE_OPENED is set
 * on file->f_mode the file was also opened and attached to @file; otherwise
 * only lookup and creation were performed and the caller has to open it.  In
 * the latter case the dentry may be negative if O_CREAT hadn't been specified.
 *
 * Returns ERR_PTR() on failure.
 */
__unsafe static __always_inline struct dentry *
namei_call_atomic_open_c(const struct path *path, const struct dentry *dentry,
			 const struct file *file, int open_flag, umode_t mode,
			 int create_error)
{
	return atomic_open(path, (struct dentry *)dentry, (struct file *)file,
			   open_flag, mode, create_error);
}

__unsafe static __always_inline struct dentry *
namei_lookup_open_finish(const struct dentry *dentry,
			 const struct dentry *__safec_nullable res,
			 int *error)
{
	struct dentry *mut_dentry = (struct dentry *)dentry;
	struct dentry *__safec_nullable mut_res = (struct dentry *)res;

	d_lookup_done(mut_dentry);
	if (unlikely(mut_res)) {
		if (IS_ERR(mut_res)) {
			*error = PTR_ERR(mut_res);
			return NULL;
		}
		dput(mut_dentry);
		return mut_res;
	}
	return mut_dentry;
}

__unsafe static __always_inline int
namei_lookup_open_create(const struct inode *dir_inode,
			 const struct mnt_idmap *idmap,
			 const struct dentry *dentry, const struct file *file,
			 umode_t mode, struct delegated_inode *delegated_inode)
{
	struct inode *mut_dir = (struct inode *)dir_inode;
	int error = try_break_deleg(mut_dir, LEASE_BREAK_DIR_CREATE,
				    delegated_inode);

	if (error)
		return error;

	((struct file *)file)->f_mode |= FMODE_CREATED;
	if (!mut_dir->i_op->create)
		return -EACCES;

	return mut_dir->i_op->create(idmap, mut_dir, (struct dentry *)dentry,
				     mode);
}

__unsafe static __always_inline struct dentry *__safec_nullable _Static
namei_lookup_open_exit(const struct nameidata *nd, unsigned int shared_flag,
		       bool got_write, struct delegated_inode *delegated_inode,
		       const struct dentry *dentry, bool *do_retry)
{
	struct dentry *__safec_nullable dir = nd->path.dentry;
	struct vfsmount *__safec_nullable mnt;

	if (likely(dir)) {
		struct inode *dir_inode = d_inode(dir);

		if (shared_flag)
			inode_unlock_shared(dir_inode);
		else
			inode_unlock(dir_inode);
	}
	*do_retry = false;
	if (got_write) {
		mnt = nd->path.mnt;
		if (likely(mnt))
			mnt_drop_write(mnt);
	}
	if (is_delegated(delegated_inode)) {
		int error = break_deleg_wait(delegated_inode);

		if (!error) {
			*do_retry = true;
			return NULL;
		}
		return ERR_PTR(error);
	}
	return (struct dentry *)dentry;
}

static struct dentry *_Static lookup_open(struct nameidata *nd, struct file *file,
				  const struct open_flags *op)
{
	struct delegated_inode delegated_inode = { };
	const struct mnt_idmap *idmap;
	struct dentry *__safec_nullable dir = namei_path_dentry(&nd->path);
	struct vfsmount *__safec_nullable mnt = namei_path_mnt(&nd->path);
	struct inode *dir_inode;
	int open_flag;
	struct dentry *__single dentry;
	int error, create_error;
	umode_t mode;
	bool got_write;
	unsigned int shared_flag;

	if (unlikely(!dir))
		return namei_dentry_err(-ENOENT);
	if (unlikely(!mnt))
		return namei_dentry_err(-ENOENT);
	dir_inode = namei_d_inode(dir);

retry:
	open_flag = op->open_flag;
	got_write = false;
	mode = op->mode;
	create_error = 0;
	shared_flag = (open_flag & O_CREAT) ? 0 : LOOKUP_SHARED;

	if (open_flag & (O_CREAT | O_TRUNC | O_WRONLY | O_RDWR)) {
		struct vfsmount *__safec_nullable wm = namei_path_mnt(&nd->path);

		if (unlikely(!wm))
			return namei_dentry_err(-ENOENT);
		mnt = wm;
		got_write = !mnt_want_write(wm);
		/*
		 * do _not_ fail yet - we might not need that or fail with
		 * a different error; we'll be dropping this one anyway.
		 */
	}
	dir = namei_path_dentry(&nd->path);
	if (unlikely(!dir))
		return namei_dentry_err(-ENOENT);
	dir_inode = namei_d_inode(dir);
	if (shared_flag)
		namei_inode_lock_shared(dir_inode);
	else
		namei_inode_lock(dir_inode);

	if (unlikely(IS_DEADDIR(dir_inode))) {
		dentry = namei_dentry_err(-ENOENT);
		goto out;
	}

	file->f_mode &= ~FMODE_CREATED;
	dentry = d_lookup(dir, &nd->last);
	for (;;) {
		if (!dentry) {
			dentry = d_alloc_parallel(dir, &nd->last);
			if (namei_dentry_is_err(dentry))
				goto out;
		}
		if (namei_d_in_lookup(dentry))
			break;

		error = namei_d_revalidate_c(namei_d_inode(dir), &nd->last, dentry, nd->flags);
		if (likely(error > 0))
			break;
		if (error)
			goto out_dput;
		d_invalidate(dentry);
		dput(dentry);
		dentry = NULL;
	}
	if (namei_dentry_inode(dentry)) {
		/* Cached positive dentry: will open in do_open(). */
		goto out;
	}

	if (open_flag & O_CREAT)
		namei_audit_inode_c(namei_nd_name(nd), dir, AUDIT_INODE_PARENT);

	/*
	 * Checking write permission is tricky, bacuse we don't know if we are
	 * going to actually need it: O_CREAT opens should work as long as the
	 * file exists.  But checking existence breaks atomicity.  The trick is
	 * to check access and if not granted clear O_CREAT from the flags.
	 *
	 * Another problem is returing the "right" error value (e.g. for an
	 * O_EXCL open we want to return EEXIST not EROFS).
	 */
	if (unlikely(!got_write))
		open_flag &= ~O_TRUNC;
	mnt = namei_path_mnt(&nd->path);
	if (unlikely(!mnt)) {
		error = -ENOENT;
		goto out;
	}
	idmap = namei_mnt_idmap(mnt);
	if (open_flag & O_CREAT) {
		if (open_flag & O_EXCL)
			open_flag &= ~O_TRUNC;
		dir = namei_path_dentry(&nd->path);
		if (unlikely(!dir)) {
			dentry = namei_dentry_err(-ENOENT);
			goto out;
		}
		dir_inode = namei_d_inode(dir);
		mode = vfs_prepare_mode(idmap, dir_inode, mode, mode, mode);
		if (likely(got_write))
			create_error = namei_may_o_create_c(idmap, &nd->path,
							    dentry, mode);
		else
			create_error = -EROFS;
	}
	if (create_error)
		open_flag &= ~O_CREAT;
	dir = namei_path_dentry(&nd->path);
	if (unlikely(!dir)) {
		dentry = namei_dentry_err(-ENOENT);
		goto out;
	}
	dir_inode = namei_d_inode(dir);
	if (namei_inode_op(dir_inode)->atomic_open) {
		if (nd->flags & LOOKUP_DIRECTORY)
			open_flag |= O_DIRECTORY;
		dentry = namei_call_atomic_open_c(&nd->path, dentry, file,
						  open_flag, mode,
						  create_error);
		goto out;
	}

	if (namei_d_in_lookup(dentry)) {
		struct dentry *res;

		if (unlikely(!namei_inode_op(dir_inode)->lookup)) {
			namei_d_lookup_done(dentry);
			error = -ENOTDIR;
			goto out_dput;
		}
		res = namei_inode_lookup_c(namei_inode_op(dir_inode), dir_inode,
					   dentry, nd->flags | shared_flag);
		{
			struct dentry *__safec_nullable next =
				namei_lookup_open_finish(dentry, res, &error);

			if (!next)
				goto out_dput;
			dentry = next;
		}
	}
	if (namei_dentry_inode(dentry) || !(op->open_flag & O_CREAT)) {
		/*
		 * No need to create a file.  If lookup returned a positive
		 * dentry, the file will be opened in do_open().
		 */
		goto out;
	}

	/* Negative dentry with O_CREAT flag set */
	namei_audit_inode_child_c(dir_inode, dentry, AUDIT_TYPE_CHILD_CREATE);

	if (unlikely(create_error)) {
		/* should have done a create, but we already errored */
		error = create_error;
		goto out_dput;
	}

	error = namei_lookup_open_create(dir_inode, idmap, dentry, file, mode,
					 &delegated_inode);
	if (error)
		goto out_dput;
out:
	if (!namei_dentry_is_err(dentry)) {
		if (file->f_mode & FMODE_CREATED)
			namei_fsnotify_create_c(namei_d_inode(namei_d_parent(dentry)), dentry);
		if (file->f_mode & FMODE_OPENED)
			fsnotify_open(file);
	}
	{
		bool do_retry;
		struct dentry *__safec_nullable ret =
			namei_lookup_open_exit(nd, shared_flag, got_write,
					       &delegated_inode, dentry,
					       &do_retry);

		if (do_retry)
			goto retry;
		if (!ret)
			return namei_dentry_err(-ENOENT);
		return namei_dentry_static(ret);
	}

out_dput:
	dput(dentry);
	dentry = namei_dentry_err(error);
	goto out;
}

/**
 * vfs_lookup_open - open and possibly create a regular file
 * @parent: directory to contain file
 * @last: final component of file name
 * @open_flag: O_flags
 * @mode: initial permissions for file
 *
 * Open a file after lookup and/or create.  This provides similar
 * functionality to open_last_lookups() for non-VFS users, particularly
 * nfsd.
 * It uses ->atomic_open or ->lookup / ->create / ->open as appropriate.
 *
 * If the fs object found is not a regular file then an error is returned.
 * In some cases, related errors are repurposed so that the caller can
 * determine the type of file found from the error.
 * -EISDIR : a directory was found
 * -ELOOP  : a symlink was found
 * -ENODEV : a block or character device special file was found
 * -EFTYPE : any other non-regular file was found, such as FIFO or SOCK.
 *           or ->atomic_open responded to __O_REGULAR.
 *
 * Returns: the opened struct file, or an error.
 */
struct file *vfs_lookup_open(struct path *parent, struct qstr *last,
			     int open_flag, umode_t mode)
{
	struct file *file;
	struct nameidata nd = {};
	struct open_flags op = {};
	struct dentry *__safec_nullable parent_dentry;
	struct dentry *dentry;
	int error = 0;

	WARN_ONCE(mode & ~S_IALLUGO, "mode must only have permission bits");
	WARN_ONCE(open_flag & ~(O_ACCMODE|O_CREAT|O_EXCL|O_TRUNC|__O_REGULAR),
		  "open_flag has unsupported flags");

	mode |= S_IFREG;
	open_flag |= __O_REGULAR;

	parent_dentry = namei_path_dentry(parent);
	if (unlikely(!parent_dentry))
		return namei_file_err(-ENOENT);
	error = lookup_noperm_common(last, parent_dentry);
	if (error)
		return namei_file_err(error);

	file = alloc_empty_file(open_flag, namei_current_cred());
	if (namei_file_is_err(file))
		return file;

	namei_path_set(&nd.path, parent);
	nd.last = *last;
	nd.flags = LOOKUP_OPEN;
	if (open_flag & O_CREAT) {
		nd.flags |= LOOKUP_CREATE;
		if (open_flag & O_EXCL)
			nd.flags |= LOOKUP_EXCL;
	}
	op.open_flag = open_flag;
	op.mode = mode;
	dentry = lookup_open(&nd, file, &op);

	if (namei_dentry_is_err(dentry)) {
		fput(file);
		return namei_dentry_to_file_err(dentry);
	}

	if (namei_d_really_is_negative(dentry)) {
		error = -ENOENT;
	} else if (!(file->f_mode & FMODE_CREATED) && (open_flag & O_EXCL)) {
		error = -EEXIST;
	} else if ((namei_d_inode(dentry)->i_mode & S_IFMT) != S_IFREG) {
		switch (namei_d_inode(dentry)->i_mode & S_IFMT) {
		case S_IFDIR:
			error = -EISDIR;
			break;
		case S_IFLNK:
			error = -ELOOP;
			break;
		case S_IFBLK:
		case S_IFCHR:
			error = -ENODEV;
			break;
		case S_IFIFO:
		case S_IFSOCK:
		default:
			error = -EFTYPE;
			break;
		}
	} else if (!(file->f_mode & FMODE_OPENED)) {
		namei_nd_set_path_dentry(&nd, namei_dentry_static(dentry));
		error = vfs_open(&nd.path, file);
	}
	dput(dentry);

	if (error) {
		fput(file);
		return namei_file_err(error);
	}
	return file;
}
EXPORT_SYMBOL_FOR_MODULES(vfs_lookup_open, "nfsd");

static inline bool trailing_slashes(struct nameidata *nd)
{
	return qstr_has_trailing_char(&nd->last);
}

static struct dentry *__safec_nullable _Static lookup_fast_for_open(struct nameidata *nd, int open_flag)
{
	struct dentry *dentry;

	if (open_flag & O_CREAT) {
		if (trailing_slashes(nd))
			return namei_dentry_err(-EISDIR);

		/* Don't bother on an O_EXCL create */
		if (open_flag & O_EXCL)
			return NULL;
	}

	if (trailing_slashes(nd))
		nd->flags |= LOOKUP_FOLLOW | LOOKUP_DIRECTORY;

	dentry = lookup_fast(nd);
	if (!dentry || namei_dentry_is_err(dentry))
		return dentry;

	if (open_flag & O_CREAT) {
		if (namei_d_is_negative(dentry)) {
			if (!(nd->flags & LOOKUP_RCU))
				dput(dentry);
			dentry = NULL;
		}
	}
	return dentry;
}

static const char *__safec_nullable open_last_lookups(struct nameidata *nd,
		   struct file *file, const struct open_flags *op)
{
	int open_flag = op->open_flag;
	struct dentry *dentry;
	const char *__safec_nullable __null_terminated res;

	nd->flags |= op->intent;

	if (nd->last_type != LAST_NORM) {
		if (nd->depth)
			put_link(nd);
		return handle_dots(nd, nd->last_type);
	}

	/* We _can_ be in RCU mode here */
	dentry = lookup_fast_for_open(nd, open_flag);
	if (namei_dentry_is_err(dentry))
		return namei_dentry_to_str_err(dentry);

	if (likely(dentry))
		goto finish_lookup;

	if (!(open_flag & O_CREAT)) {
		if (WARN_ON_ONCE(nd->flags & LOOKUP_RCU))
			return namei_str_err(-ECHILD);
	} else {
		if (nd->flags & LOOKUP_RCU) {
			if (!try_to_unlazy(nd))
				return namei_str_err(-ECHILD);
		}
	}

	dentry = lookup_open(nd, file, op);
	if (namei_dentry_is_err(dentry))
		return namei_dentry_to_str_err(dentry);

	if (file->f_mode & (FMODE_OPENED | FMODE_CREATED)) {
		dput(namei_path_dentry(&nd->path));
		namei_nd_set_path_dentry(nd, namei_dentry_static(dentry));
		return NULL;
	}

finish_lookup:
	if (nd->depth)
		put_link(nd);
	res = step_into(nd, WALK_TRAILING, dentry);
	if (unlikely(res))
		nd->flags &= ~(LOOKUP_OPEN|LOOKUP_CREATE|LOOKUP_EXCL);
	return res;
}

/*
 * Handle the last step of open()
 */
static int do_open(struct nameidata *nd,
		   struct file *file, const struct open_flags *op)
{
	struct vfsmount *__safec_nullable mnt = NULL;
	struct dentry *__safec_nullable dentry;
	struct vfsmount *__safec_nullable path_mnt;
	const struct mnt_idmap *idmap;
	int open_flag = op->open_flag;
	bool do_truncate;
	int acc_mode;
	int error;

	if (!(file->f_mode & (FMODE_OPENED | FMODE_CREATED))) {
		error = complete_walk(nd);
		if (error)
			return error;
	}
	dentry = namei_path_dentry(&nd->path);
	path_mnt = namei_path_mnt(&nd->path);
	if (unlikely(!dentry))
		return -ENOENT;
	if (unlikely(!path_mnt))
		return -ENOENT;
	if (!(file->f_mode & FMODE_CREATED))
		namei_audit_inode_c(namei_nd_name(nd), dentry, 0);
	idmap = namei_mnt_idmap(path_mnt);
	if (open_flag & O_CREAT) {
		struct inode *__safec_nullable sticky_inode;

		if ((open_flag & O_EXCL) && !(file->f_mode & FMODE_CREATED))
			return -EEXIST;
		if (namei_d_is_dir(dentry))
			return -EISDIR;
		sticky_inode = namei_d_backing_inode(dentry);
		if (unlikely(!sticky_inode))
			return -ENOENT;
		error = may_create_in_sticky(idmap, nd, sticky_inode);
		if (unlikely(error))
			return error;
	}

	if ((open_flag & __O_REGULAR) && !namei_d_is_reg(dentry))
		return -EFTYPE;

	if ((nd->flags & LOOKUP_DIRECTORY) && !namei_d_can_lookup(dentry))
		return -ENOTDIR;

	do_truncate = false;
	acc_mode = op->acc_mode;
	if (file->f_mode & FMODE_CREATED) {
		/* Don't check for write permission, don't truncate */
		open_flag &= ~O_TRUNC;
		acc_mode = 0;
	} else if (namei_d_is_reg(dentry) && open_flag & O_TRUNC) {
		error = mnt_want_write(path_mnt);
		if (error)
			return error;
		/*
		 * A dedicated reference is needed because after the call to
		 * vfs_open_consume() we no longer own the reference in nd->path.mnt
		 * while we need to undo write acess below.
		 */
		mnt = mntget(path_mnt);
		do_truncate = true;
	}
	error = may_open(idmap, &nd->path, acc_mode, open_flag);
	if (!error && !(file->f_mode & FMODE_OPENED))
		error = vfs_open_consume(&nd->path, file);
	if (!error)
		error = security_file_post_open(file, op->acc_mode);
	if (!error && do_truncate)
		error = handle_truncate(idmap, file);
	if (unlikely(error > 0)) {
		WARN_ON(1);
		error = -EINVAL;
	}
	if (do_truncate) {
		struct vfsmount *__safec_nullable m = namei_path_mnt(&nd->path);

		if (m) {
			mnt_drop_write(m);
			mntput(m);
		}
	}
	return error;
}

/**
 * vfs_tmpfile - create tmpfile
 * @idmap:	idmap of the mount the inode was found from
 * @parentpath:	pointer to the path of the base directory
 * @file:	file descriptor of the new tmpfile
 * @mode:	mode of the new tmpfile
 *
 * Create a temporary file.
 *
 * If the inode has been found through an idmapped mount the idmap of
 * the vfsmount must be passed through @idmap. This function will then take
 * care to map the inode according to @idmap before checking permissions.
 * On non-idmapped mounts or if permission checking is to be performed on the
 * raw inode simply pass @nop_mnt_idmap.
 */
int vfs_tmpfile(const struct mnt_idmap *idmap,
		const struct path *parentpath,
		struct file *file, umode_t mode)
{
	struct dentry *__safec_nullable parent_dentry = namei_path_dentry(parentpath);
	struct dentry *child;
	struct inode *dir;
	struct inode *inode;
	int error;
	int open_flag = file->f_flags;

	if (unlikely(!parent_dentry))
		return -ENOENT;
	dir = namei_d_inode(parent_dentry);

	/* A tmpfile is I_LINKABLE, so guard its owner like may_o_create(). */
	if (!namei_fsuidgid_has_mapping(namei_inode_sb(dir), idmap))
		return -EOVERFLOW;

	/* we want directory to be writable */
	error = namei_inode_permission_c(idmap, dir, MAY_WRITE | MAY_EXEC);
	if (error)
		return error;
	if (!namei_inode_op(dir)->tmpfile)
		return -EOPNOTSUPP;
	child = namei_d_alloc_c(parent_dentry, &slash_name);
	if (unlikely(!child))
		return -ENOMEM;
	namei_file_set_f_path(file, namei_path_mnt(parentpath), child);
	mode = vfs_prepare_mode(idmap, dir, mode, mode, mode);
	error = namei_inode_tmpfile_c(namei_inode_op(dir), idmap, dir, file, mode);
	namei_dput_c(child);
	if (file->f_mode & FMODE_OPENED)
		fsnotify_open(file);
	if (error)
		return error;
	/* Don't check for other permissions, the inode was just created */
	error = may_open(idmap, namei_file_f_path(file), 0, file->f_flags);
	if (error)
		return error;
	inode = namei_file_inode(file);
	if (!(open_flag & O_EXCL)) {
		spin_lock(&inode->i_lock);
		namei_inode_state_set(inode, I_LINKABLE);
		spin_unlock(&inode->i_lock);
	}
	security_inode_post_create_tmpfile(idmap, inode);
	return 0;
}

/**
 * kernel_tmpfile_open - open a tmpfile for kernel internal use
 * @idmap:	idmap of the mount the inode was found from
 * @parentpath:	path of the base directory
 * @mode:	mode of the new tmpfile
 * @open_flag:	flags
 * @cred:	credentials for open
 *
 * Create and open a temporary file.  The file is not accounted in nr_files,
 * hence this is only for kernel internal use, and must not be installed into
 * file tables or such.
 */
struct file *kernel_tmpfile_open(const struct mnt_idmap *idmap,
				 const struct path *parentpath,
				 umode_t mode, int open_flag,
				 const struct cred *cred)
{
	struct file *__single file;
	int error;

	file = namei_alloc_empty_file_noaccount(open_flag, cred);
	if (namei_file_is_err(file))
		return namei_file_static(file);

	error = namei_vfs_tmpfile_c(idmap, parentpath, file, mode);
	if (error) {
		namei_fput_c(file);
		file = namei_file_err(error);
	}
	return namei_file_static(file);
}
EXPORT_SYMBOL(kernel_tmpfile_open);

static int do_tmpfile(struct nameidata *nd, unsigned flags,
		const struct open_flags *op,
		struct file *file)
{
	struct path path;
	struct vfsmount *__safec_nullable mnt;
	int error = path_lookupat(nd, flags | LOOKUP_DIRECTORY, &path);

	if (unlikely(error))
		return error;
	mnt = namei_path_mnt(&path);
	if (unlikely(!mnt)) {
		error = -ENOENT;
		goto out;
	}
	error = mnt_want_write(mnt);
	if (unlikely(error))
		goto out;
	error = vfs_tmpfile(namei_mnt_idmap(mnt), &path, file, op->mode);
	if (error)
		goto out2;
	{
		struct dentry *__safec_nullable fdentry = namei_file_dentry(file);

		if (likely(fdentry))
			audit_inode(namei_nd_name(nd), fdentry, 0);
	}
out2:
	mnt_drop_write(mnt);
out:
	path_put(&path);
	return error;
}

static int do_o_path(struct nameidata *nd, unsigned flags, struct file *file)
{
	struct path path;
	int error = path_lookupat(nd, flags, &path);
	if (!error) {
		struct dentry *__safec_nullable dentry = namei_path_dentry(&path);

		if (unlikely(!dentry)) {
			error = -ENOENT;
		} else {
			audit_inode(namei_nd_name(nd), dentry, 0);
			error = vfs_open(&path, file);
		}
		path_put(&path);
	}
	return error;
}

__unsafe static __always_inline int
namei_path_openat_walk(struct nameidata *nd, struct file *file,
		       const struct open_flags *op, unsigned flags)
{
	const char *__null_terminated s = path_init(nd, flags);
	int error;

	for (;;) {
		const char *__safec_nullable __null_terminated next;

		error = link_path_walk(s, nd);
		if (error)
			break;
		next = open_last_lookups(nd, file, op);
		if (!next)
			break;
		s = next;
	}
	return error;
}

static struct file *path_openat(struct nameidata *nd,
			const struct open_flags *op, unsigned flags)
{
	struct file *file;
	int error;

	file = namei_alloc_empty_file(op->open_flag, namei_current_cred());
	if (namei_file_is_err(file))
		return file;

	if (unlikely(file->f_flags & __O_TMPFILE)) {
		error = do_tmpfile(nd, flags, op, file);
	} else if (unlikely(file->f_flags & O_PATH)) {
		error = do_o_path(nd, flags, file);
	} else {
		error = namei_path_openat_walk(nd, file, op, flags);
		if (!error)
			error = do_open(nd, file, op);
		terminate_walk(nd);
	}
	if (likely(!error)) {
		if (likely(file->f_mode & FMODE_OPENED))
			return file;
		WARN_ON(1);
		error = -EINVAL;
	}
	fput_close(file);
	if (error == -EOPENSTALE) {
		if (flags & LOOKUP_RCU)
			error = -ECHILD;
		else
			error = -ESTALE;
	}
	return namei_file_err(error);
}

struct file *do_file_open(int dfd, struct filename *pathname,
		const struct open_flags *op)
{
	struct nameidata nd;
	int flags = op->lookup_flags;
	struct file *__single filp;

	if (namei_filename_is_err(pathname))
		return namei_filename_to_file_err(pathname);
	set_nameidata(&nd, dfd, pathname, NULL);
	filp = path_openat(&nd, op, flags | LOOKUP_RCU);
	if (unlikely(filp == namei_file_err(-ECHILD)))
		filp = path_openat(&nd, op, flags);
	if (unlikely(filp == namei_file_err(-ESTALE)))
		filp = path_openat(&nd, op, flags | LOOKUP_REVAL);
	restore_nameidata();
	return namei_file_static(filp);
}

struct file *do_file_open_root(const struct path *root,
		const char *name, const struct open_flags *op)
{
	struct nameidata nd;
	struct filename *filename;
	struct file *__single file;
	struct dentry *__safec_nullable dentry = namei_path_dentry(root);
	int flags = op->lookup_flags;

	if (unlikely(!dentry))
		return namei_file_err(-ENOENT);
	if (namei_d_is_symlink(dentry) && op->intent & LOOKUP_OPEN)
		return namei_file_err(-ELOOP);

	filename = getname_kernel(name);
	if (namei_filename_is_err(filename))
		return namei_filename_to_file_err(filename);

	namei_set_nameidata_c(&nd, -1, filename, root);
	file = path_openat(&nd, op, flags | LOOKUP_RCU);
	if (unlikely(file == namei_file_err(-ECHILD)))
		file = path_openat(&nd, op, flags);
	if (unlikely(file == namei_file_err(-ESTALE)))
		file = path_openat(&nd, op, flags | LOOKUP_REVAL);
	restore_nameidata();
	namei_putname_c(filename);
	return namei_file_static(file);
}

static struct dentry *filename_create(int dfd, struct filename *name,
				      struct path *path, unsigned int lookup_flags)
{
	struct dentry *__single dentry = namei_dentry_err(-EEXIST);
	struct vfsmount *__safec_nullable mnt;
	struct dentry *__safec_nullable parent;
	struct qstr last;
	bool want_dir = lookup_flags & LOOKUP_DIRECTORY;
	unsigned int reval_flag = lookup_flags & LOOKUP_REVAL;
	unsigned int create_flags = LOOKUP_CREATE | LOOKUP_EXCL;
	enum last_type type;
	int error;

	error = filename_parentat(dfd, name, reval_flag, path, &last, &type);
	if (error)
		return namei_dentry_err(error);

	/*
	 * Yucky last component or no last component at all?
	 * (foo/., foo/.., /////)
	 */
	if (unlikely(type != LAST_NORM))
		goto out;

	mnt = namei_path_mnt(path);
	parent = namei_path_dentry(path);
	if (unlikely(!mnt)) {
		dentry = namei_dentry_err(-ENOENT);
		goto out;
	}
	if (unlikely(!parent)) {
		dentry = namei_dentry_err(-ENOENT);
		goto out;
	}

	/* don't fail immediately if it's r/o, at least try to report other errors */
	error = mnt_want_write(mnt);
	/*
	 * Do the final lookup.  Suppress 'create' if there is a trailing
	 * '/', and a directory wasn't requested.
	 */
	if (qstr_has_trailing_char(&last) && !want_dir)
		create_flags &= ~LOOKUP_CREATE;
	parent = namei_path_dentry(path);
	if (unlikely(!parent)) {
		error = -ENOENT;
		goto out_drop_write;
	}
	dentry = start_dirop(parent, &last, reval_flag | create_flags);
	if (namei_dentry_is_err(dentry))
		goto out_drop_write;

	if (unlikely(error))
		goto fail;

	return namei_dentry_static(dentry);
fail:
	end_dirop(dentry);
	dentry = namei_dentry_err(error);
out_drop_write:
	return namei_drop_write_and_put_ret_dentry(path, !error, dentry);
out:
	return namei_path_put_ret_dentry(path, dentry);
}

__unsafe static __always_inline struct dentry *
namei_filename_create_c(int dfd, const struct filename *__safec_nullable name,
			struct path *path, unsigned int lookup_flags)
{
	return filename_create(dfd, (struct filename *)name, path, lookup_flags);
}

struct dentry *start_creating_path(int dfd, const char *pathname,
				   struct path *path, unsigned int lookup_flags)
{
	struct filename *filename = getname_kernel(pathname);
	struct dentry *d = namei_filename_create_c(dfd, filename, path, lookup_flags);

	namei_putname_c(filename);
	return d;
}
EXPORT_SYMBOL(start_creating_path);

/**
 * end_creating_path - finish a code section started by start_creating_path()
 * @path: the path instantiated by start_creating_path()
 * @dentry: the dentry returned by start_creating_path()
 *
 * end_creating_path() will unlock and locks taken by start_creating_path()
 * and drop an references that were taken.  It should only be called
 * if start_creating_path() returned a non-error.
 * If vfs_mkdir() was called and it returned an error, that error *should*
 * be passed to end_creating_path() together with the path.
 */
void end_creating_path(const struct path *path, struct dentry *dentry)
{
	struct vfsmount *__safec_nullable mnt = namei_path_mnt(path);

	end_creating(dentry);
	if (likely(mnt))
		namei_mnt_drop_write_c(mnt);
	path_put(path);
}
EXPORT_SYMBOL(end_creating_path);

inline struct dentry *start_creating_user_path(
	int dfd, const char __user *pathname,
	struct path *path, unsigned int lookup_flags)
{
	struct filename *filename = getname(pathname);
	struct dentry *d = namei_filename_create_c(dfd, filename, path, lookup_flags);

	namei_putname_c(filename);
	return d;
}
EXPORT_SYMBOL(start_creating_user_path);

/**
 * dentry_create - Create and open a file
 * @path: path to create
 * @flags: O\_ flags
 * @mode: mode bits for new file
 * @cred: credentials to use
 *
 * Caller must hold the parent directory's lock, and have prepared
 * a negative dentry, placed in @path->dentry, for the new file.
 *
 * Caller sets @path->mnt to the vfsmount of the filesystem where
 * the new file is to be created. The parent directory and the
 * negative dentry must reside on the same filesystem instance.
 *
 * On success, returns a ``struct file *``. Otherwise an ERR_PTR
 * is returned.
 */
__unsafe static __always_inline int
namei_vfs_open_c(const struct path *path, const struct file *file)
{
	return vfs_open(path, (struct file *)file);
}

__unsafe static __always_inline void
namei_dentry_create_finish(const struct path *path,
			   const struct dentry *orig_dentry,
			   const struct dentry *res, const struct file *file,
			   int error)
{
	struct dentry *mut_res = (struct dentry *)res;
	struct file *mut_file = (struct file *)file;

	if (IS_ERR(mut_res))
		mut_res = (struct dentry *)orig_dentry;
	else
		dput((struct dentry *)orig_dentry);

	if (!error) {
		if (mut_file->f_mode & FMODE_CREATED)
			fsnotify_create(d_inode(mut_res->d_parent), mut_res);
		if (mut_file->f_mode & FMODE_OPENED)
			fsnotify_open(mut_file);
	}
	((struct path *)path)->dentry = mut_res;
}

struct file *dentry_create(struct path *path, int flags, umode_t mode,
			   const struct cred *cred)
{
	struct file *__single file;
	struct dentry *__safec_nullable dentry = namei_path_dentry(path);
	struct vfsmount *__safec_nullable mnt = namei_path_mnt(path);
	struct dentry *orig_dentry;
	struct dentry *dir;
	struct inode *dir_inode;
	const struct mnt_idmap *idmap;
	int error, create_error;

	if (unlikely(!dentry))
		return namei_file_err(-ENOENT);
	if (unlikely(!mnt))
		return namei_file_err(-ENOENT);
	orig_dentry = dentry;
	dir = namei_d_parent(dentry);
	dir_inode = namei_d_inode(dir);

	file = namei_alloc_empty_file(flags, cred);
	if (namei_file_is_err(file))
		return namei_file_static(file);

	idmap = namei_mnt_idmap(mnt);

	if (namei_inode_op(dir_inode)->atomic_open) {
		struct dentry *res;

		namei_path_set_dentry(path, dir);
		mode = vfs_prepare_mode(idmap, dir_inode, mode, S_IALLUGO, S_IFREG);

		create_error = namei_may_o_create_c(idmap, path, dentry, mode);
		if (create_error)
			flags &= ~O_CREAT;

		/* atomic_open will dput(dentry) on error */
		namei_dget(orig_dentry);
		res = namei_call_atomic_open_c(path, dentry, file, flags, mode,
					       create_error);
		error = namei_dentry_ptr_err_or_zero(res);
		namei_dentry_create_finish(path, orig_dentry, res, file, error);

	} else {
		error = namei_vfs_create_no_deleg(namei_mnt_idmap(mnt), dentry, mode);
		if (!error)
			error = namei_vfs_open_c(path, file);
		if (!error)
			file->f_mode |= FMODE_CREATED;
	}
	if (unlikely(error)) {
		namei_fput_c(file);
		return namei_file_err(error);
	}

	return namei_file_static(file);
}
EXPORT_SYMBOL(dentry_create);

/**
 * vfs_mknod - create device node or file
 * @idmap:		idmap of the mount the inode was found from
 * @dir:		inode of the parent directory
 * @dentry:		dentry of the child device node
 * @mode:		mode of the child device node
 * @dev:		device number of device to create
 * @delegated_inode:	returns parent inode, if the inode is delegated.
 *
 * Create a device node or file.
 *
 * If the inode has been found through an idmapped mount the idmap of
 * the vfsmount must be passed through @idmap. This function will then take
 * care to map the inode according to @idmap before checking permissions.
 * On non-idmapped mounts or if permission checking is to be performed on the
 * raw inode simply pass @nop_mnt_idmap.
 */
int vfs_mknod(const struct mnt_idmap *idmap, struct inode *dir,
	      struct dentry *dentry, umode_t mode, dev_t dev,
	      struct delegated_inode *delegated_inode)
{
	bool is_whiteout = S_ISCHR(mode) && dev == WHITEOUT_DEV;
	int error = may_create_dentry(idmap, dir, dentry);

	if (error)
		return error;

	if ((S_ISCHR(mode) || S_ISBLK(mode)) && !is_whiteout &&
	    !capable(CAP_MKNOD))
		return -EPERM;

	if (!namei_inode_op(dir)->mknod)
		return -EPERM;

	mode = vfs_prepare_mode(idmap, dir, mode, mode, mode);
	error = devcgroup_inode_mknod(mode, dev);
	if (error)
		return error;

	error = security_inode_mknod(idmap, dir, dentry, mode, dev);
	if (error)
		return error;

	error = try_break_deleg(dir, LEASE_BREAK_DIR_CREATE, delegated_inode);
	if (error)
		return error;

	error = namei_inode_op(dir)->mknod(idmap, dir, dentry, mode, dev);
	if (!error)
		fsnotify_create(dir, dentry);
	return error;
}
EXPORT_SYMBOL(vfs_mknod);

static int may_mknod(umode_t mode)
{
	switch (mode & S_IFMT) {
	case S_IFREG:
	case S_IFCHR:
	case S_IFBLK:
	case S_IFIFO:
	case S_IFSOCK:
	case 0: /* zero mode translates to S_IFREG */
		return 0;
	case S_IFDIR:
		return -EPERM;
	default:
		return -EINVAL;
	}
}

int filename_mknodat(int dfd, struct filename *name, umode_t mode,
		     unsigned int dev)
{
	struct delegated_inode di = { };
	const struct mnt_idmap *idmap;
	struct dentry *dentry;
	struct path path;
	int error;
	unsigned int lookup_flags = 0;

	error = may_mknod(mode);
	if (error)
		return error;
retry:
	dentry = filename_create(dfd, name, &path, lookup_flags);
	if (namei_dentry_is_err(dentry))
		return namei_dentry_ptr_err(dentry);

	{
		struct dentry *__safec_nullable dir_dentry = namei_path_dentry(&path);
		struct vfsmount *__safec_nullable mnt = namei_path_mnt(&path);

		if (unlikely(!dir_dentry)) {
			error = -ENOENT;
			goto out2;
		}
		if (unlikely(!mnt)) {
			error = -ENOENT;
			goto out2;
		}
		error = security_path_mknod(&path, dentry,
				mode_strip_umask(namei_d_inode(dir_dentry), mode), dev);
		if (error)
			goto out2;

		idmap = namei_mnt_idmap(mnt);
		switch (mode & S_IFMT) {
			case 0: case S_IFREG:
				error = vfs_create(idmap, dentry, mode, &di);
				if (!error)
					security_path_post_mknod(idmap, dentry);
				break;
			case S_IFCHR: case S_IFBLK:
				error = vfs_mknod(idmap, namei_d_inode(dir_dentry),
						  dentry, mode, new_decode_dev(dev), &di);
				break;
			case S_IFIFO: case S_IFSOCK:
				error = vfs_mknod(idmap, namei_d_inode(dir_dentry),
						  dentry, mode, 0, &di);
				break;
		}
	}
out2:
	end_creating_path(&path, dentry);
	if (is_delegated(&di)) {
		error = break_deleg_wait(&di);
		if (!error)
			goto retry;
	}
	if (retry_estale(error, lookup_flags)) {
		lookup_flags |= LOOKUP_REVAL;
		goto retry;
	}
	return error;
}

__unsafe static __always_inline int
namei_filename_mknodat_c(int dfd, const struct filename *__safec_nullable name,
			 umode_t mode, unsigned int dev)
{
	return filename_mknodat(dfd, (struct filename *)name, mode, dev);
}

SYSCALL_DEFINE4(mknodat, int, dfd, const char __user *, filename, umode_t, mode,
		unsigned int, dev)
{
	struct filename *name = getname(filename);
	int err = namei_filename_mknodat_c(dfd, name, mode, dev);

	namei_putname_c(name);
	return err;
}

SYSCALL_DEFINE3(mknod, const char __user *, filename, umode_t, mode, unsigned, dev)
{
	struct filename *name = getname(filename);
	int err = namei_filename_mknodat_c(AT_FDCWD, name, mode, dev);

	namei_putname_c(name);
	return err;
}

/**
 * vfs_mkdir - create directory returning correct dentry if possible
 * @idmap:		idmap of the mount the inode was found from
 * @dir:		inode of the parent directory
 * @dentry:		dentry of the child directory
 * @mode:		mode of the child directory
 * @delegated_inode:	returns parent inode, if the inode is delegated.
 *
 * Create a directory.
 *
 * If the inode has been found through an idmapped mount the idmap of
 * the vfsmount must be passed through @idmap. This function will then take
 * care to map the inode according to @idmap before checking permissions.
 * On non-idmapped mounts or if permission checking is to be performed on the
 * raw inode simply pass @nop_mnt_idmap.
 *
 * In the event that the filesystem does not use the *@dentry but leaves it
 * negative or unhashes it and possibly splices a different one returning it,
 * the original dentry is dput() and the alternate is returned.
 *
 * In case of an error the dentry is dput() and an ERR_PTR() is returned.
 */
struct dentry *vfs_mkdir(const struct mnt_idmap *idmap, struct inode *dir,
			 struct dentry *dentry, umode_t mode,
			 struct delegated_inode *delegated_inode)
{
	int error;
	unsigned max_links = namei_inode_sb(dir)->s_max_links;
	struct dentry *de;

	error = may_create_dentry(idmap, dir, dentry);
	if (error)
		goto err;

	error = -EPERM;
	if (!namei_inode_op(dir)->mkdir)
		goto err;

	mode = vfs_prepare_mode(idmap, dir, mode, S_IRWXUGO | S_ISVTX, S_IFDIR);
	error = security_inode_mkdir(idmap, dir, dentry, mode);
	if (error)
		goto err;

	error = -EMLINK;
	if (max_links && dir->i_nlink >= max_links)
		goto err;

	error = try_break_deleg(dir, LEASE_BREAK_DIR_CREATE, delegated_inode);
	if (error)
		goto err;

	de = namei_inode_op(dir)->mkdir(idmap, dir, dentry, mode);
	error = namei_dentry_ptr_err(de);
	if (namei_dentry_is_err(de))
		goto err;
	if (de) {
		dput(dentry);
		namei_fsnotify_mkdir_c(dir, de);
		return de;
	}
	fsnotify_mkdir(dir, dentry);
	return namei_dentry_static(dentry);

err:
	end_creating(dentry);
	return namei_dentry_err(error);
}
EXPORT_SYMBOL(vfs_mkdir);

int filename_mkdirat(int dfd, struct filename *name, umode_t mode)
{
	struct dentry *dentry;
	struct path path;
	int error;
	unsigned int lookup_flags = LOOKUP_DIRECTORY;
	struct delegated_inode delegated_inode = { };

retry:
	dentry = filename_create(dfd, name, &path, lookup_flags);
	if (namei_dentry_is_err(dentry))
		return namei_dentry_ptr_err(dentry);

	{
		struct dentry *__safec_nullable dir_dentry = namei_path_dentry(&path);
		struct vfsmount *__safec_nullable mnt = namei_path_mnt(&path);

		if (unlikely(!dir_dentry)) {
			error = -ENOENT;
			end_creating_path(&path, dentry);
		} else if (unlikely(!mnt)) {
			error = -ENOENT;
			end_creating_path(&path, dentry);
		} else {
			error = security_path_mkdir(&path, dentry,
					mode_strip_umask(namei_d_inode(dir_dentry), mode));
			if (!error) {
				struct dentry *mkdir_dentry = vfs_mkdir(namei_mnt_idmap(mnt),
									namei_d_inode(dir_dentry),
									dentry, mode,
									&delegated_inode);
				if (namei_dentry_is_err(mkdir_dentry)) {
					error = namei_dentry_ptr_err(mkdir_dentry);
					mnt = namei_path_mnt(&path);
					if (likely(mnt))
						mnt_drop_write(mnt);
					path_put(&path);
				} else {
					end_creating_path(&path, mkdir_dentry);
				}
			} else {
				end_creating_path(&path, dentry);
			}
		}
	}
	if (is_delegated(&delegated_inode)) {
		error = break_deleg_wait(&delegated_inode);
		if (!error)
			goto retry;
	}
	if (retry_estale(error, lookup_flags)) {
		lookup_flags |= LOOKUP_REVAL;
		goto retry;
	}
	return error;
}

__unsafe static __always_inline int
namei_filename_mkdirat_c(int dfd, const struct filename *__safec_nullable name,
			 umode_t mode)
{
	return filename_mkdirat(dfd, (struct filename *)name, mode);
}

SYSCALL_DEFINE3(mkdirat, int, dfd, const char __user *, pathname, umode_t, mode)
{
	struct filename *name = getname(pathname);
	int err = namei_filename_mkdirat_c(dfd, name, mode);

	namei_putname_c(name);
	return err;
}

SYSCALL_DEFINE2(mkdir, const char __user *, pathname, umode_t, mode)
{
	struct filename *name = getname(pathname);
	int err = namei_filename_mkdirat_c(AT_FDCWD, name, mode);

	namei_putname_c(name);
	return err;
}

/**
 * vfs_rmdir - remove directory
 * @idmap:		idmap of the mount the inode was found from
 * @dir:		inode of the parent directory
 * @dentry:		dentry of the child directory
 * @delegated_inode:	returns parent inode, if it's delegated.
 *
 * Remove a directory.
 *
 * If the inode has been found through an idmapped mount the idmap of
 * the vfsmount must be passed through @idmap. This function will then take
 * care to map the inode according to @idmap before checking permissions.
 * On non-idmapped mounts or if permission checking is to be performed on the
 * raw inode simply pass @nop_mnt_idmap.
 */
int vfs_rmdir(const struct mnt_idmap *idmap, struct inode *dir,
	      struct dentry *dentry, struct delegated_inode *delegated_inode)
{
	int error = may_delete_dentry(idmap, dir, dentry, true);

	if (error)
		return error;

	if (!namei_inode_op(dir)->rmdir)
		return -EPERM;

	namei_dget(dentry);
	namei_inode_lock(namei_d_inode(dentry));

	error = -EBUSY;
	if (is_local_mountpoint(dentry) ||
	    (namei_d_inode(dentry)->i_flags & S_KERNEL_FILE))
		goto out;

	error = security_inode_rmdir(dir, dentry);
	if (error)
		goto out;

	error = try_break_deleg(dir, LEASE_BREAK_DIR_DELETE, delegated_inode);
	if (error)
		goto out;

	error = namei_inode_op(dir)->rmdir(dir, dentry);
	if (error)
		goto out;

	shrink_dcache_parent(dentry);
	namei_d_inode(dentry)->i_flags |= S_DEAD;
	namei_dont_mount(dentry);
	detach_mounts(dentry);

out:
	namei_inode_unlock(namei_d_inode(dentry));
	dput(dentry);
	if (!error)
		d_delete_notify(dir, dentry);
	return error;
}
EXPORT_SYMBOL(vfs_rmdir);

int filename_rmdir(int dfd, struct filename *name)
{
	int error;
	struct vfsmount *__safec_nullable mnt;
	struct dentry *__safec_nullable dir_dentry;
	struct dentry *dentry;
	struct path path;
	struct qstr last;
	enum last_type type;
	unsigned int lookup_flags = 0;
	struct delegated_inode delegated_inode = { };
retry:
	error = filename_parentat(dfd, name, lookup_flags, &path, &last, &type);
	if (error)
		return error;

	switch (type) {
	case LAST_NORM:
		break;
	case LAST_DOTDOT:
		error = -ENOTEMPTY;
		goto exit2;
	case LAST_DOT:
		error = -EINVAL;
		goto exit2;
	case LAST_ROOT:
		error = -EBUSY;
		goto exit2;
	}

	mnt = namei_path_mnt(&path);
	dir_dentry = namei_path_dentry(&path);
	if (unlikely(!mnt)) {
		error = -ENOENT;
		goto exit2;
	}
	if (unlikely(!dir_dentry)) {
		error = -ENOENT;
		goto exit2;
	}

	error = mnt_want_write(mnt);
	if (error)
		goto exit2;

	dir_dentry = namei_path_dentry(&path);
	if (unlikely(!dir_dentry)) {
		error = -ENOENT;
		goto exit3;
	}
	dentry = start_dirop(dir_dentry, &last, lookup_flags);
	error = namei_dentry_ptr_err(dentry);
	if (namei_dentry_is_err(dentry))
		goto exit3;
	error = namei_security_path_rmdir_c(&path, dentry);
	if (error)
		goto exit4;
	mnt = namei_path_mnt(&path);
	if (unlikely(!mnt)) {
		error = -ENOENT;
		goto exit4;
	}
	error = namei_vfs_rmdir_c(namei_mnt_idmap(mnt), namei_d_inode(dir_dentry),
				  dentry, &delegated_inode);
exit4:
	end_dirop(dentry);
exit3:
	mnt = namei_path_mnt(&path);
	if (likely(mnt))
		mnt_drop_write(mnt);
exit2:
	path_put(&path);
	if (is_delegated(&delegated_inode)) {
		error = break_deleg_wait(&delegated_inode);
		if (!error)
			goto retry;
	}
	if (retry_estale(error, lookup_flags)) {
		lookup_flags |= LOOKUP_REVAL;
		goto retry;
	}
	return error;
}

__unsafe static __always_inline int
namei_filename_rmdir_c(int dfd, const struct filename *__safec_nullable name)
{
	return filename_rmdir(dfd, (struct filename *)name);
}

SYSCALL_DEFINE1(rmdir, const char __user *, pathname)
{
	struct filename *name = getname(pathname);
	int err = namei_filename_rmdir_c(AT_FDCWD, name);

	namei_putname_c(name);
	return err;
}

/**
 * vfs_unlink - unlink a filesystem object
 * @idmap:	idmap of the mount the inode was found from
 * @dir:	parent directory
 * @dentry:	victim
 * @delegated_inode: returns victim inode, if the inode is delegated.
 *
 * The caller must hold dir->i_rwsem exclusively.
 *
 * If vfs_unlink discovers a delegation, it will return -EWOULDBLOCK and
 * return a reference to the inode in delegated_inode.  The caller
 * should then break the delegation on that inode and retry.  Because
 * breaking a delegation may take a long time, the caller should drop
 * dir->i_rwsem before doing so.
 *
 * Alternatively, a caller may pass NULL for delegated_inode.  This may
 * be appropriate for callers that expect the underlying filesystem not
 * to be NFS exported.
 *
 * If the inode has been found through an idmapped mount the idmap of
 * the vfsmount must be passed through @idmap. This function will then take
 * care to map the inode according to @idmap before checking permissions.
 * On non-idmapped mounts or if permission checking is to be performed on the
 * raw inode simply pass @nop_mnt_idmap.
 */
int vfs_unlink(const struct mnt_idmap *idmap, struct inode *dir,
	       struct dentry *dentry, struct delegated_inode *delegated_inode)
{
	int error = may_delete_dentry(idmap, dir, dentry, false);
	struct inode *target;

	if (error)
		return error;

	if (!namei_inode_op(dir)->unlink)
		return -EPERM;

	target = namei_d_inode(dentry);
	namei_inode_lock(target);
	if (IS_SWAPFILE(target))
		error = -EPERM;
	else if (is_local_mountpoint(dentry))
		error = -EBUSY;
	else {
		error = security_inode_unlink(dir, dentry);
		if (!error) {
			error = try_break_deleg(dir, LEASE_BREAK_DIR_DELETE, delegated_inode);
			if (error)
				goto out;
			target = namei_d_inode(dentry);
			error = try_break_deleg(target, 0, delegated_inode);
			if (error)
				goto out;
			error = namei_inode_op(dir)->unlink(dir, dentry);
			if (!error) {
				namei_dont_mount(dentry);
				detach_mounts(dentry);
			}
		}
	}
out:
	namei_inode_unlock(namei_d_inode(dentry));

	/* We don't d_delete() NFS sillyrenamed files--they still exist. */
	if (!error && dentry->d_flags & DCACHE_NFSFS_RENAMED) {
		fsnotify_unlink(dir, dentry);
	} else if (!error) {
		target = namei_d_inode(dentry);
		if (target)
			fsnotify_link_count(target);
		d_delete_notify(dir, dentry);
	}

	return error;
}
EXPORT_SYMBOL(vfs_unlink);

/*
 * Make sure that the actual truncation of the file will occur outside its
 * directory's i_rwsem.  Truncate can take a long time if there is a lot of
 * writeout happening, and we don't want to prevent access to the directory
 * while waiting on the I/O.
 */
int filename_unlinkat(int dfd, struct filename *name)
{
	int error;
	struct vfsmount *__safec_nullable mnt;
	struct dentry *__safec_nullable dir_dentry;
	struct dentry *dentry;
	struct path path;
	struct qstr last;
	enum last_type type;
	struct inode *inode;
	struct delegated_inode delegated_inode = { };
	unsigned int lookup_flags = 0;
retry:
	error = filename_parentat(dfd, name, lookup_flags, &path, &last, &type);
	if (error)
		return error;

	error = -EISDIR;
	if (type != LAST_NORM)
		goto exit_path_put;

	mnt = namei_path_mnt(&path);
	dir_dentry = namei_path_dentry(&path);
	if (unlikely(!mnt)) {
		error = -ENOENT;
		goto exit_path_put;
	}
	if (unlikely(!dir_dentry)) {
		error = -ENOENT;
		goto exit_path_put;
	}

	error = mnt_want_write(mnt);
	if (error)
		goto exit_path_put;
retry_deleg:
	dir_dentry = namei_path_dentry(&path);
	if (unlikely(!dir_dentry)) {
		error = -ENOENT;
		goto exit_drop_write;
	}
	dentry = start_dirop(dir_dentry, &last, lookup_flags);
	error = namei_dentry_ptr_err(dentry);
	if (namei_dentry_is_err(dentry))
		goto exit_drop_write;

	/* Why not before? Because we want correct error value */
	if (unlikely(qstr_has_trailing_char(&last))) {
		if (namei_d_is_dir(dentry))
			error = -EISDIR;
		else
			error = -ENOTDIR;
		end_dirop(dentry);
		goto exit_drop_write;
	}
	inode = namei_d_inode(dentry);
	ihold(inode);
	error = namei_security_path_unlink_c(&path, dentry);
	if (error)
		goto exit_end_dirop;
	mnt = namei_path_mnt(&path);
	if (unlikely(!mnt)) {
		error = -ENOENT;
		goto exit_end_dirop;
	}
	error = namei_vfs_unlink_c(namei_mnt_idmap(mnt), namei_d_inode(dir_dentry),
				   dentry, &delegated_inode);
exit_end_dirop:
	namei_end_dirop_and_iput(dentry, inode);	/* truncate the inode here */
	if (is_delegated(&delegated_inode)) {
		error = break_deleg_wait(&delegated_inode);
		if (!error)
			goto retry_deleg;
	}
exit_drop_write:
	mnt = namei_path_mnt(&path);
	if (likely(mnt))
		mnt_drop_write(mnt);
exit_path_put:
	path_put(&path);
	if (retry_estale(error, lookup_flags)) {
		lookup_flags |= LOOKUP_REVAL;
		goto retry;
	}
	return error;
}

__unsafe static __always_inline int
namei_filename_unlinkat_c(int dfd, const struct filename *__safec_nullable name)
{
	return filename_unlinkat(dfd, (struct filename *)name);
}

SYSCALL_DEFINE3(unlinkat, int, dfd, const char __user *, pathname, int, flag)
{
	struct filename *name;
	int err;

	if ((flag & ~AT_REMOVEDIR) != 0)
		return -EINVAL;

	name = getname(pathname);
	if (flag & AT_REMOVEDIR)
		err = namei_filename_rmdir_c(dfd, name);
	else
		err = namei_filename_unlinkat_c(dfd, name);
	namei_putname_c(name);
	return err;
}

SYSCALL_DEFINE1(unlink, const char __user *, pathname)
{
	struct filename *name = getname(pathname);
	int err = namei_filename_unlinkat_c(AT_FDCWD, name);

	namei_putname_c(name);
	return err;
}

/**
 * vfs_symlink - create symlink
 * @idmap:	idmap of the mount the inode was found from
 * @dir:	inode of the parent directory
 * @dentry:	dentry of the child symlink file
 * @oldname:	name of the file to link to
 * @delegated_inode: returns victim inode, if the inode is delegated.
 *
 * Create a symlink.
 *
 * If the inode has been found through an idmapped mount the idmap of
 * the vfsmount must be passed through @idmap. This function will then take
 * care to map the inode according to @idmap before checking permissions.
 * On non-idmapped mounts or if permission checking is to be performed on the
 * raw inode simply pass @nop_mnt_idmap.
 */
int vfs_symlink(const struct mnt_idmap *idmap, struct inode *dir,
		struct dentry *dentry, const char *oldname,
		struct delegated_inode *delegated_inode)
{
	int error;

	error = may_create_dentry(idmap, dir, dentry);
	if (error)
		return error;

	if (!namei_inode_op(dir)->symlink)
		return -EPERM;

	error = security_inode_symlink(idmap, dir, dentry, oldname);
	if (error)
		return error;

	error = try_break_deleg(dir, LEASE_BREAK_DIR_CREATE, delegated_inode);
	if (error)
		return error;

	error = namei_inode_op(dir)->symlink(idmap, dir, dentry, oldname);
	if (!error)
		fsnotify_create(dir, dentry);
	return error;
}
EXPORT_SYMBOL(vfs_symlink);

int filename_symlinkat(struct filename *from, int newdfd, struct filename *to)
{
	int error;
	struct dentry *dentry;
	struct path path;
	unsigned int lookup_flags = 0;
	struct delegated_inode delegated_inode = { };

	if (namei_filename_is_err(from))
		return namei_filename_ptr_err(from);

retry:
	dentry = filename_create(newdfd, to, &path, lookup_flags);
	if (namei_dentry_is_err(dentry))
		return namei_dentry_ptr_err(dentry);

	{
		struct vfsmount *__safec_nullable mnt = namei_path_mnt(&path);
		struct dentry *__safec_nullable dir_dentry = namei_path_dentry(&path);

		if (unlikely(!mnt)) {
			error = -ENOENT;
		} else if (unlikely(!dir_dentry)) {
			error = -ENOENT;
		} else {
			error = security_path_symlink(&path, dentry, namei_filename_name(from));
			if (!error)
				error = vfs_symlink(namei_mnt_idmap(mnt),
						    namei_d_inode(dir_dentry),
						    dentry, namei_filename_name(from),
						    &delegated_inode);
		}
	}
	end_creating_path(&path, dentry);
	if (is_delegated(&delegated_inode)) {
		error = break_deleg_wait(&delegated_inode);
		if (!error)
			goto retry;
	}
	if (retry_estale(error, lookup_flags)) {
		lookup_flags |= LOOKUP_REVAL;
		goto retry;
	}
	return error;
}

__unsafe static __always_inline int
namei_filename_symlinkat_c(const struct filename *__safec_nullable oldname,
			   int newdfd,
			   const struct filename *__safec_nullable newname)
{
	return filename_symlinkat((struct filename *)oldname, newdfd,
				  (struct filename *)newname);
}

SYSCALL_DEFINE3(symlinkat, const char __user *, oldname,
		int, newdfd, const char __user *, newname)
{
	struct filename *old = getname(oldname);
	struct filename *new = getname(newname);
	int err = namei_filename_symlinkat_c(old, newdfd, new);

	namei_putname_c(new);
	namei_putname_c(old);
	return err;
}

SYSCALL_DEFINE2(symlink, const char __user *, oldname, const char __user *, newname)
{
	struct filename *old = getname(oldname);
	struct filename *new = getname(newname);
	int err = namei_filename_symlinkat_c(old, AT_FDCWD, new);

	namei_putname_c(new);
	namei_putname_c(old);
	return err;
}

/**
 * vfs_link - create a new link
 * @old_dentry:	object to be linked
 * @idmap:	idmap of the mount
 * @dir:	new parent
 * @new_dentry:	where to create the new link
 * @delegated_inode: returns inode needing a delegation break
 *
 * The caller must hold dir->i_rwsem exclusively.
 *
 * If vfs_link discovers a delegation on the to-be-linked file in need
 * of breaking, it will return -EWOULDBLOCK and return a reference to the
 * inode in delegated_inode.  The caller should then break the delegation
 * and retry.  Because breaking a delegation may take a long time, the
 * caller should drop the i_rwsem before doing so.
 *
 * Alternatively, a caller may pass NULL for delegated_inode.  This may
 * be appropriate for callers that expect the underlying filesystem not
 * to be NFS exported.
 *
 * If the inode has been found through an idmapped mount the idmap of
 * the vfsmount must be passed through @idmap. This function will then take
 * care to map the inode according to @idmap before checking permissions.
 * On non-idmapped mounts or if permission checking is to be performed on the
 * raw inode simply pass @nop_mnt_idmap.
 */
int vfs_link(struct dentry *old_dentry, const struct mnt_idmap *idmap,
	     struct inode *dir, struct dentry *new_dentry,
	     struct delegated_inode *delegated_inode)
{
	struct inode *__safec_nullable inode = namei_dentry_inode(old_dentry);
	unsigned max_links = namei_inode_sb(dir)->s_max_links;
	int error;

	if (!inode)
		return -ENOENT;

	error = may_create_dentry(idmap, dir, new_dentry);
	if (error)
		return error;

	if (namei_inode_sb(dir) != namei_inode_sb(inode))
		return -EXDEV;

	/*
	 * A link to an append-only or immutable file cannot be created.
	 */
	if (IS_APPEND(inode) || IS_IMMUTABLE(inode))
		return -EPERM;
	/*
	 * Updating the link count will likely cause i_uid and i_gid to
	 * be written back improperly if their true value is unknown to
	 * the vfs.
	 */
	if (namei_has_unmapped_id(idmap, inode))
		return -EPERM;
	if (!namei_inode_op(dir)->link)
		return -EPERM;
	if (S_ISDIR(inode->i_mode))
		return -EPERM;

	error = security_inode_link(idmap, old_dentry, dir, new_dentry);
	if (error)
		return error;

	inode = namei_d_inode(old_dentry);
	if (unlikely(!inode))
		return -ENOENT;
	namei_inode_lock(inode);
	/* Make sure we don't allow creating hardlink to an unlinked file */
	if (inode->i_nlink == 0 && !(namei_inode_state_read_once(inode) & I_LINKABLE))
		error =  -ENOENT;
	else if (max_links && inode->i_nlink >= max_links)
		error = -EMLINK;
	else {
		error = try_break_deleg(dir, LEASE_BREAK_DIR_CREATE, delegated_inode);
		if (!error)
			error = try_break_deleg(inode, 0, delegated_inode);
		if (!error)
			error = namei_inode_op(dir)->link(old_dentry, dir, new_dentry);
	}

	if (!error) {
		inode = namei_d_inode(old_dentry);
		if (inode && (namei_inode_state_read_once(inode) & I_LINKABLE)) {
			spin_lock(&inode->i_lock);
			namei_inode_state_clear(inode, I_LINKABLE);
			spin_unlock(&inode->i_lock);
		}
	}
	inode = namei_d_inode(old_dentry);
	if (inode)
		namei_inode_unlock(inode);
	if (!error && inode)
		fsnotify_link(dir, inode, new_dentry);
	return error;
}
EXPORT_SYMBOL(vfs_link);

/*
 * Hardlinks are often used in delicate situations.  We avoid
 * security-related surprises by not following symlinks on the
 * newname.  --KAB
 *
 * We don't follow them on the oldname either to be compatible
 * with linux 2.0, and to avoid hard-linking to directories
 * and other special files.  --ADM
*/
int filename_linkat(int olddfd, struct filename *old,
		    int newdfd, struct filename *new, int flags)
{
	const struct mnt_idmap *idmap;
	struct vfsmount *__safec_nullable new_mnt;
	struct dentry *__safec_nullable old_dentry;
	struct dentry *__safec_nullable new_dir_dentry;
	struct dentry *new_dentry;
	struct path old_path, new_path;
	struct delegated_inode delegated_inode = { };
	int how = 0;
	int error;

	if ((flags & ~(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH)) != 0)
		return -EINVAL;
	/*
	 * To use null names we require CAP_DAC_READ_SEARCH or
	 * that the open-time creds of the dfd matches current.
	 * This ensures that not everyone will be able to create
	 * a hardlink using the passed file descriptor.
	 */
	if (flags & AT_EMPTY_PATH)
		how |= LOOKUP_LINKAT_EMPTY;

	if (flags & AT_SYMLINK_FOLLOW)
		how |= LOOKUP_FOLLOW;
retry:
	error = filename_lookup(olddfd, old, how, &old_path, NULL);
	if (error)
		return error;

	new_dentry = filename_create(newdfd, new, &new_path,
					(how & LOOKUP_REVAL));
	error = namei_dentry_ptr_err(new_dentry);
	if (namei_dentry_is_err(new_dentry))
		goto out_putpath;

	error = -EXDEV;
	if (namei_path_mnt(&old_path) != namei_path_mnt(&new_path))
		goto out_dput;
	new_mnt = namei_path_mnt(&new_path);
	old_dentry = namei_path_dentry(&old_path);
	new_dir_dentry = namei_path_dentry(&new_path);
	if (unlikely(!new_mnt)) {
		error = -ENOENT;
		goto out_dput;
	}
	if (unlikely(!old_dentry)) {
		error = -ENOENT;
		goto out_dput;
	}
	if (unlikely(!new_dir_dentry)) {
		error = -ENOENT;
		goto out_dput;
	}
	idmap = namei_mnt_idmap(new_mnt);
	error = may_linkat(idmap, &old_path);
	if (unlikely(error))
		goto out_dput;
	error = security_path_link(old_dentry, &new_path, new_dentry);
	if (error)
		goto out_dput;
	error = vfs_link(old_dentry, idmap, namei_d_inode(new_dir_dentry),
			 new_dentry, &delegated_inode);
out_dput:
	end_creating_path(&new_path, new_dentry);
	if (is_delegated(&delegated_inode)) {
		error = break_deleg_wait(&delegated_inode);
		if (!error) {
			path_put(&old_path);
			goto retry;
		}
	}
	if (retry_estale(error, how)) {
		path_put(&old_path);
		how |= LOOKUP_REVAL;
		goto retry;
	}
out_putpath:
	path_put(&old_path);
	return error;
}

__unsafe static __always_inline int
namei_filename_linkat_c(int olddfd,
			const struct filename *__safec_nullable oldname,
			int newdfd,
			const struct filename *__safec_nullable newname,
			int flags)
{
	return filename_linkat(olddfd, (struct filename *)oldname, newdfd,
			       (struct filename *)newname, flags);
}

SYSCALL_DEFINE5(linkat, int, olddfd, const char __user *, oldname,
		int, newdfd, const char __user *, newname, int, flags)
{
	struct filename *old = getname_uflags(oldname, flags);
	struct filename *new = getname(newname);
	int err = namei_filename_linkat_c(olddfd, old, newdfd, new, flags);

	namei_putname_c(new);
	namei_putname_c(old);
	return err;
}

SYSCALL_DEFINE2(link, const char __user *, oldname, const char __user *, newname)
{
	struct filename *old = getname(oldname);
	struct filename *new = getname(newname);
	int err = namei_filename_linkat_c(AT_FDCWD, old, AT_FDCWD, new, 0);

	namei_putname_c(new);
	namei_putname_c(old);
	return err;
}

/**
 * vfs_rename - rename a filesystem object
 * @rd:		pointer to &struct renamedata info
 *
 * The caller must hold multiple mutexes--see lock_rename()).
 *
 * If vfs_rename discovers a delegation in need of breaking at either
 * the source or destination, it will return -EWOULDBLOCK and return a
 * reference to the inode in delegated_inode.  The caller should then
 * break the delegation and retry.  Because breaking a delegation may
 * take a long time, the caller should drop all locks before doing
 * so.
 *
 * Alternatively, a caller may pass NULL for delegated_inode.  This may
 * be appropriate for callers that expect the underlying filesystem not
 * to be NFS exported.
 *
 * The worst of all namespace operations - renaming directory. "Perverted"
 * doesn't even start to describe it. Somebody in UCB had a heck of a trip...
 * Problems:
 *
 *	a) we can get into loop creation.
 *	b) race potential - two innocent renames can create a loop together.
 *	   That's where 4.4BSD screws up. Current fix: serialization on
 *	   sb->s_vfs_rename_mutex. We might be more accurate, but that's another
 *	   story.
 *	c) we may have to lock up to _four_ objects - parents and victim (if it exists),
 *	   and source (if it's a non-directory or a subdirectory that moves to
 *	   different parent).
 *	   And that - after we got ->i_rwsem on parents (until then we don't know
 *	   whether the target exists).  Solution: try to be smart with locking
 *	   order for inodes.  We rely on the fact that tree topology may change
 *	   only under ->s_vfs_rename_mutex _and_ that parent of the object we
 *	   move will be locked.  Thus we can rank directories by the tree
 *	   (ancestors first) and rank all non-directories after them.
 *	   That works since everybody except rename does "lock parent, lookup,
 *	   lock child" and rename is under ->s_vfs_rename_mutex.
 *	   HOWEVER, it relies on the assumption that any object with ->lookup()
 *	   has no more than 1 dentry.  If "hybrid" objects will ever appear,
 *	   we'd better make sure that there's no link(2) for them.
 *	d) conversion from fhandle to dentry may come in the wrong moment - when
 *	   we are removing the target. Solution: we will have to grab ->i_rwsem
 *	   in the fhandle_to_dentry code. [FIXME - current nfsfh.c relies on
 *	   ->i_rwsem on parents, which works but leads to some truly excessive
 *	   locking].
 */
__unsafe static __always_inline int
namei_may_delete_dentry_c(const struct mnt_idmap *idmap,
			  const struct inode *dir, const struct dentry *victim,
			  bool isdir)
{
	return may_delete_dentry(idmap, (struct inode *)dir,
				 (struct dentry *)victim, isdir);
}

__unsafe static __always_inline int
namei_security_inode_rename_c(const struct inode *old_dir,
			      const struct dentry *old_dentry,
			      const struct inode *new_dir,
			      const struct dentry *new_dentry,
			      unsigned int flags)
{
	return security_inode_rename((struct inode *)old_dir,
				     (struct dentry *)old_dentry,
				     (struct inode *)new_dir,
				     (struct dentry *)new_dentry, flags);
}

__unsafe static __always_inline int
namei_vfs_rename_locked(struct renamedata *rd, bool is_dir, bool new_is_dir,
			bool lock_old_subdir, bool lock_new_subdir,
			unsigned int max_links)
{
	struct dentry *old_dentry = rd->old_dentry;
	struct dentry *new_dentry = rd->new_dentry;
	struct inode *old_dir = d_inode(rd->old_parent);
	struct inode *new_dir = d_inode(rd->new_parent);
	struct inode *source = d_inode(old_dentry);
	struct inode *__safec_nullable target = new_dentry->d_inode;
	const struct mnt_idmap *idmap = rd->mnt_idmap;
	unsigned int flags = rd->flags;
	struct delegated_inode *delegated_inode = rd->delegated_inode;
	int error;

	if (is_dir) {
		if (lock_old_subdir)
			inode_lock_nested(source, I_MUTEX_CHILD);
		if (target && (!new_is_dir || lock_new_subdir))
			inode_lock(target);
	} else if (target && new_is_dir) {
		if (lock_new_subdir)
			inode_lock_nested(target, I_MUTEX_CHILD);
		inode_lock(source);
	} else if (target) {
		lock_two_nondirectories(source, target);
	} else {
		inode_lock(source);
	}

	error = -EPERM;
	if (IS_SWAPFILE(source) || (target && IS_SWAPFILE(target)))
		goto out;

	error = -EBUSY;
	if (is_local_mountpoint(old_dentry) || is_local_mountpoint(new_dentry))
		goto out;

	if (max_links && new_dir != old_dir) {
		error = -EMLINK;
		if (is_dir && !new_is_dir && new_dir->i_nlink >= max_links)
			goto out;
		if ((flags & RENAME_EXCHANGE) && !is_dir && new_is_dir &&
		    old_dir->i_nlink >= max_links)
			goto out;
	}
	error = try_break_deleg(old_dir,
				old_dir == new_dir ? LEASE_BREAK_DIR_RENAME :
						     LEASE_BREAK_DIR_DELETE,
				delegated_inode);
	if (error)
		goto out;
	if (new_dir != old_dir) {
		error = try_break_deleg(new_dir, LEASE_BREAK_DIR_CREATE, delegated_inode);
		if (error)
			goto out;
	}
	if (!is_dir) {
		error = try_break_deleg(source, 0, delegated_inode);
		if (error)
			goto out;
	}
	if (target && !new_is_dir) {
		error = try_break_deleg(target, 0, delegated_inode);
		if (error)
			goto out;
	}
	error = old_dir->i_op->rename(idmap, old_dir, old_dentry,
				      new_dir, new_dentry, flags);
	if (error)
		goto out;

	if (!(flags & RENAME_EXCHANGE) && target) {
		if (is_dir) {
			shrink_dcache_parent(new_dentry);
			target->i_flags |= S_DEAD;
		}
		dont_mount(new_dentry);
		detach_mounts(new_dentry);
	}
	if (!(old_dir->i_sb->s_type->fs_flags & FS_RENAME_DOES_D_MOVE)) {
		if (!(flags & RENAME_EXCHANGE))
			d_move(old_dentry, new_dentry);
		else
			d_exchange(old_dentry, new_dentry);
	}
out:
	if (!is_dir || lock_old_subdir)
		inode_unlock(source);
	if (target && (!new_is_dir || lock_new_subdir))
		inode_unlock(target);
	dput(new_dentry);
	return error;
}

__unsafe static __always_inline void
namei_vfs_rename_notify(const struct renamedata *rd, const struct qstr *old_name,
			bool is_dir, bool new_is_dir)
{
	struct dentry *old_dentry = rd->old_dentry;
	struct dentry *new_dentry = rd->new_dentry;
	struct inode *old_dir = d_inode(rd->old_parent);
	struct inode *new_dir = d_inode(rd->new_parent);
	struct inode *__safec_nullable target = new_dentry->d_inode;
	unsigned int flags = rd->flags;

	fsnotify_move(old_dir, new_dir, old_name, is_dir,
		      !(flags & RENAME_EXCHANGE) ? target : 0, old_dentry);
	if (flags & RENAME_EXCHANGE)
		fsnotify_move(new_dir, old_dir, &old_dentry->d_name,
			      new_is_dir, 0, new_dentry);
}

int vfs_rename(struct renamedata *rd)
{
	int error;
	const struct mnt_idmap *idmap = namei_rd_idmap(rd);
	struct inode *old_dir = namei_d_inode(namei_rd_old_parent(rd));
	struct inode *new_dir = namei_d_inode(namei_rd_new_parent(rd));
	struct dentry *old_dentry = namei_rd_old_dentry(rd);
	struct dentry *new_dentry = namei_rd_new_dentry(rd);
	struct delegated_inode *delegated_inode = namei_rd_delegated_inode(rd);
	unsigned int flags = rd->flags;
	bool is_dir = namei_d_is_dir(old_dentry);
	struct inode *source = namei_d_inode(old_dentry);
	struct inode *__safec_nullable target = namei_dentry_inode(new_dentry);
	bool new_is_dir = false;
	unsigned max_links = namei_inode_sb(new_dir)->s_max_links;
	struct name_snapshot old_name;
	bool lock_old_subdir, lock_new_subdir;

	if (source == target)
		return 0;

	error = namei_may_delete_dentry_c(idmap, old_dir, old_dentry, is_dir);
	if (error)
		return error;

	if (!target) {
		error = namei_may_create_dentry_c(idmap, new_dir, new_dentry);
	} else {
		new_is_dir = namei_d_is_dir(new_dentry);

		if (!(flags & RENAME_EXCHANGE))
			error = namei_may_delete_dentry_c(idmap, new_dir,
							  new_dentry, is_dir);
		else
			error = namei_may_delete_dentry_c(idmap, new_dir,
							  new_dentry,
							  new_is_dir);
	}
	if (error)
		return error;

	if (!namei_inode_op(old_dir)->rename)
		return -EPERM;

	/*
	 * If we are going to change the parent - check write permissions,
	 * we'll need to flip '..'.
	 */
	if (new_dir != old_dir) {
		if (is_dir) {
			error = namei_inode_permission_c(idmap, source,
							 MAY_WRITE);
			if (error)
				return error;
		}
		if ((flags & RENAME_EXCHANGE) && target && new_is_dir) {
			error = namei_inode_permission_c(idmap, target,
							 MAY_WRITE);
			if (error)
				return error;
		}
	}

	error = namei_security_inode_rename_c(old_dir, old_dentry, new_dir,
					      new_dentry, flags);
	if (error)
		return error;

	lock_old_subdir = new_dir != old_dir;
	lock_new_subdir = new_dir != old_dir || !(flags & RENAME_EXCHANGE);
	take_dentry_name_snapshot(&old_name, old_dentry);
	namei_dget(namei_rd_new_dentry(rd));
	/*
	 * Lock children.
	 * The source subdirectory needs to be locked on cross-directory
	 * rename or cross-directory exchange since its parent changes.
	 * The target subdirectory needs to be locked on cross-directory
	 * exchange due to parent change and on any rename due to becoming
	 * a victim.
	 * Non-directories need locking in all cases (for NFS reasons);
	 * they get locked after any subdirectories (in inode address order).
	 *
	 * NOTE: WE ONLY LOCK UNRELATED DIRECTORIES IN CROSS-DIRECTORY CASE.
	 * NEVER, EVER DO THAT WITHOUT ->s_vfs_rename_mutex.
	 */
	error = namei_vfs_rename_locked(rd, is_dir, new_is_dir, lock_old_subdir,
					lock_new_subdir, max_links);
	if (!error)
		namei_vfs_rename_notify(rd, &old_name.name, is_dir, new_is_dir);
	release_dentry_name_snapshot(&old_name);

	return error;
}
EXPORT_SYMBOL(vfs_rename);

int filename_renameat2(int olddfd, struct filename *from,
		       int newdfd, struct filename *to, unsigned int flags)
{
	struct renamedata rd;
	struct path old_path, new_path;
	struct vfsmount *__safec_nullable old_mnt;
	struct dentry *__safec_nullable old_dentry;
	struct dentry *__safec_nullable new_dentry;
	struct qstr old_last, new_last;
	enum last_type old_type, new_type;
	struct delegated_inode delegated_inode = { };
	unsigned int lookup_flags = 0;
	bool should_retry = false;
	int error;

	if (flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT))
		return -EINVAL;

	if ((flags & (RENAME_NOREPLACE | RENAME_WHITEOUT)) &&
	    (flags & RENAME_EXCHANGE))
		return -EINVAL;

retry:
	error = filename_parentat(olddfd, from, lookup_flags, &old_path,
				  &old_last, &old_type);
	if (error)
		return error;

	error = filename_parentat(newdfd, to, lookup_flags, &new_path, &new_last,
				  &new_type);
	if (error)
		goto exit1;

	error = -EXDEV;
	if (namei_path_mnt(&old_path) != namei_path_mnt(&new_path))
		goto exit2;

	error = -EBUSY;
	if (old_type != LAST_NORM)
		goto exit2;

	if (flags & RENAME_NOREPLACE)
		error = -EEXIST;
	if (new_type != LAST_NORM)
		goto exit2;

	old_mnt = namei_path_mnt(&old_path);
	old_dentry = namei_path_dentry(&old_path);
	new_dentry = namei_path_dentry(&new_path);
	if (unlikely(!old_mnt)) {
		error = -ENOENT;
		goto exit2;
	}
	if (unlikely(!old_dentry)) {
		error = -ENOENT;
		goto exit2;
	}
	if (unlikely(!new_dentry)) {
		error = -ENOENT;
		goto exit2;
	}

	error = mnt_want_write(old_mnt);
	if (error)
		goto exit2;

retry_deleg:
	old_dentry = namei_path_dentry(&old_path);
	old_mnt = namei_path_mnt(&old_path);
	if (unlikely(!old_dentry || !old_mnt)) {
		error = -ENOENT;
		goto exit_lock_rename;
	}
	namei_rd_init(&rd, old_dentry, namei_mnt_idmap(old_mnt), new_dentry,
		      &delegated_inode, flags);

	error = __start_renaming(&rd, lookup_flags, &old_last, &new_last);
	if (error)
		goto exit_lock_rename;

	if (flags & RENAME_EXCHANGE) {
		if (!namei_d_is_dir(namei_rd_new_dentry(&rd))) {
			error = -ENOTDIR;
			if (qstr_has_trailing_char(&new_last))
				goto exit_unlock;
		}
	}
	/* unless the source is a directory trailing slashes give -ENOTDIR */
	if (!namei_d_is_dir(namei_rd_old_dentry(&rd))) {
		error = -ENOTDIR;
		if (qstr_has_trailing_char(&old_last))
			goto exit_unlock;
		if (!(flags & RENAME_EXCHANGE) && qstr_has_trailing_char(&new_last))
			goto exit_unlock;
	}

	error = namei_security_path_rename_c(&old_path, namei_rd_old_dentry(&rd),
				     &new_path, namei_rd_new_dentry(&rd), flags);
	if (error)
		goto exit_unlock;

	error = vfs_rename(&rd);
exit_unlock:
	end_renaming(&rd);
exit_lock_rename:
	if (is_delegated(&delegated_inode)) {
		error = break_deleg_wait(&delegated_inode);
		if (!error)
			goto retry_deleg;
	}
	old_mnt = namei_path_mnt(&old_path);
	if (likely(old_mnt))
		mnt_drop_write(old_mnt);
exit2:
	if (retry_estale(error, lookup_flags))
		should_retry = true;
	path_put(&new_path);
exit1:
	path_put(&old_path);
	if (should_retry) {
		should_retry = false;
		lookup_flags |= LOOKUP_REVAL;
		goto retry;
	}
	return error;
}

__unsafe static __always_inline int
namei_filename_renameat2_c(int olddfd,
			   const struct filename *__safec_nullable oldname,
			   int newdfd,
			   const struct filename *__safec_nullable newname,
			   unsigned int flags)
{
	return filename_renameat2(olddfd, (struct filename *)oldname, newdfd,
				  (struct filename *)newname, flags);
}

SYSCALL_DEFINE5(renameat2, int, olddfd, const char __user *, oldname,
		int, newdfd, const char __user *, newname, unsigned int, flags)
{
	struct filename *old = getname(oldname);
	struct filename *new = getname(newname);
	int err = namei_filename_renameat2_c(olddfd, old, newdfd, new, flags);

	namei_putname_c(new);
	namei_putname_c(old);
	return err;
}

SYSCALL_DEFINE4(renameat, int, olddfd, const char __user *, oldname,
		int, newdfd, const char __user *, newname)
{
	struct filename *old = getname(oldname);
	struct filename *new = getname(newname);
	int err = namei_filename_renameat2_c(olddfd, old, newdfd, new, 0);

	namei_putname_c(new);
	namei_putname_c(old);
	return err;
}

SYSCALL_DEFINE2(rename, const char __user *, oldname, const char __user *, newname)
{
	struct filename *old = getname(oldname);
	struct filename *new = getname(newname);
	int err = namei_filename_renameat2_c(AT_FDCWD, old, AT_FDCWD, new, 0);

	namei_putname_c(new);
	namei_putname_c(old);
	return err;
}

int readlink_copy(char __user *buffer, int buflen, const char *link, int linklen)
{
	int copylen;

	copylen = linklen;
	if (unlikely(copylen > (unsigned) buflen))
		copylen = buflen;
	if (namei_copy_link_to_user(buffer, link, copylen))
		copylen = -EFAULT;
	return copylen;
}

/**
 * vfs_readlink - copy symlink body into userspace buffer
 * @dentry: dentry on which to get symbolic link
 * @buffer: user memory pointer
 * @buflen: size of buffer
 *
 * Does not touch atime.  That's up to the caller if necessary
 *
 * Does not call security hook.
 */
int vfs_readlink(struct dentry *dentry, char __user *buffer, int buflen)
{
	struct inode *inode = namei_d_inode(dentry);
	DEFINE_DELAYED_CALL(done);
	const char *__safec_nullable __null_terminated link;
	int res;

	if (inode->i_opflags & IOP_CACHED_LINK)
		return readlink_copy(buffer, buflen,
				     namei_inode_cached_ilink(inode),
				     inode->i_linklen);

	if (unlikely(!(inode->i_opflags & IOP_DEFAULT_READLINK))) {
		if (unlikely(namei_inode_op(inode)->readlink))
			return namei_inode_op(inode)->readlink(dentry, buffer, buflen);

		if (!namei_d_is_symlink(dentry))
			return -EINVAL;

		spin_lock(&inode->i_lock);
		inode->i_opflags |= IOP_DEFAULT_READLINK;
		spin_unlock(&inode->i_lock);
	}

	link = namei_inode_ilink_read_once(inode);
	if (!link) {
		if (unlikely(!namei_inode_op(inode)->get_link))
			return -EINVAL;
		link = namei_get_link_c(namei_inode_op(inode), dentry, inode, &done);
		if (namei_str_is_err(link))
			return namei_str_ptr_err(link);
	}
	if (unlikely(!link)) {
		do_delayed_call(&done);
		return -EINVAL;
	}
	res = readlink_copy(buffer, buflen, link, strlen(link));
	do_delayed_call(&done);
	return res;
}
EXPORT_SYMBOL(vfs_readlink);

/**
 * vfs_get_link - get symlink body
 * @dentry: dentry on which to get symbolic link
 * @done: caller needs to free returned data with this
 *
 * Calls security hook and i_op->get_link() on the supplied inode.
 *
 * It does not touch atime.  That's up to the caller if necessary.
 *
 * Does not work on "special" symlinks like /proc/$$/fd/N
 */
const char *vfs_get_link(struct dentry *dentry, struct delayed_call *done)
{
	const char *__null_terminated res = namei_str_err(-EINVAL);
	struct inode *inode = namei_d_inode(dentry);

	if (namei_d_is_symlink(dentry)) {
		int err = security_inode_readlink(dentry);

		if (err)
			res = namei_str_err(err);
		else if (unlikely(!namei_inode_op(namei_d_inode(dentry))->get_link))
			res = namei_str_err(-EINVAL);
		else
			res = namei_get_link_c(namei_inode_op(namei_d_inode(dentry)),
					       dentry, namei_d_inode(dentry), done);
	}
	return res;
}
EXPORT_SYMBOL(vfs_get_link);

/* get the link contents into pagecache */
static char *__single __page_get_link(struct inode *inode,
				      struct dentry *__safec_nullable dentry,
				      struct delayed_call *callback)
{
	struct folio *folio;
	struct address_space *mapping = namei_inode_mapping(inode);

	if (!dentry) {
		folio = filemap_get_folio(mapping, 0);
		if (namei_folio_is_err(folio))
			return namei_char_err(-ECHILD);
		if (!folio_test_uptodate(folio)) {
			folio_put(folio);
			return namei_char_err(-ECHILD);
		}
	} else {
		folio = read_mapping_folio(mapping, 0, NULL);
		if (namei_folio_is_err(folio))
			return namei_folio_to_char_err(folio);
	}
	namei_set_page_put_link(callback, folio);
	namei_bug_on(mapping_gfp_mask(mapping) & __GFP_HIGHMEM);
	return namei_folio_addr(folio);
}

const char *page_get_link_raw(struct dentry *dentry, struct inode *inode,
			      struct delayed_call *callback)
{
	return namei_char_to_cstr(__page_get_link(inode, dentry, callback));
}
EXPORT_SYMBOL_GPL(page_get_link_raw);

/**
 * page_get_link() - An implementation of the get_link inode_operation.
 * @dentry: The directory entry which is the symlink.
 * @inode: The inode for the symlink.
 * @callback: Used to drop the reference to the symlink.
 *
 * Filesystems which store their symlinks in the page cache should use
 * this to implement the get_link() member of their inode_operations.
 *
 * Return: A pointer to the NUL-terminated symlink.
 */
const char *page_get_link(struct dentry *dentry, struct inode *inode,
					struct delayed_call *callback)
{
	char *__single kaddr = __page_get_link(inode, dentry, callback);

	if (!namei_char_is_err(kaddr))
		nd_terminate_link(kaddr, inode->i_size, PAGE_SIZE - 1);
	return namei_char_to_cstr(kaddr);
}
EXPORT_SYMBOL(page_get_link);

/**
 * page_put_link() - Drop the reference to the symlink.
 * @arg: The folio which contains the symlink.
 *
 * This is used internally by page_get_link().  It is exported for use
 * by filesystems which need to implement a variant of page_get_link()
 * themselves.  Despite the apparent symmetry, filesystems which use
 * page_get_link() do not need to call page_put_link().
 *
 * The argument, while it has a void pointer type, must be a pointer to
 * the folio which was retrieved from the page cache.  The delayed_call
 * infrastructure is used to drop the reference count once the caller
 * is done with the symlink.
 */
void page_put_link(void *arg)
{
	namei_folio_put_void(arg);
}
EXPORT_SYMBOL(page_put_link);

__unsafe static __always_inline const char *__null_terminated
namei_page_get_link_c(const struct dentry *__safec_nullable dentry,
		      const struct inode *inode, struct delayed_call *done)
{
	return page_get_link((struct dentry *)dentry, (struct inode *)inode,
			     done);
}

int page_readlink(struct dentry *dentry, char __user *buffer, int buflen)
{
	const char *__null_terminated link;
	int res;

	DEFINE_DELAYED_CALL(done);
	link = namei_page_get_link_c(dentry, namei_d_inode(dentry), &done);
	res = namei_str_ptr_err(link);
	if (!namei_str_is_err(link))
		res = readlink_copy(buffer, buflen, link, strlen(link));
	do_delayed_call(&done);
	return res;
}
EXPORT_SYMBOL(page_readlink);

int page_symlink(struct inode *inode, const char *symname, int len)
{
	struct address_space *mapping = namei_inode_mapping(inode);
	const struct address_space_operations *aops = namei_mapping_aops(mapping);
	bool nofs = !mapping_gfp_constraint(mapping, __GFP_FS);
	struct namei_symlink_state st = {};
	int err;
	unsigned int flags = 0;

retry:
	if (nofs)
		flags = memalloc_nofs_save();
	err = namei_symlink_write_begin(aops, mapping, 0, len - 1, &st);
	if (nofs)
		memalloc_nofs_restore(flags);
	if (err)
		goto fail;

	err = namei_symlink_write_end(aops, mapping, 0, len - 1, &st, symname);
	if (err < 0)
		goto fail;
	if (err < len-1)
		goto retry;

	mark_inode_dirty(inode);
	return 0;
fail:
	return err;
}
EXPORT_SYMBOL(page_symlink);

const struct inode_operations page_symlink_inode_operations = {
	.get_link	= page_get_link,
};
EXPORT_SYMBOL(page_symlink_inode_operations);
