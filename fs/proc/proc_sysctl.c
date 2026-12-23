// SPDX-License-Identifier: GPL-2.0
/*
 * /proc/sys support
 */
#include <linux/init.h>
#include <linux/sysctl.h>
#include <linux/poll.h>
#include <linux/proc_fs.h>
#include <linux/printk.h>
#include <linux/security.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/namei.h>
#include <linux/mm.h>
#include <linux/uio.h>
#include <linux/module.h>
#include <linux/bpf-cgroup.h>
#include <linux/mount.h>
#include <linux/kmemleak.h>
#include <linux/lockdep.h>
#include "internal.h"

#ifdef __SAFE_C__
__unsafe static inline const struct ctl_table *
header_table_entry(const struct ctl_table_header *header, size_t idx)
{
	const struct ctl_table *__unsafe_indexable tbl = header->ctl_table;

	return __unsafe_forge_single(const struct ctl_table *, &tbl[idx]);
}

__unsafe static inline const struct ctl_table *
ctl_node_to_entry(const struct ctl_table_header *head,
		  const struct ctl_node *ctl_node)
{
	const struct ctl_table *__unsafe_indexable tbl = head->ctl_table;
	const struct ctl_node *__unsafe_indexable nodes = head->node;
	const struct ctl_node *__unsafe_indexable cn = ctl_node;

	return __unsafe_forge_single(const struct ctl_table *, &tbl[cn - nodes]);
}

__unsafe static inline struct ctl_node *
entry_to_ctl_node(const struct ctl_table_header *head,
		  const struct ctl_table *entry)
{
	struct ctl_node *__unsafe_indexable nodes = head->node;
	const struct ctl_table *__unsafe_indexable tbl = head->ctl_table;
	const struct ctl_table *__unsafe_indexable e = entry;

	return __unsafe_forge_single(struct ctl_node *, &nodes[e - tbl]);
}

#define list_for_each_table_entry(entry, header)			\
	for (size_t i = 0;						\
	     i < (header)->ctl_table_size &&				\
	     ((entry) = header_table_entry((header), i), 1);		\
	     ++i)

/*
 * Safe-C emits nonnull traps when directly loading unannotated struct pointer
 * fields from include/linux/sysctl.h and treats null checks on them as dead.
 * Read raw pointer words and explicitly restore nullable Safe-C pointer types.
 */
__unsafe static __always_inline uintptr_t
sysctl_read_ptr_word(const void *__single ptr_field)
{
	const void *__unsafe_indexable addr = ptr_field;

	return *(const uintptr_t *__unsafe_indexable)addr;
}

#define SYSCTL_READ_PTR_HELPER(name, stype, field, rtype)		\
__unsafe static __always_inline rtype __safec_nullable			\
name(const stype *s)							\
{									\
	uintptr_t val = sysctl_read_ptr_word(&s->field);		\
									\
	if (!val)							\
		return 0;						\
	return __unsafe_forge_single(rtype, val);			\
}

__unsafe static __always_inline const char *__safec_nullable __null_terminated
ctl_table_procname(const struct ctl_table *t)
{
	uintptr_t val = sysctl_read_ptr_word(&t->procname);

	if (!val)
		return 0;
	return __unsafe_forge_null_terminated(const char *, val);
}

__unsafe static __always_inline struct ctl_node *
ctl_rb_entry_node(struct rb_node *node)
{
	return rb_entry(node, struct ctl_node, node);
}

__unsafe static __always_inline struct rb_node *__safec_nullable
ctl_rb_root_node(struct ctl_dir *dir)
{
	return __unsafe_forge_single(struct rb_node *__safec_nullable,
				     dir->root.rb_node);
}

__unsafe static __always_inline struct rb_node *__safec_nullable
ctl_rb_first_node(struct ctl_dir *dir)
{
	return __unsafe_forge_single(struct rb_node *__safec_nullable,
				     rb_first(&dir->root));
}

__unsafe static __always_inline struct rb_node *__safec_nullable
ctl_rb_next_node(struct rb_node *node)
{
	return __unsafe_forge_single(struct rb_node *__safec_nullable,
				     rb_next(node));
}

__unsafe static __always_inline struct rb_node *__safec_nullable
ctl_rb_left_node(struct rb_node *node)
{
	return __unsafe_forge_single(struct rb_node *__safec_nullable,
				     node->rb_left);
}

__unsafe static __always_inline struct rb_node *__safec_nullable
ctl_rb_right_node(struct rb_node *node)
{
	return __unsafe_forge_single(struct rb_node *__safec_nullable,
				     node->rb_right);
}

__unsafe static __always_inline bool
ctl_rb_is_empty(struct rb_root *root)
{
	return RB_EMPTY_ROOT(root);
}

__unsafe static __always_inline struct ctl_dir *
ctl_dir_from_header(struct ctl_table_header *head)
{
	return container_of(head, struct ctl_dir, header);
}

static void
ctl_rb_erase_entry(struct ctl_table_header *head, size_t entry_idx)
{
	__unsafe {
		const struct ctl_table *entry = header_table_entry(head, entry_idx);
		struct rb_node *node = &entry_to_ctl_node(head, entry)->node;

		rb_erase(node, &head->parent->root);
	}
}

__unsafe static __always_inline void ctl_bug_on(bool cond)
{
	BUG_ON(cond);
}

static __always_inline void
ctl_header_set_unregistering(struct ctl_table_header *p, struct completion *w)
{
	p->unregistering = w;
}

__unsafe static __always_inline void
ctl_header_set_unregistering_err(struct ctl_table_header *p, long err)
{
	p->unregistering = __unsafe_forge_single(struct completion *,
						 ERR_PTR(err));
}

__unsafe static __always_inline kuid_t ctl_current_euid(void)
{
	return current_euid();
}

static __always_inline int ctl_in_egroup_p(kgid_t gid)
{
	return in_egroup_p(gid);
}

__unsafe static __always_inline void
ctl_set_poll_event_table(struct file *filp, const struct ctl_table *table)
{
	struct ctl_table_poll *poll = table->poll;

	if (poll)
		filp->private_data = proc_sys_poll_event(poll);
}

__unsafe static __always_inline bool
ctl_poll_file_entry(struct file *filp, poll_table *wait)
{
	const struct ctl_table *table = PROC_I(file_inode(filp))->sysctl_entry;
	struct ctl_table_poll *poll = table ? table->poll : 0;
	unsigned long event;

	if (!poll)
		return false;

	event = (unsigned long)filp->private_data;
	poll_wait(filp, &poll->wait, wait);
	if (event != atomic_read(&poll->event)) {
		filp->private_data = proc_sys_poll_event(poll);
		return true;
	}
	return false;
}

__unsafe static __always_inline size_t
ctl_iov_iter_count(const struct iov_iter *iter)
{
	return iov_iter_count(iter);
}

__unsafe static __always_inline unsigned int
ctl_full_name_hash(const struct dentry *dir,
		   const char *__null_terminated name, unsigned int len)
{
	return full_name_hash(dir, name, len);
}

__unsafe static __always_inline struct dentry *__safec_nullable
ctl_path_dentry(const struct path *path)
{
	return __unsafe_forge_single(struct dentry *__safec_nullable,
				     path->dentry);
}

__unsafe static __always_inline struct ctl_table_header *__safec_nullable _Owned
ctl_header_own(struct ctl_table_header *__safec_nullable head)
{
	return __unsafe_forge_single(struct ctl_table_header *__safec_nullable,
				     head);
}

__unsafe static __always_inline void
ctl_header_unown(struct ctl_table_header *_Owned head)
{
	(void)__unsafe_forge_single(struct ctl_table_header *, head);
}

__unsafe static __always_inline struct ctl_table_root *__safec_nullable
ctl_entry_root(struct ctl_table_header *head, size_t idx)
{
	const struct ctl_table *__unsafe_indexable tbl = head->ctl_table;

	return __unsafe_forge_single(struct ctl_table_root *__safec_nullable,
				     tbl[idx].data);
}

static __always_inline struct ctl_table_header *
ctl_node_header(const struct ctl_node *cn)
{
	__unsafe { return cn->header; }
}

static __always_inline size_t
ctl_node_entry_idx(const struct ctl_table_header *head,
		   const struct ctl_node *cn)
{
	__unsafe {
		const struct ctl_node *__unsafe_indexable nodes = head->node;
		const struct ctl_node *__unsafe_indexable c = cn;

		return (size_t)(c - nodes);
	}
}

__unsafe static __always_inline void
ctl_qstr_set_procname(struct qstr *qname, const char *__null_terminated name)
{
	qname->name = __unsafe_forge_single(const unsigned char *, name);
}

__unsafe static __always_inline int
ctl_memcmp_qstr(const struct qstr *name, const char *str, unsigned int len)
{
	return memcmp(__unsafe_forge_bidi_indexable(const void *, name->name, len),
		      __unsafe_forge_bidi_indexable(const void *, str, len),
		      len);
}

__unsafe static __always_inline unsigned int
ctl_read_uint_ptr(const void *p)
{
	return *(const unsigned int *)p;
}

__unsafe static __always_inline void
ctl_kmemleak_not_leak(const struct ctl_table_header *hdr)
{
	kmemleak_not_leak(hdr);
}

__unsafe static __always_inline void
ctl_memset_set(struct ctl_table_set *set)
{
	memset(set, 0, sizeof(*set));
}

__unsafe static __always_inline struct ctl_table_header *
ctl_header_err_for(const struct ctl_table_header *anchor, long err)
{
	return __unsafe_forge_single(struct ctl_table_header *, ERR_PTR(err));
}

__unsafe static __always_inline struct dentry *
ctl_dentry_err_for(const struct inode *anchor, long err)
{
	return __unsafe_forge_single(struct dentry *, ERR_PTR(err));
}

__unsafe static __always_inline struct inode *
ctl_inode_err_for(const struct super_block *anchor, long err)
{
	return __unsafe_forge_single(struct inode *, ERR_PTR(err));
}

__unsafe static __always_inline struct ctl_dir *
ctl_dir_err_for(const struct ctl_dir *anchor, long err)
{
	return __unsafe_forge_single(struct ctl_dir *, ERR_PTR(err));
}

__unsafe static __always_inline struct proc_inode *
ctl_proc_i(struct inode *inode)
{
	return PROC_I(inode);
}

__unsafe static __always_inline const struct ctl_table *__safec_nullable
ctl_proc_entry(const struct inode *inode)
{
	return __unsafe_forge_single(const struct ctl_table *__safec_nullable,
				     PROC_I((struct inode *)inode)->sysctl_entry);
}

__unsafe static __always_inline struct ctl_table_header *__safec_nullable
ctl_proc_sysctl(const struct inode *inode)
{
	return __unsafe_forge_single(struct ctl_table_header *__safec_nullable,
				     PROC_I((struct inode *)inode)->sysctl);
}

__unsafe static __always_inline struct inode *
ctl_file_inode(const struct file *file)
{
	return file_inode(file);
}

__unsafe static __always_inline struct dentry *__safec_nullable
ctl_file_dentry(const struct file *file)
{
	return __unsafe_forge_single(struct dentry *__safec_nullable,
				     file->f_path.dentry);
}

static __always_inline struct super_block *
ctl_dentry_sb(const struct dentry *dentry)
{
	__unsafe { return dentry->d_sb; }
}

__unsafe static __always_inline struct super_block *
ctl_inode_sb(const struct inode *inode)
{
	return inode->i_sb;
}

__unsafe static __always_inline struct file *
ctl_iocb_file(const struct kiocb *iocb)
{
	return iocb->ki_filp;
}

__unsafe static __always_inline bool
ctl_d_in_lookup(const struct dentry *dentry)
{
	return d_in_lookup(dentry);
}

__unsafe static __always_inline bool
ctl_dir_emit_dots(struct file *file, struct dir_context *ctx)
{
	return dir_emit_dots(file, ctx);
}

__unsafe static __always_inline int
ctl_setattr_prepare(struct dentry *dentry, struct iattr *attr)
{
	return setattr_prepare(&nop_mnt_idmap, dentry, attr);
}

__unsafe static __always_inline void
ctl_setattr_copy(struct inode *inode, struct iattr *attr)
{
	setattr_copy(&nop_mnt_idmap, inode, attr);
}

__unsafe static __always_inline void
ctl_generic_fillattr(u32 request_mask, const struct inode *inode, struct kstat *stat)
{
	generic_fillattr(&nop_mnt_idmap, request_mask, (struct inode *)inode, stat);
}

__unsafe static __always_inline struct inode *
ctl_d_inode(const struct dentry *dentry)
{
	return d_inode(dentry);
}

__unsafe static __always_inline struct inode *__safec_nullable
ctl_d_inode_rcu(const struct dentry *dentry)
{
	return __unsafe_forge_single(struct inode *__safec_nullable,
				     d_inode_rcu(dentry));
}

static int sysctl_is_seen(struct ctl_table_header *p);

__unsafe static __always_inline bool
ctl_inode_sysctl_is_seen(const struct inode *inode)
{
	struct ctl_table_header *__safec_nullable head;

	head = __unsafe_forge_single(struct ctl_table_header *__safec_nullable,
				     READ_ONCE(PROC_I((struct inode *)inode)->sysctl));
	return head && sysctl_is_seen(head);
}

static __always_inline struct ctl_table_root *
ctl_header_root(const struct ctl_table_header *head)
{
	__unsafe { return head->root; }
}

static __always_inline struct ctl_table_root *
ctl_set_root(const struct ctl_table_set *set)
{
	__unsafe { return set->dir.header.root; }
}

static __always_inline struct ctl_table_set *
ctl_header_set(const struct ctl_table_header *head)
{
	__unsafe { return head->set; }
}

static __always_inline void
ctl_header_inc_nreg(struct ctl_table_header *head)
{
	head->nreg++;
}

__unsafe static __always_inline void
ctl_d_lookup_done(struct dentry *dentry)
{
	d_lookup_done(dentry);
}

__unsafe static __always_inline int
ctl_run_bpf_sysctl(const struct ctl_table_header *head,
		   const struct ctl_table *table, int write,
		   char *__bidi_indexable _Owned *kbufp,
		   size_t *countp, loff_t *posp)
{
	char *kbuf = __unsafe_forge_single(char *, *kbufp);
	int ret = BPF_CGROUP_RUN_PROG_SYSCTL(
		__unsafe_forge_single(struct ctl_table_header *, head),
		table, write, &kbuf, countp, posp);

	*kbufp = __unsafe_forge_bidi_indexable(char *, kbuf, *countp + 1);
	return ret;
}

__unsafe static __always_inline bool
ctl_table_data_is_root(const struct ctl_table *t,
		       const struct ctl_table_root *root)
{
	return t->data == root;
}

__unsafe static __always_inline void
ctl_kfree_links(struct ctl_table_header *links)
{
	kfree(links);
}

__unsafe static __always_inline void
ctl_kfree_header(struct ctl_table_header *__safec_nullable _Owned header)
{
	kfree(header);
}

__unsafe static __always_inline struct ctl_dir *
ctl_subdir_from_new(struct ctl_dir *dir, struct ctl_dir *new)
{
	return new;
}

static void drop_sysctl_table(struct ctl_table_header *header);

__unsafe static __always_inline void
ctl_drop_owned_dir(struct ctl_dir *_Owned dir)
{
	drop_sysctl_table(&dir->header);
}

__unsafe static __always_inline void
ctl_kvfree_owned(void *__safec_nullable _Owned buf)
{
	kvfree(buf);
}

__unsafe static __always_inline void
ctl_link_proc_inode(struct inode *inode, struct ctl_table_header *head,
		    size_t entry_idx)
{
	const struct ctl_table *table = header_table_entry(head, entry_idx);
	struct proc_inode *ei = PROC_I(inode);

	ei->sysctl = head;
	ei->sysctl_entry = table;
	hlist_add_head_rcu(&ei->sibling_inodes, &head->inodes);
	head->count++;
}

__unsafe static __always_inline void
ctl_kfree_rcu_header(struct ctl_table_header *head)
{
	kfree_rcu(head, rcu);
}

SYSCTL_READ_PTR_HELPER(ctl_header_unregistering, struct ctl_table_header,
		       unregistering, struct completion *)
SYSCTL_READ_PTR_HELPER(ctl_header_parent, struct ctl_table_header,
		       parent, struct ctl_dir *)
SYSCTL_READ_PTR_HELPER(ctl_table_data, struct ctl_table,
		       data, void *)
SYSCTL_READ_PTR_HELPER(ctl_table_poll, struct ctl_table,
		       poll, struct ctl_table_poll *)
SYSCTL_READ_PTR_HELPER(ctl_table_extra1, struct ctl_table,
		       extra1, void *)
SYSCTL_READ_PTR_HELPER(ctl_table_extra2, struct ctl_table,
		       extra2, void *)

static __always_inline void
ctl_drop_subdir_parent(struct ctl_dir *subdir)
{
	struct ctl_dir *__safec_nullable parent =
		ctl_header_parent(&subdir->header);

	if (parent)
		drop_sysctl_table(&parent->header);
}

static __always_inline struct ctl_table_set *
ctl_call_root_lookup(struct ctl_table_root *root)
{
	return root->lookup ? root->lookup(root) : &root->default_set;
}

__unsafe static __always_inline int
ctl_perm_mode(const struct ctl_table_header *head, const struct ctl_table *table)
{
	struct ctl_table_header *h =
		__unsafe_forge_single(struct ctl_table_header *, head);
	struct ctl_table_root *root = h->root;

	return root->permissions ? root->permissions(h, table) : table->mode;
}

static __always_inline void
ctl_apply_ownership(struct ctl_table_header *head, struct inode *inode)
{
	__unsafe {
		struct ctl_table_root *root = head->root;

		inode->i_uid = GLOBAL_ROOT_UID;
		inode->i_gid = GLOBAL_ROOT_GID;
		if (root->set_ownership)
			root->set_ownership(head, &inode->i_uid, &inode->i_gid);
	}
}

__unsafe static __always_inline bool
ctl_table_has_handler(const struct ctl_table *table)
{
	return sysctl_read_ptr_word(&table->proc_handler) != 0;
}

__unsafe static __always_inline ssize_t
ctl_call_table_handler(const struct ctl_table *table, int write, void *buf,
		       size_t *lenp, loff_t *ppos)
{
	return table->proc_handler(table, write, buf, lenp, ppos);
}

static __always_inline int
ctl_eval_set_is_seen(struct ctl_table_set *set)
{
	return set->is_seen ? set->is_seen(set) : 1;
}

__unsafe static __always_inline bool
ctl_table_handler_is_uintvec(const struct ctl_table *table)
{
	proc_handler *h = table->proc_handler;

	return h == proc_douintvec || h == proc_douintvec_minmax;
}

__unsafe static __always_inline bool
ctl_table_handler_is_u8vec(const struct ctl_table *table)
{
	return table->proc_handler == proc_dou8vec_minmax;
}

__unsafe static __always_inline bool
ctl_table_handler_is_bool(const struct ctl_table *table)
{
	return table->proc_handler == proc_dobool;
}

__unsafe static __always_inline bool
ctl_table_handler_is_numeric(const struct ctl_table *table)
{
	proc_handler *h = table->proc_handler;

	return h == proc_dostring ||
	       h == proc_dobool ||
	       h == proc_dointvec ||
	       h == proc_douintvec ||
	       h == proc_douintvec_minmax ||
	       h == proc_dointvec_minmax ||
	       h == proc_dou8vec_minmax ||
	       h == proc_dointvec_jiffies ||
	       h == proc_dointvec_userhz_jiffies ||
	       h == proc_dointvec_ms_jiffies ||
	       h == proc_doulongvec_minmax ||
	       h == proc_doulongvec_ms_jiffies_minmax;
}
#else
#define ctl_node_to_entry(head, ctl_node) \
	(&(head)->ctl_table[(ctl_node) - (head)->node])
#define entry_to_ctl_node(head, entry) \
	(&(head)->node[(entry) - (head)->ctl_table])
#define list_for_each_table_entry(entry, header)	\
	entry = header->ctl_table;			\
	for (size_t i = 0 ; i < header->ctl_table_size; ++i, entry++)
#define ctl_header_unregistering(h) ((h)->unregistering)
#define ctl_header_parent(h) ((h)->parent)
#define ctl_header_root(h) ((h)->root)
#define ctl_header_set(h) ((h)->set)
#define ctl_table_procname(t) ((t)->procname)
#define ctl_table_data(t) ((t)->data)
#define ctl_table_handler(t) ((t)->proc_handler)
#define ctl_table_poll(t) ((t)->poll)
#define ctl_table_extra1(t) ((t)->extra1)
#define ctl_table_extra2(t) ((t)->extra2)
#define ctl_set_is_seen(s) ((s)->is_seen)
#define ctl_root_lookup(r) ((r)->lookup)
#define ctl_root_set_ownership(r) ((r)->set_ownership)
#define ctl_root_permissions(r) ((r)->permissions)
#endif

static const struct dentry_operations proc_sys_dentry_operations;
static const struct file_operations proc_sys_file_operations;
static const struct inode_operations proc_sys_inode_operations;
static const struct file_operations proc_sys_dir_file_operations;
static const struct inode_operations proc_sys_dir_operations;

/*
 * Support for permanently empty directories.
 * Must be non-empty to avoid sharing an address with other tables.
 */
static const struct ctl_table sysctl_mount_point[] = {
	{ }
};

/**
 * register_sysctl_mount_point() - registers a sysctl mount point
 * @path: path for the mount point
 *
 * Used to create a permanently empty directory to serve as mount point.
 * There are some subtle but important permission checks this allows in the
 * case of unprivileged mounts.
 */
struct ctl_table_header *register_sysctl_mount_point(const char *path)
{
	return register_sysctl_sz(path, sysctl_mount_point, 0);
}
EXPORT_SYMBOL(register_sysctl_mount_point);

#define sysctl_is_perm_empty_ctl_header(hptr)		\
	(hptr->type == SYSCTL_TABLE_TYPE_PERMANENTLY_EMPTY)
#define sysctl_set_perm_empty_ctl_header(hptr)		\
	(hptr->type = SYSCTL_TABLE_TYPE_PERMANENTLY_EMPTY)
#define sysctl_clear_perm_empty_ctl_header(hptr)	\
	(hptr->type = SYSCTL_TABLE_TYPE_DEFAULT)

void proc_sys_poll_notify(struct ctl_table_poll *poll)
{
	if (!poll)
		return;

	atomic_inc(&poll->event);
	wake_up_interruptible(&poll->wait);
}

static const struct ctl_table root_table[] = {
	{
		.procname = "",
		.mode = S_IFDIR|S_IRUGO|S_IXUGO,
	},
};
__unsafe static struct ctl_table_root sysctl_table_root = {
	.default_set.dir.header = {
#ifdef __SAFE_C__
		.count = 1,
		.nreg = 1,
		.ctl_table = root_table,
#else
		{{.count = 1,
		  .nreg = 1,
		  .ctl_table = root_table }},
#endif
		.ctl_table_arg = root_table,
		.root = &sysctl_table_root,
		.set = &sysctl_table_root.default_set,
	},
};

#if defined(__SAFE_C__) && !defined(CONFIG_PREEMPT_RT)
__unsafe static spinlock_t sysctl_lock = __SPIN_LOCK_INITIALIZER(sysctl_lock);
#else
__unsafe static DEFINE_SPINLOCK(sysctl_lock);
#endif

#ifdef __SAFE_C__
static void drop_sysctl_table(struct ctl_table_header *header);
static struct ctl_table_header *__safec_nullable _Owned
sysctl_follow_link(struct ctl_table_header *cur_head, size_t *entry_idx,
		   int *err);
static int insert_links(struct ctl_table_header *head);
static void put_links(struct ctl_table_header *header);

static void sysctl_print_dir(struct ctl_dir *dir)
{
	__auto_type parent = ctl_header_parent(&dir->header);

	if (parent)
		sysctl_print_dir(parent);
	{
		__auto_type procname = ctl_table_procname(header_table_entry(&dir->header, 0));

		pr_cont("%s/", procname ? procname : "(null)");
	}
}
#else
struct sysctl_follow_state {
	struct ctl_table_header *__safec_nullable head;
	const struct ctl_table *__safec_nullable entry;
};

static void drop_sysctl_table(struct ctl_table_header *header);
static int sysctl_follow_link(struct sysctl_follow_state *state);
static int insert_links(struct ctl_table_header *head);
static void put_links(struct ctl_table_header *header);

static void sysctl_print_dir(struct ctl_dir *dir)
{
	__auto_type parent = ctl_header_parent(&dir->header);
	__auto_type procname = ctl_table_procname(&dir->header.ctl_table[0]);

	if (parent)
		sysctl_print_dir(parent);
	pr_cont("%s/", procname ? procname : "(null)");
}
#endif

static int namecmp(const char *__safec_counted_by(len1) name1, int len1,
		   const char *__safec_counted_by(len2) name2, int len2)
{
	int cmp;

	cmp = memcmp(name1, name2, min(len1, len2));
	if (cmp == 0)
		cmp = len1 - len2;
	return cmp;
}

#ifdef __SAFE_C__
static struct ctl_table_header *__safec_nullable
find_entry(struct ctl_dir *dir, const char *__safec_counted_by(namelen) name,
	   int namelen, size_t *entry_idx)
{
	struct rb_node *__safec_nullable node = ctl_rb_root_node(dir);

	lockdep_assert_held(&sysctl_lock);

	while (node) {
		struct ctl_node *ctl_node = ctl_rb_entry_node(node);
		struct ctl_table_header *head = ctl_node_header(ctl_node);
		const struct ctl_table *entry = ctl_node_to_entry(head, ctl_node);
		const char *__safec_nullable __null_terminated procname =
			ctl_table_procname(entry);
		int cmp;

		cmp = procname ? namecmp(name, namelen,
					 __null_terminated_to_indexable(procname),
					 strlen(procname))
			       : 1;
		if (cmp < 0)
			node = ctl_rb_left_node(node);
		else if (cmp > 0)
			node = ctl_rb_right_node(node);
		else {
			*entry_idx = ctl_node_entry_idx(head, ctl_node);
			return head;
		}
	}
	return 0;
}
#else
static void
find_entry(struct sysctl_follow_state *state,
	   struct ctl_dir *dir, const char *__safec_counted_by(namelen) name, int namelen)
{
	struct ctl_table_header *head;
	const struct ctl_table *entry;
	struct rb_node *node = dir->root.rb_node;

	lockdep_assert_held(&sysctl_lock);

	while (node)
	{
		struct ctl_node *ctl_node;
		const char *__null_terminated procname;
		int cmp;

		ctl_node = rb_entry(node, struct ctl_node, node);
		head = ctl_node->header;
		entry = ctl_node_to_entry(head, ctl_node);
		procname = entry->procname;

		cmp = namecmp(name, namelen,
			      __null_terminated_to_indexable(procname),
			      strlen(procname));
		if (cmp < 0)
			node = node->rb_left;
		else if (cmp > 0)
			node = node->rb_right;
		else {
			state->head = head;
			state->entry = entry;
			return;
		}
	}
	state->head = NULL;
	state->entry = NULL;
}
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline struct ctl_dir *__safec_nullable
ctl_rb_insert_node(struct ctl_table_header *head, size_t entry_idx)
{
	const struct ctl_table *entry = header_table_entry(head, entry_idx);
	const char *__null_terminated name = ctl_table_procname(entry);
	int namelen = strlen(name);
	struct rb_node *node = &entry_to_ctl_node(head, entry)->node;
	struct rb_node **p = &head->parent->root.rb_node;
	struct rb_node *parent = NULL;

	while (*p) {
		struct ctl_table_header *parent_head;
		const struct ctl_table *parent_entry;
		struct ctl_node *parent_node;
		const char *__null_terminated parent_name;
		int cmp;

		parent = *p;
		parent_node = rb_entry(parent, struct ctl_node, node);
		parent_head = parent_node->header;
		parent_entry = ctl_node_to_entry(parent_head, parent_node);
		parent_name = parent_entry->procname;

		cmp = namecmp(__null_terminated_to_indexable(name), namelen,
			      __null_terminated_to_indexable(parent_name),
			      strlen(parent_name));
		if (cmp < 0)
			p = &(*p)->rb_left;
		else if (cmp > 0)
			p = &(*p)->rb_right;
		else
			return head->parent;
	}

	rb_link_node(node, parent, p);
	rb_insert_color(node, &head->parent->root);
	return NULL;
}

static int insert_entry_idx(struct ctl_table_header *head, size_t entry_idx)
{
	const struct ctl_table *entry = header_table_entry(head, entry_idx);
	const char *__safec_nullable __null_terminated name = ctl_table_procname(entry);
	struct ctl_dir *__safec_nullable dup_dir;

	if (!name)
		return -EINVAL;
	dup_dir = ctl_rb_insert_node(head, entry_idx);
	if (dup_dir) {
		pr_err("sysctl duplicate entry: ");
		sysctl_print_dir(dup_dir);
		{
			const struct ctl_table *e = header_table_entry(head, entry_idx);
			const char *__safec_nullable __null_terminated pname =
				ctl_table_procname(e);

			pr_cont("%s\n", pname ? pname : "(null)");
		}
		return -EEXIST;
	}
	return 0;
}
#else
static int insert_entry(struct ctl_table_header *head, const struct ctl_table *entry)
{
	struct rb_node *node = &entry_to_ctl_node(head, entry)->node;
	struct rb_node **p = &head->parent->root.rb_node;
	struct rb_node *parent = NULL;
	const char *__null_terminated name = entry->procname;
	int namelen = strlen(name);

	while (*p) {
		struct ctl_table_header *parent_head;
		const struct ctl_table *parent_entry;
		struct ctl_node *parent_node;
		const char *__null_terminated parent_name;
		int cmp;

		parent = *p;
		parent_node = rb_entry(parent, struct ctl_node, node);
		parent_head = parent_node->header;
		parent_entry = ctl_node_to_entry(parent_head, parent_node);
		parent_name = parent_entry->procname;

		cmp = namecmp(__null_terminated_to_indexable(name), namelen,
			      __null_terminated_to_indexable(parent_name),
			      strlen(parent_name));
		if (cmp < 0)
			p = &(*p)->rb_left;
		else if (cmp > 0)
			p = &(*p)->rb_right;
		else {
			pr_err("sysctl duplicate entry: ");
			sysctl_print_dir(head->parent);
			pr_cont("%s\n", entry->procname);
			return -EEXIST;
		}
	}

	rb_link_node(node, parent, p);
	rb_insert_color(node, &head->parent->root);
	return 0;
}
#endif

#ifdef __SAFE_C__
static void erase_entry(struct ctl_table_header *head, size_t entry_idx)
{
	ctl_rb_erase_entry(head, entry_idx);
}
#else
static void erase_entry(struct ctl_table_header *head, const struct ctl_table *entry)
{
	struct rb_node *node = &entry_to_ctl_node(head, entry)->node;

	rb_erase(node, &head->parent->root);
}
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline bool
ctl_init_header_raw(struct ctl_table_header *head,
		    struct ctl_table_root *root, struct ctl_table_set *set,
		    struct ctl_node *__safec_nullable node,
		    const struct ctl_table *__safec_counted_by(table_size) table,
		    size_t table_size)
{
	const struct ctl_table *__unsafe_indexable tbl_u = table;
	bool is_mount_point = (tbl_u == sysctl_mount_point);

	head->ctl_table = __unsafe_forge_single(const struct ctl_table *, tbl_u);
	head->ctl_table_arg = __unsafe_forge_single(const struct ctl_table *, tbl_u);
	head->ctl_table_size = table_size;
	head->used = 0;
	head->count = 1;
	head->nreg = 1;
	head->root = root;
	head->set = set;
	head->unregistering = 0;
	head->parent = 0;
	head->node = node;
	INIT_HLIST_HEAD(&head->inodes);
	if (node) {
		struct ctl_node *__unsafe_indexable n = node;

		for (size_t i = 0; i < head->ctl_table_size; ++i)
			n[i].header = head;
	}
	return is_mount_point;
}

static __always_inline void
ctl_header_clear_parent(struct ctl_table_header *head)
{
	__unsafe { head->parent = 0; }
}

static __always_inline bool
ctl_header_is_mount_point(const struct ctl_table_header *head)
{
	return head->ctl_table == sysctl_mount_point;
}
#endif

static void init_header(struct ctl_table_header *head,
	struct ctl_table_root *root, struct ctl_table_set *set,
	struct ctl_node *__safec_nullable node,
	const struct ctl_table *__safec_counted_by(table_size) table,
	size_t table_size)
{
#ifdef __SAFE_C__
	if (ctl_init_header_raw(head, root, set, node, table, table_size))
		sysctl_set_perm_empty_ctl_header(head);
#else
	head->ctl_table = table;
	head->ctl_table_size = table_size;
	head->ctl_table_arg = table;
	head->used = 0;
	head->count = 1;
	head->nreg = 1;
	head->root = root;
	head->set = set;
	head->unregistering = NULL;
	head->parent = NULL;
	head->node = node;
	INIT_HLIST_HEAD(&head->inodes);
	if (node) {
		const struct ctl_table *entry __maybe_unused;

		list_for_each_table_entry(entry, head) {
			node->header = head;
			node++;
		}
	}
	if (table == sysctl_mount_point)
		sysctl_set_perm_empty_ctl_header(head);
#endif
}

static void erase_header(struct ctl_table_header *head)
{
#ifdef __SAFE_C__
	for (size_t i = 0; i < head->ctl_table_size; ++i)
		erase_entry(head, i);
#else
	const struct ctl_table *entry;

	list_for_each_table_entry(entry, head)
		erase_entry(head, entry);
#endif
}

static int insert_header(struct ctl_dir *dir, struct ctl_table_header *header)
{
#ifndef __SAFE_C__
	const struct ctl_table *entry;
#endif
	struct ctl_table_header *dir_h = &dir->header;
	int err;


	/* Is this a permanently empty directory? */
	if (sysctl_is_perm_empty_ctl_header(dir_h))
		return -EROFS;

	/* Am I creating a permanently empty directory? */
	if (sysctl_is_perm_empty_ctl_header(header)) {
#ifdef __SAFE_C__
		if (!ctl_rb_is_empty(&dir->root))
			return -EINVAL;
#else
		if (!RB_EMPTY_ROOT(&dir->root))
			return -EINVAL;
#endif
		sysctl_set_perm_empty_ctl_header(dir_h);
	}

	dir_h->nreg++;
	header->parent = dir;
	err = insert_links(header);
	if (err)
		goto fail_links;
#ifdef __SAFE_C__
	for (size_t i = 0; i < header->ctl_table_size; ++i) {
		err = insert_entry_idx(header, i);
		if (err)
			goto fail;
	}
#else
	list_for_each_table_entry(entry, header) {
		err = insert_entry(header, entry);
		if (err)
			goto fail;
	}
#endif
	return 0;
fail:
	erase_header(header);
	put_links(header);
fail_links:
#ifdef __SAFE_C__
	if (ctl_header_is_mount_point(header))
		sysctl_clear_perm_empty_ctl_header(dir_h);
	ctl_header_clear_parent(header);
#else
	if (header->ctl_table == sysctl_mount_point)
		sysctl_clear_perm_empty_ctl_header(dir_h);
	header->parent = NULL;
#endif
	drop_sysctl_table(dir_h);
	return err;
}

static int use_table(struct ctl_table_header *p)
{
	lockdep_assert_held(&sysctl_lock);

	if (unlikely(ctl_header_unregistering(p)))
		return 0;
	p->used++;
	return 1;
}

static void unuse_table(struct ctl_table_header *p)
{
	lockdep_assert_held(&sysctl_lock);

	if (!--p->used) {
		__auto_type unregistering = ctl_header_unregistering(p);

		if (unlikely(unregistering))
			complete(unregistering);
	}
}

static void proc_sys_invalidate_dcache(struct ctl_table_header *head)
{
	proc_invalidate_siblings_dcache(&head->inodes, &sysctl_lock);
}

static void start_unregistering(struct ctl_table_header *p)
{
	/* will reacquire if has to wait */
	lockdep_assert_held(&sysctl_lock);

	/*
	 * if p->used is 0, nobody will ever touch that entry again;
	 * we'll eliminate all paths to it before dropping sysctl_lock
	 */
	if (unlikely(p->used)) {
		struct completion wait;
		init_completion(&wait);
#ifdef __SAFE_C__
		ctl_header_set_unregistering(p, &wait);
#else
		p->unregistering = &wait;
#endif
		spin_unlock(&sysctl_lock);
		wait_for_completion(&wait);
	} else {
		/* anything non-NULL; we'll never dereference it */
#ifdef __SAFE_C__
		ctl_header_set_unregistering_err(p, -EINVAL);
#else
		p->unregistering = ERR_PTR(-EINVAL);
#endif
		spin_unlock(&sysctl_lock);
	}
	/*
	 * Invalidate dentries for unregistered sysctls: namespaced sysctls
	 * can have duplicate names and contaminate dcache very badly.
	 */
	proc_sys_invalidate_dcache(p);
	/*
	 * do not remove from the list until nobody holds it; walking the
	 * list in do_sysctl() relies on that.
	 */
	spin_lock(&sysctl_lock);
	erase_header(p);
}

#ifdef __SAFE_C__
static struct ctl_table_header *__safec_nullable _Owned
sysctl_head_grab(struct ctl_table_header *head)
{
	ctl_bug_on(!head);
	spin_lock(&sysctl_lock);
	if (!use_table(head)) {
		spin_unlock(&sysctl_lock);
		return 0;
	}
	spin_unlock(&sysctl_lock);
	return ctl_header_own(head);
}

static void sysctl_head_finish(struct ctl_table_header *__safec_nullable _Owned head)
{
	if (!head)
		return;
	spin_lock(&sysctl_lock);
	unuse_table(head);
	spin_unlock(&sysctl_lock);
	ctl_header_unown(head);
}
#else
static struct ctl_table_header *sysctl_head_grab(struct ctl_table_header *head)
{
	BUG_ON(!head);
	spin_lock(&sysctl_lock);
	if (!use_table(head))
		head = ERR_PTR(-ENOENT);
	spin_unlock(&sysctl_lock);
	return head;
}

static void sysctl_head_finish(struct ctl_table_header *head)
{
	if (!head)
		return;
	spin_lock(&sysctl_lock);
	unuse_table(head);
	spin_unlock(&sysctl_lock);
}
#endif

static struct ctl_table_set *
lookup_header_set(struct ctl_table_root *root)
{
#ifdef __SAFE_C__
	return ctl_call_root_lookup(root);
#else
	struct ctl_table_set *set = &root->default_set;

	if (root->lookup)
		set = root->lookup(root);
	return set;
#endif
}

#ifdef __SAFE_C__
static struct ctl_table_header *__safec_nullable _Owned
lookup_entry(struct ctl_dir *dir,
	     const char *__safec_counted_by(namelen) name, int namelen,
	     size_t *entry_idx)
{
	struct ctl_table_header *__safec_nullable found;
	size_t idx = 0;

	spin_lock(&sysctl_lock);
	found = find_entry(dir, name, namelen, &idx);
	if (found && use_table(found)) {
		*entry_idx = idx;
	} else {
		found = 0;
	}
	spin_unlock(&sysctl_lock);
	return ctl_header_own(found);
}
#else
static void
lookup_entry(struct sysctl_follow_state *state,
	     struct ctl_dir *dir,
	     const char *__safec_counted_by(namelen) name, int namelen)
{
	struct sysctl_follow_state found = {};

	spin_lock(&sysctl_lock);
	find_entry(&found, dir, name, namelen);
	if (found.entry && found.head && use_table(found.head)) {
		state->head = found.head;
		state->entry = found.entry;
	} else {
		state->head = NULL;
		state->entry = NULL;
	}
	spin_unlock(&sysctl_lock);
}
#endif

static struct ctl_node *__safec_nullable
first_usable_entry(struct rb_node *__safec_nullable node)
{
	struct ctl_node *ctl_node;

#ifdef __SAFE_C__
	for (; node; node = ctl_rb_next_node(node)) {
		ctl_node = ctl_rb_entry_node(node);
		if (use_table(ctl_node_header(ctl_node)))
			return ctl_node;
	}
#else
	for (;node; node = rb_next(node)) {
		ctl_node = rb_entry(node, struct ctl_node, node);
		if (use_table(ctl_node->header))
			return ctl_node;
	}
#endif
	return NULL;
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct ctl_table_header *__safec_nullable _Owned
ctl_step_next_entry(struct ctl_table_header *_Owned head, size_t *entry_idx)
{
	const struct ctl_table *entry = header_table_entry(head, *entry_idx);
	struct ctl_node *cur_node = entry_to_ctl_node(head, entry);
	struct ctl_node *__safec_nullable next_node;

	unuse_table(head);
	next_node = first_usable_entry(ctl_rb_next_node(&cur_node->node));
	if (next_node) {
		struct ctl_table_header *h_found = ctl_node_header(next_node);

		*entry_idx = ctl_node_entry_idx(h_found, next_node);
		return ctl_header_own(h_found);
	}
	return 0;
}

static struct ctl_table_header *__safec_nullable _Owned
first_entry(struct ctl_dir *dir, size_t *entry_idx)
{
	struct ctl_table_header *__safec_nullable head = 0;
	struct ctl_node *__safec_nullable ctl_node;

	spin_lock(&sysctl_lock);
	ctl_node = first_usable_entry(ctl_rb_first_node(dir));
	spin_unlock(&sysctl_lock);
	if (ctl_node) {
		struct ctl_table_header *h_found = ctl_node_header(ctl_node);

		*entry_idx = ctl_node_entry_idx(h_found, ctl_node);
		head = h_found;
	}
	return ctl_header_own(head);
}

static struct ctl_table_header *__safec_nullable _Owned
next_entry(struct ctl_table_header *__safec_nullable _Owned head, size_t *entry_idx)
{
	struct ctl_table_header *__safec_nullable _Owned next_head;

	if (!head)
		return 0;
	spin_lock(&sysctl_lock);
	next_head = ctl_step_next_entry(head, entry_idx);
	spin_unlock(&sysctl_lock);
	return next_head;
}
#else
static void first_entry(struct ctl_dir *dir,
			struct sysctl_follow_state *state)
{
	struct ctl_table_header *__safec_nullable head = NULL;
	const struct ctl_table *__safec_nullable entry = NULL;
	struct ctl_node *__safec_nullable ctl_node;

	spin_lock(&sysctl_lock);
	ctl_node = first_usable_entry(rb_first(&dir->root));
	spin_unlock(&sysctl_lock);
	if (ctl_node) {
		struct ctl_table_header *h_found = ctl_node->header;

		head = h_found;
		entry = ctl_node_to_entry(h_found, ctl_node);
	}
	state->head = head;
	state->entry = entry;
}

static void next_entry(struct sysctl_follow_state *state)
{
	struct ctl_table_header *__safec_nullable head = state->head;
	const struct ctl_table *__safec_nullable entry = state->entry;
	struct ctl_node *cur_node;
	struct ctl_node *__safec_nullable next_node;

	if (!head || !entry) {
		state->head = NULL;
		state->entry = NULL;
		return;
	}
	cur_node = entry_to_ctl_node(head, entry);
	spin_lock(&sysctl_lock);
	unuse_table(head);

	next_node = first_usable_entry(rb_next(&cur_node->node));
	spin_unlock(&sysctl_lock);
	head = NULL;
	entry = NULL;
	if (next_node) {
		struct ctl_table_header *h_found = next_node->header;

		head = h_found;
		entry = ctl_node_to_entry(h_found, next_node);
	}
	state->head = head;
	state->entry = entry;
}
#endif

/*
 * sysctl_perm does NOT grant the superuser all rights automatically, because
 * some sysctl variables are readonly even to root.
 */

static int test_perm(int mode, int op)
{
#ifdef __SAFE_C__
	if (uid_eq(ctl_current_euid(), GLOBAL_ROOT_UID))
		mode >>= 6;
	else if (ctl_in_egroup_p(GLOBAL_ROOT_GID))
		mode >>= 3;
#else
	if (uid_eq(current_euid(), GLOBAL_ROOT_UID))
		mode >>= 6;
	else if (in_egroup_p(GLOBAL_ROOT_GID))
		mode >>= 3;
#endif
	if ((op & ~mode & (MAY_READ|MAY_WRITE|MAY_EXEC)) == 0)
		return 0;
	return -EACCES;
}

#ifdef __SAFE_C__
static int sysctl_perm(const struct ctl_table_header *head,
		       const struct ctl_table *table, int op)
#else
static int sysctl_perm(struct ctl_table_header *head,
		       const struct ctl_table *table, int op)
#endif
{
#ifdef __SAFE_C__
	int mode = ctl_perm_mode(head, table);
#else
	struct ctl_table_root *root = head->root;
	int mode;

	if (root->permissions)
		mode = root->permissions(head, table);
	else
		mode = table->mode;
#endif

	return test_perm(mode, op);
}

#ifdef __SAFE_C__
__unsafe static __always_inline void
ctl_inode_set_ops(struct inode *inode, bool is_dir)
{
	if (is_dir) {
		inode->i_op = &proc_sys_dir_operations;
		inode->i_fop = &proc_sys_dir_file_operations;
	} else {
		inode->i_op = &proc_sys_inode_operations;
		inode->i_fop = &proc_sys_file_operations;
	}
}
#endif

#ifdef __SAFE_C__
static struct inode *proc_sys_make_inode(struct super_block *sb,
		struct ctl_table_header *head, size_t entry_idx)
{
	umode_t mode = header_table_entry(head, entry_idx)->mode;
	struct inode *inode;

	inode = new_inode(sb);
	if (!inode)
		return ctl_inode_err_for(sb, -ENOMEM);

	inode->i_ino = get_next_ino();

	spin_lock(&sysctl_lock);
	if (unlikely(ctl_header_unregistering(head))) {
		spin_unlock(&sysctl_lock);
		iput(inode);
		return ctl_inode_err_for(sb, -ENOENT);
	}
	ctl_link_proc_inode(inode, head, entry_idx);
	spin_unlock(&sysctl_lock);

	simple_inode_init_ts(inode);
	inode->i_mode = mode;
	if (!S_ISDIR(mode)) {
		inode->i_mode |= S_IFREG;
		ctl_inode_set_ops(inode, false);
	} else {
		inode->i_mode |= S_IFDIR;
		ctl_inode_set_ops(inode, true);
		if (sysctl_is_perm_empty_ctl_header(head))
			make_empty_dir_inode(inode);
	}

	ctl_apply_ownership(head, inode);

	return inode;
}
#else
static struct inode *proc_sys_make_inode(struct super_block *sb,
		struct ctl_table_header *head, const struct ctl_table *table)
{
	struct ctl_table_root *root = head->root;
	void (*set_ownership)(struct ctl_table_header *, kuid_t *, kgid_t *) =
		root->set_ownership;
	struct inode *inode;
	struct proc_inode *ei;

	inode = new_inode(sb);
	if (!inode)
		return ERR_PTR(-ENOMEM);

	inode->i_ino = get_next_ino();

	ei = PROC_I(inode);

	spin_lock(&sysctl_lock);
	if (unlikely(ctl_header_unregistering(head))) {
		spin_unlock(&sysctl_lock);
		iput(inode);
		return ERR_PTR(-ENOENT);
	}
	ei->sysctl = head;
	ei->sysctl_entry = table;
	hlist_add_head_rcu(&ei->sibling_inodes, &head->inodes);
	head->count++;
	spin_unlock(&sysctl_lock);

	simple_inode_init_ts(inode);
	inode->i_mode = table->mode;
	if (!S_ISDIR(table->mode)) {
		inode->i_mode |= S_IFREG;
		inode->i_op = &proc_sys_inode_operations;
		inode->i_fop = &proc_sys_file_operations;
	} else {
		inode->i_mode |= S_IFDIR;
		inode->i_op = &proc_sys_dir_operations;
		inode->i_fop = &proc_sys_dir_file_operations;
		if (sysctl_is_perm_empty_ctl_header(head))
			make_empty_dir_inode(inode);
	}

	inode->i_uid = GLOBAL_ROOT_UID;
	inode->i_gid = GLOBAL_ROOT_GID;
	if (set_ownership)
		set_ownership(head, &inode->i_uid, &inode->i_gid);

	return inode;
}
#endif

void proc_sys_evict_inode(struct inode *inode, struct ctl_table_header *head)
{
	spin_lock(&sysctl_lock);
#ifdef __SAFE_C__
	hlist_del_init_rcu(&ctl_proc_i(inode)->sibling_inodes);
	if (!--head->count)
		ctl_kfree_rcu_header(head);
#else
	hlist_del_init_rcu(&PROC_I(inode)->sibling_inodes);
	if (!--head->count)
		kfree_rcu(head, rcu);
#endif
	spin_unlock(&sysctl_lock);
}

#ifdef __SAFE_C__
__unsafe static struct ctl_table_header *__safec_nullable _Owned
grab_header(const struct inode *inode)
{
	__auto_type raw_head = ctl_proc_sysctl(inode);
	struct ctl_table_header *head = raw_head ?
		raw_head : &sysctl_table_root.default_set.dir.header;

	return sysctl_head_grab(head);
}

__unsafe static __always_inline struct ctl_table_header *__safec_nullable _Owned
ctl_lookup_dentry_name(struct ctl_dir *dir, const struct dentry *dentry,
		       size_t *entry_idx)
{
	const struct qstr *name = &dentry->d_name;

	return lookup_entry(dir,
			    __unsafe_forge_bidi_indexable(const char *,
							  name->name, name->len),
			    name->len, entry_idx);
}

static struct dentry *proc_sys_lookup(struct inode *dir, struct dentry *dentry,
					unsigned int flags)
{
	struct ctl_table_header *__safec_nullable _Owned head = grab_header(dir);
	struct ctl_table_header *__safec_nullable _Owned h = 0;
	const struct ctl_table *__single p;
	size_t entry_idx = 0;
	struct inode *inode;
	struct dentry *__single err;
	struct ctl_dir *ctl_dir;

	if (!head)
		return ctl_dentry_err_for(dir, -ENOENT);

	err = ctl_dentry_err_for(dir, -ENOENT);
	ctl_dir = ctl_dir_from_header(head);

	h = ctl_lookup_dentry_name(ctl_dir, dentry, &entry_idx);
	if (!h)
		goto out;
	p = header_table_entry(h, entry_idx);

	if (S_ISLNK(p->mode)) {
		struct ctl_table_header *__safec_nullable _Owned link_head;
		int link_err = 0;

		link_head = sysctl_follow_link(h, &entry_idx, &link_err);
		if (!link_head) {
			err = ctl_dentry_err_for(dir, link_err);
			goto out;
		}
		sysctl_head_finish(h);
		h = link_head;
	}

	inode = proc_sys_make_inode(ctl_inode_sb(dir), h, entry_idx);
	err = d_splice_alias_ops(inode, dentry, &proc_sys_dentry_operations);

out:
	sysctl_head_finish(h);
	sysctl_head_finish(head);
	return err;
}
#else
static struct ctl_table_header *grab_header(struct inode *inode)
{
	__auto_type raw_head = PROC_I(inode)->sysctl;
	struct ctl_table_header *head = raw_head ?
		raw_head : &sysctl_table_root.default_set.dir.header;

	return sysctl_head_grab(head);
}

static struct dentry *proc_sys_lookup(struct inode *dir, struct dentry *dentry,
					unsigned int flags)
{
	struct ctl_table_header *head = grab_header(dir);
	struct ctl_table_header *h = NULL;
	const struct qstr *name = &dentry->d_name;
	const struct ctl_table *p;
	struct sysctl_follow_state state = {};
	struct inode *inode;
	struct dentry *err = ERR_PTR(-ENOENT);
	struct ctl_dir *ctl_dir;
	int ret;

	if (IS_ERR(head))
		return ERR_CAST(head);

	ctl_dir = container_of(head, struct ctl_dir, header);

	lookup_entry(&state, ctl_dir, name->name, name->len);
	h = state.head;
	p = state.entry;
	if (!p)
		goto out;

	if (S_ISLNK(p->mode)) {
		state.head = h;
		state.entry = p;
		ret = sysctl_follow_link(&state);
		h = state.head;
		p = state.entry;
		err = ERR_PTR(ret);
		if (ret)
			goto out;
	}

	inode = proc_sys_make_inode(dir->i_sb, h ? h : head, p);
	err = d_splice_alias_ops(inode, dentry, &proc_sys_dentry_operations);

out:
	if (h)
		sysctl_head_finish(h);
	sysctl_head_finish(head);
	return err;
}
#endif

#ifdef __SAFE_C__
static ssize_t proc_sys_call_handler_io(const struct ctl_table_header *head,
					const struct ctl_table *table,
					int write, struct iov_iter *iter,
					size_t count, loff_t *ppos)
{
	size_t orig_count = count;
	char *__safec_nullable _Owned kbuf = kvzalloc(count + 1, GFP_KERNEL);
	ssize_t error;

	if (!kbuf)
		return -ENOMEM;

	if (write) {
		error = -EFAULT;
		if (!copy_from_iter_full(kbuf, count, iter))
			goto out_free_buf;
		kbuf[count] = '\0';
	}

	error = ctl_run_bpf_sysctl(head, table, write, &kbuf, &count, ppos);
	if (error)
		goto out_free_buf;

	/* careful: calling conventions are nasty here */
	error = ctl_call_table_handler(table, write, kbuf, &count, ppos);
	if (error)
		goto out_free_buf;

	if (!write) {
		error = -EFAULT;
		if (copy_to_iter(kbuf, count, iter) < count)
			goto out_free_buf;
	}

	/* the write path consumed at most the original iterator length */
	error = write ? min(count, orig_count) : count;
out_free_buf:
	ctl_kvfree_owned(kbuf);
	return error;
}

static ssize_t proc_sys_call_handler(struct kiocb *iocb, struct iov_iter *iter,
		int write)
{
	struct inode *inode = ctl_file_inode(ctl_iocb_file(iocb));
	struct ctl_table_header *__safec_nullable _Owned head = grab_header(inode);
	const struct ctl_table *__safec_nullable table = ctl_proc_entry(inode);
	size_t count = ctl_iov_iter_count(iter);
	ssize_t error;

	if (!head)
		return -ENOENT;

	if (!table) {
		error = -EINVAL;
		goto out;
	}

	/*
	 * At this point we know that the sysctl was not unregistered
	 * and won't be until we finish.
	 */
	error = -EPERM;
	if (sysctl_perm(head, table, write ? MAY_WRITE : MAY_READ))
		goto out;

	/* if that can happen at all, it should be -EINVAL, not -EISDIR */
	error = -EINVAL;
	if (!ctl_table_has_handler(table))
		goto out;

	/* don't even try if the size is too large */
	error = -ENOMEM;
	if (count >= KMALLOC_MAX_SIZE)
		goto out;

	error = proc_sys_call_handler_io(head, table, write, iter, count,
					 &iocb->ki_pos);
out:
	sysctl_head_finish(head);

	return error;
}
#else
static ssize_t proc_sys_call_handler(struct kiocb *iocb, struct iov_iter *iter,
		int write)
{
	struct inode *inode = file_inode(iocb->ki_filp);
	struct ctl_table_header *head = grab_header(inode);
	__auto_type table = PROC_I(inode)->sysctl_entry;
	size_t count = iov_iter_count(iter);
	/* ->write_iter() must never report more than the iterator held */
	size_t orig_count = count;
	char *kbuf;
	ssize_t error;

	if (IS_ERR(head))
		return PTR_ERR(head);

	if (!table) {
		error = -EINVAL;
		goto out;
	}

	/*
	 * At this point we know that the sysctl was not unregistered
	 * and won't be until we finish.
	 */
	error = -EPERM;
	if (sysctl_perm(head, table, write ? MAY_WRITE : MAY_READ))
		goto out;

	{
		__auto_type handler = ctl_table_handler(table);

		/* if that can happen at all, it should be -EINVAL, not -EISDIR */
		error = -EINVAL;
		if (!handler)
			goto out;

		/* don't even try if the size is too large */
		error = -ENOMEM;
		if (count >= KMALLOC_MAX_SIZE)
			goto out;
		kbuf = kvzalloc(count + 1, GFP_KERNEL);
		if (!kbuf)
			goto out;

		if (write) {
			error = -EFAULT;
			if (!copy_from_iter_full(kbuf, count, iter))
				goto out_free_buf;
			kbuf[count] = '\0';
		}

		error = BPF_CGROUP_RUN_PROG_SYSCTL(head, table, write, &kbuf, &count,
						   &iocb->ki_pos);
		if (error)
			goto out_free_buf;

		/* careful: calling conventions are nasty here */
		error = handler(table, write, kbuf, &count, &iocb->ki_pos);
		if (error)
			goto out_free_buf;
	}

	if (!write) {
		error = -EFAULT;
		if (copy_to_iter(kbuf, count, iter) < count)
			goto out_free_buf;
	}

	/* the write path consumed at most the original iterator length */
	error = write ? min(count, orig_count) : count;
out_free_buf:
	kvfree(kbuf);
out:
	sysctl_head_finish(head);

	return error;
}
#endif

static ssize_t proc_sys_read(struct kiocb *iocb, struct iov_iter *iter)
{
	return proc_sys_call_handler(iocb, iter, 0);
}

static ssize_t proc_sys_write(struct kiocb *iocb, struct iov_iter *iter)
{
	return proc_sys_call_handler(iocb, iter, 1);
}

static int proc_sys_open(struct inode *inode, struct file *filp)
{
#ifdef __SAFE_C__
	struct ctl_table_header *__safec_nullable _Owned head = grab_header(inode);
	const struct ctl_table *__safec_nullable table = ctl_proc_entry(inode);

	/* sysctl was unregistered */
	if (!head)
		return -ENOENT;

	if (table)
		ctl_set_poll_event_table(filp, table);

	sysctl_head_finish(head);
	return 0;
#else
	struct ctl_table_header *head = grab_header(inode);
	const struct ctl_table *table = PROC_I(inode)->sysctl_entry;

	/* sysctl was unregistered */
	if (IS_ERR(head))
		return PTR_ERR(head);

	if (table) {
		__auto_type poll = ctl_table_poll(table);

		if (poll)
			filp->private_data = proc_sys_poll_event(poll);
	}

	sysctl_head_finish(head);

	return 0;
#endif
}

static __poll_t proc_sys_poll(struct file *filp, poll_table *wait)
{
#ifdef __SAFE_C__
	struct inode *inode = ctl_file_inode(filp);
	struct ctl_table_header *__safec_nullable _Owned head = grab_header(inode);
	const struct ctl_table *__safec_nullable table = ctl_proc_entry(inode);
	__poll_t ret = DEFAULT_POLLMASK;

	/* sysctl was unregistered */
	if (!head)
		return EPOLLERR | EPOLLHUP;

	if (!table || !ctl_table_has_handler(table))
		goto out;

	if (ctl_poll_file_entry(filp, wait))
		ret = EPOLLIN | EPOLLRDNORM | EPOLLERR | EPOLLPRI;

out:
	sysctl_head_finish(head);

	return ret;
#else
	struct inode *inode = file_inode(filp);
	struct ctl_table_header *head = grab_header(inode);
	__auto_type table = PROC_I(inode)->sysctl_entry;
	__poll_t ret = DEFAULT_POLLMASK;
	unsigned long event;

	/* sysctl was unregistered */
	if (IS_ERR(head))
		return EPOLLERR | EPOLLHUP;

	if (!table || !ctl_table_handler(table))
		goto out;

	{
		__auto_type poll = ctl_table_poll(table);

		if (!poll)
			goto out;

		event = (unsigned long)filp->private_data;
		poll_wait(filp, &poll->wait, wait);

		if (event != atomic_read(&poll->event)) {
			filp->private_data = proc_sys_poll_event(poll);
			ret = EPOLLIN | EPOLLRDNORM | EPOLLERR | EPOLLPRI;
		}
	}

out:
	sysctl_head_finish(head);

	return ret;
#endif
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct dentry *__safec_nullable
proc_sys_make_and_splice(struct dentry *child,
			 struct ctl_table_header *head, size_t entry_idx)
{
	struct inode *inode = proc_sys_make_inode(child->d_sb, head, entry_idx);
	struct dentry *res = d_splice_alias_ops(inode, child,
						&proc_sys_dentry_operations);

	ctl_d_lookup_done(child);
	if (unlikely(res)) {
		dput(child);
		if (IS_ERR(res))
			return NULL;
		return res;
	}
	return child;
}

static bool proc_sys_fill_cache(struct file *file,
				struct dir_context *ctx,
				struct ctl_table_header *head,
				size_t entry_idx)
{
	const struct ctl_table *table = header_table_entry(head, entry_idx);
	struct dentry *child;
	struct dentry *__safec_nullable dir = ctl_file_dentry(file);
	struct inode *inode;
	struct qstr qname;
	ino_t ino = 0;
	unsigned type = DT_UNKNOWN;
	const char *__safec_nullable __null_terminated procname;

	if (!dir)
		return false;

	procname = ctl_table_procname(table);
	if (!procname)
		return false;
	ctl_qstr_set_procname(&qname, procname);
	qname.len  = strlen(procname);
	qname.hash = ctl_full_name_hash(dir, procname, qname.len);

	child = d_lookup(dir, &qname);
	if (!child) {
		child = d_alloc_parallel(dir, &qname);
		if (IS_ERR(child))
			return false;
		if (ctl_d_in_lookup(child)) {
#ifdef __SAFE_C__
			child = proc_sys_make_and_splice(child, head, entry_idx);
			if (!child)
				return false;
#else
			struct dentry *res;
			inode = proc_sys_make_inode(dir->d_sb, head, entry_idx);
			res = d_splice_alias_ops(inode, child,
						 &proc_sys_dentry_operations);
			ctl_d_lookup_done(child);
			if (unlikely(res)) {
				if (IS_ERR(res)) {
					dput(child);
					return false;
				}
				dput(child);
				child = res;
			}
#endif
		}
	}
	inode = ctl_d_inode(child);
	ino  = inode->i_ino;
	type = inode->i_mode >> 12;
	dput(child);
	procname = ctl_table_procname(header_table_entry(head, entry_idx));
	if (!procname)
		return false;
	return dir_emit(ctx, procname, qname.len, ino, type);
}

static bool proc_sys_link_fill_cache(struct file *file,
				    struct dir_context *ctx,
				    struct ctl_table_header *head_arg,
				    size_t entry_idx)
{
	struct ctl_table_header *__safec_nullable _Owned head;
	struct ctl_table_header *__safec_nullable _Owned link_head;
	bool ret = true;
	int link_err = 0;

	head = sysctl_head_grab(head_arg);
	if (!head)
		return false;

	link_head = sysctl_follow_link(head, &entry_idx, &link_err);
	sysctl_head_finish(head);
	if (!link_head)
		return true;

	ret = proc_sys_fill_cache(file, ctx, link_head, entry_idx);
	sysctl_head_finish(link_head);
	return ret;
}

static int scan(struct ctl_table_header *head, size_t entry_idx,
		unsigned long *pos, struct file *file,
		struct dir_context *ctx)
{
	const struct ctl_table *table = header_table_entry(head, entry_idx);
	bool res;

	if ((*pos)++ < ctx->pos)
		return true;

	if (unlikely(S_ISLNK(table->mode)))
		res = proc_sys_link_fill_cache(file, ctx, head, entry_idx);
	else
		res = proc_sys_fill_cache(file, ctx, head, entry_idx);

	if (res)
		ctx->pos = *pos;

	return res;
}

static int proc_sys_readdir(struct file *file, struct dir_context *ctx)
{
	struct ctl_table_header *__safec_nullable _Owned head =
		grab_header(ctl_file_inode(file));
	struct ctl_table_header *__safec_nullable _Owned h;
	size_t entry_idx = 0;
	struct ctl_dir *ctl_dir;
	unsigned long pos;

	if (!head)
		return -ENOENT;

	ctl_dir = ctl_dir_from_header(head);

	if (!ctl_dir_emit_dots(file, ctx))
		goto out;

	pos = 2;

	for (h = first_entry(ctl_dir, &entry_idx); h;
	     h = next_entry(h, &entry_idx)) {
		if (!scan(h, entry_idx, &pos, file, ctx)) {
			sysctl_head_finish(h);
			break;
		}
	}
out:
	sysctl_head_finish(head);
	return 0;
}
#else
static bool proc_sys_fill_cache(struct file *file,
				struct dir_context *ctx,
				struct ctl_table_header *head,
				const struct ctl_table *table)
{
	struct dentry *child;
	struct dentry *__safec_nullable dir = file->f_path.dentry;
	struct inode *inode;
	struct qstr qname;
	ino_t ino = 0;
	unsigned type = DT_UNKNOWN;

	if (!dir)
		return false;

	qname.name = table->procname;
	qname.len  = strlen(table->procname);
	qname.hash = full_name_hash(dir, qname.name, qname.len);

	child = d_lookup(dir, &qname);
	if (!child) {
		child = d_alloc_parallel(dir, &qname);
		if (IS_ERR(child))
			return false;
		if (d_in_lookup(child)) {
			struct dentry *res;
			inode = proc_sys_make_inode(dir->d_sb, head, table);
			res = d_splice_alias_ops(inode, child,
						 &proc_sys_dentry_operations);
			d_lookup_done(child);
			if (unlikely(res)) {
				if (IS_ERR(res)) {
					dput(child);
					return false;
				}
				dput(child);
				child = res;
			}
		}
	}
	inode = d_inode(child);
	ino  = inode->i_ino;
	type = inode->i_mode >> 12;
	dput(child);
	return dir_emit(ctx, qname.name, qname.len, ino, type);
}
static bool proc_sys_link_fill_cache(struct file *file,
				    struct dir_context *ctx,
				    struct ctl_table_header *head,
				    const struct ctl_table *table)
{
	struct sysctl_follow_state state;
	bool ret = true;

	head = sysctl_head_grab(head);
	if (IS_ERR(head))
		return false;

	state.head = head;
	state.entry = table;

	/* It is not an error if we can not follow the link ignore it */
	if (sysctl_follow_link(&state) || !state.head || !state.entry)
		goto out;

	ret = proc_sys_fill_cache(file, ctx, state.head, state.entry);
out:
	if (state.head)
		sysctl_head_finish(state.head);
	return ret;
}

static int scan(struct ctl_table_header *head, const struct ctl_table *table,
		unsigned long *pos, struct file *file,
		struct dir_context *ctx)
{
	bool res;

	if ((*pos)++ < ctx->pos)
		return true;

	if (unlikely(S_ISLNK(table->mode)))
		res = proc_sys_link_fill_cache(file, ctx, head, table);
	else
		res = proc_sys_fill_cache(file, ctx, head, table);

	if (res)
		ctx->pos = *pos;

	return res;
}

static int proc_sys_readdir(struct file *file, struct dir_context *ctx)
{
	struct ctl_table_header *head = grab_header(file_inode(file));
	struct sysctl_follow_state state = {};
	struct ctl_dir *ctl_dir;
	unsigned long pos;

	if (IS_ERR(head))
		return PTR_ERR(head);

	ctl_dir = container_of(head, struct ctl_dir, header);

	if (!dir_emit_dots(file, ctx))
		goto out;

	pos = 2;

	for (first_entry(ctl_dir, &state); state.head && state.entry;
	     next_entry(&state)) {
		if (!scan(state.head, state.entry, &pos, file, ctx)) {
			sysctl_head_finish(state.head);
			break;
		}
	}
out:
	sysctl_head_finish(head);
	return 0;
}
#endif

static int proc_sys_permission(const struct mnt_idmap *idmap,
			       struct inode *inode, int mask)
{
	/*
	 * sysctl entries that are not writeable,
	 * are _NOT_ writeable, capabilities or not.
	 */
#ifdef __SAFE_C__
	struct ctl_table_header *__safec_nullable _Owned head;
#else
	struct ctl_table_header *head;
#endif
	int error;

	/* Executable files are not allowed under /proc/sys/ */
	if ((mask & MAY_EXEC) && S_ISREG(inode->i_mode))
		return -EACCES;

	head = grab_header(inode);
#ifdef __SAFE_C__
	if (!head)
		return -ENOENT;
#else
	if (IS_ERR(head))
		return PTR_ERR(head);
#endif

	{
#ifdef __SAFE_C__
		const struct ctl_table *__safec_nullable table = ctl_proc_entry(inode);
#else
		__auto_type table = PROC_I(inode)->sysctl_entry;
#endif

		if (!table) /* global root - r-xr-xr-x */
			error = mask & MAY_WRITE ? -EACCES : 0;
		else /* Use the permissions on the sysctl table entry */
			error = sysctl_perm(head, table, mask & ~MAY_NOT_BLOCK);
	}

	sysctl_head_finish(head);
	return error;
}

static int proc_sys_setattr(const struct mnt_idmap *idmap,
			    struct dentry *dentry, struct iattr *attr)
{
#ifdef __SAFE_C__
	struct inode *inode = ctl_d_inode(dentry);
#else
	struct inode *inode = d_inode(dentry);
#endif
	int error;

	if (attr->ia_valid & (ATTR_MODE | ATTR_UID | ATTR_GID))
		return -EPERM;

#ifdef __SAFE_C__
	error = ctl_setattr_prepare(dentry, attr);
	if (error)
		return error;

	ctl_setattr_copy(ctl_d_inode(dentry), attr);
#else
	error = setattr_prepare(&nop_mnt_idmap, dentry, attr);
	if (error)
		return error;

	setattr_copy(&nop_mnt_idmap, inode, attr);
#endif
	return 0;
}

static int proc_sys_getattr(const struct mnt_idmap *idmap,
			    const struct path *path, struct kstat *stat,
			    u32 request_mask, unsigned int query_flags)
{
#ifdef __SAFE_C__
	struct dentry *__safec_nullable dentry = ctl_path_dentry(path);
	struct inode *inode;
	struct ctl_table_header *__safec_nullable _Owned head;

	if (!dentry)
		return -ENOENT;
	inode = ctl_d_inode(dentry);
	head = grab_header(inode);
	const struct ctl_table *__safec_nullable table = ctl_proc_entry(inode);

	if (!head)
		return -ENOENT;
#else
	struct dentry *__safec_nullable dentry = path->dentry;
	struct inode *inode;
	struct ctl_table_header *head;

	if (!dentry)
		return -ENOENT;
	inode = d_inode(dentry);
	head = grab_header(inode);
	__auto_type table = PROC_I(inode)->sysctl_entry;

	if (IS_ERR(head))
		return PTR_ERR(head);
#endif

#ifdef __SAFE_C__
	ctl_generic_fillattr(request_mask, inode, stat);
#else
	generic_fillattr(&nop_mnt_idmap, request_mask, inode, stat);
#endif
	if (table)
		stat->mode = (stat->mode & S_IFMT) | table->mode;

	sysctl_head_finish(head);
	return 0;
}

static const struct file_operations proc_sys_file_operations = {
	.open		= proc_sys_open,
	.poll		= proc_sys_poll,
	.read_iter	= proc_sys_read,
	.write_iter	= proc_sys_write,
	.splice_read	= copy_splice_read,
	.splice_write	= iter_file_splice_write,
	.llseek		= default_llseek,
};

static const struct file_operations proc_sys_dir_file_operations = {
	.read		= generic_read_dir,
	.iterate_shared	= proc_sys_readdir,
	.llseek		= generic_file_llseek,
};

static const struct inode_operations proc_sys_inode_operations = {
	.permission	= proc_sys_permission,
	.setattr	= proc_sys_setattr,
	.getattr	= proc_sys_getattr,
};

static const struct inode_operations proc_sys_dir_operations = {
	.lookup		= proc_sys_lookup,
	.permission	= proc_sys_permission,
	.setattr	= proc_sys_setattr,
	.getattr	= proc_sys_getattr,
};

static int proc_sys_revalidate(struct inode *dir, const struct qstr *name,
			       struct dentry *dentry, unsigned int flags)
{
#ifdef __SAFE_C__
	__auto_type head = ctl_proc_sysctl(ctl_d_inode(dentry));
#else
	__auto_type head = PROC_I(d_inode(dentry))->sysctl;
#endif

	if (flags & LOOKUP_RCU)
		return -ECHILD;
	return !head || !ctl_header_unregistering(head);
}

static int proc_sys_delete(const struct dentry *dentry)
{
#ifdef __SAFE_C__
	__auto_type head = ctl_proc_sysctl(ctl_d_inode(dentry));
#else
	__auto_type head = PROC_I(d_inode(dentry))->sysctl;
#endif

	return head && ctl_header_unregistering(head);
}

static int sysctl_is_seen(struct ctl_table_header *p)
{
#ifdef __SAFE_C__
	struct ctl_table_set *set = ctl_header_set(p);
	int res;

	spin_lock(&sysctl_lock);
	if (ctl_header_unregistering(p))
		res = 0;
	else
		res = ctl_eval_set_is_seen(set);
#else
	struct ctl_table_set *set = p->set;
	int res;
	spin_lock(&sysctl_lock);
	if (ctl_header_unregistering(p)) {
		res = 0;
	} else {
		__auto_type is_seen = ctl_set_is_seen(set);

		if (!is_seen)
			res = 1;
		else
			res = is_seen(set);
	}
#endif
	spin_unlock(&sysctl_lock);
	return res;
}

static int proc_sys_compare(const struct dentry *dentry,
		unsigned int len, const char *str, const struct qstr *name)
{
#ifdef __SAFE_C__
	struct inode *inode;

	if (name->len != len)
		return 1;
	if (ctl_memcmp_qstr(name, str, len))
		return 1;

	// false positive is fine here - we'll recheck anyway
	if (ctl_d_in_lookup(dentry))
		return 0;

	inode = ctl_d_inode_rcu(dentry);
	// we just might have run into dentry in the middle of __dentry_kill()
	if (!inode)
		return 1;

	return !ctl_inode_sysctl_is_seen(inode);
#else
	struct ctl_table_header *__safec_nullable head;
	struct inode *inode;

	if (name->len != len)
		return 1;
	if (memcmp(name->name, str, len))
		return 1;

	// false positive is fine here - we'll recheck anyway
	if (d_in_lookup(dentry))
		return 0;

	inode = d_inode_rcu(dentry);
	// we just might have run into dentry in the middle of __dentry_kill()
	if (!inode)
		return 1;

	head = READ_ONCE(PROC_I(inode)->sysctl);
	return !head || !sysctl_is_seen(head);
#endif
}

static const struct dentry_operations proc_sys_dentry_operations = {
	.d_revalidate	= proc_sys_revalidate,
	.d_delete	= proc_sys_delete,
	.d_compare	= proc_sys_compare,
};

#ifdef __SAFE_C__
static struct ctl_dir *find_subdir(struct ctl_dir *dir,
				   const char *__counted_by(namelen) name, int namelen)
{
	struct ctl_table_header *__safec_nullable head;
	size_t entry_idx = 0;

	head = find_entry(dir, name, namelen, &entry_idx);
	if (!head)
		return ctl_dir_err_for(dir, -ENOENT);
	if (!S_ISDIR(header_table_entry(head, entry_idx)->mode))
		return ctl_dir_err_for(dir, -ENOTDIR);
	return ctl_dir_from_header(head);
}

__unsafe static struct ctl_dir *__safec_nullable _Owned
new_dir(struct ctl_table_set *set,
	const char *__counted_by(namelen) name, int namelen)
{
	struct ctl_table *table;
	struct ctl_dir *new;
	struct ctl_node *node;
	char *new_name;

	new = kzalloc(sizeof(*new) + sizeof(struct ctl_node) +
		      sizeof(struct ctl_table) +  namelen + 1,
		      GFP_KERNEL);
	if (!new)
		return 0;

	{
		struct ctl_dir *__unsafe_indexable new_u = new;

		node = __unsafe_forge_single(struct ctl_node *, new_u + 1);
		table = __unsafe_forge_single(struct ctl_table *,
			(struct ctl_node *__unsafe_indexable)node + 1);
		new_name = __unsafe_forge_bidi_indexable(char *,
			(struct ctl_table *__unsafe_indexable)table + 1,
			namelen + 1);
	}
	memcpy(new_name, name, namelen);
	table[0].procname = __unsafe_forge_null_terminated(const char *, new_name);
	table[0].mode = S_IFDIR|S_IRUGO|S_IXUGO;
	init_header(&new->header, set->dir.header.root, set, node, table, 1);

	return new;
}
#else
static struct ctl_dir *find_subdir(struct ctl_dir *dir,
				   const char *name, int namelen)
{
	struct sysctl_follow_state state = {};

	find_entry(&state, dir, name, namelen);
	if (!state.entry)
		return ERR_PTR(-ENOENT);
	if (!S_ISDIR(state.entry->mode))
		return ERR_PTR(-ENOTDIR);
	return container_of(state.head, struct ctl_dir, header);
}

static struct ctl_dir *new_dir(struct ctl_table_set *set,
			       const char *name, int namelen)
{
	struct ctl_table *table;
	struct ctl_dir *new;
	struct ctl_node *node;
	char *new_name;

	new = kzalloc(sizeof(*new) + sizeof(struct ctl_node) +
		      sizeof(struct ctl_table) +  namelen + 1,
		      GFP_KERNEL);
	if (!new)
		return NULL;

	node = (struct ctl_node *)(new + 1);
	table = (struct ctl_table *)(node + 1);
	new_name = (char *)(table + 1);
	memcpy(new_name, name, namelen);
	table[0].procname = new_name;
	table[0].mode = S_IFDIR|S_IRUGO|S_IXUGO;
	init_header(&new->header, set->dir.header.root, set, node, table, 1);

	return new;
}
#endif

/**
 * get_subdir - find or create a subdir with the specified name.
 * @dir:  Directory to create the subdirectory in
 * @name: The name of the subdirectory to find or create
 * @namelen: The length of name
 *
 * Takes a directory with an elevated reference count so we know that
 * if we drop the lock the directory will not go away.  Upon success
 * the reference is moved from @dir to the returned subdirectory.
 * Upon error an error code is returned and the reference on @dir is
 * simply dropped.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline void
ctl_pr_cont_subdir_err(int namelen, const char *__counted_by(namelen) name, long err)
{
	pr_cont("%*.*s %ld\n", namelen, namelen,
		__unsafe_forge_null_terminated(const char *, name), err);
}

static struct ctl_dir *get_subdir(struct ctl_dir *dir,
				  const char *__counted_by(namelen) name, int namelen)
{
	struct ctl_table_set *set;
	struct ctl_dir *__single subdir;
	struct ctl_dir *__safec_nullable _Owned new = 0;
	int err;

	spin_lock(&sysctl_lock);
	subdir = find_subdir(dir, name, namelen);
	if (!IS_ERR(subdir))
		goto found;
	if (PTR_ERR(subdir) != -ENOENT)
		goto failed;

	spin_unlock(&sysctl_lock);
	set = ctl_header_set(&dir->header);
	new = new_dir(set, name, namelen);
	spin_lock(&sysctl_lock);
	subdir = ctl_dir_err_for(dir, -ENOMEM);
	if (!new)
		goto failed;

	/* Was the subdir added while we dropped the lock? */
	subdir = find_subdir(dir, name, namelen);
	if (!IS_ERR(subdir))
		goto found;
	if (PTR_ERR(subdir) != -ENOENT)
		goto failed;

	/* Nope.  Use the our freshly made directory entry. */
	err = insert_header(dir, &new->header);
	subdir = ctl_dir_err_for(dir, err);
	if (err)
		goto failed;
	subdir = ctl_subdir_from_new(dir, new);
found:
	ctl_header_inc_nreg(&subdir->header);
failed:
	if (IS_ERR(subdir)) {
		long err_val = PTR_ERR(subdir);

		pr_err("sysctl could not get directory: ");
		sysctl_print_dir(dir);
		ctl_pr_cont_subdir_err(namelen, name, err_val);
		drop_sysctl_table(&dir->header);
		if (new)
			ctl_drop_owned_dir(new);
		spin_unlock(&sysctl_lock);
		return ctl_dir_err_for(dir, err_val);
	}
	ctl_drop_subdir_parent(subdir);
	if (new)
		ctl_drop_owned_dir(new);
	spin_unlock(&sysctl_lock);
	return subdir;
}
#else
static struct ctl_dir *get_subdir(struct ctl_dir *dir,
				  const char *name, int namelen)
{
	struct ctl_table_set *set = dir->header.set;
	struct ctl_dir *subdir, *new = NULL;
	int err;

	spin_lock(&sysctl_lock);
	subdir = find_subdir(dir, name, namelen);
	if (!IS_ERR(subdir))
		goto found;
	if (PTR_ERR(subdir) != -ENOENT)
		goto failed;

	spin_unlock(&sysctl_lock);
	new = new_dir(set, name, namelen);
	spin_lock(&sysctl_lock);
	subdir = ERR_PTR(-ENOMEM);
	if (!new)
		goto failed;

	/* Was the subdir added while we dropped the lock? */
	subdir = find_subdir(dir, name, namelen);
	if (!IS_ERR(subdir))
		goto found;
	if (PTR_ERR(subdir) != -ENOENT)
		goto failed;

	/* Nope.  Use the our freshly made directory entry. */
	err = insert_header(dir, &new->header);
	subdir = ERR_PTR(err);
	if (err)
		goto failed;
	subdir = new;
found:
	subdir->header.nreg++;
failed:
	if (IS_ERR(subdir)) {
		pr_err("sysctl could not get directory: ");
		sysctl_print_dir(dir);
		pr_cont("%*.*s %ld\n", namelen, namelen, name,
			PTR_ERR(subdir));
	}
	drop_sysctl_table(&dir->header);
	if (new)
		drop_sysctl_table(&new->header);
	spin_unlock(&sysctl_lock);
	return subdir;
}
#endif

static struct ctl_dir *xlate_dir(struct ctl_table_set *set, struct ctl_dir *dir)
{
	struct ctl_dir *__single parent;
	__auto_type dir_parent = ctl_header_parent(&dir->header);

	if (!dir_parent)
		return &set->dir;
	parent = xlate_dir(set, dir_parent);
	if (IS_ERR(parent))
		return parent;
	{
#ifdef __SAFE_C__
		__auto_type procname =
			ctl_table_procname(header_table_entry(&dir->header, 0));
#else
		__auto_type procname = ctl_table_procname(&dir->header.ctl_table[0]);
#endif

		if (!procname) {
#ifdef __SAFE_C__
			return ctl_dir_err_for(&set->dir, -ENOENT);
#else
			return ERR_PTR(-ENOENT);
#endif
		}
		return find_subdir(parent, __null_terminated_to_indexable(procname),
				   strlen(procname));
	}
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct ctl_table_header *__safec_nullable _Owned
ctl_follow_link_find_locked(struct ctl_table_header *cur_head, size_t *entry_idx,
			    int *err)
{
	struct ctl_dir *__safec_nullable parent = ctl_header_parent(cur_head);
	struct ctl_table_root *__safec_nullable root =
		ctl_entry_root(cur_head, *entry_idx);
	struct ctl_table_set *set;
	struct ctl_dir *dir;
	const struct ctl_table *cur_entry;
	const char *__safec_nullable __null_terminated procname;
	struct ctl_table_header *__safec_nullable found;
	size_t found_idx = 0;

	if (!root || !parent) {
		*err = -ENOENT;
		return 0;
	}
	set = lookup_header_set(root);
	dir = xlate_dir(set, parent);
	if (IS_ERR(dir)) {
		*err = PTR_ERR(dir);
		return 0;
	}
	cur_entry = header_table_entry(cur_head, *entry_idx);
	procname = ctl_table_procname(cur_entry);
	if (procname) {
		found = find_entry(dir,
				   __null_terminated_to_indexable(procname),
				   strlen(procname), &found_idx);
		if (found && use_table(found)) {
			*entry_idx = found_idx;
			return ctl_header_own(found);
		}
	}
	*err = -ENOENT;
	return 0;
}

static struct ctl_table_header *__safec_nullable _Owned
sysctl_follow_link(struct ctl_table_header *cur_head, size_t *entry_idx,
		   int *err)
{
	struct ctl_table_header *__safec_nullable _Owned found;
	int link_err = -ENOENT;

	spin_lock(&sysctl_lock);
	found = ctl_follow_link_find_locked(cur_head, entry_idx, &link_err);
	spin_unlock(&sysctl_lock);
	if (!found && err)
		*err = link_err;
	return found;
}
#else
static int sysctl_follow_link(struct sysctl_follow_state *state)
{
	struct ctl_table_header *__safec_nullable cur_head = state->head;
	const struct ctl_table *__safec_nullable cur_entry = state->entry;
	struct sysctl_follow_state found = {};
	struct ctl_table_root *__single root;
	struct ctl_table_set *set;
	struct ctl_dir *dir;
	int ret;

	if (!cur_head || !cur_entry)
		return -ENOENT;

	spin_lock(&sysctl_lock);
	{
		__auto_type data = ctl_table_data(cur_entry);
		__auto_type parent = ctl_header_parent(cur_head);

		if (!data || !parent) {
			spin_unlock(&sysctl_lock);
			return -ENOENT;
		}
		root = data;
		set = lookup_header_set(root);
		dir = xlate_dir(set, parent);
	}
	if (IS_ERR(dir))
		ret = PTR_ERR(dir);
	else {
		__auto_type procname = ctl_table_procname(cur_entry);

		ret = -ENOENT;
		if (procname) {
			find_entry(&found, dir, procname, strlen(procname));
			if (found.entry && found.head && use_table(found.head)) {
				unuse_table(cur_head);
				state->head = found.head;
				state->entry = found.entry;
				ret = 0;
			}
		}
	}

	spin_unlock(&sysctl_lock);
	return ret;
}
#endif

#ifdef __SAFE_C__
__unsafe
#endif
static int sysctl_err(const char *path, const struct ctl_table *table, const char *fmt, ...)
{
	__auto_type procname = ctl_table_procname(table);
	struct va_format vaf;
	va_list args;

	va_start(args, fmt);
	vaf.fmt = fmt;
	vaf.va = &args;

	pr_err("sysctl table check failed: %s/%s %pV\n",
	       path, procname ? procname : "(null)", &vaf);

	va_end(args);
	return -EINVAL;
}

static int sysctl_check_table_array(const char *path, const struct ctl_table *table)
{
	unsigned int extra;
	int err = 0;

#ifdef __SAFE_C__
	if (ctl_table_handler_is_uintvec(table)) {
		if (table->maxlen != sizeof(unsigned int))
			err |= sysctl_err(path, table, "array not allowed");
	}

	if (ctl_table_handler_is_u8vec(table)) {
#else
	__auto_type handler = ctl_table_handler(table);

	if ((handler == proc_douintvec) ||
	    (handler == proc_douintvec_minmax)) {
		if (table->maxlen != sizeof(unsigned int))
			err |= sysctl_err(path, table, "array not allowed");
	}

	if (handler == proc_dou8vec_minmax) {
#endif
		__auto_type extra1 = ctl_table_extra1(table);
		__auto_type extra2 = ctl_table_extra2(table);

		if (table->maxlen != sizeof(u8))
			err |= sysctl_err(path, table, "array not allowed");

		if (extra1) {
#ifdef __SAFE_C__
			extra = ctl_read_uint_ptr(extra1);
#else
			extra = *(unsigned int *)extra1;
#endif
			if (extra > 255U)
				err |= sysctl_err(path, table,
						"range value too large for proc_dou8vec_minmax");
		}
		if (extra2) {
#ifdef __SAFE_C__
			extra = ctl_read_uint_ptr(extra2);
#else
			extra = *(unsigned int *)extra2;
#endif
			if (extra > 255U)
				err |= sysctl_err(path, table,
						"range value too large for proc_dou8vec_minmax");
		}
	}

#ifdef __SAFE_C__
	if (ctl_table_handler_is_bool(table)) {
#else
	if (handler == proc_dobool) {
#endif
		if (table->maxlen != sizeof(bool))
			err |= sysctl_err(path, table, "array not allowed");
	}

	return err;
}

static int sysctl_check_table(const char *path, struct ctl_table_header *header)
{
	int err = 0;

#ifdef __SAFE_C__
	for (size_t i = 0; i < header->ctl_table_size; ++i) {
		const struct ctl_table *entry = header_table_entry(header, i);
#else
	const struct ctl_table *entry;
	list_for_each_table_entry(entry, header) {
#endif
		if (!ctl_table_procname(entry))
			err |= sysctl_err(path, entry, "procname is null");
#ifdef __SAFE_C__
		if (ctl_table_handler_is_numeric(entry)) {
			if (!ctl_table_data(entry))
				err |= sysctl_err(path, entry, "No data");
			if (!entry->maxlen)
				err |= sysctl_err(path, entry, "No maxlen");
			else
				err |= sysctl_check_table_array(path, entry);
		}
		if (!ctl_table_has_handler(entry))
			err |= sysctl_err(path, entry, "No proc_handler");
#else
		__auto_type handler = ctl_table_handler(entry);

		if ((handler == proc_dostring) ||
		    (handler == proc_dobool) ||
		    (handler == proc_dointvec) ||
		    (handler == proc_douintvec) ||
		    (handler == proc_douintvec_minmax) ||
		    (handler == proc_dointvec_minmax) ||
		    (handler == proc_dou8vec_minmax) ||
		    (handler == proc_dointvec_jiffies) ||
		    (handler == proc_dointvec_userhz_jiffies) ||
		    (handler == proc_dointvec_ms_jiffies) ||
		    (handler == proc_doulongvec_minmax) ||
		    (handler == proc_doulongvec_ms_jiffies_minmax)) {
			if (!ctl_table_data(entry))
				err |= sysctl_err(path, entry, "No data");
			if (!entry->maxlen)
				err |= sysctl_err(path, entry, "No maxlen");
			else
				err |= sysctl_check_table_array(path, entry);
		}
		if (!handler)
			err |= sysctl_err(path, entry, "No proc_handler");
#endif

		if ((entry->mode & (S_IRUGO|S_IWUGO)) != entry->mode)
			err |= sysctl_err(path, entry, "bogus .mode 0%o",
				entry->mode);
	}
	return err;
}

#ifdef __SAFE_C__
__unsafe
#endif
static struct ctl_table_header *__safec_nullable
new_links(struct ctl_dir *dir, struct ctl_table_header *head)
{
	struct ctl_table *link_table, *link;
	struct ctl_table_header *links;
#ifdef __SAFE_C__
	const struct ctl_table *entry = header_table_entry(head, 0);
#else
	const struct ctl_table *entry;
#endif
	struct ctl_node *node;
	char *link_name;
	int name_bytes;

	name_bytes = 0;
	list_for_each_table_entry(entry, head) {
		name_bytes += strlen(entry->procname) + 1;
	}

	links = kzalloc(sizeof(struct ctl_table_header) +
			sizeof(struct ctl_node)*head->ctl_table_size +
			sizeof(struct ctl_table)*head->ctl_table_size +
			name_bytes,
			GFP_KERNEL);

	if (!links) {
#ifdef __SAFE_C__
		return 0;
#else
		return NULL;
#endif
	}

#ifdef __SAFE_C__
	{
		struct ctl_table_header *__unsafe_indexable l_u = links;
		struct ctl_node *__unsafe_indexable n_u;
		struct ctl_table *__unsafe_indexable t_u;

		n_u = (struct ctl_node *__unsafe_indexable)(l_u + 1);
		t_u = (struct ctl_table *__unsafe_indexable)(n_u + head->ctl_table_size);
		node = __unsafe_forge_single(struct ctl_node *, n_u);
		link_table = __unsafe_forge_bidi_indexable(struct ctl_table *, t_u,
				(size_t)head->ctl_table_size * sizeof(struct ctl_table));
		link_name = __unsafe_forge_bidi_indexable(char *,
				(void *)(t_u + head->ctl_table_size),
				name_bytes);
	}
#else
	node = (struct ctl_node *)(links + 1);
	link_table = (struct ctl_table *)(node + head->ctl_table_size);
	link_name = (char *)(link_table + head->ctl_table_size);
#endif
	link = link_table;

	list_for_each_table_entry(entry, head) {
		int len = strlen(entry->procname) + 1;
#ifdef __SAFE_C__
		memcpy(link_name, __null_terminated_to_indexable(entry->procname),
		       len - 1);
		link_name[len - 1] = '\0';
		link->procname = __unsafe_forge_null_terminated(const char *,
								link_name);
		link->data = head->root;
		link->mode = S_IFLNK|S_IRWXUGO;
#else
		memcpy(link_name, entry->procname, len);
		link->procname = link_name;
		link->mode = S_IFLNK|S_IRWXUGO;
		link->data = head->root;
#endif
		link_name += len;
		link++;
	}
	init_header(links, dir->header.root, dir->header.set, node, link_table,
		    head->ctl_table_size);
	links->nreg = head->ctl_table_size;

	return links;
}

#ifdef __SAFE_C__
static bool get_links(struct ctl_dir *dir,
		      const struct ctl_table_header *header,
		      const struct ctl_table_root *link_root)
{
	if (header->ctl_table_size == 0 ||
	    sysctl_is_perm_empty_ctl_header(header))
		return true;

	/* Are there links available for every entry in table? */
	for (size_t i = 0; i < header->ctl_table_size; ++i) {
		const struct ctl_table *entry = header_table_entry(header, i);
		const char *__safec_nullable __null_terminated procname =
			ctl_table_procname(entry);
		struct ctl_table_header *__safec_nullable found;
		const struct ctl_table *found_entry;
		size_t entry_idx = 0;

		if (!procname)
			return false;
		found = find_entry(dir,
				   __null_terminated_to_indexable(procname),
				   strlen(procname), &entry_idx);
		if (!found)
			return false;
		found_entry = header_table_entry(found, entry_idx);
		if (S_ISDIR(found_entry->mode) && S_ISDIR(entry->mode))
			continue;
		if (S_ISLNK(found_entry->mode) &&
		    ctl_table_data_is_root(found_entry, link_root))
			continue;
		return false;
	}

	/* The checks passed.  Increase the registration count on the links */
	for (size_t i = 0; i < header->ctl_table_size; ++i) {
		const struct ctl_table *entry = header_table_entry(header, i);
		const char *__safec_nullable __null_terminated procname =
			ctl_table_procname(entry);
		struct ctl_table_header *__safec_nullable found;
		size_t entry_idx = 0;

		if (!procname)
			continue;
		found = find_entry(dir,
				   __null_terminated_to_indexable(procname),
				   strlen(procname), &entry_idx);
		if (found)
			ctl_header_inc_nreg(found);
	}
	return true;
}
#else
static bool get_links(struct ctl_dir *dir,
		      struct ctl_table_header *header,
		      struct ctl_table_root *link_root)
{
	struct sysctl_follow_state state = {};
	const struct ctl_table *entry;

	if (header->ctl_table_size == 0 ||
	    sysctl_is_perm_empty_ctl_header(header))
		return true;

	/* Are there links available for every entry in table? */
	list_for_each_table_entry(entry, header) {
		const char *__null_terminated procname = entry->procname;
		find_entry(&state, dir,
			   __null_terminated_to_indexable(procname),
			   strlen(procname));
		if (!state.entry)
			return false;
		if (S_ISDIR(state.entry->mode) && S_ISDIR(entry->mode))
			continue;
		if (S_ISLNK(state.entry->mode) &&
		    (ctl_table_data(state.entry) == link_root))
			continue;
		return false;
	}

	/* The checks passed.  Increase the registration count on the links */
	list_for_each_table_entry(entry, header) {
		const char *__null_terminated procname = entry->procname;
		find_entry(&state, dir,
			   __null_terminated_to_indexable(procname),
			   strlen(procname));
		if (state.entry && state.head)
			state.head->nreg++;
	}
	return true;
}
#endif

static int insert_links(struct ctl_table_header *head)
{
	struct ctl_table_set *root_set = &sysctl_table_root.default_set;
	struct ctl_dir *core_parent;
	struct ctl_table_header *links;
	int err;

	if (ctl_header_set(head) == root_set)
		return 0;

	{
		__auto_type parent = ctl_header_parent(head);

		if (!parent)
			return 0;
		core_parent = xlate_dir(root_set, parent);
	}
	if (IS_ERR(core_parent))
		return 0;

	if (get_links(core_parent, head, ctl_header_root(head)))
		return 0;

#ifdef __SAFE_C__
	ctl_header_inc_nreg(&core_parent->header);
#else
	core_parent->header.nreg++;
#endif
	spin_unlock(&sysctl_lock);

	links = new_links(core_parent, head);

	spin_lock(&sysctl_lock);
	err = -ENOMEM;
	if (!links)
		goto out;

	err = 0;
	if (get_links(core_parent, head, ctl_header_root(head))) {
#ifdef __SAFE_C__
		ctl_kfree_links(links);
#else
		kfree(links);
#endif
		goto out;
	}

	err = insert_header(core_parent, links);
	if (err) {
#ifdef __SAFE_C__
		ctl_kfree_links(links);
#else
		kfree(links);
#endif
	}
out:
	drop_sysctl_table(&core_parent->header);
	return err;
}

#ifdef __SAFE_C__
__unsafe static __always_inline const char *__safec_nullable __null_terminated
ctl_path_next(const char *__null_terminated name)
{
	const char *__safec_nullable __null_terminated next = strchr(name, '/');

	return next ? __unsafe_forge_null_terminated(const char *, next + 1) : 0;
}

static __always_inline int
ctl_path_comp_len(const char *__null_terminated name)
{
	const char *__safec_nullable __null_terminated next = strchr(name, '/');

	return next ? (int)(next - name) : (int)strlen(name);
}

__unsafe static __always_inline struct ctl_dir *
ctl_get_subdir_nt(struct ctl_dir *dir, const char *__null_terminated name, int namelen)
{
	return get_subdir(dir,
			  __unsafe_forge_bidi_indexable(const char *, name, namelen),
			  namelen);
}
#endif

/* Find the directory for the ctl_table. If one is not found create it. */
static struct ctl_dir *sysctl_mkdir_p(struct ctl_dir *dir, const char *path)
{
#ifdef __SAFE_C__
	const char *__safec_nullable __null_terminated name;
	const char *__safec_nullable __null_terminated nextname;

	for (name = path; name; name = nextname) {
		int namelen = ctl_path_comp_len(name);

		nextname = ctl_path_next(name);
		if (namelen == 0)
			continue;

		dir = ctl_get_subdir_nt(dir, name, namelen);
		if (IS_ERR(dir))
			break;
	}
#else
	const char *name, *nextname;

	for (name = path; name; name = nextname) {
		int namelen;
		nextname = strchr(name, '/');
		if (nextname) {
			namelen = nextname - name;
			nextname++;
		} else {
			namelen = strlen(name);
		}
		if (namelen == 0)
			continue;

		/*
		 * namelen ensures if name is "foo/bar/yay" only foo is
		 * registered first. We traverse as if using mkdir -p and
		 * return a ctl_dir for the last directory entry.
		 */
		dir = get_subdir(dir, name, namelen);
		if (IS_ERR(dir))
			break;
	}
#endif
	return dir;
}

/**
 * __register_sysctl_table - register a leaf sysctl table
 * @set: Sysctl tree to register on
 * @path: The path to the directory the sysctl table is in.
 *
 * @table: the top-level table structure. This table should not be free'd
 *         after registration. So it should not be used on stack. It can either
 *         be a global or dynamically allocated by the caller and free'd later
 *         after sysctl unregistration.
 * @table_size : The number of elements in table
 *
 * Register a sysctl table hierarchy. @table should be a filled in ctl_table
 * array.
 *
 * The members of the &struct ctl_table structure are used as follows:
 * procname - the name of the sysctl file under /proc/sys. Set to %NULL to not
 *            enter a sysctl file
 * data     - a pointer to data for use by proc_handler
 * maxlen   - the maximum size in bytes of the data
 * mode     - the file permissions for the /proc/sys file
 * type     - Defines the target type (described in struct definition)
 * proc_handler - the text handler routine (described below)
 *
 * extra1, extra2 - extra pointers usable by the proc handler routines
 * XXX: we should eventually modify these to use long min / max [0]
 * [0] https://lkml.kernel.org/87zgpte9o4.fsf@email.froward.int.ebiederm.org
 *
 * Leaf nodes in the sysctl tree will be represented by a single file
 * under /proc; non-leaf nodes are not allowed.
 *
 * There must be a proc_handler routine for any terminal nodes.
 * Several default handlers are available to cover common cases -
 *
 * proc_dostring(), proc_dointvec(), proc_dointvec_jiffies(),
 * proc_dointvec_userhz_jiffies(), proc_dointvec_minmax(),
 * proc_doulongvec_ms_jiffies_minmax(), proc_doulongvec_minmax()
 *
 * It is the handler's job to read the input buffer from user memory
 * and process it. The handler should return 0 on success.
 *
 * This routine returns %NULL on a failure to register, and a pointer
 * to the table header on success.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline struct ctl_table_header *__safec_nullable _Owned
ctl_alloc_and_init_header(struct ctl_table_set *set,
			  const struct ctl_table *__safec_counted_by(table_size) table,
			  size_t table_size)
{
	struct ctl_table_root *root = ctl_set_root(set);
	struct ctl_table_header *__safec_nullable _Owned header;
	struct ctl_node *node;

	header = kzalloc(sizeof(struct ctl_table_header) +
			 sizeof(struct ctl_node) * table_size, GFP_KERNEL_ACCOUNT);
	if (!header)
		return 0;

	node = __unsafe_forge_single(struct ctl_node *,
				     (struct ctl_table_header *__unsafe_indexable)header + 1);
	init_header(header, root, set, node, table, table_size);
	return header;
}

__unsafe static __always_inline struct ctl_table_header *
ctl_commit_registered_header(struct ctl_table_set *set,
			     struct ctl_table_header *_Owned header)
{
	return __unsafe_forge_single(struct ctl_table_header *, header);
}
#endif

struct ctl_table_header *__register_sysctl_table(
	struct ctl_table_set *set,
	const char *path,
	const struct ctl_table *__safec_counted_by(table_size) table,
	size_t table_size)
{
#ifdef __SAFE_C__
	struct ctl_table_header *__safec_nullable _Owned header;
	struct ctl_dir *dir;

	header = ctl_alloc_and_init_header(set, table, table_size);
	if (!header) {
		__unsafe { return 0; }
	}
#else
	struct ctl_table_root *root = set->dir.header.root;
	struct ctl_table_header *header;
	struct ctl_dir *dir;
	struct ctl_node *node;

	header = kzalloc(sizeof(struct ctl_table_header) +
			 sizeof(struct ctl_node)*table_size, GFP_KERNEL_ACCOUNT);
	if (!header)
		return NULL;

	node = (struct ctl_node *)(header + 1);
	init_header(header, root, set, node, table, table_size);
#endif
	if (sysctl_check_table(path, header))
		goto fail;

	spin_lock(&sysctl_lock);
	dir = &set->dir;
	/* Reference moved down the directory tree get_subdir */
	dir->header.nreg++;
	spin_unlock(&sysctl_lock);

	dir = sysctl_mkdir_p(dir, path);
	if (IS_ERR(dir))
		goto fail;
	spin_lock(&sysctl_lock);
	if (insert_header(dir, header))
		goto fail_put_dir_locked;

	drop_sysctl_table(&dir->header);
	spin_unlock(&sysctl_lock);

#ifdef __SAFE_C__
	return ctl_commit_registered_header(set, header);
#else
	return header;
#endif

fail_put_dir_locked:
	drop_sysctl_table(&dir->header);
	spin_unlock(&sysctl_lock);
fail:
#ifdef __SAFE_C__
	ctl_kfree_header(header);
	__unsafe { return 0; }
#else
	kfree(header);
	return NULL;
#endif
}

/**
 * register_sysctl_sz - register a sysctl table
 * @path: The path to the directory the sysctl table is in. If the path
 * 	doesn't exist we will create it for you.
 * @table: the table structure. The calller must ensure the life of the @table
 * 	will be kept during the lifetime use of the syctl. It must not be freed
 * 	until unregister_sysctl_table() is called with the given returned table
 * 	with this registration. If your code is non modular then you don't need
 * 	to call unregister_sysctl_table() and can instead use something like
 * 	register_sysctl_init() which does not care for the result of the syctl
 * 	registration.
 * @table_size: The number of elements in table.
 *
 * Register a sysctl table. @table should be a filled in ctl_table
 * array. A completely 0 filled entry terminates the table.
 *
 * See __register_sysctl_table for more details.
 */
struct ctl_table_header *register_sysctl_sz(const char *path,
	const struct ctl_table *__safec_counted_by(table_size) table,
	size_t table_size)
{
	return __register_sysctl_table(&sysctl_table_root.default_set,
					path, table, table_size);
}
EXPORT_SYMBOL(register_sysctl_sz);

/**
 * __register_sysctl_init() - register sysctl table to path
 * @path: path name for sysctl base. If that path doesn't exist we will create
 * 	it for you.
 * @table: This is the sysctl table that needs to be registered to the path.
 * 	The caller must ensure the life of the @table will be kept during the
 * 	lifetime use of the sysctl.
 * @table_name: The name of sysctl table, only used for log printing when
 *              registration fails
 * @table_size: The number of elements in table
 *
 * The sysctl interface is used by userspace to query or modify at runtime
 * a predefined value set on a variable. These variables however have default
 * values pre-set. Code which depends on these variables will always work even
 * if register_sysctl() fails. If register_sysctl() fails you'd just loose the
 * ability to query or modify the sysctls dynamically at run time. Chances of
 * register_sysctl() failing on init are extremely low, and so for both reasons
 * this function does not return any error as it is used by initialization code.
 *
 * Context: if your base directory does not exist it will be created for you.
 */
void __init __register_sysctl_init(const char *path,
	const struct ctl_table *__safec_counted_by(table_size) table,
	const char *table_name, size_t table_size)
{
	struct ctl_table_header *hdr = register_sysctl_sz(path, table, table_size);

	if (unlikely(!hdr)) {
		pr_err("failed when register_sysctl_sz %s to %s\n", table_name, path);
		return;
	}
#ifdef __SAFE_C__
	ctl_kmemleak_not_leak(hdr);
#else
	kmemleak_not_leak(hdr);
#endif
}

static void put_links(struct ctl_table_header *header)
{
	struct ctl_table_set *root_set = &sysctl_table_root.default_set;
#ifndef __SAFE_C__
	struct ctl_table_root *root = header->root;
	const struct ctl_table *entry;
#endif
	__auto_type parent = ctl_header_parent(header);
	struct ctl_dir *core_parent;

	if (ctl_header_set(header) == root_set || !parent)
		return;

	core_parent = xlate_dir(root_set, parent);
	if (IS_ERR(core_parent))
		return;

#ifdef __SAFE_C__
	for (size_t i = 0; i < header->ctl_table_size; ++i) {
		const struct ctl_table *entry = header_table_entry(header, i);
		const char *__safec_nullable __null_terminated name =
			ctl_table_procname(entry);
		struct ctl_table_header *__safec_nullable found;
		size_t entry_idx = 0;

		if (!name)
			continue;
		found = find_entry(core_parent,
				   __null_terminated_to_indexable(name),
				   strlen(name), &entry_idx);
		if (found) {
			const struct ctl_table *found_entry =
				header_table_entry(found, entry_idx);

			if ((S_ISDIR(found_entry->mode) && S_ISDIR(entry->mode)) ||
			    (S_ISLNK(found_entry->mode) &&
			     ctl_table_data_is_root(found_entry,
						    ctl_header_root(header)))) {
				drop_sysctl_table(found);
				continue;
			}
		}
		pr_err("sysctl link missing during unregister: ");
		sysctl_print_dir(parent);
		{
			const struct ctl_table *e = header_table_entry(header, i);
			const char *__safec_nullable __null_terminated pname =
				ctl_table_procname(e);

			pr_cont("%s\n", pname ? pname : "(null)");
		}
	}
#else
	list_for_each_table_entry(entry, header) {
		struct sysctl_follow_state state = {};
		const char *__null_terminated name = entry->procname;

		find_entry(&state, core_parent,
			   __null_terminated_to_indexable(name),
			   strlen(name));
		if (state.entry && state.head &&
		    ((S_ISDIR(state.entry->mode) && S_ISDIR(entry->mode)) ||
		     (S_ISLNK(state.entry->mode) &&
		      (ctl_table_data(state.entry) == root)))) {
			drop_sysctl_table(state.head);
		} else {
			pr_err("sysctl link missing during unregister: ");
			sysctl_print_dir(parent);
			pr_cont("%s\n", name);
		}
	}
#endif
}

#ifdef __SAFE_C__
__unsafe static __always_inline void
ctl_drop_header_parent(struct ctl_table_header *header)
{
	struct ctl_dir *parent = header->parent;

	if (!--header->count)
		kfree_rcu(header, rcu);

	if (parent)
		drop_sysctl_table(&parent->header);
}
#endif

static void drop_sysctl_table(struct ctl_table_header *header)
{
	__auto_type parent = ctl_header_parent(header);

	if (--header->nreg)
		return;

	if (parent) {
		put_links(header);
		start_unregistering(header);
	}

#ifdef __SAFE_C__
	ctl_drop_header_parent(header);
#else
	if (!--header->count) {
		kfree_rcu(header, rcu);
	}

	if (parent)
		drop_sysctl_table(&parent->header);
#endif
}

/**
 * unregister_sysctl_table - unregister a sysctl table hierarchy
 * @header: the header returned from register_sysctl or __register_sysctl_table
 *
 * Unregisters the sysctl table and all children. proc entries may not
 * actually be removed until they are no longer used by anyone.
 */
void unregister_sysctl_table(struct ctl_table_header * header)
{
	might_sleep();

	if (!header)
		return;

	spin_lock(&sysctl_lock);
	drop_sysctl_table(header);
	spin_unlock(&sysctl_lock);
}
EXPORT_SYMBOL(unregister_sysctl_table);

#ifdef __SAFE_C__
__unsafe static __always_inline void
ctl_init_set_header(struct ctl_table_set *set, struct ctl_table_root *root)
{
	init_header(&set->dir.header, root, set, 0, root_table, 1);
}
#endif

void setup_sysctl_set(struct ctl_table_set *set,
	struct ctl_table_root *root,
	int (*is_seen)(struct ctl_table_set *))
{
#ifdef __SAFE_C__
	ctl_memset_set(set);
	set->is_seen = is_seen;
	ctl_init_set_header(set, root);
#else
	memset(set, 0, sizeof(*set));
	set->is_seen = is_seen;
	init_header(&set->dir.header, root, set, NULL, root_table, 1);
#endif
}

void retire_sysctl_set(struct ctl_table_set *set)
{
#ifdef __SAFE_C__
	WARN_ON(!ctl_rb_is_empty(&set->dir.root));
#else
	WARN_ON(!RB_EMPTY_ROOT(&set->dir.root));
#endif
}

#ifdef __SAFE_C__
__unsafe static __always_inline void ctl_proc_sys_init_root(void)
{
	struct proc_dir_entry *proc_sys_root = proc_mkdir("sys", 0);

	proc_sys_root->proc_iops = &proc_sys_dir_operations;
	proc_sys_root->proc_dir_ops = &proc_sys_dir_file_operations;
	proc_sys_root->nlink = 0;
}
#endif

int __init proc_sys_init(void)
{
#ifdef __SAFE_C__
	ctl_proc_sys_init_root();
#else
	struct proc_dir_entry *proc_sys_root;

	proc_sys_root = proc_mkdir("sys", NULL);
	proc_sys_root->proc_iops = &proc_sys_dir_operations;
	proc_sys_root->proc_dir_ops = &proc_sys_dir_file_operations;
	proc_sys_root->nlink = 0;
#endif

	return sysctl_init_bases();
}

struct sysctl_alias {
	const char *const _Static __safec_nullable kernel_param;
	const char *const _Static __safec_nullable sysctl_param;
};

/*
 * Historically some settings had both sysctl and a command line parameter.
 * With the generic sysctl. parameter support, we can handle them at a single
 * place and only keep the historical name for compatibility. This is not meant
 * to add brand new aliases. When adding existing aliases, consider whether
 * the possibly different moment of changing the value (e.g. from early_param
 * to the moment do_sysctl_args() is called) is an issue for the specific
 * parameter.
 */
static const struct sysctl_alias sysctl_aliases[] = {
	{"hardlockup_all_cpu_backtrace",	"kernel.hardlockup_all_cpu_backtrace" },
	{"hung_task_panic",			"kernel.hung_task_panic" },
	{"numa_zonelist_order",			"vm.numa_zonelist_order" },
	{"softlockup_all_cpu_backtrace",	"kernel.softlockup_all_cpu_backtrace" },
	{ }
};

#ifdef __SAFE_C__
__unsafe static const char *__safec_nullable __null_terminated sysctl_find_alias(char *param)
{
	const struct sysctl_alias *alias;
	const char *__null_terminated p;

	p = __unsafe_forge_null_terminated(const char *, param);
	for (alias = &sysctl_aliases[0]; alias->kernel_param != NULL; alias++) {
		if (strcmp(alias->kernel_param, p) == 0)
			return alias->sysctl_param;
	}

	return 0;
}
#else
static const char *sysctl_find_alias(char *param)
{
	const struct sysctl_alias *alias;

	for (alias = &sysctl_aliases[0]; alias->kernel_param != NULL; alias++) {
		if (strcmp(alias->kernel_param, param) == 0)
			return alias->sysctl_param;
	}

	return NULL;
}
#endif

bool sysctl_is_alias(char *param)
{
	const char *__safec_nullable __null_terminated alias = sysctl_find_alias(param);

	return alias != NULL;
}

/* Set sysctl value passed on kernel command line. */
#ifdef __SAFE_C__
__unsafe static int process_sysctl_arg(char *param,
			      char *_Unchecked __safec_nullable val,
			      const char *unused,
			      void *_Unchecked __safec_nullable arg)
{
	char *__safec_nullable __null_terminated path;
	struct vfsmount *__safec_nullable __single *proc_mnt;
	struct file_system_type *proc_fs_type;
	struct file *file;
	const char *__safec_nullable __null_terminated p;
	const char *__null_terminated v;
	int len;
	int err;
	loff_t pos = 0;
	ssize_t wret;

	{
		const char *__unsafe_indexable p_raw = param;
		const char *__null_terminated p_nt =
			__unsafe_forge_null_terminated(const char *, p_raw);

		proc_mnt = (struct vfsmount *__safec_nullable __single *)arg;
		if (strncmp(p_nt, "sysctl", sizeof("sysctl") - 1) == 0) {
			p_raw += sizeof("sysctl") - 1;
			if (*p_raw != '/' && *p_raw != '.')
				return 0;
			p_raw++;
			p = __unsafe_forge_null_terminated(const char *, p_raw);
		} else {
			p = sysctl_find_alias(param);
		}
	}
	if (!p || !proc_mnt)
		return 0;

	if (!val)
		return -EINVAL;
	v = __unsafe_forge_null_terminated(const char *, val);
	len = strlen(v);
	if (len == 0)
		return -EINVAL;

	/*
	 * To set sysctl options, we use a temporary mount of proc, look up the
	 * respective sys/ file and write to it. To avoid mounting it when no
	 * options were given, we mount it only when the first sysctl option is
	 * found. Why not a persistent mount? There are problems with a
	 * persistent mount of proc in that it forces userspace not to use any
	 * proc mount options.
	 */
	if (!*proc_mnt) {
		proc_fs_type = get_fs_type("proc");
		if (!proc_fs_type) {
			pr_err("Failed to find procfs to set sysctl from command line\n");
			return 0;
		}
		*proc_mnt = kern_mount(proc_fs_type);
		put_filesystem(proc_fs_type);
		if (IS_ERR(*proc_mnt)) {
			pr_err("Failed to mount procfs to set sysctl from command line\n");
			return 0;
		}
	}
	if (!*proc_mnt)
		return 0;

	path = __unsafe_forge_null_terminated(char *,
			kasprintf(GFP_KERNEL, "sys/%s", p));
	if (!path)
		panic("%s: Failed to allocate path for %s\n",
		      (const char *__null_terminated)__func__, p);
	strreplace(__unsafe_forge_single(char *, path), '.', '/');

	file = file_open_root_mnt(*proc_mnt, path, O_WRONLY, 0);
	if (IS_ERR(file)) {
		err = PTR_ERR(file);
		if (err == -ENOENT)
			pr_err("Failed to set sysctl parameter '%s=%s': parameter not found\n",
				p, v);
		else if (err == -EACCES)
			pr_err("Failed to set sysctl parameter '%s=%s': permission denied (read-only?)\n",
				p, v);
		else
			pr_err("Error %pe opening proc file to set sysctl parameter '%s=%s'\n",
				file, p, v);
		goto out;
	}
	wret = kernel_write(file, __null_terminated_to_indexable(v), len, &pos);
	if (wret < 0) {
		err = wret;
		if (err == -EINVAL)
			pr_err("Failed to set sysctl parameter '%s=%s': invalid value\n",
				p, v);
		else
			pr_err("Error %pe writing to proc file to set sysctl parameter '%s=%s'\n",
				ERR_PTR(err), p, v);
	} else if (wret != len) {
		pr_err("Wrote only %zd bytes of %d writing to proc file %s to set sysctl parameter '%s=%s\n",
			wret, len, path, p, v);
	}

	err = filp_close(file, 0);
	if (err)
		pr_err("Error %pe closing proc file to set sysctl parameter '%s=%s\n",
			ERR_PTR(err), p, v);
out:
	kfree(__null_terminated_to_indexable(path));
	return 0;
}

__unsafe static __always_inline void
ctl_do_sysctl_args_run(char *command_line)
{
	struct vfsmount *__safec_nullable __single proc_mnt = 0;

	parse_args("Setting sysctl args", command_line,
		   0, 0, -1, -1, (void *)&proc_mnt, process_sysctl_arg);
	if (proc_mnt)
		kern_unmount(proc_mnt);
}
#else
static int process_sysctl_arg(char *param, char *val,
			       const char *unused, void *arg)
{
	char *path;
	struct vfsmount **proc_mnt = arg;
	struct file_system_type *proc_fs_type;
	struct file *file;
	int len;
	int err;
	loff_t pos = 0;
	ssize_t wret;

	if (strncmp(param, "sysctl", sizeof("sysctl") - 1) == 0) {
		param += sizeof("sysctl") - 1;

		if (param[0] != '/' && param[0] != '.')
			return 0;

		param++;
	} else {
		param = (char *) sysctl_find_alias(param);
		if (!param)
			return 0;
	}

	if (!val)
		return -EINVAL;
	len = strlen(val);
	if (len == 0)
		return -EINVAL;

	/*
	 * To set sysctl options, we use a temporary mount of proc, look up the
	 * respective sys/ file and write to it. To avoid mounting it when no
	 * options were given, we mount it only when the first sysctl option is
	 * found. Why not a persistent mount? There are problems with a
	 * persistent mount of proc in that it forces userspace not to use any
	 * proc mount options.
	 */
	if (!*proc_mnt) {
		proc_fs_type = get_fs_type("proc");
		if (!proc_fs_type) {
			pr_err("Failed to find procfs to set sysctl from command line\n");
			return 0;
		}
		*proc_mnt = kern_mount(proc_fs_type);
		put_filesystem(proc_fs_type);
		if (IS_ERR(*proc_mnt)) {
			pr_err("Failed to mount procfs to set sysctl from command line\n");
			return 0;
		}
	}

	path = kasprintf(GFP_KERNEL, "sys/%s", param);
	if (!path)
		panic("%s: Failed to allocate path for %s\n", __func__, param);
	strreplace(path, '.', '/');

	file = file_open_root_mnt(*proc_mnt, path, O_WRONLY, 0);
	if (IS_ERR(file)) {
		err = PTR_ERR(file);
		if (err == -ENOENT)
			pr_err("Failed to set sysctl parameter '%s=%s': parameter not found\n",
				param, val);
		else if (err == -EACCES)
			pr_err("Failed to set sysctl parameter '%s=%s': permission denied (read-only?)\n",
				param, val);
		else
			pr_err("Error %pe opening proc file to set sysctl parameter '%s=%s'\n",
				file, param, val);
		goto out;
	}
	wret = kernel_write(file, val, len, &pos);
	if (wret < 0) {
		err = wret;
		if (err == -EINVAL)
			pr_err("Failed to set sysctl parameter '%s=%s': invalid value\n",
				param, val);
		else
			pr_err("Error %pe writing to proc file to set sysctl parameter '%s=%s'\n",
				ERR_PTR(err), param, val);
	} else if (wret != len) {
		pr_err("Wrote only %zd bytes of %d writing to proc file %s to set sysctl parameter '%s=%s\n",
			wret, len, path, param, val);
	}

	err = filp_close(file, NULL);
	if (err)
		pr_err("Error %pe closing proc file to set sysctl parameter '%s=%s\n",
			ERR_PTR(err), param, val);
out:
	kfree(path);
	return 0;
}
#endif

void do_sysctl_args(void)
{
#ifdef __SAFE_C__
	char *__safec_nullable command_line;

	command_line = saved_command_line ?
		kstrdup(saved_command_line, GFP_KERNEL) : 0;
	if (!command_line)
		panic("%s: Failed to allocate copy of command line\n",
		      (const char *__null_terminated)__func__);

	ctl_do_sysctl_args_run(command_line);
	kfree(command_line);
#else
	char *command_line;
	struct vfsmount *proc_mnt = NULL;

	command_line = kstrdup(saved_command_line, GFP_KERNEL);
	if (!command_line)
		panic("%s: Failed to allocate copy of command line\n",
		      (const char *__null_terminated)__func__);

	parse_args("Setting sysctl args", command_line,
		   NULL, 0, -1, -1, &proc_mnt, process_sysctl_arg);

	if (proc_mnt)
		kern_unmount(proc_mnt);

	kfree(command_line);
#endif
}
