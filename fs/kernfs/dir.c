// SPDX-License-Identifier: GPL-2.0-only
/*
 * fs/kernfs/dir.c - kernfs directory implementation
 *
 * Copyright (c) 2001-3 Patrick Mochel
 * Copyright (c) 2007 SUSE Linux Products GmbH
 * Copyright (c) 2007, 2013 Tejun Heo <tj@kernel.org>
 */

#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/idr.h>
#include <linux/slab.h>
#include <linux/security.h>
#include <linux/hash.h>
#include <linux/ns_common.h>

#include "kernfs-internal.h"

/*
 * Don't use rename_lock to piggy back on pr_cont_buf. We don't want to
 * call pr_cont() while holding rename_lock. Because sometimes pr_cont()
 * will perform wakeups when releasing console_sem. Holding rename_lock
 * will introduce deadlock if the scheduler reads the kernfs_name in the
 * wakeup path.
 */
#if defined(__SAFE_C__) && !defined(CONFIG_PREEMPT_RT)
__unsafe static spinlock_t kernfs_pr_cont_lock = __SPIN_LOCK_INITIALIZER(kernfs_pr_cont_lock);
#else
__unsafe static DEFINE_SPINLOCK(kernfs_pr_cont_lock);
#endif
__unsafe static char kernfs_pr_cont_buf[PATH_MAX];	/* protected by pr_cont_lock */

#define rb_to_kn(X) rb_entry((X), struct kernfs_node, rb)

__unsafe static __always_inline struct kernfs_node *__safec_nullable
__safec_rcu_parent(const struct kernfs_node *__safec_nullable kn)
{
	return kn ? rcu_dereference(kn->__parent) : NULL;
}

__unsafe static __always_inline const char *__null_terminated
__safec_rcu_name(const struct kernfs_node *kn)
{
	return rcu_dereference(kn->name);
}

static __always_inline struct kernfs_node *
__safec_root_kn(const struct kernfs_root *root)
{
#ifdef __SAFE_C__
	__unsafe {
		return root->kn;
	}
#else
	return root->kn;
#endif
}

__unsafe static __always_inline struct kernfs_node *
__safec_inode_kn(const struct inode *inode)
{
	return inode->i_private;
}

__unsafe static __always_inline bool
__safec_kn_has_parent(const struct kernfs_node *kn)
{
	return rcu_access_pointer(kn->__parent) != NULL;
}

static __always_inline const struct ns_common *__safec_nullable
__safec_kn_ns(const struct kernfs_node *kn)
{
#ifdef __SAFE_C__
	__unsafe {
		return kn->ns;
	}
#else
	return kn->ns;
#endif
}

static void kernfs_activate_one(struct kernfs_node *kn);

static bool __kernfs_active(struct kernfs_node *kn)
{
	return atomic_read(&kn->active) >= 0;
}

static bool kernfs_active(struct kernfs_node *kn)
{
	lockdep_assert_held(&kernfs_root(kn)->kernfs_rwsem);
	return __kernfs_active(kn);
}

static bool kernfs_lockdep(struct kernfs_node *kn)
{
#ifdef CONFIG_DEBUG_LOCK_ALLOC
	return kn->flags & KERNFS_LOCKDEP;
#else
	return false;
#endif
}

/* kernfs_node_depth - compute depth from @from to @to */
static size_t kernfs_depth(const struct kernfs_node *from,
			   const struct kernfs_node *to)
{
	size_t depth = 0;

	while (__safec_rcu_parent(to) && to != from) {
		depth++;
		to = __safec_rcu_parent(to);
	}
	return depth;
}

static struct kernfs_node *__safec_nullable kernfs_common_ancestor(struct kernfs_node *a,
						  struct kernfs_node *b)
{
	size_t da, db;
	struct kernfs_root *ra = kernfs_root(a), *rb = kernfs_root(b);

	if (ra != rb)
		return NULL;

	da = kernfs_depth(__safec_root_kn(ra), a);
	db = kernfs_depth(__safec_root_kn(rb), b);

	while (da > db) {
		a = __safec_rcu_parent(a);
		da--;
	}
	while (db > da) {
		b = __safec_rcu_parent(b);
		db--;
	}

	/* worst case b and a will be the same at root */
	while (b && a && b != a) {
		b = __safec_rcu_parent(b);
		a = __safec_rcu_parent(a);
	}

	return a;
}

__unsafe static __always_inline int
__safec_path_from_node_locked(struct kernfs_node *kn_to,
			      struct kernfs_node *__safec_nullable kn_from,
			      char *buf, size_t buflen)
{
	struct kernfs_node *kn, *__safec_nullable common;
	const char parent_str[] = "/..";
	size_t depth_from, depth_to, len = 0;
	ssize_t copied;
	int i, j;
#ifdef __SAFE_C__
	char *__bidi_indexable p =
		__unsafe_forge_bidi_indexable(char *, buf, buflen);
#else
	char *p = buf;
#endif

	if (!kn_from)
		kn_from = kernfs_root(kn_to)->kn;
	if (!kn_from)
		return -EINVAL;

	if (kn_from == kn_to)
		return strscpy(buf, "/", buflen);

	common = kernfs_common_ancestor(kn_from, kn_to);
	if (!common) {
		WARN_ON(1);
		return -EINVAL;
	}

	depth_to = kernfs_depth(common, kn_to);
	depth_from = kernfs_depth(common, kn_from);

	p[0] = '\0';

	for (i = 0; i < depth_from; i++) {
		copied = strscpy(p + len, parent_str, buflen - len);
		if (copied < 0)
			return copied;
		len += copied;
	}

	/* Calculate how many bytes we need for the rest */
	for (i = depth_to - 1; i >= 0; i--) {
		const char *__null_terminated name;

		for (kn = kn_to, j = 0; j < i; j++)
			kn = rcu_dereference(kn->__parent);

		name = rcu_dereference(kn->name);
		len += scnprintf(p + len, buflen - len, "/%s", name);
	}

	return len;
}

static int kernfs_path_from_node_locked(struct kernfs_node *__safec_nullable kn_to,
					struct kernfs_node *__safec_nullable kn_from,
					char *buf, size_t buflen)
{
	if (!kn_to)
		return strscpy(buf, "(null)", buflen);

	return __safec_path_from_node_locked(kn_to, kn_from, buf, buflen);
}

/**
 * kernfs_name - obtain the name of a given node
 * @kn: kernfs_node of interest
 * @buf: buffer to copy @kn's name into
 * @buflen: size of @buf
 *
 * Copies the name of @kn into @buf of @buflen bytes.  The behavior is
 * similar to strscpy().
 *
 * Fills buffer with "(null)" if @kn is %NULL.
 *
 * Return: the resulting length of @buf. If @buf isn't long enough,
 * it's filled up to @buflen-1 and nul terminated, and returns -E2BIG.
 *
 * This function can be called from any context.
 */
__unsafe static __always_inline int
__safec_copy_kn_name(struct kernfs_node *kn, char *buf, size_t buflen)
{
	struct kernfs_node *kn_parent;
	int ret;

	rcu_read_lock();
	/*
	 * KERNFS_ROOT_INVARIANT_PARENT is ignored here. The name is RCU freed and
	 * the parent is either existing or not.
	 */
	kn_parent = rcu_dereference(kn->__parent);
	ret = strscpy(buf, kn_parent ? rcu_dereference(kn->name) : "/", buflen);
	rcu_read_unlock();
	return ret;
}

int kernfs_name(struct kernfs_node *kn, char *buf, size_t buflen)
{
	if (!kn)
		return strscpy(buf, "(null)", buflen);

	return __safec_copy_kn_name(kn, buf, buflen);
}

/**
 * kernfs_path_from_node - build path of node @to relative to @from.
 * @from: parent kernfs_node relative to which we need to build the path
 * @to: kernfs_node of interest
 * @buf: buffer to copy @to's path into
 * @buflen: size of @buf
 *
 * Builds @to's path relative to @from in @buf. @from and @to must
 * be on the same kernfs-root. If @from is not parent of @to, then a relative
 * path (which includes '..'s) as needed to reach from @from to @to is
 * returned.
 *
 * Return: the length of the constructed path.  If the path would have been
 * greater than @buflen, @buf contains the truncated path with the trailing
 * '\0'.  On error, -errno is returned.
 */
int kernfs_path_from_node(struct kernfs_node *to,
			  struct kernfs_node *__safec_nullable from,
			  char *buf, size_t buflen)
{
	int ret;

	rcu_read_lock();
	if (to && !(kernfs_root(to)->flags & KERNFS_ROOT_INVARIANT_PARENT)) {
		unsigned long flags;

		read_lock_irqsave(&kernfs_root(to)->kernfs_rename_lock, flags);
		ret = kernfs_path_from_node_locked(to, from, buf, buflen);
		read_unlock_irqrestore(&kernfs_root(to)->kernfs_rename_lock,
				       flags);
		rcu_read_unlock();
		return ret;
	}
	ret = kernfs_path_from_node_locked(to, from, buf, buflen);
	rcu_read_unlock();
	return ret;
}
EXPORT_SYMBOL_GPL(kernfs_path_from_node);

/**
 * pr_cont_kernfs_name - pr_cont name of a kernfs_node
 * @kn: kernfs_node of interest
 *
 * This function can be called from any context.
 */
void pr_cont_kernfs_name(struct kernfs_node *kn)
{
	unsigned long flags;

	spin_lock_irqsave(&kernfs_pr_cont_lock, flags);

	kernfs_name(kn, kernfs_pr_cont_buf, sizeof(kernfs_pr_cont_buf));
	__unsafe {
		pr_cont("%s", kernfs_pr_cont_buf);
	}

	spin_unlock_irqrestore(&kernfs_pr_cont_lock, flags);
}

/**
 * pr_cont_kernfs_path - pr_cont path of a kernfs_node
 * @kn: kernfs_node of interest
 *
 * This function can be called from any context.
 */
void pr_cont_kernfs_path(struct kernfs_node *kn)
{
	unsigned long flags;
	int sz;

	spin_lock_irqsave(&kernfs_pr_cont_lock, flags);

	sz = kernfs_path_from_node(kn, NULL, kernfs_pr_cont_buf,
				   sizeof(kernfs_pr_cont_buf));
	if (sz < 0) {
		if (sz == -E2BIG)
			pr_cont("(name too long)");
		else
			pr_cont("(error)");
		goto out;
	}

	__unsafe {
		pr_cont("%s", kernfs_pr_cont_buf);
	}

out:
	spin_unlock_irqrestore(&kernfs_pr_cont_lock, flags);
}

/**
 * kernfs_get_parent - determine the parent node and pin it
 * @kn: kernfs_node of interest
 *
 * Determines @kn's parent, pins and returns it.  This function can be
 * called from any context.
 *
 * Return: parent node of @kn
 */
__unsafe static __always_inline struct kernfs_node *
__safec_get_parent_locked(struct kernfs_node *kn)
{
	struct kernfs_node *parent;
	struct kernfs_root *root = kernfs_root(kn);
	unsigned long flags;

	read_lock_irqsave(&root->kernfs_rename_lock, flags);
	parent = kernfs_parent(kn);
	kernfs_get(parent);
	read_unlock_irqrestore(&root->kernfs_rename_lock, flags);

	return parent;
}

struct kernfs_node *kernfs_get_parent(struct kernfs_node *kn)
{
	return __safec_get_parent_locked(kn);
}

/*
 * kernfs_ns_id - return the namespace id for a given namespace
 * @ns: namespace tag (may be NULL)
 *
 * Use the 64-bit namespace id instead of raw pointers for hashing
 * and comparison to avoid leaking kernel addresses to userspace.
 */
static u64 kernfs_ns_id(const struct ns_common *__safec_nullable ns)
{
	return ns ? ns->ns_id : 0;
}

/**
 *	kernfs_name_hash - calculate hash of @ns + @name
 *	@name: Null terminated string to hash
 *	@ns:   Namespace tag to hash
 *
 *	Return: 31-bit hash of ns + name (so it fits in an off_t)
 */
static unsigned int kernfs_name_hash(const char *name,
				     const struct ns_common *__safec_nullable ns)
{
	unsigned long hash = init_name_hash(kernfs_ns_id(ns));

	while (*name)
		hash = partial_name_hash(*name++, hash);
	hash = end_name_hash(hash);
	hash &= 0x7fffffffU;
	/* Reserve hash numbers 0, 1 and INT_MAX for magic directory entries */
	if (hash < 2)
		hash += 2;
	if (hash >= INT_MAX)
		hash = INT_MAX - 1;
	return hash;
}

__unsafe static __always_inline int
__safec_name_strcmp(const char *a, const char *b)
{
	return strcmp(__unsafe_forge_null_terminated(const char *, a),
		      __unsafe_forge_null_terminated(const char *, b));
}

static int kernfs_name_compare(unsigned int hash, const char *name,
			       const struct ns_common *__safec_nullable ns,
			       const struct kernfs_node *kn)
{
	u64 ns_id = kernfs_ns_id(ns);
	u64 kn_ns_id = kernfs_ns_id(__safec_kn_ns(kn));

	if (hash < kn->hash)
		return -1;
	if (hash > kn->hash)
		return 1;
	if (ns_id < kn_ns_id)
		return -1;
	if (ns_id > kn_ns_id)
		return 1;
	return __safec_name_strcmp(name, kernfs_rcu_name(kn));
}

static int kernfs_sd_compare(const struct kernfs_node *left,
			     const struct kernfs_node *right)
{
	return kernfs_name_compare(left->hash, kernfs_rcu_name(left),
				   __safec_kn_ns(left), right);
}

/**
 *	kernfs_link_sibling - link kernfs_node into sibling rbtree
 *	@kn: kernfs_node of interest
 *
 *	Link @kn into its sibling rbtree which starts from
 *	@kn->parent->dir.children.
 *
 *	Locking:
 *	kernfs_rwsem held exclusive
 *
 *	Return:
 *	%0 on success, -EEXIST on failure.
 */
__unsafe static __always_inline int __safec_link_sibling(struct kernfs_node *kn)
{
	struct rb_node *parent = NULL;
	struct kernfs_node *kn_parent;
	struct rb_node **node;

	kn_parent = kernfs_parent(kn);
	node = &kn_parent->dir.children.rb_node;

	while (*node) {
		struct kernfs_node *pos;
		int result;

		pos = rb_to_kn(*node);
		parent = *node;
		result = kernfs_sd_compare(kn, pos);
		if (result < 0)
			node = &pos->rb.rb_left;
		else if (result > 0)
			node = &pos->rb.rb_right;
		else
			return -EEXIST;
	}

	/* add new node and rebalance the tree */
	rb_link_node(&kn->rb, parent, node);
	rb_insert_color(&kn->rb, &kn_parent->dir.children);

	/* successfully added, account subdir number */
	down_write(&kernfs_root(kn)->kernfs_iattr_rwsem);
	if (kernfs_type(kn) == KERNFS_DIR)
		kn_parent->dir.subdirs++;
	kernfs_inc_rev(kn_parent);
	up_write(&kernfs_root(kn)->kernfs_iattr_rwsem);

	return 0;
}

static int kernfs_link_sibling(struct kernfs_node *kn)
{
	return __safec_link_sibling(kn);
}

__unsafe static __always_inline bool __safec_unlink_sibling(struct kernfs_node *kn)
{
	struct kernfs_node *kn_parent;

	if (RB_EMPTY_NODE(&kn->rb))
		return false;

	kn_parent = kernfs_parent(kn);
	down_write(&kernfs_root(kn)->kernfs_iattr_rwsem);
	if (kernfs_type(kn) == KERNFS_DIR)
		kn_parent->dir.subdirs--;
	kernfs_inc_rev(kn_parent);
	up_write(&kernfs_root(kn)->kernfs_iattr_rwsem);

	rb_erase(&kn->rb, &kn_parent->dir.children);
	RB_CLEAR_NODE(&kn->rb);
	return true;
}

/**
 *	kernfs_unlink_sibling - unlink kernfs_node from sibling rbtree
 *	@kn: kernfs_node of interest
 *
 *	Try to unlink @kn from its sibling rbtree which starts from
 *	kn->parent->dir.children.
 *
 *	Return: %true if @kn was actually removed,
 *	%false if @kn wasn't on the rbtree.
 *
 *	Locking:
 *	kernfs_rwsem held exclusive
 */
static bool kernfs_unlink_sibling(struct kernfs_node *kn)
{
	return __safec_unlink_sibling(kn);
}

/**
 *	kernfs_get_active - get an active reference to kernfs_node
 *	@kn: kernfs_node to get an active reference to
 *
 *	Get an active reference of @kn.  This function is noop if @kn
 *	is %NULL.
 *
 *	Return:
 *	Pointer to @kn on success, %NULL on failure.
 */
struct kernfs_node *kernfs_get_active(struct kernfs_node *kn)
{
	if (unlikely(!kn)) {
		__unsafe {
			return NULL;
		}
	}

	if (!atomic_inc_unless_negative(&kn->active)) {
		__unsafe {
			return NULL;
		}
	}

	if (kernfs_lockdep(kn))
		rwsem_acquire_read(&kn->dep_map, 0, 1, _RET_IP_);
	return kn;
}

/**
 *	kernfs_put_active - put an active reference to kernfs_node
 *	@kn: kernfs_node to put an active reference to
 *
 *	Put an active reference to @kn.  This function is noop if @kn
 *	is %NULL.
 */
void kernfs_put_active(struct kernfs_node *kn)
{
	int v;

	if (unlikely(!kn))
		return;

	if (kernfs_lockdep(kn))
		rwsem_release(&kn->dep_map, _RET_IP_);
	v = atomic_dec_return(&kn->active);
	if (likely(v != KN_DEACTIVATED_BIAS))
		return;

	__unsafe {
		wake_up_all(&kernfs_root(kn)->deactivate_waitq);
	}
}

/**
 * kernfs_drain - drain kernfs_node
 * @kn: kernfs_node to drain
 * @drop_supers: Set to true if this function is called with the
 *               kernfs_supers_rwsem locked.
 *
 * Drain existing usages and nuke all existing mmaps of @kn.  Multiple
 * removers may invoke this function concurrently on @kn and all will
 * return after draining is complete.
 */
static void kernfs_drain(struct kernfs_node *kn, bool drop_supers)
	__releases(&kernfs_root(kn)->kernfs_rwsem)
	__acquires(&kernfs_root(kn)->kernfs_rwsem)
{
	lockdep_assert_held_write(&kernfs_root(kn)->kernfs_rwsem);
	WARN_ON_ONCE(kernfs_active(kn));

	/*
	 * Skip draining if already fully drained. This avoids draining and its
	 * lockdep annotations for nodes which have never been activated
	 * allowing embedding kernfs_remove() in create error paths without
	 * worrying about draining.
	 */
	if (atomic_read(&kn->active) == KN_DEACTIVATED_BIAS &&
	    !kernfs_should_drain_open_files(kn))
		return;

	up_write(&kernfs_root(kn)->kernfs_rwsem);
	if (drop_supers)
		up_read(&kernfs_root(kn)->kernfs_supers_rwsem);

	if (kernfs_lockdep(kn)) {
		rwsem_acquire(&kn->dep_map, 0, 0, _RET_IP_);
		if (atomic_read(&kn->active) != KN_DEACTIVATED_BIAS)
			lock_contended(&kn->dep_map, _RET_IP_);
	}

	wait_event(kernfs_root(kn)->deactivate_waitq,
		   atomic_read(&kn->active) == KN_DEACTIVATED_BIAS);

	if (kernfs_lockdep(kn)) {
		lock_acquired(&kn->dep_map, _RET_IP_);
		rwsem_release(&kn->dep_map, _RET_IP_);
	}

	if (kernfs_should_drain_open_files(kn))
		kernfs_drain_open_files(kn);

	if (drop_supers)
		down_read(&kernfs_root(kn)->kernfs_supers_rwsem);
	down_write(&kernfs_root(kn)->kernfs_rwsem);
}

/**
 * kernfs_get - get a reference count on a kernfs_node
 * @kn: the target kernfs_node
 */
void kernfs_get(struct kernfs_node *kn)
{
	if (kn) {
		WARN_ON(!atomic_read(&kn->count));
		atomic_inc(&kn->count);
	}
}
EXPORT_SYMBOL_GPL(kernfs_get);

__unsafe static __always_inline void
__safec_kernfs_free_rcu(struct rcu_head *rcu)
{
	struct kernfs_node *kn = container_of(rcu, struct kernfs_node, rcu);

#ifdef __SAFE_C__
	{
		const char *__null_terminated name = rcu_access_pointer(kn->name);

		/* If the whole node goes away, then name can't be used outside */
		kfree_const(__unsafe_null_terminated_to_indexable(name));

		if (kn->iattr)
			kmem_cache_free(kernfs_iattrs_cache, kn->iattr);

		kmem_cache_free(kernfs_node_cache, kn);
	}
#else
	/* If the whole node goes away, then name can't be used outside */
	kfree_const(rcu_access_pointer(kn->name));

	if (kn->iattr)
		kmem_cache_free(kernfs_iattrs_cache, kn->iattr);

	kmem_cache_free(kernfs_node_cache, kn);
#endif
}

static void kernfs_free_rcu(struct rcu_head *rcu)
{
	__safec_kernfs_free_rcu(rcu);
}

__unsafe static __always_inline void
__safec_warn_bad_active_ref(struct kernfs_node *kn)
{
	struct kernfs_node *parent = kernfs_parent(kn);

	if (atomic_read(&kn->active) != KN_DEACTIVATED_BIAS) {
		rcu_read_lock();
		WARN_ONCE(1,
			  "kernfs_put: %s/%s: released with incorrect active_ref %d\n",
			  parent ? rcu_dereference(parent->name) : "",
			  rcu_dereference(kn->name), atomic_read(&kn->active));
		rcu_read_unlock();
	}
}

__unsafe static __always_inline void
__safec_destroy_kn_and_maybe_root(struct kernfs_node *kn, bool has_parent)
{
	struct kernfs_root *root = kernfs_root(kn);

	if (kernfs_type(kn) == KERNFS_LINK)
		kernfs_put(kn->symlink.target_kn);

	if (kn->iattr)
		simple_xattrs_free(&root->xa_cache, &kn->iattr->xattrs, NULL);

	spin_lock(&root->kernfs_idr_lock);
	idr_remove(&root->ino_idr, (u32)kernfs_ino(kn));
	spin_unlock(&root->kernfs_idr_lock);

	call_rcu(&kn->rcu, kernfs_free_rcu);

	if (!has_parent) {
		/* just released the root kn, free @root too */
		idr_destroy(&root->ino_idr);
		simple_xattr_cache_cleanup(&root->xa_cache);
		kfree_rcu(root, rcu);
	}
}

__unsafe static __always_inline struct kernfs_node *__safec_nullable
__safec_kernfs_put_step(struct kernfs_node *kn)
{
	struct kernfs_node *__safec_nullable parent = kernfs_parent(kn);

	__safec_warn_bad_active_ref(kn);
	__safec_destroy_kn_and_maybe_root(kn, parent != NULL);
	return parent;
}

/**
 * kernfs_put - put a reference count on a kernfs_node
 * @kn: the target kernfs_node
 *
 * Put a reference count of @kn and destroy it if it reached zero.
 */
void kernfs_put(struct kernfs_node *kn)
{
	if (!kn || !atomic_dec_and_test(&kn->count))
		return;
 repeat:
	/*
	 * Moving/renaming is always done while holding reference.
	 * kn->parent won't change beneath us.
	 */
	kn = __safec_kernfs_put_step(kn);
	if (kn && atomic_dec_and_test(&kn->count))
		goto repeat;
}
EXPORT_SYMBOL_GPL(kernfs_put);

__unsafe static __always_inline struct kernfs_node *
__safec_kn_from_dentry(struct dentry *dentry)
{
	if (dentry->d_sb->s_op == &kernfs_sops)
		return kernfs_dentry_node(dentry);
#ifdef __SAFE_C__
	return __unsafe_forge_single(struct kernfs_node *, NULL);
#else
	return NULL;
#endif
}

/**
 * kernfs_node_from_dentry - determine kernfs_node associated with a dentry
 * @dentry: the dentry in question
 *
 * Return: the kernfs_node associated with @dentry.  If @dentry is not a
 * kernfs one, %NULL is returned.
 *
 * While the returned kernfs_node will stay accessible as long as @dentry
 * is accessible, the returned node can be in any state and the caller is
 * fully responsible for determining what's accessible.
 */
struct kernfs_node *kernfs_node_from_dentry(struct dentry *dentry)
{
	return __safec_kn_from_dentry(dentry);
}

__unsafe static __always_inline struct kernfs_node *_Owned __safec_nullable
__safec_zalloc_kernfs_node(void)
{
	if (!kernfs_node_cache)
		return NULL;
	return kmem_cache_zalloc(kernfs_node_cache, GFP_KERNEL);
}

__unsafe static __always_inline int
__safec_idr_alloc_kn(struct kernfs_root *root, struct kernfs_node *kn,
		     u32 *id_highbits)
{
	int ret;

	idr_preload(GFP_KERNEL);
	spin_lock(&root->kernfs_idr_lock);
	ret = idr_alloc_cyclic(&root->ino_idr, kn, 1, 0, GFP_ATOMIC);
	if (ret >= 0 && ret < root->last_id_lowbits)
		root->id_highbits++;
	*id_highbits = root->id_highbits;
	root->last_id_lowbits = ret;
	spin_unlock(&root->kernfs_idr_lock);
#if defined(__SAFE_C__) && !defined(CONFIG_PREEMPT_RT) && !defined(CONFIG_DEBUG_LOCK_ALLOC)
	preempt_enable();
#else
	idr_preload_end();
#endif
	return ret;
}

__unsafe static __always_inline void
__safec_kn_set_name(struct kernfs_node *kn, const char *__null_terminated name)
{
	rcu_assign_pointer(kn->name, name);
}

__unsafe static __always_inline void
__safec_kn_link_parent(struct kernfs_node *kn, struct kernfs_node *parent)
{
	kernfs_get(parent);
	rcu_assign_pointer(kn->__parent, parent);
}

__unsafe static __always_inline void
__safec_kn_err4_cleanup(struct kernfs_root *root, struct kernfs_node *kn,
			struct kernfs_node *parent)
{
	RCU_INIT_POINTER(kn->__parent, NULL);
	kernfs_put(parent);
	if (kn->iattr) {
		simple_xattrs_free(&root->xa_cache, &kn->iattr->xattrs, NULL);
		kmem_cache_free(kernfs_iattrs_cache, kn->iattr);
	}
}

static __always_inline void
__safec_idr_remove_kn(struct kernfs_root *root, struct kernfs_node *kn)
{
	spin_lock(&root->kernfs_idr_lock);
	idr_remove(&root->ino_idr, (u32)kernfs_ino(kn));
	spin_unlock(&root->kernfs_idr_lock);
}

__unsafe static __always_inline void
__safec_free_kernfs_node_slab(struct kernfs_node *_Owned kn)
{
	kmem_cache_free(kernfs_node_cache, kn);
}

static __always_inline void
__safec_free_kernfs_name_const(const char *__null_terminated name)
{
#ifdef __SAFE_C__
	__unsafe {
		kfree_const(__unsafe_null_terminated_to_indexable(name));
	}
#else
	kfree_const(name);
#endif
}

__unsafe static __always_inline struct kernfs_node *
__safec_ret_new_kn(struct kernfs_root *root, struct kernfs_node *_Owned kn)
{
	return kn;
}

__unsafe static __always_inline int
__safec_kn_set_initial_ugid(struct kernfs_node *kn, kuid_t uid, kgid_t gid)
{
	struct iattr iattr = {
		.ia_valid = ATTR_UID | ATTR_GID,
		.ia_uid = uid,
		.ia_gid = gid,
	};

	return __kernfs_setattr(kn, &iattr);
}

static struct kernfs_node *__safec_nullable __kernfs_new_node(struct kernfs_root *root,
					     struct kernfs_node *__safec_nullable parent,
					     const char *name, umode_t mode,
					     kuid_t uid, kgid_t gid,
					     unsigned flags)
{
#ifdef __SAFE_C__
	struct kernfs_node *_Owned __safec_nullable kn;
#else
	struct kernfs_node *kn;
#endif
	const char *__safec_nullable __null_terminated kname;
	u32 id_highbits;
	int ret;

	kname = kstrdup_const(name, GFP_KERNEL);
	if (!kname)
		return NULL;
	name = kname;

	kn = __safec_zalloc_kernfs_node();
	if (!kn)
		goto err_out1;

	ret = __safec_idr_alloc_kn(root, kn, &id_highbits);
	if (ret < 0)
		goto err_out2;

	kn->id = (u64)id_highbits << 32 | ret;

	atomic_set(&kn->count, 1);
	atomic_set(&kn->active, KN_DEACTIVATED_BIAS);
	RB_CLEAR_NODE(&kn->rb);

	__safec_kn_set_name(kn, name);
	kn->mode = mode;
	kn->flags = flags;

	if (!uid_eq(uid, GLOBAL_ROOT_UID) || !gid_eq(gid, GLOBAL_ROOT_GID)) {
		ret = __safec_kn_set_initial_ugid(kn, uid, gid);
		if (ret < 0)
			goto err_out3;
	}

	if (parent) {
		__safec_kn_link_parent(kn, parent);

		ret = security_kernfs_init_security(parent, kn);
		if (ret)
			goto err_out4;
	}

	return __safec_ret_new_kn(root, kn);

 err_out4:
	if (parent)
		__safec_kn_err4_cleanup(root, kn, parent);
 err_out3:
	__safec_idr_remove_kn(root, kn);
 err_out2:
	__safec_free_kernfs_node_slab(kn);
 err_out1:
	__safec_free_kernfs_name_const(kname);
	return NULL;
}

__unsafe static __always_inline umode_t
__safec_inherit_parent_sgid(struct kernfs_node *parent, umode_t mode,
			    unsigned flags, kgid_t *gid)
{
	if (READ_ONCE(parent->mode) & S_ISGID) {
		/* this code block imitates inode_init_owner() for
		 * kernfs
		 */
		struct kernfs_iattrs *__safec_nullable attrs = READ_ONCE(parent->iattr);

		if (attrs)
			*gid = KGIDT_INIT(READ_ONCE(attrs->ia_gid.val));

		if (flags & KERNFS_DIR)
			mode |= S_ISGID;
	}
	return mode;
}

__unsafe static __always_inline struct kernfs_node *__safec_nullable
__safec_new_node_with_parent(struct kernfs_node *parent, const char *name,
			     umode_t mode, kuid_t uid, kgid_t gid,
			     unsigned flags)
{
	return __kernfs_new_node(kernfs_root(parent), parent,
				 name, mode, uid, gid, flags);
}

struct kernfs_node *__safec_nullable kernfs_new_node(struct kernfs_node *parent,
				    const char *name, umode_t mode,
				    kuid_t uid, kgid_t gid,
				    unsigned flags)
{
	/*
	 * The mode and the gid below are read unlocked on purpose: they feed
	 * a node that does not exist yet, so nothing orders a racing chmod or
	 * chown against this creation.
	 */
	mode = __safec_inherit_parent_sgid(parent, mode, flags, &gid);

	return __safec_new_node_with_parent(parent, name, mode, uid, gid, flags);
}

__unsafe static __always_inline struct kernfs_node *__safec_nullable
__safec_idr_find_kn(struct kernfs_root *root, ino_t ino)
{
	return idr_find(&root->ino_idr, (u32)ino);
}

__unsafe static __always_inline struct kernfs_node *
__safec_root_kn_null(struct kernfs_root *root)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(struct kernfs_node *, NULL);
#else
	return NULL;
#endif
}

/*
 * kernfs_find_and_get_node_by_id - get kernfs_node from node id
 * @root: the kernfs root
 * @id: the target node id
 *
 * @id's lower 32bits encode ino and upper gen.  If the gen portion is
 * zero, all generations are matched.
 *
 * Return: %NULL on failure,
 * otherwise a kernfs node with reference counter incremented.
 */
struct kernfs_node *kernfs_find_and_get_node_by_id(struct kernfs_root *root,
						   u64 id)
{
	struct kernfs_node *__safec_nullable __single kn;
	ino_t ino = kernfs_id_ino(id);
	u32 gen = kernfs_id_gen(id);

	rcu_read_lock();

	kn = __safec_idr_find_kn(root, ino);
	if (!kn)
		goto err_unlock;

	if (sizeof(ino_t) >= sizeof(u64)) {
		/* we looked up with the low 32bits, compare the whole */
		if (kernfs_ino(kn) != ino)
			goto err_unlock;
	} else {
		/* 0 matches all generations */
		if (unlikely(gen && kernfs_gen(kn) != gen))
			goto err_unlock;
	}

	/*
	 * We should fail if @kn has never been activated and guarantee success
	 * if the caller knows that @kn is active. Both can be achieved by
	 * __kernfs_active() which tests @kn->active without kernfs_rwsem.
	 */
	if (unlikely(!__kernfs_active(kn) || !atomic_inc_not_zero(&kn->count)))
		goto err_unlock;

	rcu_read_unlock();
	return kn;
err_unlock:
	rcu_read_unlock();
	return __safec_root_kn_null(root);
}

/**
 *	kernfs_add_one - add kernfs_node to parent without warning
 *	@kn: kernfs_node to be added
 *
 *	The caller must already have initialized @kn->parent.  This
 *	function increments nlink of the parent's inode if @kn is a
 *	directory and link into the children list of the parent.
 *
 *	Return:
 *	%0 on success, -EEXIST if entry with the given name already
 *	exists.
 */
static __always_inline bool
__safec_warn_add_ns(bool has_ns, struct kernfs_node *kn)
{
	struct kernfs_node *parent = kernfs_parent(kn);

#ifdef __SAFE_C__
	__unsafe {
		return WARN(has_ns != (bool)kn->ns,
			    KERN_WARNING "kernfs: ns %s in '%s' for '%s'\n",
			    has_ns ? "required" : "invalid",
			    kernfs_rcu_name(parent), kernfs_rcu_name(kn));
	}
#else
	return WARN(has_ns != (bool)kn->ns,
		    KERN_WARNING "kernfs: ns %s in '%s' for '%s'\n",
		    has_ns ? "required" : "invalid",
		    kernfs_rcu_name(parent), kernfs_rcu_name(kn));
#endif
}

__unsafe static __always_inline void
__safec_update_parent_iattr_ts(struct kernfs_node *kn)
{
	struct kernfs_node *parent = kernfs_parent(kn);
	struct kernfs_iattrs *__safec_nullable ps_iattr;

	down_write(&kernfs_root(kn)->kernfs_iattr_rwsem);
	ps_iattr = parent->iattr;
	if (ps_iattr) {
		ktime_get_real_ts64(&ps_iattr->ia_ctime);
		ps_iattr->ia_mtime = ps_iattr->ia_ctime;
	}
	up_write(&kernfs_root(kn)->kernfs_iattr_rwsem);
}

int kernfs_add_one(struct kernfs_node *kn)
{
	struct kernfs_node *parent;
	bool has_ns;
	int ret;

	down_write(&kernfs_root(kn)->kernfs_rwsem);
	parent = kernfs_parent(kn);

	ret = -EINVAL;
	has_ns = kernfs_ns_enabled(parent);
	if (__safec_warn_add_ns(has_ns, kn))
		goto out_unlock;

	parent = kernfs_parent(kn);
	if (kernfs_type(parent) != KERNFS_DIR)
		goto out_unlock;

	ret = -ENOENT;
	if (parent->flags & (KERNFS_REMOVING | KERNFS_EMPTY_DIR))
		goto out_unlock;

	kn->hash = kernfs_name_hash(kernfs_rcu_name(kn), __safec_kn_ns(kn));

	ret = kernfs_link_sibling(kn);
	if (ret)
		goto out_unlock;

	/* Update timestamps on the parent */
	__safec_update_parent_iattr_ts(kn);

	/*
	 * Activate the new node unless CREATE_DEACTIVATED is requested.
	 * If not activated here, the kernfs user is responsible for
	 * activating the node with kernfs_activate().  A node which hasn't
	 * been activated is not visible to userland and its removal won't
	 * trigger deactivation.
	 *
	 * @kn has no children yet, so kernfs_activate() would walk only @kn.
	 * Do it here rather than dropping the write lock and taking it again
	 * for every new node.
	 */
	if (!(kernfs_root(kn)->flags & KERNFS_ROOT_CREATE_DEACTIVATED))
		kernfs_activate_one(kn);

	up_write(&kernfs_root(kn)->kernfs_rwsem);
	return 0;

out_unlock:
	up_write(&kernfs_root(kn)->kernfs_rwsem);
	return ret;
}

/**
 * kernfs_find_ns - find kernfs_node with the given name
 * @parent: kernfs_node to search under
 * @name: name to look for
 * @ns: the namespace tag to use
 *
 * Look for kernfs_node with name @name under @parent.
 *
 * Return: pointer to the found kernfs_node on success, %NULL on failure.
 */
static __always_inline void
__safec_warn_find_ns(bool has_ns, struct kernfs_node *parent, const char *name)
{
#ifdef __SAFE_C__
	__unsafe {
		WARN(1, KERN_WARNING "kernfs: ns %s in '%s' for '%s'\n",
		     has_ns ? "required" : "invalid",
		     kernfs_rcu_name(parent), name);
	}
#else
	WARN(1, KERN_WARNING "kernfs: ns %s in '%s' for '%s'\n",
	     has_ns ? "required" : "invalid", kernfs_rcu_name(parent), name);
#endif
}

__unsafe static __always_inline struct kernfs_node *__safec_nullable
__safec_find_ns_rbtree(struct rb_node *__safec_nullable node, unsigned int hash,
		       const char *name,
		       const struct ns_common *__safec_nullable ns)
{
	while (node) {
		struct kernfs_node *kn;
		int result;

		kn = rb_to_kn(node);
		result = kernfs_name_compare(hash, name, ns, kn);
		if (result < 0)
			node = node->rb_left;
		else if (result > 0)
			node = node->rb_right;
		else
			return kn;
	}
	return NULL;
}

static struct kernfs_node *__safec_nullable kernfs_find_ns(struct kernfs_node *parent,
					  const char *name,
					  const struct ns_common *__safec_nullable ns)
{
	struct rb_node *node;
	bool has_ns = kernfs_ns_enabled(parent);
	unsigned int hash;

	__unsafe {
		node = parent->dir.children.rb_node;
	}

	lockdep_assert_held(&kernfs_root(parent)->kernfs_rwsem);

	if (has_ns != (bool)ns) {
		__safec_warn_find_ns(has_ns, parent, name);
		return NULL;
	}

	hash = kernfs_name_hash(name, ns);
	return __safec_find_ns_rbtree(node, hash, name, ns);
}

__unsafe static __always_inline struct kernfs_node *__safec_nullable
__safec_walk_ns_locked(struct kernfs_node *parent, const char *path,
		       const struct ns_common *__safec_nullable ns)
{
	ssize_t len;
#ifdef __SAFE_C__
	char *__single p;
	char *__null_terminated name;
#else
	char *p, *name;
#endif

	spin_lock_irq(&kernfs_pr_cont_lock);

	len = strscpy(kernfs_pr_cont_buf, path, sizeof(kernfs_pr_cont_buf));
	if (len < 0) {
		spin_unlock_irq(&kernfs_pr_cont_lock);
		return NULL;
	}

	p = kernfs_pr_cont_buf;
#ifdef __SAFE_C__
	while ((name = __unsafe_forge_null_terminated(char *,
						      strsep(&p, "/"))) &&
	       parent) {
#else
	while ((name = strsep(&p, "/")) && parent) {
#endif
		if (*name == '\0')
			continue;
		parent = kernfs_find_ns(parent, name, ns);
	}

	spin_unlock_irq(&kernfs_pr_cont_lock);

	return parent;
}

static struct kernfs_node *__safec_nullable kernfs_walk_ns(struct kernfs_node *parent,
					  const char *path,
					  const struct ns_common *__safec_nullable ns)
{
	lockdep_assert_held_read(&kernfs_root(parent)->kernfs_rwsem);

	return __safec_walk_ns_locked(parent, path, ns);
}

__unsafe static __always_inline struct kernfs_node *
__safec_find_and_get_ns(struct kernfs_node *parent, const char *name,
			const struct ns_common *__safec_nullable ns)
{
	struct kernfs_node *__safec_nullable kn;
	struct kernfs_root *root = kernfs_root(parent);

	down_read(&root->kernfs_rwsem);
	kn = kernfs_find_ns(parent, name, ns);
	if (kn)
		kernfs_get(kn);
	up_read(&root->kernfs_rwsem);

	return kn;
}

/**
 * kernfs_find_and_get_ns - find and get kernfs_node with the given name
 * @parent: kernfs_node to search under
 * @name: name to look for
 * @ns: the namespace tag to use
 *
 * Look for kernfs_node with name @name under @parent and get a reference
 * if found.  This function may sleep.
 *
 * Return: pointer to the found kernfs_node on success, %NULL on failure.
 */
struct kernfs_node *kernfs_find_and_get_ns(struct kernfs_node *parent,
					   const char *name,
					   const struct ns_common *__safec_nullable ns)
{
	return __safec_find_and_get_ns(parent, name, ns);
}
EXPORT_SYMBOL_GPL(kernfs_find_and_get_ns);

__unsafe static __always_inline struct kernfs_node *
__safec_walk_and_get_ns(struct kernfs_node *parent, const char *path,
			const struct ns_common *__safec_nullable ns)
{
	struct kernfs_node *__safec_nullable kn;
	struct kernfs_root *root = kernfs_root(parent);

	down_read(&root->kernfs_rwsem);
	kn = kernfs_walk_ns(parent, path, ns);
	if (kn)
		kernfs_get(kn);
	up_read(&root->kernfs_rwsem);

	return kn;
}

/**
 * kernfs_walk_and_get_ns - find and get kernfs_node with the given path
 * @parent: kernfs_node to search under
 * @path: path to look for
 * @ns: the namespace tag to use
 *
 * Look for kernfs_node with path @path under @parent and get a reference
 * if found.  This function may sleep.
 *
 * Return: pointer to the found kernfs_node on success, %NULL on failure.
 */
struct kernfs_node *kernfs_walk_and_get_ns(struct kernfs_node *parent,
					   const char *path,
					   const struct ns_common *__safec_nullable ns)
{
	return __safec_walk_and_get_ns(parent, path, ns);
}

unsigned int kernfs_root_flags(struct kernfs_node *kn)
{
	return kernfs_root(kn)->flags;
}

/**
 * kernfs_create_root - create a new kernfs hierarchy
 * @scops: optional syscall operations for the hierarchy
 * @flags: KERNFS_ROOT_* flags
 * @priv: opaque data associated with the new directory
 *
 * Return: the root of the new hierarchy on success, ERR_PTR() value on
 * failure.
 */
__unsafe struct kernfs_root *kernfs_create_root(struct kernfs_syscall_ops *__safec_nullable scops,
				       unsigned int flags, void *priv)
{
	struct kernfs_root *__single root;
	struct kernfs_node *kn;

	root = kcalloc(1, sizeof(*root), GFP_KERNEL);
	if (!root) {
		return __unsafe_forge_single(struct kernfs_root *,
					     ERR_PTR(-ENOMEM));
	}

	idr_init(&root->ino_idr);
	spin_lock_init(&root->kernfs_idr_lock);
	init_rwsem(&root->kernfs_rwsem);
	init_rwsem(&root->kernfs_iattr_rwsem);
	init_rwsem(&root->kernfs_supers_rwsem);
	INIT_LIST_HEAD(&root->supers);
	rwlock_init(&root->kernfs_rename_lock);

	/*
	 * On 64bit ino setups, id is ino.  On 32bit, low 32bits are ino.
	 * High bits generation.  The starting value for both ino and
	 * genenration is 1.  Initialize upper 32bit allocation
	 * accordingly.
	 */
	if (sizeof(ino_t) >= sizeof(u64))
		root->id_highbits = 0;
	else
		root->id_highbits = 1;

	kn = __kernfs_new_node(root, NULL, "", S_IFDIR | S_IRUGO | S_IXUGO,
			       GLOBAL_ROOT_UID, GLOBAL_ROOT_GID,
			       KERNFS_DIR);
	if (!kn) {
		idr_destroy(&root->ino_idr);
		kfree(root);
		return __unsafe_forge_single(struct kernfs_root *,
					     ERR_PTR(-ENOMEM));
	}

	kn->priv = priv;
	kn->dir.root = root;

	root->syscall_ops = scops;
	root->flags = flags;
	root->kn = kn;
	init_waitqueue_head(&root->deactivate_waitq);

	if (!(root->flags & KERNFS_ROOT_CREATE_DEACTIVATED))
		kernfs_activate(kn);

	return root;
}

/**
 * kernfs_destroy_root - destroy a kernfs hierarchy
 * @root: root of the hierarchy to destroy
 *
 * Destroy the hierarchy anchored at @root by removing all existing
 * directories and destroying @root.
 */
void kernfs_destroy_root(struct kernfs_root *root)
{
	/*
	 *  kernfs_remove holds kernfs_rwsem from the root so the root
	 *  shouldn't be freed during the operation.
	 */
	kernfs_get(__safec_root_kn(root));
	kernfs_remove(__safec_root_kn(root));
	kernfs_put(__safec_root_kn(root)); /* will also free @root */
}

/**
 * kernfs_root_to_node - return the kernfs_node associated with a kernfs_root
 * @root: root to use to lookup
 *
 * Return: @root's kernfs_node
 */
struct kernfs_node *kernfs_root_to_node(struct kernfs_root *root)
{
	return __safec_root_kn(root);
}

__unsafe static __always_inline struct kernfs_node *
__safec_kn_err(struct kernfs_node *anchor, int err)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(struct kernfs_node *, ERR_PTR(err));
#else
	return ERR_PTR(err);
#endif
}

static __always_inline void
__safec_init_dir_kn(struct kernfs_node *kn,
		    const struct ns_common *__safec_nullable ns,
		    void *__safec_nullable priv)
{
	kn->dir.root = kernfs_root(kn);
	kn->ns = ns;
#ifdef __SAFE_C__
	__unsafe {
		kn->priv = priv;
	}
#else
	kn->priv = priv;
#endif
}

/**
 * kernfs_create_dir_ns - create a directory
 * @parent: parent in which to create a new directory
 * @name: name of the new directory
 * @mode: mode of the new directory
 * @uid: uid of the new directory
 * @gid: gid of the new directory
 * @priv: opaque data associated with the new directory
 * @ns: optional namespace tag of the directory
 *
 * Return: the created node on success, ERR_PTR() value on failure.
 */
struct kernfs_node *kernfs_create_dir_ns(struct kernfs_node *parent,
					 const char *name, umode_t mode,
					 kuid_t uid, kgid_t gid,
					 void *priv,
					 const struct ns_common *__safec_nullable ns)
{
	struct kernfs_node *kn;
	int rc;

	/* allocate */
	kn = kernfs_new_node(parent, name, mode | S_IFDIR,
			     uid, gid, KERNFS_DIR);
	if (!kn)
		return __safec_kn_err(parent, -ENOMEM);

	__safec_init_dir_kn(kn, ns, priv);

	/* link in */
	rc = kernfs_add_one(kn);
	if (!rc)
		return kn;

	kernfs_put(kn);
	return __safec_kn_err(parent, rc);
}

/**
 * kernfs_create_empty_dir - create an always empty directory
 * @parent: parent in which to create a new directory
 * @name: name of the new directory
 *
 * Return: the created node on success, ERR_PTR() value on failure.
 */
struct kernfs_node *kernfs_create_empty_dir(struct kernfs_node *parent,
					    const char *name)
{
	struct kernfs_node *kn;
	int rc;

	/* allocate */
	kn = kernfs_new_node(parent, name, S_IRUGO|S_IXUGO|S_IFDIR,
			     GLOBAL_ROOT_UID, GLOBAL_ROOT_GID, KERNFS_DIR);
	if (!kn)
		return __safec_kn_err(parent, -ENOMEM);

	kn->flags |= KERNFS_EMPTY_DIR;
	__safec_init_dir_kn(kn, NULL, NULL);

	/* link in */
	rc = kernfs_add_one(kn);
	if (!rc)
		return kn;

	kernfs_put(kn);
	return __safec_kn_err(parent, rc);
}

__unsafe static __always_inline int
__safec_dop_revalidate_tail(struct inode *dir, const struct qstr *name,
			    struct kernfs_node *kn)
{
	struct kernfs_node *__single parent = dir->i_private;
	const char *__null_terminated kn_name;

	/* The kernfs node has been renamed */
	kn_name = kernfs_rcu_name(kn);
#ifdef __SAFE_C__
	if (name->len != strlen(kn_name) ||
	    memcmp(__unsafe_forge_bidi_indexable(const void *,
						 name->name, name->len),
		   __null_terminated_to_indexable(kn_name),
		   name->len))
		return 0;
#else
	if (name->len != strlen(kn_name) ||
	    memcmp(name->name, kn_name, name->len))
		return 0;
#endif

	/*
	 * The kernfs node has been moved to a different namespace.
	 *
	 * KERNFS_NS is set by kernfs_enable_ns() while @parent still has no
	 * children, so it cannot change while a child of @parent is being
	 * revalidated. The other bits in that word, KERNFS_ACTIVATED and
	 * KERNFS_REMOVING, are updated under kernfs_rwsem and are not read
	 * here, so racing with them is intentional and harmless.
	 */
	if (data_race(kernfs_ns_enabled(parent)) &&
	    kernfs_info(dir->i_sb)->ns != READ_ONCE(kn->ns))
		return 0;

	return 1;
}

__unsafe static __always_inline bool
__safec_d_really_is_negative(const struct dentry *dentry)
{
	return d_really_is_negative(dentry);
}

static int kernfs_dop_revalidate(struct inode *dir, const struct qstr *name,
				 struct dentry *dentry, unsigned int flags)
{
	struct kernfs_node *parent = __safec_inode_kn(dir);
	struct kernfs_node *kn;
	int ret;

	if (flags & LOOKUP_RCU)
		return -ECHILD;

	/* Negative hashed dentry? */
	if (__safec_d_really_is_negative(dentry)) {
		/*
		 * If the kernfs parent node has changed discard and proceed to
		 * ->lookup.
		 *
		 * Also kernfs negative dentries transitioning from
		 * negative to positive during revalidate won't happen
		 * because they are invalidated on containing directory
		 * changes and the lookup re-done so that a new positive
		 * dentry can be properly created.
		 */
		return !kernfs_dir_changed(parent, dentry);
	}

	kn = kernfs_dentry_node(dentry);
	if (!kn)
		return 0;

	rcu_read_lock();

	/* The kernfs node has been deactivated */
	if (!__kernfs_active(kn)) {
		rcu_read_unlock();
		return 0;
	}

	/* The kernfs node has been moved? */
	if (kernfs_parent(kn) != parent) {
		rcu_read_unlock();
		return 0;
	}

	ret = __safec_dop_revalidate_tail(dir, name, kn);
	rcu_read_unlock();
	return ret;
}

const struct dentry_operations kernfs_dops = {
	.d_revalidate	= kernfs_dop_revalidate,
};

__unsafe static __always_inline struct dentry *
__safec_iop_lookup_impl(struct inode *dir, struct dentry *dentry)
{
	struct kernfs_node *__single parent = dir->i_private;
	struct kernfs_node *__safec_nullable kn;
	struct kernfs_root *root;
	struct inode *__safec_nullable inode = NULL;
	const struct ns_common *__safec_nullable ns = NULL;

	root = kernfs_root(parent);
	down_read(&root->kernfs_rwsem);
	if (kernfs_ns_enabled(parent))
		ns = kernfs_info(dir->i_sb)->ns;

#ifdef __SAFE_C__
	kn = kernfs_find_ns(parent,
			    __unsafe_forge_null_terminated(const char *,
							   dentry->d_name.name),
			    ns);
#else
	kn = kernfs_find_ns(parent, dentry->d_name.name, ns);
#endif
	/* attach dentry and inode */
	if (kn) {
		/* Inactive nodes are invisible to the VFS so don't
		 * create a negative.
		 */
		if (!kernfs_active(kn)) {
			up_read(&root->kernfs_rwsem);
			return NULL;
		}
		inode = kernfs_get_inode(dir->i_sb, kn);
		if (!inode) {
			inode = __unsafe_forge_single(struct inode *,
						      ERR_PTR(-ENOMEM));
		}
	}
	/*
	 * Needed for negative dentry validation.
	 * The negative dentry can be created in kernfs_iop_lookup()
	 * or transforms from positive dentry in dentry_unlink_inode()
	 * called from vfs_rmdir().
	 */
	if (!IS_ERR(inode))
		kernfs_set_rev(parent, dentry);
	up_read(&root->kernfs_rwsem);

	/* instantiate and hash (possibly negative) dentry */
	return d_splice_alias(inode, dentry);
}

static struct dentry *kernfs_iop_lookup(struct inode *dir,
					struct dentry *dentry,
					unsigned int flags)
{
	return __safec_iop_lookup_impl(dir, dentry);
}

__unsafe static struct dentry *kernfs_iop_mkdir(const struct mnt_idmap *idmap,
				       struct inode *dir, struct dentry *dentry,
				       umode_t mode)
{
	struct kernfs_node *__single parent = dir->i_private;
	struct kernfs_syscall_ops *__safec_nullable scops =
		kernfs_root(parent)->syscall_ops;
	int ret;

	if (!scops || !scops->mkdir) {
		return __unsafe_forge_single(struct dentry *,
					     ERR_PTR(-EPERM));
	}

	if (!kernfs_get_active(parent)) {
		return __unsafe_forge_single(struct dentry *,
					     ERR_PTR(-ENODEV));
	}

#ifdef __SAFE_C__
	ret = scops->mkdir(parent,
			   __unsafe_forge_null_terminated(const char *,
							  dentry->d_name.name),
			   mode);
#else
	ret = scops->mkdir(parent, dentry->d_name.name, mode);
#endif

	kernfs_put_active(parent);
	return __unsafe_forge_single(struct dentry *, ERR_PTR(ret));
}

static __always_inline int
__safec_kernfs_rmdir_ops(struct kernfs_node *kn)
{
	struct kernfs_syscall_ops *__safec_nullable scops;
	int ret;

#ifdef __SAFE_C__
	__unsafe {
		scops = kernfs_root(kn)->syscall_ops;
		if (!scops || !scops->rmdir)
			return -EPERM;
	}
#else
	scops = kernfs_root(kn)->syscall_ops;
	if (!scops || !scops->rmdir)
		return -EPERM;
#endif

	if (!kernfs_get_active(kn))
		return -ENODEV;

#ifdef __SAFE_C__
	__unsafe {
		ret = scops->rmdir(kn);
	}
#else
	ret = scops->rmdir(kn);
#endif
	kernfs_put_active(kn);
	return ret;
}

static int kernfs_iop_rmdir(struct inode *dir, struct dentry *dentry)
{
	struct kernfs_node *kn = kernfs_dentry_node(dentry);

	if (!kn)
		return -ENOENT;
	return __safec_kernfs_rmdir_ops(kn);
}

__unsafe static __always_inline int
__safec_kernfs_rename_ops(struct kernfs_node *kn, struct inode *new_dir,
			  struct dentry *new_dentry)
{
	struct kernfs_node *__single new_parent = new_dir->i_private;
	struct kernfs_syscall_ops *__safec_nullable scops =
		kernfs_root(kn)->syscall_ops;
	int ret;

	if (!scops || !scops->rename)
		return -EPERM;

	if (!kernfs_get_active(kn))
		return -ENODEV;

	if (!kernfs_get_active(new_parent)) {
		kernfs_put_active(kn);
		return -ENODEV;
	}

#ifdef __SAFE_C__
	ret = scops->rename(kn, new_parent,
			    __unsafe_forge_null_terminated(const char *,
							   new_dentry->d_name.name));
#else
	ret = scops->rename(kn, new_parent, new_dentry->d_name.name);
#endif

	kernfs_put_active(new_parent);
	kernfs_put_active(kn);
	return ret;
}

static int kernfs_iop_rename(const struct mnt_idmap *idmap,
			     struct inode *old_dir, struct dentry *old_dentry,
			     struct inode *new_dir, struct dentry *new_dentry,
			     unsigned int flags)
{
	struct kernfs_node *kn = kernfs_dentry_node(old_dentry);

	if (!kn)
		return -ENOENT;
	if (flags)
		return -EINVAL;

	return __safec_kernfs_rename_ops(kn, new_dir, new_dentry);
}

const struct inode_operations kernfs_dir_iops = {
	.lookup		= kernfs_iop_lookup,
	.permission	= kernfs_iop_permission,
	.setattr	= kernfs_iop_setattr,
	.getattr	= kernfs_iop_getattr,
	.listxattr	= kernfs_iop_listxattr,

	.mkdir		= kernfs_iop_mkdir,
	.rmdir		= kernfs_iop_rmdir,
	.rename		= kernfs_iop_rename,
};

__unsafe static struct kernfs_node *kernfs_leftmost_descendant(struct kernfs_node *pos)
{
	struct kernfs_node *last;

	while (true) {
		struct rb_node *rbn;

		last = pos;

		if (kernfs_type(pos) != KERNFS_DIR)
			break;

		rbn = rb_first(&pos->dir.children);
		if (!rbn)
			break;

		pos = rb_to_kn(rbn);
	}

	return last;
}

/**
 * kernfs_next_descendant_post - find the next descendant for post-order walk
 * @pos: the current position (%NULL to initiate traversal)
 * @root: kernfs_node whose descendants to walk
 *
 * Find the next descendant to visit for post-order traversal of @root's
 * descendants.  @root is included in the iteration and the last node to be
 * visited.
 *
 * Return: the next descendant to visit or %NULL when done.
 */
__unsafe static struct kernfs_node *__safec_nullable kernfs_next_descendant_post(struct kernfs_node *__safec_nullable pos,
						       struct kernfs_node *root)
{
	struct rb_node *rbn;

	lockdep_assert_held_write(&kernfs_root(root)->kernfs_rwsem);

	/* if first iteration, visit leftmost descendant which may be root */
	if (!pos)
		return kernfs_leftmost_descendant(root);

	/* if we visited @root, we're done */
	if (pos == root)
		return NULL;

	/* if there's an unvisited sibling, visit its leftmost descendant */
	rbn = rb_next(&pos->rb);
	if (rbn)
		return kernfs_leftmost_descendant(rb_to_kn(rbn));

	/* no sibling left, visit parent */
	return kernfs_parent(pos);
}

static void kernfs_activate_one(struct kernfs_node *kn)
{
	lockdep_assert_held_write(&kernfs_root(kn)->kernfs_rwsem);

	kn->flags |= KERNFS_ACTIVATED;

	if (kernfs_active(kn) || (kn->flags & (KERNFS_HIDDEN | KERNFS_REMOVING)))
		return;

	WARN_ON_ONCE(__safec_kn_has_parent(kn) && RB_EMPTY_NODE(&kn->rb));
	WARN_ON_ONCE(atomic_read(&kn->active) != KN_DEACTIVATED_BIAS);

	atomic_sub(KN_DEACTIVATED_BIAS, &kn->active);
}

/**
 * kernfs_activate - activate a node which started deactivated
 * @kn: kernfs_node whose subtree is to be activated
 *
 * If the root has KERNFS_ROOT_CREATE_DEACTIVATED set, a newly created node
 * needs to be explicitly activated.  A node which hasn't been activated
 * isn't visible to userland and deactivation is skipped during its
 * removal.  This is useful to construct atomic init sequences where
 * creation of multiple nodes should either succeed or fail atomically.
 *
 * The caller is responsible for ensuring that this function is not called
 * after kernfs_remove*() is invoked on @kn.
 */
void kernfs_activate(struct kernfs_node *kn)
{
	struct kernfs_node *pos;

	down_write(&kernfs_root(kn)->kernfs_rwsem);

	pos = NULL;
	while ((pos = kernfs_next_descendant_post(pos, kn)))
		kernfs_activate_one(pos);

	up_write(&kernfs_root(kn)->kernfs_rwsem);
}

/**
 * kernfs_show - show or hide a node
 * @kn: kernfs_node to show or hide
 * @show: whether to show or hide
 *
 * If @show is %false, @kn is marked hidden and deactivated. A hidden node is
 * ignored in future activaitons. If %true, the mark is removed and activation
 * state is restored. This function won't implicitly activate a new node in a
 * %KERNFS_ROOT_CREATE_DEACTIVATED root which hasn't been activated yet.
 *
 * To avoid recursion complexities, directories aren't supported for now.
 */
void kernfs_show(struct kernfs_node *kn, bool show)
{
	if (WARN_ON_ONCE(kernfs_type(kn) == KERNFS_DIR))
		return;

	down_write(&kernfs_root(kn)->kernfs_rwsem);

	if (show) {
		kn->flags &= ~KERNFS_HIDDEN;
		if (kn->flags & KERNFS_ACTIVATED)
			kernfs_activate_one(kn);
	} else {
		kn->flags |= KERNFS_HIDDEN;
		if (kernfs_active(kn))
			atomic_add(KN_DEACTIVATED_BIAS, &kn->active);
		kernfs_drain(kn, false);
	}

	up_write(&kernfs_root(kn)->kernfs_rwsem);
}

/*
 * This function enables VFS to send fsnotify events for deletions.
 * There is gap in this implementation for certain file removals due their
 * unique nature in kernfs. Directory removals that trigger file removals occur
 * through vfs_rmdir, which shrinks the dcache and emits fsnotify events after
 * the rmdir operation; there is no issue here. However kernfs writes to
 * particular files (e.g. cgroup.subtree_control) can also cause file removal,
 * but vfs_write does not attempt to emit fsnotify events after the write
 * operation, even if i_nlink counts are 0. As a usecase for monitoring this
 * category of file removals is not known, they are left without having
 * IN_DELETE or IN_DELETE_SELF events generated.
 * Fanotify recursive monitoring also does not work for kernfs nodes that do not
 * have inodes attached, as they are created on-demand in kernfs.
 */
__unsafe static __always_inline void __safec_clear_inode_nlink(struct kernfs_node *kn)
{
	struct kernfs_root *root = kernfs_root(kn);
	struct kernfs_super_info *info;

	lockdep_assert_held_read(&root->kernfs_supers_rwsem);

	list_for_each_entry(info, &root->supers, node) {
		struct inode *inode = ilookup(info->sb, kernfs_ino(kn));

		if (inode) {
			clear_nlink(inode);
			iput(inode);
		}
	}
}

static void kernfs_clear_inode_nlink(struct kernfs_node *kn)
{
	__safec_clear_inode_nlink(kn);
}

__unsafe static __always_inline void
__safec_mark_removing(struct kernfs_node *kn)
{
	struct kernfs_node *pos;

	/* prevent new usage by marking all nodes removing and deactivating */
	down_write(&kernfs_root(kn)->kernfs_iattr_rwsem);
	pos = NULL;
	while ((pos = kernfs_next_descendant_post(pos, kn))) {
		pos->flags |= KERNFS_REMOVING;
		if (kernfs_active(pos))
			atomic_add(KN_DEACTIVATED_BIAS, &pos->active);
	}
	up_write(&kernfs_root(kn)->kernfs_iattr_rwsem);
}

__unsafe static __always_inline void
__safec_remove_unlink_pos(struct kernfs_node *pos)
{
	struct kernfs_node *parent = kernfs_parent(pos);

	/*
	 * kernfs_unlink_sibling() succeeds once per node.  Use it
	 * to decide who's responsible for cleanups.
	 */
	if (!parent || kernfs_unlink_sibling(pos)) {
		struct kernfs_iattrs *__safec_nullable ps_iattr =
			parent ? parent->iattr : NULL;

		down_write(&kernfs_root(pos)->kernfs_iattr_rwsem);

		kernfs_clear_inode_nlink(pos);

		/* update timestamps on the parent */
		if (ps_iattr) {
			ktime_get_real_ts64(&ps_iattr->ia_ctime);
			ps_iattr->ia_mtime = ps_iattr->ia_ctime;
		}

		up_write(&kernfs_root(pos)->kernfs_iattr_rwsem);
		kernfs_put(pos);
	}
}

static void __kernfs_remove(struct kernfs_node *kn)
{
	struct kernfs_node *pos;

	/* Short-circuit if non-root @kn has already finished removal. */
	if (!kn)
		return;

	lockdep_assert_held_read(&kernfs_root(kn)->kernfs_supers_rwsem);
	lockdep_assert_held_write(&kernfs_root(kn)->kernfs_rwsem);

	/*
	 * This is for kernfs_remove_self() which plays with active ref
	 * after removal.
	 */
	if (kernfs_parent(kn) && RB_EMPTY_NODE(&kn->rb))
		return;

	pr_debug("kernfs %s: removing\n", kernfs_rcu_name(kn));

	__safec_mark_removing(kn);

	/* deactivate and unlink the subtree node-by-node */
	do {
		pos = kernfs_leftmost_descendant(kn);

		/*
		 * kernfs_drain() may drop kernfs_rwsem temporarily and @pos's
		 * base ref could have been put by someone else by the time
		 * the function returns.  Make sure it doesn't go away
		 * underneath us.
		 */
		kernfs_get(pos);

		kernfs_drain(pos, true);
		__safec_remove_unlink_pos(pos);

		kernfs_put(pos);
	} while (pos != kn);
}

/**
 * kernfs_remove - remove a kernfs_node recursively
 * @kn: the kernfs_node to remove
 *
 * Remove @kn along with all its subdirectories and files.
 */
void kernfs_remove(struct kernfs_node *kn)
{
	if (!kn)
		return;

	down_read(&kernfs_root(kn)->kernfs_supers_rwsem);
	down_write(&kernfs_root(kn)->kernfs_rwsem);
	__kernfs_remove(kn);
	up_write(&kernfs_root(kn)->kernfs_rwsem);
	up_read(&kernfs_root(kn)->kernfs_supers_rwsem);
}

/**
 * kernfs_break_active_protection - break out of active protection
 * @kn: the self kernfs_node
 *
 * The caller must be running off of a kernfs operation which is invoked
 * with an active reference - e.g. one of kernfs_ops.  Each invocation of
 * this function must also be matched with an invocation of
 * kernfs_unbreak_active_protection().
 *
 * This function releases the active reference of @kn the caller is
 * holding.  Once this function is called, @kn may be removed at any point
 * and the caller is solely responsible for ensuring that the objects it
 * dereferences are accessible.
 */
void kernfs_break_active_protection(struct kernfs_node *kn)
{
	/*
	 * Take out ourself out of the active ref dependency chain.  If
	 * we're called without an active ref, lockdep will complain.
	 */
	kernfs_put_active(kn);
}

/**
 * kernfs_unbreak_active_protection - undo kernfs_break_active_protection()
 * @kn: the self kernfs_node
 *
 * If kernfs_break_active_protection() was called, this function must be
 * invoked before finishing the kernfs operation.  Note that while this
 * function restores the active reference, it doesn't and can't actually
 * restore the active protection - @kn may already or be in the process of
 * being drained and removed.  Once kernfs_break_active_protection() is
 * invoked, that protection is irreversibly gone for the kernfs operation
 * instance.
 *
 * While this function may be called at any point after
 * kernfs_break_active_protection() is invoked, its most useful location
 * would be right before the enclosing kernfs operation returns.
 */
void kernfs_unbreak_active_protection(struct kernfs_node *kn)
{
	/*
	 * @kn->active could be in any state; however, the increment we do
	 * here will be undone as soon as the enclosing kernfs operation
	 * finishes and this temporary bump can't break anything.  If @kn
	 * is alive, nothing changes.  If @kn is being deactivated, the
	 * soon-to-follow put will either finish deactivation or restore
	 * deactivated state.  If @kn is already removed, the temporary
	 * bump is guaranteed to be gone before @kn is released.
	 */
	atomic_inc(&kn->active);
	if (kernfs_lockdep(kn))
		rwsem_acquire(&kn->dep_map, 0, 1, _RET_IP_);
}

/**
 * kernfs_remove_self - remove a kernfs_node from its own method
 * @kn: the self kernfs_node to remove
 *
 * The caller must be running off of a kernfs operation which is invoked
 * with an active reference - e.g. one of kernfs_ops.  This can be used to
 * implement a file operation which deletes itself.
 *
 * For example, the "delete" file for a sysfs device directory can be
 * implemented by invoking kernfs_remove_self() on the "delete" file
 * itself.  This function breaks the circular dependency of trying to
 * deactivate self while holding an active ref itself.  It isn't necessary
 * to modify the usual removal path to use kernfs_remove_self().  The
 * "delete" implementation can simply invoke kernfs_remove_self() on self
 * before proceeding with the usual removal path.  kernfs will ignore later
 * kernfs_remove() on self.
 *
 * kernfs_remove_self() can be called multiple times concurrently on the
 * same kernfs_node.  Only the first one actually performs removal and
 * returns %true.  All others will wait until the kernfs operation which
 * won self-removal finishes and return %false.  Note that the losers wait
 * for the completion of not only the winning kernfs_remove_self() but also
 * the whole kernfs_ops which won the arbitration.  This can be used to
 * guarantee, for example, all concurrent writes to a "delete" file to
 * finish only after the whole operation is complete.
 *
 * Return: %true if @kn is removed by this call, otherwise %false.
 */
__unsafe static __always_inline void
__safec_wait_suicided(struct kernfs_node *kn)
{
	struct kernfs_root *root = kernfs_root(kn);
	wait_queue_head_t *waitq = &root->deactivate_waitq;
	DEFINE_WAIT(wait);

	while (true) {
		prepare_to_wait(waitq, &wait, TASK_UNINTERRUPTIBLE);

		if ((kn->flags & KERNFS_SUICIDED) &&
		    atomic_read(&kn->active) == KN_DEACTIVATED_BIAS)
			break;

		up_write(&root->kernfs_rwsem);
		up_read(&root->kernfs_supers_rwsem);
		schedule();
		down_read(&root->kernfs_supers_rwsem);
		down_write(&root->kernfs_rwsem);
	}
	finish_wait(waitq, &wait);
}

bool kernfs_remove_self(struct kernfs_node *kn)
{
	bool ret;

	down_read(&kernfs_root(kn)->kernfs_supers_rwsem);
	down_write(&kernfs_root(kn)->kernfs_rwsem);
	kernfs_break_active_protection(kn);

	/*
	 * SUICIDAL is used to arbitrate among competing invocations.  Only
	 * the first one will actually perform removal.  When the removal
	 * is complete, SUICIDED is set and the active ref is restored
	 * while kernfs_rwsem for held exclusive.  The ones which lost
	 * arbitration waits for SUICIDED && drained which can happen only
	 * after the enclosing kernfs operation which executed the winning
	 * instance of kernfs_remove_self() finished.
	 */
	if (!(kn->flags & KERNFS_SUICIDAL)) {
		kn->flags |= KERNFS_SUICIDAL;
		__kernfs_remove(kn);
		kn->flags |= KERNFS_SUICIDED;
		ret = true;
	} else {
		__safec_wait_suicided(kn);
		WARN_ON_ONCE(!RB_EMPTY_NODE(&kn->rb));
		ret = false;
	}

	/*
	 * This must be done while kernfs_rwsem held exclusive; otherwise,
	 * waiting for SUICIDED && deactivated could finish prematurely.
	 */
	kernfs_unbreak_active_protection(kn);

	up_write(&kernfs_root(kn)->kernfs_rwsem);
	up_read(&kernfs_root(kn)->kernfs_supers_rwsem);
	return ret;
}

/**
 * kernfs_remove_by_name_ns - find a kernfs_node by name and remove it
 * @parent: parent of the target
 * @name: name of the kernfs_node to remove
 * @ns: namespace tag of the kernfs_node to remove
 *
 * Look for the kernfs_node with @name and @ns under @parent and remove it.
 *
 * Return: %0 on success, -ENOENT if such entry doesn't exist.
 */
int kernfs_remove_by_name_ns(struct kernfs_node *parent, const char *name,
			     const struct ns_common *__safec_nullable ns)
{
	struct kernfs_node *kn;
	bool found;

	if (!parent) {
		WARN(1, KERN_WARNING "kernfs: can not remove '%s', no directory\n",
			name);
		return -ENOENT;
	}

	down_read(&kernfs_root(parent)->kernfs_supers_rwsem);
	down_write(&kernfs_root(parent)->kernfs_rwsem);

	kn = kernfs_find_ns(parent, name, ns);
	found = (kn != NULL);
	if (kn) {
		kernfs_get(kn);
		__kernfs_remove(kn);
		kernfs_put(kn);
	}

	up_write(&kernfs_root(parent)->kernfs_rwsem);
	up_read(&kernfs_root(parent)->kernfs_supers_rwsem);

	if (found)
		return 0;
	else
		return -ENOENT;
}

__unsafe static __always_inline const char *_Owned __safec_nullable __null_terminated
__safec_rename_commit(struct kernfs_node *kn,
		      struct kernfs_node *new_parent,
		      const char *__safec_nullable __null_terminated new_name,
		      const struct ns_common *__safec_nullable new_ns)
{
	struct kernfs_node *old_parent = kernfs_parent(kn);
	struct kernfs_root *root = kernfs_root(kn);
	const char *__null_terminated old_name = kernfs_rcu_name(kn);
	bool reparent = old_parent != new_parent;

	if (reparent)
		kernfs_get(new_parent);

	/*
	 * kernfs_rename_lock protects ->__parent, ->ns and ->name, so take it
	 * even when the parent does not change.
	 */
	write_lock_irq(&root->kernfs_rename_lock);

	if (reparent)
		rcu_assign_pointer(kn->__parent, new_parent);
	WRITE_ONCE(kn->ns, new_ns);
	if (new_name)
		rcu_assign_pointer(kn->name, new_name);

	write_unlock_irq(&root->kernfs_rename_lock);

	if (reparent)
		kernfs_put(old_parent);

	kn->hash = kernfs_name_hash(new_name ?: old_name, kn->ns);

	if (new_name && !is_kernel_rodata((unsigned long)old_name)) {
#ifdef __SAFE_C__
		return __unsafe_forge_null_terminated(const char *_Owned,
						      old_name);
#else
		return old_name;
#endif
	}
	return NULL;
}

__unsafe static __always_inline void
__safec_free_rename_names(const char *__safec_nullable __null_terminated dup_name,
			  const char *_Owned __safec_nullable __null_terminated put_name)
{
#ifdef __SAFE_C__
	if (dup_name)
		kfree_const(__unsafe_null_terminated_to_indexable(dup_name));
	if (put_name)
		kfree_rcu_mightsleep((void *)__unsafe_null_terminated_to_indexable(put_name));
#else
	kfree_const(dup_name);
	if (put_name)
		kfree_rcu_mightsleep(put_name);
#endif
}

/**
 * kernfs_rename_ns - move and rename a kernfs_node
 * @kn: target node
 * @new_parent: new parent to put @sd under
 * @new_name: new name
 * @new_ns: new namespace tag
 *
 * Return: %0 on success, -errno on failure.
 */
int kernfs_rename_ns(struct kernfs_node *kn, struct kernfs_node *new_parent,
		     const char *__safec_nullable new_name,
		     const struct ns_common *__safec_nullable new_ns)
{
	struct kernfs_node *old_parent;
	const char *__safec_nullable __null_terminated dup_name = NULL;
	const char *_Owned __safec_nullable __null_terminated put_name = NULL;
	const char *__safec_nullable __null_terminated rename_name = NULL;
	const char *__null_terminated old_name;
	int error;

	/* can't move or rename root */
	if (!__safec_kn_has_parent(kn))
		return -EINVAL;

	if (new_name)
		dup_name = kstrdup_const(new_name, GFP_KERNEL);

	down_write(&kernfs_root(kn)->kernfs_rwsem);

	error = -ENOENT;
	if (!kernfs_active(kn) || !kernfs_active(new_parent) ||
	    (new_parent->flags & KERNFS_EMPTY_DIR))
		goto out;

	old_parent = kernfs_parent(kn);
	if (kernfs_root(kn)->flags & KERNFS_ROOT_INVARIANT_PARENT) {
		error = -EINVAL;
		if (WARN_ON_ONCE(old_parent != new_parent))
			goto out;
	}

	error = 0;
	old_name = kernfs_rcu_name(kn);
	if ((old_parent == new_parent) &&
	    (kernfs_ns_id(__safec_kn_ns(kn)) == kernfs_ns_id(new_ns)) &&
	    (!new_name || strcmp(old_name, new_name) == 0))
		goto out;	/* nothing to rename */

	error = -EEXIST;
	if (new_name ? kernfs_find_ns(new_parent, new_name, new_ns) :
		       kernfs_find_ns(new_parent, old_name, new_ns))
		goto out;

	/* rename kernfs_node */
	if (new_name && strcmp(old_name, new_name) != 0) {
		error = -ENOMEM;
		if (!dup_name)
			goto out;
		rename_name = dup_name;
		dup_name = NULL;
	}

	/*
	 * Move to the appropriate place in the appropriate directories rbtree.
	 */
	kernfs_unlink_sibling(kn);

	put_name = __safec_rename_commit(kn, new_parent, rename_name, new_ns);
	kernfs_link_sibling(kn);

	error = 0;
 out:
	up_write(&kernfs_root(kn)->kernfs_rwsem);
	__safec_free_rename_names(dup_name, put_name);
	return error;
}

__unsafe static __always_inline void
__safec_file_put_kn(struct file *filp)
{
	kernfs_put(filp->private_data);
}

static int kernfs_dir_fop_release(struct inode *inode, struct file *filp)
{
	__safec_file_put_kn(filp);
	return 0;
}

static __always_inline struct rb_node *__safec_nullable
__safec_kn_children_rb(struct kernfs_node *kn)
{
#ifdef __SAFE_C__
	__unsafe {
		return kn->dir.children.rb_node;
	}
#else
	return kn->dir.children.rb_node;
#endif
}

static __always_inline struct rb_node *__safec_nullable
__safec_rb_left(const struct rb_node *node)
{
#ifdef __SAFE_C__
	__unsafe {
		return node->rb_left;
	}
#else
	return node->rb_left;
#endif
}

static __always_inline struct rb_node *__safec_nullable
__safec_rb_right(const struct rb_node *node)
{
#ifdef __SAFE_C__
	__unsafe {
		return node->rb_right;
	}
#else
	return node->rb_right;
#endif
}

__unsafe static __always_inline struct kernfs_node *
__safec_rb_to_kn(struct rb_node *node)
{
	return rb_to_kn(node);
}

__unsafe static __always_inline struct kernfs_node *__safec_nullable
__safec_kn_next_rb(struct kernfs_node *pos)
{
	struct rb_node *node = rb_next(&pos->rb);

	return node ? rb_to_kn(node) : NULL;
}

/*
 * Find where a listing left off.  @resumed says whether @pos is still that
 * entry; if not, the search falls back to @hash, keyed by @name if given.
 */
__unsafe static struct kernfs_node *__safec_nullable kernfs_dir_pos(
	struct kernfs_node *parent, const struct ns_common *__safec_nullable ns,
	loff_t hash, struct kernfs_node *__safec_nullable pos,
	const char *__safec_nullable name, bool *__safec_nullable resumed)
{
	if (resumed)
		*resumed = false;
	if (pos) {
		/*
		 * A rename keeps the hash if the new name hashes the same, so
		 * check @name too.  Otherwise the caller would step over the
		 * entry now sitting where @pos used to be.
		 */
		int valid = kernfs_active(pos) &&
			__safec_rcu_parent(pos) == parent &&
			hash == pos->hash &&
			(!name || !strcmp(name, kernfs_rcu_name(pos)));
		kernfs_put(pos);
		if (!valid)
			pos = NULL;
		else if (resumed)
			*resumed = true;
	}
	if (!pos && (hash > 1) && (hash < INT_MAX)) {
		struct rb_node *node = __safec_kn_children_rb(parent);

		/*
		 * Keep a node only on the way left, so the search ends on the
		 * first entry after the key.  An empty @name sorts before all
		 * entries sharing the hash, so it lands on the first of them.
		 */
		while (node) {
			struct kernfs_node *kn = __safec_rb_to_kn(node);

			if (kernfs_name_compare(hash, name ?: "", ns, kn) < 0) {
				pos = kn;
				node = __safec_rb_left(node);
			} else {
				node = __safec_rb_right(node);
			}
		}
	}
	/* Skip over entries which are dying/dead or in the wrong namespace */
	while (pos && (!kernfs_active(pos) ||
		       kernfs_ns_id(__safec_kn_ns(pos)) != kernfs_ns_id(ns)))
		pos = __safec_kn_next_rb(pos);
	return pos;
}

static struct kernfs_node *__safec_nullable kernfs_dir_next_pos(
	struct kernfs_node *parent, const struct ns_common *__safec_nullable ns,
	loff_t hash, struct kernfs_node *__safec_nullable pos,
	const char *name)
{
	bool resumed;

	pos = kernfs_dir_pos(parent, ns, hash, pos, name, &resumed);
	/* Step over @pos only if it survived; @name finds the spot if not. */
	if (pos && resumed) {
		do {
			pos = __safec_kn_next_rb(pos);
		} while (pos && (!kernfs_active(pos) ||
			kernfs_ns_id(__safec_kn_ns(pos)) != kernfs_ns_id(ns)));
	}
	return pos;
}

__unsafe static __always_inline struct dentry *__safec_nullable
__safec_file_dentry(struct file *file)
{
	return file->f_path.dentry;
}

__unsafe static __always_inline bool
__safec_file_has_dentry_parent(struct file *file)
{
	struct dentry *__safec_nullable dentry = file->f_path.dentry;

	return dentry && kernfs_dentry_node(dentry) != NULL;
}

__unsafe static __always_inline bool
__safec_readdir_next_entry(struct file *file, struct dir_context *ctx,
			   char *name, bool first, ino_t *ino,
			   unsigned int *type, int *len)
{
	struct dentry *dentry = file->f_path.dentry;
	struct kernfs_node *parent = kernfs_dentry_node(dentry);
	const struct ns_common *__safec_nullable ns = NULL;
	struct kernfs_node *__safec_nullable pos;
	int nlen;

	down_read(&kernfs_root(parent)->kernfs_rwsem);
	if (kernfs_ns_enabled(parent))
		ns = kernfs_info(dentry->d_sb)->ns;

	if (first) {
		pos = kernfs_dir_pos(parent, ns, ctx->pos, file->private_data,
				     NULL, NULL);
	} else {
#ifdef __SAFE_C__
		pos = kernfs_dir_next_pos(parent, ns, ctx->pos, file->private_data,
					  __unsafe_forge_null_terminated(const char *, name));
#else
		pos = kernfs_dir_next_pos(parent, ns, ctx->pos, file->private_data,
					  name);
#endif
	}

	if (!pos) {
		up_read(&kernfs_root(parent)->kernfs_rwsem);
		file->private_data = NULL;
		ctx->pos = INT_MAX;
		return false;
	}

	nlen = strscpy(name, kernfs_rcu_name(pos), PATH_MAX);
	if (WARN_ON_ONCE(nlen < 0)) {
		up_read(&kernfs_root(parent)->kernfs_rwsem);
		file->private_data = NULL;
		ctx->pos = INT_MAX;
		return false;
	}

	*type = fs_umode_to_dtype(pos->mode);
	*ino = kernfs_ino(pos);
	*len = nlen;
	ctx->pos = pos->hash;
	file->private_data = pos;
	kernfs_get(pos);
	up_read(&kernfs_root(parent)->kernfs_rwsem);
	return true;
}

__unsafe static __always_inline bool
__safec_dir_emit(struct dir_context *ctx, const char *__safec_noescape name,
		 int len, u64 ino, unsigned int type)
{
#ifdef __SAFE_C__
	return dir_emit(ctx,
			__unsafe_forge_null_terminated(const char *, name),
			len, ino, type);
#else
	return dir_emit(ctx, name, len, ino, type);
#endif
}

__unsafe static __always_inline bool
__safec_dir_emit_dots(struct file *file, struct dir_context *ctx)
{
	return dir_emit_dots(file, ctx);
}

__unsafe static __always_inline void
__safec_free_dir_buf(char *_Owned __safec_nullable name)
{
	kfree(name);
}

static int kernfs_fop_readdir(struct file *file, struct dir_context *ctx)
{
	char *_Owned __safec_nullable name = NULL;
	ino_t ino;
	unsigned int type;
	int len;
	bool first = true;

	if (!__safec_file_dentry(file))
		return -ENOENT;

	if (!__safec_dir_emit_dots(file, ctx))
		return 0;

	/*
	 * One buffer for the call, holding the name of the entry the listing
	 * is on.  PATH_MAX: kernfs bounds no single name.
	 */
	name = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!name)
		return -ENOMEM;

	if (!__safec_file_has_dentry_parent(file)) {
		__safec_free_dir_buf(name);
		return -ENOENT;
	}

	while (__safec_readdir_next_entry(file, ctx, name, first,
					  &ino, &type, &len)) {
		first = false;
		if (!__safec_dir_emit(ctx, name, len, ino, type)) {
			__safec_free_dir_buf(name);
			return 0;
		}
	}
	__safec_free_dir_buf(name);
	return 0;
}

const struct file_operations kernfs_dir_fops = {
	.read		= generic_read_dir,
	.iterate_shared	= kernfs_fop_readdir,
	.release	= kernfs_dir_fop_release,
	.llseek		= generic_file_llseek,
};
