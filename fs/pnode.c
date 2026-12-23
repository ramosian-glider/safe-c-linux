// SPDX-License-Identifier: GPL-2.0-only
/*
 *  linux/fs/pnode.c
 *
 * (C) Copyright IBM Corporation 2005.
 *	Author : Ram Pai (linuxram@us.ibm.com)
 */
#include <linux/mnt_namespace.h>
#include <linux/mount.h>
#include <linux/fs.h>
#include <linux/nsproxy.h>
#include <uapi/linux/mount.h>
#include "internal.h"
#include "pnode.h"

/* return the next shared peer mount of @p */
__unsafe static inline struct mount *next_peer(struct mount *p)
{
	return list_entry(p->mnt_share.next, struct mount, mnt_share);
}

__unsafe static inline struct mount *first_slave(struct mount *p)
{
	return hlist_entry(p->mnt_slave_list.first, struct mount, mnt_slave);
}

__unsafe static inline struct mount *next_slave(struct mount *p)
{
	return hlist_entry(p->mnt_slave.next, struct mount, mnt_slave);
}

__unsafe static __always_inline struct mount *__safec_nullable
pnode_mnt_master(const struct mount *m)
{
	return m->mnt_master;
}

__unsafe static __always_inline const struct mount *__safec_nullable
pnode_const_mnt_master(const struct mount *m)
{
	return m->mnt_master;
}

__unsafe static __always_inline void
pnode_set_mnt_master(struct mount *m, struct mount *__safec_nullable master)
{
	m->mnt_master = master;
}

__unsafe static __always_inline struct mount *
pnode_mnt_parent(const struct mount *m)
{
	return m->mnt_parent;
}

__unsafe static __always_inline struct mount *__safec_nullable
pnode_overmount(const struct mount *m)
{
	return m->overmount;
}

__unsafe static __always_inline struct mnt_namespace *__safec_nullable
pnode_mnt_ns(const struct mount *m)
{
	return m->mnt_ns;
}

__unsafe static __always_inline struct dentry *
pnode_mnt_mountpoint(const struct mount *m)
{
	return m->mnt_mountpoint;
}

__unsafe static __always_inline bool pnode_is_mnt_new(const struct mount *m)
{
	return IS_MNT_NEW(m);
}

__unsafe static __always_inline bool
pnode_in_mnt_ns(const struct mount *m, const struct mnt_namespace *__safec_nullable ns)
{
	return m->mnt_ns == ns;
}

__unsafe static __always_inline bool
pnode_is_path_reachable(struct mount *m, const struct path *root)
{
	return is_path_reachable(m, m->mnt.mnt_root, root);
}

static __always_inline bool
pnode_has_next_slave(const struct mount *m)
{
	return m->mnt_slave.next != NULL;
}

static __always_inline bool
pnode_slave_next_is(const struct mount *m, const struct mount *next)
{
	return m->mnt_slave.next == &next->mnt_slave;
}

__unsafe static __always_inline bool
pnode_is_subdir_mp(const struct mountpoint *dest_mp, const struct mount *m)
{
	return is_subdir(dest_mp->m_dentry, m->mnt.mnt_root);
}

__unsafe static __always_inline bool
pnode_is_anon_ns(struct mount *m)
{
	struct mnt_namespace *__safec_nullable mns = m->mnt_ns;

	return !mns || is_anon_ns(mns);
}

__unsafe static __always_inline bool
pnode_mnt_root_eq_mp(const struct mount *to, const struct mountpoint *mp)
{
	return to->mnt.mnt_root == mp->m_dentry;
}

__unsafe static __always_inline struct mount *
pnode_attach_secondary(struct mount *copy, struct mount *n,
		       struct mountpoint *dest_mp, struct hlist_head *tree_list,
		       int type, int *err)
{
	struct mount *this = copy_tree(copy, copy->mnt.mnt_root, type);
	struct mount *__safec_nullable master;
	struct mnt_namespace *__safec_nullable n_ns;

	if (IS_ERR(this)) {
		*err = PTR_ERR(this);
		return copy;
	}
	scoped_guard(mount_locked_reader)
		mnt_set_mountpoint(n, dest_mp, this);
	master = n->mnt_master;
	if (master)
		SET_MNT_MARK(master);
	hlist_add_head(&this->mnt_hash, tree_list);
	n_ns = n->mnt_ns;
	*err = n_ns ? count_mounts(n_ns, this) : -EINVAL;
	return this;
}

__unsafe static __always_inline struct mount *__safec_nullable
pnode_lookup_mnt(const struct mount *m, const struct dentry *d)
{
	return __lookup_mnt(&((struct mount *)m)->mnt, (struct dentry *)d);
}

__unsafe static __always_inline struct mount *__safec_nullable
pnode_lookup_mnt_mp(const struct mount *m, const struct mount *src)
{
	return __lookup_mnt(&((struct mount *)m)->mnt, src->mnt_mountpoint);
}

__unsafe static __always_inline int
pnode_mnt_has_parent(const struct mount *m)
{
	return mnt_has_parent(m);
}

__unsafe static __always_inline void pnode_bug_on(bool cond)
{
	BUG_ON(cond);
}

__unsafe static __always_inline void pnode_move_from_ns(struct mount *m)
{
	move_from_ns(m);
}

__unsafe static __always_inline void pnode_reparent_mnt(struct mount *m)
{
	struct mount *p = m;
	struct mountpoint *mp;

	do {
		mp = p->mnt_mp;
		p = p->mnt_parent;
	} while (p->mnt.mnt_flags & MNT_UMOUNT);

	mnt_change_mountpoint(p, mp, m);
	mnt_notify_add(m);
}

__unsafe static __always_inline void
pnode_transfer_slaves(struct mount *mnt, struct mount *__safec_nullable to)
{
	struct hlist_node *__safec_nullable p = NULL, *__safec_nullable n;
	struct mount *m;

	hlist_for_each_entry_safe(m, n, &mnt->mnt_slave_list, mnt_slave) {
		m->mnt_master = to;
		if (!to)
			hlist_del_init(&m->mnt_slave);
		else
			p = &m->mnt_slave;
	}
	if (p && to)
		hlist_splice_init(&mnt->mnt_slave_list, p, &to->mnt_slave_list);
}

__unsafe static __always_inline struct mount *__safec_nullable
pnode_mnt_list_first(struct list_head *head)
{
	return list_first_entry_or_null(head, struct mount, mnt_list);
}

__unsafe static __always_inline struct mount *__safec_nullable
pnode_mnt_list_next(const struct mount *pos, const struct list_head *head)
{
	if (list_is_last(&pos->mnt_list, head))
		return NULL;
	return list_entry((struct list_head *)pos->mnt_list.next, struct mount, mnt_list);
}

__unsafe static __always_inline struct mount *__safec_nullable
pnode_child_first(const struct mount *m)
{
	return list_first_entry_or_null((struct list_head *)&m->mnt_mounts, struct mount, mnt_child);
}

__unsafe static __always_inline struct mount *__safec_nullable
pnode_child_next(const struct mount *pos, const struct mount *m)
{
	if (list_is_last(&pos->mnt_child, &m->mnt_mounts))
		return NULL;
	return list_entry((struct list_head *)pos->mnt_child.next, struct mount, mnt_child);
}

__unsafe static __always_inline struct mount *__safec_nullable
pnode_hash_first(struct hlist_head *head)
{
	return hlist_entry_safe(head->first, struct mount, mnt_hash);
}

__unsafe static __always_inline struct mount *__safec_nullable
pnode_hash_next(struct mount *pos)
{
	return hlist_entry_safe(pos->mnt_hash.next, struct mount, mnt_hash);
}

__unsafe static __always_inline struct mount *__safec_nullable
pnode_unshare_propagation(struct mount *mnt)
{
	struct mount *__safec_nullable m = mnt->mnt_master;

	if (list_empty(&mnt->mnt_share)) {
		mnt_release_group_id(mnt);
	} else {
		m = next_peer(mnt);
		list_del_init(&mnt->mnt_share);
		mnt->mnt_group_id = 0;
	}
	CLEAR_MNT_SHARED(mnt);
	pnode_transfer_slaves(mnt, m);
	return m;
}

__unsafe static __always_inline void
pnode_finish_propagation_change(struct mount *mnt,
				struct mount *__safec_nullable m, int type)
{
	hlist_del_init(&mnt->mnt_slave);
	if (type == MS_SLAVE) {
		mnt->mnt_master = m;
		if (m)
			hlist_add_head(&mnt->mnt_slave, &m->mnt_slave_list);
	} else {
		mnt->mnt_master = NULL;
		if (type == MS_UNBINDABLE)
			mnt->mnt_t_flags |= T_UNBINDABLE;
		else
			mnt->mnt_t_flags &= ~T_UNBINDABLE;
	}
}

__unsafe static __always_inline struct mount *__safec_nullable
pnode_trace_step(struct mount *m)
{
	struct mount *__safec_nullable next = next_peer(m);

	if (next != m) {
		list_del_init(&m->mnt_share);
		m->mnt_group_id = 0;
		pnode_set_mnt_master(m, next);
	} else {
		if (IS_MNT_SHARED(m))
			mnt_release_group_id(m);
		next = pnode_mnt_master(m);
	}
	hlist_del_init(&m->mnt_slave);
	CLEAR_MNT_SHARED(m);
	SET_MNT_MARK(m);
	return next;
}

__unsafe static __always_inline struct mount *__safec_nullable
pnode_get_peer_under_root(struct mount *mnt,
			  const struct mnt_namespace *__safec_nullable ns,
			  const struct path *root)
{
	struct mount *m = mnt;

	do {
		if (pnode_in_mnt_ns(m, ns) && pnode_is_path_reachable(m, root))
			return m;
		m = next_peer(m);
	} while (m != mnt);
	return NULL;
}

/* locks: namespace_shared && is_mounted(mnt) */
static struct mount *__safec_nullable get_peer_under_root(struct mount *mnt,
							  const struct mnt_namespace *__safec_nullable ns,
							  const struct path *root)
{
	return pnode_get_peer_under_root(mnt, ns, root);
}

/*
 * Get ID of closest dominating peer group having a representative
 * under the given root.
 *
 * locks: namespace_shared
 */
__unsafe int get_dominating_id(struct mount *mnt, const struct path *root)
{
	struct mount *__safec_nullable m;

	for (m = pnode_mnt_master(mnt); m != NULL; m = pnode_mnt_master(m)) {
		struct mount *__safec_nullable d = get_peer_under_root(m, pnode_mnt_ns(mnt), root);
		if (d)
			return d->mnt_group_id;
	}

	return 0;
}

static inline bool will_be_unmounted(const struct mount *m)
{
	return m->mnt.mnt_flags & MNT_UMOUNT;
}

static void transfer_propagation(struct mount *mnt,
				 struct mount *__safec_nullable to)
{
	pnode_transfer_slaves(mnt, to);
}

__unsafe static __always_inline void
pnode_finish_prop_from_mnt(struct mount *mnt, struct mount *__safec_nullable m,
			   int type)
{
	pnode_finish_propagation_change(mnt, m, type);
}

__unsafe static __always_inline void
pnode_change_mnt_propagation(struct mount *mnt, int type)
{
	struct mount *__safec_nullable m = pnode_mnt_master(mnt);

	if (type == MS_SHARED) {
		set_mnt_shared(mnt);
		return;
	}
	if (IS_MNT_SHARED(mnt))
		m = pnode_unshare_propagation(mnt);
	pnode_finish_prop_from_mnt(mnt, m, type);
}

/*
 * EXCL[namespace_sem]
 */
void change_mnt_propagation(struct mount *mnt, int type)
{
	pnode_change_mnt_propagation(mnt, type);
}

static struct mount *__safec_nullable trace_transfers(struct mount *m)
{
	while (1) {
		struct mount *__safec_nullable next = pnode_trace_step(m);

		if (!next || !will_be_unmounted(next))
			return next;
		if (IS_MNT_MARKED(next))
			return pnode_mnt_master(next);
		m = next;
	}
}

__unsafe static __always_inline struct mount *__safec_nullable
pnode_set_mnt_master_next(struct mount *m, struct mount *__safec_nullable master)
{
	struct mount *__safec_nullable next = m->mnt_master;

	if (next != master)
		m->mnt_master = master;
	return next;
}

static void set_destinations(struct mount *m,
			     struct mount *__safec_nullable master)
{
	struct mount *__safec_nullable next;

	while ((next = pnode_set_mnt_master_next(m, master)) != master) {
		if (!next)
			break;
		m = next;
	}
}

__unsafe static __always_inline void pnode_bulk_trace_one(struct mount *m)
{
	set_destinations(m, trace_transfers(m));
}

__unsafe static __always_inline void pnode_transfer_to_master(struct mount *m)
{
	transfer_propagation(m, pnode_mnt_master(m));
}

void bulk_make_private(struct list_head *set)
{
	struct mount *__safec_nullable m;

	for (m = pnode_mnt_list_first(set); m; m = pnode_mnt_list_next(m, set))
		if (!IS_MNT_MARKED(m))
			pnode_bulk_trace_one(m);

	for (m = pnode_mnt_list_first(set); m; m = pnode_mnt_list_next(m, set)) {
		pnode_transfer_to_master(m);
		pnode_set_mnt_master(m, NULL);
		CLEAR_MNT_MARK(m);
	}
}

__unsafe static __always_inline struct mount *
pnode_next_peer_const(const struct mount *p)
{
	return list_entry(p->mnt_share.next, struct mount, mnt_share);
}

__unsafe static __always_inline struct mount *
pnode_first_slave_const(const struct mount *p)
{
	return hlist_entry(p->mnt_slave_list.first, struct mount, mnt_slave);
}

__unsafe static __always_inline struct mount *
pnode_next_slave_const(const struct mount *p)
{
	return hlist_entry(p->mnt_slave.next, struct mount, mnt_slave);
}

static struct mount *__safec_nullable __propagation_next(const struct mount *m,
							 const struct mount *origin)
{
	while (1) {
		const struct mount *__safec_nullable master = pnode_const_mnt_master(m);

		if (master == pnode_const_mnt_master(origin)) {
			struct mount *next = pnode_next_peer_const(m);
			return (next == origin) ? NULL : next;
		} else if (pnode_has_next_slave(m))
			return pnode_next_slave_const(m);

		/* back at master */
		if (!master)
			return NULL;
		m = master;
	}
}

/*
 * get the next mount in the propagation tree.
 * @m: the mount seen last
 * @origin: the original mount from where the tree walk initiated
 *
 * Note that peer groups form contiguous segments of slave lists.
 * We rely on that in get_source() to be able to find out if
 * vfsmount found while iterating with propagation_next() is
 * a peer of one we'd found earlier.
 */
static struct mount *__safec_nullable propagation_next(const struct mount *m,
						       const struct mount *origin)
{
	/* are there any slaves of this mount? */
	if (!pnode_is_mnt_new(m) && !hlist_empty(&m->mnt_slave_list))
		return pnode_first_slave_const(m);

	return __propagation_next(m, origin);
}

static struct mount *__safec_nullable skip_propagation_subtree(const struct mount *m,
								const struct mount *origin)
{
	/*
	 * Advance m past everything that gets propagation from it.
	 */
	struct mount *__safec_nullable p = __propagation_next(m, origin);

	while (p && peers(m, p))
		p = __propagation_next(p, origin);

	return p;
}

static struct mount *__safec_nullable next_group(const struct mount *m,
						 const struct mount *origin)
{
	while (1) {
		while (1) {
			struct mount *next;
			if (!pnode_is_mnt_new(m) && !hlist_empty(&m->mnt_slave_list))
				return pnode_first_slave_const(m);
			next = pnode_next_peer_const(m);
			if (m->mnt_group_id == origin->mnt_group_id) {
				if (next == origin)
					return NULL;
			} else if (!pnode_slave_next_is(m, next))
				break;
			m = next;
		}
		/* m is the last peer */
		while (1) {
			const struct mount *__safec_nullable master = pnode_const_mnt_master(m);
			if (pnode_has_next_slave(m))
				return pnode_next_slave_const(m);
			if (!master)
				return NULL;
			m = pnode_next_peer_const(master);
			if (master->mnt_group_id == origin->mnt_group_id)
				break;
			if (pnode_slave_next_is(master, m))
				break;
			m = master;
		}
		if (m == origin)
			return NULL;
	}
}

static bool need_secondary(struct mount *m, struct mountpoint *dest_mp)
{
	/* skip ones added by this propagate_mnt() */
	if (pnode_is_mnt_new(m))
		return false;
	/* skip if mountpoint isn't visible in m */
	if (!pnode_is_subdir_mp(dest_mp, m))
		return false;
	/* skip if m is in the anon_ns */
	if (pnode_is_anon_ns(m))
		return false;
	return true;
}

__unsafe static struct mount *find_master(const struct mount *last_copy,
					  const struct mount *m,
					  const struct mount *original)
{
	const struct mount *__safec_nullable p;
	const struct mount *__safec_nullable cur;

	// ascend until there's a copy for something with the same master
	for (;;) {
		p = pnode_const_mnt_master(m);
		if (!p || IS_MNT_MARKED(p))
			break;
		m = p;
	}
	cur = last_copy;
	while (cur && !peers(cur, original)) {
		const struct mount *parent = pnode_mnt_parent(cur);
		if (pnode_const_mnt_master(parent) == p) {
			if (!peers(parent, m))
				cur = pnode_const_mnt_master(cur);
			break;
		}
		cur = pnode_const_mnt_master(cur);
	}
	return (struct mount *)(cur ? cur : last_copy);
}

__unsafe static __always_inline struct mount *
pnode_find_master(const struct mount *last_copy, const struct mount *m,
		  const struct mount *original)
{
	return find_master(last_copy, m, original);
}

/**
 * propagate_mnt() - create secondary copies for tree attachment
 * @dest_mnt:    destination mount.
 * @dest_mp:     destination mountpoint.
 * @source_mnt:  source mount.
 * @tree_list:   list of secondaries to be attached.
 *
 * Create secondary copies for attaching a tree with root @source_mnt
 * at mount @dest_mnt with mountpoint @dest_mp.  Link all new mounts
 * into a propagation graph.  Set mountpoints for all secondaries,
 * link their roots into @tree_list via ->mnt_hash.
 */
int propagate_mnt(struct mount *dest_mnt, struct mountpoint *dest_mp,
		  struct mount *source_mnt, struct hlist_head *tree_list)
{
	struct mount *__safec_nullable m;
	struct mount *n, *copy = source_mnt;
	struct mount *__safec_nullable h;
	int err = 0, type;

	{
		struct mount *__safec_nullable master = pnode_mnt_master(dest_mnt);

		if (master)
			SET_MNT_MARK(master);
	}

	/* iterate over peer groups, depth first */
	for (m = dest_mnt; m && !err; m = next_group(m, dest_mnt)) {
		if (m == dest_mnt) { // have one for dest_mnt itself
			copy = source_mnt;
			type = CL_MAKE_SHARED;
			n = next_peer(m);
			if (n == m)
				continue;
		} else {
			type = CL_SLAVE;
			/* beginning of peer group among the slaves? */
			if (IS_MNT_SHARED(m))
				type |= CL_MAKE_SHARED;
			n = m;
		}
		do {
			if (!need_secondary(n, dest_mp))
				continue;
			if (type & CL_SLAVE) // first in this peer group
				copy = pnode_find_master(copy, n, source_mnt);
			copy = pnode_attach_secondary(copy, n, dest_mp,
						      tree_list, type, &err);
			if (err)
				break;
			type = CL_MAKE_SHARED;
		} while ((n = next_peer(n)) != m);
	}

	for (h = pnode_hash_first(tree_list); h; h = pnode_hash_next(h)) {
		struct mount *mp = pnode_mnt_parent(h);
		struct mount *__safec_nullable master = pnode_mnt_master(mp);

		if (master)
			CLEAR_MNT_MARK(master);
	}
	{
		struct mount *__safec_nullable master = pnode_mnt_master(dest_mnt);

		if (master)
			CLEAR_MNT_MARK(master);
	}
	return err;
}

/*
 * return true if the refcount is greater than count
 */
__unsafe static inline int do_refcount_check(const struct mount *mnt, int count)
{
	return mnt_get_count((struct mount *)mnt) > count;
}

/**
 * propagation_would_overmount - check whether propagation from @from
 *                               would overmount @to
 * @from: shared mount
 * @to:   mount to check
 * @mp:   future mountpoint of @to on @from
 *
 * If @from propagates mounts to @to, @from and @to must either be peers
 * or one of the masters in the hierarchy of masters of @to must be a
 * peer of @from.
 *
 * If the root of the @to mount is equal to the future mountpoint @mp of
 * the @to mount on @from then @to will be overmounted by whatever is
 * propagated to it.
 *
 * Context: This function expects namespace_lock() to be held and that
 *          @mp is stable.
 * Return: If @from overmounts @to, true is returned, false if not.
 */
bool propagation_would_overmount(const struct mount *from,
				 const struct mount *to,
				 const struct mountpoint *mp)
{
	if (!IS_MNT_SHARED(from))
		return false;

	if (!pnode_mnt_root_eq_mp(to, mp))
		return false;

	for (const struct mount *__safec_nullable m = to; m; m = pnode_const_mnt_master(m)) {
		if (peers(from, m))
			return true;
	}

	return false;
}

/* Does @m receive propagation from @parent? */
static bool receives_from(const struct mount *m, const struct mount *parent)
{
	const struct mount *__safec_nullable cur = m;

	if (m == parent)
		return false;
	for (; cur; cur = pnode_const_mnt_master(cur))
		if (cur == parent || peers(cur, parent))
			return true;
	return false;
}

/*
 * Does @m receive propagation from the victim's parent as well? If so, then
 * the mount at the victim's mountpoint inside of @m is a umount candidate as
 * well. So it's the next candidate in the chain. Otherwise the chain ends at
 * @m.
 */
static struct mount *__safec_nullable next_candidate(const struct mount *m,
						     const struct mount *victim)
{
	if (!receives_from(m, pnode_mnt_parent(victim)))
		return NULL;
	return pnode_lookup_mnt_mp(m, victim);
}

/*
 * Would propagate_umount() pull out a mount of the chain of candidates that
 * starts at @c, and does that mount have references beyond its own?
 *
 * This mirrors how trim_one(), trim_ancestors() and handle_locked() handle a
 * synchronous umount:
 *
 * - single victim
 * - without children
 * - with MNT_LOCKED already cleared on every candidate by propagate_mount_unlock()
 *
 * A copy of the victim gets unmounted when each of its children is
 * the next candidate in the chain or its overmount, unless the next
 * unmount candidate is not its overmount and some unmount candidate further
 * down has a child outside the chain.  Keep this in sync with
 * Documentation/filesystems/propagate_umount.txt.
 */
static bool chain_busy(struct mount *c, const struct mount *victim)
{
	struct mount *__safec_nullable m, *__safec_nullable n, *__safec_nullable next, *__safec_nullable deepest = NULL;
	bool above;

	/* the deepest candidate with a child outside the chain */
	for (m = c; m; m = next) {
		next = next_candidate(m, victim);
		for (n = pnode_child_first(m); n; n = pnode_child_next(n, m)) {
			if (n != next && n != victim) {
				deepest = m;
				break;
			}
		}
	}

	above = deepest != NULL;	/* @deepest is at or below @m */
	for (m = c; m; m = next) {
		bool goes = true;

		next = next_candidate(m, victim);
		for (n = pnode_child_first(m); n; n = pnode_child_next(n, m)) {
			if (n != next && n != pnode_overmount(m) && n != victim) {
				goes = false;
				break;
			}
		}
		if (goes && next && next != pnode_overmount(m) && above && m != deepest)
			goes = false;
		if (m == deepest)
			above = false;
		if (goes && do_refcount_check(m, 1))
			return true;
	}
	return false;
}

/*
 * check if the mount 'mnt' can be unmounted successfully.
 * @mnt: the mount to be checked for unmount
 * NOTE: unmounting 'mnt' would naturally propagate to all
 * other mounts its parent propagates to.
 * Check if any of the mounts that propagate_umount() would pull out
 * along with it have more references than their own. If so return busy.
 *
 * vfsmount lock must be held for write
 */
__unsafe static __always_inline int
pnode_propagate_mount_busy_loop(struct mount *mnt)
{
	struct mount *parent = pnode_mnt_parent(mnt);
	struct dentry *mp = pnode_mnt_mountpoint(mnt);
	struct mount *__safec_nullable m;

	for (m = propagation_next(parent, parent); m;
	     m = propagation_next(m, parent)) {
		struct mount *__safec_nullable c = pnode_lookup_mnt(m, mp);

		/* each chain once, from its top: skip receivers that are candidates */
		if (!c || (pnode_mnt_has_parent(m) && pnode_mnt_mountpoint(m) == mp &&
			   receives_from(pnode_mnt_parent(m), parent)))
			continue;
		if (chain_busy(c, mnt))
			return 1;
	}
	return 0;
}

int propagate_mount_busy(struct mount *mnt, int refcnt)
{
	struct mount *parent = pnode_mnt_parent(mnt);

	/*
	 * quickly check if the current mount can be unmounted.
	 * If not, we don't have to go checking for all other
	 * mounts
	 */
	if (!list_empty(&mnt->mnt_mounts) || do_refcount_check(mnt, refcnt))
		return 1;

	if (mnt == parent)
		return 0;

	/* the candidates are the mounts at @mp below the receivers */
	return pnode_propagate_mount_busy_loop(mnt);
}

/*
 * Clear MNT_LOCKED when it can be shown to be safe.
 *
 * mount_lock lock must be held for write
 */
void propagate_mount_unlock(struct mount *mnt)
{
	struct mount *parent = pnode_mnt_parent(mnt);
	struct mount *__safec_nullable m;
	struct mount *__safec_nullable child;

	pnode_bug_on(parent == mnt);

	for (m = propagation_next(parent, parent); m;
			m = propagation_next(m, parent)) {
		child = pnode_lookup_mnt_mp(m, mnt);
		if (child)
			child->mnt.mnt_flags &= ~MNT_LOCKED;
	}
}

static inline bool is_candidate(const struct mount *m)
{
	return m->mnt_t_flags & T_UMOUNT_CANDIDATE;
}

static void umount_one(struct mount *m, struct list_head *to_umount)
{
	m->mnt.mnt_flags |= MNT_UMOUNT;
	list_del_init(&m->mnt_child);
	pnode_move_from_ns(m);
	list_add_tail(&m->mnt_list, to_umount);
}

static void remove_from_candidate_list(struct mount *m)
{
	m->mnt_t_flags &= ~(T_MARKED | T_UMOUNT_CANDIDATE);
	list_del_init(&m->mnt_list);
}

static void gather_candidates(struct list_head *set,
			      struct list_head *candidates)
{
	struct mount *__safec_nullable m, *p;
	struct mount *__safec_nullable q;

	for (m = pnode_mnt_list_first(set); m; m = pnode_mnt_list_next(m, set)) {
		if (is_candidate(m))
			continue;
		m->mnt_t_flags |= T_UMOUNT_CANDIDATE;
		p = pnode_mnt_parent(m);
		q = propagation_next(p, p);
		while (q) {
			struct mount *__safec_nullable child = pnode_lookup_mnt_mp(q, m);
			if (child) {
				/*
				 * We might've already run into this one.  That
				 * must've happened on earlier iteration of the
				 * outer loop; in that case we can skip those
				 * parents that get propagation from q - there
				 * will be nothing new on those as well.
				 */
				if (is_candidate(child)) {
					q = skip_propagation_subtree(q, p);
					continue;
				}
				child->mnt_t_flags |= T_UMOUNT_CANDIDATE;
				if (!will_be_unmounted(child))
					list_add(&child->mnt_list, candidates);
			}
			q = propagation_next(q, p);
		}
	}
	for (m = pnode_mnt_list_first(set); m; m = pnode_mnt_list_next(m, set))
		m->mnt_t_flags &= ~T_UMOUNT_CANDIDATE;
}

/*
 * We know that some child of @m can't be unmounted.  In all places where the
 * chain of descent of @m has child not overmounting the root of parent,
 * the parent can't be unmounted either.
 */
static void trim_ancestors(struct mount *m)
{
	struct mount *p;

	for (p = pnode_mnt_parent(m); is_candidate(p); m = p, p = pnode_mnt_parent(p)) {
		if (IS_MNT_MARKED(m))	// all candidates beneath are overmounts
			return;
		SET_MNT_MARK(m);
		if (m != pnode_overmount(p))
			p->mnt_t_flags &= ~T_UMOUNT_CANDIDATE;
	}
}

/*
 * Find and exclude all umount candidates forbidden by @m
 * (see Documentation/filesystems/propagate_umount.txt)
 * If we can immediately tell that @m is OK to unmount (unlocked
 * and all children are already committed to unmounting) commit
 * to unmounting it.
 * Only @m itself might be taken from the candidates list;
 * anything found by trim_ancestors() is marked non-candidate
 * and left on the list.
 */
static void trim_one(struct mount *m, struct list_head *to_umount)
{
	bool remove_this = false, found = false, umount_this = false;
	struct mount *__safec_nullable n;

	if (!is_candidate(m)) { // trim_ancestors() left it on list
		remove_from_candidate_list(m);
		return;
	}

	for (n = pnode_child_first(m); n; n = pnode_child_next(n, m)) {
		if (!is_candidate(n)) {
			found = true;
			if (n != pnode_overmount(m)) {
				remove_this = true;
				break;
			}
		}
	}
	if (found) {
		trim_ancestors(m);
	} else if (!IS_MNT_LOCKED(m) && list_empty(&m->mnt_mounts)) {
		remove_this = true;
		umount_this = true;
	}
	if (remove_this) {
		remove_from_candidate_list(m);
		if (umount_this)
			umount_one(m, to_umount);
	}
}

__unsafe static void handle_locked(struct mount *m, struct list_head *to_umount)
{
	struct mount *cutoff = m, *p;

	if (!is_candidate(m)) { // trim_ancestors() left it on list
		remove_from_candidate_list(m);
		return;
	}
	for (p = m; is_candidate(p); p = pnode_mnt_parent(p)) {
		remove_from_candidate_list(p);
		if (!IS_MNT_LOCKED(p))
			cutoff = pnode_mnt_parent(p);
	}
	if (will_be_unmounted(p))
		cutoff = p;
	while (m != cutoff) {
		umount_one(m, to_umount);
		m = pnode_mnt_parent(m);
	}
}

/*
 * @m is not to going away, and it overmounts the top of a stack of mounts
 * that are going away.  We know that all of those are fully overmounted
 * by the one above (@m being the topmost of the chain), so @m can be slid
 * in place where the bottom of the stack is attached.
 *
 * NOTE: here we temporarily violate a constraint - two mounts end up with
 * the same parent and mountpoint; that will be remedied as soon as we
 * return from propagate_umount() - its caller (umount_tree()) will detach
 * the stack from the parent it (and now @m) is attached to.  umount_tree()
 * detaches every unmounted mount from its parent, whether that parent
 * remains in the tree or not.
 */
static void reparent(struct mount *m)
{
	pnode_reparent_mnt(m);
}

/**
 * propagate_umount - apply propagation rules to the set of mounts for umount()
 * @set: the list of mounts to be unmounted.
 *
 * Collect all mounts that receive propagation from the mount in @set and have
 * no obstacles to being unmounted.  Add these additional mounts to the set.
 *
 * See Documentation/filesystems/propagate_umount.txt if you do anything in
 * this area.
 *
 * Locks held:
 * mount_lock (write_seqlock), namespace_sem (exclusive).
 */
__unsafe static __always_inline void pnode_trim_loop(struct list_head *candidates,
						   struct list_head *to_umount)
{
	struct mount *__safec_nullable m, *__safec_nullable p;

	for (m = pnode_mnt_list_first(candidates); m; m = p) {
		p = pnode_mnt_list_next(m, candidates);
		trim_one(m, to_umount);
	}
}

void propagate_umount(struct list_head *set)
{
	struct mount *__safec_nullable m;
	LIST_HEAD(to_umount);	// committed to unmounting
	LIST_HEAD(candidates);	// undecided umount candidates

	// collect all candidates
	gather_candidates(set, &candidates);

	// reduce the set until it's non-shifting
	pnode_trim_loop(&candidates, &to_umount);

	// ... and non-revealing
	while ((m = pnode_mnt_list_first(&candidates)) != NULL)
		handle_locked(m, &to_umount);

	// now to_umount consists of all acceptable candidates
	// deal with reparenting of surviving overmounts on those
	for (m = pnode_mnt_list_first(&to_umount); m; m = pnode_mnt_list_next(m, &to_umount)) {
		struct mount *__safec_nullable over = pnode_overmount(m);
		if (over && !will_be_unmounted(over))
			reparent(over);
	}

	// and fold them into the set
	list_splice_tail_init(&to_umount, set);
}
