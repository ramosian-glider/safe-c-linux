// SPDX-License-Identifier: GPL-2.0-only
/*
 * fs/dcache.c
 *
 * Complete reimplementation
 * (C) 1997 Thomas Schoebel-Theuer,
 * with heavy changes by Linus Torvalds
 */

/*
 * Notes on the allocation strategy:
 *
 * The dcache is a master of the icache - whenever a dcache entry
 * exists, the inode will always exist. "iput()" is done either when
 * the dcache entry is deleted or garbage collected.
 */

#include <linux/ratelimit.h>
#include <linux/string.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/fscrypt.h>
#include <linux/fsnotify.h>
#include <linux/slab.h>
#include <linux/init.h>
#include <linux/hash.h>
#include <linux/cache.h>
#include <linux/export.h>
#include <linux/security.h>
#include <linux/seqlock.h>
#include <linux/memblock.h>
#include <linux/bit_spinlock.h>
#include <linux/rculist_bl.h>
#include <linux/list_lru.h>
#include <linux/namei.h>
#include <linux/quotaops.h>
#include "internal.h"
#include "mount.h"

#include <asm/runtime-const.h>

/*
 * Usage:
 * dcache->d_inode->i_lock protects:
 *   - i_dentry, d_alias, d_inode of aliases
 * dcache_hash_bucket lock protects:
 *   - the dcache hash table
 * s_roots_lock protects:
 *   - the s_roots list (see __d_move()/dentry_unlist()/d_obtain_root()/
 *     dput_to_list())
 * dentry->d_sb->s_dentry_lru_lock protects:
 *   - the dcache lru lists and counters
 * d_lock protects:
 *   - d_flags
 *   - d_name
 *   - d_lru
 *   - d_count
 *   - d_unhashed()
 *   - d_parent and d_chilren
 *   - childrens' d_sib and d_parent
 *   - d_alias, d_inode
 *
 * Ordering:
 * dentry->d_inode->i_lock
 *   dentry->d_lock
 *     dentry->d_sb->s_dentry_lru_lock
 *     dcache_hash_bucket lock
 *     s_roots lock
 *
 * If there is an ancestor relationship:
 * dentry->d_parent->...->d_parent->d_lock
 *   ...
 *     dentry->d_parent->d_lock
 *       dentry->d_lock
 *
 * If no ancestor relationship:
 * arbitrary, since it's serialized on rename_lock
 */
__unsafe static int sysctl_vfs_cache_pressure __read_mostly = 100;
__unsafe static int sysctl_vfs_cache_pressure_denom __read_mostly = 100;

unsigned long vfs_pressure_ratio(unsigned long val)
{
	return mult_frac(val, sysctl_vfs_cache_pressure, sysctl_vfs_cache_pressure_denom);
}
EXPORT_SYMBOL_GPL(vfs_pressure_ratio);

__cacheline_aligned_in_smp DEFINE_SEQLOCK(rename_lock);

EXPORT_SYMBOL(rename_lock);

struct __dentry_cache_box {
	struct kmem_cache *_Unchecked __safec_nullable __single ptr;
};
__unsafe static struct __dentry_cache_box __dentry_cache_box __ro_after_init;
#define __dentry_cache (__dentry_cache_box.ptr)
#define dentry_cache runtime_const_ptr(__dentry_cache)

#ifdef __SAFE_C__
static const unsigned char __empty_name_str[] = "";
static const unsigned char __slash_name_str[] = "/";
static const unsigned char __dotdot_name_str[] = "..";
const struct qstr empty_name = QSTR_INIT(__empty_name_str, 0);
EXPORT_SYMBOL(empty_name);
const struct qstr slash_name = QSTR_INIT(__slash_name_str, 1);
EXPORT_SYMBOL(slash_name);
const struct qstr dotdot_name = QSTR_INIT(__dotdot_name_str, 2);
EXPORT_SYMBOL(dotdot_name);
#else
const struct qstr empty_name = QSTR_INIT("", 0);
EXPORT_SYMBOL(empty_name);
const struct qstr slash_name = QSTR_INIT("/", 1);
EXPORT_SYMBOL(slash_name);
const struct qstr dotdot_name = QSTR_INIT("..", 2);
EXPORT_SYMBOL(dotdot_name);
#endif

/*
 * This is the single most critical data structure when it comes
 * to the dcache: the hashtable for lookups. Somebody should try
 * to make this good - I've just made it work.
 *
 * This hash-function tries to avoid losing too many bits of hash
 * information, yet avoid using a prime hash-size or similar.
 *
 * Marking the variables "used" ensures that the compiler doesn't
 * optimize them away completely on architectures with runtime
 * constant infrastructure, this allows debuggers to see their
 * values. But updating these values has no effect on those arches.
 */

__unsafe static unsigned int d_hash_shift __ro_after_init __used;

struct __dentry_hashtable_box {
	struct hlist_bl_head *_Unchecked __safec_nullable __single ptr;
};
__unsafe static struct __dentry_hashtable_box __dentry_hashtable_box __ro_after_init __used;
#define dentry_hashtable (__dentry_hashtable_box.ptr)

__unsafe static inline struct hlist_bl_head *_Unchecked
d_hash(unsigned long hashlen)
{
	struct hlist_bl_head *__unsafe_indexable ht =
		(struct hlist_bl_head *__unsafe_indexable)
		runtime_const_ptr(dentry_hashtable);

	return __unsafe_forge_single(struct hlist_bl_head *,
		ht + runtime_const_shift_right_32(hashlen, d_hash_shift));
}

static __always_inline const struct qstr *
__ksc_d_name(const struct dentry *dentry)
{
	const struct qstr *__ret;

	__unsafe { __ret = &dentry->d_name; }
	return __ret;
}

static __always_inline bool
__ksc_inode_dentry_empty(const struct inode *inode)
{
	bool __ret;

	__unsafe { __ret = hlist_empty(&inode->i_dentry); }
	return __ret;
}

__unsafe static __always_inline struct dentry *__safec_nullable
__ksc_dentry_alias_first(const struct inode *inode)
{
	return hlist_entry_safe(inode->i_dentry.first, struct dentry, d_alias);
}

__unsafe static __always_inline struct dentry *__safec_nullable
__ksc_dentry_alias_next(const struct dentry *dentry)
{
	return hlist_entry_safe(dentry->d_alias.next, struct dentry, d_alias);
}

#define __safec_for_each_alias(de, inode) \
	for ((de) = __ksc_dentry_alias_first(inode); (de); \
	     (de) = __ksc_dentry_alias_next(de))

#define IN_LOOKUP_SHIFT 10
__unsafe static struct hlist_bl_head in_lookup_hashtable[1 << IN_LOOKUP_SHIFT];

static inline struct hlist_bl_head *_Unchecked
in_lookup_hash(const struct dentry *parent, unsigned int hash)
{
	hash += (unsigned long)parent / L1_CACHE_BYTES;
	return in_lookup_hashtable + hash_32(hash, IN_LOOKUP_SHIFT);
}

struct dentry_stat_t {
	long nr_dentry;
	long nr_unused;
	long age_limit;		/* age in seconds */
	long want_pages;	/* pages requested by system */
	long nr_negative;	/* # of unused negative dentries */
	long dummy;		/* Reserved for future use */
};

static DEFINE_PER_CPU(long, nr_dentry);
static DEFINE_PER_CPU(long, nr_dentry_unused);
static DEFINE_PER_CPU(long, nr_dentry_negative);

__unsafe static __always_inline long __dc_get_nr_dentry(void)
{
	long sum = 0;
	int i;

	for_each_possible_cpu(i)
		sum += per_cpu(nr_dentry, i);
	return sum < 0 ? 0 : sum;
}

__unsafe static __always_inline long __dc_get_nr_dentry_unused(void)
{
	long sum = 0;
	int i;

	for_each_possible_cpu(i)
		sum += per_cpu(nr_dentry_unused, i);
	return sum < 0 ? 0 : sum;
}

__unsafe static __always_inline long __dc_get_nr_dentry_negative(void)
{
	long sum = 0;
	int i;

	for_each_possible_cpu(i)
		sum += per_cpu(nr_dentry_negative, i);
	return sum < 0 ? 0 : sum;
}

__unsafe static __always_inline void __dc_nr_dentry_dec(void)
{
	this_cpu_dec(nr_dentry);
}

__unsafe static __always_inline void __dc_nr_unused_inc(void)
{
	this_cpu_inc(nr_dentry_unused);
}

__unsafe static __always_inline void __dc_nr_unused_dec(void)
{
	this_cpu_dec(nr_dentry_unused);
}

__unsafe static __always_inline void __dc_nr_neg_inc(void)
{
	this_cpu_inc(nr_dentry_negative);
}

__unsafe static __always_inline void __dc_nr_neg_dec(void)
{
	this_cpu_dec(nr_dentry_negative);
}

static __always_inline struct inode *__safec_nullable
__dc_d_inode(const struct dentry *dentry)
{
	__unsafe { return dentry->d_inode; }
}

static __always_inline struct dentry *
__dc_d_parent(const struct dentry *dentry)
{
	__unsafe { return dentry->d_parent; }
}

__unsafe static __always_inline struct dentry *
__dc_read_d_parent(const struct dentry *dentry)
{
	return READ_ONCE(dentry->d_parent);
}

static __always_inline struct super_block *
__dc_d_sb(const struct dentry *dentry)
{
	__unsafe { return dentry->d_sb; }
}

static __always_inline const struct dentry_operations *__safec_nullable
__dc_d_op(const struct dentry *dentry)
{
	__unsafe { return dentry->d_op; }
}

static __always_inline bool __dc_is_root(const struct dentry *dentry)
{
	return IS_ROOT(dentry);
}

__unsafe static __always_inline const unsigned char *
__dc_d_name_str(const struct dentry *dentry)
{
	return dentry->d_name.name;
}

__unsafe static __always_inline const unsigned char *
__dc_read_d_name(const struct dentry *dentry)
{
	return READ_ONCE(dentry->d_name.name);
}

__unsafe static __always_inline struct inode *
__dc_dentry_inode(const struct dentry *dentry)
{
	return d_inode(dentry);
}

__unsafe static __always_inline struct inode *__safec_nullable
__dc_d_inode_rcu(const struct dentry *dentry)
{
	return d_inode_rcu(dentry);
}

__unsafe static __always_inline bool
__dc_d_really_is_positive(const struct dentry *dentry)
{
	return d_really_is_positive(dentry);
}

__unsafe static __always_inline bool
__dc_d_is_negative(const struct dentry *dentry)
{
	return d_is_negative(dentry);
}

__unsafe static __always_inline bool
__dc_d_unhashed(const struct dentry *dentry)
{
	return d_unhashed(dentry);
}

__unsafe static __always_inline bool
__dc_d_in_lookup(const struct dentry *dentry)
{
	return d_in_lookup(dentry);
}

__unsafe static __always_inline struct dentry *__safec_nullable
__dc_d_first_child(const struct dentry *dentry)
{
	return d_first_child(dentry);
}

__unsafe static __always_inline bool
__dc_d_mountpoint(const struct dentry *dentry)
{
	return d_mountpoint(dentry);
}

__unsafe static __always_inline bool
__dc_dget_alias_ilocked(struct dentry *dentry)
{
	return dget_alias_ilocked(dentry);
}

__unsafe static __always_inline unsigned int
__dc_inode_state_read(struct inode *inode)
{
	return inode_state_read(inode);
}

__unsafe static __always_inline void
__dc_inode_state_set(struct inode *inode, unsigned int state)
{
	inode_state_set(inode, state);
}

__unsafe static __always_inline struct super_block *
__dc_inode_sb(const struct inode *inode)
{
	return inode->i_sb;
}

__unsafe static __always_inline struct dentry *__safec_nullable
__dc_file_dentry(const struct file *file)
{
	return file->f_path.dentry;
}

__unsafe static __always_inline struct dentry *_Static
__dc_dentry_err(long err)
{
	return ERR_PTR(err);
}

__unsafe static __always_inline struct dentry *_Static
__dc_dentry_err_cast_ulong(unsigned long err)
{
	return __unsafe_forge_single(struct dentry *, err);
}
#define __dc_inode_err_cast(inode) __dc_dentry_err_cast_ulong((unsigned long)(inode))

__unsafe static __always_inline struct dentry *
__dc_dget_dlock(struct dentry *dentry)
{
	return dget_dlock(dentry);
}

__unsafe static __always_inline struct dentry *__safec_nullable
__dc_dget(struct dentry *__safec_nullable dentry)
{
	return dget(dentry);
}

__unsafe static __always_inline bool
__dc_d_unlinked(const struct dentry *dentry)
{
	return d_unlinked(dentry);
}

__unsafe static __always_inline void
__dc_inode_state_clear(struct inode *inode, unsigned int clear)
{
	inode_state_clear(inode, clear);
}

__unsafe static __always_inline bool
__dc_inode_trylock_shared(struct inode *inode)
{
	return inode_trylock_shared(inode);
}

__unsafe static __always_inline void
__dc_raw_write_seqcount_end(seqcount_spinlock_t *s)
{
	raw_write_seqcount_end(s);
}

__unsafe static __always_inline struct dentry *__safec_nullable
__dc_alloc_slab_dentry(struct super_block *sb)
{
	return kmem_cache_alloc_lru(dentry_cache, &sb->s_dentry_lru,
				    GFP_KERNEL);
}

__unsafe static __always_inline void
__dc_free_slab_dentry(struct dentry *dentry)
{
	kmem_cache_free(dentry_cache, dentry);
}

static __always_inline bool
__dc_lru_add_obj(struct dentry *dentry)
{
	__unsafe { return list_lru_add_obj(&dentry->d_sb->s_dentry_lru, &dentry->d_lru); }
}

static __always_inline bool
__dc_lru_del_obj(struct dentry *dentry)
{
	__unsafe { return list_lru_del_obj(&dentry->d_sb->s_dentry_lru, &dentry->d_lru); }
}

static __always_inline void
__dc_add_secondary_root(struct dentry *dentry)
{
	struct super_block *sb;

	__unsafe { sb = dentry->d_sb; }
	spin_lock(&sb->s_roots_lock);
	__unsafe { hlist_add_head(&dentry->d_sib, &sb->s_roots); }
	spin_unlock(&sb->s_roots_lock);
}

static __always_inline void
__dc_unlink_secondary_root(struct dentry *dentry)
{
	struct super_block *sb;

	__unsafe { sb = dentry->d_sb; }
	spin_lock(&sb->s_roots_lock);
	__unsafe { hlist_del_init(&dentry->d_sib); }
	spin_unlock(&sb->s_roots_lock);
}

__unsafe static __always_inline void
__dc_add_child(struct dentry *parent, struct dentry *child)
{
	child->d_parent = dget_dlock(parent);
	hlist_add_head(&child->d_sib, &parent->d_children);
}

static __always_inline void
__dc_add_alias(struct dentry *dentry, struct inode *inode)
{
	__unsafe { hlist_add_head(&dentry->d_alias, &inode->i_dentry); }
}

__unsafe static __always_inline bool __dc_cant_mount(const struct dentry *dentry)
{
	return cant_mount(dentry);
}

__unsafe static __always_inline void __dc_inode_wake_new(struct inode *inode)
{
	inode_wake_up_bit(inode, __I_NEW);
}

__unsafe static __always_inline void __dc_d_lookup_done(struct dentry *dentry)
{
	d_lookup_done(dentry);
}

__unsafe static __always_inline void __dc_parent_inc_lockref(struct dentry *dentry)
{
	dentry->d_parent->d_lockref.count++;
}

static __always_inline void __dc_reparent_sib(struct dentry *dentry)
{
	__unsafe {
		if (!hlist_unhashed(&dentry->d_sib))
			__hlist_del(&dentry->d_sib);
		hlist_add_head(&dentry->d_sib, &dentry->d_parent->d_children);
	}
}

static __always_inline bool __dc_has_d_compare(const struct dentry *parent)
{
	__unsafe {
		return (parent->d_flags & DCACHE_OP_COMPARE) &&
			parent->d_op && parent->d_op->d_compare;
	}
}

static __always_inline void
__dc_add_sb_root(struct super_block *sb, struct dentry *dentry)
{
	hlist_add_head(&dentry->d_sib, &sb->s_roots);
}

__unsafe static __always_inline void
__dc_write_seqcount_end(seqcount_spinlock_t *s)
{
	write_seqcount_end(s);
}

__unsafe static __always_inline void __dc_bug_on(bool cond)
{
	BUG_ON(cond);
}

__unsafe static __always_inline __noreturn void __dc_bug(void)
{
	BUG();
}

static __always_inline void __dc_hash_del(struct dentry *dentry)
{
	__unsafe {
		struct hlist_bl_head *b = d_hash(__ksc_d_name(dentry)->hash);

		hlist_bl_lock(b);
		__hlist_bl_del(&dentry->d_hash);
		hlist_bl_unlock(b);
	}
}

static __always_inline void __dc_hash_rehash(struct dentry *entry)
{
	__unsafe {
		struct hlist_bl_head *b = d_hash(__ksc_d_name(entry)->hash);

		hlist_bl_lock(b);
		hlist_bl_add_head_rcu(&entry->d_hash, b);
		hlist_bl_unlock(b);
	}
}

__unsafe static __always_inline struct dentry *__safec_nullable
__dc_next_sib(const struct dentry *dentry)
{
	return hlist_entry_safe(dentry->d_sib.next, struct dentry, d_sib);
}

static __always_inline void
__dc_in_lookup_unhash(struct dentry *dentry)
{
	lockdep_assert_held(&dentry->d_lock);
	__unsafe {
		struct hlist_bl_head *b =
			in_lookup_hash(dentry->d_parent,
				       __ksc_d_name(dentry)->hash);

		hlist_bl_lock(b);
		dentry->d_flags &= ~DCACHE_PAR_LOOKUP;
		lock_map_release(&dentry->dep_map);
		__hlist_bl_del(&dentry->d_in_lookup_hash);
		hlist_bl_unlock(b);
		dentry->waiters = NULL;
	}
}

__unsafe static __always_inline void
__dc_init_dname(struct dentry *dentry, char *__unsafe_indexable dname,
		const struct qstr *name)
{
	dentry->__d_name.len = name->len;
	dentry->__d_name.hash = name->hash;
	memcpy(__unsafe_forge_bidi_indexable(void *, dname, name->len),
	       __unsafe_forge_bidi_indexable(const void *, name->name, name->len),
	       name->len);
	dname[name->len] = 0;

	/* Make sure we always see the terminating NUL character */
	smp_store_release(&dentry->__d_name.name,
			  __unsafe_forge_single(const unsigned char *, dname));
}

__unsafe static __always_inline void
__dc_init_qstr(struct qstr *q, const struct dentry *parent, const char *name)
{
	q->name = __unsafe_forge_single(const unsigned char *, name);
	q->hash_len = hashlen_string(parent, name);
}

__unsafe static __always_inline void
__dc_set_sb_d_op(struct super_block *s,
		 const struct dentry_operations *__safec_nullable ops)
{
	s->__s_d_op = ops;
}

__unsafe static __always_inline bool
__dc_inode_has_lookup(const struct inode *inode)
{
	return inode->i_op->lookup != NULL;
}

__unsafe static __always_inline bool
__dc_inode_has_get_link(const struct inode *inode)
{
	return inode->i_op->get_link != NULL;
}

__unsafe static __always_inline int
__dc_call_d_compare(const struct dentry *parent, const struct dentry *dentry,
		    const struct qstr *name)
{
	const char *__null_terminated dname =
		__unsafe_forge_null_terminated(const char *,
					       dentry->d_name.name);

	return parent->d_op->d_compare(dentry, dentry->d_name.len, dname, name);
}

__unsafe static __always_inline int
__dc_full_name_hash(struct dentry *dir, struct qstr *name)
{
	name->hash = full_name_hash(dir,
				    __unsafe_forge_null_terminated(const char *,
								   name->name),
				    name->len);
	if ((dir->d_flags & DCACHE_OP_HASH) && dir->d_op && dir->d_op->d_hash)
		return dir->d_op->d_hash(dir, name);
	return 0;
}

__unsafe static __always_inline void
__dc_swap_dname_ptrs(struct dentry *a, struct dentry *b)
{
	swap(a->__d_name.name, b->__d_name.name);
}

__unsafe static __always_inline void
__dc_set_inline_name(struct dentry *dentry, u64 hash_len)
{
	dentry->__d_name.name = dentry->d_shortname.string;
	dentry->__d_name.hash_len = hash_len;
}

__unsafe static __always_inline void
__dc_warn_lookup_loop(const struct dentry *dentry, const struct inode *inode)
{
	pr_warn_ratelimited("VFS: Lookup of '%s' in %s %s would have caused loop\n",
			    __unsafe_forge_null_terminated(const char *,
							   dentry->d_name.name),
			    inode->i_sb->s_type->name,
			    __unsafe_forge_null_terminated(const char *,
							   inode->i_sb->s_id));
}

__unsafe static __always_inline void
__dc_copy_tmpfile_name(struct dentry *dentry, const struct qstr *name)
{
	char *dname = dentry->d_shortname.string;

	dentry->__d_name.len = name->len;
	memcpy(__unsafe_forge_bidi_indexable(void *, dname, name->len),
	       __unsafe_forge_bidi_indexable(const void *, name->name, name->len),
	       name->len);
	dname[name->len] = '\0';
}

__unsafe static __always_inline struct dentry *__safec_nullable
__dc_try_lookup_noperm(struct dentry *parent, struct qstr *name)
{
	return try_lookup_noperm(name, parent);
}

__unsafe static __always_inline void
__dc_steal_external_name(struct dentry *dst, struct dentry *src)
{
	dst->__d_name.name = src->__d_name.name;
	src->d_shortname = dst->d_shortname;
	src->__d_name.name = src->d_shortname.string;
}

static __always_inline void
__dc_in_lookup_add(struct dentry *parent, unsigned int hash, struct dentry *new)
{
	__unsafe {
		struct hlist_bl_head *b = in_lookup_hash(parent, hash);

		hlist_bl_lock(b);
		hlist_bl_add_head(&new->d_in_lookup_hash, b);
		hlist_bl_unlock(b);
	}
}
__unsafe static int dentry_negative_policy;

#ifdef CONFIG_SYSCTL
/* Statistics gathering. */
__unsafe static struct dentry_stat_t dentry_stat = {
	.age_limit = 45,
};

/*
 * Here we resort to our own counters instead of using generic per-cpu counters
 * for consistency with what the vfs inode code does. We are expected to harvest
 * better code and performance by having our own specialized counters.
 *
 * Please note that the loop is done over all possible CPUs, not over all online
 * CPUs. The reason for this is that we don't want to play games with CPUs going
 * on and off. If one of them goes off, we will just keep their counters.
 *
 * glommer: See cffbc8a for details, and if you ever intend to change this,
 * please update all vfs counters to match.
 */
static long get_nr_dentry(void)
{
	return __dc_get_nr_dentry();
}

static long get_nr_dentry_unused(void)
{
	return __dc_get_nr_dentry_unused();
}

static long get_nr_dentry_negative(void)
{
	return __dc_get_nr_dentry_negative();
}

static int proc_nr_dentry(const struct ctl_table *table, int write, void *buffer,
			  size_t *lenp, loff_t *ppos)
{
	dentry_stat.nr_dentry = get_nr_dentry();
	dentry_stat.nr_unused = get_nr_dentry_unused();
	dentry_stat.nr_negative = get_nr_dentry_negative();
	return proc_doulongvec_minmax(table, write, buffer, lenp, ppos);
}

#ifdef __SAFE_C__
__unsafe static int dcache_sysctl_zero = 0;
__unsafe static int dcache_sysctl_one = 1;
__unsafe static int dcache_sysctl_100 = 100;
#define DCACHE_SYSCTL_ZERO	(&dcache_sysctl_zero)
#define DCACHE_SYSCTL_ONE	(&dcache_sysctl_one)
#define DCACHE_SYSCTL_100	(&dcache_sysctl_100)
#else
#define DCACHE_SYSCTL_ZERO	SYSCTL_ZERO
#define DCACHE_SYSCTL_ONE	SYSCTL_ONE
#define DCACHE_SYSCTL_100	SYSCTL_ONE_HUNDRED
#endif

static const struct ctl_table fs_dcache_sysctls[] = {
	{
		.procname	= "dentry-state",
		.data		= &dentry_stat,
		.maxlen		= 6*sizeof(long),
		.mode		= 0444,
		.proc_handler	= proc_nr_dentry,
	},
	{
		.procname	= "dentry-negative",
		.data		= &dentry_negative_policy,
		.maxlen		= sizeof(dentry_negative_policy),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= DCACHE_SYSCTL_ZERO,
		.extra2		= DCACHE_SYSCTL_ONE,
	},
};

static const struct ctl_table vm_dcache_sysctls[] = {
	{
		.procname	= "vfs_cache_pressure",
		.data		= &sysctl_vfs_cache_pressure,
		.maxlen		= sizeof(sysctl_vfs_cache_pressure),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= DCACHE_SYSCTL_ZERO,
	},
	{
		.procname	= "vfs_cache_pressure_denom",
		.data		= &sysctl_vfs_cache_pressure_denom,
		.maxlen		= sizeof(sysctl_vfs_cache_pressure_denom),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= DCACHE_SYSCTL_100,
	},
};

static int __init init_fs_dcache_sysctls(void)
{
	register_sysctl_init("vm", vm_dcache_sysctls);
	register_sysctl_init("fs", fs_dcache_sysctls);
	return 0;
}
fs_initcall(init_fs_dcache_sysctls);
#endif

/*
 * Compare 2 name strings, return 0 if they match, otherwise non-zero.
 * The strings are both count bytes long, and count is non-zero.
 */
#ifdef CONFIG_DCACHE_WORD_ACCESS

#include <asm/word-at-a-time.h>
/*
 * NOTE! 'cs' and 'scount' come from a dentry, so it has a
 * aligned allocation for this particular component. We don't
 * strictly need the load_unaligned_zeropad() safety, but it
 * doesn't hurt either.
 *
 * In contrast, 'ct' and 'tcount' can be from a pathname, and do
 * need the careful unaligned handling.
 */
#ifdef __SAFE_C__
__unsafe static inline int dentry_string_cmp(const unsigned char *cs,
					      const unsigned char *ct,
					      unsigned tcount)
{
	const unsigned char *__unsafe_indexable __cs = cs;
	const unsigned char *__unsafe_indexable __ct = ct;
	unsigned long a, b, mask;

	for (;;) {
		a = read_word_at_a_time(__unsafe_forge_single(const unsigned char *, __cs));
		b = load_unaligned_zeropad(__unsafe_forge_single(const unsigned char *, __ct));
		if (tcount < sizeof(unsigned long))
			break;
		if (unlikely(a != b))
			return 1;
		__cs += sizeof(unsigned long);
		__ct += sizeof(unsigned long);
		tcount -= sizeof(unsigned long);
		if (!tcount)
			return 0;
	}
	mask = bytemask_from_count(tcount);
	return unlikely(!!((a ^ b) & mask));
}
#else
static inline int dentry_string_cmp(const unsigned char *cs, const unsigned char *ct, unsigned tcount)
{
	unsigned long a,b,mask;

	for (;;) {
		a = read_word_at_a_time(cs);
		b = load_unaligned_zeropad(ct);
		if (tcount < sizeof(unsigned long))
			break;
		if (unlikely(a != b))
			return 1;
		cs += sizeof(unsigned long);
		ct += sizeof(unsigned long);
		tcount -= sizeof(unsigned long);
		if (!tcount)
			return 0;
	}
	mask = bytemask_from_count(tcount);
	return unlikely(!!((a ^ b) & mask));
}
#endif

#else

#ifdef __SAFE_C__
static inline int dentry_string_cmp(const unsigned char *cs, const unsigned char *ct, unsigned tcount)
{
	const unsigned char *__unsafe_indexable __cs;
	const unsigned char *__unsafe_indexable __ct;

	__unsafe {
		__cs = cs;
		__ct = ct;
		do {
			if (*__cs != *__ct)
				return 1;
			__cs++;
			__ct++;
			tcount--;
		} while (tcount);
	}
	return 0;
}
#else
static inline int dentry_string_cmp(const unsigned char *cs, const unsigned char *ct, unsigned tcount)
{
	do {
		if (*cs != *ct)
			return 1;
		cs++;
		ct++;
		tcount--;
	} while (tcount);
	return 0;
}
#endif

#endif

static inline int dentry_cmp(const struct dentry *dentry, const unsigned char *ct, unsigned tcount)
{
	/*
	 * Be careful about RCU walk racing with rename:
	 * use 'READ_ONCE' to fetch the name pointer.
	 *
	 * NOTE! Even if a rename will mean that the length
	 * was not loaded atomically, we don't care. The
	 * RCU walk will check the sequence count eventually,
	 * and catch it. And we won't overrun the buffer,
	 * because we're reading the name pointer atomically,
	 * and a dentry name is guaranteed to be properly
	 * terminated with a NUL byte.
	 *
	 * End result: even if 'len' is wrong, we'll exit
	 * early because the data cannot match (there can
	 * be no NUL in the ct/tcount data)
	 */
	const unsigned char *cs = __dc_read_d_name(dentry);

	return dentry_string_cmp(cs, ct, tcount);
}

__unsafe static __always_inline int
__dc_dentry_cmp(const struct dentry *dentry, const struct qstr *name)
{
	return dentry_cmp(dentry, name->name, name->len);
}

/*
 * long names are allocated separately from dentry and never modified.
 * Refcounted, freeing is RCU-delayed.  See take_dentry_name_snapshot()
 * for the reason why ->count and ->head can't be combined into a union.
 * dentry_string_cmp() relies upon ->name[] being word-aligned.
 */
struct external_name {
	atomic_t count;
	struct rcu_head head;
	unsigned char name[] __aligned(sizeof(unsigned long));
};

__unsafe static __always_inline struct external_name *
__external_name_from_ptr(const unsigned char *s)
{
	return container_of((const void *)s, struct external_name, name);
}

__unsafe static __always_inline void
__dc_kfree_rcu_ext(struct external_name *__safec_nullable p)
{
	if (p)
		kfree_rcu(p, head);
}

__unsafe static __always_inline bool
__dc_init_ext_dname(struct dentry *dentry, const struct qstr *name)
{
	struct external_name *p;

	p = kmalloc_flex(*p, name, name->len + 1,
			 GFP_KERNEL_ACCOUNT | __GFP_RECLAIMABLE);
	if (!p)
		return false;
	atomic_set(&p->count, 1);
	__dc_init_dname(dentry, (char *__unsafe_indexable)p->name, name);
	return true;
}

__unsafe static __always_inline void
__dc_init_inline_dname(struct dentry *dentry, const struct qstr *name)
{
	__dc_init_dname(dentry, dentry->d_shortname.string, name);
}

static inline struct external_name *external_name(struct dentry *dentry)
{
	return __external_name_from_ptr(__dc_d_name_str(dentry));
}

__unsafe static void __d_free(struct rcu_head *head)
{
	struct dentry *dentry = container_of(head, struct dentry, d_rcu);

	kmem_cache_free(dentry_cache, dentry);
}

__unsafe static void __d_free_external(struct rcu_head *head)
{
	struct dentry *dentry = container_of(head, struct dentry, d_rcu);

	kfree(external_name(dentry));
	kmem_cache_free(dentry_cache, dentry);
}

__unsafe static __always_inline int
__dc_dname_external(const struct dentry *dentry)
{
	return dentry->d_name.name != dentry->d_shortname.string;
}

static inline int dname_external(const struct dentry *dentry)
{
	return __dc_dname_external(dentry);
}

__unsafe static __always_inline bool
__dc_try_name_snapshot(struct name_snapshot *name, struct dentry *dentry)
{
	const unsigned char *s = READ_ONCE(dentry->d_name.name);
	struct external_name *p;

	name->name.hash_len = dentry->d_name.hash_len;
	name->name.name = name->inline_name.string;
	if (likely(s == dentry->d_shortname.string)) {
		name->inline_name = dentry->d_shortname;
		return true;
	}

	/*
	 * Try to get a valid external reference. In case we fail to get a ref,
	 * name.name will point to inline_name, left empty, so
	 * release_dentry_name_snapshot() can still be called.
	 */
	p = __external_name_from_ptr(s);
	if (unlikely(!atomic_inc_not_zero(&p->count))) {
		name->name.len = 0;
		name->inline_name.string[0] = 0;
		return false;
	}

	name->name.name = s;
	return true;
}

static bool try_name_snapshot(struct name_snapshot *name, struct dentry *dentry)
{
	return __dc_try_name_snapshot(name, dentry);
}

bool take_dentry_name_snapshot(struct name_snapshot *name, struct dentry *dentry)
{
	rcu_read_lock();
	for (;;) {
		unsigned seq = read_seqcount_begin(&dentry->d_seq);
		bool retval = try_name_snapshot(name, dentry);
		if (!read_seqcount_retry(&dentry->d_seq, seq)) {
			rcu_read_unlock();
			return retval;
		}
		release_dentry_name_snapshot(name);
	}
}
EXPORT_SYMBOL(take_dentry_name_snapshot);

__unsafe static __always_inline void
__dc_release_name_snapshot(struct name_snapshot *name)
{
	if (unlikely(name->name.name != name->inline_name.string)) {
		struct external_name *p =
			__external_name_from_ptr(name->name.name);

		if (unlikely(atomic_dec_and_test(&p->count)))
			kfree_rcu(p, head);
	}
}

void release_dentry_name_snapshot(struct name_snapshot *name)
{
	__dc_release_name_snapshot(name);
}
EXPORT_SYMBOL(release_dentry_name_snapshot);

static inline void __d_set_inode_and_type(struct dentry *dentry,
					  struct inode *inode,
					  unsigned type_flags)
{
	unsigned flags;

	dentry->d_inode = inode;
	flags = READ_ONCE(dentry->d_flags);
	flags &= ~DCACHE_ENTRY_TYPE;
	flags |= type_flags;
	smp_store_release(&dentry->d_flags, flags);
}

static inline void __d_clear_type_and_inode(struct dentry *dentry)
{
	unsigned flags = READ_ONCE(dentry->d_flags);

	flags &= ~DCACHE_ENTRY_TYPE;
	WRITE_ONCE(dentry->d_flags, flags);
#ifdef __SAFE_C__
	__unsafe { dentry->d_inode = 0; }
#else
	dentry->d_inode = NULL;
#endif
	/*
	 * The negative counter only tracks dentries on the LRU. Don't inc if
	 * d_lru is on another list.
	 */
	if ((flags & (DCACHE_LRU_LIST|DCACHE_SHRINK_LIST)) == DCACHE_LRU_LIST)
		__dc_nr_neg_inc();
}

#define DENTRY_WARN_ONCE(condition, dentry) \
	WARN_ONCE((condition), "dentry=%p d_flags=0x%x\n", (dentry), (dentry)->d_flags)
#define D_FLAG_VERIFY(dentry, x) \
	DENTRY_WARN_ONCE(((dentry)->d_flags & (DCACHE_LRU_LIST | DCACHE_SHRINK_LIST)) != (x), (dentry))

static void dentry_free(struct dentry *dentry)
{
	DENTRY_WARN_ONCE(__dc_d_really_is_positive(dentry), dentry);
	DENTRY_WARN_ONCE(!lockref_is_dead(&dentry->d_lockref), dentry);
	D_FLAG_VERIFY(dentry, 0);
	if (unlikely(dname_external(dentry))) {
		struct external_name *p = external_name(dentry);
		if (likely(atomic_dec_and_test(&p->count))) {
			__unsafe { call_rcu(&dentry->d_rcu, __d_free_external); }
			return;
		}
	}
	/* if dentry was never visible to RCU, immediate free is OK */
#ifdef __SAFE_C__
	if (dentry->d_flags & DCACHE_NORCU) {
		__unsafe { __d_free(&dentry->d_rcu); }
	} else {
		__unsafe { call_rcu(&dentry->d_rcu, __d_free); }
	}
#else
	if (dentry->d_flags & DCACHE_NORCU)
		__d_free(&dentry->d_rcu);
	else
		call_rcu(&dentry->d_rcu, __d_free);
#endif
}

/*
 * When inode is unlinked and doesn't have any aliases (i.e., all fds pointing
 * to it are closed) we report FS_DELETE_SELF to fsnotify and cleanup all inode
 * marks.
 */
static bool inode_notify_dead(struct inode *inode)
{
#ifdef __SAFE_C__
	return !inode->i_nlink && __ksc_inode_dentry_empty(inode);
#else
	return !inode->i_nlink && hlist_empty(&inode->i_dentry);
#endif
}

/*
 * Release the dentry's inode, using the filesystem
 * d_iput() operation if defined.
 */
__unsafe static __always_inline bool
__dc_unlink_alias_notify(struct dentry *dentry, struct inode *inode)
{
	__hlist_del(&dentry->d_alias);
	/*
	 * dentry becomes negative, so the space occupied by ->d_alias
	 * belongs to ->waiters now.
	 */
	dentry->waiters = NULL;
	raw_write_seqcount_end(&dentry->d_seq);
	return inode_notify_dead(inode);
}

__unsafe static void dentry_unlink_inode(struct dentry * dentry)
	__releases(dentry->d_lock)
	__releases(dentry->d_inode->i_lock)
{
	struct inode *inode = __dc_dentry_inode(dentry);
	const struct dentry_operations *__safec_nullable op = __dc_d_op(dentry);
	bool notify_dead;

	raw_write_seqcount_begin(&dentry->d_seq);
	__d_clear_type_and_inode(dentry);
	notify_dead = __dc_unlink_alias_notify(dentry, inode);
	spin_unlock(&dentry->d_lock);
	spin_unlock(&inode->i_lock);
	if (notify_dead)
		fsnotify_inoderemove(inode);
	if (op && op->d_iput)
		op->d_iput(dentry, inode);
	else
		iput(inode);
}

/*
 * The DCACHE_LRU_LIST bit is set whenever the 'd_lru' entry
 * is in use - which includes both the "real" per-superblock
 * LRU list _and_ the DCACHE_SHRINK_LIST use.
 *
 * The DCACHE_SHRINK_LIST bit is set whenever the dentry is
 * on the shrink list (ie not on the superblock LRU list).
 *
 * The per-cpu "nr_dentry_unused" counters are updated with
 * the DCACHE_LRU_LIST bit.
 *
 * The per-cpu "nr_dentry_negative" counters are only updated
 * when deleted from or added to the per-superblock LRU list, not
 * from/to the shrink list. That is to avoid an unneeded dec/inc
 * pair when moving from LRU to shrink list in select_collect().
 *
 * These helper functions make sure we always follow the
 * rules. d_lock must be held by the caller.
 */
static void d_lru_add(struct dentry *dentry)
{
	D_FLAG_VERIFY(dentry, 0);
	dentry->d_flags |= DCACHE_LRU_LIST;
	__dc_nr_unused_inc();
	if (__dc_d_is_negative(dentry))
		__dc_nr_neg_inc();
	WARN_ON_ONCE(!__dc_lru_add_obj(dentry));
}

static void d_lru_del(struct dentry *dentry)
{
	D_FLAG_VERIFY(dentry, DCACHE_LRU_LIST);
	dentry->d_flags &= ~DCACHE_LRU_LIST;
	__dc_nr_unused_dec();
	if (__dc_d_is_negative(dentry))
		__dc_nr_neg_dec();
	WARN_ON_ONCE(!__dc_lru_del_obj(dentry));
}

static void d_shrink_del(struct dentry *dentry)
{
	D_FLAG_VERIFY(dentry, DCACHE_SHRINK_LIST | DCACHE_LRU_LIST);
	list_del_init(&dentry->d_lru);
	dentry->d_flags &= ~(DCACHE_SHRINK_LIST | DCACHE_LRU_LIST);
	__dc_nr_unused_dec();
}

static void d_shrink_add(struct dentry *dentry, struct list_head *list)
{
	D_FLAG_VERIFY(dentry, 0);
	list_add(&dentry->d_lru, list);
	dentry->d_flags |= DCACHE_SHRINK_LIST | DCACHE_LRU_LIST;
	__dc_nr_unused_inc();
}

/*
 * These can only be called under the global LRU lock, ie during the
 * callback for freeing the LRU list. "isolate" removes it from the
 * LRU lists entirely, while shrink_move moves it to the indicated
 * private list.
 */
static void d_lru_isolate(struct list_lru_one *lru, struct dentry *dentry)
{
	D_FLAG_VERIFY(dentry, DCACHE_LRU_LIST);
	dentry->d_flags &= ~DCACHE_LRU_LIST;
	__dc_nr_unused_dec();
	if (__dc_d_is_negative(dentry))
		__dc_nr_neg_dec();
	list_lru_isolate(lru, &dentry->d_lru);
}

static void d_lru_shrink_move(struct list_lru_one *lru, struct dentry *dentry,
			      struct list_head *list)
{
	D_FLAG_VERIFY(dentry, DCACHE_LRU_LIST);
	dentry->d_flags |= DCACHE_SHRINK_LIST;
	if (__dc_d_is_negative(dentry))
		__dc_nr_neg_dec();
	list_lru_isolate_move(lru, &dentry->d_lru, list);
}

static void ___d_drop(struct dentry *dentry)
{
	__dc_hash_del(dentry);
}

void __d_drop(struct dentry *dentry)
{
	if (!__dc_d_unhashed(dentry)) {
		___d_drop(dentry);
		dentry->d_hash.pprev = NULL;
		write_seqcount_invalidate(&dentry->d_seq);
	}
}
EXPORT_SYMBOL(__d_drop);

/**
 * d_drop - drop a dentry
 * @dentry: dentry to drop
 *
 * d_drop() unhashes the entry from the parent dentry hashes, so that it won't
 * be found through a VFS lookup any more. Note that this is different from
 * deleting the dentry - d_delete will try to mark the dentry negative if
 * possible, giving a successful _negative_ lookup, while d_drop will
 * just make the cache lookup fail.
 *
 * d_drop() is used mainly for stuff that wants to invalidate a dentry for some
 * reason (NFS timeouts or autofs deletes).
 *
 * __d_drop requires dentry->d_lock
 *
 * ___d_drop doesn't mark dentry as "unhashed"
 * (dentry->d_hash.pprev will be LIST_POISON2, not NULL).
 */
void d_drop(struct dentry *dentry)
{
	spin_lock(&dentry->d_lock);
	__d_drop(dentry);
	spin_unlock(&dentry->d_lock);
}
EXPORT_SYMBOL(d_drop);

struct completion_list {
	struct completion_list *_Unchecked __safec_nullable next;
	struct completion completion;
};

/*
 *  shrink_dcache_tree() needs to be notified when dentry in process of
 *  being evicted finally gets unlisted.  Such dentries are
 *	already with negative ->d_count
 *	already negative
 *	already not in in-lookup hash
 *	reachable only via ->d_sib.
 *
 *  Use ->waiters for a single-linked list of struct completion_list of
 *  waiters.
 */
static inline bool d_add_waiter(struct dentry *dentry, struct completion_list *p)
{
	if (unlikely(dentry->d_flags & DCACHE_DENTRY_KILLED))
		return false;
	init_completion(&p->completion);
	__unsafe {
		p->next = dentry->waiters;
		dentry->waiters = p;
	}
	return true;
}

static __always_inline void __dc_complete_waiters(struct dentry *dentry)
{
	struct completion_list *__safec_nullable v;

	__unsafe { v = dentry->waiters; }
	if (unlikely(v)) {
		/* some shrink_dcache_tree() instances are waiting */
		__unsafe { dentry->waiters = NULL; }
		while (v) {
			struct completion *r = &v->completion;

			__unsafe { v = v->next; }
			complete(r);
		}
	}
}

static inline void d_complete_waiters(struct dentry *dentry)
{
	__dc_complete_waiters(dentry);
}

static void unlink_secondary_root(struct dentry *dentry)
{
	__dc_unlink_secondary_root(dentry);
}

__unsafe static __always_inline void __dc_unlist_skip_cursors(struct dentry *dentry)
{
	struct dentry *next;

	while (dentry->d_sib.next) {
		next = hlist_entry(dentry->d_sib.next, struct dentry, d_sib);
		if (likely(!(next->d_flags & DCACHE_DENTRY_CURSOR)))
			break;
		dentry->d_sib.next = next->d_sib.next;
	}
}

static inline void dentry_unlist(struct dentry *dentry)
{
	/*
	 * Inform d_walk() and shrink_dentry_list() that we are no longer
	 * attached to the dentry tree
	 */
	dentry->d_flags |= DCACHE_DENTRY_KILLED;
	d_complete_waiters(dentry);
	if (unlikely(hlist_unhashed(&dentry->d_sib)))
		return;
	if (unlikely(__dc_is_root(dentry))) {
		unlink_secondary_root(dentry); // secondary root goes away
		return;
	}
	__hlist_del(&dentry->d_sib);
	/*
	 * Cursors can move around the list of children.  While we'd been
	 * a normal list member, it didn't matter - ->d_sib.next would've
	 * been updated.  However, from now on it won't be and for the
	 * things like d_walk() it might end up with a nasty surprise.
	 * Normally d_walk() doesn't care about cursors moving around -
	 * ->d_lock on parent prevents that and since a cursor has no children
	 * of its own, we get through it without ever unlocking the parent.
	 * There is one exception, though - if we ascend from a child that
	 * gets killed as soon as we unlock it, the next sibling is found
	 * using the value left in its ->d_sib.next.  And if _that_
	 * pointed to a cursor, and cursor got moved (e.g. by lseek())
	 * before d_walk() regains parent->d_lock, we'll end up skipping
	 * everything the cursor had been moved past.
	 *
	 * Solution: make sure that the pointer left behind in ->d_sib.next
	 * points to something that won't be moving around.  I.e. skip the
	 * cursors.
	 */
	__dc_unlist_skip_cursors(dentry);
}

/*
 * Prepare locking environment for killing a dentry.
 * Called under dentry->d_lock.  To proceed with eviction of a positive dentry
 * we need to get ->i_lock of the inode of that dentry as well.
 * However, ->i_lock nests outside of ->d_lock, so if trylock fails we might
 * have to drop and regain the latter.  Dentry state can change while its
 * ->d_lock is not held - it might end up getting killed, becoming busy,
 * negative, etc., so we need to be careful.
 *
 * For NORCU dentries memory safety relies upon having only one call of
 * lock_for_kill() in the entire lifetime of dentry and dentry_free() being
 * called only by the caller of lock_for_kill().  That this is NORCU-specific;
 * the crucial part is that refcounts of NORCU dentries never grow once having
 * dropped to zero.
 *
 * For normal dentries we can not assume that there won't be concurrent calls
 * of dentry_free() - dentry might end up being evicted by another thread
 * while we are dropping/retaking locks on the slow path.  Memory safety is
 * provided by keeping the RCU read-side critical area contiguous with
 * an explicit rcu_read_lock() scope bridging over the break in spinlock scopes.
 *
 * If dentry is busy (or busy dying, or already dead), unlock dentry
 * and return false.  Otherwise, return true and have that dentry's
 * inode (if any) locked in addition to dentry itself.
 */
static bool lock_for_kill(struct dentry *dentry)
{
	struct inode *__safec_nullable inode = __dc_d_inode(dentry);

	if (unlikely(dentry->d_lockref.count)) {
		spin_unlock(&dentry->d_lock);
		return false;
	}

	if (!inode || likely(spin_trylock(&inode->i_lock)))
		return true;

	// Too bad - we need to drop ->d_lock and take locks in correct order.
	// To avoid breaking RCU read-side critical area when we drop ->d_lock,
	// take an explicit rcu_read_lock() while we are switching locks.
	rcu_read_lock();
	do {
		spin_unlock(&dentry->d_lock);
		spin_lock(&inode->i_lock);
		spin_lock(&dentry->d_lock);
		// make sure we'd locked the right inode - ->d_inode might've
		// changed while we were not holding ->d_lock
		if (likely(inode == __dc_d_inode(dentry)))
			break;
		spin_unlock(&inode->i_lock);
		inode = __dc_d_inode(dentry);
	} while (inode);
	rcu_read_unlock();
	if (likely(!dentry->d_lockref.count))
		return true;
	if (inode)
		spin_unlock(&inode->i_lock);
	spin_unlock(&dentry->d_lock);
	return false;
}

/**
 * dentry_kill - evict a dentry
 * @dentry:	dentry to be evicted
 *
 * All dentry evictions are done by this function.  The reference we are
 * passed does not contribute to the refcount; the caller had either
 * already decremented the refcount or it had never held one in the
 * first place.  @dentry->d_lock is held by the caller and dropped
 * by dentry_kill(@dentry).
 *
 * We are guaranteed that nobody had called dentry_free(@dentry)
 * prior to the beginning of RCU read-side critical area we are in.
 *
 * Caller must not access @dentry after the call.
 *
 * If eviction of @dentry drops the last reference to its parent,
 * the reference to parent is returned to caller.  In that case
 * it is guaranteed to satisfy the requirements for dentry_kill()
 * argument - its ->d_lock is held and we are guaranteed that nobody
 * had passed it to dentry_free() prior to acquisition of its ->d_lock.
 * Otherwise %NULL is returned.
 *
 * If @dentry is idle and remains such after we assemble the full
 * locking environment for eviction (see lock_for_kill() for details)
 * we mark it doomed (see lockref_mark_dead()) and proceed to detaching
 * it from any filesystem objects.  Otherwise we drop ->d_lock and
 * return %NULL.
 *
 * Once @dentry is detached from the filesystem objects, we complete
 * detaching it from dentry tree. The parent, if any, gets locked
 * and its refcount is decremented; dentry is carefully removed from
 * the tree (see dentry_unlist() for details) and marked killed
 * (%DCACHE_DENTRY_KILLED set in ->d_flags).  At that point it's just
 * an inert chunk of memory, accessible only via RCU references
 * and possibly via a shrink list.  If it is not on any shrink lists,
 * we call dentry_free(), which schedules actual freeing of memory.
 * Othewise freeing is left to the owner of the shrink list in question.
 */
__unsafe static __always_inline struct dentry *__safec_nullable
__dc_dentry_kill_finish(struct dentry *dentry)
{
	struct dentry *__safec_nullable parent = NULL;
	bool can_free = true;

	/* now that it's negative, ->d_parent is stable */
	if (!__dc_is_root(dentry)) {
		struct dentry *p = __dc_d_parent(dentry);

		spin_lock(&p->d_lock);
		parent = p;
	}
	spin_lock_nested(&dentry->d_lock, DENTRY_D_LOCK_NESTED);
	dentry_unlist(dentry);
	if (dentry->d_flags & DCACHE_SHRINK_LIST)
		can_free = false;
	spin_unlock(&dentry->d_lock);
	if (likely(can_free))
		dentry_free(dentry);
	if (parent) {
		if (--parent->d_lockref.count) {
			spin_unlock(&parent->d_lock);
			return NULL;
		}
		return parent;
	}
	return NULL;
}

static struct dentry *__safec_nullable dentry_kill(struct dentry *dentry)
{
	if (unlikely(!lock_for_kill(dentry)))
		return NULL;

	/*
	 * The dentry is now unrecoverably dead to the world.
	 */
	lockref_mark_dead(&dentry->d_lockref);

	/*
	 * inform the fs via d_prune that this dentry is about to be
	 * unhashed and destroyed.
	 */
	const struct dentry_operations *__safec_nullable op = __dc_d_op(dentry);

	if ((dentry->d_flags & DCACHE_OP_PRUNE) && op && op->d_prune)
		op->d_prune(dentry);

	if (dentry->d_flags & DCACHE_LRU_LIST) {
		if (!(dentry->d_flags & DCACHE_SHRINK_LIST))
			d_lru_del(dentry);
	}
	/* if it was on the hash then remove it */
	__d_drop(dentry);
	if (__dc_d_inode(dentry))
		dentry_unlink_inode(dentry);
	else
		spin_unlock(&dentry->d_lock);
	__dc_nr_dentry_dec();
	op = __dc_d_op(dentry);
	if (op && op->d_release)
		op->d_release(dentry);

	cond_resched_tasks_rcu_qs();
	return __dc_dentry_kill_finish(dentry);
}

/*
 * Decide if dentry is worth retaining.  Usually this is called with dentry
 * locked; if not locked, we are more limited and might not be able to tell
 * without a lock.  False in this case means "punt to locked path and recheck".
 *
 * In case we aren't locked, these predicates are not "stable". However, it is
 * sufficient that at some point after we dropped the reference the dentry was
 * hashed and the flags had the proper value. Other dentry users may have
 * re-gotten a reference to the dentry and change that, but our work is done -
 * we can leave the dentry around with a zero refcount.
 */
static inline bool retain_dentry(struct dentry *dentry, bool locked)
{
	unsigned int d_flags;

	smp_rmb();
	d_flags = READ_ONCE(dentry->d_flags);

	// Unreachable? Nobody would be able to look it up, no point retaining
	if (unlikely(__dc_d_unhashed(dentry)))
		return false;

	// Same if it's disconnected
	if (unlikely(d_flags & DCACHE_DISCONNECTED))
		return false;

	// ->d_delete() might tell us not to bother, but that requires
	// ->d_lock; can't decide without it
	if (unlikely(d_flags & DCACHE_OP_DELETE)) {
		const struct dentry_operations *__safec_nullable op =
			__dc_d_op(dentry);

		if (!locked || (op && op->d_delete && op->d_delete(dentry)))
			return false;
	}

	// Explicitly told not to bother
	if (unlikely(d_flags & DCACHE_DONTCACHE))
		return false;

	// At this point it looks like we ought to keep it.  We also might
	// need to do something - put it on LRU if it wasn't there already
	// and mark it referenced if it was on LRU, but not marked yet.
	// Unfortunately, both actions require ->d_lock, so in lockless
	// case we'd have to punt rather than doing those.
	if (unlikely(!(d_flags & DCACHE_LRU_LIST))) {
		if (!locked)
			return false;
		d_lru_add(dentry);
	} else if (unlikely(!(d_flags & DCACHE_REFERENCED))) {
		if (!locked)
			return false;
		dentry->d_flags |= DCACHE_REFERENCED;
	}
	return true;
}

void d_mark_dontcache(struct inode *inode)
{
#ifdef __SAFE_C__
	struct dentry *__safec_nullable de;

	spin_lock(&inode->i_lock);
	__safec_for_each_alias(de, inode) {
		spin_lock(&de->d_lock);
		de->d_flags |= DCACHE_DONTCACHE;
		spin_unlock(&de->d_lock);
	}
#else
	struct dentry *de;

	spin_lock(&inode->i_lock);
	for_each_alias(de, inode) {
		spin_lock(&de->d_lock);
		de->d_flags |= DCACHE_DONTCACHE;
		spin_unlock(&de->d_lock);
	}
#endif
	__dc_inode_state_set(inode, I_DONTCACHE);
	spin_unlock(&inode->i_lock);
}
EXPORT_SYMBOL(d_mark_dontcache);

/*
 * Try to do a lockless dput(), and return whether that was successful.
 *
 * If unsuccessful, we return false, having already taken the dentry lock.
 * In that case refcount is guaranteed to be zero and we have already
 * decided that it's not worth keeping around.
 */
static inline bool fast_dput(struct dentry *dentry)
{
	int ret;

	/*
	 * Try to decrement the lockref optimistically.
	 * RCU read lock held so that dentry is guaranteed to stay around
	 * even if the refcount goes down to zero.
	 */
	rcu_read_lock();
	ret = lockref_put_return(&dentry->d_lockref);

	/*
	 * If the lockref_put_return() failed due to the lock being held
	 * by somebody else, the fast path has failed. We will need to
	 * get the lock, and then check the count again.
	 */
	if (unlikely(ret < 0)) {
		spin_lock(&dentry->d_lock);
		rcu_read_unlock();
		if (WARN_ON_ONCE(lockref_is_dead_or_zero(&dentry->d_lockref))) {
			spin_unlock(&dentry->d_lock);
			return true;
		}
		dentry->d_lockref.count--;
		goto locked;
	}

	/*
	 * If we weren't the last ref, we're done.
	 */
	if (ret) {
		rcu_read_unlock();
		return true;
	}

	/*
	 * Can we decide that decrement of refcount is all we needed without
	 * taking the lock?  There's a very common case when it's all we need -
	 * dentry looks like it ought to be retained and there's nothing else
	 * to do.
	 */
	if (retain_dentry(dentry, false)) {
		rcu_read_unlock();
		return true;
	}

	/*
	 * Either not worth retaining or we can't tell without the lock.
	 * Get the lock, then.  We've already decremented the refcount to 0,
	 * but we'll need to re-check the situation after getting the lock.
	 */
	spin_lock(&dentry->d_lock);
	rcu_read_unlock();

	/*
	 * Did somebody else grab a reference to it in the meantime, and
	 * we're no longer the last user after all? Alternatively, somebody
	 * else could have killed it and marked it dead. Either way, we
	 * don't need to do anything else.
	 */
locked:
	if (dentry->d_lockref.count || retain_dentry(dentry, true)) {
		spin_unlock(&dentry->d_lock);
		return true;
	}
	return false;
}

static void finish_dput(struct dentry *dentry)
	__releases(dentry->d_lock)
{
#ifdef __SAFE_C__
	for (;;) {
		struct dentry *__safec_nullable next = dentry_kill(dentry);

		if (!next)
			return;
		dentry = next;
		if (retain_dentry(dentry, true)) {
			spin_unlock(&dentry->d_lock);
			return;
		}
	}
#else
	while ((dentry = dentry_kill(dentry)) != NULL) {
		if (retain_dentry(dentry, true)) {
			spin_unlock(&dentry->d_lock);
			return;
		}
	}
#endif
}

/* 
 * This is dput
 *
 * This is complicated by the fact that we do not want to put
 * dentries that are no longer on any hash chain on the unused
 * list: we'd much rather just get rid of them immediately.
 *
 * However, that implies that we have to traverse the dentry
 * tree upwards to the parents which might _also_ now be
 * scheduled for deletion (it may have been only waiting for
 * its last child to go away).
 *
 * This tail recursion is done by hand as we don't want to depend
 * on the compiler to always get this right (gcc generally doesn't).
 * Real recursion would eat up our stack space.
 */

/*
 * dput - release a dentry
 * @dentry: dentry to release 
 *
 * Release a dentry. This will drop the usage count and if appropriate
 * call the dentry unlink method as well as removing it from the queues and
 * releasing its resources. If the parent dentries were scheduled for release
 * they too may now get deleted.
 */
void dput(struct dentry *__safec_nullable dentry)
{
	if (!dentry)
		return;
	might_sleep();
	if (likely(fast_dput(dentry)))
		return;
	finish_dput(dentry);
}
EXPORT_SYMBOL(dput);

void d_make_discardable(struct dentry *dentry)
{
	spin_lock(&dentry->d_lock);
	WARN_ON(!(dentry->d_flags & DCACHE_PERSISTENT));
	dentry->d_flags &= ~DCACHE_PERSISTENT;
	dentry->d_lockref.count--;
	finish_dput(dentry);
}
EXPORT_SYMBOL(d_make_discardable);

/**
 * __move_to_shrink_list - try to place a dentry into a shrink list
 * @dentry:	dentry to try putting into shrink list
 * @list:	the list to put @dentry into.
 * Returns:	true @dentry had been placed into @list, false otherwise
 *
 * If @dentry is idle and not already include into a shrink list, move
 * it into @list and return %true; otherwise do nothing and return %false.
 *
 * Caller must be holding @dentry->d_lock.  There must have been no calls of
 * dentry_free(@dentry) prior to the beginning of the RCU read-side critical
 * area in which __move_to_shrink_list(@dentry, @list) is called.
 *
 * @list should be thread-private and eventually emptied by passing it to
 * shrink_dentry_list().
 */

bool __move_to_shrink_list(struct dentry *dentry, struct list_head *list)
__must_hold(&dentry->d_lock)
{
	if (likely(!dentry->d_lockref.count &&
	    !(dentry->d_flags & DCACHE_SHRINK_LIST))) {
		if (dentry->d_flags & DCACHE_LRU_LIST)
			d_lru_del(dentry);
		d_shrink_add(dentry, list);
		return true;
	}
	return false;
}
EXPORT_SYMBOL(__move_to_shrink_list);

void dput_to_list(struct dentry *dentry, struct list_head *list)
{
	if (likely(fast_dput(dentry)))
		return;
	/*
	 * The list owner need not pin the superblock, so make a disconnected
	 * root a secondary one for shrink_dcache_for_umount() to find.
	 */
	if (__move_to_shrink_list(dentry, list) &&
	    unlikely(__dc_is_root(dentry) && hlist_unhashed(&dentry->d_sib)))
		__dc_add_secondary_root(dentry);
	spin_unlock(&dentry->d_lock);
}

struct dentry *dget_parent(struct dentry *dentry)
{
	int gotref;
	struct dentry *ret;
	unsigned seq;

	/*
	 * Do optimistic parent lookup without any
	 * locking.
	 */
	rcu_read_lock();
	seq = raw_seqcount_begin(&dentry->d_seq);
	ret = __dc_read_d_parent(dentry);
	gotref = lockref_get_not_zero(&ret->d_lockref);
	rcu_read_unlock();
	if (likely(gotref)) {
		if (!read_seqcount_retry(&dentry->d_seq, seq))
			return ret;
		dput(ret);
	}

repeat:
	/*
	 * Don't need rcu_dereference because we re-check it was correct under
	 * the lock.
	 */
	rcu_read_lock();
	ret = __dc_d_parent(dentry);
	spin_lock(&ret->d_lock);
	if (unlikely(ret != __dc_d_parent(dentry))) {
		spin_unlock(&ret->d_lock);
		rcu_read_unlock();
		goto repeat;
	}
	rcu_read_unlock();
	__dc_bug_on(!ret->d_lockref.count);
	ret->d_lockref.count++;
	spin_unlock(&ret->d_lock);
	return ret;
}
EXPORT_SYMBOL(dget_parent);

/*
 * inode is a directory, inode->i_lock is held by the caller
 */
#ifdef __SAFE_C__
static struct dentry *__safec_nullable __d_find_dir_alias(struct inode *inode)
{
	struct dentry *__safec_nullable alias = __ksc_dentry_alias_first(inode);

	if (!alias)
		return NULL;
	lockref_get(&alias->d_lockref);
	return alias;
}

static struct dentry *__safec_nullable __d_find_any_alias(struct inode *inode)
{
	struct dentry *__safec_nullable alias;

	if (__ksc_inode_dentry_empty(inode))
		return NULL;
	__safec_for_each_alias(alias, inode)
		if (__dc_dget_alias_ilocked(alias))
			return alias;
	return NULL;
}
#else
static struct dentry * __d_find_dir_alias(struct inode *inode)
{
	struct dentry *alias;

	if (hlist_empty(&inode->i_dentry))
		return NULL;
	alias = hlist_entry(inode->i_dentry.first, struct dentry, d_alias);
	lockref_get(&alias->d_lockref);
	return alias;
}

static struct dentry * __d_find_any_alias(struct inode *inode)
{
	struct dentry *alias;

	if (hlist_empty(&inode->i_dentry))
		return NULL;
	for_each_alias(alias, inode)
		if (dget_alias_ilocked(alias))
			return alias;
	return NULL;
}
#endif

/**
 * d_find_any_alias - find any alias for a given inode
 * @inode: inode to find an alias for
 *
 * If any aliases exist for the given inode, take and return a
 * reference for one of them.  If no aliases exist, return %NULL.
 */
struct dentry *d_find_any_alias(struct inode *inode)
{
#ifdef __SAFE_C__
	struct dentry *__safec_nullable de;

	spin_lock(&inode->i_lock);
	de = __d_find_any_alias(inode);
	spin_unlock(&inode->i_lock);
	__unsafe { return de; }
#else
	struct dentry *de;

	spin_lock(&inode->i_lock);
	de = __d_find_any_alias(inode);
	spin_unlock(&inode->i_lock);
	return de;
#endif
}
EXPORT_SYMBOL(d_find_any_alias);

#ifdef __SAFE_C__
static struct dentry *__safec_nullable __d_find_alias(struct inode *inode)
{
	struct dentry *__safec_nullable alias;

	if (S_ISDIR(inode->i_mode))
		return __d_find_dir_alias(inode);

	__safec_for_each_alias(alias, inode) {
		spin_lock(&alias->d_lock);
		if (!__dc_d_unhashed(alias)) {
			__dc_dget_dlock(alias);
			spin_unlock(&alias->d_lock);
			return alias;
		}
		spin_unlock(&alias->d_lock);
	}
	return NULL;
}
#else
static struct dentry *__d_find_alias(struct inode *inode)
{
	struct dentry *alias;

	if (S_ISDIR(inode->i_mode))
		return __d_find_dir_alias(inode);

	for_each_alias(alias, inode) {
		spin_lock(&alias->d_lock);
 		if (!d_unhashed(alias)) {
			dget_dlock(alias);
			spin_unlock(&alias->d_lock);
			return alias;
		}
		spin_unlock(&alias->d_lock);
	}
	return NULL;
}
#endif

/**
 * d_find_alias - grab a hashed alias of inode
 * @inode: inode in question
 *
 * If inode has a hashed alias, or is a directory and has any alias,
 * acquire the reference to alias and return it. Otherwise return NULL.
 * Notice that if inode is a directory there can be only one alias and
 * it can be unhashed only if it has no children, or if it is the root
 * of a filesystem, or if the directory was renamed and d_revalidate
 * was the first vfs operation to notice.
 *
 * If the inode has an IS_ROOT, DCACHE_DISCONNECTED alias, then prefer
 * any other hashed alias over that one.
 */
struct dentry *d_find_alias(struct inode *inode)
{
#ifdef __SAFE_C__
	struct dentry *__safec_nullable de = NULL;

	if (!__ksc_inode_dentry_empty(inode)) {
		spin_lock(&inode->i_lock);
		de = __d_find_alias(inode);
		spin_unlock(&inode->i_lock);
	}
	__unsafe { return de; }
#else
	struct dentry *de = NULL;

	if (!hlist_empty(&inode->i_dentry)) {
		spin_lock(&inode->i_lock);
		de = __d_find_alias(inode);
		spin_unlock(&inode->i_lock);
	}
	return de;
#endif
}
EXPORT_SYMBOL(d_find_alias);

/*
 *  Caller MUST be holding rcu_read_lock() and be guaranteed
 *  that inode won't get freed until rcu_read_unlock().
 */
struct dentry *d_find_alias_rcu(struct inode *inode)
{
#ifdef __SAFE_C__
	struct dentry *__safec_nullable de = NULL;

	spin_lock(&inode->i_lock);
	// ->i_dentry and ->i_rcu are colocated, but the latter won't be
	// used without having I_FREEING set, which means no aliases left
	if (likely(!(__dc_inode_state_read(inode) & I_FREEING) && !__ksc_inode_dentry_empty(inode))) {
		if (S_ISDIR(inode->i_mode)) {
			de = __ksc_dentry_alias_first(inode);
		} else {
			__safec_for_each_alias(de, inode)
				if (!__dc_d_unhashed(de))
					break;
		}
	}
	spin_unlock(&inode->i_lock);
	__unsafe { return de; }
#else
	struct hlist_head *l = &inode->i_dentry;
	struct dentry *de = NULL;

	spin_lock(&inode->i_lock);
	// ->i_dentry and ->i_rcu are colocated, but the latter won't be
	// used without having I_FREEING set, which means no aliases left
	if (likely(!(inode_state_read(inode) & I_FREEING) && !hlist_empty(l))) {
		if (S_ISDIR(inode->i_mode)) {
			de = hlist_entry(l->first, struct dentry, d_alias);
		} else {
			hlist_for_each_entry(de, l, d_alias)
				if (!d_unhashed(de))
					break;
		}
	}
	spin_unlock(&inode->i_lock);
	return de;
#endif
}

/*
 *	Try to kill dentries associated with this inode.
 * WARNING: you must own a reference to inode.
 */
void d_prune_aliases(struct inode *inode)
{
	LIST_HEAD(dispose);
#ifdef __SAFE_C__
	struct dentry *__safec_nullable dentry;

	spin_lock(&inode->i_lock);
	__safec_for_each_alias(dentry, inode) {
		spin_lock(&dentry->d_lock);
		if (likely(!(dentry->d_flags & DCACHE_NORCU)))
			__move_to_shrink_list(dentry, &dispose);
		spin_unlock(&dentry->d_lock);
	}
#else
	struct dentry *dentry;

	spin_lock(&inode->i_lock);
	for_each_alias(dentry, inode) {
		spin_lock(&dentry->d_lock);
		if (likely(!(dentry->d_flags & DCACHE_NORCU)))
			__move_to_shrink_list(dentry, &dispose);
		spin_unlock(&dentry->d_lock);
	}
#endif
	spin_unlock(&inode->i_lock);
	shrink_dentry_list(&dispose);
}
EXPORT_SYMBOL(d_prune_aliases);

static inline void shrink_kill(struct dentry *victim)
{
#ifdef __SAFE_C__
	for (;;) {
		struct dentry *__safec_nullable next = dentry_kill(victim);

		if (!next)
			return;
		victim = next;
	}
#else
	while ((victim = dentry_kill(victim)) != NULL)
		;
#endif
}

__unsafe static __always_inline struct dentry *
__dc_lru_entry(struct list_head *p)
{
	return list_entry(p, struct dentry, d_lru);
}

__unsafe static __always_inline struct list_head *
__dc_arg_list(void *arg)
{
	return arg;
}

__unsafe static __always_inline struct dentry *
__dc_lru_prev_entry(const struct list_head *list)
{
	return list_entry(list->prev, struct dentry, d_lru);
}

void shrink_dentry_list(struct list_head *list)
{
	while (!list_empty(list)) {
		struct dentry *dentry;

		dentry = __dc_lru_prev_entry(list);
		spin_lock(&dentry->d_lock);
		d_shrink_del(dentry);
		if (unlikely(dentry->d_flags & DCACHE_DENTRY_KILLED)) {
			spin_unlock(&dentry->d_lock);
			dentry_free(dentry);
			continue;
		}
		shrink_kill(dentry);
	}
}
EXPORT_SYMBOL(shrink_dentry_list);

static enum lru_status dentry_lru_isolate(struct list_head *item,
		struct list_lru_one *lru, void *arg)
{
	struct list_head *freeable = __dc_arg_list(arg);
	struct dentry *dentry = __dc_lru_entry(item);


	/*
	 * we are inverting the lru lock/dentry->d_lock here,
	 * so use a trylock. If we fail to get the lock, just skip
	 * it
	 */
	if (!spin_trylock(&dentry->d_lock))
		return LRU_SKIP;

	/*
	 * Referenced dentries are still in use. If they have active
	 * counts, just remove them from the LRU. Otherwise give them
	 * another pass through the LRU.
	 */
	if (dentry->d_lockref.count) {
		d_lru_isolate(lru, dentry);
		spin_unlock(&dentry->d_lock);
		return LRU_REMOVED;
	}

	if (dentry->d_flags & DCACHE_REFERENCED) {
		dentry->d_flags &= ~DCACHE_REFERENCED;
		spin_unlock(&dentry->d_lock);

		/*
		 * The list move itself will be made by the common LRU code. At
		 * this point, we've dropped the dentry->d_lock but keep the
		 * lru lock. This is safe to do, since every list movement is
		 * protected by the lru lock even if both locks are held.
		 *
		 * This is guaranteed by the fact that all LRU management
		 * functions are intermediated by the LRU API calls like
		 * list_lru_add_obj and list_lru_del_obj. List movement in this file
		 * only ever occur through this functions or through callbacks
		 * like this one, that are called from the LRU API.
		 *
		 * The only exceptions to this are functions like
		 * shrink_dentry_list, and code that first checks for the
		 * DCACHE_SHRINK_LIST flag.  Those are guaranteed to be
		 * operating only with stack provided lists after they are
		 * properly isolated from the main list.  It is thus, always a
		 * local access.
		 */
		return LRU_ROTATE;
	}

	d_lru_shrink_move(lru, dentry, freeable);
	spin_unlock(&dentry->d_lock);

	return LRU_REMOVED;
}

/**
 * prune_dcache_sb - shrink the dcache
 * @sb: superblock
 * @sc: shrink control, passed to list_lru_shrink_walk()
 *
 * Attempt to shrink the superblock dcache LRU by @sc->nr_to_scan entries. This
 * is done when we need more memory and called from the superblock shrinker
 * function.
 *
 * This function may fail to free any resources if all the dentries are in
 * use.
 */
__unsafe static __always_inline long
__dc_shrink_lru_sb(struct super_block *sb, struct shrink_control *sc,
		   struct list_head *dispose)
{
	return list_lru_shrink_walk(&sb->s_dentry_lru, sc,
				    dentry_lru_isolate, dispose);
}

long prune_dcache_sb(struct super_block *sb, struct shrink_control *sc)
{
	LIST_HEAD(dispose);
	long freed;

	freed = __dc_shrink_lru_sb(sb, sc, &dispose);
	shrink_dentry_list(&dispose);
	return freed;
}

static enum lru_status dentry_lru_isolate_shrink(struct list_head *item,
		struct list_lru_one *lru, void *arg)
{
	struct list_head *freeable = __dc_arg_list(arg);
	struct dentry *dentry = __dc_lru_entry(item);

	/*
	 * we are inverting the lru lock/dentry->d_lock here,
	 * so use a trylock. If we fail to get the lock, just skip
	 * it
	 */
	if (!spin_trylock(&dentry->d_lock))
		return LRU_SKIP;

	d_lru_shrink_move(lru, dentry, freeable);
	spin_unlock(&dentry->d_lock);

	return LRU_REMOVED;
}

__unsafe static __always_inline void
__dc_walk_lru_sb(struct super_block *sb, struct list_head *dispose)
{
	list_lru_walk(&sb->s_dentry_lru, dentry_lru_isolate_shrink, dispose,
		      1024);
}

/**
 * shrink_dcache_sb - shrink dcache for a superblock
 * @sb: superblock
 *
 * Shrink the dcache for the specified super block. This is used to free
 * the dcache before unmounting a file system.
 */
void shrink_dcache_sb(struct super_block *sb)
{
	do {
		LIST_HEAD(dispose);

		__dc_walk_lru_sb(sb, &dispose);
		shrink_dentry_list(&dispose);
	} while (list_lru_count(&sb->s_dentry_lru) > 0);
}
EXPORT_SYMBOL(shrink_dcache_sb);

/**
 * enum d_walk_ret - action to take during tree walk
 * @D_WALK_CONTINUE:	continue walk
 * @D_WALK_QUIT:	quit walk
 * @D_WALK_NORETRY:	quit when retry is needed
 * @D_WALK_SKIP:	skip this dentry and its children
 */
enum d_walk_ret {
	D_WALK_CONTINUE,
	D_WALK_QUIT,
	D_WALK_NORETRY,
	D_WALK_SKIP,
};

/**
 * d_walk - walk the dentry tree
 * @parent:	start of walk
 * @data:	data passed to @enter() and @finish()
 * @enter:	callback when first entering the dentry
 *
 * The @enter() callbacks are called with d_lock held.
 */
__unsafe static void d_walk(struct dentry *parent, void *data,
		   enum d_walk_ret (*enter)(void *, struct dentry *))
{
	struct dentry *this_parent, *dentry;
	unsigned seq = 0;
	enum d_walk_ret ret;
	bool retry = true;

again:
	read_seqbegin_or_lock(&rename_lock, &seq);
	this_parent = parent;
	spin_lock(&this_parent->d_lock);
	if (unlikely(this_parent->d_flags & DCACHE_DENTRY_CURSOR))
		goto out_unlock;

	ret = enter(data, this_parent);
	switch (ret) {
	case D_WALK_CONTINUE:
		break;
	case D_WALK_QUIT:
	case D_WALK_SKIP:
		goto out_unlock;
	case D_WALK_NORETRY:
		retry = false;
		break;
	}
repeat:
	dentry = __dc_d_first_child(this_parent);
resume:
	for (; dentry; dentry = __dc_next_sib(dentry)) {
		if (unlikely(dentry->d_flags & DCACHE_DENTRY_CURSOR))
			continue;

		spin_lock_nested(&dentry->d_lock, DENTRY_D_LOCK_NESTED);

		ret = enter(data, dentry);
		switch (ret) {
		case D_WALK_CONTINUE:
			break;
		case D_WALK_QUIT:
			spin_unlock(&dentry->d_lock);
			goto out_unlock;
		case D_WALK_NORETRY:
			retry = false;
			break;
		case D_WALK_SKIP:
			spin_unlock(&dentry->d_lock);
			continue;
		}

		if (!hlist_empty(&dentry->d_children)) {
			spin_unlock(&this_parent->d_lock);
			spin_release(&dentry->d_lock.dep_map, _RET_IP_);
			this_parent = dentry;
			spin_acquire(&this_parent->d_lock.dep_map, 0, 1, _RET_IP_);
			goto repeat;
		}
		spin_unlock(&dentry->d_lock);
	}
	/*
	 * All done at this level ... ascend and resume the search.
	 */
ascend:
	if (this_parent != parent) {
		dentry = this_parent;
		this_parent = __dc_d_parent(dentry);

		rcu_read_lock();
		spin_unlock(&dentry->d_lock);
		spin_lock(&this_parent->d_lock);
		rcu_read_unlock();

		/* might go back up the wrong parent if we have had a rename. */
		if (need_seqretry(&rename_lock, seq))
			goto rename_retry;
		/* go into the first sibling still alive */
		for (dentry = __dc_next_sib(dentry); dentry;
		     dentry = __dc_next_sib(dentry)) {
			if (likely(!(dentry->d_flags & DCACHE_DENTRY_KILLED))) {
				goto resume;
			}
		}
		goto ascend;
	}
	if (need_seqretry(&rename_lock, seq))
		goto rename_retry;

out_unlock:
	spin_unlock(&this_parent->d_lock);
	done_seqretry(&rename_lock, seq);
	return;

rename_retry:
	spin_unlock(&this_parent->d_lock);
	__dc_bug_on(seq & 1);
	if (!retry)
		return;
	seq = 1;
	goto again;
}

struct check_mount {
	struct vfsmount *_Unchecked mnt;
	unsigned int mounted;
};

__unsafe static __always_inline struct check_mount *
__dc_check_mount_data(void *data)
{
	return data;
}

__unsafe static __always_inline bool
__dc_check_submount_mp(const struct check_mount *info, struct dentry *dentry)
{
	struct path path = { .mnt = info->mnt, .dentry = dentry };

	return __path_is_mountpoint(&path);
}

/* locks: mount_locked_reader && dentry->d_lock */
static enum d_walk_ret path_check_mount(void *data, struct dentry *dentry)
{
	struct check_mount *info = __dc_check_mount_data(data);

	if (likely(!__dc_d_mountpoint(dentry)))
		return D_WALK_CONTINUE;
	if (__dc_check_submount_mp(info, dentry)) {
		info->mounted = 1;
		return D_WALK_QUIT;
	}
	return D_WALK_CONTINUE;
}

__unsafe static __always_inline int
__dc_path_has_submounts(const struct path *parent)
{
	struct check_mount data = { .mnt = parent->mnt, .mounted = 0 };

	guard(mount_locked_reader)();
	d_walk(parent->dentry, &data, path_check_mount);
	return data.mounted;
}

/**
 * path_has_submounts - check for mounts over a dentry in the
 *                      current namespace.
 * @parent: path to check.
 *
 * Return true if the parent or its subdirectories contain
 * a mount point in the current namespace.
 */
int path_has_submounts(const struct path *parent)
{
	return __dc_path_has_submounts(parent);
}
EXPORT_SYMBOL(path_has_submounts);

/* odd while d_set_mounted() runs, d_invalidate() waits on it */
__unsafe static __cacheline_aligned_in_smp DEFINE_SEQLOCK(d_set_mounted_lock);

/*
 * Called by mount code to set a mountpoint and check if the mountpoint is
 * reachable (e.g. NFS can unhash a directory dentry and then the complete
 * subtree can become unreachable).
 *
 * Only one of d_invalidate() and d_set_mounted() must succeed.  For
 * this reason take rename_lock, d_set_mounted_lock and d_lock on dentry
 * and ancestors.  Likewise for dont_mount() which marks a dentry that
 * is being removed under d_lock.
 */
int d_set_mounted(struct dentry *dentry)
{
	struct dentry *p;
	int ret = -ENOENT;
	read_seqlock_excl(&rename_lock);
	write_seqlock(&d_set_mounted_lock);
	for (p = __dc_d_parent(dentry); !__dc_is_root(p); p = __dc_d_parent(p)) {
		/* Need exclusion wrt. d_invalidate() */
		spin_lock(&p->d_lock);
		if (unlikely(__dc_d_unhashed(p))) {
			spin_unlock(&p->d_lock);
			goto out;
		}
		spin_unlock(&p->d_lock);
	}
	spin_lock(&dentry->d_lock);
	if (!__dc_d_unlinked(dentry) && !__dc_cant_mount(dentry)) {
		ret = -EBUSY;
		if (!__dc_d_mountpoint(dentry)) {
			dentry->d_flags |= DCACHE_MOUNTED;
			ret = 0;
		}
	}
	spin_unlock(&dentry->d_lock);
out:
	write_sequnlock(&d_set_mounted_lock);
	read_sequnlock_excl(&rename_lock);
	return ret;
}

/*
 * Search the dentry child list of the specified parent,
 * and move any unused dentries to the end of the unused
 * list for prune_dcache(). We descend to the next level
 * whenever the d_children list is non-empty and continue
 * searching.
 *
 * It returns zero iff there are no unused children,
 * otherwise  it returns the number of children moved to
 * the end of the unused list. This may not be the total
 * number of unused children, because select_parent can
 * drop the lock and return early due to latency
 * constraints.
 */

struct select_data {
	struct dentry *_Unchecked start;
#ifdef __SAFE_C__
	long found;
	struct dentry *_Unchecked __safec_nullable victim;
#else
	union {
		long found;
		struct dentry *victim;
	};
#endif
	struct list_head dispose;
};

__unsafe static __always_inline struct select_data *
__dc_select_data(void *_data)
{
	return _data;
}

static __always_inline bool
__dc_select_is_start(const struct select_data *data, const struct dentry *dentry)
{
	return data->start == dentry;
}

static __always_inline void
__dc_select_set_victim(struct select_data *data,
		       struct dentry *__safec_nullable victim)
{
	data->victim = victim;
}

static __always_inline struct dentry *__safec_nullable
__dc_select_victim(const struct select_data *data)
{
	__unsafe { return data->victim; }
}

__unsafe static __always_inline void
__dc_select_init(struct select_data *data, struct dentry *parent)
{
	*data = (struct select_data){ .start = parent };
	INIT_LIST_HEAD(&data->dispose);
}

static enum d_walk_ret select_collect(void *_data, struct dentry *dentry)
{
	struct select_data *data = __dc_select_data(_data);
	enum d_walk_ret ret = D_WALK_CONTINUE;

	if (__dc_select_is_start(data, dentry))
		goto out;

	if (lockref_is_dead_or_zero(&dentry->d_lockref)) {
		__move_to_shrink_list(dentry, &data->dispose);
		data->found++;
	}
	/*
	 * We can return to the caller if we have found some (this
	 * ensures forward progress). We'll be coming back to find
	 * the rest.
	 */
	if (!list_empty(&data->dispose))
		ret = need_resched() ? D_WALK_QUIT : D_WALK_NORETRY;
out:
	return ret;
}

static enum d_walk_ret select_collect_umount(void *_data, struct dentry *dentry)
{
	if (dentry->d_flags & DCACHE_PERSISTENT) {
		dentry->d_flags &= ~DCACHE_PERSISTENT;
		dentry->d_lockref.count--;
	}
	return select_collect(_data, dentry);
}

static enum d_walk_ret select_collect2(void *_data, struct dentry *dentry)
{
	struct select_data *data = __dc_select_data(_data);
	enum d_walk_ret ret = D_WALK_CONTINUE;

	if (__dc_select_is_start(data, dentry))
		goto out;

	if (lockref_is_dead_or_zero(&dentry->d_lockref)) {
		if (!__move_to_shrink_list(dentry, &data->dispose)) {
			/*
			 * We need an enter RCU read-side critical area that
			 * would extend past the return from d_walk() and
			 * we are in the scope of ->d_lock that will terminate
			 * before that, so we use rcu_read_lock() to bridge
			 * over to the scope of ->d_lock in d_walk() caller.
			 * The scope of rcu_read_lock() spans from here to
			 * paired rcu_read_unlock() in shrink_dcache_tree().
			 */
			rcu_read_lock();
			__dc_select_set_victim(data, dentry);
			return D_WALK_QUIT;
		}
	}
	/*
	 * We can return to the caller if we have found some (this
	 * ensures forward progress). We'll be coming back to find
	 * the rest.
	 */
	if (!list_empty(&data->dispose))
		ret = need_resched() ? D_WALK_QUIT : D_WALK_NORETRY;
out:
	return ret;
}

/**
 * shrink_dcache_tree - prune dcache
 * @parent: parent of entries to prune
 * @for_umount: true if we want to unpin the persistent ones
 *
 * Prune the dcache to remove unused children of the parent dentry.
 */
__unsafe static __always_inline void
__dc_shrink_walk(struct dentry *parent, struct select_data *data,
		 bool for_umount)
{
	d_walk(parent, data,
	       for_umount ? select_collect_umount : select_collect);
}

__unsafe static __always_inline void
__dc_shrink_walk2(struct dentry *parent, struct select_data *data)
{
	d_walk(parent, data, select_collect2);
}

static void shrink_dcache_tree(struct dentry *parent, bool for_umount)
{
	for (;;) {
		struct completion_list wait;
		bool need_wait = false;
		struct select_data data;
		struct dentry *__safec_nullable v;

		__dc_select_init(&data, parent);
		__dc_shrink_walk(parent, &data, for_umount);

		if (!list_empty(&data.dispose)) {
			shrink_dentry_list(&data.dispose);
			continue;
		}

		cond_resched();
		if (!data.found)
			break;
		__dc_select_set_victim(&data, NULL);
		__dc_shrink_walk2(parent, &data);
		v = __dc_select_victim(&data);
		if (v) {
			/*
			 * select_collect2() has picked a dentry that was
			 * either dying or on a shrink list and arranged
			 * for it to be returned to us.  We are still in
			 * the RCU read-side critical area started there
			 * (rcu_read_lock() scope opened in select_collect2()),
			 * so dentry couldn't have been freed yet, but its
			 * state might've changed since we dropped ->d_lock
			 * on the way out.  Switch over to ->d_lock scope
			 * and recheck the dentry state.
			 */
			spin_lock(&v->d_lock);
			rcu_read_unlock();

			if (unlikely(lockref_is_dead(&v->d_lockref))) {
				// It's doomed; if it isn't dead yet, notify us
				// once it becomes invisible to d_walk().
				need_wait = d_add_waiter(v, &wait);
				spin_unlock(&v->d_lock);
			} else {
				shrink_kill(v);
			}
		}
		shrink_dentry_list(&data.dispose);
		if (unlikely(need_wait))
			wait_for_completion(&wait.completion);
	}
}

void shrink_dcache_parent(struct dentry *parent)
{
	shrink_dcache_tree(parent, false);
}
EXPORT_SYMBOL(shrink_dcache_parent);

__unsafe static __always_inline bool
__dc_umount_is_root(const void *_data, const struct dentry *dentry)
{
	return dentry == _data;
}

__unsafe static __always_inline void
__dc_warn_umount_busy(const struct dentry *dentry)
{
	WARN(1, "BUG: Dentry %p{i=%llx,n=%pd} still in use (%d) [unmount of %s %s]\n",
	     dentry,
	     dentry->d_inode ? dentry->d_inode->i_ino : (u64)0,
	     dentry,
	     dentry->d_lockref.count,
	     dentry->d_sb->s_type->name,
	     __unsafe_forge_null_terminated(const char *, dentry->d_sb->s_id));
}

static enum d_walk_ret umount_check(void *_data, struct dentry *dentry)
{
	/* it has busy descendents; complain about those instead */
	if (!hlist_empty(&dentry->d_children))
		return D_WALK_CONTINUE;

	/* root with refcount 1 is fine */
	if (__dc_umount_is_root(_data, dentry) && dentry->d_lockref.count == 1)
		return D_WALK_CONTINUE;

	__dc_warn_umount_busy(dentry);
	return D_WALK_CONTINUE;
}

__unsafe static __always_inline void
__dc_walk_umount_check(struct dentry *dentry)
{
	d_walk(dentry, dentry, umount_check);
}

static void do_one_tree(struct dentry *dentry)
{
	shrink_dcache_tree(dentry, true);
	__dc_walk_umount_check(dentry);
	spin_lock(&dentry->d_lock);
	__d_drop(dentry);
	/*
	 * A busy root survives the dput() below so don't leave it on ->s_roots.
	 * An idle one stays until dentry_unlist() so that umount can wait for
	 * a racing eviction, see lock_for_kill().
	 */
	if (unlikely(dentry->d_lockref.count > 1 &&
		     !hlist_unhashed(&dentry->d_sib)))
		unlink_secondary_root(dentry);
	spin_unlock(&dentry->d_lock);
	dput(dentry);
}

__unsafe static __always_inline struct dentry *__safec_nullable
__dc_sb_take_root(struct super_block *sb)
{
	struct dentry *dentry = sb->s_root;

	sb->s_root = NULL;
	return dentry;
}

__unsafe static __always_inline struct dentry *__safec_nullable
__dc_sb_first_root(struct super_block *sb)
{
	return hlist_entry_safe(sb->s_roots.first, struct dentry, d_sib);
}

/*
 * destroy the dentries attached to a superblock on unmounting
 */
void shrink_dcache_for_umount(struct super_block *sb)
{
	struct dentry *__safec_nullable dentry;

	rwsem_assert_held_write(&sb->s_umount);

	dentry = __dc_sb_take_root(sb);
	if (dentry)
		do_one_tree(dentry);

	for (;;) {
		spin_lock(&sb->s_roots_lock);
		dentry = __dc_sb_first_root(sb);
		if (!dentry) {
			spin_unlock(&sb->s_roots_lock);
			break;
		}
		rcu_read_lock();
		spin_unlock(&sb->s_roots_lock);
		spin_lock(&dentry->d_lock);
		rcu_read_unlock();
		if (unlikely(lockref_is_dead(&dentry->d_lockref))) {
			struct completion_list wait;
			bool need_wait = d_add_waiter(dentry, &wait);

			spin_unlock(&dentry->d_lock);
			if (need_wait)
				wait_for_completion(&wait.completion);
		} else {
			__dc_dget_dlock(dentry);
			spin_unlock(&dentry->d_lock);
			do_one_tree(dentry);
		}
	}
}

struct submount_search {
	struct dentry *_Unchecked __safec_nullable victim;
};

__unsafe static __always_inline void
__dc_submount_set(void *_data, struct dentry *dentry)
{
	struct submount_search *__single s = _data;

	s->victim = dget_dlock(dentry);
}

static __always_inline struct dentry *__safec_nullable
__dc_submount_victim(const struct submount_search *s)
{
	__unsafe { return s->victim; }
}

static enum d_walk_ret find_submount(void *_data, struct dentry *dentry)
{
	if (__dc_d_mountpoint(dentry)) {
		__dc_submount_set(_data, dentry);
		return D_WALK_QUIT;
	}
	return D_WALK_CONTINUE;
}

__unsafe static __always_inline void
__dc_walk_find_submount(struct dentry *dentry, struct submount_search *search)
{
	d_walk(dentry, search, find_submount);
}

/**
 * d_invalidate - detach submounts, prune dcache, and drop
 * @dentry: dentry to invalidate (aka detach, prune and drop)
 */
void d_invalidate(struct dentry *dentry)
{
	bool had_submounts = false;
	unsigned seq;
	spin_lock(&dentry->d_lock);
	if (__dc_d_unhashed(dentry)) {
		spin_unlock(&dentry->d_lock);
		return;
	}
	__d_drop(dentry);
	spin_unlock(&dentry->d_lock);

	/* Negative dentries can be dropped without further checks */
	if (!__dc_d_inode(dentry))
		return;

	/* wait for a d_set_mounted() that saw us hashed to set its flag */
	do {
		seq = read_seqbegin(&d_set_mounted_lock);
	} while (read_seqretry(&d_set_mounted_lock, seq));

	shrink_dcache_parent(dentry);
	for (;;) {
		struct submount_search search = {};
		struct dentry *__safec_nullable victim;

		__dc_walk_find_submount(dentry, &search);
		victim = __dc_submount_victim(&search);
		if (!victim) {
			if (had_submounts)
				shrink_dcache_parent(dentry);
			return;
		}
		had_submounts = true;
		detach_mounts(victim);
		dput(victim);
	}
}
EXPORT_SYMBOL(d_invalidate);

/**
 * __d_alloc - allocate a dcache entry
 * @sb: filesystem it will belong to
 * @name: qstr of the name
 *
 * Allocates a dentry. It returns %NULL if there is insufficient memory
 * available. On a success the dentry is returned. The name passed in is
 * copied and the copy passed in may be reused after this call.
 */
 
__unsafe static __always_inline const struct dentry_operations *__safec_nullable
__dc_init_d_op(struct dentry *dentry)
{
	dentry->d_op = dentry->d_sb->__s_d_op;
	return dentry->d_op;
}

__unsafe static __always_inline void
__dc_free_ext_name(struct external_name *p)
{
	kfree(p);
}

__unsafe static __always_inline void __dc_nr_dentry_inc(void)
{
	this_cpu_inc(nr_dentry);
}

#ifdef __SAFE_C__
static struct dentry *__safec_nullable __d_alloc(struct super_block *sb,
						 const struct qstr *__safec_nullable name)
{
	const struct dentry_operations *__safec_nullable op;
	struct dentry *__safec_nullable __single dentry;
	int err;

	dentry = __dc_alloc_slab_dentry(sb);
	if (!dentry)
		return NULL;

	/*
	 * We guarantee that the inline name is always NUL-terminated.
	 * This way the memcpy() done by the name switching in rename
	 * will still always have a NUL at the end, even if we might
	 * be overwriting an internal NUL character
	 */
	dentry->d_shortname.string[DNAME_INLINE_LEN-1] = 0;

	/* Racy __d_lookup_rcu() walk may read past the NUL; harmless */
	kmsan_unpoison_memory(dentry->d_shortname.string, DNAME_INLINE_LEN);

	if (unlikely(!name)) {
		__dc_init_inline_dname(dentry, &slash_name);
	} else if (name->len > DNAME_INLINE_LEN - 1) {
		if (!__dc_init_ext_dname(dentry, name)) {
			__dc_free_slab_dentry(dentry);
			return NULL;
		}
	} else {
		__dc_init_inline_dname(dentry, name);
	}

	dentry->d_flags = 0;
	lockref_init(&dentry->d_lockref);
	seqcount_spinlock_init(&dentry->d_seq, &dentry->d_lock);
	__unsafe {
		dentry->d_inode = 0;
		dentry->d_fsdata = 0;
		dentry->waiters = 0;
	}
	dentry->d_parent = dentry;
	dentry->d_sb = sb;
	dentry->d_flags = sb->s_d_flags;
	INIT_HLIST_BL_NODE(&dentry->d_hash);
	INIT_LIST_HEAD(&dentry->d_lru);
	INIT_HLIST_HEAD(&dentry->d_children);
	INIT_HLIST_NODE(&dentry->d_sib);

#if !defined(__SAFE_C__) || defined(CONFIG_LOCKDEP)
	lockdep_init_map(&dentry->dep_map, "DCACHE_PAR_LOOKUP",
			 &sb->s_type->d_lookup_key, 0);
#endif

	op = __dc_init_d_op(dentry);
	if (op && op->d_init) {
		err = op->d_init(dentry);
		if (err) {
			if (dname_external(dentry))
				__dc_free_ext_name(external_name(dentry));
			__dc_free_slab_dentry(dentry);
			return NULL;
		}
	}

	__dc_nr_dentry_inc();

	return dentry;
}
#else
static struct dentry *__d_alloc(struct super_block *sb, const struct qstr *name)
{
	struct dentry *dentry;
	char *dname;
	int err;

	dentry = kmem_cache_alloc_lru(dentry_cache, &sb->s_dentry_lru,
				      GFP_KERNEL);
	if (!dentry)
		return NULL;

	/*
	 * We guarantee that the inline name is always NUL-terminated.
	 * This way the memcpy() done by the name switching in rename
	 * will still always have a NUL at the end, even if we might
	 * be overwriting an internal NUL character
	 */
	dentry->d_shortname.string[DNAME_INLINE_LEN-1] = 0;

	/* Racy __d_lookup_rcu() walk may read past the NUL; harmless */
	kmsan_unpoison_memory(dentry->d_shortname.string, DNAME_INLINE_LEN);

	if (unlikely(!name)) {
		name = &slash_name;
		dname = dentry->d_shortname.string;
	} else if (name->len > DNAME_INLINE_LEN-1) {
		struct external_name *p;

		p = kmalloc_flex(*p, name, name->len + 1,
				 GFP_KERNEL_ACCOUNT | __GFP_RECLAIMABLE);
		if (!p) {
			kmem_cache_free(dentry_cache, dentry); 
			return NULL;
		}
		atomic_set(&p->count, 1);
		dname = p->name;
	} else  {
		dname = dentry->d_shortname.string;
	}	

	dentry->__d_name.len = name->len;
	dentry->__d_name.hash = name->hash;
	memcpy(dname, name->name, name->len);
	dname[name->len] = 0;

	/* Make sure we always see the terminating NUL character */
	smp_store_release(&dentry->__d_name.name, dname); /* ^^^ */

	dentry->d_flags = 0;
	lockref_init(&dentry->d_lockref);
	seqcount_spinlock_init(&dentry->d_seq, &dentry->d_lock);
	dentry->d_inode = NULL;
	dentry->d_parent = dentry;
	dentry->d_sb = sb;
	dentry->d_op = sb->__s_d_op;
	dentry->d_flags = sb->s_d_flags;
	dentry->d_fsdata = NULL;
	INIT_HLIST_BL_NODE(&dentry->d_hash);
	INIT_LIST_HEAD(&dentry->d_lru);
	INIT_HLIST_HEAD(&dentry->d_children);
	dentry->waiters = NULL;
	INIT_HLIST_NODE(&dentry->d_sib);

	lockdep_init_map(&dentry->dep_map, "DCACHE_PAR_LOOKUP",
			 &sb->s_type->d_lookup_key, 0);

	if (dentry->d_op && dentry->d_op->d_init) {
		err = dentry->d_op->d_init(dentry);
		if (err) {
			if (dname_external(dentry))
				kfree(external_name(dentry));
			kmem_cache_free(dentry_cache, dentry);
			return NULL;
		}
	}

	this_cpu_inc(nr_dentry);

	return dentry;
}
#endif

/**
 * d_alloc - allocate a dcache entry
 * @parent: parent of entry to allocate
 * @name: qstr of the name
 *
 * Allocates a dentry. It returns %NULL if there is insufficient memory
 * available. On a success the dentry is returned. The name passed in is
 * copied and the copy passed in may be reused after this call.
 */
__unsafe static __always_inline struct dentry *__safec_nullable
__dc_d_alloc_child(struct dentry *parent, const struct qstr *name)
{
	struct dentry *__safec_nullable dentry = __d_alloc(__dc_d_sb(parent), name);

	if (!dentry)
		return 0;
	spin_lock(&parent->d_lock);
	__dc_add_child(parent, dentry);
	spin_unlock(&parent->d_lock);
	return dentry;
}

struct dentry *d_alloc(struct dentry * parent, const struct qstr *name)
{
#ifdef __SAFE_C__
	struct dentry *__safec_nullable dentry = __dc_d_alloc_child(parent, name);

	if (!dentry) {
		__unsafe { return NULL; }
	}
	return dentry;
#else
	struct dentry *dentry = __d_alloc(parent->d_sb, name);
	if (!dentry)
		return NULL;
	spin_lock(&parent->d_lock);
	/*
	 * don't need child lock because it is not subject
	 * to concurrency here
	 */
	__dc_add_child(parent, dentry);
	spin_unlock(&parent->d_lock);

	return dentry;
#endif
}
EXPORT_SYMBOL(d_alloc);

/**
 * d_duplicate - duplicate a dentry for combined atomic operation
 * @dentry: the dentry to duplicate
 *
 * Some rename operations need to be combined with another operation
 * inside the filesystem:
 *
 * 1. A cluster filesystem when renaming to an in-use file might need to
 *    first "silly-rename" that target out of the way before the main rename
 * 2. A filesystem that supports whiteout might want to create a whiteout
 *    in place of the file being moved.
 *
 * For this they need two dentries which temporarily have the same name,
 * before one is renamed.  d_duplicate() provides for this.  Given a
 * positive hashed dentry, it creates a second in-lookup dentry.
 * Because the original dentry exists, no other thread will try to
 * create an in-lookup dentry, so there can be no race in this create.
 *
 * The caller should d_move() the original to a new name, often via a
 * rename request, and should call d_lookup_done() on the newly created
 * dentry.  If the new is instantiated then the old MUST either be moved
 * or dropped.
 *
 * Parent must be locked.
 *
 * Returns: an in-lookup dentry, or -ENOMEM.
 */
__unsafe static __always_inline struct dentry *
__dc_d_duplicate_impl(struct dentry *dentry)
{
	unsigned int hash = __ksc_d_name(dentry)->hash;
	struct dentry *parent = __dc_d_parent(dentry);
	struct dentry *__safec_nullable new = __d_alloc(__dc_d_sb(parent),
							__ksc_d_name(dentry));

	if (unlikely(!new))
		return __dc_dentry_err(-ENOMEM);
	new->d_flags |= DCACHE_PAR_LOOKUP;
	lock_map_acquire_try(&new->dep_map);
	spin_lock(&parent->d_lock);
	__dc_add_child(parent, new);
	if (parent->d_flags & DCACHE_DISCONNECTED)
		new->d_flags |= DCACHE_DISCONNECTED;
	spin_unlock(&parent->d_lock);

	__dc_in_lookup_add(parent, hash, new);
	return new;
}

struct dentry *d_duplicate(struct dentry *dentry)
{
#ifdef __SAFE_C__
	return __dc_d_duplicate_impl(dentry);
#else
	unsigned int hash = dentry->d_name.hash;
	struct dentry *parent = dentry->d_parent;
	struct dentry *new = __d_alloc(parent->d_sb, &dentry->d_name);

	if (unlikely(!new))
		return ERR_PTR(-ENOMEM);

	new->d_flags |= DCACHE_PAR_LOOKUP;
	lock_map_acquire_try(&new->dep_map);
	spin_lock(&parent->d_lock);
	__dc_add_child(parent, new);
	if (parent->d_flags & DCACHE_DISCONNECTED)
		new->d_flags |= DCACHE_DISCONNECTED;
	spin_unlock(&parent->d_lock);

	__dc_in_lookup_add(parent, hash, new);
	return new;
#endif
}
EXPORT_SYMBOL(d_duplicate);

struct dentry *d_alloc_anon(struct super_block *sb)
{
	__unsafe { return __d_alloc(sb, NULL); }
}
EXPORT_SYMBOL(d_alloc_anon);

__unsafe static __always_inline struct dentry *
__dc_d_alloc_cursor_impl(struct dentry *parent)
{
	struct dentry *dentry = d_alloc_anon(__dc_d_sb(parent));
	if (dentry) {
		dentry->d_flags |= DCACHE_DENTRY_CURSOR | DCACHE_NORCU;
		dentry->d_parent = __dc_dget(parent);
	}
	return dentry;
}

struct dentry *d_alloc_cursor(struct dentry * parent)
{
	return __dc_d_alloc_cursor_impl(parent);
}

/**
 * d_alloc_pseudo - allocate a dentry (for lookup-less filesystems)
 * @sb: the superblock
 * @name: qstr of the name
 *
 * For a filesystem that just pins its dentries in memory and never
 * performs lookups at all, return an unhashed IS_ROOT dentry.
 * This is used for pipes, sockets et.al. - the stuff that should
 * never be anyone's children or parents.  Unlike all other
 * dentries, these will not have RCU delay between dropping the
 * last reference and freeing them.
 *
 * The only user is alloc_file_pseudo() and that's what should
 * be considered a public interface.  Don't use directly.
 */
struct dentry *d_alloc_pseudo(struct super_block *sb, const struct qstr *name)
{
	static const struct dentry_operations anon_ops = {
		.d_dname = simple_dname
	};
#ifdef __SAFE_C__
	struct dentry *__safec_nullable dentry = __d_alloc(sb, name);
	if (likely(dentry)) {
		dentry->d_flags |= DCACHE_NORCU;
		/* d_op_flags(&anon_ops) is 0 */
		if (!dentry->d_op)
			dentry->d_op = &anon_ops;
	}
	__unsafe { return dentry; }
#else
	struct dentry *dentry = __d_alloc(sb, name);
	if (likely(dentry)) {
		dentry->d_flags |= DCACHE_NORCU;
		/* d_op_flags(&anon_ops) is 0 */
		if (!dentry->d_op)
			dentry->d_op = &anon_ops;
	}
	return dentry;
#endif
}

struct dentry *d_alloc_name(struct dentry *parent, const char *name)
{
	struct qstr q;

	__dc_init_qstr(&q, parent, name);
	return d_alloc(parent, &q);
}
EXPORT_SYMBOL(d_alloc_name);

#define DCACHE_OP_FLAGS \
	(DCACHE_OP_HASH | DCACHE_OP_COMPARE | DCACHE_OP_REVALIDATE | \
	 DCACHE_OP_WEAK_REVALIDATE | DCACHE_OP_DELETE | DCACHE_OP_PRUNE | \
	 DCACHE_OP_REAL)

static unsigned int d_op_flags(const struct dentry_operations *__safec_nullable op)
{
	unsigned int flags = 0;
	if (op) {
		if (op->d_hash)
			flags |= DCACHE_OP_HASH;
		if (op->d_compare)
			flags |= DCACHE_OP_COMPARE;
		if (op->d_revalidate)
			flags |= DCACHE_OP_REVALIDATE;
		if (op->d_weak_revalidate)
			flags |= DCACHE_OP_WEAK_REVALIDATE;
		if (op->d_delete)
			flags |= DCACHE_OP_DELETE;
		if (op->d_prune)
			flags |= DCACHE_OP_PRUNE;
		if (op->d_real)
			flags |= DCACHE_OP_REAL;
	}
	return flags;
}

static void d_set_d_op(struct dentry *dentry, const struct dentry_operations *op)
{
	unsigned int flags = d_op_flags(op);
	WARN_ON_ONCE(dentry->d_op);
	WARN_ON_ONCE(dentry->d_flags & DCACHE_OP_FLAGS);
	dentry->d_op = op;
	if (flags)
		dentry->d_flags |= flags;
}

void set_default_d_op(struct super_block *s, const struct dentry_operations *__safec_nullable ops)
{
	unsigned int flags = d_op_flags(ops);
	__dc_set_sb_d_op(s, ops);
	s->s_d_flags = (s->s_d_flags & ~DCACHE_OP_FLAGS) | flags;
}
EXPORT_SYMBOL(set_default_d_op);

static unsigned d_flags_for_inode(struct inode *inode)
{
	unsigned add_flags = DCACHE_REGULAR_TYPE;

	if (!inode)
		return DCACHE_MISS_TYPE;

	if (S_ISDIR(inode->i_mode)) {
		add_flags = DCACHE_DIRECTORY_TYPE;
		if (unlikely(!(inode->i_opflags & IOP_LOOKUP))) {
			if (unlikely(!__dc_inode_has_lookup(inode)))
				add_flags = DCACHE_AUTODIR_TYPE;
			else
				inode->i_opflags |= IOP_LOOKUP;
		}
		goto type_determined;
	}

	if (unlikely(!(inode->i_opflags & IOP_NOFOLLOW))) {
		if (unlikely(__dc_inode_has_get_link(inode))) {
			add_flags = DCACHE_SYMLINK_TYPE;
			goto type_determined;
		}
		inode->i_opflags |= IOP_NOFOLLOW;
	}

	if (unlikely(!S_ISREG(inode->i_mode)))
		add_flags = DCACHE_SPECIAL_TYPE;

type_determined:
	if (unlikely(IS_AUTOMOUNT(inode)))
		add_flags |= DCACHE_NEED_AUTOMOUNT;
	return add_flags;
}

static void __d_instantiate(struct dentry *dentry, struct inode *inode)
{
	unsigned add_flags = d_flags_for_inode(inode);
	WARN_ON(__dc_d_in_lookup(dentry));

	/*
	 * The negative counter only tracks dentries on the LRU. Don't dec if
	 * d_lru is on another list.
	 */
	if ((dentry->d_flags &
	     (DCACHE_LRU_LIST|DCACHE_SHRINK_LIST)) == DCACHE_LRU_LIST)
		__dc_nr_neg_dec();
	__unsafe { hlist_add_head(&dentry->d_alias, &inode->i_dentry); }
	raw_write_seqcount_begin(&dentry->d_seq);
	__d_set_inode_and_type(dentry, inode, add_flags);
	__dc_raw_write_seqcount_end(&dentry->d_seq);
	fsnotify_update_flags(dentry);
}

/**
 * d_instantiate - fill in inode information for a dentry
 * @entry: dentry to complete
 * @inode: inode to attach to this dentry
 *
 * Fill in inode information in the entry.
 *
 * This turns negative dentries into productive full members
 * of society.
 *
 * NOTE! This assumes that the inode count has been incremented
 * (or otherwise set) by the caller to indicate that it is now
 * in use by the dcache.
 */
void d_instantiate(struct dentry *entry, struct inode *__safec_nullable inode)
{
	__dc_bug_on(__dc_d_really_is_positive(entry));
	if (inode) {
		security_d_instantiate(entry, inode);
		spin_lock(&inode->i_lock);
		spin_lock(&entry->d_lock);
		__d_instantiate(entry, inode);
		spin_unlock(&entry->d_lock);
		spin_unlock(&inode->i_lock);
	}
}
EXPORT_SYMBOL(d_instantiate);

/*
 * This should be equivalent to d_instantiate() + unlock_new_inode(),
 * with lockdep-related part of unlock_new_inode() done before
 * anything else.  Use that instead of open-coding d_instantiate()/
 * unlock_new_inode() combinations.
 */
void d_instantiate_new(struct dentry *entry, struct inode *inode)
{
	__dc_bug_on(__dc_d_really_is_positive(entry));
	__dc_bug_on(!inode);
	lockdep_annotate_inode_mutex_key(inode);
	security_d_instantiate(entry, inode);
	spin_lock(&inode->i_lock);
	spin_lock(&entry->d_lock);
	__d_instantiate(entry, inode);
	spin_unlock(&entry->d_lock);
	WARN_ON(!(__dc_inode_state_read(inode) & I_NEW));
	/*
	 * Paired with igrab_from_hash()
	 */
	smp_wmb();
	__dc_inode_state_clear(inode, I_NEW | I_CREATING);
	__dc_inode_wake_new(inode);
	spin_unlock(&inode->i_lock);
}
EXPORT_SYMBOL(d_instantiate_new);

__unsafe static __always_inline struct dentry *__safec_nullable
__dc_d_make_root_impl(struct inode *__safec_nullable root_inode)
{
	struct dentry *__safec_nullable res = NULL;

	if (root_inode) {
		res = d_alloc_anon(__dc_inode_sb(root_inode));
		if (res)
			d_instantiate(res, root_inode);
		else
			iput(root_inode);
	}
	return res;
}

struct dentry *d_make_root(struct inode *__safec_nullable root_inode)
{
	struct dentry *__safec_nullable res = __dc_d_make_root_impl(root_inode);

	if (!res) {
		__unsafe { return NULL; }
	}
	return res;
}
EXPORT_SYMBOL(d_make_root);

__unsafe static __always_inline struct dentry *__safec_nullable
__dc_d_obtain_new_and_attach(struct inode *inode, bool disconnected,
			     bool *consumed)
{
	struct super_block *sb = __dc_inode_sb(inode);
	struct dentry *__safec_nullable new = d_alloc_anon(sb);
	struct dentry *__safec_nullable res;

	*consumed = false;
	if (!new)
		return NULL;
	security_d_instantiate(new, inode);
	spin_lock(&inode->i_lock);
	res = __d_find_any_alias(inode);
	if (likely(!res)) {
		unsigned add_flags = d_flags_for_inode(inode);

		if (disconnected)
			add_flags |= DCACHE_DISCONNECTED;
		spin_lock(&new->d_lock);
		__d_set_inode_and_type(new, inode, add_flags);
		__dc_add_alias(new, inode);
		if (!disconnected) {
			spin_lock(&sb->s_roots_lock);
			__dc_add_sb_root(sb, new);
			spin_unlock(&sb->s_roots_lock);
		}
		spin_unlock(&new->d_lock);
		spin_unlock(&inode->i_lock);
		*consumed = true;
		return new;
	}
	spin_unlock(&inode->i_lock);
	dput(new);
	return res;
}

__unsafe static __always_inline struct dentry *
__dc_d_obtain_alias_impl(struct inode *inode, bool disconnected)
{
	struct inode *__safec_nullable put_inode = inode;
	struct dentry *__single res;

	if (!inode)
		return __dc_dentry_err(-ESTALE);
	if (IS_ERR(inode))
		return __dc_inode_err_cast(inode);

	res = d_find_any_alias(inode); /* existing alias? */
	if (res)
		goto out;

	{
		bool consumed = false;

		res = __dc_d_obtain_new_and_attach(inode, disconnected, &consumed);
		if (!res) {
			res = __dc_dentry_err(-ENOMEM);
			goto out;
		}
		if (consumed)
			put_inode = NULL;
	}

 out:
	if (put_inode)
		iput(put_inode);
	return res;
}

static struct dentry *__d_obtain_alias(struct inode *inode, bool disconnected)
{
#ifdef __SAFE_C__
	return __dc_d_obtain_alias_impl(inode, disconnected);
#else
	struct dentry *res;

	if (!inode)
		return ERR_PTR(-ESTALE);
	if (IS_ERR(inode))
		return ERR_CAST(inode);

	res = d_find_any_alias(inode); /* existing alias? */
	if (res)
		goto out;

	{
		bool consumed = false;

		res = __dc_d_obtain_new_and_attach(inode, disconnected, &consumed);
		if (!res) {
			res = ERR_PTR(-ENOMEM);
			goto out;
		}
		if (consumed)
			inode = NULL;
	}

 out:
	iput(inode);
	return res;
#endif
}

/**
 * d_obtain_alias - find or allocate a DISCONNECTED dentry for a given inode
 * @inode: inode to allocate the dentry for
 *
 * Obtain a dentry for an inode resulting from NFS filehandle conversion or
 * similar open by handle operations.  The returned dentry may be anonymous,
 * or may have a full name (if the inode was already in the cache).
 *
 * When called on a directory inode, we must ensure that the inode only ever
 * has one dentry.  If a dentry is found, that is returned instead of
 * allocating a new one.
 *
 * On successful return, the reference to the inode has been transferred
 * to the dentry.  In case of an error the reference on the inode is released.
 * To make it easier to use in export operations a %NULL or IS_ERR inode may
 * be passed in and the error will be propagated to the return value,
 * with a %NULL @inode replaced by ERR_PTR(-ESTALE).
 */
struct dentry *d_obtain_alias(struct inode *inode)
{
	return __d_obtain_alias(inode, true);
}
EXPORT_SYMBOL(d_obtain_alias);

/**
 * d_obtain_root - find or allocate a dentry for a given inode
 * @inode: inode to allocate the dentry for
 *
 * Obtain an IS_ROOT dentry for the root of a filesystem.
 *
 * We must ensure that directory inodes only ever have one dentry.  If a
 * dentry is found, that is returned instead of allocating a new one.
 *
 * On successful return, the reference to the inode has been transferred
 * to the dentry.  In case of an error the reference on the inode is
 * released.  A %NULL or IS_ERR inode may be passed in and will be the
 * error will be propagate to the return value, with a %NULL @inode
 * replaced by ERR_PTR(-ESTALE).
 */
struct dentry *d_obtain_root(struct inode *inode)
{
	return __d_obtain_alias(inode, false);
}
EXPORT_SYMBOL(d_obtain_root);

__unsafe static __always_inline struct dentry *
__dc_borrow_from(const struct dentry *first, struct dentry *ret)
{
	return ret;
}

/**
 * d_add_ci - lookup or allocate new dentry with case-exact name
 * @dentry: the negative dentry that was passed to the parent's lookup func
 * @inode:  the inode case-insensitive lookup has found
 * @name:   the case-exact name to be associated with the returned dentry
 *
 * This is to avoid filling the dcache with case-insensitive names to the
 * same inode, only the actual correct case is stored in the dcache for
 * case-insensitive filesystems.
 *
 * For a case-insensitive lookup match and if the case-exact dentry
 * already exists in the dcache, use it and return it.
 *
 * If no entry exists with the exact case name, allocate new dentry with
 * the exact case, and return the spliced entry.
 */
struct dentry *d_add_ci(struct dentry *dentry, struct inode *inode,
			struct qstr *name)
{
	struct dentry *parent = __dc_d_parent(dentry);
	struct dentry *found, *res;

	/*
	 * First check if a dentry matching the name already exists,
	 * if not go ahead and create it now.
	 */
	found = d_hash_and_lookup(parent, name);
	if (found) {
		iput(inode);
		return found;
	}
	if (__dc_d_in_lookup(dentry)) {
		found = d_alloc_parallel(parent, name);
		if (IS_ERR(found) || !__dc_d_in_lookup(found)) {
			iput(inode);
			return found;
		}
	} else {
		found = d_alloc(parent, name);
		if (!found) {
			iput(inode);
			return __dc_dentry_err(-ENOMEM);
		}
	}
	res = d_splice_alias(inode, found);
	if (res) {
		__dc_d_lookup_done(found);
		dput(found);
		return __dc_borrow_from(dentry, res);
	}
	return found;
}
EXPORT_SYMBOL(d_add_ci);

/**
 * d_same_name - compare dentry name with case-exact name
 * @dentry: the negative dentry that was passed to the parent's lookup func
 * @parent: parent dentry
 * @name:   the case-exact name to be associated with the returned dentry
 *
 * Return: true if names are same, or false
 */
bool d_same_name(const struct dentry *dentry, const struct dentry *parent,
		 const struct qstr *name)
{
	if (!__dc_has_d_compare(parent)) {
		if (__ksc_d_name(dentry)->len != name->len)
			return false;
		return __dc_dentry_cmp(dentry, name) == 0;
	}
	return __dc_call_d_compare(parent, dentry, name) == 0;
}
EXPORT_SYMBOL_GPL(d_same_name);

/*
 * This is __d_lookup_rcu() when the parent dentry has
 * DCACHE_OP_COMPARE, which makes things much nastier.
 */
__unsafe static noinline struct dentry *__safec_nullable
__d_lookup_rcu_op_compare(const struct dentry *parent,
			  const struct qstr *name,
			  unsigned *seqp)
{
	u64 hashlen = name->hash_len;
	struct hlist_bl_head *b = d_hash(hashlen);
	struct hlist_bl_node *node;
	struct dentry *dentry;

	int (*compare)(const struct dentry *, unsigned int, const char *,
		       const struct qstr *) =
		parent->d_op ? parent->d_op->d_compare : NULL;

	if (!compare)
		return NULL;

	hlist_bl_for_each_entry_rcu(dentry, node, b, d_hash) {
		int tlen;
		const char *tname;
		unsigned seq;

seqretry:
		seq = raw_seqcount_begin(&dentry->d_seq);
		if (dentry->d_parent != parent)
			continue;
		if (d_unhashed(dentry))
			continue;
		if (dentry->d_name.hash != hashlen_hash(hashlen))
			continue;
		tlen = dentry->d_name.len;
		tname = dentry->d_name.name;
		/* we want a consistent (name,len) pair */
		if (read_seqcount_retry(&dentry->d_seq, seq)) {
			cpu_relax();
			goto seqretry;
		}
		if (compare(dentry, tlen, tname, name) != 0)
			continue;
		*seqp = seq;
		return dentry;
	}
	return NULL;
}

__unsafe static __always_inline struct dentry *__safec_nullable
__dc_d_lookup_rcu_bucket(const struct dentry *parent, const struct qstr *name,
			 unsigned *seqp)
{
	u64 hashlen = name->hash_len;
	const unsigned char *str = name->name;
	struct hlist_bl_head *b = d_hash(hashlen);
	struct hlist_bl_node *node;
	struct dentry *dentry;

	hlist_bl_for_each_entry_rcu(dentry, node, b, d_hash) {
		unsigned seq;

		seq = raw_seqcount_begin(&dentry->d_seq);
		if (dentry->d_parent != parent)
			continue;
		if (dentry->d_name.hash_len != hashlen)
			continue;
		if (unlikely(dentry_cmp(dentry, str, hashlen_len(hashlen)) != 0))
			continue;
		if (unlikely(d_unhashed(dentry)))
			continue;
		*seqp = seq;
		return dentry;
	}
	return NULL;
}

/**
 * __d_lookup_rcu - search for a dentry (racy, store-free)
 * @parent: parent dentry
 * @name: qstr of name we wish to find
 * @seqp: returns d_seq value at the point where the dentry was found
 * Returns: dentry, or NULL
 *
 * __d_lookup_rcu is the dcache lookup function for rcu-walk name
 * resolution (store-free path walking) design described in
 * Documentation/filesystems/path-lookup.txt.
 *
 * This is not to be used outside core vfs.
 *
 * __d_lookup_rcu must only be used in rcu-walk mode, ie. with vfsmount lock
 * held, and rcu_read_lock held. The returned dentry must not be stored into
 * without taking d_lock and checking d_seq sequence count against @seq
 * returned here.
 *
 * Alternatively, __d_lookup_rcu may be called again to look up the child of
 * the returned dentry, so long as its parent's seqlock is checked after the
 * child is looked up. Thus, an interlocking stepping of sequence lock checks
 * is formed, giving integrity down the path walk.
 *
 * NOTE! The caller *has* to check the resulting dentry against the sequence
 * number we've returned before using any of the resulting dentry state!
 */
struct dentry *__d_lookup_rcu(const struct dentry *parent,
				const struct qstr *name,
				unsigned *seqp)
{
	/*
	 * The hash list is protected using RCU.
	 *
	 * Carefully use d_seq when comparing a candidate dentry, to avoid
	 * races with d_move().
	 *
	 * Note: There is significant duplication with __d_lookup_rcu which is
	 * required to prevent single threaded performance regressions
	 * especially on architectures where smp_rmb (in seqcounts) are costly.
	 */
	if (unlikely(parent->d_flags & DCACHE_OP_COMPARE)) {
		__unsafe { return __d_lookup_rcu_op_compare(parent, name, seqp); }
	}

	__unsafe { return __dc_d_lookup_rcu_bucket(parent, name, seqp); }
}

/**
 * d_lookup - search for a dentry
 * @parent: parent dentry
 * @name: qstr of name we wish to find
 * Returns: dentry, or NULL
 *
 * d_lookup searches the children of the parent dentry for the name in
 * question. If the dentry is found its reference count is incremented and the
 * dentry is returned. The caller must use dput to free the entry when it has
 * finished using it. %NULL is returned if the dentry does not exist.
 */
struct dentry *d_lookup(const struct dentry *parent, const struct qstr *name)
{
	struct dentry *dentry;
	unsigned seq;

	do {
		seq = read_seqbegin(&rename_lock);
		dentry = __d_lookup(parent, name);
		if (dentry)
			break;
	} while (read_seqretry(&rename_lock, seq));
	return dentry;
}
EXPORT_SYMBOL(d_lookup);

/**
 * __d_lookup - search for a dentry (racy)
 * @parent: parent dentry
 * @name: qstr of name we wish to find
 * Returns: dentry, or NULL
 *
 * __d_lookup is like d_lookup, however it may (rarely) return a
 * false-negative result due to unrelated rename activity.
 *
 * __d_lookup is slightly faster by avoiding rename_lock read seqlock,
 * however it must be used carefully, eg. with a following d_lookup in
 * the case of failure.
 *
 * __d_lookup callers must be commented.
 */
__unsafe static __always_inline struct dentry *__safec_nullable
__dc_d_lookup_bucket(const struct dentry *parent, const struct qstr *name)
{
	unsigned int hash = name->hash;
	struct hlist_bl_head *b = d_hash(hash);
	struct hlist_bl_node *node;
	struct dentry *found = NULL;
	struct dentry *dentry;

	rcu_read_lock();
	hlist_bl_for_each_entry_rcu(dentry, node, b, d_hash) {
		if (dentry->d_name.hash != hash)
			continue;

		spin_lock(&dentry->d_lock);
		if (dentry->d_parent != parent)
			goto next;
		if (d_unhashed(dentry))
			goto next;

		if (!d_same_name(dentry, parent, name))
			goto next;

		dentry->d_lockref.count++;
		found = dentry;
		spin_unlock(&dentry->d_lock);
		break;
next:
		spin_unlock(&dentry->d_lock);
	}
	rcu_read_unlock();

	return found;
}

struct dentry *__d_lookup(const struct dentry *parent, const struct qstr *name)
{
	struct dentry *__safec_nullable found = __dc_d_lookup_bucket(parent, name);

	__unsafe { return found; }
}

/**
 * d_hash_and_lookup - hash the qstr then search for a dentry
 * @dir: Directory to search in
 * @name: qstr of name we wish to find
 *
 * On lookup failure NULL is returned; on bad name - ERR_PTR(-error)
 */
struct dentry *d_hash_and_lookup(struct dentry *dir, struct qstr *name)
{
	int err = __dc_full_name_hash(dir, name);

	if (unlikely(err < 0))
		return __dc_dentry_err(err);
	return d_lookup(dir, name);
}

/*
 * When a file is deleted, we have two options:
 * - turn this dentry into a negative dentry
 * - unhash this dentry and free it.
 *
 * Usually, we want to just turn this into
 * a negative dentry, but if anybody else is
 * currently using the dentry or the inode
 * we can't do that and we fall back on removing
 * it from the hash queues and waiting for
 * it to be deleted later when it has no users
 */
 
/**
 * d_delete - delete a dentry
 * @dentry: The dentry to delete
 *
 * Turn the dentry into a negative dentry if possible, otherwise
 * remove it from the hash queues so it can be deleted later
 */
 
void d_delete(struct dentry * dentry)
{
	struct inode *inode = __dc_dentry_inode(dentry);

	spin_lock(&inode->i_lock);
	spin_lock(&dentry->d_lock);
	/*
	 * Are we the only user?
	 */
	if (dentry->d_lockref.count == 1) {
		if (dentry_negative_policy)
			__d_drop(dentry);
		dentry->d_flags &= ~DCACHE_CANT_MOUNT;
		dentry_unlink_inode(dentry);
	} else {
		__d_drop(dentry);
		inode = __dc_dentry_inode(dentry);
		spin_unlock(&dentry->d_lock);
		spin_unlock(&inode->i_lock);
	}
}
EXPORT_SYMBOL(d_delete);

static void __d_rehash(struct dentry *entry)
{
	__dc_hash_rehash(entry);
}

/**
 * d_rehash - add an entry back to the hash
 * @entry: dentry to add to the hash
 *
 * Adds a dentry to the hash according to its name.
 */
 
void d_rehash(struct dentry * entry)
{
	spin_lock(&entry->d_lock);
	__d_rehash(entry);
	spin_unlock(&entry->d_lock);
}
EXPORT_SYMBOL(d_rehash);

static inline unsigned start_dir_add(struct inode *dir)
{
	preempt_disable_nested();
	for (;;) {
		unsigned n;
		bool locked;

		__unsafe {
			n = READ_ONCE(dir->i_dir_seq);
			locked = !(n & 1) && try_cmpxchg(&dir->i_dir_seq, &n, n + 1);
		}
		if (locked)
			return n;
		cpu_relax();
	}
}

static inline void end_dir_add(struct inode *dir, unsigned int n)
{
	__unsafe { smp_store_release(&dir->i_dir_seq, n + 2); }
	preempt_enable_nested();
}

static void d_wait_lookup(struct dentry *dentry)
{
	if (likely(__dc_d_in_lookup(dentry))) {
		/*
		 * Tell lockdep we may wait for the lookup lock, after
		 * dropping ->d_lock.
		 */
		spin_release(&dentry->d_lock.dep_map, _THIS_IP_);
		might_lock(dentry);
		spin_acquire(&dentry->d_lock.dep_map, 0, 1, _THIS_IP_);

		dentry->d_flags |= DCACHE_LOOKUP_WAITERS;
		wait_var_event_spinlock(&dentry->d_flags,
					!__dc_d_in_lookup(dentry),
					&dentry->d_lock);
	}
}

/* What to do when __d_alloc_parallel finds a d_in_lookup dentry */
enum alloc_para {
	ALLOC_PARA_WAIT,
	ALLOC_PARA_FAIL,
};

__unsafe static __always_inline struct dentry *__safec_nullable
__dc_in_lookup_enter(struct dentry *parent, const struct qstr *name,
		     unsigned int hash, unsigned seq, struct dentry *new,
		     bool *seq_changed)
{
	struct hlist_bl_head *b = in_lookup_hash(parent, hash);
	struct hlist_bl_node *node;
	struct dentry *dentry;

	hlist_bl_lock(b);
	if (unlikely(READ_ONCE(d_inode(parent)->i_dir_seq) != seq)) {
		hlist_bl_unlock(b);
		*seq_changed = true;
		return NULL;
	}
	*seq_changed = false;
	hlist_bl_for_each_entry(dentry, node, b, d_in_lookup_hash) {
		if (dentry->d_name.hash != hash)
			continue;
		if (dentry->d_parent != parent)
			continue;
		if (!d_same_name(dentry, parent, name))
			continue;
		rcu_read_lock();
		hlist_bl_unlock(b);
		spin_lock(&dentry->d_lock);
		rcu_read_unlock();
		return dentry;
	}
	hlist_bl_add_head(&new->d_in_lookup_hash, b);
	hlist_bl_unlock(b);
	return NULL;
}

__unsafe static __always_inline struct dentry *__safec_nullable
__dc_d_alloc_parallel_new(struct dentry *parent, const struct qstr *name)
{
	struct dentry *__safec_nullable __single new = __d_alloc(__dc_d_sb(parent), name);

	if (unlikely(!new))
		return NULL;
	new->d_flags |= DCACHE_PAR_LOOKUP;
	spin_lock(&parent->d_lock);
	__dc_add_child(parent, new);
	if (parent->d_flags & DCACHE_DISCONNECTED)
		new->d_flags |= DCACHE_DISCONNECTED;
	spin_unlock(&parent->d_lock);
	return new;
}

__unsafe static inline
struct dentry *__d_alloc_parallel(struct dentry *parent,
				  const struct qstr *name,
				  enum alloc_para how)
{
	unsigned int hash = name->hash;
	struct dentry *__safec_nullable __single new = __dc_d_alloc_parallel_new(parent, name);
	struct dentry *dentry;
	unsigned seq, r_seq, d_seq;
	bool seq_changed;

	if (unlikely(!new))
		return __dc_dentry_err(-ENOMEM);

retry:
	__unsafe { seq = smp_load_acquire(&__dc_dentry_inode(parent)->i_dir_seq); }
	r_seq = read_seqbegin(&rename_lock);
	rcu_read_lock();
	dentry = __d_lookup_rcu(parent, name, &d_seq);
	if (unlikely(dentry)) {
		if (!lockref_get_not_dead(&dentry->d_lockref)) {
			rcu_read_unlock();
			goto retry;
		}
		rcu_read_unlock();
		if (read_seqcount_retry(&dentry->d_seq, d_seq)) {
			dput(dentry);
			goto retry;
		}
		dput(new);
		return dentry;
	}
	rcu_read_unlock();
	if (unlikely(read_seqretry(&rename_lock, r_seq)))
		goto retry;

	if (unlikely(seq & 1))
		goto retry;

	dentry = __dc_in_lookup_enter(parent, name, hash, seq, new, &seq_changed);
	if (seq_changed)
		goto retry;
	if (dentry) {
		/* now we can try to grab a reference */
		if (unlikely(lockref_is_dead(&dentry->d_lockref))) {
			spin_unlock(&dentry->d_lock);
			goto retry;
		}
		if (unlikely(how == ALLOC_PARA_FAIL)) {
			/* mustn't wait for concurrent lookup to complete */
			spin_unlock(&dentry->d_lock);
			dput(new);
			return __dc_dentry_err(-EWOULDBLOCK);
		}
		/*
		 * somebody is likely to be still doing lookup for it;
		 * pin it and wait for them to finish
		 */
		__dc_dget_dlock(dentry);
		d_wait_lookup(dentry);
		/*
		 * it's not in-lookup anymore; in principle we should repeat
		 * everything from dcache lookup, but it's likely to be what
		 * d_lookup() would've found anyway.  If it is, just return it;
		 * otherwise we really have to repeat the whole thing.
		 */
		if (unlikely(__ksc_d_name(dentry)->hash != hash))
			goto mismatch;
		if (unlikely(__dc_d_parent(dentry) != parent))
			goto mismatch;
		if (unlikely(__dc_d_unhashed(dentry)))
			goto mismatch;
		if (unlikely(!d_same_name(dentry, parent, name)))
			goto mismatch;
		/* OK, it *is* a hashed match; return it */
		spin_unlock(&dentry->d_lock);
		dput(new);
		return dentry;
	}
	lock_map_acquire_try(&new->dep_map);
	return new;
mismatch:
	spin_unlock(&dentry->d_lock);
	dput(dentry);
	goto retry;
}

/**
 * d_alloc_parallel() - allocate a new dentry and ensure uniqueness
 * @parent: dentry of the parent
 * @name:   name of the dentry within that parent.
 *
 * A new dentry is allocated and, providing it is unique, added to the
 * relevant index.
 * If an existing dentry is found with the same parent/name that is
 * not d_in_lookup(), then that is returned instead.
 * If the existing dentry is d_in_lookup(), d_alloc_parallel() waits for
 * that lookup to complete before returning the dentry and then ensures the
 * match is still valid.
 * Thus if the returned dentry is d_in_lookup() then the caller has
 * exclusive access until it completes the lookup.
 * If the returned dentry is not d_in_lookup() then a lookup has
 * already completed.
 *
 * The @name must already have ->hash set, as can be achieved
 * by e.g. try_lookup_noperm().
 *
 * Returns: the dentry, whether found or allocated, or an error %-ENOMEM.
 */
struct dentry *d_alloc_parallel(struct dentry *parent,
				const struct qstr *name)
{
	return __d_alloc_parallel(parent, name, ALLOC_PARA_WAIT);
}
EXPORT_SYMBOL(d_alloc_parallel);

/**
 * d_alloc_trylock() - find or allocate a new dentry
 * @parent: dentry of the parent
 * @name:   name of the dentry within that parent.
 *
 * A new dentry is allocated and, providing it is unique, added to the
 * relevant index.
 * If an existing dentry is found with the same parent/name that is
 * not d_in_lookup() then that is returned instead.
 * If the existing dentry is d_in_lookup(), d_alloc_trylock()
 * returns with error %-EWOULDBLOCK.
 * Thus if the returned dentry is d_in_lookup() then the caller has
 * exclusive access until it completes the lookup.
 * If the returned dentry is not d_in_lookup() then a lookup has
 * already completed.
 *
 * The @name need not already have ->hash set.
 *
 * Returns: the dentry, whether found or allocated, or an error
 *    %-ENOMEM, %-EWOULDBLOCK, %-EACCES (for a bad name) or
 *    anything returned by ->d_hash().
 */
struct dentry *d_alloc_trylock(struct dentry *parent,
			       struct qstr *name)
{
	struct dentry *__safec_nullable de = __dc_try_lookup_noperm(parent, name);

	if (de)
		return de;
	return __d_alloc_parallel(parent, name, ALLOC_PARA_FAIL);
}
EXPORT_SYMBOL(d_alloc_trylock);

/*
 * Move dentry from in-lookup state to busy-negative one.
 *
 * From now on d_in_lookup(dentry) will return false and dentry is gone from
 * in-lookup hash.
 *
 * Anyone who had been waiting on it in d_alloc_parallel() is free to
 * proceed after that.  Note that waking such waiters up is left to
 * the callers; PREEMPT_RT kernels can't have that wakeup done while
 * in write-side critical area for ->i_dir_seq, so it's done by calling
 * __d_wake_in_lookup_waiters() once it's safe to do so.
 *
 * Both __d_lookup_unhash() and __d_wake_in_lookup_waiters() should
 * be called within the same ->d_lock scope.  PAR_LOOKUP is cleared
 * here, while LOOKUP_WAITERS (set by somebody finding dentry in
 * the in-lookup hash and setting down to wait) is checked and cleared
 * in __d_wake_in_lookup_waiters().  Both are gone by the end of
 * ->d_lock scope.
 */
static void __d_lookup_unhash(struct dentry *dentry)
{
	__dc_in_lookup_unhash(dentry);
}

static inline void __d_wake_in_lookup_waiters(struct dentry *dentry)
{
	if (dentry->d_flags & DCACHE_LOOKUP_WAITERS) {
		wake_up_var_locked(&dentry->d_flags, &dentry->d_lock);
		dentry->d_flags &= ~DCACHE_LOOKUP_WAITERS;
	}
}

void __d_lookup_unhash_wake(struct dentry *dentry)
{
	spin_lock(&dentry->d_lock);
	__d_lookup_unhash(dentry);
	__d_wake_in_lookup_waiters(dentry);
	spin_unlock(&dentry->d_lock);
}
EXPORT_SYMBOL(__d_lookup_unhash_wake);

/* inode->i_lock held if inode is non-NULL */

static inline void __d_add(struct dentry *dentry, struct inode *__safec_nullable inode,
			   const struct dentry_operations *__safec_nullable ops)
{
	struct inode *dir = NULL;
	bool was_in_lookup = false;
	unsigned n = 0;
	spin_lock(&dentry->d_lock);
	if (unlikely(__dc_d_in_lookup(dentry))) {
		dir = __dc_dentry_inode(__dc_d_parent(dentry));
		was_in_lookup = true;
		n = start_dir_add(dir);
		__d_lookup_unhash(dentry);
	}
	if (unlikely(ops))
		d_set_d_op(dentry, ops);
	if (inode)
		__d_instantiate(dentry, inode);
	if (__dc_d_unhashed(dentry))
		__d_rehash(dentry);
	if (was_in_lookup) {
		end_dir_add(__dc_dentry_inode(__dc_d_parent(dentry)), n);
		__d_wake_in_lookup_waiters(dentry);
	}
	spin_unlock(&dentry->d_lock);
	if (inode)
		spin_unlock(&inode->i_lock);
}

/**
 * d_add - add dentry to hash queues
 * @entry: dentry to add
 * @inode: The inode to attach to this dentry
 *
 * This adds the entry to the hash queues and initializes @inode.
 * The entry was actually filled in earlier during d_alloc().
 */

void d_add(struct dentry *entry, struct inode *__safec_nullable inode)
{
	if (inode) {
		security_d_instantiate(entry, inode);
		spin_lock(&inode->i_lock);
	}
#ifdef __SAFE_C__
	__d_add(entry, inode, 0);
#else
	__d_add(entry, inode, NULL);
#endif
}
EXPORT_SYMBOL(d_add);

struct dentry *d_make_persistent(struct dentry *dentry, struct inode *inode)
{
	WARN_ON(__dc_d_really_is_positive(dentry));
	WARN_ON(!inode);
	security_d_instantiate(dentry, inode);
	spin_lock(&inode->i_lock);
	spin_lock(&dentry->d_lock);
	__d_instantiate(dentry, inode);
	dentry->d_flags |= DCACHE_PERSISTENT;
	__dc_dget_dlock(dentry);
	if (__dc_d_unhashed(dentry))
		__d_rehash(dentry);
	spin_unlock(&dentry->d_lock);
	spin_unlock(&inode->i_lock);
	return dentry;
}
EXPORT_SYMBOL(d_make_persistent);

static void swap_names(struct dentry *dentry, struct dentry *target)
{
	if (unlikely(dname_external(target))) {
		if (unlikely(dname_external(dentry))) {
			/*
			 * Both external: swap the pointers
			 */
			__dc_swap_dname_ptrs(target, dentry);
		} else {
			/*
			 * dentry:internal, target:external.  Steal target's
			 * storage and make target internal.
			 */
			__dc_steal_external_name(dentry, target);
		}
	} else {
		if (unlikely(dname_external(dentry))) {
			/*
			 * dentry:external, target:internal.  Give dentry's
			 * storage to target and make dentry internal
			 */
			__dc_steal_external_name(target, dentry);
		} else {
			/*
			 * Both are internal.
			 */
			for (int i = 0; i < DNAME_INLINE_WORDS; i++)
				swap(dentry->d_shortname.words[i],
				     target->d_shortname.words[i]);
		}
	}
	__unsafe { swap(dentry->__d_name.hash_len, target->__d_name.hash_len); }
}

__unsafe static void copy_name(struct dentry *dentry, struct dentry *target)
{
	struct external_name *__single __safec_nullable old_name = NULL;
	if (unlikely(dname_external(dentry)))
		old_name = external_name(dentry);
	if (unlikely(dname_external(target))) {
		atomic_inc(&external_name(target)->count);
		__unsafe { dentry->__d_name = target->__d_name; }
	} else {
		dentry->d_shortname = target->d_shortname;
		__dc_set_inline_name(dentry, __ksc_d_name(target)->hash_len);
	}
	if (old_name && likely(atomic_dec_and_test(&old_name->count)))
		__dc_kfree_rcu_ext(old_name);
}

/*
 * __d_move - move a dentry
 * @dentry: entry to move
 * @target: new dentry
 * @exchange: exchange the two dentries
 *
 * Update the dcache to reflect the move of a file name. Negative dcache
 * entries should not be moved in this way. Caller must hold rename_lock, the
 * i_rwsem of the source and target directories (exclusively), and the sb->
 * s_vfs_rename_mutex if they differ. See lock_rename().
 */
__unsafe static void __d_move(struct dentry *dentry, struct dentry *target,
		     bool exchange)
{
	struct dentry *old_parent, *p;
	struct inode *dir = NULL;
	unsigned n = 0;

	WARN_ON(!__dc_d_inode(dentry));
	if (WARN_ON(dentry == target))
		return;

	__dc_bug_on(d_ancestor(target, dentry));
	old_parent = __dc_d_parent(dentry);
	p = d_ancestor(old_parent, target);
	if (__dc_is_root(dentry)) {
		__dc_bug_on(p);
		spin_lock(&__dc_d_parent(target)->d_lock);
	} else if (!p) {
		/* target is not a descendent of dentry->d_parent */
		spin_lock(&__dc_d_parent(target)->d_lock);
		spin_lock_nested(&old_parent->d_lock, DENTRY_D_LOCK_NESTED);
	} else {
		__dc_bug_on(p == dentry);
		spin_lock(&old_parent->d_lock);
		if (p != target)
			spin_lock_nested(&__dc_d_parent(target)->d_lock,
					DENTRY_D_LOCK_NESTED);
	}
	spin_lock_nested(&dentry->d_lock, 2);
	spin_lock_nested(&target->d_lock, 3);

	if (unlikely(__dc_d_in_lookup(target))) {
		dir = __dc_dentry_inode(__dc_d_parent(target));
		n = start_dir_add(dir);
		__d_lookup_unhash(target);
	}

	write_seqcount_begin(&dentry->d_seq);
	write_seqcount_begin_nested(&target->d_seq, DENTRY_D_LOCK_NESTED);

	/* unhash both */
	if (!__dc_d_unhashed(dentry))
		___d_drop(dentry);
	if (!__dc_d_unhashed(target))
		___d_drop(target);

	/* ... and switch them in the tree */
	dentry->d_parent = target->d_parent;
	if (!exchange) {
		copy_name(dentry, target);
		target->d_hash.pprev = NULL;
		__dc_parent_inc_lockref(dentry);
		if (dentry != old_parent) /* wasn't IS_ROOT */
			WARN_ON(!--old_parent->d_lockref.count);
	} else {
		target->d_parent = old_parent;
		swap_names(dentry, target);
		__dc_reparent_sib(target);
		__d_rehash(target);
		fsnotify_update_flags(target);
	}
	__dc_reparent_sib(dentry);
	__d_rehash(dentry);
	fsnotify_update_flags(dentry);
	fscrypt_handle_d_move(dentry);

	__dc_write_seqcount_end(&target->d_seq);
	__dc_write_seqcount_end(&dentry->d_seq);

	if (dir) {
		end_dir_add(dir, n);
		__d_wake_in_lookup_waiters(target);
	}
	if (__dc_d_parent(dentry) != old_parent)
		spin_unlock(&__dc_d_parent(dentry)->d_lock);
	if (dentry != old_parent)
		spin_unlock(&old_parent->d_lock);
	spin_unlock(&target->d_lock);
	spin_unlock(&dentry->d_lock);
}

/*
 * d_move - move a dentry
 * @dentry: entry to move
 * @target: new dentry
 *
 * Update the dcache to reflect the move of a file name. Negative
 * dcache entries should not be moved in this way. See the locking
 * requirements for __d_move.
 */
void d_move(struct dentry *dentry, struct dentry *target)
{
	write_seqlock(&rename_lock);
	__d_move(dentry, target, false);
	write_sequnlock(&rename_lock);
}
EXPORT_SYMBOL(d_move);

/*
 * d_exchange - exchange two dentries
 * @dentry1: first dentry
 * @dentry2: second dentry
 */
void d_exchange(struct dentry *dentry1, struct dentry *dentry2)
{
	write_seqlock(&rename_lock);

	WARN_ON(!dentry1->d_inode);
	WARN_ON(!dentry2->d_inode);
	WARN_ON(IS_ROOT(dentry1));
	WARN_ON(IS_ROOT(dentry2));

	__d_move(dentry1, dentry2, true);

	write_sequnlock(&rename_lock);
}
EXPORT_SYMBOL(d_exchange);

/**
 * d_ancestor - search for an ancestor
 * @p1: ancestor dentry
 * @p2: child dentry
 *
 * Returns the ancestor dentry of p2 which is a child of p1, if p1 is
 * an ancestor of p2, else NULL.
 */
struct dentry *d_ancestor(struct dentry *p1, struct dentry *p2)
{
	struct dentry *p;

	for (p = p2; !__dc_is_root(p); p = __dc_d_parent(p)) {
		if (__dc_d_parent(p) == p1)
			return __dc_borrow_from(p1, p);
	}
	__unsafe { return 0; }
}

/*
 * This helper attempts to cope with remotely renamed directories
 *
 * It assumes that the caller is already holding
 * dentry->d_parent->d_inode->i_rwsem, and rename_lock
 *
 * Note: If ever the locking in lock_rename() changes, then please
 * remember to update this too...
 */
__unsafe static int __d_unalias(struct dentry *dentry, struct dentry *alias)
{
	const struct dentry_operations *__safec_nullable op;
	struct mutex *m1 = NULL;
	struct rw_semaphore *m2 = NULL;
	int ret = -ESTALE;

	/* If alias and dentry share a parent, then no extra locks required */
	if (__dc_d_parent(alias) == __dc_d_parent(dentry))
		goto out_unalias;

	/* See lock_rename() */
	if (!mutex_trylock(&__dc_d_sb(dentry)->s_vfs_rename_mutex))
		goto out_err;
	m1 = &__dc_d_sb(dentry)->s_vfs_rename_mutex;
	if (!__dc_inode_trylock_shared(__dc_dentry_inode(__dc_d_parent(alias))))
		goto out_err;
	m2 = &__dc_dentry_inode(__dc_d_parent(alias))->i_rwsem;
out_unalias:
	op = __dc_d_op(alias);
	if (op && op->d_unalias_trylock && !op->d_unalias_trylock(alias))
		goto out_err;
	__d_move(alias, dentry, false);
	op = __dc_d_op(alias);
	if (op && op->d_unalias_unlock)
		op->d_unalias_unlock(alias);
	ret = 0;
out_err:
	if (m2)
		up_read(m2);
	if (m1)
		mutex_unlock(m1);
	return ret;
}

__unsafe static __always_inline int
__dc_splice_unalias(struct dentry *dentry, struct dentry *res)
{
	struct dentry *old_parent = __dc_dget(__dc_d_parent(res));
	int err = __d_unalias(dentry, res);

	write_sequnlock(&rename_lock);
	dput(old_parent);
	return err;
}

__unsafe static __always_inline struct dentry *
__dc_iput_and_ret_dentry(struct inode *inode, struct dentry *res)
{
	iput(inode);
	return res;
}

__unsafe static __always_inline struct dentry *__safec_nullable
__dc_d_splice_alias_dir(struct inode *inode, struct dentry *dentry)
{
	struct dentry *__safec_nullable __single new = __d_find_dir_alias(inode);

	if (unlikely(new)) {
		struct dentry *res = new;

		spin_unlock(&inode->i_lock);
		write_seqlock(&rename_lock);
		if (unlikely(d_ancestor(res, dentry))) {
			write_sequnlock(&rename_lock);
			dput(res);
			res = __dc_dentry_err(-ELOOP);
			__dc_warn_lookup_loop(dentry, inode);
		} else if (!__dc_is_root(res)) {
			int err = __dc_splice_unalias(dentry, res);

			if (err) {
				dput(res);
				res = __dc_dentry_err(err);
			}
		} else {
			if (unlikely(!hlist_unhashed(&res->d_sib))) {
				spin_lock(&res->d_lock);
				unlink_secondary_root(res);
				spin_unlock(&res->d_lock);
			}
			__d_move(res, dentry, false);
			write_sequnlock(&rename_lock);
		}
		iput(inode);
		return res;
	}
	return NULL;
}

struct dentry *d_splice_alias_ops(struct inode *__safec_nullable inode, struct dentry *dentry,
				  const struct dentry_operations *__safec_nullable ops)
{
	if (IS_ERR(inode))
		return __dc_inode_err_cast(inode);

	__dc_bug_on(__dc_d_really_is_positive(dentry));

	if (!inode)
		goto out;

	security_d_instantiate(dentry, inode);
	spin_lock(&inode->i_lock);
	if (S_ISDIR(inode->i_mode)) {
		struct dentry *__safec_nullable __single dir_res =
			__dc_d_splice_alias_dir(inode, dentry);

		if (unlikely(dir_res))
			return dir_res;
	}
out:
	__d_add(dentry, inode, ops);
#ifdef __SAFE_C__
	__unsafe { return 0; }
#else
	return NULL;
#endif
}

/**
 * d_splice_alias - splice a disconnected dentry into the tree if one exists
 * @inode:  the inode which may have a disconnected dentry
 * @dentry: a negative dentry which we want to point to the inode.
 *
 * @dentry must be negative and may be in-lookup or unhashed or hashed.
 *
 * If inode is a directory and has an IS_ROOT alias, then d_move that in
 * place of the given dentry and return it, else simply d_add the inode
 * to the dentry and return NULL.
 *
 * If a non-IS_ROOT directory is found, the filesystem is corrupt, and
 * we should error out: directories can't have multiple aliases.
 *
 * This should be used to return the result of ->lookup() and to
 * instantiate the result of ->mkdir(), is often useful for
 * ->atomic_open, and may be used to instantiate other objects.
 *
 * If a dentry was found and moved, then it is returned.  Otherwise NULL
 * is returned.  This matches the expected return value of ->lookup and
 * ->mkdir.
 *
 */
struct dentry *d_splice_alias(struct inode *__safec_nullable inode, struct dentry *dentry)
{
#ifdef __SAFE_C__
	__unsafe { return d_splice_alias_ops(inode, dentry, 0); }
#else
	return d_splice_alias_ops(inode, dentry, NULL);
#endif
}
EXPORT_SYMBOL(d_splice_alias);

/*
 * Test whether new_dentry is a subdirectory of old_dentry.
 *
 * Trivially implemented using the dcache structure
 */

/**
 * is_subdir - is new dentry a subdirectory of old_dentry
 * @new_dentry: new dentry
 * @old_dentry: old dentry
 *
 * Returns true if new_dentry is a subdirectory of the parent (at any depth).
 * Returns false otherwise.
 * Caller must ensure that "new_dentry" is pinned before calling is_subdir()
 */
  
bool is_subdir(struct dentry *new_dentry, struct dentry *old_dentry)
{
	bool subdir;
	unsigned seq;

	if (new_dentry == old_dentry)
		return true;

	/* Access d_parent under rcu as d_move() may change it. */
	rcu_read_lock();
	seq = read_seqbegin(&rename_lock);
	subdir = d_ancestor(old_dentry, new_dentry);
	 /* Try lockless once... */
	if (read_seqretry(&rename_lock, seq)) {
		/* ...else acquire lock for progress even on deep chains. */
		read_seqlock_excl(&rename_lock);
		subdir = d_ancestor(old_dentry, new_dentry);
		read_sequnlock_excl(&rename_lock);
	}
	rcu_read_unlock();
	return subdir;
}
EXPORT_SYMBOL(is_subdir);

void d_mark_tmpfile(struct file *file, struct inode *inode)
{
	struct dentry *__safec_nullable dentry = __dc_file_dentry(file);

	if (!dentry)
		__dc_bug();
	__dc_bug_on(dname_external(dentry) ||
		    __dc_d_really_is_positive(dentry) ||
		    !__dc_d_unlinked(dentry));
	spin_lock(&__dc_d_parent(dentry)->d_lock);
	spin_lock_nested(&dentry->d_lock, DENTRY_D_LOCK_NESTED);
	__unsafe {
		dentry->__d_name.len = sprintf(dentry->d_shortname.string, "#%llu",
					(unsigned long long)inode->i_ino);
	}
	spin_unlock(&dentry->d_lock);
	spin_unlock(&__dc_d_parent(dentry)->d_lock);
}
EXPORT_SYMBOL(d_mark_tmpfile);

int d_mark_tmpfile_name(struct file *file, const struct qstr *name)
{
	struct dentry *__safec_nullable dentry = __dc_file_dentry(file);
	char *dname;

	if (!dentry)
		return -EINVAL;
	if (unlikely(dname_external(dentry) ||
		     __dc_d_really_is_positive(dentry) ||
		     !__dc_d_unlinked(dentry)))
		return -EINVAL;
	if (unlikely(name->len > DNAME_INLINE_LEN - 1))
		return -ENAMETOOLONG;

	dname = dentry->d_shortname.string;
	spin_lock(&__dc_d_parent(dentry)->d_lock);
	spin_lock_nested(&dentry->d_lock, DENTRY_D_LOCK_NESTED);
	__dc_copy_tmpfile_name(dentry, name);
	spin_unlock(&dentry->d_lock);
	spin_unlock(&__dc_d_parent(dentry)->d_lock);
	return 0;
}
EXPORT_SYMBOL(d_mark_tmpfile_name);

void d_tmpfile(struct file *file, struct inode *inode)
{
	struct dentry *__safec_nullable dentry = __dc_file_dentry(file);

	if (!dentry)
		__dc_bug();
	inode_dec_link_count(inode);
	d_mark_tmpfile(file, inode);
	dentry = __dc_file_dentry(file);
	if (!dentry)
		__dc_bug();
	d_instantiate(dentry, inode);
}
EXPORT_SYMBOL(d_tmpfile);

/*
 * Obtain inode number of the parent dentry.
 */
ino_t d_parent_ino(struct dentry *dentry)
{
	struct dentry *parent;
	struct inode *__safec_nullable iparent;
	unsigned seq;
	ino_t ret;

	rcu_read_lock();
	seq = raw_seqcount_begin(&dentry->d_seq);
	parent = __dc_read_d_parent(dentry);
	iparent = __dc_d_inode_rcu(parent);
	if (likely(iparent)) {
		ret = iparent->i_ino;
		if (!read_seqcount_retry(&dentry->d_seq, seq)) {
			rcu_read_unlock();
			return ret;
		}
	}
	rcu_read_unlock();

	spin_lock(&dentry->d_lock);
	ret = __dc_dentry_inode(__dc_d_parent(dentry))->i_ino;
	spin_unlock(&dentry->d_lock);
	return ret;
}
EXPORT_SYMBOL(d_parent_ino);

__unsafe static __initdata unsigned long dhash_entries;

__unsafe static __always_inline int __dc_parse_dhash_entries(char *str)
{
	return kstrtoul(__unsafe_forge_null_terminated(const char *, str),
			0, &dhash_entries) == 0;
}

static int __init set_dhash_entries(char *__safec_nullable str)
{
	if (!str)
		return 0;
	return __dc_parse_dhash_entries(str);
}
__setup("dhash_entries=", set_dhash_entries);

__unsafe static __always_inline void __dc_alloc_dentry_hash(unsigned long flags)
{
	dentry_hashtable = alloc_large_system_hash("Dentry cache",
						   sizeof(struct hlist_bl_head),
						   dhash_entries, 13, flags,
						   &d_hash_shift, NULL, 2, 0);
	d_hash_shift = 32 - d_hash_shift;
	runtime_const_init(shift, d_hash_shift);
	runtime_const_init(ptr, dentry_hashtable);
}

static void __init dcache_init_early(void)
{
	/* If hashes are distributed across NUMA nodes, defer
	 * hash allocation until vmalloc space is available.
	 */
	if (hashdist)
		return;

	__dc_alloc_dentry_hash(HASH_EARLY | HASH_ZERO);
}

static void __init dcache_init(void)
{
	/*
	 * A constructor could be added for stable state like the lists,
	 * but it is probably not worth it because of the cache nature
	 * of the dcache.
	 */
	__dentry_cache = KMEM_CACHE_USERCOPY(dentry,
		SLAB_RECLAIM_ACCOUNT|SLAB_PANIC|SLAB_ACCOUNT,
		d_shortname.string);
	runtime_const_init(ptr, __dentry_cache);

	/* Hash may have been set up in dcache_init_early */
	if (!hashdist)
		return;

	__dc_alloc_dentry_hash(HASH_ZERO);
}

void __init vfs_caches_init_early(void)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(in_lookup_hashtable); i++)
		INIT_HLIST_BL_HEAD(&in_lookup_hashtable[i]);

	dcache_init_early();
	inode_init_early();
}

void __init vfs_caches_init(void)
{
	filename_init();
	dcache_init();
	inode_init();
	files_init();
	files_maxfiles_init();
	dquot_cache_init();
	mnt_init();
	bdev_cache_init();
	chrdev_init();
}
