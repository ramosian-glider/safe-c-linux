// SPDX-License-Identifier: GPL-2.0-only

#include <linux/stat.h>
#include <linux/sysctl.h>
#include <linux/slab.h>
#include <linux/cred.h>
#include <linux/export.h>
#include <linux/hash.h>
#include <linux/kmemleak.h>
#include <linux/user_namespace.h>

__unsafe struct ucounts init_ucounts = {
	.ns    = &init_user_ns,
#ifdef __SAFE_C__
	.uid   = { 0 },
#else
	.uid   = GLOBAL_ROOT_UID,
#endif
	.count = RCUREF_INIT(1),
};

#define UCOUNTS_HASHTABLE_BITS 10
#define UCOUNTS_HASHTABLE_ENTRIES (1 << UCOUNTS_HASHTABLE_BITS)
#ifdef __SAFE_C__
__unsafe static struct hlist_nulls_head ucounts_hashtable[UCOUNTS_HASHTABLE_ENTRIES];
__unsafe static int ucounts_hashtable_inited;
#else
static struct hlist_nulls_head ucounts_hashtable[UCOUNTS_HASHTABLE_ENTRIES] = {
	[0 ... UCOUNTS_HASHTABLE_ENTRIES - 1] = HLIST_NULLS_HEAD_INIT(0)
};
#endif
#ifdef __SAFE_C__
__unsafe static spinlock_t ucounts_lock = __SPIN_LOCK_INITIALIZER(ucounts_lock);
#else
static DEFINE_SPINLOCK(ucounts_lock);
#endif

#ifdef __SAFE_C__
static noinline void ucounts_hashtable_init_slow(void)
{
	unsigned long flags;
	int n;

	spin_lock_irqsave(&ucounts_lock, flags);
	if (!ucounts_hashtable_inited) {
		for (n = 0; n < UCOUNTS_HASHTABLE_ENTRIES; n++)
			INIT_HLIST_NULLS_HEAD(&ucounts_hashtable[n], 0);
		smp_store_release(&ucounts_hashtable_inited, 1);
	}
	spin_unlock_irqrestore(&ucounts_lock, flags);
}

static inline void ensure_ucounts_hashtable_init(void)
{
	if (unlikely(!smp_load_acquire(&ucounts_hashtable_inited)))
		ucounts_hashtable_init_slow();
}
#else
static inline void ensure_ucounts_hashtable_init(void) { }
#endif

#define ucounts_hashfn(ns, uid)						\
	hash_long((unsigned long)__kuid_val(uid) + (unsigned long)(ns), \
		  UCOUNTS_HASHTABLE_BITS)

static __always_inline struct hlist_nulls_head *_Unchecked
__safec_ucounts_hashentry(struct user_namespace *ns, kuid_t uid)
{
	ensure_ucounts_hashtable_init();
	return ucounts_hashtable + ucounts_hashfn(ns, uid);
}

static __always_inline struct user_namespace *
__safec_ucounts_ns(const struct ucounts *ucounts)
{
	__unsafe { return ucounts->ns; }
}

static __always_inline struct ucounts *__safec_nullable
__safec_ucounts_next(const struct ucounts *ucounts)
{
	__unsafe { return ucounts->ns->ucounts; }
}

#ifdef CONFIG_SYSCTL
__unsafe static struct ctl_table_set *
set_lookup(struct ctl_table_root *root)
{
	return &current_user_ns()->set;
}

__unsafe static __always_inline int
__safec_is_current_userns_set(const struct ctl_table_set *set)
{
	return &current_user_ns()->set == set;
}

static int set_is_seen(struct ctl_table_set *set)
{
	return __safec_is_current_userns_set(set);
}

__unsafe static __always_inline struct user_namespace *
__safec_hdr_user_ns(struct ctl_table_header *head)
{
	return container_of(head->set, struct user_namespace, set);
}

static int set_permissions(struct ctl_table_header *head,
			   const struct ctl_table *table)
{
	struct user_namespace *user_ns = __safec_hdr_user_ns(head);
	int mode;

	/* Allow users with CAP_SYS_RESOURCE unrestrained access */
	if (ns_capable_noaudit(user_ns, CAP_SYS_RESOURCE))
		mode = (table->mode & S_IRWXU) >> 6;
	else
	/* Allow all others at most read-only access */
		mode = table->mode & S_IROTH;
	return (mode << 6) | (mode << 3) | mode;
}

__unsafe static struct ctl_table_root set_root = {
	.lookup = set_lookup,
	.permissions = set_permissions,
};

__unsafe static long ue_zero = 0;
__unsafe static long ue_int_max = INT_MAX;

#define UCOUNT_ENTRY(name)					\
	{							\
		.procname	= name,				\
		.maxlen		= sizeof(long),			\
		.mode		= 0644,				\
		.proc_handler	= proc_doulongvec_minmax,	\
		.extra1		= &ue_zero,			\
		.extra2		= &ue_int_max,			\
	}
static const struct ctl_table user_table[] = {
	UCOUNT_ENTRY("max_user_namespaces"),
	UCOUNT_ENTRY("max_pid_namespaces"),
	UCOUNT_ENTRY("max_uts_namespaces"),
	UCOUNT_ENTRY("max_ipc_namespaces"),
	UCOUNT_ENTRY("max_net_namespaces"),
	UCOUNT_ENTRY("max_mnt_namespaces"),
	UCOUNT_ENTRY("max_cgroup_namespaces"),
	UCOUNT_ENTRY("max_time_namespaces"),
#ifdef CONFIG_INOTIFY_USER
	UCOUNT_ENTRY("max_inotify_instances"),
	UCOUNT_ENTRY("max_inotify_watches"),
#endif
#ifdef CONFIG_FANOTIFY
	UCOUNT_ENTRY("max_fanotify_groups"),
	UCOUNT_ENTRY("max_fanotify_marks"),
#endif
#if IS_ENABLED(CONFIG_BINFMT_MISC)
	UCOUNT_ENTRY("max_binfmt_misc_interpreters"),
#endif
};
#endif /* CONFIG_SYSCTL */

__unsafe static __always_inline struct ctl_table *__safec_nullable
__safec_kmemdup_user_table(const struct ctl_table *src, size_t len, gfp_t gfp)
{
	return kmemdup(src, len, gfp);
}

__unsafe static __always_inline void
__safec_setup_user_table(struct user_namespace *ns, struct ctl_table *tbl)
{
	int i;
#ifdef __SAFE_C__
	struct ctl_table *__bidi_indexable arr =
		__unsafe_forge_bidi_indexable(struct ctl_table *, tbl,
					      sizeof(user_table));
#else
	struct ctl_table *arr = tbl;
#endif

	for (i = 0; i < UCOUNT_COUNTS; i++)
		arr[i].data = &ns->ucount_max[i];
	ns->sysctls = __register_sysctl_table(&ns->set, "user", arr,
					      UCOUNT_COUNTS);
}

__unsafe static __always_inline void
__safec_ucount_kfree_tbl(const struct ctl_table *_Unchecked __safec_nullable tbl)
{
	kfree(tbl);
}

static __always_inline const struct ctl_table *_Unchecked __safec_nullable
__safec_unregister_userns_sysctl(struct user_namespace *ns)
{
	__unsafe {
		const struct ctl_table *_Unchecked __safec_nullable tbl =
			ns->sysctls->ctl_table_arg;

		unregister_sysctl_table(ns->sysctls);
		return tbl;
	}
}

bool setup_userns_sysctls(struct user_namespace *ns)
{
#ifdef CONFIG_SYSCTL
	struct ctl_table *__safec_nullable tbl;

	BUILD_BUG_ON(ARRAY_SIZE(user_table) != UCOUNT_COUNTS);
	setup_sysctl_set(&ns->set, &set_root, set_is_seen);
	tbl = __safec_kmemdup_user_table(user_table, sizeof(user_table), GFP_KERNEL);
	if (tbl)
		__safec_setup_user_table(ns, tbl);
	if (!ns->sysctls) {
		__safec_ucount_kfree_tbl(tbl);
		retire_sysctl_set(&ns->set);
		return false;
	}
#endif
	return true;
}

void retire_userns_sysctls(struct user_namespace *ns)
{
#ifdef CONFIG_SYSCTL
	const struct ctl_table *_Unchecked __safec_nullable tbl;

	tbl = __safec_unregister_userns_sysctl(ns);
	retire_sysctl_set(&ns->set);
	__safec_ucount_kfree_tbl(tbl);
#endif
}

__unsafe static __always_inline struct ucounts *__safec_nullable
__safec_find_ucounts_rcu(struct hlist_nulls_head *hashent,
			 struct user_namespace *ns, kuid_t uid)
{
	struct ucounts *ucounts;
	struct hlist_nulls_node *pos;

	hlist_nulls_for_each_entry_rcu(ucounts, pos, hashent, node) {
		if (uid_eq(ucounts->uid, uid) && (ucounts->ns == ns)) {
			if (rcuref_get(&ucounts->count))
				return ucounts;
		}
	}
	return NULL;
}

static struct ucounts *__safec_nullable
find_ucounts(struct hlist_nulls_head *hashent, struct user_namespace *ns,
	     kuid_t uid)
{
	struct ucounts *__safec_nullable ucounts;

	rcu_read_lock();
	ucounts = __safec_find_ucounts_rcu(hashent, ns, uid);
	rcu_read_unlock();
	return ucounts;
}

static void hlist_add_ucounts(struct ucounts *ucounts)
{
	struct hlist_nulls_head *hashent;

	__unsafe { hashent = __safec_ucounts_hashentry(__safec_ucounts_ns(ucounts), ucounts->uid); }

	spin_lock_irq(&ucounts_lock);
	hlist_nulls_add_head_rcu(&ucounts->node, hashent);
	spin_unlock_irq(&ucounts_lock);
}

__unsafe static __always_inline struct ucounts *__safec_nullable
__safec_alloc_ucounts_insert(struct user_namespace *ns, kuid_t uid,
			     struct hlist_nulls_head *hashent)
{
	struct ucounts *ucounts, *new;

	new = kzalloc_obj(*new);
	if (!new)
		return NULL;

	new->ns = ns;
	new->uid = uid;
	rcuref_init(&new->count, 1);

	spin_lock_irq(&ucounts_lock);
	ucounts = find_ucounts(hashent, ns, uid);
	if (ucounts) {
		spin_unlock_irq(&ucounts_lock);
		kfree(new);
		return ucounts;
	}

	hlist_nulls_add_head_rcu(&new->node, hashent);
	get_user_ns(new->ns);
	spin_unlock_irq(&ucounts_lock);
	return new;
}

struct ucounts *alloc_ucounts(struct user_namespace *ns, kuid_t uid)
{
	struct hlist_nulls_head *hashent;
	struct ucounts *__safec_nullable ucounts;

	__unsafe { hashent = __safec_ucounts_hashentry(ns, uid); }

	ucounts = find_ucounts(hashent, ns, uid);
	if (ucounts)
		return ucounts;

	return __safec_alloc_ucounts_insert(ns, uid, hashent);
}

static __always_inline void __safec_put_ucounts_ns(struct ucounts *ucounts)
{
	__unsafe { put_user_ns(ucounts->ns); }
}

__unsafe static __always_inline void __safec_free_ucounts_rcu(struct ucounts *ucounts)
{
	kfree_rcu(ucounts, rcu);
}

void put_ucounts(struct ucounts *ucounts)
{
	unsigned long flags;

	if (rcuref_put(&ucounts->count)) {
		spin_lock_irqsave(&ucounts_lock, flags);
		hlist_nulls_del_rcu(&ucounts->node);
		spin_unlock_irqrestore(&ucounts_lock, flags);

		__safec_put_ucounts_ns(ucounts);
		__safec_free_ucounts_rcu(ucounts);
	}
}

static inline bool atomic_long_inc_below(atomic_long_t *v, long u)
{
	long c = atomic_long_read(v);

	do {
		if (unlikely(c >= u))
			return false;
	} while (!atomic_long_try_cmpxchg(v, &c, c+1));

	return true;
}

__unsafe static __always_inline struct ucounts *
__safec_ucounts_nonnull(struct ucounts *__safec_nullable u)
{
	return __unsafe_forge_single(struct ucounts *, (unsigned long)u);
}

__unsafe static __always_inline struct ucounts *
__safec_ucounts_null(struct user_namespace *ns)
{
	return __unsafe_forge_single(struct ucounts *, 0UL);
}

struct ucounts *inc_ucount(struct user_namespace *ns, kuid_t uid,
			   enum ucount_type type)
{
	struct ucounts *__safec_nullable ucounts;
	struct ucounts *__safec_nullable iter;
	struct ucounts *__safec_nullable bad;
	struct user_namespace *tns;
	ucounts = alloc_ucounts(ns, uid);
	for (iter = ucounts; iter; iter = __safec_ucounts_next(iter)) {
		long max;
		tns = __safec_ucounts_ns(iter);
		max = READ_ONCE(tns->ucount_max[type]);
		if (!atomic_long_inc_below(&iter->ucount[type], max))
			goto fail;
	}
	return __safec_ucounts_nonnull(ucounts);
fail:
	bad = iter;
	for (iter = ucounts; iter && iter != bad; iter = __safec_ucounts_next(iter))
		atomic_long_dec(&iter->ucount[type]);

	if (ucounts)
		put_ucounts(ucounts);
	return __safec_ucounts_null(ns);
}
EXPORT_SYMBOL_FOR_MODULES(inc_ucount, "binfmt_misc");

void dec_ucount(struct ucounts *ucounts, enum ucount_type type)
{
	struct ucounts *__safec_nullable iter;
	for (iter = ucounts; iter; iter = __safec_ucounts_next(iter)) {
		long dec = atomic_long_dec_if_positive(&iter->ucount[type]);
		WARN_ON_ONCE(dec < 0);
	}
	put_ucounts(ucounts);
}
EXPORT_SYMBOL_FOR_MODULES(dec_ucount, "binfmt_misc");

long inc_rlimit_ucounts(struct ucounts *ucounts, enum rlimit_type type, long v)
{
	struct ucounts *iter;
	long max = LONG_MAX;
	long ret = 0;

	for (iter = ucounts; iter; iter = __safec_ucounts_next(iter)) {
		long new = atomic_long_add_return(v, &iter->rlimit[type]);
		if (new < 0 || new > max)
			ret = LONG_MAX;
		else if (iter == ucounts)
			ret = new;
		max = get_userns_rlimit_max(__safec_ucounts_ns(iter), type);
	}
	return ret;
}

bool dec_rlimit_ucounts(struct ucounts *ucounts, enum rlimit_type type, long v)
{
	struct ucounts *__safec_nullable iter;
	long new = -1; /* Silence compiler warning */
	for (iter = ucounts; iter; iter = __safec_ucounts_next(iter)) {
		long dec = atomic_long_sub_return(v, &iter->rlimit[type]);
		WARN_ON_ONCE(dec < 0);
		if (iter == ucounts)
			new = dec;
	}
	return (new == 0);
}

__unsafe static __always_inline struct ucounts *__safec_nullable
__safec_dec_rlimit_step(struct ucounts *iter, enum rlimit_type type)
{
	struct ucounts *__safec_nullable next;
	long dec;

	next = __unsafe_forge_single(struct ucounts *,
				     (unsigned long)iter->ns->ucounts);
	dec = atomic_long_sub_return(1, &iter->rlimit[type]);
	WARN_ON_ONCE(dec < 0);
	if (dec == 0)
		put_ucounts(iter);
	return next;
}

static __always_inline unsigned long
__safec_ucounts_addr(const struct ucounts *__safec_nullable u)
{
	return (unsigned long)(uintptr_t)u;
}

static void do_dec_rlimit_put_ucounts(struct ucounts *ucounts,
				unsigned long last_addr,
				enum rlimit_type type)
{
	struct ucounts *__safec_nullable iter;
	for (iter = ucounts; iter && __safec_ucounts_addr(iter) != last_addr;
	     iter = __safec_dec_rlimit_step(iter, type))
		;
}

void dec_rlimit_put_ucounts(struct ucounts *ucounts, enum rlimit_type type)
{
	do_dec_rlimit_put_ucounts(ucounts, 0UL, type);
}

long inc_rlimit_get_ucounts(struct ucounts *ucounts, enum rlimit_type type,
			    bool override_rlimit)
{
	/* Caller must hold a reference to ucounts */
	struct ucounts *__safec_nullable iter;
	long max = LONG_MAX;
	long dec, ret = 0;

	for (iter = ucounts; iter; iter = __safec_ucounts_next(iter)) {
		long new = atomic_long_add_return(1, &iter->rlimit[type]);
		/*
		 * Take the extra reference on the 0 -> 1 transition before the
		 * limit check: a rejected walk must not leave a concurrent one
		 * holding the surviving increment with no reference.
		 */
		if (new == 1 && !get_ucounts(iter))
			goto dec_unwind;
		if (new < 0 || new > max) {
			/* undo iter too, releasing the reference taken above */
			do_dec_rlimit_put_ucounts(ucounts,
				__safec_ucounts_addr(__safec_ucounts_next(iter)),
				type);
			return 0;
		}
		if (iter == ucounts)
			ret = new;
		if (!override_rlimit)
			max = get_userns_rlimit_max(__safec_ucounts_ns(iter), type);
	}
	return ret;
dec_unwind:
	/* get_ucounts() failed for iter: undo iter without a put */
	dec = atomic_long_sub_return(1, &iter->rlimit[type]);
	WARN_ON_ONCE(dec < 0);
	do_dec_rlimit_put_ucounts(ucounts, __safec_ucounts_addr(iter), type);
	return 0;
}

bool is_rlimit_overlimit(struct ucounts *ucounts, enum rlimit_type type, unsigned long rlimit)
{
	struct ucounts *__safec_nullable iter;
	long max = rlimit;
	if (rlimit > LONG_MAX)
		max = LONG_MAX;
	for (iter = ucounts; iter; iter = __safec_ucounts_next(iter)) {
		long val = get_rlimit_value(iter, type);
		if (val < 0 || val > max)
			return true;
		max = get_userns_rlimit_max(__safec_ucounts_ns(iter), type);
	}
	return false;
}

#ifdef CONFIG_SYSCTL
struct user_header_slot {
	struct ctl_table_header *_Unchecked __safec_nullable ptr;
};
__unsafe static struct user_header_slot user_header_slot;
__unsafe static struct ctl_table user_sysctl_empty[1];

__unsafe static __always_inline void __safec_ucount_bug_on(bool cond)
{
	BUG_ON(cond);
}

__unsafe static __always_inline void
__safec_ucount_kmemleak_ignore(const struct ctl_table_header *hdr)
{
	kmemleak_ignore(hdr);
}

static __always_inline bool
__safec_register_user_sysctl(void)
{
	struct ctl_table_header *__safec_nullable hdr;

	hdr = register_sysctl_sz("user", user_sysctl_empty, 0);
	user_header_slot.ptr = hdr;
	if (hdr)
		__safec_ucount_kmemleak_ignore(hdr);
	return hdr != NULL;
}
#endif

static __init int user_namespace_sysctl_init(void)
{
#ifdef CONFIG_SYSCTL
	/*
	 * It is necessary to register the user directory in the
	 * default set so that registrations in the child sets work
	 * properly.
	 */
	__safec_ucount_bug_on(!__safec_register_user_sysctl());
	__safec_ucount_bug_on(!setup_userns_sysctls(&init_user_ns));
#endif
	hlist_add_ucounts(&init_ucounts);
	inc_rlimit_ucounts(&init_ucounts, UCOUNT_RLIMIT_NPROC, 1);
	return 0;
}
subsys_initcall(user_namespace_sysctl_init);
