// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Helpers for initial module or kernel cmdline parsing
 * Copyright (C) 2001 Rusty Russell.
 */
#include <linux/ctype.h>
#include <linux/device.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/kstrtox.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/overflow.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/string.h>

#ifdef CONFIG_SYSFS
/* Protects all built-in parameters, modules use their own param_lock */
#if defined(__SAFE_C__) && !defined(CONFIG_PREEMPT_RT)
__unsafe static struct mutex param_lock = {
	.owner = ATOMIC_LONG_INIT(0),
	.wait_lock = __RAW_SPIN_LOCK_INITIALIZER(param_lock.wait_lock),
	.first_waiter = NULL,
	__DEBUG_MUTEX_INITIALIZER(param_lock)
	__DEP_MAP_MUTEX_INITIALIZER(param_lock)
};
#else
__unsafe static DEFINE_MUTEX(param_lock);
#endif

/* Use the module's mutex, or if built-in use the built-in mutex */
#ifdef CONFIG_MODULES
#define KPARAM_MUTEX(mod)	((mod) ? &(mod)->param_lock : &param_lock)
#else
#define KPARAM_MUTEX(mod)	(&param_lock)
#endif

__unsafe static inline void check_kparam_locked(struct module *__safec_nullable mod)
{
	BUG_ON(!mutex_is_locked(KPARAM_MUTEX(mod)));
}
#else
static inline void check_kparam_locked(struct module *__safec_nullable mod)
{
}
#endif /* !CONFIG_SYSFS */

/* This just allows us to keep track of which parameters are kmalloced. */
struct kmalloced_param {
	struct list_head list;
	char val[];
};
__unsafe static LIST_HEAD(kmalloced_params);
#if defined(__SAFE_C__) && !defined(CONFIG_PREEMPT_RT)
__unsafe static spinlock_t kmalloced_params_lock = __SPIN_LOCK_INITIALIZER(kmalloced_params_lock);
#else
__unsafe static DEFINE_SPINLOCK(kmalloced_params_lock);
#endif

#ifdef __SAFE_C__
__unsafe static inline char *_Unchecked params_kmalloc_val(struct kmalloced_param *p)
{
	return __unsafe_forge_single(char *,
				     (unsigned long)p + offsetof(struct kmalloced_param, val));
}

static inline bool params_matches_val(struct kmalloced_param *p, void *param)
{
	return (unsigned long)p + offsetof(struct kmalloced_param, val) ==
	       (unsigned long)param;
}

__unsafe static char *_Unchecked __safec_nullable kmalloc_parameter(unsigned int size)
{
	struct kmalloced_param *p;

	p = kzalloc(size_add(sizeof(*p), size), GFP_KERNEL);
	if (!p)
		return NULL;

	spin_lock(&kmalloced_params_lock);
	list_add(&p->list, &kmalloced_params);
	spin_unlock(&kmalloced_params_lock);

	return params_kmalloc_val(p);
}

/* Does nothing if parameter wasn't kmalloced above. */
__unsafe static void maybe_kfree_parameter(void *param)
{
	struct kmalloced_param *p;

	spin_lock(&kmalloced_params_lock);
	list_for_each_entry(p, &kmalloced_params, list) {
		if (params_matches_val(p, param)) {
			list_del(&p->list);
			kfree(p);
			break;
		}
	}
	spin_unlock(&kmalloced_params_lock);
}
#else
static char *kmalloc_parameter(unsigned int size)
{
	struct kmalloced_param *p;

	p = kmalloc(size_add(sizeof(*p), size), GFP_KERNEL);
	if (!p)
		return NULL;

	spin_lock(&kmalloced_params_lock);
	list_add(&p->list, &kmalloced_params);
	spin_unlock(&kmalloced_params_lock);

	return p->val;
}

/* Does nothing if parameter wasn't kmalloced above. */
static void maybe_kfree_parameter(void *param)
{
	struct kmalloced_param *p;

	spin_lock(&kmalloced_params_lock);
	list_for_each_entry(p, &kmalloced_params, list) {
		if (p->val == param) {
			list_del(&p->list);
			kfree(p);
			break;
		}
	}
	spin_unlock(&kmalloced_params_lock);
}
#endif

static char dash2underscore(char c)
{
	if (c == '-')
		return '_';
	return c;
}

bool parameqn(const char *a, const char *b, size_t n)
{
#ifdef __SAFE_C__
	while (n--) {
		char ca = *a;
		char cb = *b;

		if (dash2underscore(ca) != dash2underscore(cb))
			return false;
		if (!ca)
			break;
		a++;
		b++;
	}
	return true;
#else
	size_t i;

	for (i = 0; i < n; i++) {
		if (dash2underscore(a[i]) != dash2underscore(b[i]))
			return false;
	}
	return true;
#endif
}

bool parameq(const char *a, const char *b)
{
	return parameqn(a, b, strlen(a)+1);
}

#ifdef __SAFE_C__
__unsafe static inline const char *params_kp_name(const struct kernel_param *kp)
{
	return kp->name;
}
#else
#define params_kp_name(kp) ((kp)->name)
#endif

static bool param_check_unsafe(const struct kernel_param *kp)
{
	if (kp->flags & KERNEL_PARAM_FL_HWPARAM &&
	    security_locked_down(LOCKDOWN_MODULE_PARAMETERS))
		return false;

	if (kp->flags & KERNEL_PARAM_FL_UNSAFE) {
#ifdef __SAFE_C__
		pr_notice("Setting dangerous option %s - tainting kernel\n",
			  params_kp_name(kp));
#else
		pr_notice("Setting dangerous option %s - tainting kernel\n",
			  kp->name);
#endif
		add_taint(TAINT_USER, LOCKDEP_STILL_OK);
	}

	return true;
}

#ifdef __SAFE_C__
__unsafe static inline const struct kernel_param_ops *
params_kp_ops(const struct kernel_param *kp)
{
	return kp->ops;
}

__unsafe static inline void params_kp_lock(const struct kernel_param *kp)
{
	kernel_param_lock(kp->mod);
}

__unsafe static inline void params_kp_unlock(const struct kernel_param *kp)
{
	kernel_param_unlock(kp->mod);
}

__unsafe static inline int params_kp_set(const struct kernel_param *kp,
					 const char *__safec_nullable val)
{
	return kp->ops->set(val, kp);
}

__unsafe static inline int params_call_unknown(parse_unknown_fn handle_unknown,
					       char *__null_terminated param,
					       char *__safec_nullable __null_terminated val,
					       const char *doing,
					       void *_Unchecked __safec_nullable arg)
{
	return handle_unknown(__unsafe_forge_single(char *, (unsigned long)param),
			      __unsafe_forge_single(char *, (unsigned long)val),
			      doing, arg);
}
#else
#define params_kp_ops(kp) ((kp)->ops)
#define params_kp_lock(kp) kernel_param_lock((kp)->mod)
#define params_kp_unlock(kp) kernel_param_unlock((kp)->mod)
#define params_kp_set(kp, val) ((kp)->ops->set((val), (kp)))
#define params_call_unknown(fn, p, v, d, a) ((fn)((p), (v), (d), (a)))
#endif

static int parse_one(char *__null_terminated param,
		     char *__safec_nullable __null_terminated val,
		     const char *doing,
		     const struct kernel_param *__safec_counted_by_or_null(num_params) __safec_nullable params,
		     unsigned num_params,
		     s16 min_level,
		     s16 max_level,
		     void *_Unchecked __safec_nullable arg, parse_unknown_fn handle_unknown)
{
	unsigned int i;
	int err;

	/* Find parameter */
	if (params) {
		for (i = 0; i < num_params; i++) {
			if (parameq(param, params_kp_name(&params[i]))) {
				if (params[i].level < min_level
				    || params[i].level > max_level)
					return 0;
				/* No one handled NULL, so do it here. */
				if (!val &&
				    !(params_kp_ops(&params[i])->flags & KERNEL_PARAM_OPS_FL_NOARG))
					return -EINVAL;
#ifdef __SAFE_C__
				{
					const char *__null_terminated vstr = val ? val : "no-arg";

					pr_debug("handling %s with value '%s'\n", param, vstr);
				}
#else
				pr_debug("handling %s with value '%s'\n", param,
					val ? val : "no-arg");
#endif
				params_kp_lock(&params[i]);
				if (param_check_unsafe(&params[i])) {
					err = params_kp_set(&params[i], val);
				} else {
					err = -EPERM;
				}
				params_kp_unlock(&params[i]);
				return err;
			}
		}
	}

	if (handle_unknown) {
#ifdef __SAFE_C__
		const char *__null_terminated vstr = val ? val : "";

		pr_debug("doing %s: %s='%s'\n", doing, param, vstr);
		return params_call_unknown(handle_unknown, param, val, doing, arg);
#else
		pr_debug("doing %s: %s='%s'\n", doing, param, val);
		return handle_unknown(param, val, doing, arg);
#endif
	}

	pr_debug("Unknown argument '%s'\n", param);
	return -ENOENT;
}

/* Args looks like "foo=bar,bar2 baz=fuz wiz". */
#ifdef __SAFE_C__
__unsafe static inline char *__null_terminated params_cstr_mut(char *p)
{
	return __unsafe_forge_null_terminated(char *, p);
}

__unsafe static inline char *__safec_nullable __null_terminated params_cstr_opt(char *__safec_nullable p)
{
	if (!p)
		return 0;
	return __unsafe_forge_null_terminated(char *, (unsigned long)p);
}

__unsafe static inline char *__null_terminated
params_next_arg(char *__null_terminated cur,
		char *__single _Unchecked __safec_nullable *raw_param,
		char *__single _Unchecked __safec_nullable *raw_val)
{
	return __unsafe_forge_null_terminated(char *,
		next_arg(__unsafe_forge_single(char *, (unsigned long)cur),
			 raw_param, raw_val));
}

__unsafe static inline char *__single
params_ptr_single(char *__null_terminated cur)
{
	return __unsafe_forge_single(char *, (unsigned long)cur);
}

__unsafe static inline char *__single
params_err_ptr(int ret)
{
	return __unsafe_forge_single(char *, ERR_PTR(ret));
}

__unsafe char *__safec_nullable parse_args(const char *doing,
				  char *__safec_nullable args,
				  const struct kernel_param *__counted_by_or_null(num) __safec_nullable params,
				  unsigned int num,
				  s16 min_level,
				  s16 max_level,
				  void *_Unchecked __safec_nullable arg, parse_unknown_fn unknown)
{
	char *__null_terminated cur;
	char *__single __safec_nullable err = NULL;

	if (!args)
		return NULL;

	/* Chew leading spaces */
	cur = params_cstr_mut(skip_spaces(params_cstr_mut(args)));

	if (*cur)
		pr_debug("doing %s, parsing ARGS: '%s'\n", doing, cur);

	while (*cur) {
		char *__single _Unchecked raw_param = NULL;
		char *__single _Unchecked raw_val = NULL;
		char *__null_terminated param;
		char *__safec_nullable __null_terminated val;
		const char *__null_terminated vstr;
		int ret;
		int irq_was_disabled;

		cur = params_next_arg(cur, &raw_param, &raw_val);
		__unsafe {
			param = params_cstr_mut(raw_param);
			val = params_cstr_opt(raw_val);
		}
		/* Stop at -- */
		if (!val && strcmp(param, "--") == 0) {
			if (err)
				return err;
			return params_ptr_single(cur);
		}
		irq_was_disabled = irqs_disabled();
		ret = parse_one(param, val, doing, params, num,
				min_level, max_level, arg, unknown);
		if (irq_was_disabled && !irqs_disabled())
			pr_warn("%s: option '%s' enabled irq's!\n",
				doing, param);

		vstr = val ? val : "";
		switch (ret) {
		case 0:
			continue;
		case -ENOENT:
			pr_err("%s: Unknown parameter `%s'\n", doing, param);
			break;
		case -ENOSPC:
			pr_err("%s: `%s' too large for parameter `%s'\n",
			       doing, vstr, param);
			break;
		default:
			pr_err("%s: `%s' invalid for parameter `%s'\n",
			       doing, vstr, param);
			break;
		}

		err = params_err_ptr(ret);
	}

	return err;
}
#else
char *parse_args(const char *doing,
		 char *args,
		 const struct kernel_param *params,
		 unsigned int num,
		 s16 min_level,
		 s16 max_level,
		 void *arg, parse_unknown_fn unknown)
{
	char *param, *val, *err = NULL;

	/* Chew leading spaces */
	args = skip_spaces(args);

	if (*args)
		pr_debug("doing %s, parsing ARGS: '%s'\n", doing, args);

	while (*args) {
		int ret;
		int irq_was_disabled;

		args = next_arg(args, &param, &val);
		/* Stop at -- */
		if (!val && strcmp(param, "--") == 0)
			return err ?: args;
		irq_was_disabled = irqs_disabled();
		ret = parse_one(param, val, doing, params, num,
				min_level, max_level, arg, unknown);
		if (irq_was_disabled && !irqs_disabled())
			pr_warn("%s: option '%s' enabled irq's!\n",
				doing, param);

		switch (ret) {
		case 0:
			continue;
		case -ENOENT:
			pr_err("%s: Unknown parameter `%s'\n", doing, param);
			break;
		case -ENOSPC:
			pr_err("%s: `%s' too large for parameter `%s'\n",
			       doing, val ?: "", param);
			break;
		default:
			pr_err("%s: `%s' invalid for parameter `%s'\n",
			       doing, val ?: "", param);
			break;
		}

		err = ERR_PTR(ret);
	}

	return err;
}
#endif

/* Lazy bastard, eh? */
#ifdef __SAFE_C__
__unsafe static inline void init_kernel_param_with_arg(struct kernel_param *dst,
						       const struct kernel_param *src,
						       void *_Unchecked arg)
{
	memset(dst, 0, sizeof(*dst));
	dst->name = src->name;
	dst->mod = src->mod;
	dst->ops = src->ops;
	*((u16 *)&dst->perm) = src->perm;
	dst->level = src->level;
	dst->flags = src->flags;
	dst->arg = arg;
}

#define STANDARD_PARAM_DEF(name, type, format, strtolfn)			\
	__unsafe int param_set_##name(const char *val, const struct kernel_param *kp) \
	{									\
		type *__single p = (type *__single)kp->arg;			\
		if (!p)								\
			return -EINVAL;						\
		return strtolfn(val, 0, p);					\
	}									\
	__unsafe int param_get_##name(char *buffer, const struct kernel_param *kp) \
	{									\
		type *__single p = (type *__single)kp->arg;			\
		if (!p)								\
			return -EINVAL;						\
		return scnprintf(buffer, PAGE_SIZE, format "\n", *p);		\
	}									\
	const struct kernel_param_ops param_ops_##name = {			\
		.set = param_set_##name,					\
		.get = param_get_##name,					\
	};									\
	EXPORT_SYMBOL(param_set_##name);					\
	EXPORT_SYMBOL(param_get_##name);					\
	EXPORT_SYMBOL(param_ops_##name)
#else
#define STANDARD_PARAM_DEF(name, type, format, strtolfn)      		\
	int param_set_##name(const char *val, const struct kernel_param *kp) \
	{								\
		return strtolfn(val, 0, (type *)kp->arg);		\
	}								\
	int param_get_##name(char *buffer, const struct kernel_param *kp) \
	{								\
		return scnprintf(buffer, PAGE_SIZE, format "\n",	\
				*((type *)kp->arg));			\
	}								\
	const struct kernel_param_ops param_ops_##name = {			\
		.set = param_set_##name,				\
		.get = param_get_##name,				\
	};								\
	EXPORT_SYMBOL(param_set_##name);				\
	EXPORT_SYMBOL(param_get_##name);				\
	EXPORT_SYMBOL(param_ops_##name)
#endif


STANDARD_PARAM_DEF(byte,	unsigned char,		"%hhu",		kstrtou8);
STANDARD_PARAM_DEF(short,	short,			"%hi",		kstrtos16);
STANDARD_PARAM_DEF(ushort,	unsigned short,		"%hu",		kstrtou16);
STANDARD_PARAM_DEF(int,		int,			"%i",		kstrtoint);
STANDARD_PARAM_DEF(uint,	unsigned int,		"%u",		kstrtouint);
STANDARD_PARAM_DEF(long,	long,			"%li",		kstrtol);
STANDARD_PARAM_DEF(ulong,	unsigned long,		"%lu",		kstrtoul);
STANDARD_PARAM_DEF(ullong,	unsigned long long,	"%llu",		kstrtoull);
STANDARD_PARAM_DEF(hexint,	unsigned int,		"%#08x", 	kstrtouint);

#ifdef __SAFE_C__
__unsafe static inline int params_write_uint(const struct kernel_param *kp,
					     unsigned int num)
{
	unsigned int *__single p = (unsigned int *__single)kp->arg;

	if (!p)
		return -EINVAL;
	*p = num;
	return 0;
}

__unsafe static inline int params_write_int(const struct kernel_param *kp,
					    int num)
{
	int *__single p = (int *__single)kp->arg;

	if (!p)
		return -EINVAL;
	*p = num;
	return 0;
}

__unsafe static inline int params_write_bool(const struct kernel_param *kp,
					     bool val)
{
	bool *__single p = (bool *__single)kp->arg;

	if (!p)
		return -EINVAL;
	*p = val;
	return 0;
}

__unsafe static inline int params_read_bool(const struct kernel_param *kp,
					    bool *out)
{
	bool *__single p = (bool *__single)kp->arg;

	if (!p)
		return -EINVAL;
	*out = *p;
	return 0;
}

__unsafe static inline void params_copy_cstr(char *_Unchecked dst, const char *src, size_t len)
{
	memcpy(__unsafe_forge_bidi_indexable(void *, dst, len),
	       __unsafe_forge_bidi_indexable(const void *, src, len),
	       len);
}

__unsafe static inline char *_Unchecked params_dup_early_cstr(const char *val)
{
	return __unsafe_forge_single(char *, val);
}

__unsafe static inline int params_swap_charp_slot(const struct kernel_param *kp,
						  char *_Unchecked tmp)
{
	char *__single *__single slot = (char *__single *__single)kp->arg;

	if (!slot)
		return -EINVAL;
	maybe_kfree_parameter(*slot);
	*slot = tmp;
	return 0;
}

__unsafe static inline void params_init_dummy_kp(struct kernel_param *dst,
						 const struct kernel_param *__safec_nullable src,
						 bool *arg)
{
	if (src)
		init_kernel_param_with_arg(dst, src, arg);
	else {
		memset(dst, 0, sizeof(*dst));
		dst->arg = arg;
	}
}
#endif

int param_set_uint_minmax(const char *val, const struct kernel_param *kp,
		unsigned int min, unsigned int max)
{
	unsigned int num;
	int ret;

	if (!val)
		return -EINVAL;
	ret = kstrtouint(val, 0, &num);
	if (ret)
		return ret;
	if (num < min || num > max)
		return -EINVAL;
#ifdef __SAFE_C__
	return params_write_uint(kp, num);
#else
	*((unsigned int *)kp->arg) = num;
	return 0;
#endif
}
EXPORT_SYMBOL_GPL(param_set_uint_minmax);

int param_set_charp(const char *val, const struct kernel_param *kp)
{
#ifdef __SAFE_C__
	char *_Unchecked __safec_nullable tmp;
	const char *__bidi_indexable v_idx = __null_terminated_to_indexable(val);
	size_t len, maxlen = 1024;
	int ret;

	len = strnlen(v_idx, maxlen + 1);
	if (len == maxlen + 1) {
		pr_err("%s: string parameter too long\n", params_kp_name(kp));
		return -ENOSPC;
	}

	/*
	 * This is a hack. We can't kmalloc() in early boot, and we
	 * don't need to; this mangled commandline is preserved.
	 */
	if (slab_is_available()) {
		tmp = kmalloc_parameter(len + 1);
		if (!tmp)
			return -ENOMEM;
		__unsafe { params_copy_cstr(tmp, val, len + 1); }
	} else {
		tmp = params_dup_early_cstr(val);
	}

	__unsafe { ret = params_swap_charp_slot(kp, tmp); }
	if (ret)
		return ret;
#else
	char *tmp;
	size_t len, maxlen = 1024;

	len = strnlen(val, maxlen + 1);
	if (len == maxlen + 1) {
		pr_err("%s: string parameter too long\n", kp->name);
		return -ENOSPC;
	}

	/*
	 * This is a hack. We can't kmalloc() in early boot, and we
	 * don't need to; this mangled commandline is preserved.
	 */
	if (slab_is_available()) {
		tmp = kmalloc_parameter(len + 1);
		if (!tmp)
			return -ENOMEM;
		memcpy(tmp, val, len + 1);
	} else
		tmp = (char *)val;

	maybe_kfree_parameter(*(char **)kp->arg);
	*(char **)kp->arg = tmp;
#endif

	return 0;
}
EXPORT_SYMBOL(param_set_charp);

__unsafe int param_get_charp(char *buffer, const struct kernel_param *kp)
{
#ifdef __SAFE_C__
	char *__single *__single slot = (char *__single *__single)kp->arg;

	if (!slot)
		return -EINVAL;
	return scnprintf(buffer, PAGE_SIZE, "%s\n",
			 __unsafe_forge_null_terminated(const char *, *slot));
#else
	return scnprintf(buffer, PAGE_SIZE, "%s\n", *((char **)kp->arg));
#endif
}
EXPORT_SYMBOL(param_get_charp);

__unsafe void param_free_charp(void *arg)
{
	maybe_kfree_parameter(*((char **)arg));
}
EXPORT_SYMBOL(param_free_charp);

const struct kernel_param_ops param_ops_charp = {
	.set = param_set_charp,
	.get = param_get_charp,
	.free = param_free_charp,
};
EXPORT_SYMBOL(param_ops_charp);

/* Actually could be a bool or an int, for historical reasons. */
__unsafe int param_set_bool(const char *val, const struct kernel_param *kp)
{
	/* No equals means "set"... */
	if (!val) val = "1";

	/* One of =[yYnN01] */
#ifdef __SAFE_C__
	{
		bool *__single p = (bool *__single)kp->arg;

		if (!p)
			return -EINVAL;
		return kstrtobool(val, p);
	}
#else
	return kstrtobool(val, kp->arg);
#endif
}
EXPORT_SYMBOL(param_set_bool);

__unsafe int param_get_bool(char *buffer, const struct kernel_param *kp)
{
	/* Y and N chosen as being relatively non-coder friendly */
#ifdef __SAFE_C__
	{
		bool *__single p = (bool *__single)kp->arg;

		if (!p)
			return -EINVAL;
		return sprintf(buffer, "%c\n", *p ? 'Y' : 'N');
	}
#else
	return sprintf(buffer, "%c\n", *(bool *)kp->arg ? 'Y' : 'N');
#endif
}
EXPORT_SYMBOL(param_get_bool);

const struct kernel_param_ops param_ops_bool = {
	.flags = KERNEL_PARAM_OPS_FL_NOARG,
	.set = param_set_bool,
	.get = param_get_bool,
};
EXPORT_SYMBOL(param_ops_bool);

int param_set_bool_enable_only(const char *val, const struct kernel_param *kp)
{
	int err;
	bool new_value;
#ifdef __SAFE_C__
	bool orig_value;
	struct kernel_param dummy_kp;

	err = params_read_bool(kp, &orig_value);
	if (err)
		return err;
	params_init_dummy_kp(&dummy_kp, kp, &new_value);
#else
	bool orig_value = *(bool *)kp->arg;
	struct kernel_param dummy_kp = *kp;

	dummy_kp.arg = &new_value;
#endif

	err = param_set_bool(val, &dummy_kp);
	if (err)
		return err;

	/* Don't let them unset it once it's set! */
	if (!new_value && orig_value)
		return -EROFS;

	if (new_value)
		err = param_set_bool(val, kp);

	return err;
}
EXPORT_SYMBOL_GPL(param_set_bool_enable_only);

const struct kernel_param_ops param_ops_bool_enable_only = {
	.flags = KERNEL_PARAM_OPS_FL_NOARG,
	.set = param_set_bool_enable_only,
	.get = param_get_bool,
};
EXPORT_SYMBOL_GPL(param_ops_bool_enable_only);

/* This one must be bool. */
int param_set_invbool(const char *val, const struct kernel_param *kp)
{
	int ret;
	bool boolval;
	struct kernel_param dummy;

#ifdef __SAFE_C__
	params_init_dummy_kp(&dummy, NULL, &boolval);
#else
	dummy.arg = &boolval;
#endif
	ret = param_set_bool(val, &dummy);
	if (ret == 0) {
#ifdef __SAFE_C__
		return params_write_bool(kp, !boolval);
#else
		*(bool *)kp->arg = !boolval;
#endif
	}
	return ret;
}
EXPORT_SYMBOL(param_set_invbool);

__unsafe int param_get_invbool(char *buffer, const struct kernel_param *kp)
{
#ifdef __SAFE_C__
	{
		bool *__single p = (bool *__single)kp->arg;

		if (!p)
			return -EINVAL;
		return sprintf(buffer, "%c\n", (*p) ? 'N' : 'Y');
	}
#else
	return sprintf(buffer, "%c\n", (*(bool *)kp->arg) ? 'N' : 'Y');
#endif
}
EXPORT_SYMBOL(param_get_invbool);

const struct kernel_param_ops param_ops_invbool = {
	.set = param_set_invbool,
	.get = param_get_invbool,
};
EXPORT_SYMBOL(param_ops_invbool);

int param_set_bint(const char *val, const struct kernel_param *kp)
{
	/* Match bool exactly, by re-using it. */
#ifdef __SAFE_C__
	struct kernel_param boolkp;
	bool v;
	int ret;

	params_init_dummy_kp(&boolkp, kp, &v);
#else
	struct kernel_param boolkp = *kp;
	bool v;
	int ret;

	boolkp.arg = &v;
#endif

	ret = param_set_bool(val, &boolkp);
	if (ret == 0) {
#ifdef __SAFE_C__
		return params_write_int(kp, v);
#else
		*(int *)kp->arg = v;
#endif
	}
	return ret;
}
EXPORT_SYMBOL(param_set_bint);

const struct kernel_param_ops param_ops_bint = {
	.flags = KERNEL_PARAM_OPS_FL_NOARG,
	.set = param_set_bint,
	.get = param_get_int,
};
EXPORT_SYMBOL(param_ops_bint);

/* We break the rule and mangle the string. */
__unsafe static int param_array(struct module *__safec_nullable mod,
		       const char *name,
		       const char *val,
		       unsigned int min, unsigned int max,
		       void *elem, int elemsize,
		       int (*set)(const char *, const struct kernel_param *kp),
		       s16 level,
		       unsigned int *num)
{
	int ret;
	struct kernel_param kp;
	char save;

	/* Get the name right for errors. */
#ifdef __SAFE_C__
	memset(&kp, 0, sizeof(kp));
	kp.name = name;
	kp.arg = elem;
	kp.level = level;
#else
	kp.name = name;
	kp.arg = elem;
	kp.level = level;
#endif

	*num = 0;
	/* We expect a comma-separated list of values. */
	do {
		int len;

		if (*num == max) {
			pr_err("%s: can only take %i arguments\n", name, max);
			return -EINVAL;
		}
		len = strcspn(val, ",");

#ifdef __SAFE_C__
		{
			char *__bidi_indexable mut_val =
				__unsafe_forge_bidi_indexable(char *, val,
							      len + 1);
			save = mut_val[len];
			mut_val[len] = '\0';
			check_kparam_locked(mod);
			ret = set(val, &kp);
			if (ret != 0)
				return ret;
			kp.arg = __unsafe_forge_single(void *, (unsigned long)kp.arg + elemsize);
			val = __unsafe_forge_null_terminated(const char *, (unsigned long)val + len + 1);
		}
#else
		/* nul-terminate and parse */
		save = val[len];
		((char *)val)[len] = '\0';
		check_kparam_locked(mod);
		ret = set(val, &kp);

		if (ret != 0)
			return ret;
		kp.arg += elemsize;
		val += len+1;
#endif
		(*num)++;
	} while (save == ',');

	if (*num < min) {
		pr_err("%s: needs at least %i arguments\n", name, min);
		return -EINVAL;
	}
	return 0;
}

__unsafe static int param_array_set(const char *val, const struct kernel_param *kp)
{
	const struct kparam_array *arr = kp->arr;
	unsigned int temp_num;

	return param_array(kp->mod, kp->name, val, 1, arr->max, arr->elem,
			   arr->elemsize, arr->ops->set, kp->level,
			   arr->num ?: &temp_num);
}

__unsafe static int param_array_get(char *buffer, const struct kernel_param *kp)
{
#ifdef __SAFE_C__
	int i, off, ret;
	const struct kparam_array *arr = kp->arr;
	struct kernel_param p;
	char *__bidi_indexable buf = __unsafe_forge_bidi_indexable(char *, buffer, PAGE_SIZE);

	init_kernel_param_with_arg(&p, kp, arr->elem);
	for (i = off = 0; i < (arr->num ? *arr->num : arr->max); i++) {
		/* Replace \n with comma */
		if (i)
			buf[off - 1] = ',';
		p.arg = __unsafe_forge_single(void *, (unsigned long)arr->elem + arr->elemsize * i);
		check_kparam_locked(p.mod);
		ret = arr->ops->get(__unsafe_forge_single(char *, buf + off), &p);
		if (ret < 0)
			return ret;
		off += ret;
	}
	buf[off] = '\0';
	return off;
#else
	int i, off, ret;
	const struct kparam_array *arr = kp->arr;
	struct kernel_param p = *kp;

	for (i = off = 0; i < (arr->num ? *arr->num : arr->max); i++) {
		/* Replace \n with comma */
		if (i)
			buffer[off - 1] = ',';
		p.arg = arr->elem + arr->elemsize * i;
		check_kparam_locked(p.mod);
		ret = arr->ops->get(buffer + off, &p);
		if (ret < 0)
			return ret;
		off += ret;
	}
	buffer[off] = '\0';
	return off;
#endif
}

__unsafe static void param_array_free(void *arg)
{
#ifdef __SAFE_C__
	unsigned int i;
	const struct kparam_array *__single arr = (const struct kparam_array *__single)arg;

	if (arr->ops->free)
		for (i = 0; i < (arr->num ? *arr->num : arr->max); i++)
			arr->ops->free(__unsafe_forge_single(void *, (unsigned long)arr->elem + arr->elemsize * i));
#else
	unsigned int i;
	const struct kparam_array *arr = arg;

	if (arr->ops->free)
		for (i = 0; i < (arr->num ? *arr->num : arr->max); i++)
			arr->ops->free(arr->elem + arr->elemsize * i);
#endif
}

const struct kernel_param_ops param_array_ops = {
	.set = param_array_set,
	.get = param_array_get,
	.free = param_array_free,
};
EXPORT_SYMBOL(param_array_ops);

__unsafe int param_set_copystring(const char *val, const struct kernel_param *kp)
{
#ifdef __SAFE_C__
	const struct kparam_string *kps = kp->str;
	const char *__bidi_indexable v_idx = __null_terminated_to_indexable(val);
	const size_t len = strnlen(v_idx, kps->maxlen);

	if (len == kps->maxlen) {
		pr_err("%s: string doesn't fit in %u chars.\n",
		       kp->name, kps->maxlen - 1);
		return -ENOSPC;
	}
	memcpy(__unsafe_forge_bidi_indexable(void *, kps->string, kps->maxlen),
	       __unsafe_forge_bidi_indexable(const void *, val,
					     len + 1),
	       len + 1);
	return 0;
#else
	const struct kparam_string *kps = kp->str;
	const size_t len = strnlen(val, kps->maxlen);

	if (len == kps->maxlen) {
		pr_err("%s: string doesn't fit in %u chars.\n",
		       kp->name, kps->maxlen-1);
		return -ENOSPC;
	}
	memcpy(kps->string, val, len + 1);
	return 0;
#endif
}
EXPORT_SYMBOL(param_set_copystring);

__unsafe int param_get_string(char *buffer, const struct kernel_param *kp)
{
	const struct kparam_string *kps = kp->str;
	return scnprintf(buffer, PAGE_SIZE, "%s\n",
			 __unsafe_forge_null_terminated(const char *, kps->string));
}
EXPORT_SYMBOL(param_get_string);

const struct kernel_param_ops param_ops_string = {
	.set = param_set_copystring,
	.get = param_get_string,
};
EXPORT_SYMBOL(param_ops_string);

/* sysfs output in /sys/module/XYZ/parameters/ */
#ifdef __SAFE_C__
__unsafe static inline const struct module_attribute *
to_module_attr(const struct attribute *n)
{
	return container_of_const(n, struct module_attribute, attr);
}

__unsafe static inline struct module_kobject *
to_module_kobject(struct kobject *n)
{
	return container_of(n, struct module_kobject, kobj);
}
#else
#define to_module_attr(n) container_of_const(n, struct module_attribute, attr)
#define to_module_kobject(n) container_of(n, struct module_kobject, kobj)
#endif

struct param_attribute
{
	struct module_attribute mattr;
	const struct kernel_param *_Unchecked param;
};

struct module_param_attrs
{
	unsigned int num;
	struct attribute_group grp;
	struct param_attribute attrs[] __counted_by(num);
};

#ifdef CONFIG_SYSFS
#ifdef __SAFE_C__
__unsafe static inline const struct param_attribute *
to_param_attr(const struct module_attribute *n)
{
	return container_of_const(n, struct param_attribute, mattr);
}
#else
#define to_param_attr(n) container_of_const(n, struct param_attribute, mattr)
#endif

__unsafe static inline bool kp_has_get(const struct kernel_param *kp)
{
	return kp->ops->get != NULL;
}

__unsafe static inline int kp_call_get(char *buf, const struct kernel_param *kp)
{
	return kp->ops->get(buf, kp);
}

__unsafe static inline bool kp_has_set(const struct kernel_param *kp)
{
	return kp->ops->set != NULL;
}

__unsafe static inline int kp_call_set(const char *buf,
				       const struct kernel_param *kp)
{
	return kp->ops->set(buf, kp);
}

static ssize_t param_attr_show(const struct module_attribute *mattr,
			       struct module_kobject *mk, char *buf)
{
	int count;
	const struct param_attribute *attribute = to_param_attr(mattr);
	const struct kernel_param *kp;
	struct module *__safec_nullable mod;

	__unsafe {
		kp = attribute->param;
		mod = mk->mod;
	}
	if (!kp_has_get(kp))
		return -EPERM;

	kernel_param_lock(mod);
	count = kp_call_get(buf, kp);
	kernel_param_unlock(mod);
	return count;
}

/* sysfs always hands a nul-terminated string in buf.  We rely on that. */
static ssize_t param_attr_store(const struct module_attribute *mattr,
				struct module_kobject *mk,
				const char *buf, size_t len)
{
 	int err;
	const struct param_attribute *attribute = to_param_attr(mattr);
	const struct kernel_param *kp;
	struct module *__safec_nullable mod;

	__unsafe {
		kp = attribute->param;
		mod = mk->mod;
	}
	if (!kp_has_set(kp))
		return -EPERM;

	kernel_param_lock(mod);
	if (param_check_unsafe(kp))
		err = kp_call_set(buf, kp);
	else
		err = -EPERM;
	kernel_param_unlock(mod);
	if (!err)
		return len;
	return err;
}
#endif

#ifdef CONFIG_SYSFS
void kernel_param_lock(struct module *mod)
{
	mutex_lock(KPARAM_MUTEX(mod));
}

void kernel_param_unlock(struct module *mod)
{
	mutex_unlock(KPARAM_MUTEX(mod));
}

EXPORT_SYMBOL(kernel_param_lock);
EXPORT_SYMBOL(kernel_param_unlock);

/*
 * add_sysfs_param - add a parameter to sysfs
 * @mk: struct module_kobject
 * @kp: the actual parameter definition to add to sysfs
 * @name: name of parameter
 *
 * Create a kobject if for a (per-module) parameter if mp NULL, and
 * create file in sysfs.  Returns an error on out of memory.  Always cleans up
 * if there's an error.
 */
__unsafe static int __safec_add_sysfs_param(struct module_kobject *mk,
					   const struct kernel_param *kp,
					   const char *name)
{
#ifdef __SAFE_C__
	void *__single raw_mp;
	struct module_param_attrs *__bidi_indexable wide_mp;
	struct attribute *__safec_nullable *__single new_attrs;
	struct attribute *__safec_nullable *__bidi_indexable attrs_b;
	unsigned int new_num;
	size_t mp_sz;
	unsigned int i;

	/* We don't bother calling this with invisible parameters. */
	BUG_ON(!kp->perm);

	if (!mk->mp) {
		/* First allocation. */
		mk->mp = kzalloc_obj(*mk->mp);
		if (!mk->mp)
			return -ENOMEM;
		mk->mp->grp.name = "parameters";
		/* NULL-terminated attribute array. */
		mk->mp->grp.attrs = kzalloc_obj(mk->mp->grp.attrs[0]);
		/* Caller will cleanup via free_module_param_attrs */
		if (!mk->mp->grp.attrs)
			return -ENOMEM;
	}

	/* Enlarge allocations. */
	new_num = mk->mp->num + 1;
	mp_sz = struct_size(mk->mp, attrs, new_num);
	raw_mp = krealloc(mk->mp, mp_sz, GFP_KERNEL);
	if (!raw_mp)
		return -ENOMEM;
	wide_mp = __unsafe_forge_bidi_indexable(struct module_param_attrs *, raw_mp, mp_sz);
	wide_mp->num = new_num;
	mk->mp = __unsafe_forge_single(struct module_param_attrs *, wide_mp);

	/* Extra pointer for NULL terminator */
	new_attrs = krealloc_array(mk->mp->grp.attrs, new_num + 1,
				   sizeof(mk->mp->grp.attrs[0]), GFP_KERNEL);
	if (!new_attrs)
		return -ENOMEM;
	mk->mp->grp.attrs = new_attrs;
	attrs_b = __unsafe_forge_bidi_indexable(struct attribute *__safec_nullable *,
						new_attrs,
						(new_num + 1) * sizeof(new_attrs[0]));

	/* Tack new one on the end. */
	memset(&wide_mp->attrs[new_num - 1], 0, sizeof(wide_mp->attrs[0]));
	sysfs_attr_init(&wide_mp->attrs[new_num - 1].mattr.attr);
	wide_mp->attrs[new_num - 1].param = kp;
	wide_mp->attrs[new_num - 1].mattr.show = param_attr_show;
	/* Do not allow runtime DAC changes to make param writable. */
	if ((kp->perm & (S_IWUSR | S_IWGRP | S_IWOTH)) != 0)
		wide_mp->attrs[new_num - 1].mattr.store = param_attr_store;
	else
		wide_mp->attrs[new_num - 1].mattr.store = NULL;
	wide_mp->attrs[new_num - 1].mattr.attr.name = name;
	wide_mp->attrs[new_num - 1].mattr.attr.mode = kp->perm;

	/* Fix up all the pointers, since krealloc can move us */
	for (i = 0; i < new_num; i++)
		attrs_b[i] = &wide_mp->attrs[i].mattr.attr;
	attrs_b[new_num] = NULL;
	return 0;
#else
	struct module_param_attrs *new_mp;
	struct attribute **new_attrs;
	unsigned int i;

	/* We don't bother calling this with invisible parameters. */
	BUG_ON(!kp->perm);

	if (!mk->mp) {
		/* First allocation. */
		mk->mp = kzalloc_obj(*mk->mp);
		if (!mk->mp)
			return -ENOMEM;
		mk->mp->grp.name = "parameters";
		/* NULL-terminated attribute array. */
		mk->mp->grp.attrs = kzalloc_obj(mk->mp->grp.attrs[0]);
		/* Caller will cleanup via free_module_param_attrs */
		if (!mk->mp->grp.attrs)
			return -ENOMEM;
	}

	/* Enlarge allocations. */
	new_mp = krealloc(mk->mp, struct_size(mk->mp, attrs, mk->mp->num + 1),
			  GFP_KERNEL);
	if (!new_mp)
		return -ENOMEM;
	mk->mp = new_mp;
	mk->mp->num++;

	/* Extra pointer for NULL terminator */
	new_attrs = krealloc_array(mk->mp->grp.attrs, mk->mp->num + 1,
				   sizeof(mk->mp->grp.attrs[0]), GFP_KERNEL);
	if (!new_attrs)
		return -ENOMEM;
	mk->mp->grp.attrs = new_attrs;

	/* Tack new one on the end. */
	memset(&mk->mp->attrs[mk->mp->num - 1], 0, sizeof(mk->mp->attrs[0]));
	sysfs_attr_init(&mk->mp->attrs[mk->mp->num - 1].mattr.attr);
	mk->mp->attrs[mk->mp->num - 1].param = kp;
	mk->mp->attrs[mk->mp->num - 1].mattr.show = param_attr_show;
	/* Do not allow runtime DAC changes to make param writable. */
	if ((kp->perm & (S_IWUSR | S_IWGRP | S_IWOTH)) != 0)
		mk->mp->attrs[mk->mp->num - 1].mattr.store = param_attr_store;
	else
		mk->mp->attrs[mk->mp->num - 1].mattr.store = NULL;
	mk->mp->attrs[mk->mp->num - 1].mattr.attr.name = (char *)name;
	mk->mp->attrs[mk->mp->num - 1].mattr.attr.mode = kp->perm;

	/* Fix up all the pointers, since krealloc can move us */
	for (i = 0; i < mk->mp->num; i++)
		mk->mp->grp.attrs[i] = &mk->mp->attrs[i].mattr.attr;
	mk->mp->grp.attrs[mk->mp->num] = NULL;
	return 0;
#endif
}

__unsafe static __init_or_module int add_sysfs_param(struct module_kobject *mk,
						     const struct kernel_param *kp,
						     const char *name)
{
	return __safec_add_sysfs_param(mk, kp, name);
}

#ifdef CONFIG_MODULES
static void free_module_param_attrs(struct module_kobject *mk)
{
	if (mk->mp)
		kfree(mk->mp->grp.attrs);
	kfree(mk->mp);
	mk->mp = NULL;
}

/*
 * module_param_sysfs_setup - setup sysfs support for one module
 * @mod: module
 * @kparam: module parameters (array)
 * @num_params: number of module parameters
 *
 * Adds sysfs entries for module parameters under
 * /sys/module/[mod->name]/parameters/
 */
int module_param_sysfs_setup(struct module *mod,
			     const struct kernel_param *kparam,
			     unsigned int num_params)
{
	int i, err;
	bool params = false;

	for (i = 0; i < num_params; i++) {
		if (kparam[i].perm == 0)
			continue;
		err = add_sysfs_param(&mod->mkobj, &kparam[i], kparam[i].name);
		if (err) {
			free_module_param_attrs(&mod->mkobj);
			return err;
		}
		params = true;
	}

	if (!params)
		return 0;

	/* Create the param group. */
	err = sysfs_create_group(&mod->mkobj.kobj, &mod->mkobj.mp->grp);
	if (err)
		free_module_param_attrs(&mod->mkobj);
	return err;
}

/*
 * module_param_sysfs_remove - remove sysfs support for one module
 * @mod: module
 *
 * Remove sysfs entries for module parameters and the corresponding
 * kobject.
 */
void module_param_sysfs_remove(struct module *mod)
{
	if (mod->mkobj.mp) {
		sysfs_remove_group(&mod->mkobj.kobj, &mod->mkobj.mp->grp);
		/*
		 * We are positive that no one is using any param
		 * attrs at this point. Deallocate immediately.
		 */
		free_module_param_attrs(&mod->mkobj);
	}
}
#endif

#ifdef __SAFE_C__
struct safec_module_kset_box {
	struct kset *_Unchecked __safec_nullable ptr;
};
__unsafe struct safec_module_kset_box __safec_module_kset_box;
__unsafe __asm__(".globl module_kset\n\t.set module_kset, __safec_module_kset_box");
#define module_kset (__safec_module_kset_box.ptr)
#else
struct kset *__safec_nullable module_kset;
#endif

#ifdef __SAFE_C__
static inline struct module_kobject *
params_to_module_kobject(struct kobject *kobj)
{
	return to_module_kobject(kobj);
}

__unsafe static inline struct module_kobject *_Owned __safec_nullable
params_alloc_module_kobject(void)
{
	return kzalloc(sizeof(struct module_kobject), GFP_KERNEL);
}
#else
#define params_to_module_kobject(kobj) to_module_kobject(kobj)
#define params_alloc_module_kobject() kzalloc_obj(struct module_kobject)
#endif

__unsafe static struct module_kobject *
__safec_lookup_or_create_module_kobject(const char *name)
{
	struct module_kobject *mk;
	struct kobject *kobj;
	int err;

	__unsafe {
		if (!module_kset)
			return NULL;
		kobj = kset_find_obj(module_kset, name);
	}
	if (kobj)
		return params_to_module_kobject(kobj);

	mk = params_alloc_module_kobject();
	if (!mk)
		return NULL;

	mk->mod = THIS_MODULE;
	__unsafe { mk->kobj.kset = module_kset; }
	err = kobject_init_and_add(&mk->kobj, &module_ktype, NULL, "%s", name);
	if (IS_ENABLED(CONFIG_MODULES) && !err)
		err = sysfs_create_file(&mk->kobj, &module_uevent.attr);
	if (err) {
		kobject_put(&mk->kobj);
		pr_crit("Adding module '%s' to sysfs failed (%d), the system may be unstable.\n",
			name, err);
		return NULL;
	}

	/* So that we hold reference in both cases. */
	kobject_get(&mk->kobj);

	return mk;
}

__unsafe struct module_kobject * __init_or_module
lookup_or_create_module_kobject(const char *name)
{
	return __safec_lookup_or_create_module_kobject(name);
}

__unsafe static void __safec_kernel_add_sysfs_param(const char *name,
					  const struct kernel_param *kparam,
					  unsigned int name_skip)
{
	struct module_kobject *mk;
	struct module_param_attrs *__safec_nullable mp;
	int err;

	mk = __safec_lookup_or_create_module_kobject(name);
	if (!mk)
		return;

	/* We need to remove old parameters before adding more. */
	mp = mk->mp;
	if (mp)
		sysfs_remove_group(&mk->kobj, &mp->grp);

	/* These should not fail at boot. */
#ifdef __SAFE_C__
	err = __safec_add_sysfs_param(mk, kparam,
			      __unsafe_forge_null_terminated(const char *,
							     (unsigned long)kparam->name + name_skip));
#else
	err = __safec_add_sysfs_param(mk, kparam, kparam->name + name_skip);
#endif
	BUG_ON(err);
	mp = mk->mp;
	BUG_ON(!mp);
	err = sysfs_create_group(&mk->kobj, &mp->grp);
	BUG_ON(err);
	kobject_uevent(&mk->kobj, KOBJ_ADD);
	kobject_put(&mk->kobj);
}

__unsafe static void __init kernel_add_sysfs_param(const char *name,
						   const struct kernel_param *kparam,
						   unsigned int name_skip)
{
	__safec_kernel_add_sysfs_param(name, kparam, name_skip);
}

/*
 * param_sysfs_builtin - add sysfs parameters for built-in modules
 *
 * Add module_parameters to sysfs for "modules" built into the kernel.
 *
 * The "module" name (KBUILD_MODNAME) is stored before a dot, the
 * "parameter" name is stored behind a dot in kernel_param->name. So,
 * extract the "module" name for all built-in kernel_param-eters,
 * and for all who have the same, call kernel_add_sysfs_param.
 */
__unsafe static void __safec_param_sysfs_builtin(void)
{
	const struct kernel_param *kp;
	unsigned int name_len;
	char modname[MODULE_NAME_LEN];

#ifdef __SAFE_C__
	for (kp = __unsafe_forge_single(const struct kernel_param *, &__start___param);
	     (unsigned long)kp < (unsigned long)&__stop___param;
	     kp = __unsafe_forge_single(const struct kernel_param *,
					(unsigned long)kp + sizeof(*kp))) {
		const char *__null_terminated dot;

		if (kp->perm == 0)
			continue;

		dot = strchr(kp->name, '.');
		if (!dot) {
			/* This happens for core_param() */
			strscpy(modname, "kernel");
			name_len = 0;
		} else {
			name_len = (unsigned long)dot - (unsigned long)kp->name + 1;
			strscpy(modname, kp->name, name_len);
		}
		kernel_add_sysfs_param(__unsafe_forge_null_terminated(const char *, modname),
				       kp, name_len);
	}
#else
	for (kp = __start___param; kp < __stop___param; kp++) {
		char *dot;

		if (kp->perm == 0)
			continue;

		dot = strchr(kp->name, '.');
		if (!dot) {
			/* This happens for core_param() */
			strscpy(modname, "kernel");
			name_len = 0;
		} else {
			name_len = dot - kp->name + 1;
			strscpy(modname, kp->name, name_len);
		}
		kernel_add_sysfs_param(modname, kp, name_len);
	}
#endif
}

__unsafe static void __init param_sysfs_builtin(void)
{
	__safec_param_sysfs_builtin();
}

__unsafe ssize_t __modver_version_show(const struct module_attribute *mattr,
			      struct module_kobject *mk, char *buf)
{
	const struct module_version_attribute *vattr =
		container_of_const(mattr, struct module_version_attribute, mattr);

	return scnprintf(buf, PAGE_SIZE, "%s\n", vattr->version);
}

__unsafe extern const struct module_version_attribute __start___modver[];
__unsafe extern const struct module_version_attribute __stop___modver[];

__unsafe static void __safec_version_sysfs_builtin(void)
{
	const struct module_version_attribute *vattr;
	struct module_kobject *mk;
	int err;

#ifdef __SAFE_C__
	for (vattr = __unsafe_forge_single(const struct module_version_attribute *, &__start___modver);
	     (unsigned long)vattr < (unsigned long)&__stop___modver;
	     vattr = __unsafe_forge_single(const struct module_version_attribute *,
					   (unsigned long)vattr + sizeof(*vattr))) {
		mk = lookup_or_create_module_kobject(vattr->module_name);
		if (mk) {
			err = sysfs_create_file(&mk->kobj, &vattr->mattr.attr);
			WARN_ON_ONCE(err);
			kobject_uevent(&mk->kobj, KOBJ_ADD);
			kobject_put(&mk->kobj);
		}
	}
#else
	for (vattr = __start___modver; vattr < __stop___modver; vattr++) {
		mk = lookup_or_create_module_kobject(vattr->module_name);
		if (mk) {
			err = sysfs_create_file(&mk->kobj, &vattr->mattr.attr);
			WARN_ON_ONCE(err);
			kobject_uevent(&mk->kobj, KOBJ_ADD);
			kobject_put(&mk->kobj);
		}
	}
#endif
}

__unsafe static void __init version_sysfs_builtin(void)
{
	__safec_version_sysfs_builtin();
}

/* module-related sysfs stuff */

static ssize_t module_attr_show(struct kobject *kobj,
				struct attribute *attr,
				char *buf)
{
	const struct module_attribute *attribute;
	struct module_kobject *mk;
	int ret;

	attribute = to_module_attr(attr);
	mk = to_module_kobject(kobj);

	if (!attribute->show)
		return -EIO;

	ret = attribute->show(attribute, mk, buf);

	return ret;
}

static ssize_t module_attr_store(struct kobject *kobj,
				struct attribute *attr,
				const char *buf, size_t len)
{
	const struct module_attribute *attribute;
	struct module_kobject *mk;
	int ret;

	attribute = to_module_attr(attr);
	mk = to_module_kobject(kobj);

	if (!attribute->store)
		return -EIO;

	ret = attribute->store(attribute, mk, buf, len);

	return ret;
}

static const struct sysfs_ops module_sysfs_ops = {
	.show = module_attr_show,
	.store = module_attr_store,
};

static int uevent_filter(const struct kobject *kobj)
{
	const struct kobj_type *ktype = get_ktype(kobj);

	if (ktype == &module_ktype)
		return 1;
	return 0;
}

static const struct kset_uevent_ops module_uevent_ops = {
	.filter = uevent_filter,
};

static void module_kobj_release(struct kobject *kobj)
{
	struct module_kobject *mk = params_to_module_kobject(kobj);
	struct completion *__safec_nullable comp;

	__unsafe { comp = mk->kobj_completion; }

	if (comp)
		complete(comp);
}

const struct kobj_type module_ktype = {
	.release   =	module_kobj_release,
	.sysfs_ops =	&module_sysfs_ops,
};

/*
 * param_sysfs_init - create "module" kset
 *
 * This must be done before any driver registration so that when a driver comes
 * from a built-in module, the driver core can add the module under /sys/module
 * and create the associated driver symlinks.
 */
static int __init param_sysfs_init(void)
{
	bool created;

	__unsafe {
		module_kset = kset_create_and_add("module", &module_uevent_ops, NULL);
		created = module_kset != NULL;
	}
	if (!created) {
		printk(KERN_WARNING "%s (%d): error creating kset\n",
			__FILE__, __LINE__);
		return -ENOMEM;
	}

	return 0;
}
pure_initcall(param_sysfs_init);

/*
 * param_sysfs_builtin_init - add sysfs version and parameter
 * attributes for built-in modules
 */
static int __init param_sysfs_builtin_init(void)
{
	bool has_kset;

	__unsafe { has_kset = module_kset != NULL; }
	if (!has_kset)
		return -ENOMEM;

	version_sysfs_builtin();
	param_sysfs_builtin();

	return 0;
}
late_initcall(param_sysfs_builtin_init);

#endif /* CONFIG_SYSFS */

#ifdef CONFIG_MODULES

/*
 * module_destroy_params - free all parameters for one module
 * @params: module parameters (array)
 * @num: number of module parameters
 */
void module_destroy_params(const struct kernel_param *params, unsigned int num)
{
	unsigned int i;

	for (i = 0; i < num; i++)
		if (params[i].ops->free)
			params[i].ops->free(params[i].arg);
}

#endif /* CONFIG_MODULES */
