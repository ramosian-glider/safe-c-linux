// SPDX-License-Identifier: GPL-2.0-or-later
/* Filesystem parameter parser.
 *
 * Copyright (C) 2018 Red Hat, Inc. All Rights Reserved.
 * Written by David Howells (dhowells@redhat.com)
 */

#include <linux/export.h>
#include <linux/fs_context.h>
#include <linux/fs_parser.h>
#include <linux/slab.h>
#include <linux/security.h>
#include <linux/namei.h>
#include "internal.h"

static const struct constant_table bool_names[] = {
	{ "0",		false },
	{ "1",		true },
	{ "false",	false },
	{ "no",		false },
	{ "true",	true },
	{ "yes",	true },
	{ },
};

#ifdef __SAFE_C__
__unsafe static const struct constant_table *__safec_nullable
__lookup_constant(const struct constant_table *__safec_nullable tbl, const char *name)
{
	if (!tbl)
		return NULL;
	{
		const struct constant_table *__unsafe_indexable t;

		for (t = tbl; ; t++) {
			const char *__safec_nullable tname = t->name;

			if (!tname)
				break;
			if (strcmp(name, tname) == 0)
				return __unsafe_forge_single(const struct constant_table *, t);
		}
	}
	return NULL;
}
#else
static const struct constant_table *
__lookup_constant(const struct constant_table *tbl, const char *name)
{
	for ( ; tbl->name; tbl++)
		if (strcmp(name, tbl->name) == 0)
			return tbl;
	return NULL;
}
#endif

/**
 * lookup_constant - Look up a constant by name in an ordered table
 * @tbl: The table of constants to search.
 * @name: The name to look up.
 * @not_found: The value to return if the name is not found.
 */
int lookup_constant(const struct constant_table *tbl, const char *name, int not_found)
{
	const struct constant_table *__safec_nullable p = __lookup_constant(tbl, name);

	return p ? p->value : not_found;
}
EXPORT_SYMBOL(lookup_constant);

static inline bool is_flag(const struct fs_parameter_spec *p)
{
	return p->type == NULL;
}

#ifdef __SAFE_C__
__unsafe static inline const char *__null_terminated
fs_param_string(const struct fs_parameter *param)
{
	return __unsafe_forge_null_terminated(const char *, param->string);
}

__unsafe static __always_inline const char *_Static __safec_nullable
__safec_param_key(const struct fs_parameter *param)
{
	return param->key;
}

__unsafe static __always_inline struct filename *_Static
__safec_param_filename(const struct fs_parameter *param)
{
	return __unsafe_forge_single(struct filename *, param->name);
}

__unsafe static __always_inline long
__safec_filename_err(const struct filename *f)
{
	return IS_ERR(f) ? PTR_ERR(f) : 0;
}

__unsafe static __always_inline const struct constant_table *__safec_nullable
__safec_spec_table(const struct fs_parameter_spec *p)
{
	return p->data ?
		__unsafe_forge_single(const struct constant_table *, p->data) :
		NULL;
}

__unsafe static __always_inline kuid_t
__safec_make_current_kuid(u32 val)
{
	return make_kuid(current_user_ns(), val);
}

__unsafe static __always_inline kgid_t
__safec_make_current_kgid(u32 val)
{
	return make_kgid(current_user_ns(), val);
}

__unsafe static __always_inline void
__safec_plog_warn_deprecated(struct p_log *log, const char *__safec_nullable key)
{
	warn_plog(log, "Deprecated parameter '%s'", key);
}

__unsafe static __always_inline int
__safec_plog_inval_unexpected(struct p_log *log, const char *__safec_nullable key)
{
	return inval_plog(log, "Unexpected value for '%s'", key);
}

__unsafe static __always_inline int
__safec_plog_inval_bad_value(struct p_log *log, const char *__safec_nullable key)
{
	return inval_plog(log, "Bad value for '%s'", key);
}

__unsafe static __always_inline int
__safec_plog_inval_uid(struct p_log *log, const char *__safec_nullable str)
{
	return inval_plog(log, "Invalid uid '%s'", str);
}

__unsafe static __always_inline int
__safec_plog_inval_gid(struct p_log *log, const char *__safec_nullable str)
{
	return inval_plog(log, "Invalid gid '%s'", str);
}

__unsafe static __always_inline int
__safec_invalf_not_path(struct fs_context *fc, const char *__safec_nullable key)
{
	return invalf(fc, "%s: not usable as path", key);
}

__unsafe static __always_inline void
__safec_errorf_lookup_fail(struct fs_context *fc, const char *__safec_nullable key,
			   const struct filename *f)
{
	errorf(fc, "%s: Lookup failure for '%s'", key, f->name);
}

__unsafe static __always_inline int
__safec_path_is_blk(const struct path *_path, bool *has_dentry)
{
	struct dentry *__safec_nullable dentry = _path->dentry;

	*has_dentry = (dentry != NULL);
	return dentry && S_ISBLK(d_backing_inode(dentry)->i_mode);
}

__unsafe static __always_inline void
__safec_errorf_non_blockdev(struct fs_context *fc, const char *__safec_nullable key,
			    const struct filename *f)
{
	errorf(fc, "%s: Non-blockdev passed as '%s'", key, f->name);
}

__unsafe static const struct fs_parameter_spec *__safec_nullable fs_lookup_key(
	const struct fs_parameter_spec *desc,
	struct fs_parameter *param, bool *negated)
{
	const struct fs_parameter_spec *__safec_nullable other = NULL;
	const struct fs_parameter_spec *__unsafe_indexable p;
	const char *__safec_nullable name = param->key;
	bool want_flag = param->type == fs_value_is_flag;

	*negated = false;
	if (!name)
		return NULL;
	for (p = desc; ; p++) {
		const struct fs_parameter_spec *sp =
			__unsafe_forge_single(const struct fs_parameter_spec *, p);
		const char *__safec_nullable sname = sp->name;

		if (!sname)
			break;
		if (strcmp(sname, name) != 0)
			continue;
		if (likely(is_flag(sp) == want_flag))
			return sp;
		other = sp;
	}
	if (want_flag) {
		const char *n = name;

		if (*n == 'n' && *(++n) == 'o' && *(++n)) {
			for (p = desc; ; p++) {
				const struct fs_parameter_spec *sp =
					__unsafe_forge_single(const struct fs_parameter_spec *, p);
				const char *__safec_nullable sname = sp->name;

				if (!sname)
					break;
				if (strcmp(sname, n) != 0)
					continue;
				if (!(sp->flags & fs_param_neg_with_no))
					continue;
				*negated = true;
				return sp;
			}
		}
	}
	return other;
}
#else
__unsafe static __always_inline const char *
__safec_param_key(const struct fs_parameter *param)
{
	return param->key;
}

__unsafe static __always_inline struct filename *
__safec_param_filename(const struct fs_parameter *param)
{
	return param->name;
}

__unsafe static __always_inline long
__safec_filename_err(const struct filename *f)
{
	return IS_ERR(f) ? PTR_ERR(f) : 0;
}

__unsafe static __always_inline const struct constant_table *
__safec_spec_table(const struct fs_parameter_spec *p)
{
	return p->data;
}

__unsafe static __always_inline kuid_t
__safec_make_current_kuid(u32 val)
{
	return make_kuid(current_user_ns(), val);
}

__unsafe static __always_inline kgid_t
__safec_make_current_kgid(u32 val)
{
	return make_kgid(current_user_ns(), val);
}

__unsafe static __always_inline void
__safec_plog_warn_deprecated(struct p_log *log, const char *__safec_nullable key)
{
	warn_plog(log, "Deprecated parameter '%s'", key);
}

__unsafe static __always_inline int
__safec_plog_inval_unexpected(struct p_log *log, const char *__safec_nullable key)
{
	return inval_plog(log, "Unexpected value for '%s'", key);
}

__unsafe static __always_inline int
__safec_plog_inval_bad_value(struct p_log *log, const char *__safec_nullable key)
{
	return inval_plog(log, "Bad value for '%s'", key);
}

__unsafe static __always_inline int
__safec_plog_inval_uid(struct p_log *log, const char *__safec_nullable str)
{
	return inval_plog(log, "Invalid uid '%s'", str);
}

__unsafe static __always_inline int
__safec_plog_inval_gid(struct p_log *log, const char *__safec_nullable str)
{
	return inval_plog(log, "Invalid gid '%s'", str);
}

__unsafe static __always_inline int
__safec_invalf_not_path(struct fs_context *fc, const char *__safec_nullable key)
{
	return invalf(fc, "%s: not usable as path", key);
}

__unsafe static __always_inline void
__safec_errorf_lookup_fail(struct fs_context *fc, const char *__safec_nullable key,
			   const struct filename *f)
{
	errorf(fc, "%s: Lookup failure for '%s'", key, f->name);
}

__unsafe static __always_inline int
__safec_path_is_blk(const struct path *_path, bool *has_dentry)
{
	struct dentry *__safec_nullable dentry = _path->dentry;

	*has_dentry = (dentry != NULL);
	return dentry && S_ISBLK(d_backing_inode(dentry)->i_mode);
}

__unsafe static __always_inline void
__safec_errorf_non_blockdev(struct fs_context *fc, const char *__safec_nullable key,
			    const struct filename *f)
{
	errorf(fc, "%s: Non-blockdev passed as '%s'", key, f->name);
}

static inline const char *fs_param_string(const struct fs_parameter *param)
{
	return param->string;
}

static const struct fs_parameter_spec *fs_lookup_key(
	const struct fs_parameter_spec *desc,
	struct fs_parameter *param, bool *negated)
{
	const struct fs_parameter_spec *p, *other = NULL;
	const char *name = param->key;
	bool want_flag = param->type == fs_value_is_flag;

	*negated = false;
	for (p = desc; p->name; p++) {
		if (strcmp(p->name, name) != 0)
			continue;
		if (likely(is_flag(p) == want_flag))
			return p;
		other = p;
	}
	if (want_flag) {
		if (name[0] == 'n' && name[1] == 'o' && name[2]) {
			for (p = desc; p->name; p++) {
				if (strcmp(p->name, name + 2) != 0)
					continue;
				if (!(p->flags & fs_param_neg_with_no))
					continue;
				*negated = true;
				return p;
			}
		}
	}
	return other;
}
#endif

/*
 * __fs_parse - Parse a filesystem configuration parameter
 * @log: The filesystem context to log errors through.
 * @desc: The parameter description to use.
 * @param: The parameter.
 * @result: Where to place the result of the parse
 *
 * Parse a filesystem configuration parameter and attempt a conversion for a
 * simple parameter for which this is requested.  If successful, the determined
 * parameter ID is placed into @result->key, the desired type is indicated in
 * @result->t and any converted value is placed into an appropriate member of
 * the union in @result.
 *
 * The function returns the parameter number if the parameter was matched,
 * -ENOPARAM if it wasn't matched and @desc->ignore_unknown indicated that
 * unknown parameters are okay and -EINVAL if there was a conversion issue or
 * the parameter wasn't recognised and unknowns aren't okay.
 */
int __fs_parse(struct p_log *log,
	     const struct fs_parameter_spec *desc,
	     struct fs_parameter *param,
	     struct fs_parse_result *result)
{
	const struct fs_parameter_spec *__safec_nullable p;

	result->uint_64 = 0;

	p = fs_lookup_key(desc, param, &result->negated);
	if (!p)
		return -ENOPARAM;

	if (p->flags & fs_param_deprecated)
		__safec_plog_warn_deprecated(log, __safec_param_key(param));

	/* Try to turn the type we were given into the type desired by the
	 * parameter and give an error if we can't.
	 */
#ifdef __SAFE_C__
	{
		fs_param_type *__safec_nullable type = p->type;

		if (!type) {
			if (param->type != fs_value_is_flag)
				return __safec_plog_inval_unexpected(
					log, __safec_param_key(param));
			__unsafe { result->boolean = !result->negated; }
		} else {
			int ret = type(log, p, param, result);
			if (ret)
				return ret;
		}
	}
#else
	if (is_flag(p)) {
		if (param->type != fs_value_is_flag)
			return __safec_plog_inval_unexpected(
				log, __safec_param_key(param));
		result->boolean = !result->negated;
	} else  {
		int ret = p->type(log, p, param, result);
		if (ret)
			return ret;
	}
#endif
	return p->opt;
}
EXPORT_SYMBOL(__fs_parse);

/**
 * fs_lookup_param - Look up a path referred to by a parameter
 * @fc: The filesystem context to log errors through.
 * @param: The parameter.
 * @want_bdev: T if want a blockdev
 * @flags: Pathwalk flags passed to filename_lookup()
 * @_path: The result of the lookup
 */
int fs_lookup_param(struct fs_context *fc,
		    struct fs_parameter *param,
		    bool want_bdev,
		    unsigned int flags,
		    struct path *_path)
{
	struct filename *f;
	bool put_f;
	int ret;

	switch (param->type) {
	case fs_value_is_string: {
		long err;

		f = getname_kernel(fs_param_string(param));
		err = __safec_filename_err(f);
		if (err)
			return err;
		param->dirfd = AT_FDCWD;
		put_f = true;
		break;
	}
	case fs_value_is_filename:
		f = __safec_param_filename(param);
		put_f = false;
		break;
	default:
		return __safec_invalf_not_path(fc, __safec_param_key(param));
	}

	ret = filename_lookup(param->dirfd, f, flags, _path, NULL);
	if (ret < 0) {
		__safec_errorf_lookup_fail(fc, __safec_param_key(param), f);
		goto out;
	}

	if (want_bdev) {
		bool has_dentry;

		if (!__safec_path_is_blk(_path, &has_dentry)) {
			path_put(_path);
#ifdef __SAFE_C__
			__unsafe {
				_path->dentry = 0;
				_path->mnt = 0;
			}
#else
			_path->dentry = NULL;
			_path->mnt = NULL;
#endif
			if (!has_dentry) {
				ret = -EINVAL;
			} else {
				__safec_errorf_non_blockdev(fc,
							    __safec_param_key(param),
							    f);
				ret = -ENOTBLK;
			}
		}
	}

out:
	if (put_f)
		putname(f);
	return ret;
}
EXPORT_SYMBOL(fs_lookup_param);

static int fs_param_bad_value(struct p_log *log, struct fs_parameter *param)
{
	return __safec_plog_inval_bad_value(log, __safec_param_key(param));
}

int fs_param_is_bool(struct p_log *log, const struct fs_parameter_spec *p,
		     struct fs_parameter *param, struct fs_parse_result *result)
{
	int b;
	if (param->type != fs_value_is_string)
		return fs_param_bad_value(log, param);
	{
		const char *str = fs_param_string(param);
		if (!*str && (p->flags & fs_param_can_be_empty))
			return 0;
		b = lookup_constant(bool_names, str, -1);
	}
	if (b == -1)
		return fs_param_bad_value(log, param);
	__unsafe { result->boolean = b; }
	return 0;
}
EXPORT_SYMBOL(fs_param_is_bool);

int fs_param_is_u32(struct p_log *log, const struct fs_parameter_spec *p,
		    struct fs_parameter *param, struct fs_parse_result *result)
{
	int base = (unsigned long)p->data;
	if (param->type != fs_value_is_string)
		return fs_param_bad_value(log, param);
	{
		const char *str = fs_param_string(param);
		if (!*str && (p->flags & fs_param_can_be_empty))
			return 0;
		if (kstrtouint(str, base, &result->uint_32) < 0)
			return fs_param_bad_value(log, param);
	}
	return 0;
}
EXPORT_SYMBOL(fs_param_is_u32);

int fs_param_is_s32(struct p_log *log, const struct fs_parameter_spec *p,
		    struct fs_parameter *param, struct fs_parse_result *result)
{
	if (param->type != fs_value_is_string)
		return fs_param_bad_value(log, param);
	{
		const char *str = fs_param_string(param);
		if (!*str && (p->flags & fs_param_can_be_empty))
			return 0;
		if (kstrtoint(str, 0, &result->int_32) < 0)
			return fs_param_bad_value(log, param);
	}
	return 0;
}
EXPORT_SYMBOL(fs_param_is_s32);

int fs_param_is_u64(struct p_log *log, const struct fs_parameter_spec *p,
		    struct fs_parameter *param, struct fs_parse_result *result)
{
	if (param->type != fs_value_is_string)
		return fs_param_bad_value(log, param);
	{
		const char *str = fs_param_string(param);
		if (!*str && (p->flags & fs_param_can_be_empty))
			return 0;
		if (kstrtoull(str, 0, &result->uint_64) < 0)
			return fs_param_bad_value(log, param);
	}
	return 0;
}
EXPORT_SYMBOL(fs_param_is_u64);

int fs_param_is_enum(struct p_log *log, const struct fs_parameter_spec *p,
		     struct fs_parameter *param, struct fs_parse_result *result)
{
	const struct constant_table *__safec_nullable c;
	if (param->type != fs_value_is_string)
		return fs_param_bad_value(log, param);
	{
		const char *str = fs_param_string(param);
		if (!*str && (p->flags & fs_param_can_be_empty))
			return 0;
		c = __lookup_constant(__safec_spec_table(p), str);
	}
	if (!c)
		return fs_param_bad_value(log, param);
	result->uint_32 = c->value;
	return 0;
}
EXPORT_SYMBOL(fs_param_is_enum);

int fs_param_is_string(struct p_log *log, const struct fs_parameter_spec *p,
		       struct fs_parameter *param, struct fs_parse_result *result)
{
	if (param->type != fs_value_is_string ||
	    (!*fs_param_string(param) && !(p->flags & fs_param_can_be_empty)))
		return fs_param_bad_value(log, param);
	return 0;
}
EXPORT_SYMBOL(fs_param_is_string);

int fs_param_is_fd(struct p_log *log, const struct fs_parameter_spec *p,
		  struct fs_parameter *param, struct fs_parse_result *result)
{
	switch (param->type) {
	case fs_value_is_string: {
		const char *str = fs_param_string(param);

		if ((!*str && !(p->flags & fs_param_can_be_empty)) ||
		    kstrtouint(str, 0, &result->uint_32) < 0)
			break;
		if (result->uint_32 <= INT_MAX)
			return 0;
		break;
	}
	case fs_value_is_file:
		result->uint_32 = param->dirfd;
		if (result->uint_32 <= INT_MAX)
			return 0;
		break;
	default:
		break;
	}
	return fs_param_bad_value(log, param);
}
EXPORT_SYMBOL(fs_param_is_fd);

int fs_param_is_file_or_string(struct p_log *log,
			       const struct fs_parameter_spec *p,
			       struct fs_parameter *param,
			       struct fs_parse_result *result)
{
	switch (param->type) {
	case fs_value_is_string:
		return fs_param_is_string(log, p, param, result);
	case fs_value_is_file:
		result->uint_32 = param->dirfd;
		if (result->uint_32 <= INT_MAX)
			return 0;
		break;
	default:
		break;
	}
	return fs_param_bad_value(log, param);
}
EXPORT_SYMBOL(fs_param_is_file_or_string);

int fs_param_is_uid(struct p_log *log, const struct fs_parameter_spec *p,
		    struct fs_parameter *param, struct fs_parse_result *result)
{
	kuid_t uid;

	if (fs_param_is_u32(log, p, param, result) != 0)
		return fs_param_bad_value(log, param);

	uid = __safec_make_current_kuid(result->uint_32);
	if (!uid_valid(uid))
		return __safec_plog_inval_uid(log, fs_param_string(param));

	result->uid = uid;
	return 0;
}
EXPORT_SYMBOL(fs_param_is_uid);

int fs_param_is_gid(struct p_log *log, const struct fs_parameter_spec *p,
		    struct fs_parameter *param, struct fs_parse_result *result)
{
	kgid_t gid;

	if (fs_param_is_u32(log, p, param, result) != 0)
		return fs_param_bad_value(log, param);

	gid = __safec_make_current_kgid(result->uint_32);
	if (!gid_valid(gid))
		return __safec_plog_inval_gid(log, fs_param_string(param));

	result->gid = gid;
	return 0;
}
EXPORT_SYMBOL(fs_param_is_gid);

int fs_param_is_blockdev(struct p_log *log, const struct fs_parameter_spec *p,
		  struct fs_parameter *param, struct fs_parse_result *result)
{
	return 0;
}
EXPORT_SYMBOL(fs_param_is_blockdev);

#ifdef CONFIG_VALIDATE_FS_PARSER
/**
 * fs_validate_description - Validate a parameter specification array
 * @name: Owner name of the parameter specification array
 * @desc: The parameter specification array to validate.
 */
bool fs_validate_description(const char *name,
	const struct fs_parameter_spec *desc)
{
	const struct fs_parameter_spec *param, *p2;
	bool good = true;

	for (param = desc; param->name; param++) {
		/* Check for duplicate parameter names */
		for (p2 = desc; p2 < param; p2++) {
			if (strcmp(param->name, p2->name) == 0) {
				if (is_flag(param) != is_flag(p2))
					continue;
				pr_err("VALIDATE %s: PARAM[%s]: Duplicate\n",
				       name, param->name);
				good = false;
			}
		}
	}
	return good;
}
#endif /* CONFIG_VALIDATE_FS_PARSER */
