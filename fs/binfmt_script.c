// SPDX-License-Identifier: GPL-2.0-only
/*
 *  linux/fs/binfmt_script.c
 *
 *  Copyright (C) 1996  Martin von Löwis
 *  original #!-checking implemented by tytso.
 */

#include <linux/module.h>
#include <linux/string.h>
#include <linux/stat.h>
#include <linux/binfmts.h>
#include <linux/init.h>
#include <linux/file.h>
#include <linux/err.h>
#include <linux/fs.h>

static inline bool spacetab(char c) { return c == ' ' || c == '\t'; }
#ifdef __SAFE_C__
static inline char *__bidi_indexable __safec_nullable
next_non_spacetab(char *__bidi_indexable first, char *__bidi_indexable last)
{
	for (; first <= last; first++)
		if (!spacetab(*first))
			return first;
	return NULL;
}
static inline char *__bidi_indexable __safec_nullable
next_terminator(char *__bidi_indexable first, char *__bidi_indexable last)
{
	for (; first <= last; first++)
		if (spacetab(*first) || !*first)
			return first;
	return NULL;
}
#else
static inline const char *next_non_spacetab(const char *first, const char *last)
{
	for (; first <= last; first++)
		if (!spacetab(*first))
			return first;
	return NULL;
}
static inline const char *next_terminator(const char *first, const char *last)
{
	for (; first <= last; first++)
		if (spacetab(*first) || !*first)
			return first;
	return NULL;
}
#endif

#ifdef __SAFE_C__
__unsafe static __always_inline long
__safec_file_err(const struct file *file)
{
	return IS_ERR(file) ? PTR_ERR(file) : 0;
}

__unsafe static __always_inline int
__safec_copy_bprm_buf_str(struct linux_binprm *bprm, size_t off)
{
	return copy_string_kernel(
		__unsafe_null_terminated_from_indexable(&bprm->buf[off]),
		bprm);
}

__unsafe static __always_inline int
__safec_change_bprm_interp(struct linux_binprm *bprm, size_t off)
{
	return bprm_change_interp(
		__unsafe_null_terminated_from_indexable(&bprm->buf[off]),
		bprm);
}
#endif

static int load_script(struct linux_binprm *bprm)
{
#ifdef __SAFE_C__
	char *__bidi_indexable __safec_nullable i_name;
	char *__bidi_indexable __safec_nullable i_sep;
	char *__bidi_indexable __safec_nullable i_arg;
	char *__bidi_indexable __safec_nullable found_end;
	char *__bidi_indexable i_end;
	char *__bidi_indexable buf_end;
	size_t name_off;
	size_t arg_off = 0;
	bool has_arg = false;
#else
	const char *i_name, *i_sep, *i_arg, *i_end, *buf_end;
#endif
	struct file *file;
	int retval;

	/* Not ours to exec if we don't start with "#!". */
	if ((bprm->buf[0] != '#') || (bprm->buf[1] != '!'))
		return -ENOEXEC;

	/*
	 * This section handles parsing the #! line into separate
	 * interpreter path and argument strings. We must be careful
	 * because bprm->buf is not yet guaranteed to be NUL-terminated
	 * (though the buffer will have trailing NUL padding when the
	 * file size was smaller than the buffer size).
	 *
	 * We do not want to exec a truncated interpreter path, so either
	 * we find a newline (which indicates nothing is truncated), or
	 * we find a space/tab/NUL after the interpreter path (which
	 * itself may be preceded by spaces/tabs). Truncating the
	 * arguments is fine: the interpreter can re-read the script to
	 * parse them on its own.
	 */
	buf_end = bprm->buf + sizeof(bprm->buf) - 1;
#ifdef __SAFE_C__
	found_end = NULL;
	for (size_t i = 0; i < sizeof(bprm->buf); i++) {
		if (bprm->buf[i] == '\n') {
			found_end = &bprm->buf[i];
			break;
		}
		if (bprm->buf[i] == '\0')
			break;
	}
	if (!found_end) {
		found_end = next_non_spacetab(bprm->buf + 2, buf_end);
		if (!found_end)
			return -ENOEXEC; /* Entire buf is spaces/tabs */
		/*
		 * If there is no later space/tab/NUL we must assume the
		 * interpreter path is truncated.
		 */
		if (!next_terminator(found_end, buf_end))
			return -ENOEXEC;
		i_end = buf_end;
	} else {
		i_end = found_end;
	}
#else
	i_end = strnchr(bprm->buf, sizeof(bprm->buf), '\n');
	if (!i_end) {
		i_end = next_non_spacetab(bprm->buf + 2, buf_end);
		if (!i_end)
			return -ENOEXEC; /* Entire buf is spaces/tabs */
		/*
		 * If there is no later space/tab/NUL we must assume the
		 * interpreter path is truncated.
		 */
		if (!next_terminator(i_end, buf_end))
			return -ENOEXEC;
		i_end = buf_end;
	}
#endif
	/* Trim any trailing spaces/tabs from i_end */
	while (spacetab(i_end[-1]))
		i_end--;

	/* Skip over leading spaces/tabs */
	i_name = next_non_spacetab(bprm->buf+2, i_end);
	if (!i_name || (i_name == i_end))
		return -ENOEXEC; /* No interpreter name found */

	/* Is there an optional argument? */
	i_arg = NULL;
	i_sep = next_terminator(i_name, i_end);
	if (i_sep && (*i_sep != '\0'))
		i_arg = next_non_spacetab(i_sep, i_end);

	/*
	 * If the script filename will be inaccessible after exec, typically
	 * because it is a "/dev/fd/<fd>/.." path against an O_CLOEXEC fd, give
	 * up now (on the assumption that the interpreter will want to load
	 * this file).
	 */
	if (bprm->interp_flags & BINPRM_FLAGS_PATH_INACCESSIBLE)
		return -ENOENT;

	/*
	 * OK, we've parsed out the interpreter name and
	 * (optional) argument.
	 * Splice in (1) the interpreter's name for argv[0]
	 *           (2) (optional) argument to interpreter
	 *           (3) filename of shell script (replace argv[0])
	 *
	 * This is done in reverse order, because of how the
	 * user environment and arguments are stored.
	 */
#ifdef __SAFE_C__
	*i_end = '\0';
	if (i_arg && i_sep) {
		*i_sep = '\0';
		has_arg = true;
		arg_off = (size_t)(i_arg - bprm->buf);
	}
	name_off = (size_t)(i_name - bprm->buf);
#endif
	retval = remove_arg_zero(bprm);
	if (retval)
		return retval;
	{
		const char *__safec_nullable interp = bprm->interp;

		if (unlikely(!interp))
			return -ENOEXEC;
#ifdef __SAFE_C__
		__unsafe {
			retval = copy_string_kernel(interp, bprm);
		}
#else
		retval = copy_string_kernel(interp, bprm);
#endif
	}
	if (retval < 0)
		return retval;
	bprm->argc++;
#ifdef __SAFE_C__
	if (has_arg) {
		retval = __safec_copy_bprm_buf_str(bprm, arg_off);
		if (retval < 0)
			return retval;
		bprm->argc++;
	}
	retval = __safec_copy_bprm_buf_str(bprm, name_off);
	if (retval)
		return retval;
	bprm->argc++;
	retval = __safec_change_bprm_interp(bprm, name_off);
	if (retval < 0)
		return retval;

	/*
	 * OK, now restart the process with the interpreter's dentry.
	 */
	__unsafe {
		file = open_exec(__unsafe_null_terminated_from_indexable(
			&bprm->buf[name_off]));
	}
#else
	*((char *)i_end) = '\0';
	if (i_arg) {
		*((char *)i_sep) = '\0';
		retval = copy_string_kernel(i_arg, bprm);
		if (retval < 0)
			return retval;
		bprm->argc++;
	}
	retval = copy_string_kernel(i_name, bprm);
	if (retval)
		return retval;
	bprm->argc++;
	retval = bprm_change_interp(i_name, bprm);
	if (retval < 0)
		return retval;

	/*
	 * OK, now restart the process with the interpreter's dentry.
	 */
	file = open_exec(i_name);
#endif
#ifdef __SAFE_C__
	{
		long err = __safec_file_err(file);

		if (err)
			return err;
	}
#else
	if (IS_ERR(file))
		return PTR_ERR(file);
#endif

	bprm->interpreter = file;
	return 0;
}

__unsafe static struct linux_binfmt script_format = {
	.module		= THIS_MODULE,
	.load_binary	= load_script,
};

static int __init init_script_binfmt(void)
{
	register_binfmt(&script_format);
	return 0;
}

static void __exit exit_script_binfmt(void)
{
	unregister_binfmt(&script_format);
}

core_initcall(init_script_binfmt);
#if defined(__SAFE_C__) && !defined(MODULE)
static const struct {
	exitcall_t fn;
} __exitcall_exit_script_binfmt __exit_call = { exit_script_binfmt };
#else
module_exit(exit_script_binfmt);
#endif
MODULE_DESCRIPTION("Kernel support for scripts starting with #!");
MODULE_LICENSE("GPL");
