// SPDX-License-Identifier: GPL-2.0-only
/*
 * sysctl.c: General linux system control interface
 */

#include <linux/sysctl.h>
#include <linux/bitmap.h>
#include <linux/proc_fs.h>
#include <linux/ctype.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kobject.h>
#include <linux/highuid.h>
#include <linux/writeback.h>
#include <linux/initrd.h>
#include <linux/limits.h>
#include <linux/syscalls.h>
#include <linux/capability.h>

#include "../lib/kstrtox.h"

#include <linux/uaccess.h>
#include <asm/processor.h>

/* shared constants to be used in various sysctls */
#ifndef __SAFE_C__
const
#endif
int sysctl_vals[] = { 0, 1, 2, 3, 4, 100, 200, 1000, 3000, INT_MAX, 65535, -1 };
EXPORT_SYMBOL(sysctl_vals);

#ifndef __SAFE_C__
const
#endif
unsigned long sysctl_long_vals[] = { 0, 1, LONG_MAX };
EXPORT_SYMBOL_GPL(sysctl_long_vals);

#ifdef __SAFE_C__
__unsafe static inline void *__single __safec_nullable
sysctl_table_data(const struct ctl_table *table)
{
	return table->data;
}

__unsafe static inline bool
sysctl_uint_in_range(const struct ctl_table *tbl, uint val)
{
	return (!tbl->extra1 || *(const uint *)tbl->extra1 <= val) &&
	       (!tbl->extra2 || *(const uint *)tbl->extra2 >= val);
}

__unsafe static inline bool
sysctl_int_in_range(const struct ctl_table *tbl, int val)
{
	return (!tbl->extra1 || *(const int *)tbl->extra1 <= val) &&
	       (!tbl->extra2 || *(const int *)tbl->extra2 >= val);
}

__unsafe static inline bool
sysctl_ulong_in_range(const struct ctl_table *tbl, ulong val)
{
	return (!tbl->extra1 || *(const ulong *)tbl->extra1 <= val) &&
	       (!tbl->extra2 || *(const ulong *)tbl->extra2 >= val);
}

__unsafe static inline int
sysctl_dointvec_local(const struct ctl_table *table, int dir, void *buffer,
		      size_t *lenp, loff_t *ppos, int *val)
{
	struct ctl_table tmp = *table;

	tmp.maxlen = sizeof(*val);
	tmp.data = val;
	return proc_dointvec(&tmp, dir, buffer, lenp, ppos);
}

__unsafe static inline int
sysctl_dou8_range_local(const struct ctl_table *table, int dir, void *buffer,
			size_t *lenp, loff_t *ppos, unsigned int *val,
			unsigned int *min, unsigned int *max)
{
	struct ctl_table tmp = *table;

	tmp.maxlen = sizeof(*val);
	tmp.data = val;
	if (!tmp.extra1)
		tmp.extra1 = min;
	if (!tmp.extra2)
		tmp.extra2 = max;
	return proc_douintvec_minmax(&tmp, dir, buffer, lenp, ppos);
}

__unsafe static inline int
sysctl_static_key_dointvec(const struct ctl_table *table, int dir,
			   void *buffer, size_t *lenp, loff_t *ppos, int *val)
{
	struct ctl_table tmp = {
		.data   = val,
		.maxlen = sizeof(*val),
		.mode   = table->mode,
		.extra1 = SYSCTL_ZERO,
		.extra2 = SYSCTL_ONE,
	};

	return proc_dointvec_minmax(&tmp, dir, buffer, lenp, ppos);
}

__unsafe static inline char *__bidi_indexable
sysctl_bidi_ptr(void *p, size_t n)
{
	return __unsafe_forge_bidi_indexable(char *, p, n);
}

__unsafe static inline unsigned long *__single
sysctl_deref_ulong_ptr(void *p)
{
	return *(unsigned long *__single *)__unsafe_forge_single(unsigned long **, p);
}

__unsafe static inline struct static_key *__single
sysctl_to_static_key(void *p)
{
	return (struct static_key *__single)__unsafe_forge_single(struct static_key *, p);
}

__unsafe static inline bool *__single sysctl_to_bool(void *p)
{
	return (bool *__single)__unsafe_forge_single(bool *, p);
}

__unsafe static inline u8 *__single sysctl_to_u8(void *p)
{
	return (u8 *__single)__unsafe_forge_single(u8 *, p);
}
#endif

#ifdef CONFIG_SYSCTL

/* Constants used for minimum and maximum */
__unsafe static
#ifndef __SAFE_C__
const
#endif
int ngroups_max = NGROUPS_MAX;
__unsafe static
#ifndef __SAFE_C__
const
#endif
int cap_last_cap = CAP_LAST_CAP;

/**
 * enum sysctl_writes_mode - supported sysctl write modes
 *
 * @SYSCTL_WRITES_LEGACY: each write syscall must fully contain the sysctl value
 *	to be written, and multiple writes on the same sysctl file descriptor
 *	will rewrite the sysctl value, regardless of file position. No warning
 *	is issued when the initial position is not 0.
 * @SYSCTL_WRITES_WARN: same as above but warn when the initial file position is
 *	not 0.
 * @SYSCTL_WRITES_STRICT: writes to numeric sysctl entries must always be at
 *	file position 0 and the value must be fully contained in the buffer
 *	sent to the write syscall. If dealing with strings respect the file
 *	position, but restrict this to the max length of the buffer, anything
 *	passed the max length will be ignored. Multiple writes will append
 *	to the buffer.
 *
 * These write modes control how current file position affects the behavior of
 * updating internal kernel (SYSCTL_USER_TO_KERN) sysctl values through the proc
 * interface on each write.
 */
enum sysctl_writes_mode {
	SYSCTL_WRITES_LEGACY		= -1,
	SYSCTL_WRITES_WARN		= 0,
	SYSCTL_WRITES_STRICT		= 1,
};

__unsafe static enum sysctl_writes_mode sysctl_writes_strict = SYSCTL_WRITES_STRICT;

static int _proc_do_string(
		char *__bidi_indexable data, int maxlen, int dir,
		char *__bidi_indexable buffer, size_t *lenp, loff_t *ppos)
{
	size_t len, buf_len = *lenp;
	char c;
	char *__bidi_indexable p;

	if (!data || maxlen <= 0 || !buf_len) {
		*lenp = 0;
		return 0;
	}

	if (SYSCTL_USER_TO_KERN(dir)) {
		if (sysctl_writes_strict == SYSCTL_WRITES_STRICT) {
			/* Only continue writes not past the end of buffer. */
			for (len = 0; len < (size_t)maxlen && data[len]; len++)
				;
			if (len > (size_t)maxlen - 1)
				len = maxlen - 1;

			if (*ppos > len)
				return 0;
			len = *ppos;
		} else {
			/* Start writing from beginning of buffer. */
			len = 0;
		}

		*ppos += buf_len;
		p = buffer;
		while ((size_t)(p - buffer) < buf_len && len < (size_t)maxlen - 1) {
			c = *(p++);
			if (c == 0 || c == '\n')
				break;
			data[len++] = c;
		}
		data[len] = 0;
	} else {
		size_t off = *ppos;

		for (len = 0; len < (size_t)maxlen && data[len]; len++)
			;

		if (off > len) {
			*lenp = 0;
			return 0;
		}

		len -= off;

		if (len > buf_len)
			len = buf_len;
		if (len)
			memcpy(buffer, data + off, len);
		if (len < buf_len) {
			buffer[len] = '\n';
			len++;
		}
		*lenp = len;
		*ppos += len;
	}
	return 0;
}

__unsafe
static void warn_sysctl_write(const struct ctl_table *table)
{
	pr_warn_once("%s wrote to %s when file position was not 0!\n"
		"This will not be supported in the future. To silence this\n"
		"warning, set kernel.sysctl_writes_strict = -1\n",
		current->comm, table->procname);
}

/**
 * proc_first_pos_non_zero_ignore - check if first position is allowed
 * @ppos: file position
 * @table: the sysctl table
 *
 * Returns: true if the first position is non-zero and the sysctl_writes_strict
 * mode indicates this is not allowed for numeric input types. String proc
 * handlers can ignore the return value.
 */
static bool proc_first_pos_non_zero_ignore(loff_t *ppos,
					   const struct ctl_table *table)
{
	if (!*ppos)
		return false;

	switch (sysctl_writes_strict) {
	case SYSCTL_WRITES_STRICT:
		return true;
	case SYSCTL_WRITES_WARN:
		warn_sysctl_write(table);
		return false;
	default:
		return false;
	}
}

/**
 * proc_dostring - read a string sysctl
 * @table: the sysctl table
 * @dir: %TRUE if this is a write to the sysctl file
 * @buffer: the user buffer
 * @lenp: the size of the user buffer
 * @ppos: file position
 *
 * Reads/writes a string from/to the user buffer. If the kernel
 * buffer provided is not large enough to hold the string, the
 * string is truncated. The copied string is %NULL-terminated.
 * If the string is being read by the user process, it is copied
 * and a newline '\n' is added. It is truncated if the buffer is
 * not large enough.
 *
 * Returns: %0 on success.
 */
int proc_dostring(const struct ctl_table *table, int dir,
		  void *buffer, size_t *lenp, loff_t *ppos)
{
	if (SYSCTL_USER_TO_KERN(dir))
		proc_first_pos_non_zero_ignore(ppos, table);

#ifdef __SAFE_C__
	{
		size_t buf_sz = *lenp;
		void *__single __safec_nullable raw_data = sysctl_table_data(table);
		char *__bidi_indexable data_buf;
		char *__bidi_indexable user_buf;

		if (!raw_data || table->maxlen <= 0 || !buf_sz) {
			*lenp = 0;
			return 0;
		}
		data_buf = sysctl_bidi_ptr(raw_data, table->maxlen);
		user_buf = sysctl_bidi_ptr(buffer, buf_sz);
		return _proc_do_string(data_buf, table->maxlen, dir,
				       user_buf, lenp, ppos);
	}
#else
	return _proc_do_string(table->data, table->maxlen, dir, buffer, lenp,
			ppos);
#endif
}

#ifdef __SAFE_C__
static char *__bidi_indexable proc_skip_spaces(char *__bidi_indexable buf, size_t *size)
{
	while (*size) {
		if (!isspace(*buf))
			break;
		(*size)--;
		buf++;
	}
	return buf;
}

static char *__bidi_indexable proc_skip_char(char *__bidi_indexable buf, size_t *size, const char v)
{
	while (*size) {
		if (*buf != v)
			break;
		(*size)--;
		buf++;
	}
	return buf;
}
#else
static void proc_skip_spaces(char **buf, size_t *size)
{
	while (*size) {
		if (!isspace(**buf))
			break;
		(*size)--;
		(*buf)++;
	}
}

static void proc_skip_char(char **buf, size_t *size, const char v)
{
	while (*size) {
		if (**buf != v)
			break;
		(*size)--;
		(*buf)++;
	}
}
#endif

/**
 * strtoul_lenient - parse an ASCII formatted integer from a buffer and only
 *                   fail on overflow
 *
 * @cp: kernel buffer containing the string to parse
 * @endp: pointer to store the trailing characters
 * @base: the base to use
 * @res: where the parsed integer will be stored
 *
 * This function will fail the parse on overflow. If there wasn't an overflow
 * the function will defer the decision what characters count as invalid to the
 * caller.
 *
 * Returns:
 * * %0 on success and @res will contain the parsed integer,
 *   @endp will hold any trailing characters.
 * * %-ERANGE on overflow.
 */
#ifdef __SAFE_C__
static int strtoul_lenient(const char *cp, size_t *end_off, unsigned int base,
			   unsigned long *res)
{
	unsigned long long result;
	const char *__null_terminated fixed;
	unsigned int rv;
	size_t prefix_off;

	fixed = _parse_integer_fixup_radix(cp, &base);
	prefix_off = (unsigned long)fixed - (unsigned long)cp;
	rv = _parse_integer(fixed, base, &result);
	if ((rv & KSTRTOX_OVERFLOW) || (result != (unsigned long)result))
		return -ERANGE;

	if (end_off)
		*end_off = prefix_off + rv;

	*res = (unsigned long)result;
	return 0;
}
#else
static int strtoul_lenient(const char *cp, char **endp, unsigned int base,
			   unsigned long *res)
{
	unsigned long long result;
	unsigned int rv;

	cp = _parse_integer_fixup_radix(cp, &base);
	rv = _parse_integer(cp, base, &result);
	if ((rv & KSTRTOX_OVERFLOW) || (result != (unsigned long)result))
		return -ERANGE;

	cp += rv;

	if (endp)
		*endp = (char *)cp;

	*res = (unsigned long)result;
	return 0;
}
#endif

#define TMPBUFLEN 22
/**
 * proc_get_long - reads an ASCII formatted integer from a user buffer
 *
 * @buf: a kernel buffer
 * @size: size of the kernel buffer
 * @val: this is where the number will be stored
 * @neg: set to %TRUE if number is negative
 * @perm_tr: a vector which contains the allowed trailers
 * @perm_tr_len: size of the perm_tr vector
 * @tr: pointer to store the trailer character
 *
 * Returns:
 * * %0 on success and @buf and @size are updated with
 *   the amount of bytes read. If @tr is non-NULL and a trailing
 *   character exists (size is non-zero after returning from this
 *   function), @tr is updated with the trailing character.
 * * %-EINVAL on failure.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline int
__safec_strtoul_off(const char *__bidi_indexable tmp, size_t off,
		    size_t *parsed_off, unsigned long *val)
{
	const char *__null_terminated p_str =
		__unsafe_forge_null_terminated(const char *, &tmp[off]);

	return strtoul_lenient(p_str, parsed_off, 0, val);
}

static int proc_get_long(const char *__bidi_indexable buf, size_t *size,
			  unsigned long *val, bool *neg,
			  const char *__safec_sized_by(perm_tr_len) perm_tr,
			  unsigned perm_tr_len, char *__safec_nullable tr)
{
	char tmp[TMPBUFLEN];
	ssize_t len = *size;
	size_t off = 0, parsed_off = 0;

	if (len <= 0)
		return -EINVAL;

	if (len > TMPBUFLEN - 1)
		len = TMPBUFLEN - 1;

	memcpy(tmp, buf, len);

	tmp[len] = 0;
	if (tmp[0] == '-' && *size > 1) {
		*neg = true;
		off = 1;
	} else {
		*neg = false;
	}
	if (!isdigit(tmp[off]))
		return -EINVAL;

	if (__safec_strtoul_off(tmp, off, &parsed_off, val))
		return -EINVAL;

	len = off + parsed_off;

	/* We don't know if the next char is whitespace thus we may accept
	 * invalid integers (e.g. 1234...a) or two integers instead of one
	 * (e.g. 123...1). So lets not allow such large numbers. */
	if (len == TMPBUFLEN - 1)
		return -EINVAL;

	if (len < *size && perm_tr_len && !memchr(perm_tr, tmp[len], perm_tr_len))
		return -EINVAL;

	if (tr && (len < *size))
		*tr = tmp[len];

	*size -= len;

	return 0;
}
#else
static int proc_get_long(char **buf, size_t *size,
			  unsigned long *val, bool *neg,
			  const char *perm_tr, unsigned perm_tr_len, char *tr)
{
	char *p, tmp[TMPBUFLEN];
	ssize_t len = *size;

	if (len <= 0)
		return -EINVAL;

	if (len > TMPBUFLEN - 1)
		len = TMPBUFLEN - 1;

	memcpy(tmp, *buf, len);

	tmp[len] = 0;
	p = tmp;
	if (*p == '-' && *size > 1) {
		*neg = true;
		p++;
	} else
		*neg = false;
	if (!isdigit(*p))
		return -EINVAL;

	if (strtoul_lenient(p, &p, 0, val))
		return -EINVAL;

	len = p - tmp;

	/* We don't know if the next char is whitespace thus we may accept
	 * invalid integers (e.g. 1234...a) or two integers instead of one
	 * (e.g. 123...1). So lets not allow such large numbers. */
	if (len == TMPBUFLEN - 1)
		return -EINVAL;

	if (len < *size && perm_tr_len && !memchr(perm_tr, *p, perm_tr_len))
		return -EINVAL;

	if (tr && (len < *size))
		*tr = *p;

	*buf += len;
	*size -= len;

	return 0;
}
#endif

/**
 * proc_put_long - converts an integer to a decimal ASCII formatted string
 *
 * @buf: the user buffer
 * @size: the size of the user buffer
 * @val: the integer to be converted
 * @neg: sign of the number, %TRUE for negative
 *
 * In case of success @buf and @size are updated with the amount of bytes
 * written.
 */
__unsafe static __always_inline int
__safec_fmt_long(char *__bidi_indexable tmp, size_t size,
		 bool neg, unsigned long val)
{
	if (neg)
		return scnprintf(tmp, size, "-%lu", val);
	return scnprintf(tmp, size, "%lu", val);
}

#ifdef __SAFE_C__
static char *__bidi_indexable proc_put_long(char *__bidi_indexable buf,
					    size_t *size, unsigned long val,
					    bool neg)
{
	int len;
	char tmp[TMPBUFLEN];

	len = __safec_fmt_long(tmp, sizeof(tmp), neg, val);
	if (len > *size)
		len = *size;
	if (len)
		memcpy(buf, tmp, len);
	*size -= len;
	buf += len;
	return buf;
}
#else
static void proc_put_long(void **buf, size_t *size, unsigned long val, bool neg)
{
	int len;
	char tmp[TMPBUFLEN], *p = tmp;

	sprintf(p, "%s%lu", neg ? "-" : "", val);
	len = strlen(tmp);
	if (len > *size)
		len = *size;
	memcpy(*buf, tmp, len);
	*size -= len;
	*buf += len;
}
#endif
#undef TMPBUFLEN

#ifdef __SAFE_C__
static char *__bidi_indexable proc_put_char(char *__bidi_indexable buf,
					    size_t *size, char c)
{
	if (*size) {
		*buf++ = c;
		(*size)--;
	}
	return buf;
}
#else
static void proc_put_char(void **buf, size_t *size, char c)
{
	if (*size) {
		char **buffer = (char **)buf;
		**buffer = c;

		(*size)--;
		(*buffer)++;
		*buf = *buffer;
	}
}
#endif

/**
 * proc_uint_u2k_conv_uop - Assign user value to a kernel pointer
 *
 * @u_ptr: pointer to user space variable
 * @k_ptr: pointer to kernel variable
 * @u_ptr_op: execute this function before assigning to k_ptr
 *
 * Uses WRITE_ONCE to assign value to k_ptr. Executes u_ptr_op if
 * not NULL. Check that the values are less than UINT_MAX to avoid
 * having to support wrap around from userspace.
 *
 * Returns: %0 on success.
 */
int proc_uint_u2k_conv_uop(const ulong *u_ptr, uint *k_ptr,
			   ulong (*u_ptr_op)(const ulong))
{
	ulong u = u_ptr_op ? u_ptr_op(*u_ptr) : *u_ptr;

	if (u > UINT_MAX)
		return -EINVAL;
	WRITE_ONCE(*k_ptr, u);
	return 0;
}

/**
 * proc_uint_k2u_conv - Assign kernel value to a user space pointer
 *
 * @u_ptr: pointer to user space variable
 * @k_ptr: pointer to kernel variable
 *
 * Uses READ_ONCE to assign value to u_ptr.
 *
 * Returns: %0 on success.
 */
int proc_uint_k2u_conv(ulong *u_ptr, const uint *k_ptr)
{
	uint val = READ_ONCE(*k_ptr);
	*u_ptr = (ulong)val;
	return 0;
}

/**
 * proc_uint_conv - Change user or kernel pointer based on direction
 *
 * @u_ptr: pointer to user variable
 * @k_ptr: pointer to kernel variable
 * @dir: %TRUE if this is a write to the sysctl file
 * @tbl: the sysctl table
 * @k_ptr_range_check: Check range for k_ptr when %TRUE
 * @user_to_kern: Callback used to assign value from user to kernel var
 * @kern_to_user: Callback used to assign value from kernel to user var
 *
 * When direction is kernel to user, then the u_ptr is modified.
 * When direction is user to kernel, then the k_ptr is modified.
 *
 * Returns: %0 on success
 */
int proc_uint_conv(ulong *u_ptr, uint *k_ptr, int dir,
		   const struct ctl_table *tbl, bool k_ptr_range_check,
		   int (*user_to_kern)(const ulong *u_ptr, uint *k_ptr),
		   int (*kern_to_user)(ulong *u_ptr, const uint *k_ptr))
{
	if (SYSCTL_KERN_TO_USER(dir))
		return kern_to_user(u_ptr, k_ptr);

	if (k_ptr_range_check) {
		uint tmp_k;
		int ret;

		if (!tbl)
			return -EINVAL;
		ret = user_to_kern(u_ptr, &tmp_k);
		if (ret)
			return ret;
#ifdef __SAFE_C__
		if (!sysctl_uint_in_range(tbl, tmp_k))
#else
		if ((tbl->extra1 &&
		     *(uint *)tbl->extra1 > tmp_k) ||
		    (tbl->extra2 &&
		     *(uint *)tbl->extra2 < tmp_k))
#endif
			return -ERANGE;
		WRITE_ONCE(*k_ptr, tmp_k);
	} else
		return user_to_kern(u_ptr, k_ptr);
	return 0;
}

static int proc_uint_u2k_conv(const ulong *u_ptr, uint *k_ptr)
{
	return proc_uint_u2k_conv_uop(u_ptr, k_ptr, NULL);
}

static int do_proc_uint_conv(bool *negp, ulong *u_ptr, uint *k_ptr, int dir,
			     const struct ctl_table *tbl)
{
	return proc_uint_conv(u_ptr, k_ptr, dir, tbl, false,
			      proc_uint_u2k_conv, proc_uint_k2u_conv);
}

static int do_proc_uint_conv_minmax(bool *negp, ulong *u_ptr, uint *k_ptr,
				    int dir, const struct ctl_table *tbl)
{
	return proc_uint_conv(u_ptr, k_ptr, dir, tbl, true,
			      proc_uint_u2k_conv, proc_uint_k2u_conv);
}

/**
 * proc_int_k2u_conv_kop - Assign kernel value to a user space pointer
 * @u_ptr: pointer to user space variable
 * @k_ptr: pointer to kernel variable
 * @negp: assigned %TRUE if the converted kernel value is negative;
 *        %FALSE otherweise
 * @k_ptr_op: execute this function before assigning to u_ptr
 *
 * Uses READ_ONCE to get value from k_ptr. Executes k_ptr_op before assigning
 * to u_ptr if not NULL. Does **not** check for overflow.
 *
 * Returns: 0 on success.
 */
int proc_int_k2u_conv_kop(ulong *u_ptr, const int *k_ptr, bool *negp,
			  ulong (*k_ptr_op)(const ulong))
{
	int val = READ_ONCE(*k_ptr);

	if (val < 0) {
		*negp = true;
		*u_ptr = k_ptr_op ? k_ptr_op(-(ulong)val) : -(ulong)val;
	} else {
		*negp = false;
		*u_ptr = k_ptr_op ? k_ptr_op((ulong)val) : (ulong) val;
	}
	return 0;
}

/**
 * proc_int_u2k_conv_uop - Assign user value to a kernel pointer
 * @u_ptr: pointer to user space variable
 * @k_ptr: pointer to kernel variable
 * @negp: If %TRUE, the converted user value is made negative.
 * @u_ptr_op: execute this function before assigning to k_ptr
 *
 * Uses WRITE_ONCE to assign value to k_ptr. Executes u_ptr_op if
 * not NULL. Check for overflow with UINT_MAX.
 *
 * Returns: 0 on success.
 */
int proc_int_u2k_conv_uop(const ulong *u_ptr, int *k_ptr, const bool *negp,
			  ulong (*u_ptr_op)(const ulong))
{
	ulong u = u_ptr_op ? u_ptr_op(*u_ptr) : *u_ptr;

	if (*negp) {
		if (u > (ulong) INT_MAX + 1)
			return -EINVAL;
		WRITE_ONCE(*k_ptr, -u);
	} else {
		if (u > (ulong) INT_MAX)
			return -EINVAL;
		WRITE_ONCE(*k_ptr, u);
	}
	return 0;
}

/**
 * proc_int_conv - Change user or kernel pointer based on direction
 *
 * @negp: will be passed to uni-directional converters
 * @u_ptr: pointer to user variable
 * @k_ptr: pointer to kernel variable
 * @dir: %TRUE if this is a write to the sysctl file
 * @tbl: the sysctl table
 * @k_ptr_range_check: Check range for k_ptr when %TRUE
 * @user_to_kern: Callback used to assign value from user to kernel var
 * @kern_to_user: Callback used to assign value from kernel to user var
 *
 * When direction is kernel to user, then the u_ptr is modified.
 * When direction is user to kernel, then the k_ptr is modified.
 *
 * Returns: 0 on success
 */
int proc_int_conv(bool *negp, ulong *u_ptr, int *k_ptr, int dir,
		  const struct ctl_table *tbl, bool k_ptr_range_check,
		  int (*user_to_kern)(const bool *negp, const ulong *u_ptr, int *k_ptr),
		  int (*kern_to_user)(bool *negp, ulong *u_ptr, const int *k_ptr))
{
	if (SYSCTL_KERN_TO_USER(dir))
		return kern_to_user(negp, u_ptr, k_ptr);

	if (k_ptr_range_check) {
		int tmp_k, ret;

		if (!tbl)
			return -EINVAL;
		ret = user_to_kern(negp, u_ptr, &tmp_k);
		if (ret)
			return ret;
#ifdef __SAFE_C__
		if (!sysctl_int_in_range(tbl, tmp_k))
#else
		if ((tbl->extra1 && *(int *)tbl->extra1 > tmp_k) ||
		    (tbl->extra2 && *(int *)tbl->extra2 < tmp_k))
#endif
			return -EINVAL;
		WRITE_ONCE(*k_ptr, tmp_k);
	} else
		return user_to_kern(negp, u_ptr, k_ptr);
	return 0;
}



static int sysctl_user_to_kern_int_conv(const bool *negp, const ulong *u_ptr,
					int *k_ptr)
{
	return proc_int_u2k_conv_uop(u_ptr, k_ptr, negp, NULL);
}

static int sysctl_kern_to_user_int_conv(bool *negp, ulong *u_ptr, const int *k_ptr)
{
	return proc_int_k2u_conv_kop(u_ptr, k_ptr, negp, NULL);
}

static int do_proc_int_conv(bool *negp, unsigned long *u_ptr, int *k_ptr,
			    int dir, const struct ctl_table *tbl)
{
	return proc_int_conv(negp, u_ptr, k_ptr, dir, tbl, false,
			     sysctl_user_to_kern_int_conv,
			     sysctl_kern_to_user_int_conv);

}

static int do_proc_int_conv_minmax(bool *negp, unsigned long *u_ptr, int *k_ptr,
				   int dir, const struct ctl_table *tbl)
{
	return proc_int_conv(negp, u_ptr, k_ptr, dir, tbl, true,
			     sysctl_user_to_kern_int_conv,
			     sysctl_kern_to_user_int_conv);
}

static const char proc_wspace_sep[] = { ' ', '\t', '\n' };

/*
 * Element type processed by proc_vec(). The tag selects the element size
 * and signedness, and it selects which member of union proc_vec_conv is live.
 */
enum proc_vec_type {
	PROC_VEC_INT,
	PROC_VEC_UINT,
	PROC_VEC_ULONG,
};

/*
 * Converter passed to proc_vec(). Only the member matching the
 * enum proc_vec_type tag is ever read, so every dispatch stays fully typed and
 * no void * converter pointer is needed.
 */
#ifdef __SAFE_C__
struct proc_vec_conv {
#else
union proc_vec_conv {
#endif
	int (*int_conv)(bool *negp, ulong *u_ptr, int *k_ptr,
			int dir, const struct ctl_table *table);
	int (*uint_conv)(bool *negp, ulong *u_ptr, uint *k_ptr,
			 int dir, const struct ctl_table *table);
	int (*ulong_conv)(bool *negp, ulong *u_ptr, ulong *k_ptr,
			  int dir, const struct ctl_table *table);
};

#ifdef __SAFE_C__
__unsafe static int proc_vec_conv_idx(enum proc_vec_type type,
				      const struct proc_vec_conv *conv,
				      bool *negp, ulong *u_ptr, void *base,
				      size_t idx, int dir,
				      const struct ctl_table *table)
{
	switch (type) {
	case PROC_VEC_INT:
		return conv->int_conv(negp, u_ptr,
				      __unsafe_forge_single(int *,
							    (unsigned long)base + idx * sizeof(int)),
				      dir, table);
	case PROC_VEC_UINT:
		return conv->uint_conv(negp, u_ptr,
				       __unsafe_forge_single(uint *,
							     (unsigned long)base + idx * sizeof(uint)),
				       dir, table);
	case PROC_VEC_ULONG:
		return conv->ulong_conv(negp, u_ptr,
					__unsafe_forge_single(ulong *,
							      (unsigned long)base + idx * sizeof(ulong)),
					dir, table);
	}
	return -EINVAL;
}

__unsafe static int commit_conv_vec(const enum proc_vec_type data_type, void *dst,
				    const void *src, size_t nr)
{
	size_t i;

	switch (data_type) {
	case PROC_VEC_INT: {
		int *__bidi_indexable d = __unsafe_forge_bidi_indexable(int *, dst, nr * sizeof(int));
		const int *__bidi_indexable s = __unsafe_forge_bidi_indexable(const int *, src, nr * sizeof(int));
		for (i = 0; i < nr; i++)
			WRITE_ONCE(d[i], s[i]);
		return 0;
	}
	case PROC_VEC_ULONG: {
		ulong *__bidi_indexable d = __unsafe_forge_bidi_indexable(ulong *, dst, nr * sizeof(ulong));
		const ulong *__bidi_indexable s = __unsafe_forge_bidi_indexable(const ulong *, src, nr * sizeof(ulong));
		for (i = 0; i < nr; i++)
			WRITE_ONCE(d[i], s[i]);
		return 0;
	}
	default:
		return -EINVAL;
	}
}
#else
/*
 * Dispatch to the converter member selected by @type. @k_ptr walks
 * table->data as raw bytes and is cast back to the element type here.
 */
static int proc_vec_conv(enum proc_vec_type type, const union proc_vec_conv *conv,
			 bool *negp, ulong *u_ptr, char *k_ptr, int dir,
			 const struct ctl_table *table)
{
	switch (type) {
	case PROC_VEC_INT:
		return conv->int_conv(negp, u_ptr, (int *)k_ptr, dir, table);
	case PROC_VEC_UINT:
		return conv->uint_conv(negp, u_ptr, (uint *)k_ptr, dir, table);
	case PROC_VEC_ULONG:
		return conv->ulong_conv(negp, u_ptr, (ulong *)k_ptr, dir, table);
	}
	return -EINVAL;
}

static int commit_conv_vec(const enum proc_vec_type data_type, void *dst,
			    const void *src, size_t nr)
{
	size_t i;

	switch (data_type) {
	case PROC_VEC_INT:
		for (i = 0; i < nr; i++)
			WRITE_ONCE(((int *)dst)[i], ((const int *)src)[i]);
		return 0;

	case PROC_VEC_ULONG:
		for (i = 0; i < nr; i++)
			WRITE_ONCE(((ulong *)dst)[i], ((const ulong *)src)[i]);
		return 0;
	default:
		return -EINVAL;
	}
}
#endif

/**
 * apply_conv_on_vec - Apply converter function on data vector
 *
 * @conv: The converter to be applied
 * @table: The sysctl table
 * @data_type: Type used in converter appliation (INT, UINT or ULONG)
 * @data_size: Number of data elements.
 * @conv_dir: %TRUE if this is a write to the sysctl file
 * @buf_nbyte: Number of bytes for buf
 * @buf: The user buffer
 * @buf_left_final: Number of outstanding (non converted) bytes.
 *
 * Element signedness is derived from @data_type. table->data is walked
 * as raw bytes (@data) advanced by @data_size; the converter performs
 * the actual typed load/store. Sets buf_left_final to the number of
 * bytes that where left outstanding after conversion. Can be > 0.
 *
 * Returns: %0 on success. Non-zero on error.
 */
#ifdef __SAFE_C__
static int apply_conv_on_vec(const struct proc_vec_conv *conv,
			     const struct ctl_table *table,
			     const enum proc_vec_type data_type,
			     const size_t data_size, const int conv_dir,
			     const size_t buf_nbyte, void *buf,
			     size_t *buf_left_final)
{
	int vec_left, err = 0;
	size_t buf_left, nr_conv = 0;
	void *__single __safec_nullable data_base;
	void *__single data_orig;
	void *__single __safec_nullable data_stage = NULL;
	char *__bidi_indexable p;
	char *__bidi_indexable out;
	bool is_unsigned = data_type == PROC_VEC_UINT || data_type == PROC_VEC_ULONG;

	buf_left = buf_nbyte;

	data_base = sysctl_table_data(table);
	if (!data_base)
		return -EINVAL;
	data_orig = data_base;

	if (SYSCTL_USER_TO_KERN(conv_dir)) {
		if (buf_left > PAGE_SIZE - 1)
			buf_left = PAGE_SIZE - 1;
		p = sysctl_bidi_ptr(buf, buf_left);
		out = p;

		if (table->maxlen > data_size) {
			data_stage = kmemdup(data_base, table->maxlen, GFP_KERNEL);
			if (!data_stage) {
				err = -ENOMEM;
				goto out_free;
			}
			data_base = data_stage;
		}
	} else {
		out = sysctl_bidi_ptr(buf, buf_left);
		p = out;
	}

	vec_left = table->maxlen / data_size;
	for (; buf_left && vec_left--; nr_conv++) {
		unsigned long lval;
		bool neg = false;

		if (SYSCTL_USER_TO_KERN(conv_dir)) {
			size_t prev_left;

			p = proc_skip_spaces(p, &buf_left);

			if (!buf_left)
				break;
			prev_left = buf_left;
			err = proc_get_long(p, &buf_left, &lval, &neg,
					    proc_wspace_sep,
					    sizeof(proc_wspace_sep), NULL);
			if (!err)
				p += prev_left - buf_left;
			if (!err && neg && is_unsigned)
				err = -EINVAL;
			if (err)
				break;
			if (proc_vec_conv_idx(data_type, conv, &neg, &lval,
					      data_base, nr_conv, conv_dir, table)) {
				err = -EINVAL;
				break;
			}
		} else {
			if (proc_vec_conv_idx(data_type, conv, &neg, &lval,
					      data_base, nr_conv, conv_dir, table)) {
				err = -EINVAL;
				break;
			}
			if (nr_conv)
				out = proc_put_char(out, &buf_left, '\t');
			out = proc_put_long(out, &buf_left, lval, neg);
		}
	}

	if (SYSCTL_USER_TO_KERN(conv_dir)) {
		if (!err && buf_left)
			p = proc_skip_spaces(p, &buf_left);
		if (!nr_conv) {
			err = err ? : -EINVAL;
			goto out_free;
		}
		if (!err && data_stage)
			err = commit_conv_vec(data_type, data_orig,
					      data_stage, nr_conv);
	} else {
		if (nr_conv && buf_left && !err)
			out = proc_put_char(out, &buf_left, '\n');
	}

	*buf_left_final = buf_left;

out_free:
	kfree(data_stage);
	return err;
}
#else
static int apply_conv_on_vec(const union proc_vec_conv *conv,
			     const struct ctl_table *table,
			     const enum proc_vec_type data_type,
			     const size_t data_size, const int conv_dir,
			     const size_t buf_nbyte, void *buf,
			     size_t *buf_left_final)
{
	int vec_left, err = 0;
	size_t buf_left, nr_conv = 0;
	char *data, *data_stage = NULL, *p;
	bool is_unsigned = data_type == PROC_VEC_UINT || data_type == PROC_VEC_ULONG;

	buf_left = buf_nbyte;

	data = table->data;
	if (SYSCTL_USER_TO_KERN(conv_dir)) {
		if (buf_left > PAGE_SIZE - 1)
			buf_left = PAGE_SIZE - 1;
		p = buf;

		if (table->maxlen > data_size) {
			data_stage = kmemdup(table->data, table->maxlen, GFP_KERNEL);
			if (!data_stage) {
				err = -ENOMEM;
				goto out;
			}
			data = data_stage;
		}
	}

	vec_left = table->maxlen / data_size;
	for (; buf_left && vec_left--; data += data_size, nr_conv++) {
		unsigned long lval;
		bool neg = false;

		if (SYSCTL_USER_TO_KERN(conv_dir)) {
			proc_skip_spaces(&p, &buf_left);

			if (!buf_left)
				break;
			err = proc_get_long(&p, &buf_left, &lval, &neg,
					    proc_wspace_sep,
					    sizeof(proc_wspace_sep), NULL);
			if (!err && neg && is_unsigned)
				err = -EINVAL;
			if (err)
				break;
			if (proc_vec_conv(data_type, conv, &neg, &lval, data, conv_dir, table)) {
				err = -EINVAL;
				break;
			}
		} else {
			if (proc_vec_conv(data_type, conv, &neg, &lval, data, conv_dir, table)) {
				err = -EINVAL;
				break;
			}
			if (nr_conv)
				proc_put_char(&buf, &buf_left, '\t');
			proc_put_long(&buf, &buf_left, lval, neg);
		}
	}

	if (SYSCTL_USER_TO_KERN(conv_dir)) {
		if (!err && buf_left)
			proc_skip_spaces(&p, &buf_left);
		if (!nr_conv) {
			err = err ? : -EINVAL;
			goto out;
		}
		if (!err && data_stage)
			err = commit_conv_vec(data_type, table->data, data_stage, nr_conv);
	} else {
		if (nr_conv && buf_left && !err)
			proc_put_char(&buf, &buf_left, '\n');
	}

	*buf_left_final = buf_left;

out:
	kfree(data_stage);
	return err;
}
#endif

/* Read/write a vector of @type elements. */
static int proc_vec(const struct ctl_table *table, int dir, void *buffer,
		    size_t *lenp, loff_t *ppos, enum proc_vec_type type,
#ifdef __SAFE_C__
		    const struct proc_vec_conv *conv)
#else
		    const union proc_vec_conv *conv)
#endif
{
	int err = 0;
	size_t data_size, left_nbyte = SIZE_MAX;

	switch (type) {
	case PROC_VEC_INT:
		data_size = sizeof(int);
		break;
	case PROC_VEC_UINT:
		data_size = sizeof(uint);
		break;
	case PROC_VEC_ULONG:
		data_size = sizeof(ulong);
		break;
	default:
		return -EINVAL;
	}

#ifdef __SAFE_C__
	if (!sysctl_table_data(table) || !table->maxlen || !*lenp ||
	    (*ppos && SYSCTL_KERN_TO_USER(dir))) {
#else
	if (!table->data || !table->maxlen || !*lenp ||
	    (*ppos && SYSCTL_KERN_TO_USER(dir))) {
#endif
		*lenp = 0;
		return 0;
	}

	if (SYSCTL_USER_TO_KERN(dir)) {
		if (proc_first_pos_non_zero_ignore(ppos, table))
			goto out;
	}

	err = apply_conv_on_vec(conv, table, type, data_size, dir, *lenp, buffer,
				&left_nbyte);

	/*
	 * An unchanged left_nbyte signals a write with no parsed element; which
	 * is an error. Using SIZE_MAX to detect this error is possible because:
	 * 1. lenp is bounded by KMALLOC_MAX_SIZE in proc_sys_call_handler
	 * 2. lenp could never be SIZE_MAX as it is a "ridiculous" (exabyte) allocation.
	 */
	if (left_nbyte == SIZE_MAX)
		return err;

	*lenp -= left_nbyte;
out:
	*ppos += *lenp;

	return err;
}

/**
 * proc_douintvec_conv - read a vector of unsigned ints with a custom converter
 *
 * @table: the sysctl table
 * @dir: %TRUE if this is a write to the sysctl file
 * @buffer: the user buffer
 * @lenp: the size of the user buffer
 * @ppos: file position
 * @conv: Custom converter call back
 *
 * Reads/writes up to table->maxlen/sizeof(unsigned int) unsigned integer
 * values from/to the user buffer, treated as an ASCII string. Negative
 * strings are not allowed.
 *
 * Returns: %0 on success
 */
int proc_douintvec_conv(const struct ctl_table *table, int dir, void *buffer,
			size_t *lenp, loff_t *ppos,
			int (*conv)(bool *negp, ulong *u_ptr, uint *k_ptr,
				    int dir, const struct ctl_table *table))
{
	/* uint arrays are not supported, *Do not* add support for them. */
	if (table->maxlen && (table->maxlen / sizeof(uint)) != 1)
		return -EINVAL;

	if (!conv)
		conv = do_proc_uint_conv;

	return proc_vec(table, dir, buffer, lenp, ppos, PROC_VEC_UINT,
#ifdef __SAFE_C__
			&(struct proc_vec_conv){ .uint_conv = conv });
#else
			&(union proc_vec_conv){ .uint_conv = conv });
#endif
}

/**
 * proc_dobool - read/write a bool
 * @table: the sysctl table
 * @dir: %TRUE if this is a write to the sysctl file
 * @buffer: the user buffer
 * @lenp: the size of the user buffer
 * @ppos: file position
 *
 * Reads/writes one integer value from/to the user buffer,
 * treated as an ASCII string.
 *
 * table->data must point to a bool variable and table->maxlen must
 * be sizeof(bool).
 *
 * Returns: %0 on success.
 */
int proc_dobool(const struct ctl_table *table, int dir, void *buffer,
		size_t *lenp, loff_t *ppos)
{
#ifdef __SAFE_C__
	bool *__single data;
#else
	struct ctl_table tmp;
	bool *data = table->data;
#endif
	int res, val;

	/* Do not support arrays yet. */
	if (table->maxlen != sizeof(bool))
		return -EINVAL;

#ifdef __SAFE_C__
	{
		void *__single __safec_nullable raw_data = sysctl_table_data(table);

		if (!raw_data)
			return -EINVAL;
		data = sysctl_to_bool(raw_data);
	}
#endif

	val = READ_ONCE(*data);
#ifdef __SAFE_C__
	res = sysctl_dointvec_local(table, dir, buffer, lenp, ppos, &val);
#else
	tmp = *table;
	tmp.maxlen = sizeof(val);
	tmp.data = &val;
	res = proc_dointvec(&tmp, dir, buffer, lenp, ppos);
#endif
	if (res)
		return res;
	if (SYSCTL_USER_TO_KERN(dir))
		WRITE_ONCE(*data, val);
	return 0;
}

/**
 * proc_dointvec - read a vector of integers
 * @table: the sysctl table
 * @dir: %TRUE if this is a write to the sysctl file
 * @buffer: the user buffer
 * @lenp: the size of the user buffer
 * @ppos: file position
 *
 * Reads/writes up to table->maxlen/sizeof(unsigned int) integer
 * values from/to the user buffer, treated as an ASCII string.
 *
 * Returns: %0 on success.
 */
int proc_dointvec(const struct ctl_table *table, int dir, void *buffer,
		  size_t *lenp, loff_t *ppos)
{
	return proc_vec(table, dir, buffer, lenp, ppos, PROC_VEC_INT,
#ifdef __SAFE_C__
			&(struct proc_vec_conv){ .int_conv = do_proc_int_conv });
#else
			&(union proc_vec_conv){ .int_conv = do_proc_int_conv });
#endif
}

/**
 * proc_douintvec - read a vector of unsigned integers
 * @table: the sysctl table
 * @dir: %TRUE if this is a write to the sysctl file
 * @buffer: the user buffer
 * @lenp: the size of the user buffer
 * @ppos: file position
 *
 * Reads/writes up to table->maxlen/sizeof(unsigned int) unsigned integer
 * values from/to the user buffer, treated as an ASCII string.
 *
 * Returns: %0 on success.
 */
int proc_douintvec(const struct ctl_table *table, int dir, void *buffer,
		size_t *lenp, loff_t *ppos)
{
	return proc_douintvec_conv(table, dir, buffer, lenp, ppos, do_proc_uint_conv);
}

/**
 * proc_dointvec_minmax - read a vector of integers with min/max values
 * @table: the sysctl table
 * @dir: %TRUE if this is a write to the sysctl file
 * @buffer: the user buffer
 * @lenp: the size of the user buffer
 * @ppos: file position
 *
 * Reads/writes up to table->maxlen/sizeof(unsigned int) integer
 * values from/to the user buffer, treated as an ASCII string.
 *
 * This routine will ensure the values are within the range specified by
 * table->extra1 (min) and table->extra2 (max).
 *
 * Returns: %0 on success or -EINVAL when the range check fails and
 * SYSCTL_USER_TO_KERN(dir) == true
 */
int proc_dointvec_minmax(const struct ctl_table *table, int dir,
		  void *buffer, size_t *lenp, loff_t *ppos)
{
	return proc_vec(table, dir, buffer, lenp, ppos, PROC_VEC_INT,
#ifdef __SAFE_C__
			&(struct proc_vec_conv){ .int_conv = do_proc_int_conv_minmax });
#else
			&(union proc_vec_conv){ .int_conv = do_proc_int_conv_minmax });
#endif
}

/**
 * proc_douintvec_minmax - read a vector of unsigned ints with min/max values
 * @table: the sysctl table
 * @dir: %TRUE if this is a write to the sysctl file
 * @buffer: the user buffer
 * @lenp: the size of the user buffer
 * @ppos: file position
 *
 * Reads/writes up to table->maxlen/sizeof(unsigned int) unsigned integer
 * values from/to the user buffer, treated as an ASCII string. Negative
 * strings are not allowed.
 *
 * When changing the kernel variable, this routine will ensure the values
 * are within the range specified by table->extra1 (min) and table->extra2
 * (max). And Check that the values are less than UINT_MAX to avoid having to
 * support wrap around uses from userspace.
 *
 * Returns: %0 on success or -ERANGE when range check failes and
 * SYSCTL_USER_TO_KERN(dir) == true
 */
int proc_douintvec_minmax(const struct ctl_table *table, int dir,
			  void *buffer, size_t *lenp, loff_t *ppos)
{
	return proc_douintvec_conv(table, dir, buffer, lenp, ppos,
				   do_proc_uint_conv_minmax);
}

/**
 * proc_dou8vec_minmax - read a vector of unsigned chars with min/max values
 * @table: the sysctl table
 * @dir: %TRUE if this is a write to the sysctl file
 * @buffer: the user buffer
 * @lenp: the size of the user buffer
 * @ppos: file position
 *
 * Reads/writes up to table->maxlen/sizeof(u8) unsigned chars
 * values from/to the user buffer, treated as an ASCII string. Negative
 * strings are not allowed.
 *
 * This routine will ensure the values are within the range specified by
 * table->extra1 (min) and table->extra2 (max).
 *
 * Returns: %0 on success or an error on SYSCTL_USER_TO_KERN(dir) == true
 * and the range check fails.
 */
int proc_dou8vec_minmax(const struct ctl_table *table, int dir,
			void *buffer, size_t *lenp, loff_t *ppos)
{
	unsigned int min = 0, max = 255U, val;
#ifdef __SAFE_C__
	u8 *__single data;
#else
	struct ctl_table tmp;
	u8 *data = table->data;
#endif
	int res;

	/* Do not support arrays yet. */
	if (table->maxlen != sizeof(u8))
		return -EINVAL;

#ifdef __SAFE_C__
	{
		void *__single __safec_nullable raw_data = sysctl_table_data(table);

		if (!raw_data)
			return -EINVAL;
		data = sysctl_to_u8(raw_data);
	}
#endif

	val = READ_ONCE(*data);
#ifdef __SAFE_C__
	res = sysctl_dou8_range_local(table, dir, buffer, lenp, ppos,
				      &val, &min, &max);
#else
	tmp = *table;

	tmp.maxlen = sizeof(val);
	tmp.data = &val;
	if (!tmp.extra1)
		tmp.extra1 = (unsigned int *) &min;
	if (!tmp.extra2)
		tmp.extra2 = (unsigned int *) &max;

	res = proc_douintvec_minmax(&tmp, dir, buffer, lenp, ppos);
#endif
	if (res)
		return res;
	if (SYSCTL_USER_TO_KERN(dir))
		WRITE_ONCE(*data, val);
	return 0;
}
EXPORT_SYMBOL_GPL(proc_dou8vec_minmax);

/**
 * proc_ulong_conv - Change user or kernel pointer based on direction
 *
 * @u_ptr: pointer to user variable
 * @k_ptr: pointer to kernel variable
 * @dir: %TRUE if this is a write to the sysctl file
 * @tbl: the sysctl table
 * @k_ptr_range_check: Check range for k_ptr when %TRUE
 * @user_to_kern: Callback used to assign value from user to kernel var
 * @kern_to_user: Callback used to assign value from kernel to user var
 *
 * When direction is kernel to user, then the u_ptr is modified.
 * When direction is user to kernel, then the k_ptr is modified.
 *
 * Returns: 0 on success
 */
int proc_ulong_conv(ulong *u_ptr, ulong *k_ptr, int dir,
		    const struct ctl_table *tbl, bool k_ptr_range_check,
		    int (*user_to_kern)(const ulong *u_ptr, ulong *k_ptr),
		    int (*kern_to_user)(ulong *u_ptr, const ulong *k_ptr))
{
	if (SYSCTL_KERN_TO_USER(dir))
		return kern_to_user(u_ptr, k_ptr);

	if (k_ptr_range_check) {
		ulong tmp_k;
		int ret;

		if (!tbl)
			return -EINVAL;
		ret = user_to_kern(u_ptr, &tmp_k);
		if (ret)
			return ret;
#ifdef __SAFE_C__
		if (!sysctl_ulong_in_range(tbl, tmp_k))
#else
		if ((tbl->extra1 && *(ulong *)tbl->extra1 > tmp_k) ||
		    (tbl->extra2 && *(ulong *)tbl->extra2 < tmp_k))
#endif
			return -ERANGE;
		WRITE_ONCE(*k_ptr, tmp_k);
	} else
		return user_to_kern(u_ptr, k_ptr);
	return 0;
}

/**
 * proc_ulong_u2k_conv_uop - Assign user value to a kernel pointer
 *
 * @u_ptr: pointer to user space variable
 * @k_ptr: pointer to kernel variable
 * @u_ptr_op: execute this function before assigning to k_ptr
 *
 * Uses WRITE_ONCE to assign value to k_ptr. Executes u_ptr_op if
 * not NULL.
 *
 * Returns: 0 on success.
 */
int proc_ulong_u2k_conv_uop(const ulong *u_ptr, ulong *k_ptr,
			    ulong (*u_ptr_op)(const ulong))
{
	ulong u = u_ptr_op ? u_ptr_op(*u_ptr) : *u_ptr;

	WRITE_ONCE(*k_ptr, u);
	return 0;
}

static int proc_ulong_u2k_conv(const ulong *u_ptr, ulong *k_ptr)
{
	return proc_ulong_u2k_conv_uop(u_ptr, k_ptr, NULL);
}

/**
 * proc_ulong_k2u_conv_kop - Assign kernel value to a user space pointer
 *
 * @u_ptr: pointer to user space variable
 * @k_ptr: pointer to kernel variable
 * @k_ptr_op: Operation applied to k_ptr before assignment
 *
 * Uses READ_ONCE to assign value to u_ptr. Executes k_ptr_op if
 * not NULL.
 *
 * Returns: 0 on success.
 */
int proc_ulong_k2u_conv_kop(ulong *u_ptr, const ulong *k_ptr,
			    ulong (*k_ptr_op)(const ulong))
{
	ulong val = k_ptr_op ? k_ptr_op(READ_ONCE(*k_ptr)) : READ_ONCE(*k_ptr);
	*u_ptr = (ulong)val;
	return 0;
}

static int proc_ulong_k2u_conv(ulong *u_ptr, const ulong *k_ptr)
{
	return proc_ulong_k2u_conv_kop(u_ptr, k_ptr, NULL);
}

static int do_proc_ulong_conv(bool *negp, ulong *u_ptr, ulong *k_ptr, int dir,
			      const struct ctl_table *tbl)
{
	return proc_ulong_conv(u_ptr, k_ptr, dir, tbl, true,
			       proc_ulong_u2k_conv, proc_ulong_k2u_conv);
}

/**
 * proc_doulongvec_conv - read a vector of unsigned longs with a custom converter
 *
 * @table: the sysctl table
 * @dir: %TRUE if this is a write to the sysctl file
 * @buffer: the user buffer
 * @lenp: the size of the user buffer
 * @ppos: file position
 * @conv: Custom converter call back
 *
 * Reads/writes up to table->maxlen/sizeof(unsigned long) unsigned long
 * values from/to the user buffer, treated as an ASCII string. Negative
 * strings are not allowed.
 *
 * Returns: 0 on success
 */
int proc_doulongvec_conv(const struct ctl_table *table, int dir,
				void *buffer, size_t *lenp, loff_t *ppos,
				int (*conv)(bool *negp, ulong *u_ptr, ulong *k_ptr,
					    int dir, const struct ctl_table *table))
{
	return proc_vec(table, dir, buffer, lenp, ppos, PROC_VEC_ULONG,
#ifdef __SAFE_C__
			&(struct proc_vec_conv){ .ulong_conv = conv });
#else
			&(union proc_vec_conv){ .ulong_conv = conv });
#endif
}

/**
 * proc_doulongvec_minmax - read a vector of long integers with min/max values
 * @table: the sysctl table
 * @dir: %TRUE if this is a write to the sysctl file
 * @buffer: the user buffer
 * @lenp: the size of the user buffer
 * @ppos: file position
 *
 * Reads/writes up to table->maxlen/sizeof(unsigned long) unsigned long
 * values from/to the user buffer, treated as an ASCII string.
 *
 * This routine will ensure the values are within the range specified by
 * table->extra1 (min) and table->extra2 (max).
 *
 * Returns: %0 on success.
 */
int proc_doulongvec_minmax(const struct ctl_table *table, int dir,
		void *buffer, size_t *lenp, loff_t *ppos)
{
	return proc_vec(table, dir, buffer, lenp, ppos, PROC_VEC_ULONG,
#ifdef __SAFE_C__
			&(struct proc_vec_conv){ .ulong_conv = do_proc_ulong_conv });
#else
			&(union proc_vec_conv){ .ulong_conv = do_proc_ulong_conv });
#endif
}

/**
 * proc_dointvec_conv - read a vector of ints with a custom converter
 * @table: the sysctl table
 * @dir: %TRUE if this is a write to the sysctl file
 * @buffer: the user buffer
 * @lenp: the size of the user buffer
 * @ppos: file position
 * @conv: Custom converter call back. Defaults to do_proc_int_conv
 *
 * Reads/writes up to table->maxlen/sizeof(int) integer values from/to the
 * user buffer, treated as an ASCII string.
 *
 * Returns: 0 on success
 */
int proc_dointvec_conv(const struct ctl_table *table, int dir, void *buffer,
		       size_t *lenp, loff_t *ppos,
		       int (*conv)(bool *negp, unsigned long *u_ptr, int *k_ptr,
				   int dir, const struct ctl_table *table))
{
	if (!conv)
		conv = do_proc_int_conv;
	return proc_vec(table, dir, buffer, lenp, ppos, PROC_VEC_INT,
#ifdef __SAFE_C__
			&(struct proc_vec_conv){ .int_conv = conv });
#else
			&(union proc_vec_conv){ .int_conv = conv });
#endif
}

/**
 * proc_do_large_bitmap - read/write from/to a large bitmap
 * @table: the sysctl table
 * @dir: %TRUE if this is a write to the sysctl file
 * @buffer: the user buffer
 * @lenp: the size of the user buffer
 * @ppos: file position
 *
 * The bitmap is stored at table->data and the bitmap length (in bits)
 * in table->maxlen.
 *
 * We use a range comma separated format (e.g. 1,3-4,10-10) so that
 * large bitmaps may be represented in a compact manner. Writing into
 * the file will clear the bitmap then update it with the given input.
 *
 * Returns: %0 on success.
 */
#ifdef __SAFE_C__
__unsafe static __always_inline unsigned long *__bidi_indexable
__safec_forge_bitmap(unsigned long *__single raw, unsigned long bitmap_len)
{
	return __unsafe_forge_bidi_indexable(unsigned long *, raw,
					     BITS_TO_LONGS(bitmap_len) * sizeof(unsigned long));
}

__unsafe static __always_inline unsigned long *_Owned __bidi_indexable __safec_nullable
sysctl_alloc_bitmap(unsigned long bitmap_len)
{
	unsigned long *__single __safec_nullable raw_tmp =
		bitmap_zalloc(bitmap_len, GFP_KERNEL);

	if (!raw_tmp)
		return NULL;
	return __safec_forge_bitmap(raw_tmp, bitmap_len);
}

__unsafe static __always_inline void
sysctl_free_bitmap(unsigned long *_Owned __bidi_indexable __safec_nullable b)
{
	bitmap_free(b);
}
#endif

int proc_do_large_bitmap(const struct ctl_table *table, int dir,
			 void *buffer, size_t *lenp, loff_t *ppos)
{
	int err = 0;
	size_t left = *lenp;
	unsigned long bitmap_len = table->maxlen;
#ifdef __SAFE_C__
	void *__single __safec_nullable raw_data = sysctl_table_data(table);
	unsigned long *__bidi_indexable bitmap = 0;
	unsigned long *__single __safec_nullable bitmap_raw =
		raw_data ? sysctl_deref_ulong_ptr(raw_data) : 0;
	unsigned long *_Owned __bidi_indexable __safec_nullable tmp_bitmap = 0;
#else
	unsigned long *bitmap = *(unsigned long **) table->data;
	unsigned long *tmp_bitmap = NULL;
#endif
	char tr_a[] = { '-', ',', '\n' }, tr_b[] = { ',', '\n', 0 }, c = 0;

#ifdef __SAFE_C__
	if (!bitmap_raw || !bitmap_len || !left || (*ppos && SYSCTL_KERN_TO_USER(dir))) {
		*lenp = 0;
		return 0;
	}
	bitmap = __safec_forge_bitmap(bitmap_raw, bitmap_len);
#else
	if (!bitmap || !bitmap_len || !left || (*ppos && SYSCTL_KERN_TO_USER(dir))) {
		*lenp = 0;
		return 0;
	}
#endif

	if (SYSCTL_USER_TO_KERN(dir)) {
#ifdef __SAFE_C__
		char *__bidi_indexable p;
#else
		char *p = buffer;
#endif
		size_t skipped = 0;

		if (left > PAGE_SIZE - 1) {
			left = PAGE_SIZE - 1;
			/* How much of the buffer we'll skip this pass */
			skipped = *lenp - left;
		}
#ifdef __SAFE_C__
		p = sysctl_bidi_ptr(buffer, left);
#endif

#ifdef __SAFE_C__
		tmp_bitmap = sysctl_alloc_bitmap(bitmap_len);
		if (!tmp_bitmap)
			return -ENOMEM;
#else
		tmp_bitmap = bitmap_zalloc(bitmap_len, GFP_KERNEL);
		if (!tmp_bitmap)
			return -ENOMEM;
#endif
#ifdef __SAFE_C__
		p = proc_skip_char(p, &left, '\n');
#else
		proc_skip_char(&p, &left, '\n');
#endif
		while (!err && left) {
			unsigned long val_a, val_b;
			bool neg;
			size_t saved_left;

			/* In case we stop parsing mid-number, we can reset */
			saved_left = left;
#ifdef __SAFE_C__
			err = proc_get_long(p, &left, &val_a, &neg, tr_a,
					    sizeof(tr_a), &c);
			if (!err)
				p += saved_left - left;
#else
			err = proc_get_long(&p, &left, &val_a, &neg, tr_a,
					     sizeof(tr_a), &c);
#endif
			/*
			 * If we consumed the entirety of a truncated buffer or
			 * only one char is left (may be a "-"), then stop here,
			 * reset, & come back for more.
			 */
			if ((left <= 1) && skipped) {
				left = saved_left;
				break;
			}

			if (err)
				break;
			if (val_a >= bitmap_len || neg) {
				err = -EINVAL;
				break;
			}

			val_b = val_a;
			if (left) {
				p++;
				left--;
			}

			if (c == '-') {
#ifdef __SAFE_C__
				size_t prev_left = left;

				err = proc_get_long(p, &left, &val_b,
						    &neg, tr_b, sizeof(tr_b),
						    &c);
				if (!err)
					p += prev_left - left;
#else
				err = proc_get_long(&p, &left, &val_b,
						     &neg, tr_b, sizeof(tr_b),
						     &c);
#endif
				/*
				 * If we consumed all of a truncated buffer or
				 * then stop here, reset, & come back for more.
				 */
				if (!left && skipped) {
					left = saved_left;
					break;
				}

				if (err)
					break;
				if (val_b >= bitmap_len || neg ||
				    val_a > val_b) {
					err = -EINVAL;
					break;
				}
				if (left) {
					p++;
					left--;
				}
			}

			bitmap_set(tmp_bitmap, val_a, val_b - val_a + 1);
#ifdef __SAFE_C__
			p = proc_skip_char(p, &left, '\n');
#else
			proc_skip_char(&p, &left, '\n');
#endif
		}
		left += skipped;
	} else {
		unsigned long bit_a, bit_b = 0;
		bool first = 1;
#ifdef __SAFE_C__
		char *__bidi_indexable out = sysctl_bidi_ptr(buffer, left);
#endif

		while (left) {
			bit_a = find_next_bit(bitmap, bitmap_len, bit_b);
			if (bit_a >= bitmap_len)
				break;
			bit_b = find_next_zero_bit(bitmap, bitmap_len,
						   bit_a + 1) - 1;

#ifdef __SAFE_C__
			if (!first)
				out = proc_put_char(out, &left, ',');
			out = proc_put_long(out, &left, bit_a, false);
			if (bit_a != bit_b) {
				out = proc_put_char(out, &left, '-');
				out = proc_put_long(out, &left, bit_b, false);
			}
#else
			if (!first)
				proc_put_char(&buffer, &left, ',');
			proc_put_long(&buffer, &left, bit_a, false);
			if (bit_a != bit_b) {
				proc_put_char(&buffer, &left, '-');
				proc_put_long(&buffer, &left, bit_b, false);
			}
#endif

			first = 0; bit_b++;
		}
#ifdef __SAFE_C__
		out = proc_put_char(out, &left, '\n');
#else
		proc_put_char(&buffer, &left, '\n');
#endif
	}

	if (!err) {
		if (SYSCTL_USER_TO_KERN(dir) && tmp_bitmap) {
			if (*ppos)
				bitmap_or(bitmap, bitmap, tmp_bitmap, bitmap_len);
			else
				bitmap_copy(bitmap, tmp_bitmap, bitmap_len);
		}
		*lenp -= left;
		*ppos += *lenp;
	}

#ifdef __SAFE_C__
	sysctl_free_bitmap(tmp_bitmap);
#else
	if (tmp_bitmap)
		bitmap_free(tmp_bitmap);
#endif
	return err;
}

__unsafe static DEFINE_MUTEX(static_key_mutex);

int proc_do_static_key(const struct ctl_table *table, int dir,
		       void *buffer, size_t *lenp, loff_t *ppos)
{
	int val, ret;
#ifdef __SAFE_C__
	void *__single __safec_nullable raw_data = sysctl_table_data(table);
	struct static_key *__single __safec_nullable key =
		raw_data ? sysctl_to_static_key(raw_data) : 0;
#else
	struct static_key *key = (struct static_key *)table->data;
	struct ctl_table tmp = {
		.data   = &val,
		.maxlen = sizeof(val),
		.mode   = table->mode,
		.extra1 = SYSCTL_ZERO,
		.extra2 = SYSCTL_ONE,
	};
#endif

	if (!key)
		return -EINVAL;

	if (SYSCTL_USER_TO_KERN(dir) && !capable(CAP_SYS_ADMIN))
		return -EPERM;

	mutex_lock(&static_key_mutex);
	val = static_key_enabled(key);
#ifdef __SAFE_C__
	ret = sysctl_static_key_dointvec(table, dir, buffer, lenp, ppos, &val);
#else
	ret = proc_dointvec_minmax(&tmp, dir, buffer, lenp, ppos);
#endif
	if (SYSCTL_USER_TO_KERN(dir) && !ret) {
		if (val)
			static_key_enable(key);
		else
			static_key_disable(key);
	}
	mutex_unlock(&static_key_mutex);
	return ret;
}

static const struct ctl_table sysctl_subsys_table[] = {
	{
		.procname	= "sysctl_writes_strict",
		.data		= &sysctl_writes_strict,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= SYSCTL_NEG_ONE,
		.extra2		= SYSCTL_ONE,
	},
	{
		.procname	= "ngroups_max",
		.data		= (void *)&ngroups_max,
		.maxlen		= sizeof (int),
		.mode		= 0444,
		.proc_handler	= proc_dointvec,
	},
	{
		.procname	= "cap_last_cap",
		.data		= (void *)&cap_last_cap,
		.maxlen		= sizeof(int),
		.mode		= 0444,
		.proc_handler	= proc_dointvec,
	},
#ifdef CONFIG_SYSCTL_ARCH_UNALIGN_ALLOW
	{
		.procname	= "unaligned-trap",
		.data		= &unaligned_enabled,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec,
	},
#endif
#ifdef CONFIG_SYSCTL_ARCH_UNALIGN_NO_WARN
	{
		.procname	= "ignore-unaligned-usertrap",
		.data		= &no_unaligned_warning,
		.maxlen		= sizeof (int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec,
	},
#endif
};

int __init sysctl_init_bases(void)
{
	register_sysctl_init("kernel", sysctl_subsys_table);

	return 0;
}

#else /* CONFIG_SYSCTL */

int proc_dostring(const struct ctl_table *table, int dir,
		  void *buffer, size_t *lenp, loff_t *ppos)
{
	return -ENOSYS;
}

int proc_dobool(const struct ctl_table *table, int dir,
		void *buffer, size_t *lenp, loff_t *ppos)
{
	return -ENOSYS;
}

int proc_dointvec(const struct ctl_table *table, int dir,
		  void *buffer, size_t *lenp, loff_t *ppos)
{
	return -ENOSYS;
}

int proc_douintvec(const struct ctl_table *table, int dir,
		  void *buffer, size_t *lenp, loff_t *ppos)
{
	return -ENOSYS;
}

int proc_dointvec_minmax(const struct ctl_table *table, int dir,
		    void *buffer, size_t *lenp, loff_t *ppos)
{
	return -ENOSYS;
}

int proc_douintvec_minmax(const struct ctl_table *table, int dir,
			  void *buffer, size_t *lenp, loff_t *ppos)
{
	return -ENOSYS;
}

int proc_douintvec_conv(const struct ctl_table *table, int write, void *buffer,
			size_t *lenp, loff_t *ppos,
			int (*conv)(bool *negp, ulong *lvalp, uint *valp,
				    int write, const struct ctl_table *table))
{
	return -ENOSYS;
}

int proc_uint_k2u_conv(ulong *u_ptr, const uint *k_ptr)
{
	return -ENOSYS;
}

int proc_uint_u2k_conv_uop(const ulong *u_ptr, uint *k_ptr,
			   ulong (*u_ptr_op)(const ulong))
{
	return -ENOSYS;
}

int proc_uint_conv(ulong *u_ptr, uint *k_ptr, int dir,
		   const struct ctl_table *tbl, bool k_ptr_range_check,
		   int (*user_to_kern)(const ulong *u_ptr, uint *k_ptr),
		   int (*kern_to_user)(ulong *u_ptr, const uint *k_ptr))
{
	return -ENOSYS;
}

int proc_dou8vec_minmax(const struct ctl_table *table, int dir,
			void *buffer, size_t *lenp, loff_t *ppos)
{
	return -ENOSYS;
}

int proc_doulongvec_minmax(const struct ctl_table *table, int dir,
		    void *buffer, size_t *lenp, loff_t *ppos)
{
	return -ENOSYS;
}

int proc_doulongvec_conv(const struct ctl_table *table, int dir,
				void *buffer, size_t *lenp, loff_t *ppos,
				int (*conv)(bool *negp, ulong *u_ptr, ulong *k_ptr,
					    int dir, const struct ctl_table *table))
{
	return -ENOSYS;
}

int proc_dointvec_conv(const struct ctl_table *table, int dir, void *buffer,
		       size_t *lenp, loff_t *ppos,
		       int (*conv)(bool *negp, unsigned long *u_ptr, int *k_ptr,
				   int dir, const struct ctl_table *table))
{
	return -ENOSYS;
}

int proc_do_large_bitmap(const struct ctl_table *table, int dir,
			 void *buffer, size_t *lenp, loff_t *ppos)
{
	return -ENOSYS;
}

int proc_do_static_key(const struct ctl_table *table, int dir,
		       void *buffer, size_t *lenp, loff_t *ppos)
{
	return -ENOSYS;
}

#endif /* CONFIG_SYSCTL */
/*
 * No sense putting this after each symbol definition, twice,
 * exception granted :-)
 */
EXPORT_SYMBOL(proc_dobool);
EXPORT_SYMBOL(proc_dointvec);
EXPORT_SYMBOL(proc_douintvec);
EXPORT_SYMBOL(proc_dointvec_minmax);
EXPORT_SYMBOL_GPL(proc_douintvec_minmax);
EXPORT_SYMBOL(proc_dostring);
EXPORT_SYMBOL(proc_doulongvec_minmax);
EXPORT_SYMBOL(proc_do_large_bitmap);
