// SPDX-License-Identifier: GPL-2.0-only
/*
 * lib/parser.c - simple parser for mount, etc. options.
 */

#include <linux/ctype.h>
#include <linux/types.h>
#include <linux/export.h>
#include <linux/kstrtox.h>
#include <linux/parser.h>
#include <linux/slab.h>
#include <linux/string.h>

/*
 * max size needed by different bases to express U64
 * HEX: "0xFFFFFFFFFFFFFFFF" --> 18
 * DEC: "18446744073709551615" --> 20
 * OCT: "01777777777777777777777" --> 23
 * pick the max one to define NUMBER_BUF_LEN
 */
#define NUMBER_BUF_LEN 24

/**
 * match_one - Determines if a string matches a simple pattern
 * @s: the string to examine for presence of the pattern
 * @p: the string containing the pattern
 * @args: array of %MAX_OPT_ARGS &substring_t elements. Used to return match
 * locations.
 *
 * Description: Determines if the pattern @p is present in string @s. Can only
 * match extremely simple token=arg style patterns. If the pattern is found,
 * the location(s) of the arguments will be returned in the @args array.
 */
#ifdef __SAFE_C__
struct parser_endp {
	char *_Unchecked __safec_nullable ptr;
};

__unsafe static __always_inline long
parser_simple_strtol(const char *__bidi_indexable buf, int base,
		     struct parser_endp *end)
{
	char *__single __safec_nullable endp = NULL;
	long val = simple_strtol(__unsafe_forge_null_terminated(const char *, buf),
				 &endp, base);
	end->ptr = endp;
	return val;
}

static __always_inline bool
parser_endp_eq(const struct parser_endp *end, const char *__bidi_indexable buf)
{
	__unsafe {
		return (const char *__unsafe_indexable)end->ptr ==
		       (const char *__unsafe_indexable)buf;
	}
}

__unsafe static __always_inline int
parser_kstrtoull(const char *__bidi_indexable buf, int base, u64 *val)
{
	return kstrtoull(__unsafe_forge_null_terminated(const char *, buf),
			 base, val);
}

__unsafe static __always_inline int
parser_kstrtouint(const char *__bidi_indexable buf, unsigned int base,
		  unsigned int *result)
{
	return kstrtouint(__unsafe_forge_null_terminated(const char *, buf),
			  base, result);
}

static __always_inline size_t
parser_substr_len(const substring_t *src)
{
	__unsafe {
		return (const char *__unsafe_indexable)src->to -
		       (const char *__unsafe_indexable)src->from;
	}
}

__unsafe static __always_inline void
parser_copy_from(char *__safec_sized_by(size) dest, size_t size,
		 const substring_t *src, size_t len)
{
	(void)size;
	memcpy(dest, __unsafe_forge_bidi_indexable(const void *, src->from, len), len);
}

__unsafe static __always_inline char *__safec_nullable
parser_kmemdup_nul(const substring_t *s)
{
	size_t len = (const char *__unsafe_indexable)s->to -
		     (const char *__unsafe_indexable)s->from;
	return kmemdup_nul(__unsafe_forge_null_terminated(const char *, s->from),
			   len, GFP_KERNEL);
}

__unsafe static int match_one(char *__null_terminated s,
			      const char *_Static __safec_nullable p,
			      substring_t *__indexable __safec_nullable args)
{
	if (!p)
		return 1;

	{
		char *__unsafe_indexable __s = (char *__unsafe_indexable)s;
		const char *__unsafe_indexable __p = (const char *__unsafe_indexable)p;
		const char *__unsafe_indexable meta;
		int argc = 0;

		while (1) {
			int len = -1;
			meta = strchr(__unsafe_forge_null_terminated(const char *, __p), '%');
			if (!meta)
				return strcmp(__unsafe_forge_null_terminated(const char *, __p),
					      __unsafe_forge_null_terminated(const char *, __s)) == 0;

			if (strncmp(__unsafe_forge_null_terminated(const char *, __p),
				    __unsafe_forge_null_terminated(const char *, __s),
				    (size_t)(meta - __p)))
				return 0;

			__s += meta - __p;
			__p = meta + 1;

			if (isdigit(*__p)) {
				char *__single __endp = NULL;
				len = simple_strtoul(__unsafe_forge_null_terminated(const char *, __p),
						     &__endp, 10);
				__p = (const char *__unsafe_indexable)__endp;
			} else if (*__p == '%') {
				if (*__s++ != '%')
					return 0;
				__p++;
				continue;
			}

			if (!args || argc >= MAX_OPT_ARGS)
				return 0;

			args[argc].from = __unsafe_forge_single(char *, __s);
			switch (*__p++) {
			case 's': {
				size_t str_len = strlen(__unsafe_forge_null_terminated(const char *, __s));

				if (str_len == 0)
					return 0;
				if (len == -1 || len > str_len)
					len = str_len;
				args[argc].to = __unsafe_forge_single(char *, __s + len);
				break;
			}
			case 'd':
				simple_strtol(__unsafe_forge_null_terminated(const char *, __s),
					      (char **)&args[argc].to, 0);
				goto num;
			case 'u':
				simple_strtoul(__unsafe_forge_null_terminated(const char *, __s),
					       (char **)&args[argc].to, 0);
				goto num;
			case 'o':
				simple_strtoul(__unsafe_forge_null_terminated(const char *, __s),
					       (char **)&args[argc].to, 8);
				goto num;
			case 'x':
				simple_strtoul(__unsafe_forge_null_terminated(const char *, __s),
					       (char **)&args[argc].to, 16);
			num:
				if (args[argc].to == args[argc].from)
					return 0;
				break;
			default:
				return 0;
			}
			__s = (char *__unsafe_indexable)args[argc].to;
			argc++;
		}
	}
}
#else
static int match_one(char *s, const char *p, substring_t args[])
{
	char *meta;
	int argc = 0;

	if (!p)
		return 1;

	while(1) {
		int len = -1;
		meta = strchr(p, '%');
		if (!meta)
			return strcmp(p, s) == 0;

		if (strncmp(p, s, meta-p))
			return 0;

		s += meta - p;
		p = meta + 1;

		if (isdigit(*p))
			len = simple_strtoul(p, (char **) &p, 10);
		else if (*p == '%') {
			if (*s++ != '%')
				return 0;
			p++;
			continue;
		}

		if (argc >= MAX_OPT_ARGS)
			return 0;

		args[argc].from = s;
		switch (*p++) {
		case 's': {
			size_t str_len = strlen(s);

			if (str_len == 0)
				return 0;
			if (len == -1 || len > str_len)
				len = str_len;
			args[argc].to = s + len;
			break;
		}
		case 'd':
			simple_strtol(s, &args[argc].to, 0);
			goto num;
		case 'u':
			simple_strtoul(s, &args[argc].to, 0);
			goto num;
		case 'o':
			simple_strtoul(s, &args[argc].to, 8);
			goto num;
		case 'x':
			simple_strtoul(s, &args[argc].to, 16);
		num:
			if (args[argc].to == args[argc].from)
				return 0;
			break;
		default:
			return 0;
		}
		s = args[argc].to;
		argc++;
	}
}
#endif

/**
 * match_token - Find a token (and optional args) in a string
 * @s: the string to examine for token/argument pairs
 * @table: match_table_t describing the set of allowed option tokens and the
 * arguments that may be associated with them. Must be terminated with a
 * &struct match_token whose pattern is set to the NULL pointer.
 * @args: array of %MAX_OPT_ARGS &substring_t elements. Used to return match
 * locations.
 *
 * Description: Detects which if any of a set of token strings has been passed
 * to it. Tokens can include up to %MAX_OPT_ARGS instances of basic c-style
 * format identifiers which will be taken into account when matching the
 * tokens, and whose locations will be returned in the @args array.
 */
#ifdef __SAFE_C__
int match_token(char *__null_terminated s,
		const struct match_token *__indexable table,
		substring_t *__indexable __safec_nullable args)
#else
int match_token(char *s, const match_table_t table, substring_t args[])
#endif
{
	const struct match_token *p;

	for (p = table; !match_one(s, p->pattern, args) ; p++)
		;

	return p->token;
}
EXPORT_SYMBOL(match_token);

/**
 * match_number - scan a number in the given base from a substring_t
 * @s: substring to be scanned
 * @result: resulting integer on success
 * @base: base to use when converting string
 *
 * Description: Given a &substring_t and a base, attempts to parse the substring
 * as a number in that base.
 *
 * Return: On success, sets @result to the integer represented by the
 * string and returns 0. Returns -EINVAL or -ERANGE on failure.
 */
static int match_number(substring_t *s, int *result, int base)
{
#ifdef __SAFE_C__
	struct parser_endp endp;
	char buf[NUMBER_BUF_LEN];
	int ret;
	long val;

	if (match_strlcpy(buf, s, NUMBER_BUF_LEN) >= NUMBER_BUF_LEN)
		return -ERANGE;
	ret = 0;
	val = parser_simple_strtol(buf, base, &endp);
	if (parser_endp_eq(&endp, buf))
		ret = -EINVAL;
	else if (val < (long)INT_MIN || val > (long)INT_MAX)
		ret = -ERANGE;
	else
		*result = (int) val;
	return ret;
#else
	char *__single endp;
	char buf[NUMBER_BUF_LEN];
	int ret;
	long val;

	if (match_strlcpy(buf, s, NUMBER_BUF_LEN) >= NUMBER_BUF_LEN)
		return -ERANGE;
	ret = 0;
	val = simple_strtol(buf, &endp, base);
	if (endp == buf)
		ret = -EINVAL;
	else if (val < (long)INT_MIN || val > (long)INT_MAX)
		ret = -ERANGE;
	else
		*result = (int) val;
	return ret;
#endif
}

/**
 * match_u64int - scan a number in the given base from a substring_t
 * @s: substring to be scanned
 * @result: resulting u64 on success
 * @base: base to use when converting string
 *
 * Description: Given a &substring_t and a base, attempts to parse the substring
 * as a number in that base.
 *
 * Return: On success, sets @result to the integer represented by the
 * string and returns 0. Returns -EINVAL or -ERANGE on failure.
 */
static int match_u64int(substring_t *s, u64 *result, int base)
{
	char buf[NUMBER_BUF_LEN];
	int ret;
	u64 val;

	if (match_strlcpy(buf, s, NUMBER_BUF_LEN) >= NUMBER_BUF_LEN)
		return -ERANGE;
#ifdef __SAFE_C__
	ret = parser_kstrtoull(buf, base, &val);
#else
	ret = kstrtoull(buf, base, &val);
#endif
	if (!ret)
		*result = val;
	return ret;
}

/**
 * match_int - scan a decimal representation of an integer from a substring_t
 * @s: substring_t to be scanned
 * @result: resulting integer on success
 *
 * Description: Attempts to parse the &substring_t @s as a decimal integer.
 *
 * Return: On success, sets @result to the integer represented by the string
 * and returns 0. Returns -EINVAL or -ERANGE on failure.
 */
int match_int(substring_t *s, int *result)
{
	return match_number(s, result, 0);
}
EXPORT_SYMBOL(match_int);

/**
 * match_uint - scan a decimal representation of an integer from a substring_t
 * @s: substring_t to be scanned
 * @result: resulting integer on success
 *
 * Description: Attempts to parse the &substring_t @s as a decimal integer.
 *
 * Return: On success, sets @result to the integer represented by the string
 * and returns 0. Returns -EINVAL or -ERANGE on failure.
 */
int match_uint(substring_t *s, unsigned int *result)
{
	char buf[NUMBER_BUF_LEN];

	if (match_strlcpy(buf, s, NUMBER_BUF_LEN) >= NUMBER_BUF_LEN)
		return -ERANGE;

#ifdef __SAFE_C__
	return parser_kstrtouint(buf, 10, result);
#else
	return kstrtouint(buf, 10, result);
#endif
}
EXPORT_SYMBOL(match_uint);

/**
 * match_u64 - scan a decimal representation of a u64 from
 *                  a substring_t
 * @s: substring_t to be scanned
 * @result: resulting unsigned long long on success
 *
 * Description: Attempts to parse the &substring_t @s as a long decimal
 * integer.
 *
 * Return: On success, sets @result to the integer represented by the string
 * and returns 0. Returns -EINVAL or -ERANGE on failure.
 */
int match_u64(substring_t *s, u64 *result)
{
	return match_u64int(s, result, 0);
}
EXPORT_SYMBOL(match_u64);

/**
 * match_octal - scan an octal representation of an integer from a substring_t
 * @s: substring_t to be scanned
 * @result: resulting integer on success
 *
 * Description: Attempts to parse the &substring_t @s as an octal integer.
 *
 * Return: On success, sets @result to the integer represented by the string
 * and returns 0. Returns -EINVAL or -ERANGE on failure.
 */
int match_octal(substring_t *s, int *result)
{
	return match_number(s, result, 8);
}
EXPORT_SYMBOL(match_octal);

/**
 * match_hex - scan a hex representation of an integer from a substring_t
 * @s: substring_t to be scanned
 * @result: resulting integer on success
 *
 * Description: Attempts to parse the &substring_t @s as a hexadecimal integer.
 *
 * Return: On success, sets @result to the integer represented by the string
 * and returns 0. Returns -EINVAL or -ERANGE on failure.
 */
int match_hex(substring_t *s, int *result)
{
	return match_number(s, result, 16);
}
EXPORT_SYMBOL(match_hex);

/**
 * match_wildcard - parse if a string matches given wildcard pattern
 * @pattern: wildcard pattern
 * @str: the string to be parsed
 *
 * Description: Parse the string @str to check if matches wildcard
 * pattern @pattern. The pattern may contain two types of wildcards:
 *
 * * '*' - matches zero or more characters
 * * '?' - matches one character
 *
 * Return: If the @str matches the @pattern, return true, else return false.
 */
bool match_wildcard(const char *pattern, const char *str)
{
	const char *s = str;
	const char *p = pattern;
	bool star = false;

	while (*s) {
		switch (*p) {
		case '?':
			s++;
			p++;
			break;
		case '*':
			star = true;
			str = s;
			if (!*++p)
				return true;
			pattern = p;
			break;
		default:
			if (*s == *p) {
				s++;
				p++;
			} else {
				if (!star || !*str)
					return false;
				str++;
				s = str;
				p = pattern;
			}
			break;
		}
	}

	while (*p == '*')
		++p;
	return !*p;
}
EXPORT_SYMBOL(match_wildcard);

/**
 * match_strlcpy - Copy the characters from a substring_t to a sized buffer
 * @dest: where to copy to
 * @src: &substring_t to copy
 * @size: size of destination buffer
 *
 * Description: Copy the characters in &substring_t @src to the
 * c-style string @dest.  Copy no more than @size - 1 characters, plus
 * the terminating NUL.
 *
 * Return: length of @src.
 */
size_t match_strlcpy(char *__safec_sized_by(size) dest, const substring_t *src, size_t size)
{
#ifdef __SAFE_C__
	size_t ret = parser_substr_len(src);

	if (size) {
		size_t len = ret >= size ? size - 1 : ret;
		parser_copy_from(dest, size, src, len);
		dest[len] = '\0';
	}
	return ret;
#else
	size_t ret = src->to - src->from;

	if (size) {
		size_t len = ret >= size ? size - 1 : ret;
		memcpy(dest, src->from, len);
		dest[len] = '\0';
	}
	return ret;
#endif
}
EXPORT_SYMBOL(match_strlcpy);

/**
 * match_strdup - allocate a new string with the contents of a substring_t
 * @s: &substring_t to copy
 *
 * Description: Allocates and returns a string filled with the contents of
 * the &substring_t @s. The caller is responsible for freeing the returned
 * string with kfree().
 *
 * Return: the address of the newly allocated NUL-terminated string or
 * %NULL on error.
 */
char *__safec_nullable match_strdup(const substring_t *s)
{
#ifdef __SAFE_C__
	return parser_kmemdup_nul(s);
#else
	return kmemdup_nul(s->from, s->to - s->from, GFP_KERNEL);
#endif
}
EXPORT_SYMBOL(match_strdup);
