// SPDX-License-Identifier: GPL-2.0-only
/*
 * linux/lib/cmdline.c
 * Helper functions generally used for parsing kernel command line
 * and module options.
 *
 * Code and copyrights come from init/main.c and arch/i386/kernel/setup.c.
 *
 * GNU Indent formatting options for this file: -kr -i8 -npsl -pcs
 */

#include <linux/export.h>
#include <linux/kernel.h>
#include <linux/overflow.h>
#include <linux/string.h>
#include <linux/ctype.h>

/*
 *	If a hyphen was found in get_option, this will handle the
 *	range of numbers, M-N.  This will expand the range and insert
 *	the values[M, M+1, ..., N] into the ints array in get_options.
 */

struct cmdline_endp {
	char *_Unchecked __safec_nullable ptr;
};

__unsafe static __always_inline char *__null_terminated
cmdline_read_str(char *_Unchecked *str)
{
	return __unsafe_forge_null_terminated(char *, *str);
}

__unsafe static __always_inline const char *__null_terminated __safec_nullable
cmdline_read_cstr_nullable(char *_Unchecked *str)
{
	return __unsafe_forge_null_terminated(const char *__safec_nullable, *str);
}

__unsafe static __always_inline void
cmdline_write_nt(char *_Unchecked *str, const char *__null_terminated p)
{
	*str = __unsafe_forge_single(char *, p);
}

__unsafe static __always_inline void
cmdline_write_nt_next(char *_Unchecked *str, char *__null_terminated p)
{
	*str = __unsafe_forge_single(char *, (char *__unsafe_indexable)p + 1);
}

__unsafe static __always_inline void
cmdline_write_bidi(char *_Unchecked *str, char *__bidi_indexable p)
{
	*str = __unsafe_forge_single(char *, p);
}

__unsafe static __always_inline void
cmdline_write_str_null(char *_Unchecked *str)
{
	*str = __unsafe_forge_single(char *, 0);
}

__unsafe static __always_inline void
cmdline_inc_str(char *_Unchecked *str)
{
	char *__null_terminated s =
		__unsafe_forge_null_terminated(char *, *str);

	*str = __unsafe_forge_single(char *, (char *__unsafe_indexable)s + 1);
}

__unsafe static __always_inline int *__bidi_indexable
cmdline_forge_int_arr(int *pint, size_t count)
{
	return __unsafe_forge_bidi_indexable(int *, pint, count * sizeof(int));
}

__unsafe static __always_inline long
cmdline_simple_strtol(const char *__null_terminated s)
{
	return simple_strtol(s, NULL, 0);
}

__unsafe static __always_inline unsigned long long
cmdline_simple_strtoull(const char *__null_terminated p,
			struct cmdline_endp *end)
{
	char *__single endp = NULL;
	unsigned long long ret = simple_strtoull(p, &endp, 0);

	end->ptr = endp;
	return ret;
}

__unsafe static __always_inline char *__null_terminated
cmdline_endp_get(const struct cmdline_endp *end)
{
	return __unsafe_forge_null_terminated(char *, end->ptr);
}

__unsafe static __always_inline char *__null_terminated
cmdline_nt_next(char *__null_terminated p)
{
	return __unsafe_forge_null_terminated(char *,
					      (char *__unsafe_indexable)p + 1);
}

__unsafe static __always_inline int *
cmdline_pint_at(int *__safec_counted_by(nints) ints, int nints, int i,
		bool validate)
{
	return validate ? __unsafe_forge_single(int *, ints) : &ints[i];
}

__unsafe static __always_inline char *__single _Unchecked
cmdline_to_unchecked(const char *str)
{
	return __unsafe_forge_single(char *, str);
}

__unsafe static __always_inline const char *__null_terminated
cmdline_from_unchecked(const char *orig, char *__single _Unchecked s)
{
	(void)orig;
	return __unsafe_forge_null_terminated(const char *, s);
}

__unsafe static __always_inline void
cmdline_set_int0(int *__safec_counted_by(nints) ints, int nints, int val)
{
	int *__single i0 = __unsafe_forge_single(int *, ints);

	(void)nints;
	*i0 = val;
}

__unsafe static __always_inline char *
cmdline_ret_char(const char *str)
{
	return __unsafe_forge_single(char *, str);
}

__unsafe static __always_inline char *__bidi_indexable
cmdline_arg_bidi(char *args)
{
	size_t arglen = strlen(__unsafe_forge_null_terminated(const char *,
							      args)) + 1;
	(void)arglen;
	return __unsafe_forge_bidi_indexable(char *, args, arglen);
}

__unsafe static __always_inline char *
cmdline_skip_spaces(const char *__bidi_indexable p)
{
	return __unsafe_forge_single(
		char *,
		skip_spaces(__unsafe_forge_null_terminated(const char *, p)));
}

static int get_range(char *_Unchecked *str, int *pint, int n)
{
	char *__null_terminated s = cmdline_read_str(str);
	int *__bidi_indexable p =
		cmdline_forge_int_arr(pint, n > 0 ? (size_t)n : 1);
	int x, inc_counter, upper_range;

	if (!*s)
		return -EINVAL;
	s++;
	upper_range = cmdline_simple_strtol(s);
	cmdline_inc_str(str);
	/* Keep the sign of the result when the difference doesn't fit */
	if (check_sub_overflow(upper_range, *p, &inc_counter))
		inc_counter = upper_range < *p ? -1 : INT_MAX;
	for (x = *p; n && x < upper_range; x++, n--)
		*p++ = x;
	return inc_counter;
}

/**
 *	get_option - Parse integer from an option string
 *	@str: option string
 *	@pint: (optional output) integer value parsed from @str
 *
 *	Read an int from an option string; if available accept a subsequent
 *	comma as well.
 *
 *	When @pint is NULL the function can be used as a validator of
 *	the current option in the string.
 *
 *	Return:
 *	0 - no int in string
 *	1 - int found, no subsequent comma
 *	2 - int found including a subsequent comma
 *	3 - hyphen found to denote a range
 *
 *	Leading hyphen without integer is no integer case, but we consume it
 *	for the sake of simplification.
 */

int get_option(char *_Unchecked *str, int *pint)
{
	const char *__null_terminated __safec_nullable cur;
	struct cmdline_endp end = { NULL };
	char *__null_terminated endp;
	int value;

	bool unchanged;

	cur = cmdline_read_cstr_nullable(str);
	if (!cur || !(*cur))
		return 0;
	{
		const char *__null_terminated p = cur;

		if (*p == '-')
			value = -cmdline_simple_strtoull(++p, &end);
		else
			value = cmdline_simple_strtoull(p, &end);
	}
	endp = cmdline_endp_get(&end);
	unchanged = (cur == endp);
	cmdline_write_nt(str, endp);
	if (pint)
		*pint = value;
	if (unchanged)
		return 0;
	if (*endp == ',') {
		cmdline_write_nt_next(str, endp);
		return 2;
	}
	if (*endp == '-')
		return 3;

	return 1;
}
EXPORT_SYMBOL(get_option);

/**
 *	get_options - Parse a string into a list of integers
 *	@str: String to be parsed
 *	@nints: size of integer array
 *	@ints: integer array (must have room for at least one element)
 *
 *	This function parses a string containing a comma-separated
 *	list of integers, a hyphen-separated range of _positive_ integers,
 *	or a combination of both.  The parse halts when the array is
 *	full, or when no more numbers can be retrieved from the
 *	string.
 *
 *	When @nints is 0, the function just validates the given @str and
 *	returns the amount of parseable integers as described below.
 *
 *	Returns:
 *
 *	The first element is filled by the number of collected integers
 *	in the range. The rest is what was parsed from the @str.
 *
 *	Return value is the character in the string which caused
 *	the parse to end (typically a null terminator, if @str is
 *	completely parseable).
 */

char *get_options(const char *str, int nints, int *__safec_counted_by(nints) ints)
{
	bool validate = (nints == 0);
	int res, i = 1;

	while (i < nints || validate) {
		int *pint = cmdline_pint_at(ints, nints, i, validate);
		char *__single _Unchecked s = cmdline_to_unchecked(str);

		res = get_option(&s, pint);
		str = cmdline_from_unchecked(str, s);
		if (res == 0)
			break;
		if (res == 3) {
			int n = validate ? 0 : nints - i;
			int range_nums;

			s = cmdline_to_unchecked(str);
			range_nums = get_range(&s, pint, n);
			str = cmdline_from_unchecked(str, s);
			if (range_nums < 0)
				break;
			/* The range didn't fit, so the array is full */
			if (!validate && range_nums > n) {
				i = nints;
				break;
			}
			/* Leave room for the upper number of the range */
			if (range_nums >= INT_MAX - i)
				break;
			/*
			 * Decrement the result by one to leave out the
			 * last number in the range.  The next iteration
			 * will handle the upper number in the range
			 */
			i += (range_nums - 1);
		}
		i++;
		if (res == 1)
			break;
	}
	cmdline_set_int0(ints, nints, i - 1);
	return cmdline_ret_char(str);
}
EXPORT_SYMBOL(get_options);

/**
 *	memparse - parse a string with mem suffixes into a number
 *	@ptr: Where parse begins
 *	@retptr: (output) Optional pointer to next char after parse completes
 *
 *	Parses a string into a number.  The number stored at @ptr is
 *	potentially suffixed with K, M, G, T, P, E.
 *
 *	Return: The value as recognized by simple_strtoull() multiplied
 *	by the value as specified by suffix, if any.
 */

unsigned long long memparse(const char *ptr, char *_Unchecked *__safec_nullable retptr)
{
	struct cmdline_endp end = { NULL };
	char *__null_terminated endptr;	/* local pointer to end of parsed string */
	unsigned long long ret = cmdline_simple_strtoull(ptr, &end);
	unsigned int shl = 0;

	endptr = cmdline_endp_get(&end);
	/* Consume valid suffix even in case of overflow. */
	switch (*endptr) {
	case 'E':
	case 'e':
		shl += 10;
		fallthrough;
	case 'P':
	case 'p':
		shl += 10;
		fallthrough;
	case 'T':
	case 't':
		shl += 10;
		fallthrough;
	case 'G':
	case 'g':
		shl += 10;
		fallthrough;
	case 'M':
	case 'm':
		shl += 10;
		fallthrough;
	case 'K':
	case 'k':
		shl += 10;
		fallthrough;
	default:
		break;
	}

	if (shl && likely(ptr != endptr)) {
		/* Have valid suffix with preceding number. */
		if (unlikely(check_shl_overflow(ret, shl, &ret)))
			ret = ULLONG_MAX;
		endptr = cmdline_nt_next(endptr);
	}

	if (retptr)
		cmdline_write_nt(retptr, endptr);

	return ret;
}
EXPORT_SYMBOL(memparse);

/**
 *	parse_option_str - Parse a string and check an option is set or not
 *	@str: String to be parsed
 *	@option: option name
 *
 *	This function parses a string containing a comma-separated list of
 *	strings like a=b,c.
 *
 *	Return: True if there's such option in the string or false otherwise.
 */
bool parse_option_str(const char *str, const char *option)
{
	size_t optlen = strlen(option);

	while (*str) {
		if (!strncmp(str, option, optlen)) {
			size_t n = optlen;

			while (n-- && *str)
				str++;
			if (!*str || *str == ',')
				return true;
		}

		while (*str && *str != ',')
			str++;

		if (*str == ',')
			str++;
	}

	return false;
}

/*
 * Parse a string to get a param value pair.
 * You can use " around spaces, but can't escape ".
 * Hyphens and underscores equivalent in parameter names.
 */
char *next_arg(char *args, char *_Unchecked *param, char *_Unchecked *val)
{
	char *__bidi_indexable p = cmdline_arg_bidi(args);
	unsigned int i, equals = 0;
	int in_quote = 0, quoted = 0;

	if (*p == '"') {
		p++;
		in_quote = 1;
		quoted = 1;
	}

	for (i = 0; p[i]; i++) {
		if (isspace(p[i]) && !in_quote)
			break;
		if (equals == 0) {
			if (p[i] == '=')
				equals = i;
		}
		if (p[i] == '"')
			in_quote = !in_quote;
	}

	cmdline_write_bidi(param, p);
	if (!equals) {
		cmdline_write_str_null(val);
	} else {
		char *__bidi_indexable v;

		p[equals] = '\0';
		v = p + equals + 1;
		/* Don't include quotes in value. */
		if (*v == '"') {
			v++;
			if (p[i - 1] == '"')
				p[i - 1] = '\0';
		}
		cmdline_write_bidi(val, v);
	}
	if (quoted && i > 0 && p[i - 1] == '"')
		p[i - 1] = '\0';

	if (p[i]) {
		p[i] = '\0';
		p += i + 1;
	} else {
		p += i;
	}

	/* Chew up trailing spaces. */
	return cmdline_skip_spaces(p);
}
EXPORT_SYMBOL(next_arg);
