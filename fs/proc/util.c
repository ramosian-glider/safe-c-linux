#include <linux/dcache.h>
#include "internal.h"

__unsafe static __always_inline const unsigned char *__bidi_indexable
proc_qstr_name(const struct qstr *qstr, int len)
{
	return __unsafe_forge_bidi_indexable(const unsigned char *,
					     qstr->name, len ?: 1);
}

unsigned name_to_int(const struct qstr *qstr)
{
	int len = qstr->len;
	const unsigned char *__bidi_indexable name = proc_qstr_name(qstr, len);
	unsigned n = 0;

	if (len > 1 && *name == '0')
		goto out;
	do {
		unsigned c = *name++ - '0';
		if (c > 9)
			goto out;
		if (n >= (~0U-9)/10)
			goto out;
		n *= 10;
		n += c;
	} while (--len > 0);
	return n;
out:
	return ~0U;
}
