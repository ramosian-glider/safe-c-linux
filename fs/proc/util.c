#include <linux/dcache.h>
#include "internal.h"

unsigned name_to_int(const struct qstr *qstr)
{
#ifdef __SAFE_C__
	const unsigned char *name;
#else
	const char *name = qstr->name;
#endif
	int len = qstr->len;
	unsigned n = 0;

#ifdef __SAFE_C__
	__unsafe {
		name = __unsafe_forge_bidi_indexable(const unsigned char *,
						     qstr->name, len ?: 1);
	}
#endif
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
