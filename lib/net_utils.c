// SPDX-License-Identifier: GPL-2.0
#include <linux/string.h>
#include <linux/if_ether.h>
#include <linux/ctype.h>
#include <linux/export.h>
#include <linux/hex.h>

bool mac_pton(const char *s, u8 *mac)
{
#ifdef __SAFE_C__
	const char *__bidi_indexable sb;
	u8 *__bidi_indexable mb;
	size_t n;
#endif
	int i;

#ifdef __SAFE_C__
	__unsafe {
		sb = __unsafe_forge_bidi_indexable(const char *, s, MAC_ADDR_STR_LEN);
		mb = __unsafe_forge_bidi_indexable(u8 *, mac, ETH_ALEN);
		n = strnlen(sb, MAC_ADDR_STR_LEN);
	}
	if (n < MAC_ADDR_STR_LEN)
		return false;
#else
	const char *sb = s;
	u8 *mb = mac;
	if (strnlen(s, MAC_ADDR_STR_LEN) < MAC_ADDR_STR_LEN)
		return false;
#endif

	/* Don't dirty result unless string is valid MAC. */
	for (i = 0; i < ETH_ALEN; i++) {
		if (!isxdigit(sb[i * 3]) || !isxdigit(sb[i * 3 + 1]))
			return false;
		if (i != ETH_ALEN - 1 && sb[i * 3 + 2] != ':')
			return false;
	}
	for (i = 0; i < ETH_ALEN; i++) {
		mb[i] = (hex_to_bin(sb[i * 3]) << 4) | hex_to_bin(sb[i * 3 + 1]);
	}
	return true;
}
EXPORT_SYMBOL(mac_pton);
