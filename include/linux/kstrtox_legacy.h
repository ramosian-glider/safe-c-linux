/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_KSTRTOX_LEGACY_H
#define _LINUX_KSTRTOX_LEGACY_H

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

unsigned long simple_strtoul(const char *cp, char **__safec_nullable endp, unsigned int base);
long simple_strtol(const char *cp, char **__safec_nullable endp, unsigned int base);
unsigned long long simple_strtoull(const char *cp, char **__safec_nullable endp, unsigned int base);
long long simple_strtoll(const char *cp, char **__safec_nullable endp, unsigned int base);

#endif	/* _LINUX_KSTRTOX_LEGACY_H */
