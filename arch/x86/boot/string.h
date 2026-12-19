/* SPDX-License-Identifier: GPL-2.0 */
#ifndef BOOT_STRING_H
#define BOOT_STRING_H

/* Undef any of these macros coming from string_32.h. */
#undef memcpy
#undef memset
#undef memcmp

#ifndef __SAFE_C__
void *memcpy(void *dst, const void *src, size_t len);
void *memmove(void *dst, const void *src, size_t len);
void *memset(void *dst, int c, size_t len);
int memcmp(const void *s1, const void *s2, size_t len);
int bcmp(const void *s1, const void *s2, size_t len);
#endif

/* Access builtin version by default. */
#define memcpy(d,s,l) __builtin_memcpy(d,s,l)
#define memset(d,c,l) __builtin_memset(d,c,l)
#define memcmp	__builtin_memcmp

#ifndef __SAFE_C__
extern int strcmp(const char *str1, const char *str2);
extern int strncmp(const char *cs, const char *ct, size_t count);
extern size_t strlen(const char *s);
extern char *strstr(const char *s1, const char *s2);
extern char *strchr(const char *s, int c);
#endif
#if !defined(__SAFE_C__) || !defined(_LINUX_KSTRTOX_H)
extern size_t strnlen(const char *s, size_t maxlen);
#endif
#if defined(__SAFE_C__) && !defined(_LINUX_KSTRTOX_H)
extern unsigned long long simple_strtoull(const char *__bidi_indexable cp,
					  char *__bidi_indexable __safec_nullable *__safec_nullable endp,
					  unsigned int base);
long simple_strtol(const char *__bidi_indexable cp,
		   char *__bidi_indexable __safec_nullable *__safec_nullable endp,
		   unsigned int base);

int boot_kstrtoul(const char *__bidi_indexable s, unsigned int base, unsigned long *res);
#elif defined(__SAFE_C__)
int boot_kstrtoul(const char *__null_terminated s, unsigned int base, unsigned long *res);
#else
extern unsigned long long simple_strtoull(const char *cp, char **endp,
					  unsigned int base);
long simple_strtol(const char *cp, char **endp, unsigned int base);

int boot_kstrtoul(const char *s, unsigned int base, unsigned long *res);
#endif
#endif /* BOOT_STRING_H */
