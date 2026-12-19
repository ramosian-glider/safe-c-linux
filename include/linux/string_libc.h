/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_STRING_LIBC_H_
#define _LINUX_STRING_LIBC_H_

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

#ifndef __HAVE_ARCH_STRCPY
extern char *strcpy(char *, const char *);
#endif
#ifndef __HAVE_ARCH_STRCAT
extern char *strcat(char *, const char *);
#endif
#ifndef __HAVE_ARCH_STRNCAT
extern char *strncat(char *, const char *, __kernel_size_t);
#endif
#ifndef __HAVE_ARCH_STRLCAT
extern size_t strlcat(char *, const char *, __kernel_size_t);
#endif
#ifndef __HAVE_ARCH_STRCMP
extern int strcmp(const char *, const char *);
#endif
#ifndef __HAVE_ARCH_STRNCMP
extern int strncmp(const char *, const char *, __kernel_size_t);
#endif
#ifndef __HAVE_ARCH_STRCASECMP
extern int strcasecmp(const char *s1, const char *s2);
#endif
#ifndef __HAVE_ARCH_STRNCASECMP
extern int strncasecmp(const char *s1, const char *s2, size_t n);
#endif
#ifndef __HAVE_ARCH_STRCHR
extern char *strchr(const char *, int);
#endif
#ifndef __HAVE_ARCH_STRCHRNUL
extern char *strchrnul(const char *, int);
#endif
#ifndef __HAVE_ARCH_STRRCHR
extern char *strrchr(const char *, int);
#endif
#ifndef __HAVE_ARCH_STRSTR
extern char *strstr(const char *, const char *);
#endif
#ifndef __HAVE_ARCH_STRLEN
extern __kernel_size_t strlen(const char *);
#endif
#ifndef __HAVE_ARCH_STRNLEN
extern __kernel_size_t strnlen(const char *, __kernel_size_t);
#endif
#ifndef __HAVE_ARCH_STRPBRK
extern char *strpbrk(const char *, const char *);
#endif
#ifndef __HAVE_ARCH_STRSEP
extern char *strsep(char **, const char *);
#endif
#ifndef __HAVE_ARCH_STRSPN
extern __kernel_size_t strspn(const char *, const char *);
#endif
#ifndef __HAVE_ARCH_STRCSPN
extern __kernel_size_t strcspn(const char *, const char *);
#endif
#ifndef __HAVE_ARCH_MEMSET
extern void *memset(void *, int, __kernel_size_t);
#endif
#ifndef __HAVE_ARCH_MEMSET16
extern void *memset16(uint16_t *, uint16_t, __kernel_size_t);
#endif
#ifndef __HAVE_ARCH_MEMSET32
extern void *memset32(uint32_t *, uint32_t, __kernel_size_t);
#endif
#ifndef __HAVE_ARCH_MEMSET64
extern void *memset64(uint64_t *, uint64_t, __kernel_size_t);
#endif
#ifndef __HAVE_ARCH_MEMCPY
extern void *memcpy(void *, const void *, __kernel_size_t);
#endif
#ifndef __HAVE_ARCH_MEMMOVE
extern void *memmove(void *, const void *, __kernel_size_t);
#endif
#ifndef __HAVE_ARCH_MEMCMP
extern int memcmp(const void *, const void *, __kernel_size_t);
#endif
#ifndef __HAVE_ARCH_BCMP
extern int bcmp(const void *, const void *, __kernel_size_t);
#endif
#ifndef __HAVE_ARCH_MEMCHR
extern void *memchr(const void *, int, __kernel_size_t);
#endif

extern void **__memcat_p(void **a, void **b);
extern char **argv_split(gfp_t gfp, const char *str, int *argcp);
extern void argv_free(char **argv);

#endif /* _LINUX_STRING_LIBC_H_ */
