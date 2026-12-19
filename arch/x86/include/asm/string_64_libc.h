/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ASM_X86_STRING_64_LIBC_H
#define _ASM_X86_STRING_64_LIBC_H

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

extern void *memcpy(void *to, const void *from, size_t len);
void *memset(void *s, int c, size_t n);
void *memmove(void *dest, const void *src, size_t count);
int memcmp(const void *cs, const void *ct, size_t count);
size_t strlen(const char *s);
char *strcpy(char *dest, const char *src);
char *strcat(char *dest, const char *src);
int strcmp(const char *cs, const char *ct);

#endif /* _ASM_X86_STRING_64_LIBC_H */
