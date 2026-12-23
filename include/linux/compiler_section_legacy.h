/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __LINUX_COMPILER_SECTION_LEGACY_H
#define __LINUX_COMPILER_SECTION_LEGACY_H

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

#define __section(section)              __attribute__((__section__(section)))
#define __weak                          __attribute__((__weak__))

#endif /* __LINUX_COMPILER_SECTION_LEGACY_H */
