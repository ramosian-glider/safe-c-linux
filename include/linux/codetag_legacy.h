/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_CODETAG_LEGACY_H
#define _LINUX_CODETAG_LEGACY_H

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

struct codetag_iterator codetag_get_ct_iter(struct codetag_type *cttype);

#endif /* _LINUX_CODETAG_LEGACY_H */
