#ifndef __LINUX_PSEUDO_FS__
#define __LINUX_PSEUDO_FS__

#include <linux/fs_context.h>

struct pseudo_fs_context;

struct pseudo_fs_context *__safec_nullable init_pseudo(struct fs_context *fc,
						       unsigned long magic);

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

struct pseudo_fs_context {
	const struct super_operations *__safec_nullable ops;
	const struct export_operations *__safec_nullable eops;
	const struct xattr_handler *__safec_nullable const *__safec_nullable xattr;
	const struct dentry_operations *__safec_nullable dops;
	unsigned long magic;
	unsigned int s_d_flags;
};

#endif
