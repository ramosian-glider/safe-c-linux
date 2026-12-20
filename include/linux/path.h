/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_PATH_H
#define _LINUX_PATH_H

struct dentry;
struct vfsmount;
struct path;

extern void path_get(const struct path *);
extern void path_put(const struct path *);

/*
 * Cleanup macro for use with __free(path_put). Avoids dereference and
 * copying @path unlike DEFINE_FREE(). path_put() will handle the empty
 * path correctly just ensure @path is initialized:
 *
 * struct path path __free(path_put) = {};
 */
#define __free_path_put path_put

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

struct path {
	struct vfsmount *__safec_nullable mnt;
	struct dentry *__safec_nullable dentry;
} __randomize_layout;

static inline int path_equal(const struct path *path1, const struct path *path2)
{
	return path1->mnt == path2->mnt && path1->dentry == path2->dentry;
}

#endif  /* _LINUX_PATH_H */
