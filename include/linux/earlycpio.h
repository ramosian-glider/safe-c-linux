/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_EARLYCPIO_H
#define _LINUX_EARLYCPIO_H

#include <linux/types.h>

#define MAX_CPIO_FILE_NAME 18

struct cpio_data {
	void *_Unchecked __safec_nullable data;
	size_t size;
	char name[MAX_CPIO_FILE_NAME];
};

void find_cpio_data(const char *__safec_noescape path,
		    void *data, size_t len,
		    long *__safec_nullable offset,
		    struct cpio_data *out);

#endif /* _LINUX_EARLYCPIO_H */
