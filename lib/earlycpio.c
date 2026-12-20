// SPDX-License-Identifier: GPL-2.0-only
/* ----------------------------------------------------------------------- *
 *
 *   Copyright 2012 Intel Corporation; author H. Peter Anvin
 *
 * ----------------------------------------------------------------------- */

/*
 * earlycpio.c
 *
 * Find a specific cpio member; must precede any compressed content.
 * This is used to locate data items in the initramfs used by the
 * kernel itself during early boot (before the main initramfs is
 * decompressed.)  It is the responsibility of the initramfs creator
 * to ensure that these items are uncompressed at the head of the
 * blob.  Depending on the boot loader or package tool that may be a
 * separate file or part of the same file.
 */

#include <linux/earlycpio.h>
#include <linux/kernel.h>
#include <linux/string.h>

enum cpio_fields {
	C_MAGIC,
	C_INO,
	C_MODE,
	C_UID,
	C_GID,
	C_NLINK,
	C_MTIME,
	C_FILESIZE,
	C_MAJ,
	C_MIN,
	C_RMAJ,
	C_RMIN,
	C_NAMESIZE,
	C_CHKSUM,
	C_NFIELDS
};

/**
 * find_cpio_data - Search for files in an uncompressed cpio
 * @path:       The directory to search for, including a slash at the end
 * @data:       Pointer to the cpio archive or a header inside
 * @len:        Remaining length of the cpio based on data pointer
 * @nextoff:    When a matching file is found, this is the offset from the
 *              beginning of the cpio to the beginning of the next file, not the
 *              matching file itself. It can be used to iterate through the cpio
 *              to find all files inside of a directory path.
 * @out:        Output &struct cpio_data populated with the address, length and
 *              filename (with the directory path cut off) of the found file.
 *              If you search for a filename and not for files in a directory,
 *              pass the absolute path of the filename in the cpio and make sure
 *              the match returned an empty filename string.
 */

__unsafe static __always_inline const char *__bidi_indexable
earlycpio_data_ptr(const void *data, size_t len)
{
	return __unsafe_forge_bidi_indexable(const char *, data, len);
}

__unsafe static __always_inline const char *
earlycpio_forge_nt(const char *__bidi_indexable p)
{
	return __unsafe_forge_null_terminated(const char *, p);
}

__unsafe static __always_inline void *_Unchecked __safec_nullable
earlycpio_forge_data(const char *__bidi_indexable dptr, size_t sz)
{
	return __unsafe_forge_bidi_indexable(void *, dptr, sz);
}

void find_cpio_data(const char *__safec_noescape path,
		    void *data, size_t len,
		    long *__safec_nullable nextoff,
		    struct cpio_data *out)
{
	const size_t cpio_header_len = 8*C_NFIELDS - 2;
	const char *__bidi_indexable start;
	const char *__bidi_indexable p;
	const char *__bidi_indexable dptr;
	const char *__bidi_indexable nptr;
	unsigned int ch[C_NFIELDS], *chp, v;
	unsigned char c, x;
	size_t mypathsize;
	int i, j;

	out->data = NULL;
	out->size = 0;
	memset(out->name, 0, sizeof(out->name));

	if (len <= cpio_header_len)
		return;

	mypathsize = strlen(path);
	start = earlycpio_data_ptr(data, len);
	p = start;

	while (len > cpio_header_len) {
		size_t doff, noff, fsize;
		unsigned long paddr;

		if (!*p) {
			/* All cpio headers need to be 4-byte aligned */
			p += 4;
			len -= 4;
			continue;
		}

		j = 6;		/* The magic field is only 6 characters */
		chp = ch;
		for (i = C_NFIELDS; i; i--) {
			v = 0;
			while (j--) {
				v <<= 4;
				c = *p++;

				x = c - '0';
				if (x < 10) {
					v += x;
					continue;
				}

				x = (c | 0x20) - 'a';
				if (x < 6) {
					v += x + 10;
					continue;
				}

				return; /* Invalid hexadecimal */
			}
			*chp++ = v;
			j = 8;	/* All other fields are 8 characters */
		}

		if ((ch[C_MAGIC] - 0x070701) > 1)
			return; /* Invalid magic */

		len -= cpio_header_len;

		paddr = (unsigned long)p;
		doff = (size_t)ch[C_NAMESIZE];
		if (doff > len)
			return;
		doff += (-(paddr + doff)) & 3;
		if (doff > len)
			return;

		fsize = (size_t)ch[C_FILESIZE];
		if (fsize > len - doff)
			return;
		noff = doff + fsize;
		noff += (-(paddr + noff)) & 3;
		if (noff > len)
			return;

		dptr = p + doff;
		nptr = p + noff;

		if ((ch[C_MODE] & 0170000) == 0100000 &&
		    ch[C_NAMESIZE] >= mypathsize &&
		    !memcmp(p, __null_terminated_to_indexable(path), mypathsize)) {
			size_t k, avail, maxc;

			if (nextoff)
				*nextoff = nptr - start;

			if (ch[C_NAMESIZE] - mypathsize >= MAX_CPIO_FILE_NAME) {
				pr_warn(
				"File %s exceeding MAX_CPIO_FILE_NAME [%d]\n",
				earlycpio_forge_nt(p),
				MAX_CPIO_FILE_NAME);
			}
			avail = ch[C_NAMESIZE] - mypathsize;
			maxc = avail < MAX_CPIO_FILE_NAME - 1 ? avail : MAX_CPIO_FILE_NAME - 1;
			for (k = 0; k < maxc && p[mypathsize + k]; k++)
				out->name[k] = p[mypathsize + k];
			out->name[k] = '\0';

			out->data = earlycpio_forge_data(dptr, ch[C_FILESIZE]);
			out->size = ch[C_FILESIZE];
			return; /* Found it! */
		}
		len -= noff;
		p = nptr;
	}
}
