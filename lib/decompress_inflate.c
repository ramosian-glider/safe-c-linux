// SPDX-License-Identifier: GPL-2.0
#ifdef STATIC
#define PREBOOT
/* Pre-boot environment: included */

/* prevent inclusion of _LINUX_KERNEL_H in pre-boot environment: lots
 * errors about console_printk etc... on ARM */
#define _LINUX_KERNEL_H

#include "zlib_inflate/inftrees.c"
#include "zlib_inflate/inffast.c"
#include "zlib_inflate/inflate.c"
#ifdef CONFIG_ZLIB_DFLTCC
#include "zlib_dfltcc/dfltcc.c"
#include "zlib_dfltcc/dfltcc_inflate.c"
#endif

#else /* STATIC */
/* initramfs et al: linked */

#include <linux/zutil.h>

#include "zlib_inflate/inftrees.h"
#include "zlib_inflate/inffast.h"
#include "zlib_inflate/inflate.h"

#include "zlib_inflate/infutil.h"
#include <linux/decompress/inflate.h>

#endif /* STATIC */

#include <linux/decompress/mm.h>

#define GZIP_IOBUF_SIZE (16*1024)

__unsafe static __always_inline void
inflate_error(void (*error)(char *x), const char *msg)
{
	error(__unsafe_forge_single(char *, msg));
}

__unsafe static __always_inline u8 *_Owned __bidi_indexable __safec_nullable
inflate_alloc_buf(size_t sz)
{
	void *__safec_nullable p = malloc(sz);

	return p ? __unsafe_forge_bidi_indexable(u8 *, p, sz) : NULL;
}

__unsafe static __always_inline struct z_stream_s *_Owned __safec_nullable
inflate_alloc_strm(void)
{
	return __unsafe_forge_single(struct z_stream_s *__safec_nullable,
				     malloc(sizeof(struct z_stream_s)));
}

__unsafe static __always_inline bool
inflate_alloc_workspace(struct z_stream_s *strm, size_t sz)
{
	strm->workspace = malloc(sz);
	return strm->workspace != NULL;
}

__unsafe static __always_inline void
inflate_free_strm(struct z_stream_s *_Owned strm)
{
	free(strm);
}

__unsafe static __always_inline void
inflate_free_buf(u8 *_Owned __bidi_indexable __safec_nullable p)
{
	free(__unsafe_forge_single(void *__safec_nullable, p));
}

__unsafe static __always_inline const u8 *__bidi_indexable
inflate_zbuf_pick(const unsigned char *__safec_nullable buf,
		  const u8 *__bidi_indexable __safec_nullable zbuf_alloc,
		  size_t zlen)
{
	if (buf)
		return __unsafe_forge_bidi_indexable(const u8 *, buf, zlen);
	return __unsafe_forge_bidi_indexable(const u8 *, zbuf_alloc, zlen);
}

__unsafe static __always_inline void *
inflate_single_void(u8 *__bidi_indexable p)
{
	return __unsafe_forge_single(void *, p);
}

static __always_inline long
inflate_call_fill(long (*fill)(void *, unsigned long),
		  unsigned char *__safec_nullable buf,
		  u8 *__bidi_indexable __safec_nullable zbuf_alloc)
{
	if (buf)
		return fill(buf, GZIP_IOBUF_SIZE);
	if (zbuf_alloc)
		return fill(inflate_single_void(zbuf_alloc), GZIP_IOBUF_SIZE);
	return -1;
}

__unsafe static __always_inline unsigned char *
inflate_out_pick(unsigned char *__safec_nullable out_buf,
		 u8 *__bidi_indexable __safec_nullable out_alloc)
{
	if (out_alloc)
		return __unsafe_forge_single(unsigned char *, out_alloc);
	return __unsafe_forge_single(unsigned char *, out_buf);
}

__unsafe static __always_inline void
inflate_set_next_in(struct z_stream_s *strm, const u8 *__bidi_indexable p)
{
	strm->next_in = __unsafe_forge_single(const Byte *, p);
}

__unsafe static __always_inline void
inflate_set_next_out(struct z_stream_s *strm, unsigned char *p)
{
	strm->next_out = __unsafe_forge_single(Byte *, p);
}

#ifndef CONFIG_ZLIB_DFLTCC
__unsafe static __always_inline void
inflate_clear_window(struct z_stream_s *strm)
{
	WS(strm)->inflate_state.wsize = 0;
	WS(strm)->inflate_state.window = NULL;
}
#endif

static __always_inline long
inflate_out_written(const struct z_stream_s *strm, const unsigned char *out_buf)
{
	__unsafe {
		const u8 *__unsafe_indexable no = strm->next_out;
		const u8 *__unsafe_indexable ob =
			(const u8 *__unsafe_indexable)out_buf;

		return no > ob ? (long)(no - ob) : 0;
	}
}

static __always_inline long
inflate_in_pos(const struct z_stream_s *strm, const u8 *__bidi_indexable zbuf)
{
	__unsafe {
		return ((const u8 *__unsafe_indexable)strm->next_in -
			(const u8 *__unsafe_indexable)zbuf) + 8;
	}
}

__unsafe static __always_inline void
inflate_free_workspace(struct z_stream_s *strm)
{
	free(__unsafe_forge_single(void *, strm->workspace));
}

static long INIT nofill(void *buffer, unsigned long len)
{
	return -1;
}

/* Included from initramfs et al code */
static int INIT __gunzip(unsigned char *buf, long len,
		       long (*fill)(void*, unsigned long),
		       long (*flush)(void*, unsigned long),
		       unsigned char *out_buf, long out_len,
		       long *pos,
		       void(*error)(char *x)) {
	u8 *_Owned __bidi_indexable __safec_nullable zbuf_alloc = NULL;
	const u8 *__bidi_indexable zbuf;
	u8 *_Owned __bidi_indexable __safec_nullable out_alloc = NULL;
	unsigned char *outp;
	struct z_stream_s *_Owned __safec_nullable strm;
	size_t zlen;
	int rc;

	rc = -1;
	if (flush) {
		out_len = 0x8000; /* 32 K */
		out_alloc = inflate_alloc_buf(out_len);
		if (!out_alloc) {
			inflate_error(error, "Out of memory while allocating output buffer");
			goto gunzip_nomem1;
		}
		outp = inflate_out_pick(NULL, out_alloc);
	} else {
		if (!out_len)
			out_len = ((size_t)~0) - (size_t)out_buf; /* no limit */
		if (!out_buf) {
			inflate_error(error, "Out of memory while allocating output buffer");
			goto gunzip_nomem1;
		}
		outp = inflate_out_pick(out_buf, NULL);
	}

	if (buf) {
		zlen = len > 0 ? (size_t)len : (size_t)GZIP_IOBUF_SIZE;
	} else {
		zbuf_alloc = inflate_alloc_buf(GZIP_IOBUF_SIZE);
		if (!zbuf_alloc) {
			inflate_error(error, "Out of memory while allocating input buffer");
			goto gunzip_nomem2;
		}
		zlen = GZIP_IOBUF_SIZE;
		len = 0;
	}
	zbuf = inflate_zbuf_pick(buf, zbuf_alloc, zlen);

	strm = inflate_alloc_strm();
	if (strm == NULL) {
		inflate_error(error, "Out of memory while allocating z_stream");
		goto gunzip_nomem3;
	}

	if (!inflate_alloc_workspace(strm, flush ? zlib_inflate_workspacesize() :
#ifdef CONFIG_ZLIB_DFLTCC
	/* Always allocate the full workspace for DFLTCC */
				 zlib_inflate_workspacesize()
#else
				 sizeof(struct inflate_state)
#endif
				 )) {
		inflate_error(error, "Out of memory while allocating workspace");
		goto gunzip_nomem4;
	}

	if (!fill)
		fill = nofill;

	if (len == 0)
		len = inflate_call_fill(fill, buf, zbuf_alloc);

	/* verify the gzip header */
	if (len < 10 ||
	   zbuf[0] != 0x1f || zbuf[1] != 0x8b || zbuf[2] != 0x08) {
		if (pos)
			*pos = 0;
		inflate_error(error, "Not a gzip file");
		goto gunzip_5;
	}

	/* skip over gzip header (1f,8b,08... 10 bytes total +
	 * possible asciz filename)
	 */
	{
		const u8 *__bidi_indexable ni = zbuf + 10;

		strm->avail_in = len - 10;
		/* skip over asciz filename */
		if (zbuf[3] & 0x8) {
			do {
				/*
				 * If the filename doesn't fit into the buffer,
				 * the file is very probably corrupt. Don't try
				 * to read more data.
				 */
				if (strm->avail_in == 0) {
					inflate_error(error, "header error");
					goto gunzip_5;
				}
				--strm->avail_in;
			} while (*ni++);
		}
		inflate_set_next_in(strm, ni);
	}

	inflate_set_next_out(strm, outp);
	strm->avail_out = out_len;

	rc = zlib_inflateInit2(strm, -MAX_WBITS);

#ifdef CONFIG_ZLIB_DFLTCC
	/* Always keep the window for DFLTCC */
#else
	if (!flush)
		inflate_clear_window(strm);
#endif

	while (rc == Z_OK) {
		if (strm->avail_in == 0) {
			/* TODO: handle case where both pos and fill are set */
			len = inflate_call_fill(fill, buf, zbuf_alloc);
			if (len < 0) {
				rc = -1;
				inflate_error(error, "read error");
				break;
			}
			inflate_set_next_in(strm, zbuf);
			strm->avail_in = len;
		}
		rc = zlib_inflate(strm, 0);

		/* Write any data generated */
		if (flush) {
			long l = inflate_out_written(strm, outp);

			if (l > 0) {
				if (l != flush(outp, l)) {
					rc = -1;
					inflate_error(error, "write error");
					break;
				}
				inflate_set_next_out(strm, outp);
				strm->avail_out = out_len;
			}
		}

		/* after Z_FINISH, only Z_STREAM_END is "we unpacked it all" */
		if (rc == Z_STREAM_END) {
			rc = 0;
			break;
		} else if (rc != Z_OK) {
			inflate_error(error, "uncompression error");
			rc = -1;
		}
	}

	zlib_inflateEnd(strm);
	if (pos) {
		/* add + 8 to skip over trailer */
		*pos = inflate_in_pos(strm, zbuf);
	}

gunzip_5:
	inflate_free_workspace(strm);
gunzip_nomem4:
	inflate_free_strm(strm);
gunzip_nomem3:
	inflate_free_buf(zbuf_alloc);
gunzip_nomem2:
	inflate_free_buf(out_alloc);
gunzip_nomem1:
	return rc; /* returns Z_OK (0) if successful */
}

#ifndef PREBOOT
STATIC int INIT gunzip(unsigned char *buf, long len,
		       long (*fill)(void*, unsigned long),
		       long (*flush)(void*, unsigned long),
		       unsigned char *out_buf,
		       long *pos,
		       void (*error)(char *x))
{
	return __gunzip(buf, len, fill, flush, out_buf, 0, pos, error);
}
#else
STATIC int INIT __decompress(unsigned char *buf, long len,
			   long (*fill)(void*, unsigned long),
			   long (*flush)(void*, unsigned long),
			   unsigned char *out_buf, long out_len,
			   long *pos,
			   void (*error)(char *x))
{
	return __gunzip(buf, len, fill, flush, out_buf, out_len, pos, error);
}
#endif
