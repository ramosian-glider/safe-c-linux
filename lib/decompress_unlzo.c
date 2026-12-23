// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * LZO decompressor for the Linux kernel. Code borrowed from the lzo
 * implementation by Markus Franz Xaver Johannes Oberhumer.
 *
 * Linux kernel adaptation:
 * Copyright (C) 2009
 * Albin Tonnerre, Free Electrons <albin.tonnerre@free-electrons.com>
 *
 * Original code:
 * Copyright (C) 1996-2005 Markus Franz Xaver Johannes Oberhumer
 * All Rights Reserved.
 *
 * Markus F.X.J. Oberhumer
 * <markus@oberhumer.com>
 * http://www.oberhumer.com/opensource/lzop/
 */

#ifdef STATIC
#define PREBOOT
#include "lzo/lzo1x_decompress_safe.c"
#else
#include <linux/decompress/unlzo.h>
#endif

#include <linux/types.h>
#include <linux/lzo.h>
#include <linux/decompress/mm.h>

#include <linux/compiler.h>
#include <linux/unaligned.h>

static const unsigned char lzop_magic[] = {
	0x89, 0x4c, 0x5a, 0x4f, 0x00, 0x0d, 0x0a, 0x1a, 0x0a };

#define LZO_BLOCK_SIZE        (256*1024l)
#define HEADER_HAS_FILTER      0x00000800L
#define HEADER_SIZE_MIN       (9 + 7     + 4 + 8     + 1       + 4)
#define HEADER_SIZE_MAX       (9 + 7 + 1 + 8 + 8 + 4 + 1 + 255 + 4)

#ifdef __SAFE_C__
__unsafe static __always_inline void
__safec_unlzo_error(void (*error)(char *x), const char *msg)
{
	error(__unsafe_forge_single(char *, msg));
}
__unsafe static __always_inline u16
__safec_unlzo_get_be16(const u8 *__unsafe_indexable p)
{
	return get_unaligned_be16(__unsafe_forge_single(const void *, p));
}
__unsafe static __always_inline u32
__safec_unlzo_get_be32(const u8 *__unsafe_indexable p)
{
	return get_unaligned_be32(__unsafe_forge_single(const void *, p));
}
#define _unlzo_error(msg) __safec_unlzo_error(error, (msg))
#define _unlzo_single(T, p) __unsafe_forge_single(T, (p))
#define _unlzo_get_be16(p) __safec_unlzo_get_be16((p))
#define _unlzo_get_be32(p) __safec_unlzo_get_be32((p))
#else
#define _unlzo_error(msg) error((msg))
#define _unlzo_single(T, p) ((T)(p))
#define _unlzo_get_be16(p) get_unaligned_be16((p))
#define _unlzo_get_be32(p) get_unaligned_be32((p))
#endif

#ifdef __SAFE_C__
__unsafe
#endif
STATIC inline long INIT parse_header(u8 *input, long *skip, long in_len)
{
	int l;
#ifdef __SAFE_C__
	{
	u8 *__unsafe_indexable parse = (u8 *__unsafe_indexable)input;
	u8 *__unsafe_indexable end = parse + in_len;
#else
	{
	u8 *parse = input;
	u8 *end = input + in_len;
#endif
	u16 version;

	if (in_len < HEADER_SIZE_MIN)
		return 0;

	/* read magic: 9 first bits */
	for (l = 0; l < 9; l++) {
		if (*parse++ != lzop_magic[l])
			return 0;
	}
	/* get version (2bytes), skip library version (2),
	 * 'need to be extracted' version (2) and
	 * method (1) */
	version = _unlzo_get_be16(parse);
	parse += 7;
	if (version >= 0x0940)
		parse++;
	if (_unlzo_get_be32(parse) & HEADER_HAS_FILTER)
		parse += 8; /* flags + filter info */
	else
		parse += 4; /* flags */

	if (end - parse < 8 + 1 + 4)
		return 0;

	/* skip mode and mtime_low */
	parse += 8;
	if (version >= 0x0940)
		parse += 4;	/* skip mtime_high */

	l = *parse++;
	/* don't care about the file name, and skip checksum */
	if (end - parse < l + 4)
		return 0;
	parse += l + 4;

	*skip = parse - input;
	return 1;
	}
}

#ifdef __SAFE_C__
__unsafe static __always_inline int
__safec_unlzo_run(u8 *__safec_nullable input, long in_len,
		  long (*__safec_nullable fill)(void *, unsigned long),
		  long (*__safec_nullable flush)(void *, unsigned long),
		  u8 *__safec_nullable output, long *__safec_nullable posp,
		  void (*error)(char *x))
{
	u8 r = 0;
	long skip = 0;
	u32 src_len, dst_len;
	size_t tmp;
	u8 *__unsafe_indexable in_buf;
	u8 *__unsafe_indexable in_buf_save;
	u8 *__unsafe_indexable out_buf;
	int ret = -1;

	if (output) {
		out_buf = output;
	} else if (!flush) {
		_unlzo_error("NULL output pointer and no flush function provided");
		goto exit;
	} else {
		out_buf = malloc(LZO_BLOCK_SIZE);
		if (!out_buf) {
			_unlzo_error("Could not allocate output buffer");
			goto exit;
		}
	}

	if (input && fill) {
		_unlzo_error("Both input pointer and fill function provided, don't know what to do");
		goto exit_1;
	} else if (input) {
		in_buf = input;
	} else if (!fill) {
		_unlzo_error("NULL input pointer and missing fill function");
		goto exit_1;
	} else {
		in_buf = malloc(lzo1x_worst_compress(LZO_BLOCK_SIZE));
		if (!in_buf) {
			_unlzo_error("Could not allocate input buffer");
			goto exit_1;
		}
	}
	in_buf_save = in_buf;

	if (posp)
		*posp = 0;

	if (fill) {
		in_buf += HEADER_SIZE_MAX;
		in_len = fill(_unlzo_single(void *, in_buf), HEADER_SIZE_MAX);
	}

	if (!parse_header(_unlzo_single(u8 *, in_buf), &skip, in_len)) {
		_unlzo_error("invalid header");
		goto exit_2;
	}
	in_buf += skip;
	in_len -= skip;

	if (fill) {
		memcpy(__unsafe_forge_bidi_indexable(void *, in_buf_save, in_len),
		       __unsafe_forge_bidi_indexable(const void *, in_buf, in_len),
		       in_len);
		in_buf = in_buf_save;
	}

	if (posp)
		*posp = skip;

	for (;;) {
		if (fill && in_len < 4) {
			skip = fill(_unlzo_single(void *, in_buf + in_len), 4 - in_len);
			if (skip > 0)
				in_len += skip;
		}
		if (in_len < 4) {
			_unlzo_error("file corrupted");
			goto exit_2;
		}
		dst_len = get_unaligned_be32(_unlzo_single(const void *, in_buf));
		in_buf += 4;
		in_len -= 4;

		if (dst_len == 0) {
			if (posp)
				*posp += 4;
			break;
		}

		if (dst_len > LZO_BLOCK_SIZE) {
			_unlzo_error("dest len longer than block size");
			goto exit_2;
		}

		if (fill && in_len < 8) {
			skip = fill(_unlzo_single(void *, in_buf + in_len), 8 - in_len);
			if (skip > 0)
				in_len += skip;
		}
		if (in_len < 8) {
			_unlzo_error("file corrupted");
			goto exit_2;
		}
		src_len = get_unaligned_be32(_unlzo_single(const void *, in_buf));
		in_buf += 8;
		in_len -= 8;

		if (src_len <= 0 || src_len > dst_len) {
			_unlzo_error("file corrupted");
			goto exit_2;
		}

		if (fill && in_len < src_len) {
			skip = fill(_unlzo_single(void *, in_buf + in_len), src_len - in_len);
			if (skip > 0)
				in_len += skip;
		}
		if (in_len < src_len) {
			_unlzo_error("file corrupted");
			goto exit_2;
		}
		tmp = dst_len;

		if (unlikely(dst_len == src_len))
			memcpy(__unsafe_forge_bidi_indexable(void *, out_buf, src_len),
			       __unsafe_forge_bidi_indexable(const void *, in_buf, src_len),
			       src_len);
		else {
			r = lzo1x_decompress_safe(_unlzo_single(u8 *, in_buf), src_len,
						_unlzo_single(u8 *, out_buf), &tmp);

			if (r != LZO_E_OK || dst_len != tmp) {
				_unlzo_error("Compressed data violation");
				goto exit_2;
			}
		}

		if (flush && flush(_unlzo_single(void *, out_buf), dst_len) != dst_len)
			goto exit_2;
		if (output)
			out_buf += dst_len;
		if (posp)
			*posp += src_len + 12;

		in_buf += src_len;
		in_len -= src_len;
		if (fill) {
			if (in_len > 0)
				for (skip = 0; skip < in_len; ++skip)
					in_buf_save[skip] = in_buf[skip];
			in_buf = in_buf_save;
		}
	}

	ret = 0;
exit_2:
	if (!input)
		free(_unlzo_single(void *, in_buf_save));
exit_1:
	if (!output)
		free(_unlzo_single(void *, out_buf));
exit:
	return ret;
}
#endif

STATIC int INIT unlzo(u8 *input, long in_len,
				long (*fill)(void *, unsigned long),
				long (*flush)(void *, unsigned long),
				u8 *output, long *posp,
				void (*error) (char *x))
{
#ifdef __SAFE_C__
	return __safec_unlzo_run(input, in_len, fill, flush, output, posp, error);
#else
	u8 r = 0;
	long skip = 0;
	u32 src_len, dst_len;
	size_t tmp;
	{
	u8 *in_buf, *in_buf_save, *out_buf;
	int ret = -1;

	if (output) {
		out_buf = output;
	} else if (!flush) {
		_unlzo_error("NULL output pointer and no flush function provided");
		goto exit;
	} else {
		out_buf = malloc(LZO_BLOCK_SIZE);
		if (!out_buf) {
			_unlzo_error("Could not allocate output buffer");
			goto exit;
		}
	}

	if (input && fill) {
		_unlzo_error("Both input pointer and fill function provided, don't know what to do");
		goto exit_1;
	} else if (input) {
		in_buf = input;
	} else if (!fill) {
		_unlzo_error("NULL input pointer and missing fill function");
		goto exit_1;
	} else {
		in_buf = malloc(lzo1x_worst_compress(LZO_BLOCK_SIZE));
		if (!in_buf) {
			_unlzo_error("Could not allocate input buffer");
			goto exit_1;
		}
	}
	in_buf_save = in_buf;

	if (posp)
		*posp = 0;

	if (fill) {
		in_buf += HEADER_SIZE_MAX;
		in_len = fill(_unlzo_single(void *, in_buf), HEADER_SIZE_MAX);
	}

	if (!parse_header(_unlzo_single(u8 *, in_buf), &skip, in_len)) {
		_unlzo_error("invalid header");
		goto exit_2;
	}
	in_buf += skip;
	in_len -= skip;

	if (fill) {
		/* Move the unused data to the beginning of the buffer. */
		memcpy(__unsafe_forge_bidi_indexable(void *, in_buf_save, in_len),
		       __unsafe_forge_bidi_indexable(const void *, in_buf, in_len),
		       in_len);
		in_buf = in_buf_save;
	}

	if (posp)
		*posp = skip;

	for (;;) {
		/* read uncompressed block size */
		if (fill && in_len < 4) {
			skip = fill(_unlzo_single(void *, in_buf + in_len), 4 - in_len);
			if (skip > 0)
				in_len += skip;
		}
		if (in_len < 4) {
			_unlzo_error("file corrupted");
			goto exit_2;
		}
		dst_len = get_unaligned_be32(_unlzo_single(const void *, in_buf));
		in_buf += 4;
		in_len -= 4;

		/* exit if last block */
		if (dst_len == 0) {
			if (posp)
				*posp += 4;
			break;
		}

		if (dst_len > LZO_BLOCK_SIZE) {
			_unlzo_error("dest len longer than block size");
			goto exit_2;
		}

		/* read compressed block size, and skip block checksum info */
		if (fill && in_len < 8) {
			skip = fill(_unlzo_single(void *, in_buf + in_len), 8 - in_len);
			if (skip > 0)
				in_len += skip;
		}
		if (in_len < 8) {
			_unlzo_error("file corrupted");
			goto exit_2;
		}
		src_len = get_unaligned_be32(_unlzo_single(const void *, in_buf));
		in_buf += 8;
		in_len -= 8;

		if (src_len <= 0 || src_len > dst_len) {
			_unlzo_error("file corrupted");
			goto exit_2;
		}

		/* decompress */
		if (fill && in_len < src_len) {
			skip = fill(_unlzo_single(void *, in_buf + in_len), src_len - in_len);
			if (skip > 0)
				in_len += skip;
		}
		if (in_len < src_len) {
			_unlzo_error("file corrupted");
			goto exit_2;
		}
		tmp = dst_len;

		/* When the input data is not compressed at all,
		 * lzo1x_decompress_safe will fail, so call memcpy()
		 * instead */
		if (unlikely(dst_len == src_len))
			memcpy(__unsafe_forge_bidi_indexable(void *, out_buf, src_len),
			       __unsafe_forge_bidi_indexable(const void *, in_buf, src_len),
			       src_len);
		else {
			r = lzo1x_decompress_safe(_unlzo_single(u8 *, in_buf), src_len,
						_unlzo_single(u8 *, out_buf), &tmp);

			if (r != LZO_E_OK || dst_len != tmp) {
				_unlzo_error("Compressed data violation");
				goto exit_2;
			}
		}

		if (flush && flush(_unlzo_single(void *, out_buf), dst_len) != dst_len)
			goto exit_2;
		if (output)
			out_buf += dst_len;
		if (posp)
			*posp += src_len + 12;

		in_buf += src_len;
		in_len -= src_len;
		if (fill) {
			if (in_len > 0)
				for (skip = 0; skip < in_len; ++skip)
					in_buf_save[skip] = in_buf[skip];
			in_buf = in_buf_save;
		}
	}

	ret = 0;
exit_2:
	if (!input)
		free(_unlzo_single(void *, in_buf_save));
exit_1:
	if (!output)
		free(_unlzo_single(void *, out_buf));
exit:
	return ret;
	}
#endif
}

#ifdef PREBOOT
STATIC int INIT __decompress(unsigned char *buf, long len,
			   long (*fill)(void*, unsigned long),
			   long (*flush)(void*, unsigned long),
			   unsigned char *out_buf, long olen,
			   long *pos,
			   void (*error)(char *x))
{
	return unlzo(buf, len, fill, flush, out_buf, pos, error);
}
#endif
