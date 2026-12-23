// SPDX-License-Identifier: GPL-2.0
/*
 * decompress.c
 *
 * Detect the decompression method based on magic number
 */

#include <linux/decompress/generic.h>

#include <linux/decompress/bunzip2.h>
#include <linux/decompress/unlzma.h>
#include <linux/decompress/unxz.h>
#include <linux/decompress/inflate.h>
#include <linux/decompress/unlzo.h>
#include <linux/decompress/unlz4.h>
#include <linux/decompress/unzstd.h>

#include <linux/types.h>
#include <linux/string.h>
#include <linux/init.h>
#include <linux/printk.h>

#ifndef CONFIG_DECOMPRESS_GZIP
# define gunzip NULL
#endif
#ifndef CONFIG_DECOMPRESS_BZIP2
# define bunzip2 NULL
#endif
#ifndef CONFIG_DECOMPRESS_LZMA
# define unlzma NULL
#endif
#ifndef CONFIG_DECOMPRESS_XZ
# define unxz NULL
#endif
#ifndef CONFIG_DECOMPRESS_LZO
# define unlzo NULL
#endif
#ifndef CONFIG_DECOMPRESS_LZ4
# define unlz4 NULL
#endif
#ifndef CONFIG_DECOMPRESS_ZSTD
# define unzstd NULL
#endif

enum compress_id {
	COMPRESS_NONE = 0,
	COMPRESS_GZIP,
	COMPRESS_BZIP2,
	COMPRESS_LZMA,
	COMPRESS_XZ,
	COMPRESS_LZO,
	COMPRESS_LZ4,
	COMPRESS_ZSTD,
};

struct compress_format {
	unsigned char magic[2];
	const char *_Static __safec_nullable name;
	enum compress_id id;
};

static const struct compress_format compressed_formats[] __initconst = {
	{ .magic = {0x1f, 0x8b}, .name = "gzip", .id = COMPRESS_GZIP },
	{ .magic = {0x1f, 0x9e}, .name = "gzip", .id = COMPRESS_GZIP },
	{ .magic = {0x42, 0x5a}, .name = "bzip2", .id = COMPRESS_BZIP2 },
	{ .magic = {0x5d, 0x00}, .name = "lzma", .id = COMPRESS_LZMA },
	{ .magic = {0xfd, 0x37}, .name = "xz", .id = COMPRESS_XZ },
	{ .magic = {0x89, 0x4c}, .name = "lzo", .id = COMPRESS_LZO },
	{ .magic = {0x02, 0x21}, .name = "lz4", .id = COMPRESS_LZ4 },
	{ .magic = {0x28, 0xb5}, .name = "zstd", .id = COMPRESS_ZSTD },
	{ /* sentinel */ }
};

__unsafe static decompress_fn _Static __safec_nullable
__safec_decompress_fn_from_id(enum compress_id id)
{
	switch (id) {
	case COMPRESS_GZIP:
		return gunzip;
	case COMPRESS_BZIP2:
		return bunzip2;
	case COMPRESS_LZMA:
		return unlzma;
	case COMPRESS_XZ:
		return unxz;
	case COMPRESS_LZO:
		return unlzo;
	case COMPRESS_LZ4:
		return unlz4;
	case COMPRESS_ZSTD:
		return unzstd;
	default:
		return NULL;
	}
}

__unsafe static decompress_fn __init _Static __safec_nullable
decompress_fn_from_id(enum compress_id id)
{
	return __safec_decompress_fn_from_id(id);
}

#ifdef __SAFE_C__
static __always_inline const unsigned char *__counted_by(2)
decompress_magic_buf(const unsigned char *inbuf)
{
	__unsafe {
		return __unsafe_forge_bidi_indexable(const unsigned char *,
						     inbuf, 2);
	}
}
#endif

decompress_fn __init __safec_nullable decompress_method(
				const unsigned char *__safec_nullable inbuf,
				long len,
				const char *_Unchecked __safec_nullable *__safec_nullable name)
{
	const struct compress_format *cf;

	if (len < 2 || !inbuf) {
		if (name)
			*name = NULL;
		return NULL;	/* Need at least this much... */
	}

#ifdef __SAFE_C__
	{
		const unsigned char *__counted_by(2) buf2 =
			decompress_magic_buf(inbuf);
		pr_debug("Compressed data magic: %#.2x %#.2x\n", buf2[0], buf2[1]);

		for (cf = compressed_formats; cf->name; cf++)
			if (!memcmp(buf2, cf->magic, 2))
				break;
	}
#else
	pr_debug("Compressed data magic: %#.2x %#.2x\n", inbuf[0], inbuf[1]);

	for (cf = compressed_formats; cf->name; cf++)
		if (!memcmp(inbuf, cf->magic, 2))
			break;
#endif

	if (name)
		*name = cf->name;
	return decompress_fn_from_id(cf->id);
}
