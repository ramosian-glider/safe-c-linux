#include <linux/zutil.h>
#include <linux/errno.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>

__unsafe static __always_inline struct z_stream_s *_Owned __safec_nullable
infutil_alloc_strm(void)
{
	return __unsafe_forge_single(struct z_stream_s *__safec_nullable,
				     kmalloc(sizeof(struct z_stream_s), GFP_KERNEL));
}

__unsafe static __always_inline bool
infutil_alloc_workspace(struct z_stream_s *strm)
{
	strm->workspace = kmalloc(zlib_inflate_workspacesize(), GFP_KERNEL);
	return strm->workspace != NULL;
}

__unsafe static __always_inline void
infutil_setup_strm(struct z_stream_s *strm, const void *buf, unsigned int len,
		   void *gunzip_buf, unsigned int sz)
{
	strm->next_in = __unsafe_forge_single(const Byte *, buf);
	strm->avail_in = len;
	strm->next_out = __unsafe_forge_single(Byte *, gunzip_buf);
	strm->avail_out = sz;
}

__unsafe static __always_inline void
infutil_free_workspace(struct z_stream_s *strm)
{
	kfree(__unsafe_forge_single(void *, strm->workspace));
}

__unsafe static __always_inline void
infutil_free_strm(struct z_stream_s *_Owned strm)
{
	kfree(strm);
}

/* Utility function: initialize zlib, unpack binary blob, clean up zlib,
 * return len or negative error code.
 */
int zlib_inflate_blob(void *gunzip_buf, unsigned int sz,
		      const void *buf, unsigned int len)
{
	struct z_stream_s *_Owned __safec_nullable strm;
	int rc;

	rc = -ENOMEM;
	strm = infutil_alloc_strm();
	if (strm == NULL)
		goto gunzip_nomem1;
	if (!infutil_alloc_workspace(strm))
		goto gunzip_nomem2;

	/* gzip header (1f,8b,08... 10 bytes total + possible asciz filename)
	 * expected to be stripped from input
	 */
	infutil_setup_strm(strm, buf, len, gunzip_buf, sz);

	rc = zlib_inflateInit2(strm, -MAX_WBITS);
	if (rc == Z_OK) {
		rc = zlib_inflate(strm, Z_FINISH);
		/* after Z_FINISH, only Z_STREAM_END is "we unpacked it all" */
		if (rc == Z_STREAM_END)
			rc = sz - strm->avail_out;
		else
			rc = -EINVAL;
		zlib_inflateEnd(strm);
	} else
		rc = -EINVAL;

	infutil_free_workspace(strm);
gunzip_nomem2:
	infutil_free_strm(strm);
gunzip_nomem1:
	return rc; /* returns Z_OK (0) if successful */
}
