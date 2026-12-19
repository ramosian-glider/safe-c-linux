// SPDX-License-Identifier: GPL-2.0

#include <linux/buildid.h>
#include <linux/cache.h>
#include <linux/elf.h>
#include <linux/kernel.h>
#include <linux/pagemap.h>
#include <linux/fs.h>
#include <linux/secretmem.h>

#define BUILD_ID 3

#define MAX_PHDR_CNT 256

void freader_init_from_file(struct freader *r, void *buf, u32 buf_sz,
			    struct file *file, bool may_fault)
{
	memset(r, 0, sizeof(*r));
	__unsafe {
		r->buf = buf;
		r->file = file;
		r->buf_sz = buf_sz;
		r->may_fault = may_fault;
	}
}

void freader_init_from_mem(struct freader *r, const char *data, u64 data_sz)
{
	memset(r, 0, sizeof(*r));
	__unsafe {
		r->data = data;
		r->data_sz = data_sz;
	}
}

static void freader_put_folio(struct freader *r)
{
	__unsafe {
		if (!r->folio)
			return;
		kunmap_local(r->addr);
		folio_put(r->folio);
		r->folio = NULL;
	}
}

static int freader_get_folio(struct freader *r, loff_t file_off)
{
#ifdef __SAFE_C__
	struct folio *__single folio;
	void *__single addr;

	/* check if we can just reuse current folio */
	__unsafe {
		if (r->folio && file_off >= r->folio_off &&
		    file_off < r->folio_off + folio_size(r->folio))
			return 0;
	}

	freader_put_folio(r);

	/* the page index must fit in pgoff_t */
	if (file_off < 0 || file_off > MAX_LFS_FILESIZE)
		return -EFAULT;

	/* only use page cache lookup - fail if not already cached */
	__unsafe {
		folio = filemap_get_folio(r->file->f_mapping,
					  file_off >> PAGE_SHIFT);
		if (IS_ERR(folio) || !folio_test_uptodate(folio)) {
			if (!IS_ERR(folio))
				folio_put(folio);
			r->folio = NULL;
			return -EFAULT;
		}
		r->folio = folio;
		r->folio_off = folio_pos(folio);
		addr = kmap_local_folio(folio, 0);
		r->addr = addr;
	}

	return 0;
#else
	/* check if we can just reuse current folio */
	if (r->folio && file_off >= r->folio_off &&
	    file_off < r->folio_off + folio_size(r->folio))
		return 0;

	freader_put_folio(r);

	/* the page index must fit in pgoff_t */
	if (file_off < 0 || file_off > MAX_LFS_FILESIZE)
		return -EFAULT;

	/* only use page cache lookup - fail if not already cached */
	r->folio = filemap_get_folio(r->file->f_mapping, file_off >> PAGE_SHIFT);

	if (IS_ERR(r->folio) || !folio_test_uptodate(r->folio)) {
		if (!IS_ERR(r->folio))
			folio_put(r->folio);
		r->folio = NULL;
		return -EFAULT;
	}

	r->folio_off = folio_pos(r->folio);
	r->addr = kmap_local_folio(r->folio, 0);

	return 0;
#endif
}

const void *freader_fetch(struct freader *r, loff_t file_off, size_t sz)
{
	size_t folio_sz;
#ifdef __SAFE_C__
	u8 *__bidi_indexable rbuf = NULL;
	u32 rbuf_sz;
	bool may_fault;
	struct file *__single rfile;
	u64 rdata_sz;
	const char *__null_terminated rdata;
	loff_t rfolio_off;
	void *__single raddr;
	struct folio *__single rfolio;

	__unsafe {
		rbuf_sz = r->buf_sz;
		may_fault = r->may_fault;
		rbuf = r->buf ? __unsafe_forge_bidi_indexable(u8 *, r->buf, rbuf_sz) : NULL;
	}

	/* provided internal temporary buffer should be sized correctly */
	if (WARN_ON(rbuf && sz > rbuf_sz)) {
		r->err = -E2BIG;
		return NULL;
	}

	if (unlikely(file_off + sz < file_off)) {
		r->err = -EOVERFLOW;
		return NULL;
	}

	/* working with memory buffer is much more straightforward */
	if (!rbuf) {
		__unsafe {
			rdata_sz = r->data_sz;
			rdata = r->data;
		}
		if (file_off + sz > rdata_sz) {
			r->err = -ERANGE;
			return NULL;
		}
		__unsafe {
			return __unsafe_forge_single(
				const void *,
				(const void *)((uintptr_t)rdata + file_off));
		}
	}

	__unsafe { rfile = r->file; }
	/* reject secretmem folios created with memfd_secret() */
	if (secretmem_mapping(rfile->f_mapping)) {
		r->err = -EFAULT;
		return NULL;
	}

	/* use __kernel_read() for sleepable context */
	if (may_fault) {
		ssize_t ret;

		ret = __kernel_read(rfile, rbuf, sz, &file_off);
		if (ret != sz) {
			r->err = (ret < 0) ? ret : -EIO;
			return NULL;
		}
		__unsafe {
			return __unsafe_forge_single(const void *, rbuf);
		}
	}

	/* fetch or reuse folio for given file offset */
	r->err = freader_get_folio(r, file_off);
	if (r->err)
		return NULL;

	/* if requested data is crossing folio boundaries, we have to copy
	 * everything into our local buffer to keep a simple linear memory
	 * access interface
	 */
	__unsafe {
		rfolio = r->folio;
		rfolio_off = r->folio_off;
		raddr = r->addr;
	}
	folio_sz = folio_size(rfolio);
	if (file_off + sz > rfolio_off + folio_sz) {
		u64 part_sz = rfolio_off + folio_sz - file_off, off;
		u8 *__bidi_indexable dst = rbuf;

		__unsafe {
			memcpy(dst,
			       __unsafe_forge_bidi_indexable(
				       const u8 *,
				       (const void *)((uintptr_t)raddr + file_off - rfolio_off),
				       part_sz),
			       part_sz);
		}
		off = part_sz;

		while (off < sz) {
			/* fetch next folio */
			r->err = freader_get_folio(r, rfolio_off + folio_sz);
			if (r->err)
				return NULL;
			__unsafe {
				rfolio = r->folio;
				rfolio_off = r->folio_off;
				raddr = r->addr;
			}
			folio_sz = folio_size(rfolio);
			part_sz = min_t(u64, sz - off, folio_sz);
			__unsafe {
				memcpy(dst + off,
				       __unsafe_forge_bidi_indexable(const u8 *, raddr, part_sz),
				       part_sz);
			}
			off += part_sz;
		}

		__unsafe {
			return __unsafe_forge_single(const void *, rbuf);
		}
	}

	/* if data fits in a single folio, just return direct pointer */
	__unsafe {
		return __unsafe_forge_single(
			const void *,
			(const void *)((uintptr_t)raddr + (file_off - rfolio_off)));
	}
#else
	/* provided internal temporary buffer should be sized correctly */
	if (WARN_ON(r->buf && sz > r->buf_sz)) {
		r->err = -E2BIG;
		return NULL;
	}

	if (unlikely(file_off + sz < file_off)) {
		r->err = -EOVERFLOW;
		return NULL;
	}

	/* working with memory buffer is much more straightforward */
	if (!r->buf) {
		if (file_off + sz > r->data_sz) {
			r->err = -ERANGE;
			return NULL;
		}
		return r->data + file_off;
	}

	/* reject secretmem folios created with memfd_secret() */
	if (secretmem_mapping(r->file->f_mapping)) {
		r->err = -EFAULT;
		return NULL;
	}

	/* use __kernel_read() for sleepable context */
	if (r->may_fault) {
		ssize_t ret;

		ret = __kernel_read(r->file, r->buf, sz, &file_off);
		if (ret != sz) {
			r->err = (ret < 0) ? ret : -EIO;
			return NULL;
		}
		return r->buf;
	}

	/* fetch or reuse folio for given file offset */
	r->err = freader_get_folio(r, file_off);
	if (r->err)
		return NULL;

	/* if requested data is crossing folio boundaries, we have to copy
	 * everything into our local buffer to keep a simple linear memory
	 * access interface
	 */
	folio_sz = folio_size(r->folio);
	if (file_off + sz > r->folio_off + folio_sz) {
		u64 part_sz = r->folio_off + folio_sz - file_off, off;

		memcpy(r->buf, r->addr + file_off - r->folio_off, part_sz);
		off = part_sz;

		while (off < sz) {
			/* fetch next folio */
			r->err = freader_get_folio(r, r->folio_off + folio_sz);
			if (r->err)
				return NULL;
			folio_sz = folio_size(r->folio);
			part_sz = min_t(u64, sz - off, folio_sz);
			memcpy(r->buf + off, r->addr, part_sz);
			off += part_sz;
		}

		return r->buf;
	}

	/* if data fits in a single folio, just return direct pointer */
	return r->addr + (file_off - r->folio_off);
#endif
}

void freader_cleanup(struct freader *r)
{
#ifdef __SAFE_C__
	bool has_buf;

	__unsafe { has_buf = (r->buf != NULL); }
	if (!has_buf)
		return; /* non-file-backed mode */
#else
	if (!r->buf)
		return; /* non-file-backed mode */
#endif

	freader_put_folio(r);
}

/*
 * Parse build id from the note segment. This logic can be shared between
 * 32-bit and 64-bit system, because Elf32_Nhdr and Elf64_Nhdr are
 * identical.
 */
static int parse_build_id(struct freader *r, unsigned char *build_id, __u32 *size,
			  loff_t note_off, Elf32_Word note_size)
{
	const char note_name[] = "GNU";
	const size_t note_name_sz = sizeof(note_name);
	u32 build_id_off, new_off, note_end, name_sz, desc_sz;
#ifdef __SAFE_C__
	const Elf32_Nhdr *__single nhdr;
	const void *__single data;
	unsigned char *__bidi_indexable bid;

	__unsafe {
		bid = __unsafe_forge_bidi_indexable(unsigned char *, build_id,
						    BUILD_ID_SIZE_MAX);
	}
#else
	const Elf32_Nhdr *nhdr;
	const char *data;
	unsigned char *bid = build_id;
#endif

	if (check_add_overflow(note_off, note_size, &note_end))
		return -EINVAL;

	while (note_end - note_off > sizeof(Elf32_Nhdr) + note_name_sz) {
		bool name_match;
#ifdef __SAFE_C__
		const void *__single raw;

		raw = freader_fetch(r, note_off, sizeof(Elf32_Nhdr) + note_name_sz);
		if (!raw)
			return r->err;
		__unsafe {
			nhdr = __unsafe_forge_single(const Elf32_Nhdr *, raw);
		}
#else
		nhdr = freader_fetch(r, note_off, sizeof(Elf32_Nhdr) + note_name_sz);
		if (!nhdr)
			return r->err;
#endif

		name_sz = READ_ONCE(nhdr->n_namesz);
		desc_sz = READ_ONCE(nhdr->n_descsz);

		new_off = note_off + sizeof(Elf32_Nhdr);
		if (check_add_overflow(new_off, ALIGN(name_sz, 4), &new_off) ||
		    check_add_overflow(new_off, ALIGN(desc_sz, 4), &new_off) ||
		    new_off > note_end)
			break;

#ifdef __SAFE_C__
		{
			const u8 *__bidi_indexable nbuf;

			__unsafe {
				nbuf = __unsafe_forge_bidi_indexable(
					const u8 *, nhdr,
					sizeof(Elf32_Nhdr) + note_name_sz);
			}
			name_match = memcmp(nbuf + sizeof(Elf32_Nhdr),
					    note_name, note_name_sz) == 0;
		}
#else
		name_match = memcmp(nhdr + 1, note_name, note_name_sz) == 0;
#endif

		if (nhdr->n_type == BUILD_ID &&
		    name_sz == note_name_sz &&
		    name_match &&
		    desc_sz > 0 && desc_sz <= BUILD_ID_SIZE_MAX) {
			build_id_off = note_off + sizeof(Elf32_Nhdr) + ALIGN(note_name_sz, 4);

			/* freader_fetch() will invalidate nhdr pointer */
			data = freader_fetch(r, build_id_off, desc_sz);
			if (!data)
				return r->err;

#ifdef __SAFE_C__
			{
				const u8 *__bidi_indexable dbuf;

				__unsafe {
					dbuf = __unsafe_forge_bidi_indexable(
						const u8 *, data, desc_sz);
				}
				memcpy(bid, dbuf, desc_sz);
			}
#else
			memcpy(bid, data, desc_sz);
#endif
			memset(bid + desc_sz, 0, BUILD_ID_SIZE_MAX - desc_sz);
			if (size)
				*size = desc_sz;
			return 0;
		}

		note_off = new_off;
	}

	return -EINVAL;
}

/* Parse build ID from 32-bit ELF */
static int get_build_id_32(struct freader *r, unsigned char *build_id, __u32 *size)
{
	const Elf32_Ehdr *__single ehdr;
	const Elf32_Phdr *__single phdr;
	__u32 phnum, phoff, i;

#ifdef __SAFE_C__
	{
		const void *__single raw;

		raw = freader_fetch(r, 0, sizeof(Elf32_Ehdr));
		if (!raw)
			return r->err;
		__unsafe {
			ehdr = __unsafe_forge_single(const Elf32_Ehdr *, raw);
		}
	}
#else
	ehdr = freader_fetch(r, 0, sizeof(Elf32_Ehdr));
	if (!ehdr)
		return r->err;
#endif

	/* subsequent freader_fetch() calls invalidate pointers, so remember locally */
	phnum = READ_ONCE(ehdr->e_phnum);
	phoff = READ_ONCE(ehdr->e_phoff);

	/* set upper bound on amount of segments (phdrs) we iterate */
	if (phnum > MAX_PHDR_CNT)
		phnum = MAX_PHDR_CNT;

	/* check that phoff is not large enough to cause an overflow */
	if (phoff + phnum * sizeof(Elf32_Phdr) < phoff)
		return -EINVAL;

	for (i = 0; i < phnum; ++i) {
#ifdef __SAFE_C__
		const void *__single raw;

		raw = freader_fetch(r, phoff + i * sizeof(Elf32_Phdr), sizeof(Elf32_Phdr));
		if (!raw)
			return r->err;
		__unsafe {
			phdr = __unsafe_forge_single(const Elf32_Phdr *, raw);
		}
#else
		phdr = freader_fetch(r, phoff + i * sizeof(Elf32_Phdr), sizeof(Elf32_Phdr));
		if (!phdr)
			return r->err;
#endif

		if (phdr->p_type == PT_NOTE &&
		    !parse_build_id(r, build_id, size, READ_ONCE(phdr->p_offset),
				    READ_ONCE(phdr->p_filesz)))
			return 0;
	}
	return -EINVAL;
}

/* Parse build ID from 64-bit ELF */
static int get_build_id_64(struct freader *r, unsigned char *build_id, __u32 *size)
{
	const Elf64_Ehdr *__single ehdr;
	const Elf64_Phdr *__single phdr;
	__u32 phnum, i;
	__u64 phoff;

#ifdef __SAFE_C__
	{
		const void *__single raw;

		raw = freader_fetch(r, 0, sizeof(Elf64_Ehdr));
		if (!raw)
			return r->err;
		__unsafe {
			ehdr = __unsafe_forge_single(const Elf64_Ehdr *, raw);
		}
	}
#else
	ehdr = freader_fetch(r, 0, sizeof(Elf64_Ehdr));
	if (!ehdr)
		return r->err;
#endif

	/* subsequent freader_fetch() calls invalidate pointers, so remember locally */
	phnum = READ_ONCE(ehdr->e_phnum);
	phoff = READ_ONCE(ehdr->e_phoff);

	/* set upper bound on amount of segments (phdrs) we iterate */
	if (phnum > MAX_PHDR_CNT)
		phnum = MAX_PHDR_CNT;

	/* check that phoff is not large enough to cause an overflow */
	if (phoff + phnum * sizeof(Elf64_Phdr) < phoff)
		return -EINVAL;

	for (i = 0; i < phnum; ++i) {
#ifdef __SAFE_C__
		const void *__single raw;

		raw = freader_fetch(r, phoff + i * sizeof(Elf64_Phdr), sizeof(Elf64_Phdr));
		if (!raw)
			return r->err;
		__unsafe {
			phdr = __unsafe_forge_single(const Elf64_Phdr *, raw);
		}
#else
		phdr = freader_fetch(r, phoff + i * sizeof(Elf64_Phdr), sizeof(Elf64_Phdr));
		if (!phdr)
			return r->err;
#endif

		if (phdr->p_type == PT_NOTE &&
		    !parse_build_id(r, build_id, size, READ_ONCE(phdr->p_offset),
				    READ_ONCE(phdr->p_filesz)))
			return 0;
	}

	return -EINVAL;
}

/* enough for Elf64_Ehdr, Elf64_Phdr, and all the smaller requests */
#define MAX_FREADER_BUF_SZ 64

static int __build_id_parse(struct file *file, unsigned char *build_id,
			    __u32 *size, bool may_fault)
{
	const Elf32_Ehdr *__single ehdr;
	struct freader r;
	char buf[MAX_FREADER_BUF_SZ];
	int ret;

	freader_init_from_file(&r, buf, sizeof(buf), file, may_fault);

	/* fetch first 18 bytes of ELF header for checks */
#ifdef __SAFE_C__
	{
		const void *__single raw;

		raw = freader_fetch(&r, 0, offsetofend(Elf32_Ehdr, e_type));
		if (!raw) {
			ret = r.err;
			goto out;
		}
		__unsafe {
			ehdr = __unsafe_forge_single(const Elf32_Ehdr *, raw);
		}
	}
#else
	ehdr = freader_fetch(&r, 0, offsetofend(Elf32_Ehdr, e_type));
	if (!ehdr) {
		ret = r.err;
		goto out;
	}
#endif

	ret = -EINVAL;

	/* compare magic x7f "ELF" */
	if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0)
		goto out;

	/* only support executable file and shared object file */
	if (ehdr->e_type != ET_EXEC && ehdr->e_type != ET_DYN)
		goto out;

	if (ehdr->e_ident[EI_CLASS] == ELFCLASS32)
		ret = get_build_id_32(&r, build_id, size);
	else if (ehdr->e_ident[EI_CLASS] == ELFCLASS64)
		ret = get_build_id_64(&r, build_id, size);
out:
	freader_cleanup(&r);
	return ret;
}

/**
 * build_id_parse_nofault() - Parse build ID of ELF file mapped to vma
 * @vma:      vma object
 * @build_id: buffer to store build id, at least BUILD_ID_SIZE long
 * @size:     returns actual build id size in case of success
 *
 * Assumes no page fault can be taken, so if relevant portions of ELF file are
 * not already paged in, fetching of build ID fails.
 *
 * Return: 0 on success; negative error, otherwise
 */
int build_id_parse_nofault(struct vm_area_struct *vma, unsigned char *build_id, __u32 *size)
{
	if (!vma->vm_file)
		return -EINVAL;

	return __build_id_parse(vma->vm_file, build_id, size, false /* !may_fault */);
}

/**
 * build_id_parse() - Parse build ID of ELF file mapped to VMA
 * @vma:      vma object
 * @build_id: buffer to store build id, at least BUILD_ID_SIZE long
 * @size:     returns actual build id size in case of success
 *
 * Assumes faultable context and can cause page faults to bring in file data
 * into page cache.
 *
 * Return: 0 on success; negative error, otherwise
 */
int build_id_parse(struct vm_area_struct *vma, unsigned char *build_id, __u32 *size)
{
	if (!vma->vm_file)
		return -EINVAL;

	return __build_id_parse(vma->vm_file, build_id, size, true /* may_fault */);
}

/**
 * build_id_parse_file() - Parse build ID of ELF file
 * @file:      file object
 * @build_id: buffer to store build id, at least BUILD_ID_SIZE long
 * @size:     returns actual build id size in case of success
 *
 * Assumes faultable context and can cause page faults to bring in file data
 * into page cache.
 *
 * Return: 0 on success; negative error, otherwise
 */
int build_id_parse_file(struct file *file, unsigned char *build_id, __u32 *size)
{
	return __build_id_parse(file, build_id, size, true /* may_fault */);
}

/**
 * build_id_parse_buf - Get build ID from a buffer
 * @buf:      ELF note section(s) to parse
 * @buf_size: Size of @buf in bytes
 * @build_id: Build ID parsed from @buf, at least BUILD_ID_SIZE_MAX long
 *
 * Return: 0 on success, -EINVAL otherwise
 */
int build_id_parse_buf(const void *buf, unsigned char *build_id, u32 buf_size)
{
	struct freader r;
	int err;

	__unsafe {
		freader_init_from_mem(&r, __unsafe_forge_null_terminated(const char *, buf),
				      buf_size);
	}

	err = parse_build_id(&r, build_id, NULL, 0, buf_size);

	freader_cleanup(&r);
	return err;
}

#if IS_ENABLED(CONFIG_STACKTRACE_BUILD_ID) || IS_ENABLED(CONFIG_VMCORE_INFO)
unsigned char vmlinux_build_id[BUILD_ID_SIZE_MAX] __ro_after_init;

/**
 * init_vmlinux_build_id - Compute and stash the running kernel's build ID
 */
void __init init_vmlinux_build_id(void)
{
	extern const void __start_notes;
	extern const void __stop_notes;
	unsigned int size = &__stop_notes - &__start_notes;

	build_id_parse_buf(&__start_notes, vmlinux_build_id, size);
}
#endif
