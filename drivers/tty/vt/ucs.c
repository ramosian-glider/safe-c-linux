// SPDX-License-Identifier: GPL-2.0
/*
 * ucs.c - Universal Character Set processing
 */

#include <linux/array_size.h>
#include <linux/build_bug.h>
#include <linux/bsearch.h>
#include <linux/consolemap.h>
#include <linux/math.h>

struct ucs_width16 {
	u16 first;
	u16 last;
};

struct ucs_width32 {
	u32 first;
	u32 last;
};

/*
 * Width table encoding (consumed by ucs_width_table.h):
 *
 * Zero- and double-width ranges are merged into one sorted-by-`first` table
 * per region (BMP / non-BMP). The BMP table stores plain (first, last)
 * pairs; per-entry width lives in a packed bitmap *hosted by the non-BMP
 * table*.
 *
 * That hosting is the whole point of the encoding. Non-BMP code points use
 * only 20 bits, so each u32 has 12 spare high bits sitting around doing
 * nothing — we'd rather use them than spend a separate parallel array for
 * width and BMP-bitmap bits. So we move the cp value up by UCS_CP_SHIFT
 * and stash metadata in the now-free low bits of `last`:
 *   - bit UCS_NONBMP_W2_FLAG_BIT: this entry's own width (0=zero, 1=double),
 *   - bits 0..UCS_NONBMP_BMP_BITS-1: a chunk of the BMP double-width
 *     bitmap. Bit `j` of the chunk in non-BMP entry `c` is set iff BMP
 *     entry (c * UCS_NONBMP_BMP_BITS + j) is double-width. The first
 *     ceil(N_BMP / UCS_NONBMP_BMP_BITS) non-BMP entries carry the bitmap;
 *     the rest leave these bits zero.
 *
 * Because the metadata bits sit strictly below the lowest cp-scale bit,
 * the bsearch comparator does plain u32 comparison on the shifted key and
 * stored values without masking — ordering between distinct code points is
 * undisturbed.
 */
#define UCS_CP_SHIFT           12
#define UCS_NONBMP_W2_FLAG_BIT 11
#define UCS_NONBMP_W2_FLAG     (1u << UCS_NONBMP_W2_FLAG_BIT)

#define BMP_0WIDTH(first, last)   first, last
#define BMP_2WIDTH(first, last)   first, last
#define RANGE_0WIDTH(first, last) \
	(u32)(first) << UCS_CP_SHIFT,  (u32)(last) << UCS_CP_SHIFT
#define RANGE_2WIDTH(first, last) \
	(u32)(first) << UCS_CP_SHIFT, ((u32)(last) << UCS_CP_SHIFT) | UCS_NONBMP_W2_FLAG
#define BMP_2W_BITS(b)            (b)

#include "ucs_width_table.h"

static_assert(UCS_NONBMP_BMP_BITS <= UCS_NONBMP_W2_FLAG_BIT,
	      "BMP bitmap chunk would overlap the per-entry width flag");
static_assert(UCS_NONBMP_W2_FLAG_BIT < UCS_CP_SHIFT,
	      "Metadata bits collide with the shifted cp value");
static_assert(DIV_ROUND_UP(ARRAY_SIZE(ucs_bmp_ranges), UCS_NONBMP_BMP_BITS)
	      <= ARRAY_SIZE(ucs_nonbmp_ranges),
	      "Not enough non-BMP entries to host the BMP width bitmap");

#define UCS_IS_BMP(cp)	((cp) <= 0xffff)

#ifdef __SAFE_C__
__unsafe static __always_inline u16 ucs_read_u16(const void *key)
{
	return *(const u16 *)key;
}

__unsafe static __always_inline u32 ucs_read_u32(const void *key)
{
	return *(const u32 *)key;
}

__unsafe static __always_inline const struct ucs_width16 *__single __safec_nullable
ucs_as_width16(const void *__safec_nullable p)
{
	return p;
}

__unsafe static __always_inline const struct ucs_width32 *__single __safec_nullable
ucs_as_width32(const void *__safec_nullable p)
{
	return p;
}

__unsafe static __always_inline const struct ucs_width16 *__single
ucs_elem_width16(const void *p)
{
	return p;
}

__unsafe static __always_inline const struct ucs_width32 *__single
ucs_elem_width32(const void *p)
{
	return p;
}
#endif

static int width16_cmp(const void *key, const void *element)
{
#ifdef __SAFE_C__
	u16 cp = ucs_read_u16(key);
	const struct ucs_width16 *__single entry = ucs_elem_width16(element);
#else
	u16 cp = *(u16 *)key;
	const struct ucs_width16 *entry = element;
#endif

	if (cp < entry->first)
		return -1;
	if (cp > entry->last)
		return 1;
	return 0;
}

static int width32_cmp(const void *key, const void *element)
{
#ifdef __SAFE_C__
	u32 k = ucs_read_u32(key);
	const struct ucs_width32 *__single entry = ucs_elem_width32(element);
#else
	u32 k = *(u32 *)key;
	const struct ucs_width32 *entry = element;
#endif

	if (k < entry->first)
		return -1;
	if (k > entry->last)
		return 1;
	return 0;
}

/**
 * ucs_get_width() - Get the display width of a Unicode code point.
 * @cp: Unicode code point (UCS-4)
 *
 * Return: 2 for double-width (East Asian Wide/Fullwidth, emoji, ...),
 *         0 for zero-width (combining marks, format characters, ...),
 *         1 for everything else (the common case).
 */
unsigned int ucs_get_width(u32 cp)
{
	const struct ucs_width32 *__single __safec_nullable e32;
	unsigned int idx;
	u32 k;

	if (UCS_IS_BMP(cp)) {
		const struct ucs_width16 *__single __safec_nullable e16;
		u16 bmp = cp;

		if (bmp < ucs_bmp_ranges[0].first ||
		    bmp > ucs_bmp_ranges[ARRAY_SIZE(ucs_bmp_ranges) - 1].last)
			return 1;

#ifdef __SAFE_C__
		e16 = ucs_as_width16(__inline_bsearch(&bmp, ucs_bmp_ranges,
						      ARRAY_SIZE(ucs_bmp_ranges),
						      sizeof(*ucs_bmp_ranges),
						      width16_cmp));
#else
		e16 = __inline_bsearch(&bmp, ucs_bmp_ranges,
				       ARRAY_SIZE(ucs_bmp_ranges),
				       sizeof(*ucs_bmp_ranges), width16_cmp);
#endif
		if (!e16)
			return 1;

		__unsafe { idx = e16 - ucs_bmp_ranges; }
		return (ucs_nonbmp_ranges[idx / UCS_NONBMP_BMP_BITS].last
			>> (idx % UCS_NONBMP_BMP_BITS)) & 1 ? 2 : 0;
	}

	k = cp << UCS_CP_SHIFT;
	if (k < ucs_nonbmp_ranges[0].first ||
	    k > ucs_nonbmp_ranges[ARRAY_SIZE(ucs_nonbmp_ranges) - 1].last)
		return 1;

#ifdef __SAFE_C__
	e32 = ucs_as_width32(__inline_bsearch(&k, ucs_nonbmp_ranges,
					      ARRAY_SIZE(ucs_nonbmp_ranges),
					      sizeof(*ucs_nonbmp_ranges),
					      width32_cmp));
#else
	e32 = __inline_bsearch(&k, ucs_nonbmp_ranges,
			       ARRAY_SIZE(ucs_nonbmp_ranges),
			       sizeof(*ucs_nonbmp_ranges), width32_cmp);
#endif
	if (!e32)
		return 1;
	return (e32->last & UCS_NONBMP_W2_FLAG) ? 2 : 0;
}

/*
 * Structure for base with combining mark pairs and resulting recompositions.
 * Using u16 to save space since all values are within BMP range.
 */
struct ucs_recomposition {
	u16 base;	/* base character */
	u16 mark;	/* combining mark */
	u16 recomposed;	/* corresponding recomposed character */
};

#include "ucs_recompose_table.h"

struct compare_key {
	u16 base;
	u16 mark;
};

#ifdef __SAFE_C__
__unsafe static __always_inline const struct compare_key *__single
ucs_elem_compare_key(const void *p)
{
	return p;
}

__unsafe static __always_inline const struct ucs_recomposition *__single
ucs_elem_recomp(const void *p)
{
	return p;
}

__unsafe static __always_inline const struct ucs_recomposition *__single __safec_nullable
ucs_as_recomp(const void *__safec_nullable p)
{
	return p;
}
#endif

static int recomposition_cmp(const void *key, const void *element)
{
#ifdef __SAFE_C__
	const struct compare_key *__single search_key = ucs_elem_compare_key(key);
	const struct ucs_recomposition *__single entry = ucs_elem_recomp(element);
#else
	const struct compare_key *search_key = key;
	const struct ucs_recomposition *entry = element;
#endif

	/* Compare base character first */
	if (search_key->base < entry->base)
		return -1;
	if (search_key->base > entry->base)
		return 1;

	/* Base characters match, now compare combining character */
	if (search_key->mark < entry->mark)
		return -1;
	if (search_key->mark > entry->mark)
		return 1;

	/* Both match */
	return 0;
}

/**
 * ucs_recompose() - Attempt to recompose two Unicode characters into a single character.
 * @base: Base Unicode code point (UCS-4)
 * @mark: Combining mark Unicode code point (UCS-4)
 *
 * Return: Recomposed Unicode code point, or 0 if no recomposition is possible
 */
u32 ucs_recompose(u32 base, u32 mark)
{
	/* Check if characters are within the range of our table */
	if (base < UCS_RECOMPOSE_MIN_BASE || base > UCS_RECOMPOSE_MAX_BASE ||
	    mark < UCS_RECOMPOSE_MIN_MARK || mark > UCS_RECOMPOSE_MAX_MARK)
		return 0;

	struct compare_key key = { base, mark };
#ifdef __SAFE_C__
	const struct ucs_recomposition *__single __safec_nullable result;

	result = ucs_as_recomp(__inline_bsearch(&key, ucs_recomposition_table,
						ARRAY_SIZE(ucs_recomposition_table),
						sizeof(*ucs_recomposition_table),
						recomposition_cmp));
#else
	struct ucs_recomposition *result =
		__inline_bsearch(&key, ucs_recomposition_table,
				 ARRAY_SIZE(ucs_recomposition_table),
				 sizeof(*ucs_recomposition_table),
				 recomposition_cmp);
#endif

	return result ? result->recomposed : 0;
}

/*
 * The fallback table structures implement a 2-level lookup.
 */

struct ucs_page_desc {
	u8 page;	/* Page index (high byte of code points) */
	u8 count;	/* Number of entries in this page */
	u16 start;	/* Start index in entries array */
};

struct ucs_page_entry {
	u8 offset;	/* Offset within page (0-255) */
	u8 fallback;	/* Fallback character or range start marker */
};

#include "ucs_fallback_table.h"

#ifdef __SAFE_C__
__unsafe static __always_inline u8 ucs_read_u8(const void *key)
{
	return *(const u8 *)key;
}

__unsafe static __always_inline const struct ucs_page_desc *__single
ucs_elem_page_desc(const void *p)
{
	return p;
}

__unsafe static __always_inline const struct ucs_page_desc *__single __safec_nullable
ucs_as_page_desc(const void *__safec_nullable p)
{
	return p;
}

__unsafe static __always_inline const struct ucs_page_entry *__bidi_indexable
ucs_elem_page_entry(const void *p)
{
	return __unsafe_forge_bidi_indexable(const struct ucs_page_entry *, p,
					     2 * sizeof(struct ucs_page_entry));
}

__unsafe static __always_inline const struct ucs_page_entry *__bidi_indexable __safec_nullable
ucs_as_page_entry(const void *__safec_nullable p)
{
	if (!p)
		return NULL;
	return __unsafe_forge_bidi_indexable(const struct ucs_page_entry *, p,
					     2 * sizeof(struct ucs_page_entry));
}
#endif

static int ucs_page_desc_cmp(const void *key, const void *element)
{
#ifdef __SAFE_C__
	u8 page = ucs_read_u8(key);
	const struct ucs_page_desc *__single entry = ucs_elem_page_desc(element);
#else
	u8 page = *(u8 *)key;
	const struct ucs_page_desc *entry = element;
#endif

	if (page < entry->page)
		return -1;
	if (page > entry->page)
		return 1;
	return 0;
}

static int ucs_page_entry_cmp(const void *key, const void *element)
{
#ifdef __SAFE_C__
	u8 offset = ucs_read_u8(key);
	const struct ucs_page_entry *__bidi_indexable entry =
		ucs_elem_page_entry(element);
#else
	u8 offset = *(u8 *)key;
	const struct ucs_page_entry *entry = element;
#endif

	if (offset < entry->offset)
		return -1;
	if (entry->fallback == UCS_PAGE_ENTRY_RANGE_MARKER) {
		if (offset > entry[1].offset)
			return 1;
	} else {
		if (offset > entry->offset)
			return 1;
	}
	return 0;
}

/**
 * ucs_get_fallback() - Get a substitution for the provided Unicode character
 * @cp: Unicode code point (UCS-4)
 *
 * Get a simpler fallback character for the provided Unicode character.
 * This is used for terminal display when corresponding glyph is unavailable.
 * The substitution may not be as good as the actual glyph for the original
 * character but still way more helpful than a squared question mark.
 *
 * Return: Fallback Unicode code point, or 0 if none is available
 */
u32 ucs_get_fallback(u32 cp)
{
#ifdef __SAFE_C__
	const struct ucs_page_desc *__single __safec_nullable page;
	const struct ucs_page_entry *__bidi_indexable __safec_nullable entry;
#else
	const struct ucs_page_desc *page;
	const struct ucs_page_entry *entry;
#endif
	u8 page_idx = cp >> 8, offset = cp;

	if (!UCS_IS_BMP(cp))
		return 0;

	/*
	 * Full-width to ASCII mapping (covering all printable ASCII 33-126)
	 * 0xFF01 (！) to 0xFF5E (～) -> ASCII 33 (!) to 126 (~)
	 * We process them programmatically to reduce the table size.
	 */
	if (cp >= 0xFF01 && cp <= 0xFF5E)
		return cp - 0xFF01 + 33;

#ifdef __SAFE_C__
	page = ucs_as_page_desc(__inline_bsearch(&page_idx, ucs_fallback_pages,
						 ARRAY_SIZE(ucs_fallback_pages),
						 sizeof(*ucs_fallback_pages),
						 ucs_page_desc_cmp));
	if (!page)
		return 0;

	entry = ucs_as_page_entry(__inline_bsearch(&offset,
						   ucs_fallback_entries + page->start,
						   page->count,
						   sizeof(*ucs_fallback_entries),
						   ucs_page_entry_cmp));
	if (!entry)
		return 0;
#else
	page = __inline_bsearch(&page_idx, ucs_fallback_pages,
				ARRAY_SIZE(ucs_fallback_pages),
				sizeof(*ucs_fallback_pages),
				ucs_page_desc_cmp);
	if (!page)
		return 0;

	entry = __inline_bsearch(&offset, ucs_fallback_entries + page->start,
				 page->count, sizeof(*ucs_fallback_entries),
				 ucs_page_entry_cmp);
	if (!entry)
		return 0;
#endif

	if (entry->fallback == UCS_PAGE_ENTRY_RANGE_MARKER)
		entry++;
	return entry->fallback;
}
