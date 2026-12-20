/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_SEQ_BUF_H
#define _LINUX_SEQ_BUF_H

#include <linux/bug.h>
#include <linux/minmax.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/types.h>

/*
 * Trace sequences are used to allow a function to call several other functions
 * to create a string of data to use.
 */

/**
 * struct seq_buf - seq buffer structure
 * @buffer:	pointer to the buffer
 * @size:	size of the buffer
 * @len:	the amount of data inside the buffer
 */
struct seq_buf;

#define DECLARE_SEQ_BUF(NAME, SIZE)			\
	struct seq_buf NAME = {				\
		.buffer = (char[SIZE]) { 0 },		\
		.size = SIZE,				\
	}

static inline void seq_buf_clear(struct seq_buf *s);
static inline void
seq_buf_init(struct seq_buf *s, char *buf, unsigned int size);
static inline bool
seq_buf_has_overflowed(struct seq_buf *s);
static inline void
seq_buf_set_overflow(struct seq_buf *s);
static inline void
seq_buf_init_append(struct seq_buf *s, char *buf, unsigned int size);
static inline unsigned int
seq_buf_buffer_left(struct seq_buf *s);
static inline unsigned int seq_buf_used(struct seq_buf *s);
static inline size_t __seq_buf_terminate(struct seq_buf *s);
static inline const char *seq_buf_str(struct seq_buf *s);
static inline size_t seq_buf_strlen(struct seq_buf *s);
static inline void seq_buf_terminate(struct seq_buf *s);
static inline void seq_buf_commit(struct seq_buf *s, int num);
static inline int seq_buf_pop(struct seq_buf *s);

extern __printf(2, 3)
int seq_buf_printf(struct seq_buf *s, const char *fmt, ...);
extern __printf(2, 0)
int seq_buf_vprintf(struct seq_buf *s, const char *fmt, va_list args);
extern int seq_buf_print_seq(struct seq_file *m, struct seq_buf *s);
extern int seq_buf_to_user(struct seq_buf *s, char __user *ubuf,
			   size_t start, int cnt);
extern int seq_buf_puts(struct seq_buf *s, const char *str);
extern int seq_buf_putc(struct seq_buf *s, unsigned char c);
extern int seq_buf_putmem(struct seq_buf *s, const void *mem, unsigned int len);
extern int seq_buf_putmem_hex(struct seq_buf *s, const void *mem,
			      unsigned int len);
extern int seq_buf_path(struct seq_buf *s, const struct path *path, const char *esc);
extern int seq_buf_hex_dump(struct seq_buf *s, const char *prefix_str,
			    int prefix_type, int rowsize, int groupsize,
			    const void *buf, size_t len, bool ascii);

#ifdef CONFIG_BINARY_PRINTF
__printf(2, 0)
int seq_buf_bprintf(struct seq_buf *s, const char *fmt, const u32 *binary);
#endif

void seq_buf_do_printk(struct seq_buf *s, const char *lvl);

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

struct seq_buf {
	char			*buffer;
	size_t			size;
	size_t			len;
};

static inline void seq_buf_clear(struct seq_buf *s)
{
	s->len = 0;
	if (s->size)
		s->buffer[0] = '\0';
}

static inline void
seq_buf_init(struct seq_buf *s, char *buf, unsigned int size)
{
	s->buffer = buf;
	s->size = size;
	seq_buf_clear(s);
}

static inline bool
seq_buf_has_overflowed(struct seq_buf *s)
{
	return s->len > s->size;
}

static inline void
seq_buf_set_overflow(struct seq_buf *s)
{
	if (s->len < s->size) {
#ifdef __SAFE_C__
		__unsafe {
			char *__bidi_indexable __buf =
				__unsafe_forge_bidi_indexable(char *, s->buffer,
							      s->size);
			memset(__buf + s->len, 0, s->size - s->len);
		}
#else
		memset(s->buffer + s->len, 0, s->size - s->len);
#endif
	}

	s->len = s->size + 1;
}

static inline void
seq_buf_init_append(struct seq_buf *s, char *buf, unsigned int size)
{
	s->buffer = buf;
	s->size = size;
#ifdef __SAFE_C__
	if (size) {
		__unsafe {
			const char *__bidi_indexable __buf =
				__unsafe_forge_bidi_indexable(const char *, buf,
							      size);
			s->len = strnlen(__buf, size);
		}
	} else {
		s->len = 0;
	}
#else
	s->len = strnlen(buf, size);
#endif
	if (s->len == size)
		seq_buf_set_overflow(s);
}

static inline unsigned int
seq_buf_buffer_left(struct seq_buf *s)
{
	if (seq_buf_has_overflowed(s))
		return 0;

	return s->size - s->len;
}

static inline unsigned int seq_buf_used(struct seq_buf *s)
{
	return min(s->len, s->size);
}

static inline size_t __seq_buf_terminate(struct seq_buf *s)
{
	size_t end;

	if (seq_buf_buffer_left(s))
		end = s->len;
	else
		end = s->size - 1;

#ifdef __SAFE_C__
	__unsafe {
		char *__bidi_indexable __buf =
			__unsafe_forge_bidi_indexable(char *, s->buffer,
						      s->size);
		__buf[end] = 0;
	}
#else
	s->buffer[end] = 0;
#endif

	return end;
}

static inline const char *seq_buf_str(struct seq_buf *s)
{
	if (s->size == 0)
		return "";

	__seq_buf_terminate(s);

	__unsafe {
		return __unsafe_forge_null_terminated(const char *, s->buffer);
	}
}

static inline size_t seq_buf_strlen(struct seq_buf *s)
{
	if (s->size == 0)
		return 0;

	return __seq_buf_terminate(s);
}

static inline void seq_buf_terminate(struct seq_buf *s)
{
	if (s->size == 0)
		return;

	__seq_buf_terminate(s);
}

static inline size_t seq_buf_get_buf(struct seq_buf *s,
				     char *__bidi_indexable __safec_nullable *bufp)
{
	WARN_ON(s->len > s->size + 1);

	if (s->len < s->size) {
#ifdef __SAFE_C__
		__unsafe {
			char *__bidi_indexable __buf =
				__unsafe_forge_bidi_indexable(char *, s->buffer,
							      s->size);
			*bufp = __buf + s->len;
		}
#else
		*bufp = s->buffer + s->len;
#endif
		return s->size - s->len;
	}

	*bufp = NULL;
	return 0;
}

static inline void seq_buf_commit(struct seq_buf *s, int num)
{
	if (num < 0) {
		seq_buf_set_overflow(s);
	} else {
		/* num must be negative on overflow */
		BUG_ON(s->len + num > s->size);
		s->len += num;
	}
}

static inline int seq_buf_pop(struct seq_buf *s)
{
	if (!s->len || seq_buf_has_overflowed(s))
		return -1;

	s->len--;
#ifdef __SAFE_C__
	__unsafe {
		char *__bidi_indexable __buf =
			__unsafe_forge_bidi_indexable(char *, s->buffer,
						      s->size);
		return (unsigned int)__buf[s->len];
	}
#else
	return (unsigned int)s->buffer[s->len];
#endif
}

#endif /* _LINUX_SEQ_BUF_H */
