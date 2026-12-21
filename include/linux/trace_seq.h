/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_TRACE_SEQ_H
#define _LINUX_TRACE_SEQ_H

#include <linux/seq_buf.h>

#include <asm/page.h>

/*
 * Trace sequences are used to allow a function to call several other functions
 * to create a string of data to use.
 *
 * Have the trace seq to be 8K which is typically PAGE_SIZE * 2 on
 * most architectures. The TRACE_SEQ_BUFFER_SIZE (which is
 * TRACE_SEQ_SIZE minus the other fields of trace_seq), is the
 * max size the output of a trace event may be.
 */

#define TRACE_SEQ_SIZE		8192
#define TRACE_SEQ_BUFFER_SIZE	(TRACE_SEQ_SIZE - \
	(sizeof(struct seq_buf) + sizeof(size_t) + sizeof(int)))

struct trace_seq {
	struct seq_buf		seq;
	size_t			readpos;
	int			full;
	char                    buffer[TRACE_SEQ_BUFFER_SIZE];
};

#ifdef __SAFE_C__
__unsafe static __always_inline void
__safec_seq_buf_init(struct seq_buf *s, char *__counted_by(size) buf, unsigned int size)
{
	seq_buf_init(s, buf, size);
}

__unsafe static __always_inline unsigned int
__safec_seq_buf_used(struct seq_buf *s)
{
	return seq_buf_used(s);
}

__unsafe static __always_inline bool
__safec_seq_buf_has_overflowed(struct seq_buf *s)
{
	return seq_buf_has_overflowed(s);
}

__unsafe static __always_inline int
__safec_seq_buf_pop(struct seq_buf *s)
{
	return seq_buf_pop(s);
}
#endif

static inline void
trace_seq_init(struct trace_seq *s)
{
#ifdef __SAFE_C__
	__safec_seq_buf_init(&s->seq, s->buffer, TRACE_SEQ_BUFFER_SIZE);
#else
	seq_buf_init(&s->seq, s->buffer, TRACE_SEQ_BUFFER_SIZE);
#endif
	s->full = 0;
	s->readpos = 0;
}

/**
 * trace_seq_used - amount of actual data written to buffer
 * @s: trace sequence descriptor
 *
 * Returns the amount of data written to the buffer.
 *
 * IMPORTANT!
 *
 * Use this instead of @s->seq.len if you need to pass the amount
 * of data from the buffer to another buffer (userspace, or what not).
 * The @s->seq.len on overflow is bigger than the buffer size and
 * using it can cause access to undefined memory.
 */
static inline int trace_seq_used(struct trace_seq *s)
{
#ifdef __SAFE_C__
	return __safec_seq_buf_used(&s->seq);
#else
	return seq_buf_used(&s->seq);
#endif
}

/**
 * trace_seq_buffer_ptr - return pointer to next location in buffer
 * @s: trace sequence descriptor
 *
 * Returns the pointer to the buffer where the next write to
 * the buffer will happen. This is useful to save the location
 * that is about to be written to and then return the result
 * of that write.
 */
__unsafe static inline char *
trace_seq_buffer_ptr(struct trace_seq *s)
{
#ifdef __SAFE_C__
	return __unsafe_forge_single(char *,
				     (unsigned long)s->buffer +
				     seq_buf_used(&s->seq));
#else
	return s->buffer + seq_buf_used(&s->seq);
#endif
}

/**
 * trace_seq_has_overflowed - return true if the trace_seq took too much
 * @s: trace sequence descriptor
 *
 * Returns true if too much data was added to the trace_seq and it is
 * now full and will not take anymore.
 */
static inline bool trace_seq_has_overflowed(struct trace_seq *s)
{
#ifdef __SAFE_C__
	return s->full || __safec_seq_buf_has_overflowed(&s->seq);
#else
	return s->full || seq_buf_has_overflowed(&s->seq);
#endif
}

/**
 * trace_seq_pop - pop off the last written character
 * @s: trace sequence descriptor
 *
 * Removes the last written character to the trace_seq @s.
 *
 * Returns the last character, or -1 if the underlying seq_buf is empty or
 * has overflowed. Note that only that buffer is consulted: a @s marked
 * full by a write that did not fit, which trace_seq_has_overflowed()
 * reports as overflowed, still pops the last character written.
 */
static inline int trace_seq_pop(struct trace_seq *s)
{
#ifdef __SAFE_C__
	return __safec_seq_buf_pop(&s->seq);
#else
	return seq_buf_pop(&s->seq);
#endif
}

/*
 * Currently only defined when tracing is enabled.
 */
#ifdef CONFIG_TRACING
extern __printf(2, 3)
void trace_seq_printf(struct trace_seq *s, const char *fmt, ...);
extern __printf(2, 0)
void trace_seq_vprintf(struct trace_seq *s, const char *fmt, va_list args);
extern __printf(2, 0)
void trace_seq_bprintf(struct trace_seq *s, const char *fmt, const u32 *binary);
extern int trace_print_seq(struct seq_file *m, struct trace_seq *s);
extern int trace_seq_to_user(struct trace_seq *s, char __user *ubuf,
			     int cnt);
extern void trace_seq_puts(struct trace_seq *s, const char *str);
extern void trace_seq_putc(struct trace_seq *s, unsigned char c);
extern void trace_seq_putmem(struct trace_seq *s, const void *mem, unsigned int len);
extern void trace_seq_putmem_hex(struct trace_seq *s, const void *mem,
				unsigned int len);
extern int trace_seq_path(struct trace_seq *s, const struct path *path);

extern void trace_seq_bitmask(struct trace_seq *s, const unsigned long *maskp,
			      int nmaskbits);

extern void trace_seq_bitmask_list(struct trace_seq *s,
				   const unsigned long *maskp,
				   int nmaskbits);

extern int trace_seq_hex_dump(struct trace_seq *s, const char *prefix_str,
			      int prefix_type, int rowsize, int groupsize,
			      const void *buf, size_t len, bool ascii);
char *__safec_nullable trace_seq_acquire(struct trace_seq *s, unsigned int len);

#else /* CONFIG_TRACING */
static inline __printf(2, 3)
void trace_seq_printf(struct trace_seq *s, const char *fmt, ...)
{
}
static inline __printf(2, 0)
void trace_seq_bprintf(struct trace_seq *s, const char *fmt, const u32 *binary)
{
}

static inline void
trace_seq_bitmask(struct trace_seq *s, const unsigned long *maskp,
		  int nmaskbits)
{
}

static inline void
trace_seq_bitmask_list(struct trace_seq *s, const unsigned long *maskp,
		       int nmaskbits)
{
}

static inline int trace_print_seq(struct seq_file *m, struct trace_seq *s)
{
	return 0;
}
static inline int trace_seq_to_user(struct trace_seq *s, char __user *ubuf,
				    int cnt)
{
	return 0;
}
static inline void trace_seq_puts(struct trace_seq *s, const char *str)
{
}
static inline void trace_seq_putc(struct trace_seq *s, unsigned char c)
{
}
static inline void
trace_seq_putmem(struct trace_seq *s, const void *mem, unsigned int len)
{
}
static inline void trace_seq_putmem_hex(struct trace_seq *s, const void *mem,
				       unsigned int len)
{
}
static inline int trace_seq_path(struct trace_seq *s, const struct path *path)
{
	return 0;
}
static inline char *__safec_nullable trace_seq_acquire(struct trace_seq *s, unsigned int len)
{
	return NULL;
}
#endif /* CONFIG_TRACING */

#endif /* _LINUX_TRACE_SEQ_H */
