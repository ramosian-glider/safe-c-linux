/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_TTY_BUFFER_H
#define _LINUX_TTY_BUFFER_H

#include <linux/atomic.h>
#include <linux/llist.h>
#include <linux/mutex.h>
#include <linux/workqueue.h>

/*
 * When a break, frame error, or parity error happens, these codes are
 * stuffed into the flags buffer.
 */
#define TTY_NORMAL	0
#define TTY_BREAK	1
#define TTY_FRAME	2
#define TTY_PARITY	3
#define TTY_OVERRUN	4

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

struct tty_buffer {
	union {
		struct tty_buffer *next;
		struct llist_node free;
	};
	unsigned int used;
	unsigned int size;
	unsigned int commit;
	unsigned int lookahead;		/* Lazy update on recv, can become less than "read" */
	unsigned int read;
	bool flags;
	/* Data points here */
	u8 data[] __aligned(sizeof(unsigned long));
};

#ifdef __SAFE_C__
static inline u8 *__counted_by(rem)
__safec_tty_ptr(struct tty_buffer *b, unsigned int ofs, unsigned int rem)
{
	__unsafe {
		return __unsafe_forge_bidi_indexable(u8 *,
			(unsigned long)b + offsetof(struct tty_buffer, data) + ofs, rem);
	}
}

#define char_buf_ptr(b, ofs)						\
__extension__ ({							\
	struct tty_buffer *__b = (b);					\
	unsigned int __ofs = (ofs);					\
	unsigned int __rem = __ofs <= __b->size ? __b->size - __ofs : 0;\
	__safec_tty_ptr(__b, __ofs, __rem);				\
})

#define flag_buf_ptr(b, ofs)						\
__extension__ ({							\
	struct tty_buffer *__b = (b);					\
	unsigned int __ofs = (ofs);					\
	unsigned int __rem = (__ofs <= __b->size && __b->flags) ?	\
		__b->size - __ofs : 0;					\
	__safec_tty_ptr(__b, __b->size + __ofs, __rem);			\
})
#else
static inline u8 *char_buf_ptr(struct tty_buffer *b, unsigned int ofs)
{
	return b->data + ofs;
}

static inline u8 *flag_buf_ptr(struct tty_buffer *b, unsigned int ofs)
{
	return char_buf_ptr(b, ofs) + b->size;
}
#endif

struct tty_bufhead {
	struct tty_buffer *head;	/* Queue head */
	struct workqueue_struct *__safec_nullable flip_wq;
	struct work_struct work;
	struct mutex	   lock;
	atomic_t	   priority;
	struct tty_buffer sentinel;
	struct llist_head free;		/* Free queue head */
	atomic_t	   mem_used;    /* In-use buffers excluding free list */
	int		   mem_limit;
	struct tty_buffer *tail;	/* Active buffer */
};

#endif
