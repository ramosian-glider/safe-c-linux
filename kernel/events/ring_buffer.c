// SPDX-License-Identifier: GPL-2.0
/*
 * Performance events ring-buffer code:
 *
 *  Copyright (C) 2008 Linutronix GmbH, Thomas Gleixner <tglx@kernel.org>
 *  Copyright (C) 2008-2011 Red Hat, Inc., Ingo Molnar
 *  Copyright (C) 2008-2011 Red Hat, Inc., Peter Zijlstra
 *  Copyright  ©  2009 Paul Mackerras, IBM Corp. <paulus@au1.ibm.com>
 */

#include <linux/perf_event.h>
#include <linux/vmalloc.h>
#include <linux/slab.h>
#include <linux/circ_buf.h>
#include <linux/poll.h>
#include <linux/nospec.h>

#include "internal.h"

#ifdef __SAFE_C__
__unsafe static __always_inline struct perf_buffer *
__safec_handle_rb(const struct perf_output_handle *handle)
{
	return handle->rb;
}

__unsafe static __always_inline struct perf_event *__safec_nullable
__safec_handle_event(const struct perf_output_handle *handle)
{
	return handle->event;
}

__unsafe static __always_inline struct perf_buffer *__safec_nullable
__safec_event_rb(const struct perf_event *event)
{
	return rcu_dereference(event->rb);
}

static __always_inline unsigned long
__safec_rb_user_data_tail(const struct perf_buffer *rb)
{
	__unsafe { return READ_ONCE(rb->user_page->data_tail); }
}

static __always_inline unsigned long
__safec_rb_user_aux_tail(const struct perf_buffer *rb)
{
	__unsafe { return READ_ONCE(rb->user_page->aux_tail); }
}

__unsafe static __always_inline void
__safec_rb_set_data_head(const struct perf_buffer *rb, unsigned long head)
{
	WRITE_ONCE(rb->user_page->data_head, head);
}

__unsafe static __always_inline void
__safec_rb_set_aux_head(const struct perf_buffer *rb, unsigned long head)
{
	WRITE_ONCE(rb->user_page->aux_head, head);
}

static __always_inline void *__safec_nullable
__safec_rb_aux_priv(const struct perf_buffer *rb)
{
	__unsafe { return rb->aux_priv; }
}

__unsafe static __always_inline void
__safec_perf_wakeup_kill(struct perf_event *event)
{
	if (*perf_event_fasync(event) && !event->pending_kill)
		event->pending_kill = POLL_IN;
}

__unsafe static __always_inline struct perf_event *
__safec_event_parent(struct perf_event *event)
{
	return event->parent ? event->parent : event;
}

__unsafe static __always_inline void
__safec_perf_aux_output_end_finish(struct perf_output_handle *handle)
{
	struct perf_buffer *rb = handle->rb;

	handle->event = NULL;
	WRITE_ONCE(rb->aux_nest, 0);
	/* can't be last */
	rb_free_aux(rb);
	ring_buffer_put(rb);
}

__unsafe static __always_inline void
__safec_kfree_rb(struct perf_buffer *rb)
{
	kfree(rb);
}

__unsafe static __always_inline void __safec_rb_preempt_enable(void)
{
	preempt_enable();
}

__unsafe static __always_inline void
__safec_handle_init(struct perf_output_handle *handle,
		    const struct perf_buffer *rb,
		    const struct perf_event *event)
{
	handle->rb = (struct perf_buffer *)rb;
	handle->event = (struct perf_event *)event;
}

static __always_inline void
__safec_rb_free_aux_priv(struct perf_buffer *rb)
{
	__unsafe {
		if (rb->free_aux)
			rb->free_aux(rb->aux_priv);
	}
}

__unsafe static __always_inline void
__safec_handle_set_addr_page(struct perf_output_handle *handle,
			     const struct perf_buffer *rb,
			     unsigned long offset)
{
	handle->addr = __unsafe_forge_single(void *,
		(unsigned long)rb->data_pages[handle->page] + offset);
}

__unsafe static __always_inline bool
__safec_is_write_backward(const struct perf_event *event)
{
	return is_write_backward(event);
}

__unsafe static __always_inline void
__safec_rb_init_user(struct perf_buffer *rb)
{
	mutex_init(&rb->aux_mutex);
	rb->mmap_user = get_current_user();
}

__unsafe static __always_inline void *
__safec_rb_aux_page_addr(const struct perf_buffer *rb, unsigned long from)
{
	perf_page_ptr_t *__unsafe_indexable pages =
		(perf_page_ptr_t *__unsafe_indexable)rb->aux_pages;

	return __unsafe_forge_single(void *,
		(unsigned long)pages[from >> PAGE_SHIFT] +
		offset_in_page(from));
}

__unsafe static __always_inline struct page *
__safec_rb_user_page(const struct perf_buffer *rb)
{
	return virt_to_page(rb->user_page);
}

__unsafe static __always_inline struct page *
__safec_rb_data_page(const struct perf_buffer *rb, unsigned long idx)
{
	return virt_to_page(rb->data_pages[idx]);
}

__unsafe static __always_inline struct page *__safec_nullable
__safec_rb_aux_page_nospec(const struct perf_buffer *rb, unsigned long pgoff)
{
	int aux_pgoff = array_index_nospec(pgoff - rb->aux_pgoff, rb->aux_nr_pages);
	perf_page_ptr_t *__unsafe_indexable pages;

	if (!rb->aux_pages)
		return NULL;
	pages = (perf_page_ptr_t *__unsafe_indexable)rb->aux_pages;
	return virt_to_page(pages[aux_pgoff]);
}

__unsafe static __always_inline void
__safec_rb_free_user_page(struct perf_buffer *rb)
{
	__free_page(virt_to_page(rb->user_page));
}

__unsafe static __always_inline void
__safec_rb_free_data_page(struct perf_buffer *rb, int i)
{
	__free_page(virt_to_page(rb->data_pages[i]));
}
#endif

static void perf_output_wakeup(struct perf_output_handle *handle)
{
#ifdef __SAFE_C__
	struct perf_event *__safec_nullable event = __safec_handle_event(handle);

	atomic_set(&__safec_handle_rb(handle)->poll, EPOLLIN | EPOLLRDNORM);
#else
	struct perf_event *event = handle->event;

	atomic_set(&handle->rb->poll, EPOLLIN | EPOLLRDNORM);
#endif

	if (!event)
		return;

	event->pending_wakeup = 1;

#ifdef __SAFE_C__
	__safec_perf_wakeup_kill(event);
#else
	if (*perf_event_fasync(event) && !event->pending_kill)
		event->pending_kill = POLL_IN;
#endif

	irq_work_queue(&event->pending_irq);
}

/*
 * We need to ensure a later event_id doesn't publish a head when a former
 * event isn't done writing. However since we need to deal with NMIs we
 * cannot fully serialize things.
 *
 * We only publish the head (and generate a wakeup) when the outer-most
 * event completes.
 */
static void perf_output_get_handle(struct perf_output_handle *handle)
{
#ifdef __SAFE_C__
	struct perf_buffer *rb = __safec_handle_rb(handle);
#else
	struct perf_buffer *rb = handle->rb;
#endif

	preempt_disable();

	/*
	 * Avoid an explicit LOAD/STORE such that architectures with memops
	 * can use them.
	 */
	(*(volatile unsigned int *)&rb->nest)++;
	handle->wakeup = local_read(&rb->wakeup);
}

static void perf_output_put_handle(struct perf_output_handle *handle)
{
#ifdef __SAFE_C__
	struct perf_buffer *rb = __safec_handle_rb(handle);
#else
	struct perf_buffer *rb = handle->rb;
#endif
	unsigned long head;
	unsigned int nest;

	/*
	 * If this isn't the outermost nesting, we don't have to update
	 * @rb->user_page->data_head.
	 */
	nest = READ_ONCE(rb->nest);
	if (nest > 1) {
		WRITE_ONCE(rb->nest, nest - 1);
		goto out;
	}

again:
	/*
	 * In order to avoid publishing a head value that goes backwards,
	 * we must ensure the load of @rb->head happens after we've
	 * incremented @rb->nest.
	 *
	 * Otherwise we can observe a @rb->head value before one published
	 * by an IRQ/NMI happening between the load and the increment.
	 */
	barrier();
	head = local_read(&rb->head);

	/*
	 * IRQ/NMI can happen here and advance @rb->head, causing our
	 * load above to be stale.
	 */

	/*
	 * Since the mmap() consumer (userspace) can run on a different CPU:
	 *
	 *   kernel				user
	 *
	 *   if (LOAD ->data_tail) {		LOAD ->data_head
	 *			(A)		smp_rmb()	(C)
	 *	STORE $data			LOAD $data
	 *	smp_wmb()	(B)		smp_mb()	(D)
	 *	STORE ->data_head		STORE ->data_tail
	 *   }
	 *
	 * Where A pairs with D, and B pairs with C.
	 *
	 * In our case (A) is a control dependency that separates the load of
	 * the ->data_tail and the stores of $data. In case ->data_tail
	 * indicates there is no room in the buffer to store $data we do not.
	 *
	 * D needs to be a full barrier since it separates the data READ
	 * from the tail WRITE.
	 *
	 * For B a WMB is sufficient since it separates two WRITEs, and for C
	 * an RMB is sufficient since it separates two READs.
	 *
	 * See perf_output_begin().
	 */
	smp_wmb(); /* B, matches C */
#ifdef __SAFE_C__
	__safec_rb_set_data_head(rb, head);
#else
	WRITE_ONCE(rb->user_page->data_head, head);
#endif

	/*
	 * We must publish the head before decrementing the nest count,
	 * otherwise an IRQ/NMI can publish a more recent head value and our
	 * write will (temporarily) publish a stale value.
	 */
	barrier();
	WRITE_ONCE(rb->nest, 0);

	/*
	 * Ensure we decrement @rb->nest before we validate the @rb->head.
	 * Otherwise we cannot be sure we caught the 'last' nested update.
	 */
	barrier();
	if (unlikely(head != local_read(&rb->head))) {
		WRITE_ONCE(rb->nest, 1);
		goto again;
	}

	if (handle->wakeup != local_read(&rb->wakeup))
		perf_output_wakeup(handle);

out:
#ifdef __SAFE_C__
	__safec_rb_preempt_enable();
#else
	preempt_enable();
#endif
}

static __always_inline bool
ring_buffer_has_space(unsigned long head, unsigned long tail,
		      unsigned long data_size, unsigned int size,
		      bool backward)
{
	if (!backward)
		return CIRC_SPACE(head, tail, data_size) >= size;
	else
		return CIRC_SPACE(tail, head, data_size) >= size;
}

static __always_inline int
__perf_output_begin(struct perf_output_handle *handle,
		    struct perf_sample_data *data,
		    struct perf_event *event, unsigned int size,
		    bool backward)
{
	struct perf_buffer *rb;
	unsigned long tail, offset, head;
	int have_lost, page_shift;
	struct {
		struct perf_event_header header;
		u64			 id;
		u64			 lost;
	} lost_event;

	rcu_read_lock();
	/*
	 * For inherited events we send all the output towards the parent.
	 */
#ifdef __SAFE_C__
	event = __safec_event_parent(event);
#else
	if (event->parent)
		event = event->parent;
#endif

#ifdef __SAFE_C__
	rb = __safec_event_rb(event);
#else
	rb = rcu_dereference(event->rb);
#endif
	if (unlikely(!rb))
		goto out;

	if (unlikely(rb->paused)) {
		if (rb->nr_pages) {
			local_inc(&rb->lost);
			atomic64_inc(&event->lost_samples);
		}
		goto out;
	}

#ifdef __SAFE_C__
	__safec_handle_init(handle, rb, event);
#else
	handle->rb    = rb;
	handle->event = event;
#endif
	handle->flags = 0;

	have_lost = local_read(&rb->lost);
	if (unlikely(have_lost)) {
		size += sizeof(lost_event);
		if (event->attr.sample_id_all)
			size += event->id_header_size;
	}

	perf_output_get_handle(handle);

	offset = local_read(&rb->head);
	do {
		head = offset;
#ifdef __SAFE_C__
		tail = __safec_rb_user_data_tail(rb);
#else
		__unsafe { tail = READ_ONCE(rb->user_page->data_tail); }
#endif
		if (!rb->overwrite) {
			if (unlikely(!ring_buffer_has_space(head, tail,
							    perf_data_size(rb),
							    size, backward)))
				goto fail;
		}

		/*
		 * The above forms a control dependency barrier separating the
		 * @tail load above from the data stores below. Since the @tail
		 * load is required to compute the branch to fail below.
		 *
		 * A, matches D; the full memory barrier userspace SHOULD issue
		 * after reading the data and before storing the new tail
		 * position.
		 *
		 * See perf_output_put_handle().
		 */

		if (!backward)
			head += size;
		else
			head -= size;
	} while (!local_try_cmpxchg(&rb->head, &offset, head));

	if (backward) {
		offset = head;
		head = (u64)(-head);
	}

	/*
	 * We rely on the implied barrier() by local_cmpxchg() to ensure
	 * none of the data stores below can be lifted up by the compiler.
	 */

	if (unlikely(head - local_read(&rb->wakeup) > rb->watermark))
		local_add(rb->watermark, &rb->wakeup);

	page_shift = PAGE_SHIFT + page_order(rb);

	handle->page = (offset >> page_shift) & (rb->nr_pages - 1);
	offset &= (1UL << page_shift) - 1;
#ifdef __SAFE_C__
	__safec_handle_set_addr_page(handle, rb, offset);
#else
	handle->addr = rb->data_pages[handle->page] + offset;
#endif
	handle->size = (1UL << page_shift) - offset;

	if (unlikely(have_lost)) {
		lost_event.id          = event->id;
		lost_event.lost        = local_xchg(&rb->lost, 0);

		/* XXX mostly redundant; @data is already fully initializes */
		perf_event_header__init(&lost_event.header, data,
					PERF_RECORD_LOST, /* misc= */ 0,
					sizeof(lost_event), event);
		perf_output_put(handle, lost_event);
		perf_event__output_id_sample(event, handle, data);
	}

	return 0;

fail:
	local_inc(&rb->lost);
	atomic64_inc(&event->lost_samples);
	perf_output_put_handle(handle);
out:
	rcu_read_unlock();

	return -ENOSPC;
}

int perf_output_begin_forward(struct perf_output_handle *handle,
			      struct perf_sample_data *data,
			      struct perf_event *event, unsigned int size)
{
	return __perf_output_begin(handle, data, event, size, false);
}

int perf_output_begin_backward(struct perf_output_handle *handle,
			       struct perf_sample_data *data,
			       struct perf_event *event, unsigned int size)
{
	return __perf_output_begin(handle, data, event, size, true);
}

int perf_output_begin(struct perf_output_handle *handle,
		      struct perf_sample_data *data,
		      struct perf_event *event, unsigned int size)
{

#ifdef __SAFE_C__
	return __perf_output_begin(handle, data, event, size,
				   unlikely(__safec_is_write_backward(event)));
#else
	return __perf_output_begin(handle, data, event, size,
				   unlikely(is_write_backward(event)));
#endif
}

unsigned int perf_output_copy(struct perf_output_handle *handle,
		      const void *buf, unsigned int len)
{
	return __output_copy(handle, buf, len);
}

unsigned int perf_output_skip(struct perf_output_handle *handle,
			      unsigned int len)
{
	return __output_skip(handle, NULL, len);
}

void perf_output_end(struct perf_output_handle *handle)
{
	perf_output_put_handle(handle);
	rcu_read_unlock();
}

static void
ring_buffer_init(struct perf_buffer *rb, long watermark, int flags)
{
	long max_size = perf_data_size(rb);

	if (watermark)
		rb->watermark = min(max_size, watermark);

	if (!rb->watermark)
		rb->watermark = max_size / 2;

	if (flags & RING_BUFFER_WRITABLE)
		rb->overwrite = 0;
	else
		rb->overwrite = 1;

	refcount_set(&rb->refcount, 1);

	INIT_LIST_HEAD(&rb->event_list);
	spin_lock_init(&rb->event_lock);

	/*
	 * perf_output_begin() only checks rb->paused, therefore
	 * rb->paused must be true if we have no pages for output.
	 */
	if (!rb->nr_pages)
		rb->paused = 1;

#ifdef __SAFE_C__
	__safec_rb_init_user(rb);
#else
	mutex_init(&rb->aux_mutex);
	rb->mmap_user = get_current_user();
#endif
	refcount_set(&rb->mmap_count, 1);
}

void perf_aux_output_flag(struct perf_output_handle *handle, u64 flags)
{
	/*
	 * OVERWRITE is determined by perf_aux_output_end() and can't
	 * be passed in directly.
	 */
	if (WARN_ON_ONCE(flags & PERF_AUX_FLAG_OVERWRITE))
		return;

	handle->aux_flags |= flags;
}
EXPORT_SYMBOL_GPL(perf_aux_output_flag);

/*
 * This is called before hardware starts writing to the AUX area to
 * obtain an output handle and make sure there's room in the buffer.
 * When the capture completes, call perf_aux_output_end() to commit
 * the recorded data to the buffer.
 *
 * The ordering is similar to that of perf_output_{begin,end}, with
 * the exception of (B), which should be taken care of by the pmu
 * driver, since ordering rules will differ depending on hardware.
 *
 * Call this from pmu::start(); see the comment in perf_aux_output_end()
 * about its use in pmu callbacks. Both can also be called from the PMI
 * handler if needed.
 */
void *perf_aux_output_begin(struct perf_output_handle *handle,
			    struct perf_event *event)
{
	struct perf_event *output_event = event;
	unsigned long aux_head, aux_tail;
	struct perf_buffer *rb;
	unsigned int nest;

#ifdef __SAFE_C__
	output_event = __safec_event_parent(event);
#else
	if (output_event->parent)
		output_event = output_event->parent;
#endif

	/*
	 * Since this will typically be open across pmu::add/pmu::del, we
	 * grab ring_buffer's refcount instead of holding rcu read lock
	 * to make sure it doesn't disappear under us.
	 */
	rb = ring_buffer_get(output_event);
	if (!rb)
		return NULL;

	if (!rb_has_aux(rb))
		goto err;

	/*
	 * If aux_mmap_count is zero, the aux buffer is in perf_mmap_close(),
	 * about to get freed, so we leave immediately.
	 *
	 * Checking rb::aux_mmap_count and rb::refcount has to be done in
	 * the same order, see perf_mmap_close. Otherwise we end up freeing
	 * aux pages in this path, which is a bug, because in_atomic().
	 */
	if (!refcount_read(&rb->aux_mmap_count))
		goto err;

	if (!refcount_inc_not_zero(&rb->aux_refcount))
		goto err;

	nest = READ_ONCE(rb->aux_nest);
	/*
	 * Nesting is not supported for AUX area, make sure nested
	 * writers are caught early
	 */
	if (WARN_ON_ONCE(nest))
		goto err_put;

	WRITE_ONCE(rb->aux_nest, nest + 1);

	aux_head = rb->aux_head;

#ifdef __SAFE_C__
	__safec_handle_init(handle, rb, event);
#else
	handle->rb = rb;
	handle->event = event;
#endif
	handle->head = aux_head;
	handle->size = 0;
	handle->aux_flags = 0;

	/*
	 * In overwrite mode, AUX data stores do not depend on aux_tail,
	 * therefore (A) control dependency barrier does not exist. The
	 * (B) <-> (C) ordering is still observed by the pmu driver.
	 */
	if (!rb->aux_overwrite) {
#ifdef __SAFE_C__
		aux_tail = __safec_rb_user_aux_tail(rb);
#else
		aux_tail = READ_ONCE(rb->user_page->aux_tail);
#endif
		handle->wakeup = rb->aux_wakeup + rb->aux_watermark;
		if (aux_head - aux_tail < perf_aux_size(rb))
			handle->size = CIRC_SPACE(aux_head, aux_tail, perf_aux_size(rb));

		/*
		 * handle->size computation depends on aux_tail load; this forms a
		 * control dependency barrier separating aux_tail load from aux data
		 * store that will be enabled on successful return
		 */
		if (!handle->size) { /* A, matches D */
#ifdef __SAFE_C__
			struct perf_event *ev = __safec_handle_event(handle);

			if (ev)
				perf_event_disable_inatomic(ev);
#else
			struct perf_event *event = handle->event;

			if (event)
				perf_event_disable_inatomic(event);
#endif
			perf_output_wakeup(handle);
			WRITE_ONCE(rb->aux_nest, 0);
			goto err_put;
		}
	}

#ifdef __SAFE_C__
	return __safec_rb_aux_priv(__safec_handle_rb(handle));
#else
	return handle->rb->aux_priv;
#endif

err_put:
	/* can't be last */
	rb_free_aux(rb);

err:
	ring_buffer_put(rb);
	handle->event = NULL;

	return NULL;
}
EXPORT_SYMBOL_GPL(perf_aux_output_begin);

static __always_inline bool rb_need_aux_wakeup(struct perf_buffer *rb)
{
	if (rb->aux_overwrite)
		return false;

	if (rb->aux_head - rb->aux_wakeup >= rb->aux_watermark) {
		rb->aux_wakeup = rounddown(rb->aux_head, rb->aux_watermark);
		return true;
	}

	return false;
}

/*
 * Commit the data written by hardware into the ring buffer by adjusting
 * aux_head and posting a PERF_RECORD_AUX into the perf buffer. It is the
 * pmu driver's responsibility to observe ordering rules of the hardware,
 * so that all the data is externally visible before this is called.
 *
 * Note: this has to be called from pmu::stop() callback, as the assumption
 * of the AUX buffer management code is that after pmu::stop(), the AUX
 * transaction must be stopped and therefore drop the AUX reference count.
 */
void perf_aux_output_end(struct perf_output_handle *handle, unsigned long size)
{
	bool wakeup = !!(handle->aux_flags & PERF_AUX_FLAG_TRUNCATED);
#ifdef __SAFE_C__
	struct perf_buffer *rb = __safec_handle_rb(handle);
#else
	struct perf_buffer *rb = handle->rb;
#endif
	unsigned long aux_head;

	/* in overwrite mode, driver provides aux_head via handle */
	if (rb->aux_overwrite) {
		handle->aux_flags |= PERF_AUX_FLAG_OVERWRITE;

		aux_head = handle->head;
		rb->aux_head = aux_head;
	} else {
		handle->aux_flags &= ~PERF_AUX_FLAG_OVERWRITE;

		aux_head = rb->aux_head;
		rb->aux_head += size;
	}

	/*
	 * Only send RECORD_AUX if we have something useful to communicate
	 *
	 * PMU_FORMAT bits identify the PMU type rather than an AUX event
	 * has occurred, so ignore them for zero-sized records.
	 *
	 * The OVERWRITE records by themselves are not considered
	 * useful, as they don't communicate any *new* information,
	 * aside from the short-lived offset, that becomes history at
	 * the next event sched-in and therefore isn't useful.
	 * The userspace that needs to copy out AUX data in overwrite
	 * mode should know to use user_page::aux_head for the actual
	 * offset. So, from now on we don't output AUX records that
	 * have *only* OVERWRITE flag set.
	 */
	if (size ||
	    (handle->aux_flags & ~(u64)(PERF_AUX_FLAG_PMU_FORMAT_TYPE_MASK |
					PERF_AUX_FLAG_OVERWRITE))) {
#ifdef __SAFE_C__
		struct perf_event *__safec_nullable ev = __safec_handle_event(handle);

		if (ev)
			perf_event_aux_event(ev, aux_head, size,
					     handle->aux_flags);
#else
		struct perf_event *event = handle->event;

		if (event)
			perf_event_aux_event(event, aux_head, size,
					     handle->aux_flags);
#endif
	}

#ifdef __SAFE_C__
	rb = __safec_handle_rb(handle);
	__safec_rb_set_aux_head(rb, rb->aux_head);
#else
	WRITE_ONCE(rb->user_page->aux_head, rb->aux_head);
#endif
	if (rb_need_aux_wakeup(rb))
		wakeup = true;

	if (wakeup) {
		if (handle->aux_flags & PERF_AUX_FLAG_TRUNCATED) {
#ifdef __SAFE_C__
			struct perf_event *__safec_nullable ev = __safec_handle_event(handle);

			if (ev)
				perf_event_disable_inatomic(ev);
#else
			struct perf_event *event = handle->event;

			if (event)
				perf_event_disable_inatomic(event);
#endif
		}
		perf_output_wakeup(handle);
	}

#ifdef __SAFE_C__
	__safec_perf_aux_output_end_finish(handle);
#else
	handle->event = NULL;

	WRITE_ONCE(rb->aux_nest, 0);
	/* can't be last */
	rb_free_aux(rb);
	ring_buffer_put(rb);
#endif
}
EXPORT_SYMBOL_GPL(perf_aux_output_end);

/*
 * Skip over a given number of bytes in the AUX buffer, due to, for example,
 * hardware's alignment constraints.
 */
int perf_aux_output_skip(struct perf_output_handle *handle, unsigned long size)
{
#ifdef __SAFE_C__
	struct perf_buffer *rb = __safec_handle_rb(handle);
#else
	struct perf_buffer *rb = handle->rb;
#endif

	if (size > handle->size)
		return -ENOSPC;

	rb->aux_head += size;

#ifdef __SAFE_C__
	__safec_rb_set_aux_head(rb, rb->aux_head);
#else
	WRITE_ONCE(rb->user_page->aux_head, rb->aux_head);
#endif
	if (rb_need_aux_wakeup(rb)) {
		perf_output_wakeup(handle);
#ifdef __SAFE_C__
		rb = __safec_handle_rb(handle);
#endif
		handle->wakeup = rb->aux_wakeup + rb->aux_watermark;
	}

	handle->head = rb->aux_head;
	handle->size -= size;

	return 0;
}
EXPORT_SYMBOL_GPL(perf_aux_output_skip);

void *__safec_nullable perf_get_aux(struct perf_output_handle *handle)
{
	/* this is only valid between perf_aux_output_begin and *_end */
#ifdef __SAFE_C__
	if (!__safec_handle_event(handle))
		return NULL;

	return __safec_rb_aux_priv(__safec_handle_rb(handle));
#else
	if (!handle->event)
		return NULL;

	return handle->rb->aux_priv;
#endif
}
EXPORT_SYMBOL_GPL(perf_get_aux);

/*
 * Copy out AUX data from an AUX handle.
 */
long perf_output_copy_aux(struct perf_output_handle *aux_handle,
			  struct perf_output_handle *handle,
			  unsigned long from, unsigned long to)
{
#ifdef __SAFE_C__
	struct perf_buffer *rb = __safec_handle_rb(aux_handle);
#else
	struct perf_buffer *rb = aux_handle->rb;
#endif
	unsigned long tocopy, remainder, len = 0;
	void *__single addr;

	from &= (rb->aux_nr_pages << PAGE_SHIFT) - 1;
	to &= (rb->aux_nr_pages << PAGE_SHIFT) - 1;

	do {
		tocopy = PAGE_SIZE - offset_in_page(from);
		if (to > from)
			tocopy = min(tocopy, to - from);
		if (!tocopy || !rb->aux_pages)
			break;

#ifdef __SAFE_C__
		addr = __safec_rb_aux_page_addr(rb, from);
#else
		addr = rb->aux_pages[from >> PAGE_SHIFT];
		addr += offset_in_page(from);
#endif

		remainder = perf_output_copy(handle, addr, tocopy);
		if (remainder)
			return -EFAULT;

		len += tocopy;
		from += tocopy;
		from &= (rb->aux_nr_pages << PAGE_SHIFT) - 1;
	} while (to != from);

	return len;
}

#define PERF_AUX_GFP	(GFP_KERNEL | __GFP_ZERO | __GFP_NOWARN | __GFP_NORETRY)

static inline unsigned long rb_page_order(struct page *page)
{
	__unsafe {
		return page_private(page);
	}
}

#ifdef __SAFE_C__
__unsafe static struct page *__safec_nullable rb_alloc_aux_page(int node, int order)
#else
static struct page *__safec_nullable rb_alloc_aux_page(int node, int order)
#endif
{
	struct page *page;

	if (order > MAX_PAGE_ORDER)
		order = MAX_PAGE_ORDER;

	do {
		page = alloc_pages_node(node, PERF_AUX_GFP, order);
	} while (!page && order--);

	if (page && order) {
		/*
		 * Communicate the allocation size to the driver:
		 * if we managed to secure a high-order allocation,
		 * set its first page's private to this order, otherwise page's
		 * private remains zero.
		 */
		split_page(page, order);
		set_page_private(page, order);
	}

	return page;
}

#ifdef __SAFE_C__
__unsafe static void rb_free_aux_page(struct perf_buffer *rb, int idx)
{
	struct page *page;
	perf_page_ptr_t *__unsafe_indexable pages;

	if (!rb->aux_pages)
		return;
	pages = (perf_page_ptr_t *__unsafe_indexable)rb->aux_pages;
	page = virt_to_page(pages[idx]);

	set_page_private(page, 0);
	__free_page(page);
}

static void __rb_free_aux(struct perf_buffer *rb)
{
	int pg;

	WARN_ON_ONCE(in_atomic());

	if (rb->aux_priv) {
#ifdef __SAFE_C__
		__safec_rb_free_aux_priv(rb);
#else
		if (rb->free_aux)
			rb->free_aux(rb->aux_priv);
#endif
		rb->free_aux = NULL;
		rb->aux_priv = NULL;
	}

	if (rb->aux_nr_pages) {
		void *__single aux_pages;

		for (pg = 0; pg < rb->aux_nr_pages; pg++)
			rb_free_aux_page(rb, pg);

#ifdef __SAFE_C__
		__unsafe { aux_pages = rb->aux_pages; }
#else
		aux_pages = rb->aux_pages;
#endif
		rb->aux_pages = NULL;
		rb->aux_nr_pages = 0;
		kfree(aux_pages);
	}
}

__unsafe int rb_alloc_aux(struct perf_buffer *rb, struct perf_event *event,
			  pgoff_t pgoff, int nr_pages, long watermark, int flags)
#else
static void rb_free_aux_page(struct perf_buffer *rb, int idx)
{
	struct page *page;

	if (!rb->aux_pages)
		return;
	page = virt_to_page(rb->aux_pages[idx]);

	set_page_private(page, 0);
	__free_page(page);
}

static void __rb_free_aux(struct perf_buffer *rb)
{
	int pg;

	/*
	 * Should never happen, the last reference should be dropped from
	 * perf_mmap_close() path, which first stops aux transactions (which
	 * in turn are the atomic holders of aux_refcount) and then does the
	 * last rb_free_aux().
	 */
	WARN_ON_ONCE(in_atomic());

	if (rb->aux_priv) {
#ifdef __SAFE_C__
		__safec_rb_free_aux_priv(rb);
#else
		if (rb->free_aux)
			rb->free_aux(rb->aux_priv);
#endif
		rb->free_aux = NULL;
		rb->aux_priv = NULL;
	}

	if (rb->aux_nr_pages) {
		void *aux_pages;

		for (pg = 0; pg < rb->aux_nr_pages; pg++)
			rb_free_aux_page(rb, pg);

#ifdef __SAFE_C__
		__unsafe { aux_pages = rb->aux_pages; }
#else
		aux_pages = rb->aux_pages;
#endif
		rb->aux_pages = NULL;
		rb->aux_nr_pages = 0;
		kfree(aux_pages);
	}
}

int rb_alloc_aux(struct perf_buffer *rb, struct perf_event *event,
		 pgoff_t pgoff, int nr_pages, long watermark, int flags)
#endif
{
	bool overwrite = !(flags & RING_BUFFER_WRITABLE);
	int node = (event->cpu == -1) ? -1 : cpu_to_node(event->cpu);
	int ret = -ENOMEM, max_order;

	if (!has_aux(event))
		return -EOPNOTSUPP;

	if (nr_pages <= 0)
		return -EINVAL;

	if (!overwrite) {
		/*
		 * Watermark defaults to half the buffer, and so does the
		 * max_order, to aid PMU drivers in double buffering.
		 */
		if (!watermark)
			watermark = min_t(unsigned long,
					  U32_MAX,
					  (unsigned long)nr_pages << (PAGE_SHIFT - 1));

		/*
		 * Use aux_watermark as the basis for chunking to
		 * help PMU drivers honor the watermark.
		 */
		max_order = get_order(watermark);
	} else {
		/*
		 * We need to start with the max_order that fits in nr_pages,
		 * not the other way around, hence ilog2() and not get_order.
		 */
		max_order = ilog2(nr_pages);
		watermark = 0;
	}

	perf_page_ptr_t *__safec_nullable
	__bidi_indexable
	aux_pages;
	int filled = 0;

	/*
	 * kcalloc_node() is unable to allocate buffer if the size is larger
	 * than: PAGE_SIZE << MAX_PAGE_ORDER; directly bail out in this case.
	 */
	if (get_order((unsigned long)nr_pages * sizeof(void *)) > MAX_PAGE_ORDER)
		return -ENOMEM;
#ifdef __SAFE_C__
	__unsafe {
		void *__single __safec_nullable raw = kcalloc_node(nr_pages,
							  sizeof(void *),
							  GFP_KERNEL, node);
		aux_pages = __unsafe_forge_bidi_indexable(perf_page_ptr_t *,
				raw, raw ? (size_t)nr_pages * sizeof(void *) : 0);
	}
#else
	aux_pages = kcalloc_node(nr_pages, sizeof(void *), GFP_KERNEL, node);
#endif
	if (!aux_pages)
		return -ENOMEM;

	rb->free_aux = event->pmu->free_aux;
	while (filled < nr_pages) {
		struct page *__safec_nullable page;
		int idx, count, order;

		order = min(max_order, ilog2(nr_pages - filled));
		page = rb_alloc_aux_page(node, order);
		if (!page) {
			__unsafe { rb->aux_pages = aux_pages; }
			rb->aux_nr_pages = filled;
			goto out;
		}

		count = 1 << rb_page_order(page);
		for (idx = 0; idx < count; idx++) {
#ifdef __SAFE_C__
			struct page *__single subpage;

			__unsafe {
				subpage = __unsafe_forge_single(struct page *,
					(unsigned long)page +
					idx * sizeof(struct page));
			}
			aux_pages[filled++] = page_address(subpage);
#else
			aux_pages[filled++] = page_address(page + idx);
#endif
		}
	}
	__unsafe { rb->aux_pages = aux_pages; }
	rb->aux_nr_pages = filled;

	/*
	 * In overwrite mode, PMUs that don't support SG may not handle more
	 * than one contiguous allocation, since they rely on PMI to do double
	 * buffering. In this case, the entire buffer has to be one contiguous
	 * chunk.
	 */
	if ((event->pmu->capabilities & PERF_PMU_CAP_AUX_NO_SG) &&
	    overwrite) {
		struct page *page;

		__unsafe {
			perf_page_ptr_t *__unsafe_indexable pages =
				(perf_page_ptr_t *__unsafe_indexable)rb->aux_pages;
			page = virt_to_page(pages[0]);
		}

		if (rb_page_order(page) != max_order)
			goto out;
	}

	if (!event->pmu->setup_aux)
		goto out;

	__unsafe {
		rb->aux_priv = event->pmu->setup_aux(event, rb->aux_pages,
						     nr_pages, overwrite);
	}
	if (!rb->aux_priv)
		goto out;

	ret = 0;

	/*
	 * aux_pages (and pmu driver's private data, aux_priv) will be
	 * referenced in both producer's and consumer's contexts, thus
	 * we keep a refcount here to make sure either of the two can
	 * reference them safely.
	 */
	refcount_set(&rb->aux_refcount, 1);

	rb->aux_overwrite = overwrite;
	rb->aux_watermark = watermark;

out:
	if (!ret)
		rb->aux_pgoff = pgoff;
	else
		__rb_free_aux(rb);

	return ret;
}

void rb_free_aux(struct perf_buffer *rb)
{
	if (refcount_dec_and_test(&rb->aux_refcount))
		__rb_free_aux(rb);
}

#ifndef CONFIG_PERF_USE_VMALLOC

/*
 * Back perf_mmap() with regular GFP_KERNEL-0 pages.
 */

static struct page *__safec_nullable
__perf_mmap_to_page(struct perf_buffer *rb, unsigned long pgoff)
{
	if (pgoff > rb->nr_pages)
		return NULL;

	if (pgoff == 0)
#ifdef __SAFE_C__
		return __safec_rb_user_page(rb);

	return __safec_rb_data_page(rb, pgoff - 1);
#else
		return virt_to_page(rb->user_page);

	return virt_to_page(rb->data_pages[pgoff - 1]);
#endif
}

#ifdef __SAFE_C__
__unsafe
#endif
static void *__safec_nullable perf_mmap_alloc_page(int cpu)
{
	struct page *page;
	int node;

	node = (cpu == -1) ? cpu : cpu_to_node(cpu);
	page = alloc_pages_node(node, GFP_KERNEL | __GFP_ZERO, 0);
	if (!page)
		return NULL;

	return page_address(page);
}

#ifdef __SAFE_C__
__unsafe
#endif
static void perf_mmap_free_page(void *addr)
{
	struct page *page = virt_to_page(addr);

	__free_page(page);
}

#ifdef __SAFE_C__
__unsafe
#endif
struct perf_buffer *__safec_nullable
rb_alloc(int nr_pages, long watermark, int cpu, int flags)
{
	struct perf_buffer *rb;
	unsigned long size;
	void *__single __safec_nullable page_addr;
	int i, node;

	size = sizeof(struct perf_buffer);
	size += nr_pages * sizeof(void *);

	if (order_base_2(size) > PAGE_SHIFT+MAX_PAGE_ORDER)
		goto fail;

	node = (cpu == -1) ? cpu : cpu_to_node(cpu);
	rb = kzalloc_node(size, GFP_KERNEL, node);
	if (!rb)
		goto fail;

	page_addr = perf_mmap_alloc_page(cpu);
	if (!page_addr)
		goto fail_user_page;
	rb->user_page = page_addr;

	rb->nr_pages = nr_pages;
	for (i = 0; i < nr_pages; i++) {
		page_addr = perf_mmap_alloc_page(cpu);
		if (!page_addr)
			goto fail_data_pages;
		rb->data_pages[i] = page_addr;
	}

	ring_buffer_init(rb, watermark, flags);

	return rb;

fail_data_pages:
	for (i--; i >= 0; i--)
		perf_mmap_free_page(rb->data_pages[i]);

	perf_mmap_free_page(rb->user_page);

fail_user_page:
	kfree(rb);

fail:
	return NULL;
}

void rb_free(struct perf_buffer *rb)
{
	int i;

#ifdef __SAFE_C__
	__safec_rb_free_user_page(rb);
	for (i = 0; i < rb->nr_pages; i++)
		__safec_rb_free_data_page(rb, i);
	__safec_kfree_rb(rb);
#else
	perf_mmap_free_page(rb->user_page);
	for (i = 0; i < rb->nr_pages; i++)
		perf_mmap_free_page(rb->data_pages[i]);
	kfree(rb);
#endif
}

#else
static struct page *__safec_nullable
__perf_mmap_to_page(struct perf_buffer *rb, unsigned long pgoff)
{
	/* The '>' counts in the user page. */
	if (pgoff > data_page_nr(rb))
		return NULL;

	__unsafe {
		return vmalloc_to_page((void *)rb->user_page + pgoff * PAGE_SIZE);
	}
}

static void rb_free_work(struct work_struct *work)
{
	struct perf_buffer *rb;

	rb = container_of(work, struct perf_buffer, work);

	__unsafe { vfree(rb->user_page); }
	kfree(rb);
}

void rb_free(struct perf_buffer *rb)
{
	schedule_work(&rb->work);
}

struct perf_buffer *__safec_nullable
rb_alloc(int nr_pages, long watermark, int cpu, int flags)
{
	struct perf_buffer *rb;
	unsigned long size;
	void *all_buf;
	int node;

	size = sizeof(struct perf_buffer);
	size += sizeof(void *);

	node = (cpu == -1) ? cpu : cpu_to_node(cpu);
	rb = kzalloc_node(size, GFP_KERNEL, node);
	if (!rb)
		goto fail;

	INIT_WORK(&rb->work, rb_free_work);

	all_buf = vmalloc_user((nr_pages + 1) * PAGE_SIZE);
	if (!all_buf)
		goto fail_all_buf;

	rb->user_page = all_buf;
	if (nr_pages) {
		rb->nr_pages = 1;
		__unsafe { rb->data_pages[0] = all_buf + PAGE_SIZE; }
		rb->page_order = ilog2(nr_pages);
	}

	ring_buffer_init(rb, watermark, flags);

	return rb;

fail_all_buf:
	kfree(rb);

fail:
	return NULL;
}

#endif

struct page *__safec_nullable
perf_mmap_to_page(struct perf_buffer *rb, unsigned long pgoff)
{
	if (rb->aux_nr_pages) {
		/* above AUX space */
		if (pgoff > rb->aux_pgoff + rb->aux_nr_pages)
			return NULL;

		/* AUX space */
		if (pgoff >= rb->aux_pgoff) {
#ifdef __SAFE_C__
			return __safec_rb_aux_page_nospec(rb, pgoff);
#else
			int aux_pgoff = array_index_nospec(pgoff - rb->aux_pgoff, rb->aux_nr_pages);
			if (!rb->aux_pages)
				return NULL;
			return virt_to_page(rb->aux_pages[aux_pgoff]);
#endif
		}
	}

	return __perf_mmap_to_page(rb, pgoff);
}
