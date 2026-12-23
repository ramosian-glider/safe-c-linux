// SPDX-License-Identifier: GPL-2.0-only
/*
 * BTS PMU driver for perf
 * Copyright (c) 2013-2014, Intel Corporation.
 */

#undef DEBUG

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/bitops.h>
#include <linux/types.h>
#include <linux/slab.h>
#include <linux/debugfs.h>
#include <linux/device.h>
#include <linux/coredump.h>

#include <linux/sizes.h>
#include <asm/perf_event.h>
#include <asm/msr.h>

#include "../perf_event.h"

struct bts_ctx {
	struct perf_output_handle	handle;
	struct debug_store		ds_back;
	int				state;
};

/* BTS context states: */
enum {
	/* no ongoing AUX transactions */
	BTS_STATE_STOPPED = 0,
	/* AUX transaction is on, BTS tracing is disabled */
	BTS_STATE_INACTIVE,
	/* AUX transaction is on, BTS tracing is running */
	BTS_STATE_ACTIVE,
};

__unsafe static struct {
	struct bts_ctx __percpu *_Unchecked __safec_nullable p;
} bts_ctx;

#define BTS_RECORD_SIZE		24
#define BTS_SAFETY_MARGIN	4080

struct bts_phys {
	struct page	*_Unchecked page;
	unsigned long	size;
	unsigned long	offset;
	unsigned long	displacement;
};

struct bts_buffer {
	size_t		real_size;	/* multiple of BTS_RECORD_SIZE */
	unsigned int	nr_pages;
	unsigned int	nr_bufs;
	unsigned int	cur_buf;
	bool		snapshot;
	local_t		data_size;
	local_t		head;
	unsigned long	end;
#ifdef __SAFE_C__
	const void	*_Unchecked __safec_nullable data_pages;
#else
	void		**__safec_counted_by(nr_pages) data_pages;
#endif
	struct bts_phys	buf[] __counted_by(nr_bufs);
};

__unsafe static struct pmu bts_pmu;

static __always_inline bool bts_get_percpu_ctx(void)
{
	return !!bts_ctx.p;
}

__unsafe static __always_inline struct bts_ctx *_Unchecked bts_this_cpu_ctx(void)
{
	return this_cpu_ptr(bts_ctx.p);
}

__unsafe static __always_inline int bts_alloc_percpu_ctx(void)
{
	bts_ctx.p = alloc_percpu(struct bts_ctx);
	return bts_ctx.p ? 0 : -ENOMEM;
}

__unsafe static __always_inline struct debug_store *_Unchecked
bts_cpu_ds(int cpu)
{
	return per_cpu(cpu_hw_events, cpu).ds;
}

static __always_inline bool
bts_ds_threshold_reached(struct debug_store *_Unchecked ds)
{
	__unsafe { return ds && (ds->bts_index >= ds->bts_interrupt_threshold); }
}

__unsafe static __always_inline void
bts_write_ds(struct debug_store *_Unchecked ds, u64 base, unsigned long index,
	     unsigned long end, unsigned long thresh)
{
	ds->bts_buffer_base = base;
	ds->bts_index = base + index;
	ds->bts_absolute_maximum = base + end;
	ds->bts_interrupt_threshold = thresh;
}

__unsafe static __always_inline bool bts_ctx_has_event(struct bts_ctx *_Unchecked bts)
{
	return !!bts->handle.event;
}

static __always_inline int bts_ctx_get_state(struct bts_ctx *_Unchecked bts)
{
	__unsafe { return READ_ONCE(bts->state); }
}

__unsafe static __always_inline void
bts_ctx_set_state(struct bts_ctx *_Unchecked bts, int state)
{
	WRITE_ONCE(bts->state, state);
}

__unsafe static __always_inline void
bts_ctx_save_ds(struct bts_ctx *_Unchecked bts, struct cpu_hw_events *_Unchecked cpuc)
{
	bts->ds_back.bts_buffer_base = cpuc->ds->bts_buffer_base;
	bts->ds_back.bts_absolute_maximum = cpuc->ds->bts_absolute_maximum;
	bts->ds_back.bts_interrupt_threshold = cpuc->ds->bts_interrupt_threshold;
}

__unsafe static __always_inline void
bts_ctx_restore_ds(struct bts_ctx *_Unchecked bts, struct cpu_hw_events *_Unchecked cpuc)
{
	if (cpuc->ds) {
		cpuc->ds->bts_index = bts->ds_back.bts_buffer_base;
		cpuc->ds->bts_buffer_base = bts->ds_back.bts_buffer_base;
		cpuc->ds->bts_absolute_maximum = bts->ds_back.bts_absolute_maximum;
		cpuc->ds->bts_interrupt_threshold = bts->ds_back.bts_interrupt_threshold;
	}
}

__unsafe static __always_inline void
bts_ctx_set_head(struct bts_ctx *_Unchecked bts, unsigned long head)
{
	bts->handle.head = head;
}

__unsafe static __always_inline void bts_wmb(void)
{
	wmb();
}

__unsafe static __always_inline void
bts_pad_zero(struct page *_Unchecked page, unsigned long index, unsigned long size)
{
	void *__bidi_indexable p = __unsafe_forge_bidi_indexable(void *,
		page_address(page), size);

	memset(p + index, 0, size - index);
}

__unsafe static __always_inline void
bts_set_event_destroy(struct perf_event *event,
		      void (*destroy)(struct perf_event *))
{
	event->destroy = destroy;
}

static __always_inline int buf_nr_pages(struct page *_Unchecked page)
{
	__unsafe { return 1 << page_private(page); }
}

static size_t buf_size(struct page *_Unchecked page)
{
	return buf_nr_pages(page) * PAGE_SIZE;
}

__unsafe static void *__safec_nullable
bts_buffer_setup_aux(struct perf_event *event, void *_Unchecked *pages,
		     int nr_pages, bool overwrite)
{
	struct bts_buffer *bb;
	struct page *page;
	int cpu = event->cpu;
	int node = (cpu == -1) ? cpu : cpu_to_node(cpu);
	unsigned long offset;
	size_t size = nr_pages << PAGE_SHIFT;
	int pg, nr_buf, pad;
#ifdef __SAFE_C__
	void **p_arr;

	__unsafe {
		p_arr = __unsafe_forge_bidi_indexable(void **, pages, sizeof(void *) * nr_pages);
	}
#else
	void **p_arr = pages;
#endif

	/* count all the high order buffers */
	for (pg = 0, nr_buf = 0; pg < nr_pages;) {
		page = virt_to_page(p_arr[pg]);
		pg += buf_nr_pages(page);
		nr_buf++;
	}

	/*
	 * to avoid interrupts in overwrite mode, only allow one physical
	 */
	if (overwrite && nr_buf > 1)
		return NULL;

	bb = kzalloc_node(struct_size(bb, buf, nr_buf), GFP_KERNEL, node);
	if (!bb)
		return NULL;

#ifdef __SAFE_C__
	bb->nr_bufs = nr_buf;
	bb->snapshot = overwrite;
	bb->nr_pages = nr_pages;
	bb->data_pages = (const void *_Unchecked)p_arr;
#else
	bb->nr_pages = nr_pages;
	bb->nr_bufs = nr_buf;
	bb->snapshot = overwrite;
	bb->data_pages = pages;
#endif
	bb->real_size = size - size % BTS_RECORD_SIZE;

	for (pg = 0, nr_buf = 0, offset = 0, pad = 0; nr_buf < bb->nr_bufs; nr_buf++) {
		unsigned int __nr_pages;

		page = virt_to_page(p_arr[pg]);
		__nr_pages = buf_nr_pages(page);
		bb->buf[nr_buf].page = page;
		bb->buf[nr_buf].offset = offset;
		bb->buf[nr_buf].displacement = (pad ? BTS_RECORD_SIZE - pad : 0);
		bb->buf[nr_buf].size = buf_size(page) - bb->buf[nr_buf].displacement;
		pad = bb->buf[nr_buf].size % BTS_RECORD_SIZE;
		bb->buf[nr_buf].size -= pad;

		pg += __nr_pages;
		offset += __nr_pages << PAGE_SHIFT;
	}

	__unsafe { return bb; }
}

static void bts_buffer_free_aux(void *data)
{
	kfree(data);
}

static unsigned long bts_buffer_offset(struct bts_buffer *bb, unsigned int idx)
{
	return bb->buf[idx].offset + bb->buf[idx].displacement;
}

static void
bts_config_buffer(struct bts_buffer *bb)
{
	int cpu = raw_smp_processor_id();
	struct debug_store *_Unchecked ds = bts_cpu_ds(cpu);
	struct bts_phys *phys = &bb->buf[bb->cur_buf];
	unsigned long index, thresh = 0, end = phys->size;
	struct page *_Unchecked page;
	u64 base;

	page = phys->page;

	if (!ds)
		return;

	index = local_read(&bb->head);

	if (!bb->snapshot) {
		if (bb->end < phys->offset + buf_size(page))
			end = bb->end - phys->offset - phys->displacement;

		index -= phys->offset + phys->displacement;

		if (end - index > BTS_SAFETY_MARGIN)
			thresh = end - BTS_SAFETY_MARGIN;
		else if (end - index > BTS_RECORD_SIZE)
			thresh = end - BTS_RECORD_SIZE;
		else
			thresh = end;
	}

	__unsafe { base = (u64)(long)page_address(page) + phys->displacement; }
	bts_write_ds(ds, base, index, end,
		     !bb->snapshot ? base + thresh
				   : base + end + BTS_RECORD_SIZE);
}

static void bts_buffer_pad_out(struct bts_phys *phys, unsigned long head)
{
	unsigned long index = head - phys->offset;

	bts_pad_zero(phys->page, index, phys->size);
}

#ifdef __SAFE_C__
__unsafe static __always_inline struct bts_buffer *__safec_nullable
bts_get_aux_buf(struct perf_output_handle *handle, struct perf_event *__safec_nullable event)
{
	return event ? perf_aux_output_begin(handle, event) : perf_get_aux(handle);
}
#else
#define bts_get_aux_buf(handle, event) \
	((event) ? perf_aux_output_begin((handle), (event)) : perf_get_aux(handle))
#endif

__unsafe static __always_inline struct bts_buffer *__safec_nullable
__safec_bts_get_aux_buf(struct bts_ctx *_Unchecked bts, struct perf_event *__safec_nullable event)
{
	return bts_get_aux_buf(&bts->handle, event);
}

__unsafe static __always_inline void
__safec_bts_aux_flag(struct bts_ctx *_Unchecked bts, u64 flag)
{
	perf_aux_output_flag(&bts->handle, flag);
}

__unsafe static __always_inline void
__safec_bts_aux_end(struct bts_ctx *_Unchecked bts, unsigned long size)
{
	perf_aux_output_end(&bts->handle, size);
}

static void bts_update(struct bts_ctx *_Unchecked bts)
{
	int cpu = raw_smp_processor_id();
	struct cpu_hw_events *_Unchecked hwev = x86_per_cpu_hw_events(cpu);
	struct debug_store *ds;
#ifdef __SAFE_C__
	struct bts_buffer *__single __safec_nullable bb;
#else
	struct bts_buffer *bb;
#endif
	unsigned long index, old, head;

	__unsafe {
		ds = hwev->ds;
#ifdef __SAFE_C__
		bb = __safec_bts_get_aux_buf(bts, NULL);
#else
		bb = perf_get_aux(&bts->handle);
#endif
	}

	if (!bb || !ds)
		return;

	index = ds->bts_index - ds->bts_buffer_base;

	head = index + bts_buffer_offset(bb, bb->cur_buf);
	old = local_xchg(&bb->head, head);

	if (!bb->snapshot) {
		if (old == head)
			return;

		if (ds->bts_index >= ds->bts_absolute_maximum)
			__safec_bts_aux_flag(bts, PERF_AUX_FLAG_TRUNCATED);

		/*
		 * old and head are always in the same physical buffer, so we
		 * can subtract them to get the data size.
		 */
		local_add(head - old, &bb->data_size);
	} else {
		local_set(&bb->data_size, head);
	}

	/*
	 * Since BTS is coherent, just add compiler barrier to ensure
	 * BTS updating is ordered against bts::handle::event.
	 */
	barrier();
}

static int
bts_buffer_reset(struct bts_buffer *bb, struct perf_output_handle *handle);

/*
 * Ordering PMU callbacks wrt themselves and the PMI is done by means
 * of bts::state, which:
 *  - is set when bts::handle::event is valid, that is, between
 *    perf_aux_output_begin() and perf_aux_output_end();
 *  - is zero otherwise;
 *  - is ordered against bts::handle::event with a compiler barrier.
 */

static void __bts_event_start(struct perf_event *event)
{
	struct bts_ctx *_Unchecked bts = bts_this_cpu_ctx();
#ifdef __SAFE_C__
	struct bts_buffer *__single __safec_nullable bb;
	bb = __safec_bts_get_aux_buf(bts, NULL);
	if (!bb)
		return;
#else
	struct bts_buffer *bb = perf_get_aux(&bts->handle);
#endif
	u64 config = 0;

	if (!bb->snapshot)
		config |= ARCH_PERFMON_EVENTSEL_INT;
	if (!event->attr.exclude_kernel)
		config |= ARCH_PERFMON_EVENTSEL_OS;
	if (!event->attr.exclude_user)
		config |= ARCH_PERFMON_EVENTSEL_USR;

	bts_config_buffer(bb);

	/*
	 * local barrier to make sure that ds configuration made it
	 * before we enable BTS and bts::state goes ACTIVE
	 */
	bts_wmb();

	/* INACTIVE/STOPPED -> ACTIVE */
	bts_ctx_set_state(bts, BTS_STATE_ACTIVE);

	intel_pmu_enable_bts(config);

}

__unsafe static __always_inline int
__safec_bts_buffer_reset(struct bts_buffer *bb, struct bts_ctx *_Unchecked bts)
{
	return bts_buffer_reset(bb, &bts->handle);
}

static void bts_event_start(struct perf_event *event, int flags)
{
	struct cpu_hw_events *_Unchecked cpuc = x86_this_cpu_hw_events();
	struct bts_ctx *_Unchecked bts = bts_this_cpu_ctx();
	struct bts_buffer *__single __safec_nullable bb;
	bool has_ds;

	__unsafe {
		bb = __safec_bts_get_aux_buf(bts, event);
		has_ds = !!cpuc->ds;
	}
	if (!bb || !has_ds)
		goto fail_stop;

	if (__safec_bts_buffer_reset(bb, bts))
		goto fail_end_stop;
	bts_ctx_save_ds(bts, cpuc);

	perf_event_itrace_started(event);
	event->hw.state = 0;

	__bts_event_start(event);

	return;

fail_end_stop:
	__safec_bts_aux_end(bts, 0);

fail_stop:
	event->hw.state = PERF_HES_STOPPED;
}

static void __bts_event_stop(struct perf_event *event, int state)
{
	struct bts_ctx *_Unchecked bts = bts_this_cpu_ctx();

	/* ACTIVE -> INACTIVE(PMI)/STOPPED(->stop()) */
	bts_ctx_set_state(bts, state);

	/*
	 * No extra synchronization is mandated by the documentation to have
	 * BTS data stores globally visible.
	 */
	intel_pmu_disable_bts();
}

static void bts_event_stop(struct perf_event *event, int flags)
{
	struct cpu_hw_events *_Unchecked cpuc = x86_this_cpu_hw_events();
	struct bts_ctx *_Unchecked bts = bts_this_cpu_ctx();
	struct bts_buffer *__single __safec_nullable bb = NULL;
	int state;

	__unsafe { state = READ_ONCE(bts->state); }

	if (state == BTS_STATE_ACTIVE)
		__bts_event_stop(event, BTS_STATE_STOPPED);

	if (state != BTS_STATE_STOPPED) {
		bb = __safec_bts_get_aux_buf(bts, NULL);
	}

	event->hw.state |= PERF_HES_STOPPED;

	if (flags & PERF_EF_UPDATE) {
		bts_update(bts);

		if (bb) {
			if (bb->snapshot)
				bts_ctx_set_head(bts,
						 local_xchg(&bb->data_size,
							    bb->nr_pages << PAGE_SHIFT));
			__safec_bts_aux_end(bts, local_xchg(&bb->data_size, 0));
		}

		bts_ctx_restore_ds(bts, cpuc);
	}
}

__unsafe static __always_inline void
bts_ctx_enable_event(struct bts_ctx *_Unchecked bts)
{
	struct perf_event *ev = bts->handle.event;

	if (ev)
		__bts_event_start(ev);
}

__unsafe static __always_inline void
bts_ctx_disable_event(struct bts_ctx *_Unchecked bts)
{
	struct perf_event *ev = bts->handle.event;

	if (ev)
		__bts_event_stop(ev, BTS_STATE_INACTIVE);
}

__unsafe static __always_inline void
bts_ctx_restart_aux(struct bts_ctx *_Unchecked bts)
{
	struct perf_event *event = bts->handle.event;
	struct bts_buffer *__single __safec_nullable bb;
	int err = -ENOSPC;

	bb = bts_get_aux_buf(&bts->handle, event);
	if (bb)
		err = bts_buffer_reset(bb, &bts->handle);

	if (err) {
		WRITE_ONCE(bts->state, BTS_STATE_STOPPED);
		if (bb) {
			barrier();
			perf_aux_output_end(&bts->handle, 0);
		}
	}
}

void intel_bts_enable_local(void)
{
	struct bts_ctx *_Unchecked bts;
	int state;

	if (!bts_get_percpu_ctx())
		return;

	bts = bts_this_cpu_ctx();
	state = bts_ctx_get_state(bts);
	/*
	 * Here we transition from INACTIVE to ACTIVE;
	 * if we instead are STOPPED from the interrupt handler,
	 * stay that way. Can't be ACTIVE here though.
	 */
	if (WARN_ON_ONCE(state == BTS_STATE_ACTIVE))
		return;

	if (state == BTS_STATE_STOPPED)
		return;

	bts_ctx_enable_event(bts);
}

void intel_bts_disable_local(void)
{
	struct bts_ctx *_Unchecked bts;
	int state;

	if (!bts_get_percpu_ctx())
		return;

	bts = bts_this_cpu_ctx();

	/*
	 * Here we transition from ACTIVE to INACTIVE;
	 * do nothing for STOPPED or INACTIVE.
	 */
	state = bts_ctx_get_state(bts);
	if (state != BTS_STATE_ACTIVE)
		return;

	bts_ctx_disable_event(bts);
}

static int
bts_buffer_reset(struct bts_buffer *bb, struct perf_output_handle *handle)
{
	unsigned long head, space, next_space, pad, gap, skip, wakeup;
	unsigned int next_buf;
	struct bts_phys *phys, *next_phys;
	int ret;

	if (bb->snapshot)
		return 0;

	head = handle->head & ((bb->nr_pages << PAGE_SHIFT) - 1);

	phys = &bb->buf[bb->cur_buf];
	space = phys->offset + phys->displacement + phys->size - head;
	pad = space;
	if (space > handle->size) {
		space = handle->size;
		space -= space % BTS_RECORD_SIZE;
	}
	if (space <= BTS_SAFETY_MARGIN) {
		/* See if next phys buffer has more space */
		next_buf = bb->cur_buf + 1;
		if (next_buf >= bb->nr_bufs)
			next_buf = 0;
		next_phys = &bb->buf[next_buf];
		gap = buf_size(phys->page) - phys->displacement - phys->size +
		      next_phys->displacement;
		skip = pad + gap;
		if (handle->size >= skip) {
			next_space = next_phys->size;
			if (next_space + skip > handle->size) {
				next_space = handle->size - skip;
				next_space -= next_space % BTS_RECORD_SIZE;
			}
			if (next_space > space || !space) {
				if (pad)
					bts_buffer_pad_out(phys, head);
				ret = perf_aux_output_skip(handle, skip);
				if (ret)
					return ret;
				/* Advance to next phys buffer */
				phys = &bb->buf[next_buf];
				space = next_space;
				head = phys->offset + phys->displacement;
				/*
				 * After this, cur_buf and head won't match ds
				 * anymore, so we must not be racing with
				 * bts_update().
				 */
				bb->cur_buf = next_buf;
				local_set(&bb->head, head);
			}
		}
	}

	/* Don't go far beyond wakeup watermark */
	wakeup = BTS_SAFETY_MARGIN + BTS_RECORD_SIZE + handle->wakeup -
		 handle->head;
	if (space > wakeup) {
		space = wakeup;
		space -= space % BTS_RECORD_SIZE;
	}

	bb->end = head + space;

	/*
	 * If we have no space, the lost notification would have been sent when
	 * we hit absolute_maximum - see bts_update()
	 */
	if (!space)
		return -ENOSPC;

	return 0;
}

int intel_bts_interrupt(void)
{
	struct debug_store *_Unchecked ds = bts_cpu_ds(raw_smp_processor_id());
	struct bts_ctx *_Unchecked bts;
	struct bts_buffer *__single __safec_nullable bb;
	s64 old_head;
	int handled = 0;

	if (!bts_get_percpu_ctx())
		return 0;

	bts = bts_this_cpu_ctx();
	/*
	 * The only surefire way of knowing if this NMI is ours is by checking
	 * the write ptr against the PMI threshold.
	 */
	if (bts_ds_threshold_reached(ds))
		handled = 1;

	/*
	 * this is wrapped in intel_bts_enable_local/intel_bts_disable_local,
	 * so we can only be INACTIVE or STOPPED
	 */
	if (bts_ctx_get_state(bts) == BTS_STATE_STOPPED)
		return handled;

	bb = __safec_bts_get_aux_buf(bts, NULL);
	if (!bb)
		return handled;

	/*
	 * Skip snapshot counters: they don't use the interrupt, but
	 * there's no other way of telling, because the pointer will
	 * keep moving
	 */
	if (bb->snapshot)
		return 0;

	old_head = local_read(&bb->head);
	bts_update(bts);

	/* no new data */
	if (old_head == local_read(&bb->head))
		return handled;

	__safec_bts_aux_end(bts, local_xchg(&bb->data_size, 0));

	bts_ctx_restart_aux(bts);

	return 1;
}

static void bts_event_del(struct perf_event *event, int mode)
{
	bts_event_stop(event, PERF_EF_UPDATE);
}

static int bts_event_add(struct perf_event *event, int mode)
{
	struct bts_ctx *_Unchecked bts = bts_this_cpu_ctx();
	struct cpu_hw_events *_Unchecked cpuc = x86_this_cpu_hw_events();
	struct hw_perf_event *hwc = &event->hw;
	bool active, has_event;

	event->hw.state = PERF_HES_STOPPED;

	__unsafe {
		active = test_bit(INTEL_PMC_IDX_FIXED_BTS, cpuc->active_mask);
	}
	has_event = bts_ctx_has_event(bts);
	if (active || has_event)
		return -EBUSY;

	if (mode & PERF_EF_START) {
		bts_event_start(event, 0);
		if (event->hw.state & PERF_HES_STOPPED)
			return -EINVAL;
	}

	return 0;
}

static void bts_event_destroy(struct perf_event *event)
{
	x86_release_hardware();
	x86_del_exclusive(x86_lbr_exclusive_bts);
}

static int bts_event_init(struct perf_event *event)
{
	int ret;

	if (event->attr.type != bts_pmu.type)
		return -ENOENT;

	/*
	 * BTS leaks kernel addresses even when CPL0 tracing is
	 * disabled, so disallow intel_bts driver for unprivileged
	 * users on paranoid systems since it provides trace data
	 * to the user in a zero-copy fashion.
	 */
	if (event->attr.exclude_kernel) {
		ret = perf_allow_kernel();
		if (ret)
			return ret;
	}

	if (x86_add_exclusive(x86_lbr_exclusive_bts))
		return -EBUSY;

	ret = x86_reserve_hardware();
	if (ret) {
		x86_del_exclusive(x86_lbr_exclusive_bts);
		return ret;
	}

	bts_set_event_destroy(event, bts_event_destroy);

	return 0;
}

static void bts_event_read(struct perf_event *event)
{
}

__unsafe static __always_inline void bts_set_pmu_ops(void)
{
	bts_pmu.event_init	= bts_event_init;
	bts_pmu.add		= bts_event_add;
	bts_pmu.del		= bts_event_del;
	bts_pmu.start		= bts_event_start;
	bts_pmu.stop		= bts_event_stop;
	bts_pmu.read		= bts_event_read;
	bts_pmu.setup_aux	= (void *)bts_buffer_setup_aux;
	bts_pmu.free_aux	= bts_buffer_free_aux;
}

__unsafe static __always_inline int __safec_bts_pmu_register(void)
{
	return perf_pmu_register(&bts_pmu, "intel_bts", -1);
}

static __init int bts_init(void)
{
	if (!boot_cpu_has(X86_FEATURE_DTES64))
		return -ENODEV;

	x86_pmu.bts = boot_cpu_has(X86_FEATURE_BTS);
	if (!x86_pmu.bts)
		return -ENODEV;

	if (boot_cpu_has(X86_FEATURE_PTI)) {
		/*
		 * BTS hardware writes through a virtual memory map we must
		 * either use the kernel physical map, or the user mapping of
		 * the AUX buffer.
		 *
		 * However, since this driver supports per-CPU and per-task inherit
		 * we cannot use the user mapping since it will not be available
		 * if we're not running the owning process.
		 *
		 * With PTI we can't use the kernel map either, because its not
		 * there when we run userspace.
		 *
		 * For now, disable this driver when using PTI.
		 */
		return -ENODEV;
	}

	if (bts_alloc_percpu_ctx())
		return -ENOMEM;

	bts_pmu.capabilities	= PERF_PMU_CAP_AUX_NO_SG | PERF_PMU_CAP_ITRACE |
				  PERF_PMU_CAP_EXCLUSIVE;
	bts_pmu.task_ctx_nr	= perf_sw_context;
	bts_set_pmu_ops();

	return __safec_bts_pmu_register();
}
early_initcall(bts_init);
