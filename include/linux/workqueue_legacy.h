/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_WORKQUEUE_LEGACY_H
#define _LINUX_WORKQUEUE_LEGACY_H

#ifdef __SAFE_C__
#pragma clang safe_c legacy
#endif

struct workqueue_struct;

extern struct workqueue_struct *__safec_nullable system_wq; /* use system_percpu_wq, this will be removed */
extern struct workqueue_struct *__safec_nullable system_percpu_wq;
extern struct workqueue_struct *__safec_nullable system_highpri_wq;
extern struct workqueue_struct *__safec_nullable system_long_wq;
extern struct workqueue_struct *__safec_nullable system_unbound_wq;
extern struct workqueue_struct *__safec_nullable system_dfl_wq;
extern struct workqueue_struct *__safec_nullable system_freezable_wq;
extern struct workqueue_struct *__safec_nullable system_power_efficient_wq;
extern struct workqueue_struct *__safec_nullable system_freezable_power_efficient_wq;
extern struct workqueue_struct *__safec_nullable system_bh_wq;
extern struct workqueue_struct *__safec_nullable system_bh_highpri_wq;
extern struct workqueue_struct *__safec_nullable system_dfl_long_wq;

#endif /* _LINUX_WORKQUEUE_LEGACY_H */
