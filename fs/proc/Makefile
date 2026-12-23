# SPDX-License-Identifier: GPL-2.0
#
# Makefile for the Linux proc filesystem routines.
#

obj-y   += proc.o

CFLAGS_task_mmu.o	+= -Wno-override-init
proc-y			:= nommu.o task_nommu.o
proc-$(CONFIG_MMU)	:= task_mmu.o

proc-y       += inode.o root.o base.o generic.o array.o \
		fd.o
proc-$(CONFIG_TTY)      += proc_tty.o
proc-y	+= cmdline.o
proc-y	+= consoles.o
proc-y	+= cpuinfo.o
proc-y	+= devices.o
ifneq ($(CONFIG_GENERIC_IRQ_SHOW),y)
proc-y += interrupts.o
endif
proc-y	+= loadavg.o
proc-y	+= meminfo.o
proc-y	+= stat.o
proc-y	+= uptime.o
proc-y	+= util.o
proc-y	+= version.o
proc-y	+= softirqs.o
proc-y	+= namespaces.o
proc-y	+= self.o
proc-y	+= thread_self.o
proc-$(CONFIG_SYSCTL)		+= proc_sysctl.o
proc-$(CONFIG_NET)		+= proc_net.o
proc-$(CONFIG_PROC_KCORE)	+= kcore.o
proc-$(CONFIG_PROC_VMCORE)	+= vmcore.o
proc-$(CONFIG_PRINTK)	+= kmsg.o
proc-$(CONFIG_PROC_PAGE_MONITOR)	+= page.o
proc-$(CONFIG_BOOT_CONFIG)	+= bootconfig.o

SAFEC_OWNERSHIP_consoles.o := y
SAFEC_OWNERSHIP_generic.o := y
SAFEC_OWNERSHIP_inode.o := y
SAFEC_OWNERSHIP_kmsg.o := y
SAFEC_OWNERSHIP_root.o := y
SAFEC_OWNERSHIP_stat.o := y
SAFEC_OWNERSHIP_task_mmu.o := y
SAFEC_OWNERSHIP_cmdline.o := y
SAFEC_OWNERSHIP_cpuinfo.o := y
SAFEC_OWNERSHIP_devices.o := y
SAFEC_OWNERSHIP_loadavg.o := y
SAFEC_OWNERSHIP_meminfo.o := y
SAFEC_OWNERSHIP_namespaces.o := y
SAFEC_OWNERSHIP_page.o := y
SAFEC_OWNERSHIP_proc_tty.o := y
SAFEC_OWNERSHIP_self.o := y
SAFEC_OWNERSHIP_softirqs.o := y
SAFEC_OWNERSHIP_thread_self.o := y
SAFEC_OWNERSHIP_uptime.o := y
SAFEC_OWNERSHIP_util.o := y
SAFEC_OWNERSHIP_version.o := y
SAFEC_OWNERSHIP_array.o := y
SAFEC_OWNERSHIP_base.o := y
SAFEC_OWNERSHIP_fd.o := y
SAFEC_OWNERSHIP_proc_sysctl.o := y
