# SPDX-License-Identifier: GPL-2.0
obj-y := core.o ring_buffer.o callchain.o

obj-$(CONFIG_HAVE_HW_BREAKPOINT) += hw_breakpoint.o
obj-$(CONFIG_HW_BREAKPOINT_KUNIT_TEST) += hw_breakpoint_test.o
obj-$(CONFIG_UPROBES) += uprobes.o

SAFEC_OWNERSHIP_callchain.o := y
SAFEC_OWNERSHIP_core.o := y
SAFEC_OWNERSHIP_hw_breakpoint.o := y
SAFEC_OWNERSHIP_ring_buffer.o := y
