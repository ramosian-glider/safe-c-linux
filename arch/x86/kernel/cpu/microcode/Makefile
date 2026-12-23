# SPDX-License-Identifier: GPL-2.0-only
microcode-y				:= core.o
obj-$(CONFIG_MICROCODE)			+= microcode.o
microcode-$(CONFIG_CPU_SUP_INTEL)	+= intel.o
microcode-$(CONFIG_CPU_SUP_AMD)		+= amd.o

SAFEC_OWNERSHIP_core.o := y
SAFEC_OWNERSHIP_intel.o := y
SAFEC_OWNERSHIP_amd.o := y
