// SPDX-License-Identifier: GPL-2.0-only
/*
 * AMD SVM-SEV command line parsing support
 *
 * Copyright (C) 2023 - 2024 Advanced Micro Devices, Inc.
 *
 * Author: Michael Roth <michael.roth@amd.com>
 */

#include <linux/string.h>
#include <linux/printk.h>
#include <linux/cache.h>
#include <linux/cpufeature.h>

#include <asm/sev-common.h>

__unsafe struct sev_config sev_cfg __read_mostly;

#ifdef __SAFE_C__
__unsafe static __always_inline const char *__null_terminated
sev_forge_cmdline(const void *__safec_noescape str)
{
	return __unsafe_forge_null_terminated(const char *, str);
}
#endif

static int __init init_sev_config(char *__safec_nullable str)
{
#ifdef __SAFE_C__
	const char *__null_terminated p;

	if (!str)
		return 1;

	p = sev_forge_cmdline(str);

	while (*p) {
		size_t len = strcspn(p, ",");
		char tok[32];

		if (len == sizeof("debug") - 1 && !strncmp(p, "debug", len)) {
			sev_cfg.debug = true;
		} else if (len == sizeof("nosnp") - 1 && !strncmp(p, "nosnp", len)) {
			if (!cpu_feature_enabled(X86_FEATURE_HYPERVISOR)) {
				setup_clear_cpu_cap(X86_FEATURE_SEV_SNP);
				cc_platform_clear(CC_ATTR_HOST_SEV_SNP);
			} else {
				goto warn_tok;
			}
		} else {
warn_tok:
			if (len >= sizeof(tok))
				len = sizeof(tok) - 1;
			memcpy(tok, __null_terminated_to_indexable(p), len);
			tok[len] = '\0';
			pr_info("SEV command-line option '%s' was not recognized\n", tok);
		}

		while (*p && *p != ',')
			p++;
		if (*p == ',')
			p++;
	}
#else
	char *s;

	while ((s = strsep(&str, ","))) {
		if (!strcmp(s, "debug")) {
			sev_cfg.debug = true;
			continue;
		}

		if (!strcmp(s, "nosnp")) {
			if (!cpu_feature_enabled(X86_FEATURE_HYPERVISOR)) {
				setup_clear_cpu_cap(X86_FEATURE_SEV_SNP);
				cc_platform_clear(CC_ATTR_HOST_SEV_SNP);
				continue;
			} else {
				goto warn;
			}
		}

warn:
		pr_info("SEV command-line option '%s' was not recognized\n", s);
	}
#endif

	return 1;
}
#ifdef __SAFE_C__
static const char __setup_str_init_sev_config[] __initconst __aligned(1) = "sev=";
__unsafe static struct obs_kernel_param __setup_init_sev_config
	__used __section(".init.setup")
	__aligned(__alignof__(struct obs_kernel_param))
	= { __setup_str_init_sev_config, init_sev_config, 0 };
#else
__setup("sev=", init_sev_config);
#endif
