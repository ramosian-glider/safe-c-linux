
/*
 * The symbols below are functions that are implemented by the startup code,
 * but called at runtime by the SEV code residing in the core kernel.
 */
PROVIDE(early_set_pages_state		= __pi_early_set_pages_state);
PROVIDE(early_snp_set_memory_private	= __pi_early_snp_set_memory_private);
PROVIDE(early_snp_set_memory_shared	= __pi_early_snp_set_memory_shared);
PROVIDE(get_hv_features			= __pi_get_hv_features);
PROVIDE(sev_es_terminate		= __pi_sev_es_terminate);
PROVIDE(snp_cpuid			= __pi_snp_cpuid);
PROVIDE(snp_cpuid_get_table		= __pi_snp_cpuid_get_table);
PROVIDE(svsm_issue_call			= __pi_svsm_issue_call);
PROVIDE(svsm_process_result_codes	= __pi_svsm_process_result_codes);

/* Symbols exported from the core kernel to __pi_-prefixed startup code. */
PROVIDE(__pi_boot_cpu_data		= boot_cpu_data);
PROVIDE(__pi_gdt_page			= gdt_page);
PROVIDE(__pi_next_early_pgt		= next_early_pgt);
PROVIDE(__pi___pgtable_l5_enabled	= __pgtable_l5_enabled);
PROVIDE(__pi_pgdir_shift		= pgdir_shift);
PROVIDE(__pi_ptrs_per_p4d		= ptrs_per_p4d);
PROVIDE(__pi_cc_vendor			= cc_vendor);
PROVIDE(__pi_cc_mask			= cc_mask);
#ifdef CONFIG_DYNAMIC_PHYSICAL_MASK
PROVIDE(__pi_physical_mask		= physical_mask);
#endif
#ifdef CONFIG_AMD_MEM_ENCRYPT
PROVIDE(__pi_sme_me_mask		= sme_me_mask);
PROVIDE(__pi_sev_status			= sev_status);
PROVIDE(__pi_sev_hv_features		= sev_hv_features);
PROVIDE(__pi_sev_secrets_pa		= sev_secrets_pa);
PROVIDE(__pi_snp_vmpl			= snp_vmpl);
PROVIDE(__pi_ghcb_version		= ghcb_version);
PROVIDE(__pi_boot_svsm_ca_page		= boot_svsm_ca_page);
PROVIDE(__pi_boot_svsm_caa_pa		= boot_svsm_caa_pa);
#endif
