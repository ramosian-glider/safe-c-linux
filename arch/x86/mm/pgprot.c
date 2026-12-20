// SPDX-License-Identifier: GPL-2.0

#include <linux/export.h>
#include <linux/mm.h>
#include <asm/pgtable.h>
#include <asm/mem_encrypt.h>

#ifdef __SAFE_C__
#define __PG_NONE		{ 0 | 0 | 0 | ___A | 0 | 0 | 0 | ___G }
#define __PG_READONLY		{ __PP | 0 | _USR | ___A | __NX | 0 | 0 | 0 }
#define __PG_COPY		{ __PP | 0 | _USR | ___A | __NX | 0 | 0 | 0 }
#define __PG_READONLY_EXEC	{ __PP | 0 | _USR | ___A | 0 | 0 | 0 | 0 }
#define __PG_COPY_EXEC		{ __PP | 0 | _USR | ___A | 0 | 0 | 0 | 0 }
#define __PG_SHARED		{ __PP | __RW | _USR | ___A | __NX | 0 | 0 | 0 }
#define __PG_SHARED_EXEC	{ __PP | __RW | _USR | ___A | 0 | 0 | 0 | 0 }
#else
#define __PG_NONE		PAGE_NONE
#define __PG_READONLY		PAGE_READONLY
#define __PG_COPY		PAGE_COPY
#define __PG_READONLY_EXEC	PAGE_READONLY_EXEC
#define __PG_COPY_EXEC		PAGE_COPY_EXEC
#define __PG_SHARED		PAGE_SHARED
#define __PG_SHARED_EXEC	PAGE_SHARED_EXEC
#endif

__unsafe static pgprot_t protection_map[16] __ro_after_init = {
	[VM_NONE]					= __PG_NONE,
	[VM_READ]					= __PG_READONLY,
	[VM_WRITE]					= __PG_COPY,
	[VM_WRITE | VM_READ]				= __PG_COPY,
	[VM_EXEC]					= __PG_READONLY_EXEC,
	[VM_EXEC | VM_READ]				= __PG_READONLY_EXEC,
	[VM_EXEC | VM_WRITE]				= __PG_COPY_EXEC,
	[VM_EXEC | VM_WRITE | VM_READ]			= __PG_COPY_EXEC,
	[VM_SHARED]					= __PG_NONE,
	[VM_SHARED | VM_READ]				= __PG_READONLY,
	[VM_SHARED | VM_WRITE]				= __PG_SHARED,
	[VM_SHARED | VM_WRITE | VM_READ]		= __PG_SHARED,
	[VM_SHARED | VM_EXEC]				= __PG_READONLY_EXEC,
	[VM_SHARED | VM_EXEC | VM_READ]			= __PG_READONLY_EXEC,
	[VM_SHARED | VM_EXEC | VM_WRITE]		= __PG_SHARED_EXEC,
	[VM_SHARED | VM_EXEC | VM_WRITE | VM_READ]	= __PG_SHARED_EXEC
};

void add_encrypt_protection_map(void)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(protection_map); i++)
		protection_map[i] = pgprot_encrypted(protection_map[i]);
}

pgprot_t vm_get_page_prot(vm_flags_t vm_flags)
{
	unsigned long val = pgprot_val(protection_map[vm_flags &
				      (VM_READ|VM_WRITE|VM_EXEC|VM_SHARED)]);

#ifdef CONFIG_X86_INTEL_MEMORY_PROTECTION_KEYS
	/*
	 * Take the 4 protection key bits out of the vma->vm_flags value and
	 * turn them in to the bits that we can put in to a pte.
	 *
	 * Only override these if Protection Keys are available (which is only
	 * on 64-bit).
	 */
	if (vm_flags & VM_PKEY_BIT0)
		val |= _PAGE_PKEY_BIT0;
	if (vm_flags & VM_PKEY_BIT1)
		val |= _PAGE_PKEY_BIT1;
	if (vm_flags & VM_PKEY_BIT2)
		val |= _PAGE_PKEY_BIT2;
	if (vm_flags & VM_PKEY_BIT3)
		val |= _PAGE_PKEY_BIT3;
#endif

	val = __sme_set(val);
	if (val & _PAGE_PRESENT)
		val &= __supported_pte_mask;
	return __pgprot(val);
}
EXPORT_SYMBOL(vm_get_page_prot);
