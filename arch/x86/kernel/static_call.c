// SPDX-License-Identifier: GPL-2.0
#include <linux/static_call.h>
#include <linux/memory.h>
#include <linux/bug.h>
#include <asm/text-patching.h>

/* Declared locally to avoid pulling asm/paravirt-spinlock.h header. */
#ifdef CONFIG_PARAVIRT_SPINLOCKS
struct qspinlock;
void __raw_callee_save___native_queued_spin_unlock(struct qspinlock *lock);
#endif

enum insn_type {
	CALL = 0, /* site call */
	NOP = 1,  /* site cond-call */
	JMP = 2,  /* tramp / site tail-call */
	RET = 3,  /* tramp / site cond-tail-call */
	JCC = 4,
};

/*
 * ud1 %esp, %ecx - a 3 byte #UD that is unique to trampolines, chosen such
 * that there is no false-positive trampoline identification while also being a
 * speculation stop.
 */
static const u8 tramp_ud[] = { 0x0f, 0xb9, 0xcc };

/*
 * cs cs cs xorl %eax, %eax - a single 5 byte instruction that clears %[er]ax
 */
static const u8 xor5rax[] = { 0x2e, 0x2e, 0x2e, 0x31, 0xc0 };

static const u8 retinsn[] = { RET_INSN_OPCODE, 0xcc, 0xcc, 0xcc, 0xcc };

/*
 * ud1    (%edx),%rdi -- see __WARN_trap() / decode_bug()
 */
static const u8 warninsn[] = { 0x67, 0x48, 0x0f, 0xb9, 0x3a };

#ifdef CONFIG_PARAVIRT_SPINLOCKS
/*
 * ds ds movb $0, (_ASM_ARG1)
 */
#ifdef CONFIG_64BIT
static const u8 unlockinsn[] = { 0x3e, 0x3e, 0xc6, 0x07, 0x00 };
#else
static const u8 unlockinsn[] = { 0x3e, 0x3e, 0xc6, 0x00, 0x00 };
#endif
#endif

static u8 __is_Jcc(const u8 *__safec_counted_by(2) insn) /* Jcc.d32 */
{
	u8 ret = 0;

	if (insn[0] == 0x0f) {
		u8 tmp = insn[1];
		if ((tmp & 0xf0) == 0x80)
			ret = tmp;
	}

	return ret;
}

extern void __static_call_return(void);

asm (".global __static_call_return\n\t"
     ".type __static_call_return, @function\n\t"
     ASM_FUNC_ALIGN "\n\t"
     "__static_call_return:\n\t"
     ANNOTATE_NOENDBR "\n\t"
     ANNOTATE_RETPOLINE_SAFE "\n\t"
     "ret; int3\n\t"
     ".size __static_call_return, . - __static_call_return \n\t");

static void __ref __static_call_transform(void *insn, enum insn_type type,
					  void *__safec_nullable func, bool modinit)
{
	const void *__safec_nullable emulate = NULL;
	int size = CALL_INSN_SIZE;
#ifdef __SAFE_C__
	const u8 *__bidi_indexable code;
	const u8 *__bidi_indexable insn_bytes;
#else
	const void *code;
#endif
	u8 op, buf[6];

#ifdef __SAFE_C__
	__unsafe {
		insn_bytes = __unsafe_forge_bidi_indexable(const u8 *, insn, 6);
	}
	if ((type == JMP || type == RET) && (op = __is_Jcc(insn_bytes)))
		type = JCC;
#else
	if ((type == JMP || type == RET) && (op = __is_Jcc(insn)))
		type = JCC;
#endif

	switch (type) {
	case CALL:
		if (!func) {
			WARN_ON_ONCE(1);
			return;
		}
		func = callthunks_translate_call_dest(func);
		__unsafe {
			code = __unsafe_forge_bidi_indexable(const u8 *,
				text_gen_insn(CALL_INSN_OPCODE, insn, func),
				CALL_INSN_SIZE);
		}
		if (func == &__static_call_return0) {
			emulate = code;
			code = xor5rax;
		}
		if (func == &__WARN_trap) {
			emulate = code;
			code = warninsn;
		}
#ifdef CONFIG_PARAVIRT_SPINLOCKS
		if (func == &__raw_callee_save___native_queued_spin_unlock) {
			emulate = code;
			code = unlockinsn;
		}
#endif
		break;

	case NOP:
		__unsafe {
			code = __unsafe_forge_bidi_indexable(const u8 *, x86_nops[5], 5);
		}
		break;

	case JMP:
		if (!func) {
			WARN_ON_ONCE(1);
			return;
		}
		__unsafe {
			code = __unsafe_forge_bidi_indexable(const u8 *,
				text_gen_insn(JMP32_INSN_OPCODE, insn, func),
				JMP32_INSN_SIZE);
		}
		break;

	case RET:
		if (cpu_wants_rethunk_at(insn)) {
			__unsafe {
				code = __unsafe_forge_bidi_indexable(const u8 *,
					text_gen_insn(JMP32_INSN_OPCODE, insn, x86_return_thunk),
					JMP32_INSN_SIZE);
			}
		} else {
			code = retinsn;
		}
		break;

	case JCC:
		if (!func) {
			func = __static_call_return;
			if (cpu_wants_rethunk())
				func = x86_return_thunk;
		}

		buf[0] = 0x0f;
#ifdef __SAFE_C__
		__unsafe {
			__text_gen_insn(buf + 1, op, insn_bytes + 1, func, 5);
		}
#else
		__text_gen_insn(buf+1, op, insn+1, func, 5);
#endif
		code = buf;
		size = 6;

		break;
	}

#ifdef __SAFE_C__
	if (memcmp(insn_bytes, code, size) == 0)
		return;

	if (system_state == SYSTEM_BOOTING || modinit)
		return text_poke_early(insn, code, size);

	smp_text_poke_single(insn, code, size, emulate);
#else
	if (memcmp(insn, code, size) == 0)
		return;

	if (system_state == SYSTEM_BOOTING || modinit)
		return text_poke_early(insn, code, size);

	smp_text_poke_single(insn, code, size, emulate);
#endif
}

static void __static_call_validate(const u8 *__safec_counted_by(8) insn, bool tail, bool tramp)
{
	u8 opcode = insn[0];

	if (tramp && memcmp(insn+5, tramp_ud, 3)) {
		pr_err("trampoline signature fail");
		BUG();
	}

	if (tail) {
		if (opcode == JMP32_INSN_OPCODE ||
		    opcode == RET_INSN_OPCODE ||
		    __is_Jcc(insn))
			return;
	} else {
#ifdef __SAFE_C__
		bool is_nop5;

		__unsafe {
			is_nop5 = !memcmp(insn,
				__unsafe_forge_bidi_indexable(const void *, x86_nops[5], 5),
				5);
		}
		if (opcode == CALL_INSN_OPCODE ||
		    is_nop5 ||
		    !memcmp(insn, xor5rax, 5) ||
		    !memcmp(insn, warninsn, 5))
			return;
#else
		if (opcode == CALL_INSN_OPCODE ||
		    !memcmp(insn, x86_nops[5], 5) ||
		    !memcmp(insn, xor5rax, 5) ||
		    !memcmp(insn, warninsn, 5))
			return;
#endif
#ifdef CONFIG_PARAVIRT_SPINLOCKS
		if (!memcmp(insn, unlockinsn, 5))
			return;
#endif
	}

	/*
	 * If we ever trigger this, our text is corrupt, we'll probably not live long.
	 */
	pr_err("unexpected static_call insn opcode 0x%x at %pS\n", opcode, insn);
	BUG();
}

static inline enum insn_type __sc_insn(bool null, bool tail)
{
	/*
	 * Encode the following table without branches:
	 *
	 *	tail	null	insn
	 *	-----+-------+------
	 *	  0  |   0   |  CALL
	 *	  0  |   1   |  NOP
	 *	  1  |   0   |  JMP
	 *	  1  |   1   |  RET
	 */
	return 2*tail + null;
}

void arch_static_call_transform(void *__safec_nullable site, void *__safec_nullable tramp, void *__safec_nullable func, bool tail)
{
	mutex_lock(&text_mutex);

	if (tramp && !site) {
		__unsafe {
			__static_call_validate(__unsafe_forge_bidi_indexable(const u8 *, tramp, 8),
					       true, true);
		}
		__static_call_transform(tramp, __sc_insn(!func, true), func, false);
	}

	if (IS_ENABLED(CONFIG_HAVE_STATIC_CALL_INLINE) && site) {
		__unsafe {
			__static_call_validate(__unsafe_forge_bidi_indexable(const u8 *, site, 8),
					       tail, false);
		}
		__static_call_transform(site, __sc_insn(!func, tail), func, false);
	}

	mutex_unlock(&text_mutex);
}
EXPORT_SYMBOL_GPL(arch_static_call_transform);

noinstr void __static_call_update_early(void *tramp, void *func)
{
	BUG_ON(system_state != SYSTEM_BOOTING);
	BUG_ON(static_call_initialized);
	__text_gen_insn(tramp, JMP32_INSN_OPCODE, tramp, func, JMP32_INSN_SIZE);
	sync_core();
}

#ifdef CONFIG_MITIGATION_RETHUNK
/*
 * This is called by apply_returns() to fix up static call trampolines,
 * specifically ARCH_DEFINE_STATIC_CALL_NULL_TRAMP which is recorded as
 * having a return trampoline.
 *
 * The problem is that static_call() is available before determining
 * X86_FEATURE_RETHUNK and, by implication, running alternatives.
 *
 * This means that __static_call_transform() above can have overwritten the
 * return trampoline and we now need to fix things up to be consistent.
 */
bool __static_call_fixup(void *tramp, u8 op, void *dest)
{
	unsigned long addr = (unsigned long)tramp;
	/*
	 * Not all .return_sites are a static_call trampoline (most are not).
	 * Check if the 3 bytes after the return are still kernel text, if not,
	 * then this definitely is not a trampoline and we need not worry
	 * further.
	 *
	 * This avoids the memcmp() below tripping over pagefaults etc..
	 */
	if (((addr >> PAGE_SHIFT) != ((addr + 7) >> PAGE_SHIFT)) &&
	    !kernel_text_address(addr + 7))
		return false;

	if (memcmp(tramp+5, tramp_ud, 3)) {
		/* Not a trampoline site, not our problem. */
		return false;
	}

	mutex_lock(&text_mutex);
	if (op == RET_INSN_OPCODE || dest == &__x86_return_thunk)
		__static_call_transform(tramp, RET, NULL, true);
	mutex_unlock(&text_mutex);

	return true;
}
#endif
