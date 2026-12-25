#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Generate Safe-C linker metadata bridge stubs for vmlinux.

Safe-C emits strong `.rodata` (`__safec_sig_ref`) and `.data.rel.ro`
(`__safec_tagof.*`) references for:
  1. Cross-TU transitive struct reachability over opaque forward declarations
     (`__safec_type_differs_or_defined_without_safe_c.<sym>.struct.<S>.<H>`
      and `__safec_tagof.<sym>.<S>`), which cannot match when caller TUs include
     subsystem headers that the callee TU intentionally leaves forward-declared.
  2. Dead-code branches (`__compiletime_assert_*`, IS_ENABLED stubs) retained
     via `@llvm.compiler.used` before LLVM optimization.
  3. Assembly, linker-script, static-call (`__SCT__*`), and `--prefix-symbols`
     (`__pi_*`) symbols that originate outside Safe-C C compilation units.

Direct C-to-C symbol mismatches (`base` already defined in Safe-C with another
hash) still abort the link unless explicitly listed in KNOWN_OPAQUE_FWD_SYMS.
"""

import argparse
import os
import subprocess
import sys

PREFIX_TD = "__safec_type_differs_or_defined_without_safe_c."
PREFIX_TAGOF = "__safec_tagof."
PREFIX_PI_TD = "__pi___safec_type_differs_or_defined_without_safe_c."

# Symbols declared in shared headers using incomplete/opaque struct forward
# declarations or unsized extern arrays (`dfont_unitable[]` vs `[N]`), where
# callers without the defining struct header hash an incomplete type.
KNOWN_OPAQUE_FWD_SYMS = {
    "__x64_sys_exit",
    "__x64_sys_exit_group",
    "cpu_hw_events",
    "dfont_unitable",
    "dummy_con",
    "emptyconstraint",
    "init_files",
    "init_fs",
    "init_mnt_ns",
    "init_user_ns",
    "invalid_mnt_idmap",
    "nop_mnt_idmap",
    "unconstrained",
    "vga_con",
    "x86_pmu",
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--nm", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("inputs", nargs="+")
    args = ap.parse_args()

    existing = [p for p in args.inputs if p and os.path.exists(p)]
    if not existing:
        return 0

    proc = subprocess.run(
        [args.nm, *existing],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        return proc.returncode

    defined_all = set()
    defined_td = {}
    undef_tagof = set()
    undef_struct = set()
    undef_sym = set()

    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        if parts[0] == "U":
            sym = parts[1]
            if sym.startswith(PREFIX_TAGOF) or sym.startswith("__pi_" + PREFIX_TAGOF):
                undef_tagof.add(sym)
            elif sym.startswith(PREFIX_TD):
                rest = sym[len(PREFIX_TD):]
                if ".struct." in rest:
                    undef_struct.add(sym)
                else:
                    undef_sym.add((sym, rest, False))
            elif sym.startswith(PREFIX_PI_TD):
                rest = sym[len(PREFIX_PI_TD):]
                if ".struct." in rest:
                    undef_struct.add(sym)
                else:
                    undef_sym.add((sym, rest, True))
        elif len(parts) >= 3:
            sym = parts[2]
            if (sym.startswith(PREFIX_TD) or sym.startswith(PREFIX_PI_TD) or
                    sym.startswith(PREFIX_TAGOF) or sym.startswith("__pi_" + PREFIX_TAGOF)):
                defined_all.add(sym)
                if sym.startswith(PREFIX_TD):
                    rest = sym[len(PREFIX_TD):]
                    if ".struct." not in rest and "." in rest:
                        base, h = rest.rsplit(".", 1)
                        defined_td.setdefault(base, set()).add(h)

    undef_tagof -= defined_all
    undef_struct -= defined_all
    filtered_sym = []
    unexpected_mismatches = []

    for sym, rest, is_pi in sorted(undef_sym):
        if sym in defined_all:
            continue
        if "." in rest:
            base, h = rest.rsplit(".", 1)
        else:
            base, h = rest, ""
        # Check for real direct C-to-C mismatches when not __pi_-prefixed.
        if not is_pi and base in defined_td and h not in defined_td[base]:
            base_name = base.removesuffix(".no_strict_aliasing")
            if base_name not in KNOWN_OPAQUE_FWD_SYMS:
                unexpected_mismatches.append((base, h, sorted(defined_td[base])))
                continue
        filtered_sym.append(sym)

    if unexpected_mismatches:
        sys.stderr.write("gen-safec-stubs: unexpected C symbol type mismatches:\n")
        for base, h, defs in unexpected_mismatches:
            sys.stderr.write(f"  {base}: ref {h} vs def {defs}\n")
        return 1

    if not undef_tagof and not undef_struct and not filtered_sym:
        # Clean build (e.g. non-Safe-C): emit nothing.
        if os.path.exists(args.out):
            os.remove(args.out)
        return 0

    lines = [
        '/* Auto-generated Safe-C link metadata stubs */',
        '.section .rodata, "a", @progbits',
        '.balign 8',
        '.L_safec_dummy_tag:',
        '\t.quad 0',
        '\t.byte 1',
        '\t.zero 7',
    ]

    for sym in sorted(undef_struct) + filtered_sym:
        lines.append(f'.weak {sym}')
        lines.append(f'{sym}:')
        lines.append('\t.byte 0')

    if undef_tagof:
        lines.append('.balign 8')
        for sym in sorted(undef_tagof):
            lines.append(f'.weak {sym}')
            lines.append(f'{sym}:')
            lines.append('\t.quad .L_safec_dummy_tag')

    lines.append('.section .note.GNU-stack,"",@progbits')
    with open(args.out, "w") as out_f:
        out_f.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
