# Building and Running Linux with Safe C

This repository contains a port of Linux `v7.4-rc5` (`x86_64`) that builds,
links, and boots to userspace `/init` under QEMU with the
[Safe C](https://safe-c-project.github.io/) compiler (`-fsafe-c`), alongside
plain Clang with the same minimal configuration.

> **Scope:** Only the `x86_64` kernel subset enabled by
> [kernel/configs/safe-c-minboot.config](kernel/configs/safe-c-minboot.config)
> (`tinyconfig` + serial console, initramfs, procfs/sysfs/devtmpfs/tmpfs) has
> been annotated and tested so far.

## Prerequisites

1. **Install the Safe C toolchain** (tested with `Safe C 0.5.22`, commit
   `e900d6a46e42`, Clang 24) following the
   [Safe C installation guide](https://safe-c-project.github.io/docs/install/):

   ```sh
   SAFEC_VERSION=safe-c-v0.5.22 \
     curl -fsSL https://raw.githubusercontent.com/safe-c-project/safe-c/main/clang/utils/safe-c/install.sh | sh
   export SAFEC_BIN="${SAFEC_HOME:-$HOME/.safe-c}/bin"
   ```

   Alternatively, unpack `safe-c-linux-x86_64.tar.gz` from the
   [Safe C releases](https://github.com/safe-c-project/safe-c/releases) and set
   `SAFEC_BIN=/path/to/safe-c-linux-x86_64/bin`.

2. **Install host build and emulator tools** (`Debian`/`Ubuntu` example):

   The prebuilt Safe C archive provides `clang` and `ld.lld`. Passing `LLVM=1`
   to Kbuild also requires LLVM binary utilities (`llvm-ar`, `llvm-nm`,
   `llvm-objcopy`, `llvm-strip`, `llvm-readelf`, `llvm-objdump`) in `PATH`, in
   addition to standard kernel build dependencies and QEMU:

   ```sh
   sudo apt-get install -y \
     build-essential bc bison flex cpio gzip libelf-dev libssl-dev \
     python3 llvm qemu-system-x86
   ```

## Configure and Build

From the root of this kernel checkout:

### Safe C build (`-fsafe-c`, selective `-mllvm -safe-c-ownership=true`)

Per-directory Makefiles opt `604` of `621` kernel `-fsafe-c` C translation
units (`97.3%`; `597` per-TU `SAFEC_OWNERSHIP_<unit>.o := y` opt-ins plus `7`
directory-wide `lib/math/` TUs, excluding the generated `.vmlinux.export.o` stub
and `32` non-`-fsafe-c` boot/tool C TUs) into full ownership checking
(`-mllvm -safe-c-ownership=true`), while the remaining `17` kernel C units
compile with spatial bounds, nullability, and termination safety
(`-mllvm -safe-c-ownership=false`):

```sh
make O=build-safec LLVM=1 CC="$SAFEC_BIN/clang" LD="$SAFEC_BIN/ld.lld" \
  tinyconfig safe-c-minboot.config

make O=build-safec LLVM=1 CC="$SAFEC_BIN/clang" LD="$SAFEC_BIN/ld.lld" \
  KCFLAGS="-fsafe-c -mllvm -safe-c-ownership=false" \
  -j"$(nproc)" bzImage
```

Output image: `build-safec/arch/x86/boot/bzImage`.

To force `-mllvm -safe-c-ownership=false` globally across all units (disabling
per-unit `SAFEC_OWNERSHIP_*` opt-ins), append `SAFEC_OWNERSHIP=n` to the
`make` command.

### Plain Clang baseline (same compiler & config, without `-fsafe-c`)

```sh
make O=build-clang LLVM=1 CC="$SAFEC_BIN/clang" LD="$SAFEC_BIN/ld.lld" \
  tinyconfig safe-c-minboot.config

make O=build-clang LLVM=1 CC="$SAFEC_BIN/clang" LD="$SAFEC_BIN/ld.lld" \
  -j"$(nproc)" bzImage
```

(System `clang`/`lld` works as well via `make O=build-clang LLVM=1`.)

## Create a Minimal Initramfs

Create a small static `/init` binary in a separate directory (not under
`build-safec/`, which already has an `init/` build directory):

```sh
mkdir -p initramfs/root/dev initramfs/root/proc initramfs/root/sys

cat > initramfs/init.c << 'EOF'
#include <stdio.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/utsname.h>
#include <unistd.h>

int main(void)
{
	struct utsname u;

	mount("proc", "/proc", "proc", 0, NULL);
	if (uname(&u) == 0) {
		printf("INIT_BOOT_OK sys=%s release=%s version=%s machine=%s\n",
		       u.sysname, u.release, u.version, u.machine);
	} else {
		printf("INIT_BOOT_OK (uname failed)\n");
	}
	fflush(stdout);
	sync();
	reboot(RB_AUTOBOOT);
	return 0;
}
EOF

gcc -static -Os initramfs/init.c -o initramfs/root/init
(cd initramfs/root && find . -print0 | cpio --null -ov --format=newc --quiet | gzip -9 > ../initramfs.cpio.gz)
```

## Boot in QEMU

```sh
qemu-system-x86_64 \
  -kernel build-safec/arch/x86/boot/bzImage \
  -initrd initramfs/initramfs.cpio.gz \
  -append "console=ttyS0 earlyprintk=serial,ttyS0,115200 ignore_loglevel rdinit=/init" \
  -m 512M -nographic -no-reboot
```

When running from a non-interactive script without a TTY, redirect stdin
(`</dev/null`) so QEMU does not wait on input.

Expected serial console tail before QEMU exits cleanly (`0`):

```text
Run /init as init process
  ...
INIT_BOOT_OK sys=Linux release=7.4.0-rc5 ... machine=x86_64
reboot: Restarting system
reboot: machine restart
```

## Key Changes in This Tree

- **Header fallbacks (`include/linux/compiler_types.h`,
  `include/linux/mod_devicetable.h`):** Non-Safe-C builds define Safe C qualifiers
  and bounds/unsafe helpers (`__safec_nullable`, `__unsafe`, `__single`,
  `__indexable`, `__counted_by_or_null`, `__terminated_by`, `_Static`, etc.) as
  no-ops or identity casts so annotated code compiles unchanged under plain Clang
  or GCC.
- **Bounds, nullability, and legacy exemptions:** Kernel sources and headers in
  the `safe-c-minboot.config` build graph are annotated with Safe C qualifiers,
  bounds attributes, `__unsafe` blocks for low-level casts/asm interfaces, and
  isolated legacy headers for `string`/`__section` macros.
- **Defensive `_Nullable` guards for cross-function invariants:** Where a struct
  field is legitimately nullable in general but guaranteed non-`NULL` by
  caller-enforced invariants on a specific path, Safe C's intra-procedural
  nullability checker still requires an explicit check before passing the field
  to a `_Nonnull` callee. For example, `vm_area_struct::vm_file` is `_Nullable`
  for anonymous VMAs, so file-backed-only helpers (`compat_set_vma_from_desc()`
  in `mm/vma.h`, plus `vma_set_file()` and `__compat_vma_mmap()` in `mm/util.c`)
  add defensive `NULL` checks before `fput()` to satisfy Safe C's type system
  rather than to work around a kernel or compiler bug.
- **Header isolation & ownership opt-in (`scripts/Makefile.lib`, per-subdir `Makefile`s):**
  `SAFEC_OWNERSHIP_<unit>.o := y` / `SAFEC_OWNERSHIP := y` enables
  `-mllvm -safe-c-ownership=true` incrementally (`604` of `621` kernel `-fsafe-c`
  C units enabled, `97.3%`); shared headers isolate irreducible C
  globals/structs/pointer-to-pointer declarations at EOF under
  `#pragma clang safe_c legacy` (such as `kernel/sched/sched_legacy.h` for
  `struct rq` and related scheduler structs) while keeping scalar `extern`
  declarations annotated with `__unsafe extern` above `legacy`.
- **Safe `ERR_PTR` checks (`include/linux/err.h`):** Under `__SAFE_C__`,
  `PTR_ERR`, `PTR_ERR_PCPU`, `IS_ERR`, `IS_ERR_PCPU`, `IS_ERR_OR_NULL`, and
  `PTR_ERR_OR_ZERO` use `unsigned long`-based macros so `ERR_PTR` values are
  not checked against struct bounds before `IS_ERR()` runs.
- **Wave 13 link, boot, and ownership fixes:** Replaced the `NULL` sentinel in
  `init/main.c` (`unknown_bootoption()` `bootloader[]`) with `ARRAY_SIZE()`,
  added flex-array slot wrappers in `kernel/workqueue.c`, switched
  `DEFINE_SAFEC_LIST_ITER_RCU` in `kernel/events/core.c` to
  `struct list_head *__single` and `list_entry()`, guarded
  `p->sched_class->reweight_task != NULL` inside `if (update_load)` in
  `kernel/sched/core.c`, preserved the `curr_eligible` check in
  `kernel/sched/fair.c`, used no-op ghost lock helpers in
  `kernel/sched/topology.c` (`__init sched_init_domains()`), and marked
  `mmb_is_memory_type` / `mmb_memory_has_size` `__ref noinline` in
  `mm/memblock.c` (with the `#else` branch of `reserve_mem()` preserved).
- **Weak cross-TU stubs (`scripts/gen-safec-stubs.py`, `Makefile`):** Generates
  `.weak` fallback definitions for inline helpers defined with `__unsafe` whose
  Safe C bounds-mangled aliases may be referenced externally.
- **Runtime panic handler (`lib/safec_panic.c`):** Routes Safe C runtime
  trap calls (`__safec_fail`) to kernel `panic()`.
- **Tooling & compiler fixes (`tools/objtool/elf.c`, `Makefile`):** Skips
  `SHN_UNDEF` symbols when inserting into `objtool`'s per-section interval tree
  to avoid an $O(N^2)$ `objtool --link vmlinux.o` slowdown, and passes
  `-Xclang -fno-split-cold-code` on Clang `-Os` builds to avoid LLVM 24
  `HotColdSplitting` miscompiling inline-asm `%rsp` constraints into `.cold`
  functions.

## Current Ownership Status (Wave 13)

- **Coverage:** `604/621` kernel `-fsafe-c` C TUs (`97.3%`) compile with
  `-mllvm -safe-c-ownership=true` on Safe C `v0.5.22` (`e900d6a46e42`), up from
  `495` (`+109` net per-TU Makefile entries).
- **Remaining `17` kernel `-fsafe-c` C TUs without ownership checking:**
  - `T **` / `EXPORT_SYMBOL` function-pointer blockers (`13`, issue `#25`):
    `arch/x86/mm/pat/set_memory.o`, `fs/file.o`, `fs/fs_context.o`,
    `fs/pidfs.o`, `kernel/dma/remap.o`, `kernel/fork.o`,
    `lib/{argv_split,iov_iter,memcat_p,radix-tree,rhashtable,string_helpers,vsprintf}.o`.
  - Builtin-named `EXPORT_SYMBOL(abort)` (`1`, issues `#32`/`#35`):
    `kernel/exit.o`.
  - Blocked by NFS/SUNRPC headers (`1`): `init/do_mounts.o`.
  - Blocked by scheduler sub-files (`2`): `kernel/sched/build_policy.o`,
    `kernel/sched/build_utility.o`.
- **Verification:**
  - Per-TU `obj+objtool` checks pass for `604/604` `own=true` TUs across all 4
    modes (`own`, `spatial`, `plain24`, `plain21`) and `17/17` remaining
    `own=false` TUs across 3 modes (`spatial`, `plain24`, `plain21`).
  - All 4 `bzImage` builds (`own`, `spatial` via `SAFEC_OWNERSHIP=n`, plain
    Clang 24, and plain Clang 21) build cleanly and boot to `INIT_BOOT_OK` under
    QEMU with exit code `0`. Note that `own` (`#43`) and `spatial` (`#135`) were
    built prior to restoring the `#else` (`!__SAFE_C__`) branch of
    `reserve_mem()` in `mm/memblock.c`; plain Clang 24 (`#46`) and plain Clang
    21 (`#11`) were rebuilt and booted after that fix, and `mm/memblock.o` was
    re-verified in all 4 modes.
- **Tracked upstream & compiler issues:** `32` open and `3` closed issues
  (`#1`–`#35`) in
  [ramosian-glider/safe-c-linux](https://github.com/ramosian-glider/safe-c-linux/issues),
  including Wave 13 findings `#33` (`ERR_PTR` wraparound checks on typed
  helpers/locals), `#34` (`NULL`/`0` sentinel in unannotated `const` pointer
  array trapping at runtime), and `#35` (taking address of locally defined
  `LIBBUILTIN` `abort`).
