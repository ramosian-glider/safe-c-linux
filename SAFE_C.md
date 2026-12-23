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

1. **Install the Safe C toolchain** (tested with `Safe C 0.5.27`, commit
   `44e2d426c6e4`, Clang 24) following the
   [Safe C installation guide](https://safe-c-project.github.io/docs/install/):

   ```sh
   SAFEC_VERSION=safe-c-v0.5.27 \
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

Per-directory Makefiles opt all `621` of `621` kernel `-fsafe-c` C translation
units (`100.0%`; `614` per-TU `SAFEC_OWNERSHIP_<unit>.o := y` opt-ins plus `7`
directory-wide `lib/math/` TUs, excluding the generated `.vmlinux.export.o` stub
and `32` non-`-fsafe-c` boot/tool C TUs) into full ownership checking
(`-mllvm -safe-c-ownership=true`):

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
  `-mllvm -safe-c-ownership=true` incrementally (`621` of `621` kernel `-fsafe-c`
  C units enabled, `100.0%`); shared headers isolate irreducible C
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
  `.weak` fallback definitions for unresolved Safe C cross-TU type/tag symbols
  (`7,983` stubs on `v0.5.27` Wave 14b: `7,370` `type_differs` and `613` `tagof`,
  `23,958` lines; down `-839` from `8,822` on `v0.5.22`).
- **Runtime panic printer (`lib/safec_panic.c`):** Implements `fflush()`
  (no-op returning `0`) and `dprintf()` forwarding to `vprintk()` so Safe C's
  `__safec_panic_at()` prints trap diagnostics before trapping without libc.
- **Tooling & compiler fixes (`tools/objtool/elf.c`, `Makefile`):** Skips
  `SHN_UNDEF` symbols when inserting into `objtool`'s per-section interval tree
  to avoid an $O(N^2)$ `objtool --link vmlinux.o` slowdown, and passes
  `-Xclang -fno-split-cold-code` on Clang `-Os` builds to avoid LLVM 24
  `HotColdSplitting` miscompiling inline-asm `%rsp` constraints into `.cold`
  functions (redundant for Safe C `v0.5.27` after PR #412 turned hot/cold
  splitting off by default, kept for older Clang 24 plain `-Os` builds).

## Safe C `v0.5.27` Migration & Workaround Audit

- **Porting fixes for `v0.5.27` (`44e2d426c6e44d0dc915ae5c600f8807f74b110f`):**
  - **PR #409 (file-scope `asm`):** Added `__unsafe asm(...)` / `__unsafe __asm__(...)`
    in 7 core macro headers (`include/linux/{export,init,pci,linkage,annotate}.h`,
    `arch/x86/include/asm/{static_call,alternative}.h`) and raw file-scope
    `asm` sites.
  - **PR #414 / #416 (`[SC0038]` `cast-alias` / `union-alias`):** Replaced
    strict-aliasing casts with typed local temporaries/`memcpy` where clean
    (including updating `CHKSHA1` in `include/linux/atomic/atomic-long.h`),
    and wrapped atomic/volatile/union-member address sites in block-scoped
    `__unsafe { ... }` (Safe C fires `[SC0038]` regardless of
    `-fno-strict-aliasing`).
  - **PR #442 (`[SC0023]` `NULL`/`0` in non-null pointers):** Annotated
    sentinel pointer arrays/fields with `__safec_nullable` (including
    `include/linux/{pm,perf_event,sched,tracepoint-defs,fs/super_types,pseudo_fs}.h`,
    `arch/x86/include/asm/{cpufeature,x86_init,nops}.h`, `mm/internal.h`,
    `drivers/input/mouse/psmouse.h`, and `s_xattr`/`*_xattr_handlers[]`),
    checking `{0}` sentinel rows such as `min_max_pnpid_table` in
    `drivers/input/mouse/synaptics.c`.
  - **PR #432 (`__unsafe` on section-attributed functions):** Because
    `__unsafe` on `__init`/`__meminit`/`__ref`/`noinstr` retains ownership
    checks, moved bodies into sectionless `__unsafe static __always_inline`
    helpers while keeping section attributes on thin outer wrappers (and fixed
    `kernel/params.c` `__safec_kernel_add_sysfs_param()` to call sectionless
    `__safec_*` helpers to satisfy `modpost`).
  - **PR #424 (`ptrcheck.h` under `-nostdinc`):** Bridged the hosted vs
    freestanding mismatch for `strchr`/`strrchr`/`strstr` between `safec.h`
    (`__STDC_HOSTED__ == 1`) and `include/linux/string_libc.h`
    (`lib/string.c`, `-ffreestanding`) in `include/linux/string.h`
    (`kbasename()`) and `lib/string.c`.
  - **Additional fixes:** Returned `struct pid *__single` via
    `__unsafe_forge_single` in `fs/proc/internal.h` (`proc_pid()`) to avoid a
    `v0.5.27` `CGExpr.cpp:306` CodeGen assertion when passing a `legacy` raw
    pointer into flexible-array `struct pid`; worked around an
    `[SC0013]`/`[SC0014]` catch-22 on structs containing function pointers in
    `kernel/sched/sched.h` via `const void *_Static` helpers; fixed
    `safec_pmus_srcu_sync()` self-recursion in `kernel/events/core.c`; and
    guarded `__safec_hpet_register_cs()` in `arch/x86/kernel/hpet.c` under
    `#ifdef __SAFE_C__`.
  - **`extern ... [1]` cleanup:** Replaced all `33` added `extern ... [1]`
    declarations (plus 2 continuation lines) across `22` files with
    `extern T sym[];` and `&sym` for linker section markers (avoiding
    fabricated 1-byte bounds and silent LLVM `==`/`!=` folding on aliasing
    markers) and true sizes/forged bounds for real C arrays
    (`intel_glm_pebs_event_constraints[2]`, `dfont_unitable[]`).
- **Removed `v0.5.22` workarounds:**
  - Removed `-fno-ms-extensions -fms-anonymous-structs` from
    `scripts/Makefile.lib` (PR #419 fixed ClangIR cleanup lowering under
    `-fms-extensions`; `604/604` `own=true` TUs pass without them).
  - Pruned `49` of `160` `#pragma clang diagnostic ignored "-Wunused-unsafe"`
    lines (and empty enclosing `push`/`pop`/`#ifdef __SAFE_C__` wrappers); `111`
    remain where `own` or `spatial` still warns (issue `#15`).
- **Kept `v0.5.22` workarounds:**
  - `include/linux/err.h` `unsigned long` macros (issues `#30` and `#33` remain
    open; PR #441 was reverted by PR #443).
  - `Makefile` `-idirafter $(shell $(CC) -print-resource-dir)/include`
    (`include/linux/compiler_types.h` explicitly uses `#include <safec.h>`,
    which fails under `-nostdinc` without `-idirafter`).
  - `scripts/gen-safec-stubs.py` (`12-opaque-inner` remains in upstream
    `known.txt`; emits `7,983` `.weak` stubs).
  - `lib/safec_panic.c` (`Makefile` does not pass `-ffreestanding` globally).
  - `Makefile` `-Xclang -fno-split-cold-code` (redundant on Safe C `v0.5.27`,
    kept for older Clang 24 plain `-Os` builds).
- **New `v0.5.27` `safec.h` annotations:** `_Owned_by`, `_In_pool`,
  `_In_pool_of`, `_Resets_pool`, and `_Zeroed` have `0` references in this tree,
  so no `compiler_types.h` fallbacks were added.

## Current Ownership Status (Wave 14b, Safe C `v0.5.27`)

- **Coverage:** `621/621` kernel `-fsafe-c` C TUs (`100.0%`; `614` per-TU
  Makefile entries plus `7` directory-wide `lib/math/` TUs) compile with
  `-mllvm -safe-c-ownership=true` on Safe C `v0.5.27` (`44e2d426c6e4`), up from
  `608/621` (`97.9%`, `+13` TUs in Wave 14b). `0` kernel `-fsafe-c` C TUs remain
  at `ownership=false` (excluding the generated `.vmlinux.export.o` stub and
  non-`-fsafe-c` boot/tool C TUs).
- **Wave 14a additions (`+4` TUs, `604` -> `608`):**
  - `kernel/sched/build_utility.o` (`55` baseline errors cleared across
    `completion.c`, `cpupri.c`, `loadavg.c`, `stop_task.c`, `swait.c`,
    `topology.c`, and `wait.c`).
  - `kernel/sched/build_policy.o` (`107` baseline errors cleared across
    `cpudeadline.c`, `cputime.c`, `deadline.c`, `idle.c`, `pelt.c`, `rt.c`, and
    `syscalls.c`, keeping section attributes on thin wrappers for `yield`,
    `yield_to`, and `SYSCALL_DEFINE*` handlers).
  - `arch/x86/mm/pat/set_memory.o` (`93` baseline errors cleared; replaced
    `guard()`/`scoped_guard()` with explicit lock/unlock pairs and used
    single-root `SC0016` helpers).
  - `kernel/exit.o` (`137` baseline errors cleared after PR #442 unblocked
    `EXPORT_SYMBOL(abort)`; used lifetime-preserving boxes for `thread_pid`,
    `leader`, and `tty`, sectionless `*_impl()` wrappers for `do_exit` /
    `make_task_dead` / `do_group_exit`, and replaced `release_task()`'s
    `goto repeat;` with a depth-1 `exit_release_leader()` call).
- **Wave 14b additions (`+13` TUs, `608` -> `621`):**
  - `kernel/dma/remap.o` (`5`), `lib/memcat_p.o` (`10`), `lib/argv_split.o`
    (`15`), `lib/vsprintf.o` (`19` + `include/linux/clk-provider.h` and
    `include/net/addrconf.h`).
  - `lib/rhashtable.o` (`165`), `lib/radix-tree.o` (`167`),
    `lib/string_helpers.o` (`86`), `lib/iov_iter.o` (`221` +
    `include/linux/iov_iter.h`).
  - `fs/file.o` (`134`), `fs/pidfs.o` (`87`), `fs/fs_context.o` (`33`, incl.
    `[SC0042]` at `fs/fs_context.c:222`).
  - `kernel/fork.o` (`141`), `init/do_mounts.o` (`436`).
- **Caveats for Wave 14b:**
  - `T **` / `[SC0042]` / legacy-header function definitions across
    `kernel/dma/remap.c`, `lib/{memcat_p,argv_split,vsprintf,rhashtable,radix-tree,string_helpers,iov_iter}.c`,
    `kernel/fork.c`, and `fs/{file,pidfs,fs_context}.c` rely on Safe C
    `v0.5.27` PR #429 (`__unsafe` on function definitions clears
    `[SC0046]`/`[SC0011]`/`[SC0042]` without changing header declarations or
    callers, while opting those function bodies out of ownership checking). The
    TUs still compile with `-mllvm -safe-c-ownership=true`, and spatial
    bounds/nullability plus plain Clang builds remain unchanged.
  - `init/do_mounts.c` wraps `#include <linux/nfs_*.h>` under
    `#ifdef CONFIG_ROOT_NFS` (unset in `safe-c-minboot.config`) and drops
    unused `#include <linux/fd.h>`; enabling `CONFIG_ROOT_NFS` will still
    require porting the NFS/SUNRPC headers.
- **Verification (Wave 14b, Safe C `v0.5.27`):**
  - `verify_tu.py` on the `13` newly enabled TUs (`obj+objtool`):
    `PASS own:13/13 spatial:13/13 plain24:13/13 plain21:13/13`.
  - All `4` `bzImage` builds link cleanly (`0` errors, `0` `modpost`
    mismatches, `0` `-Winfinite-recursion`) and boot to `INIT_BOOT_OK` under
    QEMU (`QEMU_RC=0`, clean reboot, `0` panics/Oopses/traps/`Bounds check`
    lines):

    | Build | Version | `bzImage` Bytes | `vmlinux` (`text` / `data` / `bss` / `dec`) | Incremental Warnings |
    | :--- | :--- | ---: | :--- | ---: |
    | `build-safec-own` (`621` `own=true`) | `#47` | `2,356,224` | `4,681,453` / `5,354,248` / `389,120` / `10,424,821` | `1,568` |
    | `build-safec` (`SAFEC_OWNERSHIP=n`) | `#139` | `2,356,224` | `4,681,453` / `5,354,248` / `389,120` / `10,424,821` | `2,365` |
    | `build-clang24` (`v0.5.27` plain C) | `#51` | `1,229,824` | `2,392,084` / `1,525,904` / `327,680` / `4,245,668` | `2` |
    | `build-clang` (Debian Clang 21.1.8) | `#16` | `1,205,248` | `2,375,803` / `1,525,904` / `327,680` / `4,229,387` | `2` |

  - `.tmp_safec_stubs.S` on both Safe C builds: `7,983` `.weak` stubs (`7,370`
    `type_differs` and `613` `tagof`, `23,958` lines).
  - Confirmed all `13` new `.o.cmd` files in `build-safec-own` pass
    `-mllvm -safe-c-ownership=true` without `-fno-ms-extensions`.
- **What is still not checked (honest scope of `621/621`):**
  - **Config & architecture:** Only `x86_64` `safe-c-minboot.config` (`541`
    `=y`, `0` `=m` Kconfig symbols); `defconfig`, `allmodconfig`,
    `CONFIG_ROOT_NFS`, and non-`x86_64` architectures are not built.
  - **Out-of-scope build units (`build-safec-own`, `701` `.o.cmd` files
    excluding `scripts/` and `tools/`):** `621` kernel `-fsafe-c` C TUs with
    `-mllvm -safe-c-ownership=true`, `0` with `ownership=false`, `1` generated
    `.vmlinux.export.o` stub (`-fsafe-c -mllvm -safe-c-ownership=false`), `32`
    non-`-fsafe-c` C TUs (`arch/x86/boot/` `20`,
    `arch/x86/boot/compressed/` `9`, `arch/x86/tools/` `3`), `44` `.S` assembly
    TUs, and `3` link/`llvm-objcopy` outputs (`vmlinux.o`,
    `arch/x86/boot/startup/{gdt_idt,map_kernel}.pi.o`).
  - **Opt-outs inside the `621` TUs:** `319` `#pragma clang safe_c legacy`
    directive lines in `319` files (`314` referenced in `build-safec-own`
    dependencies, mostly EOF isolation blocks for irreducible declarations);
    heuristic counts across the `621` built `.c` files at `HEAD` (excluding
    headers and `#include`d `.c` files) of `12,050` column-0 `__unsafe`
    function/declaration lines (non-block/asm/extern/semi, including helper
    wrappers), `3,994` `__unsafe { ... }` blocks, and `76` `__unsafe asm`
    lines (`17,471` total lines mentioning `__unsafe`); `111`
    `-Wunused-unsafe` pragmas across `57` files; and `8,290` `__SAFE_C__` lines
    across `1,073` files.
- **Tracked upstream & compiler issues:** `16` open and `24` closed issues
  (`#1`–`#40`) in
  [ramosian-glider/safe-c-linux](https://github.com/ramosian-glider/safe-c-linux/issues),
  including `v0.5.27` findings `#36` (`CGExpr.cpp:306` legacy inline
  flex-array crash), `#37` (`[SC0013]`/`[SC0014]` fn-ptr struct catch-22),
  `#38` (`[SC0038]` ignoring `-fno-strict-aliasing`), `#39` (`[SC0005]`
  call-return borrow on `const char *`), and `#40` (`[SC0001]` short-circuit
  `&&` invalidation on `else if`).
