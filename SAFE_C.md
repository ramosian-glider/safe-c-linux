# Building and Running Linux with Safe C

This repository contains a port of Linux `v7.4-rc5` (`x86_64`) that builds,
links, and boots to userspace `/init` under QEMU with the
[Safe C](https://safe-c-project.github.io/) compiler (`-fsafe-c`), alongside
plain Clang with the same minimal configuration.

> **Scope:** Two `x86_64` kernel configurations are annotated and tested:
> [kernel/configs/safe-c-minboot.config](kernel/configs/safe-c-minboot.config)
> (`tinyconfig` + serial console, initramfs, procfs/sysfs/devtmpfs/tmpfs; `621`
> `-fsafe-c` C TUs at `ownership=true`, `35`-test syscall stress suite) and the
> SMP VM-guest configuration (`kernel/configs/safe-c-vm.config`: SMP, PCI,
> `virtio-{pci,blk,net,rng}`, block, `ext4`/`jbd2`, `AF_INET` TCP/UDP/`UNIX`/`PACKET`,
> `futex`/`epoll`; `995` `-fsafe-c` C TUs = `619` `ownership=true` + `376`
> `ownership=false`, `17`-test SMP/`ext4`/`virtio-net` guest workload plus
> `vm_bench=1` in both TCG and KVM).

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
- **Tracked upstream & compiler issues:** `30` open and `24` closed issues
  (`#1`–`#54`) in
  [ramosian-glider/safe-c-linux](https://github.com/ramosian-glider/safe-c-linux/issues),
  including Safe C `v0.5.27` findings `#36` (with root-cause comment and
  standalone `CGExpr.cpp:306` reproducer), `#37`–`#40`, and `#41`–`#50`
  (`ExprConstant.cpp:23059`, `CGExpr.cpp:7968`, flex-array tail-padding trap,
  `__unsafe extern T arr[]` `ub = base + 0`, macro `__unsafe { ... }` ownership,
  `[SC0043]` `__sync_*`, `[SC0045]` in C mode, `void *tmp = <T *__single>`,
  `strnlen()` `__counted_by`, and `kmalloc(0)` `__alloc_size(1)`), plus upstream
  Linux `v7.4-rc5` bugs `#51` (`ext4_ext_rm_leaf()` OOB read), `#52`
  (ConnectX-4 `ioremap(4)`/8-byte read), `#53` (`rq_list_for_each_safe()` null
  deref), and `#54` (`show_cpuinfo()` `vmx_capability[5]` element-type/bounds
  mismatch).

## SMP VM-Guest Milestone (`safe-c-vm.config`, Safe C `v0.5.27`)

In addition to `safe-c-minboot.config` (which continues to build across all `4`
modes and pass the `35`-test syscall stress suite, `STRESS_OK pass=35 fail=0`),
the `x86_64` SMP VM-guest configuration (`769` `=y`, `0` `=m`; `995` kernel
`-fsafe-c` C TUs = `619` `ownership=true` + `376` `ownership=false`) builds and
passes a `17`-test guest workload (`VM_WORKLOAD_OK pass=17 fail=0`, `0` Safe C
traps, panics, or Oopses) across all `4` modes, plus `9/9` TCG and `9/9` KVM
`vm_bench=1` runs:

```sh
make O=build-vm-safec-own LLVM=1 CC="$SAFEC_BIN/clang" LD="$SAFEC_BIN/ld.lld" \
  tinyconfig safe-c-minboot.config safe-c-vm.config

make O=build-vm-safec-own LLVM=1 CC="$SAFEC_BIN/clang" LD="$SAFEC_BIN/ld.lld" \
  KCFLAGS="-fsafe-c -mllvm -safe-c-ownership=false" \
  -j"$(nproc)" bzImage

qemu-system-x86_64 \
  -kernel build-vm-safec-own/arch/x86/boot/bzImage \
  -drive file=rootfs.ext4,format=raw,if=virtio,snapshot=on \
  -netdev user,id=n0 -device virtio-net-pci,netdev=n0 \
  -device virtio-rng-pci \
  -machine pc -smp 2,sockets=2,cores=1 -m 512M -nographic -no-reboot \
  -append "console=ttyS0 earlyprintk=serial,ttyS0,115200,keep root=/dev/vda rw init=/init panic=-1 oops=panic"
```

Pass `-smp 2,sockets=2,cores=1` when ACPI is disabled so MP-table v1.4
enumerates both CPUs (`Processors: 2`, `smp: Brought up 1 node, 2 CPUs`).

### Key VM-Porting Infrastructure Additions

- **`__weak` moved to `include/linux/compiler_section_legacy.h`**, and the stale
  `#ifdef __SAFE_C__` `__weak`-stripping guard removed from `__COND_SYSCALL` in
  `arch/x86/include/asm/syscall_wrapper.h` (eliminating `45/45` `kernel/sys_ni.o`
  link duplicates and all `drivers/pci/`/`kernel/`/`mm/` `__weak` `[SC0048]`
  errors).
- **`MODULE_DEVICE_TABLE` guarded empty under `defined(__SAFE_C__) && !defined(MODULE)`**
  in `include/linux/module.h` (clearing raw `alias` `[SC0048]` errors with
  loadable modules disabled).
- **`kernel/bpf/empty_prog_array.S`** (wired in `kernel/bpf/Makefile` when
  `-fsafe-c` is active) provides the zero-initialized `40`-byte, `8`-byte-aligned
  `bpf_empty_prog_array` symbol outside C (guarded by `static_assert`s in
  `kernel/bpf/core.c`).
- **Non-union `struct lockref` under `__SAFE_C__`** (`include/linux/lockref.h`,
  `USE_CMPXCHG_LOCKREF=0` under `__SAFE_C__`, clearing `fs/dcache.c` and
  `lib/lockref.c`).
- **SMP `ownership=true` wrappers** in `arch/x86/include/asm/smp.h`
  (`raw_smp_processor_id`, `__smp_processor_id`) and `include/linux/spinlock.h`
  (`assert_spin_locked`).
- **Fixed `minboot` / VM runtime bugs**, including `mm/mmap.c`
  `__mmap_file_get_unmapped_area()` returning `0` instead of `addr` (Safe C
  refactor bug), `fs/ext4/` `s_flex_groups` double-indirection,
  `net/core/flow_dissector.c` `key->` vs `k->` typo,
  `fs/ext4/extents.c` `ext4_ext_rm_leaf()` OOB read (`#51`), and
  `arch/x86/kernel/cpu/proc.c` `show_cpuinfo()` `vmx_capability[5]` mismatch
  (`#54`).

### 4-Mode VM Matrix & Binary Size Breakdown

| Mode | `vmlinux` (bytes) | `bzImage` (bytes) | `.tmp_safec_stubs.S` | Workload (`17` tests) |
| :--- | ---: | ---: | ---: | :--- |
| `build-vm-clang24` (plain Clang 24) | `13,559,632` | `2,339,840` | n/a | `17/17 PASS` |
| `build-vm-clang` (plain Clang 21.1.8) | `13,558,960` | `2,298,880` | n/a | `17/17 PASS` |
| `build-vm-safec` (`SAFEC_OWNERSHIP=n`) | `62,875,872` | `4,805,632` | `14,853` (`13,407` td, `1,446` tagof) | `17/17 PASS` |
| `build-vm-safec-own` (`619` `own=true`) | `62,875,872` | `4,809,728` | `14,853` (`13,407` td, `1,446` tagof) | `17/17 PASS` |

`76%` (`35.8 MiB` of `+47.0 MiB`) of `vmlinux` growth is unstripped `.symtab`
(`10.03 MiB`, `13.44x`) and `.strtab` (`25.78 MiB`, `44.45x`) cross-TU metadata;
`.text` grows `2.18x` (`4.17 -> 9.12 MiB`) and `.rodata` grows `14.20x`
(`0.67 -> 9.45 MiB`). `build-safec-own` (`minboot`) now emits `8,269` `.weak`
stubs (`7,656` `type_differs`, `613` `tagof`; `vmlinux` `32,070,584` B,
`bzImage` `2,352,128` B).

### True Checked-Function Coverage (`build-vm-safec-own`, `995` Kernel `-fsafe-c` C TUs)

| Subset | Unique Funcs | Clean Checked | Block `__unsafe { }` | `__unsafe __section` | Total Checked | `unsafe_trusted` | `legacy` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `own=true` (`619` TUs) | `30,238` | `14,468` (`47.8%`) | `3,434` (`11.4%`) | `38` (`0.1%`) | `17,940` (`59.3%`) | `12,298` (`40.7%`) | `0` |
| `own=false` (`376` TUs) | `13,830` | `7,048` (`51.0%`) | `4,871` (`35.2%`) | `21` (`0.2%`) | `11,940` (`86.3%`) | `1,890` (`13.7%`) | `0` |
| **Combined (`995` TUs)** | **`44,068`** | **`21,516` (`48.8%`)** | **`8,305` (`18.8%`)** | **`59` (`0.1%`)** | **`29,880` (`67.8%`)** | **`14,188` (`32.2%`)** | **`0`** |
| Header `static inline` | `23,907` | `17,942` (`75.0%`) | `1,009` (`4.2%`) | `0` | `18,951` (`79.3%`) | `2,791` (`11.7%`) | `2,165` (`9.1%`) |

Linked `build-vm-safec-own/vmlinux` (and `build-vm-safec/vmlinux`) contains
`20,147` calls to `__safec_panic_at` across `25,220` `[tT]` symbols (`0` in
plain Clang; `10,231` across `13,831` `[tT]` symbols in `minboot`).

### Runtime Overhead (`vm_bench=1`, `3x` Interleaved Medians)

All `9/9` TCG runs and `9/9` KVM runs passed `VM_WORKLOAD_OK pass=17 fail=0`
with `0` traps, panics, or Oopses:

| Metric | TCG `clang24` | TCG `safec` | TCG `safec-own` | KVM `clang24` | KVM `safec` | KVM `safec-own` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Boot to `/init` (ms) | `1948.5` | `3409.9` (`1.75x`) | `3312.8` (`1.70x`) | `1496.2` | `1767.5` (`1.18x`) | `1704.9` (`1.14x`) |
| `getpid_200k` (`ns/op`) | `440` | `460` (`1.05x`) | `480` (`1.09x`) | `60` | `60` (`1.00x`) | `60` (`1.00x`) |
| `pipe_pingpong_20k` (`ns/rt`) | `49,203` | `63,003` (`1.28x`) | `58,603` (`1.19x`) | `118,807`* | `39,802`* | `54,203`* |
| `ext4_seq_16m` write (`MiB/s`) | `210.5` | `148.1` (`0.70x`) | `160.0` (`0.76x`) | `1999.9`* | `1999.9`* | `999.9`* |
| `ext4_seq_16m` fsync (`ms`) | `32.0` | `36.0` (`1.12x`) | `40.0` (`1.25x`) | `12.0`* | `8.0`* | `8.0`* |
| `tcp_loopback_32m` (`MiB/s`) | `117.6` | `89.9` (`0.76x`) | `89.9` (`0.76x`) | `222.2` | `222.2` (`1.00x`) | `222.2` (`1.00x`) |

\*Without HPET/PMTIMER/kvm-clock in `safe-c-vm.config`, TSC calibration is
unavailable and `CLOCK_MONOTONIC` quantizes to `4.0 ms` (`250` Hz jiffies);
sub-tick KVM `ext4_seq_16m` read/write/fsync and `pipe_pingpong_20k` show high
tick/scheduling variance (`ext4_seq_16m` read under KVM often reports `0` ns
and is omitted above; TCG reads were `1999.9` / `1999.9` / `999.9` MiB/s across
`8`–`16 ms`).
