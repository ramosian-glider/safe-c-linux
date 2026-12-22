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

1. **Install the Safe C toolchain** (tested with `Safe C 0.5.22`, Clang 24)
   following the [Safe C installation guide](https://safe-c-project.github.io/docs/install/):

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

Per-directory Makefiles opt `495` C translation units (out of `623` in this
configuration, `79.5%`) into full ownership checking (`-mllvm -safe-c-ownership=true` via
`SAFEC_OWNERSHIP_<unit>.o := y`), while remaining units compile with spatial
bounds, nullability, and termination safety (`-mllvm -safe-c-ownership=false`):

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
  `-mllvm -safe-c-ownership=true` incrementally (`495` C units enabled); shared
  headers isolate irreducible C globals/structs/pointer-to-pointer declarations
  at EOF under `#pragma clang safe_c legacy` while keeping scalar `extern`
  declarations annotated with `__unsafe extern` above `legacy`.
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
