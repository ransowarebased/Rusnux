# Rusnux source map

The directory names follow the [Linux source tree](https://github.com/torvalds/linux).
Each Cargo manifest names its entry file directly. Package names, board features
and the public Rust imports stay stable as files move between directories.

## Finding code

| Area | Entry points |
| --- | --- |
| Boot sequence, traps, platform checks | [init/main.rs](../init/main.rs), [traps.rs](../init/traps.rs), [qemu.rs](../init/qemu.rs), [ginkgo.rs](../init/ginkgo.rs) |
| AArch64 CPU, exceptions, translation tables | [arch/arm64/kernel](../arch/arm64/kernel), [arch/arm64/mm](../arch/arm64/mm) |
| Board profiles and linker scripts | [arch/arm64/boards](../arch/arm64/boards) |
| Tasks, credentials, kernel log | [kernel/sched/core.rs](../kernel/sched/core.rs), [kernel/cred.rs](../kernel/cred.rs), [kernel/printk](../kernel/printk) |
| Page allocation, heap, process address spaces | [mm](../mm) |
| Linux syscall numbers, layouts and dispatch | [unistd.rs](../arch/arm64/include/uapi/asm/unistd.rs), [include/uapi](../include/uapi), [kernel/compat](../kernel/compat) |
| Runtime state, syscall handlers and ELF loading | [kernel/syscall](../kernel/syscall), [fs/binfmt_elf.rs](../fs/binfmt_elf.rs) |
| Pipes and local sockets | [fs/pipe.rs](../fs/pipe.rs), [net/unix/af_unix.rs](../net/unix/af_unix.rs) |
| Block interface, GPT and eMMC | [block](../block), [block/partitions/efi.rs](../block/partitions/efi.rs), [drivers/mmc/host](../drivers/mmc/host) |
| Filesystems and virtual nodes | [fs/vfs.rs](../fs/vfs.rs), [fs/proc](../fs/proc), [fs/sysfs](../fs/sysfs), [fs/ext4](../fs/ext4), [fs/f2fs](../fs/f2fs) |
| Android IPC, buffer sharing and audio | [drivers/android](../drivers/android), [drivers/dma-buf](../drivers/dma-buf), [sound/soc/qcom](../sound/soc/qcom) |
| Kernel self-checks and EL0 test | [init/selftests.rs](../init/selftests.rs), [kernel/selftest.rs](../kernel/selftest.rs), [tools/testing/selftests](../tools/testing/selftests) |

## Crate boundaries

Cargo uses one workspace lockfile. Start at [Cargo.toml](../Cargo.toml) to find
the package for each build target. A directory can contain modules compiled
by different crates. The `#[path]` declarations in their entry files make
those relationships explicit.

- [kernel/lib.rs](../kernel/lib.rs) builds the VFS and ELF parser with the
  core services. [kernel/syscall/mod.rs](../kernel/syscall/mod.rs) owns the
  descriptor tables, pipes and UNIX sockets. Keep the `SyscallHandler` trait
  implementation together in [handler.rs](../kernel/syscall/handler.rs).
- [mm/lib.rs](../mm/lib.rs) supplies the same allocator to core and board code.
  The `rusnux-kernel-core/global-alloc` feature forwards to `rusnux-mm`.
- [block/lib.rs](../block/lib.rs) supplies a shared block interface to the
  host driver and filesystem readers. [fs/lib.rs](../fs/lib.rs) re-exports it.
  The GPT-to-ext4 test stays in [fs/gpt.rs](../fs/gpt.rs) to keep the dependency
  directed from filesystems to block storage.
- [ipc/lib.rs](../ipc/lib.rs) exports the Android drivers. The shared Binder
  wire format lives under [include/uapi/linux/android](../include/uapi/linux/android).
- [drivers/bus/lib.rs](../drivers/bus/lib.rs) exports the clock, I2C, power,
  RTC, SMEM and SPMI modules. The `subsystem` strings in the MIUI contract table
  are stable identifiers. See the [compatibility matrix](miui-compat-matrix.md)
  for current source paths.

## Building and testing

Run from the workspace root in PowerShell. See [README.md](../README.md) for the toolchain.

```powershell
cargo check --workspace --locked
cargo check --workspace --locked --no-default-features --features rusnux/board-sm6125-ginkgo
.\scripts\build.ps1 -Board all
.\tools\testing\run-qemu.ps1
python scripts/lint.py
cargo doc --workspace --locked --no-deps
```

Select one board per Cargo invocation. The build script selects both in
sequence. QEMU builds assemble the EL0 test into Cargo's `OUT_DIR` from
[init.S](../tools/testing/selftests/init-smoke/init.S) and its linker script.
The QEMU run should report both a zero exit from `init-smoke` and successful
kernel tests. This follows the [Linux selftest layout](https://docs.kernel.org/dev-tools/kselftest.html)
for user programs. Tests that require hardware still need separate validation.

## Rust lints

The workspace maps the Rust and Clippy flags in the
[Linux Makefile](https://github.com/torvalds/linux/blob/master/Makefile)
to Cargo lint tables. Every package inherits them. Non-ASCII identifiers
and implicit unsafe operations inside unsafe functions fail the build.
Rustdoc checks crate documentation and unescaped backticks.

The [lint runner](../scripts/lint.py) runs Clippy on both board configurations
and adds the Linux `missing_docs` warning for this audit. It keeps the detailed
reports in `target/lint/` so routine builds stay readable. Warnings are
reported separately from errors. The [Clippy configuration](../.clippy.toml)
checks private items. Linux-specific replacements for C string helpers and
its debug macro are omitted because those APIs do not exist here.
