# Rusnux source map

The directory names follow the [Linux source tree](https://github.com/torvalds/linux),
isolating vendor, SoC, and board code inside dedicated subdirectories.
Each Cargo manifest names its entry file directly. By default, the kernel
links enabled ARM64 platforms into one generic `out/rusnux.Image` and selects
the active platform from the bootloader DTB.

## Feature flags

The `init` package supports Cargo feature flags so Rusnux can be built either
as a unified multiplatform image (default) or without vendor/board crates:

- `mach-qemu-virt`: QEMU `virt` machine support
- `board-sm6125-ginkgo`: Redmi Note 8 (`SM6125` / `ginkgo`) board support
- `qcom-drivers`: Qualcomm vendor drivers (GPU/KGSL, TrustZone, IPA/WLAN, modem, audio)
- `android-compat`: Optional Android IPC device registration
- `input-drivers`: Optional generic input drivers (`rusnux-drv-input`; excluded from lean `mach-qemu-virt` builds)
- `selftests`: Embedded boot-time kernel self-tests and driver smoke checks (forwards to `rusnux-kernel-core/selftests`; exclude for a lean kernel via `cargo check -p rusnux --target aarch64-unknown-none --no-default-features --features mach-qemu-virt`)

## Finding code

| Area | Entry points |
| --- | --- |
| Boot sequence, root discovery and first process | [init/main.rs](../init/main.rs), [init/do_mounts.rs](../init/do_mounts.rs), [init/exec.rs](../init/exec.rs) |
| Block root and PID 1 | [init/do_mounts.rs](../init/do_mounts.rs), [init/main.rs](../init/main.rs), [init/exec.rs](../init/exec.rs) |
| Initial executable, ELF parsing and loading | [init/elf_files.rs](../init/elf_files.rs), [fs/binfmt_elf.rs](../fs/binfmt_elf.rs), [fs/elf_load.rs](../fs/elf_load.rs) |
| ARM64 system registers, CPU identification, barriers, cache and I/O | [sysreg.rs](../arch/arm64/include/asm/sysreg.rs), [include/asm](../arch/arm64/include/asm), [mm/mmu.rs](../arch/arm64/mm/mmu.rs) |
| ARM64 exceptions, IRQ dispatch and EL0 state | [traps.rs](../arch/arm64/kernel/traps.rs), [irq.rs](../arch/arm64/kernel/irq.rs), [process.rs](../arch/arm64/kernel/process.rs) |
| Interrupt controllers, ARM timer and preemption | [GICv2 and GICv3](../drivers/irqchip), [arm_arch_timer.rs](../drivers/clocksource/arm_arch_timer.rs), [tick-common.rs](../kernel/time/tick-common.rs) |
| SMP and synchronization | [smp.rs](../arch/arm64/kernel/smp.rs), [spinlock.rs](../kernel/locking/spinlock.rs), [once.rs](../lib/once.rs) |
| Firmware calls and ARM64 reset setup | [smccc-call.rs](../arch/arm64/kernel/smccc-call.rs), [PSCI driver](../drivers/firmware/psci/psci.rs), [psci.rs](../arch/arm64/kernel/psci.rs) |
| EL0 supervision, emergency restart and recovery tests | [kernel/watchdog.rs](../kernel/watchdog.rs), [kernel/reboot.rs](../kernel/reboot.rs), [qcom-wdt.rs](../drivers/watchdog/qcom-wdt.rs), [watchdog tests](../tools/testing/selftests/watchdog.rs) |
| SELinux policy server, AVC and selinuxfs | [security/selinux](../security/selinux), policy parsing in [ss](../security/selinux/ss) |
| SELinux task and inode hooks, xattrs and tests | [hooks.rs](../security/selinux/hooks.rs), [xattr.rs](../fs/xattr.rs), [selinuxfs.rs](../fs/selinuxfs.rs), [policy and unit tests](../tools/testing/selinux), [syscall tests](../tools/testing/selftests/syscalls/selinux.rs), [EL0 enforcement proof](../tools/testing/run-selinux.ps1) |
| Device Tree and ARM64 setup | [drivers/of/platform.rs](../drivers/of/platform.rs), [setup.rs](../arch/arm64/kernel/setup.rs), [board code](../arch/arm64/boards), [vmlinux.lds](../arch/arm64/kernel/vmlinux.lds) |
| Early userspace | [init/main.rs](../init/main.rs), [initramfs.rs](../init/initramfs.rs), [fs/exec.rs](../fs/exec.rs), [user.rs](../arch/arm64/mm/user.rs) |
| EL0 scheduling and waits | [kernel/sched/core.rs](../kernel/sched/core.rs), [kernel/sched/wait.rs](../kernel/sched/wait.rs) |
| Tasks, credentials, kernel log | [kernel/sched/core.rs](../kernel/sched/core.rs), [kernel/cred.rs](../kernel/cred.rs), [kernel/printk](../kernel/printk) |
| Page allocation, heap, process address spaces | [mm](../mm) |
| Linux syscall numbers, layouts and dispatch | [unistd.rs](../arch/arm64/include/uapi/asm/unistd.rs), [include/uapi](../include/uapi), [kernel/compat](../kernel/compat) |
| Process state and syscall implementations | [kernel/runtime.rs](../kernel/runtime.rs), [arch/arm64/kernel/sys.rs](../arch/arm64/kernel/sys.rs), [subsystem map](#system-calls) |
| Pipes and local sockets | [fs/pipe.rs](../fs/pipe.rs), [net/unix/af_unix.rs](../net/unix/af_unix.rs) |
| File encryption and verified blocks | [fs/crypto](../fs/crypto), [lib/crypto](../lib/crypto), [dm-verity.rs](../drivers/md/dm-verity.rs) |
| Block interface and GPT | [block](../block), [block/partitions/efi.rs](../block/partitions/efi.rs) |
| MMC protocol and eMMC reads | [drivers/mmc/core](../drivers/mmc/core), [block.rs](../drivers/mmc/core/block.rs), [mmc.rs](../drivers/mmc/core/mmc.rs) |
| SDHCI hardware and Qualcomm extensions | [sdhci.rs](../drivers/mmc/host/sdhci.rs), [sdhci-msm.rs](../drivers/mmc/host/sdhci-msm.rs) |
| Filesystems, pstore and virtual nodes | [fs/vfs.rs](../fs/vfs.rs), [fs/pstore/ramoops.rs](../fs/pstore/ramoops.rs), [fs/proc](../fs/proc), [fs/sysfs](../fs/sysfs), [fs/ext4](../fs/ext4), [fs/f2fs](../fs/f2fs) |
| Driver model, devtmpfs, character devices and uevents | [drivers/base](../drivers/base), [fs/char_dev.rs](../fs/char_dev.rs), [drivers/char/mem.rs](../drivers/char/mem.rs), [drivers/of/kobj.rs](../drivers/of/kobj.rs) |
| Android IPC, buffer sharing and Qualcomm audio | [drivers/android/binder](../drivers/android/binder), [drivers/android](../drivers/android), [drivers/dma-buf](../drivers/dma-buf), [sound/soc/qcom](../sound/soc/qcom) |
| Vendor-isolated drivers | [drivers/gpu/msm](../drivers/gpu/msm), [drivers/iommu/arm/arm-smmu](../drivers/iommu/arm/arm-smmu), [drivers/video/msm](../drivers/video/msm), [drivers/remoteproc/qcom](../drivers/remoteproc/qcom), [drivers/net/ipa/qcom](../drivers/net/ipa/qcom), [drivers/net/wireless/qcom](../drivers/net/wireless/qcom) |
| ABI contracts and board docs | [Documentation/ABI](ABI/README), [Documentation/boards/sm6125-ginkgo](boards/sm6125-ginkgo/ginkgo-dt-map.md) |
| Kernel self-checks and EL0 test | [init/selftests.rs](../init/selftests.rs), [kernel/selftest.rs](../kernel/selftest.rs), [tools/testing/selftests](../tools/testing/selftests) |

## System calls

The [ARM64 trap handler](../arch/arm64/kernel/traps.rs) passes the saved
registers to [entry-common.rs](../arch/arm64/kernel/entry-common.rs).
Calls such as `clone`, `execve`, `wait4` and `rt_sigreturn` can switch or
replace the saved frame. For a `read`, the [ABI dispatcher](../arch/arm64/kernel/syscall.rs)
decodes the syscall number in `x8` and arguments in `x0..x5`. The
[runtime binding](../arch/arm64/kernel/sys.rs) forwards the typed arguments
to [fs/read_write.rs](../fs/read_write.rs).

| Operation | Implementation |
| --- | --- |
| Identity, resource limits, groups, capabilities | [kernel/sys.rs](../kernel/sys.rs), [groups.rs](../kernel/groups.rs), [capability.rs](../kernel/capability.rs) |
| Process creation, image replacement, exit and wait | [kernel/fork.rs](../kernel/fork.rs), [fs/exec.rs](../fs/exec.rs), [kernel/exit.rs](../kernel/exit.rs) |
| Scheduling, signals and futexes | [kernel/sched/syscalls.rs](../kernel/sched/syscalls.rs), [signal.rs](../kernel/signal.rs), [ARM64 signal frames](../arch/arm64/kernel/signal.rs), [futex](../kernel/futex/) |
| Clocks, sleep and interval timers | [kernel/time/posix_timers.rs](../kernel/time/posix_timers.rs), [hrtimer.rs](../kernel/time/hrtimer.rs), [itimer.rs](../kernel/time/itimer.rs) |
| Syscall filters and tracing | [kernel/seccomp.rs](../kernel/seccomp.rs), [kernel/trace/trace_syscalls.rs](../kernel/trace/trace_syscalls.rs) |
| Descriptors, paths, open and close | [fs/file.rs](../fs/file.rs), [namei.rs](../fs/namei.rs), [open.rs](../fs/open.rs) |
| File I/O, metadata and device control | [fs/read_write.rs](../fs/read_write.rs), [stat.rs](../fs/stat.rs), [ioctl.rs](../fs/ioctl.rs) |
| Polling and notifications | [fs/select.rs](../fs/select.rs), [eventpoll.rs](../fs/eventpoll.rs), [eventfd.rs](../fs/eventfd.rs) |
| Mappings, protection and anonymous files | [mm/mmap_syscalls.rs](../mm/mmap_syscalls.rs), [mprotect.rs](../mm/mprotect.rs), [shmem.rs](../mm/shmem.rs) |
| Socket operations and UNIX endpoints | [net/socket.rs](../net/socket.rs), [net/unix/af_unix.rs](../net/unix/af_unix.rs) |
| User pointer validation and copy helpers | [arch/arm64/include/asm/uaccess.rs](../arch/arm64/include/asm/uaccess.rs) |

The reference for these locations is [upstream Linux v4.14](https://github.com/torvalds/linux/tree/v4.14).
Its [ARM64 mmap entry](https://github.com/torvalds/linux/blob/v4.14/arch/arm64/kernel/sys.c#L28)
converts a byte offset before calling the generic memory code. Rusnux keeps
the mapping handlers together and builds [the VMA tracker](../mm/mmap.rs)
in the separate memory crate. The newer `close_range` follows
[Linux v5.10 fs/open.c](https://github.com/torvalds/linux/blob/v5.10/fs/open.c#L1242).

To add a handler, define the ABI number and decoding in the compatibility
layer, implement the function in its subsystem and register its signature in
`forward!`. Add a regression case in [the runtime tests](../kernel/compat/selftest.rs)
or [the EL0 smoke test](../tools/testing/selftests/init-smoke/init.S).

## Boot sequence

[ARM64 entry](../arch/arm64/kernel/boot.rs) preserves the DTB pointer from
`x0`. Before accessing device registers, the [matcher](../drivers/of/platform.rs)
checks root and device `compatible` strings, parent and device `status`, and
translates `reg` through bus `ranges`. A missing or unsupported tree parks
the CPU. The [memory setup](../arch/arm64/mm/init.rs) reserves the kernel,
DTB and any QEMU initramfs before allocating pages.

- QEMU `virt` supplies PL011 and GICv2 or GICv3 resources. Without a RAM disk,
  the kernel runs [init-smoke](../init/init_smoke.rs). With one, the kernel
  reads `linux,initrd-start` and `linux,initrd-end` from `/chosen`, mounts
  the uncompressed `newc` root and executes `/bin/sh -i`.
- Supported boards are discovered via Device Tree `compatible` matching
  and registered platform callbacks. For example,
  [SM6125/ginkgo resource discovery](../arch/arm64/boards/sm6125-ginkgo/resources.rs)
  accepts the vendor combination of `qcom,trinket` and MSM ID 394 or the
  `xiaomi,ginkgo` and `qcom,sm6125` pair, validates required GICv3 and v5 SPMI
  resources, and relies on the bootloader to supply usable RAM banks and
  overlays. A missing RAM map stops boot before MMIO.

[Device Tree address translation](../drivers/of/address.rs) resolves one-cell
and two-cell resources through each parent bus. On SM6125/ginkgo, the boot CPU
publishes an immutable snapshot used by the MMU, GIC, PSCI CPU startup, SPMI,
GCC, SDHCI, GENI console, USB controller and PHY, watchdog and PS_HOLD reset.
Reserved memory supplies the splash and ramoops buffers and QSEECOM metadata.
Optional devices without usable bindings stay idle. SoC register offsets, bit
masks, PHY tuning and panel geometry stay inside their vendor/board layers.

The [eMMC boot hook](../arch/arm64/boards/sm6125-ginkgo/boot.rs) runs only
when the bootloader supplies `root=PARTLABEL=<label>`. It needs an enabled 8-bit non-removable
controller, valid HC and CQHCI windows, a host SPI and a matching GCC provider.
Both vendor and [upstream SM6125 register names](https://github.com/torvalds/linux/blob/master/arch/arm64/boot/dts/qcom/sm6125.dtsi)
are accepted. The Qualcomm driver receives translated addresses and the SPI
via `SdhciProfile::msm_v5_emmc`. Reads still use polling and PIO.

For an initramfs boot, `run_init_process` in [init/main.rs](../init/main.rs)
starts `rdinit=` or the first available init candidate as PID 1. The [scheduler](../kernel/sched/core.rs)
tracks up to 16 EL0 tasks on the boot CPU. A private [address space](../arch/arm64/mm/user.rs)
uses a 16 MiB arena with its own translation tables. A `vfork` child borrows
the parent's address space until exec or exit. [execve](../fs/exec.rs)
uses the VFS to borrow immutable executable bytes or read the file, resolves
[script interpreters](../fs/binfmt_script.rs) up to four levels deep and
loads AArch64 ET_EXEC or ET_DYN images. PID 1 and execve share this path.
The kernel maps the executable and the ELF named by `PT_INTERP` into a fresh
address space before committing the replacement. The interpreter starts
at EL0 with the main image's `AT_PHDR` and `AT_ENTRY`, its own load bias in
`AT_BASE`, and the original filename in `AT_EXECFN`. Userspace handles
relocations, shared libraries and TLS initialization from `PT_TLS`.
`TPIDR_EL0` starts at zero and follows each task across context switches.

The [arm64 vDSO](../arch/arm64/kernel/vdso/) is a one-page RX ELF shared
object built by Clang and LLD. `AT_SYSINFO_EHDR` points to its ELF header.
Time reads use the virtual counter and the same counter-zero epoch as the
kernel's time syscalls. There is no separate vvar page. The initramfs runner
uses fixed load biases in a 128 MiB user window. Anonymous `PROT_NONE`
reservations consume physical pages only when access is enabled.

For block boot, [prepare_namespace](../init/do_mounts.rs) looks up the GPT
label supplied via `root=PARTLABEL=<label>`. [init/main.rs](../init/main.rs)
uses `init=<path>` when supplied, or tries the default init paths. The
[ELF reader](../init/elf_files.rs) reads the selected executable and its
`PT_INTERP` from a read-only ext4 view of that partition. Additional mounts
and policy selection belong to userspace.

The [packaging script](../scripts/build.ps1) supplies the Android root label,
init path and PATH when invoked with `-PackBootImg -Android`. Older boot
arguments containing only `rusnux.android=1` need to be replaced with the
new parameters. The `android-compat` feature controls IPC device registration.

The `boot_root` check exercises boot argument parsing, missing labels and
read-only ext4 discovery on a synthetic RAM disk.
A successful QEMU smoke test does not establish Android boot on hardware.

## Crate boundaries

Cargo uses one workspace lockfile. Start at [Cargo.toml](../Cargo.toml) to find
the package for each build target. A directory can contain modules compiled
by different crates. The `#[path]` declarations in their entry files make
those relationships explicit.

The [ARM64 crate](../arch/arm64/lib.rs) builds the register accessors, GIC,
ARM timer and PSCI drivers. Its `sysregs` and `sync` modules re-export the
original public API for existing callers. In-tree code imports the modules
that own each operation. The [kernel entry point](../init/main.rs) wires
IRQ dispatch, the scheduler tick, EL0 supervision and reboot handling together.
The [Ginkgo board](../arch/arm64/boards/sm6125-ginkgo/lib.rs) includes the
Qualcomm hardware watchdog driver.

- [kernel/lib.rs](../kernel/lib.rs) builds the VFS and ELF parser with the
  core services. [kernel/runtime.rs](../kernel/runtime.rs) owns process state
  and includes the syscall modules in `rusnux-kernel-core`. This lets the
  handlers access private state without adding a dependency on the kernel
  crate to the filesystem, networking or memory crates.
- [mm/lib.rs](../mm/lib.rs) supplies the same allocator to core and board code.
  The `rusnux-kernel-core/global-alloc` feature forwards to `rusnux-mm`.
- [block/lib.rs](../block/lib.rs) supplies a shared block interface to the
  host driver and filesystem readers. [fs/lib.rs](../fs/lib.rs) re-exports it.
  The GPT-to-ext4 test stays in [fs/gpt.rs](../fs/gpt.rs) to keep the dependency
  directed from filesystems to block storage.
- [ipc/lib.rs](../ipc/lib.rs) exports the Android drivers and shared ioctl
  helpers. The modular pure-Rust `no_std` Binder engine (zero `.c`/`.h` files,
  zero heap allocation in `rusnux-ipc`) lives under
  [drivers/android/binder/](../drivers/android/binder), mirroring upstream
  Linux's Rust Binder module layout:
  - `mod.rs`, `defs.rs`, `error.rs`, `ring.rs`, `selftest.rs`
  - `range_alloc/mod.rs`, `allocation.rs`, `page_range.rs`, `deferred_close.rs`
  - `freeze.rs`, `node/{mod.rs,ref_table.rs}`, `thread.rs`, `process.rs`
  - `context.rs`, `transaction.rs`, `stats.rs`, `debug.rs`, `binderfs.rs`
  The shared Binder wire format lives under
  [include/uapi/linux/android](../include/uapi/linux/android). For Android
  userspace, the kernel exposes `binderfs` nodes while userspace (`init.rc` /
  `ueventd.rc`) manages `/dev/{binder,hwbinder,vndbinder}` symlinks, ownership,
  and SELinux labels.
- [fs/lib.rs](../fs/lib.rs) exports `rusnux_fs::ramoops`
  ([fs/pstore/ramoops.rs](../fs/pstore/ramoops.rs)) directly; it is no longer
  re-exported by [drivers/tty/serial/lib.rs](../drivers/tty/serial/lib.rs).
  `rusnux-fs` depends on `rusnux-drv-console` for `ConsoleDriver` /
  `ConsoleError` with no dependency cycle.
- [drivers/bus/lib.rs](../drivers/bus/lib.rs) exports the clock, I2C, power,
  RTC, SMEM and SPMI modules. Board-specific peripheral tables (splash
  geometry, `gpio_keys`, touchscreen variants, vibrator default, PMI632 WLED
  stub, audio codec table, and `SM6125_ION_HEAPS` / `ION_FLAG_CP_*` /
  `sm6125_ion_profile()`) live in
  [arch/arm64/boards/sm6125-ginkgo/peripherals.rs](../arch/arm64/boards/sm6125-ginkgo/peripherals.rs)
  rather than in generic drivers (`drivers/video/`, `drivers/input/`,
  `drivers/dma-buf/ion.rs`, `sound/soc/qcom/`). Generic ABI interface
  definitions live in [Documentation/ABI/](ABI/README); see the
  [compatibility matrix](android-compat-matrix.md) and
  [SM6125/ginkgo MIUI profile](boards/sm6125-ginkgo/miui-v12.5.2-profile.md)
  for current source paths and device-specific notes.

## MMC storage

[drivers/mmc/lib.rs](../drivers/mmc/lib.rs) keeps the `rusnux_drv_storage`
imports used by the boards. A read through `BlockDevice` follows this path.

1. [core/block.rs](../drivers/mmc/core/block.rs) splits requests into groups
   of up to 64 sectors and retries a failed CMD18 one sector at a time.
2. [core/mmc.rs](../drivers/mmc/core/mmc.rs) handles card identification,
   bootloader handoff and timing negotiation. [core/card.rs](../drivers/mmc/core/card.rs)
   tracks the card state, addressing mode and capacity.
3. [MmcHostOps](../drivers/mmc/core/host.rs) passes commands and optional
   read buffers to the controller. The core forbids unsafe code.
4. [host/sdhci.rs](../drivers/mmc/host/sdhci.rs) encodes commands, polls the
   controller, transfers data through PIO and records diagnostics. It also
   defines the 32-bit and 64-bit ADMA2 descriptors. CQHCI checks and disables
   inherited command queueing before PIO.

Run the protocol and read-only tests on the development machine with
`cargo test --locked -p rusnux-drv-storage --target x86_64-pc-windows-msvc`.
The [test host](../drivers/mmc/core/tests.rs) simulates command responses
without accessing the phone.

## Building and testing

Run from the workspace root in PowerShell. See [README.md](../README.md) for the toolchain.

```powershell
cargo check --workspace --locked
.\scripts\build.ps1
.\tools\testing\run-qemu.ps1
.\tools\testing\run-busybox.ps1 -Test -NoBuild -Trace
.\tools\testing\run-busybox.ps1 -Test -NoBuild -GicVersion 3
python scripts/lint.py
cargo doc --workspace --locked --no-deps
```

For a host-side DTB check, compile the matcher with a host Rust compiler.
Pass the byte offset as a second argument for a concatenated DTB file.

```powershell
rustc --edition 2021 tools/testing/check-dtb.rs -o target/check-dtb.exe
qemu-system-aarch64 -M virt,dumpdtb=target/virt.dtb -cpu cortex-a53 -m 512M -nographic
.\target\check-dtb.exe target/virt.dtb
python tools/testing/test-device-tree.py target/check-dtb.exe
```

The [host regression suite](../tools/testing/test-device-tree.py) also accepts
`--stock ..\devices\redminote8` when the reference firmware is available.
It checks DTB 8, copies the SDCC1 status from DTBO 14 into a temporary tree,
then relocates the bus above 4 GiB and changes the SPI. This reproduces one
overlay property for testing. The bootloader applies the full overlay on a phone.

The build embeds an EL0 test assembled from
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

The [lint runner](../scripts/lint.py) runs Clippy on the ARM64 workspace
and adds the Linux `missing_docs` warning for this audit. It keeps the detailed
reports in `target/lint/` so routine builds stay readable. Warnings are
reported separately from errors. The [Clippy configuration](../.clippy.toml)
checks private items. Linux-specific replacements for C string helpers and
its debug macro are omitted because those APIs do not exist here.
