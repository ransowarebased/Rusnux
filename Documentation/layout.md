# Rusnux source map

Directory and file names follow the Linux source tree: a file sits where Linux
keeps the same responsibility, under the Linux name, with `.rs` in place of `.c`
or `.h`. Where a Linux name conflicts with a Rust convention, Rust wins: a file
or directory declared with `mod` uses `_` where Linux has `-`
(`irq-gic-v3.c` -> `irq_gic_v3.rs`). Names that still carry a hyphen are pending
rename. The reference is [upstream Linux v4.14](https://github.com/torvalds/linux/tree/v4.14),
current mainline for what v4.14 lacks, and the Qualcomm msm-4.14 vendor tree for
downstream drivers. Only paths, names and the division of responsibility are
mirrored; no Linux code is used. See [the path table](#rusnux-path---linux-path)
and [what is still mixed](#responsibility-mismatches-still-open).
Each Cargo manifest names its entry file directly.

Rusnux builds two kernel images. The ARM64 build links the enabled platforms
into one generic `out/rusnux.Image` and selects the active platform from the
bootloader DTB. The x86-64 build is a UEFI executable, `BOOTX64.EFI`, built
from [arch/x86](../arch/x86). Both images link `rusnux-kernel-core`,
`rusnux-mm`, `rusnux-fs`, `rusnux-tty`, `rusnux-arch`, and `rusnux-uapi`,
sharing system calls, scheduler, `sigaltstack`, and `rseq` while keeping
architecture entry, paging, signal frames, and device setup isolated under
`arch/arm64/` and `arch/x86/`.

## Feature flags

The `rusnux-arch-x86` package selects its boot profile with `uefi-boot`
(firmware handoff), `userspace` (ring 3 processes and the RAM test suite) and
`disk-root` (ISO root and writable SATA disk). For ARM64, the `init` package supports Cargo feature flags so Rusnux can be built either
as a unified multiplatform image (default) or without vendor/board crates:

- `mach-qemu-virt`: QEMU `virt` machine support
- `board-sm6125-ginkgo`: Redmi Note 8 (`SM6125` / `ginkgo`) board support
- `qcom-drivers`: Qualcomm vendor drivers (GPU/KGSL, TrustZone, IPA/WLAN, modem, audio)
- `android-compat`: Optional Android IPC device registration
- `input-drivers`: Optional generic input drivers (`rusnux-drv-input`; excluded from lean `mach-qemu-virt` builds)
- `selftests`: Embedded boot-time kernel self-tests and driver smoke checks (forwards to `rusnux-kernel-core/selftests`; exclude for a lean kernel via `cargo check -p rusnux --target aarch64-unknown-none --no-default-features --features mach-qemu-virt`)

## Source map

[rusnux.rs](../rusnux.rs) is the integration crate root. It registers task-bound
modules from each subsystem and exports the [kernel API](../kernel/lib.rs).
Signal frames live in [signal.rs](../arch/arm64/kernel/signal.rs) and
[signal_64.rs](../arch/x86/kernel/signal_64.rs), selected by [arch/lib.rs](../arch/lib.rs),
and private address spaces in [mm/memory.rs](../mm/memory.rs). Subsystem crates
declare what their system calls need from the calling task as traits, and
[runtime.rs](../kernel/runtime.rs), [fork.rs](../kernel/fork.rs) and
[cred.rs](../kernel/cred.rs) implement them.

| Directory | Contents |
| --- | --- |
| `arch/` | architecture facade (`lib.rs`, with the W^X RAM split), userspace ABI selection |
| `arch/arm64/` | `kernel/` (head, entry, traps, irq, process, signal, sys, syscall, smp, setup, devtree, vDSO), `mm/`, `include/asm/`, `boards/` |
| `arch/x86/` | `mod.rs` (`BOOTX64` crate root), `lib.rs` (HAL), `boot/` (the `BOOTX64` manifest, `main.rs`, `pe.rs`), `entry/` (`entry_64.rs`), `include/asm/` (`apicdef.rs`, `archrandom.rs`, `ptrace.rs` and CPU primitives), `kernel/` (unified runner, `apic/`, `irq.rs`, console, disk-root setup, signal frames, `arch_prctl`, TSC, reboot), `mm/` (`init.rs`, `pgtable.rs`), `pci/` |
| `block/` | block device trait, `bio` byte reads, `ioprio`, `partitions/efi` |
| `drivers/` | `android/` (Binder, ashmem), `ata/` (AHCI), `dma-buf/ion/`, `base/`, `block/brd`, `char/`, `clk/`, `clocksource/`, `crypto/msm/`, `firmware/`, `gpu/{msm,drm/msm}/`, `i2c/busses/`, `iio/`, `input/`, `iommu/`, `irqchip/`, `md/`, `misc/`, `mmc/{core,host}/`, `net/` (including `wireless/qcom/qcacld-3.0/`), `of/`, `phy/qualcomm/`, `power/supply/`, `rpmsg/`, `rtc/`, `soc/qcom/`, `spmi/`, `tty/`, `usb/{dwc3,gadget}/`, `video/{backlight,fbdev}/`, `watchdog/` |
| `fs/` | VFS and syscall handlers, `proc/`, `sysfs/`, `ext4/`, `f2fs/`, `isofs/`, `squashfs/`, `overlayfs/`, `crypto/`, `pstore/` |
| `include/` | `linux/` (kernel-internal interfaces), `uapi/` (userspace ABI) |
| `init/` | entry point, root discovery, initramfs, first process |
| `kernel/` | `sched/`, `time/`, `futex/`, `locking/`, `printk/`, `trace/`, `entry/`, `bpf/`, `cgroup/` and core services (fork, exit, signal, `rseq`, sys, seccomp, nsproxy) |
| `lib/` | `crc32/`, `crypto/`, `fonts/`, `xz/`, `kfifo`, `once`, `regio` |
| `mm/` | page allocator, heap (`slob`), VMA tracker, private address spaces, `shmem` (tmpfs), memory syscalls |
| `net/` | `core/` (skbuff, rtnetlink), `ipv4/`, `netlink/`, `unix/`, `socket` |
| `security/` | `selinux/` |
| `sound/soc/qcom/` | ASoC codec tables and the audio crate entry |
| `tools/` | host tools, `testing/selftests/`, `boards/`, `re/` |

## Finding code

| Area | Entry points |
| --- | --- |
| x86-64 EFI entry, PE `.text` W^X and ring transitions | [mod.rs](../arch/x86/mod.rs), [boot/main.rs](../arch/x86/boot/main.rs), [boot/pe.rs](../arch/x86/boot/pe.rs), [boot/tty.rs](../arch/x86/boot/tty.rs), [entry_64.rs](../arch/x86/entry/entry_64.rs), [mm/init.rs](../arch/x86/mm/init.rs) |
| x86-64 unified runner, console, signals and entropy | [kernel/mod.rs](../arch/x86/kernel/mod.rs), [console.rs](../arch/x86/kernel/console.rs), [signal_64.rs](../arch/x86/kernel/signal_64.rs), [process_64.rs](../arch/x86/kernel/process_64.rs), [archrandom.rs](../arch/x86/include/asm/archrandom.rs) |
| x86-64 local APIC, timer tick and preemption | [apic/](../arch/x86/kernel/apic), [irq.rs](../arch/x86/kernel/irq.rs), [tick_common.rs](../kernel/time/tick_common.rs) |
| x86-64 storage and root filesystem | [pci/direct.rs](../arch/x86/pci/direct.rs), [ahci.rs](../drivers/ata/ahci.rs), [bio.rs](../block/bio.rs), [isofs](../fs/isofs/inode.rs), [squashfs](../fs/squashfs/super.rs), [xz](../lib/xz/xz_dec_stream.rs), [overlayfs](../fs/overlayfs/namei.rs), [setup.rs](../arch/x86/kernel/setup.rs) |
| Boot sequence, exception setup, root discovery and first process | [init/main.rs](../init/main.rs), [traps.rs](../arch/arm64/kernel/traps.rs), [init/do_mounts.rs](../init/do_mounts.rs), [init/exec.rs](../init/exec.rs) |
| Initial executable, ELF parsing and loading | [init/elf_files.rs](../init/elf_files.rs), [fs/binfmt_elf.rs](../fs/binfmt_elf.rs), [fs/elf_load.rs](../fs/elf_load.rs) |
| ARM64 system registers, CPU identification, barriers, cache and I/O | [sysreg.rs](../arch/arm64/include/asm/sysreg.rs), [include/asm](../arch/arm64/include/asm), [mm/proc.rs](../arch/arm64/mm/proc.rs) |
| ARM64 page tables, kernel mapping and W^X check | [mmu.rs](../arch/arm64/mm/mmu.rs), [fault.rs](../arch/arm64/mm/fault.rs), [paging.rs](../arch/arm64/mm/paging.rs), [ptdump.rs](../arch/arm64/mm/ptdump.rs), [sections.rs](../arch/arm64/include/asm/sections.rs), [vmlinux.lds](../arch/arm64/kernel/vmlinux.lds), [arch/lib.rs](../arch/lib.rs) |
| ARM64 vectors, exceptions, IRQ dispatch and EL0 state | [entry.rs](../arch/arm64/kernel/entry.rs), [traps.rs](../arch/arm64/kernel/traps.rs), [irq.rs](../arch/arm64/kernel/irq.rs), [process.rs](../arch/arm64/kernel/process.rs), [processor.rs](../arch/arm64/include/asm/processor.rs) |
| Interrupt controllers, ARM timer and preemption | [GICv2 and GICv3](../drivers/irqchip), [arm_arch_timer.rs](../drivers/clocksource/arm_arch_timer.rs), [tick_common.rs](../kernel/time/tick_common.rs) |
| SMP and synchronization | [smp.rs](../arch/arm64/kernel/smp.rs), [spinlock.rs](../kernel/locking/spinlock.rs), [once.rs](../lib/once.rs) |
| Firmware calls and ARM64 reset setup | [smccc-call.rs](../arch/arm64/kernel/smccc-call.rs), [PSCI driver](../drivers/firmware/psci.rs), [psci.rs](../arch/arm64/kernel/psci.rs) |
| EL0 supervision, emergency restart and recovery tests | [kernel/watchdog.rs](../kernel/watchdog.rs), [kernel/reboot.rs](../kernel/reboot.rs), [qcom_wdt.rs](../drivers/watchdog/qcom_wdt.rs), [watchdog tests](../tools/testing/selftests/watchdog.rs) |
| SELinux policy server, AVC and selinuxfs | [security/selinux](../security/selinux), policy parsing in [ss](../security/selinux/ss) |
| SELinux task and inode hooks, xattrs and tests | [hooks.rs](../security/selinux/hooks.rs), [xattr.rs](../fs/xattr.rs), [selinuxfs_vfs.rs](../security/selinux/selinuxfs_vfs.rs), [policy and unit tests](../tools/testing/selftests/selinux), [syscall tests](../tools/testing/selftests/syscalls/selinux.rs), [EL0 enforcement proof](../tools/testing/run-selinux.ps1) |
| Device Tree and ARM64 setup | [devtree.rs](../arch/arm64/kernel/devtree.rs), [setup.rs](../arch/arm64/kernel/setup.rs), [board code](../arch/arm64/boards), [vmlinux.lds](../arch/arm64/kernel/vmlinux.lds) |
| Early userspace | [init/main.rs](../init/main.rs), [initramfs.rs](../init/initramfs.rs), [fs/exec.rs](../fs/exec.rs), [mm/memory.rs](../mm/memory.rs) |
| Tasks, scheduling and waits | [kernel/sched/core.rs](../kernel/sched/core.rs), [kernel/sched/wait.rs](../kernel/sched/wait.rs), [kernel/cred.rs](../kernel/cred.rs), [kernel/printk](../kernel/printk) |
| Page allocation, heap, process address spaces | [mm](../mm) |
| Linux syscall numbers, layouts and dispatch | [unistd.rs](../include/uapi/asm_generic/unistd.rs), [unistd_64.rs](../include/uapi/asm_x86/unistd_64.rs), [include/uapi](../include/uapi), [user.rs](../kernel/entry/user.rs), [include/linux/syscalls.rs](../include/linux/syscalls.rs) |
| Process state and syscall implementations | [kernel/runtime.rs](../kernel/runtime.rs), [include/linux/sched.rs](../include/linux/sched.rs), [kernel/syscalls.rs](../kernel/syscalls.rs), [subsystem map](#system-calls) |
| Pipes and local sockets | [fs/pipe.rs](../fs/pipe.rs), [net/unix/af_unix.rs](../net/unix/af_unix.rs) |
| File encryption and verified blocks | [fs/crypto](../fs/crypto), [lib/crypto](../lib/crypto), [dm_verity_target.rs](../drivers/md/dm_verity_target.rs) |
| Block interface and GPT | [block](../block), [block/partitions/efi.rs](../block/partitions/efi.rs) |
| MMC protocol and eMMC reads | [drivers/mmc/core](../drivers/mmc/core), [block.rs](../drivers/mmc/core/block.rs), [mmc.rs](../drivers/mmc/core/mmc.rs) |
| SDHCI hardware and Qualcomm extensions | [sdhci.rs](../drivers/mmc/host/sdhci.rs), [sdhci_msm.rs](../drivers/mmc/host/sdhci_msm.rs) |
| Filesystems, pstore and virtual nodes | [fs/vfs.rs](../fs/vfs.rs), [fs/namespace.rs](../fs/namespace.rs), [mm/shmem.rs](../mm/shmem.rs), [fs/pstore/ram.rs](../fs/pstore/ram.rs), [fs/proc](../fs/proc), [fs/sysfs](../fs/sysfs), [fs/ext4](../fs/ext4), [fs/f2fs](../fs/f2fs) |
| Driver model, devtmpfs, character devices and uevents | [drivers/base](../drivers/base), [fs/char_dev.rs](../fs/char_dev.rs), [drivers/char/mem.rs](../drivers/char/mem.rs), [drivers/of/kobj.rs](../drivers/of/kobj.rs) |
| Android IPC, buffer sharing and tests | [drivers/android](../drivers/android), [drivers/android/binder](../drivers/android/binder), [ashmem](../drivers/android/ashmem.rs), [ION](../drivers/dma-buf/ion), [binder_blocking_test.c](../tools/testing/selftests/drivers/android/binder_blocking_test.c) |
| Qualcomm GPU, display and audio | [drivers/gpu/msm](../drivers/gpu/msm), [drivers/gpu/drm/msm](../drivers/gpu/drm/msm), [drivers/iommu](../drivers/iommu), [sound/soc/qcom](../sound/soc/qcom), [adsprpc.rs](../drivers/char/adsprpc.rs) |
| Qualcomm firmware, remote processors and networking | [drivers/firmware](../drivers/firmware), [drivers/soc/qcom](../drivers/soc/qcom), [drivers/net/ipa](../drivers/net/ipa), [qcacld-3.0](../drivers/net/wireless/qcom/qcacld-3.0) |
| ABI contracts and board docs | [Documentation/ABI](ABI/README), [Documentation/boards/sm6125-ginkgo](boards/sm6125-ginkgo/ginkgo-dt-map.md) |
| Kernel self-checks and EL0 tests | [init/selftests.rs](../init/selftests.rs), [init_smoke.rs](../init/init_smoke.rs), [tools/testing/selftests](../tools/testing/selftests) |

## System calls

Both architectures enter system calls through `do_syscall` in
[kernel/entry/user.rs](../kernel/entry/user.rs). ARM64 calls it from `on_svc` in
the [trap handlers](../arch/arm64/kernel/traps.rs) and x86-64 from `on_syscall`
in the [unified runner](../arch/x86/kernel/mod.rs). Each `TrapFrame` supplies
the number and six arguments: `x8` and `x0..x5` on ARM64; `RAX` and `RDI`,
`RSI`, `RDX`, `R10`, `R8`, `R9` on x86-64.

Calls such as `clone`, `execve`, `wait4` and `rt_sigreturn` can switch or
replace the saved frame and are handled in `user.rs`. For a `read`, the
[ABI dispatcher](../kernel/compat/dispatch.rs) matches the number against the
table that [arch/abi.rs](../arch/abi.rs) selects. The
[runtime binding](../kernel/syscalls.rs) forwards the typed arguments to the
syscall handler and transfer helpers in [fs/read_write.rs](../fs/read_write.rs).

| Operation | Implementation |
| --- | --- |
| Identity, resource limits, groups, capabilities | [kernel/sys.rs](../kernel/sys.rs), [groups.rs](../kernel/groups.rs), [capability.rs](../kernel/capability.rs) |
| Process creation, image replacement, exit and wait | [kernel/fork.rs](../kernel/fork.rs), [fs/exec.rs](../fs/exec.rs), [kernel/exit.rs](../kernel/exit.rs) |
| Scheduling, signals, `rseq` and futexes | [kernel/sched/syscalls.rs](../kernel/sched/syscalls.rs), [signal.rs](../kernel/signal.rs), [rseq.rs](../kernel/rseq.rs), signal frames ([ARM64](../arch/arm64/kernel/signal.rs), [x86-64](../arch/x86/kernel/signal_64.rs)), [futex](../kernel/futex/) |
| Clocks, sleep and interval timers | [posix_timers.rs](../kernel/time/posix_timers.rs), [hrtimer.rs](../kernel/time/hrtimer.rs), [itimer.rs](../kernel/time/itimer.rs) |
| Syscall filters and tracing | [kernel/seccomp.rs](../kernel/seccomp.rs), [kernel/trace/trace_syscalls.rs](../kernel/trace/trace_syscalls.rs) |
| Namespaces, cgroups and BPF | [nsproxy.rs](../kernel/nsproxy.rs), [kernel/cgroup](../kernel/cgroup), [kernel/bpf](../kernel/bpf) |
| Descriptors, paths, open and close | [fs/file.rs](../fs/file.rs), [namei.rs](../fs/namei.rs), [open.rs](../fs/open.rs) |
| File I/O, metadata and device control | [fs/read_write.rs](../fs/read_write.rs), [stat.rs](../fs/stat.rs), [ioctl.rs](../fs/ioctl.rs) |
| Mounts | [fs/namespace.rs](../fs/namespace.rs) |
| Polling and notifications | [fs/select.rs](../fs/select.rs), [eventpoll.rs](../fs/eventpoll.rs), [eventfd.rs](../fs/eventfd.rs) |
| Mappings, protection and anonymous files | [mm/mmap.rs](../mm/mmap.rs), [mprotect.rs](../mm/mprotect.rs), [memfd.rs](../mm/memfd.rs) |
| Socket operations and UNIX endpoints | [net/socket.rs](../net/socket.rs), [net/unix/af_unix.rs](../net/unix/af_unix.rs) |
| User pointer validation and copy helpers | [lib/usercopy.rs](../lib/usercopy.rs), [include/linux/uaccess.rs](../include/linux/uaccess.rs) |

Linux's [ARM64 mmap entry](https://github.com/torvalds/linux/blob/v4.14/arch/arm64/kernel/sys.c#L28)
converts a byte offset before calling the generic memory code. Rusnux keeps
the mapping handlers in [mm/mmap.rs](../mm/mmap.rs) and the VMA tracker in
[mm/vma.rs](../mm/vma.rs), both in the memory crate. The newer `close_range` follows
[Linux v5.10 fs/open.c](https://github.com/torvalds/linux/blob/v5.10/fs/open.c#L1242).

To add a handler, define the ABI numbers in `include/uapi/`, decode them in the
shared dispatcher, implement the function in its subsystem and register its
signature in `forward!`. Add a regression case in
[the runtime tests](../tools/testing/selftests/syscalls/runtime.rs).

## Boot sequence

### x86-64

The firmware loads [efi_main](../arch/x86/boot/main.rs), which sets up COM1,
extracts the PE32+ `.text` and `.data` ranges via [boot/pe.rs](../arch/x86/boot/pe.rs),
takes the memory map and exits boot services. Without the `userspace` feature
it stops there. With `userspace`, [mm/init.rs](../arch/x86/mm/init.rs)
switches to a 2 MiB kernel stack, initializes `GLOBAL_HEAP` and `PMM`, builds
a `UserLayout` (including the real PE32+ sections and GOP framebuffer),
activates boot `CR3`, sets `CR0.WP`, and verifies live-`CR3` W^X on every page of
the image: `.text` is `RO+X`, `.data` `RW+NX`, and everything else (PE headers,
`.rdata`, `.eh_frame`, `.reloc`) `RO+NX`. It also checks a stack and a heap page
(`RW+NX`). The [unified runner](../arch/x86/kernel/mod.rs) registers
[console.rs](../arch/x86/kernel/console.rs), installs the GDT, IDT and
`SYSCALL` MSRs from [entry_64.rs](../arch/x86/entry/entry_64.rs), routes system
calls to `do_syscall` and ring 3 faults to `child_fault`, and calibrates the
[local APIC timer](../arch/x86/kernel/apic/local_apic.rs) against the TSC. The APIC runs in
x2APIC mode if the CPU has it, else in xAPIC mode. Each process runs under the
shared 10 ms [scheduler tick](../kernel/time/tick_common.rs), which
[irq.rs](../arch/x86/kernel/irq.rs) dispatches. System calls run with interrupts
enabled: a tick that interrupts one is handled on its return to ring 3, so the
kernel itself is not preempted. While every task waits, `irq::idle_us` halts the
CPU until a one-shot timer interrupt. Ticks are due at fixed multiples of the
period on the TSC clock, so these waits do not move them, and `irq::probe` checks
that at boot. Exception and interrupt handlers, and the
kernel between processes, run with interrupts masked. The RAM profile executes the
13 embedded cases via `prepare_init` / `end_init_with_root`. The `disk-root`
profile [finds the AHCI controller](../arch/x86/pci/direct.rs),
[mounts the SquashFS layers and save disk](../arch/x86/kernel/setup.rs)
(with `OverlayFs` registered as a `SyncTarget`, `ProcFs` serving
`/proc/self/mountinfo` and `devtmpfs` on `/dev`) and starts `/bin/dash` as PID 1. Both run on one CPU.
See the [storage guide](../tools/testing/x86_64/storage.md) for the disk layout
and limits.

### ARM64

[ARM64 entry](../arch/arm64/kernel/head.rs) preserves the DTB pointer from
`x0`, and `kernel_entry` installs the exception handlers with `trap_init` from
[traps.rs](../arch/arm64/kernel/traps.rs). Before accessing device registers, the [matcher](../arch/arm64/kernel/devtree.rs)
checks root and device `compatible` strings, parent and device `status`, and
translates `reg` through bus `ranges`. A missing or unsupported tree parks
the CPU. The [memory setup](../arch/arm64/mm/init.rs) reserves the kernel,
DTB and any QEMU initramfs before allocating pages. The
[kernel mapping](../arch/arm64/mm/paging.rs) makes `.text` `RO+X`, the constants
from `.rodata` through `.dynamic` `RO+NX` and the rest of RAM `RW+NX`.
[ptdump.rs](../arch/arm64/mm/ptdump.rs) reads back the live tables for every
image page and the current stack, then logs `arm64 W^X verified` or the first
violation.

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
tracks up to 16 EL0 tasks on the boot CPU. A private [address space](../mm/memory.rs)
uses a 32 MiB arena with its own translation tables. A `vfork` child borrows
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
the package for each build target. A crate's `Cargo.toml` and `lib.rs` play the
part of a Linux `Makefile`: the entry file lists the files of the crate. `pub
use` lines give module names (`rusnux_fs::ramoops`, `rusnux_mm::heap`) that
differ from file names (`pstore/ram.rs`, `slob.rs`).
Package names are short nicknames where the root is a whole directory:
`rusnux-drv-bus` is [drivers/](../drivers/lib.rs), `rusnux-drv-modem` is
`drivers/soc/qcom`, `rusnux-drv-console` is `drivers/tty/serial` and
`rusnux-drv-trustzone` is `drivers/firmware/qcom`.

The [ARM64 crate](../arch/arm64/lib.rs) builds the register accessors, GIC,
ARM timer and PSCI drivers. Its `sysregs` and `sync` modules re-export the
original public API for existing callers. In-tree code imports the modules
that own each operation. `rusnux-arm64-mm`, `-process` and `-traps` depend
directly on `rusnux-kernel-core`; `init` depends on them, and the `rusnux-arch`
facade does not re-export them. The [kernel entry point](../init/main.rs) calls
`traps::trap_init`, which installs the exception handlers, and drives the
scheduler tick, EL0 supervision and reboot handling.
The [Ginkgo board](../arch/arm64/boards/sm6125-ginkgo/lib.rs) includes the
Qualcomm hardware watchdog driver.

- [kernel/lib.rs](../kernel/lib.rs) is the public face of
  `rusnux-kernel-core`. [include/linux/sched.rs](../include/linux/sched.rs)
  defines task IDs, states and wait requests.
  [kernel/runtime.rs](../kernel/runtime.rs) owns process state. The filesystem,
  networking and memory crates reach it through the traits they declare, so
  they do not depend on the kernel crate.
- [mm/lib.rs](../mm/lib.rs) supplies the same allocator to core and board code.
  The `rusnux-kernel-core/global-alloc` feature forwards to `rusnux-mm`.
- [block/lib.rs](../block/lib.rs) supplies a shared block interface to the
  host driver and filesystem readers. [fs/lib.rs](../fs/lib.rs) re-exports it.
  The GPT-to-ext4 test stays in [tools/testing/selftests/filesystems/gpt.rs](../tools/testing/selftests/filesystems/gpt.rs) to keep the dependency
  directed from filesystems to block storage.
- [drivers/android/lib.rs](../drivers/android/lib.rs) (`rusnux-drv-android`)
  exports Binder, ashmem and the shared ioctl number helpers. The modular pure-Rust `no_std` Binder engine (zero `.c`/`.h` files,
  zero heap allocation in `rusnux-drv-android`) lives under
  [drivers/android/binder/](../drivers/android/binder), mirroring upstream
  Linux's Rust Binder module layout:
  - `mod.rs`, `defs.rs`, `error.rs`, `ring.rs`, `selftest.rs`
  - `range_alloc/mod.rs`, `allocation.rs`, `page_range.rs`, `deferred_close.rs`
  - `freeze.rs`, `node.rs`, `node/ref_table.rs`, `thread.rs`, `process.rs`
  - `context.rs`, `transaction.rs`, `stats.rs`, `debug.rs`,
    `rust_binderfs.rs`, `rust_binder_main.rs`

  `rust_binder_main.rs` supplies the Binderfs lookup, open, inode metadata,
  unmap and process-exit operations. The static registry in
  [fs/char_dev.rs](../fs/char_dev.rs) dispatches these through
  [CharDriver](../include/linux/char_dev.rs). Waits and mapped regions use
  a driver major and an instance ID. The driver sets the mapping permission
  ceiling and the memory manager enforces it. Binder-specific access checks
  are the binder hooks in [hooks.rs](../security/selinux/hooks.rs).

  The shared Binder wire format lives under
  [include/uapi/linux/android](../include/uapi/linux/android). For Android
  userspace, the kernel exposes `binderfs` nodes while userspace (`init.rc` /
  `ueventd.rc`) manages `/dev/{binder,hwbinder,vndbinder}` symlinks, ownership,
  and SELinux labels.
- [fs/lib.rs](../fs/lib.rs) exports `rusnux_fs::ramoops`
  ([fs/pstore/ram.rs](../fs/pstore/ram.rs)) directly; it is no longer
  re-exported by [drivers/tty/serial/lib.rs](../drivers/tty/serial/lib.rs).
  `rusnux-fs` depends on `rusnux-drv-console` for `ConsoleDriver` /
  `ConsoleError` with no dependency cycle.
- [drivers/lib.rs](../drivers/lib.rs) exports the clock, I2C, power,
  RTC, SMEM and SPMI modules. Board-specific peripheral tables (splash
  geometry, `gpio_keys`, touchscreen variants, vibrator default, PMI632 WLED
  stub, audio codec table, and `SM6125_ION_HEAPS` / `sm6125_ion_profile()`) live in
  [arch/arm64/boards/sm6125-ginkgo/peripherals.rs](../arch/arm64/boards/sm6125-ginkgo/peripherals.rs)
  rather than in generic drivers (`drivers/video/`, `drivers/input/`,
  `drivers/dma-buf/ion/ion_core.rs` — which still retains `ION_FLAG_CP_*` — and `sound/soc/qcom/`). Generic ABI interface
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
The [test host](../drivers/mmc/core/mmc_test.rs) simulates command responses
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

The page tables, the W^X RAM split and the x86-64 entry ABI have host unit
tests:

```powershell
cargo test --locked --target x86_64-pc-windows-msvc -p rusnux-arch -p rusnux-arch-aarch64 -p rusnux-arm64-mm -p rusnux-arch-x86
```

The commands in the first block cover ARM64. For x86-64, build with
`.\scripts\build-x86_64.ps1 -DiskRoot` and follow the
[x86-64 test guide](../tools/testing/x86_64/README.md).

For a host-side DTB check, compile the matcher with a host Rust compiler.
Pass the byte offset as a second argument for a concatenated DTB file.

```powershell
cargo build --locked --manifest-path tools/testing/Cargo.toml --target x86_64-pc-windows-msvc
$checker = "tools/testing/target/x86_64-pc-windows-msvc/debug/check-dtb.exe"
qemu-system-aarch64 -M virt,dumpdtb=target/virt.dtb -cpu cortex-a53 -m 512M -nographic
& $checker target/virt.dtb
python tools/testing/test-device-tree.py $checker
```

The [host regression suite](../tools/testing/test-device-tree.py) also accepts
`--stock ..\devices\redminote8` when the reference firmware is available.
It checks DTB 8, copies the SDCC1 status from DTBO 14 into a temporary tree,
then relocates the bus above 4 GiB and changes the SPI. This reproduces one
overlay property for testing. The bootloader applies the full overlay on a phone.

`run-qemu.ps1` boots an `init-smoke` initramfs packed by the sibling Rusnux OS
checkout; [init_smoke.rs](../init/init_smoke.rs) runs it at EL0. The QEMU run
should report both a zero exit from `init-smoke` and successful kernel tests.
Tests live under [tools/testing/selftests](../tools/testing/selftests), following
the [Linux selftest layout](https://docs.kernel.org/dev-tools/kselftest.html).
Tests that require hardware still need separate validation.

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

## Rusnux path -> Linux path

Files not listed here have the Linux path of the same name, with `_` for `-` in
module names. "Index" means a
file that only exists because Rust needs a module or crate root.

| Rusnux path | Linux path | Why it differs |
| --- | --- | --- |
| `*/lib.rs`, `*/mod.rs`, `Cargo.toml` | `Makefile`, `Kconfig` | Index, unless listed below. `drivers/lib.rs` also holds the I2C and SPI traits (see below). |
| `arch/x86/kernel/apic/local_apic.rs` | `apic.c` | A file does not repeat the name of its directory: Clippy rejects such modules (`module_inception`). The same holds for the next eight. |
| `drivers/clk/clk_core.rs` | `clk.c` | As above. |
| `drivers/dma-buf/ion/ion_core.rs` | `drivers/staging/android/ion/ion.c` | As above. |
| `drivers/spmi/spmi_core.rs` | `spmi.c` | As above. |
| `drivers/video/backlight/backlight_core.rs` | `backlight.c` | As above. |
| `fs/crypto/fscrypt.rs` | `crypto.c` | As above. |
| `kernel/cgroup/cgroup_core.rs` | `cgroup.c` | As above. |
| `kernel/printk/lib.rs` | `printk.c` | As above; crate root. |
| `kernel/time/time_syscalls.rs` | `time.c` | As above. |
| `arch/build.rs`, `init/build.rs` | `Makefile` | Cargo build scripts (vDSO, linker flags). |
| `arch/arm64/boards/` | `drivers/` plus `arch/arm64/boot/dts/` | Board code, to become drivers and device tree. |
| `arch/arm64/kernel/head.rs`, `entry.rs` | `head.S`, `entry.S` | Assembly lives in `global_asm!` next to its Rust callers. |
| `arch/arm64/include/asm/processor.rs` | `include/asm/processor.h` | Holds `cpu_context` and the switch routine, which Linux keeps in `entry.S`. |
| `arch/arm64/kernel/devtree.rs` | `arch/arm/kernel/devtree.c` | arm64 does machine matching in `setup.c`; kept apart because `tools/testing/check-dtb.rs` compiles it alone. |
| `arch/arm64/kernel/usermode.rs` | `entry.S` (`ret_to_user`) | First entry to EL0. |
| `arch/arm64/mm/paging.rs` | `arch/arm64/mm/mmu.c` (`map_kernel`, `map_mem`) | `mmu.rs` is the HAL's page-table builder, this the kernel image's PMM-backed mapping. |
| `arch/arm64/mm/proc.rs` | `arch/arm64/mm/proc.S` | MMU enable in Rust `asm!`; re-exported through `mmu`. |
| `arch/arm64/mm/fault.rs` | `arch/arm64/mm/fault.c` | Holds only the address checks; `traps.rs` handles the exceptions. |
| `arch/x86/mod.rs` | none (index) | `BOOTX64` crate root, above `boot/`, `kernel/`, `mm/` and `pci/` so they resolve as modules. |
| `arch/x86/entry/entry_64.rs` | `arch/x86/entry/entry_64.S`, `arch/x86/kernel/idt.c` | Ring transitions and the tables they need. |
| `fs/{ext4,f2fs}/superblock.rs` | `fs/{ext4,f2fs}/super.c` | `super` is a Rust keyword. |
| `kernel/entry/user.rs` | `do_syscall_64` in `arch/x86/entry/common.c`, `do_el0_svc` in `arch/arm64/kernel/syscall.c` | One `do_syscall` for both architectures. |
| `arch/*/include/asm/{mmu_context,pgalloc}.rs` | `include/asm/{mmu_context,pgalloc}.h` | Compiled into the HAL crates; arm64 keeps `pgd_alloc` in `mm/pgd.rs`, x86 in `mm/pgtable.rs`. |
| `lib/global.rs` | none | Resettable global container (`Global<T>`) with documented lock order for boot self-test isolation. |
| `lib/regio.rs` | none (closest: `drivers/base/regmap/`) | MMIO access trait shared by the GPU and display crates. |
| `include/linux/console.rs` | `include/linux/console.h` | Also holds the registry (see below). |
| `include/linux/sched.rs` | `include/linux/sched.h` | Shared task identities, states and wait requests. |
| `drivers/android/binder/{ring,debug,selftest}.rs`, `node/ref_table.rs` | none | Fixed-capacity rings, state dumps and tests of the Rusnux engine. |
| `drivers/iio/sensors.rs` | `drivers/iio/{accel,light,proximity}/` | One generic file for three sensor classes. |
| `drivers/input/touchscreen/touch.rs` | `drivers/input/touchscreen/<chip>.c` | Generic event assembly, no chip driver yet. |
| `drivers/input/misc/qti_haptics.rs` | downstream `drivers/input/misc/qti-haptics.c` | Holds the generic vibrator trait and a software device. |
| `drivers/mmc/core/mmc_test.rs` | `drivers/mmc/core/mmc_test.c` | Host unit tests with a simulated controller, not a card test driver. |
| `drivers/mmc/host/sdhci_selftest.rs` | none | In-kernel selftest. |
| `drivers/mmc/host/cqhci_core.rs` | `drivers/mmc/host/cqhci-core.c` | Mainline name; v4.14 has `cqhci.c`. |
| `drivers/usb/dwc3/{regs,trb}.rs` | `drivers/usb/dwc3/core.h` | `core.h` would collide with `core.rs`. |
| `drivers/usb/dwc3/selftest.rs` | none | In-kernel selftest. |
| `drivers/video/fbdev/core/fbcon.rs` | `drivers/video/fbdev/core/fbcon.c` | Mainline path; v4.14 has `drivers/video/console/fbcon.c`. |
| `fs/vfs.rs` | several `fs/*.c` and `include/linux/fs.h` | See below. |
| `fs/elf_load.rs` | `fs/binfmt_elf.c` | Mapping half of the ELF loader; `binfmt_elf.rs` parses and is in another module. |
| `fs/proc/attr.rs` | `fs/proc/base.c` | `/proc/<pid>/attr` part. |
| `drivers/android/ashmem.rs` | `drivers/staging/android/ashmem.c` | Region state, file operations and runtime table in `rusnux-drv-android`. |
| `net/ipv4/af_inet_file.rs` | `net/ipv4/af_inet.c` | `file_operations` half of `af_inet.rs`. |
| `net/netlink/af_netlink_file.rs` | `net/netlink/af_netlink.c` | `file_operations` half of `af_netlink.rs`. |
| `drivers/input/keyreset.rs` | `drivers/input/keyreset.c` (Android common kernel) | Not in mainline. |
| `security/selinux/selinuxfs_vfs.rs` | `security/selinux/selinuxfs.c` | VFS half of the same file; `selinuxfs.rs` is compiled by the security crate, which has no VFS. |
| `security/selinux/ss/header.rs` | `security/selinux/ss/policydb.c` | Binary policy header. |
| `mm/slob.rs` | `mm/slob.c` | Coalescing first-fit heap; closest Linux allocator. |
| `kernel/bpf/{registry,map,tests}.rs` | `kernel/bpf/{syscall,hashtab,arraymap}.c` | Object registry, both map types, host tests. |
| `lib/crypto/modes.rs` | `crypto/{xts,cts}.c` | See below. |
| `init/{elf_files,exec,init_smoke,selftests}.rs` | `init/main.c` | Parts of boot kept apart; `init_smoke` and `selftests` are tests. |
| `sound/soc/qcom/codecs.rs` | `sound/soc/codecs/` | Codec identification table for the Qualcomm card only. |
| `tools/testing/check-dtb.rs`, `tools/testing/*.ps1` | `tools/testing/` | Host runners. |

## Responsibility mismatches still open

Each line names a file that mixes what Linux keeps apart, or a structural
difference. Arrows give the Linux destination.

### Structure

The [crate map](crate-boundaries.md) describes how Cargo dependencies and
host traits connect the kernel to other subsystems. No module uses a `#[path]`
attribute, and no file repeats the name of its directory.

### syscalls, fs, mm, kernel

- `fs/vfs.rs`: types and traits -> `include/linux/fs.h`; mount table ->
  `fs/namespace.c`; path walk -> `fs/namei.c`; `fs/super.c`.
- `fs/proc/base.rs`: -> `fs/proc/{root,generic,meminfo,cpuinfo,uptime,loadavg,stat,task_mmu,proc_sysctl}.c`.
- `fs/sysfs/dir.rs`: -> `fs/sysfs/{file,symlink,mount}.c`.
- `fs/ext4/mod.rs`: -> `fs/ext4/{super,inode,namei,dir,balloc}.c`;
  `fs/ext4/file.rs` `ReadOnlyFsBackend` -> `include/linux/fs.h`.
- `fs/binfmt_elf.rs`: ELF types -> `include/uapi/linux/elf.h`.
- `fs/crypto/fscrypt.rs`: -> `fs/crypto/{keyinfo,fname}.c`.
- `fs/pstore/ram.rs`: persistent buffer -> `fs/pstore/ram_core.c`.
- `security/selinux/selinuxfs_vfs.rs` + `selinuxfs.rs`: one file in Linux.
- `include/linux/console.rs`: console registry -> `kernel/printk/printk.c`.
- `kernel/seccomp.rs`: classic BPF validator and interpreter ->
  `net/core/filter.c` / `kernel/bpf/core.c`; constants ->
  `include/uapi/linux/{seccomp,filter,audit}.h`.
- `kernel/nsproxy.rs`: -> `kernel/{pid_namespace,utsname}.c`.
- `kernel/bpf/map.rs`: -> `kernel/bpf/{hashtab,arraymap}.c`.
- `kernel/cgroup/cgroup_core.rs`: cgroupfs -> `kernel/cgroup/cgroup-v1.c` in part;
  controllers -> `kernel/cgroup/{pids,freezer}.c`, `kernel/sched/cpuacct.c`.
- `kernel/runtime.rs`: task state -> `include/linux/sched.h`; descriptor, socket
  and device hooks -> the files that own the data.
- `mm/mmap.rs`: `MmStruct` -> `include/linux/mm_types.h`.
- `arch/lib.rs` `KernelSegments` and `map_ram_wx`: -> `arch/*/mm/`.
- `arch/arm64/kernel/entry.rs`: trap frame and handler registration ->
  `traps.c` / `irq.c`.
- `kernel/entry/user.rs`: `clone`, `execve`, `wait4` and `kill` logic ->
  `kernel/{fork,exit,signal}.c`, `fs/exec.c`.
- `arch/{arm64,x86}/kernel/irq.rs`: watchdog ticks -> `kernel/watchdog.c`.

### UAPI and headers

- `drivers/android/ashmem.rs`: ioctl ABI ->
  `drivers/staging/android/uapi/ashmem.h`.
- `drivers/dma-buf/ion/ion_core.rs`: ioctl ABI ->
  `drivers/staging/android/uapi/ion.h`; dma-buf sync ->
  `include/uapi/linux/dma-buf.h`.
- `include/uapi/linux/types.rs`: `utsname`, `time`, `stat`, `mman`, `futex` and
  others -> their own headers; its `ioc` helpers duplicate
  `include/uapi/asm_generic/ioctl.rs`.
- `include/uapi/linux/msm_kgsl.rs`: `AdrenoProfile` -> `drivers/gpu/msm/adreno_device.c`;
  `KgslMmioDesc` -> device tree.
- `include/uapi/sound/asound.rs`: `AlsaPcmDevice` trait -> `include/sound/`, `sound/core/`.
- `drivers/input/evdev.rs`: event ABI -> `include/uapi/linux/input.h`;
  `qti_haptics.rs` vibrator trait -> `include/linux/input.h` (force feedback).
- `drivers/usb/gadget/function/f_acm.rs`: descriptors ->
  `include/uapi/linux/usb/{ch9,cdc}.h`.

### Drivers

- `drivers/base/core.rs`: `kobject_uevent` -> `lib/kobject_uevent.c`; loopback
  -> `drivers/net/loopback.c`; CPU devices -> `drivers/base/cpu.c`;
  `android_ipc_init` -> Binder and ashmem init.
- `drivers/char/mem.rs`: console -> `drivers/tty/tty_io.c`; kmsg ->
  `kernel/printk/`; ptmx -> `drivers/tty/pty.c`; random -> `drivers/char/random.c`;
  ashmem and Binder nodes -> their drivers.
- `drivers/of/kobj.rs`: platform population -> `drivers/of/platform.c`.
- `drivers/lib.rs`: `I2cBus` -> `include/linux/i2c.h`; `SpiBus` ->
  `include/linux/spi/spi.h`.
- `drivers/video/lib.rs`: framebuffer traits -> `include/linux/fb.h`.
  `video/backlight/backlight_core.rs`: WLED profile -> `qcom-wled.c`.
- `drivers/gpu/drm/msm/dsi/dsi_host.rs`: panel command parsing -> downstream
  `msm/dsi-staging/dsi_panel.c`.
- `drivers/gpu/lib.rs`: compiles the IOMMU drivers -> their own crate.
- `drivers/tty/serial/lib.rs`: traits -> `include/linux/serial_core.h`.
  `tty/tty_io.rs`: termios ioctls -> `tty_ioctl.c`.
- `drivers/power/supply/power_supply_core.rs`: PMI632 fuel gauge -> `qpnp-qg.c`.
- `drivers/rtc/class.rs`: date conversion -> `drivers/rtc/lib.c`;
  `QcomPmicRtc` -> `rtc-pm8xxx.c`.
- `drivers/rpmsg/qcom_glink_native.rs`: SMD framing -> `qcom_smd.c`.
- `drivers/usb/dwc3/core.rs`: gadget controller -> `dwc3/gadget.c`.
- `drivers/md/dm_verity_target.rs`: superblock parsing and selftest.
- `drivers/net/loopback.rs`: `SIOCGIF*` ioctls -> `net/core/dev_ioctl.c`.

### net

- `net/core/skbuff.rs`: `NetDevice` trait -> `include/linux/netdevice.h`.
- `net/ipv4/af_inet.rs`: IPv6 -> `net/ipv6/af_inet6.c`; ICMP -> `net/ipv4/icmp.c`.
- `net/core/rtnetlink.rs`: netlink socket table -> `net/netlink/af_netlink.c`.
- `net/socket.rs`: `SCM_RIGHTS` -> `net/core/scm.c`.
