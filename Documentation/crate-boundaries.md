# Crate Boundaries and Dependency Graph

This document records the target Cargo workspace DAG for Rusnux, the standalone subsystem crates extracted in Phase 5 (`linux-1to1/crates`), the cycle-breaking patterns used, and every remaining cross-directory `#[path]` directive along with why it waits on other refactor branches.

## Design rules

1. **Zero circular dependencies**: Shared types, error enums, and operation traits live in lower crates (primarily `include/linux` / `rusnux-linux` and `include/uapi` / `rusnux-uapi`). Higher crates register callbacks at init time rather than lower crates calling upward.
2. **Facade re-exports**: Core crates keep existing public module paths (`rusnux_kernel_core::fdt`, `rusnux_kernel_core::vfs`, `rusnux_kernel_core::device`, `rusnux_kernel_core::log`, `rusnux_kernel_core::rng`, `rusnux_kernel_core::elf`, `rusnux_arch_aarch64::*`, `rusnux_linux_compat::*`, `rusnux_drv_bus::*`) so downstream crates do not churn while sibling branches refactor internals.
3. **No file renames in Phase 5**: File and directory moves belong to `refactor/linux-1to1` (`layout`). Subdirectory `#[path]` directives inside a crate's own tree (e.g. `arch/arm64/lib.rs`, `drivers/gpu/lib.rs`, `fs/lib.rs`) remain until merged with `layout`.
4. **No edits to `KernelSyscallRuntime` methods, `include/linux/sched.rs`, binder/ashmem, or board code**: Those belong to `linux-1to1/runtime`, `linux-1to1/fops`, `linux-1to1/seccomp`, and `linux-1to1/ginkgo`.

## Target workspace DAG

```mermaid
flowchart TD
    uapi["rusnux-uapi (include/uapi)"]
    arm64_uapi["rusnux-uapi-arm64 (arch/arm64/include/uapi)"]
    lib["rusnux-lib (lib)"]
    asm["rusnux-asm (arch/arm64/include/asm)"]
    of["rusnux-of (drivers/of: fdt, address, platform, kobj)"]

    locking["rusnux-locking (kernel/locking)"]
    smccc["rusnux-arm-smccc (arch/arm64/kernel)"]
    psci["rusnux-drv-psci (drivers/firmware/psci)"]
    irqchip["rusnux-drv-irqchip (drivers/irqchip)"]
    timer["rusnux-drv-clocksource (drivers/clocksource)"]

    linux["rusnux-linux (include/linux: bus, console, socket, syscalls)"]
    arch["rusnux-arch-aarch64 (arch/arm64)"]
    compat["rusnux-linux-compat (kernel/compat)"]

    printk["rusnux-printk (kernel/printk)"]
    console["rusnux-drv-console (drivers/tty/serial)"]
    block["rusnux-block (block)"]
    dm["rusnux-dm (drivers/md)"]
    fs["rusnux-fs (fs: binfmt_elf, binfmt_script, ext4, f2fs, fscrypt, gpt, ramoops, vfs)"]
    char["rusnux-char (drivers/char: random, mem)"]
    base["rusnux-drv-base (drivers/base: core, devtmpfs)"]

    mm["rusnux-mm (mm)"]
    net["rusnux-net (net)"]
    ipc["rusnux-ipc (ipc)"]
    security["rusnux-security (security)"]
    bpf["rusnux-bpf (kernel/bpf)"]
    cgroup["rusnux-cgroup (kernel/cgroup)"]

    bus["rusnux-drv-bus (drivers/bus facade)"]
    clk["rusnux-drv-clk (drivers/clk)"]
    spmi["rusnux-drv-spmi (drivers/spmi)"]
    power["rusnux-drv-power-supply (drivers/power)"]
    rtc["rusnux-drv-rtc (drivers/rtc)"]
    i2c["rusnux-drv-i2c (drivers/i2c)"]
    soc_qcom["rusnux-drv-soc-qcom (drivers/soc/qcom)"]
    iommu["rusnux-drv-iommu (drivers/iommu)"]
    storage["rusnux-drv-storage (drivers/mmc)"]
    display["rusnux-drv-display (drivers/video)"]
    gpu["rusnux-drv-gpu (drivers/gpu)"]

    kernel["rusnux-kernel-core (kernel)"]
    boards["board crates (qemu-virt, sm6125-ginkgo)"]
    init["rusnux (init)"]

    arm64_uapi --> uapi
    locking --> asm
    psci --> smccc
    irqchip --> asm
    timer --> asm
    linux --> uapi
    linux --> locking
    arch --> asm
    arch --> locking
    arch --> psci
    arch --> irqchip
    arch --> timer
    arch --> linux
    arch --> arm64_uapi
    compat --> arch
    compat --> uapi

    printk --> arch
    printk --> linux
    console --> linux
    dm --> block
    dm --> lib
    fs --> block
    fs --> dm
    fs --> lib
    fs --> of
    fs --> uapi
    fs --> console
    fs --> arch
    char --> arch
    char --> fs
    char --> linux
    char --> of
    char --> printk
    base --> arch
    base --> char
    base --> fs
    base --> printk

    bus --> clk
    bus --> spmi
    bus --> power
    bus --> rtc
    bus --> i2c
    bus --> soc_qcom
    gpu --> iommu
    storage --> block

    kernel --> mm
    kernel --> lib
    kernel --> arch
    kernel --> compat
    kernel --> linux
    kernel --> uapi
    kernel --> ipc
    kernel --> security
    kernel --> fs
    kernel --> char
    kernel --> base
    kernel --> net
    kernel --> of
    kernel --> printk
    kernel --> bpf
    kernel --> cgroup

    init --> kernel
    init --> arch
    init --> fs
    init --> of
    init --> boards
    init --> bus
    init --> display
    init --> gpu
    init --> storage
```

## Phase 5 crates extracted on `linux-1to1/crates`

| Commit | Crate | Directory | Contents & cycle-breaking pattern |
| --- | --- | --- | --- |
| `b4b123f` | `rusnux-lib` | `lib/` | `once`, `kfifo`, `regio`, `crypto`; removes `#[path]` includes from `arch`, `fs`, `gpu`, `video`, `kernel` |
| `b7feafc` | `rusnux-asm`, `rusnux-locking`, `rusnux-arm-smccc`, `rusnux-drv-psci`, `rusnux-drv-irqchip`, `rusnux-drv-clocksource` | `arch/arm64/include/asm`, `kernel/locking`, `arch/arm64/kernel`, `drivers/firmware/psci`, `drivers/irqchip`, `drivers/clocksource` | Moves `park_cpu` next to `wfe` and `MAX_CPUS` into `asm`; `arch/arm64` re-exports old paths |
| `bd9682f` | `rusnux-uapi`, `rusnux-uapi-arm64`, `rusnux-linux`, `rusnux-linux-compat` | `include/uapi`, `arch/arm64/include/uapi`, `include/linux`, `kernel/compat` | Splits ABI types, AArch64 syscall numbers, shared headers (`console`, `SyscallHandler`, `socket`), dispatcher, and facade |
| `d9b842a` | `rusnux-drv-clk`, `rusnux-drv-spmi`, `rusnux-drv-power-supply`, `rusnux-drv-rtc`, `rusnux-drv-i2c`, `rusnux-drv-soc-qcom`, `rusnux-drv-iommu`, `rusnux-dm` | `drivers/{clk,spmi,power,rtc,i2c,soc/qcom,iommu,md}` | Bus error and controller traits live in `include/linux/bus.rs`; `drivers/bus` re-exports the six bus crates |
| `94e626b` | `rusnux-of` | `drivers/of` | `fdt` (`address`), `platform`; zero dependencies; `Machine` and `discover_with` made `pub`. Keeps standalone `tools/testing/check-dtb.rs` working |
| `aefaace` | `rusnux-fs` (expanded) | `fs/` | Moves `binfmt_elf.rs` and `binfmt_script.rs` into `rusnux-fs` (uses `rusnux-uapi` directly instead of `rusnux-linux-compat`) |
| `a966216` | `rusnux-printk` | `kernel/printk` | `printk.rs` + `printk_ringbuffer.rs`; log macros expand via `$crate::log_fmt`. Thin `sys_syslog` wrapper stays in `kernel/lib.rs` (note: still holds pre-merge `rt.seccomp_guard()?;`) |
| `69e3da8` | `rusnux-fs` (expanded) | `fs/` | Moves `vfs.rs`, `char_dev.rs` (including `CharNode`), `tmpfs.rs`, and `sysfs/dir.rs` into `rusnux-fs` (`#[cfg(target_arch = "aarch64")]` so host tests stay clean). Cycle broken via `sysfs::register_device_hooks(driver_init, sync_cpus)` |
| `bd459a9` | `rusnux-char` | `drivers/char` | `random.rs` and `mem.rs`. Thin `sys_getrandom` wrapper stays in `kernel/lib.rs` (note: still holds pre-merge `rt.seccomp_guard()?;`) |
| `0eb8bd5` | `rusnux-drv-base` | `drivers/base` | `core.rs` and `devtmpfs.rs`; registers `sysfs` hooks in `driver_init()`. `kernel/lib.rs` keeps `pub use rusnux_drv_base as device;` and `vfs::devtmpfs` facade |
| `a34e755` | `rusnux-of` (`kobj`) | `drivers/of/kobj.rs` | Behind `alloc` feature with zero new deps on `rusnux-of`; cycle broken via `OfKobjOps` trait implemented by `KernelOfKobjOps` in `kernel/lib.rs` |

## Remaining cross-directory `#[path]` directives

### 1. Waiting on `linux-1to1/runtime` and `linux-1to1/fops` (`kernel/lib.rs`)

These files either reference `KernelSyscallRuntime` directly, add `impl KernelSyscallRuntime` methods, dispatch on `FdKind`, or depend on `kernel/build.rs`'s `OUT_DIR/vdso.so`.

| Entry in `kernel/lib.rs` | Target file | Why it waits | Post-merge target crate |
| --- | --- | --- | --- |
| `pub mod runtime` | `../include/linux/sched.rs` | Owns `KernelSyscallRuntime` (`runtime` splits it) | `rusnux-kernel-core` / `include/linux` traits |
| `pub mod vfs { pub mod procfs }` | `../../fs/proc/base.rs` | Uses `LoadedDynamicUserImage` (`crate::runtime`) and `crate::mm::pmm::PMM` | `rusnux-fs` (once `LoadedDynamicUserImage` moves out of `runtime` or into a trait/struct) |
| `mod elf_load` | `../fs/elf_load.rs` | Embeds `OUT_DIR/vdso.so` from `kernel/build.rs` and `run_elf_in_el0` takes `KernelSyscallRuntime` | `rusnux-fs` (after splitting `run_elf_in_el0` and passing vDSO slice) |
| `mod el0_entry` | `../arch/arm64/kernel/entry-common.rs` | Calls `KernelSyscallRuntime` and `procfs::set_caller` | `rusnux-arch-aarch64` or `rusnux-kernel-core` |
| `mod signal_frame` | `../arch/arm64/kernel/signal.rs` | References `KernelSyscallRuntime` | `rusnux-arch-aarch64` (via signal frame trait) |
| `mod user_mm` | `../arch/arm64/mm/user.rs` | References `KernelSyscallRuntime` | `rusnux-arch-aarch64` / `rusnux-mm` |
| `mod uaccess` | `../arch/arm64/include/asm/uaccess.rs` | `impl KernelSyscallRuntime` | `rusnux-asm` / `rusnux-arch-aarch64` (after `mm_struct` split) |
| `mod syscalls` | `../arch/arm64/kernel/sys.rs` | `forward!` macro binding every syscall onto `KernelSyscallRuntime` | `rusnux-arch-aarch64` (binding `SyscallHandler` onto `task_struct`) |
| `mod init_task` | `../init/init_task.rs` | `impl KernelSyscallRuntime` | `rusnux` (`init`) |
| `mod ioprio` | `../block/ioprio.rs` | References `KernelSyscallRuntime` | `rusnux-block` |
| `mod binder_file` | `../drivers/android/binder/file.rs` | `impl KernelSyscallRuntime` + binder/ashmem (`fops` owns) | `rusnux-ipc` / `rusnux-drv-android` |
| `mod tty_io` | `../drivers/tty/tty_io.rs` | `impl KernelSyscallRuntime` + `FileOperations` (`fops` owns) | `rusnux-drv-tty` |
| `mod d_path`, `eventfd`, `eventpoll`, `exec`, `ext4_file`, `fcntl`, `file`, `ioctl`, `locks`, `namei`, `namespace`, `mount`, `procns`, `open`, `pipe`, `read_write`, `readdir`, `select`, `stat`, `statfs`, `sync`, `utimes`, `xattr`, `selinuxfs`, `proc_attr` | `../fs/**` | Reference or `impl KernelSyscallRuntime`, `FdKind`, or `uaccess` (`runtime`/`fops` own) | `rusnux-fs` (once `file_operations` and `task_struct`/`files_struct` land) |
| `mod fadvise`, `madvise`, `mlock`, `mmap`, `mprotect`, `mremap`, `msync`, `readahead`, `memfd` | `../mm/*.rs` | Reference or `impl KernelSyscallRuntime` (`runtime`/`fops` own) | `rusnux-mm` (after `mm_struct` split) |
| `mod socket`, `af_unix` | `../net/socket.rs`, `../net/unix/af_unix.rs` | `impl KernelSyscallRuntime` / `FdKind` (`runtime`/`fops` own) | `rusnux-net` |
| `mod selinux_hooks` | `../security/selinux/hooks.rs` | `impl KernelSyscallRuntime` (`runtime` owns) | `rusnux-security` |
| `pub mod selftest`, `mod syscall_tests`, `mod selinux_tests` | `../tools/testing/selftests/**` | Test `KernelSyscallRuntime` and syscall entry points | `tools/testing/selftests` (or stay gated under `selftests` feature in `kernel`) |

Once `runtime` and `fops` merge, `kernel/lib.rs` can shed all of the `../fs`, `../mm`, `../net`, `../block`, `../drivers/tty`, `../drivers/android`, and `../security` `#[path]` lines in the same pattern used above: pass `&mut Task` / `&mut Mm` / `&FileOperations` traits from `include/linux` into each subsystem crate.

### 2. Early-boot cluster (`init/main.rs`)

All 11 cross-directory `#[path]` entries in `init/main.rs` form a single mutually recursive cluster around `platform` (`arch/arm64/kernel/setup.rs`), `irq`, `watchdog`, `reboot`, `tick`, `process`, `memory`, `paging`, `psci`, and `traps`, and depend on board crates (`qemu-virt`, `sm6125-ginkgo`) and `rusnux_kernel_core::RUNTIME`. They wait on `linux-1to1/ginkgo` (DT-probed platform driver registry) and `linux-1to1/runtime`.

| Entry in `init/main.rs` | Target file |
| --- | --- |
| `mod platform` | `../arch/arm64/kernel/setup.rs` |
| `mod memory` | `../arch/arm64/mm/init.rs` |
| `mod paging` | `../arch/arm64/mm/paging.rs` |
| `mod process` | `../arch/arm64/kernel/process.rs` |
| `mod psci` | `../arch/arm64/kernel/psci.rs` |
| `mod irq` | `../arch/arm64/kernel/irq.rs` |
| `mod traps` | `../arch/arm64/kernel/traps.rs` |
| `mod reboot` | `../kernel/reboot.rs` |
| `mod tick` | `../kernel/time/tick-common.rs` |
| `mod watchdog` | `../kernel/watchdog.rs` |
| `mod watchdog_tests` | `../tools/testing/selftests/watchdog.rs` |

Post-merge plan: once `ginkgo` replaces hardcoded `platform` hooks with a DT platform-driver registry, `setup.rs`, `irq.rs`, `psci.rs`, `process.rs`, `traps.rs`, `mm/init.rs`, and `mm/paging.rs` move into `rusnux-arch-aarch64`, and `reboot.rs`, `watchdog.rs`, and `tick-common.rs` move into `rusnux-kernel-core`, leaving `init/main.rs` with zero cross-directory `#[path]`.

### 3. Owned by other branches / intentionally untouched

| File | `#[path]` target | Reason |
| --- | --- | --- |
| `arch/arm64/boards/sm6125-ginkgo/lib.rs:12` | `../../../../drivers/watchdog/qcom-wdt.rs` | Board code owned by `linux-1to1/ginkgo` (will become a DT-probed watchdog driver crate) |
| `ipc/lib.rs:10` | `../drivers/android/ashmem.rs` | Android ashmem driver (explicitly untouched in Phase 5; `layout` moves `ipc` -> `drivers/android`) |
| `ipc/lib.rs:12` | `../drivers/android/binder/mod.rs` | Android Binder driver (explicitly untouched in Phase 5; `layout` moves `ipc` -> `drivers/android`) |
| `drivers/android/binder/mod.rs:7` | `../../../include/uapi/linux/android/binder.rs` | Binder UAPI header (untouched in Phase 5; can become `rusnux-uapi::android::binder` post-merge) |
| `security/selinux/mod.rs:10` | `../../tools/testing/selinux/selftest.rs` | Selftest module included inside `rusnux-security` |
| `tools/testing/check-dtb.rs:3,5,7` | `drivers/of/{fdt,platform}.rs`, `arch/arm64/boards/sm6125-ginkgo/resources.rs` | Standalone host `rustc` invocation without Cargo (documented in `Documentation/layout.md`) |

### 4. Same-directory `#[path]` directives (kept until `layout` merge)

Intra-crate `#[path]` directives (e.g., `arch/arm64/lib.rs`, `block/lib.rs`, `drivers/{clk,gpu,i2c,input,iommu,irqchip,md,mmc,net,of,power,remoteproc,spmi,video}/lib.rs`, `fs/{ext4/mod,lib,vfs}.rs`, `include/uapi/lib.rs`, `kernel/{lib,futex/core,printk/printk}.rs`, `mm/lib.rs`, `net/lib.rs`, `security/selinux/mod.rs`, `tools/testing/selftests/kernel.rs`) point inside the same crate's directory tree and avoid moving or renaming files that `refactor/linux-1to1` owns.
