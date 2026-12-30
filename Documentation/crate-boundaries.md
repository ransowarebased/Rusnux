# Crate Boundaries and Dependency Graph

This document records the integrated Cargo workspace DAG for Rusnux on `refactor/linux-1to1`, the subsystem crates extracted in Phase 5 and the Wave 2 cleanup, the cycle-breaking patterns used, and every remaining cross-directory `#[path]` directive along with the exact reason it stays or waits on a follow-up trait split.

## Design rules

1. **Zero circular dependencies**: Shared types, error enums, and operation traits live in lower crates (primarily `include/linux` / `rusnux-linux` and `include/uapi` / `rusnux-uapi`). Higher crates register callbacks at init time rather than lower crates calling upward.
2. **Facade re-exports**: Core crates keep existing public module paths (`rusnux_kernel_core::{fdt,vfs,device,log,rng,elf}`, `rusnux_arch_aarch64::*`, `rusnux_linux_compat::*`, `rusnux_drv_android::ioctl`, `rusnux_drv_trustzone::{scm,smcinvoke}`, `rusnux_drv_audio::{alsa,apr,fastrpc}`) so callers stay minimal and stable.
3. **Zero file moves/renames for crate splits**: Linux v4.14 paths and filenames stay intact. Intra-crate `#[path]` directives pointing into a crate's own subdirectories are intentional where module names differ from Linux filenames.
4. **Keep lean builds free of vendor crates**: `cargo check -p rusnux --target aarch64-unknown-none --no-default-features --features mach-qemu-virt` excludes `qcom-drivers` (`rusnux-drv-trustzone`, `rusnux-drv-gpu`, `rusnux-drv-modem`, `rusnux-drv-audio`) and gates Qcom modules (`rusnux-drv-psci/qcom`, `rusnux-char/qcom`) behind optional Cargo features.

## Integrated workspace DAG

```mermaid
flowchart TD
    uapi["rusnux-uapi (include/uapi: errno, ioctl, syscall_nr, types, linux/*, sound/asound)"]
    lib["rusnux-lib (lib: once, kfifo, regio, crypto, fonts/font_8x8; optional global)"]
    asm["rusnux-asm (arch/arm64/include/asm)"]
    of["rusnux-of (drivers/of: fdt, address; optional alloc/kobj)"]

    locking["rusnux-locking (kernel/locking)"]
    smccc["rusnux-arm-smccc (arch/arm64/kernel)"]
    psci["rusnux-drv-psci (drivers/firmware: psci; optional qcom/qcom_scm)"]
    irqchip["rusnux-drv-irqchip (drivers/irqchip)"]
    timer["rusnux-drv-clocksource (drivers/clocksource)"]

    linux["rusnux-linux (include/linux: bus, console, socket, syscalls)"]
    arch["rusnux-arch-aarch64 (arch/arm64)"]
    compat["rusnux-linux-compat (kernel/compat)"]

    printk["rusnux-printk (kernel/printk)"]
    console["rusnux-drv-console (drivers/tty/serial)"]
    block["rusnux-block (block)"]
    dm["rusnux-dm (drivers/md)"]
    fs["rusnux-fs (fs: binfmt_elf, binfmt_script, ext4, f2fs, fscrypt, ramoops, vfs)"]
    char["rusnux-char (drivers/char: random, mem; optional qcom/adsprpc)"]
    base["rusnux-drv-base (drivers/base: core, devtmpfs)"]

    mm["rusnux-mm (mm)"]
    net["rusnux-net (net)"]
    android["rusnux-drv-android (drivers/android)"]
    ion["rusnux-drv-ion (drivers/staging/android/ion)"]
    security["rusnux-security (security)"]
    bpf["rusnux-bpf (kernel/bpf)"]
    cgroup["rusnux-cgroup (kernel/cgroup)"]

    iommu["rusnux-drv-iommu (drivers/iommu)"]
    storage["rusnux-drv-storage (drivers/mmc)"]
    display["rusnux-drv-display (drivers/video)"]
    input["rusnux-drv-input (drivers/input)"]
    usb["rusnux-drv-usb (drivers/usb)"]
    drvnet["rusnux-drv-net (drivers/net)"]
    gpu["rusnux-drv-gpu (drivers/gpu)"]
    modem["rusnux-drv-modem (drivers/soc/qcom: pil, qmi, apr, smcinvoke, transport)"]
    tz["rusnux-drv-trustzone (drivers/firmware/qcom)"]
    audio["rusnux-drv-audio (sound/soc/qcom)"]

    kernel["rusnux-kernel-core (kernel)"]
    drivers["rusnux-drivers (drivers: DT platform drivers + bus/clk/i2c/power/rtc/spmi/smem)"]
    boards["board crates (qemu-virt, sm6125-ginkgo)"]
    init["rusnux (init)"]

    locking --> asm
    lib -.->|feature: global| locking
    psci --> smccc
    psci --> asm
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
    arch --> uapi
    compat --> arch
    compat --> uapi

    android --> uapi
    bpf --> uapi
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
    char -.->|feature: qcom| uapi
    base --> arch
    base --> char
    base --> fs
    base --> printk

    gpu --> android
    gpu --> iommu
    gpu --> lib
    gpu --> uapi
    display --> lib
    storage --> block
    tz --> android
    tz --> modem
    tz --> psci
    audio --> android
    audio --> char
    audio --> modem
    audio --> uapi

    kernel --> mm
    kernel --> lib
    kernel --> arch
    kernel --> compat
    kernel --> linux
    kernel --> uapi
    kernel --> android
    kernel --> security
    kernel --> fs
    kernel --> char
    kernel --> base
    kernel --> net
    kernel --> of
    kernel --> printk
    kernel --> bpf
    kernel --> cgroup

    drivers --> arch
    drivers --> kernel
    drivers --> linux
    drivers --> fs
    drivers --> console
    drivers --> display
    drivers --> input
    drivers --> storage
    drivers --> usb

    init --> kernel
    init --> arch
    init --> fs
    init --> of
    init --> drivers
    init --> boards
    init -.->|features| gpu
    init -.->|features| tz
    init -.->|features| audio
    init -.->|features| modem
```

## Extracted crates & Wave 2 cleanups

| Commit | Crate(s) | Directory | Notes & cycle-breaking pattern |
| --- | --- | --- | --- |
| `b4b123f` | `rusnux-lib` | `lib/` | `once`, `kfifo`, `regio`, `crypto` |
| `b7feafc` | `rusnux-asm`, `rusnux-locking`, `rusnux-arm-smccc`, `rusnux-drv-psci`, `rusnux-drv-irqchip`, `rusnux-drv-clocksource` | `arch/arm64/include/asm`, `kernel/locking`, `arch/arm64/kernel`, `drivers/firmware`, `drivers/irqchip`, `drivers/clocksource` | `park_cpu` moved beside `wfe`, `MAX_CPUS` into `asm`; `arch/arm64` re-exports old paths |
| `bd9682f` | `rusnux-uapi`, `rusnux-linux`, `rusnux-linux-compat` | `include/uapi`, `include/linux`, `kernel/compat` | Splits ABI types + syscall numbers (`asm-generic/unistd.rs`), shared headers (`console`, `SyscallHandler`, `socket`), dispatcher, and facade |
| `d9b842a` | `rusnux-drv-iommu`, `rusnux-dm`, `rusnux-drivers` (unified with `ginkgo`) | `drivers/{iommu,md}`, `drivers/` | Bus error and controller traits live in `include/linux/bus.rs`; `rusnux-drivers` owns DT-probed drivers and bus/clk/i2c/power/rtc/spmi/smem modules |
| `94e626b` | `rusnux-of` | `drivers/of` | `fdt` (`address`); zero dependencies. Machine matcher stays at `arch/arm64/kernel/devtree.rs` (also compiled standalone by `tools/testing/check-dtb.rs`) |
| `aefaace` | `rusnux-fs` (expanded) | `fs/` | Moves `binfmt_elf.rs` and `binfmt_script.rs` into `rusnux-fs` (uses `rusnux-uapi` directly) |
| `a966216` | `rusnux-printk` | `kernel/printk` | `printk.rs` + `printk_ringbuffer.rs`; macros expand via `$crate::log_fmt`. Thin `sys_syslog` wrapper stays in `kernel/lib.rs` |
| `69e3da8` | `rusnux-fs` (expanded) | `fs/` | Moves `vfs.rs`, `char_dev.rs` (including `CharNode`), `sysfs/dir.rs` into `rusnux-fs` (`#[cfg(target_arch = "aarch64")]`). Cycle broken via `sysfs::register_device_hooks(driver_init, sync_cpus)` |
| `bd459a9` | `rusnux-char` | `drivers/char` | `random.rs` and `mem.rs`. Thin `sys_getrandom` wrapper stays in `kernel/lib.rs` |
| `0eb8bd5` | `rusnux-drv-base` | `drivers/base` | `core.rs` and `devtmpfs.rs`; registers `sysfs` hooks in `driver_init()`. `kernel/lib.rs` keeps `pub use rusnux_drv_base as device;` and `vfs::devtmpfs` facade |
| `a34e755` | `rusnux-of` (`kobj`) | `drivers/of/kobj.rs` | Behind `alloc` feature with zero new deps on `rusnux-of`; cycle broken via `OfKobjOps` trait implemented by `KernelOfKobjOps` in `kernel/lib.rs` |
| `e64147b` | `rusnux-uapi` (expanded) | `include/uapi` | Exposes `asm_generic::ioctl`, `linux::android::binder`, `linux::msm_kgsl`, `linux::bpf`, `sound::asound` directly (removes 5 cross-directory `#[path]` lines) |
| `0f0b5c0` | `rusnux-lib` (expanded) | `lib/` | Exposes `fonts::font_8x8` and feature-gated `global` (`dep:rusnux-locking`); keeps default `rusnux-lib` zero-dep (removes 2 cross-directory `#[path]` lines) |
| `969f4c7` | `rusnux-drv-psci`, `rusnux-drv-modem`, `rusnux-char` | `drivers/firmware`, `drivers/soc/qcom`, `drivers/char` | Moves `qcom_scm` (feature `qcom`), `smcinvoke`, `apr`, and `adsprpc` (feature `qcom`) to their owning crates (removes 4 cross-directory `#[path]` lines) |

Wave 2 reduced `#[path]` lines containing `../` from **103** (`1866338`) to **92** (90 cross-directory directives below, plus 1 intra-crate sibling `net/netlink/af_netlink.rs:5` and 1 doc comment in `net/lib.rs:9`).

## Remaining cross-directory `#[path]` directives (90)

### 1. `kernel/lib.rs` (59 directives)

Most modules in `kernel/lib.rs` still hit the Rust orphan rule because they contain `impl KernelSyscallRuntime` or `impl RunQueue` methods, or depend directly on `KernelSyscallRuntime`, `uaccess`, or `kernel/build.rs`'s `OUT_DIR/vdso.so`.

| Category | Entries in `kernel/lib.rs` | Reason / follow-up plan |
| --- | --- | --- |
| Shared headers (`include/linux`) | `fs.rs`, `net.rs`, `sched.rs` | `net.rs` only needs `Errno` (can move into `rusnux-linux` directly); `fs.rs` references `VmArea`/`DirEntry`/`Stat`/`PageFlags`; `sched.rs` defines `KernelSyscallRuntime` (core runtime struct) |
| Trivial / stub syscall files | `block/ioprio.rs`, `mm/{fadvise,madvise,mlock,mremap,msync,readahead}.rs`, `fs/{sync,locks}.rs`, `fs/ext4/file.rs` | No `impl KernelSyscallRuntime` field access; can move to owning crates as generic `fn<C>(_: &mut C, ...)` helpers |
| Filesystem & VFS | `fs/proc/{base,namespaces,attr}.rs`, `fs/{d_path,elf_load,eventfd,eventpoll,exec,fcntl,file,file_table,vfs_file,ioctl,namei,namespace,open,pipe,read_write,readdir,select,stat,statfs,utimes,xattr}.rs` | Require `VfsHost`/`uaccess` traits in `include/linux`; `elf_load.rs` embeds `OUT_DIR/vdso.so` from `kernel/build.rs`; `fs/exec.rs` has `impl RunQueue`; `fs/proc/base.rs` reads `LoadedDynamicUserImage` and `PMM` |
| Memory management | `mm/{mmap,mprotect,memfd}.rs` | Require `MmHost` trait (or moving `MmStruct` into `rusnux-mm`) |
| Networking | `net/{socket.rs,unix/af_unix.rs,netlink/af_netlink_file.rs,ipv4/af_inet_file.rs,core/scm.rs}` | Require `NetHost` trait + `ProtoOps<C>`/`FileOperations<C>` in `include/linux` |
| Security | `security/selinux/{hooks,selinuxfs_vfs}.rs` | Require `MacHost` trait in `include/linux` |
| Drivers | `drivers/android/binder/rust_binder_main.rs`, `drivers/staging/android/ashmem_file.rs`, `drivers/tty/tty_io.rs` | Require `BinderHost`/`AshmemHost`/`TtyHost` traits in `include/linux` |
| Arch & init glue | `arch/arm64/kernel/{entry-common,signal,sys}.rs`, `arch/arm64/mm/user.rs`, `arch/arm64/include/asm/uaccess.rs`, `init/init_task.rs` | Direct `KernelSyscallRuntime` / `SyscallHandler` (`forward!`) / `RunQueue` bindings; genuine kernel-to-arch glue |
| Selftests | `tools/testing/selftests/{kernel.rs,syscalls/runtime.rs,syscalls/selinux.rs}` | Gated by `selftests` feature to test internal `rusnux-kernel-core` APIs |

### 2. Early-boot cluster (`init/main.rs`, 11 directives)

`setup.rs` imports optional `rusnux-board-*` crates (which already depend on `rusnux-arch-aarch64` and `rusnux-kernel-core`), pulling the other 10 files into `init/main.rs` via `crate::platform` and `crate::RUNTIME`.

| Files | Follow-up plan |
| --- | --- |
| `arch/arm64/kernel/{setup,psci,irq,process,traps}.rs`, `arch/arm64/mm/{init,paging}.rs`, `kernel/{reboot,watchdog,time/tick-common}.rs`, `tools/testing/selftests/watchdog.rs` | 1. Inline the 4-line `SCTLR_EL1.C` clean check into `psci.rs` and register tick/watchdog callbacks in `irq.rs` (`rusnux-arch-aarch64`). 2. Introduce a `PlatformOps` hook table in `rusnux-kernel-core` to move `reboot`, `watchdog`, `mm/{init,paging}`, `process`, `traps`, and `watchdog` selftests out of `init/main.rs`. 3. Optionally move `setup.rs` (+ `devtree.rs`) into a dedicated `rusnux-platform` crate to reach 0 `#[path]` in `init/main.rs`. |

### 3. Single-file vendor / coupling / layout exceptions (20 directives)

| File | `#[path]` target | Why it stays |
| --- | --- | --- |
| `block/lib.rs:6` | `../drivers/block/brd.rs` | `rusnux-drivers` depends on `rusnux-kernel-core` -> `rusnux-fs` -> `rusnux-block`; moving here would create a cycle unless spawning a 1-file `rusnux-drv-block` crate |
| `drivers/input/lib.rs:5` | `../iio/sensors.rs` | Same cycle with `rusnux-drivers` -> `rusnux-drv-input`; avoids a 1-file `rusnux-iio` crate |
| `drivers/android/lib.rs:10` | `../staging/android/ashmem.rs` | Single-file staging driver; avoids a 1-file crate separate from `ion/` |
| `drivers/firmware/qcom/lib.rs:10,12` | `../../crypto/msm/qcedev.rs`, `../../misc/qseecom.rs` | Single-file drivers in separate Linux directories; avoid 1-file crates |
| `drivers/net/lib.rs:10` | `../staging/qcacld-3.0/core/hdd/src/wlan_hdd_main.rs` | Single-file staging scaffold; avoids a 1-file `rusnux-qcacld` crate |
| `drivers/soc/qcom/lib.rs:13` | `../../rpmsg/qcom_glink_native.rs` | Single-file transport scaffold; avoids a 1-file `rusnux-rpmsg` crate |
| `drivers/video/lib.rs:9,12` | `../gpu/drm/msm/dsi/dsi_host.rs`, `../gpu/drm/msm/sde/sde_kms.rs` | Moving into `rusnux-drv-gpu` would couple non-Qcom display (`selftests`) to optional `qcom-drivers` |
| `net/lib.rs:15` | `../drivers/net/loopback.rs` | Used directly by `rusnux-net` (`rtnetlink`, `af_inet`); moving into `rusnux-drv-net` would couple generic networking to optional Qcom IPA/WLAN |
| `fs/vfs.rs:7` | `../mm/shmem.rs` | Implements `fs/vfs.rs` traits (`Filesystem`, `Stat`, `NodeKind`, `VfsError`); moves to `rusnux-mm` once those traits lift into `include/linux/fs.rs` |
| `fs/lib.rs:19` | `../tools/testing/selftests/filesystems/gpt.rs` | Mixes `rusnux_block::gpt` re-exports with `ext4`/`ramdisk` selftest helpers |
| `security/selinux/mod.rs:10` | `../../tools/testing/selftests/selinux/selftest.rs` | Internal unit selftest using `use super::*;` on private items |
| `tools/testing/check-dtb.rs:3,5,7` | `drivers/of/fdt.rs`, `arch/arm64/kernel/devtree.rs`, `arch/arm64/boards/sm6125-ginkgo/resources.rs` | Standalone host `rustc` binary built without Cargo |
| `include/uapi/lib.rs:8,11,13,15` | `../asm-generic/{fcntl,ioctls,poll,termbits}.rs` | Mirrors upstream Linux `include/uapi/` vs `include/asm-generic/` layout |

### 4. Intra-crate `#[path]` directives

All other `#[path]` declarations (inside `drivers/lib.rs`, `arch/arm64/lib.rs`, `drivers/{iommu,irqchip,md,mmc,usb}/**`, `fs/{ext4/mod,lib,vfs}.rs`, `kernel/{cgroup,futex,printk}/**`, `mm/lib.rs`, `net/netlink/af_netlink.rs:5`, `security/selinux/mod.rs:{4,6,8,14}`, `tools/testing/selftests/kernel.rs`) point inside the same crate's own directory tree to preserve Linux v4.14 paths.
