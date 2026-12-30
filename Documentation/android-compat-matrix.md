# Linux / Android ABI Compatibility Matrix — `rusnux`

> **Scope**: Tracks Rusnux's **generic AArch64 Linux & Android userspace ABI** compatibility alongside reference **board/distro bring-up notes** for our first hardware target.
> **Architecture**: This matrix covers the ARM64 image only. The x86-64 image is documented in [`tools/testing/x86_64/`](../tools/testing/x86_64/README.md).
> **Reference device profile**: Xiaomi Redmi Note 8 (`ginkgo` / Qualcomm `SM6125` / Snapdragon 665 / `trinket`), Android 11 (SDK 30), MIUI `V12.5.2.0.RCOMIXM` (`RKQ1.201004.002`), security patch `2022-02-01` — see [`Documentation/boards/sm6125-ginkgo/miui-v12.5.2-profile.md`](boards/sm6125-ginkgo/miui-v12.5.2-profile.md).
> **Generic ABI specs**: [`Documentation/ABI/`](ABI/README) (`stable/dev-core`, `testing/dev-android-ipc`, `testing/dev-qcom-platform`, `testing/procfs-entries`, `testing/sysfs-entries`).
> **Reference stock kernel**: `4.14.190-perf-gceaf914a4ae1-dirty` (AArch64, 4K pages, `VA_BITS=39`, non-A/B eMMC).
> **Design rule**: Zero Linux C source/header dependency — clean-room `#![no_std]` Rust informed by hardware specifications, extracted DTBs, and reverse engineering. Vendor- and board-specific contracts are kept out of generic kernel code.

## Status Legend

| Status | Meaning |
|---|---|
| `Implemented` | Clean-room Rust ABI, protocol, parser, or driver logic complete and verified at compile/unit/QEMU level. |
| `Scaffold` | Struct layouts, register descriptors, ioctl constants, traits, and state machines exist; runtime wiring or full hardware programming pending. |
| `Needs RE / HardwareBringup` | Requires DT/IDA 9.5 verification of SM6125 MMIO registers, proprietary firmware handshakes, or live `fastboot boot` testing on `ginkgo`. |

---

## 1. Boot, Exception Level & Firmware Boundary

| Component | Stock / Hardware Fact | Status | Source Crate / Path | Verification Method |
|---|---|---|---|---|
| ARM64 Linux `Image` boot header | `ARM\x64` magic at `0x38`, `text_offset=0x80000`, unpacked via `mkbootimg.py` | `Scaffold` | `arch/arm64/kernel/head.rs` | QEMU `virt` boot; `llvm-objdump` header check; later `fastboot boot` |
| Entry Exception Level (**EL1**) | EL2 owned by signed Qualcomm `hyp` / QHEE (`ro.boot.secureboot=1`); `hyp_region@45700000` | `Scaffold` | `arch/arm64/include/asm/sysreg.rs` | QEMU `virt` (`-M virt`) + `fastboot boot` EL readout |
| SMCCC / PSCI client | `smc #0` / `hvc #0` (`Conduit::Smc` on `ginkgo`, `Hvc` on QEMU); `CPU_ON`/`OFF`, `SYSTEM_RESET`/`OFF` | `Scaffold` | `arch/arm64/kernel/smccc-call.rs`, `drivers/firmware/psci.rs`, `arch/arm64/kernel/psci.rs` | QEMU `virt` PSCI shutdown/reboot; `fastboot boot` SMP bring-up |
| Reserved memory protection | Exclude `hyp_region@45700000`, `xbl_aop_mem@45e00000`, `smem@46000000`, `modem_region@4b000000`, `pil_video_region@52e00000`, `wlan_msa_region@53300000`, `cdsp_regions@53500000`, `pil_adsp_region@55300000`, `ipa_gsi_region@57510000`, `gpu_region@57515000`, `cont_splash_region@5c000000`, `qseecom_region@5e400000`, `ramoops@61600000` | `Scaffold` | `mm/page_alloc.rs`, `arch/arm64/boards/sm6125-ginkgo/` | `parse_dtb.py` cross-check against `stock_boot/dtb` (idx 8); PMM selftest in QEMU |
| Early console (`ttyMSM0` / PL011) | PL011 (`0x0900_0000`) on QEMU; Qualcomm QUPv3 GENI SE UART on `ginkgo` | `Scaffold` (PL011) / `Needs RE / HardwareBringup` (GENI) | `drivers/tty/serial/` | QEMU `virt` serial log; `parse_dtb.py` + `fastboot boot` |
| Persistent crash log (`ramoops`) | `ramoops@61600000`, Linux `pstore`/`DBGC` compatible ring buffer | `Scaffold` | `fs/pstore/ram.rs` (`rusnux_fs::ramoops`) | In-memory buffer test in QEMU; reboot/recovery inspection on device |

---

## 2. CPU, MMU, SMP, Interrupts & Timers

| Component | Stock / Hardware Fact | Status | Source Crate / Path | Verification Method |
|---|---|---|---|---|
| CPU topology (`8x Kryo 260`) | Cluster 0: 4x little (`0x51:0x801`); Cluster 1: 4x big (`0x51:0x800`); `fp asimd evtstrm aes pmull sha1 sha2 crc32 cpuid` | `Scaffold` | `arch/arm64/kernel/smp.rs` | QEMU `-smp 8` smoke test; `fastboot boot` `MIDR_EL1`/`MPIDR_EL1` dump |
| Exception vectors & `TrapFrame` | 16-entry 2 KiB-aligned `VBAR_EL1` table; `EC == 0x15` AArch64 `SVC` dispatch hook | `Scaffold` | `arch/arm64/kernel/entry.rs` | QEMU `virt` fault/SVC test |
| 4K-page MMU (`VA_BITS=39`) | 3-level page tables (`PGTABLE_LEVELS=3`), `MAIR_EL1` (Normal WB, Device-nGnRnE, NC), `SW_TTBR0_PAN` & KPTI equivalents | `Scaffold` | `arch/arm64/mm/mmu.rs` | QEMU `virt` identity + MMIO map test |
| Interrupt Controller (`GICv2`/`GICv3`) | `GICv2` (`GICD`/`GICC`) for QEMU `virt`; `GICv3` (`GICD`/`GICR` + `ICC_*_EL1`) for `SM6125` | `Scaffold` | `drivers/irqchip/`, `arch/arm64/kernel/irq.rs` | QEMU `virt` IRQ test; `parse_dtb.py` + `fastboot boot` on `ginkgo` |
| ARM Generic Timer | `CNTFRQ_EL0`, `CNTVCT_EL0`, `CNTPCT_EL0`, virtual timer IRQ; `BogoMIPS=38.40` (19.2 MHz counter) | `Scaffold` | `arch/arm64/include/asm/arch_timer.rs`, `drivers/clocksource/arm_arch_timer.rs`, `kernel/time/tick_common.rs` | QEMU `virt` monotonic timer & tick selftest |
| Context switch & scheduler | Callee-saved `TaskContext`, round-robin queue, `Creds` (`uid`/`gid`/`caps`/`selinux_sid`) | `Scaffold` | `arch/arm64/include/asm/processor.rs`, `kernel/sched/core.rs` | QEMU `virt` multi-task switch test |
| Errata & mitigations | Cortex/Kryo errata `819472`..`1188873`, `WORKAROUND_REPEAT_TLBI`, `STRICT_KERNEL_RWX`, `ARM64_TAGGED_ADDR_ABI` | `Needs RE / HardwareBringup` | `arch/arm64/`, `mm/` | IDA 9.5 check of stock `Image` + hardware bring-up |

---

## 3. Bionic / AArch64 Syscall ABI & ELF64 Runtime

| Component | Stock / Hardware Fact | Status | Source Crate / Path | Verification Method |
|---|---|---|---|---|
| Linux `errno` table (`EPERM`..`EHWPOISON`) | Negative `-errno` returns in `x0` (`-4095..=-1`), `from_code`, `name`, aliases | `Implemented` | `include/uapi/asm_generic/errno.rs` | `cargo check --target aarch64-unknown-none` |
| AArch64 syscall numbers (`asm-generic`) | `0..=294`, `424..=440` (`io_setup`..`clone3`, `faccessat2`, `process_madvise`), `syscall_name()` | `Implemented` | `include/uapi/asm_generic/unistd.rs` | `cargo check --target aarch64-unknown-none` |
| ABI-exact `#[repr(C)]` structs & ioctl codecs | `UtsName` (390B), `Timespec` (16B), `Timeval` (16B), `Stat` (128B arm64), `StatFs` (120B), `IoVec` (16B), `Sysinfo` (112B), `LinuxDirent64`, `Rlimit` (16B), `EpollEvent` (16B aligned), `KernelSigAction` (32B), `SigAltStack` (24B), `AuxvType`, `CloneFlags`, `MmapProt`, `MmapFlags`, `FutexOp`, `_IO`/`_IOR`/`_IOW`/`_IOWR` | `Implemented` | `include/uapi/linux/types.rs` | Compile-time `size_of` assertions on `aarch64-unknown-none` |
| Syscall dispatcher & trace hooks | `SyscallHandler` trait, `dispatch_syscall(handler, nr, args)`, default `Rusnux` `uname`, enter/exit hooks | `Implemented` (dispatch layer) / `Scaffold` (kernel backends) | `kernel/compat/dispatch.rs`, `include/linux/syscalls.rs`, `kernel/syscalls.rs`, `kernel/trace/trace_syscalls.rs` | Unit/QEMU SVC dispatch test; bionic static binary smoke test |
| `/dev`, `/proc`, `/sys` ABI contracts | Generic core/Android/QCOM node specs + separate MIUI V12.5.2.0 device profile (18 `/dev/*`, 11 `/proc/*`, 7 `/sys/*`) | `Implemented` (docs, devtmpfs, sysfs, uevents) / `Scaffold` (class drivers for the listed nodes) | `Documentation/ABI/`, `Documentation/boards/sm6125-ginkgo/miui-v12.5.2-profile.md`, `drivers/base/`, `fs/sysfs/` | Cross-check vs `devices/redminote8/docs/kernel-and-mitigations.md` |
| ELF64 and interpreter handoff | `PT_LOAD`, `PT_INTERP`, `PT_PHDR`, `PT_TLS`, AArch64 auxv | Implemented for initramfs PID 1 and execve | `fs/binfmt_elf.rs`, `fs/elf_load.rs`, `fs/exec.rs` | QEMU GICv2/v3, external Android 11 bootstrap linker, PIE with TLS and a shared library |
| Userspace `[vdso]` | `AT_SYSINFO_EHDR`, versioned time and signal functions | Fixed RX page, virtual counter timebase, no vvar | `arch/arm64/kernel/vdso/` | Rusnux OS `scripts/test-elf-dynamic.py` checks the clock fast path, syscall fallback and signal return |
| ASLR (`mmap_rnd_bits=18`) & KASLR | Stock uses `CONFIG_ARCH_MMAP_RND_BITS=18`, `CONFIG_RANDOMIZE_BASE=y`, `chosen/kaslr-seed` | `Needs RE / HardwareBringup` | `mm/mmap.rs`, `arch/arm64/` | Verify randomized `/proc/self/maps` across runs |
| `futex`, `epoll`, signals, `clone`/`execve`, `prctl` | Core Android ART / bionic runtime primitives (`FUTEX_WAIT`/`WAKE`/`*_BITSET` + `set_robust_list`, `epoll_create1`/`ctl`/`pwait`, `clone`/`clone3`, `execve`, `prctl`, signal delivery/masks; `arch/arm64/kernel/signal.rs` implements Linux AArch64 `rt_sigframe` with `siginfo_t` in `x1`, `ucontext_t` in `x2`, and `fpsimd_context`, verified by 5 unit tests) | `Implemented` (core subset) / `Needs RE / HardwareBringup` (remaining ops & full bionic suite) | `kernel/futex/`, `fs/eventpoll.rs`, `kernel/signal.rs`, `arch/arm64/kernel/signal.rs`, `kernel/fork.rs`, `fs/exec.rs`, `kernel/sys.rs` | Execute bionic test suite / Android `init` stage 1 |
| `bpf` (`BPF_SYSCALL`), `io_uring`, `perf_event_open` | `kernel/bpf/` implements `no_std` safe eBPF verifier, interpreter, maps, object registry, `bpffs` pinning, and socket attach points (`SocketFilter`, `CgroupSkb`, `CgroupSock`) with `SYS_BPF` dispatched (`BPF_MAP_*`, `BPF_PROG_LOAD`/`ATTACH`/`DETACH`/`TEST_RUN`, `BPF_OBJ_PIN`/`GET`). `io_uring` and `perf_event_open` are not dispatched. | `Implemented` (safe eBPF core + `SYS_BPF`) / `Needs RE / HardwareBringup` (`io_uring`, `perf_event_open`, Android `netd`/`bpfloader`) | `kernel/bpf/`, `kernel/compat/dispatch.rs`, `include/uapi/asm_generic/unistd.rs` | Test Android 11 `netd` & `bpfloader` startup |

---

## 4. Android IPC & Shared Memory

| Component | Stock / Hardware Fact | Status | Source Crate / Path | Verification Method |
|---|---|---|---|---|
| Binder / HwBinder / VndBinder (`binderfs`) | `/dev/binderfs/*` exposed by kernel (userspace owns `/dev/{binder,hwbinder,vndbinder}` symlinks); protocol 8, magic `b'b'`. Pure-Rust `no_std` modular engine implements `range_alloc`, `allocation`, `page_range`, `thread`, `node/` (refs & death notifications), `transaction` (`BC_TRANSACTION_SG`/`BC_REPLY_SG` + callback-decoupled `BINDER_TYPE_FD`/`BINDER_TYPE_FDA` translation), `deferred_close`, `freeze` (`BINDER_FREEZE`/`BINDER_GET_FROZEN_INFO`, `BR_FROZEN_REPLY`), `binderfs` (`BINDER_CTL_ADD`), `stats`, `debug`, and `security`. `rust_binder_main.rs` (`BinderFile::unlocked_ioctl`) wires all Binder ioctls directly (`fs/ioctl.rs` delegates non-generic ioctls), PMM-backed RO arena `mmap` (copy-based via `copy_to_phys_page`/`copy_from_phys_page`), blocking waits (`block_on_device`/`wake_device`), `BinderSecurity` hooks, and `BINDER_TYPE_FD` pre-duplication via `fget`/`fd_install`. Pending: zero-copy cross-`TTBR0` page sharing and `BINDER_TYPE_FDA` pre-duplication in `precopy_binder_txn`. | `Implemented` (engine, `rust_binder_main.rs` ioctls, blocking waits, `BINDER_TYPE_FD` dup, copy-based PMM arena) / `Scaffold` (zero-copy sharing, `BINDER_TYPE_FDA` dup) | `drivers/android/binder/`, `drivers/android/binder/rust_binder_main.rs`, `rusnux.rs` (`mod binder_security`), `include/uapi/linux/android/binder.rs` | `selftest_binder` (all modules) + `test_devfs_binderfs_separation()` (`tools/testing/selftests/kernel.rs`) + QEMU `BINDER_VERSION` / round-trip test |
| `ashmem` (`/dev/ashmem`) | `crw-rw-rw- root:root`, magic `0x77` (`__ASHMEMIOC`); partial-range `ASHMEM_PIN`/`UNPIN`/`GET_PIN_STATUS`/`PURGE_ALL_CACHES`, name/size/prot-mask ioctls, page-backed `AshmemRuntimeTable` with global LRU shrinker, and `AshmemFile` `FileOperations` (`unlocked_ioctl`, `mmap`) wired at `/dev/ashmem` (`kernel/fs_runtime/open.rs`) | `Implemented` (driver, ioctls, `mmap`, LRU shrinker) | `drivers/android/ashmem.rs`, `kernel/fs_runtime/open.rs` | QEMU userspace mmap + pin/unpin test |
| ION / `dma-buf` (`/dev/ion`) | `crw-rw-r-- system:system`, magic `b'I'`, generic `IonHeapProfile::new(name, heaps)`; `ION_FLAG_CP_*` vendor flags are still defined in `drivers/dma-buf/ion/ion.rs`, while `SM6125_ION_HEAPS` / `sm6125_ion_profile()` live in board code. `/dev/ion` is not yet wired into `kernel/fs_runtime/open.rs` or `drivers/base/`. | `Scaffold` | `drivers/dma-buf/ion/`, `arch/arm64/boards/sm6125-ginkgo/peripherals.rs` | QEMU alloc/share test; on-device secure heap check |
| `memfd_create` & Unix domain sockets | `SYS_MEMFD_CREATE` backed by `MemfdTable` (`MAX_MEMFDS=8`, `MAX_MEMFD_SIZE=1 MiB`, `FileOperations`); `AF_UNIX` `SOCK_STREAM`/`SOCK_DGRAM`, accept queue (`MAX_ACCEPT_QUEUE=4`), `ByteRing` (`UNIX_BUF_CAP=256`), and `SCM_RIGHTS` FD passing (`SCM_MAX_FD=16`) wired to socket syscalls | `Implemented` (fixed-capacity subset) / `Scaffold` (full Android `logd`/`lmkd`/Zygote scale & seals) | `mm/memfd.rs`, `mm/shmem.rs`, `net/socket.rs`, `net/unix/af_unix.rs` | Bionic socket/memfd test |

---

## 5. Storage, Filesystems & Encryption

| Component | Stock / Hardware Fact | Status | Source Crate / Path | Verification Method |
|---|---|---|---|---|
| eMMC controller (`4744000.sdhci`) | Non-A/B (`ro.boot.bootdevice=4744000.sdhci`), ADMA2, HS400/HS200 | `Scaffold` | `drivers/mmc/host/` | `parse_dtb.py` + IDA 9.5 (`sdhci_msm`) + `fastboot boot` |
| GPT partition parser | `EFI PART` + CRC32 + UTF-16LE names (`system`, `vendor`, `metadata`, `userdata`, `boot`, `persist`, `*bak`) | `Implemented` | `block/partitions/efi.rs` | `RamBlockDevice` selftest in QEMU |
| `ext4` (`/`, `/vendor`, `/metadata`) | `/` & `/vendor` `ro`, `/metadata` `rw`, `seclabel`, `discard` | `Implemented` (read-only reader: superblock, extents, dirs, xattrs) / `Needs RE / HardwareBringup` (full VFS RW) | `fs/ext4/` | `RamBlockDevice` ext4 probe; mount real `/system` |
| `f2fs` (`/data` = `mmcblk0p87`) | `rw`, `seclabel`, `inlinecrypt`; stock fstab `fileencryption=ice,wrappedkey` | `Scaffold` (superblock probe) / `Needs RE / HardwareBringup` (full F2FS + FBE) | `fs/f2fs/` | Superblock probe in QEMU; live mount requires ICE and wrapped keys |
| fscrypt v1 (software) | AES-256-XTS contents, AES-256-CTS names, raw keys | Partial: context parsing, key derivation and both ciphers. No keyring, `FS_IOC_*` ioctls, filesystem hookup or wrapped keys, so it cannot read stock `/data` | `fs/crypto/`, `lib/crypto/` | Host `cargo test -p rusnux-fs`; QEMU `fscrypt` selftest |
| `dm-verity` & AVB 1.1 | `ro.boot.veritymode=enforcing`; `vbmeta` describes the `/vendor` hashtree with `sha1` | Partial: SHA-256 and SHA-1 verification, table line parsing, `ignore_zero_blocks`. No device-mapper ioctls, FEC or vbmeta wiring | `drivers/md/dm_verity_target.rs` | Host `cargo test -p rusnux-fs`; QEMU `verity` selftest. Not yet run against the stock vendor image |
| `exfat` (external SD) | Stock loads out-of-tree `exfat.ko` (`143360` bytes) | `Needs RE / HardwareBringup` | `drivers/mmc/host/` | Optional post-boot milestone |

---

## 6. Security, TrustZone & Crypto

| Component | Stock / Hardware Fact | Status | Source Crate / Path | Verification Method |
|---|---|---|---|---|
| Qualcomm SCM (EL1 → EL2/EL3) | `CONFIG_QCOM_SCM=y`, `QCOM_SCM_64=y`; PAS/PIL auth, mem-protect via SMCCC | `Scaffold` | `drivers/firmware/qcom_scm.rs` | IDA 9.5 analysis of `hyp.mbn` / stock `Image` + `fastboot boot` |
| QSEECOM (`/dev/qseecom`) | `crw-rw---- system:drmrpc`, magic `0x97`, `qseecom_region@5e400000`, `46d00000.qseecom` | `Scaffold` | `drivers/misc/qseecom.rs` | IDA 9.5 (`qseecom`) + `keymaster-4-0` / `gatekeeper-1-0` handshake |
| `smcinvoke` (`/dev/smcinvoke`) | `crw-rw---- system:drmrpc`; magic `0x98` (verified on SM6125 stock Image) | `Needs RE / HardwareBringup` | `drivers/soc/qcom/smcinvoke.rs`, `Documentation/ABI/testing/dev-qcom-platform` | RE of stock `smcinvoke` driver |
| Qualcomm Crypto Engine (`/dev/qce`) | `crw-rw---- system:drmrpc`; FBE / Keymaster / `QTI_CRYPTO_TZ=y`; magic `0x87` (verified on SM6125 stock Image) | `Needs RE / HardwareBringup` | `drivers/crypto/msm/qcedev.rs`, `Documentation/ABI/testing/dev-qcom-platform` | RE of stock `qce` / `qcrypto` |
| TrustZone log (`c125720.tz-log`) | `CONFIG_MSM_TZ_LOG=y` | `Scaffold` | `drivers/firmware/qcom/tz_log.rs` | `parse_dtb.py` + `fastboot boot` buffer dump |
| SELinux compatibility layer | Stock `Enforcing`, `DEVELOP=y`, `CHECKREQPROT_VALUE=0`; `/sys/fs/selinux` | Partial: binary `policydb` 15-33, AVC with `avc:` records, MLS constraints, booleans, `genfscon` and `fs_use_*`, `/proc/<pid>/attr`, selinuxfs, `security.selinux` xattrs and hooks for files, exec, mmap, fork, sockets, Netlink, Binder, signals, capabilities, ashmem, memfd and mount (`ptrace` only checks permissions). Not implemented: `file_contexts` (userspace), pipes, `fd { use }` across exec, `sock_file` on UNIX paths, network object labeling, netlink notifications and the status page | `security/selinux/`, `security/selinux/selinuxfs_vfs.rs`, `fs/proc/attr.rs`, `fs/xattr.rs`, `fs/ext4/xattr.rs` | `tools/testing/run-selinux.ps1` (EL0 in QEMU, GICv2/v3), host `cargo test -p rusnux-security`, QEMU `selinux_hooks` selftest |
| `seccomp` BPF & POSIX capabilities | `CONFIG_SECCOMP_FILTER=y`; `kernel/seccomp.rs` (`#![forbid(unsafe_code)]`) implements `sys_seccomp` (`SECCOMP_SET_MODE_STRICT`, `SECCOMP_SET_MODE_FILTER`, `SECCOMP_GET_ACTION_AVAIL`), `prctl(PR_SET_SECCOMP)`, classic BPF validator (`validate_program`), interpreter (`eval_program`), stacked filters (`SeccompFilterStack<8, 64>`), and `selftest_seccomp()`; enforced on every syscall entry in `kernel/entry/syscall_common.rs` (`ALLOW`, `LOG`, `ERRNO`, `TRAP`→`SIGSYS`, `KILL_*`→`SIGKILL`/`SIGSYS`; `TRACE`/`USER_NOTIF` return `ENOSYS`; `TSYNC` flag accepted without multi-thread sync). `kernel/cred.rs` tracks `cap_effective`/`cap_permitted`/`cap_inheritable` (no `CapBnd` field yet). | `Implemented` (classic BPF validator/VM, filter stack, syscall-entry enforcement, `Cred` masks) / `Needs RE / HardwareBringup` (`TSYNC`, `TRACE`/`USER_NOTIF`, `CapBnd`, Zygote/app sandboxing) | `kernel/seccomp.rs`, `kernel/entry/syscall_common.rs`, `kernel/sys.rs`, `kernel/cred.rs` | `selftest_seccomp()`; verify Zygote/app sandboxing |

---

## 7. Display & GPU

| Component | Stock / Hardware Fact | Status | Source Crate / Path | Verification Method |
|---|---|---|---|---|
| Continuous splash framebuffer | `cont_splash_region@5c000000`, 1080×2340 linear FB (`SimpleFb` + 8×8 `FbConsole`) | `Scaffold` | `drivers/video/`, `arch/arm64/boards/sm6125-ginkgo/peripherals.rs` | `fastboot boot` visible kernel log on Redmi Note 8 screen |
| MDSS / SDE / DPU DRM | `msmdrm_smmu`, `sde_smmu`, `dfps_data_region@5cf00000`, `disp_rdump_region@5c000000` | `Needs RE / HardwareBringup` | `drivers/gpu/drm/msm/` | `parse_dtb.py` + IDA 9.5 (`sde_kms`) |
| Adreno 610 KGSL (`/dev/kgsl-3d0`) | `crw-rw-rw- system:system`, magic `0x09`, `gpu_region@57515000`, `59a0000.kgsl-smmu`, `soc:qcom,kgsl-hyp`; `drivers/gpu/msm/kgsl.rs` implements per-owner `GpuAddressSpace` isolation at `KgslDevice`/`GpuBackend` (verified by 13 unit tests), with SM6125 SMMU hardware context-bank programming marked `TODO(re)` | `Scaffold` (per-owner isolation at `KgslDevice`/`GpuBackend`) / `Needs RE / HardwareBringup` (SM6125 SMMU/GMU hardware) | `drivers/gpu/msm/`, `drivers/iommu/arm_smmu.rs` | Host unit tests (`rusnux-drv-gpu`); IDA 9.5 (`kgsl`) + SMMU/GMU bring-up on device |
| SurfaceFlinger / HWC / Vulkan | Requires `KGSL` + `ION` + `sync_file` fences + DRM/SDE vsync | `Needs RE / HardwareBringup` | `drivers/gpu/msm/`, `drivers/gpu/drm/msm/`, `drivers/dma-buf/ion/` | Run Android `hwcomposer` + `surfaceflinger` |

---

## 8. Input, Sensors, Audio, Video, Camera & Power/Thermal

| Component | Stock / Hardware Fact | Status | Source Crate / Path | Verification Method |
|---|---|---|---|---|
| Touchscreens & GPIO keys | `evdev` ABI (`EV_SYN`/`EV_KEY`/`EV_ABS`); Goodix GT9886/GT9xx, Novatek NT36xxx, FocalTech FT8xxx panels | `Scaffold` | `drivers/input/`, `arch/arm64/boards/sm6125-ginkgo/peripherals.rs` | `parse_dtb.py` (identify panel variant) + GENI I2C + `fastboot boot` |
| Haptics / vibrator | PMIC / awinic haptic controller | `Scaffold` | `drivers/input/`, `arch/arm64/boards/sm6125-ginkgo/peripherals.rs` | DT inspection + SPMI/I2C test |
| Audio DSP / FastRPC (`/dev/adsprpc-smd{,-secure}`) | `pil_adsp_region@55300000`, `cdsp_regions@53500000`, `cdsp_sec_regions@5f800000`, 33 `*_dlkm` modules (`bolero_cdc`, `wcd937x`, `apr`, `q6`, `wglink`, etc.); fake DLKM state-machine stubs removed from kernel | `Scaffold` (FastRPC/APR/codec tables) / `Needs RE / HardwareBringup` (full DSP stack) | `sound/soc/qcom/`, `drivers/char/adsprpc.rs`, `arch/arm64/boards/sm6125-ginkgo/peripherals.rs` | IDA 9.5 RE of vendor `*_dlkm.ko` + `fastboot boot` |
| Video (Venus) | `pil_video_region@52e00000`, V4L2/OMX/Codec2 HAL | `Needs RE / HardwareBringup` | `drivers/soc/qcom/` (PIL descriptor only) | `parse_dtb.py` + IDA 9.5 |
| Camera (`cam_smmu`) | `soc:qcom,cam_smmu`, `msm_cam_smmu`, CCI/CSIPHY/IFE | `Needs RE / HardwareBringup` | *(not yet created)* | `parse_dtb.py` + IDA 9.5 |
| Sensors (SLPI / SSC / ADSP) | `sdsp_region` / FastRPC sensor hub | `Needs RE / HardwareBringup` | `drivers/char/adsprpc.rs` (FastRPC scaffold) | `parse_dtb.py` + vendor sensor HAL trace |
| Power, Clocks, PMIC & Thermal | `PM6125`/`PMI632` via SPMI Arbiter v5, `GCC`, `RPMh`/`AOP` (`xbl_aop_mem@45e00000`), `/sys/class/power_supply` | `Scaffold` (SPMI/GCC skeletons) / `Needs RE / HardwareBringup` (RPMh/thermal) | `drivers/clk/`, `drivers/spmi/`, `drivers/power/` | `parse_dtb.py` + IDA 9.5 + `fastboot boot` |

---

## 9. Connectivity & Modem

| Component | Stock / Hardware Fact | Status | Source Crate / Path | Verification Method |
|---|---|---|---|---|
| Core sockets & `AF_NETLINK` | Required by `netd`, `ueventd`, `wpa_supplicant`, `init` | `Scaffold` | `net/socket.rs`, `net/netlink/` | Host/QEMU netlink message codec test |
| IPA / GSI offload | `ips_fw_region@57500000`, `ipa_gsi_region@57510000`, `soc:ipa_smmu_{ap,uc,wlan}` | `Scaffold` | `drivers/net/ipa/` | `parse_dtb.py` + IDA 9.5 |
| WLAN (`qca_cld3` / `wlan.ko`) | Out-of-tree `wlan` (`7335936` bytes), `wlan_msa_region@53300000`; generic `nl80211` belongs in `net/wireless/` and `wpa_supplicant`/Wi-Fi HAL live in userspace (vendor-crate `Nl80211Cmd` removed; see `Rusnux OS`) | `Scaffold` / `Needs RE / HardwareBringup` | `drivers/net/wireless/qcom/qcacld-3.0/` | IDA 9.5 RE of stock `wlan.ko` |
| Bluetooth | Dedicated `bluetooth` partition, UART/slimbus HCI | `Needs RE / HardwareBringup` | *(not yet created)* | `parse_dtb.py` + vendor BT HAL |
| Modem / PIL / QMI / GLINK | `modem_region@4b000000`, baseband `NICOBAR_GEN_PACK`, `subsys-pil-tz`, `/dev/diag` (`vendor_qti_diag`); `RilBridge`/`RilError` removed (RIL/`rild` belongs in userspace; see `Rusnux OS`) | `Scaffold` | `drivers/soc/qcom/` | IDA 9.5 (`subsys-pil-tz`, `diag`) + SCM PIL auth |

---

## 10. Bring-Up Milestones (Recommended Order)

1. **Milestone 0 — QEMU `virt` boot & selftests**: `Image` boots via `tools/testing/run-qemu.ps1`, prints `Rusnux` banner on PL011, passes PMM/heap/FDT/VFS/ELF/GPT/timer selftests, dispatches AArch64 `SVC` (`uname` returning `Rusnux`).
2. **Milestone 1 — Static ARM64 bionic binary on QEMU**: `rusnux` loads and executes a static ELF64 test binary exercising `openat`, `read`, `write`, `mmap`, `brk`, `uname`, `clock_gettime`, `exit_group`.
3. **Milestone 2 — `ginkgo` RAM-only boot (`fastboot boot`)**: Verified DT map from `parse_dtb.py` drives GICv3, `ttyMSM0` GENI UART (or `cont_splash_region@5c000000` `FbConsole`), `ramoops@61600000`, and 8-core PSCI bring-up without modifying eMMC.
4. **Milestone 3 — Storage & Android `init` stage 1**: `4744000.sdhci` eMMC + GPT + read-only `ext4` mounts `/system` and `/vendor`; `linker64` loads `/system/bin/init` with Binder/ashmem/ION/devfs/procfs/sysfs.
5. **Milestone 4 — TrustZone / FBE / Display / Input**: `QSEECOM`/`smcinvoke`/`QCE` unlock `/data` (`f2fs` + `inlinecrypt`); `MDSS`/`SDE` + `KGSL` + touch panel bring up SurfaceFlinger and MIUI UI.
6. **Milestone 5 — Connectivity & Audio**: `wlan`, `ADSP` FastRPC/Bolero/WCD937x audio, `IPA`/`GSI`, and modem PIL/QMI/RIL.
