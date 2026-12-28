# AGENTS.md — Rusnux

> Independent, zero-Linux-dependency ARM64 kernel written in Rust (`no_std`),
> designed as a generic AArch64 platform kernel with a board/SoC layer targeting
> **Redmi Note 8 (`ginkgo` / Qualcomm `SM6125` / Snapdragon 665 / `trinket`)**
> and a Linux/Android/MIUI syscall & driver ABI compatibility layer for eventual MIUI
> userspace support.

---

## 1. Build environment

Follow [README.md](README.md) for the Windows toolchain, QEMU boot and
Clippy commands. Use the workspace target `aarch64-unknown-none`. The
hardware notes below describe the development setup. Device artifacts
are external to this repository.

## 2. Target Device Reference Files (Redmi Note 8 / `ginkgo`)

All hardware evidence and stock firmware artifacts live in `..\devices\redminote8\`:

| Path | Description |
|---|---|
| `docs/README.md` | Device summary (`ginkgo`, `SM6125` / `trinket`, MIUI `V12.5.2.0.RCOMIXM`, Android 11) |
| `docs/hardware-and-boot.md` | Unlocked bootloader, AVB, Secure Boot, CPU topology, RAM, eMMC partitions |
| `docs/el2-and-firmware.md` | Qualcomm `hyp` EL2 ownership, `reserved-memory` map, SCM/PSCI/QSEECOM/SMMU interfaces |
| `docs/kernel-and-mitigations.md` | Stock `4.14.190` config, loaded `*_dlkm` modules, `/dev/*` nodes |
| `dumps/stock.config` | Extracted `/proc/config.gz` (reference for required MIUI features/syscalls/nodes) |
| `work/stock_boot/dtb` | Concatenated stock FDT blobs (`1,172,101` bytes; device reports `ro.boot.dtb_idx=8`) |
| `work/stock_boot/Image` | Stock uncompressed ARM64 kernel (`35,795,456` bytes) — RE input for IDA 9.5 |
| `stockfirmware/images/` | `abl.elf`, `boot.img`, `devcfg.mbn`, `dtbo.img`, `hyp.mbn`, `recovery.img`, `tz.mbn`, `vbmeta.img`, `xbl.elf`, `xbl_config.elf` |
| `baremetal/` | Reference bare-metal ARM64 stub (`entry.S`, `linker.ld`, `sysregs.h`, `vectors.S`) |

### Key Hardware Facts (Verified)
- **SoC**: Qualcomm `SM6125` / Snapdragon 665 (`trinket`), 8x Kryo 260 (4x little `0x51:0x801` + 4x big `0x51:0x800`), 4K pages, `VA_BITS=39` in stock kernel.
- **Entry EL**: **EL1** (EL2 is owned by signed Qualcomm `hyp`/QHEE; `ro.boot.secureboot=1`). Kernel interacts with EL2/EL3 strictly via **SMCCC / PSCI / Qualcomm SCM**.
- **Bootloader**: Unlocked (`ro.boot.flash.locked=0`). Non-A/B partition layout. Always prefer `fastboot boot` for RAM-only experiments before touching any partition.
- **Storage**: eMMC (`4744000.sdhci`), `system` (ext4 ro), `vendor` (ext4 ro), `metadata` (ext4 rw), `userdata` (f2fs rw, FBE inlinecrypt).
- **RAM**: ~3.7 GB (`3,720,708 kB`). Key reserved regions: `hyp_region@45700000`, `xbl_aop_mem@45e00000`, `smem@46000000`, `modem_region@4b000000`, `pil_video_region@52e00000`, `wlan_msa_region@53300000`, `cdsp_regions@53500000`, `pil_adsp_region@55300000`, `ipa_gsi_region@57510000`, `gpu_region@57515000`, `cont_splash_region@5c000000`, `qseecom_region@5e400000`, `ramoops@61600000`.
- **Console**: `ttyMSM0` (Qualcomm GENI SE UART) on device; PL011 UART (`0x0900_0000`) on QEMU `virt`.
- **MIUI userspace requirements**: Linux AArch64 syscall ABI, Binder/HwBinder/VndBinder (`binderfs`), `ashmem`, `ion`/`dma-buf`, `KGSL` (`/dev/kgsl-3d0`), `QSEECOM` (`/dev/qseecom`), `smcinvoke`, `QCE`, `FastRPC` (`/dev/adsprpc-smd`), `diag`, `drm`/`fb`, `input`/`touch`, `ext4`/`f2fs`/`dm-verity`, `FBE`, `SELinux` policy compat layer, `epoll`/`futex`/`clone`/`execve`/`mmap`, `netlink`/sockets/Wi-Fi (`wlan`)/RIL, `ALSA`/ADSP audio, sensors, camera, power/thermal/charging.

---

## 3. Repository Architecture & Conventions

See [Documentation/layout.md](Documentation/layout.md) for the source map, crate boundaries and checks.

```text
rusnux/
├── arch/arm64/               # ARM64 HAL, kernel/, mm/, boards/ and linker scripts
├── block/                    # BlockDevice, RAM disks, GPT
├── drivers/                  # Hardware drivers, Android Binder and ashmem
├── fs/                       # VFS, pseudo filesystems, ext4, f2fs and ELF
├── include/uapi/             # Shared ABI types and constants
├── init/                     # Kernel entry, traps and boot checks
├── ipc/                      # IPC crate and ioctl helpers
├── kernel/                   # sched/, syscall/, compat/, printk/ and core services
├── lib/                      # Common software routines
├── mm/                       # Physical memory, heap and virtual memory
├── net/                      # Buffers, Netlink and UNIX sockets
├── security/                 # SELinux and seccomp
├── sound/soc/qcom/           # Audio
├── scripts/                  # Build and lint commands
├── tools/                    # Compatibility scripts, testing/ and re/
└── Documentation/            # Architecture, compatibility, bring-up and RE
```

### Strict Rules for Agents
1. **Zero Linux code dependency**: Do not link against or vendor Linux kernel C source/headers. Clean-room Rust `no_std` implementation informed by hardware specs, extracted DTBs, and reverse engineering with IDA 9.5.
2. **Never flash eMMC automatically**: Only produce bootable `Image`/`boot.img` artifacts and verify in QEMU; on-device testing uses `fastboot boot` explicitly requested by the user.
3. **Evidence over guessing**: Extract every SM6125 MMIO address, IRQ, and reserved-memory range from `work/stock_boot/dtb` (via `tools/re/`) or IDA 9.5 analysis of `work/stock_boot/Image` and clearly mark any unverified register offset as `TODO(re)`.
4. **Always keep the build green**: `cargo check` / `cargo build --target aarch64-unknown-none` and `tools/run-qemu.ps1` must pass before merging changes.
5. **Commit cleanly**: Small, logical git commits with clear prefixes (`arch:`, `kernel:`, `drivers:`, `board:`, `abi:`, `re:`, `docs:`, `build:`).
