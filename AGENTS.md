# AGENTS.md — Rusnux

> Independent, zero-Linux-dependency, **generic multi-device ARM64 kernel**
> written in Rust (`no_std`), structured like the upstream Linux kernel so
> vendor, SoC, and board code stays strictly isolated in its own vendor/board
> directories. `qemu-virt` and `sm6125-ginkgo` are two supported platforms —
> not the identity of the kernel.

---

## 1. Build environment

Follow [README.md](README.md) for the Windows toolchain, QEMU boot and
Clippy commands. Use the workspace target `aarch64-unknown-none`.
By default `.\scripts\build.ps1` emits only `out/rusnux.Image` and
`out/rusnux.elf`; board-named alias copies are emitted only when `-Board`
explicitly selects a board.

Cargo feature flags on `init` (all enabled by default for the unified image):
- `mach-qemu-virt` — QEMU `virt` platform support
- `board-sm6125-ginkgo` — Redmi Note 8 (`SM6125` / `ginkgo`) board support
- `qcom-drivers` — Qualcomm vendor drivers (GPU/KGSL, TrustZone, IPA/WLAN, modem, audio)
- `android-compat` — Optional Android boot profile and IPC compatibility hooks

## 2. Board Profiles & External Reference Artifacts

Device-specific documentation, ABI expectations, and bring-up notes live under
`Documentation/boards/<board>/` rather than in generic kernel docs or code.

For the **Redmi Note 8 (`ginkgo` / Qualcomm `SM6125` / `trinket`)** board:
- [DT hardware map](Documentation/boards/sm6125-ginkgo/ginkgo-dt-map.md)
- [RAM-only boot guide](Documentation/boards/sm6125-ginkgo/ginkgo-ram-boot.md)
- [MIUI V12.5.2.0 userspace profile](Documentation/boards/sm6125-ginkgo/miui-v12.5.2-profile.md)
- [RE backlog](Documentation/boards/sm6125-ginkgo/re-backlog.md) & [RE findings](Documentation/boards/sm6125-ginkgo/re-ida-findings.md)
- Board scripts: `tools/boards/sm6125-ginkgo/` (`boot-ginkgo-ram.ps1`, `capture-ginkgo-usb.ps1`)
- External stock firmware and hardware evidence live outside this repo in `..\devices\redminote8\` (`docs/`, `dumps/stock.config`, `work/stock_boot/{dtb,Image}`, `stockfirmware/images/`).

Generic userspace interface contracts live in [`Documentation/ABI/`](Documentation/ABI/README).
For Android IPC, the kernel exposes `binderfs` nodes; userspace (`init.rc` /
`ueventd.rc`) owns `/dev/{binder,hwbinder,vndbinder}` symlinks, permissions,
and SELinux labels.

---

## 3. Repository Architecture & Conventions

See [Documentation/layout.md](Documentation/layout.md) for the source map, crate boundaries and checks.

```text
rusnux/
├── arch/arm64/               # Generic ARM64 HAL, kernel/, mm/, linker scripts, and boards/
├── block/                    # BlockDevice, RAM disks, GPT
├── drivers/                  # Generic frameworks + isolated vendor subdirs:
│   ├── android/              # Generic Android kernel drivers (binder, ashmem)
│   ├── clk/qcom/             # Qualcomm clock controllers
│   ├── dma-buf/              # Buffer sharing / ION
│   ├── firmware/qcom/        # Qualcomm SCM / QSEECOM / smcinvoke / QCE / tzlog
│   ├── gpu/msm/              # Qualcomm Adreno KGSL / GMU / ringbuffer
│   ├── iommu/arm/arm-smmu/   # ARM SMMU v2
│   ├── net/ipa/qcom/         # Qualcomm IPA/GSI offload
│   ├── net/wireless/qcom/    # Qualcomm WLAN
│   ├── remoteproc/qcom/      # Qualcomm PIL / QMI / transport
│   └── video/msm/            # Qualcomm MDSS/SDE display
├── fs/                       # VFS, devfs, pseudo filesystems, ext4, f2fs and ELF
├── include/uapi/             # Generic Linux AArch64 UAPI types and constants
├── init/                     # Kernel entry, traps, boot profiles and checks
├── ipc/                      # IPC crate and shared ioctl helpers
├── kernel/                   # sched/, syscall/, compat/, printk/ and core services
├── lib/                      # Common software routines
├── mm/                       # Physical memory, heap and virtual memory
├── net/                      # Buffers, Netlink and UNIX sockets
├── security/                 # SELinux and seccomp
├── sound/soc/qcom/           # Qualcomm ASoC / FastRPC audio
├── scripts/                  # Build, initramfs and lint commands
├── tools/                    # Host tools, boards/<board>/, testing/ and re/
└── Documentation/            # Layout, ABI/, compatibility matrix, and boards/<board>/
```

### Strict Rules for Agents
1. **Zero Linux code dependency**: Do not link against or vendor Linux kernel C source/headers. Clean-room Rust `no_std` implementation informed by hardware specs, extracted DTBs, and reverse engineering.
2. **Never flash eMMC automatically**: Only produce bootable `Image`/`boot.img` artifacts and verify in QEMU; on-device testing uses `fastboot boot` explicitly requested by the user.
3. **Evidence over guessing**: Extract every SoC MMIO address, IRQ, and reserved-memory range from device DTBs (via `tools/re/`) or binary analysis of stock firmware/images and clearly mark any unverified register offset as `TODO(re)`.
4. **Keep vendor/board isolation clean**: Do not leak board names, vendor MMIO addresses, or distro-specific policy into generic core crates, `include/uapi/`, `arch/arm64/` core, or generic `Documentation/ABI/` files.
5. **Always keep the build green**: `cargo check` / `.\scripts\build.ps1` and `.\tools\testing\run-qemu.ps1` must pass before merging changes.
6. **Commit cleanly**: Small, logical git commits with clear prefixes (`arch:`, `kernel:`, `drivers:`, `board:`, `abi:`, `re:`, `docs:`, `build:`).
