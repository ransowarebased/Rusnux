# AGENTS.md — Rusnux

## Mandatory Git policy — main only

- `main` is the only permitted branch in this repository. Never create, recreate, or publish another branch, locally or remotely. This includes temporary branches and branches created automatically by tools or agents.
- Before editing or committing, run `git branch --show-current` and confirm that it prints `main`. Make changes and commits directly on `main` in the primary working tree.
- Do not use detached HEAD or auxiliary worktrees for development. If the current directory is on another branch or detached, locate the primary `main` working tree with `git worktree list` and work there. Preserve all pending changes.
- Apply this policy to every agent, script, and automation working on Rusnux.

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
├── arch/arm64/               # Generic ARM64 HAL, kernel/, mm/, include/asm/, and boards/
├── block/                    # BlockDevice, ioprio, partitions/efi
├── drivers/                  # Generic frameworks + isolated vendor subdirs:
│   ├── android/              # Generic Android kernel drivers (binder)
│   ├── base/                 # Driver core, devtmpfs
│   ├── block/                # RAM disk (brd)
│   ├── char/                 # mem, random, adsprpc
│   ├── clk/                  # Clock core + qcom/ controllers
│   ├── clocksource/          # ARM arch timer
│   ├── crypto/msm/           # Qualcomm Crypto Engine (qcedev)
│   ├── firmware/             # PSCI, qcom_scm, qcom/tz_log
│   ├── gpu/                  # msm/ (Adreno KGSL / GMU) and drm/msm/ (SDE / DSI)
│   ├── i2c/busses/           # I2C bus drivers
│   ├── iio/                  # Sensors
│   ├── input/                # evdev, keyboard/, misc/, touchscreen/
│   ├── iommu/                # ARM SMMU v2, io-pgtable-arm
│   ├── irqchip/              # GICv2 / GICv3
│   ├── md/                   # dm-verity
│   ├── misc/                 # qseecom
│   ├── mmc/                  # MMC core and SDHCI hosts
│   ├── net/                  # loopback, ipa/
│   ├── of/                   # FDT, address translation, kobj
│   ├── phy/qualcomm/         # Qualcomm USB PHY
│   ├── power/supply/         # Power supply core
│   ├── rpmsg/                # Qualcomm GLINK
│   ├── rtc/                  # RTC class
│   ├── soc/qcom/             # Qualcomm SMEM, PIL, QMI, smcinvoke, APR
│   ├── spmi/                 # SPMI bus and PMIC arbiter
│   ├── staging/              # android/ (ashmem, ion/), qcacld-3.0/ (WLAN)
│   ├── tty/                  # tty_io, serial/
│   ├── usb/                  # dwc3/, gadget/
│   ├── video/                # backlight/, fbdev/
│   └── watchdog/             # qcom-wdt
├── fs/                       # VFS, proc/, sysfs/, ext4/, f2fs/, crypto/, pstore/ and ELF
├── include/                  # linux/ (internal interfaces) and uapi/ (AArch64 UAPI)
├── init/                     # Kernel entry, mounts, initramfs, boot profiles and checks
├── kernel/                   # sched/, time/, futex/, locking/, printk/, trace/, entry/, bpf/, cgroup/
├── lib/                      # Common software routines (crypto/, fonts/, kfifo, once, regio)
├── mm/                       # Physical memory, heap (slob), virtual memory, shmem
├── net/                      # core/, ipv4/, netlink/, unix/, socket
├── security/                 # SELinux
├── sound/soc/qcom/           # Qualcomm ASoC codecs and audio crate
├── scripts/                  # Build, initramfs and lint commands
├── tools/                    # Host tools, boards/<board>/, testing/selftests/ and re/
└── Documentation/            # Layout, ABI/, compatibility matrix, and boards/<board>/
```

### Strict Rules for Agents
1. **Zero Linux code dependency**: Do not link against or vendor Linux kernel C source/headers. Clean-room Rust `no_std` implementation informed by hardware specs, extracted DTBs, and reverse engineering.
2. **Never flash eMMC automatically**: Only produce bootable `Image`/`boot.img` artifacts and verify in QEMU; on-device testing uses `fastboot boot` explicitly requested by the user.
3. **Evidence over guessing**: Extract every SoC MMIO address, IRQ, and reserved-memory range from device DTBs (via `tools/re/`) or binary analysis of stock firmware/images and clearly mark any unverified register offset as `TODO(re)`.
4. **Keep vendor/board isolation clean**: Do not leak board names, vendor MMIO addresses, or distro-specific policy into generic core crates, `include/uapi/`, `arch/arm64/` core, or generic `Documentation/ABI/` files.
5. **Always keep the build green**: `cargo check` / `.\scripts\build.ps1` and `.\tools\testing\run-qemu.ps1` must pass before merging changes.
6. **Commit cleanly**: Small, logical git commits with clear prefixes (`arch:`, `kernel:`, `drivers:`, `board:`, `abi:`, `re:`, `docs:`, `build:`).
