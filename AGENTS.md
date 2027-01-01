# AGENTS.md — Rusnux

## Mandatory Git policy — main only

- `main` is the only permitted branch in this repository. Never create, recreate, or publish another branch, locally or remotely. This includes temporary branches and branches created automatically by tools or agents.
- Before editing or committing, run `git branch --show-current` and confirm that it prints `main`. Make changes and commits directly on `main` in the primary working tree.
- Do not use detached HEAD or auxiliary worktrees for development. If the current directory is on another branch or detached, locate the primary `main` working tree with `git worktree list` and work there. Preserve all pending changes.
- Apply this policy to every agent, script, and automation working on Rusnux.

> Independent, zero-Linux-dependency, **generic kernel for ARM64 and x86-64**
> written in Rust (`no_std`), structured like the upstream Linux kernel so
> architecture, vendor, SoC, and board code stays strictly isolated in its own
> directories. No architecture, device, or distribution is the identity of the
> kernel: QEMU `virt`, x86-64 UEFI machines and `sm6125-ginkgo` are targets.

| Target | Image | State |
| --- | --- | --- |
| ARM64, QEMU `virt` | `out/rusnux.Image` | Initramfs userspace and syscall self-tests on GICv2 and GICv3 |
| x86-64, UEFI on QEMU and VMware | `BOOTX64.EFI` | TrixiePup shell from an ISO with a writable SATA overlay, or an embedded ELF test suite |
| ARM64, Redmi Note 8 (`SM6125` / `ginkgo`) | `out/rusnux.Image` | Experimental board bring-up |

Both ARM64 and x86-64 link `rusnux-kernel-core`, `rusnux-mm` (`GLOBAL_HEAP`,
`PMM`, `Space`, `UserLayout`), `rusnux-fs`, `rusnux-tty`, and `rusnux-arch`.
System calls, scheduler, `sigaltstack`, and `rseq` are shared under `kernel/`;
architecture-specific entry, paging, signal frames, and firmware/device setup
stay under `arch/arm64/` and `arch/x86/`. Both targets enforce W^X (`RO+X`
`.text`, `RO+NX` constants, `RW+NX` RAM/data/stack/heap) and read the live tables
back for every page of the kernel image. ARM64 does it in `arch/arm64/mm/paging.rs` and `ptdump.rs`. x86-64 takes
`.text` and `.data` from the UEFI PE32+ headers (`arch/x86/boot/pe.rs`), and
`arch/x86/mm/init.rs` maps the rest of the image `RO+NX`.
State which architecture a change was verified on.

---

## 1. Build environment

Follow [README.md](README.md) for the Windows toolchain, QEMU boot and
Clippy commands.

### ARM64

The workspace default target is `aarch64-unknown-none`.
By default `.\scripts\build.ps1` emits only `out/rusnux.Image` and
`out/rusnux.elf`; board-named alias copies are emitted only when `-Board`
explicitly selects a board.

Cargo feature flags on `init` (all enabled by default for the unified image):
- `mach-qemu-virt` — QEMU `virt` platform support
- `board-sm6125-ginkgo` — Redmi Note 8 (`SM6125` / `ginkgo`) board support
- `qcom-drivers` — Qualcomm vendor drivers (GPU/KGSL, TrustZone, IPA/WLAN, modem, audio)
- `android-compat` — Optional Android boot profile and IPC compatibility hooks
- `input-drivers` — Optional generic input drivers
- `selftests` — Embedded boot-time self-tests and driver smoke checks

### x86-64

The target is `x86_64-unknown-uefi` and the package is `rusnux-boot-x86`
(binary `BOOTX64`, manifest in `arch/x86/boot/`, crate root `arch/x86/mod.rs`). Use [`scripts/build-x86_64.ps1`](scripts/build-x86_64.ps1):

- no switches: firmware handoff only; `-Test` boots it in QEMU
- `-Fixtures <cases.rs>`: RAM-only userspace suite (`userspace` feature)
- `-DiskRoot`: ISO root with a writable SATA overlay (`disk-root` feature)

Test procedures, required external files and limits are in
[tools/testing/x86_64/](tools/testing/x86_64/README.md) and its
[storage guide](tools/testing/x86_64/storage.md).

## 2. Target Profiles & External Reference Artifacts

The x86-64 disk profile uses a TrixiePup reference ISO that stays outside this
repository. Its digest is in the storage guide, and the plan is in
[Documentation/trixiepup-roadmap.md](Documentation/trixiepup-roadmap.md).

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
├── arch/                     # Architecture facade (lib.rs), ABI and task runtime
│   ├── arm64/                # ARM64 HAL, kernel/, mm/, include/asm/, and boards/
│   └── x86/                  # x86-64 UEFI boot/, entry/, kernel/, mm/, pci/
├── block/                    # BlockDevice, bio, ioprio, partitions/efi
├── drivers/                  # Generic frameworks + isolated vendor subdirs:
│   ├── android/              # Android Binder and ashmem
│   ├── ata/                  # AHCI for SATA disks and ATAPI media
│   ├── base/                 # Driver core, devtmpfs
│   ├── block/                # RAM disk (brd)
│   ├── char/                 # mem, random, adsprpc
│   ├── clk/                  # Clock core + qcom/ controllers
│   ├── clocksource/          # ARM arch timer
│   ├── crypto/msm/           # Qualcomm Crypto Engine (qcedev)
│   ├── dma-buf/ion/          # ION buffer allocator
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
│   ├── net/                  # loopback, ipa/, wireless/qcom/qcacld-3.0/
│   ├── of/                   # FDT, address translation, kobj
│   ├── phy/qualcomm/         # Qualcomm USB PHY
│   ├── power/supply/         # Power supply core
│   ├── rpmsg/                # Qualcomm GLINK
│   ├── rtc/                  # RTC class
│   ├── soc/qcom/             # Qualcomm SMEM, PIL, QMI, smcinvoke, APR
│   ├── spmi/                 # SPMI bus and PMIC arbiter
│   ├── tty/                  # tty_io, serial/
│   ├── usb/                  # dwc3/, gadget/
│   ├── video/                # backlight/, fbdev/
│   └── watchdog/             # qcom-wdt
├── fs/                       # VFS, proc/, sysfs/, ext4/, f2fs/, isofs/, squashfs/,
│                             # overlayfs/, crypto/, pstore/ and ELF
├── include/                  # linux/ (internal interfaces) and uapi/ (AArch64 UAPI)
├── init/                     # Kernel entry, mounts, initramfs, boot profiles and checks
├── kernel/                   # sched/, time/, futex/, locking/, printk/, trace/, entry/, bpf/, cgroup/
├── lib/                      # Common software routines (crc32/, crypto/, fonts/, xz/, kfifo, once, regio)
├── mm/                       # Physical memory, heap (slob), virtual memory, address spaces, shmem
├── net/                      # core/, ipv4/, netlink/, unix/, socket
├── security/                 # SELinux
├── sound/soc/qcom/           # Qualcomm ASoC codecs and audio crate
├── scripts/                  # Build, initramfs and lint commands
├── tools/                    # Host tools, boards/<board>/, testing/selftests/ and re/
└── Documentation/            # Layout, ABI/, compatibility matrix, and boards/<board>/
```

### Strict Rules for Agents
1. **Zero Linux code dependency**: Do not link against or vendor Linux kernel C source/headers. Clean-room Rust `no_std` implementation informed by hardware specs, extracted DTBs, and reverse engineering.
2. **Never write to real storage automatically**: Only produce bootable `Image`, `boot.img` and EFI artifacts and verify them in virtual machines. Never flash eMMC; on-device testing uses `fastboot boot` explicitly requested by the user. x86-64 tests use new, dedicated disk images, never host disks or another VM's disks.
3. **Evidence over guessing**: Extract every SoC MMIO address, IRQ, and reserved-memory range from device DTBs (via `tools/re/`) or binary analysis of stock firmware/images and clearly mark any unverified register offset as `TODO(re)`. On x86-64, discover devices through firmware and PCI and follow the public hardware specifications.
4. **Keep architecture, vendor and board isolation clean**: Do not leak board names, vendor MMIO addresses, or distro-specific policy into generic core crates, `include/uapi/`, the `arch/arm64/` or `arch/x86/` core, or generic `Documentation/ABI/` files. Generic crates select the architecture through `rusnux-arch`, not through `target_arch`.
5. **Always keep the build green**: `cargo check --workspace --locked` and `.\scripts\build.ps1` must pass before merging changes. A change to `arch/x86/` or to a crate it links must also build with `.\scripts\build-x86_64.ps1 -DiskRoot`.
   - **Do not run QEMU when a host regression test already covers the change.** Run that test with `cargo test` instead. For disk-root storage, including damaged disks, failed writes and cold-boot persistence, use `cargo test --locked -p rusnux-overlayfs-tests --target x86_64-pc-windows-msvc`.
   - Run QEMU only for behavior that no host test covers, and only the suite for the affected architecture: `.\tools\testing\run-qemu.ps1` on ARM64, or the [x86-64 tests](tools/testing/x86_64/README.md) when their external files are available.
6. **Commit cleanly**: Small, logical git commits with clear prefixes (`arch:`, `kernel:`, `drivers:`, `board:`, `abi:`, `re:`, `docs:`, `build:`).
7. **No lint suppressions, dead code, or remaining warnings**: Never add `#[allow(...)]` / `#![allow(...)]` attributes, global suppressions in `.clippy.toml` or `Cargo.toml`, new `#[path]` workarounds, or dead/unused code (`dead_code`, unreachable stubs, unused helpers/modules). Never finish a task leaving any compiler or Clippy warnings (`-D warnings` must pass with 0 warnings across all targets); fix every warning at the root cause and delete dead code instead of silencing it.
