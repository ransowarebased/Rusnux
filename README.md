# Rusnux

Rusnux is an independent operating system kernel for **ARM64 and x86-64**.
It uses `no_std` Rust and architecture-specific assembly. Its own drivers,
filesystems and system calls run selected Linux userspace binaries without
linking or booting a Linux kernel.

## What runs today

| Target | Working boot path |
| --- | --- |
| ARM64 · QEMU `virt` | Boot a static BusyBox shell as PID 1 from an initramfs, or run the embedded EL0 syscall tests with GICv2 and GICv3. |
| x86-64 · UEFI on QEMU and VMware | Start the original `/bin/dash` of TrixiePup (six SquashFS layers) or Linux Mint 22.3 (one XZ layer) as PID 1 from its ISO. A separate SATA disk keeps changes across reboots. |
| ARM64 · Redmi Note 8 | Experimental SM6125 board support covers early display, USB serial diagnostics, secondary CPU bring-up and read-only eMMC probing. See the [RAM boot guide](Documentation/boards/sm6125-ginkgo/ginkgo-ram-boot.md). |

Use trusted programs only. Process isolation is incomplete. The x86-64 profile
starts a shell directly and skips the distribution's init sequence and desktop.
On ARM64, [Android compatibility](Documentation/android-compat-matrix.md)
includes work on Binder, ashmem and SELinux. A full Android boot and arbitrary
APK execution remain future milestones.

## Quick start on ARM64 with QEMU

The tested host is Windows with PowerShell, Rust via rustup, LLVM and QEMU.
Put Cargo, `clang.exe`, `ld.lld.exe`, `llvm-objcopy.exe`, `llvm-readelf.exe`
and `qemu-system-aarch64.exe` on your PATH. Keep Clang and LLD in the same
LLVM directory. You can also set `QEMU_SYSTEM_AARCH64` to the emulator's full path.

```powershell
git clone https://github.com/ransowarebased/Rusnux.git
cd Rusnux
rustup target add aarch64-unknown-none
.\tools\testing\run-busybox.ps1
```

The launcher also needs Python 3.10+ and curl. It builds one ARM64 image,
downloads [Alpine's static AArch64 BusyBox](https://pkgs.alpinelinux.org/package/v3.22/main/aarch64/busybox-static)
on first use, verifies its SHA-256 and packs a read-only `newc` archive.
QEMU passes the archive through the Device Tree. At the `rusnux#` prompt try

```sh
ls /
cat /proc/1/status
ps
echo kernel | /bin/tr a-z A-Z | /bin/cat
/bin/sh -c 'echo nested-child'
exit 0
```

The shell runs as PID 1 on the serial port. Job control is unavailable.
The scheduler tracks up to 16 EL0 tasks on the boot CPU. See the
[boot sequence](Documentation/layout.md#boot-sequence) for details on
process creation, executable loading and address spaces.

### Automated checks

```powershell
.\scripts\build.ps1 -Release
.\tools\testing\run-busybox.ps1 -Test -NoBuild -Trace
.\tools\testing\run-busybox.ps1 -Test -NoBuild -GicVersion 3
.\tools\testing\run-qemu.ps1
```

The first two QEMU runs exercise the shell with GICv2 and GICv3. The last
boots without an initramfs to run [init-smoke](init/init_smoke.rs).
Look for `BusyBox serial regression PASSED` and `[SELFTEST] ALL PASSED (15/15)`.
The BusyBox runs also require the `arm64 W^X verified` serial line: text is
`RO+X`, constants `RO+NX`, and data, stack and heap `RW+NX`. x86-64 maps and
checks its image the same way.
The [SELinux suite](tools/testing/selftests/selinux/README.md) also checks
access decisions and audit records from userspace on both interrupt controllers.

### ARM64 build outputs and feature flags

By default, `scripts/build.ps1` writes only the generic `out/rusnux.Image` and
`out/rusnux.elf`. The kernel selects a supported platform from the bootloader
DTB at runtime. Pass `-Board qemu-virt`, `-Board sm6125-ginkgo`, or `-Board all`
only if you need legacy board-named alias copies of the same binary.

The `init` crate exposes Cargo features (`mach-qemu-virt`,
`board-sm6125-ginkgo`, `qcom-drivers`, `android-compat`, `input-drivers`,
`selftests`), all enabled by default for the unified multiplatform image. To
check a minimal build without vendor/board crates, input drivers,
Android IPC hooks, or embedded self-tests:

```powershell
cargo check -p rusnux --target aarch64-unknown-none --no-default-features --features mach-qemu-virt
```

The Binder IPC engine
lives in the modular pure-Rust `no_std` tree under `drivers/android/binder/`.
Building the kernel requires no phone or Android firmware. Board packaging
(`-PackBootImg`) requires external device files; see the
[SM6125/ginkgo bring-up notes](Documentation/boards/sm6125-ginkgo/ginkgo-ram-boot.md).

## Boot x86-64 from disk

The x86-64 build produces a separate UEFI executable. On Windows, install
Python 3.11+ and QEMU with EDK2. Set the two paths below to your local copy
of the reference ISO and the directory containing `qemu-system-x86_64.exe`.

```powershell
rustup target add x86_64-unknown-uefi
$iso = 'C:\ISOs\TrixiePup64-Wayland-2606-260701.iso'
$qemu = 'C:\Program Files\qemu'
python tools/testing/test-x86_64-storage.py --iso $iso --qemu $qemu
```

The test builds the EFI image and creates disposable disks. It checks file
contents, metadata and deletions across three cold boots, then tests recovery
from a damaged checkpoint and verifies that an unmarked disk stays unchanged.
Use only dedicated test disks. The save format is specific to Rusnux.

See the [x86-64 test guide](tools/testing/x86_64/README.md) for the RAM-only
ELF suite and the [storage guide](tools/testing/x86_64/storage.md) for the ISO
digest, a persistent VMware session and filesystem limits.

## Explore the code

- Follow [x86-64 setup](arch/x86/kernel/setup.rs) and the
  [unified x86-64 runner](arch/x86/kernel/mod.rs) through [AHCI](drivers/ata/ahci.rs),
  [ISO9660](fs/isofs/inode.rs), [SquashFS](fs/squashfs/super.rs) and the
  [writable overlay](fs/overlayfs/namei.rs).
- Follow the boot path from [ARM64 entry](arch/arm64/kernel/head.rs) to
  [kernel initialization](init/main.rs) and [exception setup](arch/arm64/kernel/traps.rs),
  then follow [initramfs setup](init/initramfs.rs),
  [ELF execution](fs/exec.rs), the [embedded EL0 test](init/init_smoke.rs)
  or [root partition discovery](init/do_mounts.rs) and [first process](init/exec.rs).
- Trace a syscall on ARM64 or x86-64 through [`do_syscall`](kernel/entry/user.rs),
  [ABI dispatch](kernel/compat/dispatch.rs) and
  [the runtime bindings](kernel/syscalls.rs) to its
  [subsystem implementation](Documentation/layout.md#system-calls).
- Browse the [source map](Documentation/layout.md), [ABI contracts](Documentation/ABI/README),
  [Android compatibility matrix](Documentation/android-compat-matrix.md), and
  [SM6125/ginkgo board docs](Documentation/boards/sm6125-ginkgo/ginkgo-dt-map.md).

## Contributing

Keep changes focused on one subsystem. Describe the target, test results and
any hardware assumptions in your pull request. Include a minimal reproduction
for bugs. Remove serial numbers and personal data from logs before sharing.

With Python 3.10 or newer and Clippy installed, run the following checks
alongside the QEMU boot test.

```powershell
rustup component add clippy
cargo check --workspace --locked
python scripts/lint.py
cargo doc --workspace --locked --no-deps
cargo test --locked --target x86_64-pc-windows-msvc -p rusnux-arch -p rusnux-arch-aarch64 -p rusnux-arm64-mm -p rusnux-arch-x86
```

The last command runs the architecture unit tests on the host. The others check
the ARM64 build. After changing `arch/x86` or any shared crate
(`rusnux-kernel-core`, `rusnux-mm`, `rusnux-fs`, `rusnux-tty`, `rusnux-arch`),
also build the x86-64 image and run the [x86-64 tests](tools/testing/x86_64/README.md).

```powershell
.\scripts\build-x86_64.ps1 -DiskRoot
```

## License

Rusnux is licensed under [GNU GPL version 2 only](LICENSE) with the
[system call exception](LICENSES/Linux-syscall-note.txt). Individual components
retain their existing licenses. See [COPYING](COPYING) for details.
