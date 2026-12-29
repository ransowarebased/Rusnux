# Rusnux

**An independent, generic multi-device ARM64 kernel written in Rust.**
Rusnux follows the Linux kernel source layout, keeping generic core subsystems
separate from vendor, SoC, and board directories. It currently includes platform
support for QEMU `virt` and experimental board support for the Redmi Note 8
(`ginkgo`, Qualcomm `SM6125`), with an optional Linux/Android syscall and IPC
compatibility layer.

The kernel uses `no_std` Rust and AArch64 assembly. It implements its own kernel
services and drivers without linking the Linux kernel.

## What runs today

| Target | Current scope |
| --- | --- |
| QEMU `virt` | Boots at EL1, enables the MMU, runs kernel self-tests and starts a static AArch64 BusyBox shell at EL0 from an initramfs. |
| Redmi Note 8 | Experimental board support for the SM6125, including early display, USB serial diagnostics, secondary CPU bring-up and read-only eMMC probing. |
| Android compatibility | Work in progress on Linux syscalls, Binder, ashmem, device nodes and filesystem access. Booting Android or MIUI and running arbitrary APKs remain future milestones. |

Start with QEMU and trusted programs. Application isolation is incomplete.
The phone target is experimental.

## Boot in QEMU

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
The current fork implementation runs children to completion before resuming
the parent. Keep pipelines small enough to fit the 64 KiB pipe buffer.
See the [boot sequence](Documentation/layout.md#boot-sequence) for limits.

### Automated checks

```powershell
.\scripts\build.ps1 -Release
.\tools\testing\run-busybox.ps1 -Test -NoBuild -Trace
.\tools\testing\run-busybox.ps1 -Test -NoBuild -GicVersion 3
.\tools\testing\run-qemu.ps1
```

The first two QEMU runs exercise the shell with GICv2 and GICv3. The last
boots without an initramfs to run [init-smoke](tools/testing/selftests/init-smoke/init.S).
Look for `BusyBox serial regression PASSED` and `[SELFTEST] ALL PASSED (11/11)`.

### Build outputs and feature flags

By default, `scripts/build.ps1` writes only the generic `out/rusnux.Image` and
`out/rusnux.elf`. The kernel selects a supported platform from the bootloader
DTB at runtime. Pass `-Board qemu-virt`, `-Board sm6125-ginkgo`, or `-Board all`
only if you need legacy board-named alias copies of the same binary.

The `init` crate exposes Cargo features (`mach-qemu-virt`,
`board-sm6125-ginkgo`, `qcom-drivers`, `android-compat`, `input-drivers`,
`selftests`), all enabled by default for the unified multiplatform image. To
check a lean production kernel without vendor/board crates, input drivers,
Android IPC hooks, or embedded self-tests:

```powershell
cargo check -p rusnux --target aarch64-unknown-none --no-default-features --features mach-qemu-virt
```

The Binder IPC engine
lives in the modular pure-Rust `no_std` tree under `drivers/android/binder/`.
Building the kernel requires no phone or Android firmware. Board packaging
(`-PackBootImg`) requires external device files; see the
[SM6125/ginkgo bring-up notes](Documentation/boards/sm6125-ginkgo/ginkgo-ram-boot.md).

## Explore the code

- Follow the boot path from [ARM64 entry](arch/arm64/kernel/boot.rs) to
  [kernel initialization](init/main.rs), then follow [initramfs setup](init/initramfs.rs),
  [ELF execution](fs/exec.rs), the [embedded EL0 test](init/init_smoke.rs)
  or [root partition discovery](init/do_mounts.rs) and [first process](init/exec.rs).
- Trace a syscall through [ABI dispatch](arch/arm64/kernel/syscall.rs) and
  [the runtime bindings](arch/arm64/kernel/sys.rs) to its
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
```

## License

Rusnux is licensed under [GNU GPL version 2 only](LICENSE) with the
[system call exception](LICENSES/Linux-syscall-note.txt). Individual components
retain their existing licenses. See [COPYING](COPYING) for details.
