# Rusnux

**An independent ARM64 kernel written in Rust.** Rusnux boots on QEMU's `virt`
machine and targets the Redmi Note 8 (`ginkgo`, Snapdragon 665). Its long-term
goal is to run existing Android userspace through a Linux-compatible AArch64
system call interface.

The kernel uses `no_std` Rust and AArch64 assembly. It implements its own kernel
services and drivers without linking the Linux kernel.

## What runs today

| Target | Current scope |
| --- | --- |
| QEMU `virt` | Boots at EL1, enables the MMU, runs kernel self-tests, loads an ELF64 program at EL0 and handles its system calls. |
| Redmi Note 8 | Experimental board support for the SM6125, including early display, USB serial diagnostics, secondary CPU bring-up and read-only eMMC probing. |
| Android compatibility | Work in progress on Linux syscalls, Binder, ashmem, device nodes and filesystem access. Booting Android or MIUI and running arbitrary APKs remain future milestones. |

Start with QEMU. The EL0 test runs a small, trusted program. It does not establish
isolation for untrusted applications. The phone target is experimental.

## Boot in QEMU

The tested host is Windows with PowerShell, Rust via rustup, LLVM and QEMU.
Put Cargo, `clang.exe`, `ld.lld.exe`, `llvm-objcopy.exe`, `llvm-readelf.exe`
and `qemu-system-aarch64.exe` on your PATH. Keep Clang and LLD in the same
LLVM directory. You can also set `QEMU_SYSTEM_AARCH64` to the emulator's full path.

```powershell
git clone https://github.com/ransowarebased/Rusnux.git
cd Rusnux
rustup target add aarch64-unknown-none
.\scripts\build.ps1 -Board qemu-virt
.\tools\testing\run-qemu.ps1
```

The build assembles [init-smoke](tools/testing/selftests/init-smoke/init.S)
and embeds it in the QEMU kernel. Look for these lines on the serial console.

```text
[EL0] uname.sysname: Rusnux
[EL0] ALL SYSCALL CHECKS PASSED!
[SELFTEST] ALL PASSED (10/10)
```

## Build both targets

```powershell
.\scripts\build.ps1 -Board all -Release
```

ELF files and raw ARM64 images go to `out/`. Building the kernel requires no
phone, Android firmware or device dumps. Packaging a phone boot image is a
separate step that requires device-specific files outside this repository.
See the [hardware bring-up notes](Documentation/ginkgo-ram-boot.md) for context.

## Explore the code

- Follow the boot path from [ARM64 entry](arch/arm64/kernel/boot.rs) to
  [kernel initialization](init/main.rs) and the [EL0 test](init/qemu.rs).
- Trace a syscall through [ABI dispatch](kernel/compat/dispatch.rs) and
  [the runtime handlers](kernel/syscall/handler.rs).
- Browse the [source map](Documentation/layout.md), [hardware map](Documentation/ginkgo-dt-map.md)
  and [Android compatibility matrix](Documentation/miui-compat-matrix.md).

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
