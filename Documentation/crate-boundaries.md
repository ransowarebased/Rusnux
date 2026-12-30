# Crate boundaries and dependency graph

Reusable subsystem crates depend on one another through Cargo. The
`rusnux-kernel-core` manifest points to [rusnux.rs](../rusnux.rs) at the
workspace root. Subsystem crates declare what they need from the calling task as
traits. `rusnux-kernel-core` implements them for `KernelSyscallRuntime`, so no
subsystem or driver depends back on the kernel.

## Main dependency paths

An arrow points from a consumer to a dependency. The diagram shows selected
edges. Use `cargo tree --locked -p rusnux` for the full graph of the current target.

```mermaid
flowchart TD
    init["rusnux (init)"] --> kernel["rusnux-kernel-core"]
    init --> tests["rusnux-kernel-selftests"]
    tests --> kernel
    kernel --> fs["rusnux-fs"]
    kernel --> net["rusnux-net"]
    kernel --> mm["rusnux-mm"]
    fs --> net
    fs --> mm
    fs --> block["rusnux-block"]
    fs --> linux["rusnux-linux"]
    fs --> uapi["rusnux-uapi"]
    kernel --> arch["rusnux-arch"]
    mm --> arch
    fs --> arch
    arch --> arm["rusnux-arch-aarch64"]
    arch --> x86["rusnux-arch-x86"]
    arch --> host["rusnux-asm-generic"]
```

[The architecture facade](../arch/lib.rs) selects one backend for the target.
Generic code imports `rusnux_arch`. The Windows host uses the generic backend.
ARM64 QEMU exercises the kernel, userspace and recovery paths.

## x86-64 image

The `BOOTX64` binary is the `rusnux-boot-x86` package in
[arch/x86/boot](../arch/x86/boot/Cargo.toml), a separate root of the graph. It does not depend on `rusnux-kernel-core`. Its features add the crates
it needs, and the [x86-64 tests](../tools/testing/x86_64/README.md) exercise it.

```mermaid
flowchart TD
    boot["BOOTX64 (rusnux-boot-x86)"] --> x86["rusnux-arch-x86"]
    boot --> facade["rusnux-arch"]
    boot --> uapi["rusnux-uapi"]
    boot --> fonts["rusnux-fonts"]
    boot --> ahci["rusnux-ahci"]
    boot --> overlay["rusnux-overlayfs"]
    boot --> isofs["rusnux-isofs"]
    boot --> block["rusnux-block"]
    overlay --> squashfs["rusnux-squashfs"]
    overlay --> block
```

## Process and filesystem ownership

- [Task interfaces](../include/linux/sched.rs) define shared task and wait types.
  [Runtime state](../kernel/runtime.rs) belongs to the kernel. [PID 1 setup](../init/init_task.rs)
  installs the mount namespace chosen by the boot profile.
- [Filesystem modules](../fs/lib.rs) own the file system calls, pipe and event
  state, pathname handling, executable resolution and procfs. Their view of the
  calling task is `Current` in [fs/internal.rs](../fs/internal.rs). The kernel
  uses the types and tables through `rusnux_fs`, so there is one instance of
  each global.
- [ELF loading](../fs/elf_load.rs) accepts the vDSO image from the caller.
  The [architecture build](../arch/build.rs) supplies the image. The kernel
  switches address spaces in [fork.rs](../kernel/fork.rs).
- [Boot selftests](../tools/testing/selftests/lib.rs) depend on the kernel.
  With `selftests` enabled, [kernel/selftest.rs](../kernel/selftest.rs)
  provides controlled access to state needed by these checks.

## Verification

Run these commands from the repository root. The searches should print no
matches outside `arch/x86/boot/main.rs`, which includes the x86-64 kernel
directories by path.

```powershell
git grep -n -E '^\s*#\[path\s*=\s*"\.\./' -- '*.rs'
git grep -n 'target_arch' -- '*.rs' '*Cargo.toml' ':!arch/**'
cargo check --workspace --locked
cargo check --locked -p rusnux --target aarch64-unknown-none --no-default-features --features mach-qemu-virt
cargo test --locked --target x86_64-pc-windows-msvc -p rusnux-fs -p rusnux-net -p rusnux-lib -p rusnux-security -p rusnux-kernel-selftests --features rusnux-kernel-selftests/selftests
```

See [the source map](layout.md) for the boot and device-tree checks.
