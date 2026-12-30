# Crate boundaries and dependency graph

Reusable subsystem crates depend on one another through Cargo. The
`rusnux-kernel-core` manifest points to [rusnux.rs](../rusnux.rs) at the
workspace root. It compiles the task-specific implementations beside their
respective subsystems. This keeps Rust trait implementations in the crate
that owns `KernelSyscallRuntime` and avoids a dependency from each driver
back to the kernel. Module paths descend from the crate root.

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

The `BOOTX64` binary belongs to `rusnux-arch-x86` and is a separate root of the
graph. It does not depend on `rusnux-kernel-core`. Its features add the crates
it needs, and the [x86-64 tests](../tools/testing/x86_64/README.md) exercise it.

```mermaid
flowchart TD
    boot["BOOTX64 (rusnux-arch-x86)"] --> generic["rusnux-asm-generic"]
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
- [Filesystem modules](../fs/lib.rs) own descriptor operations, pipe and event
  state, pathname handling, executable resolution and procfs. Each operation and its syscall handler
  live in the same source file. [fs/lib.rs](../fs/lib.rs) selects
  `shared_operations!` for the library. [rusnux.rs](../rusnux.rs) selects
  `task_operations!` for access to descriptors, user memory and security hooks.
  The kernel uses the library's types and tables through `rusnux_fs` so both
  sides share a single instance of each global.
  For example, `DescriptorHost` lets `fcntl` and `ioctl` use the current
  descriptor table without a Cargo dependency from the filesystem to the kernel.
- [ELF loading](../fs/elf_load.rs) accepts the vDSO image from the caller.
  The [architecture build](../arch/build.rs) supplies the image. The kernel switches address spaces in
  [the exec adapter](../fs/exec.rs).
- [Boot selftests](../tools/testing/selftests/lib.rs) depend on the kernel.
  With `selftests` enabled, [kernel/selftest.rs](../kernel/selftest.rs)
  provides controlled access to state needed by these checks.

## Verification

Run these commands from the repository root. The two searches should print no matches.

```powershell
git grep -n -E '^\s*#\[path\s*=\s*"\.\./' -- '*.rs'
git grep -n 'target_arch' -- '*.rs' '*Cargo.toml' ':!arch/**'
cargo check --workspace --locked
cargo check --locked -p rusnux --target aarch64-unknown-none --no-default-features --features mach-qemu-virt
cargo test --locked --target x86_64-pc-windows-msvc -p rusnux-fs -p rusnux-net -p rusnux-lib -p rusnux-security -p rusnux-kernel-selftests --features rusnux-kernel-selftests/selftests
```

See [the source map](layout.md) for the boot and device-tree checks.

## Historical crate extractions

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
