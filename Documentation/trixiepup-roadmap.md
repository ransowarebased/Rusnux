# TrixiePup on Rusnux

## Choose the acceptance target

| Goal on this Intel PC | Guest kernel | User programs | First milestone |
| --- | --- | --- | --- |
| Observe the original ISO in VMware | Bundled Linux | Original x86-64 | Record a reference session |
| Run original x86-64 programs on Rusnux in VMware | New Rusnux x86-64 port | Selected files from ISO | X1 then X2 |
| Reproduce the environment on existing Rusnux | Rusnux ARM64 under QEMU | Rebuilt or repackaged ARM64 equivalents | A1 then C1 |

The second row is the direct target for VMware. The third can proceed independently today. Booting the stock ISO alone always selects its original kernel through its supplied boot entries. For Rusnux, provide a separate boot image. Keep VMware Workstation on Windows throughout. Running VMware itself inside Rusnux would be a separate Windows application and kernel driver compatibility project.

## Local evidence

- Host Intel Core i7-11700F. The old Workstation 25.0.1 directory failed with VMDB -44. Workstation 26H1 build 25388281 installed under `C:\Program Files\VMware\VMware Workstation` runs both guests.
- `N:\VMs\TrixiePup64-Wayland-2606-260701.iso`, 1,061,158,912 bytes. Local SHA-256 `55B9F0DABD79863D6BB34B4234A57461FBC21968D70958F5E920BC98AD555080`.
- ISO `DISTRO_SPECS` identifies Debian trixie, version 2606, x86_64-linux-gnu. LLVM identified `initrd.gz → bin/busybox` as X86-64. The init script handles union layers and ends with `exec switch_root /pup_new /sbin/init`. Main `puppy_dpupt64w_2606.sfs` has SquashFS magic, version 4.0, compression ID 6 and 256 KiB blocks. Inventory the other layers independently.
- Historical starting point: the tree at HEAD 7d7211a plus working changes had only `arch/arm64`. `arch/x86` was added afterwards (see the sections below). At that snapshot, see `fs/binfmt_elf.rs` for the machine check, `fs/elf_load.rs` for PT_INTERP and `kernel/compat/dispatch.rs` (moved from `arch/arm64/kernel/syscall.rs`) for dispatch. Changing the ELF check alone cannot execute x86 instructions.
- Verified from the Rusnux directory on this PC with the following commands. Both runs passed 15/15 internal tests and the BusyBox serial regression, shell exit 0. The harness uses QEMU virt, Cortex-A53, 512 MiB and serial output.

```powershell
.\tools\testing\run-busybox.ps1 -Test
.\tools\testing\run-busybox.ps1 -NoBuild -Test -GicVersion 3
```

## R0 — Reference session in VMware (live desktop verified)

Evidence directory: `N:\VMs\TrixiePup64 Reference`. Open `TrixiePup64 Reference.vmx` with Workstation 26H1. See `vmware-session.png`, `vmware-console3.png` and the preserved COM1 capture `baseline-2606.log`. Files named qemu-* are separate fallback observations.

- EFI, hardware version 21, 2 vCPUs, 4096 MiB, SATA CD, no disk or NIC, 3D disabled. Linux 6.12.94 x86_64 booted with `pmedia=cd pfix=fsck,fsckp`. PUPMODE=5. Before starting graphics, free reported 3910 MiB total and 2480 MiB available.
- Root overlay lower directories in order: `/pup_a:/pup_b:/pup_ro2:/pup_k:/pup_f:/pup_z`. Upper and work directories are `/mnt/tmpfs/pup_rw` and `/mnt/tmpfs/pup_work`. Base SFS comes from sr0 (ISO9660).
- vmwgfx 2.20.0, fb0, card0, renderD128 and input event devices detected. Automatic Labwc startup returned to the console. At the live prompt run `WLR_RENDERER=pixman startlabwc` to reproduce the working session. The exact initial failure was not logged. No ISO changes or persistent settings.
- Confirmed D-Bus launching Labwc, wayland-0 in /tmp/runtime-root, Xwayland running as spot and Quick Setup on Wayland at 1280×800. Console commands were verified. Graphical terminal and save/reboot tests remain open.

Create a separate disposable x64 VM with the ISO attached, initially 2 vCPUs, 4 GiB RAM, EFI, disconnected networking and no persistent disk. These are starting settings. Record firmware, virtual devices, boot entry and RAM usage. Capture the following from a terminal and save the output outside the disposable session before shutdown.

```sh
uname -a
cat /proc/cmdline /etc/DISTRO_SPECS /etc/rc.d/PUPSTATE
cat /proc/self/mountinfo
ps -ef
ls -l /dev/dri /dev/input
echo "$XDG_RUNTIME_DIR $WAYLAND_DISPLAY"
```

Exit when the desktop opens a terminal and the actual compositor, startup chain, layer precedence and input/display devices are recorded. Repeat with a fresh disposable disk for save/reboot behavior. Keep the VMX and serial logs as fixtures. Never attach another VM's existing disk.

## Phase 5 — Storage-backed x86-64 shell

The disk-root profile loads the original x86-64 shell, dynamic loader, libraries, scripts and utilities from the attached TrixiePup CD after exiting EFI boot services. `BOOTX64.EFI` now links `rusnux-kernel-core`, `rusnux-mm`, `rusnux-fs`, and `rusnux-tty` directly, with PE32+ `.text` W^X verified on live `CR3`, `rseq`, `sigaltstack`, and `get_robust_list` exercised on QEMU. The firmware disk contains the Rusnux EFI program. The optical device supplies six read-only SquashFS layers in the observed R0 order. A dedicated 32 MiB SATA disk holds two alternating checkpoints of the writable layer.

[Build, VM provisioning, test procedure and limits](../tools/testing/x86_64/storage.md). Use the new Rusnux TrixiePup guest for a writable session. The Rusnux Shell guest remains the earlier RAM regression profile. TrixiePup64 Reference runs the distribution's Linux kernel.

The storage test covers the x86 path of C3. A full Puppy init sequence, PTYs, Wayland and glibc threading remain separate work. The shell starts directly as PID 1.

## X — VMware and original x86-64 binaries (earlier profiles)

[Phase 3 and 4 results and reproduction steps](../tools/testing/x86_64/README.md). Thirteen cases passed on QEMU and VMware. The original dynamic dash now runs interactively in the Rusnux Shell VM with keyboard input, EFI graphics, xAPIC preemption, process creation, wait4, pipes and signals. This is a trusted RAM image. The separate disk-root profile above adds filesystem-backed program loading. The paragraph below describes the earlier firmware-only baseline.

X1.0 passed in both QEMU/EDK2 and VMware EFI. The standalone Rust image reads the firmware memory map, exits boot services, checks conventional RAM, prints to COM1 and halts. It still uses firmware page tables and stack. No scheduler, userspace or Puppy binaries run in this image. See `N:\VMs\Rusnux x86_64 UEFI\baseline-X1.log`. Do not use the reference VM as the kernel test machine.

From the Rusnux directory, with the Rust x86_64-unknown-uefi target installed:

```powershell
.\scripts\build-x86_64.ps1 -Test
Set-Location out\x86_64
# Use a fresh output disk for each build and attach it as SATA 0:0 while powered off.
& D:\Programacao\qemu\qemu-img.exe convert -f raw -O vmdk -o subformat=monolithicSparse,adapter_type=ide fat:ro:esp "esp-$([guid]::NewGuid()).vmdk"
```

| Phase | Work in Rusnux | Exit test |
| --- | --- | --- |
| X1 | Add a freestanding x86-64 build and boot handoff under a separate architecture directory. Pass RAM map, initramfs and framebuffer from an EFI loader. Start with one CPU, early serial, page tables, allocator, GDT/TSS, IDT, exceptions, APIC and timer. | A dedicated VMware boot image prints a Rusnux build ID, handles timer interrupts and reports a controlled fault. Both ARM64 regressions remain green. |
| X2 | Implement ring 3, context save/restore, syscall entry and return, x86-64 syscall numbers, register arguments, ABI structures, TLS, signal frames and ELF machine selection per target. Audit architecture-specific assumptions in shared code. | A static x64 ELF writes to serial and exits. Reject a wrong-machine ELF. Then inspect the ISO BusyBox program headers, supply its interpreter if required and run its shell with a minimal custom init. |
| X3 | Use a small newc archive with the original shell and selected scripts. Test pipes, redirection, child exit, signals and terminal control. | Run a script from the ISO with a known output and record every missing applet, path and syscall. Proceed to C1. |

## A — Existing ARM64 kernel (baseline passed, A1 pending)

**A1.** Keep the tested QEMU machine and static BusyBox. In Rusnux OS, package a minimal init and a portable shell fragment from the reference session. Replace native helpers with AArch64 builds. Scan every ELF including plugins and interpreters before packing. Reject x86-64 payloads. Verify the same output and exit code as X3 or R0. Use a separate archive and point QEMU's `-initrd` to it. The stock regression harness selects `out/initramfs.cpio` in the kernel tree.

## C — Shared milestones after X3 or A1

1. **Dynamic programs.** Build a per-architecture manifest of ELF interpreter paths, DT_NEEDED dependencies, symlinks and symbol versions. Use the matching Debian loader and libc. Adapt the Rusnux OS `scripts/test-elf-dynamic.py` test pattern, which currently targets Android linker64. Test auxv, TLS, mmap/mprotect, futex, clocks and signals. Pass when a dynamically linked utility and a threaded probe complete twice. Log the first failing syscall, arguments, errno and expected result before extending the ABI.
2. **Minimal root.** Assemble selected files offline in R0 precedence order, preserving ownership, modes and symlinks. Start in RAM with writable temporary directories, proc, sysfs, device nodes, PTYs and a small PID 1. Keep Puppy policy in Rusnux OS. Exclude Linux modules, microcode and kernel build files. Pass when a second shell starts through a PTY, PID 1 reaps it and shutdown succeeds.
3. **Live layers and persistence.** The x86 disk-root test verifies duplicate name precedence, copy-up, whiteouts, metadata, cold restart and base integrity on VMware and QEMU. The AArch64 path still needs a block transport and root handoff. Native Puppy save files use a different format from the Rusnux checkpoint disk.
4. **Wayland protocol.** Exercise existing AF_UNIX and SCM_RIGHTS code end to end with a shared buffer, mmap, polling and peer closure. Check memfd or shared-file fallback and runtime directory permissions. Pass when a headless compositor receives a client buffer and returns a frame callback.
5. **Visible desktop.** Start with software rendering and a framebuffer backend. Add a compatible DRM/KMS backend if required by the selected compositor. Match keyboard and pointer drivers to actual VM devices, expose evdev and validate keymaps. Pass when the R0 compositor or a documented replacement launches a terminal, accepts typing and pointer clicks, repaints and exits cleanly.
6. **Parity.** Add network, DNS, audio and session services individually from the R0 inventory. Run a reference application, reboot with saved settings and compare startup logs and memory use. Report original binaries and replacements separately. Claim original x64 compatibility only for programs actually exercised on X.

Keep each failing case as a small EL0 regression in Rusnux OS. Record the architecture, kernel revision, root manifest, VM settings, command, expected output and serial log for each pass. Run only trusted test programs while isolation is incomplete.
