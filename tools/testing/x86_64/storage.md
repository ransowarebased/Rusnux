# Phase 5 — Distribution disk root on Rusnux x86-64

The sections up to [Linux Mint](#linux-mint) describe the TrixiePup profile.

The Rust kernel mounts the original optical media after EFI handoff. It reads the six SquashFS images directly, resolves symlinks and launches the original dynamic `/bin/dash` as PID 1. Executables are loaded by pathname. The boot image contains neither the ISO nor extracted ELF files. An independent writable disk retains changes between boots.

## Open the guest

On the test host, open `N:\VMs\Rusnux TrixiePup\Rusnux TrixiePup.vmx` in Workstation to resume using the same save disk. The `verification` directory next to the VMX holds logs from separate test guests.

## Start a new guest

Run from the Rusnux repository root on Windows. Install the Rust x86_64-unknown-uefi target, Python 3.11 or later, QEMU with EDK2 and VMware Workstation. The test CLI accepts `--iso`, `--qemu` and `--station` to override the recorded locations. Close any older, incompatible Workstation UI before using the installed 26H1 version. The VM runs with one vCPU, 1024 MiB, EFI, a virtual PS/2 keyboard, COM1 redirected to a file and no network adapter.

~~~powershell
# Create a new directory and leave this VM open at the prompt.
$guest = Join-Path 'N:\VMs' ("Rusnux-" + [guid]::NewGuid())
python tools/testing/test-x86_64-storage.py --vmware-new $guest --interactive
~~~

Use a fresh directory for each new VM. To continue with existing changes, open the same VMX in Workstation and keep its save disk attached. The script refuses to replace an existing directory. The reference ISO has SHA-256 55b9f0dabd79863d6bb34b4234a57461fbc21968d70958f5e920bc98ad555080.

Click the guest to capture the keyboard. Use the US layout. Try these commands at the shell prompt.

~~~sh
uname -srm
head -n 4 /etc/DISTRO_SPECS
cat /proc/self/mountinfo
df -h /
readlink /usr/bin/sha256sum
echo saved-on-rusnux > /root/note
cat /root/note
sync
~~~

Wait for the prompt after sync. Power off this guest in Workstation, power it back on and run cat /root/note. Exiting the shell only restarts the shell. There is no guest shutdown service in this profile.

## Disk layout

| Port | Device | Access |
| --- | --- | --- |
| SATA 0:0 | boot.vmdk, EFI/BOOT/BOOTX64.EFI | Firmware boot disk. Rusnux leaves this port alone. |
| SATA 0:1 | TrixiePup64-Wayland-2606-260701.iso | ATAPI READ CAPACITY and READ(10), 2048-byte sectors |
| SATA 0:2 | save.vmdk, 65536 sectors of 512 bytes | ATA DMA read, write and cache flush after marker and format checks |

The boot profile takes layer priority from [layers.txt](layers.txt), highest first. Primary ISO9660 names are folded to lowercase. R0 corresponds to adrv, bdrv, puppy, kbuild, fdrv and zdrv. The higher layer selects sha256sum-FULL at /usr/bin/sha256sum. The main image alone selects /bin/busybox. The kernel never loads Linux modules from these images.

- [PCI discovery](../../../arch/x86/pci/direct.rs) walks buses assigned by firmware. [AHCI](../../../drivers/ata/ahci.rs) polls one DMA slot per port. [Byte reads](../../../block/bio.rs) check device and extent bounds.
- [ISO9660](../../../fs/isofs/inode.rs) looks up paths of contiguous files on the primary volume. [SquashFS](../../../fs/squashfs/super.rs) handles version 4.0, XZ streams of one LZMA2 block ([lib/xz](../../../lib/xz/xz_dec_stream.rs)), single-segment Zstandard frames, raw blocks, sparse regions, fragments and ID tables. Metadata tables are bounded and file blocks are read on demand.
- [Overlay lookup](../../../fs/overlayfs/namei.rs) merges directories, follows symlinks and respects whiteouts. The first writable open promotes the lower file. A new directory is opaque. Changing permissions on an existing lower directory keeps its lower children visible.
- [Boot setup](../../../arch/x86/kernel/setup.rs) and the [unified runner](../../../arch/x86/kernel/mod.rs) mount `OverlayFs` at `/` (with clock and `SyncTarget` registration in [fs/sync.rs](../../../fs/sync.rs)), `devtmpfs` at `/dev` and `ProcFs` at `/proc` (serving `/proc/self/mountinfo` via [fs/proc/base.rs](../../../fs/proc/base.rs)). Shared [system calls](../../../kernel/syscalls.rs) supply file offsets after fork and dup, file-backed private mappings, `statfs`/`df`, directory enumeration, path operations and persistence.

## Save format

Only use new, dedicated test media. The 16-byte marker at the start of sector 0 contains the ASCII string `RUSNUX-SAVE-v1` followed by two NUL bytes. The rest of the sector is zero. The kernel never formats a disk or changes this sector. The two headers occupy sectors 1 and 2. Payloads start at sectors 8 and 32772. A commit writes the inactive payload, flushes it, writes its header, then flushes again. Mount checks the ordered superblock fingerprint, generation, CRCs and record bounds and selects the newest valid bank. The CRCs detect accidental corruption. A missing marker, different lower fingerprint or two invalid nonblank headers stop the mount.

The [checkpoint implementation](../../../fs/overlayfs/util.rs) supports at most 4096 entries, 8 MiB per file and 16,775,168 bytes per bank including path and record overhead. The physical disk has two banks. Space reported by df reflects one usable bank. Writable close, the final descriptor release, namespace changes and sync/fsync trigger checkpoints. The current implementation writes a complete snapshot on each dirty checkpoint. Do not attach Windows disks, existing Puppy saves or another VM's disks.

## Reproduce the checks

~~~powershell
# Build only. The output is out\x86_64\storage\esp\EFI\BOOT\BOOTX64.EFI.
.\scripts\build-x86_64.ps1 -DiskRoot

# Run three cold boots, then two media failure checks on QEMU.
python tools/testing/test-x86_64-storage.py --no-build

# Exercise the same three boots and the virtual keyboard on disposable VMware disks.
$run = Join-Path "$PWD\out\x86_64\storage" ("vmware-" + [guid]::NewGuid())
python tools/testing/test-x86_64-storage.py --no-build --vmware-new $run

# Fast self-contained host regression suites (no external ISO required).
# - `overlayfs`: low-level ISO9660 + SquashFS + OverlayFs layer tests.
# - `disk_root_regression`: full mounted VFS + OverlayFs + ProcFs + devtmpfs +
#   SyncTarget + KernelSyscallRuntime 3-cold-boot persistence and media-failure
#   regression suite mirroring `test-x86_64-storage.py`.
cargo test --locked -p rusnux-overlayfs-tests --target x86_64-pc-windows-msvc
cargo test --locked -p rusnux-overlayfs-tests --test disk_root_regression --target x86_64-pc-windows-msvc

# To also run the external-ISO tests in `overlayfs`, extract the reference files using the RAM suite first.
$env:PYTHONPATH = "$PWD\out\x86_64\deps"
$env:LIVE_ISO = 'N:\VMs\TrixiePup64-Wayland-2606-260701.iso'
python tools/testing/test-x86_64.py --iso $env:LIVE_ISO
$env:LIVE_FIXTURES = "$PWD\out\x86_64\fixtures"
cargo test --locked -p rusnux-overlayfs-tests --target x86_64-pc-windows-msvc -- --include-ignored
~~~

The [RAM suite](README.md) lists the optional extraction dependencies. Disk-root boot and cold-boot tests need no extraction. A different profile may be passed to the build script with -Layers. The reference test expects the recorded TrixiePup layer list.

The test creates fresh disks and checks both output and exit status at each prompt. It saves serial logs, the EFI and ISO digests, and the boot generations in the run directory. VMware also saves one screenshot per boot. Each successful sequence contains the following observations.

| Boot | Expected observation |
| --- | --- |
| 1 | Blank upper layer. Confirm the original hostname, layer precedence, /etc/DISTRO_SPECS and shell hash. Copy up /etc/hostname, remove /etc/issue, create a link, a 9000-byte file with mode 0600 and mtime 123456, and an executable copy of dash. |
| 2 | The first line survives. Append through the symlink, rename the 9000-byte file, run bash and execute the saved shell. |
| 3 | Both lines, permissions, time, renamed file and whiteout survive. The saved shell and the ISO shell have the same SHA-256. The original ISO digest is unchanged. |

QEMU additionally checks that an unmarked disk stays byte-identical and that a damaged copy of the newest checkpoint falls back to the previous one. Tests intentionally power off their newly created guests after sync. The interactive option leaves the new guest running.

## Verified results

QEMU and VMware Workstation 26H1 build 25388281 each completed 63 shell checks across three cold boots. Both logged checkpoint generations 0, 13 and 15 and the same ISO digest before and after the sequence. On QEMU a damaged copy of generation 15 recovered generation 14. The unmarked disk stayed unchanged. VMware ran with the Workstation window open. A separate headless attempt encountered a VM-entry error (code 7) on this host.

## Linux Mint

The same kernel and test boot the userspace of Linux Mint 22.3 Cinnamon, from
`linuxmint-22.3-cinnamon-64bit.iso` with SHA-256
a081ab202cfda17f6924128dbd2de8b63518ac0531bcfe3f1a1b88097c459bd4. The layer
list is [mint_layers.txt](mint_layers.txt): the single XZ image
`casper/filesystem.squashfs`. The Mint kernel, initrd, casper scripts and
modules are not used. The ISO digest selects the profile.

~~~powershell
$iso = 'D:\Apps Essenciais\Isos\linuxmint-22.3-cinnamon-64bit.iso'
# Three cold boots and the media checks on QEMU.
python tools/testing/test-x86_64-storage.py --iso $iso
# A new VMware guest left at the prompt.
$guest = Join-Path 'N:\VMs' ("Rusnux-Mint-" + [guid]::NewGuid())
python tools/testing/test-x86_64-storage.py --iso $iso --vmware-new $guest --interactive
~~~

QEMU and VMware Workstation each passed three cold boots. Every boot compares
the SHA-256 of Mint's `dash`, `bash` and `libc.so.6`, read in the guest, with
the values computed on the host. This is a shell only: `systemd`, the Cinnamon
desktop and everything the limits below list remain unsupported.

## Boundaries

This is a trusted, single-user shell profile running on the unified `rusnux-kernel-core` runtime. It requires EFI identity mappings below 4 GiB, NX, a local APIC (x2APIC or xAPIC), RDRAND and the recorded SATA topology. It enforces live-`CR3` W^X using the PE32+ `.text` and `.data` ranges from [boot/pe.rs](../../../arch/x86/boot/pe.rs) (the rest of the image is `RO+NX`), with a 64 MiB kernel heap (`GLOBAL_HEAP`), a 2 MiB kernel stack, and 32 MiB `Space` arenas (recycled via `end_init_with_root`). It supports x86-64 PIE executables, dynamic linking, `sigaltstack`, `rseq`, `statfs`/`df`, `/proc/self/mountinfo`, and multi-level script interpreters. Paths are UTF-8. Times are persisted as whole-second modification times. Directory tree renames, extended attributes, shared file mappings, general threading, sockets and PTYs remain incomplete. Only selected `/proc` entries are provided. The desktop, Linux initrd, switch_root chain and native Puppy save format are outside this boot path.
