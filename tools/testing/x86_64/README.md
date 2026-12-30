# x86-64 TrixiePup regression tests

For the phase 5 disk-backed shell, see [Storage and persistence](storage.md). The steps below cover the earlier RAM-only profile.

This suite runs the original ELF files in ring 3 after Rusnux exits UEFI boot services. The Rust kernel harness is built separately from ARM64. Linux is not booted in this VM. File inputs come from the local TrixiePup64-Wayland-2606-260701 ISO. Keep the resulting test image local.

## Run from the Rusnux directory

Use Clang, ld.lld, Python 3.11+ and Windows tar with ISO and cpio support. Install the x86_64-unknown-uefi Rust target. The verified local test dependencies already live in the kernel's ignored output directory.

~~~powershell
$env:PYTHONPATH = "$PWD\out\x86_64\deps"
# Only needed when setting up a fresh checkout
python -m pip install --target $env:PYTHONPATH PySquashfsImage==0.9.0 zstandard==0.26.0
python tools/testing/test-x86_64.py --iso 'N:\VMs\TrixiePup64-Wayland-2606-260701.iso'
python tools/testing/test-x86_64.py --reuse
~~~

The first run checks the ISO digest and extracts the static BusyBox from initrd.gz and six files from the main SquashFS. Both modes check SHA256SUMS. The trusted Rust test manifest is compiled into a separate EFI image. No other SFS layers are used. The baseline EFI build without -Fixtures remains available.

## Expected results

| Origin | Program | Checked stdout | Exit |
| --- | --- | --- | --- |
| ABI probe | six syscalls, rseq abort, fork, preemption, SIGKILL, wait4 | empty | 0 |
| initrd | busybox echo | static-ok | 0 |
| initrd | busybox sh arithmetic | 42 | 7 |
| main SFS | printf | glibc-42 | 0 |
| main SFS | busybox echo | dynamic-ok | 0 |
| main SFS | dash arithmetic | 81 | 3 |
| main SFS | getconf PAGESIZE | 4096 | 0 |
| initrd → main SFS | busybox sh exec → /usr/bin/printf | exec-73 | 0 |
| main SFS | dash → external printf and exit status | fork-ok, then 0 | 0 |
| mixed | echo through cat | pipe-ok | 0 |
| main SFS | USR1 trap and return | signal-ok, then returned | 0 |
| mixed | 9000-byte printf through wc | 9000 | 0 |
| main SFS | background child and wait | 23 | 0 |

Each nonempty expected line ends in LF. The guest checks stdout and exit separately. Before starting, it also rejects a truncated image, an ARM64 machine field, out-of-range buffers, a write to a code page and a read crossing into an unmapped page. Serial counts are hexadecimal and can differ by CPU.

QEMU log: out\x86_64\userspace\serial.log

## Interactive VMware session

Open the existing N:\VMs\Rusnux Shell\Rusnux Shell.vmx in Workstation. This guest runs the Rust image. The separate TrixiePup64 Reference VM boots Linux. The recorded run is in verified.log and verified.png in the Rusnux Shell directory. The live COM1 log is interactive.log.

The shell starts automatically after 13 cases pass. Click the console to capture the keyboard. Use the US keyboard layout. Try these commands one at a time, waiting for the prompt between them.

~~~sh
uname -a
getconf PAGESIZE
printf '%09000d' 1 | wc -c
sh -c 'exit 23' & p=$!; wait $p; echo $?
trap 'echo signal-ok' USR1; kill -USR1 $$
cat
~~~

Press Ctrl+C while cat waits. The shell should return to the prompt and accept echo shell-ok | cat. Backspace edits a line, Ctrl+U clears it and Ctrl+D supplies EOF. Exiting restarts dash. This console has no persistent storage. Rapid serial input spanning multiple commands can lose characters, so prefer the VMware keyboard.

To update the disk, run the test script first and convert from the kernel's out\x86_64\userspace directory. Use a new disk while the test guest is off. Set SATA 0:0 to the new disk, EFI with Secure Boot off, one vCPU, 512 MiB, virtual PS/2 keyboard, no NIC and COM1 redirected to a file. The firmware-only build has a separate output directory.

~~~powershell
& D:\Programacao\qemu\qemu-img.exe convert -f raw -O vmdk -o subformat=monolithicSparse,adapter_type=ide fat:ro:esp "shell-$([guid]::NewGuid()).vmdk"
~~~

## Scope and limits

- Experimental x86 Rust image built separately from ARM64. Requires EFI identity mappings below 4 GiB, NX, xAPIC and RDRAND. Uses the firmware stack and calibrated TSC. The verified guests use one CPU. Only use trusted programs.
- Five fixed 20 MiB process slots including the shell, 32 descriptors per task, four pipes of 4096 bytes each. The scheduler switches on local APIC interrupts and syscall boundaries. Blocking calls are retried. Fork copies mapped pages. Clone and vfork support only the shell use cases. No general threading or shared-memory semantics.
- rt_sigaction, rt_sigprocmask, rt_sigsuspend and rt_sigreturn support the tested masks, traps and terminal interrupts. One saved signal context per task. Nested handlers, full siginfo, stop/resume job control and arbitrary signal frames remain incomplete.
- clock_gettime uses firmware wall time and TSC deltas. getrandom uses RDRAND. set_robust_list stores the list and handles basic owner death on exit. rseq supports a 32-byte registration, single-CPU IDs and preemption abort. No general futex wakeups, priority inheritance or SMP.
- The original GNU loader links the embedded libc. The program table in cases.rs supplies selected paths. There is no disk VFS, writable home, GUI, networking or full TTY line discipline. Unknown syscalls are reported over serial. The 13-case runs had no ENOSYS reports.
