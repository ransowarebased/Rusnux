# x86-64 TrixiePup tests

The disk-root and RAM-only profiles run original x86-64 ELF programs in ring 3
after Rusnux exits UEFI boot services. Each profile uses a separate EFI build
and supports multi-CPU SMP via ACPI MADT discovery, a W^X low-memory AP
trampoline, and INIT-SIPI-SIPI on both x2APIC and xAPIC.

| Profile | Inputs and checks |
| --- | --- |
| [Disk root](storage.md) | Mount the reference ISO directly, start dash and test a writable overlay across three cold boots. QEMU also checks two failure cases. |
| [ISO-free](#iso-free-suite) | Embed the ABI probe and a small shell stand-in, both assembled from this directory. CI runs this suite. |
| [RAM-only](#ram-only-regression-suite) | Embed selected files in the EFI image and check 13 cases covering the ABI, dynamic linking, processes, pipes and signals. |

For an interactive session with persistent files, follow the
[VMware setup](storage.md#start-a-new-guest). Keep the ISO, extracted binaries
and generated guest images local.

## ISO-free suite

This suite needs no external file, only Clang, ld.lld, Python and QEMU with
EDK2/OVMF. It runs on Windows and Linux.

~~~sh
python tools/testing/test-x86_64.py --abi-only
~~~

[abi_cases.rs](abi_cases.rs) runs the ABI probe [abi.S](abi.S), then
[prompt.S](prompt.S) with an argument to check argv, stdout and the exit status,
and last as the shell. Dynamic linking, pipes and the original programs are only
covered by the suites below.

This script boots each suite twice with `-smp 4`: once with `-cpu max` and once
with `-cpu max,-x2apic`. It checks the serial log for `x2APIC timer enabled`
and `xAPIC timer enabled` respectively, confirms all 4 CPUs come online
(`x86_64 SMP online=4 mask=0xf`), verifies cross-CPU IPI delivery
(`x86_64 SMP IPI selftest PASSED`), and verifies Ring-3 execution pinned to
CPU 1 inside `abi.S`. QEMU emulates x2APIC since version 9.0; with an older
one, both boots use xAPIC and the script says so.

## RAM-only regression suite

Run these commands from the repository root on Windows with Clang, ld.lld,
Python 3.11+, QEMU with EDK2 and Windows tar with ISO and cpio support.
Adjust the ISO path to match your local copy.

~~~powershell
rustup target add x86_64-unknown-uefi
$env:PYTHONPATH = "$PWD\out\x86_64\deps"
# Only needed when setting up a fresh checkout
python -m pip install --target $env:PYTHONPATH PySquashfsImage==0.9.0 zstandard==0.26.0
python tools/testing/test-x86_64.py --iso 'N:\VMs\TrixiePup64-Wayland-2606-260701.iso'
python tools/testing/test-x86_64.py --reuse
~~~

The RAM runner uses the default QEMU directory `D:\Programacao\qemu`.
If QEMU is installed elsewhere, the launch step can fail after the fixtures
have been generated. Run the build with your QEMU directory in that case.

~~~powershell
.\scripts\build-x86_64.ps1 -Fixtures "$PWD\out\x86_64\fixtures\cases.rs" -Test -QemuDir 'C:\Program Files\qemu'
~~~

The first run checks the ISO digest and extracts the static BusyBox from initrd.gz and six files from the main SquashFS. Both modes check SHA256SUMS. The trusted Rust test manifest is compiled into a separate EFI image. No other SFS layers are used. The baseline EFI build without -Fixtures remains available.

### Expected RAM-only results

| Origin | Program | Checked stdout | Exit |
| --- | --- | --- | --- |
| ABI probe | six syscalls, rseq abort, fork, preemption, SIGKILL, wait4, SIGUSR1 delivery on a sigaltstack stack, rt_sigreturn, and nanosleep on an idle and on a busy CPU | empty | 0 |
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

## RAM-only VMware session

Run the test script first and convert from the kernel's out\x86_64\userspace directory. Use a new disk while the test guest is off. Set SATA 0:0 to the new disk, EFI with Secure Boot off, one vCPU, 512 MiB, virtual PS/2 keyboard, no NIC and COM1 redirected to a file. The firmware-only build has a separate output directory.

~~~powershell
qemu-img.exe convert -f raw -O vmdk -o subformat=monolithicSparse,adapter_type=ide fat:ro:esp "shell-$([guid]::NewGuid()).vmdk"
~~~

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

## RAM-only scope and limits

- Unified `BOOTX64.EFI` running on `rusnux-kernel-core`, `rusnux-mm` (`GLOBAL_HEAP`, `PMM`, `Space`, `UserLayout`), `rusnux-fs`, `rusnux-tty`, and `rusnux-arch`. Requires EFI identity mappings below 4 GiB, NX, a local APIC, and RDRAND. Extracts the PE32+ `.text` and `.data` ranges via `EFI_LOADED_IMAGE_PROTOCOL` and verifies live-`CR3` W^X on every image page (`RO+X` `.text`, `RW+NX` `.data`, `RO+NX` for the rest, PE headers included) and on the stack and heap (`RW+NX`). Uses a 2 MiB kernel stack, a 48 MiB heap (`userspace`), and calibrated TSC on one CPU. Only use trusted programs.
- Reuses 32 MiB `Space` arenas (recycled via `end_init_with_root` between sequential cases) with shared `kernel/sched/` preemption on APIC timer interrupts (x2APIC if the CPU has it, else xAPIC) and syscall boundaries. System calls run with interrupts enabled but are not preempted; the CPU halts while every task waits. Fork copies mapped pages. Clone and vfork support the shell and test cases. No general SMP or full POSIX threading semantics.
- Shares `kernel/signal.rs` with ARM64 (`rt_sigaction`, `rt_sigprocmask`, `rt_sigsuspend`, `rt_sigreturn`, and `sigaltstack`). Handlers receive the x86-64 `rt_sigframe` on the user stack and need `SA_RESTORER`. Stop/resume job control remains incomplete.
- `clock_gettime` uses UEFI wall-clock epoch and calibrated TSC deltas. `getrandom` / `AT_RANDOM` mix hardware `RDRAND` entropy (`archrandom`) into the ChaCha20 CSPRNG. `set_robust_list` / `get_robust_list` and `rseq` (32-byte registration, single-CPU IDs, preemption abort) run in `rusnux-kernel-core`.
- The original GNU loader links the embedded libc. The program table in `cases.rs` supplies selected paths alongside `/dev` (`devtmpfs`). There is no disk VFS in this profile, no writable home, GUI, or networking. The 13-case runs (including `sigaltstack`, `get_robust_list`, and `rseq` in `abi.S`) pass with no unexpected `ENOSYS`.
