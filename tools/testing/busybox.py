"""Run the interactive guest shell or drive a regression test over its serial port."""
import argparse
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
QEMU = os.getenv("QEMU_SYSTEM_AARCH64") or shutil.which("qemu-system-aarch64")
TEST = b"""echo shell-ready
ls /
cat /proc/version
cat /proc/meminfo
ps
cd /etc
pwd
cat passwd
cd /
echo kernel | /bin/tr a-z A-Z | /bin/cat
/bin/sh -c 'i=0; while [ $i -lt 1000 ]; do i=$((i+1)); done; echo delayed-writer' | /bin/cat
/bin/sh -c 'echo nested-child; /bin/ls /etc'
printf '#!/bin/sh\\necho shebang-ok "$1"\\n' >/tmp/rusnux-test
/bin/chmod +x /tmp/rusnux-test
/tmp/rusnux-test script-arg
/bin/sh -c 'trap "echo signal-handled" USR1; kill -USR1 $$; echo signal-returned'
/bin/false
echo status=$?
exit 0
"""


def keyboard(channel):
    try:
        if os.name == "nt" and sys.stdin.isatty():
            import msvcrt
            while True:
                c = msvcrt.getwch()
                if c in ("\x00", "\xe0"):
                    msvcrt.getwch()
                    continue
                channel.sendall(c.encode())
        else:
            for line in sys.stdin.buffer:
                channel.sendall(line.replace(b"\r\n", b"\n"))
            channel.sendall(b"\x04")
    except OSError:
        return


def verify(log, args):
    # Match guest output on separate lines so an echoed command cannot pass a test.
    clean = re.sub(r"\[ *[\d.]+\] INF svc: [^\n]*\n", "", log)
    for pattern in (rf"GICv{args.gic}=", r"^shell-ready$", r"(?m)^bin(?:\s|$)", r"(?m)\bproc\b",
                    r"^Rusnux 0\.1\.0", r"^MemTotal:", r"^ *1 +root +\d+:\d+ /bin/sh -i$",
                    r"^ *(?:[2-9]|[1-9]\d+) +root +\d+:\d+ ps$", r"^/etc$", r"^root:x:0:0:",
                    r"^KERNEL$", r"^delayed-writer$", r"^nested-child$", r"(?m)^group(?:\s|$)", r"^status=1$",
                    r"^shebang-ok script-arg$", r"^signal-handled$", r"^signal-returned$",
                    r"arm64 W\^X verified", r"shell exit=Ok\(0\)", r"\[SELFTEST\] ALL PASSED"):
        if not re.search(pattern, clean, re.MULTILINE):
            raise SystemExit(f"Missing serial result: {pattern}")
    if args.trace:
        for name in ("clone", "execve", "pipe2", "wait4", "getdents64"):
            if not re.search(rf"INF svc: pid=\d+ {name}\(.*?\) -> \d+", log):
                raise SystemExit(f"No successful {name} syscall")
    if re.search(r"\[EXC\]|\[PANIC\]|(?:phase\d+-test|drv-test\S*):[^\n]*=false", log):
        raise SystemExit("Guest fault or driver test failure")
    print("BusyBox serial regression PASSED")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test", action="store_true")
    parser.add_argument("--trace", action="store_true")
    parser.add_argument("--gic", choices=("2", "3"), default="2")
    args = parser.parse_args()
    if not QEMU:
        raise SystemExit(
            "qemu-system-aarch64 not found. Set QEMU_SYSTEM_AARCH64 or add QEMU to PATH."
        )
    serial = bytearray()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(8)
        port = listener.getsockname()[1]
        cmd = [QEMU, "-M", "virt,gic-version=" + args.gic, "-cpu", "cortex-a53",
               "-m", "512M", "-display", "none", "-monitor", "none", "-no-reboot", "-nic", "none",
               "-kernel", "out/rusnux.Image", "-initrd", "out/initramfs.cpio",
               "-serial", f"tcp:127.0.0.1:{port}"]
        if args.trace:
            cmd.extend(["-append", "rusnux.trace=1"])
        proc = subprocess.Popen(cmd, cwd=ROOT, stdin=subprocess.DEVNULL,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        try:
            channel, _ = listener.accept()
            listener.close()
            with channel:
                channel.settimeout(0.4)
                ready = False
                deadline = time.monotonic() + 20
                while True:
                    if (args.test or not ready) and time.monotonic() > deadline:
                        raise SystemExit("Timed out waiting for the guest")
                    try:
                        data = channel.recv(8192)
                    except socket.timeout:
                        if proc.poll() is not None:
                            break
                        continue
                    except ConnectionResetError:
                        break
                    if not data:
                        break
                    sys.stdout.buffer.write(data.replace(b"\r", b""))
                    sys.stdout.buffer.flush()
                    if not ready or args.test:
                        serial.extend(data)
                        if len(serial) > 4 * 1024 * 1024:
                            raise SystemExit("Excessive serial output during boot or test")
                    if not ready and b"rusnux# " in serial:
                        ready = True
                        if args.test:
                            channel.sendall(TEST)
                        else:
                            threading.Thread(target=keyboard, args=(channel,), daemon=True).start()
            if proc.wait(timeout=4) != 0 or not ready:
                raise SystemExit("Guest failed to boot or QEMU exited with an error")
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait()
            if args.test:
                (ROOT / "out" / f"busybox-gic{args.gic}.log").write_bytes(serial)
    if args.test:
        verify(serial.decode(errors="replace").replace("\r", ""), args)


if __name__ == "__main__":
    main()
