"""Exercise heartbeat expiry and fatal kernel resets with QMP shutdown reasons."""

import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import time


def run(qemu, image, cpus, mode, *, healthy=0, panic=None, initrd=None):
    with tempfile.TemporaryDirectory() as folder:
        serial = Path(folder) / "serial.log"
        command = [
            qemu, "-M", "virt,gic-version=3", "-cpu", "cortex-a53", "-smp", str(cpus),
            "-m", "512M", "-display", "none", "-serial", f"file:{serial}",
            "-monitor", "none", "-qmp", "stdio", "-no-reboot", "-nic", "none", "-kernel", image,
            "-append", f"rusnux.{mode}",
        ]
        if initrd and healthy:
            command.extend(["-initrd", str(initrd)])
        start = time.monotonic()
        result = subprocess.run(command, input='{"execute":"qmp_capabilities"}\n',
                                capture_output=True, text=True, timeout=healthy + 10, check=True)
        elapsed = time.monotonic() - start
        events = [json.loads(line) for line in result.stdout.splitlines()]
        reasons = [e["data"]["reason"] for e in events if e.get("event") == "SHUTDOWN"]
        log = serial.read_text()
        if panic:
            # A single CPU rules out a reset by the heartbeat supervisor.
            ok = (reasons == ["guest-reset"] and f"[PANIC] {panic}" in log
                  and elapsed < 3 and "ALL PASSED" in log)
        elif cpus == 1:
            ok = (reasons == ["guest-shutdown"] and "no reset CPU, stopping boot" in log
                  and "EL0" not in log)
        else:
            ok = (reasons == ["guest-reset"] and "reset_cpu_live=true" in log
                  and "primary stopped, IRQ masked" in log and elapsed >= healthy + 2.8
                  and "[PANIC]" not in log)
            if healthy:
                ok &= f"heartbeat healthy for {healthy}s" in log and "MMU ENABLED" in log
            else:
                ok &= "EL0" not in log
        if not ok or "FAILED" in log:
            raise RuntimeError(f"{mode}, {cpus} CPUs, {elapsed:.2f}s, {reasons}\n{log}\n{result.stderr}")
        print(f"Recovery PASSED ({mode}, {cpus} CPU, {reasons[0]}, {elapsed:.2f}s)", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("qemu")
    parser.add_argument("image")
    parser.add_argument("--initrd", default=None, help="Userspace init-smoke initramfs for heartbeat EL0 test")
    parser.add_argument("--long", action="store_true", help="Keep heartbeats going past 30 seconds")
    args = parser.parse_args()
    if args.long:
        run(args.qemu, args.image, 2, "heartbeat-test=1", healthy=32, initrd=args.initrd)
    else:
        run(args.qemu, args.image, 1, "reset-test=1")
        run(args.qemu, args.image, 2, "reset-test=1")
        run(args.qemu, args.image, 2, "heartbeat-test=short", healthy=4, initrd=args.initrd)
        run(args.qemu, args.image, 1, "panic-test=1", panic="injected kernel panic")
        run(args.qemu, args.image, 1, "fault-test=1", panic="fatal synchronous kernel exception")
