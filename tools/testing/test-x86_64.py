"""Boot the x86-64 userspace suite in QEMU, once in x2APIC and once in xAPIC mode.

The full suite embeds trusted TrixiePup programs extracted from the reference ISO
without mounting it (extraction runs on Windows). --abi-only needs no external file.
"""
import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

KERNEL = Path(__file__).resolve().parents[2]
TESTS = KERNEL / "tools" / "testing" / "x86_64"
OUT = KERNEL / "out" / "x86_64" / "fixtures"
ABI_OUT = KERNEL / "out" / "x86_64" / "abi"
# Where the build scripts boot a -Fixtures image.
BOOT_OUT = KERNEL / "out" / "x86_64" / "userspace"
# The second CPU lacks x2APIC, which keeps the xAPIC path tested.
CPUS = ("max", "max,-x2apic")
ISO_HASH = "55b9f0dabd79863d6bb34b4234a57461fbc21968d70958f5e920bc98ad555080"
SFS = "puppy_dpupt64w_2606.sfs"
FILES = (
    "usr/lib/x86_64-linux-gnu/libc.so.6",
    "usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
    "usr/bin/busybox",
    "usr/bin/printf",
    "usr/bin/dash",
    "usr/bin/getconf",
)


def digest(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def extract(iso):
    from PySquashfsImage import SquashFsImage

    if digest(iso) != ISO_HASH:
        raise SystemExit("Expected the recorded TrixiePup64 Wayland 2606 ISO")
    with tempfile.TemporaryDirectory(dir=OUT) as temp:
        subprocess.run(["tar", "-xf", iso, "-C", temp, "initrd.gz", SFS], check=True)
        initrd = Path(temp) / "initrd.gz"
        subprocess.run(["tar", "-xf", initrd, "-C", OUT, "bin/busybox"], check=True)
        fs = SquashFsImage.from_file(str(Path(temp) / SFS))
        try:
            for name in FILES:
                (OUT / Path(name).name).write_bytes(fs.select(name).read_bytes())
        finally:
            fs.close()


def assemble(out, *names):
    clang = os.getenv("CLANG") or shutil.which("clang")
    if not clang:
        raise SystemExit("clang not found. Set CLANG or add clang to PATH.")
    lld = os.getenv("LD_LLD") or shutil.which("ld.lld")
    if not lld:
        raise SystemExit("ld.lld not found. Set LD_LLD or add ld.lld to PATH.")
    for name in names:
        obj = out / f"{name}.o"
        subprocess.run([clang, "--target=x86_64-unknown-linux-gnu", "-c", TESTS / f"{name}.S",
                        "-o", obj], check=True)
        subprocess.run([lld, "-pie", "--no-dynamic-linker", obj, "-o", out / f"{name}.elf"],
                       check=True)


def check_apic(cpu, log):
    """Require the timer mode that the CPU model must select."""
    accepted = ("xAPIC",)
    if "-x2apic" not in cpu:
        version = (BOOT_OUT / "qemu-version.txt").read_text(errors="replace")
        major = re.search(r"version (\d+)", version)
        if not major:
            raise SystemExit(f"Cannot read the QEMU version from {version!r}")
        if int(major[1]) >= 9:
            accepted = ("x2APIC",)
        else:
            accepted = ("x2APIC", "xAPIC")
            print(f"QEMU {major[1]} is older than 9.0 and its TCG lacks x2APIC: "
                  f"accepting xAPIC with -cpu {cpu}")
    for mode in accepted:
        if f"{mode} timer enabled" in log:
            print(f"-cpu {cpu}: {mode} timer enabled", flush=True)
            return
    expected = " or ".join(f"'{mode} timer enabled'" for mode in accepted)
    raise SystemExit(f"APIC mode check failed with -cpu {cpu}: the serial log lacks {expected}")


def boot(cases, cpu):
    if os.name == "nt":
        ps = shutil.which("pwsh") or "powershell"
        command = [ps, "-NoProfile", "-File", KERNEL / "scripts/build-x86_64.ps1",
                   "-Fixtures", cases, "-Test", "-Cpu", cpu]
    else:
        command = ["bash", KERNEL / "scripts/build-x86_64.sh",
                   "--fixtures", cases, "--test", "--cpu", cpu]
    path = BOOT_OUT / "serial.log"
    path.unlink(missing_ok=True)
    print(f"=== QEMU -cpu {cpu} ===", flush=True)
    result = subprocess.run(command)
    log = path.read_text(errors="replace") if path.exists() else ""
    print(log.split("ExitBootServices OK")[-1], flush=True)
    if result.returncode:
        raise SystemExit(f"Boot failed with -cpu {cpu} (exit status {result.returncode})")
    check_apic(cpu, log)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    env_iso = os.getenv("RUSNUX_X86_ISO")
    parser.add_argument("--iso", type=Path, default=Path(env_iso) if env_iso else None,
                        help="Path to the TrixiePup64 Wayland 2606 ISO (or set RUSNUX_X86_ISO)")
    parser.add_argument("--reuse", action="store_true", help="Reuse previously verified inputs")
    parser.add_argument("--abi-only", action="store_true",
                        help="Run only programs assembled from this repository (no ISO)")
    opts = parser.parse_args()
    out = ABI_OUT if opts.abi_only else OUT
    out.mkdir(parents=True, exist_ok=True)
    if opts.abi_only:
        manifest = "abi_cases.rs"
        assemble(out, "abi", "prompt")
    else:
        manifest = "cases.rs"
        if not opts.reuse:
            if opts.iso is None:
                parser.error("Specify --iso PATH or set RUSNUX_X86_ISO (or pass --reuse).")
            extract(opts.iso.resolve())
        for line in (TESTS / "SHA256SUMS").read_text().splitlines():
            expected, name = line.split()
            if digest(out / name) != expected:
                raise SystemExit(f"Unexpected binary: {name}")
        assemble(out, "abi")
    cases = out / "cases.rs"
    shutil.copyfile(TESTS / manifest, cases)
    for cpu in CPUS:
        boot(cases, cpu)


if __name__ == "__main__":
    main()
