"""Extract trusted TrixiePup fixtures without mounting the ISO. Run on Windows."""
import argparse
import hashlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

KERNEL = Path(__file__).resolve().parents[2]
OUT = KERNEL / "out" / "x86_64" / "fixtures"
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, default=Path(r"N:\VMs\TrixiePup64-Wayland-2606-260701.iso"))
    parser.add_argument("--reuse", action="store_true", help="Reuse previously verified inputs")
    opts = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    if not opts.reuse:
        extract(opts.iso.resolve())
    tests = KERNEL / "tools" / "testing" / "x86_64"
    for line in (tests / "SHA256SUMS").read_text().splitlines():
        expected, name = line.split()
        if digest(OUT / name) != expected:
            raise SystemExit(f"Unexpected binary: {name}")
    cases = OUT / "cases.rs"
    shutil.copyfile(tests / "cases.rs", cases)
    subprocess.run(["clang", "--target=x86_64-unknown-linux-gnu", "-c", tests / "abi.S",
                    "-o", OUT / "abi.o"], check=True)
    subprocess.run([shutil.which("ld.lld") or "ld.lld.exe", "-pie", "--no-dynamic-linker", OUT / "abi.o",
                    "-o", OUT / "abi.elf"], check=True)
    ps = shutil.which("pwsh") or "powershell"
    result = subprocess.run([ps, "-NoProfile", "-File", KERNEL / "scripts/build-x86_64.ps1",
                             "-Fixtures", cases, "-Test"])
    log = KERNEL / "out/x86_64/userspace/serial.log"
    if log.exists():
        print(log.read_text(errors="replace").split("ExitBootServices OK")[-1])
    sys.exit(result.returncode)


if __name__ == "__main__":
    main()
