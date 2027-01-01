"""Boot the x86-64 userspace suite in QEMU with -smp 4, in both x2APIC and xAPIC modes.

The full suite embeds trusted TrixiePup programs extracted from the reference ISO
without mounting it (extraction runs on Windows). --abi-only needs no external file.
"""
import argparse
import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

KERNEL = Path(__file__).resolve().parents[2]
TESTS = KERNEL / "tools" / "testing" / "x86_64"
OUT = KERNEL / "out" / "x86_64" / "fixtures"
ABI_OUT = KERNEL / "out" / "x86_64" / "abi"
# Where the build scripts output a -Fixtures image.
BOOT_OUT = KERNEL / "out" / "x86_64" / "userspace"
# The second CPU lacks x2APIC, which keeps the xAPIC path tested.
CPUS = ("max", "max,-x2apic")
SMP_CPUS = 4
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


def find_qemu():
    env_exe = os.getenv("QEMU_SYSTEM_X86_64")
    if env_exe and Path(env_exe).is_file():
        return Path(env_exe), Path(env_exe).resolve().parent
    env_dir = os.getenv("QEMU_DIR")
    if env_dir:
        d = Path(env_dir)
        for name in ("qemu-system-x86_64.exe", "qemu-system-x86_64"):
            cand = d / name
            if cand.is_file():
                return cand, d
    found = shutil.which("qemu-system-x86_64")
    if found:
        p = Path(found).resolve()
        return p, p.parent
    if os.name == "nt":
        prog = os.getenv("ProgramFiles")
        if prog:
            cand = Path(prog) / "qemu" / "qemu-system-x86_64.exe"
            if cand.is_file():
                return cand, cand.parent
    raise SystemExit("qemu-system-x86_64 not found. Set QEMU_DIR or QEMU_SYSTEM_X86_64.")


def find_edk2_firmware(qemu_dir):
    code_candidates = [os.getenv("RUSNUX_OVMF_CODE")]
    vars_candidates = [os.getenv("RUSNUX_OVMF_VARS")]
    if qemu_dir is not None:
        code_candidates.extend([
            qemu_dir / "share" / "edk2-x86_64-code.fd",
            qemu_dir.parent / "share" / "qemu" / "edk2-x86_64-code.fd",
        ])
        vars_candidates.extend([
            qemu_dir / "share" / "edk2-i386-vars.fd",
            qemu_dir.parent / "share" / "qemu" / "edk2-i386-vars.fd",
        ])
    code_candidates.extend([
        "/usr/share/OVMF/OVMF_CODE_4M.fd",
        "/usr/share/OVMF/OVMF_CODE.fd",
        "/usr/share/edk2/x64/OVMF_CODE.4m.fd",
    ])
    vars_candidates.extend([
        "/usr/share/OVMF/OVMF_VARS_4M.fd",
        "/usr/share/OVMF/OVMF_VARS.fd",
        "/usr/share/edk2/x64/OVMF_VARS.4m.fd",
    ])
    code = next((Path(p) for p in code_candidates if p and Path(p).is_file()), None)
    vars_ = next((Path(p) for p in vars_candidates if p and Path(p).is_file()), None)
    if not code or not vars_:
        raise SystemExit("EDK2/OVMF firmware not found. Set RUSNUX_OVMF_CODE/RUSNUX_OVMF_VARS.")
    return code, vars_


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


def check_smp(cpu, smp, log):
    mask = (1 << smp) - 1
    expected_online = f"x86_64 SMP online={smp} mask=0x{mask:x}"
    if expected_online not in log:
        raise SystemExit(
            f"SMP online check failed with -cpu {cpu} -smp {smp}: missing {expected_online!r}"
        )
    if smp > 1 and "x86_64 SMP IPI selftest PASSED" not in log:
        raise SystemExit(
            f"SMP IPI selftest check failed with -cpu {cpu} -smp {smp}"
        )
    if "x86_64 userspace PASSED" not in log:
        raise SystemExit(
            f"Userspace suite check failed with -cpu {cpu} -smp {smp}"
        )
    print(f"-cpu {cpu} -smp {smp}: {expected_online}, IPI & userspace PASSED", flush=True)


def build_image(cases):
    env = os.environ.copy()
    env["RUSNUX_X86_FIXTURES"] = str(cases.resolve())
    subprocess.run(
        [
            "cargo", "build", "--locked", "--release",
            "-p", "rusnux-boot-x86", "--bin", "BOOTX64",
            "--target", "x86_64-unknown-uefi", "--features", "userspace",
        ],
        cwd=KERNEL,
        env=env,
        check=True,
    )
    boot_dir = BOOT_OUT / "esp" / "EFI" / "BOOT"
    boot_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(
        KERNEL / "target" / "x86_64-unknown-uefi" / "release" / "BOOTX64.efi",
        boot_dir / "BOOTX64.EFI",
    )


def boot(cpu, smp):
    qemu_exe, qemu_dir = find_qemu()
    fw_code, fw_vars = find_edk2_firmware(qemu_dir)
    BOOT_OUT.mkdir(parents=True, exist_ok=True)
    log_path = BOOT_OUT / "serial.log"
    qemu_log = BOOT_OUT / "qemu.log"
    vars_copy = BOOT_OUT / "vars.fd"
    shutil.copyfile(fw_vars, vars_copy)
    log_path.write_text("", encoding="ascii")

    ver = subprocess.run([str(qemu_exe), "--version"], capture_output=True, text=True, check=True)
    (BOOT_OUT / "qemu-version.txt").write_text(ver.stdout, encoding="utf-8")

    cmd = [
        str(qemu_exe),
        "-machine", "q35",
        "-cpu", cpu,
        "-smp", str(smp),
        "-m", "512",
        "-nic", "none",
        "-display", "none",
        "-monitor", "none",
        "-no-reboot",
        "-drive", f"if=pflash,format=raw,readonly=on,file={fw_code}",
        "-drive", "if=pflash,format=raw,file=vars.fd",
        "-drive", "format=raw,snapshot=on,file=fat:ro:esp",
        "-serial", "file:serial.log",
    ]
    print(f"=== QEMU -cpu {cpu} -smp {smp} ===", flush=True)
    marker = "rusnux# "
    succeeded = False
    with qemu_log.open("wb") as err_fp:
        proc = subprocess.Popen(cmd, cwd=BOOT_OUT, stderr=err_fp)
        try:
            for _ in range(450):
                if proc.poll() is not None:
                    break
                text = log_path.read_text(errors="replace") if log_path.exists() else ""
                if marker in text:
                    succeeded = True
                    break
                if any(bad in text for bad in ("FAULT", "PANIC", "FAILED")):
                    break
                time.sleep(0.2)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=15)
    log = log_path.read_text(errors="replace") if log_path.exists() else ""
    print(log.split("ExitBootServices OK")[-1], flush=True)
    if not succeeded:
        raise SystemExit(f"Boot failed with -cpu {cpu} -smp {smp}. Check {log_path} and {qemu_log}")
    check_apic(cpu, log)
    check_smp(cpu, smp, log)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    env_iso = os.getenv("RUSNUX_X86_ISO")
    parser.add_argument("--iso", type=Path, default=Path(env_iso) if env_iso else None,
                        help="Path to the TrixiePup64 Wayland 2606 ISO (or set RUSNUX_X86_ISO)")
    parser.add_argument("--reuse", action="store_true", help="Reuse previously verified inputs")
    parser.add_argument("--abi-only", action="store_true",
                        help="Run only programs assembled from this repository (no ISO)")
    parser.add_argument("--smp", type=int, default=SMP_CPUS,
                        help=f"Number of vCPUs to boot (default: {SMP_CPUS})")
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
    build_image(cases)
    for cpu in CPUS:
        boot(cpu, opts.smp)


if __name__ == "__main__":
    main()
