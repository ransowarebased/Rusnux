"""Boot a fresh x86-64 disk-root guest and exercise the original ISO in place.

The ISO digest selects the distribution profile: TrixiePup or Linux Mint.
"""
import argparse
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "out/x86_64/storage"
PROMPT = b"rusnux# "
TRIXIE_DASH = "a6f559e00b69a4aa4d8cb607be18d9386c5aee55c509e2c075549dcf00e00fc7"
MINT_DASH = "86d31f6fb799e91fa21bad341484564510ca287703a16e9e46c53338776f4f42"
MINT_BASH = "bc5945feb8bd26203ebfafea5ce1878bb2e32cb8fb50ab7ae395cfb1e1aaaef1"
MINT_LIBC = "511f825ee075610ac9c0f7f91e2c13de2000d0f7b859f6461137e809a0a009d0"


@dataclass(frozen=True)
class Profile:
    """What one reference ISO holds. Checks are (command, output[, status])."""

    name: str
    layers: Path
    hostname: str
    dash: str
    every_boot: tuple
    first_boot: tuple

    def layer_names(self):
        return self.layers.read_text().split()


PROFILES = {
    "55b9f0dabd79863d6bb34b4234a57461fbc21968d70958f5e920bc98ad555080": Profile(
        name="TrixiePup64 Wayland 2606",
        layers=ROOT / "tools/testing/x86_64/layers.txt",
        hostname="puppypc",
        dash=TRIXIE_DASH,
        every_boot=(("readlink /usr/bin/sha256sum", "sha256sum-FULL"),),
        first_boot=(
            ("/usr/bin/gtk_text_info", "Syntax: /usr/bin/gtk_text_info <input_command>", 1),
            ("head -n 4 /etc/DISTRO_SPECS",
             re.compile(r'[^\n]*\nDISTRO_NAME="TrixiePup64Wayland"\n[^\n]*\nDISTRO_VERSION=2606\n')),
        ),
    ),
    "a081ab202cfda17f6924128dbd2de8b63518ac0531bcfe3f1a1b88097c459bd4": Profile(
        name="Linux Mint 22.3 Cinnamon",
        layers=ROOT / "tools/testing/x86_64/mint_layers.txt",
        hostname="localhost.localdomain",
        dash=MINT_DASH,
        # Whole files, so that every XZ block they span is decoded.
        every_boot=(
            ("sha256sum /usr/bin/bash", f"{MINT_BASH}  /usr/bin/bash"),
            ("sha256sum /usr/lib/x86_64-linux-gnu/libc.so.6",
             f"{MINT_LIBC}  /usr/lib/x86_64-linux-gnu/libc.so.6"),
        ),
        first_boot=(
            ("grep PRETTY_NAME /etc/os-release", 'PRETTY_NAME="Linux Mint 22.3"'),
            ("head -n 4 /etc/linuxmint/info",
             'RELEASE=22.3\nCODENAME=zena\nEDITION="Cinnamon"\nDESCRIPTION="Linux Mint 22.3 Zena"'),
        ),
    ),
}


def _default_iso():
    env = os.getenv("RUSNUX_X86_ISO")
    return Path(env) if env else None


def _default_qemu_dir():
    env = os.getenv("QEMU_DIR")
    if env:
        return Path(env)
    exe = os.getenv("QEMU_SYSTEM_X86_64") or shutil.which("qemu-system-x86_64")
    if exe:
        return Path(exe).resolve().parent
    if os.name == "nt":
        prog = os.getenv("ProgramFiles")
        if prog:
            candidate = Path(prog) / "qemu"
            if candidate.is_dir():
                return candidate
    return None


def _default_vmware_dir():
    env = os.getenv("VMWARE_DIR")
    if env:
        return Path(env)
    if os.name == "nt":
        prog = os.getenv("ProgramFiles")
        if prog:
            candidate = Path(prog) / "VMware" / "VMware Workstation"
            if candidate.is_dir():
                return candidate
    return None


def _tool_exe(directory, name):
    suffix = ".exe" if os.name == "nt" else ""
    if directory is not None:
        candidate = Path(directory) / (name + suffix)
        if candidate.is_file():
            return str(candidate)
        plain = Path(directory) / name
        if plain.is_file():
            return str(plain)
    found = shutil.which(name)
    if found:
        return found
    raise FileNotFoundError(
        f"{name} not found. Pass --qemu (or set QEMU_DIR) or add {name} to PATH."
    )


def _find_edk2_firmware(qemu_dir):
    code_candidates = [os.getenv("RUSNUX_OVMF_CODE")]
    vars_candidates = [os.getenv("RUSNUX_OVMF_VARS")]
    if qemu_dir is not None:
        q = Path(qemu_dir)
        code_candidates.extend([
            q / "share" / "edk2-x86_64-code.fd",
            q.parent / "share" / "qemu" / "edk2-x86_64-code.fd",
        ])
        vars_candidates.extend([
            q / "share" / "edk2-i386-vars.fd",
            q.parent / "share" / "qemu" / "edk2-i386-vars.fd",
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
        raise FileNotFoundError(
            "EDK2/OVMF firmware not found. Set RUSNUX_OVMF_CODE/RUSNUX_OVMF_VARS "
            "or install QEMU with EDK2 firmware."
        )
    return code, vars_


def digest(path):
    with path.open("rb") as fp:
        return hashlib.file_digest(fp, "sha256").hexdigest()


def provision(path):
    with path.open("xb") as fp:
        fp.write(b"RUSNUX-SAVE-v1\0\0")
        fp.truncate(32 << 20)


def convert(qemu, src, dst):
    if dst.exists():
        raise FileExistsError(dst)
    sp.run([_tool_exe(qemu, "qemu-img"), "convert", "-f", "raw", "-O", "vmdk", "-o",
            "subformat=monolithicSparse,adapter_type=ide", src, dst], cwd=OUT, check=True)


def create_vm(directory, iso, qemu):
    """Only create new disks. Never operate on an existing VM directory."""
    directory = directory.resolve()
    iso = iso.resolve(strict=True)
    if any(ch in str(iso) + directory.name for ch in '"|\r\n'):
        raise ValueError("Invalid VMX path")
    directory.mkdir(parents=True, exist_ok=False)
    vmx = directory / (directory.name + ".vmx")
    convert(qemu, "fat:ro:esp", directory / "boot.vmdk")
    with tempfile.TemporaryDirectory(dir=OUT) as folder:
        save = Path(folder) / "save.raw"
        provision(save)
        convert(qemu, save, directory / "save.vmdk")
    config = {
        ".encoding": "UTF-8", "config.version": "8", "virtualHW.version": "21",
        "displayName": directory.name, "guestOS": "other-64",
        "firmware": "efi", "uefi.secureBoot.enabled": "FALSE",
        "bios.bootOrder": "hdd,cdrom", "numvcpus": "1", "memsize": "1024",
        "pciBridge0.present": "TRUE", "hpet0.present": "TRUE",
        "floppy0.present": "FALSE", "ethernet0.present": "FALSE",
        "usb.present": "FALSE", "mks.enable3d": "FALSE",
        "sata0.present": "TRUE", "sata0:0.present": "TRUE",
        "sata0:0.fileName": "boot.vmdk",
        "sata0:1.present": "TRUE", "sata0:1.deviceType": "cdrom-image",
        "sata0:1.fileName": str(iso), "sata0:1.startConnected": "TRUE",
        "sata0:2.present": "TRUE", "sata0:2.fileName": "save.vmdk",
        "serial0.present": "TRUE", "serial0.fileType": "file",
        "serial0.fileName": "console.log", "serial0.startConnected": "TRUE",
    }
    for bridge in range(4, 8):
        prefix = f"pciBridge{bridge}."
        config.update({prefix+"present": "TRUE", prefix+"virtualDev": "pcieRootPort",
                       prefix+"functions": "8"})
    with vmx.open("x", encoding="utf-8", newline="\n") as fp:
        for key, value in config.items():
            fp.write(f'{key} = "{value}"\n')
    return vmx


class Guest:
    profile: Profile

    def wait(self, start=0, timeout=30):
        end = time.monotonic() + timeout
        while True:
            text = self.log()[start:].replace(b"\r", b"")
            if any(marker in text for marker in
                   (b"FAULT", b"PANIC", b"FAILED", b"ENOSYS", b"Restarting shell")):
                raise RuntimeError(f"Kernel error\n{text[-1024:]!r}")
            if text.endswith(PROMPT):
                return text[:-len(PROMPT)].decode("ascii", errors="replace")
            if time.monotonic() > end:
                raise TimeoutError(f"No interactive prompt\n{text[-1024:]!r}")
            time.sleep(.02)

    def check(self, command, expected="", status=0):
        # Include the exit status so quiet failing commands never pass.
        line = command + "; echo rc-$?"
        start = len(self.log())
        self.send(line)
        result = self.wait(start)
        output = result.removeprefix(line + "\n").removesuffix(f"rc-{status}\n")
        if result != f"{line}\n{output}rc-{status}\n":
            raise RuntimeError(f"Unexpected status or echo for {command!r}\n{result!r}")
        if isinstance(expected, str):
            valid = (output == (expected + "\n" if expected else ""))
        else:
            valid = expected.fullmatch(output) is not None
        if not valid:
            raise RuntimeError(f"{command!r}: expected {expected!r}, got {output!r}")
        print("  PASS", command, flush=True)

    def verify(self, boot, previous):
        transcript = self.wait()
        profile = self.profile
        layers = profile.layer_names()
        for marker in ("ExitBootServices OK", "ATAPI sectors", f"SquashFS layers {len(layers):016x}",
                       "SquashFS + writable overlay"):
            if marker not in transcript:
                raise RuntimeError(f"Boot is missing {marker!r}")
        generation = int(re.search(r"save generation ([a-f0-9]+)", transcript)[1], 16)
        if (boot == 1 and generation != 0) or (boot > 1 and generation <= previous):
            raise RuntimeError(f"Wrong generation {generation}, previous {previous}")
        print(f"Cold boot {boot} loaded generation {generation}", flush=True)
        self.check("uname -srm", "Rusnux 0.1 x86_64")
        self.check("sha256sum /usr/bin/dash", f"{profile.dash}  /usr/bin/dash")
        for check in profile.every_boot:
            self.check(*check)

        if boot == 1:
            self.check("cat /etc/hostname", profile.hostname)
            self.check("test -s /etc/issue")
            self.check("test ! -e /root/phase5")
            self.check("mkdir /root/phase5")
            self.check("cd /root/phase5 && pwd", "/root/phase5")
            self.check("echo first > state")
            self.check("ln -s state link")
            self.check("echo copy-up >> /etc/hostname")
            self.check("rm /etc/issue")
            self.check("/usr/bin/printf '%09000d' 1 > large")
            self.check("chmod 600 large")
            self.check("touch -d @123456 large")
            self.check("cp /bin/dash shell")
            self.check("cd /")
            self.check("getconf PAGESIZE", "4096")
            self.check("echo pipe-ok | cat", "pipe-ok")
            self.check("echo discarded > /dev/null")
            self.check("head -c 4 /dev/zero | wc -c", "4")
            self.check("cat /proc/self/mountinfo",
                       f"1 0 0:1 / / rw - overlay overlay rw,lowerdir={':'.join(layers)},upperdir=sata0.2\n"
                       "2 1 0:2 / /proc ro - proc proc ro\n"
                       "3 1 0:3 / /dev rw - devtmpfs devtmpfs rw,nosuid,relatime")
            self.check("stat -f -c %t /proc", "9fa0")
            self.check("stat -f -c %t /", "794c7630")
            for check in profile.first_boot:
                self.check(*check)
            self.check("df -h /", re.compile(r"Filesystem[^\n]*\noverlay\s+16M\s+.+ /\n"))
        if boot == 2:
            self.check("cat /root/phase5/link", "first")
            self.check("echo second >> /root/phase5/link")
            self.check("mv /root/phase5/large /root/phase5/block")
            self.check("bash -c 'echo bash-ok'", "bash-ok")
        self.check("cat /etc/hostname", f"{profile.hostname}\ncopy-up")
        self.check("test ! -e /etc/issue && echo whiteout-ok", "whiteout-ok")
        self.check("cat /root/phase5/state", "first" if boot == 1 else "first\nsecond")
        self.check("readlink /root/phase5/link", "state")
        name = "large" if boot == 1 else "block"
        self.check(f"stat -c '%a %Y %s' /root/phase5/{name}", "600 123456 9000")
        self.check(f"wc -c < /root/phase5/{name}", "9000")
        self.check("/root/phase5/shell -c 'echo upper-elf-ok'", "upper-elf-ok")
        if boot == 3:
            self.check("test ! -e /root/phase5/large")
            self.check("ls -1 /root/phase5", "block\nlink\nshell\nstate")
            self.check("cat /root/phase5/link", "first\nsecond")
            self.check("sha256sum /root/phase5/shell", f"{profile.dash}  /root/phase5/shell")
        self.check("sync")
        return generation


class QemuGuest(Guest):
    def __init__(self, qemu, iso, directory, profile):
        self.profile = profile
        self.directory = directory
        self.process = None
        save = directory / "save.raw"
        provision(save)
        fw_code, fw_vars = _find_edk2_firmware(qemu)
        qemu_exe = os.getenv("QEMU_SYSTEM_X86_64") or _tool_exe(qemu, "qemu-system-x86_64")
        self.command = [
            qemu_exe, "-machine", "q35", "-cpu", "max", "-m", "1024",
            "-nic", "none", "-display", "none", "-monitor", "none", "-no-reboot",
            "-drive", f"if=pflash,format=raw,readonly=on,file={fw_code}",
            "-drive", f"if=pflash,format=raw,snapshot=on,file={fw_vars}",
            "-drive", "if=none,id=esp,format=raw,snapshot=on,file=fat:ro:esp",
            "-device", "ide-hd,drive=esp,bus=ide.0,bootindex=1",
            "-drive", f"media=cdrom,if=none,id=cd,readonly=on,format=raw,file={iso}",
            "-device", "ide-cd,drive=cd,bus=ide.1",
            "-drive", f"file={save},if=none,id=upper,format=raw",
            "-device", "ide-hd,drive=upper,bus=ide.2", "-serial", "stdio",
        ]

    def start(self):
        self.output = bytearray()
        self.process = sp.Popen(self.command, cwd=OUT, stdin=sp.PIPE, stdout=sp.PIPE,
                                stderr=sp.STDOUT, bufsize=0)
        self.reader = threading.Thread(target=self.read_output, daemon=True)
        self.reader.start()

    def read_output(self):
        while chunk := self.process.stdout.read(4096):
            self.output.extend(chunk)

    def log(self):
        if self.process.poll() is not None:
            raise RuntimeError(f"QEMU exited: {self.output[-1024:]!r}")
        return bytes(self.output)

    def send(self, line):
        # Windows QEMU with stdio on a pipe accepts LF. Pace the 16550 FIFO.
        for ch in (line + "\n").encode("ascii"):
            self.process.stdin.write(bytes([ch]))
            time.sleep(.014)

    def stop(self, boot):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait(timeout=15)
        self.reader.join(timeout=5)
        self.process.stdin.close()
        self.process.stdout.close()
        (self.directory / f"boot-{boot}.log").write_bytes(self.output)


def media_checks(qemu, iso, directory, profile):
    """Reject foreign media and recover the older bank from a damaged copy."""
    refused = directory / "unmarked"
    refused.mkdir()
    guest = QemuGuest(qemu, iso, refused, profile)
    raw = refused / "save.raw"
    with raw.open("r+b") as fp:
        fp.write(b"UNRELATED-MEDIA!")
    before = digest(raw)
    guest.start()
    try:
        end = time.monotonic() + 30
        while b"FAILED overlay Unmarked" not in guest.log():
            if time.monotonic() >= end or PROMPT in guest.log():
                raise RuntimeError(f"Expected unmarked media rejection, got {guest.log()[-512:]!r}")
            time.sleep(.02)
    finally:
        guest.stop("refused")
    if digest(raw) != before:
        raise RuntimeError("Unmarked disk was modified")
    print("  PASS unmarked disk rejected and unchanged", flush=True)

    recovery = directory / "recovery"
    recovery.mkdir()
    guest = QemuGuest(qemu, iso, recovery, profile)
    copy = recovery / "save.raw"
    shutil.copyfile(directory / "save.raw", copy)
    with copy.open("r+b") as fp:
        banks = []
        for index in range(2):
            fp.seek((1 + index) * 512)
            header = fp.read(512)
            if header[:8] != b"RXLAYER1":
                raise RuntimeError("Missing committed save bank")
            banks.append((int.from_bytes(header[12:20], "little"), index))
        older, newer = sorted(banks)
        # Simulate a torn sector in the newest payload, keeping its header.
        pos = (8 + newer[1] * ((65536 - 8) // 2)) * 512 + 5
        fp.seek(pos)
        byte = fp.read(1)[0]
        fp.seek(pos)
        fp.write(bytes([byte ^ 1]))
    before = digest(copy)
    guest.start()
    try:
        boot = guest.wait()
        if f"save generation {older[0]:016x}" not in boot:
            raise RuntimeError("Did not recover the previous complete bank")
        guest.check("cat /etc/hostname", f"{profile.hostname}\ncopy-up")
        guest.check("test ! -e /etc/issue")
    finally:
        guest.stop("recovery")
    if digest(copy) != before:
        raise RuntimeError("Recovery modified the original evidence")
    print(f"  PASS damaged generation {newer[0]} skipped, recovered {older[0]}", flush=True)


class VMwareGuest(Guest):
    def __init__(self, station, vmx, profile):
        self.profile = profile
        self.vmx = vmx
        self.directory = vmx.parent
        if station is None:
            raise FileNotFoundError(
                "VMware directory not found. Pass --station or set VMWARE_DIR."
            )
        self.vmrun = [_tool_exe(station, "vmrun"), "-T", "ws"]
        self.mks = [_tool_exe(station, "vmcli"), vmx, "MKS"]
        self.console = self.directory / "console.log"

    def start(self):
        if self.console.exists():
            raise FileExistsError(self.console)
        sp.run([*self.vmrun, "start", self.vmx, "gui"], check=True, timeout=90)

    def log(self):
        try:
            return self.console.read_bytes()
        except FileNotFoundError:
            return b""

    def mks_command(self, action, arg):
        # Workstation can reject a new pipe while it releases the previous
        # connection. Never retry a command after the guest echoed any input.
        before = self.log()
        for attempt in range(4):
            result = sp.run([*self.mks, action, arg], capture_output=True, timeout=15)
            if result.returncode == 0:
                return
            error = result.stdout + result.stderr
            if b"Failed to open a local pipe" not in error or attempt == 3:
                raise RuntimeError(f"{action}: {error!r}")
            time.sleep(.5 * (attempt + 1))
            if action == "sendKeySequence" and self.log() != before:
                return

    def send(self, line):
        self.mks_command("sendKeySequence", line + "\n")

    def stop(self, boot):
        try:
            self.mks_command("captureScreenshot", self.directory / f"boot-{boot}.png")
        finally:
            # This VM and both disks were created by this invocation.
            sp.run([*self.vmrun, "stop", self.vmx, "hard"], check=True, timeout=45)
            if self.console.exists():
                self.console.rename(self.directory / f"boot-{boot}.log")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, default=_default_iso(),
                        help="Path to a reference ISO of PROFILES (or set RUSNUX_X86_ISO)")
    parser.add_argument("--qemu", type=Path, default=_default_qemu_dir(),
                        help="QEMU directory (or set QEMU_DIR / add qemu-system-x86_64 to PATH)")
    parser.add_argument("--station", type=Path, default=_default_vmware_dir(),
                        help="VMware Workstation directory (or set VMWARE_DIR)")
    parser.add_argument("--vmware-new", type=Path, metavar="DIR",
                        help="Test with VMware in a new directory, instead of QEMU")
    parser.add_argument("--interactive", action="store_true",
                        help="Create a clean VMware guest, boot it and leave it at the prompt")
    parser.add_argument("--no-build", action="store_true", help="Reuse the disk-root EFI binary")
    opts = parser.parse_args()
    if opts.iso is None:
        parser.error("Specify --iso PATH or set RUSNUX_X86_ISO.")
    iso = opts.iso.resolve(strict=True)
    if opts.interactive and not opts.vmware_new:
        parser.error("--interactive requires --vmware-new")
    if opts.vmware_new and opts.vmware_new.exists():
        parser.error("Use a new VMware directory. Existing disks will not be replaced.")
    iso_digest = digest(iso)
    profile = PROFILES.get(iso_digest)
    if profile is None:
        raise SystemExit(f"Unknown ISO digest {iso_digest}")
    print(f"Profile: {profile.name}", flush=True)
    if not opts.no_build:
        ps = shutil.which("pwsh") or (shutil.which("powershell") if os.name == "nt" else None)
        if ps:
            sp.run([ps, "-NoProfile", "-File",
                    ROOT / "scripts/build-x86_64.ps1", "-DiskRoot", "-Layers", profile.layers],
                   cwd=ROOT, check=True)
        else:
            sp.run(["bash", ROOT / "scripts/build-x86_64.sh", "--disk-root", "--layers",
                    profile.layers], cwd=ROOT, check=True)
    efi = OUT / "esp/EFI/BOOT/BOOTX64.EFI"
    if not efi.is_file():
        raise FileNotFoundError(efi)
    if opts.vmware_new:
        vmx = create_vm(opts.vmware_new, iso, opts.qemu)
        guest = VMwareGuest(opts.station, vmx, profile)
    else:
        directory = Path(tempfile.mkdtemp(prefix="qemu-", dir=OUT))
        guest = QemuGuest(opts.qemu, iso, directory, profile)
    print(f"Evidence: {guest.directory}", flush=True)
    record = guest.directory / "evidence.txt"
    record.write_text(f"ISO {iso_digest}\nEFI {digest(efi)}\n", encoding="ascii")
    if opts.interactive:
        guest.start()
        print(guest.wait())
        print(f"Interactive VM: {guest.vmx}")
        return
    generation = 0
    for boot in (1, 2, 3):
        guest.start()
        try:
            generation = guest.verify(boot, generation)
        except BaseException as failure:
            try:
                guest.stop(boot)
            except Exception as cleanup:
                failure.add_note(f"Guest cleanup failed: {cleanup}")
            raise
        guest.stop(boot)
        with record.open("a", encoding="ascii") as out:
            out.write(f"boot {boot} generation {generation} PASS\n")
    if isinstance(guest, QemuGuest):
        media_checks(opts.qemu, iso, guest.directory, profile)
        with record.open("a", encoding="ascii") as out:
            out.write("unmarked media and damaged checkpoint recovery PASS\n")
    if digest(iso) != iso_digest:
        raise RuntimeError("Original ISO changed")
    with record.open("a", encoding="ascii") as out:
        out.write(f"ISO after three cold boots {iso_digest}\n")
    print("Disk root PASSED, three cold boots, original ISO unchanged")


if __name__ == "__main__":
    main()
