"""Build an uncompressed newc root for the Rusnux ARM64 serial shell."""
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
APK = "busybox-static-1.37.0-r24.apk"
URL = "https://dl-cdn.alpinelinux.org/alpine/v3.22/main/aarch64/" + APK
SHA256 = "109b73f1c6cddcc7b4f16daf95fa2c2b907c80fe19287978a30f84c5efdc336c"


def busybox():
    cache = ROOT / "target" / APK
    cache.parent.mkdir(exist_ok=True)
    if not cache.exists():
        subprocess.run(["curl.exe" if os.name == "nt" else "curl",
                        "-fsSL", "--retry", "3", URL, "-o", str(cache)], check=True)
    data = cache.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError(f"Alpine APK checksum mismatch: {cache}")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz", ignore_zeros=True) as archive:
        return archive.extractfile("bin/busybox.static").read()


def pack(binary):
    buf = bytearray()

    def add(name, mode, data=b""):
        raw = name.encode() + b"\0"
        fields = (len(buf) + 1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(raw), 0)
        buf.extend(("070701" + "".join(f"{x:08x}" for x in fields)).encode())
        buf.extend(raw)
        buf.extend(bytes(-len(buf) % 4))
        buf.extend(data)
        buf.extend(bytes(-len(buf) % 4))

    for name in (".", "bin", "proc", "dev", "sys", "etc", "tmp"):
        add(name, 0o40755)
    add("bin/busybox", 0o100755, binary)
    for app in "sh ash ls cat echo ps uname pwd id true false wc head grep env sleep printf tr sort cut date whoami".split():
        add("bin/" + app, 0o120777, b"busybox")
    add("etc/passwd", 0o100644, b"root:x:0:0:root:/:/bin/sh\n")
    add("etc/group", 0o100644, b"root:x:0:\n")
    add("TRAILER!!!", 0)
    return buf


if __name__ == "__main__":
    out = ROOT / "out" / "initramfs.cpio"
    out.parent.mkdir(exist_ok=True)
    out.write_bytes(pack(busybox()))
    print(f"{out} ({out.stat().st_size} bytes)")
