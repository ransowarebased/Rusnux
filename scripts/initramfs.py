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

# Exact output of `/bin/busybox --list` for busybox-static-1.37.0-r24 (305 applets).
APPLETS = (
    "[ [[ acpid add-shell addgroup adduser adjtimex arch arp arping ash awk "
    "base64 basename bbconfig bc beep blkdiscard blkid blockdev brctl bunzip2 "
    "bzcat bzip2 cal cat chattr chgrp chmod chown chpasswd chroot chvt cksum "
    "clear cmp comm cp cpio crond crontab cryptpw cut date dc dd deallocvt "
    "delgroup deluser depmod df diff dirname dmesg dnsdomainname dos2unix du "
    "dumpkmap echo egrep eject env ether-wake expand expr factor fallocate "
    "false fatattr fbset fbsplash fdflush fdisk fgrep find findfs flock fold "
    "free fsck fstrim fsync fuser getopt getty grep groups gunzip gzip halt hd "
    "head hexdump hostid hostname hwclock id ifconfig ifdown ifenslave ifup "
    "init inotifyd insmod install ionice iostat ip ipaddr ipcalc ipcrm ipcs "
    "iplink ipneigh iproute iprule iptunnel kbd_mode kill killall killall5 "
    "klogd last less link linux32 linux64 ln loadfont loadkmap logger login "
    "logread losetup ls lsattr lsmod lsof lsusb lzcat lzma lzop lzopcat "
    "makemime md5sum mdev mesg microcom mkdir mkdosfs mkfifo mkfs.vfat mknod "
    "mkpasswd mkswap mktemp modinfo modprobe more mount mountpoint mpstat mv "
    "nameif nanddump nandwrite nbd-client nc netstat nice nl nmeter nohup "
    "nologin nproc nsenter nslookup ntpd od openvt partprobe passwd paste "
    "pgrep pidof ping ping6 pipe_progress pivot_root pkill pmap poweroff "
    "printenv printf ps pscan pstree pwd pwdx raidautorun rdate rdev readahead "
    "readlink realpath reboot reformime remove-shell renice reset resize rev "
    "rfkill rm rmdir rmmod route run-parts sed sendmail seq setconsole setfont "
    "setkeycodes setlogcons setpriv setserial setsid sh sha1sum sha256sum "
    "sha3sum sha512sum showkey shred shuf slattach sleep sort split ssl_client "
    "stat strings stty su sum swapoff swapon switch_root sync sysctl syslogd "
    "tac tail tar tee test time timeout top touch tr traceroute traceroute6 "
    "tree true truncate tty ttysize tunctl udhcpc udhcpc6 umount uname "
    "unexpand uniq unix2dos unlink unlzma unlzop unshare unxz unzip uptime "
    "usleep uudecode uuencode vconfig vi vlock volname watch watchdog wc wget "
    "which who whoami whois xargs xxd xzcat yes zcat zcip"
).split()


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


def applet_list():
    extracted = ROOT / "out" / "busybox-applets.txt"
    if extracted.exists():
        names = [line.strip() for line in extracted.read_text(encoding="utf-8").splitlines()
                 if line.strip() and not line.startswith("#")]
        if names:
            return names
    return APPLETS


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

    for name in (".", "bin", "proc", "dev", "sys", "etc", "tmp", "var", "run"):
        add(name, 0o40755)
    add("bin/busybox", 0o100755, binary)
    add(
        "init",
        0o100755,
        b"#!/bin/sh\n"
        b"export PATH=/bin:/sbin\n"
        b"export HOME=/\n"
        b"export TERM=dumb\n"
        b"export PS1='rusnux# '\n"
        b"exec /bin/sh -i\n",
    )
    for app in applet_list():
        add("bin/" + app, 0o120777, b"busybox")
    add("etc/passwd", 0o100644, b"root:x:0:0:root:/:/bin/sh\n")
    add("etc/group", 0o100644, b"root:x:0:\n")
    add("etc/hostname", 0o100644, b"rusnux\n")
    add("etc/hosts", 0o100644,
        b"127.0.0.1 localhost rusnux\n::1 localhost ip6-localhost ip6-loopback\n")
    add("etc/shells", 0o100644, b"/bin/sh\n/bin/ash\n")
    add("TRAILER!!!", 0)
    return buf


if __name__ == "__main__":
    out = ROOT / "out" / "initramfs.cpio"
    out.parent.mkdir(exist_ok=True)
    out.write_bytes(pack(busybox()))
    print(f"{out} ({out.stat().st_size} bytes, {len(applet_list())} applets)")
