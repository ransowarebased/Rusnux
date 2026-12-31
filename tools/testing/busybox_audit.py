"""Audit every BusyBox applet compiled into the Rusnux initramfs inside QEMU."""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import initramfs  # noqa: E402

QEMU = os.getenv("QEMU_SYSTEM_AARCH64") or shutil.which("qemu-system-aarch64")

ERRNO_NAMES = {
    1: "EPERM", 2: "ENOENT", 3: "ESRCH", 4: "EINTR", 5: "EIO", 6: "ENXIO",
    7: "E2BIG", 8: "ENOEXEC", 9: "EBADF", 10: "ECHILD", 11: "EAGAIN",
    12: "ENOMEM", 13: "EACCES", 14: "EFAULT", 16: "EBUSY", 17: "EEXIST",
    18: "EXDEV", 19: "ENODEV", 20: "ENOTDIR", 21: "EISDIR", 22: "EINVAL",
    23: "ENFILE", 24: "EMFILE", 25: "ENOTTY", 27: "EFBIG", 28: "ENOSPC",
    29: "ESPIPE", 30: "EROFS", 31: "EMLINK", 32: "EPIPE", 34: "ERANGE",
    36: "ENAMETOOLONG", 38: "ENOSYS", 39: "ENOTEMPTY", 40: "ELOOP",
    61: "ENODATA", 71: "EPROTO", 75: "EOVERFLOW", 88: "ENOTSOCK",
    92: "ENOPROTOOPT", 95: "EOPNOTSUPP", 97: "EAFNOSUPPORT",
    98: "EADDRINUSE", 99: "EADDRNOTAVAIL", 100: "ENETDOWN",
    101: "ENETUNREACH", 104: "ECONNRESET", 107: "ENOTCONN",
    110: "ETIMEDOUT", 111: "ECONNREFUSED", 113: "EHOSTUNREACH",
    115: "EINPROGRESS",
}

SVC_RE = re.compile(r"\[ *[\d.]+\] INF svc: pid=\d+ ([A-Za-z0-9_]+)\(([^)]*)\) -> (-?\d+)\n?")
EXC_RE = re.compile(r"\[EXC\]|\[PANIC\]")
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


@dataclass(frozen=True)
class Spec:
    category: str
    cmd: str
    expect_rc: tuple = (0,)
    expect_out: str = ""
    isolation: bool = False


# Setup executed once per QEMU session before running applets.
# Falls back gracefully if /tmp is read-only; individual tests will expose EROFS.
SETUP_CMD = (
    "mkdir -p /tmp/bb/sub /tmp/bb/dir2 /var/log 2>/dev/null; "
    "touch /var/log/wtmp 2>/dev/null; "
    "printf 'beta\\nalpha\\ngamma\\nalpha\\n' > /tmp/bb/a.txt 2>/dev/null; "
    "printf 'alpha\\nbeta\\ndelta\\n' > /tmp/bb/b.txt 2>/dev/null; "
    "printf 'one\\r\\ntwo\\r\\n' > /tmp/bb/crlf.txt 2>/dev/null; "
    "printf 'hello world\\n12345 foo\\n' > /tmp/bb/t.txt 2>/dev/null; "
    "printf 'a:1\\nb:2\\n' > /tmp/bb/kv.txt 2>/dev/null; "
    "cp /etc/passwd /tmp/bb/passwd 2>/dev/null; "
    "cp /etc/group /tmp/bb/group 2>/dev/null; "
    "true"
)


def build_specs():
    s = {}

    def add(name, cat, cmd, rc=(0,), out="", isolation=False):
        s[name] = Spec(cat, cmd, rc, out, isolation)

    # --- pure ---
    add("[", "pure", "/bin/[ 1 -eq 1 ]")
    add("[[", "pure", "/bin/[[ abc = abc ]]")
    add("test", "pure", "/bin/test -d /etc")
    add("true", "pure", "/bin/true")
    add("false", "pure", "/bin/false", rc=(1,))
    add("echo", "pure", "/bin/echo bb-ok", out="bb-ok")
    add("printf", "pure", "/bin/printf 'p=%d\\n' 42", out="p=42")
    add("yes", "pure", "/bin/yes y | /bin/head -n 2", out="y")
    add("seq", "pure", "/bin/seq 1 3", out="3")
    add("basename", "pure", "/bin/basename /etc/passwd", out="passwd")
    add("dirname", "pure", "/bin/dirname /etc/passwd", out="/etc")
    add("arch", "pure", "/bin/arch", out="aarch64")
    add("hostid", "pure", "/bin/hostid")
    add("hostname", "pure", "/bin/hostname")
    add("dnsdomainname", "pure", "/bin/dnsdomainname")
    add("linux32", "pure", "/bin/linux32 /bin/true")
    add("linux64", "pure", "/bin/linux64 /bin/true")
    add("nproc", "pure", "/bin/nproc")
    add("uname", "pure", "/bin/uname -a", out="aarch64")
    add("pwd", "pure", "/bin/pwd", out="/")
    add("printenv", "pure", "/bin/printenv PATH")
    add("env", "pure", "/bin/env FOO=bar /bin/printenv FOO", out="bar")
    add("which", "pure", "/bin/which sh", out="/bin/sh")
    add("bbconfig", "pure", "/bin/bbconfig | /bin/head -n 3")
    add("run-parts", "pure", "/bin/run-parts /tmp/bb/dir2")
    add("pipe_progress", "pure", "echo hi | /bin/pipe_progress", out="hi")

    # --- math ---
    add("bc", "math", "echo '6*7' | /bin/bc", out="42")
    add("dc", "math", "echo '6 7 * p' | /bin/dc", out="42")
    add("expr", "math", "/bin/expr 6 + 7", out="13")
    add("factor", "math", "/bin/factor 12", out="2 2 3")
    add("ipcalc", "math", "/bin/ipcalc -n 192.168.1.10/24", out="192.168.1.0")

    # --- text ---
    add("awk", "text", "/bin/awk -F: '{print $1}' /etc/passwd", out="root")
    add("base64", "text", "printf 'hello' | /bin/base64 | /bin/base64 -d && echo", out="hello")
    add("cat", "text", "/bin/cat /etc/passwd", out="root:")
    add("cksum", "text", "/bin/cksum /etc/passwd")
    add("cmp", "text", "/bin/cmp /etc/passwd /etc/passwd")
    add("comm", "text", "/bin/comm /etc/passwd /etc/passwd", out="root:")
    add("cut", "text", "/bin/cut -d: -f1 /etc/passwd", out="root")
    add("diff", "text", "/bin/diff /etc/passwd /etc/passwd")
    add("dos2unix", "text", "/bin/dos2unix -u /tmp/bb/crlf.txt")
    add("unix2dos", "text", "/bin/unix2dos -d /tmp/bb/a.txt")
    add("egrep", "text", "/bin/egrep 'root|nobody' /etc/passwd", out="root")
    add("fgrep", "text", "/bin/fgrep root /etc/passwd", out="root")
    add("grep", "text", "/bin/grep root /etc/passwd", out="root")
    add("expand", "text", "printf 'a\\tb\\n' | /bin/expand", out="a")
    add("unexpand", "text", "printf 'a       b\\n' | /bin/unexpand")
    add("fold", "text", "/bin/fold -w 8 /etc/passwd")
    add("hd", "text", "/bin/hd -n 16 /etc/passwd")
    add("hexdump", "text", "/bin/hexdump -n 16 /etc/passwd")
    add("head", "text", "/bin/head -n 1 /etc/passwd", out="root:")
    add("tail", "text", "/bin/tail -n 1 /etc/passwd", out="root:")
    add("less", "text", "/bin/less --help", rc=(0, 1), out="Usage")
    add("more", "text", "/bin/more /etc/passwd", out="root:")
    add("md5sum", "text", "printf 'abc' | /bin/md5sum", out="900150983cd24fb0d6963f7d28e17f72")
    add("sha1sum", "text", "printf 'abc' | /bin/sha1sum", out="a9993e364706816aba3e25717850c26c9cd0d89d")
    add("sha256sum", "text", "printf 'abc' | /bin/sha256sum", out="ba7816bf")
    add("sha3sum", "text", "printf 'abc' | /bin/sha3sum")
    add("sha512sum", "text", "printf 'abc' | /bin/sha512sum", out="ddaf35a1")
    add("sum", "text", "/bin/sum /etc/passwd")
    add("nl", "text", "/bin/nl /etc/passwd", out="1")
    add("od", "text", "/bin/od -An -tx1 /etc/hostname")
    add("paste", "text", "/bin/paste /etc/hostname /etc/hostname")
    add("rev", "text", "echo abc | /bin/rev", out="cba")
    add("sed", "text", "echo foo | /bin/sed 's/foo/bar/'", out="bar")
    add("shuf", "text", "/bin/shuf -n 2 /tmp/bb/a.txt")
    add("sort", "text", "/bin/sort /tmp/bb/a.txt | /bin/head -n 1", out="alpha")
    add("strings", "text", "/bin/strings /etc/passwd", out="root")
    add("tac", "text", "/bin/tac /tmp/bb/a.txt | /bin/head -n 1", out="alpha")
    add("tee", "text", "echo teetest | /bin/tee /tmp/bb/tee.out", out="teetest")
    add("tr", "text", "echo abc | /bin/tr a-z A-Z", out="ABC")
    add("uniq", "text", "/bin/sort /tmp/bb/a.txt | /bin/uniq -c", out="2 alpha")
    add("uuencode", "text", "/bin/uuencode /etc/hostname h.txt", out="begin")
    add("uudecode", "text", "/bin/uuencode /etc/hostname h.txt | /bin/uudecode -o /tmp/bb/uud.out")
    add("vi", "text", "/bin/vi --help", rc=(0, 1), out="Usage")
    add("wc", "text", "/bin/wc -l /etc/passwd", out="1")
    add("xxd", "text", "/bin/xxd -l 16 /etc/passwd")

    # --- file ---
    add("ls", "file", "/bin/ls /etc", out="passwd")
    add("stat", "file", "/bin/stat /etc/passwd", out="File:")
    add("du", "file", "/bin/du -s /etc")
    add("find", "file", "/bin/find /etc -name passwd", out="/etc/passwd")
    add("tree", "file", "/bin/tree /etc", out="passwd")
    add("mkdir", "file", "/bin/mkdir -p /tmp/bb/mkd/nested")
    add("rmdir", "file", "/bin/rmdir /tmp/bb/mkd/nested /tmp/bb/mkd")
    add("touch", "file", "/bin/touch /tmp/bb/touched")
    add("cp", "file", "/bin/cp /etc/passwd /tmp/bb/cp.out")
    add("mv", "file", "/bin/mv /tmp/bb/cp.out /tmp/bb/mv.out")
    add("rm", "file", "/bin/rm -f /tmp/bb/mv.out")
    add("dd", "file", "/bin/dd if=/etc/passwd of=/tmp/bb/dd.out bs=16 count=4 2>/dev/null")
    add("truncate", "file", "/bin/truncate -s 64 /tmp/bb/trunc.out")
    add("fallocate", "file", "/bin/fallocate -l 64 /tmp/bb/falloc.out")
    add("mktemp", "file", "/bin/mktemp /tmp/bb/tmp.XXXXXX", out="/tmp/bb/tmp.")
    add("install", "file", "/bin/install -m 644 /etc/passwd /tmp/bb/inst.out")
    add("split", "file", "/bin/split -l 2 /tmp/bb/a.txt /tmp/bb/sp_")
    add("shred", "file", "/bin/touch /tmp/bb/shr.out && /bin/shred -n 1 /tmp/bb/shr.out")
    add("mkfifo", "file", "/bin/mkfifo /tmp/bb/fifo1")
    add("mknod", "file", "/bin/mknod /tmp/bb/fifo2 p")
    add("flock", "file", "/bin/flock /tmp/bb/a.txt /bin/true")
    add("readahead", "file", "/bin/readahead /etc/passwd")
    add("chattr", "file", "/bin/chattr --help", rc=(0, 1), out="Usage")
    add("lsattr", "file", "/bin/lsattr /etc/passwd")
    add("fatattr", "file", "/bin/fatattr --help", rc=(0, 1), out="Usage")
    add("volname", "file", "/bin/volname --help", rc=(0, 1), out="Usage")

    # --- link ---
    add("ln", "link", "/bin/ln -sf /etc/passwd /tmp/bb/sym1")
    add("link", "link", "/bin/link /tmp/bb/a.txt /tmp/bb/hard1")
    add("readlink", "link", "/bin/readlink /bin/sh", out="busybox")
    add("realpath", "link", "/bin/realpath /bin/sh", out="/bin/busybox")
    add("unlink", "link", "/bin/unlink /tmp/bb/sym1")

    # --- archive (self-contained so ordering/re-runs never break inputs) ---
    add("gzip", "archive", "/bin/gzip -c /etc/passwd > /tmp/bb/p.gz")
    add("gunzip", "archive", "/bin/gzip -c /etc/passwd > /tmp/bb/gz.gz && /bin/gunzip -c /tmp/bb/gz.gz", out="root:")
    add("zcat", "archive", "/bin/gzip -c /etc/passwd > /tmp/bb/zc.gz && /bin/zcat /tmp/bb/zc.gz", out="root:")
    add("bzip2", "archive", "/bin/bzip2 -c /etc/passwd > /tmp/bb/p.bz2")
    add("bunzip2", "archive", "/bin/bzip2 -c /etc/passwd > /tmp/bb/bu.bz2 && /bin/bunzip2 -c /tmp/bb/bu.bz2", out="root:")
    add("bzcat", "archive", "/bin/bzip2 -c /etc/passwd > /tmp/bb/bc.bz2 && /bin/bzcat /tmp/bb/bc.bz2", out="root:")
    add("lzma", "archive", "/bin/lzma --help", rc=(0, 1), out="Usage")
    add("unlzma", "archive", "/bin/unlzma --help", rc=(0, 1), out="Usage")
    add("lzcat", "archive", "/bin/lzcat --help", rc=(0, 1), out="Usage")
    add("lzop", "archive", "/bin/lzop -c /etc/passwd > /tmp/bb/p.lzo")
    add("unlzop", "archive", "/bin/lzop -c /etc/passwd > /tmp/bb/ul.lzo && /bin/unlzop -c /tmp/bb/ul.lzo", out="root:")
    add("lzopcat", "archive", "/bin/lzop -c /etc/passwd > /tmp/bb/lc.lzo && /bin/lzopcat /tmp/bb/lc.lzo", out="root:")
    add("xzcat", "archive", "/bin/xzcat --help", rc=(0, 1), out="Usage")
    add("unxz", "archive", "/bin/unxz --help", rc=(0, 1), out="Usage")
    add("tar", "archive", "/bin/tar -cf /tmp/bb/p.tar -C /etc passwd && /bin/tar -tf /tmp/bb/p.tar", out="passwd")
    add("cpio", "archive", "echo /etc/passwd | /bin/cpio -o -H newc > /tmp/bb/p.cpio 2>/dev/null && /bin/cpio -t < /tmp/bb/p.cpio 2>/dev/null", out="passwd")
    add("unzip", "archive", "/bin/unzip --help", rc=(0, 1), out="Usage")

    # --- proc ---
    add("ps", "proc", "/bin/ps", out="PID")
    add("free", "proc", "/bin/free", out="Mem:")
    add("uptime", "proc", "/bin/uptime", out="up")
    add("top", "proc", "/bin/top -b -n 1 | /bin/head -n 5")
    add("pstree", "proc", "/bin/pstree")
    add("pgrep", "proc", "/bin/pgrep sh", out="1")
    add("pidof", "proc", "/bin/pidof sh", out="1")
    add("pwdx", "proc", "/bin/pwdx 1", out="/")
    add("pmap", "proc", "/bin/pmap 1")
    add("lsof", "proc", "/bin/lsof")
    add("fuser", "proc", "/bin/fuser /")
    add("iostat", "proc", "/bin/iostat 1 1")
    add("mpstat", "proc", "/bin/mpstat 1 1")
    add("nmeter", "proc", "/bin/nmeter --help", rc=(0, 1), out="Usage")
    add("nice", "proc", "/bin/nice -n 0 /bin/true")
    add("renice", "proc", "/bin/renice 0 -p $$")
    add("ionice", "proc", "/bin/ionice -c 3 /bin/true")
    add("nohup", "proc", "(cd /tmp && /bin/nohup /bin/true >/dev/null 2>&1)")
    add("setsid", "proc", "/bin/setsid /bin/true")
    add("setpriv", "proc", "/bin/setpriv --help", rc=(0, 1), out="Usage")
    add("time", "proc", "/bin/time /bin/true")
    add("timeout", "proc", "/bin/timeout 2 /bin/true")
    add("watch", "proc", "/bin/watch --help", rc=(0, 1), out="Usage")
    add("xargs", "proc", "echo a b | /bin/xargs /bin/echo", out="a b")
    add("kill", "proc", "/bin/kill -0 1")
    add("killall", "proc", "/bin/killall -0 sh")
    add("killall5", "proc", "/bin/killall5 -0", rc=(0, 2))
    add("pkill", "proc", "/bin/pkill -0 sh")

    # --- perm ---
    add("id", "perm", "/bin/id", out="uid=0")
    add("whoami", "perm", "/bin/whoami", out="root")
    add("groups", "perm", "/bin/groups", out="root")
    add("who", "perm", "/bin/who")
    add("chmod", "perm", "/bin/chmod 600 /tmp/bb/a.txt")
    add("chown", "perm", "/bin/chown 0:0 /tmp/bb/a.txt")
    add("chgrp", "perm", "/bin/chgrp 0 /tmp/bb/a.txt")
    add("chroot", "perm", "/bin/chroot / /bin/true")
    add("add-shell", "perm", "/bin/add-shell --help", rc=(0, 1), out="Usage")
    add("remove-shell", "perm", "/bin/remove-shell --help", rc=(0, 1), out="Usage")
    add("addgroup", "perm", "/bin/addgroup --help", rc=(0, 1), out="Usage")
    add("adduser", "perm", "/bin/adduser --help", rc=(0, 1), out="Usage")
    add("delgroup", "perm", "/bin/delgroup --help", rc=(0, 1), out="Usage")
    add("deluser", "perm", "/bin/deluser --help", rc=(0, 1), out="Usage")
    add("chpasswd", "perm", "/bin/chpasswd --help", rc=(0, 1), out="Usage")
    add("cryptpw", "perm", "echo secret | /bin/cryptpw -m sha256")
    add("mkpasswd", "perm", "echo secret | /bin/mkpasswd -m sha256")
    add("passwd", "perm", "/bin/passwd --help", rc=(0, 1), out="Usage")
    add("login", "perm", "/bin/login --help", rc=(0, 1), out="Usage")
    add("nologin", "perm", "/bin/nologin", rc=(1,))
    add("su", "perm", "/bin/su --help", rc=(0, 1), out="Usage")
    add("vlock", "perm", "/bin/vlock --help", rc=(0, 1), out="Usage")

    # --- time ---
    add("date", "time", "/bin/date")
    add("cal", "time", "/bin/cal 2026", out="2026")
    add("sleep", "time", "/bin/sleep 0")
    add("usleep", "time", "/bin/usleep 1000")
    add("hwclock", "time", "/bin/hwclock --help", rc=(0, 1), out="Usage")
    add("adjtimex", "time", "/bin/adjtimex")
    add("rdate", "time", "/bin/rdate --help", rc=(0, 1), out="Usage")

    # --- shell ---
    add("sh", "shell", "/bin/sh -c 'echo sh-ok'", out="sh-ok")
    add("ash", "shell", "/bin/ash -c 'echo ash-ok'", out="ash-ok")
    add("getopt", "shell", "/bin/getopt -o ab -- -a -b", out="-a -b")

    # --- ipc ---
    add("ipcs", "ipc", "/bin/ipcs")
    add("ipcrm", "ipc", "/bin/ipcrm --help", rc=(0, 1), out="Usage")

    # --- net ---
    add("ip", "net", "/bin/ip addr show")
    add("ipaddr", "net", "/bin/ipaddr show")
    add("iplink", "net", "/bin/iplink show")
    add("ipneigh", "net", "/bin/ipneigh show")
    add("iproute", "net", "/bin/iproute show")
    add("iprule", "net", "/bin/iprule show")
    add("iptunnel", "net", "/bin/iptunnel show")
    add("ifconfig", "net", "/bin/ifconfig")
    add("route", "net", "/bin/route -n")
    add("netstat", "net", "/bin/netstat -tuln")
    add("arp", "net", "/bin/arp -n")
    add("arping", "net", "/bin/arping --help", rc=(0, 1), out="Usage")
    add("brctl", "net", "/bin/brctl show")
    add("ether-wake", "net", "/bin/ether-wake --help", rc=(0, 1), out="Usage")
    add("ifdown", "net", "/bin/ifdown --help", rc=(0, 1), out="Usage")
    add("ifup", "net", "/bin/ifup --help", rc=(0, 1), out="Usage")
    add("ifenslave", "net", "/bin/ifenslave --help", rc=(0, 1), out="Usage")
    add("nameif", "net", "/bin/nameif --help", rc=(0, 1), out="Usage")
    add("nc", "net", "/bin/nc --help", rc=(0, 1), out="Usage")
    add("nslookup", "net", "/bin/nslookup --help", rc=(0, 1), out="Usage")
    add("ntpd", "net", "/bin/ntpd --help", rc=(0, 1), out="Usage")
    add("ping", "net", "/bin/ping -c 1 -W 1 127.0.0.1")
    add("ping6", "net", "/bin/ping6 -c 1 -W 1 ::1")
    add("pscan", "net", "/bin/pscan --help", rc=(0, 1), out="Usage")
    add("sendmail", "net", "/bin/sendmail --help", rc=(0, 1), out="Usage")
    add("slattach", "net", "/bin/slattach --help", rc=(0, 1), out="Usage")
    add("ssl_client", "net", "/bin/ssl_client --help", rc=(0, 1), out="Usage")
    add("traceroute", "net", "/bin/traceroute --help", rc=(0, 1), out="Usage")
    add("traceroute6", "net", "/bin/traceroute6 --help", rc=(0, 1), out="Usage")
    add("tunctl", "net", "/bin/tunctl --help", rc=(0, 1), out="Usage")
    add("udhcpc", "net", "/bin/udhcpc --help", rc=(0, 1), out="Usage")
    add("udhcpc6", "net", "/bin/udhcpc6 --help", rc=(0, 1), out="Usage")
    add("vconfig", "net", "/bin/vconfig --help", rc=(0, 1), out="Usage")
    add("wget", "net", "/bin/wget --help", rc=(0, 1), out="Usage")
    add("whois", "net", "/bin/whois --help", rc=(0, 1), out="Usage")
    add("zcip", "net", "/bin/zcip --help", rc=(0, 1), out="Usage")

    # --- tty ---
    add("tty", "tty", "/bin/tty")
    add("ttysize", "tty", "/bin/ttysize")
    add("stty", "tty", "/bin/stty -a")
    add("clear", "tty", "/bin/clear")
    add("reset", "tty", "/bin/reset")
    add("resize", "tty", "/bin/resize --help", rc=(0, 1), out="Usage")
    add("mesg", "tty", "/bin/mesg")
    for name in ("chvt", "deallocvt", "dumpkmap", "fbset", "fbsplash",
                 "kbd_mode", "loadfont", "loadkmap", "microcom", "openvt",
                 "setconsole", "setfont", "setkeycodes", "setlogcons",
                 "setserial", "showkey"):
        add(name, "tty", f"/bin/{name} --help", rc=(0, 1), out="Usage")

    # --- system ---
    add("df", "system", "/bin/df")
    add("dmesg", "system", "/bin/dmesg | /bin/head -n 5")
    add("sync", "system", "/bin/sync")
    add("fsync", "system", "/bin/fsync /etc/passwd")
    add("mountpoint", "system", "/bin/mountpoint /proc")
    add("sysctl", "system", "/bin/sysctl -a | /bin/head -n 5")
    add("lsmod", "system", "/bin/lsmod")
    add("logger", "system", "/bin/logger bb-audit-msg")
    add("last", "system", "/bin/last")
    add("mount", "system", "/bin/mount")
    for name in ("acpid", "beep", "blkdiscard", "blkid", "blockdev", "crond",
                 "crontab", "depmod", "eject", "fdflush", "fdisk", "findfs",
                 "fsck", "fstrim", "inotifyd", "insmod", "klogd", "logread",
                 "losetup", "lsusb", "makemime", "mdev", "mkdosfs",
                 "mkfs.vfat", "mkswap", "modinfo", "modprobe", "nanddump",
                 "nandwrite", "nbd-client", "nsenter", "partprobe",
                 "pivot_root", "raidautorun", "rdev", "reformime", "rfkill",
                 "rmmod", "swapoff", "swapon", "switch_root", "syslogd",
                 "umount", "unshare", "watchdog"):
        add(name, "system", f"/bin/{name} --help", rc=(0, 1), out="Usage")
    add("lsusb", "system", "/bin/lsusb --help", rc=(0, 1))

    # --- dangerous (never execute destructively; verify --help) ---
    for name in ("halt", "init", "poweroff", "reboot", "getty"):
        add(name, "dangerous", f"/bin/{name} --help", rc=(0, 1), out="Usage", isolation=False)

    return s


def run_qemu_batch(applets, specs, args):
    """Run a list of applets in one fresh QEMU boot. Returns (results_dict, aborted)."""
    results = {}
    serial = bytearray()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(8)
        port = listener.getsockname()[1]
        cmd = [QEMU, "-M", f"virt,gic-version={args.gic}", "-cpu", "cortex-a53",
               "-m", "512M", "-display", "none", "-monitor", "none", "-no-reboot", "-nic", "none",
               "-kernel", "out/rusnux.Image", "-initrd", "out/initramfs.cpio",
               "-serial", f"tcp:127.0.0.1:{port}"]
        if args.trace:
            cmd.extend(["-append", "rusnux.trace=1"])
        proc = subprocess.Popen(cmd, cwd=ROOT, stdin=subprocess.DEVNULL,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        aborted = False
        try:
            conn, _ = listener.accept()
            listener.close()
            with conn:
                conn.settimeout(0.3)
                ready = False
                deadline = time.monotonic() + args.timeout
                boot_deadline = time.monotonic() + 12
                while True:
                    now = time.monotonic()
                    if (not ready and now > boot_deadline) or (ready and now > deadline):
                        aborted = True
                        break
                    try:
                        data = conn.recv(16384)
                    except socket.timeout:
                        if proc.poll() is not None:
                            break
                        continue
                    except ConnectionResetError:
                        break
                    if not data:
                        break
                    serial.extend(data)
                    if len(serial) > 16 * 1024 * 1024:
                        aborted = True
                        break
                    if not ready and b"rusnux# " in serial:
                        ready = True
                        deadline = time.monotonic() + args.timeout
                        script = [SETUP_CMD]
                        for name in applets:
                            # printf format string avoids false marker hits in serial echo.
                            script.append(f"printf '\\n__BB%s__%s__\\n' S '{name}'")
                            script.append(specs[name].cmd)
                            script.append(f"printf '\\n__BB%s__%s__%d__\\n' E '{name}' $?")
                        script.append("printf '\\n__BB%s__\\n' DONE")
                        script.append("exit 0")
                        payload = ("\n".join(script) + "\n").encode()
                        conn.sendall(payload)
                    elif ready and b"\n__BBDONE__\n" in serial.replace(b"\r", b""):
                        break
            if proc.poll() is None:
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    aborted = True
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

    text = ANSI_RE.sub("", serial.decode(errors="replace").replace("\r", ""))
    # Parse per-applet segments between __BBS__<name>__ and __BBE__<name>__<rc>__
    for name in applets:
        start_tok = f"__BBS__{name}__"
        m_start = re.search(rf"^{re.escape(start_tok)}$", text, re.MULTILINE)
        if not m_start:
            continue
        after = text[m_start.end():]
        m_end = re.search(rf"^__BBE__{re.escape(name)}__(-?\d+)__$", after, re.MULTILINE)
        if not m_end:
            # Applet started but never finished inside this boot.
            seg = after
            has_exc = bool(EXC_RE.search(seg))
            svcs = [(m.group(1), m.group(2), int(m.group(3))) for m in SVC_RE.finditer(seg)]
            results[name] = {
                "name": name,
                "category": specs[name].category,
                "cmd": specs[name].cmd,
                "status": "EXC" if has_exc else "HANG",
                "rc": None,
                "out": SVC_RE.sub("", seg).strip()[:200],
                "svcs": svcs,
                "exc": has_exc,
            }
            break
        seg = after[:m_end.start()]
        rc = int(m_end.group(1))
        has_exc = bool(EXC_RE.search(seg))
        svcs = [(m.group(1), m.group(2), int(m.group(3))) for m in SVC_RE.finditer(seg)]
        clean = SVC_RE.sub("", seg)
        # Drop trailing echoed printf line if present.
        clean_lines = [ln for ln in clean.splitlines()
                       if not ln.startswith("rusnux# ") and "__BB%s__" not in ln]
        clean_out = "\n".join(clean_lines).strip()
        spec = specs[name]
        enosys = [sc for sc, _, rv in svcs if rv == -38]
        if has_exc:
            status = "EXC"
        elif rc in spec.expect_rc and (not spec.expect_out or spec.expect_out in clean_out):
            status = "PASS"
        elif enosys:
            status = "ENOSYS"
        else:
            status = "FAIL"
        results[name] = {
            "name": name,
            "category": spec.category,
            "cmd": spec.cmd,
            "status": status,
            "rc": rc,
            "out": clean_out[:240],
            "svcs": svcs,
            "exc": has_exc,
        }
    return results, aborted


def audit_batch(applets, specs, args):
    results, aborted = run_qemu_batch(applets, specs, args)
    missing = [a for a in applets if a not in results]
    bad = [a for a, r in results.items() if r["status"] in ("HANG", "EXC")]
    if len(results) == 0 and aborted and len(applets) > 1:
        # Fail fast if the whole batch got zero completed applets (broken shell/boot).
        for name in applets:
            results[name] = {
                "name": name,
                "category": specs[name].category,
                "cmd": specs[name].cmd,
                "status": "HANG",
                "rc": None,
                "out": "batch-aborted-0-completed",
                "svcs": [],
                "exc": False,
            }
        return results
    if (aborted or missing or bad) and len(applets) > 1:
        # Re-run only the culprit / unfinished applets individually with a tight timeout.
        to_rerun = list(dict.fromkeys(bad + missing))
        iso_args = argparse.Namespace(**vars(args))
        iso_args.timeout = min(args.timeout, 4)
        for name in to_rerun:
            r, _ = run_qemu_batch([name], specs, iso_args)
            if name in r:
                results[name] = r[name]
            else:
                results[name] = {
                    "name": name,
                    "category": specs[name].category,
                    "cmd": specs[name].cmd,
                    "status": "HANG",
                    "rc": None,
                    "out": "",
                    "svcs": [],
                    "exc": False,
                }
    else:
        for name in missing:
            results[name] = {
                "name": name,
                "category": specs[name].category,
                "cmd": specs[name].cmd,
                "status": "HANG",
                "rc": None,
                "out": "",
                "svcs": [],
                "exc": False,
            }
    return results


def summarize(all_results, applets, trace_enabled):
    counts = Counter(r["status"] for r in all_results.values())
    cat_stats = defaultdict(Counter)
    enosys_by_sc = defaultdict(set)
    errno_counts = Counter()
    errno_syscalls = defaultdict(Counter)

    for r in all_results.values():
        cat_stats[r["category"]][r["status"]] += 1
        seen_neg = set()
        for sc, _, rv in r["svcs"]:
            if rv < 0:
                err = -rv
                if err == 38:
                    enosys_by_sc[sc].add(r["name"])
                key = (err, ERRNO_NAMES.get(err, f"E{err}"))
                errno_counts[key] += 1
                errno_syscalls[key][sc] += 1
                seen_neg.add((sc, rv))

    print("\n=== BUSYBOX AUDIT SUMMARY ===")
    total = len(applets)
    print(f"Total: {total} | PASS: {counts['PASS']} | FAIL: {counts['FAIL']} | "
          f"ENOSYS: {counts['ENOSYS']} | HANG: {counts['HANG']} | EXC: {counts['EXC']}")

    print("\n--- By Category ---")
    for cat in sorted(cat_stats):
        c = cat_stats[cat]
        tot = sum(c.values())
        print(f"  {cat:<10} total={tot:>3}  PASS={c['PASS']:>3}  FAIL={c['FAIL']:>3}  "
              f"ENOSYS={c['ENOSYS']:>3}  HANG={c['HANG']:>2}  EXC={c['EXC']:>2}")

    if trace_enabled:
        print("\n--- Missing Syscalls (ENOSYS / -38) ---")
        if not enosys_by_sc:
            print("  (none observed)")
        else:
            for sc, apps in sorted(enosys_by_sc.items(), key=lambda kv: (-len(kv[1]), kv[0])):
                sample = ", ".join(sorted(apps)[:10])
                more = f" (+{len(apps) - 10} more)" if len(apps) > 10 else ""
                print(f"  {sc:<22} {len(apps):>3} applets: {sample}{more}")

        print("\n--- Negative Errno Histogram (top 15) ---")
        for (err, ename), cnt in errno_counts.most_common(15):
            top_sc = ", ".join(f"{sc}:{n}" for sc, n in errno_syscalls[(err, ename)].most_common(5))
            print(f"  -{err:<3} {ename:<14} {cnt:>5}x  [{top_sc}]")

    for st in ("EXC", "HANG", "ENOSYS", "FAIL"):
        items = sorted((r for r in all_results.values() if r["status"] == st),
                       key=lambda r: (r["category"], r["name"]))
        if not items:
            continue
        print(f"\n--- {st} Applets ({len(items)}) ---")
        for r in items:
            enos = sorted({sc for sc, _, rv in r["svcs"] if rv == -38})
            errs = sorted({f"{sc}={rv}" for sc, _, rv in r["svcs"] if rv < 0 and rv != -38})
            extra = []
            if enos:
                extra.append("ENOSYS:" + ",".join(enos[:5]))
            elif errs:
                extra.append("err:" + ",".join(errs[:4]))
            snippet = r["out"].replace("\n", " | ")[:70]
            if snippet:
                extra.append(f"out={snippet!r}")
            print(f"  [{r['category']:<9}] {r['name']:<16} rc={str(r['rc']):<4} " + "  ".join(extra))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gic", choices=("2", "3"), default="2")
    parser.add_argument("--trace", action="store_true", help="Enable rusnux.trace=1 for all batches")
    parser.add_argument("--trace-failures", action="store_true", help="Re-run failing/hanging applets with rusnux.trace=1")
    parser.add_argument("--jobs", type=int, default=4, help="Parallel QEMU batch workers")
    parser.add_argument("--batch-size", type=int, default=20)
    parser.add_argument("--timeout", type=float, default=12.0)
    parser.add_argument("--category", default="", help="Comma-separated category filter")
    parser.add_argument("--only", default="", help="Comma-separated applet filter")
    parser.add_argument("--json", default="out/busybox-audit.json")
    args = parser.parse_args()
    if not QEMU:
        raise SystemExit(
            "qemu-system-aarch64 not found. Set QEMU_SYSTEM_AARCH64 or add QEMU to PATH."
        )

    applets = initramfs.applet_list()
    specs = build_specs()
    uncovered = [a for a in applets if a not in specs]
    if uncovered:
        raise SystemExit(f"Uncovered applets ({len(uncovered)}): {', '.join(uncovered)}")

    if args.only:
        wanted = {x.strip() for x in args.only.split(",") if x.strip()}
        applets = [a for a in applets if a in wanted]
    if args.category:
        cats = {x.strip() for x in args.category.split(",") if x.strip()}
        applets = [a for a in applets if specs[a].category in cats]

    # Run in category-grouped chunks in parallel for fast, deterministic audits.
    by_cat = defaultdict(list)
    for a in applets:
        by_cat[specs[a].category].append(a)

    batches = []
    for cat in sorted(by_cat):
        group = by_cat[cat]
        for i in range(0, len(group), args.batch_size):
            batches.append((cat, i, len(group), group[i:i + args.batch_size]))

    all_results = {}
    t0 = time.monotonic()
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futs = {pool.submit(audit_batch, batch, specs, args): (cat, i, tot, batch)
                for cat, i, tot, batch in batches}
        for fut in as_completed(futs):
            cat, i, tot, batch = futs[fut]
            res = fut.result()
            all_results.update(res)
            c = Counter(res[a]["status"] for a in batch)
            print(f"[{cat:<9}] {i + 1:>3}-{i + len(batch):<3}/{tot:<3} "
                  f"P={c['PASS']} F={c['FAIL']} E={c['ENOSYS']} H={c['HANG']} X={c['EXC']}",
                  flush=True)

    trace_shown = args.trace
    if args.trace_failures and not args.trace:
        failing = sorted(a for a, r in all_results.items() if r["status"] != "PASS")
        if failing:
            print(f"\nTracing {len(failing)} non-passing applets...", flush=True)
            targs = argparse.Namespace(**vars(args))
            targs.trace = True
            targs.timeout = min(args.timeout, 8.0)
            tbatches = [failing[i:i + 10] for i in range(0, len(failing), 10)]
            with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
                for res in pool.map(lambda b: audit_batch(b, specs, targs), tbatches):
                    all_results.update(res)
            trace_shown = True

    elapsed = time.monotonic() - t0
    print(f"\nCompleted in {elapsed:.1f}s (gic={args.gic}, trace={trace_shown}, jobs={args.jobs})")
    summarize(all_results, applets, trace_shown)

    if args.json:
        out_path = ROOT / args.json
        out_path.parent.mkdir(exist_ok=True)
        serializable = {
            "elapsed_s": round(elapsed, 2),
            "gic": args.gic,
            "trace": args.trace,
            "total": len(applets),
            "counts": dict(Counter(r["status"] for r in all_results.values())),
            "results": {
                k: {kk: vv for kk, vv in v.items() if kk != "svcs"} | {
                    "enosys": sorted({sc for sc, _, rv in v["svcs"] if rv == -38}),
                    "errors": sorted({f"{sc}:{rv}" for sc, _, rv in v["svcs"] if rv < 0}),
                }
                for k, v in sorted(all_results.items())
            },
        }
        out_path.write_text(json.dumps(serializable, indent=2), encoding="utf-8")
        print(f"\nSaved JSON report: {out_path}")


if __name__ == "__main__":
    main()
