//! `devtmpfs`, `sysfs`, hotplug, uevent and `mount(2)` self-tests.

use alloc::string::String;
use alloc::vec::Vec;

use rusnux_linux_compat::dispatch::dispatch_syscall;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::syscall_nr::{
    SYS_BIND, SYS_CLOSE, SYS_MKDIRAT, SYS_MOUNT, SYS_OPENAT, SYS_RECVFROM, SYS_SOCKET,
    SYS_UMOUNT2, SYS_UNLINKAT, SYS_WRITE,
};

use super::kernel::SelfTestResult;
use rusnux_kernel_core::device::{device_add, device_del, Device};
use rusnux_kernel_core::runtime::{init_vfs_mounts, KernelSyscallRuntime, AT_FDCWD};
use rusnux_kernel_core::vfs::char_dev::mkdev;
use rusnux_kernel_core::vfs::{NodeKind, Vfs, VfsError};

fn text(vfs: &Vfs, path: &str) -> Option<String> {
    let mut buf = [0u8; 512];
    let n = vfs.read(path, 0, &mut buf).ok()?;
    core::str::from_utf8(&buf[..n]).ok().map(String::from)
}

fn listed(vfs: &Vfs, dir: &str, name: &str) -> bool {
    vfs.readdir(dir)
        .is_ok_and(|entries| entries.iter().any(|e| e.name == name))
}

macro_rules! check {
    ($name:literal, $cond:expr, $detail:literal) => {
        if !$cond {
            return SelfTestResult::fail($name, $detail);
        }
    };
}

pub(super) fn test_devtmpfs() -> SelfTestResult {
    let vfs = init_vfs_mounts();
    let mut buf = [0xAAu8; 8];

    // A node is served by its number, whatever its name.
    check!(
        "devtmpfs",
        vfs.mknod("/dev/selftest-zero", NodeKind::CharDevice, 0o600, mkdev(1, 5))
            .is_ok()
            && vfs.read("/dev/selftest-zero", 0, &mut buf) == Ok(8)
            && buf == [0; 8],
        "mknod c 1:5 did not read zeros"
    );
    check!(
        "devtmpfs",
        vfs.mknod("/dev/selftest-none", NodeKind::CharDevice, 0o600, mkdev(99, 99))
            .is_ok()
            && vfs.read("/dev/selftest-none", 0, &mut buf) == Err(VfsError::NoDevice),
        "driverless node was not ENXIO"
    );
    check!(
        "devtmpfs",
        vfs.unlink("/dev/selftest-zero").is_ok() && vfs.unlink("/dev/selftest-none").is_ok(),
        "unlink failed"
    );
    check!(
        "devtmpfs",
        vfs.mkdir("/dev/selftest-dir", 0o755).is_ok()
            && vfs.chmod("/dev/null", 0o600).is_ok()
            && vfs.stat("/dev/null").map(|s| s.mode) == Ok(0o600)
            && vfs.chmod("/dev/null", 0o666).is_ok()
            && vfs.rmdir("/dev/selftest-dir").is_ok(),
        "/dev is not writable"
    );

    // Hotplug creates the node and every sysfs entry, removal undoes them.
    let device =
        Device::virtual_device("selftest", "dev0").with_node("selftest/dev0", 241, 7, 0o640);
    let Ok(path) = device_add(device.clone()) else {
        return SelfTestResult::fail("devtmpfs", "device_add failed");
    };
    check!(
        "devtmpfs",
        device_add(device) == Err(VfsError::AlreadyExists),
        "duplicate device accepted"
    );
    check!(
        "devtmpfs",
        vfs.stat("/dev/selftest/dev0")
            .is_ok_and(|s| s.rdev == mkdev(241, 7) && s.mode == 0o640)
            && text(&vfs, "/sys/class/selftest/dev0/dev").as_deref() == Some("241:7\n")
            && listed(&vfs, "/sys/dev/char", "241:7"),
        "hotplugged device not published"
    );
    check!(
        "devtmpfs",
        device_del(&path).is_ok()
            && vfs.stat("/dev/selftest") == Err(VfsError::NotFound)
            && vfs.lstat("/sys/class/selftest/dev0") == Err(VfsError::NotFound)
            && !listed(&vfs, "/sys/dev/char", "241:7")
            && !listed(&vfs, "/sys/devices/virtual/selftest", "dev0"),
        "removed device left entries behind"
    );
    SelfTestResult::pass("devtmpfs", "rdev dispatch/userspace writes/hotplug ok")
}

pub(super) fn test_sysfs() -> SelfTestResult {
    let vfs = init_vfs_mounts();
    check!(
        "sysfs",
        vfs.lstat("/sys/class/mem/null").map(|s| s.kind) == Ok(NodeKind::Symlink)
            && vfs.readlink("/sys/class/mem/null").as_deref()
                == Ok("../../devices/virtual/mem/null")
            && vfs.stat("/sys/class/mem/null").map(|s| s.kind) == Ok(NodeKind::Directory),
        "class link broken"
    );
    check!(
        "sysfs",
        text(&vfs, "/sys/class/mem/null/dev").as_deref() == Some("1:3\n")
            && text(&vfs, "/sys/dev/char/1:3/uevent")
                .is_some_and(|t| t.contains("DEVNAME=null\n"))
            && listed(&vfs, "/sys/class/mem/null/subsystem", "zero"),
        "device attributes wrong"
    );
    check!(
        "sysfs",
        text(&vfs, "/sys/class/net/lo/mtu").as_deref() == Some("65536\n")
            && text(&vfs, "/sys/devices/system/cpu/online").is_some_and(|t| t.starts_with('0'))
            && listed(&vfs, "/sys/bus/cpu/devices", "cpu0"),
        "net or cpu entries wrong"
    );
    check!(
        "sysfs",
        vfs.mkdir("/sys/selftest", 0o755) == Err(VfsError::ReadOnly)
            && vfs.unlink("/sys/class/mem/null") == Err(VfsError::ReadOnly)
            && vfs.write("/sys/class/net/lo/mtu", 0, b"1") == Err(VfsError::PermissionDenied)
            && vfs.write("/sys/class/mem/null/uevent", 0, b"bogus") == Err(VfsError::InvalidArg),
        "sysfs accepted an invalid change"
    );
    // The machine's own tree, when the firmware passed one.
    if vfs.stat("/sys/firmware/fdt").is_ok() {
        let mut magic = [0u8; 4];
        check!(
            "sysfs",
            vfs.read("/sys/firmware/fdt", 0, &mut magic) == Ok(4)
                && magic == [0xd0, 0x0d, 0xfe, 0xed]
                && listed(&vfs, "/sys/firmware/devicetree/base", "compatible")
                && text(&vfs, "/sys/firmware/devicetree/base/compatible")
                    .is_some_and(|t| !t.is_empty()),
            "device tree view wrong"
        );
        let devices: Vec<_> = vfs
            .readdir("/sys/bus/platform/devices")
            .unwrap_or_default();
        check!("sysfs", !devices.is_empty(), "no platform devices");
        for entry in devices {
            let link = alloc::format!("/sys/bus/platform/devices/{}", entry.name);
            check!(
                "sysfs",
                vfs.stat(&alloc::format!("{link}/uevent")).is_ok()
                    && vfs.stat(&alloc::format!("{link}/of_node/compatible")).is_ok(),
                "platform device link broken"
            );
        }
    }
    SelfTestResult::pass("sysfs", "links/attributes/devicetree ok")
}

fn call(rt: &mut KernelSyscallRuntime, nr: usize, args: [usize; 6]) -> isize {
    dispatch_syscall(rt, nr, args)
}

pub(super) fn test_mount_and_uevent() -> SelfTestResult {
    let mut rt = KernelSyscallRuntime::new();
    rt.unwind_on_exit = false;
    rt.attach_vfs(init_vfs_mounts());

    let cwd = (AT_FDCWD as isize).cast_unsigned();
    let dir = c"/dev/selftest-mnt".as_ptr() as usize;
    let devtmpfs = c"devtmpfs".as_ptr() as usize;
    let sysfs = c"sysfs".as_ptr() as usize;
    let none = c"nofs".as_ptr() as usize;
    let mount = |rt: &mut KernelSyscallRuntime, fstype: usize| {
        call(rt, SYS_MOUNT, [fstype, dir, fstype, 0, 0, 0])
    };
    let sees = |rt: &KernelSyscallRuntime, path: &str| {
        rt.vfs.as_ref().is_some_and(|v| v.stat(path).is_ok())
    };

    check!(
        "mount",
        call(&mut rt, SYS_MKDIRAT, [cwd, dir, 0o755, 0, 0, 0]) == 0
            && mount(&mut rt, none) == -(Errno::ENODEV as isize)
            && mount(&mut rt, devtmpfs) == 0
            && sees(&rt, "/dev/selftest-mnt/null")
            && mount(&mut rt, devtmpfs) == -(Errno::EBUSY as isize),
        "devtmpfs mount failed"
    );
    check!(
        "mount",
        mount(&mut rt, sysfs) == 0
            && sees(&rt, "/dev/selftest-mnt/class/mem/zero/dev")
            && !sees(&rt, "/dev/selftest-mnt/null")
            && call(&mut rt, SYS_UMOUNT2, [dir, 0, 0, 0, 0, 0]) == 0
            && sees(&rt, "/dev/selftest-mnt/null")
            && call(&mut rt, SYS_UMOUNT2, [dir, 0, 0, 0, 0, 0]) == 0
            && !sees(&rt, "/dev/selftest-mnt/null")
            && call(&mut rt, SYS_UNLINKAT, [cwd, dir, 0x200, 0, 0, 0]) == 0,
        "stacked mount or umount failed"
    );

    // A coldplug write to a `uevent` file reaches a netlink listener.
    let sock = call(&mut rt, SYS_SOCKET, [16, 2, 15, 0, 0, 0]);
    let Ok(sock_fd) = usize::try_from(sock) else {
        return SelfTestResult::fail("uevent", "netlink socket failed");
    };
    // struct sockaddr_nl { family, pad, pid = 0, groups = 1 }
    let address: [u32; 3] = [16, 0, 1];
    check!(
        "uevent",
        call(
            &mut rt,
            SYS_BIND,
            [sock_fd, address.as_ptr() as usize, 12, 0, 0, 0]
        ) == 0,
        "netlink bind failed"
    );
    let uevent = c"/sys/class/mem/null/uevent".as_ptr() as usize;
    let fd = call(&mut rt, SYS_OPENAT, [cwd, uevent, 1, 0, 0, 0]);
    let Ok(uevent_fd) = usize::try_from(fd) else {
        return SelfTestResult::fail("uevent", "open uevent failed");
    };
    let add = b"add\n";
    let written = call(
        &mut rt,
        SYS_WRITE,
        [uevent_fd, add.as_ptr() as usize, add.len(), 0, 0, 0],
    );
    check!(
        "uevent",
        usize::try_from(written) == Ok(add.len()),
        "write to uevent failed"
    );
    let mut msg = [0u8; 256];
    let n = call(
        &mut rt,
        SYS_RECVFROM,
        [sock_fd, msg.as_mut_ptr() as usize, msg.len(), 0x40, 0, 0],
    );
    let received = usize::try_from(n).ok().and_then(|n| msg.get(..n));
    check!(
        "uevent",
        received.is_some_and(|m| {
            m.starts_with(b"add@/devices/virtual/mem/null\0")
                && m.split(|&b| b == 0).any(|f| f == b"SUBSYSTEM=mem")
                && m.split(|&b| b == 0).any(|f| f == b"DEVNAME=null")
        }),
        "uevent message wrong"
    );
    call(&mut rt, SYS_CLOSE, [uevent_fd, 0, 0, 0, 0, 0]);
    call(&mut rt, SYS_CLOSE, [sock_fd, 0, 0, 0, 0, 0]);
    SelfTestResult::pass("mount", "mount/umount/netlink uevent ok")
}
