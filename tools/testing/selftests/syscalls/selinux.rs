//! SELinux hooks exercised through the file syscalls, with the policy compiled
//! from `tools/testing/selftests/selinux/test.cil`.
use alloc::boxed::Box;
use rusnux_kernel_core::mm::mmap::MmapHost;
use rusnux_kernel_core::mm::vmm::{VmArea, VmKind, VmProt};
use rusnux_kernel_core::runtime::{init_vfs_mounts, KernelSyscallRuntime, AT_FDCWD};
use rusnux_kernel_core::vfs::TmpFs;
use rusnux_linux_compat::dispatch::SyscallHandler;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Stat as AbiStat;

const O_RDONLY: i32 = 0;
const O_WRONLY: i32 = 1;
const O_RDWR: i32 = 2;
const O_CREAT: i32 = 0o100;
const O_TRUNC: i32 = 0o1_000;
const PROT_READ: u32 = 1;
const PROT_WRITE: u32 = 2;
const PROT_EXEC: u32 = 4;
const MAP_SHARED: u32 = 0x01;
const MAP_PRIVATE: u32 = 0x02;
const MAP_ANONYMOUS: u32 = 0x20;

const XATTR: &[u8] = b"security.selinux\0";
const MADE: &[u8] = b"test_u:object_r:made_t:s0\0";

fn ptr(bytes: &[u8]) -> usize {
    bytes.as_ptr() as usize
}

fn open(rt: &mut KernelSyscallRuntime, path: &[u8], flags: i32) -> Result<usize, Errno> {
    rt.sys_openat(AT_FDCWD, ptr(path), flags, 0o644)
}

fn open_fd(rt: &mut KernelSyscallRuntime, path: &[u8], flags: i32) -> Result<i32, Errno> {
    i32::try_from(open(rt, path, flags)?).map_err(|_| Errno::EMFILE)
}

fn relabel(rt: &mut KernelSyscallRuntime, path: &[u8], label: &[u8]) -> Result<usize, Errno> {
    rt.sys_setxattr(ptr(path), ptr(XATTR), ptr(label), label.len(), 0, true)
}

fn stat(rt: &mut KernelSyscallRuntime, path: &[u8]) -> Result<usize, Errno> {
    let mut st = AbiStat::default();
    rt.sys_newfstatat(
        AT_FDCWD,
        ptr(path),
        core::ptr::from_mut(&mut st) as usize,
        0,
    )
}

/// Build the labeled tree while the kernel domain is still permissive.
fn setup(rt: &mut KernelSyscallRuntime) -> Result<(), Errno> {
    rt.sys_mkdirat(AT_FDCWD, ptr(b"/tmp/se\0"), 0o755)?;
    relabel(rt, b"/tmp/se\0", b"test_u:object_r:work_t:s0\0")?;
    rt.sys_mkdirat(AT_FDCWD, ptr(b"/tmp/se/locked\0"), 0o755)?;
    let fd = open_fd(rt, b"/tmp/se/locked/inner\0", O_WRONLY | O_CREAT)?;
    rt.sys_close(fd)?;
    relabel(rt, b"/tmp/se/locked\0", b"test_u:object_r:locked_t:s0\0")?;
    let fd = open_fd(rt, b"/tmp/se/data\0", O_WRONLY | O_CREAT)?;
    rt.sys_write(fd, ptr(b"data"), 4)?;
    rt.sys_close(fd)?;
    relabel(rt, b"/tmp/se/data\0", b"test_u:object_r:data_t:s0\0")?;
    Ok(())
}

/// Creation in an allowed directory, then everything the policy leaves out.
fn check_directory(rt: &mut KernelSyscallRuntime) -> Result<bool, Errno> {
    let denied = Err(Errno::EACCES);
    let fd = open_fd(rt, b"/tmp/se/made\0", O_WRONLY | O_CREAT)?;
    if rt.sys_write(fd, ptr(b"x"), 1) != Ok(1) {
        return Ok(false);
    }
    rt.sys_close(fd)?;
    let mut label = [0u8; 64];
    let n = rt.sys_getxattr(
        ptr(b"/tmp/se/made\0"),
        ptr(XATTR),
        label.as_mut_ptr() as usize,
        label.len(),
        true,
    )?;
    let made = ptr(b"/tmp/se/made\0");
    let new = ptr(b"/tmp/se/new\0");
    Ok(&label[..n] == MADE
        && open(rt, b"/tmp/se/made\0", O_RDONLY) == denied
        && rt.sys_mkdirat(AT_FDCWD, new, 0o755) == denied
        && rt.sys_symlinkat(made, AT_FDCWD, new) == denied
        && rt.sys_linkat(AT_FDCWD, made, AT_FDCWD, new, 0) == denied
        && rt.sys_renameat2(AT_FDCWD, made, AT_FDCWD, new, 0) == denied
        && rt.sys_unlinkat(AT_FDCWD, made, 0) == denied
        && stat(rt, b"/tmp/se/made\0") == Ok(0)
        && stat(rt, b"/tmp/se/new\0") == Err(Errno::ENOENT)
        && stat(rt, b"/tmp/se/locked/inner\0") == denied
        && open(rt, b"/tmp/se/locked/inner\0", O_RDONLY) == denied)
}

/// Read-only object: reads pass, every kind of change is refused.
fn check_file(rt: &mut KernelSyscallRuntime) -> Result<bool, Errno> {
    let denied = Err(Errno::EACCES);
    let data = ptr(b"/tmp/se/data\0");
    let fd = open_fd(rt, b"/tmp/se/data\0", O_RDONLY)?;
    let mut buf = [0u8; 8];
    if rt.sys_read(fd, buf.as_mut_ptr() as usize, buf.len()) != Ok(4) || &buf[..4] != b"data" {
        return Ok(false);
    }
    let private_anon = MAP_PRIVATE | MAP_ANONYMOUS;
    let refused = open(rt, b"/tmp/se/data\0", O_RDWR) == denied
        && open(rt, b"/tmp/se/data\0", O_WRONLY | O_TRUNC) == denied
        && rt.sys_truncate(data, 0) == denied
        && rt.sys_fchmodat(AT_FDCWD, data, 0o777) == denied
        && rt.sys_faccessat(AT_FDCWD, data, 4, 0) == Ok(0)
        && rt.sys_faccessat(AT_FDCWD, data, 2, 0) == denied
        && rt.sys_ioctl(fd, 0x1234, 0) == denied
        && relabel(rt, b"/tmp/se/data\0", MADE) == denied
        && rt.sys_mmap(0, 4096, PROT_WRITE, MAP_SHARED, fd, 0) == denied
        && rt.sys_mmap(0, 4096, PROT_READ | PROT_EXEC, private_anon, -1, 0) == denied
        && rt.sys_clone(0, 0, 0, 0, 0) == denied;
    if !refused {
        return Ok(false);
    }

    // A shared read-only mapping of the file must not become writable.
    let va = 0x4000_0000;
    let mut area = VmArea::new(
        va,
        va + 4096,
        VmProt::READ.union(VmProt::SHARED).union(VmProt::USER),
        VmKind::FileBacked,
        "/tmp/se/data",
    );
    area.security = rt.fd_security(fd)?;
    rt.mm.lock().vmm.add_area(area).map_err(|_| Errno::ENOMEM)?;
    if rt.sys_mprotect(va as usize, 4096, PROT_READ | PROT_WRITE) != denied {
        return Ok(false);
    }

    // An open descriptor loses access when its inode is relabeled.
    let (fs, st, _) = rt
        .vfs
        .as_ref()
        .ok_or(Errno::ENOENT)?
        .security_inode("/tmp/se/data", true)
        .map_err(|_| Errno::ENOENT)?;
    fs.set_security_label(st.ino, b"test_u:object_r:locked_t:s0\0".to_vec())
        .map_err(|_| Errno::EINVAL)?;
    Ok(rt.sys_read(fd, buf.as_mut_ptr() as usize, buf.len()) == denied)
}

/// Load the test policy, label a tmpfs tree and enforce it.
pub fn selftest_selinux_hooks() -> bool {
    let _isolated = rusnux_kernel_core::selftest::isolate_subsystems();
    let mut rt = Box::new(KernelSyscallRuntime::new());
    rt.unwind_on_exit = false;
    let mut vfs = init_vfs_mounts();
    if vfs.mount("/tmp", Box::new(TmpFs::new())).is_err() {
        return false;
    }
    rt.attach_vfs(vfs);
    let blob = include_bytes!("../selinux/policy.30");
    if rusnux_security::selinux::hooks::SELINUX
        .lock()
        .load_policy(blob)
        .is_err()
        || setup(&mut rt).is_err()
    {
        return false;
    }
    if rusnux_security::selinux::hooks::SELINUX
        .lock()
        .enforce_write(1)
        .is_err()
    {
        return false;
    }
    if check_directory(&mut rt) != Ok(true) || check_file(&mut rt) != Ok(true) {
        return false;
    }
    // Permissive mode records denials without refusing.
    let denials = rusnux_security::selinux::hooks::SELINUX
        .lock()
        .denial_count();
    rusnux_security::selinux::hooks::SELINUX
        .lock()
        .enforce_write(0)
        .is_ok()
        && open(&mut rt, b"/tmp/se/made\0", O_RDONLY).is_ok()
        && rusnux_security::selinux::hooks::SELINUX
            .lock()
            .denial_count()
            > denials
}
