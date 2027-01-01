//! Mounted `disk-root` kernel/VFS harness for host regression tests.
//!
//! Mirrors `arch/x86/kernel/setup.rs` and `arch/x86/kernel/mod.rs`: mounts
//! `OverlayFs` at `/` (wrapped in `SharedFs` and registered as a `SyncTarget`),
//! `ProcFs` at `/proc`, and `devtmpfs` at `/dev`, then executes real kernel
//! syscalls through `KernelSyscallRuntime` (`SyscallHandler`).

use crate::image::{OpticalDisc, SaveDisk};
use rusnux_arch::abi::fcntl::{
    AT_FDCWD, AT_SYMLINK_NOFOLLOW, O_APPEND, O_CREAT, O_DIRECTORY, O_RDONLY, O_TRUNC, O_WRONLY,
    UTIME_OMIT,
};
use rusnux_arch::abi::Stat as AbiStat;
use rusnux_block::{bio::Media, BlockDevice};
use rusnux_drv_base::devtmpfs;
use rusnux_fs::binfmt_elf::InitialStackLayout;
use rusnux_fs::elf_load::{LoadedDynamicUserImage, LoadedUserImage};
use rusnux_fs::procfs::{self, ProcFs};
use rusnux_fs::sync::{self, SyncTarget};
use rusnux_fs::vfs::{DirEntry, Filesystem, Stat as VfsStat, Vfs, VfsError, VfsStatFs};
use rusnux_kernel_core::runtime::KernelSyscallRuntime;
use rusnux_linux_compat::dispatch::SyscallHandler;
use rusnux_mm::vmm::AddressSpace;
use rusnux_overlayfs::{Error as OverlayError, OverlayFs, Root};
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::{LinuxDirent64, StatFs, Timespec};
use std::sync::{Arc, Mutex, MutexGuard};

const BOOT_CLOCK_SECS: u32 = 1_700_000_000;
const INIT_PID: u64 = 1;

static KERNEL_LOCK: Mutex<()> = Mutex::new(());

fn fixed_clock() -> u32 {
    BOOT_CLOCK_SECS
}

fn c_path(path: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(path.len() + 1);
    bytes.extend_from_slice(path.as_bytes());
    bytes.push(0);
    bytes
}

struct OverlaySync<B, D>(Arc<OverlayFs<B, D>>);

impl<B: BlockDevice + Send + Sync, D: BlockDevice + Send + Sync> SyncTarget for OverlaySync<B, D> {
    fn sync(&self) -> Result<(), VfsError> {
        self.0.sync()
    }
}

struct SharedFs<F>(Arc<F>);

impl<F: Filesystem + 'static> Filesystem for SharedFs<F> {
    fn fs_type(&self) -> &'static str {
        self.0.fs_type()
    }

    fn lookup(&self, rel: &str) -> Result<VfsStat, VfsError> {
        self.0.lookup(rel)
    }

    fn llookup(&self, rel: &str) -> Result<VfsStat, VfsError> {
        self.0.llookup(rel)
    }

    fn read(&self, rel: &str, off: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        self.0.read(rel, off, buf)
    }

    fn write(&self, rel: &str, off: u64, buf: &[u8]) -> Result<usize, VfsError> {
        self.0.write(rel, off, buf)
    }

    fn ioctl(&self, rel: &str, cmd: u32, arg: usize) -> Result<isize, VfsError> {
        self.0.ioctl(rel, cmd, arg)
    }

    fn readdir(&self, rel: &str) -> Result<Vec<DirEntry>, VfsError> {
        self.0.readdir(rel)
    }

    fn create(&self, rel: &str, mode: u32, excl: bool) -> Result<VfsStat, VfsError> {
        self.0.create(rel, mode, excl)
    }

    fn mkdir(&self, rel: &str, mode: u32) -> Result<VfsStat, VfsError> {
        self.0.mkdir(rel, mode)
    }

    fn unlink(&self, rel: &str) -> Result<(), VfsError> {
        self.0.unlink(rel)
    }

    fn rmdir(&self, rel: &str) -> Result<(), VfsError> {
        self.0.rmdir(rel)
    }

    fn rename(&self, old: &str, new: &str) -> Result<(), VfsError> {
        self.0.rename(old, new)
    }

    fn symlink(&self, target: &str, link: &str) -> Result<VfsStat, VfsError> {
        self.0.symlink(target, link)
    }

    fn readlink(&self, rel: &str) -> Result<String, VfsError> {
        self.0.readlink(rel)
    }

    fn truncate(&self, rel: &str, size: u64) -> Result<(), VfsError> {
        self.0.truncate(rel, size)
    }

    fn chmod(&self, rel: &str, mode: u32) -> Result<(), VfsError> {
        self.0.chmod(rel, mode)
    }

    fn chown(&self, rel: &str, uid: Option<u32>, gid: Option<u32>) -> Result<(), VfsError> {
        self.0.chown(rel, uid, gid)
    }

    fn utimes(
        &self,
        rel: &str,
        atime: Option<(u64, u64)>,
        mtime: Option<(u64, u64)>,
    ) -> Result<(), VfsError> {
        self.0.utimes(rel, atime, mtime)
    }

    fn statfs(&self) -> Result<VfsStatFs, VfsError> {
        self.0.statfs()
    }

    fn is_read_only(&self) -> bool {
        self.0.is_read_only()
    }

    fn mount_opts(&self) -> &'static str {
        self.0.mount_opts()
    }
}

fn stub_init_image() -> LoadedDynamicUserImage {
    LoadedDynamicUserImage {
        image: LoadedUserImage {
            entry: 0,
            stack_top: 0,
            brk_base: 0,
        },
        exe_load_bias: 0,
        exe_entry: 0,
        interp_base: 0,
        interp_entry: None,
        phdr_vaddr: 0,
        mappings: AddressSpace::new_va39(),
        mapped_pages: 0,
        stack: InitialStackLayout {
            sp: 0,
            argc: 0,
            envc: 0,
            random_ptr: 0,
            execfn_ptr: 0,
            auxv_ptr: 0,
            bytes_used: 0,
            auxv: Vec::new(),
        },
    }
}

/// Mounts the ordered ISO9660 SquashFS `layers` over `save` into a raw [`Root`].
pub(crate) fn mount_raw_root(
    iso: OpticalDisc,
    layers: &[&str],
    save: SaveDisk,
) -> Result<Root<OpticalDisc, SaveDisk>, OverlayError> {
    let mut media = Media::open(iso)?;
    let mut extents = Vec::with_capacity(layers.len());
    for name in layers {
        extents.push(rusnux_isofs::lookup(&mut media, name)?);
    }
    let mut root = Root::mount(media, &extents, save)?;
    root.set_time(BOOT_CLOCK_SECS);
    Ok(root)
}

/// One simulated cold boot of the `disk-root` kernel VFS and syscall runtime.
///
/// Dropping this session tears down the mounted VFS, `OverlayFs`, `SyncTarget`
/// registration, and `ProcFs` task entry, simulating a clean power-off after
/// `sync(2)`.
pub(crate) struct DiskRootSession {
    overlay: Arc<OverlayFs<OpticalDisc, SaveDisk>>,
    rt: KernelSyscallRuntime,
    // Held last so `Drop::drop` cleans up globals before releasing the lock.
    _lock: MutexGuard<'static, ()>,
}

impl Drop for DiskRootSession {
    fn drop(&mut self) {
        sync::clear_sync_targets();
        procfs::remove_process(INIT_PID);
        procfs::update_mounts(String::new());
        procfs::update_mountinfo(String::new());
        self.rt.vfs = None;
    }
}

impl DiskRootSession {
    /// Attempts to mount `layers` over `save` and wire `/`, `/proc`, `/dev`,
    /// `SyncTarget`, and `KernelSyscallRuntime` identically to x86-64 `disk-root`.
    pub(crate) fn try_boot(
        iso: OpticalDisc,
        layers: &[&str],
        save: SaveDisk,
    ) -> Result<Self, OverlayError> {
        let lock = KERNEL_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let root = mount_raw_root(iso, layers, save)?;
        let overlay = Arc::new(OverlayFs::new(root).with_clock(fixed_clock));

        sync::clear_sync_targets();
        sync::register_sync_target(Arc::new(OverlaySync(Arc::clone(&overlay))));

        let lower = layers.join(":");
        let opts = format!("rw,lowerdir={lower},upperdir=sata0.2");

        let mut vfs = Vfs::new();
        vfs.mount("/", Box::new(SharedFs(Arc::clone(&overlay))))
            .expect("mount /");
        let mut proc_fs = ProcFs::new();
        proc_fs.set_version("Rusnux 0.1 (x86_64)\n");
        vfs.mount("/proc", Box::new(proc_fs)).expect("mount /proc");
        vfs.mount("/dev", devtmpfs::system_fs())
            .expect("mount /dev");
        vfs.set_mount_opts("/", opts).expect("set / mount opts");
        vfs.set_mount_opts("/proc", String::from("ro"))
            .expect("set /proc mount opts");
        procfs::update_mounts(vfs.format_mounts());
        procfs::update_mountinfo(vfs.format_mountinfo());

        procfs::publish_process(
            INIT_PID,
            0,
            &["/bin/dash", "-i"],
            "/bin/dash",
            &stub_init_image(),
        );
        procfs::set_caller(INIT_PID);

        let mut rt = KernelSyscallRuntime::new();
        rt.unwind_on_exit = false;
        rt.attach_vfs(vfs);
        rt.set_exec_path("/bin/dash");

        Ok(Self {
            overlay,
            rt,
            _lock: lock,
        })
    }

    /// Boots `layers` over `save`, panicking on mount failure.
    pub(crate) fn boot(iso: OpticalDisc, layers: &[&str], save: SaveDisk) -> Self {
        Self::try_boot(iso, layers, save).expect("disk-root boot mount failed")
    }

    /// Returns the durable overlay checkpoint generation (`0` on fresh media).
    pub(crate) fn generation(&self) -> u64 {
        self.overlay.generation()
    }

    pub(crate) fn openat(&mut self, path: &str, flags: i32, mode: u32) -> Result<i32, Errno> {
        let p = c_path(path);
        let fd = self
            .rt
            .sys_openat(AT_FDCWD, p.as_ptr() as usize, flags, mode)?;
        Ok(i32::try_from(fd).expect("fd fits in i32"))
    }

    pub(crate) fn close(&mut self, fd: i32) -> Result<(), Errno> {
        self.rt.sys_close(fd)?;
        Ok(())
    }

    pub(crate) fn read_fd(&mut self, fd: i32, buf: &mut [u8]) -> Result<usize, Errno> {
        self.rt.sys_read(fd, buf.as_mut_ptr() as usize, buf.len())
    }

    pub(crate) fn write_fd(&mut self, fd: i32, data: &[u8]) -> Result<usize, Errno> {
        self.rt.sys_write(fd, data.as_ptr() as usize, data.len())
    }

    pub(crate) fn write_all_fd(&mut self, fd: i32, data: &[u8]) -> Result<(), Errno> {
        let mut written = 0;
        while written < data.len() {
            let n = self.write_fd(fd, &data[written..])?;
            assert!(n > 0, "short zero write on fd {fd}");
            written += n;
        }
        Ok(())
    }

    pub(crate) fn read_all(&mut self, path: &str) -> Result<Vec<u8>, Errno> {
        let fd = self.openat(path, O_RDONLY, 0)?;
        let mut out = Vec::new();
        let mut chunk = [0u8; 4096];
        let res = loop {
            match self.read_fd(fd, &mut chunk) {
                Ok(0) => break Ok(()),
                Ok(n) => out.extend_from_slice(&chunk[..n]),
                Err(e) => break Err(e),
            }
        };
        let _ = self.close(fd);
        res.map(|()| out)
    }

    pub(crate) fn write_new_file(
        &mut self,
        path: &str,
        mode: u32,
        data: &[u8],
    ) -> Result<(), Errno> {
        let fd = self.openat(path, O_WRONLY | O_CREAT | O_TRUNC, mode)?;
        let res = self.write_all_fd(fd, data);
        let close_res = self.close(fd);
        res.and(close_res)
    }

    pub(crate) fn append_file(&mut self, path: &str, data: &[u8]) -> Result<(), Errno> {
        let fd = self.openat(path, O_WRONLY | O_APPEND, 0)?;
        let res = self.write_all_fd(fd, data);
        let close_res = self.close(fd);
        res.and(close_res)
    }

    pub(crate) fn mkdir(&mut self, path: &str, mode: u32) -> Result<(), Errno> {
        let p = c_path(path);
        self.rt.sys_mkdirat(AT_FDCWD, p.as_ptr() as usize, mode)?;
        Ok(())
    }

    pub(crate) fn chdir(&mut self, path: &str) -> Result<(), Errno> {
        let p = c_path(path);
        self.rt.sys_chdir(p.as_ptr() as usize)?;
        Ok(())
    }

    pub(crate) fn getcwd(&mut self) -> Result<String, Errno> {
        let mut buf = [0u8; 512];
        let n = self.rt.sys_getcwd(buf.as_mut_ptr() as usize, buf.len())?;
        assert!(n > 0 && buf[n - 1] == 0, "getcwd missing NUL terminator");
        Ok(String::from_utf8(buf[..n - 1].to_vec()).expect("utf8 cwd"))
    }

    pub(crate) fn symlink(&mut self, target: &str, linkpath: &str) -> Result<(), Errno> {
        let tgt = c_path(target);
        let link = c_path(linkpath);
        self.rt
            .sys_symlinkat(tgt.as_ptr() as usize, AT_FDCWD, link.as_ptr() as usize)?;
        Ok(())
    }

    pub(crate) fn readlink(&mut self, path: &str) -> Result<String, Errno> {
        let p = c_path(path);
        let mut buf = [0u8; 512];
        let n = self.rt.sys_readlinkat(
            AT_FDCWD,
            p.as_ptr() as usize,
            buf.as_mut_ptr() as usize,
            buf.len(),
        )?;
        Ok(String::from_utf8(buf[..n].to_vec()).expect("utf8 readlink"))
    }

    pub(crate) fn unlink(&mut self, path: &str) -> Result<(), Errno> {
        let p = c_path(path);
        self.rt.sys_unlinkat(AT_FDCWD, p.as_ptr() as usize, 0)?;
        Ok(())
    }

    pub(crate) fn rename(&mut self, old: &str, new: &str) -> Result<(), Errno> {
        let old_c = c_path(old);
        let new_c = c_path(new);
        self.rt.sys_renameat2(
            AT_FDCWD,
            old_c.as_ptr() as usize,
            AT_FDCWD,
            new_c.as_ptr() as usize,
            0,
        )?;
        Ok(())
    }

    pub(crate) fn chmod(&mut self, path: &str, mode: u32) -> Result<(), Errno> {
        let p = c_path(path);
        self.rt.sys_fchmodat(AT_FDCWD, p.as_ptr() as usize, mode)?;
        Ok(())
    }

    pub(crate) fn set_mtime(&mut self, path: &str, mtime_sec: i64) -> Result<(), Errno> {
        let p = c_path(path);
        let times = [
            Timespec {
                tv_sec: 0,
                tv_nsec: UTIME_OMIT,
            },
            Timespec {
                tv_sec: mtime_sec,
                tv_nsec: 0,
            },
        ];
        self.rt.sys_utimensat(
            AT_FDCWD,
            p.as_ptr() as usize,
            core::ptr::from_ref(&times) as usize,
            0,
        )?;
        Ok(())
    }

    pub(crate) fn stat(&mut self, path: &str) -> Result<AbiStat, Errno> {
        self.stat_with_flags(path, 0)
    }

    pub(crate) fn lstat(&mut self, path: &str) -> Result<AbiStat, Errno> {
        self.stat_with_flags(path, AT_SYMLINK_NOFOLLOW)
    }

    fn stat_with_flags(&mut self, path: &str, flags: i32) -> Result<AbiStat, Errno> {
        let p = c_path(path);
        let mut st = AbiStat::default();
        self.rt.sys_newfstatat(
            AT_FDCWD,
            p.as_ptr() as usize,
            core::ptr::from_mut(&mut st) as usize,
            flags,
        )?;
        Ok(st)
    }

    pub(crate) fn readdir_names(&mut self, path: &str) -> Result<Vec<String>, Errno> {
        let fd = self.openat(path, O_RDONLY | O_DIRECTORY, 0)?;
        let mut names = Vec::new();
        let mut buf = [0u8; 4096];
        let res = loop {
            match self
                .rt
                .sys_getdents64(fd, buf.as_mut_ptr() as usize, buf.len())
            {
                Ok(0) => break Ok(()),
                Ok(n) => decode_dirents(&buf[..n], &mut names),
                Err(e) => break Err(e),
            }
        };
        let _ = self.close(fd);
        res.map(|()| names)
    }

    pub(crate) fn statfs(&mut self, path: &str) -> Result<StatFs, Errno> {
        let p = c_path(path);
        let mut sf = StatFs::default();
        self.rt
            .sys_statfs(p.as_ptr() as usize, core::ptr::from_mut(&mut sf) as usize)?;
        Ok(sf)
    }

    pub(crate) fn pipe2(&mut self, flags: i32) -> Result<[i32; 2], Errno> {
        let mut fds = [-1i32; 2];
        self.rt
            .sys_pipe2(core::ptr::from_mut(&mut fds) as usize, flags)?;
        Ok(fds)
    }

    pub(crate) fn sync(&mut self) -> Result<(), Errno> {
        self.rt.sys_sync()?;
        Ok(())
    }

    pub(crate) fn fsync(&mut self, fd: i32) -> Result<(), Errno> {
        self.rt.sys_fsync(fd)?;
        Ok(())
    }
}

fn decode_dirents(raw: &[u8], out: &mut Vec<String>) {
    let mut offset = 0;
    while offset < raw.len() {
        let reclen = usize::from(u16::from_le_bytes([raw[offset + 16], raw[offset + 17]]));
        assert!(
            reclen >= LinuxDirent64::HEADER_SIZE && offset + reclen <= raw.len(),
            "corrupt linux_dirent64 record length {reclen}"
        );
        let name_bytes = &raw[offset + LinuxDirent64::HEADER_SIZE..offset + reclen];
        let name_len = name_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_bytes.len());
        let name = String::from_utf8(name_bytes[..name_len].to_vec()).expect("utf8 dirent name");
        out.push(name);
        offset += reclen;
    }
}
