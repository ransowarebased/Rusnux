use super::file::FdKind;
use super::namespace::vfs_to_errno;
use super::selinuxfs::{selinuxfs_ino, selinuxfs_rel};
use super::{uaccess, KernelSyscallRuntime, AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW};
use crate::vfs::{NodeKind, VfsError};
use core::mem::size_of;
use rusnux_linux_compat::dispatch::SyscallHandler;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Stat as AbiStat;

// `statx` mask.
const STATX_BASIC_STATS: u32 = 0x07ff;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct StatxTimestamp {
    tv_sec: i64,
    tv_nsec: u32,
    _reserved: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct Statx {
    stx_mask: u32,
    stx_blksize: u32,
    stx_attributes: u64,
    stx_nlink: u32,
    stx_uid: u32,
    stx_gid: u32,
    stx_mode: u16,
    _spare0: u16,
    stx_ino: u64,
    stx_size: u64,
    stx_blocks: u64,
    stx_attributes_mask: u64,
    stx_atime: StatxTimestamp,
    stx_btime: StatxTimestamp,
    stx_ctime: StatxTimestamp,
    stx_mtime: StatxTimestamp,
    stx_rdev_major: u32,
    stx_rdev_minor: u32,
    stx_dev_major: u32,
    stx_dev_minor: u32,
    stx_mnt_id: u64,
    _spare2: u64,
    _spare3: [u64; 12],
}

const _: () = {
    assert!(size_of::<Statx>() == 256);
};

pub(super) fn sys_readlinkat(
    rt: &mut KernelSyscallRuntime,
    dirfd: i32,
    pathname: usize,
    buf: usize,
    bufsiz: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let path = rt.resolve_at(dirfd, pathname)?;
    let fd_path = path
        .strip_prefix("/proc/self/fd/")
        .and_then(|n| n.parse::<usize>().ok())
        .and_then(|fd| {
            let files = rt.files.lock();
            match &files.fds.get(fd)?.as_ref()?.kind {
                FdKind::Ext4File { path, .. } | FdKind::VfsFile { path, .. } => {
                    Some(path.clone())
                }
                _ => None,
            }
        });
    if let Some(target) = fd_path
        .as_deref()
        .or_else(|| (path == "/proc/self/exe").then_some(rt.exec_path.as_str()))
    {
        let target = target.as_bytes();
        let n = target.len().min(bufsiz);
        if n > 0 {
            if buf == 0 {
                return Err(Errno::EFAULT);
            }
            uaccess::copy_to_user(buf, &target[..n])?;
        }
        return Ok(n);
    }
    if matches!(
        path.as_str(),
        "/proc/self/fd/0" | "/proc/self/fd/1" | "/proc/self/fd/2"
    ) {
        let target = b"/dev/console";
        let n = target.len().min(bufsiz);
        if n > 0 {
            if buf == 0 {
                return Err(Errno::EFAULT);
            }
            uaccess::copy_to_user(buf, &target[..n])?;
        }
        return Ok(n);
    }
    if let Some(node) = selinuxfs_rel(&path) {
        return if crate::selinux_hooks::SELINUX.lock().node_is_dir(node).is_some() {
            Err(Errno::EINVAL)
        } else {
            Err(Errno::ENOENT)
        };
    }
    if let Some(ref vfs) = rt.vfs {
        match vfs.readlink(&path) {
            Ok(target) => {
                let bytes = target.as_bytes();
                let n = bytes.len().min(bufsiz);
                if n > 0 {
                    if buf == 0 {
                        return Err(Errno::EFAULT);
                    }
                    uaccess::copy_to_user(buf, &bytes[..n])?;
                }
                return Ok(n);
            }
            Err(VfsError::NotFound) => {}
            Err(e) => return Err(vfs_to_errno(e)),
        }
    }
    if crate::binder_file::binder_lookup_instance(&path).is_some() {
        return Err(Errno::EINVAL);
    }
    if let Some(ref mut backend) = *crate::ext4_file::RO_FS.lock() {
        if backend.stat_size(&path).is_some() {
            return Err(Errno::EINVAL);
        }
    }
    Err(Errno::ENOENT)
}

pub(super) fn sys_newfstatat(
    rt: &mut KernelSyscallRuntime,
    dirfd: i32,
    pathname: usize,
    statbuf: usize,
    flags: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if statbuf == 0 {
        return Err(Errno::EFAULT);
    }
    if (flags & AT_EMPTY_PATH) != 0 && pathname != 0 {
        let p = rt.read_cstr(pathname, 256)?;
        if p.is_empty() {
            return rt.sys_fstat(dirfd, statbuf);
        }
    }
    let path = rt.resolve_at(dirfd, pathname)?;
    let mut st = AbiStat {
        st_nlink: 1,
        st_blksize: 4096,
        ..AbiStat::default()
    };
    if let Some(instance_id) = crate::binder_file::binder_lookup_instance(&path) {
        st.st_ino = 5000 + u64::from(instance_id);
        st.st_mode = 0o020_666;
        uaccess::write_user_val(statbuf, st)?;
        return Ok(0);
    }
    if let Some(node) = selinuxfs_rel(&path) {
        let (mode, size) = rt.stat_selinuxfs(node)?;
        st.st_ino = selinuxfs_ino(node);
        st.st_mode = mode;
        st.st_size = size as i64;
        uaccess::write_user_val(statbuf, st)?;
        return Ok(0);
    }
    if (flags & AT_SYMLINK_NOFOLLOW) == 0 {
        if let Some(id) = crate::nsproxy::ns_file_id(rt, &path) {
            st.st_ino = u64::from(id?);
            st.st_mode = 0o100_444;
            uaccess::write_user_val(statbuf, st)?;
            return Ok(0);
        }
    }
    rt.mac_path(&path, (flags & AT_SYMLINK_NOFOLLOW) == 0, &["getattr"])?;
    if let Some(ref vfs) = rt.vfs {
        let vst_res = if (flags & AT_SYMLINK_NOFOLLOW) != 0 {
            vfs.lstat(&path)
        } else {
            vfs.stat(&path)
        };
        if let Ok(vst) = vst_res {
            let ftype = match vst.kind {
                NodeKind::Regular => 0o100_000,
                NodeKind::Directory => 0o040_000,
                NodeKind::CharDevice => 0o020_000,
                NodeKind::BlockDevice => 0o060_000,
                NodeKind::Symlink => 0o120_000,
                NodeKind::Fifo => 0o010_000,
                NodeKind::Socket => 0o140_000,
            };
            st.st_ino = vst.ino;
            st.st_mode = ftype | (vst.mode & 0o7777);
            st.st_nlink = vst.nlink.max(1);
            st.st_uid = vst.uid;
            st.st_gid = vst.gid;
            st.st_rdev = vst.rdev;
            st.st_size = vst.size as i64;
            st.st_blocks = vst.size.div_ceil(512) as i64;
            st.st_atime = vst.atime_sec as i64;
            st.st_atime_nsec = vst.atime_nsec as i64;
            st.st_mtime = vst.mtime_sec as i64;
            st.st_mtime_nsec = vst.mtime_nsec as i64;
            st.st_ctime = vst.ctime_sec as i64;
            st.st_ctime_nsec = vst.ctime_nsec as i64;
            uaccess::write_user_val(statbuf, st)?;
            return Ok(0);
        }
    }
    if let Some(ref mut backend) = *crate::ext4_file::RO_FS.lock() {
        if let Some(size) = backend.stat_size(&path) {
            st.st_ino = 8000;
            st.st_mode = 0o100_644;
            st.st_size = size as i64;
            st.st_blocks = size.div_ceil(512) as i64;
            uaccess::write_user_val(statbuf, st)?;
            return Ok(0);
        }
    }
    Err(Errno::ENOENT)
}

pub(super) fn sys_fstat(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    statbuf: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if statbuf == 0 || fd < 0 {
        return Err(if fd < 0 { Errno::EBADF } else { Errno::EFAULT });
    }
    rt.mac_fd(fd, &["getattr"])?;
    let kind = {
        let files = rt.files.lock();
        files
            .fds
            .get(fd as usize)
            .and_then(|s| s.as_ref())
            .ok_or(Errno::EBADF)?
            .kind
            .clone()
    };
    let mut st = AbiStat {
        st_nlink: 1,
        st_blksize: 4096,
        ..AbiStat::default()
    };
    match &kind {
        FdKind::Stdin | FdKind::Stdout | FdKind::Stderr => {
            if let Some(vst) = rt.vfs.as_ref().and_then(|v| v.stat("/dev/console").ok()) {
                st.st_ino = vst.ino;
                st.st_mode = 0o020_000 | (vst.mode & 0o7777);
                st.st_rdev = vst.rdev;
            } else {
                st.st_ino = (fd + 1) as u64;
                st.st_mode = 0o020_666; // S_IFCHR | 0666
                st.st_rdev = 0x0501; // /dev/console (5, 1)
            }
        }
        FdKind::Epoll { .. } => {
            st.st_ino = 1000 + fd as u64;
            st.st_mode = 0o010_600;
        }
        FdKind::PipeRead { id } | FdKind::PipeWrite { id } => {
            st.st_ino = 2000 + *id as u64;
            st.st_mode = 0o010_600; // S_IFIFO | 0600
        }
        FdKind::Memfd { id, .. } => {
            st.st_ino = 3000 + *id as u64;
            st.st_mode = 0o100_600; // S_IFREG | 0600
            st.st_size = crate::memfd::MEMFDS.lock().size(*id)? as i64;
        }
        FdKind::UnixSock { id } => {
            st.st_ino = 4000 + *id as u64;
            st.st_mode = 0o140_777; // S_IFSOCK | 0777
        }
        FdKind::NetlinkSock { id } => {
            st.st_ino = 4100 + *id as u64;
            st.st_mode = 0o140_777; // S_IFSOCK | 0777
        }
        FdKind::InetSock { id } => {
            st.st_ino = 4200 + *id as u64;
            st.st_mode = 0o140_777; // S_IFSOCK | 0777
        }
        FdKind::EventFd { id } => {
            st.st_ino = 4300 + *id as u64;
            st.st_mode = 0o010_600;
        }
        FdKind::Namespace { id, .. } => {
            st.st_ino = u64::from(*id);
            st.st_mode = 0o100_444;
        }
        FdKind::Bpf { .. } => {
            st.st_ino = 4400 + fd as u64;
            st.st_mode = 0o100_600;
        }
        FdKind::Binder { instance_id, .. } => {
            st.st_ino = 5000 + u64::from(*instance_id);
            st.st_mode = 0o020_666; // S_IFCHR | 0666
        }
        FdKind::Ashmem { id, .. } => {
            st.st_ino = 6000 + *id as u64;
            st.st_mode = 0o020_666; // S_IFCHR | 0666
            st.st_rdev = crate::vfs::ASHMEM_CHAR_RDEV;
            st.st_size = crate::file::ASHMEM.lock().get(*id).ok_or(Errno::EBADF)?.region.size() as i64;
        }
        FdKind::ProcAttr { pid, attr, .. } => {
            st.st_ino = 0x10_0000 + *pid * 16 + *attr as u64;
            st.st_mode = 0o100_666;
        }
        FdKind::SelinuxNode { name, .. } => {
            let (mode, size) = rt.selinuxfs_attr(name).ok_or(Errno::ENOENT)?;
            st.st_ino = selinuxfs_ino(name);
            st.st_mode = mode;
            st.st_size = size as i64;
        }
        FdKind::Ext4File { path, .. } => {
            let file_path = path.clone();
            let size = crate::ext4_file::RO_FS
                .lock()
                .as_mut()
                .and_then(|fs| fs.stat_size(&file_path))
                .ok_or(Errno::ENOENT)?;
            st.st_ino = 8000 + fd as u64;
            st.st_mode = 0o100_644; // S_IFREG | 0644
            st.st_size = size as i64;
        }
        FdKind::VfsFile { path, .. } => {
            let vfs = rt.vfs.as_ref().ok_or(Errno::ENOENT)?;
            let vst = vfs.stat(path).map_err(vfs_to_errno)?;
            let ftype = match vst.kind {
                NodeKind::Regular => 0o100_000,
                NodeKind::Directory => 0o040_000,
                NodeKind::CharDevice => 0o020_000,
                NodeKind::BlockDevice => 0o060_000,
                NodeKind::Symlink => 0o120_000,
                NodeKind::Fifo => 0o010_000,
                NodeKind::Socket => 0o140_000,
            };
            st.st_ino = vst.ino;
            st.st_mode = ftype | (vst.mode & 0o7777);
            st.st_nlink = vst.nlink.max(1);
            st.st_uid = vst.uid;
            st.st_gid = vst.gid;
            st.st_rdev = vst.rdev;
            st.st_size = vst.size as i64;
            st.st_blocks = vst.size.div_ceil(512) as i64;
            st.st_atime = vst.atime_sec as i64;
            st.st_atime_nsec = vst.atime_nsec as i64;
            st.st_mtime = vst.mtime_sec as i64;
            st.st_mtime_nsec = vst.mtime_nsec as i64;
            st.st_ctime = vst.ctime_sec as i64;
            st.st_ctime_nsec = vst.ctime_nsec as i64;
        }
    }
    uaccess::write_user_val(statbuf, st)?;
    Ok(0)
}

pub(super) fn sys_statx(
    rt: &mut KernelSyscallRuntime,
    dirfd: i32,
    pathname: usize,
    flags: i32,
    _mask: u32,
    statxbuf: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if statxbuf == 0 {
        return Err(Errno::EFAULT);
    }
    let st = if (flags & AT_EMPTY_PATH) != 0 && pathname != 0 {
        let p = rt.read_cstr(pathname, 256)?;
        if p.is_empty() {
            rt.stat_fd_kernel(dirfd)?
        } else {
            rt.stat_path_kernel(dirfd, pathname, flags)?
        }
    } else {
        rt.stat_path_kernel(dirfd, pathname, flags)?
    };
    let stx = Statx {
        stx_mask: STATX_BASIC_STATS,
        stx_blksize: st.st_blksize.max(0) as u32,
        stx_nlink: st.st_nlink,
        stx_uid: st.st_uid,
        stx_gid: st.st_gid,
        stx_mode: st.st_mode as u16,
        stx_ino: st.st_ino,
        stx_size: st.st_size.max(0) as u64,
        stx_blocks: st.st_blocks.max(0) as u64,
        stx_atime: StatxTimestamp {
            tv_sec: st.st_atime,
            tv_nsec: st.st_atime_nsec.max(0) as u32,
            _reserved: 0,
        },
        stx_ctime: StatxTimestamp {
            tv_sec: st.st_ctime,
            tv_nsec: st.st_ctime_nsec.max(0) as u32,
            _reserved: 0,
        },
        stx_mtime: StatxTimestamp {
            tv_sec: st.st_mtime,
            tv_nsec: st.st_mtime_nsec.max(0) as u32,
            _reserved: 0,
        },
        stx_rdev_major: ((st.st_rdev >> 8) & 0xff) as u32,
        stx_rdev_minor: (st.st_rdev & 0xff) as u32,
        stx_dev_major: ((st.st_dev >> 8) & 0xff) as u32,
        stx_dev_minor: (st.st_dev & 0xff) as u32,
        ..Statx::default()
    };
    uaccess::write_user_val(statxbuf, stx)?;
    Ok(0)
}

impl KernelSyscallRuntime {
    pub(super) fn stat_fd_kernel(&mut self, fd: i32) -> Result<AbiStat, Errno> {
        if fd < 0 {
            return Err(Errno::EBADF);
        }
        let kind = {
            let files = self.files.lock();
            files
                .fds
                .get(fd as usize)
                .and_then(|s| s.as_ref())
                .ok_or(Errno::EBADF)?
                .kind
                .clone()
        };
        let mut st = AbiStat {
            st_nlink: 1,
            st_blksize: 4096,
            ..AbiStat::default()
        };
        match &kind {
            FdKind::Stdin | FdKind::Stdout | FdKind::Stderr => {
                if let Some(vst) = self.vfs.as_ref().and_then(|v| v.stat("/dev/console").ok()) {
                    st.st_ino = vst.ino;
                    st.st_mode = 0o020_000 | (vst.mode & 0o7777);
                    st.st_rdev = vst.rdev;
                } else {
                    st.st_ino = (fd + 1) as u64;
                    st.st_mode = 0o020_666;
                    st.st_rdev = 0x0501;
                }
            }
            FdKind::Epoll { .. } => {
                st.st_ino = 1000 + fd as u64;
                st.st_mode = 0o010_600;
            }
            FdKind::PipeRead { id } | FdKind::PipeWrite { id } => {
                st.st_ino = 2000 + *id as u64;
                st.st_mode = 0o010_600;
            }
            FdKind::Memfd { id, .. } => {
                st.st_ino = 3000 + *id as u64;
                st.st_mode = 0o100_600;
                st.st_size = crate::memfd::MEMFDS.lock().size(*id)? as i64;
            }
            FdKind::UnixSock { id } => {
                st.st_ino = 4000 + *id as u64;
                st.st_mode = 0o140_777;
            }
            FdKind::NetlinkSock { id } => {
                st.st_ino = 4100 + *id as u64;
                st.st_mode = 0o140_777;
            }
            FdKind::InetSock { id } => {
                st.st_ino = 4200 + *id as u64;
                st.st_mode = 0o140_777;
            }
            FdKind::EventFd { id } => {
                st.st_ino = 4300 + *id as u64;
                st.st_mode = 0o010_600;
            }
            FdKind::Namespace { id, .. } => {
                st.st_ino = u64::from(*id);
                st.st_mode = 0o100_444;
            }
            FdKind::Bpf { .. } => {
                st.st_ino = 4400 + fd as u64;
                st.st_mode = 0o100_600;
            }
            FdKind::Binder { instance_id, .. } => {
                st.st_ino = 5000 + u64::from(*instance_id);
                st.st_mode = 0o020_666;
            }
            FdKind::Ashmem { id, .. } => {
                st.st_ino = 6000 + *id as u64;
                st.st_mode = 0o020_666;
                st.st_rdev = crate::vfs::ASHMEM_CHAR_RDEV;
                st.st_size = crate::file::ASHMEM.lock().get(*id).ok_or(Errno::EBADF)?.region.size() as i64;
            }
            FdKind::ProcAttr { pid, attr, .. } => {
                st.st_ino = 0x10_0000 + *pid * 16 + *attr as u64;
                st.st_mode = 0o100_666;
            }
            FdKind::SelinuxNode { name, .. } => {
                let (mode, size) = self.selinuxfs_attr(name).ok_or(Errno::ENOENT)?;
                st.st_ino = selinuxfs_ino(name);
                st.st_mode = mode;
                st.st_size = size as i64;
            }
            FdKind::Ext4File { path, .. } => {
                let file_path = path.clone();
                let size = crate::ext4_file::RO_FS
                    .lock()
                    .as_mut()
                    .and_then(|fs| fs.stat_size(&file_path))
                    .ok_or(Errno::ENOENT)?;
                st.st_ino = 8000 + fd as u64;
                st.st_mode = 0o100_644;
                st.st_size = size as i64;
            }
            FdKind::VfsFile { path, .. } => {
                let vfs = self.vfs.as_ref().ok_or(Errno::ENOENT)?;
                let vst = vfs.stat(path).map_err(vfs_to_errno)?;
                let ftype = match vst.kind {
                    NodeKind::Regular => 0o100_000,
                    NodeKind::Directory => 0o040_000,
                    NodeKind::CharDevice => 0o020_000,
                    NodeKind::BlockDevice => 0o060_000,
                    NodeKind::Symlink => 0o120_000,
                    NodeKind::Fifo => 0o010_000,
                    NodeKind::Socket => 0o140_000,
                };
                st.st_ino = vst.ino;
                st.st_mode = ftype | (vst.mode & 0o7777);
                st.st_nlink = vst.nlink.max(1);
                st.st_uid = vst.uid;
                st.st_gid = vst.gid;
                st.st_rdev = vst.rdev;
                st.st_size = vst.size as i64;
                st.st_blocks = vst.size.div_ceil(512) as i64;
                st.st_atime = vst.atime_sec as i64;
                st.st_atime_nsec = vst.atime_nsec as i64;
                st.st_mtime = vst.mtime_sec as i64;
                st.st_mtime_nsec = vst.mtime_nsec as i64;
                st.st_ctime = vst.ctime_sec as i64;
                st.st_ctime_nsec = vst.ctime_nsec as i64;
            }
        }
        Ok(st)
    }

    pub(super) fn stat_path_kernel(
        &mut self,
        dirfd: i32,
        pathname: usize,
        flags: i32,
    ) -> Result<AbiStat, Errno> {
        let path = self.resolve_at(dirfd, pathname)?;
        let mut st = AbiStat {
            st_nlink: 1,
            st_blksize: 4096,
            ..AbiStat::default()
        };
        if let Some(instance_id) = crate::binder_file::binder_lookup_instance(&path) {
            st.st_ino = 5000 + u64::from(instance_id);
            st.st_mode = 0o020_666;
            return Ok(st);
        }
        if let Some(node) = selinuxfs_rel(&path) {
            let (mode, size) = self.stat_selinuxfs(node)?;
            st.st_ino = selinuxfs_ino(node);
            st.st_mode = mode;
            st.st_size = size as i64;
            return Ok(st);
        }
        if (flags & AT_SYMLINK_NOFOLLOW) == 0 {
            if let Some(id) = crate::nsproxy::ns_file_id(self, &path) {
                st.st_ino = u64::from(id?);
                st.st_mode = 0o100_444;
                return Ok(st);
            }
        }
        self.mac_path(&path, (flags & AT_SYMLINK_NOFOLLOW) == 0, &["getattr"])?;
        if let Some(ref vfs) = self.vfs {
            let vst_res = if (flags & AT_SYMLINK_NOFOLLOW) != 0 {
                vfs.lstat(&path)
            } else {
                vfs.stat(&path)
            };
            if let Ok(vst) = vst_res {
                let ftype = match vst.kind {
                    NodeKind::Regular => 0o100_000,
                    NodeKind::Directory => 0o040_000,
                    NodeKind::CharDevice => 0o020_000,
                    NodeKind::BlockDevice => 0o060_000,
                    NodeKind::Symlink => 0o120_000,
                    NodeKind::Fifo => 0o010_000,
                    NodeKind::Socket => 0o140_000,
                };
                st.st_ino = vst.ino;
                st.st_mode = ftype | (vst.mode & 0o7777);
                st.st_nlink = vst.nlink.max(1);
                st.st_uid = vst.uid;
                st.st_gid = vst.gid;
                st.st_rdev = vst.rdev;
                st.st_size = vst.size as i64;
                st.st_blocks = vst.size.div_ceil(512) as i64;
                st.st_atime = vst.atime_sec as i64;
                st.st_atime_nsec = vst.atime_nsec as i64;
                st.st_mtime = vst.mtime_sec as i64;
                st.st_mtime_nsec = vst.mtime_nsec as i64;
                st.st_ctime = vst.ctime_sec as i64;
                st.st_ctime_nsec = vst.ctime_nsec as i64;
                return Ok(st);
            }
        }
        if let Some(ref mut backend) = *crate::ext4_file::RO_FS.lock() {
            if let Some(size) = backend.stat_size(&path) {
                st.st_ino = 8000;
                st.st_mode = 0o100_644;
                st.st_size = size as i64;
                st.st_blocks = size.div_ceil(512) as i64;
                return Ok(st);
            }
        }
        Err(Errno::ENOENT)
    }
}
