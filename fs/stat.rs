use super::namespace::vfs_to_errno;
use super::selinuxfs::{selinuxfs_ino, selinuxfs_rel};
use super::{uaccess, KernelSyscallRuntime, AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW};
use crate::vfs::{NodeKind, Stat as VfsStat, VfsError};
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

/// Copy the attributes of a VFS node into `st`.
pub(super) fn fill_vfs_stat(st: &mut AbiStat, vst: &VfsStat) {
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

pub(super) fn sys_readlinkat(
    rt: &mut KernelSyscallRuntime,
    dirfd: i32,
    pathname: usize,
    buf: usize,
    bufsiz: usize,
) -> Result<usize, Errno> {
    let path = rt.resolve_at(dirfd, pathname)?;
    let fd_path = path
        .strip_prefix("/proc/self/fd/")
        .and_then(|n| n.parse::<usize>().ok())
        .and_then(|fd| {
            rt.files
                .lock()
                .fds
                .get(fd)?
                .as_ref()
                .and_then(|entry| entry.file.f_path.as_ref())
                .map(|p| p.name.clone())
        });
    if let Some(target) = fd_path.as_deref().or_else(|| (path == "/proc/self/exe").then_some(rt.exec_path.as_str())) {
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
            fill_vfs_stat(&mut st, &vst);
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
    if statbuf == 0 || fd < 0 {
        return Err(if fd < 0 { Errno::EBADF } else { Errno::EFAULT });
    }
    rt.mac_fd(fd, &["getattr"])?;
    let st = rt.stat_fd_kernel(fd)?;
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
        self.with_file(fd, |rt, file| {
            let mut st = AbiStat {
                st_nlink: 1,
                st_blksize: 4096,
                ..AbiStat::default()
            };
            file.f_op.getattr(file, rt, fd, &mut st)?;
            Ok(st)
        })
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
                fill_vfs_stat(&mut st, &vst);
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
