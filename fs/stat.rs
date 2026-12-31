//! `stat(2)`, `statx(2)` and `readlinkat(2)` (Linux `fs/stat.c`).

use crate::ext4_file::RO_FS;
use crate::internal::Current;
use crate::namei::resolve_at;
use crate::namespace::vfs_to_errno;
use crate::vfs::{NodeKind, Stat as VfsStat, VfsError};
use core::mem::size_of;
use rusnux_arch::abi::fcntl::{AT_EMPTY_PATH, AT_SYMLINK_NOFOLLOW};
use rusnux_arch::abi::user_stat;
use rusnux_linux::uaccess;
use rusnux_security::selinux::hooks::{MacHooks, SELINUX};
use rusnux_security::selinux::selinuxfs_vfs::{self, selinuxfs_ino, selinuxfs_rel};
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::Stat as AbiStat;

/// Copy the attributes of a VFS node into `st`.
pub fn fill_vfs_stat(st: &mut AbiStat, vst: &VfsStat) {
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
    st.st_size = vst.size.cast_signed();
    st.st_blocks = vst.size.div_ceil(512).cast_signed();
    st.st_atime = vst.atime_sec.cast_signed();
    st.st_atime_nsec = vst.atime_nsec.cast_signed();
    st.st_mtime = vst.mtime_sec.cast_signed();
    st.st_mtime_nsec = vst.mtime_nsec.cast_signed();
    st.st_ctime = vst.ctime_sec.cast_signed();
    st.st_ctime_nsec = vst.ctime_nsec.cast_signed();
}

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

/// `readlinkat(2)`.
pub fn sys_readlinkat<C: Current>(
    rt: &mut C,
    dirfd: i32,
    pathname: usize,
    buf: usize,
    bufsiz: usize,
) -> Result<usize, Errno> {
    let path = resolve_at(rt, dirfd, pathname)?;
    let fd_path = path
        .strip_prefix("/proc/self/fd/")
        .and_then(|n| n.parse::<usize>().ok())
        .and_then(|fd| {
            rt.files()
                .lock()
                .fds
                .get(fd)?
                .as_ref()
                .and_then(|entry| entry.file.f_path.as_ref())
                .map(|p| p.name.clone())
        });
    if let Some(target) = fd_path
        .as_deref()
        .or_else(|| (path == "/proc/self/exe").then_some(rt.exec_path()))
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
        return if SELINUX.lock().node_is_dir(node).is_some() {
            Err(Errno::EINVAL)
        } else {
            Err(Errno::ENOENT)
        };
    }
    if let Some(vfs) = rt.vfs() {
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
    if C::cdev_lookup(&path).is_some() {
        return Err(Errno::EINVAL);
    }
    if let Some(ref mut backend) = *RO_FS.lock() {
        if backend.stat_size(&path).is_some() {
            return Err(Errno::EINVAL);
        }
    }
    Err(Errno::ENOENT)
}

/// `newfstatat(2)`.
pub fn sys_newfstatat<C: Current>(
    rt: &mut C,
    dirfd: i32,
    pathname: usize,
    statbuf: usize,
    flags: i32,
) -> Result<usize, Errno> {
    if statbuf == 0 {
        return Err(Errno::EFAULT);
    }
    if (flags & AT_EMPTY_PATH) != 0 && pathname != 0 {
        let p = uaccess::copy_cstr_from_user(pathname, 256)?;
        if p.is_empty() {
            return sys_fstat(rt, dirfd, statbuf);
        }
    }
    let st = stat_path_kernel(rt, dirfd, pathname, flags)?;
    uaccess::write_user_val(statbuf, user_stat(st))?;
    Ok(0)
}

/// `fstat(2)`.
pub fn sys_fstat<C: Current>(rt: &mut C, fd: i32, statbuf: usize) -> Result<usize, Errno> {
    if statbuf == 0 || fd < 0 {
        return Err(if fd < 0 { Errno::EBADF } else { Errno::EFAULT });
    }
    rt.mac_fd(fd, &["getattr"])?;
    let st = stat_fd_kernel(rt, fd)?;
    uaccess::write_user_val(statbuf, user_stat(st))?;
    Ok(0)
}

/// `statx(2)`.
pub fn sys_statx<C: Current>(
    rt: &mut C,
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
        let p = uaccess::copy_cstr_from_user(pathname, 256)?;
        if p.is_empty() {
            stat_fd_kernel(rt, dirfd)?
        } else {
            stat_path_kernel(rt, dirfd, pathname, flags)?
        }
    } else {
        stat_path_kernel(rt, dirfd, pathname, flags)?
    };
    let stx = Statx {
        stx_mask: STATX_BASIC_STATS,
        stx_blksize: u32::try_from(st.st_blksize).unwrap_or(0),
        stx_nlink: st.st_nlink,
        stx_uid: st.st_uid,
        stx_gid: st.st_gid,
        stx_mode: st.st_mode as u16,
        stx_ino: st.st_ino,
        stx_size: u64::try_from(st.st_size).unwrap_or(0),
        stx_blocks: u64::try_from(st.st_blocks).unwrap_or(0),
        stx_atime: StatxTimestamp {
            tv_sec: st.st_atime,
            tv_nsec: u32::try_from(st.st_atime_nsec).unwrap_or(0),
            _reserved: 0,
        },
        stx_ctime: StatxTimestamp {
            tv_sec: st.st_ctime,
            tv_nsec: u32::try_from(st.st_ctime_nsec).unwrap_or(0),
            _reserved: 0,
        },
        stx_mtime: StatxTimestamp {
            tv_sec: st.st_mtime,
            tv_nsec: u32::try_from(st.st_mtime_nsec).unwrap_or(0),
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

/// The `struct stat` of an open descriptor.
pub fn stat_fd_kernel<C: Current>(rt: &mut C, fd: i32) -> Result<AbiStat, Errno> {
    if fd < 0 {
        return Err(Errno::EBADF);
    }
    rt.with_file(fd, |rt, file| {
        let mut st = AbiStat {
            st_nlink: 1,
            st_blksize: 4096,
            ..AbiStat::default()
        };
        file.f_op.getattr(file, rt, fd, &mut st)?;
        Ok(st)
    })
}

/// The `struct stat` of the file `pathname` names at `dirfd`.
pub fn stat_path_kernel<C: Current>(
    rt: &mut C,
    dirfd: i32,
    pathname: usize,
    flags: i32,
) -> Result<AbiStat, Errno> {
    let path = resolve_at(rt, dirfd, pathname)?;
    let mut st = AbiStat {
        st_nlink: 1,
        st_blksize: 4096,
        ..AbiStat::default()
    };
    if let Some((driver, instance_id)) = C::cdev_lookup(&path) {
        (driver.getattr)(instance_id, &mut st);
        return Ok(st);
    }
    if let Some(node) = selinuxfs_rel(&path) {
        let (mode, size) = selinuxfs_vfs::stat_selinuxfs(rt, node)?;
        st.st_ino = selinuxfs_ino(node);
        st.st_mode = mode;
        st.st_size = i64::try_from(size).map_err(|_| Errno::EOVERFLOW)?;
        return Ok(st);
    }
    if (flags & AT_SYMLINK_NOFOLLOW) == 0 {
        if let Some(id) = rt.ns_file_id(&path) {
            st.st_ino = u64::from(id?);
            st.st_mode = 0o100_444;
            return Ok(st);
        }
    }
    rt.mac_path(&path, (flags & AT_SYMLINK_NOFOLLOW) == 0, &["getattr"])?;
    if let Some(vfs) = rt.vfs() {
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
    if let Some(ref mut backend) = *RO_FS.lock() {
        if let Some(size) = backend.stat_size(&path) {
            st.st_ino = 8000;
            st.st_mode = 0o100_644;
            st.st_size = i64::try_from(size).map_err(|_| Errno::EOVERFLOW)?;
            st.st_blocks = i64::try_from(size.div_ceil(512)).map_err(|_| Errno::EOVERFLOW)?;
            return Ok(st);
        }
    }
    Err(Errno::ENOENT)
}
