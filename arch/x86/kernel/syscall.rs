//! x86-64 filesystem syscall marshalling for the disk-root profile.
//! Open file description management lives in [`super::files`].
use super::files::{
    file, overlay_errno, put_stat, Files, Result, MAX_PATH, O_APPEND, O_CLOEXEC, O_CREAT,
    O_NONBLOCK, O_PATH, O_TRUNC,
};
use super::*;
use alloc::{format, string::String};
use rusnux_overlayfs::{Open, Stat, DIR, FILE, LINK};
use rusnux_uapi::{asm_x86::unistd_64 as nr, errno::Errno, fcntl, types::StatFs};

pub(super) const AT_FDCWD: usize = fcntl::AT_FDCWD as isize as usize;
const AT_SYMLINK_NOFOLLOW: usize = fcntl::AT_SYMLINK_NOFOLLOW as usize;
const AT_REMOVEDIR: usize = 0x200;
const AT_EMPTY_PATH: usize = fcntl::AT_EMPTY_PATH as usize;
const RENAME_NOREPLACE: usize = 1;
const UTIME_NOW: i64 = 0x3fff_ffff;
const UTIME_OMIT: i64 = 0x3fff_fffe;
const OVERLAYFS_SUPER_MAGIC: i64 = 0x794c_7630;
const PROC_SUPER_MAGIC: i64 = 0x9fa0;
// Not yet listed in `rusnux_uapi::asm_x86::unistd_64` (which stops at 440).
const SYS_FCHMODAT2: usize = 452;

impl Task {
    pub(super) fn absolute(&self, fs: &Files, fd: usize, name: &str) -> Result<String> {
        if name.is_empty() {
            return Err(Errno::ENOENT.as_isize());
        }
        if name.starts_with('/') {
            return Ok(name.into());
        }
        let dir = if fd as i32 == fcntl::AT_FDCWD {
            self.cwd.path()
        } else {
            let n = &fs.get(self.fd(fd))?.node;
            if n.stat().kind() != DIR {
                return Err(Errno::ENOTDIR.as_isize());
            }
            n.path()
        };
        let path = format!("{}/{}", dir.trim_end_matches('/'), name);
        if path.len() >= MAX_PATH {
            return Err(Errno::ENAMETOOLONG.as_isize());
        }
        Ok(path)
    }

    fn pathname(&mut self, fs: &Files, fd: usize, p: usize) -> Result<String> {
        let mut buf = [0; MAX_PATH];
        let name = self.string(p, &mut buf).map_err(|e| {
            if e == Errno::E2BIG.as_isize() {
                Errno::ENAMETOOLONG.as_isize()
            } else {
                e
            }
        })?;
        self.absolute(fs, fd, name)
    }

    fn stat_at(&mut self, fs: &mut Files, fd: usize, addr: usize, flags: usize) -> Result<Stat> {
        if addr == 0 || self.vm.get::<1>(addr)?[0] == 0 {
            if flags & AT_EMPTY_PATH == 0 {
                return Err(if addr == 0 {
                    Errno::EFAULT
                } else {
                    Errno::ENOENT
                }
                .as_isize());
            }
            if fd as i32 == fcntl::AT_FDCWD {
                return Ok(fs
                    .root
                    .lookup(self.cwd.path(), true)
                    .map_err(overlay_errno)?
                    .stat());
            }
            let obj = self.fd(fd);
            if file(obj) {
                return Ok(fs.get(obj)?.node.stat());
            }
            if obj == NONE {
                return Err(Errno::EBADF.as_isize());
            }
            return Ok(Stat {
                ino: fd as u64 + 1,
                mode: if obj < 3 || obj == NULL {
                    0o20600
                } else {
                    0o10600
                },
                size: 0,
                uid: 0,
                gid: 0,
                mtime: 0,
            });
        }
        let path = self.pathname(fs, fd, addr)?;
        if matches!(path.as_str(), "/dev/null" | "/dev/tty") {
            return Ok(Stat {
                ino: if path == "/dev/null" { 4 } else { 1 },
                mode: 0o20666,
                size: 0,
                uid: 0,
                gid: 0,
                mtime: 0,
            });
        }
        Ok(fs
            .root
            .lookup(&path, flags & AT_SYMLINK_NOFOLLOW == 0)
            .map_err(overlay_errno)?
            .stat())
    }

    fn change_metadata(
        &mut self,
        fs: &mut Files,
        fd: usize,
        addr: usize,
        flags: usize,
        mode: Option<u32>,
        time: Option<u32>,
    ) -> Result<usize> {
        let by_fd =
            flags & AT_EMPTY_PATH != 0 && (addr == 0 || self.vm.get::<1>(addr)?[0] == 0);
        let node = if by_fd {
            fs.get(self.fd(fd))?.node.clone()
        } else {
            let path = self.pathname(fs, fd, addr)?;
            fs.root
                .lookup(&path, flags & AT_SYMLINK_NOFOLLOW == 0)
                .map_err(overlay_errno)?
        };
        let updated = fs
            .root
            .setattr(&node, mode, time)
            .map_err(overlay_errno)?;
        if by_fd {
            fs.get_mut(self.fd(fd))?.node = updated;
        }
        fs.sync()
    }

    /// Dispatches filesystem syscalls; `Ok(None)` delegates to process, terminal, or pipe paths.
    pub(super) fn file_call(
        &mut self,
        fs: &mut Files,
        clock: &Clock,
        [call, a, b, c, d, e, _]: [usize; 7],
    ) -> Result<Option<usize>> {
        let obj = self.fd(a);
        let fault = Errno::EFAULT.as_isize();
        let einval = Errno::EINVAL.as_isize();
        if matches!(
            call,
            nr::SYS_WRITE
                | nr::SYS_OPEN
                | nr::SYS_PWRITE64
                | nr::SYS_WRITEV
                | nr::SYS_TRUNCATE
                | nr::SYS_FTRUNCATE
                | nr::SYS_RENAME
                | nr::SYS_MKDIR
                | nr::SYS_CREAT
                | nr::SYS_SYMLINK
                | nr::SYS_OPENAT
                | nr::SYS_MKDIRAT
                | nr::SYS_RENAMEAT
                | nr::SYS_SYMLINKAT
                | nr::SYS_UTIMENSAT
                | nr::SYS_RENAMEAT2
        ) {
            fs.root.set_time(clock.seconds());
        }
        let result = match call {
            nr::SYS_OPEN | nr::SYS_CREAT | nr::SYS_OPENAT => {
                let (dir, addr, flags, mode) = match call {
                    nr::SYS_OPENAT => (a, b, c, d),
                    nr::SYS_CREAT => (AT_FDCWD, a, 1 | O_CREAT | O_TRUNC, b),
                    _ => (AT_FDCWD, a, b, c),
                };
                let path = self.pathname(fs, dir, addr)?;
                let fd = self
                    .fd
                    .iter()
                    .position(|&v| v == NONE)
                    .ok_or(Errno::EMFILE.as_isize())?;
                let obj = match path.as_str() {
                    "/dev/null" => NULL,
                    "/dev/tty" => 0,
                    _ => fs.open(&path, flags, (mode as u32) & !self.umask)?,
                };
                self.fd[fd] = obj;
                if flags & O_CLOEXEC != 0 {
                    self.cloexec |= 1 << fd;
                }
                Ok(fd)
            }
            nr::SYS_CLOSE if file(obj) => {
                let flush = fs.get(obj)?.writable();
                self.close(a)?;
                if flush {
                    fs.sync()?;
                }
                Ok(0)
            }
            nr::SYS_STAT | nr::SYS_FSTAT | nr::SYS_LSTAT | nr::SYS_NEWFSTATAT | nr::SYS_STATX => {
                let (dir, path, flags, dst) = match call {
                    nr::SYS_FSTAT => (a, 0, AT_EMPTY_PATH, b),
                    nr::SYS_NEWFSTATAT => (a, b, d, c),
                    nr::SYS_STATX => (a, b, c, e),
                    _ => (
                        AT_FDCWD,
                        a,
                        if call == nr::SYS_LSTAT {
                            AT_SYMLINK_NOFOLLOW
                        } else {
                            0
                        },
                        b,
                    ),
                };
                let st = self.stat_at(fs, dir, path, flags)?;
                put_stat(&mut self.vm, dst, st, call == nr::SYS_STATX)
            }
            nr::SYS_LSEEK if file(obj) => fs.seek(obj, b, c),
            nr::SYS_LSEEK if obj == NULL => Ok(0),
            nr::SYS_LSEEK => Err(if obj == NONE {
                Errno::EBADF
            } else {
                Errno::ESPIPE
            }
            .as_isize()),
            nr::SYS_PREAD64 if file(obj) => {
                fs.read(obj, self.vm.user(b, c, true).ok_or(fault)?, Some(d))
            }
            nr::SYS_PWRITE64 if file(obj) => {
                fs.write(obj, self.vm.user(b, c, false).ok_or(fault)?, Some(d))
            }
            nr::SYS_ACCESS | nr::SYS_FACCESSAT | nr::SYS_FACCESSAT2 => {
                let (dir, path, mode) = if call == nr::SYS_ACCESS {
                    (AT_FDCWD, a, b)
                } else {
                    (a, b, c)
                };
                if mode & !7 != 0 {
                    return Err(einval);
                }
                let st =
                    self.stat_at(fs, dir, path, if call == nr::SYS_FACCESSAT2 { d } else { 0 })?;
                if mode & 2 != 0 && rusnux_overlayfs::is_snapshot(st.ino) {
                    return Err(Errno::EROFS.as_isize());
                }
                if mode & 1 != 0 && st.kind() == FILE && st.mode & 0o111 == 0 {
                    return Err(Errno::EACCES.as_isize());
                }
                Ok(0)
            }
            nr::SYS_FCNTL if file(obj) && b == fcntl::F_GETFL as usize => Ok(fs.get(obj)?.flags),
            nr::SYS_FCNTL if file(obj) && b == fcntl::F_SETFL as usize => {
                let desc = fs.get_mut(obj)?;
                let mask = O_APPEND | O_NONBLOCK;
                desc.flags = (desc.flags & !mask) | (c & mask);
                Ok(0)
            }
            nr::SYS_FSYNC | nr::SYS_FDATASYNC => {
                fs.get(obj)?;
                fs.sync()
            }
            nr::SYS_TRUNCATE | nr::SYS_FTRUNCATE => {
                let node = if call == nr::SYS_TRUNCATE {
                    let path = self.pathname(fs, AT_FDCWD, a)?;
                    fs.root
                        .open(
                            &path,
                            Open {
                                write: true,
                                ..Default::default()
                            },
                        )
                        .map_err(overlay_errno)?
                } else {
                    let fd = fs.get(obj)?;
                    if !fd.writable() {
                        return Err(einval);
                    }
                    fd.node.clone()
                };
                fs.root.truncate(&node, b).map_err(overlay_errno)?;
                fs.sync()
            }
            nr::SYS_GETCWD => {
                let len = self.cwd.len;
                if b <= len {
                    return Err(Errno::ERANGE.as_isize());
                }
                let buf = self.vm.user(a, len + 1, true).ok_or(fault)?;
                buf[..len].copy_from_slice(&self.state.cwd.data[..len]);
                buf[len] = 0;
                Ok(len + 1)
            }
            nr::SYS_CHDIR | nr::SYS_FCHDIR => {
                let node = if call == nr::SYS_CHDIR {
                    let path = self.pathname(fs, AT_FDCWD, a)?;
                    fs.root.lookup(&path, true).map_err(overlay_errno)?
                } else {
                    fs.get(obj)?.node.clone()
                };
                if node.stat().kind() != DIR {
                    return Err(Errno::ENOTDIR.as_isize());
                }
                self.cwd.set(node.path())
            }
            nr::SYS_RENAME | nr::SYS_RENAMEAT | nr::SYS_RENAMEAT2 => {
                if call == nr::SYS_RENAMEAT2 && e & !RENAME_NOREPLACE != 0 {
                    return Err(einval);
                }
                let (dir1, p1, dir2, p2) = if call == nr::SYS_RENAME {
                    (AT_FDCWD, a, AT_FDCWD, b)
                } else {
                    (a, b, c, d)
                };
                let from = self.pathname(fs, dir1, p1)?;
                let to = self.pathname(fs, dir2, p2)?;
                fs.root
                    .rename(&from, &to, call == nr::SYS_RENAMEAT2 && e == RENAME_NOREPLACE)
                    .map_err(overlay_errno)?;
                fs.sync()
            }
            nr::SYS_MKDIR | nr::SYS_MKDIRAT => {
                let (dir, addr, mode) = if call == nr::SYS_MKDIR {
                    (AT_FDCWD, a, b)
                } else {
                    (a, b, c)
                };
                let path = self.pathname(fs, dir, addr)?;
                fs.root
                    .mkdir(&path, (mode as u32) & !self.umask)
                    .map_err(overlay_errno)?;
                fs.sync()
            }
            nr::SYS_RMDIR | nr::SYS_UNLINK | nr::SYS_UNLINKAT => {
                if call == nr::SYS_UNLINKAT && c & !AT_REMOVEDIR != 0 {
                    return Err(einval);
                }
                let path = if call == nr::SYS_UNLINKAT {
                    self.pathname(fs, a, b)?
                } else {
                    self.pathname(fs, AT_FDCWD, a)?
                };
                fs.root
                    .unlink(
                        &path,
                        call == nr::SYS_RMDIR || (call == nr::SYS_UNLINKAT && c == AT_REMOVEDIR),
                    )
                    .map_err(overlay_errno)?;
                fs.sync()
            }
            nr::SYS_SYMLINK | nr::SYS_SYMLINKAT => {
                let (dir, p) = if call == nr::SYS_SYMLINK {
                    (AT_FDCWD, b)
                } else {
                    (b, c)
                };
                let path = self.pathname(fs, dir, p)?;
                let mut buf = [0; MAX_PATH];
                let target = self.string(a, &mut buf)?;
                fs.root.symlink(&path, target).map_err(overlay_errno)?;
                fs.sync()
            }
            nr::SYS_READLINK | nr::SYS_READLINKAT => {
                let (dir, p, out, size) = if call == nr::SYS_READLINK {
                    (AT_FDCWD, a, b, c)
                } else {
                    (a, b, c, d)
                };
                if size == 0 {
                    return Err(einval);
                }
                let n = if call == nr::SYS_READLINKAT && self.vm.get::<1>(p)?[0] == 0 {
                    fs.get(self.fd(dir))?.node.clone()
                } else {
                    let path = self.pathname(fs, dir, p)?;
                    fs.root.lookup(&path, false).map_err(overlay_errno)?
                };
                if n.stat().kind() != LINK {
                    return Err(einval);
                }
                let target = n.target().map_err(overlay_errno)?;
                let count = size.min(target.len());
                self.vm.put(out, &target.as_bytes()[..count])?;
                Ok(count)
            }
            nr::SYS_CHMOD | nr::SYS_FCHMOD | nr::SYS_FCHMODAT | SYS_FCHMODAT2 => {
                if call == SYS_FCHMODAT2 && d & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW) != 0 {
                    return Err(einval);
                }
                let (fd, p, mode, flags) = match call {
                    nr::SYS_CHMOD => (AT_FDCWD, a, b, 0),
                    nr::SYS_FCHMOD => (a, 0, b, AT_EMPTY_PATH),
                    nr::SYS_FCHMODAT => (a, b, c, 0),
                    _ => (a, b, c, d),
                };
                self.change_metadata(fs, fd, p, flags, Some(mode as u32), None)
            }
            nr::SYS_UTIMENSAT => {
                if d & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW) != 0 {
                    return Err(einval);
                }
                let time = if c == 0 {
                    Some(fs.root.time())
                } else {
                    let data = self.vm.get::<32>(c)?;
                    let parse = |pair: &[u8]| -> Result<Option<u32>> {
                        let sec = i64::from_le_bytes(pair[..8].try_into().unwrap());
                        let ns = i64::from_le_bytes(pair[8..].try_into().unwrap());
                        match ns {
                            UTIME_NOW => Ok(Some(fs.root.time())),
                            UTIME_OMIT => Ok(None),
                            0..=999_999_999 => Ok(Some(
                                u32::try_from(sec).map_err(|_| Errno::EOVERFLOW.as_isize())?,
                            )),
                            _ => Err(einval),
                        }
                    };
                    let _atime = parse(&data[..16])?;
                    parse(&data[16..])?
                };
                self.change_metadata(
                    fs,
                    a,
                    b,
                    d | if b == 0 { AT_EMPTY_PATH } else { 0 },
                    None,
                    time,
                )
            }
            nr::SYS_UMASK => {
                let old = self.umask;
                self.umask = (a as u32) & 0o777;
                Ok(old as usize)
            }
            nr::SYS_STATFS | nr::SYS_FSTATFS => {
                let readonly = if call == nr::SYS_STATFS {
                    rusnux_overlayfs::is_snapshot(self.stat_at(fs, AT_FDCWD, a, 0)?.ino)
                } else {
                    fs.get(obj)?.node.read_only()
                };
                let (capacity, used, items, taken) = fs.root.usage();
                let free = ((capacity - used) / 512) as u64;
                let statfs = if readonly {
                    StatFs {
                        f_type: PROC_SUPER_MAGIC,
                        f_bsize: 4096,
                        f_fsid: [2, 0],
                        f_namelen: 255,
                        f_frsize: 4096,
                        f_flags: 1,
                        ..StatFs::default()
                    }
                } else {
                    StatFs {
                        f_type: OVERLAYFS_SUPER_MAGIC,
                        f_bsize: 512,
                        f_blocks: (capacity / 512) as u64,
                        f_bfree: free,
                        f_bavail: free,
                        f_files: items as u64,
                        f_ffree: (items - taken) as u64,
                        f_fsid: [1, 0],
                        f_namelen: 255,
                        f_frsize: 512,
                        ..StatFs::default()
                    }
                };
                let size = core::mem::size_of::<StatFs>();
                let data = self.vm.user(b, size, true).ok_or(fault)?;
                // SAFETY: `StatFs` is `#[repr(C)]` with no implicit padding (120 bytes).
                let src = unsafe {
                    core::slice::from_raw_parts(core::ptr::from_ref::<StatFs>(&statfs).cast::<u8>(), size)
                };
                data.copy_from_slice(src);
                Ok(0)
            }
            nr::SYS_SYNC => fs.sync(),
            nr::SYS_GETXATTR..=nr::SYS_FLISTXATTR => {
                match call {
                    nr::SYS_FGETXATTR | nr::SYS_FLISTXATTR => {
                        fs.get(obj)?;
                    }
                    _ => {
                        self.stat_at(
                            fs,
                            AT_FDCWD,
                            a,
                            if matches!(call, nr::SYS_LGETXATTR | nr::SYS_LLISTXATTR) {
                                AT_SYMLINK_NOFOLLOW
                            } else {
                                0
                            },
                        )?;
                    }
                }
                // This root exposes no extended attributes.
                Err(Errno::EOPNOTSUPP.as_isize())
            }
            nr::SYS_FADVISE64 => {
                if obj == NONE {
                    return Err(Errno::EBADF.as_isize());
                }
                if !file(obj) {
                    return Err(Errno::ESPIPE.as_isize());
                }
                if fs.get(obj)?.flags & O_PATH != 0 {
                    return Err(Errno::EBADF.as_isize());
                }
                if d > 5 || c > isize::MAX as usize || b > isize::MAX as usize {
                    return Err(einval);
                }
                Ok(0)
            }
            nr::SYS_GETDENTS64 => fs.dents(obj, self.vm.user(b, c, true).ok_or(fault)?),
            _ => return Ok(None),
        };
        result.map(Some)
    }
}
