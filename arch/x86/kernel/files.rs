//! Open file description table and overlayfs-backed I/O for the x86-64 disk-root profile.
//! A descriptor points at a shared open description, including across fork.
use super::*;
use alloc::{format, string::String, vec::Vec};
use rusnux_ahci::Port;
use rusnux_overlayfs::{Error, Node, Open, Root, Stat, DIR, FILE};
use rusnux_uapi::{
    asm_generic::fcntl,
    errno::Errno,
    linux::fs::{SEEK_CUR, SEEK_END, SEEK_SET},
    types::{LinuxDirent64, MmapFlags},
};

pub(super) type Result<T> = core::result::Result<T, isize>;

const FIRST: u8 = 16;
const COUNT: usize = FDS * crate::mm::SLOTS;
pub(super) const MAX_PATH: usize = 4096;
const LIMIT: usize = 8 << 20;

// `open` flags as register values.
pub(super) const O_ACCMODE: usize = fcntl::O_ACCMODE as usize;
pub(super) const O_CREAT: usize = fcntl::O_CREAT as usize;
pub(super) const O_EXCL: usize = fcntl::O_EXCL as usize;
pub(super) const O_TRUNC: usize = fcntl::O_TRUNC as usize;
pub(super) const O_APPEND: usize = fcntl::O_APPEND as usize;
pub(super) const O_NONBLOCK: usize = fcntl::O_NONBLOCK as usize;
pub(super) const O_DSYNC: usize = fcntl::O_DSYNC as usize;
pub(super) const O_DIRECTORY: usize = fcntl::O_DIRECTORY as usize;
pub(super) const O_NOFOLLOW: usize = fcntl::O_NOFOLLOW as usize;
pub(super) const O_CLOEXEC: usize = fcntl::O_CLOEXEC as usize;
pub(super) const O_PATH: usize = fcntl::O_PATH as usize;

const DT_DIR: u8 = 4;

pub(super) fn overlay_errno(e: Error) -> isize {
    match e {
        Error::Missing => Errno::ENOENT,
        Error::NotDir => Errno::ENOTDIR,
        Error::IsDir => Errno::EISDIR,
        Error::Invalid => Errno::EINVAL,
        Error::Exists => Errno::EEXIST,
        Error::NotEmpty => Errno::ENOTEMPTY,
        Error::Loop => Errno::ELOOP,
        Error::Limit => Errno::EFBIG,
        Error::NoSpace => Errno::ENOSPC,
        Error::Unsupported => Errno::EOPNOTSUPP,
        Error::CrossDevice => Errno::EXDEV,
        Error::ReadOnly => Errno::EROFS,
        _ => Errno::EIO,
    }
    .as_isize()
}

#[derive(Clone, Copy)]
pub(super) struct Cwd {
    pub(super) data: [u8; MAX_PATH],
    pub(super) len: usize,
}

impl Cwd {
    pub(super) fn root() -> Self {
        let mut data = [0; MAX_PATH];
        data[0] = b'/';
        Self { data, len: 1 }
    }

    pub(super) fn path(&self) -> &str {
        core::str::from_utf8(&self.data[..self.len]).unwrap()
    }

    pub(super) fn set(&mut self, path: &str) -> Result<usize> {
        if path.len() >= MAX_PATH {
            return Err(Errno::ENAMETOOLONG.as_isize());
        }
        self.data[..path.len()].copy_from_slice(path.as_bytes());
        self.len = path.len();
        Ok(0)
    }
}

pub(super) struct Description {
    pub(super) node: Node,
    at: usize,
    pub(super) flags: usize,
    entries: Option<Vec<(String, u64)>>,
}

impl Description {
    pub(super) fn writable(&self) -> bool {
        self.flags & O_PATH == 0 && self.flags & O_ACCMODE != 0
    }

    fn readable(&self) -> bool {
        self.flags & O_PATH == 0 && self.flags & O_ACCMODE != 1
    }
}

pub(super) fn file(obj: u8) -> bool {
    (FIRST..FIRST + COUNT as u8).contains(&obj)
}

fn index(obj: u8) -> Result<usize> {
    if file(obj) {
        Ok(usize::from(obj - FIRST))
    } else {
        Err(Errno::EBADF.as_isize())
    }
}

pub(super) struct Files {
    pub(super) root: Root<Port, Port>,
    fds: Vec<Option<Description>>,
    pub(super) spare: Space,
}

impl Files {
    pub(super) fn mount(clock: &Clock) -> Self {
        let root = setup::mount(clock);
        let fds = core::iter::repeat_with(|| None).take(COUNT).collect();
        Self {
            root,
            fds,
            // SAFETY: this final slot is reserved for exec and is outside the task array.
            spare: unsafe { Space::install(crate::mm::SLOTS) },
        }
    }

    pub(super) fn sync(&mut self) -> Result<usize> {
        self.root.sync().map_err(overlay_errno)?;
        Ok(0)
    }

    pub(super) fn reclaim(&mut self, tasks: &[Task]) {
        let mut used = [false; COUNT];
        for task in tasks.iter().filter(|t| t.live()) {
            for &obj in &task.fd {
                if file(obj) {
                    used[usize::from(obj - FIRST)] = true;
                }
            }
        }
        let mut flush = false;
        for (desc, busy) in self.fds.iter_mut().zip(used) {
            if !busy && desc.take().is_some_and(|d| d.writable()) {
                flush = true;
            }
        }
        if flush && self.sync().is_err() {
            serial(b"FAILED save on last reference\r\n");
        }
    }

    pub(super) fn executable(&mut self, path: &str) -> Result<Vec<u8>> {
        let node = self.root.lookup(path, true).map_err(overlay_errno)?;
        if node.stat().kind() != FILE || node.stat().mode & 0o111 == 0 {
            return Err(Errno::EACCES.as_isize());
        }
        self.root.contents(&node, LIMIT).map_err(overlay_errno)
    }

    pub(super) fn prepare(
        &mut self,
        path: &str,
        args: &[&str],
        env: &[&str],
    ) -> Result<(usize, usize)> {
        let exe = self.executable(path)?;
        let loader = self.executable(elf::LOADER_PATH)?;
        self.spare.reset();
        if let Some(body) = exe.strip_prefix(b"#!") {
            let end = body
                .iter()
                .take(254)
                .position(|&ch| ch == b'\n')
                .ok_or(Errno::ENOEXEC.as_isize())?;
            let spec = core::str::from_utf8(&body[..end])
                .map_err(|_| Errno::ENOEXEC.as_isize())?
                .trim_matches([' ', '\t']);
            let mut parts = spec.splitn(2, [' ', '\t']);
            let interpreter = parts.next().ok_or(Errno::ENOEXEC.as_isize())?;
            if !interpreter.starts_with('/') || spec.contains('\0') {
                return Err(Errno::ENOEXEC.as_isize());
            }
            let mut argv = alloc::vec![interpreter];
            if let Some(arg) = parts.next() {
                argv.push(arg.trim_start_matches([' ', '\t']));
            }
            argv.push(path);
            argv.extend_from_slice(&args[1..]);
            if argv.len() + env.len() > elf::ARG_COUNT {
                return Err(Errno::E2BIG.as_isize());
            }
            let image = self.executable(interpreter)?;
            if image.starts_with(b"#!") {
                return Err(Errno::ELOOP.as_isize());
            }
            return elf::prepare(&mut self.spare, &image, &loader, &argv, env)
                .ok_or(Errno::ENOEXEC.as_isize());
        }
        elf::prepare(&mut self.spare, &exe, &loader, args, env).ok_or(Errno::ENOEXEC.as_isize())
    }

    pub(super) fn get(&self, obj: u8) -> Result<&Description> {
        self.fds[index(obj)?].as_ref().ok_or(Errno::EBADF.as_isize())
    }

    pub(super) fn get_mut(&mut self, obj: u8) -> Result<&mut Description> {
        self.fds[index(obj)?].as_mut().ok_or(Errno::EBADF.as_isize())
    }

    pub(super) fn open(&mut self, path: &str, flags: usize, mode: u32) -> Result<u8> {
        if flags & O_ACCMODE == O_ACCMODE {
            return Err(Errno::EINVAL.as_isize());
        }
        let id = self
            .fds
            .iter()
            .position(Option::is_none)
            .ok_or(Errno::ENFILE.as_isize())?;
        let node = if flags & O_PATH != 0 {
            let n = self
                .root
                .lookup(path, flags & O_NOFOLLOW == 0)
                .map_err(overlay_errno)?;
            if flags & O_DIRECTORY != 0 && n.stat().kind() != DIR {
                return Err(Errno::ENOTDIR.as_isize());
            }
            n
        } else {
            let create = flags & O_CREAT != 0;
            self.root
                .open(
                    path,
                    Open {
                        write: flags & O_ACCMODE != 0 || flags & O_TRUNC != 0,
                        create: create.then_some(mode),
                        exclusive: create && flags & O_EXCL != 0,
                        no_follow: flags & O_NOFOLLOW != 0,
                        truncate: flags & O_TRUNC != 0,
                        directory: flags & O_DIRECTORY != 0,
                    },
                )
                .map_err(overlay_errno)?
        };
        if flags & (O_CREAT | O_TRUNC) != 0 {
            self.sync()?;
        }
        self.fds[id] = Some(Description {
            node,
            flags: flags & !(O_CLOEXEC | O_CREAT | O_EXCL | O_TRUNC),
            at: 0,
            entries: None,
        });
        Ok(FIRST + id as u8)
    }

    pub(super) fn check_map(&self, obj: u8, offset: usize, flags: usize) -> Result<()> {
        let fd = self.get(obj)?;
        if !fd.readable() || fd.node.stat().kind() != FILE {
            return Err(Errno::EACCES.as_isize());
        }
        if (flags as u32 & MmapFlags::TYPE_MASK) != MmapFlags::PRIVATE || offset % PAGE != 0 {
            return Err(Errno::EINVAL.as_isize());
        }
        Ok(())
    }

    pub(super) fn read(&mut self, obj: u8, out: &mut [u8], pos: Option<usize>) -> Result<usize> {
        let fd = self.fds[index(obj)?].as_mut().ok_or(Errno::EBADF.as_isize())?;
        if !fd.readable() {
            return Err(Errno::EBADF.as_isize());
        }
        let at = pos.unwrap_or(fd.at);
        if at > isize::MAX as usize {
            return Err(Errno::EINVAL.as_isize());
        }
        let n = self.root.read(&fd.node, at, out).map_err(overlay_errno)?;
        if pos.is_none() {
            fd.at += n;
        }
        Ok(n)
    }

    pub(super) fn write(&mut self, obj: u8, data: &[u8], pos: Option<usize>) -> Result<usize> {
        let fd = self.fds[index(obj)?].as_mut().ok_or(Errno::EBADF.as_isize())?;
        if !fd.writable() {
            return Err(Errno::EBADF.as_isize());
        }
        let at = if fd.flags & O_APPEND != 0 {
            fd.node.stat().size as usize
        } else {
            pos.unwrap_or(fd.at)
        };
        let n = self.root.write(&fd.node, at, data).map_err(overlay_errno)?;
        if pos.is_none() {
            fd.at = at + n;
        }
        if fd.flags & O_DSYNC != 0 {
            self.sync()?;
        }
        Ok(n)
    }

    pub(super) fn seek(&mut self, obj: u8, off: usize, whence: usize) -> Result<usize> {
        let d = self.get_mut(obj)?;
        if d.flags & O_PATH != 0 {
            return Err(Errno::EBADF.as_isize());
        }
        let base = match whence as i32 {
            SEEK_SET => 0,
            SEEK_CUR => d.at,
            SEEK_END => d.node.stat().size as usize,
            _ => return Err(Errno::EINVAL.as_isize()),
        };
        let at = base
            .checked_add_signed(off as isize)
            .ok_or(Errno::EINVAL.as_isize())?;
        if at > isize::MAX as usize {
            return Err(Errno::EINVAL.as_isize());
        }
        if at == 0 {
            d.entries = None;
        }
        d.at = at;
        Ok(at)
    }

    pub(super) fn dents(&mut self, obj: u8, out: &mut [u8]) -> Result<usize> {
        let d = self.fds[index(obj)?].as_mut().ok_or(Errno::EBADF.as_isize())?;
        if !d.readable() {
            return Err(Errno::EBADF.as_isize());
        }
        if d.entries.is_none() {
            let mut entries = self.root.list(&d.node).map_err(overlay_errno)?;
            let parent = self
                .root
                .lookup(&format!("{}/..", d.node.path()), true)
                .map_err(overlay_errno)?;
            entries.insert(0, ("..".into(), parent.stat().ino));
            entries.insert(0, (".".into(), d.node.stat().ino));
            d.entries = Some(entries);
        }
        let entries = d.entries.as_ref().unwrap();
        let mut done = 0;
        while let Some((name, ino)) = entries.get(d.at) {
            let len = LinuxDirent64::record_len(name.len());
            if done + len > out.len() {
                if done == 0 {
                    return Err(Errno::EINVAL.as_isize());
                }
                break;
            }
            let buf = &mut out[done..done + len];
            buf.fill(0);
            buf[..8].copy_from_slice(&ino.to_le_bytes());
            buf[8..16].copy_from_slice(&(d.at + 1).to_le_bytes());
            buf[16..18].copy_from_slice(&(len as u16).to_le_bytes());
            // DT_UNKNOWN allows callers to request type information via fstatat.
            if d.at < 2 {
                buf[18] = DT_DIR;
            }
            let hdr = LinuxDirent64::HEADER_SIZE;
            buf[hdr..hdr + name.len()].copy_from_slice(name.as_bytes());
            done += len;
            d.at += 1;
        }
        Ok(done)
    }
}

pub(super) fn put_stat(vm: &mut Space, dst: usize, st: Stat, extended: bool) -> Result<usize> {
    let blocks = st.size.div_ceil(512);
    let dev: u32 = if rusnux_overlayfs::is_snapshot(st.ino) {
        2
    } else {
        1
    };
    if extended {
        let bytes = vm.user(dst, 256, true).ok_or(Errno::EFAULT.as_isize())?;
        bytes.fill(0);
        // Linux `struct statx` layout (identical on x86-64 and AArch64).
        bytes[..4].copy_from_slice(&0x7ffu32.to_le_bytes());
        bytes[4..8].copy_from_slice(&4096u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&1u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&st.uid.to_le_bytes());
        bytes[24..28].copy_from_slice(&st.gid.to_le_bytes());
        bytes[28..30].copy_from_slice(&(st.mode as u16).to_le_bytes());
        bytes[32..40].copy_from_slice(&st.ino.to_le_bytes());
        bytes[40..48].copy_from_slice(&st.size.to_le_bytes());
        bytes[48..56].copy_from_slice(&blocks.to_le_bytes());
        for i in [64, 96, 112] {
            bytes[i..i + 8].copy_from_slice(&u64::from(st.mtime).to_le_bytes());
        }
        bytes[140..144].copy_from_slice(&dev.to_le_bytes());
        Ok(0)
    } else {
        let mtime = i64::from(st.mtime);
        abi::write_stat(
            vm,
            dst,
            rusnux_uapi::types::Stat {
                st_dev: u64::from(dev),
                st_ino: st.ino,
                st_mode: st.mode,
                st_nlink: 1,
                st_uid: st.uid,
                st_gid: st.gid,
                st_size: st.size as i64,
                st_blksize: 4096,
                st_blocks: blocks as i64,
                st_atime: mtime,
                st_mtime: mtime,
                st_ctime: mtime,
                ..rusnux_uapi::types::Stat::default()
            },
        )
    }
}
