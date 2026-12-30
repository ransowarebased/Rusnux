//! x86-64 file descriptors and syscall marshalling for the disk-root profile.
//! A descriptor points at a shared open description, including across fork.
use super::*;
use alloc::{format, string::String, vec::Vec};
use rusnux_ahci::Port;
use rusnux_overlayfs::{Error, Node, Open, Root, Stat, DIR, FILE, LINK};
type Result<T> = core::result::Result<T, isize>;
const FIRST: u8 = 16;
const COUNT: usize = FDS * crate::mm::SLOTS;
pub(super) const AT_FDCWD: usize = (-100isize) as usize;
const CLOEXEC: usize = 0x80000;
const O_PATH: usize = 0x200000;
const APPEND: usize = 0x400;
const NOFOLLOW: usize = 0x20000;
const DIRECTORY: usize = 0x10000;
const MAX_PATH: usize = 4096;
const LIMIT: usize = 8 << 20;

fn errno(e: Error) -> isize {
    match e {
        Error::Missing => -2,
        Error::NotDir => -20,
        Error::IsDir => -21,
        Error::Invalid => -22,
        Error::Exists => -17,
        Error::NotEmpty => -39,
        Error::Loop => -40,
        Error::Limit => -27,
        Error::NoSpace => -28,
        Error::Unsupported => -95,
        Error::CrossDevice => -18,
        Error::ReadOnly => -30,
        _ => -5,
    }
}
#[derive(Clone, Copy)]
pub(super) struct Cwd {
    data: [u8; MAX_PATH],
    len: usize,
}
impl Cwd {
    pub(super) fn root() -> Self {
        let mut data = [0; MAX_PATH];
        data[0] = b'/';
        Self { data, len: 1 }
    }
    fn path(&self) -> &str {
        core::str::from_utf8(&self.data[..self.len]).unwrap()
    }
    fn set(&mut self, path: &str) -> Result<usize> {
        if path.len() >= MAX_PATH {
            return Err(-36);
        }
        self.data[..path.len()].copy_from_slice(path.as_bytes());
        self.len = path.len();
        Ok(0)
    }
}
struct Description {
    node: Node,
    at: usize,
    flags: usize,
    entries: Option<Vec<(String, u64)>>,
}
impl Description {
    fn writable(&self) -> bool {
        self.flags & O_PATH == 0 && self.flags & 3 != 0
    }
    fn readable(&self) -> bool {
        self.flags & O_PATH == 0 && self.flags & 3 != 1
    }
}
pub(super) fn file(obj: u8) -> bool {
    (FIRST..FIRST + COUNT as u8).contains(&obj)
}
fn index(obj: u8) -> Result<usize> {
    if file(obj) {
        Ok(usize::from(obj - FIRST))
    } else {
        Err(-9)
    }
}

pub(super) struct Files {
    root: Root<Port, Port>,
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
        self.root.sync().map_err(errno)?;
        Ok(0)
    }
    pub(super) fn reclaim(&mut self, tasks: &[Task]) {
        let mut used = [false; COUNT];
        for task in tasks.iter().filter(|t| t.live()) {
            for &obj in &task.fd {
                if file(obj) {
                    used[usize::from(obj - FIRST)] = true
                }
            }
        }
        let mut flush = false;
        for (desc, busy) in self.fds.iter_mut().zip(used) {
            if !busy && desc.take().is_some_and(|d| d.writable()) {
                flush = true
            }
        }
        if flush && self.sync().is_err() {
            serial(b"FAILED save on last reference\r\n")
        }
    }
    pub(super) fn executable(&mut self, path: &str) -> Result<Vec<u8>> {
        let node = self.root.lookup(path, true).map_err(errno)?;
        if node.stat().kind() != FILE || node.stat().mode & 0o111 == 0 {
            return Err(-13);
        }
        self.root.contents(&node, LIMIT).map_err(errno)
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
                .ok_or(-8isize)?;
            let spec = core::str::from_utf8(&body[..end])
                .map_err(|_| -8isize)?
                .trim_matches([' ', '\t']);
            let mut parts = spec.splitn(2, [' ', '\t']);
            let interpreter = parts.next().ok_or(-8isize)?;
            if !interpreter.starts_with('/') || spec.contains('\0') {
                return Err(-8);
            }
            let mut argv = alloc::vec![interpreter];
            if let Some(arg) = parts.next() {
                argv.push(arg.trim_start_matches([' ', '\t']))
            }
            argv.push(path);
            argv.extend_from_slice(&args[1..]);
            if argv.len() + env.len() > elf::ARG_COUNT {
                return Err(-7);
            }
            let image = self.executable(interpreter)?;
            if image.starts_with(b"#!") {
                return Err(-40);
            }
            return elf::prepare(&mut self.spare, &image, &loader, &argv, env).ok_or(-8);
        }
        elf::prepare(&mut self.spare, &exe, &loader, args, env).ok_or(-8)
    }
    fn get(&self, obj: u8) -> Result<&Description> {
        self.fds[index(obj)?].as_ref().ok_or(-9)
    }
    fn get_mut(&mut self, obj: u8) -> Result<&mut Description> {
        self.fds[index(obj)?].as_mut().ok_or(-9)
    }
    fn open(&mut self, path: &str, flags: usize, mode: u32) -> Result<u8> {
        if flags & 3 == 3 {
            return Err(-22);
        }
        let id = self.fds.iter().position(Option::is_none).ok_or(-23isize)?;
        let node = if flags & O_PATH != 0 {
            let n = self
                .root
                .lookup(path, flags & NOFOLLOW == 0)
                .map_err(errno)?;
            if flags & DIRECTORY != 0 && n.stat().kind() != DIR {
                return Err(-20);
            }
            n
        } else {
            let create = flags & 64 != 0;
            self.root
                .open(
                    path,
                    Open {
                        write: flags & 3 != 0 || flags & 512 != 0,
                        create: create.then_some(mode),
                        exclusive: create && flags & 128 != 0,
                        no_follow: flags & NOFOLLOW != 0,
                        truncate: flags & 512 != 0,
                        directory: flags & DIRECTORY != 0,
                    },
                )
                .map_err(errno)?
        };
        if flags & (64 | 512) != 0 {
            self.sync()?;
        }
        self.fds[id] = Some(Description {
            node,
            flags: flags & !(CLOEXEC | 64 | 128 | 512),
            at: 0,
            entries: None,
        });
        Ok(FIRST + id as u8)
    }
    pub(super) fn check_map(&self, obj: u8, offset: usize, flags: usize) -> Result<()> {
        let fd = self.get(obj)?;
        if !fd.readable() || fd.node.stat().kind() != FILE {
            return Err(-13);
        }
        if flags & 3 != 2 || offset % PAGE != 0 {
            return Err(-22);
        }
        Ok(())
    }
    pub(super) fn read(&mut self, obj: u8, out: &mut [u8], pos: Option<usize>) -> Result<usize> {
        let fd = self.fds[index(obj)?].as_mut().ok_or(-9isize)?;
        if !fd.readable() {
            return Err(-9);
        }
        let at = pos.unwrap_or(fd.at);
        if at > isize::MAX as usize {
            return Err(-22);
        }
        let n = self.root.read(&fd.node, at, out).map_err(errno)?;
        if pos.is_none() {
            fd.at += n
        }
        Ok(n)
    }
    pub(super) fn write(&mut self, obj: u8, data: &[u8], pos: Option<usize>) -> Result<usize> {
        let fd = self.fds[index(obj)?].as_mut().ok_or(-9isize)?;
        if !fd.writable() {
            return Err(-9);
        }
        let at = if fd.flags & APPEND != 0 {
            fd.node.stat().size as usize
        } else {
            pos.unwrap_or(fd.at)
        };
        let n = self.root.write(&fd.node, at, data).map_err(errno)?;
        if pos.is_none() {
            fd.at = at + n
        }
        if fd.flags & 0x1000 != 0 {
            self.sync()?;
        }
        Ok(n)
    }
    fn seek(&mut self, obj: u8, off: usize, whence: usize) -> Result<usize> {
        let d = self.get_mut(obj)?;
        if d.flags & O_PATH != 0 {
            return Err(-9);
        }
        let base = match whence {
            0 => 0,
            1 => d.at,
            2 => d.node.stat().size as usize,
            _ => return Err(-22),
        };
        let at = base.checked_add_signed(off as isize).ok_or(-22isize)?;
        if at > isize::MAX as usize {
            return Err(-22);
        }
        if at == 0 {
            d.entries = None
        }
        d.at = at;
        Ok(at)
    }
    fn dents(&mut self, obj: u8, out: &mut [u8]) -> Result<usize> {
        let d = self.fds[index(obj)?].as_mut().ok_or(-9isize)?;
        if !d.readable() {
            return Err(-9);
        }
        if d.entries.is_none() {
            let mut entries = self.root.list(&d.node).map_err(errno)?;
            let parent = self
                .root
                .lookup(&format!("{}/..", d.node.path()), true)
                .map_err(errno)?;
            entries.insert(0, ("..".into(), parent.stat().ino));
            entries.insert(0, (".".into(), d.node.stat().ino));
            d.entries = Some(entries)
        }
        let entries = d.entries.as_ref().unwrap();
        let mut done = 0;
        while let Some((name, ino)) = entries.get(d.at) {
            let len = (20 + name.len()).next_multiple_of(8);
            if done + len > out.len() {
                if done == 0 {
                    return Err(-22);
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
                buf[18] = 4
            }
            buf[19..19 + name.len()].copy_from_slice(name.as_bytes());
            done += len;
            d.at += 1;
        }
        Ok(done)
    }
}

fn put_stat(vm: &mut Space, dst: usize, st: Stat, extended: bool) -> Result<usize> {
    let bytes = vm
        .user(dst, if extended { 256 } else { 144 }, true)
        .ok_or(-14isize)?;
    bytes.fill(0);
    let blocks = st.size.div_ceil(512);
    let dev: u32 = if rusnux_overlayfs::is_snapshot(st.ino) {
        2
    } else {
        1
    };
    if extended {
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
            bytes[i..i + 8].copy_from_slice(&u64::from(st.mtime).to_le_bytes())
        }
        bytes[140..144].copy_from_slice(&dev.to_le_bytes());
    } else {
        bytes[..8].copy_from_slice(&u64::from(dev).to_le_bytes());
        bytes[8..16].copy_from_slice(&st.ino.to_le_bytes());
        bytes[16..24].copy_from_slice(&1u64.to_le_bytes());
        bytes[24..28].copy_from_slice(&st.mode.to_le_bytes());
        bytes[28..32].copy_from_slice(&st.uid.to_le_bytes());
        bytes[32..36].copy_from_slice(&st.gid.to_le_bytes());
        bytes[48..56].copy_from_slice(&st.size.to_le_bytes());
        bytes[56..64].copy_from_slice(&4096u64.to_le_bytes());
        bytes[64..72].copy_from_slice(&blocks.to_le_bytes());
        for i in [72, 88, 104] {
            bytes[i..i + 8].copy_from_slice(&u64::from(st.mtime).to_le_bytes())
        }
    }
    Ok(0)
}

impl Task {
    pub(super) fn absolute(&self, fs: &Files, fd: usize, name: &str) -> Result<String> {
        if name.is_empty() {
            return Err(-2);
        }
        if name.starts_with('/') {
            return Ok(name.into());
        }
        let dir = if fd as i32 == AT_FDCWD as i32 {
            self.cwd.path()
        } else {
            let n = &fs.get(self.fd(fd))?.node;
            if n.stat().kind() != DIR {
                return Err(-20);
            }
            n.path()
        };
        let path = format!("{}/{}", dir.trim_end_matches('/'), name);
        if path.len() >= MAX_PATH {
            return Err(-36);
        }
        Ok(path)
    }
    fn pathname(&mut self, fs: &Files, fd: usize, p: usize) -> Result<String> {
        let mut buf = [0; MAX_PATH];
        let name = self
            .string(p, &mut buf)
            .map_err(|e| if e == -7 { -36 } else { e })?;
        self.absolute(fs, fd, name)
    }
    fn stat_at(&mut self, fs: &mut Files, fd: usize, addr: usize, flags: usize) -> Result<Stat> {
        if addr == 0 || self.vm.get::<1>(addr)?[0] == 0 {
            if flags & 0x1000 == 0 {
                return Err(if addr == 0 { -14 } else { -2 });
            }
            if fd as i32 == AT_FDCWD as i32 {
                return Ok(fs.root.lookup(self.cwd.path(), true).map_err(errno)?.stat());
            }
            let obj = self.fd(fd);
            if file(obj) {
                return Ok(fs.get(obj)?.node.stat());
            }
            if obj == NONE {
                return Err(-9);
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
            .lookup(&path, flags & 0x100 == 0)
            .map_err(errno)?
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
        let by_fd = flags & 0x1000 != 0 && (addr == 0 || self.vm.get::<1>(addr)?[0] == 0);
        let node = if by_fd {
            fs.get(self.fd(fd))?.node.clone()
        } else {
            let path = self.pathname(fs, fd, addr)?;
            fs.root.lookup(&path, flags & 0x100 == 0).map_err(errno)?
        };
        let updated = fs.root.setattr(&node, mode, time).map_err(errno)?;
        if by_fd {
            fs.get_mut(self.fd(fd))?.node = updated
        }
        fs.sync()
    }
    /// None delegates the call to the process, terminal or pipe paths.
    pub(super) fn file_call(
        &mut self,
        fs: &mut Files,
        clock: &Clock,
        [nr, a, b, c, d, e, _]: [usize; 7],
    ) -> Result<Option<usize>> {
        let obj = self.fd(a);
        let fault = -14isize;
        if matches!(
            nr,
            1 | 2 | 18 | 20 | 76 | 77 | 82 | 83 | 85 | 88 | 257 | 258 | 264 | 266 | 280 | 316
        ) {
            fs.root.set_time(clock.seconds());
        }
        let result = match nr {
            2 | 85 | 257 => {
                let (dir, addr, flags, mode) = match nr {
                    257 => (a, b, c, d),
                    85 => (AT_FDCWD, a, 0x241, b),
                    _ => (AT_FDCWD, a, b, c),
                };
                let path = self.pathname(fs, dir, addr)?;
                let fd = self.fd.iter().position(|&v| v == NONE).ok_or(-24isize)?;
                let obj = match path.as_str() {
                    "/dev/null" => NULL,
                    "/dev/tty" => 0,
                    _ => fs.open(&path, flags, (mode as u32) & !self.umask)?,
                };
                self.fd[fd] = obj;
                if flags & CLOEXEC != 0 {
                    self.cloexec |= 1 << fd
                }
                Ok(fd)
            }
            3 if file(obj) => {
                let flush = fs.get(obj)?.writable();
                self.close(a)?;
                if flush {
                    fs.sync()?;
                }
                Ok(0)
            }
            4 | 5 | 6 | 262 | 332 => {
                let (dir, path, flags, dst) = match nr {
                    5 => (a, 0, 0x1000, b),
                    262 => (a, b, d, c),
                    332 => (a, b, c, e),
                    _ => (AT_FDCWD, a, if nr == 6 { 0x100 } else { 0 }, b),
                };
                let st = self.stat_at(fs, dir, path, flags)?;
                put_stat(&mut self.vm, dst, st, nr == 332)
            }
            8 if file(obj) => fs.seek(obj, b, c),
            8 if obj == NULL => Ok(0),
            8 => Err(if obj == NONE { -9 } else { -29 }),
            17 if file(obj) => fs.read(obj, self.vm.user(b, c, true).ok_or(fault)?, Some(d)),
            18 if file(obj) => fs.write(obj, self.vm.user(b, c, false).ok_or(fault)?, Some(d)),
            21 | 269 | 439 => {
                let (dir, path, mode) = if nr == 21 {
                    (AT_FDCWD, a, b)
                } else {
                    (a, b, c)
                };
                if mode & !7 != 0 {
                    return Err(-22);
                }
                let st = self.stat_at(fs, dir, path, if nr == 439 { d } else { 0 })?;
                if mode & 2 != 0 && rusnux_overlayfs::is_snapshot(st.ino) {
                    return Err(-30);
                }
                if mode & 1 != 0 && st.kind() == FILE && st.mode & 0o111 == 0 {
                    return Err(-13);
                }
                Ok(0)
            }
            72 if file(obj) && b == 3 => Ok(fs.get(obj)?.flags),
            72 if file(obj) && b == 4 => {
                let desc = fs.get_mut(obj)?;
                desc.flags = (desc.flags & !(APPEND | 0x800)) | (c & (APPEND | 0x800));
                Ok(0)
            }
            74 | 75 => {
                fs.get(obj)?;
                fs.sync()
            }
            76 | 77 => {
                let node = if nr == 76 {
                    let path = self.pathname(fs, AT_FDCWD, a)?;
                    fs.root
                        .open(
                            &path,
                            Open {
                                write: true,
                                ..Default::default()
                            },
                        )
                        .map_err(errno)?
                } else {
                    let fd = fs.get(obj)?;
                    if !fd.writable() {
                        return Err(-22);
                    }
                    fd.node.clone()
                };
                fs.root.truncate(&node, b).map_err(errno)?;
                fs.sync()
            }
            79 => {
                let len = self.cwd.len;
                if b <= len {
                    return Err(-34);
                }
                let buf = self.vm.user(a, len + 1, true).ok_or(fault)?;
                buf[..len].copy_from_slice(&self.state.cwd.data[..len]);
                buf[len] = 0;
                Ok(len + 1)
            }
            80 | 81 => {
                let node = if nr == 80 {
                    let path = self.pathname(fs, AT_FDCWD, a)?;
                    fs.root.lookup(&path, true).map_err(errno)?
                } else {
                    fs.get(obj)?.node.clone()
                };
                if node.stat().kind() != DIR {
                    return Err(-20);
                }
                self.cwd.set(node.path())
            }
            82 | 264 | 316 => {
                if nr == 316 && e & !1 != 0 {
                    return Err(-22);
                }
                let (dir1, p1, dir2, p2) = if nr == 82 {
                    (AT_FDCWD, a, AT_FDCWD, b)
                } else {
                    (a, b, c, d)
                };
                let from = self.pathname(fs, dir1, p1)?;
                let to = self.pathname(fs, dir2, p2)?;
                fs.root
                    .rename(&from, &to, nr == 316 && e == 1)
                    .map_err(errno)?;
                fs.sync()
            }
            83 | 258 => {
                let (dir, addr, mode) = if nr == 83 {
                    (AT_FDCWD, a, b)
                } else {
                    (a, b, c)
                };
                let path = self.pathname(fs, dir, addr)?;
                fs.root
                    .mkdir(&path, (mode as u32) & !self.umask)
                    .map_err(errno)?;
                fs.sync()
            }
            84 | 87 | 263 => {
                if nr == 263 && c & !0x200 != 0 {
                    return Err(-22);
                }
                let path = if nr == 263 {
                    self.pathname(fs, a, b)?
                } else {
                    self.pathname(fs, AT_FDCWD, a)?
                };
                fs.root
                    .unlink(&path, nr == 84 || nr == 263 && c == 0x200)
                    .map_err(errno)?;
                fs.sync()
            }
            88 | 266 => {
                let (dir, p) = if nr == 88 { (AT_FDCWD, b) } else { (b, c) };
                let path = self.pathname(fs, dir, p)?;
                let mut buf = [0; MAX_PATH];
                let target = self.string(a, &mut buf)?;
                fs.root.symlink(&path, target).map_err(errno)?;
                fs.sync()
            }
            89 | 267 => {
                let (dir, p, out, size) = if nr == 89 {
                    (AT_FDCWD, a, b, c)
                } else {
                    (a, b, c, d)
                };
                if size == 0 {
                    return Err(-22);
                }
                let n = if nr == 267 && self.vm.get::<1>(p)?[0] == 0 {
                    fs.get(self.fd(dir))?.node.clone()
                } else {
                    let path = self.pathname(fs, dir, p)?;
                    fs.root.lookup(&path, false).map_err(errno)?
                };
                if n.stat().kind() != LINK {
                    return Err(-22);
                }
                let target = n.target().map_err(errno)?;
                let count = size.min(target.len());
                self.vm.put(out, &target.as_bytes()[..count])?;
                Ok(count)
            }
            90 | 91 | 268 | 452 => {
                if nr == 452 && d & !0x1100 != 0 {
                    return Err(-22);
                }
                let (fd, p, mode, flags) = match nr {
                    90 => (AT_FDCWD, a, b, 0),
                    91 => (a, 0, b, 0x1000),
                    268 => (a, b, c, 0),
                    _ => (a, b, c, d),
                };
                self.change_metadata(fs, fd, p, flags, Some(mode as u32), None)
            }
            280 => {
                if d & !0x1100 != 0 {
                    return Err(-22);
                }
                let time = if c == 0 {
                    Some(fs.root.time())
                } else {
                    let data = self.vm.get::<32>(c)?;
                    let parse = |pair: &[u8]| -> Result<Option<u32>> {
                        let sec = i64::from_le_bytes(pair[..8].try_into().unwrap());
                        let ns = i64::from_le_bytes(pair[8..].try_into().unwrap());
                        match ns {
                            0x3fff_ffff => Ok(Some(fs.root.time())),
                            0x3fff_fffe => Ok(None),
                            0..=999_999_999 => Ok(Some(u32::try_from(sec).map_err(|_| -75isize)?)),
                            _ => Err(-22),
                        }
                    };
                    let _atime = parse(&data[..16])?;
                    parse(&data[16..])?
                };
                self.change_metadata(fs, a, b, d | if b == 0 { 0x1000 } else { 0 }, None, time)
            }
            95 => {
                let old = self.umask;
                self.umask = (a as u32) & 0o777;
                Ok(old as usize)
            }
            137 | 138 => {
                let readonly = if nr == 137 {
                    rusnux_overlayfs::is_snapshot(self.stat_at(fs, AT_FDCWD, a, 0)?.ino)
                } else {
                    fs.get(obj)?.node.read_only()
                };
                let (capacity, used, items, taken) = fs.root.usage();
                let free = (capacity - used) / 512;
                let data = self.vm.user(b, 120, true).ok_or(fault)?;
                data.fill(0);
                let fields = if readonly {
                    [0x9fa0usize, 4096, 0, 0, 0, 0, 0, 2, 255, 4096, 1]
                } else {
                    [
                        0x794c7630usize,
                        512,
                        capacity / 512,
                        free,
                        free,
                        items,
                        items - taken,
                        1,
                        255,
                        512,
                        0,
                    ]
                };
                for (slot, value) in data.chunks_exact_mut(8).zip(fields) {
                    slot.copy_from_slice(&value.to_le_bytes());
                }
                Ok(0)
            }
            162 => fs.sync(),
            191..=196 => {
                match nr {
                    193 | 196 => {
                        fs.get(obj)?;
                    }
                    _ => {
                        self.stat_at(
                            fs,
                            AT_FDCWD,
                            a,
                            if matches!(nr, 192 | 195) { 0x100 } else { 0 },
                        )?;
                    }
                }
                // This root exposes no extended attributes.
                Err(-95)
            }
            221 => {
                if obj == NONE {
                    return Err(-9);
                }
                if !file(obj) {
                    return Err(-29);
                }
                if fs.get(obj)?.flags & O_PATH != 0 {
                    return Err(-9);
                }
                if d > 5 || c > isize::MAX as usize || b > isize::MAX as usize {
                    return Err(-22);
                }
                Ok(0)
            }
            217 => fs.dents(obj, self.vm.user(b, c, true).ok_or(fault)?),
            _ => return Ok(None),
        };
        result.map(Some)
    }
}
