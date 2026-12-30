//! Preemptive x86-64 processes and Linux syscall subset for trusted guests.
mod abi;
pub(crate) mod console;
#[cfg(feature = "disk-root")]
mod files;
mod io;
mod sched;
#[cfg(feature = "disk-root")]
mod setup;
mod signal_boot;
#[cfg(feature = "disk-root")]
mod syscall;
pub(crate) use abi::Clock;
use entry::Context;
use io::{Io, FDS, LIB, NONE};
pub(crate) use sched::run;
const NULL: u8 = 254;
const BLOCK: isize = -4096;
mod elf;
use crate::{
    entry, halt, hex,
    mm::{Space, BASE, END, PAGE},
    serial,
};

#[cfg(feature = "disk-root")]
use files::{file, Cwd, Files};
#[cfg(feature = "disk-root")]
use rusnux_uapi::types::FutexOp;
use rusnux_uapi::{
    errno::Errno,
    fcntl,
    types::{MmapFlags, MmapProt, UTS_FIELD_LEN},
};

#[cfg(not(feature = "disk-root"))]
include!(env!("RUSNUX_X86_FIXTURES"));

const HEAP: usize = BASE + 0x800000;
const POOL: usize = BASE + 0xc00000;
const TOP: usize = END - 0x200000;
struct Task {
    vm: Space,
    state: State,
}
#[derive(Clone, Copy)]
struct State {
    ctx: Context,
    fs: usize,
    fd: [u8; FDS],
    cloexec: usize,
    pid: usize,
    parent: usize,
    group: usize,
    zombie: Option<usize>,
    blocked: bool,
    poll_until: u64,
    signals: signal_boot::Signals,
    reg: abi::Registration,
    brk: usize,
    next: usize,
    #[cfg(not(feature = "disk-root"))]
    offset: Option<usize>,
    #[cfg(feature = "disk-root")]
    cwd: Cwd,
    #[cfg(feature = "disk-root")]
    umask: u32,
    calls: usize,
}
impl State {
    fn fresh() -> Self {
        let mut fd = [NONE; FDS];
        fd[..3].copy_from_slice(&[0, 1, 2]);
        Self {
            ctx: Context::new(0, 0),
            fs: 0,
            fd,
            cloexec: 0,
            pid: 0,
            parent: 0,
            group: 1,
            zombie: None,
            blocked: false,
            poll_until: 0,
            signals: signal_boot::Signals::new(),
            reg: Default::default(),
            brk: HEAP,
            next: POOL,
            #[cfg(not(feature = "disk-root"))]
            offset: None,
            #[cfg(feature = "disk-root")]
            cwd: Cwd::root(),
            #[cfg(feature = "disk-root")]
            umask: 0o022,
            calls: 0,
        }
    }
}
impl core::ops::Deref for Task {
    type Target = State;
    fn deref(&self) -> &State {
        &self.state
    }
}
impl core::ops::DerefMut for Task {
    fn deref_mut(&mut self) -> &mut State {
        &mut self.state
    }
}
impl Task {
    fn live(&self) -> bool {
        self.pid != 0 && self.zombie.is_none()
    }
    fn string<'a>(&mut self, addr: usize, buf: &'a mut [u8]) -> Result<&'a str, isize> {
        let fault = Errno::EFAULT.as_isize();
        for i in 0..buf.len() {
            let p = addr.checked_add(i).ok_or(fault)?;
            let byte = self.vm.user(p, 1, false).ok_or(fault)?[0];
            if byte == 0 {
                return core::str::from_utf8(&buf[..i]).map_err(|_| Errno::EINVAL.as_isize());
            }
            buf[i] = byte;
        }
        Err(Errno::E2BIG.as_isize())
    }
    // Copy argv and envp while the caller still owns its address space.
    fn exec(&mut self, _io: &mut Io, path: usize, argv: usize, envp: usize) -> Result<(), isize> {
        let mut name = [0; 4096];
        let path = self.string(path, &mut name)?;
        #[cfg(not(feature = "disk-root"))]
        let exe = PROGRAMS
            .iter()
            .find(|(p, _)| *p == path)
            .ok_or(Errno::ENOENT.as_isize())?
            .1;
        let mut buf = [[0; elf::ARG_LEN]; elf::ARG_COUNT];
        let mut slots = buf.iter_mut();
        let mut strings = [""; elf::ARG_COUNT];
        let mut count = 0;
        let mut argc = 0;
        for mut vector in [argv, envp] {
            argc = count;
            while vector != 0 {
                let p = usize::from_le_bytes(
                    self.vm
                        .user(vector, 8, false)
                        .ok_or(Errno::EFAULT.as_isize())?
                        .try_into()
                        .unwrap(),
                );
                if p == 0 {
                    break;
                }
                let slot = slots.next().ok_or(Errno::E2BIG.as_isize())?;
                strings[count] = self.string(p, slot)?;
                count += 1;
                vector += 8;
            }
        }
        if argc == 0 {
            return Err(Errno::EINVAL.as_isize());
        }
        #[cfg(feature = "disk-root")]
        let (ip, sp) = {
            let path = self.absolute(&_io.files, syscall::AT_FDCWD, path)?;
            _io.files
                .prepare(&path, &strings[..argc], &strings[argc..count])?
        };
        self.state.reg.release(&mut self.vm, self.state.pid);
        #[cfg(feature = "disk-root")]
        {
            core::mem::swap(&mut self.vm, &mut _io.files.spare);
            self.vm.activate();
        }
        #[cfg(not(feature = "disk-root"))]
        self.vm.reset();
        self.brk = HEAP;
        self.next = POOL;
        self.fs = 0;
        self.reg = Default::default();
        self.signals.exec();
        for fd in 0..FDS {
            if self.cloexec & (1 << fd) != 0 {
                let _ = self.close(fd);
            }
        }
        #[cfg(not(feature = "disk-root"))]
        let (ip, sp) = elf::prepare(
            &mut self.vm,
            exe,
            LOADER,
            &strings[..argc],
            &strings[argc..count],
        )
        .expect("invalid embedded program");
        self.ctx = Context::new(ip, sp);
        Ok(())
    }
    fn write(&mut self, io: &mut Io, fd: usize, p: usize, n: usize) -> Result<usize, isize> {
        let obj = self.fd(fd);
        let result = io.write(
            obj,
            self.vm.user(p, n, false).ok_or(Errno::EFAULT.as_isize())?,
        );
        if result == Err(Errno::EPIPE.as_isize()) {
            self.signals.send(13);
        }
        result
    }
    fn call(
        &mut self,
        io: &mut Io,
        clock: &Clock,
        [nr, a, b, c, d, e, f]: [usize; 7],
    ) -> Result<usize, isize> {
        #[cfg(feature = "disk-root")]
        if let Some(result) = self.file_call(&mut io.files, clock, [nr, a, b, c, d, e, f])? {
            return Ok(result);
        }
        let fault = Errno::EFAULT.as_isize();
        let einval = Errno::EINVAL.as_isize();
        let ebadf = Errno::EBADF.as_isize();
        let wx = MmapProt::WRITE | MmapProt::EXEC;
        match nr {
            3 => self.close(a),
            7 => self.poll_fds(io, clock, a, b, c as i32),
            #[cfg(feature = "disk-root")]
            96 => clock.gettimeofday(&mut self.vm, a, b),
            #[cfg(feature = "disk-root")]
            52 if self.fd(a) == NONE => Err(ebadf),
            #[cfg(feature = "disk-root")]
            52 => Err(Errno::ENOTSOCK.as_isize()),
            #[cfg(feature = "disk-root")]
            41 => Err(Errno::EAFNOSUPPORT.as_isize()), // No socket family is registered on this target yet.
            #[cfg(feature = "disk-root")]
            157 if a == 23 && b <= 40 => Ok(0), // execve grants no file capabilities.
            #[cfg(feature = "disk-root")]
            157 => Err(einval),
            #[cfg(feature = "disk-root")]
            302 if (a == 0 || a == self.pid) && matches!(b, 4 | 6 | 7) && c == 0 => {
                let limit = match b {
                    4 => 0,
                    6 => crate::mm::SLOTS,
                    _ => FDS,
                };
                if d != 0 {
                    let limits = self.vm.user(d, 16, true).ok_or(fault)?;
                    limits[..8].copy_from_slice(&limit.to_le_bytes());
                    limits[8..].copy_from_slice(&limit.to_le_bytes());
                }
                Ok(0)
            }
            130 => self.state.signals.suspend(&mut self.vm, a, b),
            13 => self.state.signals.action(&mut self.vm, a, b, c, d),
            14 => self.state.signals.mask(&mut self.vm, a, b, c, d),
            228 => clock.read(&mut self.vm, a, b),
            273 => {
                if b != 24 {
                    return Err(einval);
                }
                self.reg.robust = a;
                Ok(0)
            }
            274 if a == 0 || a == self.pid => {
                self.vm.put(b, &self.state.reg.robust.to_le_bytes())?;
                self.vm.put(c, &24usize.to_le_bytes())?;
                Ok(0)
            }
            318 => {
                if c & !7 != 0 || c & 6 == 6 {
                    return Err(einval);
                }
                if b == 0 {
                    return Ok(0);
                }
                abi::random(self.vm.user(a, b.min(4096), true).ok_or(fault)?)
            }
            334 => self.state.reg.register(&mut self.vm, a, b, c, d),
            22 | 293 => io.pipe(self, a, if nr == 293 { b } else { 0 }),
            32 => self.dup(a, 0, false, false),
            33 => self.dup(a, b, true, false),
            292 if a != b && c & !(fcntl::O_CLOEXEC as usize) == 0 => {
                self.dup(a, b, true, c != 0)
            }
            72 if self.fd(a) != NONE => match b as i32 {
                0 | fcntl::F_DUPFD_CLOEXEC => {
                    self.dup(a, c, false, b as i32 == fcntl::F_DUPFD_CLOEXEC)
                }
                fcntl::F_GETFD => Ok((self.cloexec >> a) & 1),
                fcntl::F_SETFD => {
                    self.cloexec = (self.cloexec & !(1 << a)) | ((c & 1) << a);
                    Ok(0)
                }
                fcntl::F_GETFL => Ok(match self.fd(a) {
                    0 | LIB => 0,
                    1 | 2 => 1,
                    v => (v & 1) as usize,
                }),
                _ => Err(einval),
            },
            72 => Err(ebadf),
            16 if self.fd(a) < 3 => io.ioctl(&mut self.vm, b, c),
            0 if self.fd(a) != LIB => io.read(self.fd(a), self.vm.user(b, c, true).ok_or(fault)?),
            24 => Ok(0),
            218 => {
                self.reg.clear_tid = a;
                Ok(self.pid)
            }
            39 | 186 => Ok(self.pid),
            110 => Ok(self.parent),
            111 => Ok(self.group),
            121 if a == 0 || a == self.pid => Ok(self.group),
            102 | 104 | 107 | 108 => Ok(0),
            #[cfg(not(feature = "disk-root"))]
            79 => {
                if b < 2 {
                    return Err(Errno::ERANGE.as_isize());
                }
                self.vm
                    .user(a, 2, true)
                    .ok_or(fault)?
                    .copy_from_slice(b"/\0");
                Ok(2)
            }
            63 => {
                let uts = self.vm.user(a, UTS_FIELD_LEN * 6, true).ok_or(fault)?;
                uts.fill(0);
                for (field, s) in uts.chunks_mut(UTS_FIELD_LEN).zip([
                    "Rusnux",
                    "localhost",
                    "0.1",
                    "x86 bring-up",
                    "x86_64",
                    "localdomain",
                ]) {
                    field[..s.len()].copy_from_slice(s.as_bytes());
                }
                Ok(0)
            }
            1 => self.write(io, a, b, c),
            20 => {
                if c > 64 {
                    return Err(einval);
                }
                let mut total = 0;
                for i in 0..c {
                    let v = self
                        .vm
                        .user(b.checked_add(i * 16).ok_or(fault)?, 16, false)
                        .ok_or(fault)?;
                    let p = usize::from_le_bytes(v[..8].try_into().unwrap());
                    let n = usize::from_le_bytes(v[8..].try_into().unwrap());
                    match self.write(io, a, p, n) {
                        Ok(written) => {
                            total += written;
                            if written != n {
                                break;
                            }
                        }
                        Err(_) if total != 0 => break,
                        Err(e) => return Err(e),
                    }
                }
                Ok(total)
            }
            12 => {
                if (HEAP..=POOL).contains(&a) {
                    if a > self.brk {
                        self.vm
                            .map(self.state.brk, a - self.state.brk, 3)
                            .ok_or(Errno::ENOMEM.as_isize())?;
                    }
                    self.brk = a;
                }
                Ok(self.brk)
            }
            158 if a == 0x1002 && (BASE..END).contains(&b) => {
                self.fs = b;
                Ok(0)
            }
            #[cfg(not(feature = "disk-root"))]
            257 | 2 => {
                let path = if nr == 257 { b } else { a };
                let mut buf = [0; 256];
                let mut len = 0;
                for ch in &mut buf {
                    *ch = self
                        .vm
                        .user(path.checked_add(len).ok_or(fault)?, 1, false)
                        .ok_or(fault)?[0];
                    if *ch == 0 {
                        break;
                    }
                    len += 1;
                }
                let obj = if &buf[..len] == b"/dev/null" {
                    NULL
                } else if &buf[..len] == b"/dev/tty" {
                    0
                } else if !matches!(
                    &buf[..len],
                    b"/lib/x86_64-linux-gnu/libc.so.6"
                        | b"/usr/lib/x86_64-linux-gnu/libc.so.6"
                        | b"/lib64/libc.so.6"
                ) {
                    return Err(Errno::ENOENT.as_isize());
                } else {
                    if self.offset.is_some() {
                        return Err(Errno::EMFILE.as_isize());
                    }
                    LIB
                };
                let fd = self
                    .fd
                    .iter()
                    .position(|&v| v == NONE)
                    .ok_or(Errno::EMFILE.as_isize())?;
                self.fd[fd] = obj;
                if obj == LIB {
                    self.offset = Some(0);
                }
                if (if nr == 257 { c } else { b }) & (fcntl::O_CLOEXEC as usize) != 0 {
                    self.cloexec |= 1 << fd;
                }
                Ok(fd)
            }
            #[cfg(not(feature = "disk-root"))]
            0 | 17 if self.fd(a) == LIB => {
                let pos = self.state.offset.as_mut().ok_or(ebadf)?;
                let at = if nr == 17 { d } else { *pos };
                let n = c.min(LIBC.len().saturating_sub(at));
                if n != 0 {
                    self.vm
                        .user(b, n, true)
                        .ok_or(fault)?
                        .copy_from_slice(&LIBC[at..at + n]);
                }
                if nr == 0 {
                    *pos += n;
                }
                Ok(n)
            }

            // sendfile requires an input backed by a regular file.
            40 if self.fd(b) == NONE || self.fd(a) == NONE => Err(ebadf),
            40 if self.fd(b) != LIB => Err(einval),
            #[cfg(not(feature = "disk-root"))]
            4 | 6 | 262 if nr != 262 || self.vm.user(b, 1, false).ok_or(fault)?[0] != 0 => {
                let mut buf = [0; 256];
                let name = self.string(if nr == 262 { b } else { a }, &mut buf)?;
                let (ino, mode, size) = if name == "/" || name == "/bin" || name == "/usr/bin" {
                    (1usize, 0o40755u32, 0usize)
                } else if let Some((i, (_, file))) =
                    PROGRAMS.iter().enumerate().find(|(_, (p, _))| *p == name)
                {
                    (i + 10, 0o100755, file.len())
                } else {
                    return Err(Errno::ENOENT.as_isize());
                };
                let stat = self
                    .vm
                    .user(if nr == 262 { c } else { b }, 144, true)
                    .ok_or(fault)?;
                stat.fill(0);
                stat[..8].copy_from_slice(&1u64.to_le_bytes());
                stat[8..16].copy_from_slice(&ino.to_le_bytes());
                stat[16..24].copy_from_slice(&1u64.to_le_bytes());
                stat[24..28].copy_from_slice(&mode.to_le_bytes());
                stat[48..56].copy_from_slice(&size.to_le_bytes());
                Ok(0)
            }
            5 | 262 => {
                if nr == 262 && self.vm.user(b, 1, false).ok_or(fault)?[0] != 0 {
                    return Err(Errno::ENOENT.as_isize());
                }
                let dest = if nr == 5 { b } else { c };
                let obj = self.fd(a);
                let stat = self.vm.user(dest, 144, true).ok_or(fault)?;
                stat.fill(0);
                stat[0..8].copy_from_slice(&1u64.to_le_bytes());
                stat[8..16].copy_from_slice(&(a + 1).to_le_bytes());
                stat[16..24].copy_from_slice(&1u64.to_le_bytes());
                let mode: u32 = match obj {
                    #[cfg(not(feature = "disk-root"))]
                    LIB => {
                        stat[48..56].copy_from_slice(&LIBC.len().to_le_bytes());
                        0o100444
                    }
                    0..=2 | NULL => 0o20600,
                    NONE => return Err(ebadf),
                    _ => 0o10600,
                };
                stat[24..28].copy_from_slice(&mode.to_le_bytes());
                stat[56..64].copy_from_slice(&4096u64.to_le_bytes());
                Ok(0)
            }
            9 => {
                let enomem = Errno::ENOMEM.as_isize();
                let len = b.checked_next_multiple_of(PAGE).ok_or(enomem)?;
                let fixed = (d as u32) & MmapFlags::FIXED != 0;
                let anon = (d as u32) & MmapFlags::ANONYMOUS != 0;
                let addr = if fixed { a } else { self.next };
                let end = addr.checked_add(len).ok_or(enomem)?;
                if addr < POOL
                    || addr % PAGE != 0
                    || end > TOP
                    || len == 0
                    || (c as u32) & wx == wx
                {
                    #[cfg(feature = "disk-root")]
                    {
                        serial(b"mmap rejected ");
                        for v in [a, b, c, d, e, f, addr, end, TOP] {
                            hex(v);
                        }
                        serial(b"errno -12\r\n");
                    }
                    return Err(enomem);
                }
                #[cfg(feature = "disk-root")]
                if !anon {
                    io.files.check_map(self.fd(e), f, d)?;
                }
                #[cfg(not(feature = "disk-root"))]
                if !anon
                    && (self.fd(e) != LIB
                        || self.offset.is_none()
                        || f >= LIBC.len()
                        || f % PAGE != 0)
                {
                    return Err(ebadf);
                }
                self.vm.map(addr, len, c).ok_or(einval)?;
                #[cfg(feature = "disk-root")]
                let obj = self.fd(e);
                let dst = self.vm.bytes(addr, len).ok_or(fault)?;
                dst.fill(0);
                #[cfg(feature = "disk-root")]
                if !anon {
                    io.files.read(obj, dst, Some(f))?;
                }
                #[cfg(not(feature = "disk-root"))]
                if !anon {
                    let n = len.min(LIBC.len() - f);
                    dst[..n].copy_from_slice(&LIBC[f..f + n]);
                }
                self.next = self.next.max(end);
                Ok(addr)
            }
            10 | 11 => {
                if a % PAGE != 0 || (nr == 10 && (c as u32) & wx == wx) {
                    return Err(einval);
                }
                self.vm
                    .map(a, b, if nr == 11 { 0 } else { c })
                    .ok_or(einval)?;
                Ok(0)
            }
            #[cfg(not(feature = "disk-root"))]
            21 => {
                let mut buf = [0; 256];
                let path = self.string(a, &mut buf)?;
                if PROGRAMS.iter().any(|(p, _)| *p == path) {
                    if b & 2 != 0 {
                        Err(Errno::EACCES.as_isize())
                    } else {
                        Ok(0)
                    }
                } else {
                    Err(Errno::ENOENT.as_isize())
                }
            }

            16 => Err(Errno::ENOTTY.as_isize()),
            #[cfg(feature = "disk-root")]
            202 if (b as u32) & !FutexOp::PRIVATE_FLAG == FutexOp::WAKE => {
                // No other task shares this mm. A private wake has no waiters.
                if a & 3 != 0 {
                    return Err(einval);
                }
                self.vm.get::<4>(a)?;
                Ok(0)
            }
            302 if b == 3 && c == 0 && d != 0 => {
                self.vm
                    .user(d, 16, true)
                    .ok_or(fault)?
                    .copy_from_slice(&[0u8, 0, 32, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0, 0, 0, 0]);
                Ok(0)
            }
            _ => {
                serial(b"ENOSYS ");
                hex(nr);
                #[cfg(feature = "disk-root")]
                {
                    for arg in [a, b, c, d, e, f] {
                        hex(arg);
                    }
                    serial(b"errno -38\r\n");
                }
                Err(Errno::ENOSYS.as_isize())
            }
        }
    }
}
