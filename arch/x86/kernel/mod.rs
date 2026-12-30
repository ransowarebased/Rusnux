//! Preemptive x86-64 processes and Linux syscall subset for trusted guests.
mod abi;
pub(crate) mod console;
#[cfg(feature = "disk-root")]
mod files;
mod io;
mod sched;
#[cfg(feature = "disk-root")]
mod setup;
mod signal;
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
use rusnux_arch_x86::processor;
#[cfg(feature = "disk-root")]
use rusnux_uapi::types::{FutexOp, Rlimit};
use rusnux_uapi::{
    asm_generic::fcntl,
    asm_x86::unistd_64 as x86_nr,
    errno::Errno,
    types::{MmapFlags, MmapProt, UtsName, UTS_FIELD_LEN},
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
    signals: signal::Signals,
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
            signals: signal::Signals::new(),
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
            self.signals.send(signal::SIGPIPE);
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
            x86_nr::SYS_CLOSE => self.close(a),
            x86_nr::SYS_POLL => self.poll_fds(io, clock, a, b, c as i32),
            #[cfg(feature = "disk-root")]
            x86_nr::SYS_GETTIMEOFDAY => clock.gettimeofday(&mut self.vm, a, b),
            #[cfg(feature = "disk-root")]
            x86_nr::SYS_GETPEERNAME if self.fd(a) == NONE => Err(ebadf),
            #[cfg(feature = "disk-root")]
            x86_nr::SYS_GETPEERNAME => Err(Errno::ENOTSOCK.as_isize()),
            #[cfg(feature = "disk-root")]
            x86_nr::SYS_SOCKET => Err(Errno::EAFNOSUPPORT.as_isize()), // No socket family is registered on this target yet.
            #[cfg(feature = "disk-root")]
            x86_nr::SYS_PRCTL if a == 23 && b <= 40 => Ok(0), // execve grants no file capabilities.
            #[cfg(feature = "disk-root")]
            x86_nr::SYS_PRCTL => Err(einval),
            #[cfg(feature = "disk-root")]
            x86_nr::SYS_PRLIMIT64
                if (a == 0 || a == self.pid) && matches!(b, 4 | 6 | 7) && c == 0 =>
            {
                let limit = match b {
                    4 => 0,
                    6 => crate::mm::SLOTS as u64,
                    _ => FDS as u64,
                };
                if d != 0 {
                    let rlim = Rlimit {
                        rlim_cur: limit,
                        rlim_max: limit,
                    };
                    let limits = self.vm.user(d, 16, true).ok_or(fault)?;
                    limits[..8].copy_from_slice(&rlim.rlim_cur.to_le_bytes());
                    limits[8..].copy_from_slice(&rlim.rlim_max.to_le_bytes());
                }
                Ok(0)
            }
            x86_nr::SYS_RT_SIGSUSPEND => self.state.signals.suspend(&mut self.vm, a, b),
            x86_nr::SYS_RT_SIGACTION => self.state.signals.action(&mut self.vm, a, b, c, d),
            x86_nr::SYS_RT_SIGPROCMASK => self.state.signals.mask(&mut self.vm, a, b, c, d),
            x86_nr::SYS_CLOCK_GETTIME => clock.read(&mut self.vm, a, b),
            x86_nr::SYS_SET_ROBUST_LIST => {
                if b != 24 {
                    return Err(einval);
                }
                self.reg.robust = a;
                Ok(0)
            }
            x86_nr::SYS_GET_ROBUST_LIST if a == 0 || a == self.pid => {
                self.vm.put(b, &self.state.reg.robust.to_le_bytes())?;
                self.vm.put(c, &24usize.to_le_bytes())?;
                Ok(0)
            }
            x86_nr::SYS_GETRANDOM => {
                if c & !7 != 0 || c & 6 == 6 {
                    return Err(einval);
                }
                if b == 0 {
                    return Ok(0);
                }
                abi::random(self.vm.user(a, b.min(4096), true).ok_or(fault)?)
            }
            x86_nr::SYS_RSEQ => self.state.reg.register(&mut self.vm, a, b, c, d),
            x86_nr::SYS_PIPE | x86_nr::SYS_PIPE2 => {
                io.pipe(self, a, if nr == x86_nr::SYS_PIPE2 { b } else { 0 })
            }
            x86_nr::SYS_DUP => self.dup(a, 0, false, false),
            x86_nr::SYS_DUP2 => self.dup(a, b, true, false),
            x86_nr::SYS_DUP3 if a != b && c & !(fcntl::O_CLOEXEC as usize) == 0 => {
                self.dup(a, b, true, c != 0)
            }
            x86_nr::SYS_FCNTL if self.fd(a) != NONE => match b as i32 {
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
            x86_nr::SYS_FCNTL => Err(ebadf),
            x86_nr::SYS_IOCTL if self.fd(a) < 3 => io.ioctl(&mut self.vm, b, c),
            x86_nr::SYS_READ if self.fd(a) != LIB => {
                io.read(self.fd(a), self.vm.user(b, c, true).ok_or(fault)?)
            }
            x86_nr::SYS_SCHED_YIELD => Ok(0),
            x86_nr::SYS_SET_TID_ADDRESS => {
                self.reg.clear_tid = a;
                Ok(self.pid)
            }
            x86_nr::SYS_GETPID | x86_nr::SYS_GETTID => Ok(self.pid),
            x86_nr::SYS_GETPPID => Ok(self.parent),
            x86_nr::SYS_GETPGRP => Ok(self.group),
            x86_nr::SYS_GETPGID if a == 0 || a == self.pid => Ok(self.group),
            x86_nr::SYS_GETUID | x86_nr::SYS_GETGID | x86_nr::SYS_GETEUID | x86_nr::SYS_GETEGID => {
                Ok(0)
            }
            #[cfg(not(feature = "disk-root"))]
            x86_nr::SYS_GETCWD => {
                if b < 2 {
                    return Err(Errno::ERANGE.as_isize());
                }
                self.vm
                    .user(a, 2, true)
                    .ok_or(fault)?
                    .copy_from_slice(b"/\0");
                Ok(2)
            }
            x86_nr::SYS_UNAME => {
                let mut uts = UtsName::default();
                UtsName::copy_field(&mut uts.sysname, "Rusnux");
                UtsName::copy_field(&mut uts.nodename, "localhost");
                UtsName::copy_field(&mut uts.release, "0.1");
                UtsName::copy_field(&mut uts.version, "x86 bring-up");
                UtsName::copy_field(&mut uts.machine, "x86_64");
                UtsName::copy_field(&mut uts.domainname, "localdomain");
                let dst = self.vm.user(a, UTS_FIELD_LEN * 6, true).ok_or(fault)?;
                for (slot, field) in dst.chunks_exact_mut(UTS_FIELD_LEN).zip([
                    &uts.sysname,
                    &uts.nodename,
                    &uts.release,
                    &uts.version,
                    &uts.machine,
                    &uts.domainname,
                ]) {
                    slot.copy_from_slice(field);
                }
                Ok(0)
            }
            x86_nr::SYS_WRITE => self.write(io, a, b, c),
            x86_nr::SYS_WRITEV => {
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
            x86_nr::SYS_BRK => {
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
            x86_nr::SYS_ARCH_PRCTL => {
                // The shared handler works on the live `FS` base, which holds the
                // task's value only while it runs.
                // SAFETY: `fs` is zero or the user address the task set.
                unsafe { processor::set_user_tls(self.fs as u64) };
                let rc = rusnux_arch::abi::do_arch_prctl_64(a, b, |at, value| {
                    self.vm
                        .put(at, &value.to_le_bytes())
                        .map_err(|_| Errno::EFAULT)
                });
                self.state.fs = processor::get_user_tls() as usize;
                // SAFETY: the kernel does not address memory through `FS`.
                unsafe { processor::set_user_tls(0) };
                rc.map_err(Errno::as_isize)
            }
            #[cfg(not(feature = "disk-root"))]
            x86_nr::SYS_OPENAT | x86_nr::SYS_OPEN => {
                let path = if nr == x86_nr::SYS_OPENAT { b } else { a };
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
                if (if nr == x86_nr::SYS_OPENAT { c } else { b }) & (fcntl::O_CLOEXEC as usize) != 0
                {
                    self.cloexec |= 1 << fd;
                }
                Ok(fd)
            }
            #[cfg(not(feature = "disk-root"))]
            x86_nr::SYS_READ | x86_nr::SYS_PREAD64 if self.fd(a) == LIB => {
                let pos = self.state.offset.as_mut().ok_or(ebadf)?;
                let at = if nr == x86_nr::SYS_PREAD64 { d } else { *pos };
                let n = c.min(LIBC.len().saturating_sub(at));
                if n != 0 {
                    self.vm
                        .user(b, n, true)
                        .ok_or(fault)?
                        .copy_from_slice(&LIBC[at..at + n]);
                }
                if nr == x86_nr::SYS_READ {
                    *pos += n;
                }
                Ok(n)
            }

            // sendfile requires an input backed by a regular file.
            x86_nr::SYS_SENDFILE if self.fd(b) == NONE || self.fd(a) == NONE => Err(ebadf),
            x86_nr::SYS_SENDFILE if self.fd(b) != LIB => Err(einval),
            #[cfg(not(feature = "disk-root"))]
            x86_nr::SYS_STAT | x86_nr::SYS_LSTAT | x86_nr::SYS_NEWFSTATAT
                if nr != x86_nr::SYS_NEWFSTATAT
                    || self.vm.user(b, 1, false).ok_or(fault)?[0] != 0 =>
            {
                let mut buf = [0; 256];
                let name =
                    self.string(if nr == x86_nr::SYS_NEWFSTATAT { b } else { a }, &mut buf)?;
                let (ino, mode, size) = if name == "/" || name == "/bin" || name == "/usr/bin" {
                    (1usize, 0o40755u32, 0usize)
                } else if let Some((i, (_, file))) =
                    PROGRAMS.iter().enumerate().find(|(_, (p, _))| *p == name)
                {
                    (i + 10, 0o100755, file.len())
                } else {
                    return Err(Errno::ENOENT.as_isize());
                };
                abi::write_stat(
                    &mut self.vm,
                    if nr == x86_nr::SYS_NEWFSTATAT { c } else { b },
                    rusnux_uapi::types::Stat {
                        st_dev: 1,
                        st_ino: ino as u64,
                        st_mode: mode,
                        st_nlink: 1,
                        st_size: size as i64,
                        ..rusnux_uapi::types::Stat::default()
                    },
                )
            }
            x86_nr::SYS_FSTAT | x86_nr::SYS_NEWFSTATAT => {
                if nr == x86_nr::SYS_NEWFSTATAT && self.vm.user(b, 1, false).ok_or(fault)?[0] != 0 {
                    return Err(Errno::ENOENT.as_isize());
                }
                let dest = if nr == x86_nr::SYS_FSTAT { b } else { c };
                let obj = self.fd(a);
                let (mode, size): (u32, i64) = match obj {
                    #[cfg(not(feature = "disk-root"))]
                    LIB => (0o100444, LIBC.len() as i64),
                    0..=2 | NULL => (0o20600, 0),
                    NONE => return Err(ebadf),
                    _ => (0o10600, 0),
                };
                abi::write_stat(
                    &mut self.vm,
                    dest,
                    rusnux_uapi::types::Stat {
                        st_dev: 1,
                        st_ino: (a + 1) as u64,
                        st_mode: mode,
                        st_nlink: 1,
                        st_size: size,
                        st_blksize: 4096,
                        ..rusnux_uapi::types::Stat::default()
                    },
                )
            }
            x86_nr::SYS_MMAP => {
                let enomem = Errno::ENOMEM.as_isize();
                let len = b.checked_next_multiple_of(PAGE).ok_or(enomem)?;
                let fixed = (d as u32) & MmapFlags::FIXED != 0;
                let anon = (d as u32) & MmapFlags::ANONYMOUS != 0;
                let addr = if fixed { a } else { self.next };
                let end = addr.checked_add(len).ok_or(enomem)?;
                if addr < POOL || addr % PAGE != 0 || end > TOP || len == 0 || (c as u32) & wx == wx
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
            x86_nr::SYS_MPROTECT | x86_nr::SYS_MUNMAP => {
                if a % PAGE != 0 || (nr == x86_nr::SYS_MPROTECT && (c as u32) & wx == wx) {
                    return Err(einval);
                }
                self.vm
                    .map(a, b, if nr == x86_nr::SYS_MUNMAP { 0 } else { c })
                    .ok_or(einval)?;
                Ok(0)
            }
            #[cfg(not(feature = "disk-root"))]
            x86_nr::SYS_ACCESS => {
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

            x86_nr::SYS_IOCTL => Err(Errno::ENOTTY.as_isize()),
            #[cfg(feature = "disk-root")]
            x86_nr::SYS_FUTEX if (b as u32) & !FutexOp::PRIVATE_FLAG == FutexOp::WAKE => {
                // No other task shares this mm. A private wake has no waiters.
                if a & 3 != 0 {
                    return Err(einval);
                }
                self.vm.get::<4>(a)?;
                Ok(0)
            }
            x86_nr::SYS_PRLIMIT64 if b == 3 && c == 0 && d != 0 => {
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
