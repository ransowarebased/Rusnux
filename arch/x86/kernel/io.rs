use super::*;
use rusnux_uapi::ioctls;
pub(crate) const FDS: usize = 32;
pub(crate) const NONE: u8 = 255;
pub(crate) const LIB: u8 = 3;
const PIPES: usize = 4;
const CAP: usize = 4096;
const FIRST: u8 = 4;
#[derive(Clone, Copy)]
struct Pipe {
    bytes: [u8; CAP],
    start: usize,
    len: usize,
    readers: bool,
    writers: bool,
}
const EMPTY: Pipe = Pipe {
    bytes: [0; CAP],
    start: 0,
    len: 0,
    readers: false,
    writers: false,
};
pub(crate) struct Io {
    #[cfg(feature = "disk-root")]
    pub files: Files,
    pipes: [Pipe; PIPES],
    pub screen: console::Screen,
    keyboard: console::Keyboard,
    queue: [u8; 1024],
    head: usize,
    queued: usize,
    input: [u8; 1024],
    len: usize,
    ready: bool,
    pub foreground: usize,
    pub interactive: bool,
    term: [u8; 36],
    pub output: [u8; 512],
    pub written: usize,
}
impl Io {
    pub(crate) fn new(screen: console::Screen, _clock: &Clock) -> Self {
        let mut term = [0; 36];
        for (i, v) in [0x500u32, 5, 0xbf, 0x8a3b].iter().enumerate() {
            term[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes())
        }
        term[16..25].copy_from_slice(&[0, 3, 28, 127, 21, 4, 0, 1, 0]);
        Self {
            #[cfg(feature = "disk-root")]
            files: Files::mount(_clock),
            pipes: [EMPTY; PIPES],
            screen,
            keyboard: Default::default(),
            queue: [0; 1024],
            head: 0,
            queued: 0,
            input: [0; 1024],
            len: 0,
            ready: false,
            foreground: 1,
            interactive: false,
            term,
            output: [0; 512],
            written: 0,
        }
    }
    pub(crate) fn buffered(&self) -> bool {
        self.queued != 0 || self.ready
    }
    pub(crate) fn poll(&mut self) -> bool {
        if !self.interactive {
            return false;
        }
        for _ in 0..64 {
            if self.queued == 1024 {
                break;
            }
            if let Some(ch) = self.keyboard.poll() {
                self.queue[(self.head + self.queued) % 1024] = ch;
                self.queued += 1;
            } else {
                break;
            }
        }
        if self.ready || self.queued == 0 {
            return false;
        }
        let ch = self.queue[self.head];
        self.head = (self.head + 1) % 1024;
        self.queued -= 1;
        match ch {
            3 => {
                self.len = 0;
                self.screen.print(b"^C\n");
                return true;
            }
            4 => self.ready = true,
            8 | 127 if self.len > 0 => {
                self.len -= 1;
                self.screen.print(b"\x08")
            }
            21 => {
                while self.len > 0 {
                    self.len -= 1;
                    self.screen.print(b"\x08")
                }
            }
            10 | 13 => {
                self.input[self.len] = 10;
                self.len += 1;
                self.ready = true;
                self.screen.print(b"\n")
            }
            32..=126 if self.len < 1023 => {
                self.input[self.len] = ch;
                self.len += 1;
                self.screen.print(&[ch])
            }
            _ => {}
        }
        false
    }
    pub(crate) fn sync(&mut self, tasks: &[Task]) {
        #[cfg(feature = "disk-root")]
        self.files.reclaim(tasks);
        for p in &mut self.pipes {
            p.readers = false;
            p.writers = false
        }
        for t in tasks.iter().filter(|t| t.live()) {
            for &fd in &t.fd {
                if (FIRST..FIRST + 2 * PIPES as u8).contains(&fd) {
                    let pipe = &mut self.pipes[((fd - FIRST) / 2) as usize];
                    if fd % 2 == 0 {
                        pipe.readers = true
                    } else {
                        pipe.writers = true
                    }
                }
            }
        }
    }
    pub(crate) fn pipe(&mut self, t: &mut Task, addr: usize, flags: usize) -> Result<usize, isize> {
        if flags & !(fcntl::O_CLOEXEC as usize) != 0 {
            return Err(Errno::EINVAL.as_isize());
        }
        let i = self
            .pipes
            .iter()
            .position(|p| !p.readers && !p.writers)
            .ok_or(Errno::ENFILE.as_isize())?;
        let mut free = t.fd.iter().enumerate().filter(|(_, v)| **v == NONE);
        let a = free.next().ok_or(Errno::EMFILE.as_isize())?.0;
        let b = free.next().ok_or(Errno::EMFILE.as_isize())?.0;
        let buf = t.vm.user(addr, 8, true).ok_or(Errno::EFAULT.as_isize())?;
        buf[..4].copy_from_slice(&(a as u32).to_le_bytes());
        buf[4..].copy_from_slice(&(b as u32).to_le_bytes());
        self.pipes[i] = EMPTY;
        t.fd[a] = FIRST + 2 * i as u8;
        t.fd[b] = t.fd[a] + 1;
        if flags != 0 {
            t.cloexec |= 1 << a | 1 << b;
        }
        Ok(0)
    }
    pub(crate) fn read(&mut self, obj: u8, buf: &mut [u8]) -> Result<usize, isize> {
        #[cfg(feature = "disk-root")]
        if file(obj) {
            return self.files.read(obj, buf, None);
        }
        if obj == NULL || buf.is_empty() {
            return Ok(0);
        }
        if obj < 3 {
            if !self.ready {
                return Err(BLOCK);
            }
            let n = self.len.min(buf.len());
            buf[..n].copy_from_slice(&self.input[..n]);
            self.input.copy_within(n..self.len, 0);
            self.len -= n;
            self.ready = self.len != 0;
            return Ok(n);
        }
        if obj == NONE || obj % 2 != 0 {
            return Err(Errno::EBADF.as_isize());
        }
        let p = &mut self.pipes[((obj - FIRST) / 2) as usize];
        if p.len == 0 && p.writers {
            return Err(BLOCK);
        }
        let n = buf.len().min(p.len);
        for b in &mut buf[..n] {
            *b = p.bytes[p.start];
            p.start = (p.start + 1) % CAP;
        }
        p.len -= n;
        Ok(n)
    }
    pub(crate) fn write(&mut self, obj: u8, data: &[u8]) -> Result<usize, isize> {
        #[cfg(feature = "disk-root")]
        if file(obj) {
            return self.files.write(obj, data, None);
        }
        if obj == NULL {
            return Ok(data.len());
        }
        if data.is_empty() {
            return Ok(0);
        }
        if obj < 3 {
            if self.interactive {
                self.screen.print(data);
            } else {
                serial(data);
                if obj == 1 {
                    let end = self.written + data.len();
                    self.output
                        .get_mut(self.written..end)
                        .ok_or(Errno::ENOSPC.as_isize())?
                        .copy_from_slice(data);
                    self.written = end;
                }
            }
            return Ok(data.len());
        }
        if obj == NONE || obj == LIB || obj % 2 == 0 {
            return Err(Errno::EBADF.as_isize());
        }
        let p = &mut self.pipes[((obj - FIRST) / 2) as usize];
        if !p.readers {
            return Err(Errno::EPIPE.as_isize());
        }
        let n = data.len().min(CAP - p.len);
        if n == 0 || (data.len() <= CAP && n < data.len()) {
            return Err(BLOCK);
        }
        for &b in &data[..n] {
            p.bytes[(p.start + p.len) % CAP] = b;
            p.len += 1;
        }
        Ok(n)
    }
    pub(crate) fn ioctl(
        &mut self,
        vm: &mut Space,
        request: usize,
        arg: usize,
    ) -> Result<usize, isize> {
        // The `ioctl` command is an `unsigned int`.
        match request as u32 {
            ioctls::TCGETS => vm.put(arg, &self.term)?,
            ioctls::TCSETS..=ioctls::TCSETSF => self.term = vm.get(arg)?,
            ioctls::TIOCGPGRP => vm.put(arg, &(self.foreground as u32).to_le_bytes())?,
            ioctls::TIOCSPGRP => self.foreground = u32::from_le_bytes(vm.get(arg)?) as usize,
            ioctls::TIOCGWINSZ => vm.put(arg, &self.screen.size())?,
            _ => return Err(Errno::ENOTTY.as_isize()),
        }
        Ok(0)
    }
}
impl Task {
    pub(super) fn poll_fds(
        &mut self,
        io: &Io,
        clock: &Clock,
        p: usize,
        n: usize,
        ms: i32,
    ) -> Result<usize, isize> {
        const POLLIN: u16 = 0x41; // POLLIN and POLLRDNORM
        const POLLOUT: u16 = 0x104; // POLLOUT and POLLWRNORM
        const POLLERR: u16 = rusnux_uapi::poll::POLLERR as u16;
        const POLLHUP: u16 = rusnux_uapi::poll::POLLHUP as u16;
        const POLLNVAL: u16 = 32;
        if n > FDS {
            return Err(Errno::EINVAL.as_isize());
        }
        let now = clock.ns();
        if !self.blocked {
            self.poll_until = if ms < 0 {
                u64::MAX
            } else {
                now.saturating_add(ms as u64 * 1_000_000)
            };
        }
        let mut ready = 0;
        for i in 0..n {
            let at = p.checked_add(i * 8).ok_or(Errno::EFAULT.as_isize())?;
            let item = self.vm.get::<8>(at)?;
            let fd = i32::from_le_bytes(item[..4].try_into().unwrap());
            let req = u16::from_le_bytes(item[4..6].try_into().unwrap());
            let obj = self.fd(fd as usize);
            let flags = if fd < 0 {
                0
            } else if obj == NONE {
                POLLNVAL
            } else if obj <= 2 {
                req & (POLLOUT | if io.ready { POLLIN } else { 0 })
            } else if (FIRST..FIRST + 2 * PIPES as u8).contains(&obj) {
                let pipe = &io.pipes[usize::from((obj - FIRST) / 2)];
                if obj % 2 == 0 {
                    (if pipe.len != 0 { req & POLLIN } else { 0 })
                        | if pipe.writers { 0 } else { POLLHUP }
                } else {
                    (if pipe.len < CAP { req & POLLOUT } else { 0 })
                        | if pipe.readers { 0 } else { POLLERR }
                }
            } else {
                req & (POLLIN | POLLOUT)
            };
            self.vm.put(at + 6, &flags.to_le_bytes())?;
            ready += usize::from(flags != 0);
        }
        if ready != 0 || now >= self.poll_until {
            Ok(ready)
        } else {
            Err(BLOCK)
        }
    }
    pub(crate) fn fd(&self, n: usize) -> u8 {
        self.fd.get(n).copied().unwrap_or(NONE)
    }
    pub(crate) fn close(&mut self, n: usize) -> Result<usize, isize> {
        if self.fd(n) == NONE {
            return Err(Errno::EBADF.as_isize());
        }
        self.fd[n] = NONE;
        self.cloexec &= !(1 << n);
        #[cfg(not(feature = "disk-root"))]
        if !self.fd.contains(&LIB) {
            self.offset = None;
        }
        Ok(0)
    }
    pub(crate) fn dup(
        &mut self,
        a: usize,
        b: usize,
        exact: bool,
        clo: bool,
    ) -> Result<usize, isize> {
        if self.fd(a) == NONE || b >= FDS {
            return Err(Errno::EBADF.as_isize());
        }
        let new = if exact {
            b
        } else {
            (b..FDS)
                .find(|&i| self.fd[i] == NONE)
                .ok_or(Errno::EMFILE.as_isize())?
        };
        if new != a {
            let _ = self.close(new);
            self.fd[new] = self.fd[a];
            if clo {
                self.cloexec |= 1 << new
            }
        }
        Ok(new)
    }
}
