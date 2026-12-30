use super::*;
pub const FDS: usize = 32;
pub const NONE: u8 = 255;
pub const LIB: u8 = 3;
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
pub struct Io {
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
    pub fn new(screen: console::Screen) -> Self {
        let mut term = [0; 36];
        for (i, v) in [0x500u32, 5, 0xbf, 0x8a3b].iter().enumerate() {
            term[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes())
        }
        term[16..25].copy_from_slice(&[0, 3, 28, 127, 21, 4, 0, 1, 0]);
        Self {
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
    pub fn buffered(&self) -> bool {
        self.queued != 0 || self.ready
    }
    pub fn poll(&mut self) -> bool {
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
    pub fn sync(&mut self, tasks: &[Task]) {
        for p in &mut self.pipes {
            p.readers = false;
            p.writers = false
        }
        for t in tasks.iter().filter(|t| t.live()) {
            for &fd in &t.fd {
                if (FIRST..NULL).contains(&fd) {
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
    pub fn pipe(&mut self, t: &mut Task, addr: usize, flags: usize) -> Result<usize, isize> {
        if flags & !0x80000 != 0 {
            return Err(-22);
        }
        let i = self
            .pipes
            .iter()
            .position(|p| !p.readers && !p.writers)
            .ok_or(-23isize)?;
        let mut free = t.fd.iter().enumerate().filter(|(_, v)| **v == NONE);
        let a = free.next().ok_or(-24isize)?.0;
        let b = free.next().ok_or(-24isize)?.0;
        let buf = t.vm.user(addr, 8, true).ok_or(-14isize)?;
        buf[..4].copy_from_slice(&(a as u32).to_le_bytes());
        buf[4..].copy_from_slice(&(b as u32).to_le_bytes());
        self.pipes[i] = EMPTY;
        t.fd[a] = FIRST + 2 * i as u8;
        t.fd[b] = t.fd[a] + 1;
        if flags != 0 {
            t.cloexec |= 1 << a | 1 << b
        }
        Ok(0)
    }
    pub fn read(&mut self, obj: u8, buf: &mut [u8]) -> Result<usize, isize> {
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
            return Err(-9);
        }
        let p = &mut self.pipes[((obj - FIRST) / 2) as usize];
        if p.len == 0 && p.writers {
            return Err(BLOCK);
        }
        let n = buf.len().min(p.len);
        for b in &mut buf[..n] {
            *b = p.bytes[p.start];
            p.start = (p.start + 1) % CAP
        }
        p.len -= n;
        Ok(n)
    }
    pub fn write(&mut self, obj: u8, data: &[u8]) -> Result<usize, isize> {
        if obj == NULL {
            return Ok(data.len());
        }
        if data.is_empty() {
            return Ok(0);
        }
        if obj < 3 {
            if self.interactive {
                self.screen.print(data)
            } else {
                serial(data);
                if obj == 1 {
                    let end = self.written + data.len();
                    self.output
                        .get_mut(self.written..end)
                        .ok_or(-28isize)?
                        .copy_from_slice(data);
                    self.written = end;
                }
            }
            return Ok(data.len());
        }
        if obj == NONE || obj == LIB || obj % 2 == 0 {
            return Err(-9);
        }
        let p = &mut self.pipes[((obj - FIRST) / 2) as usize];
        if !p.readers {
            return Err(-32);
        }
        let n = data.len().min(CAP - p.len);
        if n == 0 || (data.len() <= CAP && n < data.len()) {
            return Err(BLOCK);
        }
        for &b in &data[..n] {
            p.bytes[(p.start + p.len) % CAP] = b;
            p.len += 1
        }
        Ok(n)
    }
    pub fn ioctl(&mut self, vm: &mut Space, request: usize, arg: usize) -> Result<usize, isize> {
        match request {
            0x5401 => vm.put(arg, &self.term)?,
            0x5402..=0x5404 => self.term = vm.get(arg)?,
            0x540f => vm.put(arg, &(self.foreground as u32).to_le_bytes())?,
            0x5410 => self.foreground = u32::from_le_bytes(vm.get(arg)?) as usize,
            0x5413 => vm.put(arg, &self.screen.size())?,
            _ => return Err(-25),
        }
        Ok(0)
    }
}
impl Task {
    pub fn fd(&self, n: usize) -> u8 {
        self.fd.get(n).copied().unwrap_or(NONE)
    }
    pub fn close(&mut self, n: usize) -> Result<usize, isize> {
        if self.fd(n) == NONE {
            return Err(-9);
        }
        self.fd[n] = NONE;
        self.cloexec &= !(1 << n);
        if !self.fd.contains(&LIB) {
            self.offset = None
        }
        Ok(0)
    }
    pub fn dup(&mut self, a: usize, b: usize, exact: bool, clo: bool) -> Result<usize, isize> {
        if self.fd(a) == NONE || b >= FDS {
            return Err(-9);
        }
        let new = if exact {
            b
        } else {
            (b..FDS).find(|&i| self.fd[i] == NONE).ok_or(-24isize)?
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
