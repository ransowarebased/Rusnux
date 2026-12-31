#![no_std]
//! TTY line discipline, `termios` state, and console `FileOperations`.

extern crate alloc;

use rusnux_linux::uio;
use rusnux_linux::uaccess;
use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_lib::global::Global;
use rusnux_linux::console;
use rusnux_linux::fs::{File, FileContext, FileOperations, MmapRequest, POLLIN, POLLOUT};
use rusnux_linux::vfs::{DirEntry, NodeKind};
use rusnux_uapi::asm_generic::fcntl::O_NONBLOCK;
use rusnux_uapi::asm_generic::termbits::{ECHO, ICANON, ICRNL};
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::Stat;

/// Encodes major/minor device numbers (Linux `MKDEV` convention).
const fn mkdev(major: u32, minor: u32) -> u64 {
    ((major as u64) << 8) | ((minor as u64) & 0xff)
}

/// Kernel operations required by the TTY line discipline and file operations.
pub trait TtyHost: FileContext {
    /// Returns `true` when EL0 userspace execution is currently active.
    fn user_mode_active(&self) -> bool;
    /// Returns the calling process session ID (`TIOCGSID`).
    fn session_id(&self) -> u64;
    /// Looks up `(kind, rdev)` for a VFS path, if present.
    fn vfs_node_rdev(&self, path: &str) -> Option<(NodeKind, u64)>;
    /// Fills `stat` for standard input/output/error console descriptors.
    fn tty_stat(&self, fd: i32, stat: &mut Stat);
    /// Delivers `SIGINT` to the foreground process group when `ISIG` sees `VINTR`.
    fn send_tty_sigint(&self) {}
}

/// Console/controlling TTY state shared across processes.
pub struct TtyState {
    /// Active line-discipline termios settings.
    pub termios: KernelTermios,
    /// Active terminal window size (`TIOCGWINSZ`/`TIOCSWINSZ`).
    pub winsize: WinSize,
    /// One-byte lookahead buffer for UART polling.
    pub stdin_peek: Option<u8>,
    /// Whether interactive serial shell mode is enabled.
    pub serial_shell: bool,
    /// Foreground process group ID owning the TTY (`TIOCGPGRP`/`TIOCSPGRP`).
    pub tty_pgid: u64,
}

impl TtyState {
    /// Creates default TTY settings (canonical mode, echo, 80x24 window).
    pub fn new() -> Self {
        Self {
            termios: KernelTermios::default(),
            winsize: WinSize::default(),
            stdin_peek: None,
            serial_shell: false,
            tty_pgid: 1,
        }
    }
}

impl Default for TtyState {
    fn default() -> Self {
        Self::new()
    }
}

/// How often a blocked read looks for input: well within the time that a 16-byte
/// UART FIFO takes to fill at 115200 baud.
const INPUT_POLL_US: u64 = 500;

/// Global controlling TTY state.
pub static TTY: Global<TtyState> = Global::new(TtyState::new);

// `ioctl` TTY / descriptor requests (Linux AArch64 ABI).
const TCGETS: u32 = 0x5401;
const TCSETS: u32 = 0x5402;
const TCSETSW: u32 = 0x5403;
const TCSETSF: u32 = 0x5404;
const TCSBRK: u32 = 0x5409;
const TCXONC: u32 = 0x540a;
const TCFLSH: u32 = 0x540b;
const TIOCSCTTY: u32 = 0x540e;
const TIOCGPGRP: u32 = 0x540f;
const TIOCSPGRP: u32 = 0x5410;
const TIOCGWINSZ: u32 = 0x5413;
const TIOCSWINSZ: u32 = 0x5414;
const TIOCNOTTY: u32 = 0x5422;
const TIOCGSID: u32 = 0x5429;
const TCGETS2: u32 = 0x802c_542a;
const TCSETS2: u32 = 0x402c_542b;

/// Linux `struct termios` ABI layout (36 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KernelTermios {
    /// Input mode flags.
    pub c_iflag: u32,
    /// Output mode flags.
    pub c_oflag: u32,
    /// Control mode flags.
    pub c_cflag: u32,
    /// Local mode flags.
    pub c_lflag: u32,
    /// Line discipline number.
    pub c_line: u8,
    /// Control characters array.
    pub c_cc: [u8; 19],
}

impl Default for KernelTermios {
    fn default() -> Self {
        let mut c_cc = [0u8; 19];
        c_cc[0] = 3; // VINTR (^C)
        c_cc[1] = 28; // VQUIT (^\)
        c_cc[2] = 127; // VERASE
        c_cc[3] = 21; // VKILL (^U)
        c_cc[4] = 4; // VEOF (^D)
        c_cc[5] = 0; // VTIME
        c_cc[6] = 1; // VMIN
        c_cc[8] = 17; // VSTART (^Q)
        c_cc[9] = 19; // VSTOP (^S)
        c_cc[10] = 26; // VSUSP (^Z)
        Self {
            c_iflag: 0x0500, // ICRNL | IXON
            c_oflag: 0x0005, // OPOST | ONLCR
            c_cflag: 0x1cb2, // B115200 | CS8 | CREAD
            c_lflag: 0x8a3b, // ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN
            c_line: 0,
            c_cc,
        }
    }
}

/// Linux `struct termios2` ABI layout (44 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KernelTermios2 {
    /// Base `termios` fields.
    pub base: KernelTermios,
    /// Input baud rate.
    pub c_ispeed: u32,
    /// Output baud rate.
    pub c_ospeed: u32,
}

/// Linux `struct winsize` ABI layout (8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct WinSize {
    /// Rows in characters.
    pub ws_row: u16,
    /// Columns in characters.
    pub ws_col: u16,
    /// Horizontal size in pixels.
    pub ws_xpixel: u16,
    /// Vertical size in pixels.
    pub ws_ypixel: u16,
}

impl Default for WinSize {
    fn default() -> Self {
        Self {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        }
    }
}

const _: () = {
    assert!(size_of::<KernelTermios>() == 36);
    assert!(size_of::<KernelTermios2>() == 44);
    assert!(size_of::<WinSize>() == 8);
};

/// Returns whether `path` names `/dev/tty` or `/dev/console`, under any name.
pub fn is_console_node<C: TtyHost>(cx: &C, path: &str) -> bool {
    cx.vfs_node_rdev(path).is_some_and(|(kind, rdev)| {
        kind == NodeKind::CharDevice && (rdev == mkdev(5, 0) || rdev == mkdev(5, 1))
    })
}

/// Returns `true` if console input has at least one byte available.
pub fn stdin_has_byte() -> bool {
    let mut tty = TTY.lock();
    if tty.stdin_peek.is_some() {
        return true;
    }
    if let Some(b) = console::read_byte() {
        tty.stdin_peek = Some(b);
        return true;
    }
    false
}

/// Pops the next available byte from the peek buffer or console driver.
pub fn stdin_next_byte() -> Option<u8> {
    TTY.lock().stdin_peek.take().or_else(console::read_byte)
}

/// Dispatches TTY `ioctl(2)` commands (`TCGETS*`, `TCSETS*`, `TIOC*`).
pub fn tty_ioctl<C: TtyHost>(cx: &C, cmd: u32, arg: usize) -> Result<usize, Errno> {
    match cmd {
        TCGETS => {
            if arg == 0 {
                return Err(Errno::EFAULT);
            }
            let termios = TTY.lock().termios;
            uaccess::write_user_val(arg, termios)?;
            Ok(0)
        }
        TCSETS | TCSETSW | TCSETSF => {
            if arg == 0 {
                return Err(Errno::EFAULT);
            }
            TTY.lock().termios = uaccess::read_user_val(arg)?;
            Ok(0)
        }
        TCGETS2 => {
            if arg == 0 {
                return Err(Errno::EFAULT);
            }
            let base = TTY.lock().termios;
            uaccess::write_user_val(
                arg,
                KernelTermios2 {
                    base,
                    c_ispeed: 115_200,
                    c_ospeed: 115_200,
                },
            )?;
            Ok(0)
        }
        TCSETS2 => {
            if arg == 0 {
                return Err(Errno::EFAULT);
            }
            let t2: KernelTermios2 = uaccess::read_user_val(arg)?;
            TTY.lock().termios = t2.base;
            Ok(0)
        }
        TIOCGWINSZ => {
            if arg == 0 {
                return Err(Errno::EFAULT);
            }
            let winsize = TTY.lock().winsize;
            uaccess::write_user_val(arg, winsize)?;
            Ok(0)
        }
        TIOCSWINSZ => {
            if arg == 0 {
                return Err(Errno::EFAULT);
            }
            TTY.lock().winsize = uaccess::read_user_val(arg)?;
            Ok(0)
        }
        TIOCGPGRP => {
            if arg == 0 {
                return Err(Errno::EFAULT);
            }
            let pgrp = TTY.lock().tty_pgid as i32;
            uaccess::write_user_val(arg, pgrp)?;
            Ok(0)
        }
        TIOCSPGRP => {
            if arg == 0 {
                return Err(Errno::EFAULT);
            }
            let pgid: i32 = uaccess::read_user_val(arg)?;
            TTY.lock().tty_pgid = u64::try_from(pgid).map_err(|_| Errno::EINVAL)?;
            Ok(0)
        }
        TIOCGSID => {
            if arg == 0 {
                return Err(Errno::EFAULT);
            }
            let sid = cx.session_id() as i32;
            uaccess::write_user_val(arg, sid)?;
            Ok(0)
        }
        TIOCSCTTY | TIOCNOTTY | TCFLSH | TCSBRK | TCXONC => Ok(0),
        _ => Err(Errno::ENOTTY),
    }
}

struct LineDiscCfg {
    icanon: bool,
    echo: bool,
    isig: bool,
    icrnl: bool,
    vintr: u8,
    verase: u8,
    vkill: u8,
    veof: u8,
}

impl LineDiscCfg {
    fn current() -> Self {
        let t = TTY.lock().termios;
        Self {
            icanon: (t.c_lflag & ICANON) != 0,
            echo: (t.c_lflag & ECHO) != 0,
            isig: (t.c_lflag & 0x0001) != 0, // ISIG
            icrnl: (t.c_iflag & ICRNL) != 0,
            vintr: t.c_cc[0],  // VINTR (^C)
            verase: t.c_cc[2], // VERASE (DEL)
            vkill: t.c_cc[3],  // VKILL (^U)
            veof: t.c_cc[4],   // VEOF (^D)
        }
    }
}

enum SerialAction {
    Continue,
    Break,
    Signal,
    Store(u8),
}

fn erase_one(n: &mut usize, echo: bool) {
    if *n > 0 {
        *n -= 1;
        if echo {
            console::write_str("\x08 \x08");
        }
    }
}

fn handle_serial_byte(cfg: &LineDiscCfg, b: u8, n: &mut usize, chunk: &mut [u8]) -> SerialAction {
    if cfg.isig && cfg.vintr != 0 && b == cfg.vintr {
        if cfg.echo {
            console::write_str("^C\n");
        }
        return SerialAction::Signal;
    }
    if !cfg.icanon {
        let out = if cfg.icrnl && b == 13 { 10 } else { b };
        if cfg.echo {
            console::write_byte(out);
        }
        chunk[*n] = out;
        *n += 1;
        // Return immediately in raw/non-canonical mode once >=1 byte is read
        // unless more bytes are already queued in UART FIFO.
        if TTY.lock().stdin_peek.is_none() {
            if let Some(next) = console::read_byte() {
                TTY.lock().stdin_peek = Some(next);
            } else {
                return SerialAction::Break;
            }
        }
        return SerialAction::Continue;
    }
    if cfg.veof != 0 && b == cfg.veof {
        return SerialAction::Break;
    }
    if b == 8 || (cfg.verase != 0 && b == cfg.verase) {
        erase_one(n, cfg.echo);
        return SerialAction::Continue;
    }
    if cfg.vkill != 0 && b == cfg.vkill {
        while *n > 0 {
            erase_one(n, cfg.echo);
        }
        return SerialAction::Continue;
    }
    if cfg.echo {
        match b {
            13 | 10 => console::write_str("\n"),
            32..=126 => console::write_byte(b),
            _ => (),
        }
    }
    let out = if cfg.icrnl && b == 13 { 10 } else { b };
    SerialAction::Store(out)
}

/// Line discipline of `read(2)`: fill `chunk` with console input.
fn tty_read<C: TtyHost>(cx: &C, chunk: &mut [u8], non_block: bool) -> Result<usize, Errno> {
    let cfg = LineDiscCfg::current();
    let mut n = 0usize;
    while n < chunk.len() {
        let Some(b) = stdin_next_byte() else {
            if non_block {
                return if n == 0 { Err(Errno::EAGAIN) } else { Ok(n) };
            }
            if cx.user_mode_active() && TTY.lock().serial_shell {
                if n > 0 && !cfg.icanon {
                    break;
                }
                rusnux_arch::irq::idle_us(INPUT_POLL_US);
                continue;
            }
            break;
        };
        let serial_shell = TTY.lock().serial_shell;
        if serial_shell {
            match handle_serial_byte(&cfg, b, &mut n, chunk) {
                SerialAction::Continue => continue,
                SerialAction::Break => break,
                SerialAction::Signal => {
                    cx.send_tty_sigint();
                    return Ok(0);
                }
                SerialAction::Store(out) => chunk[n] = out,
            }
        } else {
            chunk[n] = b;
        }
        n += 1;
        if serial_shell && (b == 10 || b == 13) {
            break;
        }
    }
    Ok(n)
}

fn tty_input_ready() -> bool {
    !TTY.lock().serial_shell || stdin_has_byte()
}

fn console_write(data: &[u8]) -> usize {
    if let Ok(s) = core::str::from_utf8(data) {
        console::write_str(s);
    } else {
        for &b in data {
            console::write_byte(b);
        }
    }
    data.len()
}

/// Standard input of the first process.
pub struct TtyInput;
/// Standard output and error of the first process.
pub struct TtyOutput;
/// `/dev/console` or `/dev/tty` opened by path: delegates data and metadata
/// to `inner`, and handles polling and `ioctl` as a terminal.
pub struct ConsoleFile<F>(pub F);

impl<C: TtyHost> FileOperations<C> for TtyInput {
    fn read(&self, file: &File<C>, cx: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
        // The serial console returns what one read gathered.
        let one_shot = TTY.lock().serial_shell;
        let non_block = (file.flags() & O_NONBLOCK) != 0;
        uio::read_to_user(buf, count, one_shot, |chunk| tty_read(cx, chunk, non_block))
    }

    fn poll(&self, _file: &File<C>, _cx: &mut C, requested: i16) -> i16 {
        if (requested & POLLIN) != 0 && tty_input_ready() {
            POLLIN
        } else {
            0
        }
    }

    fn unlocked_ioctl(
        &self,
        _file: &File<C>,
        cx: &mut C,
        cmd: u32,
        arg: usize,
    ) -> Result<usize, Errno> {
        tty_ioctl(cx, cmd, arg)
    }

    fn bytes_available(&self, _file: &File<C>, _cx: &mut C) -> Result<usize, Errno> {
        Ok(usize::from(stdin_has_byte()))
    }

    fn getattr(&self, _file: &File<C>, cx: &mut C, fd: i32, stat: &mut Stat) -> Result<(), Errno> {
        cx.tty_stat(fd, stat);
        Ok(())
    }

}

impl<C: TtyHost> FileOperations<C> for TtyOutput {
    fn write(&self, _file: &File<C>, _cx: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
        uio::write_from_user(buf, count, |chunk| Ok(console_write(chunk)))
    }

    fn write_iter(&self, _file: &File<C>, _cx: &mut C, data: &[u8]) -> Result<usize, Errno> {
        Ok(console_write(data))
    }

    fn poll(&self, _file: &File<C>, _cx: &mut C, requested: i16) -> i16 {
        requested & POLLOUT
    }

    fn unlocked_ioctl(
        &self,
        _file: &File<C>,
        cx: &mut C,
        cmd: u32,
        arg: usize,
    ) -> Result<usize, Errno> {
        tty_ioctl(cx, cmd, arg)
    }

    fn bytes_available(&self, _file: &File<C>, _cx: &mut C) -> Result<usize, Errno> {
        Ok(usize::from(stdin_has_byte()))
    }

    fn getattr(&self, _file: &File<C>, cx: &mut C, fd: i32, stat: &mut Stat) -> Result<(), Errno> {
        cx.tty_stat(fd, stat);
        Ok(())
    }
}

impl<C: TtyHost, F: FileOperations<C>> FileOperations<C> for ConsoleFile<F> {
    fn read(&self, file: &File<C>, cx: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
        self.0.read(file, cx, buf, count)
    }

    fn write(&self, file: &File<C>, cx: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
        self.0.write(file, cx, buf, count)
    }

    fn read_iter(&self, file: &File<C>, cx: &mut C, out: &mut [u8]) -> Result<usize, Errno> {
        self.0.read_iter(file, cx, out)
    }

    fn write_iter(&self, file: &File<C>, cx: &mut C, data: &[u8]) -> Result<usize, Errno> {
        self.0.write_iter(file, cx, data)
    }

    fn pread(&self, file: &File<C>, cx: &mut C, pos: u64, out: &mut [u8]) -> Result<usize, Errno> {
        self.0.pread(file, cx, pos, out)
    }

    fn pwrite(&self, file: &File<C>, cx: &mut C, pos: u64, data: &[u8]) -> Result<usize, Errno> {
        self.0.pwrite(file, cx, pos, data)
    }

    fn llseek(
        &self,
        file: &File<C>,
        cx: &mut C,
        offset: isize,
        whence: i32,
    ) -> Result<usize, Errno> {
        self.0.llseek(file, cx, offset, whence)
    }

    fn iterate_shared(&self, file: &File<C>, cx: &mut C) -> Result<Vec<DirEntry>, Errno> {
        self.0.iterate_shared(file, cx)
    }

    fn poll(&self, _file: &File<C>, _cx: &mut C, requested: i16) -> i16 {
        let mut events = requested & POLLOUT;
        if (requested & POLLIN) != 0 && tty_input_ready() {
            events |= POLLIN;
        }
        events
    }

    fn unlocked_ioctl(
        &self,
        _file: &File<C>,
        cx: &mut C,
        cmd: u32,
        arg: usize,
    ) -> Result<usize, Errno> {
        tty_ioctl(cx, cmd, arg)
    }

    fn bytes_available(&self, _file: &File<C>, _cx: &mut C) -> Result<usize, Errno> {
        Ok(usize::from(stdin_has_byte()))
    }

    fn mmap(
        &self,
        file: &File<C>,
        cx: &mut C,
        request: &MmapRequest<C::PageFlags>,
        vma: &mut C::VmArea,
    ) -> Result<(), Errno> {
        self.0.mmap(file, cx, request, vma)
    }

    fn getattr(&self, file: &File<C>, cx: &mut C, fd: i32, stat: &mut Stat) -> Result<(), Errno> {
        self.0.getattr(file, cx, fd, stat)
    }

    fn setsize(
        &self,
        file: &File<C>,
        cx: &mut C,
        fd: i32,
        length: usize,
    ) -> Result<(), Errno> {
        self.0.setsize(file, cx, fd, length)
    }

    fn fallocate(
        &self,
        file: &File<C>,
        cx: &mut C,
        fd: i32,
        mode: i32,
        offset: u64,
        len: u64,
    ) -> Result<(), Errno> {
        self.0.fallocate(file, cx, fd, mode, offset, len)
    }

    fn security(&self, file: &File<C>, cx: &mut C) -> Result<Option<(u32, &'static str)>, Errno> {
        self.0.security(file, cx)
    }

}
