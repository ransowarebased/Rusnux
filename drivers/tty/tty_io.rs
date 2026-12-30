use super::file_table::File;
use super::read_write::{read_to_user, write_from_user};
use super::vfs_file::VfsFile;
use super::{uaccess, KernelSyscallRuntime, ECHO, ICANON, ICRNL};
use crate::console;
use crate::fs::{FileOperations, MmapRequest, POLLIN, POLLOUT};
use crate::global::Global;
use crate::mm::vmm::VmArea;
use crate::vfs::{char_dev::mkdev, DirEntry, NodeKind};
use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_arch_aarch64::usermode;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Stat;

/// Console/controlling TTY state shared across processes.
pub(crate) struct TtyState {
    pub(crate) termios: KernelTermios,
    pub(crate) winsize: WinSize,
    pub(crate) stdin_peek: Option<u8>,
    pub(crate) serial_shell: bool,
    pub(crate) tty_pgid: u64,
}

impl TtyState {
    pub(crate) fn new() -> Self {
        Self {
            termios: KernelTermios::default(),
            winsize: WinSize::default(),
            stdin_peek: None,
            serial_shell: false,
            tty_pgid: 1,
        }
    }
}

pub(crate) static TTY: Global<TtyState> = Global::new(TtyState::new);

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

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(super) struct KernelTermios {
    pub(super) c_iflag: u32,
    pub(super) c_oflag: u32,
    pub(super) c_cflag: u32,
    pub(super) c_lflag: u32,
    pub(super) c_line: u8,
    pub(super) c_cc: [u8; 19],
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

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct KernelTermios2 {
    pub(super) base: KernelTermios,
    pub(super) c_ispeed: u32,
    pub(super) c_ospeed: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(super) struct WinSize {
    pub(super) ws_row: u16,
    pub(super) ws_col: u16,
    pub(super) ws_xpixel: u16,
    pub(super) ws_ypixel: u16,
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

impl KernelSyscallRuntime {
    /// Whether `path` names `/dev/tty` or `/dev/console`, under any name.
    pub(super) fn is_console_node(&self, path: &str) -> bool {
        self.vfs
            .as_ref()
            .and_then(|vfs| vfs.stat(path).ok())
            .is_some_and(|st| {
                st.kind == NodeKind::CharDevice
                    && (st.rdev == mkdev(5, 0) || st.rdev == mkdev(5, 1))
            })
    }

    pub(super) fn stdin_has_byte(&mut self) -> bool {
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

    pub(super) fn stdin_next_byte(&mut self) -> Option<u8> {
        TTY.lock().stdin_peek.take().or_else(console::read_byte)
    }

    pub(super) fn tty_ioctl(&mut self, cmd: u32, arg: usize) -> Result<usize, Errno> {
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
                if pgid < 0 {
                    return Err(Errno::EINVAL);
                }
                TTY.lock().tty_pgid = pgid as u64;
                Ok(0)
            }
            TIOCGSID => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let sid = self.signal.lock().sid as i32;
                uaccess::write_user_val(arg, sid)?;
                Ok(0)
            }
            TIOCSCTTY | TIOCNOTTY | TCFLSH | TCSBRK | TCXONC => Ok(0),
            _ => Err(Errno::ENOTTY),
        }
    }
}

impl KernelSyscallRuntime {
    /// Line discipline of `read(2)`: fill `chunk` with console input.
    fn tty_read(&mut self, chunk: &mut [u8]) -> usize {
        let icanon = (crate::tty_io::TTY.lock().termios.c_lflag & ICANON) != 0;
        let echo = (crate::tty_io::TTY.lock().termios.c_lflag & ECHO) != 0;
        let icrnl = (crate::tty_io::TTY.lock().termios.c_iflag & ICRNL) != 0;
        let mut n = 0usize;
        while n < chunk.len() {
            if let Some(b) = self.stdin_next_byte() {
                if crate::tty_io::TTY.lock().serial_shell {
                    if !icanon {
                        let out = if icrnl && b == 13 { 10 } else { b };
                        if echo {
                            console::write_byte(out);
                        }
                        chunk[n] = out;
                        n += 1;
                        // Return immediately in raw/non-canonical mode once >=1 byte is read
                        // unless more bytes are already queued in UART FIFO.
                        if crate::tty_io::TTY.lock().stdin_peek.is_none() {
                            if let Some(next) = console::read_byte() {
                                crate::tty_io::TTY.lock().stdin_peek = Some(next);
                            } else {
                                break;
                            }
                        }
                        continue;
                    }
                    match b {
                        4 => break,
                        8 | 127 => {
                            if n > 0 {
                                n -= 1;
                                if echo {
                                    console::write_str("\x08 \x08");
                                }
                            }
                            continue;
                        }
                        13 | 10 => {
                            if echo {
                                console::write_str("\n");
                            }
                        }
                        32..=126 => {
                            if echo {
                                console::write_byte(b);
                            }
                        }
                        _ => (),
                    }
                }
                chunk[n] = if crate::tty_io::TTY.lock().serial_shell && icrnl && b == 13 {
                    10
                } else {
                    b
                };
                n += 1;
                if crate::tty_io::TTY.lock().serial_shell && (b == 10 || b == 13) {
                    break;
                }
            } else if usermode::is_user_mode_active() && crate::tty_io::TTY.lock().serial_shell {
                if n > 0 && !icanon {
                    break;
                }
                core::hint::spin_loop();
            } else {
                break;
            }
        }
        n
    }

    fn tty_input_ready(&mut self) -> bool {
        !crate::tty_io::TTY.lock().serial_shell || self.stdin_has_byte()
    }

    /// `stat` of standard input and output: the console node.
    fn tty_stat(&self, fd: i32, stat: &mut Stat) {
        if let Some(vst) = self.vfs.as_ref().and_then(|v| v.stat("/dev/console").ok()) {
            stat.st_ino = vst.ino;
            stat.st_mode = 0o020_000 | (vst.mode & 0o7777);
            stat.st_rdev = vst.rdev;
        } else {
            stat.st_ino = (fd + 1) as u64;
            stat.st_mode = 0o020_666; // S_IFCHR | 0666
            stat.st_rdev = 0x0501; // /dev/console (5, 1)
        }
    }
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
pub(super) struct TtyInput;
/// Standard output and error of the first process.
pub(super) struct TtyOutput;
/// `/dev/console` or `/dev/tty` opened by path: a VFS file for data and
/// metadata, a terminal for polling and `ioctl`.
pub(super) struct ConsoleFile;

impl FileOperations<KernelSyscallRuntime> for TtyInput {
    fn read(&self, _file: &File, rt: &mut KernelSyscallRuntime, buf: usize, count: usize) -> Result<usize, Errno> {
        // The serial console returns what one read gathered.
        let one_shot = crate::tty_io::TTY.lock().serial_shell;
        read_to_user(buf, count, one_shot, |chunk| Ok(rt.tty_read(chunk)))
    }

    fn poll(&self, _file: &File, rt: &mut KernelSyscallRuntime, requested: i16) -> i16 {
        if (requested & POLLIN) != 0 && rt.tty_input_ready() {
            POLLIN
        } else {
            0
        }
    }

    fn unlocked_ioctl(&self, _file: &File, rt: &mut KernelSyscallRuntime, cmd: u32, arg: usize) -> Result<usize, Errno> {
        rt.tty_ioctl(cmd, arg)
    }

    fn bytes_available(&self, _file: &File, rt: &mut KernelSyscallRuntime) -> Result<usize, Errno> {
        Ok(usize::from(rt.stdin_has_byte()))
    }

    fn getattr(&self, _file: &File, rt: &mut KernelSyscallRuntime, fd: i32, stat: &mut Stat) -> Result<(), Errno> {
        rt.tty_stat(fd, stat);
        Ok(())
    }

    fn is_tty_input(&self, _file: &File) -> bool {
        true
    }
}

impl FileOperations<KernelSyscallRuntime> for TtyOutput {
    fn write(&self, _file: &File, _rt: &mut KernelSyscallRuntime, buf: usize, count: usize) -> Result<usize, Errno> {
        write_from_user(buf, count, |chunk| Ok(console_write(chunk)))
    }

    fn write_iter(&self, _file: &File, _rt: &mut KernelSyscallRuntime, data: &[u8]) -> Result<usize, Errno> {
        Ok(console_write(data))
    }

    fn poll(&self, _file: &File, _rt: &mut KernelSyscallRuntime, requested: i16) -> i16 {
        requested & POLLOUT
    }

    fn unlocked_ioctl(&self, _file: &File, rt: &mut KernelSyscallRuntime, cmd: u32, arg: usize) -> Result<usize, Errno> {
        rt.tty_ioctl(cmd, arg)
    }

    fn bytes_available(&self, _file: &File, rt: &mut KernelSyscallRuntime) -> Result<usize, Errno> {
        Ok(usize::from(rt.stdin_has_byte()))
    }

    fn getattr(&self, _file: &File, rt: &mut KernelSyscallRuntime, fd: i32, stat: &mut Stat) -> Result<(), Errno> {
        rt.tty_stat(fd, stat);
        Ok(())
    }
}

impl FileOperations<KernelSyscallRuntime> for ConsoleFile {
    fn read(&self, file: &File, rt: &mut KernelSyscallRuntime, buf: usize, count: usize) -> Result<usize, Errno> {
        VfsFile.read(file, rt, buf, count)
    }

    fn write(&self, file: &File, rt: &mut KernelSyscallRuntime, buf: usize, count: usize) -> Result<usize, Errno> {
        VfsFile.write(file, rt, buf, count)
    }

    fn read_iter(&self, file: &File, rt: &mut KernelSyscallRuntime, out: &mut [u8]) -> Result<usize, Errno> {
        VfsFile.read_iter(file, rt, out)
    }

    fn write_iter(&self, file: &File, rt: &mut KernelSyscallRuntime, data: &[u8]) -> Result<usize, Errno> {
        VfsFile.write_iter(file, rt, data)
    }

    fn pread(&self, file: &File, rt: &mut KernelSyscallRuntime, pos: u64, out: &mut [u8]) -> Result<usize, Errno> {
        VfsFile.pread(file, rt, pos, out)
    }

    fn pwrite(&self, file: &File, rt: &mut KernelSyscallRuntime, pos: u64, data: &[u8]) -> Result<usize, Errno> {
        VfsFile.pwrite(file, rt, pos, data)
    }

    fn llseek(&self, file: &File, rt: &mut KernelSyscallRuntime, offset: isize, whence: i32) -> Result<usize, Errno> {
        VfsFile.llseek(file, rt, offset, whence)
    }

    fn iterate_shared(&self, file: &File, rt: &mut KernelSyscallRuntime) -> Result<Vec<DirEntry>, Errno> {
        VfsFile.iterate_shared(file, rt)
    }

    fn poll(&self, _file: &File, rt: &mut KernelSyscallRuntime, requested: i16) -> i16 {
        let mut events = requested & POLLOUT;
        if (requested & POLLIN) != 0 && rt.tty_input_ready() {
            events |= POLLIN;
        }
        events
    }

    fn unlocked_ioctl(&self, _file: &File, rt: &mut KernelSyscallRuntime, cmd: u32, arg: usize) -> Result<usize, Errno> {
        rt.tty_ioctl(cmd, arg)
    }

    fn bytes_available(&self, _file: &File, rt: &mut KernelSyscallRuntime) -> Result<usize, Errno> {
        Ok(usize::from(rt.stdin_has_byte()))
    }

    fn mmap(&self, file: &File, rt: &mut KernelSyscallRuntime, request: &MmapRequest, vma: &mut VmArea) -> Result<(), Errno> {
        VfsFile.mmap(file, rt, request, vma)
    }

    fn getattr(&self, file: &File, rt: &mut KernelSyscallRuntime, fd: i32, stat: &mut Stat) -> Result<(), Errno> {
        VfsFile.getattr(file, rt, fd, stat)
    }

    fn setsize(&self, file: &File, rt: &mut KernelSyscallRuntime, fd: i32, length: usize) -> Result<(), Errno> {
        VfsFile.setsize(file, rt, fd, length)
    }

    fn fallocate(&self, file: &File, rt: &mut KernelSyscallRuntime, fd: i32, mode: i32, offset: u64, len: u64) -> Result<(), Errno> {
        VfsFile.fallocate(file, rt, fd, mode, offset, len)
    }

    fn security(&self, file: &File, rt: &mut KernelSyscallRuntime) -> Result<Option<(u32, &'static str)>, Errno> {
        VfsFile.security(file, rt)
    }

    fn is_tty_input(&self, file: &File) -> bool {
        VfsFile.is_tty_input(file)
    }
}
