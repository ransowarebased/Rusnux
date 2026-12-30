use super::file::FdKind;
use super::{
    uaccess, KernelSyscallRuntime, FD_CLOEXEC, FIOCLEX, FIONBIO, FIONCLEX, FIONREAD, O_NONBLOCK,
};
use crate::console;
use crate::global::Global;
use core::mem::size_of;
use rusnux_linux_compat::errno::Errno;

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

    pub(super) fn fd_is_tty_in(&self, fd: i32) -> bool {
        match self
            .files
            .lock()
            .fds
            .get(fd as usize)
            .and_then(Option::as_ref)
            .map(|e| &e.kind)
        {
            Some(FdKind::Stdin) => true,
            Some(FdKind::VfsFile { path, .. }) => path == "/dev/tty" || path == "/dev/console",
            _ => false,
        }
    }

    pub(super) fn tty_ioctl(&mut self, fd: i32, cmd: u32, arg: usize) -> Result<usize, Errno> {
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
            FIOCLEX => {
                if let Some(Some(entry)) = self.files.lock().fds.get_mut(fd as usize) {
                    entry.fd_flags |= FD_CLOEXEC;
                }
                Ok(0)
            }
            FIONCLEX => {
                if let Some(Some(entry)) = self.files.lock().fds.get_mut(fd as usize) {
                    entry.fd_flags &= !FD_CLOEXEC;
                }
                Ok(0)
            }
            FIONBIO => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let on: i32 = uaccess::read_user_val(arg)?;
                if let Some(Some(entry)) = self.files.lock().fds.get_mut(fd as usize) {
                    if on != 0 {
                        entry.status_flags |= O_NONBLOCK;
                    } else {
                        entry.status_flags &= !O_NONBLOCK;
                    }
                }
                Ok(0)
            }
            FIONREAD => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let avail = i32::from(self.stdin_has_byte());
                uaccess::write_user_val(arg, avail)?;
                Ok(0)
            }
            _ => Err(Errno::ENOTTY),
        }
    }
}
