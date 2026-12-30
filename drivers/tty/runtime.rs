//! TTY host adapter for the kernel syscall runtime.

use crate::vfs::NodeKind;
use crate::{uaccess, KernelSyscallRuntime};
use rusnux_arch::usermode;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Stat;
use rusnux_tty::TtyHost;

impl TtyHost for KernelSyscallRuntime {
    fn user_mode_active(&self) -> bool {
        usermode::is_user_mode_active()
    }

    fn session_id(&self) -> u64 {
        self.signal.lock().sid
    }

    fn vfs_node_rdev(&self, path: &str) -> Option<(NodeKind, u64)> {
        self.vfs
            .as_ref()
            .and_then(|vfs| vfs.stat(path).ok())
            .map(|st| (st.kind, st.rdev))
    }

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

    fn read_user_bytes(&self, addr: usize, dst: &mut [u8]) -> Result<(), Errno> {
        uaccess::copy_from_user(addr, dst)
    }

    fn write_user_bytes(&self, addr: usize, src: &[u8]) -> Result<(), Errno> {
        uaccess::copy_to_user(addr, src)
    }

    fn read_to_user(
        &mut self,
        buf: usize,
        count: usize,
        one_shot: bool,
        mut fill: impl FnMut(&mut Self, &mut [u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        crate::read_write::read_to_user(buf, count, one_shot, |chunk| fill(self, chunk))
    }

    fn write_from_user(
        &mut self,
        buf: usize,
        count: usize,
        mut sink: impl FnMut(&mut Self, &[u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        crate::read_write::write_from_user(buf, count, |chunk| sink(self, chunk))
    }
}
