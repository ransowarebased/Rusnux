//! The descriptor table, as in Linux `fs/file.c`: numbers naming open files,
//! each with its own close-on-exec flag.

use alloc::vec::Vec;
use rusnux_arch::abi::fcntl::FD_CLOEXEC;
#[derive(Clone)]
pub struct FdEntry<F> {
    pub file: F,
    pub fd_flags: i32,
}

pub fn close_range<F>(
    fds: &mut [Option<FdEntry<F>>],
    first: u32,
    last: u32,
    cloexec_only: bool,
) -> Vec<F> {
    let mut to_put = Vec::new();
    for (fd, slot) in fds.iter_mut().enumerate().skip(first as usize) {
        if fd > last as usize {
            break;
        }
        if cloexec_only {
            if let Some(entry) = slot {
                entry.fd_flags |= FD_CLOEXEC;
            }
        } else if let Some(entry) = slot.take() {
            to_put.push(entry.file);
        }
    }
    to_put
}

use crate::fcntl::Flock;
use alloc::sync::Arc;
use rusnux_linux::fs::{File, FileContext};
use rusnux_uapi::errno::Errno;
/// Descriptor operations used by fcntl and ioctl.
pub trait DescriptorHost: FileContext {
    fn fdget(&self, fd: i32) -> Result<FdEntry<Arc<File<Self>>>, Errno>;
    fn fd_install_from(
        &mut self,
        min_fd: usize,
        file: Arc<File<Self>>,
        flags: i32,
    ) -> Result<i32, Errno>;
    fn set_cloexec(&mut self, fd: i32, on: bool) -> Result<(), Errno>;
    fn current_pid(&self) -> u64;
    fn check_ioctl(&mut self, fd: i32) -> Result<(), Errno>;
    fn with_file<R>(
        &mut self,
        fd: i32,
        op: impl FnOnce(&mut Self, &Arc<File<Self>>) -> Result<R, Errno>,
    ) -> Result<R, Errno>;
    fn read_int(addr: usize) -> Result<i32, Errno>;
    fn write_int(addr: usize, val: i32) -> Result<(), Errno>;
    fn read_flock(addr: usize) -> Result<Flock, Errno>;
    fn write_flock(addr: usize, val: Flock) -> Result<(), Errno>;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn close_range_marks_then_detaches_only_selected_files() {
        let entry = |file| Some(FdEntry { file, fd_flags: 0 });
        let mut fds = [entry(1), None, entry(3), entry(4)];
        assert!(close_range(&mut fds, 1, 2, true).is_empty());
        assert_eq!(fds[2].as_ref().unwrap().fd_flags, FD_CLOEXEC);
        assert_eq!(fds[3].as_ref().unwrap().fd_flags, 0);
        assert_eq!(close_range(&mut fds, 1, u32::MAX, false), [3, 4]);
        assert!(fds[0].is_some());
        assert!(fds[1..].iter().all(Option::is_none));
    }
}
