//! Filesystem runtime adapters compiled into `rusnux-kernel-core`.

use super::{
    selinux_hooks, selinuxfs, signal, task, tty_io, uaccess, ExecveHookFn, KernelSyscallRuntime,
    AT_EMPTY_PATH, AT_FDCWD, AT_SYMLINK_NOFOLLOW, CAP_CHOWN, CAP_MKNOD, CAP_SYS_CHROOT,
    FD_CLOEXEC, MAX_EPOLL_EVENTS, MAX_EVENTFDS, MAX_PIPES, O_APPEND, O_CLOEXEC, O_NONBLOCK,
    PIPE_BUF_CAP, POLLERR, POLLHUP, S_IFCHR, S_IFIFO, S_IFREG, S_IFSOCK,
};

pub(crate) mod char_dev;
pub(crate) mod d_path;
pub(crate) mod elf_load;
pub(crate) mod eventfd;
pub(crate) mod eventpoll;
pub(crate) mod exec;
pub(crate) mod ext4_file;
pub(crate) mod file;
pub(crate) mod file_table;
pub(crate) mod namei;
pub(crate) mod namespace;
pub(crate) mod open;
pub(crate) mod pipe;
pub(crate) mod proc_attr;
pub(crate) mod proc_namespaces;
pub(crate) mod read_write;
pub(crate) mod readdir;
pub(crate) mod select;
pub(crate) mod stat;
pub(crate) mod statfs;
pub(crate) mod utimes;
pub(crate) mod vfs_file;
pub(crate) mod xattr;
