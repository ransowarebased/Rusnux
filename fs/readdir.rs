use super::file::FdKind;
use super::namespace::vfs_to_errno;
use super::selinuxfs::selinuxfs_ino;
use super::{uaccess, KernelSyscallRuntime};
use crate::vfs::{DirEntry, NodeKind};
use rusnux_linux_compat::errno::Errno;

pub(super) fn sys_getdents64(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    dirp: usize,
    count: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    rt.mac_fd(fd, &["read"])?;
    let kind = {
        let files = rt.files.lock();
        files
            .fds
            .get(fd as usize)
            .and_then(Option::as_ref)
            .ok_or(Errno::EBADF)?
            .kind
            .clone()
    };
    // Directory positions of a selinuxfs node share its byte offset.
    let (dir, mut position) = match &kind {
        FdKind::VfsFile { path, offset } => (
            rt.vfs
                .as_ref()
                .ok_or(Errno::ENOENT)?
                .readdir(path)
                .map_err(vfs_to_errno)?,
            *offset,
        ),
        FdKind::SelinuxNode { name, offset, .. } => (
            crate::selinux_hooks::SELINUX
                .lock()
                .list_dir(name)
                .ok_or(Errno::ENOTDIR)?
                .into_iter()
                .map(|(child, directory)| DirEntry {
                    ino: selinuxfs_ino(&child),
                    kind: if directory {
                        NodeKind::Directory
                    } else {
                        NodeKind::Regular
                    },
                    name: child,
                })
                .collect(),
            *offset as u64,
        ),
        _ => return Err(Errno::ENOTDIR),
    };
    let mut total = 0;
    for (idx, e) in dir.iter().enumerate().skip(position as usize) {
        let size = (20 + e.name.len()).next_multiple_of(8);
        if size > count - total {
            if total == 0 {
                return Err(Errno::EINVAL);
            }
            break;
        }
        let mut record = alloc::vec![0u8;size];
        record[..8].copy_from_slice(&e.ino.to_le_bytes());
        record[8..16].copy_from_slice(&((idx + 1) as u64).to_le_bytes());
        record[16..18].copy_from_slice(&(size as u16).to_le_bytes());
        record[18] = match e.kind {
            NodeKind::Directory => 4,
            NodeKind::Regular => 8,
            NodeKind::Symlink => 10,
            NodeKind::CharDevice => 2,
            NodeKind::BlockDevice => 6,
            NodeKind::Fifo => 1,
            NodeKind::Socket => 12,
        };
        record[19..19 + e.name.len()].copy_from_slice(e.name.as_bytes());
        uaccess::copy_to_user(dirp.checked_add(total).ok_or(Errno::EFAULT)?, &record)?;
        total += size;
        position = (idx + 1) as u64;
    }
    if let Some(Some(entry)) = rt.files.lock().fds.get_mut(fd as usize) {
        match &mut entry.kind {
            FdKind::VfsFile { offset, .. } => *offset = position,
            FdKind::SelinuxNode { offset, .. } => *offset = position as usize,
            _ => (),
        }
    }
    Ok(total)
}
