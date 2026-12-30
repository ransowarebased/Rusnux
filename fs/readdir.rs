shared_operations! {
    use crate::vfs::{DirEntry, NodeKind};
    use rusnux_uapi::errno::Errno;

    pub fn getdents64(
        dir: &[DirEntry],
        mut position: u64,
        count: usize,
        mut emit: impl FnMut(usize, &[u8]) -> Result<(), Errno>,
    ) -> Result<(usize, u64), Errno> {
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
            emit(total, &record)?;
            total += size;
            position = (idx + 1) as u64;
        }
        Ok((total, position))
    }
}

task_operations! {
    use super::{uaccess, KernelSyscallRuntime};

    use rusnux_linux_compat::errno::Errno;

    pub(super) fn sys_getdents64(
        rt: &mut KernelSyscallRuntime,
        fd: i32,
        dirp: usize,
        count: usize,
    ) -> Result<usize, Errno> {
        rt.mac_fd(fd, &["read"])?;
        rt.with_file(fd, |rt, file| {
            let dir = file.f_op.iterate_shared(file, rt)?;
            let (total, position) =
                rusnux_fs::readdir::getdents64(&dir, file.pos(), count, |off, record| {
                    uaccess::copy_to_user(dirp.checked_add(off).ok_or(Errno::EFAULT)?, record)
                })?;
            file.set_pos(position);
            Ok(total)
        })
    }
}
