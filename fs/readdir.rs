//! `getdents64(2)` (Linux `fs/readdir.c`).

use crate::internal::Current;
use crate::vfs::{DirEntry, NodeKind};
use rusnux_linux::uaccess;
use rusnux_security::selinux::hooks::MacHooks;
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::LinuxDirent64;

/// Where `d_name` starts in `struct linux_dirent64`.
const NAME: usize = LinuxDirent64::HEADER_SIZE;

/// Emits the records of `dir` from `position` on into `count` bytes. Returns the
/// bytes used and the position of the next record.
pub fn getdents64(
    dir: &[DirEntry],
    mut position: u64,
    count: usize,
    mut emit: impl FnMut(usize, &[u8]) -> Result<(), Errno>,
) -> Result<(usize, u64), Errno> {
    let mut total = 0;
    let start = usize::try_from(position).unwrap_or(usize::MAX);
    for (idx, e) in dir.iter().enumerate().skip(start) {
        let size = LinuxDirent64::record_len(e.name.len());
        let Ok(reclen) = u16::try_from(size) else {
            return Err(Errno::ENAMETOOLONG);
        };
        if size > count.saturating_sub(total) {
            if total == 0 {
                return Err(Errno::EINVAL);
            }
            break;
        }
        let mut record = alloc::vec![0u8; size];
        record[..8].copy_from_slice(&e.ino.to_le_bytes());
        record[8..16].copy_from_slice(&((idx + 1) as u64).to_le_bytes());
        record[16..18].copy_from_slice(&reclen.to_le_bytes());
        record[18] = match e.kind {
            NodeKind::Directory => 4,
            NodeKind::Regular => 8,
            NodeKind::Symlink => 10,
            NodeKind::CharDevice => 2,
            NodeKind::BlockDevice => 6,
            NodeKind::Fifo => 1,
            NodeKind::Socket => 12,
        };
        record[NAME..NAME + e.name.len()].copy_from_slice(e.name.as_bytes());
        emit(total, &record)?;
        total += size;
        position = (idx + 1) as u64;
    }
    Ok((total, position))
}

/// `getdents64(2)`.
pub fn sys_getdents64<C: Current>(
    rt: &mut C,
    fd: i32,
    dirp: usize,
    count: usize,
) -> Result<usize, Errno> {
    rt.mac_fd(fd, &["read"])?;
    rt.with_file(fd, |rt, file| {
        let dir = file.f_op.iterate_shared(file, rt)?;
        let (total, position) = getdents64(&dir, file.pos(), count, |off, record| {
            uaccess::copy_to_user(dirp.checked_add(off).ok_or(Errno::EFAULT)?, record)
        })?;
        file.set_pos(position);
        Ok(total)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec::Vec;

    fn entry(ino: u64, name: &str) -> DirEntry {
        DirEntry {
            ino,
            kind: NodeKind::Regular,
            name: String::from(name),
        }
    }

    fn read(dir: &[DirEntry], position: u64, count: usize) -> Result<(Vec<u8>, u64), Errno> {
        let mut out = Vec::new();
        let (total, next) = getdents64(dir, position, count, |offset, record| {
            assert_eq!(offset, out.len());
            out.extend_from_slice(record);
            Ok(())
        })?;
        assert_eq!(total, out.len());
        Ok((out, next))
    }

    #[test]
    fn records_follow_linux_dirent64() {
        let dir = [entry(7, "a"), entry(8, "abcde")];
        let (out, next) = read(&dir, 0, 4096).unwrap();
        assert_eq!(next, 2);
        // 19 byte header, name, NUL, padded to 8 bytes.
        assert_eq!(out.len(), 24 + 32);
        assert_eq!(out[..8], 7u64.to_le_bytes());
        assert_eq!(out[8..16], 1i64.to_le_bytes());
        assert_eq!(out[16..18], 24u16.to_le_bytes());
        assert_eq!(out[18], 8);
        assert_eq!(&out[19..24], b"a\0\0\0\0");
        assert_eq!(out[24 + 16..24 + 18], 32u16.to_le_bytes());
        assert_eq!(&out[24 + 19..24 + 25], b"abcde\0");
    }

    #[test]
    fn small_buffers_and_the_end() {
        let dir = [entry(7, "a"), entry(8, "b")];
        assert_eq!(read(&dir, 0, 23), Err(Errno::EINVAL));
        assert_eq!(read(&dir, 0, 47).unwrap().1, 1);
        assert_eq!(read(&dir, 2, 4096), Ok((Vec::new(), 2)));
        assert_eq!(read(&dir, 99, 0), Ok((Vec::new(), 99)));
        assert_eq!(read(&dir, u64::MAX, 4096), Ok((Vec::new(), u64::MAX)));
    }

    #[test]
    fn a_name_too_long_for_d_reclen_is_an_error() {
        let name = "x".repeat(usize::from(u16::MAX));
        assert_eq!(
            read(&[entry(1, &name)], 0, usize::MAX),
            Err(Errno::ENAMETOOLONG)
        );
    }
}
