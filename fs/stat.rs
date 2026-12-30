use crate::vfs::{NodeKind, Stat as VfsStat};
use rusnux_uapi::types::Stat as AbiStat;

/// Copy the attributes of a VFS node into `st`.
pub fn fill_vfs_stat(st: &mut AbiStat, vst: &VfsStat) {
    let ftype = match vst.kind {
        NodeKind::Regular => 0o100_000,
        NodeKind::Directory => 0o040_000,
        NodeKind::CharDevice => 0o020_000,
        NodeKind::BlockDevice => 0o060_000,
        NodeKind::Symlink => 0o120_000,
        NodeKind::Fifo => 0o010_000,
        NodeKind::Socket => 0o140_000,
    };
    st.st_ino = vst.ino;
    st.st_mode = ftype | (vst.mode & 0o7777);
    st.st_nlink = vst.nlink.max(1);
    st.st_uid = vst.uid;
    st.st_gid = vst.gid;
    st.st_rdev = vst.rdev;
    st.st_size = vst.size as i64;
    st.st_blocks = vst.size.div_ceil(512) as i64;
    st.st_atime = vst.atime_sec as i64;
    st.st_atime_nsec = vst.atime_nsec as i64;
    st.st_mtime = vst.mtime_sec as i64;
    st.st_mtime_nsec = vst.mtime_nsec as i64;
    st.st_ctime = vst.ctime_sec as i64;
    st.st_ctime_nsec = vst.ctime_nsec as i64;
}
