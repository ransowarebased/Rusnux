use rusnux_uapi::types::StatFs;

pub fn to_statfs(sf: crate::vfs::VfsStatFs) -> StatFs {
    StatFs {
        f_type: sf.fs_type,
        f_bsize: sf.block_size,
        f_blocks: sf.blocks,
        f_bfree: sf.bfree,
        f_bavail: sf.bavail,
        f_files: sf.files,
        f_ffree: sf.ffree,
        f_fsid: [0, 0],
        f_namelen: sf.namelen,
        f_frsize: sf.block_size,
        f_flags: sf.flags,
        f_spare: [0; 4],
    }
}
