//! Generic POSIX default boot profile used when `android-compat` is disabled.

use crate::do_mounts::{PartitionProbe, RootSpec};
use rusnux_fs::{probe_ext4_paths, BlockDevice};
use rusnux_kernel_core::{log_info, log_warn};

pub(super) const INIT_PATHS: &[&str] = &["/sbin/init", "/bin/init", "/init"];
pub(super) const ENV: &[&str] = &["PATH=/sbin:/bin"];

pub(super) const ROOT: RootSpec = RootSpec {
    label: "root",
    probes: &[PartitionProbe {
        label: "root",
        inspect: probe_root,
    }],
};

fn probe_root(view: &mut dyn BlockDevice) {
    match probe_ext4_paths(view, INIT_PATHS, |_, _, _| {}, |_, _| {}) {
        Ok(ext) => log_info!(
            "ext4",
            "root bs={} ino={} blk={} init={}",
            ext.block_size,
            ext.inode_count,
            ext.block_count,
            ext.matched_count > 0
        ),
        Err(e) => log_warn!("ext4", "root err: {:?}", e),
    }
}
