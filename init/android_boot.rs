//! Android system-as-root profile. All partition reads use bounded read-only views.

use crate::do_mounts::{PartitionProbe, RootSpec};
use crate::RUNTIME;
use rusnux_fs::{probe_ext4_paths, BlockDevice, Ext4Reader, Ext4Volume, F2FS_SUPER_MAGIC};
use rusnux_kernel_core::{log_info, log_warn};
use rusnux_security::parse_policydb_summary;

pub(super) const INIT_PATHS: &[&str] = &["/system/bin/init", "/bin/init"];
pub(super) const ENV: &[&str] = &["PATH=/sbin:/system/sbin:/system/bin:/system/xbin:/vendor/bin"];

pub(super) const ROOT: RootSpec = RootSpec {
    label: "system",
    probes: &[
        PartitionProbe {
            label: "system",
            inspect: probe_system,
        },
        PartitionProbe {
            label: "vendor",
            inspect: probe_vendor_sepolicy,
        },
        PartitionProbe {
            label: "metadata",
            inspect: probe_metadata,
        },
        PartitionProbe {
            label: "userdata",
            inspect: probe_userdata,
        },
    ],
};

fn probe_system(view: &mut dyn BlockDevice) {
    match probe_ext4_paths(view, &["/system/bin/init"], |_, _, _| {}, |_, _| {}) {
        Ok(ext) => log_info!(
            "ext4",
            "system bs={} ino={} blk={} init={}",
            ext.block_size,
            ext.inode_count,
            ext.block_count,
            ext.matched_count > 0
        ),
        Err(e) => log_warn!("ext4", "system err: {:?}", e),
    }
}

fn probe_metadata(view: &mut dyn BlockDevice) {
    match Ext4Reader::probe(view, 0) {
        Ok(sb) => log_info!("ext4", "metadata bs={}", sb.block_size),
        Err(e) => log_warn!("ext4", "metadata err: {:?}", e),
    }
}

fn probe_userdata(view: &mut dyn BlockDevice) {
    let bs = view.block_size();
    let offset = rusnux_fs::f2fs::F2FS_SUPER_OFFSET;
    let mut sector = [0u8; 4096];
    if bs == 0 || bs > sector.len() || offset % bs + 4 > bs {
        return;
    }
    if view
        .read_blocks((offset / bs) as u64, &mut sector[..bs])
        .is_ok()
    {
        let i = offset % bs;
        let magic = u32::from_le_bytes([sector[i], sector[i + 1], sector[i + 2], sector[i + 3]]);
        log_info!(
            "userdata",
            "f2fs=0x{:08x} ok={}",
            magic,
            magic == F2FS_SUPER_MAGIC
        );
    }
}

/// Stack prefix read for `precompiled_sepolicy` header parsing (>= 32 B for ext header).
const SEPOLICY_PREFIX_LEN: usize = 64;
fn probe_vendor_sepolicy(view: &mut dyn BlockDevice) {
    let mut vol = match Ext4Volume::mount(view, 0) {
        Ok(v) => v,
        Err(e) => {
            log_warn!("sepolicy", "vendor mount err: {:?}", e);
            return;
        }
    };

    let candidates = [
        "/etc/selinux/precompiled_sepolicy",
        "/selinux/precompiled_sepolicy",
    ];
    let mut found: Option<(&str, u32)> = None;
    for path in candidates {
        if let Ok(ino) = vol.lookup_path(path) {
            found = Some((path, ino));
            break;
        }
    }
    let Some((path, ino)) = found else {
        log_warn!("sepolicy", "not found");
        return;
    };

    let inode = match vol.read_inode(ino) {
        Ok(i) => i,
        Err(e) => {
            log_warn!("sepolicy", "inode err: {:?}", e);
            return;
        }
    };
    if inode.is_symlink() {
        let mut target = [0u8; 128];
        let tlen = vol.read_symlink(ino, &mut target).unwrap_or(0);
        let tstr = core::str::from_utf8(&target[..tlen]).unwrap_or("?");
        log_info!("sepolicy", "{} -> {}", path, tstr);
        return;
    }
    if !inode.is_file() {
        log_warn!("sepolicy", "{} not file", path);
        return;
    }

    let mut hdr = [0u8; SEPOLICY_PREFIX_LEN];
    let (n, total_size) = match vol.read_file_prefix_by_path(path, &mut hdr) {
        Ok(r) => r,
        Err(e) => {
            log_warn!("sepolicy", "read err: {:?}", e);
            return;
        }
    };

    match parse_policydb_summary(&hdr[..n]) {
        Ok(summary) => {
            let load_res = {
                let mut guard = RUNTIME.lock();
                if let Some(ref mut rt) = *guard {
                    rt.selinux
                        .load_policydb_from_bytes(&hdr[..n])
                        .map(|_| rt.selinux.policyload())
                } else {
                    Ok(0)
                }
            };
            match load_res {
                Ok(gen) => {
                    log_info!(
                        "sepolicy",
                        "size={} ver={} mls={} unk={} sym={} ocon={} gen={}",
                        total_size,
                        summary.version,
                        summary.mls,
                        summary.handle_unknown.as_str(),
                        summary.sym_num,
                        summary.ocon_num,
                        gen
                    );
                }
                Err(e) => log_warn!("sepolicy", "load err: {:?}", e),
            }
        }
        Err(e) => log_warn!("sepolicy", "parse err (n={}): {:?}", n, e),
    }
}
