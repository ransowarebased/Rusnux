//! Select the block-backed root from the boot command line.

use alloc::vec;
use rusnux_fs::{scan_gpt_partitions_summary, BlockDevice, GptEntry, StorageError};
use rusnux_kernel_core::log_info;

/// Only GPT partition labels are currently supported by the block boot path.
pub(super) fn root_label(args: &str) -> Option<&str> {
    crate::boot_arg(args, "root")?
        .strip_prefix("PARTLABEL=")
        .filter(|label| !label.is_empty())
}

pub(super) fn prepare_namespace(
    disk: &mut dyn BlockDevice,
    label: &str,
) -> Result<Option<GptEntry>, StorageError> {
    let mut entries = vec![GptEntry::default(); 96];
    let summary = scan_gpt_partitions_summary(disk, &mut entries)?;
    let parts = &entries[..summary.stored_partitions];
    let mib = |blocks: u64| blocks.saturating_mul(disk.block_size() as u64) / (1024 * 1024);
    log_info!(
        "gpt",
        "crc={} total={} live={} disk_mib={}",
        summary.crc_ok,
        summary.num_entries_total,
        summary.live_partitions,
        mib(disk.block_count())
    );
    let root = parts.iter().rev().find(|entry| entry.name_eq(label));
    if let Some(entry) = root {
        log_info!(
            "gpt",
            "part={} lba={} mib={}",
            label,
            entry.first_lba,
            mib(entry.sector_count())
        );
    }
    Ok(root.copied())
}
