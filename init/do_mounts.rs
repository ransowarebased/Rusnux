//! Discover the root partition and run optional, read-only probes in profile order.

use alloc::vec;
use rusnux_fs::{scan_gpt_partitions_summary, BlockDevice, GptEntry, PartitionView, StorageError};
use rusnux_kernel_core::{log_info, log_warn};

pub(super) struct PartitionProbe {
    pub(super) label: &'static str,
    pub(super) inspect: fn(&mut dyn BlockDevice),
}

pub(super) struct RootSpec {
    pub(super) label: &'static str,
    pub(super) probes: &'static [PartitionProbe],
}

pub(super) fn prepare_namespace(
    disk: &mut dyn BlockDevice,
    spec: &RootSpec,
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
    for entry in parts {
        let mut buf = [0u8; 144];
        let name = entry.decode_name(&mut buf);
        if name == spec.label || spec.probes.iter().any(|p| p.label == name) {
            log_info!(
                "gpt",
                "part={} lba={} mib={}",
                name,
                entry.first_lba,
                mib(entry.sector_count())
            );
        }
    }

    let find = |label: &str| parts.iter().rev().find(|p| p.name_eq(label));
    for probe in spec.probes {
        if let Some(entry) = find(probe.label) {
            match PartitionView::from_entry(disk, entry) {
                Ok(mut view) => {
                    (probe.inspect)(&mut view);
                    crate::recovery::progress();
                }
                Err(e) => log_warn!("gpt", "{} partition view: {:?}", probe.label, e),
            }
        }
    }
    Ok(find(spec.label).copied())
}
