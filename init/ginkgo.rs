use rusnux_arch_aarch64::timer;
use rusnux_drv_storage::{SdhciHost, SdhciProfile};
use rusnux_fs::{
    probe_ext4_root, scan_gpt_partitions_summary, BlockDevice, GptEntry, PartitionView,
    F2FS_SUPER_MAGIC,
};
use rusnux_kernel_core::{log_info, log_warn};

use super::board;

pub(super) fn probe_emmc_readonly() {
    extern crate alloc;
    use alloc::vec;

    board::enable_sdcc1_clocks();
    // SAFETY: `board::enable_sdcc1_clocks()` has enabled the SM6125 SDCC1 clocks, and
    // `SdhciProfile::sm6125_emmc()` targets the exclusive read/write eMMC MMIO aperture
    // (`4744000.sdhci`) used solely by this local `host` instance during early boot probe.
    let mut host = unsafe { SdhciHost::from_profile(SdhciProfile::sm6125_emmc()) };
    host.set_delay_fn(timer::delay_us);
    let probe_res = host.probe();
    let diag = host.diag();
    log_info!(
        "emmc",
        "probe={:?} ver=0x{:x} caps0=0x{:08x} pstate=0x{:08x} int=0x{:08x} pwr=0x{:02x} clk=0x{:04x}",
        probe_res,
        diag.host_ver,
        diag.caps0,
        diag.present_state,
        diag.int_status,
        diag.pwr_reg,
        diag.clk_ctl
    );
    if probe_res.is_err() {
        return;
    }

    let mut parts = vec![GptEntry::default(); 96];
    let summary = match scan_gpt_partitions_summary(&mut host, &mut parts) {
        Ok(s) => s,
        Err(e) => {
            let d = host.diag();
            log_warn!(
                "gpt",
                "scan failed: {:?} init={} step={} br={} int=0x{:08x} err=0x{:04x} ie=0x{:08x} last={:?}",
                e,
                d.init_stage,
                d.last_step,
                d.blocks_read,
                d.int_status,
                d.err_int,
                d.int_enable,
                d.last_err
            );
            log_warn!(
                "emmc-diag",
                "pwr=0x{:02x} ocr=0x{:08x} clk=0x{:04x} hc1=0x{:02x} hc2=0x{:04x} vs=0x{:08x} pctl=0x{:08x} hcm=0x{:08x} cqe=0x{:08x} r0=0x{:08x}",
                d.pwr_reg,
                d.ocr,
                d.clk_ctl,
                d.host_ctl1,
                d.host_ctl2,
                d.vendor_spec,
                d.pwrctl_status,
                d.hc_mode,
                d.cqe_cfg,
                d.resp0
            );
            return;
        }
    };
    log_info!(
        "gpt",
        "crc_ok={} total={} live={} stored={}",
        summary.crc_ok,
        summary.num_entries_total,
        summary.live_partitions,
        summary.stored_partitions
    );

    let total_blocks = host.total_blocks();
    log_info!(
        "emmc",
        "total_blocks={} ({} MiB) init={} clk=0x{:04x}",
        total_blocks,
        total_blocks.saturating_mul(512) / (1024 * 1024),
        host.diag().init_stage,
        host.diag().clk_ctl
    );

    let mut system_entry: Option<GptEntry> = None;
    let mut vendor_entry: Option<GptEntry> = None;
    let mut metadata_entry: Option<GptEntry> = None;
    let mut userdata_entry: Option<GptEntry> = None;
    let mut name_buf = [0u8; 36];
    for p in &parts[..summary.stored_partitions] {
        let name = p.decode_name(&mut name_buf);
        let is_key = matches!(
            name,
            "system" | "vendor" | "metadata" | "userdata" | "boot" | "persist"
        );
        if is_key {
            let size_mib = p.sector_count().saturating_mul(512) / (1024 * 1024);
            log_info!(
                "gpt",
                "part={} lba={} size={} MiB",
                name,
                p.first_lba,
                size_mib
            );
            match name {
                "system" => system_entry = Some(*p),
                "vendor" => vendor_entry = Some(*p),
                "metadata" => metadata_entry = Some(*p),
                "userdata" => userdata_entry = Some(*p),
                _ => {}
            }
        }
    }

    for (label, entry_opt, max_entries) in [
        ("system", system_entry, 16usize),
        ("vendor", vendor_entry, 8usize),
        ("metadata", metadata_entry, 4usize),
    ] {
        if let Some(entry) = entry_opt {
            match PartitionView::from_entry(&mut host, &entry) {
                Ok(mut view) => {
                    let mut logged = 0usize;
                    match probe_ext4_root(&mut view, |name, ino, ftype| {
                        if logged < max_entries {
                            log_info!("ext4-root", "{}: ino={} t={} {}", label, ino, ftype, name);
                            logged += 1;
                        }
                    }) {
                        Ok(ext) => {
                            log_info!(
                                "ext4-info",
                                "{}: bs={} inodes={} blocks={} entries={} init={} build_prop={}",
                                label,
                                ext.block_size,
                                ext.inode_count,
                                ext.block_count,
                                ext.dir_entry_count,
                                ext.has_system_bin_init,
                                ext.has_build_prop
                            );
                        }
                        Err(e) => {
                            log_warn!("ext4-info", "{}: probe failed: {:?}", label, e);
                        }
                    }
                }
                Err(e) => log_warn!("ext4-info", "{}: view failed: {:?}", label, e),
            }
        }
    }

    if let Some(ud_entry) = userdata_entry {
        if let Ok(mut view) = PartitionView::from_entry(&mut host, &ud_entry) {
            let mut sb = [0u8; 512];
            match view.read_blocks(2, &mut sb) {
                Ok(()) => {
                    let magic = u32::from_le_bytes([sb[0], sb[1], sb[2], sb[3]]);
                    log_info!(
                        "userdata",
                        "f2fs_magic=0x{:08x} match={}",
                        magic,
                        magic == F2FS_SUPER_MAGIC
                    );
                }
                Err(e) => log_warn!("userdata", "read lba=2 failed: {:?}", e),
            }
        }
    }

    let final_diag = host.diag();
    log_info!(
        "emmc",
        "done blocks_read={} last_err={:?}",
        final_diag.blocks_read,
        final_diag.last_err
    );
}
