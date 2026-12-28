use rusnux_arch_aarch64::{psci, timer};
use rusnux_drv_bus::QcomSpmiArb;
use rusnux_drv_storage::{SdhciHost, SdhciProfile};
use rusnux_drv_trustzone::qseecom::probe_qseecom_region;
use rusnux_drv_trustzone::scm::{probe_scm_readonly, ScmClient, SmcCall, SmcFn, SmcResult};
use rusnux_drv_trustzone::QSEECOM_REGION_BASE;
use rusnux_fs::{
    probe_ext4_root, scan_gpt_partitions_summary, BlockDevice, Ext4Volume, GptEntry, PartitionView,
    F2FS_SUPER_MAGIC,
};
use rusnux_kernel_core::elf::{ELF_MAGIC, PT_INTERP, PT_LOAD};
use rusnux_kernel_core::mm::heap::GLOBAL_HEAP;
use rusnux_kernel_core::{log_info, log_warn};
use rusnux_security::parse_policydb_summary;

use super::{board, RUNTIME};

/// Maximum stack buffer used to read ELF64 headers/phdrs without heap allocation.
const ELF_PREFIX_LEN: usize = 4096;
/// Maximum `PT_INTERP` path length logged/resolved from real MIUI ELFs.
const MAX_INTERP_LEN: usize = 128;
/// Stack prefix read for `precompiled_sepolicy` header parsing (>= 32 B for ext header).
const SEPOLICY_PREFIX_LEN: usize = 64;
/// QSEECOM reserved region size verified in SM6125 DTB #8 (`dt_map::QSEECOM_REGION_SIZE`).
const QSEECOM_SIZE_U64: u64 = board::dt_map::QSEECOM_REGION_SIZE as u64;

#[derive(Clone, Copy)]
struct ElfPrefixSummary {
    e_type: u16,
    e_entry: u64,
    e_phnum: u16,
    load_count: u16,
    interp_off: u64,
    interp_len: u64,
}

#[inline]
fn le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

/// Inspects an ELF64 header + program header table from a bounded prefix buffer.
/// Unlike `Elf64Image::parse`, this succeeds even when `PT_LOAD` segments extend past `prefix`.
fn parse_elf64_prefix(prefix: &[u8]) -> Option<ElfPrefixSummary> {
    if prefix.len() < 64 || prefix[0..4] != ELF_MAGIC || prefix[4] != 2 || prefix[5] != 1 {
        return None;
    }
    let e_type = le_u16(prefix, 16);
    let e_machine = le_u16(prefix, 18);
    if e_machine != 183 {
        // Not EM_AARCH64
        return None;
    }
    let e_entry = le_u64(prefix, 24);
    let e_phoff = le_u64(prefix, 32) as usize;
    let e_phentsize = le_u16(prefix, 54) as usize;
    let e_phnum = le_u16(prefix, 56);
    if e_phentsize < 56 {
        return None;
    }
    let ph_bytes = e_phentsize.checked_mul(usize::from(e_phnum))?;
    let ph_end = e_phoff.checked_add(ph_bytes)?;
    if ph_end > prefix.len() {
        return None;
    }

    let mut load_count = 0u16;
    let mut interp_off = 0u64;
    let mut interp_len = 0u64;
    for i in 0..usize::from(e_phnum) {
        let off = e_phoff + i * e_phentsize;
        let p_type = le_u32(prefix, off);
        if p_type == PT_LOAD {
            load_count = load_count.saturating_add(1);
        } else if p_type == PT_INTERP && interp_len == 0 {
            interp_off = le_u64(prefix, off + 8);
            interp_len = le_u64(prefix, off + 32);
        }
    }

    Some(ElfPrefixSummary {
        e_type,
        e_entry,
        e_phnum,
        load_count,
        interp_off,
        interp_len,
    })
}

fn read_interp_str<'a, D: BlockDevice + ?Sized>(
    vol: &mut Ext4Volume<'_, D>,
    ino: u32,
    prefix: &[u8],
    info: &ElfPrefixSummary,
    out: &'a mut [u8; MAX_INTERP_LEN],
) -> Option<&'a str> {
    if info.interp_len == 0 {
        return None;
    }
    let want = (info.interp_len as usize).min(MAX_INTERP_LEN);
    let end = info.interp_off.checked_add(want as u64)?;
    let n = if end <= prefix.len() as u64 {
        let start = info.interp_off as usize;
        out[..want].copy_from_slice(&prefix[start..start + want]);
        want
    } else {
        vol.read_inode_data(ino, info.interp_off, &mut out[..want])
            .ok()?
    };
    let nul = out[..n].iter().position(|&b| b == 0).unwrap_or(n);
    core::str::from_utf8(&out[..nul]).ok()
}

fn probe_vendor_sepolicy<D: BlockDevice + ?Sized>(view: &mut D) {
    let mut vol = match Ext4Volume::mount(view, 0) {
        Ok(v) => v,
        Err(e) => {
            log_warn!("sepolicy", "vendor ext4 mount failed: {:?}", e);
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
        log_warn!("sepolicy", "precompiled_sepolicy not found on vendor");
        return;
    };

    let inode = match vol.read_inode(ino) {
        Ok(i) => i,
        Err(e) => {
            log_warn!("sepolicy", "read_inode {} failed: {:?}", path, e);
            return;
        }
    };
    if inode.is_symlink() {
        let mut target = [0u8; MAX_INTERP_LEN];
        let tlen = vol.read_symlink(ino, &mut target).unwrap_or(0);
        let tstr = core::str::from_utf8(&target[..tlen]).unwrap_or("?");
        log_info!("sepolicy", "{} is symlink -> {}", path, tstr);
        return;
    }
    if !inode.is_file() {
        log_warn!("sepolicy", "{} not a regular file", path);
        return;
    }

    let mut hdr = [0u8; SEPOLICY_PREFIX_LEN];
    let (n, total_size) = match vol.read_file_prefix_by_path(path, &mut hdr) {
        Ok(r) => r,
        Err(e) => {
            log_warn!("sepolicy", "prefix read {} failed: {:?}", path, e);
            return;
        }
    };

    match parse_policydb_summary(&hdr[..n]) {
        Ok(summary) => {
            let load_res = {
                let mut guard = RUNTIME.lock();
                if let Some(ref mut rt) = *guard {
                    rt.selinux.load_policydb_from_bytes(&hdr[..n]).map(|_| rt.selinux.policyload())
                } else {
                    Ok(0)
                }
            };
            match load_res {
                Ok(gen) => {
                    log_info!(
                        "sepolicy",
                        "path={} size={} ver={} mls={} unk={} sym={} ocon={} ext={} load=ok gen={}",
                        path,
                        total_size,
                        summary.version,
                        summary.mls,
                        summary.handle_unknown.as_str(),
                        summary.sym_num,
                        summary.ocon_num,
                        summary.has_ext_header,
                        gen
                    );
                }
                Err(e) => {
                    log_warn!(
                        "sepolicy",
                        "path={} size={} ver={} load=err({:?})",
                        path,
                        total_size,
                        summary.version,
                        e
                    );
                }
            }
        }
        Err(e) => {
            log_warn!(
                "sepolicy",
                "parse {} failed (read={}/{}): {:?}",
                path,
                n,
                total_size,
                e
            );
        }
    }
}

fn inspect_elf_on_vol<D: BlockDevice + ?Sized>(
    vol: &mut Ext4Volume<'_, D>,
    tag: &str,
    candidates: &[&str],
    interp_out: &mut [u8; MAX_INTERP_LEN],
) -> Option<usize> {
    let mut found: Option<(&str, u32)> = None;
    for &path in candidates {
        if let Ok(ino) = vol.lookup_path(path) {
            found = Some((path, ino));
            break;
        }
    }
    let Some((path, ino)) = found else {
        log_warn!("elf", "{} not found on system", tag);
        return None;
    };

    let inode = match vol.read_inode(ino) {
        Ok(i) => i,
        Err(e) => {
            log_warn!("elf", "{} stat {} failed: {:?}", tag, path, e);
            return None;
        }
    };
    if inode.is_symlink() {
        let mut target = [0u8; MAX_INTERP_LEN];
        let tlen = vol.read_symlink(ino, &mut target).unwrap_or(0);
        let tstr = core::str::from_utf8(&target[..tlen]).unwrap_or("?");
        log_info!("elf", "{} {} symlink -> {} (size={})", tag, path, tstr, inode.size);
        return None;
    }
    if !inode.is_file() {
        log_warn!("elf", "{} {} not regular file", tag, path);
        return None;
    }

    let mut prefix = [0u8; ELF_PREFIX_LEN];
    let (n, total_size) = match vol.read_file_prefix_by_path(path, &mut prefix) {
        Ok(r) => r,
        Err(e) => {
            log_warn!("elf", "{} read {} failed: {:?}", tag, path, e);
            return None;
        }
    };

    let Some(info) = parse_elf64_prefix(&prefix[..n]) else {
        log_warn!("elf", "{} {} size={} invalid ELF64 prefix (read={})", tag, path, total_size, n);
        return None;
    };

    let interp_len = if let Some(s) = read_interp_str(vol, ino, &prefix[..n], &info, interp_out) {
        let l = s.len();
        log_info!(
            "elf",
            "{} path={} size={} type={} entry=0x{:x} ph={} load={} interp={}",
            tag,
            path,
            total_size,
            info.e_type,
            info.e_entry,
            info.e_phnum,
            info.load_count,
            s
        );
        Some(l)
    } else {
        log_info!(
            "elf",
            "{} path={} size={} type={} entry=0x{:x} ph={} load={} interp=none",
            tag,
            path,
            total_size,
            info.e_type,
            info.e_entry,
            info.e_phnum,
            info.load_count
        );
        None
    };

    interp_len
}

fn probe_system_elfs<D: BlockDevice + ?Sized>(view: &mut D) {
    let mut vol = match Ext4Volume::mount(view, 0) {
        Ok(v) => v,
        Err(e) => {
            log_warn!("elf", "system ext4 mount failed: {:?}", e);
            return;
        }
    };

    let mut interp_buf = [0u8; MAX_INTERP_LEN];
    if let Some(len) = inspect_elf_on_vol(
        &mut vol,
        "init",
        &["/system/bin/init", "/bin/init"],
        &mut interp_buf,
    ) {
        let mut interp_buf2 = [0u8; MAX_INTERP_LEN];
        if let Ok(interp_path) = core::str::from_utf8(&interp_buf[..len]) {
            let _ = inspect_elf_on_vol(&mut vol, "interp", &[interp_path], &mut interp_buf2);
        }
    }

    let hs = GLOBAL_HEAP.stats();
    log_info!(
        "heap",
        "total={} KiB used={} KiB free={} KiB",
        hs.total_bytes / 1024,
        hs.used_bytes / 1024,
        hs.free_bytes / 1024
    );
}

fn probe_spmi_readonly() {
    // SAFETY: SM6125 SPMI PMIC Arb v5 MMIO windows (`0x01C4_0000` core, `0x01E0_0000` chnls,
    // `0x03E0_0000` obsrvr, `0x01C0_A000` cnfg) are verified in stock DTB #8 and `stock_boot/Image`
    // and identity-mapped as device memory at EL1. `probe_readonly()` performs strictly read-only
    // table reads plus observer `EXT_READL` reads on PMIC REVID (`0x0100..=0x0105`).
    let spmi = unsafe { QcomSpmiArb::sm6125_verified() };
    let r = spmi.probe_readonly();
    log_info!(
        "spmi",
        "ver=0x{:08x} maj={} scan={} valid={} ee={} irq={}",
        r.hw_version,
        r.hw_major,
        r.apids_scanned,
        r.valid_apids,
        r.owned_by_ee,
        r.irq_owned_entries
    );
    if r.pmic_sid0.valid || r.pmic_sid2.valid {
        let p0 = r.pmic_sid0;
        let p2 = r.pmic_sid2;
        log_info!(
            "spmi-id",
            "s0(v={} a={} d={}.{} an={}.{} t=0x{:02x}/0x{:02x}) s2(v={} a={} d={}.{} an={}.{} t=0x{:02x}/0x{:02x})",
            u8::from(p0.valid),
            p0.apid,
            p0.dig_major,
            p0.dig_minor,
            p0.ana_major,
            p0.ana_minor,
            p0.periph_type,
            p0.periph_subtype,
            u8::from(p2.valid),
            p2.apid,
            p2.dig_major,
            p2.dig_minor,
            p2.ana_major,
            p2.ana_minor,
            p2.periph_type,
            p2.periph_subtype
        );
    }
}

struct GinkgoSmc;

impl SmcFn for GinkgoSmc {
    fn invoke(&self, call: SmcCall) -> SmcResult {
        let r = psci::smc_call(
            u64::from(call.fn_id),
            [
                u64::from(call.arg_info),
                call.args[0],
                call.args[1],
                call.args[2],
                call.args[3],
                call.args[4],
            ],
        );
        SmcResult {
            a0: r.x0,
            a1: r.x1,
            a2: r.x2,
            a3: r.x3,
        }
    }
}

fn probe_scm_and_qseecom_readonly() {
    let scm = ScmClient::new(GinkgoSmc);
    let sr = probe_scm_readonly(&scm);
    log_info!(
        "scm",
        "info={} pas={} init={} mem={} auth={} shut={} n={} sup={} mask=0x{:x} err={} last={:?}",
        u8::from(sr.info_avail_ok),
        u8::from(sr.pas_supported_call_avail),
        u8::from(sr.pas_init_avail),
        u8::from(sr.pas_mem_setup_avail),
        u8::from(sr.pas_auth_reset_avail),
        u8::from(sr.pas_shutdown_avail),
        sr.pas_probed_count,
        sr.pas_supported_count,
        sr.pas_supported_mask,
        sr.errors,
        sr.last_error
    );

    // Metadata-only check: DTB #8 marks `qseecom_region@5e400000` as `no-map`.
    // Never call `probe_qseecom_region_inspect(..., true)` on real SM6125 silicon.
    let qr = probe_qseecom_region(QSEECOM_REGION_BASE, QSEECOM_SIZE_U64);
    log_info!(
        "qseecom",
        "base=0x{:x} size=0x{:x} a4k={} a1m={} no_map={} mem={}",
        qr.base,
        qr.size,
        u8::from(qr.aligned_4k),
        u8::from(qr.aligned_1m),
        u8::from(qr.dtb_no_map),
        u8::from(qr.mem_inspected)
    );
}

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

    if probe_res.is_ok() {
        let mut parts = vec![GptEntry::default(); 96];
        match scan_gpt_partitions_summary(&mut host, &mut parts) {
            Ok(summary) => {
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
                    ("system", system_entry, 8usize),
                    ("vendor", vendor_entry, 6usize),
                    ("metadata", metadata_entry, 4usize),
                ] {
                    if let Some(entry) = entry_opt {
                        match PartitionView::from_entry(&mut host, &entry) {
                            Ok(mut view) => {
                                let mut logged = 0usize;
                                match probe_ext4_root(&mut view, |name, ino, ftype| {
                                    if logged < max_entries {
                                        log_info!(
                                            "ext4-root",
                                            "{}: ino={} t={} {}",
                                            label,
                                            ino,
                                            ftype,
                                            name
                                        );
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

                // Phase 2 read-only inspection of real MIUI SELinux policy and ELF binaries.
                if let Some(entry) = vendor_entry {
                    if let Ok(mut view) = PartitionView::from_entry(&mut host, &entry) {
                        probe_vendor_sepolicy(&mut view);
                    }
                }
                if let Some(entry) = system_entry {
                    if let Ok(mut view) = PartitionView::from_entry(&mut host, &entry) {
                        probe_system_elfs(&mut view);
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
            }
        }
    }

    // Phase 2 read-only platform probes (SPMI observer reads only; SCM/PAS query-only;
    // QSEECOM metadata-only due to DTB #8 `no-map`).
    probe_spmi_readonly();
    probe_scm_and_qseecom_readonly();
}
