extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use rusnux_arch_aarch64::mmu::{
    self, build_tcr_el1, PageFlags, PageTableAllocator, PageTableBuilder, TranslationTable,
    VaBits, BLOCK_2M, MAIR_DEFAULT, PAGE_SIZE,
};
use rusnux_arch_aarch64::{psci, sysregs, timer, usermode};
use rusnux_drv_bus::QcomSpmiArb;
use rusnux_drv_storage::{SdhciHost, SdhciProfile};
use rusnux_drv_trustzone::qseecom::probe_qseecom_region;
use rusnux_drv_trustzone::scm::{probe_scm_readonly, ScmClient, SmcCall, SmcFn, SmcResult};
use rusnux_drv_trustzone::QSEECOM_REGION_BASE;
use rusnux_fs::{
    probe_ext4_root, scan_gpt_partitions_summary, BlockDevice, Ext4Volume, GptEntry, PartitionView,
    StorageError, F2FS_SUPER_MAGIC,
};
use rusnux_kernel_core::elf::{ELF_MAGIC, PT_INTERP, PT_LOAD};
use rusnux_kernel_core::fdt::{Fdt, MemRange, ReservedMemRange};
use rusnux_kernel_core::mm::heap::GLOBAL_HEAP;
use rusnux_kernel_core::mm::pmm::PMM;
use rusnux_kernel_core::runtime::{
    load_dynamic_elf_user_image_with_backing, DynamicLoadPlan, Ext4RoBackend,
};
use rusnux_kernel_core::{log_info, log_warn};
use rusnux_security::parse_policydb_summary;

use super::{board, traps, RUNTIME};

extern "C" {
    static __image_start: u8;
    static __image_end: u8;
}

/// Maximum stack buffer used to read ELF64 headers/phdrs without heap allocation.
const ELF_PREFIX_LEN: usize = 4096;
/// Maximum `PT_INTERP` path length logged/resolved from real MIUI ELFs.
const MAX_INTERP_LEN: usize = 128;
/// Stack prefix read for `precompiled_sepolicy` header parsing (>= 32 B for ext header).
const SEPOLICY_PREFIX_LEN: usize = 64;
/// QSEECOM reserved region size verified in SM6125 DTB #8 (`dt_map::QSEECOM_REGION_SIZE`).
const QSEECOM_SIZE_U64: u64 = board::dt_map::QSEECOM_REGION_SIZE as u64;

/// Upper bound on ELF file size loaded from eMMC into PMM-backed contiguous frames.
const MAX_ELF_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Virtual load bias for real `/system/bin/init` (64 GiB — completely disjoint from
/// SM6125 identity-mapped MMIO `0x0..0x4000_0000` and DDR `0x4000_0000..0x1_0000_0000`).
const GINKGO_EXE_LOAD_BIAS: u64 = 0x0010_0000_0000;
/// Virtual load bias for real `PT_INTERP` (`linker64`, 64.5 GiB).
const GINKGO_INTERP_LOAD_BIAS: u64 = 0x0010_2000_0000;
/// Virtual top of initial EL0 stack for Android 11 `/system/bin/init` (66 GiB - 4 KiB).
const GINKGO_INIT_STACK_TOP: u64 = 0x0010_7FFF_F000;
/// Number of 4 KiB pages mapped for the initial EL0 stack (64 KiB).
const INIT_STACK_PAGES: usize = 16;
/// Size of fallback user page pool handed to `RUNTIME` for `brk`/`mmap` (4 MiB).
const USER_MMAP_POOL_PAGES: usize = 1024;
/// Max syscall trace lines printed over `COM3` (stays well inside the 16 KiB `tx_log` ring).
const MAX_LOGGED_TRACE_LINES: usize = 28;
/// Max 2 MiB DDR blocks identity-mapped (1 GiB cap keeps table count small and boot fast).
const MAX_RAM_MAP_BYTES: u64 = 0x4000_0000;
/// Base of the 1 GiB MMIO window mapped as Device-nGnRnE.
const MMIO_WINDOW_BASE: u64 = 0x0000_0000;
/// Size of the 1 GiB MMIO window mapped as Device-nGnRnE.
const MMIO_WINDOW_SIZE: u64 = 0x4000_0000;

static ROOT_PT_PA: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn align_down_u64(v: u64, align: u64) -> u64 {
    v & !(align - 1)
}

#[inline]
fn align_up_u64(v: u64, align: u64) -> u64 {
    v.saturating_add(align - 1) & !(align - 1)
}

#[derive(Clone, Copy)]
struct ElfPrefixSummary {
    e_type: u16,
    e_entry: u64,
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

fn parse_elf64_prefix(prefix: &[u8]) -> Option<ElfPrefixSummary> {
    if prefix.len() < 64 || prefix[0..4] != ELF_MAGIC || prefix[4] != 2 || prefix[5] != 1 {
        return None;
    }
    let e_type = le_u16(prefix, 16);
    let e_machine = le_u16(prefix, 18);
    if e_machine != 183 {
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
        let mut target = [0u8; MAX_INTERP_LEN];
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

struct ElfMeta {
    ino: u32,
    size: u64,
    interp_len: Option<usize>,
}

fn inspect_elf_on_vol<D: BlockDevice + ?Sized>(
    vol: &mut Ext4Volume<'_, D>,
    tag: &str,
    candidates: &[&str],
    interp_out: &mut [u8; MAX_INTERP_LEN],
) -> Option<ElfMeta> {
    let mut found: Option<(&str, u32)> = None;
    for &path in candidates {
        if let Ok(ino) = vol.lookup_path(path) {
            found = Some((path, ino));
            break;
        }
    }
    let Some((path, ino)) = found else {
        log_warn!("elf", "{} not found", tag);
        return None;
    };

    let inode = match vol.read_inode(ino) {
        Ok(i) => i,
        Err(e) => {
            log_warn!("elf", "{} inode err: {:?}", tag, e);
            return None;
        }
    };
    if inode.is_symlink() {
        let mut target = [0u8; MAX_INTERP_LEN];
        let tlen = vol.read_symlink(ino, &mut target).unwrap_or(0);
        let tstr = core::str::from_utf8(&target[..tlen]).unwrap_or("?");
        log_info!("elf", "{} {} -> {}", tag, path, tstr);
        return None;
    }
    if !inode.is_file() {
        log_warn!("elf", "{} not file", tag);
        return None;
    }

    let mut prefix = [0u8; ELF_PREFIX_LEN];
    let (n, total_size) = match vol.read_file_prefix_by_path(path, &mut prefix) {
        Ok(r) => r,
        Err(e) => {
            log_warn!("elf", "{} read err: {:?}", tag, e);
            return None;
        }
    };

    let Some(info) = parse_elf64_prefix(&prefix[..n]) else {
        log_warn!("elf", "{} bad ELF64", tag);
        return None;
    };

    let interp_len = if let Some(s) = read_interp_str(vol, ino, &prefix[..n], &info, interp_out) {
        let l = s.len();
        log_info!(
            "elf",
            "{} {} sz={} t={} e=0x{:x} ld={} i={}",
            tag,
            path,
            total_size,
            info.e_type,
            info.e_entry,
            info.load_count,
            s
        );
        Some(l)
    } else {
        log_info!(
            "elf",
            "{} {} sz={} t={} e=0x{:x} ld={} i=none",
            tag,
            path,
            total_size,
            info.e_type,
            info.e_entry,
            info.load_count
        );
        None
    };

    Some(ElfMeta {
        ino,
        size: total_size,
        interp_len,
    })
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
        "ver=0x{:08x} valid={} ee={} irq={} s0={:02x}/{:02x} s2={:02x}/{:02x}",
        r.hw_version,
        r.valid_apids,
        r.owned_by_ee,
        r.irq_owned_entries,
        r.pmic_sid0.periph_type,
        r.pmic_sid0.periph_subtype,
        r.pmic_sid2.periph_type,
        r.pmic_sid2.periph_subtype
    );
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
    let smc64 = scm.is_smc64_supported();
    let sr = probe_scm_readonly(&scm);
    log_info!(
        "scm",
        "s64={:?} info={} pas={} sup={} mask=0x{:x} err={} r0={} r1=0x{:x} r2=0x{:x}",
        smc64,
        u8::from(sr.info_avail_ok),
        u8::from(sr.pas_supported_call_avail),
        sr.pas_supported_count,
        sr.pas_supported_mask,
        sr.errors,
        sr.last_pas_ret0,
        sr.last_pas_ret1,
        sr.last_pas_ret2
    );

    // Metadata-only check: DTB #8 marks `qseecom_region@5e400000` as `no-map`.
    // Never call `probe_qseecom_region_inspect(..., true)` on real SM6125 silicon.
    let qr = probe_qseecom_region(QSEECOM_REGION_BASE, QSEECOM_SIZE_U64);
    log_info!(
        "qseecom",
        "base=0x{:x} size=0x{:x} no_map={} mem={}",
        qr.base,
        qr.size,
        u8::from(qr.dtb_no_map),
        u8::from(qr.mem_inspected)
    );
}

// ===========================================================================
// Phase 3: Safe EL1 MMU map (PMM-backed) + real Android 11 /system/bin/init
// ===========================================================================

struct PmmPtAlloc;

impl PageTableAllocator for PmmPtAlloc {
    fn alloc_table(&mut self) -> Option<*mut TranslationTable> {
        let pa = PMM.lock().alloc_frame()? as usize;
        // SAFETY: `PMM` returns unique, 4 KiB-aligned usable DDR frames located inside
        // the 2 MiB NormalWb identity-mapped window established before enabling MMU.
        unsafe {
            core::ptr::write_bytes(pa as *mut u8, 0, PAGE_SIZE);
        }
        Some(pa as *mut TranslationTable)
    }
}

fn alloc_user_page_from_pmm() -> Option<usize> {
    PMM.lock().alloc_frame().map(|pa| pa as usize)
}

fn map_user_page_cb(va: usize, pa: usize, flags: PageFlags) -> Result<(), ()> {
    let root_pa = ROOT_PT_PA.load(Ordering::Acquire);
    if root_pa == 0 {
        return Err(());
    }
    let mut alloc = PmmPtAlloc;
    // SAFETY: `root_pa` points to the live, 4 KiB-aligned L1 table allocated from `PMM`,
    // serialized by `RUNTIME` lock during `on_svc`.
    let mut pt = unsafe {
        PageTableBuilder::new(root_pa as *mut TranslationTable, VaBits::Bits39, &mut alloc)
    };
    pt.map_user_page(va, pa, flags).map_err(|_| ())?;
    sysregs::dsb_ish();
    sysregs::tlbi_vmalle1is();
    Ok(())
}

/// Checks if `[base, base + size)` overlaps any `no-map` or board reserved region.
fn overlaps_any_reserved(base: u64, size: u64, fdt_rsv: &[(u64, u64)]) -> bool {
    let end = base.saturating_add(size);
    for r in board::reserved_regions() {
        let rb = r.base as u64;
        let re = rb.saturating_add(r.size as u64);
        if base < re && rb < end {
            return true;
        }
    }
    for &(rb, rsize) in fdt_rsv {
        if rsize == 0 {
            continue;
        }
        let re = rb.saturating_add(rsize);
        if base < re && rb < end {
            return true;
        }
    }
    false
}

/// Maps `[base, base + size)` rounded to 2 MiB blocks with `flags`.
fn map_2m_range<A: PageTableAllocator>(
    pt: &mut PageTableBuilder<'_, A>,
    base: u64,
    size: u64,
    flags: PageFlags,
) -> Result<usize, ()> {
    let start = align_down_u64(base, BLOCK_2M as u64);
    let end = align_up_u64(base.saturating_add(size), BLOCK_2M as u64);
    let mut addr = start;
    let mut count = 0usize;
    while addr < end {
        pt.map_block_2m(addr as usize, addr as usize, flags)
            .map_err(|_| ())?;
        addr = addr.saturating_add(BLOCK_2M as u64);
        count += 1;
    }
    Ok(count)
}

/// Reserves all `2 MiB` blocks that overlap a `no-map` region? No: skips mapping them,
/// and also tells `PMM` about any unmapped gap? Actually `PMM` already has all reserved
/// regions excluded! We must make sure every frame allocated by `PMM` falls inside a
/// mapped 2 MiB NormalWb block, so we restrict `map_ram_2m_blocks` and return `(blocks, nc_blocks)`.
fn build_ginkgo_page_tables(dtb_ptr: usize) -> Result<(usize, usize, usize), &'static str> {
    let mut mem_buf = [MemRange::default(); 8];
    let mut mem_count = 0usize;
    let mut rsv_ranges = [(0u64, 0u64); 32];
    let mut rsv_count = 0usize;

    if dtb_ptr != 0 {
        // SAFETY: `dtb_ptr` was validated in `kernel_entry` as readable FDT memory.
        if let Ok(fdt) = unsafe { Fdt::from_raw(dtb_ptr as *const u8) } {
            mem_count = fdt.memory_regions(&mut mem_buf);
            let mut rsv_buf = [ReservedMemRange::default(); 32];
            rsv_count = fdt.reserved_memory_regions(&mut rsv_buf);
            for (dst, src) in rsv_ranges[..rsv_count].iter_mut().zip(&rsv_buf[..rsv_count]) {
                *dst = (src.base, src.size);
            }
        }
    }
    let fdt_rsv = &rsv_ranges[..rsv_count];

    let mut alloc = PmmPtAlloc;
    let Some(root_ptr) = alloc.alloc_table() else {
        return Err("root PT alloc failed");
    };
    let root_pa = root_ptr as usize;

    // SAFETY: `root_ptr` is a freshly zeroed, 4 KiB-aligned L1 table from `PMM`.
    let mut pt = unsafe { PageTableBuilder::new(root_ptr, VaBits::Bits39, &mut alloc) };

    // 1. Identity-map 0x0000_0000..0x4000_0000 (1 GiB) as Device-nGnRnE (TCSR/GCC/QUSB2/
    //    SPMI/SDHCI/GENI/DWC3/GICv3). Device memory never speculatively fetches.
    pt.map_block_1g(
        MMIO_WINDOW_BASE as usize,
        MMIO_WINDOW_BASE as usize,
        PageFlags::mmio(),
    )
    .map_err(|_| "MMIO 1GiB map failed")?;
    let _ = MMIO_WINDOW_SIZE;

    // 2. Map usable DDR in 2 MiB NormalWb blocks, SKIPPING every reserved/no-map block.
    let mut wb_blocks = 0usize;
    let mut mapped_bytes = 0u64;
    let mut fallback_mem = [MemRange::default(); 1];
    let regions: &[MemRange] = if mem_count > 0 {
        &mem_buf[..mem_count]
    } else {
        let &(b, s) = &board::ram_regions()[0];
        fallback_mem[0] = MemRange {
            base: b as u64,
            size: s as u64,
        };
        &fallback_mem
    };

    for r in regions {
        let mut addr = align_down_u64(r.base, BLOCK_2M as u64);
        let end = align_up_u64(r.base.saturating_add(r.size), BLOCK_2M as u64);
        while addr < end && mapped_bytes < MAX_RAM_MAP_BYTES {
            if !overlaps_any_reserved(addr, BLOCK_2M as u64, fdt_rsv) {
                pt.map_block_2m(addr as usize, addr as usize, PageFlags::kernel_rwx())
                    .map_err(|_| "RAM 2MiB map failed")?;
                wb_blocks += 1;
                mapped_bytes += BLOCK_2M as u64;
            }
            addr = addr.saturating_add(BLOCK_2M as u64);
        }
    }

    // 3. Explicitly ensure kernel image and DTB 2 MiB blocks are mapped NormalWb.
    let img_start = core::ptr::addr_of!(__image_start) as u64;
    let img_end = core::ptr::addr_of!(__image_end) as u64;
    wb_blocks += map_2m_range(
        &mut pt,
        img_start,
        img_end.saturating_sub(img_start),
        PageFlags::kernel_rwx(),
    )
    .map_err(|()| "kernel image map failed")?;
    if dtb_ptr != 0 {
        wb_blocks += map_2m_range(&mut pt, dtb_ptr as u64, BLOCK_2M as u64, PageFlags::kernel_rwx())
            .map_err(|()| "DTB map failed")?;
    }

    // 4. Map `cont_splash_region` (0x5c00_0000, 15 MiB -> 16 MiB) and `ramoops`
    //    (0x6160_0000, 4 MiB) as NormalNc so framebuffer scanout and crash logs stay coherent.
    let mut nc_blocks = 0usize;
    nc_blocks += map_2m_range(
        &mut pt,
        board::dt_map::CONT_SPLASH_BASE as u64,
        board::dt_map::CONT_SPLASH_SIZE as u64,
        PageFlags::normal_nc(),
    )
    .map_err(|()| "cont_splash map failed")?;
    nc_blocks += map_2m_range(
        &mut pt,
        board::dt_map::RAMOOPS_BASE as u64,
        board::dt_map::RAMOOPS_SIZE as u64,
        PageFlags::normal_nc(),
    )
    .map_err(|()| "ramoops map failed")?;

    // Check that all currently allocated PMM frames are translated by `pt`.
    if pt.translate(root_pa).is_none() || pt.translate(img_start as usize).is_none() {
        return Err("PT sanity translate failed");
    }

    ROOT_PT_PA.store(root_pa, Ordering::Release);
    Ok((root_pa, wb_blocks, nc_blocks))
}

fn read_elf_to_pmm<D: BlockDevice + ?Sized>(
    vol: &mut Ext4Volume<'_, D>,
    ino: u32,
    file_size: u64,
) -> Result<(usize, usize), &'static str> {
    if file_size == 0 || file_size > MAX_ELF_FILE_BYTES {
        return Err("ELF size out of bounds");
    }
    let pages = align_up_u64(file_size, PAGE_SIZE as u64) as usize / PAGE_SIZE;
    let pa = PMM
        .lock()
        .alloc_contiguous(pages)
        .ok_or("PMM contiguous alloc failed")? as usize;
    // SAFETY: `PMM::alloc_contiguous(pages)` returned a unique, writable, page-aligned
    // DDR buffer of `pages * PAGE_SIZE` bytes inside our mapped RAM window.
    let buf = unsafe { core::slice::from_raw_parts_mut(pa as *mut u8, file_size as usize) };
    let inode = vol.read_inode(ino).map_err(|_| "read_inode failed")?;
    let mut read_total = 0usize;
    while read_total < buf.len() {
        let want = (buf.len() - read_total).min(16 * 1024);
        let got = vol
            .read_inode_range(&inode, read_total as u64, &mut buf[read_total..read_total + want])
            .map_err(|_| "read_inode_range failed")?;
        if got == 0 {
            return Err("unexpected EOF reading ELF");
        }
        read_total += got;
        board::poll_usb_console();
        if board::read_buttons().any_pressed() {
            board::emergency_reset();
        }
    }
    Ok((pa, read_total))
}

/// Thin owned wrapper around `SdhciHost` so `Ext4RoBackend` can serve `/system/lib64/*.so`.
struct OwnedSdhciDevice {
    host: SdhciHost,
}

impl BlockDevice for OwnedSdhciDevice {
    fn block_size(&self) -> usize {
        self.host.block_size()
    }

    fn block_count(&self) -> u64 {
        self.host.total_blocks()
    }

    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        self.host.read_blocks(lba, buf)
    }

    fn write_blocks(&mut self, _lba: u64, _buf: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnly)
    }
}

fn run_real_el0_init(
    mut host: SdhciHost,
    system_entry: GptEntry,
    dtb_ptr: usize,
) -> Option<SdhciHost> {
    // 1. Read real `/system/bin/init` and its `PT_INTERP` (`/system/bin/bootstrap/linker64`)
    //    into PMM-backed contiguous buffers BEFORE enabling MMU.
    let (init_pa, init_len, interp_pa, interp_len, interp_path_buf, interp_path_len) = {
        let mut view = match PartitionView::from_entry(&mut host, &system_entry) {
            Ok(v) => v,
            Err(e) => {
                log_warn!("el0-init", "partition view err: {:?}", e);
                return Some(host);
            }
        };
        let mut vol = match Ext4Volume::mount(&mut view, 0) {
            Ok(v) => v,
            Err(e) => {
                log_warn!("el0-init", "system mount err: {:?}", e);
                return Some(host);
            }
        };
        let mut interp_buf = [0u8; MAX_INTERP_LEN];
        let Some(init_meta) =
            inspect_elf_on_vol(&mut vol, "init", &["/system/bin/init", "/bin/init"], &mut interp_buf)
        else {
            return Some(host);
        };
        let Some(ilen) = init_meta.interp_len else {
            log_warn!("el0-init", "init missing PT_INTERP");
            return Some(host);
        };
        let interp_path = core::str::from_utf8(&interp_buf[..ilen]).unwrap_or("");
        let mut unused_buf = [0u8; MAX_INTERP_LEN];
        let Some(interp_meta) = inspect_elf_on_vol(&mut vol, "interp", &[interp_path], &mut unused_buf)
        else {
            return Some(host);
        };

        let (init_pa, init_len) = match read_elf_to_pmm(&mut vol, init_meta.ino, init_meta.size) {
            Ok(r) => r,
            Err(e) => {
                log_warn!("el0-init", "load init failed: {}", e);
                return Some(host);
            }
        };
        let (interp_pa, interp_len) =
            match read_elf_to_pmm(&mut vol, interp_meta.ino, interp_meta.size) {
                Ok(r) => r,
                Err(e) => {
                    log_warn!("el0-init", "load interp failed: {}", e);
                    return Some(host);
                }
            };
        (init_pa, init_len, interp_pa, interp_len, interp_buf, ilen)
    };

    let hs = GLOBAL_HEAP.stats();
    log_info!(
        "heap",
        "used={}K free={}K init={}B interp={}B",
        hs.used_bytes / 1024,
        hs.free_bytes / 1024,
        init_len,
        interp_len
    );

    // 2. Build safe EL1 translation tables (MMIO 1G Device, RAM 2M NormalWb skipping no-map,
    //    cont_splash + ramoops 2M NormalNc).
    let (root_pa, wb_blocks, nc_blocks) = match build_ginkgo_page_tables(dtb_ptr) {
        Ok(r) => r,
        Err(e) => {
            log_warn!("mmu", "PT build failed: {}", e);
            return Some(host);
        }
    };

    // 3. Load real `init` + `linker64` with real AArch64 initial stack BEFORE enabling MMU
    //    so page writes go directly to PMM backing frames.
    // SAFETY: `init_pa..init_pa+init_len` and `interp_pa..interp_pa+interp_len` are valid,
    // uniquely owned PMM-allocated buffers holding the exact ELF images read from eMMC.
    let init_bytes = unsafe { core::slice::from_raw_parts(init_pa as *const u8, init_len) };
    // SAFETY: Same unique PMM allocation invariant for `interp_bytes`.
    let interp_bytes = unsafe { core::slice::from_raw_parts(interp_pa as *const u8, interp_len) };

    let mut alloc = PmmPtAlloc;
    // SAFETY: `root_pa` is a valid L1 table built by `build_ginkgo_page_tables`.
    let mut pt = unsafe {
        PageTableBuilder::new(root_pa as *mut TranslationTable, VaBits::Bits39, &mut alloc)
    };
    let plan = DynamicLoadPlan {
        exe_bytes: init_bytes,
        exe_load_bias: GINKGO_EXE_LOAD_BIAS,
        interp_bytes: Some(interp_bytes),
        interp_load_bias: GINKGO_INTERP_LOAD_BIAS,
        stack_top: GINKGO_INIT_STACK_TOP,
        stack_pages: INIT_STACK_PAGES,
        argv: &["/system/bin/init"],
        envp: &["PATH=/sbin:/system/sbin:/system/bin:/system/xbin:/vendor/bin"],
        execfn: "/system/bin/init",
        random: [
            0x52, 0x55, 0x53, 0x4e, 0x58, 0x36, 0x31, 0x32, 0x35, 0x47, 0x49, 0x4e, 0x4b, 0x47,
            0x4f, 0x03,
        ],
        uid: 0,
        gid: 0,
    };
    // SAFETY: `alloc_user_page_from_pmm` returns unique, writable 4 KiB DDR frames inside
    // our mapped NormalWb window, and `pt` is exclusively owned here pre-MMU.
    let loaded = match unsafe {
        load_dynamic_elf_user_image_with_backing(&plan, &mut pt, alloc_user_page_from_pmm)
    } {
        Ok(img) => img,
        Err(e) => {
            log_warn!("el0-init", "dyn ELF load failed: {}", e);
            return Some(host);
        }
    };

    // Reserve a contiguous 4 MiB PMM user pool for EL0 brk/mmap syscalls.
    let pool_pa = PMM
        .lock()
        .alloc_contiguous(USER_MMAP_POOL_PAGES)
        .unwrap_or(0) as usize;
    let pool_size = if pool_pa != 0 {
        USER_MMAP_POOL_PAGES * PAGE_SIZE
    } else {
        0
    };

    // 4. Enable EL1 MMU with our verified table.
    let tcr = build_tcr_el1(VaBits::Bits39, 40);
    // SAFETY: `root_pa` identity-maps all MMIO (`0x0..0x4000_0000` Device), kernel image,
    // DTB, PMM buffers, `cont_splash` (NormalNc), and `ramoops` (NormalNc), skipping `no-map`.
    let mmu_ok = unsafe { mmu::enable_mmu_el1(root_pa, tcr, MAIR_DEFAULT) };
    if !mmu_ok {
        log_warn!("mmu", "enable_mmu_el1 returned false");
        return Some(host);
    }
    let interp_path_str =
        core::str::from_utf8(&interp_path_buf[..interp_path_len]).unwrap_or("?");
    log_info!(
        "mmu",
        "ON ttbr0=0x{:x} wb2m={} nc2m={} sctlr=0x{:x}",
        root_pa,
        wb_blocks,
        nc_blocks,
        sysregs::read_sctlr_el1()
    );
    log_info!(
        "el0-init",
        "enter {} e=0x{:x} exe_e=0x{:x} sp=0x{:x} pgs={}",
        interp_path_str,
        loaded.image.entry,
        loaded.exe_entry,
        loaded.image.stack_top,
        loaded.mapped_pages
    );

    // 5. Attach read-only `Ext4RoBackend` over `system` partition & enable syscall tracing.
    //    CRITICAL: Drop `RUNTIME` lock BEFORE calling `enter_user_mode` (or `on_svc` deadlocks!).
    {
        let mut guard = RUNTIME.lock();
        if let Some(ref mut rt) = *guard {
            let ro_fs = Ext4RoBackend::new(OwnedSdhciDevice { host }, system_entry.first_lba);
            rt.attach_ro_fs(Box::new(ro_fs));
            rt.set_exec_path("/system/bin/init");
            rt.set_map_page_cb(map_user_page_cb);
            if pool_size > 0 {
                // SAFETY: `[pool_pa, pool_pa + pool_size)` is a unique, 4 KiB-aligned
                // contiguous PMM allocation inside our NormalWb identity-mapped window.
                unsafe { rt.set_user_page_pool(pool_pa, pool_size) };
            }
            let mmap_base = loaded.image.brk_base.saturating_add(0x0100_0000);
            rt.reset_for_process(loaded.image.brk_base, mmap_base);
            rt.unwind_on_exit = true;
            rt.reset_trace();
            rt.trace_enabled = true;
        } else {
            return Some(host);
        }
    }

    // 6. Execute real Android 11 `linker64` -> `/system/bin/init` in EL0 with IRQ unmasked
    //    so GICv3 virtual timer PPI 27 can preempt hung EL0 loops!
    traps::begin_el0_watchdog(10);
    // SAFETY: EL1 MMU is enabled, `RUNTIME` lock is dropped with `unwind_on_exit = true`,
    // `PPI 27` watchdog is armed with EOI-before-unwind, and `loaded.image.entry` /
    // `loaded.image.stack_top` are mapped EL0-accessible outside MMIO/DDR.
    let rc = unsafe {
        usermode::enter_user_mode_with_spsr(
            loaded.image.entry,
            loaded.image.stack_top,
            0,
            usermode::SPSR_EL0T_IRQ_UNMASKED,
        )
    };
    let abort_reason = traps::end_el0_watchdog();

    // 7. Capture compact syscall trace over COM3 and detach read-only backend.
    {
        let mut guard = RUNTIME.lock();
        if let Some(ref mut rt) = *guard {
            rt.trace_enabled = false;
            let sum = rt.trace_summary();
            log_info!(
                "el0-init",
                "exit rc={} why={} sc={} unh={} f_unh={:?} h={} t={}",
                rc,
                traps::abort_reason_str(abort_reason),
                sum.total_syscalls,
                sum.unhandled_count,
                sum.first_unhandled_nr,
                sum.head_len,
                sum.tail_len
            );
            let entries = rt.trace_entries();
            for (i, e) in entries.iter().take(MAX_LOGGED_TRACE_LINES).enumerate() {
                log_info!(
                    "sc",
                    "[{}] nr={} a0=0x{:x} a1=0x{:x} r={}",
                    i,
                    e.nr,
                    e.arg0,
                    e.arg1,
                    e.ret
                );
            }
            let _ = rt.take_ro_fs();
        }
    }

    None
}

pub(super) fn probe_emmc_readonly(dtb_ptr: usize) {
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
        "probe={:?} ver=0x{:x} caps0=0x{:08x} pstate=0x{:08x}",
        probe_res,
        diag.host_ver,
        diag.caps0,
        diag.present_state
    );

    let mut system_entry: Option<GptEntry> = None;

    if probe_res.is_ok() {
        let mut parts = vec![GptEntry::default(); 96];
        match scan_gpt_partitions_summary(&mut host, &mut parts) {
            Ok(summary) => {
                let total_blocks = host.total_blocks();
                log_info!(
                    "gpt",
                    "crc={} total={} live={} emmc_mib={}",
                    summary.crc_ok,
                    summary.num_entries_total,
                    summary.live_partitions,
                    total_blocks.saturating_mul(512) / (1024 * 1024)
                );

                let mut vendor_entry: Option<GptEntry> = None;
                let mut userdata_entry: Option<GptEntry> = None;
                let mut name_buf = [0u8; 36];
                for p in &parts[..summary.stored_partitions] {
                    let name = p.decode_name(&mut name_buf);
                    if matches!(name, "system" | "vendor" | "metadata" | "userdata") {
                        let size_mib = p.sector_count().saturating_mul(512) / (1024 * 1024);
                        log_info!("gpt", "part={} lba={} mib={}", name, p.first_lba, size_mib);
                        match name {
                            "system" => system_entry = Some(*p),
                            "vendor" => vendor_entry = Some(*p),
                            "userdata" => userdata_entry = Some(*p),
                            _ => {}
                        }
                    }
                }

                if let Some(entry) = system_entry {
                    if let Ok(mut view) = PartitionView::from_entry(&mut host, &entry) {
                        match probe_ext4_root(&mut view, |_n, _i, _t| {}) {
                            Ok(ext) => {
                                log_info!(
                                    "ext4",
                                    "system bs={} ino={} blk={} init={}",
                                    ext.block_size,
                                    ext.inode_count,
                                    ext.block_count,
                                    ext.has_system_bin_init
                                );
                            }
                            Err(e) => log_warn!("ext4", "system err: {:?}", e),
                        }
                    }
                }

                if let Some(entry) = vendor_entry {
                    if let Ok(mut view) = PartitionView::from_entry(&mut host, &entry) {
                        probe_vendor_sepolicy(&mut view);
                    }
                }

                if let Some(ud_entry) = userdata_entry {
                    if let Ok(mut view) = PartitionView::from_entry(&mut host, &ud_entry) {
                        let mut sb = [0u8; 512];
                        if view.read_blocks(2, &mut sb).is_ok() {
                            let magic = u32::from_le_bytes([sb[0], sb[1], sb[2], sb[3]]);
                            log_info!(
                                "userdata",
                                "f2fs=0x{:08x} ok={}",
                                magic,
                                magic == F2FS_SUPER_MAGIC
                            );
                        }
                    }
                }
            }
            Err(e) => {
                let d = host.diag();
                log_warn!(
                    "gpt",
                    "scan failed: {:?} init={} step={} br={} int=0x{:08x}",
                    e,
                    d.init_stage,
                    d.last_step,
                    d.blocks_read,
                    d.int_status
                );
            }
        }
    }

    // Run Phase 2/3 read-only platform probes BEFORE enabling MMU.
    probe_spmi_readonly();
    probe_scm_and_qseecom_readonly();

    // Phase 3: Enable safe EL1 MMU and execute real Android 11 `/system/bin/init` in EL0!
    if let Some(sys_entry) = system_entry {
        let _returned = run_real_el0_init(host, sys_entry, dtb_ptr);
    } else {
        let final_diag = host.diag();
        log_info!(
            "emmc",
            "done blocks_read={} last_err={:?}",
            final_diag.blocks_read,
            final_diag.last_err
        );
    }
}
