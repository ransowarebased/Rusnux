//! Boot-time wiring for the devices and resources described by the board DT.

use super::hardware;
pub use super::poll_usb_console as poll_console;
use rusnux_arch_aarch64::{smccc, timer};
use rusnux_drivers::sdhci_msm::msm_v5_emmc;
use rusnux_drivers::spmi_pmic_arb::{QcomSpmiArb, SpmiArbProfile};
use rusnux_drv_storage::SdhciHost;
use rusnux_drv_trustzone::qseecom::probe_qseecom_region;
use rusnux_drv_trustzone::scm::{probe_scm_readonly, ScmClient, SmcCall, SmcFn, SmcResult};
use rusnux_kernel_core::{log_info, log_warn};

/// MMIO windows actually bound by the enabled devices.
pub fn mmio() -> impl Iterator<Item = (usize, usize)> {
    hardware()
        .mmio()
        .map(|r| (r.base as usize, r.size as usize))
}

/// Console buffers owned by firmware and excluded from the allocator.
pub fn non_cacheable() -> impl Iterator<Item = (usize, usize)> {
    hardware()
        .buffers()
        .map(|r| (r.base as usize, r.size as usize))
}

/// Arm the hardware failsafe before initializing the consoles.
///
/// The boot CPU reloads this backup only after confirming both heartbeats.
/// Give the software supervisor time to request PSCI reset first.
pub fn early_init() {
    super::arm_hw_watchdog(5, 6);
}

/// Virtual and non-secure physical timer INTIDs, if described by the live DT.
pub fn timer_ppis() -> Option<(u32, u32)> {
    hardware().timer_ppis
}

/// Report watchdog status after the boot banner.
pub fn report_early_devices() {
    let r = hardware();
    log_info!(
        "of",
        "GICv3={:#x}/{:#x} SPMI={:#x} cpus={} timer_ppis={:?}",
        r.dist.base,
        r.redist.base,
        r.spmi.core.base,
        r.cpus.len(),
        r.timer_ppis
    );
    if let Some(e) = r.emmc {
        log_info!(
            "of",
            "SDHCI={:#x} CQHCI={:#x} SPI={}",
            e.host.base,
            e.queue.base,
            e.irq
        );
    }
    if let Some((engine, bam, irq)) = r.qce {
        let qce = rusnux_drv_trustzone::QceProfile {
            crypto_base: engine.base,
            crypto_size: engine.size,
            bam_base: bam.base,
            bam_size: bam.size,
            bam_spi_irq: irq,
        };
        log_info!(
            "of",
            "QCE={:#x} BAM={:#x} SPI={}",
            qce.crypto_base,
            qce.bam_base,
            qce.bam_spi_irq
        );
    }
    super::graphics::run_requested_checks();
    if r.watchdog.is_none() {
        return;
    }
    let (ctl, sts, bark, bite) = super::read_hw_watchdog();
    log_info!(
        "wdt",
        "readback ctl=0x{:x} sts=0x{:x} bark={} bite={}",
        ctl,
        sts,
        bark,
        bite
    );
}

/// Finish boot CPU observer transactions before handing SPMI to the button CPU.
///
/// # Safety
/// Call once with exclusive access to the mapped PMIC observer.
pub unsafe fn init_devices() {
    // SAFETY: The button CPU is still waiting for the handoff.
    unsafe { probe_spmi_readonly() };
    let (pon_apid, vol_up_apid) = super::init_button_poll();
    let b = super::read_buttons().unwrap_or_default();
    log_info!(
        "btn",
        "pon={:?} vol_up={:?} up={} dn={} pwr={}",
        pon_apid,
        vol_up_apid,
        u8::from(b.volume_up),
        u8::from(b.volume_down),
        u8::from(b.power)
    );
    // The observer CPU runs without a data cache.
    for apid in [&super::PON_APID, &super::VOL_UP_APID] {
        rusnux_arch_aarch64::cacheflush::clean_dcache_range(
            core::ptr::from_ref(apid) as usize,
            core::mem::size_of_val(apid),
        );
    }
}

/// The button CPU exclusively owns the observer after startup.
pub fn poll() {
    super::poll_usb_console();
}

/// Check reset input on the designated observer CPU.
pub fn reset_requested() -> Option<bool> {
    super::read_buttons().map(|buttons| buttons.any_pressed())
}

/// Wait with the early console and emergency reset still serviced.
pub fn wait_ms(ms: u64) {
    let freq = timer::frequency_hz();
    if freq == 0 {
        for _ in 0..ms.saturating_mul(10) {
            poll();
        }
        return;
    }
    let target = timer::us_to_ticks(ms.saturating_mul(1_000));
    let start = timer::ticks();
    while timer::ticks().wrapping_sub(start) < target {
        poll();
        timer::delay_us(100);
    }
    super::poll_usb_console();
}

/// Switch the framebuffer console to its non-cacheable mapping.
pub fn mmu_enabled() {
    super::set_fb_mapped_nc(true);
}

/// Bring up the read-only boot device on SDCC1.
///
/// # Safety
/// Call once on the boot CPU with exclusive access to the controller and its clocks.
pub unsafe fn probe_root_device() -> Option<SdhciHost> {
    let e = hardware().emmc?;
    let gcc = hardware().gcc?;
    super::enable_sdcc1_clocks(gcc.base as usize);
    let profile = msm_v5_emmc(e.host.base as usize, e.queue.base as usize, e.irq);
    // SAFETY: The caller owns the verified SDCC1 MMIO aperture and clocks are enabled.
    let mut host = unsafe { SdhciHost::from_profile(profile) };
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

    if probe_res.is_err() {
        report_storage(&host);
        return None;
    }
    Some(host)
}

/// Report the negotiated controller state after GPT reads.
pub fn report_scan(host: &SdhciHost) {
    let d = host.diag();
    log_info!("emmc", "clk=0x{:04x} hc1=0x{:02x}", d.clk_ctl, d.host_ctl1);
}

/// Record controller diagnostics when partition discovery fails.
pub fn report_scan_failure(host: &SdhciHost) {
    let d = host.diag();
    log_warn!(
        "emmc",
        "init={} step={} br={} int=0x{:08x}",
        d.init_stage,
        d.last_step,
        d.blocks_read,
        d.int_status
    );
}

/// Record the last read when there was no usable boot partition.
pub fn report_storage(host: &SdhciHost) {
    let d = host.diag();
    log_info!(
        "emmc",
        "done blocks_read={} last_err={:?}",
        d.blocks_read,
        d.last_err
    );
}

/// Run platform diagnostics even if no boot device was found.
///
/// # Safety
/// Run on the boot CPU with mapped device windows.
pub unsafe fn probe_platform() {
    probe_scm_and_qseecom_readonly();
}

/// # Safety
/// The PMIC observer and configuration windows must be mapped and exclusively available.
unsafe fn probe_spmi_readonly() {
    let a = hardware().spmi;
    // SAFETY: The enabled v5 arbiter supplies all four translated, checked windows.
    // This probe runs exclusively on the boot CPU.
    let spmi = unsafe {
        QcomSpmiArb::with_core(
            a.core.base as usize,
            a.channels.base as usize,
            a.observer.base as usize,
            a.config.base as usize,
            0,
            SpmiArbProfile::v5_qcom(),
        )
    };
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
        let r = smccc::smc_call(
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

    // Report the live reservation without reading its contents.
    let Some((region, no_map)) = hardware().qsee else {
        return;
    };
    let qr = probe_qseecom_region(region.base, region.size);
    log_info!(
        "qseecom",
        "base=0x{:x} size=0x{:x} no_map={} mem={}",
        qr.base,
        qr.size,
        u8::from(no_map),
        u8::from(qr.mem_inspected)
    );
}
