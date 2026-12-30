//! Boot-time wiring for the DT-probed SM6125/ginkgo drivers.

use super::hardware;
pub use super::poll_usb_console as poll_console;
use rusnux_arch_aarch64::{smccc, timer};
use rusnux_drivers::{gpio_keys, qcom_wdt, sdhci_msm, spmi_pmic_arb};
use rusnux_drv_storage::SdhciHost;
use rusnux_drv_trustzone::qseecom::probe_qseecom_region;
use rusnux_drv_trustzone::scm::{probe_scm_readonly, ScmClient, SmcCall, SmcFn, SmcResult};
use rusnux_kernel_core::log_info;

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

/// Arms the hardware failsafe before initializing the consoles.
pub fn early_init() {
    qcom_wdt::arm(5, 6);
}

/// Virtual and non-secure physical timer INTIDs, if described by the live DT.
pub fn timer_ppis() -> Option<(u32, u32)> {
    hardware().timer_ppis
}

/// Reports early DT-discovered device windows and watchdog readback.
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
    if !qcom_wdt::is_present() {
        return;
    }
    let (ctl, sts, bark, bite) = qcom_wdt::read();
    log_info!(
        "wdt",
        "readback ctl=0x{:x} sts=0x{:x} bark={} bite={}",
        ctl,
        sts,
        bark,
        bite
    );
}

/// Finishes boot CPU SPMI observer probing before handing SPMI to the button CPU.
///
/// # Safety
/// Call once with exclusive access to the mapped PMIC observer.
pub unsafe fn init_devices() {
    // SAFETY: The button CPU is still waiting for the handoff.
    unsafe { spmi_pmic_arb::probe_and_log_readonly() };
    let (pon_apid, vol_up_apid) = gpio_keys::init_pmic_button_poll();
    let b = gpio_keys::read_pmic_buttons().unwrap_or_default();
    log_info!(
        "btn",
        "pon={:?} vol_up={:?} up={} dn={} pwr={}",
        pon_apid,
        vol_up_apid,
        u8::from(b.volume_up),
        u8::from(b.volume_down),
        u8::from(b.power)
    );
}

/// Services polled console I/O during blocking waits.
pub fn poll() {
    super::poll_usb_console();
}

/// Checks reset input on the designated observer CPU.
pub fn reset_requested() -> Option<bool> {
    gpio_keys::read_pmic_buttons().map(|buttons| buttons.any_pressed())
}

/// Waits with the early console and emergency reset still serviced.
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

/// Switches the framebuffer console to its non-cacheable mapping.
pub fn mmu_enabled() {
    super::set_fb_mapped_nc(true);
}

/// Brings up the read-only boot device on the DT-probed SDHCI-MSM host.
///
/// # Safety
/// Call once on the boot CPU with exclusive access to the controller and its clocks.
pub unsafe fn probe_root_device() -> Option<SdhciHost> {
    // SAFETY: Caller guarantees exclusive boot-CPU access to SDCC1 and GCC.
    unsafe { sdhci_msm::probe_root_device() }
}

/// Reports the negotiated controller state after GPT reads.
pub fn report_scan(host: &SdhciHost) {
    sdhci_msm::report_scan(host);
}

/// Records controller diagnostics when partition discovery fails.
pub fn report_scan_failure(host: &SdhciHost) {
    sdhci_msm::report_scan_failure(host);
}

/// Records the last read when there was no usable boot partition.
pub fn report_storage(host: &SdhciHost) {
    sdhci_msm::report_storage(host);
}

/// Runs platform diagnostics even if no boot device was found.
///
/// # Safety
/// Run on the boot CPU with mapped device windows.
pub unsafe fn probe_platform() {
    probe_scm_and_qseecom_readonly();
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
