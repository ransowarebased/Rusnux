use rusnux_arch_aarch64::smp::selftest_smp_layout;
#[cfg(feature = "board-sm6125-ginkgo")]
use rusnux_board_sm6125_ginkgo::peripherals::sm6125_ion_profile;
#[cfg(all(feature = "qcom-drivers", feature = "board-sm6125-ginkgo"))]
use rusnux_board_sm6125_ginkgo::peripherals::{GINKGO_AUDIO_CODECS, GINKGO_TOUCH_VARIANTS};
use rusnux_drivers::{selftest_power_supply, selftest_rtc};
#[cfg(feature = "qcom-drivers")]
use rusnux_drivers::spmi_pmic_arb::selftest_spmi;
#[cfg(feature = "qcom-drivers")]
use rusnux_drivers::{
    dwc3_qcom::selftest_dwc3_qcom, phy_qcom_qusb2::selftest_qusb2_phy,
    sdhci_msm::selftest_sdhci_msm,
};
#[cfg(all(feature = "qcom-drivers", feature = "board-sm6125-ginkgo"))]
use rusnux_drivers::gcc_sm6125::SM6125_CLOCKS;
use rusnux_drv_display::selftest_backlight;
#[cfg(feature = "qcom-drivers")]
use rusnux_drv_gpu::{AdrenoProfile, GmuStateMachine};
#[cfg(feature = "input-drivers")]
use rusnux_drivers::gpio_keys::selftest_gpio_keys;
#[cfg(feature = "input-drivers")]
use rusnux_drv_input::{selftest_sensors, selftest_touch, selftest_vibrator};
#[cfg(all(feature = "qcom-drivers", feature = "board-sm6125-ginkgo"))]
use rusnux_drv_modem::SM6125_SUBSYSTEMS;
use rusnux_drv_storage::selftest_sdhci;
#[cfg(feature = "qcom-drivers")]
use rusnux_drv_trustzone::{qce::QCEDEV_IOC_MAGIC, selftest_qseecom_scm};
use rusnux_drv_usb::selftest_usb;
use rusnux_fs::{
    ext4_selftest::selftest_ext4_phase3, selftest_ext4, selftest_fscrypt, selftest_verity,
    GptHeader,
};
use rusnux_fs_selftests::{selftest_partition_view, with_ext4_test_disk};
use rusnux_drv_android::{selftest_ashmem, selftest_binder, AshmemRegion, BinderContext, BinderDomain};
use rusnux_kernel_core::elf::selftest_elf_dynamic;
use rusnux_kernel_core::runtime::{
    selftest_runtime_android, selftest_runtime_phase2, selftest_runtime_phase3,
    selftest_selinux_hooks,
};
use rusnux_kernel_core::{log_info, log_warn};
use rusnux_linux_compat::dispatch::dispatch_syscall;
use rusnux_linux_compat::syscall_nr::SYS_UNAME;
use rusnux_linux_compat::types::UtsName;
use rusnux_kernel_core::seccomp::selftest_seccomp;
use rusnux_selinux_selftests::{selftest_selinux, selftest_selinux_phase2};

use super::RUNTIME;

fn cstr_bytes(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..end]).unwrap_or("?")
}

pub(super) fn run_driver_smoke_checks() {
    let mut uts = UtsName::default();
    let rc = {
        let mut guard = RUNTIME.lock();
        if let Some(ref mut rt) = *guard {
            dispatch_syscall(
                rt,
                SYS_UNAME,
                [core::ptr::addr_of_mut!(uts) as usize, 0, 0, 0, 0, 0],
            )
        } else {
            -1
        }
    };
    log_info!(
        "abi",
        "SYS_UNAME rc={} sysname={} release={} machine={}",
        rc,
        cstr_bytes(&uts.sysname),
        cstr_bytes(&uts.release),
        cstr_bytes(&uts.machine)
    );

    let mut binder = BinderContext::new(BinderDomain::Binder);
    let _ = binder.set_context_mgr(1, 0);
    let mut ashmem = AshmemRegion::new();
    let _ = ashmem.set_name(b"rusnux-smoke");
    let _ = ashmem.set_size(4096);
    #[cfg(feature = "board-sm6125-ginkgo")]
    let ion_heaps = sm6125_ion_profile().heaps.len();
    #[cfg(not(feature = "board-sm6125-ginkgo"))]
    let ion_heaps = 0usize;
    log_info!(
        "ipc",
        "binder={:?} ctx_mgr={} ashmem={} ion_heaps={}",
        binder.domain(),
        binder.context_mgr_node().is_some(),
        ashmem.size(),
        ion_heaps
    );

    #[cfg(feature = "qcom-drivers")]
    {
        let a610 = AdrenoProfile::a610();
        let gmu = GmuStateMachine::from_profile(&a610);
        log_info!(
            "profiles",
            "adreno=0x{:08x} gmu={:?} zap_pas={} qce_magic=0x{:02x}",
            a610.chip_id,
            gmu.mode(),
            a610.zap_pas_id,
            QCEDEV_IOC_MAGIC
        );
    }

    let zero_sector = [0u8; 512];
    let gpt_ok = GptHeader::parse_and_verify(&zero_sector).is_err();
    log_info!("storage", "gpt zero-sector guard ok={}", gpt_ok);

    // Run clean-room selftests for core drivers.
    #[cfg(feature = "input-drivers")]
    let (gpio_keys_ok, vibrator_ok) = (selftest_gpio_keys(), selftest_vibrator());
    #[cfg(not(feature = "input-drivers"))]
    let (gpio_keys_ok, vibrator_ok) = (true, true);
    let ext4_res = selftest_ext4();
    log_info!(
        "drv-test",
        "gpio_keys={} vibrator={} ashmem={} backlight={} rtc={} ext4={}",
        gpio_keys_ok,
        vibrator_ok,
        selftest_ashmem(),
        selftest_backlight(),
        selftest_rtc(),
        ext4_res.is_ok()
    );
    if let Err(e) = ext4_res {
        log_warn!("drv-test", "ext4 selftest failed: {}", e);
    }

    // Run clean-room selftests for extended subsystems.
    #[cfg(feature = "input-drivers")]
    let (touch_ok, sensors_ok) = (selftest_touch(), selftest_sensors());
    #[cfg(not(feature = "input-drivers"))]
    let (touch_ok, sensors_ok) = (true, true);
    let usb_ok = selftest_usb();
    #[cfg(feature = "qcom-drivers")]
    let usb_ok = usb_ok && selftest_dwc3_qcom() && selftest_qusb2_phy();
    log_info!(
        "drv-test-r4",
        "touch={} binder={} power_supply={} seccomp={} verity={} fscrypt={} sensors={} usb={}",
        touch_ok,
        selftest_binder(),
        selftest_power_supply(),
        selftest_seccomp(),
        selftest_verity(),
        selftest_fscrypt(),
        sensors_ok,
        usb_ok
    );

    // Run clean-room selftests for Phase-1 bring-up subsystems.
    let sdhci_ok = selftest_sdhci();
    #[cfg(feature = "qcom-drivers")]
    let sdhci_ok = sdhci_ok && selftest_sdhci_msm();
    log_info!(
        "phase1-test",
        "selinux={} sdhci={} gpt_view={} smp_layout={} android_rt={}",
        selftest_selinux(),
        sdhci_ok,
        selftest_partition_view(),
        selftest_smp_layout(),
        selftest_runtime_android()
    );

    // Run clean-room selftests for Phase-2 subsystems.
    #[cfg(feature = "qcom-drivers")]
    let (spmi_ok, qseecom_ok) = (selftest_spmi(), selftest_qseecom_scm());
    #[cfg(not(feature = "qcom-drivers"))]
    let (spmi_ok, qseecom_ok) = (true, true);
    log_info!(
        "phase2-test",
        "selinux_phase2={} elf_dynamic={} spmi={} qseecom_scm={} runtime_phase2={}",
        selftest_selinux_phase2(),
        selftest_elf_dynamic(),
        spmi_ok,
        qseecom_ok,
        selftest_runtime_phase2()
    );

    // Run clean-room selftests for Phase-3 subsystems.
    log_info!(
        "phase3-test",
        "ext4_phase3={} runtime_phase3={} boot_root={}",
        selftest_ext4_phase3(),
        selftest_runtime_phase3(),
        selftest_boot_root()
    );
    log_info!("phase4-test", "selinux_hooks={}", selftest_selinux_hooks());

    #[cfg(all(feature = "qcom-drivers", feature = "board-sm6125-ginkgo"))]
    log_info!(
        "drivers",
        "subsys={} audio_codecs={} clocks={} touch={}",
        SM6125_SUBSYSTEMS.len(),
        GINKGO_AUDIO_CODECS.len(),
        SM6125_CLOCKS.len(),
        GINKGO_TOUCH_VARIANTS.len(),
    );
}

/// Exercise command-line parsing and GPT lookup without a hardware controller.
fn selftest_boot_root() -> bool {
    use crate::do_mounts::{prepare_namespace, root_label};
    use rusnux_fs::{Ext4Volume, PartitionView};

    let args = "root=PARTLABEL=old root=PARTLABEL=system init=/rootfs/bin/init -- root=PARTLABEL=ignored";
    let Some(label) = root_label(args) else {
        return false;
    };
    if root_label("root=PARTLABEL=").is_some()
        || root_label("root=/dev/unknown").is_some()
    {
        return false;
    }
    with_ext4_test_disk(|dev| {
        if !matches!(prepare_namespace(dev, "missing"), Ok(None)) {
            return false;
        }
        let Ok(Some(entry)) = prepare_namespace(dev, label) else {
            return false;
        };
        let Ok(mut view) = PartitionView::from_entry(dev, &entry) else {
            return false;
        };
        let Ok(mut vol) = Ext4Volume::mount(&mut view, 0) else {
            return false;
        };
        crate::boot_arg(args, "init").is_some_and(|path| vol.lookup_path(path).is_ok())
    })
}
