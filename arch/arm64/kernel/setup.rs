//! Bind platform resources after validating the firmware tree.

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use rusnux_arch_aarch64::gic::{GicV2, GicV3, InterruptController};
use rusnux_arch_aarch64::psci::{Conduit, PsciClient};
use rusnux_kernel_core::fdt;
#[path = "../../../drivers/of/platform.rs"]
mod matching;
pub(crate) use matching::Machine;
use rusnux_board_qemu_virt as virt;
use rusnux_board_sm6125_ginkgo::{self as phone, resources};

static VIRT_READY: AtomicBool = AtomicBool::new(false);
static PHONE: AtomicBool = AtomicBool::new(false);

pub(super) fn on_phone() -> bool {
    PHONE.load(Ordering::Acquire)
}

impl Machine {
    pub(super) fn bind(&self) {
        match self {
            Self::Virt { uart, .. } => {
                // SAFETY: OF matched an enabled PL011 within the identity window on virt.
                unsafe { virt::bind_console(*uart) };
                VIRT_READY.store(true, Ordering::Release);
            }
            Self::Ginkgo(resources) => {
                // SAFETY: The boot CPU has sole ownership of the firmware-described hardware.
                unsafe { phone::bind(resources.clone()) };
                PHONE.store(true, Ordering::Release);
            }
        }
    }

    pub(super) fn init_irq(&self) {
        fn init(gic: impl InterruptController) {
            gic.init_distributor();
            gic.init_cpu_interface();
        }
        match self {
            Self::Ginkgo(_) => {
                phone::init_irq();
            }
            Self::Virt { dist, cpu, v3, .. } => {
                // SAFETY: The enabled GIC node provided both register windows on virt.
                unsafe {
                    if *v3 {
                        init(GicV3::new(*dist, *cpu));
                    } else {
                        init(GicV2::new(*dist, *cpu));
                    }
                }
            }
        }
    }
}

// Keep the firmware conduit available even if discovery fails before
// board MMIO has been validated. Never guess a conduit for an unknown DT.
static RESET_CONDUIT: AtomicU8 = AtomicU8::new(0);
const SMC: u8 = 1;
const HVC: u8 = 2;

pub(super) fn set_reset_client(psci: PsciClient) {
    let conduit = match psci.conduit() {
        Conduit::Smc => SMC,
        Conduit::Hvc => HVC,
    };
    RESET_CONDUIT.store(conduit, Ordering::Release);
}

#[cold]
pub(super) fn panic_reboot(info: &core::panic::PanicInfo<'_>) -> ! {
    rusnux_arch_aarch64::sysregs::disable_all_exceptions();
    // Never invoke a panic payload's Display implementation or block on
    // the console. Only static messages are usable in arbitrary fault context.
    let message = info.message().as_str().unwrap_or("fatal kernel error");
    if on_phone() {
        phone::try_record_panic(message);
        phone::emergency_reset();
    }
    let conduit = match RESET_CONDUIT.load(Ordering::Acquire) {
        SMC => Conduit::Smc,
        HVC => Conduit::Hvc,
        _ => rusnux_arch_aarch64::boot::park_cpu(),
    };
    if VIRT_READY.load(Ordering::Acquire) {
        virt::try_record_panic(message);
    }
    PsciClient::new(conduit).system_reset()
}
