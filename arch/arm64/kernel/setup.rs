//! Bind platform resources after validating the firmware tree.

use core::sync::atomic::{AtomicBool, Ordering};
use rusnux_arch_aarch64::gic::{GicV2, GicV3, InterruptController};
use rusnux_kernel_core::fdt;
#[path = "../../../drivers/of/platform.rs"]
mod matching;
pub(crate) use matching::Machine;
use rusnux_board_qemu_virt as virt;
use rusnux_board_sm6125_ginkgo::{self as phone, resources};

static PHONE: AtomicBool = AtomicBool::new(false);

pub(super) fn on_phone() -> bool {
    PHONE.load(Ordering::Acquire)
}

impl Machine {
    pub(super) fn init_console(&self) {
        match self {
            Self::Virt { uart, .. } => {
                // SAFETY: OF matched an enabled PL011 within the identity window on virt.
                unsafe { virt::bind_console(*uart) }
            }
            Self::Ginkgo(resources) => {
                // SAFETY: The boot CPU has sole ownership of the firmware-described hardware.
                unsafe { phone::bind(resources.clone()) };
                PHONE.store(true, Ordering::Release);
                phone::init_console();
                phone::boot::early_init();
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

pub(super) fn fatal() -> ! {
    if on_phone() {
        phone::flush_persistent_logs();
        phone::boot::wait_ms(2000);
        phone::emergency_reset();
    }
    rusnux_arch_aarch64::boot::park_cpu()
}
