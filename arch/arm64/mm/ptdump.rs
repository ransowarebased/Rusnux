//! Verification of the live kernel page tables (Linux `arch/arm64/mm/ptdump.c`).

use rusnux_arch::mmu::{current_pte_flags, PAGE_SIZE};
use rusnux_arch_aarch64::sections;
use rusnux_kernel_core::{log_info, log_warn};

/// Rights of one mapped address: `(present, writable, executable)`.
type Rights = Option<(bool, bool, bool)>;

const RX: Rights = Some((true, false, true));
const RO: Rights = Some((true, false, false));
const RW: Rights = Some((true, true, false));

/// Reads back the tables in use and checks every page of the image, plus the
/// current stack: code `RO+X`, constants `RO+NX`, everything else `RW+NX`
/// (Linux `ptdump_check_wx`).
pub fn check_wx() -> Result<(), &'static str> {
    let (image, image_len) = sections::image();
    let (text, text_len) = sections::text();
    let (rodata, rodata_len) = sections::rodata();
    let local = 0u8;
    let stack = core::ptr::addr_of!(local) as usize;

    let pages = (image..image + image_len).step_by(PAGE_SIZE);
    for va in pages.chain([stack]) {
        let expected = if (text..text + text_len).contains(&va) {
            RX
        } else if (rodata..rodata + rodata_len).contains(&va) {
            RO
        } else {
            RW
        };
        let found = current_pte_flags(va);
        if found != expected {
            log_warn!("mmu", "W^X violation at 0x{:x}: {:?}", va, found);
            return Err("kernel W^X verification failed");
        }
    }
    log_info!(
        "mmu",
        "arm64 W^X verified (text RX, rodata RO+NX, data/stack/heap RW+NX)"
    );
    Ok(())
}
