//! AArch64 userspace signal frames and `rt_sigreturn`.
use crate::runtime::KernelSyscallRuntime;
use rusnux_arch::mmu::{self, PAGE_SIZE, USER_VA_LIMIT};
use rusnux_arch::{exceptions::TrapFrame, processor};
use rusnux_linux_compat::errno::Errno;

const SIGFRAME_MAGIC: u64 = 0x5255_534E_5853_4947;
// Asserted by the vDSO linker script.
const VDSO_SIGRETURN_OFFSET: u64 = 0x400;

/// Saved userspace signal trampoline frame pushed onto the user stack before invoking a handler.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct SigFrame {
    magic: u64,
    frame: TrapFrame,
    tls: u64,
    prev_mask: u64,
}

fn write_user_sigframe(sp: u64, sf: &SigFrame) -> bool {
    let addr = sp as usize;
    let len = core::mem::size_of::<SigFrame>();
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    if addr == 0 || end > USER_VA_LIMIT || (addr & 0xf) != 0 {
        return false;
    }
    let mut page = addr & !(PAGE_SIZE - 1);
    while page < end {
        if !mmu::user_page_ok(page, true) {
            return false;
        }
        match page.checked_add(PAGE_SIZE) {
            Some(next) => page = next,
            None => return false,
        }
    }
    // SAFETY: Every 4 KiB page spanned by `[addr, end)` passed `mmu::user_page_ok` and `addr` is 16-byte aligned.
    unsafe { core::ptr::write(addr as *mut SigFrame, *sf) };
    true
}

fn read_user_sigframe(sp: u64) -> Result<SigFrame, Errno> {
    let addr = sp as usize;
    let len = core::mem::size_of::<SigFrame>();
    let end = addr.checked_add(len).ok_or(Errno::EFAULT)?;
    if addr == 0 || end > USER_VA_LIMIT || (addr & 0xf) != 0 {
        return Err(Errno::EINVAL);
    }
    let mut page = addr & !(PAGE_SIZE - 1);
    while page < end {
        if !mmu::user_page_ok(page, false) {
            return Err(Errno::EFAULT);
        }
        match page.checked_add(PAGE_SIZE) {
            Some(next) => page = next,
            None => return Err(Errno::EFAULT),
        }
    }
    // SAFETY: Every 4 KiB page spanned by `[addr, end)` passed `mmu::user_page_ok` and `addr` is 16-byte aligned.
    Ok(unsafe { core::ptr::read(addr as *const SigFrame) })
}

pub(crate) fn setup_rt_frame(
    rt: &mut KernelSyscallRuntime,
    frame: &mut TrapFrame,
    sig: u32,
    handler: usize,
    restorer: usize,
    mask: u64,
) -> bool {
    let sf_size = core::mem::size_of::<SigFrame>() as u64;
    let Some(new_sp) = (frame.sp_el0 & !0xf).checked_sub(sf_size) else {
        return false;
    };
    let current_mask = rt.sig_mask();
    let sf = SigFrame {
        magic: SIGFRAME_MAGIC,
        frame: *frame,
        tls: processor::get_user_tls(),
        // After `rt_sigsuspend`, `rt_sigreturn` restores the caller's mask.
        prev_mask: rt.take_suspend_mask().unwrap_or(current_mask),
    };
    if !write_user_sigframe(new_sp, &sf) {
        return false;
    }
    rt.set_sig_mask(current_mask | mask | (1u64 << (sig.saturating_sub(1))));
    frame.sp_el0 = new_sp;
    frame.x[0] = u64::from(sig);
    frame.x[1] = 0;
    frame.x[2] = 0;
    // Handlers without a userspace restorer return through the
    // vDSO trampoline. Its offset is asserted by vdso.lds.
    frame.x[30] = if restorer != 0 {
        restorer as u64
    } else {
        rt.mm
            .lock()
            .vmm
            .areas()
            .iter()
            .find(|a| a.label() == "[vdso]")
            .map_or(0, |a| a.start + VDSO_SIGRETURN_OFFSET)
    };
    frame.elr = handler as u64;

    true
}

pub(crate) fn rt_sigreturn(
    rt: &mut KernelSyscallRuntime,
    frame: &mut TrapFrame,
) -> Result<isize, Errno> {
    let sf = read_user_sigframe(frame.sp_el0)?;
    if sf.magic != SIGFRAME_MAGIC {
        return Err(Errno::EINVAL);
    }
    *frame = sf.frame;
    // SAFETY: Restore the task's TLS pointer saved prior to signal delivery.
    unsafe { processor::set_user_tls(sf.tls) };
    rt.set_sig_mask(sf.prev_mask);

    Ok(frame.return_val())
}
