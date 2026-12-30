//! Linux x86-64 `rt_sigframe` delivery and `rt_sigreturn` (`rusnux-kernel-core`).
//!
//! Standalone `rusnux-boot-x86` uses `arch/x86/kernel/signal_boot.rs` instead.

use crate::runtime::KernelSyscallRuntime;
use crate::signal::{
    current_uc_stack, maybe_disarm_altstack, on_sig_stack, restore_altstack, select_signal_stack,
    SignalStackChoice,
};
use core::mem::{offset_of, size_of};
use core::ptr;
use rusnux_arch::exceptions::{signal_stack, FxState, SigContext, TrapFrame};
use rusnux_arch::mmu::{self, PAGE_SIZE, USER_VA_LIMIT};
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::SigAltStack;

const SIGSEGV: u32 = 11;
const SIGSYS: u32 = 31;
const SYS_SECCOMP: i32 = 1;
const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
const UC_SIGCONTEXT_SS: u64 = 0x2;
const UC_STRICT_RESTORE_SS: u64 = 0x4;
const SIGINFO_FIELDS_SIZE: usize = 128 - 16;

/// Minimum bytes needed on an alternate signal stack before alignment padding.
const MIN_ALTSTACK_BYTES: usize = size_of::<RtSigFrame>() + size_of::<FxState>();
/// Linux x86-64 `MINSIGSTKSZ` (must fit `rt_sigframe` + `FXSAVE` area).
pub(crate) const MIN_ALTSTACK_SIZE: usize = 2048;
const _: () = assert!(MIN_ALTSTACK_SIZE >= MIN_ALTSTACK_BYTES);

/// x86-64 `struct ucontext`.
#[repr(C)]
#[derive(Clone, Copy)]
struct UContext {
    uc_flags: u64,
    uc_link: u64,
    uc_stack: SigAltStack,
    uc_mcontext: SigContext,
    uc_sigmask: u64,
}

/// `siginfo_t`.
#[repr(C, align(8))]
struct SigInfo {
    si_signo: i32,
    si_errno: i32,
    si_code: i32,
    _pad: i32,
    fields: [u8; SIGINFO_FIELDS_SIZE],
}

/// x86-64 `struct rt_sigframe`. The `FXSAVE` image lies above it, at
/// `uc.uc_mcontext.fpstate`.
#[repr(C)]
struct RtSigFrame {
    pretcode: u64,
    uc: UContext,
    info: SigInfo,
}

// The sizes also prove there is no padding that could leak kernel memory.
const _: () = {
    assert!(size_of::<SigAltStack>() == 24);
    assert!(size_of::<UContext>() == 304);
    assert!(offset_of!(UContext, uc_flags) == 0);
    assert!(offset_of!(UContext, uc_link) == 8);
    assert!(offset_of!(UContext, uc_stack) == 16);
    assert!(offset_of!(UContext, uc_mcontext) == 40);
    assert!(offset_of!(UContext, uc_sigmask) == 296);
    assert!(size_of::<SigInfo>() == 128);
    assert!(offset_of!(SigInfo, si_errno) == 4);
    assert!(offset_of!(SigInfo, si_code) == 8);
    assert!(offset_of!(SigInfo, fields) == 16);
    assert!(size_of::<RtSigFrame>() == 440);
    assert!(offset_of!(RtSigFrame, pretcode) == 0);
    assert!(offset_of!(RtSigFrame, uc) == 8);
    assert!(offset_of!(RtSigFrame, info) == 312);
};

/// Computes `(frame_rsp, fpstate)` for signal delivery, honoring `SA_ONSTACK`.
fn place_signal_frame(alt: &SigAltStack, current_rsp: u64, sa_flags: usize) -> Option<(u64, u64)> {
    match select_signal_stack(alt, current_rsp, sa_flags, MIN_ALTSTACK_BYTES)? {
        SignalStackChoice::Current(rsp) => {
            let (sp, fpstate) = signal_stack(rsp, size_of::<RtSigFrame>())?;
            if on_sig_stack(alt, rsp as usize) && sp < alt.ss_sp as u64 {
                return None;
            }
            Some((sp, fpstate))
        }
        SignalStackChoice::AltStack { base, top } => {
            // No red zone to preserve when switching onto an unused alternate stack.
            let fpstate = top.checked_sub(size_of::<FxState>() as u64)? & !63;
            let sp = (fpstate.checked_sub(size_of::<RtSigFrame>() as u64)? & !15).checked_sub(8)?;
            if sp < base {
                return None;
            }
            Some((sp, fpstate))
        }
    }
}

/// Checks that every page of a user buffer is mapped with the wanted access.
fn user_range_ok(addr: usize, len: usize, write: bool) -> Result<(), Errno> {
    let end = addr.checked_add(len).ok_or(Errno::EFAULT)?;
    if addr == 0 || end > USER_VA_LIMIT {
        return Err(Errno::EFAULT);
    }
    let mut page = addr & !(PAGE_SIZE - 1);
    while page < end {
        if !mmu::user_page_ok(page, write) {
            return Err(Errno::EFAULT);
        }
        page = page.checked_add(PAGE_SIZE).ok_or(Errno::EFAULT)?;
    }
    Ok(())
}

/// Pushes an `rt_sigframe` on the user stack (or alternate stack when
/// `SA_ONSTACK` is set) and redirects `frame` to `handler`. Returns `false`
/// if the frame cannot be delivered.
pub(crate) fn setup_rt_frame(
    rt: &mut KernelSyscallRuntime,
    frame: &mut TrapFrame,
    sig: u32,
    handler: usize,
    restorer: usize,
    mask: u64,
    flags: usize,
) -> bool {
    // x86-64 has no kernel trampoline to fall back to: `SA_RESTORER` is mandatory.
    if restorer == 0 || restorer >= USER_VA_LIMIT || handler >= USER_VA_LIMIT {
        return false;
    }
    let Some((sp, fpstate)) = place_signal_frame(&rt.sig_altstack, frame.rsp, flags) else {
        return false;
    };
    let len = (fpstate - sp) as usize + size_of::<FxState>();
    if user_range_ok(sp as usize, len, true).is_err() {
        return false;
    }
    let current_mask = rt.sig_mask();
    // After `rt_sigsuspend`, `rt_sigreturn` restores the caller's mask.
    let prev_mask = rt.take_suspend_mask().unwrap_or(current_mask);
    let uc_stack = current_uc_stack(&rt.sig_altstack, frame.rsp as usize);

    let (si_code, si_addr) = frame.signal_fault_info(sig);
    let mut fields = [0; SIGINFO_FIELDS_SIZE];
    fields[..8].copy_from_slice(&si_addr.to_le_bytes());
    if sig == SIGSYS && si_code == SYS_SECCOMP {
        fields[8..12].copy_from_slice(&(frame.syscall_number() as u32).to_le_bytes());
        fields[12..16].copy_from_slice(&AUDIT_ARCH_X86_64.to_le_bytes());
    }
    let user_frame = RtSigFrame {
        pretcode: restorer as u64,
        uc: UContext {
            uc_flags: UC_SIGCONTEXT_SS | UC_STRICT_RESTORE_SS,
            uc_link: 0,
            uc_stack,
            uc_mcontext: frame.sigcontext(prev_mask, fpstate),
            uc_sigmask: prev_mask,
        },
        info: SigInfo {
            si_signo: sig as i32,
            si_errno: 0,
            si_code,
            _pad: 0,
            fields,
        },
    };
    // SAFETY: `user_range_ok` verified that every page of `[sp, sp + len)`
    // is user-writable; both objects lie inside it.
    unsafe {
        ptr::write_unaligned(sp as *mut RtSigFrame, user_frame);
        ptr::write_unaligned(fpstate as *mut [u8; 512], frame.user_fpstate().0);
    }

    maybe_disarm_altstack(&mut rt.sig_altstack, frame.rsp as usize, flags);
    rt.set_sig_mask(current_mask | mask | (1u64 << sig.saturating_sub(1)));
    frame.enter_signal_handler(
        handler as u64,
        sp,
        [
            u64::from(sig),
            sp + offset_of!(RtSigFrame, info) as u64,
            sp + offset_of!(RtSigFrame, uc) as u64,
        ],
    );
    true
}

/// `rt_sigreturn`: restores the context saved by [`setup_rt_frame`]. A bad
/// frame also raises `SIGSEGV`, like Linux `signal_fault`.
pub(crate) fn rt_sigreturn(
    rt: &mut KernelSyscallRuntime,
    frame: &mut TrapFrame,
) -> Result<isize, Errno> {
    let result = restore_rt_frame(rt, frame);
    if result.is_err() {
        rt.force_signal(SIGSEGV);
    }
    result
}

fn restore_rt_frame(
    rt: &mut KernelSyscallRuntime,
    frame: &mut TrapFrame,
) -> Result<isize, Errno> {
    // The handler's `ret` popped `pretcode`.
    let sp = frame.rsp.checked_sub(8).ok_or(Errno::EFAULT)? as usize;
    user_range_ok(sp, size_of::<RtSigFrame>(), false)?;
    // SAFETY: the whole frame is user-readable, and every bit pattern is a
    // valid `UContext`.
    let uc = unsafe { ptr::read_unaligned((sp + offset_of!(RtSigFrame, uc)) as *const UContext) };
    let fpstate = uc.uc_mcontext.fpstate as usize;
    let fx = if fpstate == 0 {
        None
    } else {
        user_range_ok(fpstate, size_of::<FxState>(), false)?;
        // SAFETY: the 512 bytes at `fpstate` are user-readable.
        Some(FxState(unsafe {
            ptr::read_unaligned(fpstate as *const [u8; 512])
        }))
    };
    if !frame.restore_sigcontext(&uc.uc_mcontext, fx.as_ref()) {
        return Err(Errno::EFAULT);
    }
    rt.set_sig_mask(uc.uc_sigmask);
    restore_altstack(rt, uc.uc_stack, frame.rsp as usize);
    Ok(frame.return_val())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signal::{SA_ONSTACK, SS_DISABLE, SS_ONSTACK};

    const NORMAL_RSP: u64 = 0x0000_7fff_ffff_8000;
    const ALT_BASE: usize = 0x0000_0000_0020_0000;
    const ALT_SIZE: usize = 0x2000;

    fn enabled_altstack() -> SigAltStack {
        SigAltStack {
            ss_sp: ALT_BASE,
            ss_flags: 0,
            _pad: 0,
            ss_size: ALT_SIZE,
        }
    }

    #[test]
    fn sa_onstack_places_frame_on_altstack() {
        let alt = enabled_altstack();
        let (sp, fpstate) = place_signal_frame(&alt, NORMAL_RSP, SA_ONSTACK).unwrap();
        assert!(sp >= ALT_BASE as u64);
        assert!(fpstate + size_of::<FxState>() as u64 <= (ALT_BASE + ALT_SIZE) as u64);
        assert_eq!(fpstate & 63, 0);
        assert_eq!(sp & 15, 8);
        assert_eq!(current_uc_stack(&alt, NORMAL_RSP as usize).ss_flags, 0);
    }

    #[test]
    fn nested_signal_on_altstack_stays_on_current_sp() {
        let alt = enabled_altstack();
        let (first_sp, _) = place_signal_frame(&alt, NORMAL_RSP, SA_ONSTACK).unwrap();
        assert_eq!(
            current_uc_stack(&alt, first_sp as usize).ss_flags,
            SS_ONSTACK
        );
        let (nested_sp, nested_fp) = place_signal_frame(&alt, first_sp, SA_ONSTACK).unwrap();
        assert!(nested_sp >= ALT_BASE as u64);
        assert!(nested_sp < first_sp);
        assert!(nested_fp + size_of::<FxState>() as u64 <= first_sp - 128);
        assert_eq!(nested_sp & 15, 8);
    }

    #[test]
    fn disabled_or_without_sa_onstack_uses_normal_sp() {
        let alt = enabled_altstack();
        let (sp, fp) = place_signal_frame(&alt, NORMAL_RSP, 0).unwrap();
        assert_eq!(
            Some((sp, fp)),
            signal_stack(NORMAL_RSP, size_of::<RtSigFrame>())
        );

        let disabled = SigAltStack {
            ss_flags: SS_DISABLE,
            ..alt
        };
        let (sp_disabled, fp_disabled) =
            place_signal_frame(&disabled, NORMAL_RSP, SA_ONSTACK).unwrap();
        assert_eq!(
            Some((sp_disabled, fp_disabled)),
            signal_stack(NORMAL_RSP, size_of::<RtSigFrame>())
        );
        assert_eq!(
            current_uc_stack(&disabled, NORMAL_RSP as usize).ss_flags,
            SS_DISABLE
        );
    }

    #[test]
    fn undersized_altstack_fails_cleanly() {
        let small = SigAltStack {
            ss_sp: ALT_BASE,
            ss_flags: 0,
            _pad: 0,
            ss_size: 512,
        };
        assert_eq!(place_signal_frame(&small, NORMAL_RSP, SA_ONSTACK), None);

        // Exact MIN_ALTSTACK_BYTES with unaligned top must reject instead of dipping below base.
        let unaligned_exact = SigAltStack {
            ss_sp: ALT_BASE + 8,
            ss_flags: 0,
            _pad: 0,
            ss_size: MIN_ALTSTACK_BYTES,
        };
        assert_eq!(
            place_signal_frame(&unaligned_exact, NORMAL_RSP, SA_ONSTACK),
            None
        );

        // Nested delivery that would underflow ss_sp also fails cleanly.
        let tight = SigAltStack {
            ss_sp: ALT_BASE,
            ss_flags: 0,
            _pad: 0,
            ss_size: 2048,
        };
        let (first_sp, _) = place_signal_frame(&tight, NORMAL_RSP, SA_ONSTACK).unwrap();
        assert_eq!(place_signal_frame(&tight, first_sp, SA_ONSTACK), None);
    }

    #[test]
    fn uc_stack_restore_applies_valid_and_ignores_invalid() {
        let mut rt = KernelSyscallRuntime::new();
        let original = enabled_altstack();
        let replacement = SigAltStack {
            ss_sp: ALT_BASE + 0x1_0000,
            ss_flags: 0,
            _pad: 0,
            ss_size: ALT_SIZE,
        };
        rt.sig_altstack = original;

        // Valid change off-stack is applied.
        restore_altstack(&mut rt, replacement, NORMAL_RSP as usize);
        assert_eq!(rt.sig_altstack, replacement);

        // Undersized and invalid-flag uc_stack values are ignored safely.
        let tiny = SigAltStack {
            ss_sp: ALT_BASE,
            ss_flags: 0,
            _pad: 0,
            ss_size: MIN_ALTSTACK_SIZE - 1,
        };
        restore_altstack(&mut rt, tiny, NORMAL_RSP as usize);
        assert_eq!(rt.sig_altstack, replacement);

        let bad_flags = SigAltStack {
            ss_sp: ALT_BASE,
            ss_flags: 0x40,
            _pad: 0,
            ss_size: ALT_SIZE,
        };
        restore_altstack(&mut rt, bad_flags, NORMAL_RSP as usize);
        assert_eq!(rt.sig_altstack, replacement);

        // Valid change is ignored while restored_rsp is inside the active altstack.
        restore_altstack(&mut rt, original, replacement.ss_sp + 128);
        assert_eq!(rt.sig_altstack, replacement);

        // SS_DISABLE clears the stack.
        let disable = SigAltStack {
            ss_sp: 0x1234,
            ss_flags: SS_DISABLE,
            _pad: 0,
            ss_size: 64,
        };
        restore_altstack(&mut rt, disable, NORMAL_RSP as usize);
        assert_eq!(
            rt.sig_altstack,
            SigAltStack {
                ss_sp: 0,
                ss_flags: SS_DISABLE,
                _pad: 0,
                ss_size: 0,
            }
        );
    }
}
