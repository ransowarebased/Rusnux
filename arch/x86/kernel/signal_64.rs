//! x86-64 `rt_sigframe` delivery and `rt_sigreturn`.

use crate::signal::{KSignal, SigReturn};
use core::mem::{offset_of, size_of};
use core::ptr;
use rusnux_arch_x86::exceptions::{signal_stack, FxState, SigContext, TrapFrame};
use rusnux_arch_x86::mmu::{self, PAGE_SIZE, USER_VA_LIMIT};
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::SigAltStack;

const SA_RESTORER: usize = 0x0400_0000;
const SIGSYS: u32 = 31;
const SYS_SECCOMP: i32 = 1;
const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
const UC_SIGCONTEXT_SS: u64 = 0x2;
const UC_STRICT_RESTORE_SS: u64 = 0x4;
const SIGINFO_FIELDS_SIZE: usize = 128 - 16;

/// Smallest alternate stack `sigaltstack` accepts.
pub const MINSIGSTKSZ: usize = 2048;
const _: () = assert!(MINSIGSTKSZ >= size_of::<RtSigFrame>() + size_of::<FxState>());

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

/// Places `(frame, fpstate)`. A frame that belongs on the alternate stack must
/// not start below its base.
fn get_sigframe(ksig: &KSignal, rsp: u64) -> Option<(u64, u64)> {
    let (sp, fpstate) = signal_stack(ksig.sp, ksig.sp == rsp, size_of::<RtSigFrame>())?;
    (sp >= ksig.stack_floor).then_some((sp, fpstate))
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

/// Pushes the signal frame and points `frame` at the handler.
pub fn setup_rt_frame(ksig: &KSignal, set: u64, frame: &mut TrapFrame) -> Result<(), Errno> {
    // There is no vDSO trampoline on x86-64: `SA_RESTORER` is mandatory.
    if ksig.flags & SA_RESTORER == 0
        || ksig.restorer >= USER_VA_LIMIT
        || ksig.handler >= USER_VA_LIMIT
    {
        return Err(Errno::EFAULT);
    }
    let sig = ksig.sig;
    let (sp, fpstate) = get_sigframe(ksig, frame.rsp).ok_or(Errno::EFAULT)?;
    let len = (fpstate - sp) as usize + size_of::<FxState>();
    user_range_ok(sp as usize, len, true)?;

    let (si_code, si_addr) = frame.signal_fault_info(sig);
    let mut fields = [0; SIGINFO_FIELDS_SIZE];
    fields[..8].copy_from_slice(&si_addr.to_le_bytes());
    if sig == SIGSYS && si_code == SYS_SECCOMP {
        fields[8..12].copy_from_slice(&(frame.syscall_number() as u32).to_le_bytes());
        fields[12..16].copy_from_slice(&AUDIT_ARCH_X86_64.to_le_bytes());
    }
    let user_frame = RtSigFrame {
        pretcode: ksig.restorer as u64,
        uc: UContext {
            uc_flags: UC_SIGCONTEXT_SS | UC_STRICT_RESTORE_SS,
            uc_link: 0,
            uc_stack: ksig.uc_stack,
            uc_mcontext: frame.sigcontext(set, fpstate),
            uc_sigmask: set,
        },
        info: SigInfo {
            si_signo: sig.cast_signed(),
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

    frame.enter_signal_handler(
        ksig.handler as u64,
        sp,
        [
            u64::from(sig),
            sp + offset_of!(RtSigFrame, info) as u64,
            sp + offset_of!(RtSigFrame, uc) as u64,
        ],
    );
    Ok(())
}

/// Restores the registers saved by [`setup_rt_frame`]. The caller applies the
/// signal mask and the alternate stack.
pub fn rt_sigreturn(frame: &mut TrapFrame) -> Result<SigReturn, Errno> {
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
    Ok(SigReturn {
        mask: uc.uc_sigmask,
        uc_stack: uc.uc_stack,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RSP: u64 = 0x7fff_ffff_8000;
    const BASE: u64 = 0x20_0000;

    fn ksig(sp: u64, stack_floor: u64) -> KSignal {
        KSignal {
            sig: 10,
            handler: 0x1000,
            restorer: 0x2000,
            flags: SA_RESTORER,
            sp,
            stack_floor,
            uc_stack: SigAltStack::default(),
            vdso: None,
        }
    }

    #[test]
    fn interrupted_stack_keeps_its_red_zone() {
        let (sp, fpstate) = get_sigframe(&ksig(RSP, 0), RSP).unwrap();
        assert!(fpstate + 512 <= RSP - 128);
        assert_eq!((sp & 15, fpstate & 63), (8, 0));
    }

    #[test]
    fn altstack_has_no_red_zone_and_must_not_overflow() {
        let top = BASE + MINSIGSTKSZ as u64;
        let (sp, fpstate) = get_sigframe(&ksig(top, BASE), RSP).unwrap();
        assert_eq!(fpstate + 512, top);
        assert_eq!(sp & 15, 8);
        // A nested signal does not fit below the first frame.
        assert_eq!(get_sigframe(&ksig(sp, sp - 512), sp), None);
    }
}
