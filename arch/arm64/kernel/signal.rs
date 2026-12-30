//! AArch64 Linux ABI userspace signal frames (`rt_sigframe`) and `rt_sigreturn`.
use crate::runtime::KernelSyscallRuntime;
use crate::signal::{
    current_uc_stack, maybe_disarm_altstack, on_sig_stack, restore_altstack, select_signal_stack,
    SignalStackChoice,
};
use core::mem::{align_of, offset_of, size_of};
use core::ptr;
use rusnux_arch::exceptions::TrapFrame;
use rusnux_arch::mmu::{self, PAGE_SIZE, USER_VA_LIMIT};
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::SigAltStack;

// Asserted by `arch/arm64/kernel/vdso/vdso.lds`.
const VDSO_SIGRETURN_OFFSET: u64 = 0x400;

// AArch64 `struct _aarch64_ctx` record magic and size constants.
const FPSIMD_MAGIC: u32 = 0x4650_8001;
const FPSIMD_CONTEXT_SIZE: u32 = 528;
const SIGCONTEXT_RESERVED_SIZE: usize = 4096;
const SIGSET_UNUSED_SIZE: usize = 128 - size_of::<u64>();
const SIGINFO_SIZE: usize = 128;
const SIGINFO_FIELDS_SIZE: usize = SIGINFO_SIZE - 16;

// Linux AArch64 `si_code` values used when constructing `siginfo_t`.
const SI_USER: i32 = 0;
const ILL_ILLOPC: i32 = 1;
const TRAP_BRKPT: i32 = 1;
const BUS_ADRALN: i32 = 1;
const SEGV_MAPERR: i32 = 1;
const SYS_SECCOMP: i32 = 1;

// AArch64 `ESR_EL1.EC` exception class values relevant to fault reporting.
const EC_UNKNOWN: u8 = 0x00;
const EC_FP_SIMD: u8 = 0x07;
const EC_SVC_AARCH64: u8 = 0x15;
const EC_IABT_LOWER: u8 = 0x20;
const EC_PC_ALIGN: u8 = 0x22;
const EC_DABT_LOWER: u8 = 0x24;
const EC_SP_ALIGN: u8 = 0x26;
const EC_BRK_AARCH64: u8 = 0x3c;

// AArch64 PSTATE masks for `rt_sigreturn` validation and restoration.
// `M[4:0]` must remain 0 (`EL0t` in AArch64 state); `DAIF` is kernel-controlled.
const PSTATE_MODE_MASK: u64 = 0x1f;
const PSTATE_NZCV_MASK: u64 = 0xf000_0000;
const PSTATE_USER_RESTORE_MASK: u64 =
    PSTATE_NZCV_MASK | (0b11 << 10) | (1 << 12) | (1 << 24) | (1 << 25);

/// Linux AArch64 `struct _aarch64_ctx` header placed inside `sigcontext.__reserved`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Aarch64Ctx {
    magic: u32,
    size: u32,
}

/// Linux AArch64 `struct fpsimd_context` (528 bytes, 16-byte aligned).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug)]
struct FpsimdContext {
    head: Aarch64Ctx,
    fpsr: u32,
    fpcr: u32,
    vregs: [u128; 32],
}

/// 16-byte-aligned 4096-byte extension area for `struct sigcontext`.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct SigContextReserved([u8; SIGCONTEXT_RESERVED_SIZE]);

/// Linux AArch64 `struct sigcontext` (4384 bytes, 16-byte aligned).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct SigContext {
    fault_address: u64,
    regs: [u64; 31],
    sp: u64,
    pc: u64,
    pstate: u64,
    _pad: u64,
    __reserved: SigContextReserved,
}

/// Linux AArch64 `struct ucontext` (4560 bytes, 16-byte aligned).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct UContext {
    uc_flags: u64,
    uc_link: u64,
    uc_stack: SigAltStack,
    uc_sigmask: u64,
    __unused: [u8; SIGSET_UNUSED_SIZE],
    _pad_mcontext: u64,
    uc_mcontext: SigContext,
}

/// Linux AArch64 `siginfo_t` (128 bytes, 8-byte aligned).
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct SigInfo {
    si_signo: i32,
    si_errno: i32,
    si_code: i32,
    _pad: i32,
    _sifields: [u8; SIGINFO_FIELDS_SIZE],
}

/// Linux AArch64 `struct rt_sigframe` pushed onto the user stack at `sp_el0`.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct RtSigFrame {
    info: SigInfo,
    uc: UContext,
}

/// AArch64 AAPCS64 frame record `{ fp, lr }` chained above `rt_sigframe`.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FrameRecord {
    fp: u64,
    lr: u64,
}

/// Compact register snapshot decoded from a userspace `rt_sigframe`.
struct RestoredContext {
    regs: [u64; 31],
    sp: u64,
    pc: u64,
    pstate: u64,
    sigmask: u64,
    uc_stack: SigAltStack,
    fpsr: u32,
    fpcr: u32,
    vregs: [u128; 32],
}

// Compile-time Linux AArch64 signal ABI layout assertions.
const _: () = {
    assert!(size_of::<Aarch64Ctx>() == 8);
    assert!(align_of::<Aarch64Ctx>() == 4);
    assert!(offset_of!(Aarch64Ctx, magic) == 0);
    assert!(offset_of!(Aarch64Ctx, size) == 4);

    assert!(size_of::<FpsimdContext>() == 528);
    assert!(size_of::<FpsimdContext>() == FPSIMD_CONTEXT_SIZE as usize);
    assert!(align_of::<FpsimdContext>() == 16);
    assert!(offset_of!(FpsimdContext, head) == 0);
    assert!(offset_of!(FpsimdContext, fpsr) == 8);
    assert!(offset_of!(FpsimdContext, fpcr) == 12);
    assert!(offset_of!(FpsimdContext, vregs) == 16);

    assert!(size_of::<SigContext>() == 4384);
    assert!(align_of::<SigContext>() == 16);
    assert!(offset_of!(SigContext, fault_address) == 0);
    assert!(offset_of!(SigContext, regs) == 8);
    assert!(offset_of!(SigContext, sp) == 256);
    assert!(offset_of!(SigContext, pc) == 264);
    assert!(offset_of!(SigContext, pstate) == 272);
    assert!(offset_of!(SigContext, __reserved) == 288);

    assert!(size_of::<SigAltStack>() == 24);
    assert!(offset_of!(SigAltStack, ss_sp) == 0);
    assert!(offset_of!(SigAltStack, ss_flags) == 8);
    assert!(offset_of!(SigAltStack, ss_size) == 16);

    assert!(size_of::<UContext>() == 4560);
    assert!(align_of::<UContext>() == 16);
    assert!(offset_of!(UContext, uc_flags) == 0);
    assert!(offset_of!(UContext, uc_link) == 8);
    assert!(offset_of!(UContext, uc_stack) == 16);
    assert!(offset_of!(UContext, uc_sigmask) == 40);
    assert!(offset_of!(UContext, uc_mcontext) == 176);

    assert!(size_of::<SigInfo>() == 128);
    assert!(align_of::<SigInfo>() == 8);
    assert!(offset_of!(SigInfo, si_signo) == 0);
    assert!(offset_of!(SigInfo, si_errno) == 4);
    assert!(offset_of!(SigInfo, si_code) == 8);
    assert!(offset_of!(SigInfo, _sifields) == 16);

    assert!(size_of::<RtSigFrame>() == 4688);
    assert!(align_of::<RtSigFrame>() == 16);
    assert!(offset_of!(RtSigFrame, info) == 0);
    assert!(offset_of!(RtSigFrame, uc) == 128);

    assert!(size_of::<FrameRecord>() == 16);
    assert!(align_of::<FrameRecord>() == 16);
    assert!(offset_of!(FrameRecord, fp) == 0);
    assert!(offset_of!(FrameRecord, lr) == 8);
};

const TOTAL_FRAME_BYTES: usize = size_of::<RtSigFrame>() + size_of::<FrameRecord>();
/// Linux AArch64 `MINSIGSTKSZ` (must fit a full `rt_sigframe` + frame record).
pub(crate) const MIN_ALTSTACK_SIZE: usize = 5120;
const _: () = assert!(MIN_ALTSTACK_SIZE >= TOTAL_FRAME_BYTES);

#[inline]
const fn trap_ec(frame: &TrapFrame) -> u8 {
    ((frame.esr >> 26) & 0x3f) as u8
}

/// Derives `(si_code, si_addr)` from `sig` and the active trap syndrome.
/// Checks `ESR.EC` so syscall-triggered signals (e.g. `kill(pid, SIGSEGV)`)
/// do not expose a stale `FAR_EL1` value.
fn fault_info_for_signal(frame: &TrapFrame, sig: u32) -> (i32, u64) {
    match (sig, trap_ec(frame)) {
        (11, EC_IABT_LOWER | EC_DABT_LOWER) => (SEGV_MAPERR, frame.far),
        (7, EC_PC_ALIGN | EC_SP_ALIGN) => (BUS_ADRALN, frame.far),
        (4, EC_UNKNOWN | EC_FP_SIMD) => (ILL_ILLOPC, frame.elr),
        (5, EC_BRK_AARCH64) => (TRAP_BRKPT, frame.elr),
        (31, EC_SVC_AARCH64) => (SYS_SECCOMP, frame.elr),
        _ => (SI_USER, 0),
    }
}

/// Returns `mc.fault_address` for hardware memory/alignment faults, else `0`.
fn fault_address_for_frame(frame: &TrapFrame) -> u64 {
    match trap_ec(frame) {
        EC_IABT_LOWER | EC_DABT_LOWER | EC_PC_ALIGN | EC_SP_ALIGN => frame.far,
        _ => 0,
    }
}

/// Sanitizes and validates `pstate` restored by `rt_sigreturn`.
fn sanitize_restored_pstate(current_spsr: u64, saved_pstate: u64) -> Result<u64, Errno> {
    if (saved_pstate & PSTATE_MODE_MASK) != 0 {
        return Err(Errno::EINVAL);
    }
    Ok((current_spsr & !PSTATE_USER_RESTORE_MASK) | (saved_pstate & PSTATE_USER_RESTORE_MASK))
}

fn validate_user_range(addr: usize, len: usize, write: bool) -> Result<(), Errno> {
    let end = addr.checked_add(len).ok_or(Errno::EFAULT)?;
    if addr == 0 || end > USER_VA_LIMIT || (addr & 0xf) != 0 {
        return Err(Errno::EINVAL);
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

/// Writes an `RtSigFrame` and chained `FrameRecord` directly into validated,
/// 16-byte-aligned user memory without allocating the 4.7 KiB frame on the kernel stack.
///
/// # Safety
/// `[dst, dst + TOTAL_FRAME_BYTES)` must be valid, writable, mapped user memory
/// and `dst` must be 16-byte aligned.
unsafe fn write_sigframe_at(
    dst: *mut u8,
    frame: &TrapFrame,
    sig: u32,
    prev_mask: u64,
    altstack: SigAltStack,
) {
    // SAFETY: Caller guarantees `[dst, dst + TOTAL_FRAME_BYTES)` is writable and aligned.
    unsafe {
        ptr::write_bytes(dst, 0, TOTAL_FRAME_BYTES);
    }

    let sf = dst.cast::<RtSigFrame>();
    let (si_code, si_addr) = fault_info_for_signal(frame, sig);
    let fault_address = fault_address_for_frame(frame);

    // SAFETY: All field pointers lie within the zeroed, aligned `RtSigFrame` and `FrameRecord`.
    unsafe {
        // Populate `siginfo_t`.
        let info = ptr::addr_of_mut!((*sf).info);
        ptr::write(ptr::addr_of_mut!((*info).si_signo), sig as i32);
        ptr::write(ptr::addr_of_mut!((*info).si_errno), 0);
        ptr::write(ptr::addr_of_mut!((*info).si_code), si_code);
        if si_addr != 0 {
            let addr_bytes = si_addr.to_le_bytes();
            let fields = ptr::addr_of_mut!((*info)._sifields).cast::<u8>();
            ptr::copy_nonoverlapping(addr_bytes.as_ptr(), fields, addr_bytes.len());
        }

        // Populate `ucontext_t`.
        let uc = ptr::addr_of_mut!((*sf).uc);
        ptr::write(ptr::addr_of_mut!((*uc).uc_stack), altstack);
        ptr::write(ptr::addr_of_mut!((*uc).uc_sigmask), prev_mask);

        let mc = ptr::addr_of_mut!((*uc).uc_mcontext);
        ptr::write(ptr::addr_of_mut!((*mc).fault_address), fault_address);
        ptr::write(ptr::addr_of_mut!((*mc).regs), frame.x);
        ptr::write(ptr::addr_of_mut!((*mc).sp), frame.sp_el0);
        ptr::write(ptr::addr_of_mut!((*mc).pc), frame.elr);
        ptr::write(ptr::addr_of_mut!((*mc).pstate), frame.spsr);

        // Emit `fpsimd_context` followed by the `(0, 0)` terminator (already zeroed).
        let fp_ptr = ptr::addr_of_mut!((*mc).__reserved.0)
            .cast::<u8>()
            .cast::<FpsimdContext>();
        ptr::write(
            ptr::addr_of_mut!((*fp_ptr).head),
            Aarch64Ctx {
                magic: FPSIMD_MAGIC,
                size: FPSIMD_CONTEXT_SIZE,
            },
        );
        ptr::write(ptr::addr_of_mut!((*fp_ptr).fpsr), frame.fpsr as u32);
        ptr::write(ptr::addr_of_mut!((*fp_ptr).fpcr), frame.fpcr as u32);
        ptr::write(ptr::addr_of_mut!((*fp_ptr).vregs), frame.q);

        // Emit AAPCS64 frame record right after `rt_sigframe`.
        let rec = dst.add(size_of::<RtSigFrame>()).cast::<FrameRecord>();
        ptr::write(
            rec,
            FrameRecord {
                fp: frame.x[29],
                lr: frame.elr,
            },
        );
    }
}

/// Validates the `_aarch64_ctx` record chain in `sigcontext.__reserved` and extracts
/// the `fpsimd_context` state.
///
/// # Safety
/// `reserved` must point to a readable, 16-byte-aligned `SIGCONTEXT_RESERVED_SIZE`-byte buffer.
unsafe fn read_fpsimd_from_reserved(
    reserved: *const u8,
) -> Result<(u32, u32, [u128; 32]), Errno> {
    let mut offset = 0usize;
    let mut found: Option<(u32, u32, [u128; 32])> = None;

    while let Some(end_head) = offset.checked_add(size_of::<Aarch64Ctx>()) {
        if end_head > SIGCONTEXT_RESERVED_SIZE {
            return Err(Errno::EINVAL);
        }
        // SAFETY: `offset` is 16-byte aligned and `[offset, end_head)` is inside `reserved`.
        let head = unsafe { ptr::read(reserved.add(offset).cast::<Aarch64Ctx>()) };

        if head.magic == 0 {
            if head.size != 0 {
                return Err(Errno::EINVAL);
            }
            return found.ok_or(Errno::EINVAL);
        }

        let rec_size = head.size as usize;
        if rec_size < size_of::<Aarch64Ctx>() || (rec_size & 0xf) != 0 {
            return Err(Errno::EINVAL);
        }
        let end_rec = offset.checked_add(rec_size).ok_or(Errno::EINVAL)?;
        if end_rec > SIGCONTEXT_RESERVED_SIZE {
            return Err(Errno::EINVAL);
        }

        if head.magic == FPSIMD_MAGIC {
            if head.size != FPSIMD_CONTEXT_SIZE || found.is_some() {
                return Err(Errno::EINVAL);
            }
            // SAFETY: Validated size (528) and 16-byte alignment within `reserved`.
            let (fpsr, fpcr, vregs) = unsafe {
                let fp = reserved.add(offset).cast::<FpsimdContext>();
                (
                    ptr::read(ptr::addr_of!((*fp).fpsr)),
                    ptr::read(ptr::addr_of!((*fp).fpcr)),
                    ptr::read(ptr::addr_of!((*fp).vregs)),
                )
            };
            found = Some((fpsr, fpcr, vregs));
        }

        offset = end_rec;
    }

    Err(Errno::EINVAL)
}

/// Reads and validates the userspace `rt_sigframe` at `src`.
///
/// # Safety
/// `[src, src + size_of::<RtSigFrame>())` must be valid, readable, 16-byte-aligned memory.
unsafe fn read_sigframe_at(src: *const RtSigFrame) -> Result<RestoredContext, Errno> {
    // SAFETY: Caller guarantees `src` is valid, readable, and 16-byte aligned.
    unsafe {
        let uc = ptr::addr_of!((*src).uc);
        let uc_stack = ptr::read(ptr::addr_of!((*uc).uc_stack));
        let sigmask = ptr::read(ptr::addr_of!((*uc).uc_sigmask));
        let mc = ptr::addr_of!((*uc).uc_mcontext);
        let regs = ptr::read(ptr::addr_of!((*mc).regs));
        let sp = ptr::read(ptr::addr_of!((*mc).sp));
        let pc = ptr::read(ptr::addr_of!((*mc).pc));
        let pstate = ptr::read(ptr::addr_of!((*mc).pstate));
        let reserved = ptr::addr_of!((*mc).__reserved.0).cast::<u8>();
        let (fpsr, fpcr, vregs) = read_fpsimd_from_reserved(reserved)?;
        Ok(RestoredContext {
            regs,
            sp,
            pc,
            pstate,
            sigmask,
            uc_stack,
            fpsr,
            fpcr,
            vregs,
        })
    }
}

/// Selects the 16-byte-aligned base of the signal frame, honoring `SA_ONSTACK`.
fn place_signal_frame(alt: &SigAltStack, current_sp: u64, sa_flags: usize) -> Option<u64> {
    match select_signal_stack(alt, current_sp, sa_flags, TOTAL_FRAME_BYTES)? {
        SignalStackChoice::Current(sp) => {
            let new_sp = (sp & !0xf).checked_sub(TOTAL_FRAME_BYTES as u64)?;
            if on_sig_stack(alt, sp as usize) && new_sp < alt.ss_sp as u64 {
                return None;
            }
            Some(new_sp)
        }
        SignalStackChoice::AltStack { base, top } => {
            let new_sp = (top & !0xf).checked_sub(TOTAL_FRAME_BYTES as u64)?;
            if new_sp < base {
                return None;
            }
            Some(new_sp)
        }
    }
}

pub(crate) fn setup_rt_frame(
    rt: &mut KernelSyscallRuntime,
    frame: &mut TrapFrame,
    sig: u32,
    handler: usize,
    restorer: usize,
    mask: u64,
    flags: usize,
) -> bool {
    let Some(new_sp) = place_signal_frame(&rt.sig_altstack, frame.sp_el0, flags) else {
        return false;
    };
    if validate_user_range(new_sp as usize, TOTAL_FRAME_BYTES, true).is_err() {
        return false;
    }
    let current_mask = rt.sig_mask();
    // After `rt_sigsuspend`, `rt_sigreturn` restores the caller's mask.
    let prev_mask = rt.take_suspend_mask().unwrap_or(current_mask);
    let altstack = current_uc_stack(&rt.sig_altstack, frame.sp_el0 as usize);

    // SAFETY: `validate_user_range` verified every page in `[new_sp, new_sp + TOTAL_FRAME_BYTES)`
    // is writable and `new_sp` is 16-byte aligned.
    unsafe {
        write_sigframe_at(new_sp as *mut u8, frame, sig, prev_mask, altstack);
    }

    maybe_disarm_altstack(&mut rt.sig_altstack, frame.sp_el0 as usize, flags);
    rt.set_sig_mask(current_mask | mask | (1u64 << sig.saturating_sub(1)));
    frame.sp_el0 = new_sp;
    frame.x[0] = u64::from(sig);
    frame.x[1] = new_sp + offset_of!(RtSigFrame, info) as u64;
    frame.x[2] = new_sp + offset_of!(RtSigFrame, uc) as u64;
    frame.x[29] = new_sp + size_of::<RtSigFrame>() as u64;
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
    let sp = frame.sp_el0 as usize;
    validate_user_range(sp, size_of::<RtSigFrame>(), false)?;

    // SAFETY: `validate_user_range` verified every page in `[sp, sp + size_of::<RtSigFrame>())`
    // is readable and `sp` is 16-byte aligned.
    let restored = unsafe { read_sigframe_at(sp as *const RtSigFrame)? };
    let new_spsr = sanitize_restored_pstate(frame.spsr, restored.pstate)?;

    frame.x = restored.regs;
    frame.sp_el0 = restored.sp;
    frame.elr = restored.pc;
    frame.spsr = new_spsr;
    frame.esr = 0;
    frame.far = 0;
    frame.q = restored.vregs;
    frame.fpcr = u64::from(restored.fpcr);
    frame.fpsr = u64::from(restored.fpsr);
    // Linux AArch64 `ucontext_t` does not carry `TPIDR_EL0`; the handler runs
    // on the same thread and preserves TLS natively.
    rt.set_sig_mask(restored.sigmask);
    restore_altstack(rt, restored.uc_stack, restored.sp as usize);

    Ok(frame.return_val())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;

    #[repr(C, align(16))]
    struct AlignedFrameBuf([u8; TOTAL_FRAME_BYTES]);

    fn alloc_frame_buf() -> Box<AlignedFrameBuf> {
        Box::new(AlignedFrameBuf([0xaa; TOTAL_FRAME_BYTES]))
    }

    fn sample_trap_frame() -> TrapFrame {
        let mut frame = TrapFrame::empty_user();
        for (i, slot) in frame.x.iter_mut().enumerate() {
            *slot = 0x1000 + i as u64;
        }
        frame.sp_el0 = 0x0000_007f_ffff_8000;
        frame.elr = 0x0000_0000_0040_1234;
        frame.spsr = 0x6000_0340; // NZCV=0110, DAIF.I=0, EL0t
        frame.esr = u64::from(EC_DABT_LOWER) << 26;
        frame.far = 0xdead_beef_cafe_0000;
        frame.fpcr = 0x0040_0000;
        frame.fpsr = 0x0800_0010;
        for (i, v) in frame.q.iter_mut().enumerate() {
            *v = (u128::from(i as u64) << 64) | u128::from(0xfeed_0000u64 + i as u64);
        }
        frame
    }

    #[test]
    fn layout_matches_linux_aarch64() {
        assert_eq!(size_of::<Aarch64Ctx>(), 8);
        assert_eq!(size_of::<FpsimdContext>(), 528);
        assert_eq!(size_of::<SigContext>(), 4384);
        assert_eq!(size_of::<SigAltStack>(), 24);
        assert_eq!(size_of::<UContext>(), 4560);
        assert_eq!(size_of::<SigInfo>(), 128);
        assert_eq!(size_of::<RtSigFrame>(), 4688);
        assert_eq!(size_of::<FrameRecord>(), 16);
        assert_eq!(TOTAL_FRAME_BYTES, 4704);
        assert_eq!(TOTAL_FRAME_BYTES & 0xf, 0);

        assert_eq!(offset_of!(UContext, uc_sigmask), 40);
        assert_eq!(offset_of!(UContext, uc_mcontext), 176);
        assert_eq!(offset_of!(SigContext, fault_address), 0);
        assert_eq!(offset_of!(SigContext, regs), 8);
        assert_eq!(offset_of!(SigContext, sp), 256);
        assert_eq!(offset_of!(SigContext, pc), 264);
        assert_eq!(offset_of!(SigContext, pstate), 272);
        assert_eq!(offset_of!(SigContext, __reserved), 288);
        assert_eq!(offset_of!(RtSigFrame, info), 0);
        assert_eq!(offset_of!(RtSigFrame, uc), 128);
    }

    #[test]
    fn roundtrip_sigframe_and_fpsimd_state() {
        let mut buf = alloc_frame_buf();
        let frame = sample_trap_frame();
        let altstack = SigAltStack {
            ss_sp: 0x0000_007f_0010_0000,
            ss_flags: 0,
            _pad: 0,
            ss_size: 16384,
        };
        let prev_mask = 0x0000_0000_0000_4201;

        unsafe {
            write_sigframe_at(buf.0.as_mut_ptr(), &frame, 11, prev_mask, altstack);
        }

        let sf_ptr = buf.0.as_ptr().cast::<RtSigFrame>();
        unsafe {
            let info = &(*sf_ptr).info;
            assert_eq!(info.si_signo, 11);
            assert_eq!(info.si_errno, 0);
            assert_eq!(info.si_code, SEGV_MAPERR);
            let mut addr_bytes = [0u8; 8];
            addr_bytes.copy_from_slice(&info._sifields[0..8]);
            assert_eq!(u64::from_le_bytes(addr_bytes), frame.far);

            let uc = &(*sf_ptr).uc;
            assert_eq!(uc.uc_flags, 0);
            assert_eq!(uc.uc_link, 0);
            assert_eq!(uc.uc_stack, altstack);
            assert_eq!(uc.uc_sigmask, prev_mask);
            assert_eq!(uc.uc_mcontext.fault_address, frame.far);

            let rec_ptr = buf.0.as_ptr().add(size_of::<RtSigFrame>()).cast::<FrameRecord>();
            assert_eq!((*rec_ptr).fp, frame.x[29]);
            assert_eq!((*rec_ptr).lr, frame.elr);

            let restored = read_sigframe_at(sf_ptr).expect("valid frame");
            assert_eq!(restored.regs, frame.x);
            assert_eq!(restored.sp, frame.sp_el0);
            assert_eq!(restored.pc, frame.elr);
            assert_eq!(restored.pstate, frame.spsr);
            assert_eq!(restored.sigmask, prev_mask);
            assert_eq!(restored.fpsr, frame.fpsr as u32);
            assert_eq!(restored.fpcr, frame.fpcr as u32);
            assert_eq!(restored.vregs, frame.q);
        }
    }

    #[test]
    fn syscall_signal_does_not_leak_stale_far() {
        let mut buf = alloc_frame_buf();
        let mut frame = sample_trap_frame();
        frame.esr = u64::from(EC_SVC_AARCH64) << 26;

        unsafe {
            write_sigframe_at(buf.0.as_mut_ptr(), &frame, 11, 0, SigAltStack::default());
            let sf = &*buf.0.as_ptr().cast::<RtSigFrame>();
            assert_eq!(sf.info.si_signo, 11);
            assert_eq!(sf.info.si_code, SI_USER);
            assert_eq!(&sf.info._sifields[0..8], &[0u8; 8]);
            assert_eq!(sf.uc.uc_mcontext.fault_address, 0);
        }
    }

    #[test]
    fn fpsimd_parser_rejects_corrupt_records_and_skips_unknown_extensions() {
        #[repr(C, align(16))]
        struct ReservedBuf([u8; SIGCONTEXT_RESERVED_SIZE]);

        // Zeroed buffer (missing fpsimd_context) must fail.
        let mut res = ReservedBuf([0u8; SIGCONTEXT_RESERVED_SIZE]);
        assert_eq!(
            unsafe { read_fpsimd_from_reserved(res.0.as_ptr()) },
            Err(Errno::EINVAL)
        );

        // Write valid fpsimd_context with wrong size (512).
        let bad_head = Aarch64Ctx {
            magic: FPSIMD_MAGIC,
            size: 512,
        };
        unsafe {
            ptr::write(res.0.as_mut_ptr().cast::<Aarch64Ctx>(), bad_head);
            assert_eq!(
                read_fpsimd_from_reserved(res.0.as_ptr()),
                Err(Errno::EINVAL)
            );
        }

        // Write valid unknown extension (32 bytes) followed by valid fpsimd_context + terminator.
        res.0.fill(0);
        unsafe {
            ptr::write(
                res.0.as_mut_ptr().cast::<Aarch64Ctx>(),
                Aarch64Ctx {
                    magic: 0x5645_0001,
                    size: 32,
                },
            );
            let fp = res.0.as_mut_ptr().add(32).cast::<FpsimdContext>();
            ptr::write(
                fp,
                FpsimdContext {
                    head: Aarch64Ctx {
                        magic: FPSIMD_MAGIC,
                        size: FPSIMD_CONTEXT_SIZE,
                    },
                    fpsr: 0x11,
                    fpcr: 0x22,
                    vregs: [0x33; 32],
                },
            );
            let (fpsr, fpcr, vregs) = read_fpsimd_from_reserved(res.0.as_ptr()).unwrap();
            assert_eq!((fpsr, fpcr, vregs[0]), (0x11, 0x22, 0x33));

            // Non-zero size on terminator must fail.
            ptr::write(
                res.0.as_mut_ptr().add(32 + 528).cast::<Aarch64Ctx>(),
                Aarch64Ctx { magic: 0, size: 16 },
            );
            assert_eq!(
                read_fpsimd_from_reserved(res.0.as_ptr()),
                Err(Errno::EINVAL)
            );
        }
    }

    #[test]
    fn sanitize_pstate_blocks_privilege_and_daif_tampering() {
        let cur = 0x1000_0340;
        let ok = sanitize_restored_pstate(cur, 0xa000_0000).unwrap();
        assert_eq!(ok, 0xa000_0340);

        // Attempting to change DAIF bits must be ignored.
        let keep_daif = sanitize_restored_pstate(cur, 0x0000_0000).unwrap();
        assert_eq!(keep_daif, 0x0000_0340);

        // Attempting to switch to EL1 or AArch32 must fail with EINVAL.
        assert_eq!(sanitize_restored_pstate(cur, 0x05), Err(Errno::EINVAL));
        assert_eq!(sanitize_restored_pstate(cur, 0x10), Err(Errno::EINVAL));
    }

    #[test]
    fn sa_onstack_places_frame_on_altstack() {
        use crate::signal::SA_ONSTACK;

        let alt = SigAltStack {
            ss_sp: 0x0000_007f_0010_0000,
            ss_flags: 0,
            _pad: 0,
            ss_size: 16384,
        };
        let normal_sp = 0x0000_007f_ffff_8000;
        let new_sp = place_signal_frame(&alt, normal_sp, SA_ONSTACK).unwrap();
        assert_eq!(new_sp, (alt.ss_sp + alt.ss_size) as u64 - TOTAL_FRAME_BYTES as u64);
        assert!(new_sp >= alt.ss_sp as u64);
        assert_eq!(new_sp & 0xf, 0);
        assert_eq!(current_uc_stack(&alt, normal_sp as usize).ss_flags, 0);
    }

    #[test]
    fn nested_signal_on_altstack_stays_on_current_sp() {
        use crate::signal::{SA_ONSTACK, SS_ONSTACK};

        let alt = SigAltStack {
            ss_sp: 0x0000_007f_0010_0000,
            ss_flags: 0,
            _pad: 0,
            ss_size: 16384,
        };
        let normal_sp = 0x0000_007f_ffff_8000;
        let first_sp = place_signal_frame(&alt, normal_sp, SA_ONSTACK).unwrap();
        assert_eq!(
            current_uc_stack(&alt, first_sp as usize).ss_flags,
            SS_ONSTACK
        );
        let nested_sp = place_signal_frame(&alt, first_sp, SA_ONSTACK).unwrap();
        assert_eq!(nested_sp, (first_sp & !0xf) - TOTAL_FRAME_BYTES as u64);
        assert!(nested_sp >= alt.ss_sp as u64);
        assert!(nested_sp < first_sp);
    }

    #[test]
    fn disabled_or_without_sa_onstack_uses_normal_sp() {
        use crate::signal::{SA_ONSTACK, SS_DISABLE};

        let alt = SigAltStack {
            ss_sp: 0x0000_007f_0010_0000,
            ss_flags: 0,
            _pad: 0,
            ss_size: 16384,
        };
        let normal_sp = 0x0000_007f_ffff_8000;
        let expected = (normal_sp & !0xf) - TOTAL_FRAME_BYTES as u64;
        assert_eq!(place_signal_frame(&alt, normal_sp, 0), Some(expected));

        let disabled = SigAltStack {
            ss_flags: SS_DISABLE,
            ..alt
        };
        assert_eq!(
            place_signal_frame(&disabled, normal_sp, SA_ONSTACK),
            Some(expected)
        );
        assert_eq!(
            current_uc_stack(&disabled, normal_sp as usize).ss_flags,
            SS_DISABLE
        );
    }

    #[test]
    fn undersized_altstack_fails_cleanly() {
        use crate::signal::SA_ONSTACK;

        let small = SigAltStack {
            ss_sp: 0x0000_007f_0010_0000,
            ss_flags: 0,
            _pad: 0,
            ss_size: 4096,
        };
        assert_eq!(
            place_signal_frame(&small, 0x0000_007f_ffff_8000, SA_ONSTACK),
            None
        );

        // Exact frame size with an unaligned top would dip below ss_sp after rounding.
        let unaligned_exact = SigAltStack {
            ss_sp: 0x0000_007f_0010_0008,
            ss_flags: 0,
            _pad: 0,
            ss_size: TOTAL_FRAME_BYTES,
        };
        assert_eq!(
            place_signal_frame(&unaligned_exact, 0x0000_007f_ffff_8000, SA_ONSTACK),
            None
        );

        // Nested delivery that would underflow ss_sp also fails cleanly.
        let tiny_nested = SigAltStack {
            ss_sp: 0x0000_007f_0010_0000,
            ss_flags: 0,
            _pad: 0,
            ss_size: TOTAL_FRAME_BYTES,
        };
        let first_sp = place_signal_frame(&tiny_nested, 0x0000_007f_ffff_8000, SA_ONSTACK).unwrap();
        assert_eq!(place_signal_frame(&tiny_nested, first_sp, SA_ONSTACK), None);
    }

    #[test]
    fn rt_sigreturn_restores_valid_uc_stack_and_ignores_invalid() {
        let mut buf = alloc_frame_buf();
        let frame = sample_trap_frame();
        let original = SigAltStack {
            ss_sp: 0x0000_007f_0010_0000,
            ss_flags: 0,
            _pad: 0,
            ss_size: 16384,
        };
        let replacement = SigAltStack {
            ss_sp: 0x0000_007f_0020_0000,
            ss_flags: 0,
            _pad: 0,
            ss_size: 16384,
        };

        let mut rt = KernelSyscallRuntime::new();
        rt.sig_altstack = original;

        // Valid replacement in uc_stack is decoded by read_sigframe_at and restored.
        unsafe {
            write_sigframe_at(buf.0.as_mut_ptr(), &frame, 10, 0, replacement);
            let restored = read_sigframe_at(buf.0.as_ptr().cast::<RtSigFrame>()).unwrap();
            assert_eq!(restored.uc_stack, replacement);
            restore_altstack(&mut rt, restored.uc_stack, restored.sp as usize);
        }
        assert_eq!(rt.sig_altstack, replacement);

        // Undersized uc_stack is ignored safely without corrupting sig_altstack.
        let tiny = SigAltStack {
            ss_sp: 0x0000_007f_0030_0000,
            ss_flags: 0,
            _pad: 0,
            ss_size: MIN_ALTSTACK_SIZE - 1,
        };
        unsafe {
            write_sigframe_at(buf.0.as_mut_ptr(), &frame, 10, 0, tiny);
            let restored = read_sigframe_at(buf.0.as_ptr().cast::<RtSigFrame>()).unwrap();
            restore_altstack(&mut rt, restored.uc_stack, restored.sp as usize);
        }
        assert_eq!(rt.sig_altstack, replacement);

        // Invalid flags in uc_stack are ignored safely.
        let bad_flags = SigAltStack {
            ss_sp: 0x0000_007f_0030_0000,
            ss_flags: 0x40,
            _pad: 0,
            ss_size: 16384,
        };
        unsafe {
            write_sigframe_at(buf.0.as_mut_ptr(), &frame, 10, 0, bad_flags);
            let restored = read_sigframe_at(buf.0.as_ptr().cast::<RtSigFrame>()).unwrap();
            restore_altstack(&mut rt, restored.uc_stack, restored.sp as usize);
        }
        assert_eq!(rt.sig_altstack, replacement);

        // Valid change is ignored if restored_sp is still inside the active altstack.
        let mut on_stack_frame = frame;
        on_stack_frame.sp_el0 = (replacement.ss_sp + 128) as u64;
        unsafe {
            write_sigframe_at(buf.0.as_mut_ptr(), &on_stack_frame, 10, 0, original);
            let restored = read_sigframe_at(buf.0.as_ptr().cast::<RtSigFrame>()).unwrap();
            restore_altstack(&mut rt, restored.uc_stack, restored.sp as usize);
        }
        assert_eq!(rt.sig_altstack, replacement);

        // SS_DISABLE in uc_stack disables the altstack cleanly.
        let disable = SigAltStack {
            ss_sp: 0x1234,
            ss_flags: crate::signal::SS_DISABLE,
            _pad: 0,
            ss_size: 64,
        };
        unsafe {
            write_sigframe_at(buf.0.as_mut_ptr(), &frame, 10, 0, disable);
            let restored = read_sigframe_at(buf.0.as_ptr().cast::<RtSigFrame>()).unwrap();
            restore_altstack(&mut rt, restored.uc_stack, restored.sp as usize);
        }
        assert_eq!(
            rt.sig_altstack,
            SigAltStack {
                ss_sp: 0,
                ss_flags: crate::signal::SS_DISABLE,
                _pad: 0,
                ss_size: 0,
            }
        );
    }
}
