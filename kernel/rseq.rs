//! Restartable sequences (`rseq(2)`, Linux `kernel/rseq.c`).

use super::KernelSyscallRuntime;
use rusnux_arch::exceptions::TrapFrame;
use rusnux_linux::uaccess;
use rusnux_linux_compat::errno::Errno;

/// Required byte size of `struct rseq`.
pub const RSEQ_LEN: u32 = 32;
/// Required byte alignment of `struct rseq`.
pub const RSEQ_ALIGN: usize = 32;
/// Unregister the calling thread's `struct rseq` descriptor.
pub const RSEQ_FLAG_UNREGISTER: i32 = 1;
/// Initial/unregistered `cpu_id` value written by the kernel.
pub const RSEQ_CPU_ID_UNINITIALIZED: i32 = -1;
/// Registration-failed sentinel `cpu_id` value.
pub const RSEQ_CPU_ID_REGISTRATION_FAILED: i32 = -2;
/// Mask of `rseq_cs` flags inhibiting abort on preempt/signal/migrate.
pub const RSEQ_CS_NO_RESTART_MASK: u32 = (1 << 0) | (1 << 1) | (1 << 2);

const RSEQ_CPU_ID_OFFSET: usize = 4;
const RSEQ_CS_OFFSET: usize = 8;

/// ABI-exact `struct rseq_cs` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RseqCs {
    version: u32,
    flags: u32,
    start_ip: u64,
    post_commit_offset: u64,
    abort_ip: u64,
}

const _: () = assert!(core::mem::size_of::<RseqCs>() == 32);

/// Registers or unregisters the calling thread's restartable sequence descriptor.
pub(crate) fn sys_rseq(
    rt: &mut KernelSyscallRuntime,
    rseq: usize,
    rseq_len: u32,
    flags: i32,
    sig: u32,
) -> Result<usize, Errno> {
    if rseq_len != RSEQ_LEN
        || rseq == 0
        || !rseq.is_multiple_of(RSEQ_ALIGN)
        || (flags & !RSEQ_FLAG_UNREGISTER) != 0
    {
        return Err(Errno::EINVAL);
    }

    if flags == RSEQ_FLAG_UNREGISTER {
        if rt.rseq_addr != rseq {
            return Err(Errno::EINVAL);
        }
        if rt.rseq_sig != sig {
            return Err(Errno::EPERM);
        }
        uaccess::write_user_val(rseq, 0u32)?;
        uaccess::write_user_val(rseq + RSEQ_CPU_ID_OFFSET, RSEQ_CPU_ID_UNINITIALIZED)?;
        rt.rseq_addr = 0;
        rt.rseq_sig = 0;
        return Ok(0);
    }

    if rt.rseq_addr != 0 {
        return Err(Errno::EBUSY);
    }
    uaccess::validate_user_range(rseq, RSEQ_LEN as usize, true)?;
    // Single boot CPU 0.
    uaccess::write_user_val(rseq, 0u32)?;
    uaccess::write_user_val(rseq + RSEQ_CPU_ID_OFFSET, 0i32)?;
    rt.rseq_addr = rseq;
    rt.rseq_sig = sig;
    Ok(0)
}

/// Checks and applies restartable sequence fixup on preemption.
///
/// Returns `true` on success (or when no fixup is needed), or `false` if the
/// task's `rseq` state is malformed and the caller must force `SIGSEGV`.
pub(crate) fn rseq_preempt(rt: &mut KernelSyscallRuntime, frame: &mut TrapFrame) -> bool {
    let rseq_addr = rt.rseq_addr;
    if rseq_addr == 0 {
        return true;
    }
    let cs_ptr_addr = rseq_addr + RSEQ_CS_OFFSET;
    let Ok(rseq_cs) = uaccess::read_user_val::<u64>(cs_ptr_addr) else {
        return false;
    };
    if rseq_cs == 0 {
        return true;
    }
    let Ok(cs) = uaccess::read_user_val::<RseqCs>(rseq_cs as usize) else {
        return false;
    };
    if cs.version != 0 {
        return false;
    }

    let ip = frame.instruction_pointer();
    let end_ip = cs.start_ip.saturating_add(cs.post_commit_offset);
    if ip >= cs.start_ip && ip < end_ip {
        let Some(sig_addr) = (cs.abort_ip as usize).checked_sub(4) else {
            return false;
        };
        let Ok(sig) = uaccess::read_user_val::<u32>(sig_addr) else {
            return false;
        };
        if sig != rt.rseq_sig {
            return false;
        }
        if uaccess::write_user_val(cs_ptr_addr, 0u64).is_err() {
            return false;
        }
        frame.set_instruction_pointer(cs.abort_ip);
        return true;
    }

    uaccess::write_user_val(cs_ptr_addr, 0u64).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C, align(32))]
    struct AlignedRseq {
        cpu_id_start: u32,
        cpu_id: i32,
        rseq_cs: u64,
        flags: u32,
        pad: [u32; 3],
    }

    impl AlignedRseq {
        fn zeroed() -> Self {
            Self {
                cpu_id_start: 9,
                cpu_id: 9,
                rseq_cs: 0,
                flags: 0,
                pad: [0; 3],
            }
        }
    }

    #[repr(C, align(8))]
    struct AbortStub {
        sig: u32,
        insn: u32,
    }

    const SIG: u32 = 0x5305_3053;

    #[test]
    fn rseq_register_ebusy_and_unregister_validation() {
        let mut rt = KernelSyscallRuntime::new();
        let mut desc = AlignedRseq::zeroed();
        let addr = core::ptr::addr_of_mut!(desc) as usize;

        // Invalid length, null address, misalignment, and flags.
        assert_eq!(sys_rseq(&mut rt, addr, 16, 0, SIG), Err(Errno::EINVAL));
        assert_eq!(sys_rseq(&mut rt, 0, RSEQ_LEN, 0, SIG), Err(Errno::EINVAL));
        assert_eq!(
            sys_rseq(&mut rt, addr + 4, RSEQ_LEN, 0, SIG),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sys_rseq(&mut rt, addr, RSEQ_LEN, 2, SIG),
            Err(Errno::EINVAL)
        );

        // Register succeeds and initializes cpu_id_start/cpu_id to 0.
        assert_eq!(sys_rseq(&mut rt, addr, RSEQ_LEN, 0, SIG), Ok(0));
        assert_eq!(desc.cpu_id_start, 0);
        assert_eq!(desc.cpu_id, 0);
        assert_eq!(rt.rseq_addr, addr);
        assert_eq!(rt.rseq_sig, SIG);

        // Double register returns EBUSY.
        assert_eq!(sys_rseq(&mut rt, addr, RSEQ_LEN, 0, SIG), Err(Errno::EBUSY));

        // Unregister rejects mismatched address or signature.
        let mut other = AlignedRseq::zeroed();
        let other_addr = core::ptr::addr_of_mut!(other) as usize;
        assert_eq!(
            sys_rseq(&mut rt, other_addr, RSEQ_LEN, RSEQ_FLAG_UNREGISTER, SIG),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sys_rseq(&mut rt, addr, RSEQ_LEN, RSEQ_FLAG_UNREGISTER, SIG ^ 1),
            Err(Errno::EPERM)
        );

        // Matching unregister clears state and sets cpu_id = -1.
        assert_eq!(
            sys_rseq(&mut rt, addr, RSEQ_LEN, RSEQ_FLAG_UNREGISTER, SIG),
            Ok(0)
        );
        assert_eq!(desc.cpu_id, RSEQ_CPU_ID_UNINITIALIZED);
        assert_eq!(rt.rseq_addr, 0);
        assert_eq!(rt.rseq_sig, 0);
    }

    #[test]
    fn rseq_preempt_aborts_critical_section_and_clears_stale_cs() {
        let mut rt = KernelSyscallRuntime::new();
        let mut desc = AlignedRseq::zeroed();
        let addr = core::ptr::addr_of_mut!(desc) as usize;
        assert_eq!(sys_rseq(&mut rt, addr, RSEQ_LEN, 0, SIG), Ok(0));

        let stub = AbortStub { sig: SIG, insn: 0 };
        let abort_ip = core::ptr::addr_of!(stub.insn) as u64;
        let mut cs = RseqCs {
            version: 0,
            flags: 0,
            start_ip: 0x40_1000,
            post_commit_offset: 8,
            abort_ip,
        };
        desc.rseq_cs = core::ptr::addr_of!(cs) as u64;

        // Inside critical section: redirects IP to abort_ip and clears rseq_cs.
        let mut frame = TrapFrame::empty_user();
        frame.set_instruction_pointer(0x40_1004);
        assert!(rseq_preempt(&mut rt, &mut frame));
        assert_eq!(frame.instruction_pointer(), abort_ip);
        assert_eq!(desc.rseq_cs, 0);

        // Outside critical section: clears stale rseq_cs and keeps IP.
        desc.rseq_cs = core::ptr::addr_of!(cs) as u64;
        frame.set_instruction_pointer(0x40_1008);
        assert!(rseq_preempt(&mut rt, &mut frame));
        assert_eq!(frame.instruction_pointer(), 0x40_1008);
        assert_eq!(desc.rseq_cs, 0);

        // Signature mismatch forces failure (SIGSEGV).
        let bad_stub = AbortStub {
            sig: SIG ^ 0xff,
            insn: 0,
        };
        cs.abort_ip = core::ptr::addr_of!(bad_stub.insn) as u64;
        desc.rseq_cs = core::ptr::addr_of!(cs) as u64;
        frame.set_instruction_pointer(0x40_1000);
        assert!(!rseq_preempt(&mut rt, &mut frame));
        assert_eq!(desc.rseq_cs, core::ptr::addr_of!(cs) as u64);

        // Non-zero version forces failure (SIGSEGV).
        cs.version = 1;
        cs.abort_ip = abort_ip;
        desc.rseq_cs = core::ptr::addr_of!(cs) as u64;
        assert!(!rseq_preempt(&mut rt, &mut frame));
        assert_eq!(desc.rseq_cs, core::ptr::addr_of!(cs) as u64);
    }
}
