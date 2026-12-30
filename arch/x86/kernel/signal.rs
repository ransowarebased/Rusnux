//! x86-64 signal frames and `rt_sigreturn` (Linux `arch/x86/kernel/signal.c`).
//!
//! Two crates compile this file, so it has two halves:
//! - `rusnux-kernel-core` gets [`core_abi`]: the Linux x86-64 `rt_sigframe`;
//! - the standalone UEFI image `rusnux-boot-x86` gets [`boot`], which has its
//!   own task types. `init/x86_64/build.rs` sets `cfg(rusnux_boot_x86)` for it.

#[cfg(rusnux_boot_x86)]
pub(crate) use boot::Signals;
#[cfg(not(rusnux_boot_x86))]
pub(crate) use core_abi::{rt_sigreturn, setup_rt_frame};

// ---------------------------------------------------------------------------
// `rusnux-kernel-core`
// ---------------------------------------------------------------------------

/// Linux x86-64 `rt_sigframe` delivery for the core kernel.
#[cfg(not(rusnux_boot_x86))]
mod core_abi {
    use crate::runtime::KernelSyscallRuntime;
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

    /// Pushes an `rt_sigframe` on the user stack and redirects `frame` to
    /// `handler`. Returns `false` if the frame cannot be delivered.
    pub(crate) fn setup_rt_frame(
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        sig: u32,
        handler: usize,
        restorer: usize,
        mask: u64,
    ) -> bool {
        // x86-64 has no kernel trampoline to fall back to: `SA_RESTORER` is mandatory.
        if restorer == 0 || restorer >= USER_VA_LIMIT || handler >= USER_VA_LIMIT {
            return false;
        }
        let Some((sp, fpstate)) = signal_stack(frame.rsp, size_of::<RtSigFrame>()) else {
            return false;
        };
        let len = (fpstate - sp) as usize + size_of::<FxState>();
        if user_range_ok(sp as usize, len, true).is_err() {
            return false;
        }
        let current_mask = rt.sig_mask();
        // After `rt_sigsuspend`, `rt_sigreturn` restores the caller's mask.
        let prev_mask = rt.take_suspend_mask().unwrap_or(current_mask);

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
                uc_stack: rt.sig_altstack,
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
        let uc =
            unsafe { ptr::read_unaligned((sp + offset_of!(RtSigFrame, uc)) as *const UContext) };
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
        Ok(frame.return_val())
    }
}

// ---------------------------------------------------------------------------
// `rusnux-boot-x86` (standalone UEFI image)
// ---------------------------------------------------------------------------

/// Minimal signal support of the standalone UEFI image: the interrupted context
/// stays in the kernel and the user stack only carries the restorer and arguments.
#[cfg(rusnux_boot_x86)]
mod boot {
    use super::super::*;
    #[derive(Clone, Copy, Default)]
    pub(crate) struct Action {
        handler: usize,
        flags: usize,
        restorer: usize,
        mask: usize,
    }
    #[derive(Clone, Copy)]
    pub(crate) struct Signals {
        suspended: Option<usize>,
        actions: [Action; 64],
        mask: usize,
        pending: usize,
        saved: Option<(Context, usize)>,
    }
    fn bit(n: usize) -> usize {
        1 << (n - 1)
    }
    const UNMASKABLE: usize = (1 << 8) | (1 << 18);
    impl Signals {
        pub(crate) fn new() -> Self {
            Self {
                suspended: None,
                actions: [Action::default(); 64],
                mask: 0,
                pending: 0,
                saved: None,
            }
        }
        pub(crate) fn fork(&mut self) {
            self.pending = 0
        }
        pub(crate) fn exec(&mut self) {
            for a in &mut self.actions {
                if a.handler != 1 {
                    *a = Action::default()
                }
            }
            self.saved = None;
        }
        pub(crate) fn action(
            &mut self,
            vm: &mut Space,
            n: usize,
            p: usize,
            old: usize,
            len: usize,
        ) -> Result<usize, isize> {
            if len != 8 || !(1..=64).contains(&n) || (p != 0 && matches!(n, 9 | 19)) {
                return Err(Errno::EINVAL.as_isize());
            }
            let a = &mut self.actions[n - 1];
            let data = if p != 0 { Some(vm.get::<32>(p)?) } else { None };
            if old != 0 {
                let out = vm.user(old, 32, true).ok_or(Errno::EFAULT.as_isize())?;
                for (v, slot) in [a.handler, a.flags, a.restorer, a.mask]
                    .iter()
                    .zip(out.chunks_exact_mut(8))
                {
                    slot.copy_from_slice(&v.to_le_bytes())
                }
            }
            if let Some(data) = data {
                let word = |i: usize| usize::from_le_bytes(data[i..i + 8].try_into().unwrap());
                *a = Action {
                    handler: word(0),
                    flags: word(8),
                    restorer: word(16),
                    mask: word(24) & !UNMASKABLE,
                };
                if a.handler == 1 {
                    self.pending &= !bit(n)
                }
            }
            Ok(0)
        }
        pub(crate) fn mask(
            &mut self,
            vm: &mut Space,
            how: usize,
            p: usize,
            old: usize,
            len: usize,
        ) -> Result<usize, isize> {
            if len != 8 {
                return Err(Errno::EINVAL.as_isize());
            }
            let mut mask = self.mask;
            if p != 0 {
                let bits = usize::from_le_bytes(vm.get(p)?);
                mask = match how {
                    0 => mask | bits,
                    1 => mask & !bits,
                    2 => bits,
                    _ => return Err(Errno::EINVAL.as_isize()),
                };
            }
            if old != 0 {
                vm.put(old, &self.mask.to_le_bytes())?;
            }
            self.mask = mask & !UNMASKABLE;
            Ok(0)
        }
        pub(crate) fn suspend(
            &mut self,
            vm: &mut Space,
            p: usize,
            len: usize,
        ) -> Result<usize, isize> {
            if len != 8 {
                return Err(Errno::EINVAL.as_isize());
            }
            if self.suspended.is_none() {
                let temp = usize::from_le_bytes(vm.get(p)?);
                self.suspended = Some(self.mask);
                self.mask = temp & !UNMASKABLE;
            }
            Err(BLOCK)
        }
        pub(crate) fn send(&mut self, n: usize) {
            if n != 0 && self.actions[n - 1].handler != 1 {
                self.pending |= bit(n)
            }
        }
        pub(crate) fn restore(&mut self, c: &mut Context) -> bool {
            if let Some((ctx, mask)) = self.saved.take() {
                *c = ctx;
                self.mask = mask;
                true
            } else {
                false
            }
        }
        pub(crate) fn deliver(
            &mut self,
            vm: &mut Space,
            c: &mut Context,
            blocked: &mut bool,
        ) -> Option<usize> {
            let ready = self.pending & !self.mask;
            if ready == 0 {
                return None;
            }
            if ready & bit(9) != 0 {
                return Some(9);
            }
            if self.saved.is_some() {
                return None;
            }
            let n = ready.trailing_zeros() as usize + 1;
            self.pending &= !bit(n);
            let a = self.actions[n - 1];
            if a.handler == 1 || (a.handler == 0 && matches!(n, 17 | 18 | 23 | 28)) {
                return None;
            }
            if a.handler == 0 {
                return Some(n);
            }
            if *blocked {
                c.regs[0] = Errno::EINTR.as_isize() as usize;
                *blocked = false;
            }
            let sp = (c.regs[16].saturating_sub(512) & !15).saturating_sub(8);
            let Some(frame) = vm.user(sp, 384, true) else {
                return Some(11);
            };
            if !(BASE..END).contains(&a.handler) || !(BASE..END).contains(&a.restorer) {
                return Some(11);
            }
            frame.fill(0);
            frame[..8].copy_from_slice(&a.restorer.to_le_bytes());
            frame[8..12].copy_from_slice(&(n as u32).to_le_bytes());
            self.saved = Some((*c, self.suspended.take().unwrap_or(self.mask)));
            self.mask |= a.mask;
            if a.flags & 0x40000000 == 0 {
                self.mask |= bit(n)
            }
            if a.flags & 0x80000000 != 0 {
                self.actions[n - 1] = Action::default()
            }
            c.regs[1] = n;
            c.regs[2] = sp + 8;
            c.regs[3] = sp + 136;
            c.regs[13] = a.handler;
            c.regs[16] = sp;
            None
        }
    }
}
