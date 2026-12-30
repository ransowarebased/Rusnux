//! Signal actions, masks and delivery for `BOOTX64` (Linux
//! `arch/x86/kernel/signal.c`). `signal_64` builds and reads the user frame.
//! `sigaltstack` is not implemented, so `SA_ONSTACK` has no effect.

use super::*;
use rusnux_arch::signal::{rt_sigreturn, setup_rt_frame, KSignal};
use rusnux_uapi::types::{KernelSigAction, SigAltStack};

pub(super) const SIGINT: usize = 2;
const SIGKILL: usize = 9;
pub(super) const SIGSEGV: usize = 11;
pub(super) const SIGPIPE: usize = 13;
pub(super) const SIGCHLD: usize = 17;
const SIGCONT: usize = 18;
const SIGSTOP: usize = 19;
const SIGURG: usize = 23;
const SIGWINCH: usize = 28;
const SIG_BLOCK: usize = 0;
const SIG_UNBLOCK: usize = 1;
const SIG_SETMASK: usize = 2;
const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;
const SA_NODEFER: usize = 0x4000_0000;
const SA_RESETHAND: usize = 0x8000_0000;
const SS_DISABLE: i32 = 2;
const UNMASKABLE: usize = bit(SIGKILL) | bit(SIGSTOP);
/// Size of the user `struct sigaction`.
const ACTION: usize = size_of::<KernelSigAction>();

#[derive(Clone, Copy)]
pub(crate) struct Signals {
    suspended: Option<usize>,
    actions: [KernelSigAction; 64],
    mask: usize,
    pending: usize,
}

const fn bit(n: usize) -> usize {
    1 << (n - 1)
}

impl Signals {
    pub(crate) fn new() -> Self {
        Self {
            suspended: None,
            actions: [KernelSigAction::default(); 64],
            mask: 0,
            pending: 0,
        }
    }

    pub(crate) fn fork(&mut self) {
        self.pending = 0
    }

    pub(crate) fn exec(&mut self) {
        for a in &mut self.actions {
            if a.sa_handler != SIG_IGN {
                *a = KernelSigAction::default()
            }
        }
    }

    pub(crate) fn action(
        &mut self,
        vm: &mut Space,
        n: usize,
        p: usize,
        old: usize,
        len: usize,
    ) -> Result<usize, isize> {
        if len != 8 || !(1..=64).contains(&n) || (p != 0 && matches!(n, SIGKILL | SIGSTOP)) {
            return Err(Errno::EINVAL.as_isize());
        }
        let a = &mut self.actions[n - 1];
        let data = if p != 0 {
            Some(vm.get::<ACTION>(p)?)
        } else {
            None
        };
        if old != 0 {
            let out = vm.user(old, ACTION, true).ok_or(Errno::EFAULT.as_isize())?;
            let words = [a.sa_handler, a.sa_flags, a.sa_restorer, a.sa_mask as usize];
            for (v, slot) in words.iter().zip(out.chunks_exact_mut(8)) {
                slot.copy_from_slice(&v.to_le_bytes())
            }
        }
        if let Some(data) = data {
            let word = |i: usize| usize::from_le_bytes(data[i..i + 8].try_into().unwrap());
            *a = KernelSigAction {
                sa_handler: word(0),
                sa_flags: word(8),
                sa_restorer: word(16),
                sa_mask: (word(24) & !UNMASKABLE) as u64,
            };
            if a.sa_handler == SIG_IGN {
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
                SIG_BLOCK => mask | bits,
                SIG_UNBLOCK => mask & !bits,
                SIG_SETMASK => bits,
                _ => return Err(Errno::EINVAL.as_isize()),
            };
        }
        if old != 0 {
            vm.put(old, &self.mask.to_le_bytes())?;
        }
        self.mask = mask & !UNMASKABLE;
        Ok(0)
    }

    pub(crate) fn suspend(&mut self, vm: &mut Space, p: usize, len: usize) -> Result<usize, isize> {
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
        if n != 0 && self.actions[n - 1].sa_handler != SIG_IGN {
            self.pending |= bit(n)
        }
    }

    /// `rt_sigreturn`. Returns `false` if the frame is not usable.
    pub(crate) fn restore(&mut self, c: &mut Context) -> bool {
        let mut frame = c.trap_frame();
        let Ok(saved) = rt_sigreturn(&mut frame) else {
            return false;
        };
        c.set_trap_frame(&frame);
        self.mask = saved.mask as usize & !UNMASKABLE;
        true
    }

    /// Delivers one pending signal to the task, whose address space is active.
    /// Returns the signal that terminates it, if any.
    pub(crate) fn deliver(&mut self, c: &mut Context, blocked: &mut bool) -> Option<usize> {
        let ready = self.pending & !self.mask;
        if ready == 0 {
            return None;
        }
        if ready & bit(SIGKILL) != 0 {
            return Some(SIGKILL);
        }
        let n = ready.trailing_zeros() as usize + 1;
        self.pending &= !bit(n);
        let a = self.actions[n - 1];
        if a.sa_handler == SIG_IGN
            || (a.sa_handler == SIG_DFL && matches!(n, SIGCHLD | SIGCONT | SIGURG | SIGWINCH))
        {
            return None;
        }
        if a.sa_handler == SIG_DFL {
            return Some(n);
        }
        if *blocked {
            c.regs[0] = Errno::EINTR.as_isize() as usize;
            *blocked = false;
        }
        // A fault in user mode stops the whole image, so a handler or restorer
        // outside the user window ends the task here instead.
        if !(BASE..END).contains(&a.sa_handler) || !(BASE..END).contains(&a.sa_restorer) {
            return Some(SIGSEGV);
        }
        let mut frame = c.trap_frame();
        let ksig = KSignal {
            sig: n as u32,
            handler: a.sa_handler,
            restorer: a.sa_restorer,
            flags: a.sa_flags,
            sp: frame.rsp,
            stack_floor: 0,
            uc_stack: SigAltStack {
                ss_flags: SS_DISABLE,
                ..SigAltStack::default()
            },
            vdso: None,
        };
        let old = self.suspended.take().unwrap_or(self.mask);
        if setup_rt_frame(&ksig, old as u64, &mut frame).is_err() {
            return Some(SIGSEGV);
        }
        c.set_trap_frame(&frame);
        self.mask |= a.sa_mask as usize;
        if a.sa_flags & SA_NODEFER == 0 {
            self.mask |= bit(n)
        }
        if a.sa_flags & SA_RESETHAND != 0 {
            self.actions[n - 1] = KernelSigAction::default()
        }
        None
    }
}
