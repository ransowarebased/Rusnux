//! Minimal signal support for the standalone x86-64 UEFI image (`rusnux-boot-x86`).
//!
//! The interrupted context stays in the kernel and the user stack only carries
//! the restorer and handler arguments.
//!
//! Note: `Signals` has no `sig_altstack` state, and `arch/x86/kernel/mod.rs`
//! does not dispatch x86-64 `sigaltstack` (syscall 131), so `SA_ONSTACK` is not
//! applicable here.

use super::*;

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
