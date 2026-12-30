//! Lazily built, IRQ-safe kernel globals.
//!
//! Each subsystem keeps its state in one of these statics. The value is built
//! on first use, and a boot self-test can park it and start from a fresh one.

use core::ops::{Deref, DerefMut};
use rusnux_arch_aarch64::sync::IrqSafeSpinLockGuard;
use rusnux_arch_aarch64::IrqSafeSpinLock;

pub(crate) struct Global<T> {
    slot: IrqSafeSpinLock<Option<T>>,
    init: fn() -> T,
}

impl<T> Global<T> {
    pub(crate) const fn new(init: fn() -> T) -> Self {
        Self {
            slot: IrqSafeSpinLock::new(None),
            init,
        }
    }

    /// Locks the value. The lock is not recursive: a second `lock` of the same
    /// global while a guard is alive never returns. Note that a guard created
    /// in an `if let` or `match` scrutinee lives until the end of the block.
    pub(crate) fn lock(&self) -> GlobalGuard<'_, T> {
        let mut slot = self.slot.lock();
        slot.get_or_insert_with(self.init);
        GlobalGuard(slot)
    }

    /// Sets the live value aside until the returned guard is dropped; in the
    /// meantime the global starts over from a fresh value.
    pub(crate) fn park(&'static self) -> Parked<T> {
        let saved = self.slot.lock().take();
        Parked {
            global: self,
            saved,
        }
    }
}

pub(crate) struct Parked<T: 'static> {
    global: &'static Global<T>,
    saved: Option<T>,
}

impl<T> Drop for Parked<T> {
    fn drop(&mut self) {
        // The replaced value is dropped with `self`, after the lock is gone.
        core::mem::swap(&mut *self.global.slot.lock(), &mut self.saved);
    }
}

pub(crate) struct GlobalGuard<'a, T>(IrqSafeSpinLockGuard<'a, Option<T>>);

impl<T> Deref for GlobalGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.0.as_ref().expect("global built by lock()")
    }
}

impl<T> DerefMut for GlobalGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.0.as_mut().expect("global built by lock()")
    }
}
