//! Minimal `no_std` synchronization primitives for AArch64 kernels.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use crate::sysregs;

/// Simple atomic spinlock (do NOT hold across interrupts on the same CPU
/// if an IRQ handler can also lock it; use [`IrqSafeSpinLock`] instead).
pub struct SpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

// SAFETY: `SpinLock` provides mutually exclusive `&mut T` access via acquire/release
// atomics, so sharing `&SpinLock<T>` across CPUs/threads is sound whenever `T: Send`.
unsafe impl<T: Send> Sync for SpinLock<T> {}
// SAFETY: Moving a `SpinLock<T>` transfers ownership of `T`, which is safe when `T: Send`.
unsafe impl<T: Send> Send for SpinLock<T> {}

impl<T> SpinLock<T> {
    /// Creates a new unlocked spinlock wrapping `value`.
    pub const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(value),
        }
    }

    /// Acquires the lock by spinning until available, returning an RAII guard.
    #[inline]
    pub fn lock(&self) -> SpinLockGuard<'_, T> {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
        SpinLockGuard { lock: self }
    }

    /// Attempts to acquire the lock without spinning, returning `None` if contended.
    #[inline]
    pub fn try_lock(&self) -> Option<SpinLockGuard<'_, T>> {
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(SpinLockGuard { lock: self })
        } else {
            None
        }
    }

    /// Returns `true` if the lock is currently held.
    #[inline]
    pub fn is_locked(&self) -> bool {
        self.locked.load(Ordering::Relaxed)
    }

    /// Returns a mutable reference to the protected value without locking.
    #[inline]
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }

    /// Consumes the spinlock and returns the inner value.
    #[inline]
    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }

    /// Unconditionally releases the lock.
    ///
    /// # Safety
    /// Caller must ensure exclusive access (e.g. during panic/crash dump) and
    /// that no active [`SpinLockGuard`] still aliases the protected data.
    #[inline]
    pub unsafe fn force_unlock(&self) {
        self.locked.store(false, Ordering::Release);
    }
}

/// RAII guard providing exclusive access to a [`SpinLock`]-protected value.
pub struct SpinLockGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> Deref for SpinLockGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        // SAFETY: Holding `SpinLockGuard` guarantees exclusive access to `data`.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for SpinLockGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: Holding `SpinLockGuard` guarantees exclusive access to `data`.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinLockGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

/// Spinlock that masks local IRQs while held and restores `DAIF` on drop.
pub struct IrqSafeSpinLock<T> {
    inner: SpinLock<T>,
}

// SAFETY: `IrqSafeSpinLock` delegates synchronization to `SpinLock<T>`, which
// enforces mutually exclusive access when `T: Send`.
unsafe impl<T: Send> Sync for IrqSafeSpinLock<T> {}
// SAFETY: Moving an `IrqSafeSpinLock<T>` transfers ownership of `T: Send`.
unsafe impl<T: Send> Send for IrqSafeSpinLock<T> {}

impl<T> IrqSafeSpinLock<T> {
    /// Creates a new unlocked IRQ-safe spinlock wrapping `value`.
    pub const fn new(value: T) -> Self {
        Self {
            inner: SpinLock::new(value),
        }
    }

    /// Masks local IRQs and spins until the lock is acquired.
    #[inline]
    pub fn lock(&self) -> IrqSafeSpinLockGuard<'_, T> {
        let prev_daif = sysregs::disable_irq();
        let guard = self.inner.lock();
        IrqSafeSpinLockGuard {
            guard: core::mem::ManuallyDrop::new(guard),
            prev_daif,
        }
    }

    /// Masks local IRQs and attempts to acquire the lock without spinning.
    /// Restores the prior `DAIF` mask immediately if acquisition fails.
    #[inline]
    pub fn try_lock(&self) -> Option<IrqSafeSpinLockGuard<'_, T>> {
        let prev_daif = sysregs::disable_irq();
        match self.inner.try_lock() {
            Some(guard) => Some(IrqSafeSpinLockGuard {
                guard: core::mem::ManuallyDrop::new(guard),
                prev_daif,
            }),
            None => {
                sysregs::restore_daif(prev_daif);
                None
            }
        }
    }

    /// Returns a mutable reference to the protected value without locking.
    #[inline]
    pub fn get_mut(&mut self) -> &mut T {
        self.inner.get_mut()
    }
}

/// RAII guard for [`IrqSafeSpinLock`] that releases the lock before restoring `DAIF`.
pub struct IrqSafeSpinLockGuard<'a, T> {
    guard: core::mem::ManuallyDrop<SpinLockGuard<'a, T>>,
    prev_daif: u64,
}

impl<T> Deref for IrqSafeSpinLockGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<T> DerefMut for IrqSafeSpinLockGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl<T> Drop for IrqSafeSpinLockGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        let prev = self.prev_daif;
        // SAFETY: `Drop::drop` runs once and `self.guard` is never accessed again.
        // Releasing the spinlock before restoring `DAIF` prevents re-entrant IRQ deadlock.
        unsafe { core::mem::ManuallyDrop::drop(&mut self.guard) };
        sysregs::restore_daif(prev);
    }
}

const ONCE_UNINIT: u8 = 0;
const ONCE_INITING: u8 = 1;
const ONCE_DONE: u8 = 2;

struct OnceInitGuard<'a> {
    state: &'a AtomicU8,
    done: bool,
}

impl Drop for OnceInitGuard<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.state.store(ONCE_UNINIT, Ordering::Release);
        }
    }
}

/// One-time initialization cell (`no_std`).
///
/// Drops the initialized `T` when the `Once<T>` itself is dropped. If the
/// closure passed to [`Self::call_once`] panics while unwinding, the cell
/// resets to the uninitialized state so a subsequent caller may retry.
pub struct Once<T> {
    state: AtomicU8,
    value: UnsafeCell<MaybeUninit<T>>,
}

// SAFETY: `Once<T>` publishes `value` via Release/Acquire ordering on `state`,
// allowing only one initializer and immutable `&T` sharing thereafter.
unsafe impl<T: Send + Sync> Sync for Once<T> {}
// SAFETY: Moving a `Once<T>` transfers ownership of its (possibly initialized) `T: Send`.
unsafe impl<T: Send> Send for Once<T> {}

impl<T> Drop for Once<T> {
    fn drop(&mut self) {
        if *self.state.get_mut() == ONCE_DONE {
            // SAFETY: `state == ONCE_DONE` guarantees `value` was initialized, and
            // `&mut self` guarantees exclusive access during `Drop::drop`.
            unsafe { self.value.get_mut().assume_init_drop() };
        }
    }
}

impl<T> Once<T> {
    /// Creates an uninitialized [`Once`] cell.
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(ONCE_UNINIT),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// Returns `true` once a value has been published to the cell.
    #[inline]
    pub fn is_initialized(&self) -> bool {
        self.state.load(Ordering::Acquire) == ONCE_DONE
    }

    /// Returns a shared reference to the initialized value, or `None` if not yet set.
    #[inline]
    pub fn get(&self) -> Option<&T> {
        if self.is_initialized() {
            // SAFETY: `is_initialized` performed an Acquire load observing `ONCE_DONE`,
            // which happens-after initialization of `value`.
            Some(unsafe { (*self.value.get()).assume_init_ref() })
        } else {
            None
        }
    }

    /// Initializes the cell once using `f` and returns a shared reference.
    pub fn call_once<F: FnOnce() -> T>(&self, f: F) -> &T {
        loop {
            match self.state.load(Ordering::Acquire) {
                // SAFETY: Acquire load observed `ONCE_DONE`, synchronizing with the
                // Release store after `value` was written.
                ONCE_DONE => return unsafe { (*self.value.get()).assume_init_ref() },
                ONCE_INITING => core::hint::spin_loop(),
                _ => {
                    if self
                        .state
                        .compare_exchange(
                            ONCE_UNINIT,
                            ONCE_INITING,
                            Ordering::Acquire,
                            Ordering::Relaxed,
                        )
                        .is_ok()
                    {
                        let mut guard = OnceInitGuard {
                            state: &self.state,
                            done: false,
                        };
                        let v = f();
                        // SAFETY: Transition to `ONCE_INITING` grants exclusive write access.
                        unsafe { (*self.value.get()).write(v) };
                        self.state.store(ONCE_DONE, Ordering::Release);
                        guard.done = true;
                        // SAFETY: We just initialized `value` and published `ONCE_DONE`;
                        // no further mutable access will ever occur.
                        return unsafe { (*self.value.get()).assume_init_ref() };
                    }
                }
            }
        }
    }

    /// Attempts to initialize the cell if uninitialized.
    /// Returns `true` if `value` was stored, `false` if already initialized.
    pub fn set(&self, value: T) -> bool {
        if self
            .state
            .compare_exchange(
                ONCE_UNINIT,
                ONCE_INITING,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_err()
        {
            return false;
        }
        // SAFETY: Transition to `ONCE_INITING` grants exclusive write access.
        unsafe { (*self.value.get()).write(value) };
        self.state.store(ONCE_DONE, Ordering::Release);
        true
    }
}

impl<T> Default for Once<T> {
    fn default() -> Self {
        Self::new()
    }
}
