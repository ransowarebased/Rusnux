//! One-time initialization with release/acquire publication.
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU8, Ordering};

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
