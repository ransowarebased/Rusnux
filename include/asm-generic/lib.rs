#![no_std]
//! Generic, dependency-free architecture fallbacks and shared locking core.
//!
//! Provides portable Rust fallbacks for host unit tests and non-ARM/non-x86
//! targets, plus the generic [`spinlock`] primitives parameterized by
//! [`spinlock::IrqOps`] so every architecture shares a single lock implementation.

/// Memory barriers and CPU wait/relax hints.
pub mod barrier {
    use core::sync::atomic::{compiler_fence, fence, Ordering};

    /// Full-system data synchronization barrier fallback.
    #[inline(always)]
    pub fn dsb_sy() {
        fence(Ordering::SeqCst);
    }

    /// Inner-shareable data synchronization barrier fallback.
    #[inline(always)]
    pub fn dsb_ish() {
        fence(Ordering::SeqCst);
    }

    /// Inner-shareable store data synchronization barrier fallback.
    #[inline(always)]
    pub fn dsb_ishst() {
        fence(Ordering::Release);
    }

    /// Full-system data memory barrier fallback.
    #[inline(always)]
    pub fn dmb_sy() {
        fence(Ordering::SeqCst);
    }

    /// Inner-shareable data memory barrier fallback.
    #[inline(always)]
    pub fn dmb_ish() {
        fence(Ordering::SeqCst);
    }

    /// Instruction synchronization barrier fallback.
    #[inline(always)]
    pub fn isb() {
        compiler_fence(Ordering::SeqCst);
    }

    /// Full read/write memory barrier.
    #[inline(always)]
    pub fn mb() {
        fence(Ordering::SeqCst);
    }

    /// Read memory barrier.
    #[inline(always)]
    pub fn rmb() {
        fence(Ordering::Acquire);
    }

    /// Write memory barrier.
    #[inline(always)]
    pub fn wmb() {
        fence(Ordering::Release);
    }

    /// Architectural no-op hint.
    #[inline(always)]
    pub fn nop() {}

    /// Wait-for-event hint fallback.
    #[inline(always)]
    pub fn wfe() {
        core::hint::spin_loop();
    }

    /// Wait-for-interrupt hint fallback.
    #[inline(always)]
    pub fn wfi() {
        core::hint::spin_loop();
    }

    /// Send-event hint fallback.
    #[inline(always)]
    pub fn sev() {}

    /// Spin-loop relaxation hint (`yield` / `pause`).
    #[inline(always)]
    pub fn cpu_relax() {
        core::hint::spin_loop();
    }

    /// Parks the calling CPU indefinitely.
    #[inline(always)]
    pub fn park_cpu() -> ! {
        loop {
            cpu_relax();
        }
    }
}

/// Cache maintenance fallbacks (no-ops on coherent host environments).
pub mod cacheflush {
    use core::sync::atomic::{fence, Ordering};

    /// Assumed minimum D-cache line size in bytes for generic targets.
    #[inline(always)]
    pub fn dcache_line_size() -> usize {
        64
    }

    /// Cleans D-cache over `[addr, addr + len)` (no-op fallback).
    #[inline(always)]
    pub fn clean_dcache_range(_addr: usize, _len: usize) {
        fence(Ordering::Release);
    }

    /// Invalidates D-cache over `[addr, addr + len)` (no-op fallback).
    ///
    /// # Safety
    /// Matches the architecture contract; generic host fallback discards nothing.
    #[inline(always)]
    pub unsafe fn inv_dcache_range(_addr: usize, _len: usize) {
        fence(Ordering::Acquire);
    }

    /// Cleans and invalidates D-cache over `[addr, addr + len)` (no-op fallback).
    #[inline(always)]
    pub fn clean_inv_dcache_range(_addr: usize, _len: usize) {
        fence(Ordering::SeqCst);
    }

    /// Invalidates instruction cache (no-op fallback).
    #[inline(always)]
    pub fn icache_inv_all() {
        fence(Ordering::SeqCst);
    }

    /// Writes back persistent-memory range `[addr, addr + len)` (fence fallback).
    #[inline(always)]
    pub fn wb_cache_pmem(_addr: usize, _len: usize) {
        fence(Ordering::SeqCst);
    }
}

/// TLB maintenance fallbacks.
pub mod tlbflush {
    /// Invalidates all EL1/kernel TLB entries across shareable domain (no-op fallback).
    #[inline(always)]
    pub fn tlbi_vmalle1is() {}

    /// Invalidates all local EL1/kernel TLB entries (no-op fallback).
    #[inline(always)]
    pub fn tlbi_vmalle1() {}

    /// Invalidates TLB entries for `va` across shareable domain (no-op fallback).
    #[inline(always)]
    pub fn tlbi_vaae1is(_va: usize) {}

    /// Flushes all TLB entries (generic alias).
    #[inline(always)]
    pub fn tlb_flush_all() {
        tlbi_vmalle1is();
    }

    /// Flushes TLB entries for a single page address `va` (generic alias).
    #[inline(always)]
    pub fn tlb_flush_page(va: usize) {
        tlbi_vaae1is(va);
    }
}

/// Local interrupt-flag management fallbacks.
pub mod irqflags {
    /// Portable exception-mask bit definitions matching AArch64 `DAIF` positions.
    pub mod daif {
        /// FIQ mask bit.
        pub const F: u64 = 1 << 6;
        /// IRQ mask bit.
        pub const I: u64 = 1 << 7;
        /// SError mask bit.
        pub const A: u64 = 1 << 8;
        /// Debug exception mask bit.
        pub const D: u64 = 1 << 9;
        /// Combined mask covering `D`, `A`, `I`, and `F`.
        pub const ALL: u64 = F | I | A | D;
    }

    /// Reads the saved interrupt-mask state (always `0` on generic fallback).
    #[inline(always)]
    pub fn read_daif() -> u64 {
        0
    }

    /// Writes the interrupt-mask state (no-op on generic fallback).
    #[inline(always)]
    pub fn write_daif(_val: u64) {}

    /// Disables local IRQs and returns the previous flags (no-op fallback).
    #[inline(always)]
    pub fn disable_irq() -> u64 {
        0
    }

    /// Enables local IRQs (no-op fallback).
    #[inline(always)]
    pub fn enable_irq() {}

    /// Disables all maskable exceptions and returns previous flags (no-op fallback).
    #[inline(always)]
    pub fn disable_all_exceptions() -> u64 {
        0
    }

    /// Restores previously saved interrupt flags (no-op fallback).
    #[inline(always)]
    pub fn restore_daif(_prev: u64) {}

    /// Saves interrupt state and disables local IRQs (generic alias).
    #[inline(always)]
    pub fn save_and_disable() -> u64 {
        disable_irq()
    }

    /// Restores previously saved interrupt state (generic alias).
    #[inline(always)]
    pub fn restore(prev: u64) {
        restore_daif(prev);
    }

    /// RAII guard keeping local IRQs disabled for its lifetime.
    pub struct IrqGuard {
        prev: u64,
    }

    impl IrqGuard {
        /// Disables IRQs and returns a guard that restores flags on drop.
        #[inline(always)]
        pub fn new() -> Self {
            Self {
                prev: disable_irq(),
            }
        }
    }

    impl Default for IrqGuard {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Drop for IrqGuard {
        #[inline(always)]
        fn drop(&mut self) {
            restore_daif(self.prev);
        }
    }

    /// Runs `f` with IRQs disabled and restores prior flags on return.
    #[inline(always)]
    pub fn with_irqs_disabled<R, F: FnOnce() -> R>(f: F) -> R {
        let _guard = IrqGuard::new();
        f()
    }
}

/// Volatile MMIO accessors with compiler/memory ordering fences.
pub mod io {
    use core::sync::atomic::{fence, Ordering};

    /// Volatile 8-bit MMIO read.
    ///
    /// # Safety
    /// `addr` must be a valid, mapped MMIO address supporting 8-bit reads.
    #[inline(always)]
    pub unsafe fn mmio_read8(addr: usize) -> u8 {
        // SAFETY: Caller guarantees `addr` is valid and mapped for 8-bit reads.
        let v = unsafe { core::ptr::read_volatile(addr as *const u8) };
        fence(Ordering::Acquire);
        v
    }

    /// Volatile 8-bit MMIO write.
    ///
    /// # Safety
    /// `addr` must be a valid, mapped MMIO address supporting 8-bit writes.
    #[inline(always)]
    pub unsafe fn mmio_write8(addr: usize, val: u8) {
        fence(Ordering::Release);
        // SAFETY: Caller guarantees `addr` is valid and mapped for 8-bit writes.
        unsafe { core::ptr::write_volatile(addr as *mut u8, val) };
    }

    /// Volatile 16-bit MMIO read.
    ///
    /// # Safety
    /// `addr` must be 2-byte aligned and valid for 16-bit MMIO reads.
    #[inline(always)]
    pub unsafe fn mmio_read16(addr: usize) -> u16 {
        // SAFETY: Caller guarantees `addr` is valid, aligned, and mapped for 16-bit reads.
        let v = unsafe { core::ptr::read_volatile(addr as *const u16) };
        fence(Ordering::Acquire);
        v
    }

    /// Volatile 16-bit MMIO write.
    ///
    /// # Safety
    /// `addr` must be 2-byte aligned and valid for 16-bit MMIO writes.
    #[inline(always)]
    pub unsafe fn mmio_write16(addr: usize, val: u16) {
        fence(Ordering::Release);
        // SAFETY: Caller guarantees `addr` is valid, aligned, and mapped for 16-bit writes.
        unsafe { core::ptr::write_volatile(addr as *mut u16, val) };
    }

    /// Volatile 32-bit MMIO read.
    ///
    /// # Safety
    /// `addr` must be 4-byte aligned and valid for 32-bit MMIO reads.
    #[inline(always)]
    pub unsafe fn mmio_read32(addr: usize) -> u32 {
        // SAFETY: Caller guarantees `addr` is valid, aligned, and mapped for 32-bit reads.
        let v = unsafe { core::ptr::read_volatile(addr as *const u32) };
        fence(Ordering::Acquire);
        v
    }

    /// Volatile 32-bit MMIO write.
    ///
    /// # Safety
    /// `addr` must be 4-byte aligned and valid for 32-bit MMIO writes.
    #[inline(always)]
    pub unsafe fn mmio_write32(addr: usize, val: u32) {
        fence(Ordering::Release);
        // SAFETY: Caller guarantees `addr` is valid, aligned, and mapped for 32-bit writes.
        unsafe { core::ptr::write_volatile(addr as *mut u32, val) };
    }

    /// Volatile 64-bit MMIO read.
    ///
    /// # Safety
    /// `addr` must be 8-byte aligned and valid for 64-bit MMIO reads.
    #[inline(always)]
    pub unsafe fn mmio_read64(addr: usize) -> u64 {
        // SAFETY: Caller guarantees `addr` is valid, aligned, and mapped for 64-bit reads.
        let v = unsafe { core::ptr::read_volatile(addr as *const u64) };
        fence(Ordering::Acquire);
        v
    }

    /// Volatile 64-bit MMIO write.
    ///
    /// # Safety
    /// `addr` must be 8-byte aligned and valid for 64-bit MMIO writes.
    #[inline(always)]
    pub unsafe fn mmio_write64(addr: usize, val: u64) {
        fence(Ordering::Release);
        // SAFETY: Caller guarantees `addr` is valid, aligned, and mapped for 64-bit writes.
        unsafe { core::ptr::write_volatile(addr as *mut u64, val) };
    }
}

/// Dependency-free one-time initialization cell shared across arch crates.
pub mod once {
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

    /// One-time initialization cell (`no_std`, zero crate dependencies).
    pub struct Once<T> {
        state: AtomicU8,
        value: UnsafeCell<MaybeUninit<T>>,
    }

    // SAFETY: `Once<T>` publishes `value` via Release/Acquire ordering on `state`,
    // permitting one writer and immutable `&T` sharing thereafter.
    unsafe impl<T: Send + Sync> Sync for Once<T> {}
    // SAFETY: Moving a `Once<T>` transfers ownership of its inner `T: Send`.
    unsafe impl<T: Send> Send for Once<T> {}

    impl<T> Drop for Once<T> {
        fn drop(&mut self) {
            if *self.state.get_mut() == ONCE_DONE {
                // SAFETY: `ONCE_DONE` guarantees initialization and `&mut self` is exclusive.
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

        /// Returns `true` once initialized.
        #[inline]
        pub fn is_initialized(&self) -> bool {
            self.state.load(Ordering::Acquire) == ONCE_DONE
        }

        /// Returns a reference to the initialized value, if present.
        #[inline]
        pub fn get(&self) -> Option<&T> {
            if self.is_initialized() {
                // SAFETY: Acquire load saw `ONCE_DONE`, synchronizing with initialization.
                Some(unsafe { (*self.value.get()).assume_init_ref() })
            } else {
                None
            }
        }

        /// Initializes the cell once using `f` and returns a shared reference.
        pub fn call_once<F: FnOnce() -> T>(&self, f: F) -> &T {
            loop {
                match self.state.load(Ordering::Acquire) {
                    // SAFETY: Acquire load saw `ONCE_DONE`.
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
                            // SAFETY: Exclusive initializer state `ONCE_INITING`.
                            unsafe { (*self.value.get()).write(v) };
                            self.state.store(ONCE_DONE, Ordering::Release);
                            guard.done = true;
                            // SAFETY: Just initialized and published with Release ordering.
                            return unsafe { (*self.value.get()).assume_init_ref() };
                        }
                    }
                }
            }
        }

        /// Attempts to initialize the cell with `value`.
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
            // SAFETY: Exclusive initializer state `ONCE_INITING`.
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
}

/// Generic spinlocks parameterized by architecture `IrqOps`.
pub mod spinlock {
    use core::cell::UnsafeCell;
    use core::marker::PhantomData;
    use core::ops::{Deref, DerefMut};
    use core::sync::atomic::{AtomicBool, Ordering};

    /// Architecture-specific IRQ masking and spin-loop relaxation hooks.
    pub trait IrqOps {
        /// Masks local IRQs and returns the previous interrupt-mask flags.
        fn disable_irq() -> u64;
        /// Restores previously saved interrupt-mask flags.
        fn restore_irq(flags: u64);
        /// Emits a CPU spin-wait relaxation hint.
        fn cpu_relax();
    }

    /// Generic no-op IRQ backend used by host/fallback builds.
    pub struct GenericIrqOps;

    impl IrqOps for GenericIrqOps {
        #[inline(always)]
        fn disable_irq() -> u64 {
            crate::irqflags::disable_irq()
        }

        #[inline(always)]
        fn restore_irq(flags: u64) {
            crate::irqflags::restore_daif(flags);
        }

        #[inline(always)]
        fn cpu_relax() {
            crate::barrier::cpu_relax();
        }
    }

    /// Simple atomic spinlock parameterized by [`IrqOps`] for `cpu_relax`.
    pub struct GenericSpinLock<T, O = GenericIrqOps> {
        locked: AtomicBool,
        data: UnsafeCell<T>,
        _ops: PhantomData<fn() -> O>,
    }

    // SAFETY: `GenericSpinLock` guarantees mutually exclusive `&mut T` access via
    // acquire/release atomics whenever `T: Send`.
    unsafe impl<T: Send, O> Sync for GenericSpinLock<T, O> {}
    // SAFETY: Moving transfers ownership of `T: Send`.
    unsafe impl<T: Send, O> Send for GenericSpinLock<T, O> {}

    impl<T, O> GenericSpinLock<T, O> {
        /// Creates a new unlocked spinlock wrapping `value`.
        pub const fn new(value: T) -> Self {
            Self {
                locked: AtomicBool::new(false),
                data: UnsafeCell::new(value),
                _ops: PhantomData,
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
        /// Caller must ensure exclusive access and that no active guard aliases the data.
        #[inline]
        pub unsafe fn force_unlock(&self) {
            self.locked.store(false, Ordering::Release);
        }
    }

    impl<T, O: IrqOps> GenericSpinLock<T, O> {
        /// Acquires the lock by spinning until available.
        #[inline]
        pub fn lock(&self) -> GenericSpinLockGuard<'_, T, O> {
            while self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                while self.locked.load(Ordering::Relaxed) {
                    O::cpu_relax();
                }
            }
            GenericSpinLockGuard { lock: self }
        }

        /// Attempts to acquire the lock without spinning.
        #[inline]
        pub fn try_lock(&self) -> Option<GenericSpinLockGuard<'_, T, O>> {
            if self
                .locked
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                Some(GenericSpinLockGuard { lock: self })
            } else {
                None
            }
        }
    }

    /// RAII guard for [`GenericSpinLock`].
    pub struct GenericSpinLockGuard<'a, T, O = GenericIrqOps> {
        lock: &'a GenericSpinLock<T, O>,
    }

    impl<T, O> Deref for GenericSpinLockGuard<'_, T, O> {
        type Target = T;
        #[inline]
        fn deref(&self) -> &Self::Target {
            // SAFETY: Holding the guard guarantees exclusive access to `data`.
            unsafe { &*self.lock.data.get() }
        }
    }

    impl<T, O> DerefMut for GenericSpinLockGuard<'_, T, O> {
        #[inline]
        fn deref_mut(&mut self) -> &mut Self::Target {
            // SAFETY: Holding the guard guarantees exclusive access to `data`.
            unsafe { &mut *self.lock.data.get() }
        }
    }

    impl<T, O> Drop for GenericSpinLockGuard<'_, T, O> {
        #[inline]
        fn drop(&mut self) {
            self.lock.locked.store(false, Ordering::Release);
        }
    }

    /// Spinlock that masks local IRQs via `O` while held and restores them on drop.
    pub struct GenericIrqSafeSpinLock<T, O = GenericIrqOps> {
        inner: GenericSpinLock<T, O>,
    }

    // SAFETY: Delegates synchronization to `GenericSpinLock<T, O>`.
    unsafe impl<T: Send, O> Sync for GenericIrqSafeSpinLock<T, O> {}
    // SAFETY: Moving transfers ownership of `T: Send`.
    unsafe impl<T: Send, O> Send for GenericIrqSafeSpinLock<T, O> {}

    impl<T, O> GenericIrqSafeSpinLock<T, O> {
        /// Creates a new unlocked IRQ-safe spinlock wrapping `value`.
        pub const fn new(value: T) -> Self {
            Self {
                inner: GenericSpinLock::new(value),
            }
        }

        /// Returns a mutable reference to the protected value without locking.
        #[inline]
        pub fn get_mut(&mut self) -> &mut T {
            self.inner.get_mut()
        }
    }

    impl<T, O: IrqOps> GenericIrqSafeSpinLock<T, O> {
        /// Masks local IRQs and spins until the lock is acquired.
        #[inline]
        pub fn lock(&self) -> GenericIrqSafeSpinLockGuard<'_, T, O> {
            let prev_flags = O::disable_irq();
            let guard = self.inner.lock();
            GenericIrqSafeSpinLockGuard {
                guard: core::mem::ManuallyDrop::new(guard),
                prev_flags,
            }
        }

        /// Masks local IRQs and attempts to acquire the lock without spinning.
        #[inline]
        pub fn try_lock(&self) -> Option<GenericIrqSafeSpinLockGuard<'_, T, O>> {
            let prev_flags = O::disable_irq();
            match self.inner.try_lock() {
                Some(guard) => Some(GenericIrqSafeSpinLockGuard {
                    guard: core::mem::ManuallyDrop::new(guard),
                    prev_flags,
                }),
                None => {
                    O::restore_irq(prev_flags);
                    None
                }
            }
        }
    }

    /// RAII guard for [`GenericIrqSafeSpinLock`].
    pub struct GenericIrqSafeSpinLockGuard<'a, T, O: IrqOps = GenericIrqOps> {
        guard: core::mem::ManuallyDrop<GenericSpinLockGuard<'a, T, O>>,
        prev_flags: u64,
    }

    impl<T, O: IrqOps> Deref for GenericIrqSafeSpinLockGuard<'_, T, O> {
        type Target = T;
        #[inline]
        fn deref(&self) -> &Self::Target {
            &self.guard
        }
    }

    impl<T, O: IrqOps> DerefMut for GenericIrqSafeSpinLockGuard<'_, T, O> {
        #[inline]
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.guard
        }
    }

    impl<T, O: IrqOps> Drop for GenericIrqSafeSpinLockGuard<'_, T, O> {
        #[inline]
        fn drop(&mut self) {
            let prev = self.prev_flags;
            // SAFETY: `Drop::drop` executes once; unlocking before restoring IRQs
            // avoids re-entrant deadlock on the local CPU.
            unsafe { core::mem::ManuallyDrop::drop(&mut self.guard) };
            O::restore_irq(prev);
        }
    }

    /// Host/generic spinlock alias.
    pub type SpinLock<T> = GenericSpinLock<T, GenericIrqOps>;
    /// Host/generic spinlock guard alias.
    pub type SpinLockGuard<'a, T> = GenericSpinLockGuard<'a, T, GenericIrqOps>;
    /// Host/generic IRQ-safe spinlock alias.
    pub type IrqSafeSpinLock<T> = GenericIrqSafeSpinLock<T, GenericIrqOps>;
    /// Host/generic IRQ-safe spinlock guard alias.
    pub type IrqSafeSpinLockGuard<'a, T> = GenericIrqSafeSpinLockGuard<'a, T, GenericIrqOps>;
}

/// Synchronization primitive convenience re-exports.
pub mod sync {
    pub use crate::once::Once;
    pub use crate::spinlock::{IrqSafeSpinLock, IrqSafeSpinLockGuard, SpinLock, SpinLockGuard};
}

/// CPU identification fallback helpers.
pub mod cputype {
    /// Decoded CPU identification fields (mirrors `MIDR_EL1` layout).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct MidrInfo {
        /// Implementer code.
        pub implementer: u8,
        /// Variant number.
        pub variant: u8,
        /// Architecture field.
        pub architecture: u8,
        /// Primary part number.
        pub part_num: u16,
        /// Revision number.
        pub revision: u8,
    }

    impl MidrInfo {
        /// Decodes raw ID bits into [`MidrInfo`].
        pub const fn decode(raw: u64) -> Self {
            Self {
                implementer: ((raw >> 24) & 0xff) as u8,
                variant: ((raw >> 20) & 0x0f) as u8,
                architecture: ((raw >> 16) & 0x0f) as u8,
                part_num: ((raw >> 4) & 0xfff) as u16,
                revision: (raw & 0x0f) as u8,
            }
        }
    }

    /// Reads CPU main ID register (returns `0` on generic fallback).
    #[inline(always)]
    pub fn read_midr_el1() -> u64 {
        0
    }

    /// Reads CPU affinity register (returns `0` on generic fallback).
    #[inline(always)]
    pub fn read_mpidr_el1() -> u64 {
        0
    }

    /// Extracts Aff0..Aff2 affinity bits.
    #[inline(always)]
    pub const fn mpidr_affinity(mpidr: u64) -> u32 {
        (mpidr & 0x00ff_ffff) as u32
    }

    /// Extracts Aff0.
    #[inline(always)]
    pub const fn mpidr_aff0(mpidr: u64) -> u8 {
        (mpidr & 0xff) as u8
    }

    /// Extracts Aff1.
    #[inline(always)]
    pub const fn mpidr_aff1(mpidr: u64) -> u8 {
        ((mpidr >> 8) & 0xff) as u8
    }

    /// Extracts Aff2.
    #[inline(always)]
    pub const fn mpidr_aff2(mpidr: u64) -> u8 {
        ((mpidr >> 16) & 0xff) as u8
    }
}

/// System-register fallback stubs.
pub mod sysreg {
    use core::sync::atomic::{AtomicU64, Ordering};

    static FAKE_TLS: AtomicU64 = AtomicU64::new(0);

    /// Control register bit definitions matching AArch64 `SCTLR_EL1`.
    pub mod sctlr {
        /// MMU enable bit.
        pub const M: u64 = 1 << 0;
        /// Alignment check enable bit.
        pub const A: u64 = 1 << 1;
        /// Data cache enable bit.
        pub const C: u64 = 1 << 2;
        /// Stack alignment check bit.
        pub const SA: u64 = 1 << 3;
        /// Instruction cache enable bit.
        pub const I: u64 = 1 << 12;
        /// WXN bit.
        pub const WXN: u64 = 1 << 19;
    }

    /// Returns privilege level (`1` on generic fallback).
    #[inline(always)]
    pub fn current_el() -> u8 {
        1
    }

    /// Reads system control register (returns `0` on generic fallback).
    #[inline(always)]
    pub fn read_sctlr_el1() -> u64 {
        0
    }

    /// Reads exception vector base register (returns `0` on generic fallback).
    #[inline(always)]
    pub fn read_vbar_el1() -> usize {
        0
    }

    /// Reads thread-local storage pointer (software-backed on generic fallback).
    #[inline(always)]
    pub fn read_tpidr_el0() -> u64 {
        FAKE_TLS.load(Ordering::Relaxed)
    }

    /// Writes thread-local storage pointer (software-backed on generic fallback).
    ///
    /// # Safety
    /// Caller ensures TLS state matches the active task/thread.
    #[inline(always)]
    pub unsafe fn write_tpidr_el0(val: u64) {
        FAKE_TLS.store(val, Ordering::Relaxed);
    }
}

/// Generic CPU random-number fallback.
pub mod archrandom {
    /// Fills `dst` with hardware random bytes when available (`false` on fallback).
    #[inline(always)]
    pub fn arch_get_random_bytes(_dst: &mut [u8]) -> bool {
        false
    }
}

/// Low-level architectural timer register fallbacks.
pub mod arch_timer {
    /// Reads counter frequency in Hz (`0` on generic fallback).
    #[inline(always)]
    pub fn read_cntfrq_el0() -> u64 {
        0
    }

    /// Reads virtual counter (`0` on generic fallback).
    #[inline(always)]
    pub fn read_cntvct_el0() -> u64 {
        0
    }

    /// Reads physical counter (`0` on generic fallback).
    #[inline(always)]
    pub fn read_cntpct_el0() -> u64 {
        0
    }

    /// Reads virtual timer control register (`0` on generic fallback).
    #[inline(always)]
    pub fn read_cntv_ctl_el0() -> u64 {
        0
    }

    /// Writes virtual timer control register (no-op fallback).
    #[inline(always)]
    pub fn write_cntv_ctl_el0(_val: u64) {}
}

/// Portable timer helpers (fallback returns `0` ticks/Hz).
pub mod timer {
    /// Virtual timer interrupt ID constant.
    pub const VIRTUAL_TIMER_PPI: u32 = 27;
    /// Physical timer interrupt ID constant.
    pub const PHYSICAL_TIMER_PPI: u32 = 30;

    /// Timer register snapshot for diagnostics.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct TimerDiag {
        /// Control register value.
        pub ctl: u64,
        /// Countdown value.
        pub tval: u64,
        /// Compare value.
        pub cval: u64,
        /// Counter value.
        pub count: u64,
    }

    /// Counter frequency in Hz (`0` when unimplemented).
    #[inline(always)]
    pub fn frequency_hz() -> u64 {
        0
    }

    /// Monotonic counter ticks (`0` when unimplemented).
    #[inline(always)]
    pub fn ticks() -> u64 {
        0
    }

    /// Physical counter ticks (`0` when unimplemented).
    #[inline(always)]
    pub fn physical_ticks() -> u64 {
        0
    }

    /// Converts ticks to nanoseconds.
    #[inline(always)]
    pub fn ticks_to_ns(_ticks: u64) -> u64 {
        0
    }

    /// Converts microseconds to ticks.
    #[inline(always)]
    pub fn us_to_ticks(_us: u64) -> u64 {
        0
    }

    /// Monotonic uptime in nanoseconds.
    #[inline(always)]
    pub fn uptime_ns() -> u64 {
        0
    }

    /// Monotonic uptime in microseconds.
    #[inline(always)]
    pub fn uptime_us() -> u64 {
        0
    }

    /// Monotonic uptime in milliseconds.
    #[inline(always)]
    pub fn uptime_ms() -> u64 {
        0
    }

    /// Busy-waits for `us` microseconds (no-op fallback).
    #[inline(always)]
    pub fn delay_us(_us: u64) {}

    /// Busy-waits for `ms` milliseconds (no-op fallback).
    #[inline(always)]
    pub fn delay_ms(_ms: u64) {}
}

/// Generic 4 KiB page-table types and MMU stubs.
pub mod mmu {
    use core::marker::PhantomData;

    /// Base translation page size (4 KiB).
    pub const PAGE_SIZE: usize = 4096;
    /// Bit shift corresponding to [`PAGE_SIZE`].
    pub const PAGE_SHIFT: usize = 12;
    /// Exclusive upper bound of the canonical user virtual address space.
    pub const USER_VA_LIMIT: usize = 1usize << 39;
    /// Inclusive lower bound of the user virtual address window.
    pub const USER_WINDOW_BASE: usize = 0;
    /// Exclusive upper bound of the user virtual address window (128 MiB).
    pub const USER_WINDOW_END: usize = 0x0800_0000;
    /// 2 MiB block size.
    pub const BLOCK_2M: usize = 2 * 1024 * 1024;
    /// 1 GiB block size.
    pub const BLOCK_1G: usize = 1024 * 1024 * 1024;
    /// Descriptors per 4 KiB table.
    pub const ENTRIES_PER_TABLE: usize = 512;
    /// Default memory attribute table placeholder.
    pub const MAIR_DEFAULT: u64 = (0x44 << 8) | (0xFF << 16);

    /// Portable memory caching attribute.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum MemAttr {
        /// Uncached device MMIO.
        Device,
        /// Normal non-cacheable memory.
        NormalNc,
        /// Normal write-back cacheable memory.
        NormalWb,
    }

    /// Portable page mapping permissions and caching attribute.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct PageFlags {
        /// Writable mapping.
        pub writable: bool,
        /// Executable mapping.
        pub executable: bool,
        /// User-mode accessible mapping.
        pub user: bool,
        /// Global TLB entry flag.
        pub global: bool,
        /// Memory attribute.
        pub attr: MemAttr,
    }

    impl PageFlags {
        /// Kernel RWX normal memory.
        pub const fn kernel_rwx() -> Self {
            Self {
                writable: true,
                executable: true,
                user: false,
                global: true,
                attr: MemAttr::NormalWb,
            }
        }
        /// Kernel RW normal memory.
        pub const fn kernel_rw() -> Self {
            Self {
                writable: true,
                executable: false,
                user: false,
                global: true,
                attr: MemAttr::NormalWb,
            }
        }
        /// Kernel RX normal memory.
        pub const fn kernel_rx() -> Self {
            Self {
                writable: false,
                executable: true,
                user: false,
                global: true,
                attr: MemAttr::NormalWb,
            }
        }
        /// Kernel RO normal memory.
        pub const fn kernel_ro() -> Self {
            Self {
                writable: false,
                executable: false,
                user: false,
                global: true,
                attr: MemAttr::NormalWb,
            }
        }
        /// Device MMIO mapping.
        pub const fn mmio() -> Self {
            Self {
                writable: true,
                executable: false,
                user: false,
                global: true,
                attr: MemAttr::Device,
            }
        }
        /// Normal non-cacheable mapping.
        pub const fn normal_nc() -> Self {
            Self {
                writable: true,
                executable: false,
                user: false,
                global: true,
                attr: MemAttr::NormalNc,
            }
        }
        /// User RX mapping.
        pub const fn user_rx() -> Self {
            Self {
                writable: false,
                executable: true,
                user: true,
                global: false,
                attr: MemAttr::NormalWb,
            }
        }
        /// User RO mapping.
        pub const fn user_ro() -> Self {
            Self {
                writable: false,
                executable: false,
                user: true,
                global: false,
                attr: MemAttr::NormalWb,
            }
        }
        /// User RW mapping.
        pub const fn user_rw() -> Self {
            Self {
                writable: true,
                executable: false,
                user: true,
                global: false,
                attr: MemAttr::NormalWb,
            }
        }
        /// User RWX mapping.
        pub const fn user_rwx() -> Self {
            Self {
                writable: true,
                executable: true,
                user: true,
                global: false,
                attr: MemAttr::NormalWb,
            }
        }
    }

    /// Errors returned by page-table operations.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum MmuError {
        /// Address is not aligned to the required boundary.
        Unaligned,
        /// Page-table frame allocator is exhausted.
        OutOfMemory,
        /// Entry already occupied by a conflicting mapping.
        AlreadyMapped,
        /// Virtual address is outside the supported range.
        InvalidAddress,
        /// Operation is not implemented on this backend.
        Unsupported,
    }

    /// Placeholder 4 KiB translation table for generic fallback builds.
    #[repr(C, align(4096))]
    #[derive(Clone, Copy)]
    pub struct TranslationTable {
        /// Raw descriptor entries.
        pub entries: [u64; ENTRIES_PER_TABLE],
    }

    impl TranslationTable {
        /// Returns an empty zeroed translation table.
        pub const fn empty() -> Self {
            Self {
                entries: [0; ENTRIES_PER_TABLE],
            }
        }
    }

    /// Virtual address width selector matching AArch64 `VaBits`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum VaBits {
        /// 39-bit virtual address space.
        Bits39,
        /// 48-bit virtual address space.
        Bits48,
    }

    /// Builds a `TCR_EL1`-equivalent control word (stub returns `0` on fallback).
    pub const fn build_tcr_el1(_va_bits: VaBits, _pa_bits: u8) -> u64 {
        0
    }

    /// Allocator trait supplying zeroed 4 KiB translation-table pages.
    pub trait PageTableAllocator {
        /// Allocates a zeroed 4 KiB table and returns its pointer.
        fn alloc_table(&mut self) -> Option<*mut TranslationTable>;
    }

    /// Stub page-table builder for host/generic fallback builds.
    pub struct PageTableBuilder<'a, A: PageTableAllocator> {
        _alloc: PhantomData<&'a mut A>,
    }

    impl<'a, A: PageTableAllocator> PageTableBuilder<'a, A> {
        /// Creates a stub page-table builder.
        ///
        /// # Safety
        /// Matches the architecture contract for `root` ownership.
        pub unsafe fn new(
            _root: *mut TranslationTable,
            _va_bits: VaBits,
            _alloc: &'a mut A,
        ) -> Self {
            Self {
                _alloc: PhantomData,
            }
        }

        /// Identity-maps an MMIO window (stub returns `Err(MmuError::Unsupported)`).
        pub fn identity_map_mmio(&mut self, _base: usize, _size: usize) -> Result<(), MmuError> {
            Err(MmuError::Unsupported)
        }

        /// Identity-maps a RAM window (stub returns `Err(MmuError::Unsupported)`).
        pub fn identity_map_ram(&mut self, _base: usize, _size: usize) -> Result<(), MmuError> {
            Err(MmuError::Unsupported)
        }

        /// Identity-maps a kernel code (`.text`) window as read-only and executable (stub returns `Err(MmuError::Unsupported)`).
        pub fn identity_map_text(&mut self, _base: usize, _size: usize) -> Result<(), MmuError> {
            Err(MmuError::Unsupported)
        }

        /// Identity-maps kernel constants (`.rodata`) as read-only and non-executable (stub returns `Err(MmuError::Unsupported)`).
        pub fn identity_map_rodata(&mut self, _base: usize, _size: usize) -> Result<(), MmuError> {
            Err(MmuError::Unsupported)
        }

        /// Maps a single page (stub returns `Err(MmuError::Unsupported)`).
        pub fn map_page(
            &mut self,
            _va: usize,
            _pa: usize,
            _flags: PageFlags,
        ) -> Result<(), MmuError> {
            Err(MmuError::Unsupported)
        }

        /// Maps a user page (generic fallback returns `Err(MmuError::Unsupported)`).
        pub fn map_user_page(
            &mut self,
            _va: usize,
            _pa: usize,
            _flags: PageFlags,
        ) -> Result<(), MmuError> {
            Err(MmuError::Unsupported)
        }

        /// Unmaps a user page (generic fallback returns `Ok(None)`).
        pub fn unmap_user_page(&mut self, _va: usize) -> Result<Option<usize>, MmuError> {
            Ok(None)
        }

        /// Updates protections on a user page (generic fallback returns `Err(MmuError::Unsupported)`).
        pub fn protect_user_page(
            &mut self,
            _va: usize,
            _flags: PageFlags,
        ) -> Result<bool, MmuError> {
            Err(MmuError::Unsupported)
        }

        /// Translates `va` (generic fallback returns `None`).
        pub fn translate(&self, _va: usize) -> Option<usize> {
            None
        }
    }

    /// Enables kernel paging rooted at `ttbr0_pa` (stub returns `false`).
    ///
    /// # Safety
    /// Matches the architecture contract.
    pub unsafe fn enable_mmu_el1(_ttbr0_pa: usize, _tcr: u64, _mair: u64) -> bool {
        false
    }

    /// Enables kernel paging rooted at `root_pa` (stub returns `false`).
    pub fn enable_kernel_mmu(_root_pa: usize) -> bool {
        false
    }

    /// Returns architecture paging status register value (`0` on fallback).
    pub fn paging_status() -> u64 {
        0
    }

    /// Returns `true` if paging is active (`false` on fallback).
    pub fn is_mmu_enabled() -> bool {
        false
    }

    /// Returns the `(present, writable, executable)` kernel rights on `va` (`None` on fallback).
    pub fn current_pte_flags(_va: usize) -> Option<(bool, bool, bool)> {
        None
    }

    /// Checks whether user VA `va` is readable (`false` on fallback).
    pub fn at_s1e0r_ok(_va: usize) -> bool {
        false
    }

    /// Checks whether user VA `va` is writable (`false` on fallback).
    pub fn at_s1e0w_ok(_va: usize) -> bool {
        false
    }

    /// Checks whether user VA `va` is accessible for read/write (`false` on fallback).
    pub fn user_page_ok(_va: usize, _write: bool) -> bool {
        false
    }

    /// Translates a user-mode virtual address to a physical address (`None` on fallback).
    pub fn translate_user_pa(_va: usize) -> Option<u64> {
        None
    }

    /// Rebases copied user page-table arena descriptors (no-op on fallback).
    ///
    /// # Safety
    /// Matches the architecture contract.
    pub unsafe fn rebase_user_tables(
        _new_base: usize,
        _table_count: usize,
        _old_base: usize,
        _old_end: usize,
    ) {
    }
}

/// Address-space switch fallback.
pub mod mmu_context {
    /// Switches the user address space (stub returns `false` on fallback).
    ///
    /// # Safety
    /// Matches the architecture contract.
    pub unsafe fn switch_mm(_root_pa: usize) -> bool {
        false
    }
}

/// Page-table page allocation fallback.
pub mod pgalloc {
    use crate::mmu::{PageTableAllocator, TranslationTable};

    /// Allocates the root table of a user address space.
    pub fn pgd_alloc<A: PageTableAllocator>(alloc: &mut A) -> Option<*mut TranslationTable> {
        alloc.alloc_table()
    }

    /// Whether a kernel identity window may coexist with user mappings below `user_end`.
    pub const fn kernel_window_ok(_base: usize, _len: usize, _user_end: usize) -> bool {
        true
    }
}

/// Page constants and flag re-exports.
pub mod page {
    pub use crate::mmu::{MemAttr, PageFlags, PAGE_SHIFT, PAGE_SIZE};
}

/// Generic task context stub.
pub mod context {
    /// Portable callee-saved task context placeholder.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct TaskContext {
        /// Saved instruction pointer / link register.
        pub lr: u64,
        /// Saved stack pointer.
        pub sp: u64,
        /// Saved thread-local storage pointer.
        pub tpidr_el0: u64,
    }

    impl TaskContext {
        /// Creates a new initial context targeting `entry_addr` and `stack_top`.
        pub const fn new(entry_addr: usize, stack_top: usize) -> Self {
            Self {
                lr: entry_addr as u64,
                sp: (stack_top & !0xf) as u64,
                tpidr_el0: 0,
            }
        }
    }

    /// Context switch stub (no-op on generic fallback).
    ///
    /// # Safety
    /// Caller guarantees `old` and `new` are valid context pointers.
    #[inline(always)]
    pub unsafe fn switch_context(_old: *mut TaskContext, _new: *const TaskContext) {}
}

/// Processor context and TLS helpers.
pub mod processor {
    pub use crate::context::{switch_context, TaskContext};

    /// Sets the current user-mode TLS pointer.
    ///
    /// # Safety
    /// Caller guarantees `val` matches the active task/thread.
    #[inline(always)]
    pub unsafe fn set_user_tls(val: u64) {
        // SAFETY: Forwarded with caller contract.
        unsafe { crate::sysreg::write_tpidr_el0(val) };
    }

    /// Returns the current user-mode TLS pointer.
    #[inline(always)]
    pub fn get_user_tls() -> u64 {
        crate::sysreg::read_tpidr_el0()
    }
}

/// Generic trap frame and exception source definitions.
pub mod exceptions {
    /// Decoded arguments to the legacy `clone` syscall.
    pub struct CloneArgs {
        /// Shared resources, thread options, and the child exit signal.
        pub flags: usize,
        /// User stack pointer for the child.
        pub stack: usize,
        /// Address where the child TID is written in the parent.
        pub parent_tid: usize,
        /// Address where the TID is written or cleared in the child.
        pub child_tid: usize,
        /// Thread-local storage pointer for the child.
        pub tls: usize,
    }

    /// Exception vector source slot.
    #[repr(u32)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ExceptionSource {
        /// Synchronous exception from current privilege level (SP0).
        CurSp0Sync = 0,
        /// IRQ from current privilege level (SP0).
        CurSp0Irq = 1,
        /// FIQ from current privilege level (SP0).
        CurSp0Fiq = 2,
        /// SError from current privilege level (SP0).
        CurSp0SError = 3,
        /// Synchronous exception from current privilege level (SPx).
        CurSpxSync = 4,
        /// IRQ from current privilege level (SPx).
        CurSpxIrq = 5,
        /// FIQ from current privilege level (SPx).
        CurSpxFiq = 6,
        /// SError from current privilege level (SPx).
        CurSpxSError = 7,
        /// Synchronous exception from lower privilege level (64-bit).
        Lower64Sync = 8,
        /// IRQ from lower privilege level (64-bit).
        Lower64Irq = 9,
        /// FIQ from lower privilege level (64-bit).
        Lower64Fiq = 10,
        /// SError from lower privilege level (64-bit).
        Lower64SError = 11,
        /// Synchronous exception from lower privilege level (32-bit).
        Lower32Sync = 12,
        /// IRQ from lower privilege level (32-bit).
        Lower32Irq = 13,
        /// FIQ from lower privilege level (32-bit).
        Lower32Fiq = 14,
        /// SError from lower privilege level (32-bit).
        Lower32SError = 15,
    }

    /// Portable trap frame mirroring the AArch64 register snapshot layout.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    pub struct TrapFrame {
        /// General-purpose registers `x0..x30`.
        pub x: [u64; 31],
        /// User stack pointer (`SP_EL0`).
        pub sp_el0: u64,
        /// Exception return address (`ELR_EL1`).
        pub elr: u64,
        /// Saved processor state (`SPSR_EL1`).
        pub spsr: u64,
        /// Exception syndrome register (`ESR_EL1`).
        pub esr: u64,
        /// Fault address register (`FAR_EL1`).
        pub far: u64,
        /// SIMD/FP registers `q0..q31`.
        pub q: [u128; 32],
        /// Floating-point control register.
        pub fpcr: u64,
        /// Floating-point status register.
        pub fpsr: u64,
    }

    impl TrapFrame {
        /// Creates an empty frame for a userspace task.
        pub const fn empty_user() -> Self {
            Self {
                x: [0; 31],
                sp_el0: 0,
                elr: 0,
                spsr: super::usermode::SPSR_EL0T_MASKED,
                esr: 0,
                far: 0,
                q: [0; 32],
                fpcr: 0,
                fpsr: 0,
            }
        }

        /// Prepares a successful `exec` to enter the new userspace image.
        pub fn reset_for_exec(&mut self, entry: u64, stack_top: u64, preempt: bool) {
            self.x.fill(0);
            self.q.fill(0);
            self.fpcr = 0;
            self.fpsr = 0;
            self.elr = entry;
            self.sp_el0 = stack_top;
            self.spsr = if preempt {
                super::usermode::SPSR_EL0T_IRQ_UNMASKED
            } else {
                super::usermode::SPSR_EL0T_MASKED
            };
        }

        /// Returns the saved userspace stack pointer.
        pub const fn user_stack_pointer(&self) -> usize {
            self.sp_el0 as usize
        }

        /// Updates the stack pointer used when returning to userspace.
        pub fn set_user_stack_pointer(&mut self, stack_top: usize) {
            self.sp_el0 = stack_top as u64;
        }

        /// Returns the saved instruction pointer (`ELR_EL1`).
        pub const fn instruction_pointer(&self) -> u64 {
            self.elr
        }

        /// Updates the instruction pointer (`ELR_EL1`) used when returning.
        pub fn set_instruction_pointer(&mut self, pc: u64) {
            self.elr = pc;
        }

        /// Masks IRQ delivery after restoring this frame.
        pub fn mask_return_irq(&mut self) {
            self.spsr |= super::irqflags::daif::I;
        }

        /// Reads the syscall return value from the frame.
        pub const fn return_val(&self) -> isize {
            self.x[0].cast_signed() as isize
        }

        /// Captures the state needed to retry the emulated system call.
        pub const fn syscall_restart(&self) -> SyscallRestart {
            SyscallRestart {
                arg0: self.x[0],
                pc: self.elr.wrapping_sub(4),
            }
        }

        /// Returns syscall number (`x8`).
        #[inline]
        pub const fn svc_nr(&self) -> usize {
            self.syscall_number()
        }

        /// Reads the syscall number from the frame.
        #[inline]
        pub const fn syscall_number(&self) -> usize {
            self.x[8] as usize
        }

        /// Returns syscall arguments `x0..x5`.
        #[inline]
        pub fn svc_args(&self) -> [usize; 6] {
            self.syscall_args()
        }

        /// Reads the syscall arguments from the frame.
        #[inline]
        pub const fn syscall_args(&self) -> [usize; 6] {
            [
                self.x[0] as usize,
                self.x[1] as usize,
                self.x[2] as usize,
                self.x[3] as usize,
                self.x[4] as usize,
                self.x[5] as usize,
            ]
        }

        /// Decodes `clone` arguments in the ABI mirrored by the fallback frame.
        pub const fn clone_args(&self) -> CloneArgs {
            let [flags, stack, parent_tid, tls, child_tid, _] = self.syscall_args();
            CloneArgs {
                flags,
                stack,
                parent_tid,
                child_tid,
                tls,
            }
        }

        /// Writes syscall return value into `x0`.
        #[inline]
        pub fn set_return_val(&mut self, val: isize) {
            self.x[0] = val.cast_unsigned() as u64;
        }
    }

    /// State needed to restart an emulated syscall after blocking.
    #[derive(Clone, Copy, Default)]
    pub struct SyscallRestart {
        arg0: u64,
        pc: u64,
    }

    impl SyscallRestart {
        /// Restores the first argument and resumes at the syscall instruction.
        pub fn restore(self, frame: &mut TrapFrame) {
            frame.x[0] = self.arg0;
            frame.elr = self.pc;
        }
    }

    /// Installs exception vectors (no-op fallback).
    pub fn install_vectors() {}
}

/// User-mode transition stubs.
pub mod usermode {
    /// Masked user-mode status constant.
    pub const SPSR_EL0T_MASKED: u64 = 0x3c0;
    /// IRQ-unmasked user-mode status constant.
    pub const SPSR_EL0T_IRQ_UNMASKED: u64 = 0x340;
    /// Fully unmasked user-mode status constant.
    pub const SPSR_EL0T_UNMASKED: u64 = 0x0;

    /// Returns whether user mode is active (`false` on generic fallback).
    #[inline]
    pub fn is_user_mode_active() -> bool {
        false
    }

    /// Returns the last user-mode exit code (`0` on generic fallback).
    #[inline]
    pub fn last_exit_code() -> i32 {
        0
    }

    /// Switches user page-table base (no-op fallback).
    ///
    /// # Safety
    /// Caller guarantees `pa` points to a valid page table.
    pub unsafe fn set_user_ttbr0(_pa: u64, _asid: u16) {}

    /// Enters user mode with explicit status (stub returns `-1`).
    ///
    /// # Safety
    /// Caller guarantees valid user mappings and stack.
    pub unsafe fn enter_user_mode_with_spsr(
        _entry: u64,
        _user_sp: u64,
        _arg0: u64,
        _spsr: u64,
    ) -> i32 {
        -1
    }

    /// Enters user mode with masked exceptions (stub returns `-1`).
    ///
    /// # Safety
    /// Caller guarantees valid user mappings and stack.
    pub unsafe fn enter_user_mode(_entry: u64, _user_sp: u64, _arg0: u64) -> i32 {
        -1
    }

    /// Enters or resumes user mode with a full saved [`TrapFrame`](crate::exceptions::TrapFrame).
    ///
    /// Host/generic fallback returns `0` immediately without executing user code.
    ///
    /// # Safety
    /// Caller guarantees `frame` describes a valid user context mapped in the
    /// active address space on the calling CPU.
    pub unsafe fn enter_user_frame(_frame: &crate::exceptions::TrapFrame) -> i32 {
        0
    }

    /// Exits user mode (parks on generic fallback).
    ///
    /// # Safety
    /// Must only be called during an active user-mode transition.
    pub unsafe fn exit_user_mode(_code: i32) -> ! {
        crate::barrier::park_cpu()
    }
}

/// SMP topology and secondary-CPU bring-up fallbacks.
pub mod smp {
    use core::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};

    /// Maximum supported logical CPUs.
    pub const MAX_CPUS: usize = 8;
    /// Secondary boot stack size constant.
    pub const SECONDARY_STACK_SIZE: usize = 16 * 1024;
    /// Inter-processor interrupt requesting a scheduler reschedule.
    pub const IPI_RESCHEDULE: u8 = 0;
    /// Inter-processor interrupt invoking a cross-CPU function call.
    pub const IPI_CALL_FUNC: u8 = 1;
    /// Inter-processor interrupt requesting a secondary CPU to stop userspace execution.
    pub const IPI_STOP: u8 = 2;

    const MAX_IPI_KINDS: usize = 4;

    /// Callback invoked when an inter-processor interrupt is dispatched on a CPU.
    pub type IpiHandlerFn = fn(usize);

    static IPI_HANDLERS: crate::spinlock::IrqSafeSpinLock<[Option<IpiHandlerFn>; MAX_IPI_KINDS]> =
        crate::spinlock::IrqSafeSpinLock::new([None; MAX_IPI_KINDS]);

    /// CPU cluster classification.
    #[repr(u8)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum CpuCluster {
        /// Unknown or homogeneous cluster.
        Unknown = 0,
        /// Efficiency cluster.
        Little = 1,
        /// Performance cluster.
        Big = 2,
    }

    impl CpuCluster {
        /// Converts a raw byte into [`CpuCluster`].
        pub const fn from_u8(v: u8) -> Self {
            match v {
                1 => Self::Little,
                2 => Self::Big,
                _ => Self::Unknown,
            }
        }
    }

    /// Logical CPU lifecycle state.
    #[repr(u8)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum CpuState {
        /// Offline.
        Offline = 0,
        /// Booting.
        Booting = 1,
        /// Online.
        Online = 2,
        /// Parked.
        Parked = 3,
    }

    /// Report returned by secondary CPU bring-up.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct SmpReport {
        /// Attempted CPU count.
        pub attempted: usize,
        /// Online CPU bitmask.
        pub online_mask: u64,
        /// Online CPU count.
        pub online_count: usize,
        /// Failure count.
        pub errors: usize,
    }

    /// Per-CPU bookkeeping slot.
    pub struct PerCpuData {
        state: AtomicU8,
        cluster: AtomicU8,
        /// Raw CPU ID register snapshot.
        pub mpidr: AtomicU64,
        /// Raw CPU model ID register snapshot.
        pub midr: AtomicU64,
        /// IRQ count.
        pub irq_count: AtomicU64,
        /// Tick count.
        pub tick_count: AtomicU64,
        /// Active task ID.
        pub current_task_id: AtomicU64,
    }

    impl PerCpuData {
        /// Creates a zeroed offline slot.
        pub const fn new() -> Self {
            Self {
                state: AtomicU8::new(CpuState::Offline as u8),
                cluster: AtomicU8::new(CpuCluster::Unknown as u8),
                mpidr: AtomicU64::new(0),
                midr: AtomicU64::new(0),
                irq_count: AtomicU64::new(0),
                tick_count: AtomicU64::new(0),
                current_task_id: AtomicU64::new(0),
            }
        }

        /// Returns CPU cluster.
        #[inline]
        pub fn cluster(&self) -> CpuCluster {
            CpuCluster::from_u8(self.cluster.load(Ordering::Acquire))
        }

        /// Sets CPU state.
        #[inline]
        pub fn set_state(&self, state: CpuState) {
            self.state.store(state as u8, Ordering::Release);
        }
    }

    impl Default for PerCpuData {
        fn default() -> Self {
            Self::new()
        }
    }

    /// Online CPU count global.
    pub static ONLINE_CPU_COUNT: AtomicUsize = AtomicUsize::new(1);
    /// Online CPU bitmask global.
    pub static ONLINE_CPU_MASK: AtomicU64 = AtomicU64::new(1);
    /// Per-CPU state array.
    pub static CPUS: [PerCpuData; MAX_CPUS] = [
        PerCpuData::new(),
        PerCpuData::new(),
        PerCpuData::new(),
        PerCpuData::new(),
        PerCpuData::new(),
        PerCpuData::new(),
        PerCpuData::new(),
        PerCpuData::new(),
    ];

    /// Secondary CPU entry callback type.
    pub type SecondaryEntryFn = fn(logical_id: usize, mpidr: u64) -> !;

    /// Returns the calling logical CPU index (`0` on fallback).
    #[inline]
    pub fn cpu_id() -> usize {
        0
    }

    /// Returns the number of online CPUs (`1` on fallback).
    #[inline]
    pub fn online_cpu_count() -> usize {
        ONLINE_CPU_COUNT.load(Ordering::Acquire)
    }

    /// Returns the online CPU bitmask.
    #[inline]
    pub fn online_cpu_mask() -> u64 {
        ONLINE_CPU_MASK.load(Ordering::Acquire)
    }

    /// Sends an inter-processor interrupt of `kind` to `target_cpu` (host fallback returns `false`).
    #[inline]
    pub fn send_ipi(_target_cpu: usize, _kind: u8) -> bool {
        false
    }

    /// Broadcasts an inter-processor interrupt of `kind` to all other online CPUs (host fallback no-op).
    #[inline]
    pub fn broadcast_ipi_others(_kind: u8) {}

    /// Executes `func(target_cpu)` on `target_cpu`.
    ///
    /// Host fallback invokes `func` inline if `target_cpu == cpu_id()`, otherwise returns `false`.
    #[inline]
    pub fn smp_call_function_single(target_cpu: usize, func: fn(usize)) -> bool {
        if target_cpu == cpu_id() {
            func(target_cpu);
            true
        } else {
            false
        }
    }

    /// Registers an IPI handler callback for `kind`.
    #[inline]
    pub fn register_ipi_handler(kind: u8, handler: fn(usize)) {
        let idx = usize::from(kind);
        if idx < MAX_IPI_KINDS {
            IPI_HANDLERS.lock()[idx] = Some(handler);
        }
    }

    /// Increments the IRQ counter on the calling logical CPU.
    #[inline]
    pub fn record_irq_on_current_cpu() {
        let id = cpu_id();
        if id < MAX_CPUS {
            CPUS[id].irq_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Increments the timer tick counter on the calling logical CPU.
    #[inline]
    pub fn record_tick_on_current_cpu() {
        let id = cpu_id();
        if id < MAX_CPUS {
            CPUS[id].tick_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records the active task ID on the calling logical CPU.
    #[inline]
    pub fn set_current_task_id(pid: u64) {
        let id = cpu_id();
        if id < MAX_CPUS {
            CPUS[id].current_task_id.store(pid, Ordering::Release);
        }
    }

    /// Masks affinity bits of a hardware CPU ID.
    #[inline]
    pub const fn mpidr_affinity_key(mpidr: u64) -> u64 {
        mpidr & 0x0000_00FF_00FF_FFFF
    }

    /// Sets secondary exception vector base (no-op fallback).
    pub fn set_secondary_vbar(_vbar_addr: usize) {}

    /// Uses the boot CPU's exception vectors for subsequently started CPUs (host no-op).
    pub fn inherit_secondary_exception_vectors() {}

    /// Registers a secondary CPU entry callback (no-op fallback).
    pub fn register_secondary_entry(_entry: SecondaryEntryFn) {}

    /// Returns secondary trampoline address (`0` on fallback).
    pub fn secondary_entry_addr() -> usize {
        0
    }

    /// Brings up secondary CPUs (no-op fallback reporting CPU0 online).
    pub fn bring_up_secondaries(
        _psci: &crate::psci::PsciClient,
        _boot_mpidr: u64,
        _target_mpidrs: &[u64],
        _timeout_us_per_cpu: u64,
        _delay_us: fn(u64),
    ) -> SmpReport {
        SmpReport {
            attempted: 0,
            online_mask: 1,
            online_count: 1,
            errors: 0,
        }
    }

    /// Cross-CPU monotonic timestamp signal.
    #[repr(align(128))]
    pub struct BootSignal(AtomicU64);

    impl BootSignal {
        /// Creates an unpublished signal.
        pub const fn new() -> Self {
            Self(AtomicU64::new(0))
        }

        /// Publishes a timestamp value.
        pub fn publish(&self, value: u64) {
            self.0.store(value, Ordering::Release);
        }

        /// Reads the signal.
        pub fn sample(&self) -> u64 {
            self.load()
        }

        /// Loads the signal with acquire ordering.
        pub fn load(&self) -> u64 {
            self.0.load(Ordering::Acquire)
        }

        /// Checks whether another CPU is advancing the signal (`false` on fallback).
        pub fn advancing(&self) -> bool {
            false
        }
    }

    impl Default for BootSignal {
        fn default() -> Self {
            Self::new()
        }
    }
}

/// Power, reset, idle, and debug-trap fallbacks.
pub mod power {
    /// Configures firmware reset method (returns `false` on fallback).
    pub fn set_reset_method(_method: &str) -> bool {
        false
    }

    /// Resets the system (parks on fallback).
    pub fn system_reset() -> ! {
        park_cpu()
    }

    /// Powers off the system (parks on fallback).
    pub fn system_off() -> ! {
        park_cpu()
    }

    /// Idles the calling CPU briefly.
    #[inline]
    pub fn idle_cpu() {
        crate::barrier::wfi();
    }

    /// Parks the calling CPU permanently.
    #[inline]
    pub fn park_cpu() -> ! {
        crate::barrier::park_cpu()
    }

    /// Emits a debug breakpoint (no-op on fallback).
    #[inline]
    pub fn debug_break() {}
}

/// Early boot metadata and generic boot hooks.
pub mod boot {
    /// Boot metadata handed to `kernel_entry`.
    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub struct BootInfo {
        /// Pointer to device tree blob (0 if absent).
        pub dtb_ptr: usize,
        /// Boot argument 1.
        pub x1: usize,
        /// Boot argument 2.
        pub x2: usize,
        /// Boot argument 3.
        pub x3: usize,
        /// Entry privilege level.
        pub entry_el: u8,
        /// Boot CPU hardware ID.
        pub mpidr: u64,
        /// Boot CPU model ID.
        pub midr: u64,
    }

    impl BootInfo {
        /// Returns an empty zeroed [`BootInfo`].
        pub const fn empty() -> Self {
            Self {
                dtb_ptr: 0,
                x1: 0,
                x2: 0,
                x3: 0,
                entry_el: 1,
                mpidr: 0,
                midr: 0,
            }
        }

        /// Returns the DTB physical pointer.
        #[inline]
        pub const fn dtb_ptr(&self) -> usize {
            self.dtb_ptr
        }

        /// Returns the boot CPU ID.
        #[inline]
        pub const fn cpu_id(&self) -> u64 {
            self.mpidr
        }

        /// Returns the boot CPU model identifier.
        #[inline]
        pub const fn cpu_info(&self) -> u64 {
            self.midr
        }

        /// Returns the entry privilege level.
        #[inline]
        pub const fn privilege_level(&self) -> u8 {
            self.entry_el
        }
    }

    pub use crate::barrier::park_cpu;

    /// Performs early architecture initialization (no-op fallback).
    pub fn early_init() {}
}

/// Firmware SMC/HVC call stubs for non-ARM targets.
pub mod smccc {
    /// Firmware call conduit.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Conduit {
        /// Secure Monitor Call.
        Smc,
        /// Hypervisor Call.
        Hvc,
    }

    /// Result registers from an SMCCC call.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct SmcccResult {
        /// Return register 0.
        pub x0: u64,
        /// Return register 1.
        pub x1: u64,
        /// Return register 2.
        pub x2: u64,
        /// Return register 3.
        pub x3: u64,
    }

    /// Stub SMC call returning zeroed registers.
    pub fn smc_call(_a0: u64, _a1: u64, _a2: u64, _a3: u64) -> SmcccResult {
        SmcccResult::default()
    }

    /// Stub HVC call returning zeroed registers.
    pub fn hvc_call(_a0: u64, _a1: u64, _a2: u64, _a3: u64) -> SmcccResult {
        SmcccResult::default()
    }
}

/// Firmware PSCI client stubs for non-ARM targets.
pub mod psci {
    pub use crate::smccc::{hvc_call, smc_call, Conduit, SmcccResult};

    /// PSCI function IDs.
    pub mod fid {
        /// `PSCI_SYSTEM_OFF`.
        pub const PSCI_SYSTEM_OFF: u64 = 0x8400_0008;
        /// `PSCI_SYSTEM_RESET`.
        pub const PSCI_SYSTEM_RESET: u64 = 0x8400_0009;
    }

    /// PSCI error codes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum PsciError {
        /// Not supported.
        NotSupported,
        /// Invalid parameters.
        InvalidParams,
    }

    /// Stub PSCI client.
    #[derive(Clone, Copy, Debug)]
    pub struct PsciClient {
        conduit: Conduit,
    }

    impl PsciClient {
        /// Creates a stub client for `conduit`.
        pub const fn new(conduit: Conduit) -> Self {
            Self { conduit }
        }

        /// Parses a DT method string (`"smc"` or `"hvc"`).
        pub fn from_method_str(method: &str) -> Option<Self> {
            match method {
                "smc" => Some(Self::new(Conduit::Smc)),
                "hvc" => Some(Self::new(Conduit::Hvc)),
                _ => None,
            }
        }

        /// Returns the configured conduit.
        pub const fn conduit(self) -> Conduit {
            self.conduit
        }

        /// Stub reset call (parks CPU).
        pub fn system_reset(self) -> ! {
            crate::barrier::park_cpu()
        }

        /// Stub power-off call (parks CPU).
        pub fn system_off(self) -> ! {
            crate::barrier::park_cpu()
        }
    }
}

/// Reset-conduit storage stub.
pub mod psci_ctl {
    use crate::psci::{Conduit, PsciClient};

    /// Records the reset client (no-op fallback).
    pub fn set_reset_client(_psci: PsciClient) {}

    /// Returns a stub reset client.
    pub fn reset_client() -> PsciClient {
        PsciClient::new(Conduit::Hvc)
    }
}

/// Generic interrupt controller interface stub.
pub mod gic {
    /// Spurious IRQ identifier.
    pub const SPURIOUS_IRQ_ID: u32 = 1023;

    /// Interrupt trigger mode.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum TriggerMode {
        /// Level-sensitive active high.
        LevelHigh,
        /// Edge-triggered rising edge.
        EdgeRising,
    }

    /// Stub interrupt controller handle.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Gic;

    /// Platform-independent interrupt controller interface.
    pub trait InterruptController {
        /// Initializes distributor.
        fn init_distributor(&self);
        /// Initializes CPU interface.
        fn init_cpu_interface(&self);
        /// Enables `intid`.
        fn enable_irq(&self, intid: u32);
        /// Disables `intid`.
        fn disable_irq(&self, intid: u32);
        /// Sets priority for `intid`.
        fn set_priority(&self, intid: u32, priority: u8);
        /// Sets trigger mode for `intid`.
        fn set_trigger(&self, intid: u32, mode: TriggerMode);
        /// Sets target CPU for `intid`.
        fn set_target_cpu(&self, intid: u32, target: u64);
        /// Acknowledges an interrupt.
        fn acknowledge_irq(&self) -> u32;
        /// Signals EOI for `intid`.
        fn end_of_irq(&self, intid: u32);
    }
}

/// Generic IRQ hook registration stubs.
pub mod irq {
    use crate::exceptions::TrapFrame;

    /// Callbacks supplied by kernel tick and watchdog subsystems.
    pub struct IrqHooks {
        /// Active periodic tick interval in ms.
        pub interval_ms: fn() -> Option<u64>,
        /// Preemptive tick callback.
        pub on_preempt_tick: fn(&mut TrapFrame),
        /// Watchdog abort predicate.
        pub aborted: fn() -> bool,
        /// Clear watchdog abort state.
        pub clear_abort: fn(),
        /// Record timer storm abort.
        pub timer_storm: fn(),
        /// Evaluate watchdog tick.
        pub check_tick: fn(valid: bool, from_user: bool, probing: bool) -> u8,
        /// Handle watchdog abort.
        pub abort_tick: fn(frame: &mut TrapFrame, reason: u8, probing: bool, from_user: bool),
        /// Watchdog re-arm period in ms.
        pub watchdog_tick_ms: u64,
        /// Continue abort code.
        pub abort_none: u8,
        /// Timer storm abort code.
        pub abort_timer_storm: u8,
    }

    /// Registers IRQ hooks (no-op fallback).
    pub fn register_hooks(_hooks: &'static IrqHooks) {}

    /// Returns whether the timer IRQ route has been verified (`false` on fallback).
    pub fn verified() -> bool {
        false
    }

    /// Starts watchdog timer (stub returns `false`).
    pub fn start_watchdog(_ms: u64) -> bool {
        false
    }

    /// Starts periodic scheduler tick (stub returns `false`).
    pub fn start_periodic(_interval: u64) -> bool {
        false
    }

    /// Stops timer (no-op fallback).
    pub fn stop_timer() {}

    /// Waits in the kernel for at most about `us` microseconds.
    pub fn idle_us(us: u64) {
        crate::timer::delay_us(us);
    }

    /// Returns valid timer tick count (`0` on fallback).
    pub fn irq_tick_count() -> usize {
        0
    }
}

pub use boot::BootInfo;
pub use context::TaskContext;
pub use exceptions::{ExceptionSource, TrapFrame};
pub use gic::{Gic, InterruptController, TriggerMode, SPURIOUS_IRQ_ID};
pub use once::Once;
pub use psci::{Conduit, PsciClient, PsciError, SmcccResult};
pub use smp::{
    bring_up_secondaries, broadcast_ipi_others, cpu_id, mpidr_affinity_key, online_cpu_count,
    online_cpu_mask, record_irq_on_current_cpu, record_tick_on_current_cpu, register_ipi_handler,
    secondary_entry_addr, send_ipi, set_current_task_id, set_secondary_vbar,
    smp_call_function_single, SmpReport, IPI_CALL_FUNC, IPI_RESCHEDULE, IPI_STOP, MAX_CPUS,
    ONLINE_CPU_COUNT, ONLINE_CPU_MASK, SECONDARY_STACK_SIZE,
};
pub use spinlock::{IrqSafeSpinLock, SpinLock};
pub use usermode::{
    enter_user_frame, enter_user_mode, enter_user_mode_with_spsr, exit_user_mode, set_user_ttbr0,
};
