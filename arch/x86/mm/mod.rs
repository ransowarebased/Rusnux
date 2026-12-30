//! Independent page tables and fixed physical slots on small EFI VMs.
use core::{arch::asm, cell::UnsafeCell};
#[cfg(feature = "disk-root")]
pub(crate) mod init;
pub(crate) const BASE: usize = 1 << 32;
pub(crate) const SIZE: usize = if cfg!(feature = "disk-root") {
    36 << 20
} else {
    20 << 20
};
// One last-level table maps 2 MiB. The first seven tables cover the
// kernel identity mapping and the upper levels of the user mapping.
const LEAF_TABLES: usize = SIZE >> 21;
const TABLE_COUNT: usize = 7 + LEAF_TABLES;
pub(crate) const END: usize = BASE + SIZE;
pub(crate) const PAGE: usize = 4096;
const NX: u64 = 1 << 63;

#[repr(C, align(4096))]
struct Pages<T>(T);

#[repr(transparent)]
pub(super) struct StaticPages<T>(UnsafeCell<Pages<T>>);

impl<T> StaticPages<T> {
    pub(super) const fn new(value: T) -> Self {
        Self(UnsafeCell::new(Pages(value)))
    }

    pub(super) fn as_ptr(&self) -> *mut T {
        self.0.get().cast::<T>()
    }
}

// SAFETY: Each backing array slot is claimed once on the sole CPU during early boot:
// page tables and RAM by distinct `Space::install(slot)` calls, heap by `init::run`,
// and kernel stack by `init::enter`.
unsafe impl<T> Sync for StaticPages<T> {}

pub(crate) const SLOTS: usize = 5;
// execve builds a replacement image before discarding the old mappings.
const SPACES: usize = SLOTS + cfg!(feature = "disk-root") as usize;
static RAM: [StaticPages<[u8; SIZE]>; SPACES] = [const { StaticPages::new([0; SIZE]) }; SPACES];
static TABLES: [StaticPages<[[u64; 512]; TABLE_COUNT]>; SPACES] =
    [const { StaticPages::new([[0; 512]; TABLE_COUNT]) }; SPACES];

pub(crate) struct Space {
    root: usize,
    ram: &'static mut [u8],
    pt: &'static mut [u64],
}
impl Space {
    /// Initializes and activates the page tables for a distinct address-space slot.
    ///
    /// # Safety
    /// Must be called once per distinct `slot` with interrupts masked and EFI
    /// identity mappings still active.
    pub(crate) unsafe fn install(slot: usize) -> Self {
        // SAFETY: install is called exactly once per backing slot.
        let ram = unsafe { &mut *RAM[slot].as_ptr() };
        // SAFETY: the same slot uniquely owns these page-aligned tables.
        let t = unsafe { &mut *TABLES[slot].as_ptr() };
        let root = t.as_ptr() as usize;
        let table = |n: usize| (root + n * PAGE) as u64 | 7;
        let sp: usize;
        // SAFETY: reading the boot stack pointer does not modify the stack.
        unsafe { asm!("mov {}, rsp",out(reg) sp) };
        assert!(sp < BASE && root + size_of_val(t) <= BASE && ram.as_ptr() as usize + SIZE <= BASE);
        t[0][0] = table(1);
        // Identity-map the low 4 GiB for kernel use only.
        for i in 0..4 {
            t[1][i] = table(i + 2) & !4;
            for (j, entry) in t[i + 2].iter_mut().enumerate() {
                *entry = (((i * 512 + j) << 21) as u64) | 0x83;
            }
        }
        t[1][4] = table(6);
        for (i, entry) in t[6].iter_mut().enumerate().take(LEAF_TABLES) {
            *entry = table(7 + i);
        }
        let pt = t[7..].as_flattened_mut();
        // SAFETY: the new PML4 maps the stack, kernel and all low device addresses.
        unsafe { asm!("mov cr3, {}",in(reg) root,options(nostack)) };
        Self { root, ram, pt }
    }
    pub(crate) fn activate(&self) {
        // SAFETY: this root remains allocated and maps the running kernel identically.
        unsafe { asm!("mov cr3, {}",in(reg) self.root,options(nostack)) }
    }
    pub(crate) fn fork_from(&mut self, parent: &Space) {
        for (i, &pte) in parent.pt.iter().enumerate() {
            let at = i * PAGE;
            if self.pt[i] != 0 && pte == 0 {
                self.ram[at..at + PAGE].fill(0)
            }
            self.pt[i] = if pte == 0 {
                0
            } else {
                self.ram[at..at + PAGE].copy_from_slice(&parent.ram[at..at + PAGE]);
                (self.ram.as_ptr() as usize + at) as u64 | (pte & (NX | 0xfff))
            };
        }
    }
    pub(crate) fn put(&mut self, addr: usize, data: &[u8]) -> Result<(), isize> {
        self.user(addr, data.len(), true)
            .ok_or(rusnux_uapi::errno::Errno::EFAULT.as_isize())?
            .copy_from_slice(data);
        Ok(())
    }
    pub(crate) fn get<const N: usize>(&mut self, addr: usize) -> Result<[u8; N], isize> {
        Ok(self
            .user(addr, N, false)
            .ok_or(rusnux_uapi::errno::Errno::EFAULT.as_isize())?
            .try_into()
            .unwrap())
    }
    pub(crate) fn reset(&mut self) {
        for (i, pte) in self.pt.iter_mut().enumerate() {
            if *pte != 0 {
                self.ram[i * PAGE..(i + 1) * PAGE].fill(0);
                *pte = 0
            }
        }
        // SAFETY: the active root is valid. Reloading CR3 flushes old user translations.
        unsafe { asm!("mov rax, cr3","mov cr3, rax",out("rax") _) };
    }
    pub(crate) fn bytes(&mut self, addr: usize, len: usize) -> Option<&mut [u8]> {
        let i = addr.checked_sub(BASE)?;
        self.ram.get_mut(i..i.checked_add(len)?)
    }
    pub(crate) fn user(&mut self, addr: usize, len: usize, write: bool) -> Option<&mut [u8]> {
        let i = addr.checked_sub(BASE)?;
        let end = i.checked_add(len)?;
        let flags = if write { 7 } else { 5 };
        if !self
            .pt
            .get(i / PAGE..end.div_ceil(PAGE))?
            .iter()
            .all(|p| p & flags == flags)
        {
            return None;
        }
        self.bytes(addr, len)
    }
    pub(crate) fn map(&mut self, addr: usize, len: usize, prot: usize) -> Option<()> {
        let i = addr.checked_sub(BASE)?;
        let end = i.checked_add(len)?;
        if end > SIZE || prot > 7 || len == 0 {
            return None;
        }
        let first = i / PAGE;
        for n in first..end.div_ceil(PAGE) {
            let pa = self.ram.as_ptr() as usize + n * PAGE;
            self.pt[n] = if prot == 0 {
                0
            } else {
                pa as u64 | 5 | (prot as u64 & 2) | if prot & 4 == 0 { NX } else { 0 }
            };
            // SAFETY: the checked page index lies within this canonical user mapping.
            unsafe { asm!("invlpg [{}]",in(reg) (BASE+n*PAGE),options(nostack)) };
        }
        Some(())
    }
}
