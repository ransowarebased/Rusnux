//! Independent page tables and fixed physical slots on small EFI VMs.
use core::{arch::asm, ptr::addr_of_mut};
pub const BASE: usize = 1 << 32;
pub const SIZE: usize = 20 << 20;
pub const END: usize = BASE + SIZE;
pub const PAGE: usize = 4096;
const NX: u64 = 1 << 63;

#[repr(C, align(4096))]
struct Pages<T>(T);
pub const SLOTS: usize = 5;
static mut RAM: [Pages<[u8; SIZE]>; SLOTS] = [const { Pages([0; SIZE]) }; SLOTS];
static mut TABLES: [Pages<[[u64; 512]; 17]>; SLOTS] = [const { Pages([[0; 512]; 17]) }; SLOTS];

pub struct Space {
    root: usize,
    ram: &'static mut [u8],
    pt: &'static mut [u64],
}
impl Space {
    /// Called once per distinct slot, with interrupts masked and EFI identity mappings still active.
    pub unsafe fn install(slot: usize) -> Self {
        let ram = unsafe { &mut *addr_of_mut!(RAM[slot].0) };
        let t = unsafe { &mut *addr_of_mut!(TABLES[slot].0) };
        let root = t.as_ptr() as usize;
        let table = |n: usize| (root + n * PAGE) as u64 | 7;
        let sp: usize;
        unsafe { asm!("mov {}, rsp",out(reg) sp) };
        assert!(sp < BASE && root + size_of_val(t) <= BASE && ram.as_ptr() as usize + SIZE <= BASE);
        t[0][0] = table(1);
        // Identity-map the low 4 GiB for kernel use only.
        for i in 0..4 {
            t[1][i] = table(i + 2) & !4;
            for j in 0..512 {
                t[i + 2][j] = (((i * 512 + j) << 21) as u64) | 0x83;
            }
        }
        t[1][4] = table(6);
        for i in 0..10 {
            t[6][i] = table(7 + i);
        }
        let pt = t[7..].as_flattened_mut();
        unsafe { asm!("mov cr3, {}",in(reg) root,options(nostack)) };
        Self { root, ram, pt }
    }
    pub fn activate(&self) {
        unsafe { asm!("mov cr3, {}",in(reg) self.root,options(nostack)) }
    }
    pub fn fork_from(&mut self, parent: &Space) {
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
    pub fn put(&mut self, addr: usize, data: &[u8]) -> Result<(), isize> {
        self.user(addr, data.len(), true)
            .ok_or(-14isize)?
            .copy_from_slice(data);
        Ok(())
    }
    pub fn get<const N: usize>(&mut self, addr: usize) -> Result<[u8; N], isize> {
        Ok(self
            .user(addr, N, false)
            .ok_or(-14isize)?
            .try_into()
            .unwrap())
    }
    pub fn reset(&mut self) {
        for (i, pte) in self.pt.iter_mut().enumerate() {
            if *pte != 0 {
                self.ram[i * PAGE..(i + 1) * PAGE].fill(0);
                *pte = 0
            }
        }
        unsafe { asm!("mov rax, cr3","mov cr3, rax",out("rax") _) };
    }
    pub fn bytes(&mut self, addr: usize, len: usize) -> Option<&mut [u8]> {
        let i = addr.checked_sub(BASE)?;
        self.ram.get_mut(i..i.checked_add(len)?)
    }
    pub fn user(&mut self, addr: usize, len: usize, write: bool) -> Option<&mut [u8]> {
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
    pub fn map(&mut self, addr: usize, len: usize, prot: usize) -> Option<()> {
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
            unsafe { asm!("invlpg [{}]",in(reg) (BASE+n*PAGE),options(nostack)) };
        }
        Some(())
    }
}
