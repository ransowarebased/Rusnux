use super::*;
use core::arch::x86_64::{__cpuid, _rdtsc};

#[derive(Clone, Copy)]
pub struct Clock {
    epoch: u64,
    start: u64,
    hz: u64,
}
impl Clock {
    pub unsafe fn start(
        time: unsafe extern "efiapi" fn(*mut u16, usize) -> usize,
        stall: unsafe extern "efiapi" fn(usize) -> usize,
    ) -> Self {
        let mut data = [0u16; 8];
        let ok = unsafe { time(data.as_mut_ptr(), 0) } == 0;
        let start = unsafe { _rdtsc() };
        unsafe { stall(20000) };
        let hz = (unsafe { _rdtsc() } - start) * 50;
        let y = data[0] as u64;
        let m = (data[1] & 255) as u64;
        let day = (data[1] >> 8) as u64;
        let leap = |n: u64| n % 4 == 0 && (n % 100 != 0 || n % 400 == 0);
        let mut days = 0;
        if ok && (1970..=9999).contains(&y) && (1..=12).contains(&m) && day > 0 {
            for n in 1970..y {
                days += 365 + leap(n) as u64;
            }
            days += [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334][m as usize - 1] + day
                - 1
                + (m > 2 && leap(y)) as u64;
        }
        let epoch = days * 86400
            + (data[2] & 255) as u64 * 3600
            + (data[2] >> 8) as u64 * 60
            + (data[3] & 255) as u64;
        Self {
            epoch,
            start,
            hz: hz.max(1),
        }
    }
    pub fn ns(&self) -> u64 {
        let ticks = unsafe { _rdtsc() }.wrapping_sub(self.start);
        (ticks as u128 * 1_000_000_000 / self.hz as u128) as u64
    }
    pub fn read(&self, vm: &mut Space, id: usize, p: usize) -> Result<usize, isize> {
        let epoch = match id {
            0 | 5 => self.epoch,
            1 | 4 | 6 | 7 => 0,
            _ => return Err(-22),
        };
        let ns = self.ns();
        let mut ts = [0; 16];
        ts[..8].copy_from_slice(&(epoch + ns / 1_000_000_000).to_le_bytes());
        ts[8..].copy_from_slice(&(ns % 1_000_000_000).to_le_bytes());
        vm.put(p, &ts)?;
        Ok(0)
    }
}

pub fn random(dst: &mut [u8]) -> Result<usize, isize> {
    if __cpuid(1).ecx & (1 << 30) == 0 {
        return Err(-11);
    }
    for block in dst.chunks_mut(8) {
        let mut ok = 0u8;
        let mut word: u64 = 0;
        for _ in 0..16 {
            unsafe {
                core::arch::asm!("rdrand {}","setc {}",out(reg)word,out(reg_byte)ok,options(nostack))
            }
            if ok != 0 {
                break;
            }
        }
        if ok == 0 {
            return Err(-11);
        }
        block.copy_from_slice(&word.to_le_bytes()[..block.len()]);
    }
    Ok(dst.len())
}

#[derive(Clone, Copy, Default)]
pub struct Registration {
    pub robust: usize,
    pub rseq: usize,
    signature: usize,
    pub clear_tid: usize,
}
impl Registration {
    pub fn register(
        &mut self,
        vm: &mut Space,
        p: usize,
        len: usize,
        flags: usize,
        sig: usize,
    ) -> Result<usize, isize> {
        if len != 32 || p == 0 || p % 32 != 0 || flags > 1 {
            return Err(-22);
        }
        if flags == 1 {
            if self.rseq != p {
                return Err(-22);
            }
            if self.signature != sig {
                return Err(-1);
            }
            vm.put(p, &[0, 0, 0, 0, 255, 255, 255, 255])?;
            self.rseq = 0;
        } else {
            if self.rseq != 0 {
                return Err(-16);
            }
            let area = vm.user(p, len, true).ok_or(-14isize)?;
            area[..8].fill(0);
            self.rseq = p;
            self.signature = sig;
        }
        Ok(0)
    }
    /// Interrupt an active rseq critical section on a preemptive switch.
    /// A single vCPU keeps both CPU identifiers at zero.
    pub fn preempt(&self, vm: &mut Space, ip: &mut usize) -> Result<(), isize> {
        if self.rseq == 0 {
            return Ok(());
        }
        let ptr = usize::from_le_bytes(vm.get(self.rseq + 8)?);
        if ptr == 0 {
            return Ok(());
        }
        let desc = vm.get::<32>(ptr)?;
        let word = |i: usize| usize::from_le_bytes(desc[i..i + 8].try_into().unwrap());
        if word(0) & 0xffffffff != 0 {
            return Err(-22);
        }
        let flags = (word(0) >> 32) | u32::from_le_bytes(vm.get(self.rseq + 16)?) as usize;
        let (start, len, abort) = (word(8), word(16), word(24));
        let active = ip.wrapping_sub(start) < len;
        if active && flags & 1 != 0 {
            return Ok(());
        }
        vm.put(self.rseq + 8, &[0; 8])?;
        if active {
            if !(BASE..END).contains(&abort)
                || u32::from_le_bytes(vm.get(abort - 4)?) != self.signature as u32
            {
                return Err(-22);
            }
            *ip = abort;
        }
        Ok(())
    }
    pub fn release(&self, vm: &mut Space, pid: usize) {
        if self.clear_tid != 0 {
            let _ = vm.put(self.clear_tid, &[0; 4]);
        }
        if self.robust == 0 {
            return;
        }
        let Ok(head) = vm.get::<24>(self.robust) else {
            return;
        };
        let mut item = usize::from_le_bytes(head[..8].try_into().unwrap());
        let offset = usize::from_le_bytes(head[8..16].try_into().unwrap());
        for _ in 0..2048 {
            if item == self.robust || item == 0 {
                break;
            }
            let addr = item.wrapping_add(offset);
            let Ok(value) = vm.get::<4>(addr) else { break };
            let v = u32::from_le_bytes(value);
            if v & 0x3fffffff == pid as u32 {
                let _ = vm.put(addr, &((v & 0x80000000) | 0x40000000).to_le_bytes());
            }
            let Ok(next) = vm.get::<8>(item) else { break };
            item = usize::from_le_bytes(next);
        }
    }
}
