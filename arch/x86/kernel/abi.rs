use super::*;
use core::arch::x86_64::{__cpuid, _rdtsc};

#[derive(Clone, Copy)]
pub(crate) struct Clock {
    epoch: u64,
    start: u64,
    hz: u64,
}
impl Clock {
    /// Samples wall-clock time and calibrates the TSC before `ExitBootServices`.
    ///
    /// # Safety
    /// `time` and `stall` must be valid UEFI runtime/boot services callbacks.
    pub(crate) unsafe fn start(
        time: unsafe extern "efiapi" fn(*mut u16, usize) -> usize,
        stall: unsafe extern "efiapi" fn(usize) -> usize,
    ) -> Self {
        let mut data = [0u16; 8];
        // SAFETY: this firmware callback receives space for a complete EFI_TIME.
        let ok = unsafe { time(data.as_mut_ptr(), 0) } == 0;
        // SAFETY: the boot CPU supports RDTSC at CPL0.
        let start = unsafe { _rdtsc() };
        // SAFETY: the boot services table still owns this function pointer.
        unsafe { stall(20000) };
        // SAFETY: the same CPU measures the interval across the firmware delay.
        let hz = (unsafe { _rdtsc() } - start) * 50;
        let y = u64::from(data[0]);
        let m = u64::from(data[1] & 255);
        let day = u64::from(data[1] >> 8);
        let leap = |n: u64| n % 4 == 0 && (n % 100 != 0 || n % 400 == 0);
        let mut days = 0;
        if ok && (1970..=9999).contains(&y) && (1..=12).contains(&m) && day > 0 {
            for n in 1970..y {
                days += 365 + u64::from(leap(n));
            }
            days += [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334][m as usize - 1] + day
                - 1
                + u64::from(m > 2 && leap(y));
        }
        let epoch = days * 86400
            + u64::from(data[2] & 255) * 3600
            + u64::from(data[2] >> 8) * 60
            + u64::from(data[3] & 255);
        Self {
            epoch,
            start,
            hz: hz.max(1),
        }
    }
    #[cfg(feature = "disk-root")]
    pub(crate) fn timeout(&self) -> u64 {
        self.hz.saturating_mul(5)
    }
    #[cfg(feature = "disk-root")]
    pub(crate) fn seconds(&self) -> u32 {
        (self.epoch + self.ns() / 1_000_000_000) as u32
    }
    #[cfg(feature = "disk-root")]
    pub(super) fn gettimeofday(
        &self,
        vm: &mut Space,
        tv: usize,
        tz: usize,
    ) -> Result<usize, isize> {
        let ns = self.ns();
        if tv != 0 {
            let val = rusnux_uapi::types::Timeval {
                tv_sec: (self.epoch + ns / 1_000_000_000) as i64,
                tv_usec: (ns / 1000 % 1_000_000) as i64,
            };
            let buf = vm.user(tv, 16, true).ok_or(Errno::EFAULT.as_isize())?;
            buf[..8].copy_from_slice(&val.tv_sec.to_le_bytes());
            buf[8..].copy_from_slice(&val.tv_usec.to_le_bytes());
        }
        if tz != 0 {
            vm.put(tz, &[0; 8])?
        }
        Ok(0)
    }
    pub(crate) fn ns(&self) -> u64 {
        // SAFETY: the boot CPU reads its calibrated TSC at CPL0.
        let ticks = unsafe { _rdtsc() }.wrapping_sub(self.start);
        (u128::from(ticks) * 1_000_000_000 / u128::from(self.hz)) as u64
    }
    pub(crate) fn read(&self, vm: &mut Space, id: usize, p: usize) -> Result<usize, isize> {
        let epoch = match id {
            0 | 5 => self.epoch,
            1 | 4 | 6 | 7 => 0,
            _ => return Err(Errno::EINVAL.as_isize()),
        };
        let ns = self.ns();
        let val = rusnux_uapi::types::Timespec {
            tv_sec: (epoch + ns / 1_000_000_000) as i64,
            tv_nsec: (ns % 1_000_000_000) as i64,
        };
        let mut ts = [0; 16];
        ts[..8].copy_from_slice(&val.tv_sec.to_le_bytes());
        ts[8..].copy_from_slice(&val.tv_nsec.to_le_bytes());
        vm.put(p, &ts)?;
        Ok(0)
    }
}

/// Converts a kernel-internal [`rusnux_uapi::types::Stat`] into the 144-byte
/// x86-64 `struct stat` ABI layout and copies it into user memory.
pub(super) fn write_stat(
    vm: &mut Space,
    dst: usize,
    st: rusnux_uapi::types::Stat,
) -> Result<usize, isize> {
    use rusnux_uapi::asm_x86::stat::Stat as X86Stat;
    const STAT_SIZE: usize = core::mem::size_of::<X86Stat>();
    const _: () = assert!(STAT_SIZE == 144);
    let x86 = X86Stat::from(st);
    let dst_bytes = vm.user(dst, STAT_SIZE, true).ok_or(Errno::EFAULT.as_isize())?;
    // SAFETY: `X86Stat` is `#[repr(C)]` with explicit padding covering all
    // 144 bytes (verified by compile-time assertions in `rusnux_uapi::asm_x86::stat`).
    let src = unsafe {
        core::slice::from_raw_parts(core::ptr::from_ref::<X86Stat>(&x86).cast::<u8>(), STAT_SIZE)
    };
    dst_bytes.copy_from_slice(src);
    Ok(0)
}

pub(crate) fn random(dst: &mut [u8]) -> Result<usize, isize> {
    if __cpuid(1).ecx & (1 << 30) == 0 {
        return Err(Errno::EAGAIN.as_isize());
    }
    for block in dst.chunks_mut(8) {
        let mut ok = 0u8;
        let mut word: u64 = 0;
        for _ in 0..16 {
            // SAFETY: CPUID confirmed RDRAND support. Carry reports success.
            unsafe {
                core::arch::asm!("rdrand {}","setc {}",out(reg)word,out(reg_byte)ok,options(nostack))
            }
            if ok != 0 {
                break;
            }
        }
        if ok == 0 {
            return Err(Errno::EAGAIN.as_isize());
        }
        block.copy_from_slice(&word.to_le_bytes()[..block.len()]);
    }
    Ok(dst.len())
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Registration {
    pub robust: usize,
    pub rseq: usize,
    signature: usize,
    pub clear_tid: usize,
}
impl Registration {
    pub(crate) fn register(
        &mut self,
        vm: &mut Space,
        p: usize,
        len: usize,
        flags: usize,
        sig: usize,
    ) -> Result<usize, isize> {
        let einval = Errno::EINVAL.as_isize();
        if len != 32 || p == 0 || p % 32 != 0 || flags > 1 {
            return Err(einval);
        }
        if flags == 1 {
            if self.rseq != p {
                return Err(einval);
            }
            if self.signature != sig {
                return Err(Errno::EPERM.as_isize());
            }
            vm.put(p, &[0, 0, 0, 0, 255, 255, 255, 255])?;
            self.rseq = 0;
        } else {
            if self.rseq != 0 {
                return Err(Errno::EBUSY.as_isize());
            }
            let area = vm.user(p, len, true).ok_or(Errno::EFAULT.as_isize())?;
            area[..8].fill(0);
            self.rseq = p;
            self.signature = sig;
        }
        Ok(0)
    }
    /// Interrupt an active rseq critical section on a preemptive switch.
    /// A single vCPU keeps both CPU identifiers at zero.
    pub(crate) fn preempt(&self, vm: &mut Space, ip: &mut usize) -> Result<(), isize> {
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
            return Err(Errno::EINVAL.as_isize());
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
                return Err(Errno::EINVAL.as_isize());
            }
            *ip = abort;
        }
        Ok(())
    }
    pub(crate) fn release(&self, vm: &mut Space, pid: usize) {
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
