#![no_std]
//! Polled AHCI transport for one non-queued command per port.
//! Requires coherent DMA and identity-mapped, low physical memory.
extern crate alloc;
use alloc::vec;
use core::{
    hint::spin_loop,
    ptr,
    sync::atomic::{fence, Ordering},
};
use rusnux_block::{BlockDevice, StorageError as Error};
type Result<T> = core::result::Result<T, Error>;

const CMD: usize = 0x18;
const IS: usize = 0x10;
const TFD: usize = 0x20;
const SERR: usize = 0x30;
const CI: usize = 0x38;
const TFES: u32 = 1 << 30;
const FB: usize = 1024;
const TABLE: usize = 1280;
const DATA: usize = 4096;
const CHUNK: usize = 32 * 1024;

#[derive(Clone, Copy)]
struct Regs {
    base: usize,
    ticks: fn() -> u64,
    timeout: u64,
}
impl Regs {
    fn read(self, reg: usize) -> u32 {
        // SAFETY: the controller constructor requires a mapped AHCI BAR.
        unsafe { ptr::read_volatile((self.base + reg) as *const u32) }
    }
    fn write(self, reg: usize, val: u32) {
        // SAFETY: the exclusively owned BAR is mapped for the controller lifetime.
        unsafe { ptr::write_volatile((self.base + reg) as *mut u32, val) }
    }
    fn wait(self, condition: impl Fn() -> bool) -> Result<()> {
        let start = (self.ticks)();
        while !condition() {
            if (self.ticks)().wrapping_sub(start) >= self.timeout {
                return Err(Error::Timeout);
            }
            spin_loop();
        }
        Ok(())
    }
    fn stop(self) -> Result<()> {
        self.write(CMD, self.read(CMD) & !1);
        self.wait(|| self.read(CMD) & (1 << 15) == 0)?;
        self.write(CMD, self.read(CMD) & !16);
        self.wait(|| self.read(CMD) & (1 << 14) == 0)
    }
    fn start(self, packet: bool) {
        self.write(IS, u32::MAX);
        self.write(SERR, u32::MAX);
        let cmd = self.read(CMD) | 16;
        self.write(
            CMD,
            if packet {
                cmd | 1 << 24
            } else {
                cmd & !(1 << 24)
            },
        );
        self.write(CMD, self.read(CMD) | 1);
    }
}

/// AHCI host bus adapter. Ports are claimed once and never shared.
pub struct Controller {
    regs: Regs,
    available: u32,
}
impl Controller {
    /// Enable AHCI with interrupts disabled, leaving other ports alone.
    ///
    /// # Safety
    /// The caller owns the HBA after firmware handoff, with a valid identity
    /// mapping for BAR5 and cache-coherent DMA. The tick source must advance
    /// with interrupts disabled.
    pub unsafe fn new(base: usize, ticks: fn() -> u64, timeout: u64) -> Result<Self> {
        if base == 0 || base & 0x3ff != 0 || timeout == 0 {
            return Err(Error::InvalidPath);
        }
        let regs = Regs {
            base,
            ticks,
            timeout,
        };
        if regs.read(0x24) & 1 != 0 {
            regs.write(0x28, regs.read(0x28) | 2);
            regs.wait(|| regs.read(0x28) & 0x11 == 0)?;
        }
        regs.write(4, (regs.read(4) | 1 << 31) & !2);
        if regs.read(4) & (1 << 31) == 0 {
            return Err(Error::NotInitialized);
        }
        let available = regs.read(12);
        Ok(Self { regs, available })
    }
    /// Bitmap of ports reported by the HBA.
    pub fn ports(&self) -> u32 {
        self.available
    }
    /// Open a read-only ATAPI CD drive, or a 512-byte ATA drive. The
    /// diagnostic callback must not access this controller.
    pub fn attach(&mut self, port: u8, packet: bool, trace: fn(&str, usize)) -> Result<Port> {
        if port >= 32 || self.available & (1 << port) == 0 {
            return Err(Error::CardAbsent);
        }
        self.available &= !(1 << port);
        let regs = Regs {
            base: self.regs.base + 0x100 + 0x80 * usize::from(port),
            ..self.regs
        };
        let signature = regs.read(0x24);
        trace("PxSIG", signature as usize);
        trace("PxSSTS", regs.read(0x28) as usize);
        if regs.read(0x28) & 15 != 3 {
            return Err(Error::CardAbsent);
        }
        // Never send disk opcodes to an optical drive or vice versa.
        if signature != if packet { 0xeb14_0101 } else { 0x0000_0101 } {
            return Err(Error::UnsupportedVersion);
        }
        regs.write(0x14, 0);
        regs.stop()?;
        if regs.read(CI) != 0 || regs.read(0x34) != 0 {
            return Err(Error::CommandError);
        }
        // The HBA can still write received FISes after a command times out.
        // Reserve one page-aligned allocation for this port for the entire boot.
        let buf = vec![0u8; DATA + CHUNK + 4095].leak();
        let dma = (buf.as_mut_ptr() as usize).next_multiple_of(4096);
        if dma + DATA + CHUNK > u32::MAX as usize {
            return Err(Error::OutOfBounds);
        }
        regs.write(0, dma as u32);
        regs.write(4, 0);
        regs.write(8, (dma + FB) as u32);
        regs.write(12, 0);
        regs.start(packet);
        let mut dev = Port {
            regs,
            dma,
            packet,
            sectors: 0,
            trace,
            failed: false,
        };
        dev.sectors = dev.capacity()?;
        if dev.sectors == 0 {
            return Err(Error::CardAbsent);
        }
        Ok(dev)
    }
}

/// One SATA device with private command list, received FIS area and DMA buffer.
pub struct Port {
    regs: Regs,
    dma: usize,
    packet: bool,
    sectors: u64,
    trace: fn(&str, usize),
    failed: bool,
}
impl Port {
    fn store(&mut self, at: usize, value: u32) {
        // SAFETY: aligned command list or table dword, before PxCI issuance.
        unsafe { ptr::write_volatile((self.dma + at) as *mut u32, value) }
    }
    fn data(&mut self, n: usize) -> &mut [u8] {
        assert!(n <= CHUNK);
        // SAFETY: bounded bounce area only accessed while the slot is idle.
        unsafe { core::slice::from_raw_parts_mut((self.dma + DATA) as *mut u8, n) }
    }
    fn issue(&mut self, cmd: u8, lba: u64, n: usize, write: bool, acmd: [u8; 16]) -> Result<()> {
        if self.failed {
            return Err(Error::NotInitialized);
        }
        if n > CHUNK || (self.packet && write) {
            return Err(Error::CommandError);
        }
        let r = self.regs;
        r.wait(|| r.read(TFD) & 0x88 == 0)?;
        let flags =
            5 | (u32::from(self.packet) << 5) | (u32::from(write) << 6) | (u32::from(n != 0) << 16);
        self.store(0, flags);
        self.store(4, 0);
        self.store(8, (self.dma + TABLE) as u32);
        self.store(12, 0);
        for at in (TABLE..TABLE + 144).step_by(4) {
            self.store(at, 0)
        }
        if n != 0 {
            self.store(TABLE + 128, (self.dma + DATA) as u32);
            self.store(TABLE + 140, (n - 1) as u32);
        }
        // Register host-to-device FIS. ATAPI transfers use PACKET with DMA.
        self.store(
            TABLE,
            0x8027 | (u32::from(cmd) << 16) | (u32::from(self.packet) << 24),
        );
        if self.packet {
            self.store(TABLE + 4, (n as u32) << 8);
            for (i, word) in acmd.chunks_exact(4).enumerate() {
                self.store(
                    TABLE + 64 + i * 4,
                    u32::from_le_bytes(word.try_into().unwrap()),
                )
            }
        } else if matches!(cmd, 0x25 | 0x35) {
            self.store(TABLE + 4, 0x40000000 | (lba as u32 & 0xffffff));
            self.store(TABLE + 8, (lba >> 24) as u32 & 0xffffff);
            self.store(TABLE + 12, (n / 512) as u32);
        }
        r.write(IS, u32::MAX);
        r.write(SERR, u32::MAX);
        fence(Ordering::SeqCst);
        r.write(CI, 1);
        let complete = r.wait(|| r.read(CI) & 1 == 0 || r.read(IS) & TFES != 0);
        fence(Ordering::SeqCst);
        let status = r.read(IS);
        let tfd = r.read(TFD);
        if complete.is_err() || status & 0x7d000000 != 0 || tfd & 1 != 0 {
            (self.trace)(
                "opcode",
                usize::from(if self.packet { acmd[0] } else { cmd }),
            );
            (self.trace)("PxIS", status as usize);
            (self.trace)("PxTFD", tfd as usize);
            self.failed = true;
            complete?;
            r.stop()?;
            r.start(self.packet);
            self.failed = false;
            return Err(Error::CommandError);
        }
        // SAFETY: PRDBC belongs to the completed command in slot zero.
        let done = unsafe { ptr::read_volatile((self.dma + 4) as *const u32) } as usize;
        if done != n {
            (self.trace)("short DMA", done);
            return Err(Error::DataError);
        }
        Ok(())
    }
    fn capacity(&mut self) -> Result<u64> {
        if !self.packet {
            self.issue(0xec, 0, 512, false, [0; 16])?;
            let data = self.data(512);
            if data[167] & 4 == 0 {
                return Err(Error::UnsupportedVersion);
            }
            // Reject native 4Kn drives. This profile only uses 512-byte ATA.
            let flags = u16::from_le_bytes(data[212..214].try_into().unwrap());
            if flags & 0xd000 == 0x5000 {
                return Err(Error::UnsupportedVersion);
            }
            return Ok(u64::from_le_bytes(data[200..208].try_into().unwrap()));
        }
        let mut cdb = [0; 16];
        cdb[0] = 0x25;
        // Consume unit attention after the initial media change.
        for attempt in 0..3 {
            match self.issue(0xa0, 0, 8, false, cdb) {
                Ok(()) => {
                    let cap = self.data(8);
                    let last = u32::from_be_bytes(cap[..4].try_into().unwrap());
                    if cap[4..] != 2048u32.to_be_bytes() || last == u32::MAX {
                        return Err(Error::UnsupportedVersion);
                    }
                    return Ok(u64::from(last) + 1);
                }
                Err(Error::CommandError) if attempt < 2 => {
                    let mut sense = [0; 16];
                    sense[0] = 3;
                    sense[4] = 18;
                    self.issue(0xa0, 0, 18, false, sense)?;
                }
                Err(e) => return Err(e),
            }
        }
        Err(Error::CardAbsent)
    }
    fn bounds(&self, lba: u64, n: usize) -> Result<()> {
        if self.failed {
            return Err(Error::NotInitialized);
        }
        if n == 0 || !n.is_multiple_of(self.block_size()) {
            return Err(Error::UnalignedBuffer);
        }
        if lba
            .checked_add((n / self.block_size()) as u64)
            .is_none_or(|v| v > self.sectors || v > 1 << 48)
        {
            return Err(Error::OutOfBounds);
        }
        Ok(())
    }
}
impl BlockDevice for Port {
    fn block_size(&self) -> usize {
        if self.packet {
            2048
        } else {
            512
        }
    }
    fn block_count(&self) -> u64 {
        self.sectors
    }
    fn read_blocks(&mut self, mut lba: u64, buf: &mut [u8]) -> Result<()> {
        self.bounds(lba, buf.len())?;
        for part in buf.chunks_mut(CHUNK) {
            let mut cdb = [0; 16];
            if self.packet {
                cdb[0] = 0x28;
                cdb[2..6].copy_from_slice(&(lba as u32).to_be_bytes());
                cdb[7..9].copy_from_slice(&((part.len() / 2048) as u16).to_be_bytes());
            }
            self.issue(
                if self.packet { 0xa0 } else { 0x25 },
                lba,
                part.len(),
                false,
                cdb,
            )?;
            part.copy_from_slice(self.data(part.len()));
            lba += (part.len() / self.block_size()) as u64;
        }
        Ok(())
    }
    fn write_blocks(&mut self, mut lba: u64, buf: &[u8]) -> Result<()> {
        if self.packet {
            return Err(Error::ReadOnly);
        }
        self.bounds(lba, buf.len())?;
        for part in buf.chunks(CHUNK) {
            self.data(part.len()).copy_from_slice(part);
            self.issue(0x35, lba, part.len(), true, [0; 16])?;
            lba += (part.len() / 512) as u64;
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<()> {
        if !self.packet {
            self.issue(0xea, 0, 0, false, [0; 16])?
        }
        Ok(())
    }
}
