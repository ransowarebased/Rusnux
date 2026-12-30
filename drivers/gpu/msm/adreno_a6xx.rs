//! Adreno 6xx front end: SQE start, ringbuffer submission and timestamps.
//!
//! Register offsets are the public a6xx dword offsets. TODO(re): confirm on
//! SM6125 hardware. The A610 clock-gating, protected-mode and UCHE tables are
//! not programmed yet, so this brings up the command path, not rendering.

use super::adreno_pm4types as pm4;
use crate::regio::RegisterIo;
use crate::ringbuffer::{CpRingBuffer, RingBufferError};

const fn reg(dword: usize) -> usize {
    dword * 4
}

const RBBM_INT_CLEAR_CMD: usize = reg(0x037);
const RBBM_INT_0_MASK: usize = reg(0x038);
const RBBM_INT_0_STATUS: usize = reg(0x201);
/// Status register dword offset for the GPU front end and blocks (`RBBM_STATUS`).
pub const RBBM_STATUS: usize = reg(0x210);
const CP_RB_BASE: usize = reg(0x800);
const CP_RB_CNTL: usize = reg(0x802);
const CP_RB_RPTR_ADDR: usize = reg(0x804);
const CP_RB_RPTR: usize = reg(0x806);
const CP_RB_WPTR: usize = reg(0x807);
const CP_SQE_CNTL: usize = reg(0x808);
const CP_SQE_INSTR_BASE: usize = reg(0x830);

/// `RBBM_STATUS` bit 0 reports the CP's AHB master only.
const STATUS_BUSY: u32 = !1;
/// AHB error, async flush, CP errors, ringbuffer flush timestamp, hang detect.
pub const INTERRUPT_MASK: u32 =
    (1 << 1) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 17) | (1 << 20) | (1 << 23);

/// Error returned by [`CommandProcessor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpError {
    /// Microcode image is too short or not dword aligned.
    BadFirmware,
    /// The ringbuffer has no room.
    Ring(RingBufferError),
    /// The engine did not go idle.
    Timeout,
    /// An indirect buffer is empty or larger than the packet allows.
    BadCommand,
}

/// Returns the microcode words to copy into GPU memory.
///
/// `a630_sqe.fw` (also used by A610) starts with one version dword.
pub fn sqe_payload(image: &[u8]) -> Result<&[u8], CpError> {
    if image.len() < 8 || !image.len().is_multiple_of(4) {
        return Err(CpError::BadFirmware);
    }
    Ok(&image[4..])
}

/// CPU access to the ringbuffer memory.
pub trait RingMemory {
    /// Writes dword `index`, visible to the GPU after [`RegisterIo::barrier`].
    fn write_dword(&mut self, index: usize, value: u32);
}

/// Indirect buffer: GPU address and length in dwords.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IndirectBuffer {
    /// GPU virtual address.
    pub gpuaddr: u64,
    /// Length in dwords (at most `0xF_FFFF`).
    pub dwords: u32,
}

/// Command processor front end with its ringbuffer.
pub struct CommandProcessor<IO, M> {
    io: IO,
    memory: M,
    ring: CpRingBuffer,
}

impl<IO: RegisterIo, M: RingMemory> CommandProcessor<IO, M> {
    /// Wraps the GPU register window and a ringbuffer of `ring`'s geometry.
    pub const fn new(io: IO, memory: M, ring: CpRingBuffer) -> Self {
        Self { io, memory, ring }
    }

    /// Returns `true` while any GPU block is busy.
    pub fn busy(&self) -> bool {
        self.io.read(RBBM_STATUS) & STATUS_BUSY != 0
    }

    /// Returns and clears pending interrupt causes.
    pub fn take_interrupts(&mut self) -> u32 {
        let status = self.io.read(RBBM_INT_0_STATUS);
        if status != 0 {
            self.io.write(RBBM_INT_CLEAR_CMD, status);
        }
        status
    }

    fn write64(&mut self, offset: usize, value: u64) {
        self.io.write(offset, value as u32);
        self.io.write(offset + 4, (value >> 32) as u32);
    }

    /// Writes `words` into the ring and advances `WPTR`.
    fn push(&mut self, words: &[u32]) -> Result<(), CpError> {
        self.ring.sync_rptr(self.io.read(CP_RB_RPTR));
        let (start, end, _) = self
            .ring
            .reserve_packet(words.len())
            .map_err(CpError::Ring)?;
        let mask = self.ring.size_dwords() - 1;
        for (i, &word) in words.iter().enumerate() {
            self.memory.write_dword((start as usize + i) & mask, word);
        }
        self.io.barrier();
        self.io.write(CP_RB_WPTR, end);
        Ok(())
    }

    /// Starts the SQE from microcode at `sqe_gpuaddr` and sends `CP_ME_INIT`.
    ///
    /// `rptr_gpuaddr` is a dword the CP keeps updated with its read pointer.
    /// The GPU must be powered and its SMMU context attached.
    pub fn start(
        &mut self,
        sqe_gpuaddr: u64,
        rptr_gpuaddr: u64,
        pause: fn(),
    ) -> Result<(), CpError> {
        self.io.write(RBBM_INT_0_MASK, INTERRUPT_MASK);
        self.write64(CP_SQE_INSTR_BASE, sqe_gpuaddr);
        // log2 of the size in qwords, 32-byte fetch blocks, no RPTR updates off.
        let size_log2 = (self.ring.size_dwords() / 2).trailing_zeros();
        self.io.write(CP_RB_CNTL, size_log2 | (2 << 8));
        let base = self.ring.base_gpu_addr();
        self.write64(CP_RB_BASE, base);
        self.write64(CP_RB_RPTR_ADDR, rptr_gpuaddr);
        self.io.barrier();
        self.io.write(CP_SQE_CNTL, 1);
        self.push(&[
            pm4::type7(pm4::CP_ME_INIT, 8),
            0x0000_002F,
            0x0000_0003, // multiple hardware contexts
            0x2000_0000, // error detection
            0,
            0,
            0,
            0,
            0,
        ])?;
        self.wait_idle(pause)
    }

    /// Waits until the ring is drained and the GPU is idle.
    pub fn wait_idle(&mut self, pause: fn()) -> Result<(), CpError> {
        for _ in 0..1_000_000 {
            self.ring.sync_rptr(self.io.read(CP_RB_RPTR));
            if self.ring.is_idle() && !self.busy() {
                return Ok(());
            }
            pause();
        }
        Err(CpError::Timeout)
    }

    /// Queues `ibs`, then a cache flush that writes `timestamp` to `memstore`.
    pub fn submit(
        &mut self,
        ibs: &[IndirectBuffer],
        memstore: u64,
        timestamp: u32,
    ) -> Result<(), CpError> {
        if ibs.iter().any(|ib| ib.dwords == 0 || ib.dwords > 0xF_FFFF) {
            return Err(CpError::BadCommand);
        }
        // All or nothing: check room for the whole submission first.
        self.ring.sync_rptr(self.io.read(CP_RB_RPTR));
        if ibs.len() * 4 + 5 > self.ring.free_dwords() {
            return Err(CpError::Ring(RingBufferError::Full));
        }
        for ib in ibs {
            self.push(&[
                pm4::type7(pm4::CP_INDIRECT_BUFFER, 3),
                ib.gpuaddr as u32,
                (ib.gpuaddr >> 32) as u32,
                ib.dwords,
            ])?;
        }
        self.push(&[
            pm4::type7(pm4::CP_EVENT_WRITE, 4),
            pm4::EVENT_CACHE_FLUSH_TS | pm4::EVENT_IRQ,
            memstore as u32,
            (memstore >> 32) as u32,
            timestamp,
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regio::FakeIo;

    struct Ring(std::vec::Vec<u32>);
    impl RingMemory for Ring {
        fn write_dword(&mut self, index: usize, value: u32) {
            self.0[index] = value;
        }
    }

    fn cp() -> CommandProcessor<FakeIo, Ring> {
        let ring = CpRingBuffer::new(0x1000, 64).unwrap();
        CommandProcessor::new(FakeIo::default(), Ring(std::vec![0; 64]), ring)
    }

    #[test]
    fn submit_writes_ib_and_timestamp_then_moves_wptr() {
        let mut cp = cp();
        let ib = IndirectBuffer {
            gpuaddr: 0x1_2000,
            dwords: 16,
        };
        cp.submit(&[ib], 0x3000, 7).unwrap();
        assert_eq!(cp.memory.0[..4], [0x70BF_8003, 0x1_2000, 0, 16]);
        assert_eq!(cp.memory.0[6], 0x3000);
        assert_eq!(cp.memory.0[8], 7);
        assert_eq!(cp.io.read(CP_RB_WPTR), 9);
    }

    #[test]
    fn oversized_submission_queues_nothing() {
        let mut cp = cp();
        let ib = IndirectBuffer {
            gpuaddr: 0x2000,
            dwords: 1,
        };
        let full = CpError::Ring(RingBufferError::Full);
        assert_eq!(cp.submit(&[ib; 16], 0x3000, 1), Err(full));
        assert!(cp.io.log.is_empty());
    }

    #[test]
    fn microcode_header_is_skipped() {
        assert_eq!(sqe_payload(&[1, 2, 3, 4, 5, 6, 7, 8]), Ok(&[5, 6, 7, 8][..]));
        assert_eq!(sqe_payload(&[0; 6]), Err(CpError::BadFirmware));
    }
}
