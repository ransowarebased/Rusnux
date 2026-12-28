//! Reader for Qualcomm TrustZone diagnostic log ring buffer (`c125720.tz-log`).

/// Base physical address of the SM6125 TrustZone diagnostic buffer (`c125720.tz-log`).
pub const TZ_LOG_BASE_ADDR: u64 = 0x0c12_5720;
/// Size in bytes of the TrustZone diagnostic log mapping.
pub const TZ_LOG_SIZE: usize = 0x3000;

/// Expected diagnostic magic value in `tzbsp_diag_t`.
/// TODO(re): confirm exact `tzbsp_diag_t` field offsets for SM6125 `tz.mbn`.
pub const TZ_LOG_MAGIC: u32 = 0x747a_6467; // "tzdg"

/// Leading header of the TrustZone diagnostic log ring buffer (`tzbsp_diag_t` subset).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TzLogHeader {
    /// Magic identifier expected to match [`TZ_LOG_MAGIC`].
    pub magic_num: u32,
    /// Diagnostic structure format version.
    pub version: u32,
    /// Number of CPUs recorded in the diagnostic buffer.
    pub cpu_count: u32,
    /// Byte offset from the start of the buffer to the log ring area.
    pub ring_off: u32,
    /// Length in bytes of the log ring area.
    pub ring_len: u32,
    /// Non-zero once the ring buffer has wrapped past `ring_len`.
    pub ring_wrap: u32,
    /// Current write cursor offset within the ring buffer.
    pub ring_offset: u32,
}

/// Errors returned when validating a TrustZone diagnostic buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TzLogError {
    /// Header magic field did not match [`TZ_LOG_MAGIC`].
    BadMagic,
    /// Ring offset plus length overflowed or extended past the buffer end.
    OutOfBounds,
    /// Buffer is shorter than `size_of::<TzLogHeader>()`.
    BufferTooSmall,
}

/// Safe bounds-checked reader over a snapshot/mapping of the TZ diagnostic buffer.
pub struct TzLogReader<'a> {
    buf: &'a [u8],
    header: TzLogHeader,
}

impl<'a> TzLogReader<'a> {
    /// Parses and bounds-checks a diagnostic header at the start of `buf`.
    pub fn from_bytes(buf: &'a [u8]) -> Result<Self, TzLogError> {
        let hdr_size = core::mem::size_of::<TzLogHeader>();
        if buf.len() < hdr_size {
            return Err(TzLogError::BufferTooSmall);
        }
        let header = TzLogHeader {
            magic_num: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            version: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            cpu_count: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            ring_off: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            ring_len: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
            ring_wrap: u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
            ring_offset: u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]),
        };
        if header.magic_num != TZ_LOG_MAGIC {
            return Err(TzLogError::BadMagic);
        }
        let end = (header.ring_off as usize)
            .checked_add(header.ring_len as usize)
            .ok_or(TzLogError::OutOfBounds)?;
        if end > buf.len() {
            return Err(TzLogError::OutOfBounds);
        }
        Ok(Self { buf, header })
    }

    /// Returns the validated [`TzLogHeader`].
    pub const fn header(&self) -> TzLogHeader {
        self.header
    }

    /// Copies the ring buffer contents in chronological order into `out`, returning bytes written.
    pub fn read_ordered(&self, out: &mut [u8]) -> usize {
        let ring_start = self.header.ring_off as usize;
        let ring_len = self.header.ring_len as usize;
        let ring = &self.buf[ring_start..ring_start + ring_len];
        let write_pos = (self.header.ring_offset as usize).min(ring_len);

        let mut written = 0;
        if self.header.ring_wrap != 0 && write_pos < ring_len {
            let tail = &ring[write_pos..];
            let n = tail.len().min(out.len());
            out[..n].copy_from_slice(&tail[..n]);
            written += n;
        }
        if written < out.len() {
            let head = &ring[..write_pos];
            let n = head.len().min(out.len() - written);
            out[written..written + n].copy_from_slice(&head[..n]);
            written += n;
        }
        written
    }
}
