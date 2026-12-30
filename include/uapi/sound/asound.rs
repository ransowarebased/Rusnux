//! ALSA PCM core traits and `SNDRV_PCM_IOCTL_*` ABI structs.

use crate::asm_generic::ioctl::{io, ior, iow, iowr};

/// Ioctl type (magic) byte for ALSA PCM devices (`'A'`).
pub const SNDRV_PCM_IOC_TYPE: u8 = b'A';

/// Queries the ALSA PCM kernel interface protocol version (`nr = 0x00`).
pub const SNDRV_PCM_IOCTL_PVERSION: u32 = ior::<i32>(SNDRV_PCM_IOC_TYPE, 0x00);
/// Queries static stream metadata into [`SndPcmInfo`] (`nr = 0x01`).
pub const SNDRV_PCM_IOCTL_INFO: u32 = ior::<SndPcmInfo>(SNDRV_PCM_IOC_TYPE, 0x01);
/// Negotiates and applies hardware parameters via [`SndPcmHwParams`] (`nr = 0x11`).
pub const SNDRV_PCM_IOCTL_HW_PARAMS: u32 = iowr::<SndPcmHwParams>(SNDRV_PCM_IOC_TYPE, 0x11);
/// Releases hardware parameter allocations for the stream (`nr = 0x12`).
pub const SNDRV_PCM_IOCTL_HW_FREE: u32 = io(SNDRV_PCM_IOC_TYPE, 0x12);
/// Applies software threshold and timestamp parameters via [`SndPcmSwParams`] (`nr = 0x13`).
pub const SNDRV_PCM_IOCTL_SW_PARAMS: u32 = iowr::<SndPcmSwParams>(SNDRV_PCM_IOC_TYPE, 0x13);
/// Prepares the stream for playback or capture (`nr = 0x40`).
pub const SNDRV_PCM_IOCTL_PREPARE: u32 = io(SNDRV_PCM_IOC_TYPE, 0x40);
/// Resets the stream position and buffers (`nr = 0x41`).
pub const SNDRV_PCM_IOCTL_RESET: u32 = io(SNDRV_PCM_IOC_TYPE, 0x41);
/// Starts streaming frames on the prepared device (`nr = 0x42`).
pub const SNDRV_PCM_IOCTL_START: u32 = io(SNDRV_PCM_IOC_TYPE, 0x42);
/// Stops the stream immediately, discarding queued frames (`nr = 0x43`).
pub const SNDRV_PCM_IOCTL_DROP: u32 = io(SNDRV_PCM_IOC_TYPE, 0x43);
/// Stops the stream after draining all queued playback frames (`nr = 0x44`).
pub const SNDRV_PCM_IOCTL_DRAIN: u32 = io(SNDRV_PCM_IOC_TYPE, 0x44);
/// Pauses (`1`) or resumes (`0`) an active stream (`nr = 0x45`).
pub const SNDRV_PCM_IOCTL_PAUSE: u32 = iow::<i32>(SNDRV_PCM_IOC_TYPE, 0x45);
/// Writes interleaved audio frames described by [`SndXferi`] (`nr = 0x50`).
pub const SNDRV_PCM_IOCTL_WRITEI_FRAMES: u32 = iow::<SndXferi>(SNDRV_PCM_IOC_TYPE, 0x50);
/// Reads interleaved audio frames described by [`SndXferi`] (`nr = 0x51`).
pub const SNDRV_PCM_IOCTL_READI_FRAMES: u32 = ior::<SndXferi>(SNDRV_PCM_IOC_TYPE, 0x51);

/// Simplified `struct snd_pcm_info` descriptor.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SndPcmInfo {
    /// PCM device index on the sound card.
    pub device: u32,
    /// Subdevice index within the PCM device.
    pub subdevice: u32,
    /// Stream direction (playback or capture).
    pub stream: i32,
    /// Sound card index.
    pub card: i32,
    /// Null-terminated ASCII PCM device identifier.
    pub id: [u8; 64],
    /// Null-terminated human-readable PCM name.
    pub name: [u8; 80],
    /// Null-terminated subdevice name.
    pub subname: [u8; 32],
    /// ALSA device class code.
    pub dev_class: i32,
    /// ALSA device subclass code.
    pub dev_subclass: i32,
    /// Total number of subdevices available on this PCM.
    pub subdevices_count: u32,
    /// Number of currently unallocated subdevices.
    pub subdevices_avail: u32,
    /// Stream synchronization identifier bytes.
    pub sync: [u8; 16],
    /// Reserved padding bytes.
    pub reserved: [u8; 64],
}

impl Default for SndPcmInfo {
    fn default() -> Self {
        Self {
            device: 0,
            subdevice: 0,
            stream: 0,
            card: 0,
            id: [0; 64],
            name: [0; 80],
            subname: [0; 32],
            dev_class: 0,
            dev_subclass: 0,
            subdevices_count: 1,
            subdevices_avail: 1,
            sync: [0; 16],
            reserved: [0; 64],
        }
    }
}

/// Hardware parameters summary (TODO(re): expand to full 608-byte `struct snd_pcm_hw_params`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SndPcmHwParams {
    /// ALSA hardware parameter negotiation flags.
    pub flags: u32,
    /// Sample format identifier.
    pub format: u32,
    /// Number of interleaved audio channels.
    pub channels: u32,
    /// Sample rate in Hertz.
    pub rate: u32,
    /// Period size in frames.
    pub period_size: u64,
    /// Total ring buffer size in frames.
    pub buffer_size: u64,
}

/// Software parameters summary (`struct snd_pcm_sw_params`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SndPcmSwParams {
    /// Timestamping mode selector.
    pub tstamp_mode: i32,
    /// Deprecated period step field retained for ABI layout.
    pub period_step: u32,
    /// Minimum sleep interval field retained for ABI layout.
    pub sleep_min: u32,
    /// Minimum available frames required to wake userspace.
    pub avail_min: u64,
    /// Transfer alignment in frames.
    pub xfer_align: u64,
    /// Buffered frame threshold to auto-start the stream.
    pub start_threshold: u64,
    /// Buffered frame threshold to auto-stop on xrun.
    pub stop_threshold: u64,
    /// Distance from end of stream at which silence is written.
    pub silence_threshold: u64,
    /// Number of silence frames to fill on underrun.
    pub silence_size: u64,
    /// Pointer wrap boundary in frames.
    pub boundary: u64,
    /// Protocol version field.
    pub proto: u32,
    /// Clock source identifier for timestamps.
    pub tstamp_type: u32,
    /// Reserved padding bytes.
    pub reserved: [u8; 56],
}

impl Default for SndPcmSwParams {
    fn default() -> Self {
        Self {
            tstamp_mode: 0,
            period_step: 0,
            sleep_min: 0,
            avail_min: 0,
            xfer_align: 0,
            start_threshold: 0,
            stop_threshold: 0,
            silence_threshold: 0,
            silence_size: 0,
            boundary: 0,
            proto: 0,
            tstamp_type: 0,
            reserved: [0; 56],
        }
    }
}

/// ABI-exact `struct snd_xferi` (interleaved transfer).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SndXferi {
    /// Output frame count transferred, or negative errno on failure.
    pub result: i64,
    /// Userspace pointer to interleaved sample buffer.
    pub buf: u64,
    /// Requested number of frames to transfer.
    pub frames: u64,
}

/// Errors reported by [`AlsaPcmDevice`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PcmError {
    /// Stream has not been probed or prepared before use.
    NotPrepared,
    /// Playback buffer ran empty during streaming.
    Underrun,
    /// Capture buffer overflowed before userspace read frames.
    Overrun,
    /// Requested hardware parameters are invalid or unsupported.
    InvalidParams,
    /// Underlying audio hardware or DSP reported a fault.
    HardwareFault,
}

/// Platform-agnostic ALSA PCM device interface.
pub trait AlsaPcmDevice {
    /// Returns static metadata describing this PCM device.
    fn info(&self) -> SndPcmInfo;
    /// Validates and applies hardware parameters for the stream.
    fn configure(&mut self, params: &SndPcmHwParams) -> Result<(), PcmError>;
    /// Transitions the configured stream into the prepared state.
    fn prepare(&mut self) -> Result<(), PcmError>;
    /// Starts audio streaming.
    fn start(&mut self) -> Result<(), PcmError>;
    /// Stops audio streaming.
    fn stop(&mut self) -> Result<(), PcmError>;
    /// Writes interleaved sample bytes from `data`, returning bytes accepted.
    fn write_frames(&mut self, data: &[u8]) -> Result<usize, PcmError>;
    /// Reads interleaved sample bytes into `out`, returning bytes written.
    fn read_frames(&mut self, out: &mut [u8]) -> Result<usize, PcmError>;
}
