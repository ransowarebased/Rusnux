//! `/dev/kgsl-3d0` ioctl handling: contexts, GPU memory and submission.
//!
//! Device-node glue (file operations, `mmap`, sleeping waits) belongs to the
//! VFS side; this layer takes an `owner` per open file and returns negated
//! Linux errno values.
//!
//! All owners share one GPU address space: a submitted command stream can read
//! another owner's buffers. Per-process page tables are not implemented.

use crate::a6xx::IndirectBuffer;
use crate::kgsl::{self as abi, AdrenoProfile};

/// Operation on an object that does not exist or belongs to another owner.
pub const EINVAL: isize = -22;
/// Out of GPU memory, table slots or ringbuffer space.
pub const ENOMEM: isize = -12;
/// Bad userspace pointer.
pub const EFAULT: isize = -14;
/// Unknown ioctl.
pub const ENOTTY: isize = -25;
/// The GPU rejected or never finished the work.
pub const EIO: isize = -5;
/// Timestamp did not retire in time.
pub const ETIMEDOUT: isize = -110;

const MAX_CONTEXTS: usize = 32;
const MAX_BUFFERS: usize = 256;
const MAX_IBS: usize = 16;
const PAGE: u64 = 4096;
const CMDLIST_IB: u32 = 0x1;

/// A userspace range that cannot be accessed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserFault;

/// The GPU did not accept a submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubmitError;

/// Copies between the caller's address space and the kernel.
pub trait UserMemory {
    /// Fills `out` from `address`.
    fn read(&mut self, address: u64, out: &mut [u8]) -> Result<(), UserFault>;
    /// Copies `data` to `address`.
    fn write(&mut self, address: u64, data: &[u8]) -> Result<(), UserFault>;
}

/// GPU memory and the command processor, as one backend.
pub trait GpuBackend {
    /// Allocates zeroed memory mapped into the GPU; returns its GPU address.
    fn alloc(&mut self, len: u64, read_only: bool) -> Option<u64>;
    /// Unmaps and frees an allocation once the GPU is idle.
    fn free(&mut self, gpuaddr: u64, len: u64);
    /// Queues indirect buffers, then writes `timestamp` for context slot `slot`.
    fn submit(
        &mut self,
        ibs: &[IndirectBuffer],
        slot: usize,
        timestamp: u32,
    ) -> Result<(), SubmitError>;
    /// Last timestamp the GPU wrote for context slot `slot`.
    fn retired(&mut self, slot: usize) -> u32;
    /// Clears the retired timestamp of a slot before reuse.
    fn reset_slot(&mut self, slot: usize);
    /// Blocks until `slot` retires `timestamp` or `timeout_ms` elapses.
    fn wait(&mut self, slot: usize, timestamp: u32, timeout_ms: u32) -> bool;
}

/// Returns `true` when `retired` is at or after `wanted`, across wraparound.
pub const fn timestamp_reached(retired: u32, wanted: u32) -> bool {
    retired.wrapping_sub(wanted) < 1 << 31
}

#[derive(Clone, Copy)]
struct Context {
    owner: u32,
    issued: u32,
}

#[derive(Clone, Copy)]
struct Buffer {
    owner: u32,
    id: u32,
    gpuaddr: u64,
    len: u64,
}

/// State behind `/dev/kgsl-3d0`.
pub struct KgslDevice<B> {
    backend: B,
    profile: AdrenoProfile,
    contexts: [Option<Context>; MAX_CONTEXTS],
    buffers: [Option<Buffer>; MAX_BUFFERS],
    next_id: u32,
}

fn get_u32(raw: &[u8], at: usize) -> u32 {
    let mut word = [0; 4];
    word.copy_from_slice(&raw[at..at + 4]);
    u32::from_le_bytes(word)
}

fn get_u64(raw: &[u8], at: usize) -> u64 {
    u64::from(get_u32(raw, at)) | (u64::from(get_u32(raw, at + 4)) << 32)
}

fn put_u32(raw: &mut [u8], at: usize, value: u32) {
    raw[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(raw: &mut [u8], at: usize, value: u64) {
    raw[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn load<const N: usize>(user: &mut impl UserMemory, at: u64) -> Result<[u8; N], isize> {
    let mut raw = [0; N];
    user.read(at, &mut raw).map_err(|_| EFAULT)?;
    Ok(raw)
}

fn store(user: &mut impl UserMemory, at: u64, raw: &[u8]) -> Result<(), isize> {
    user.write(at, raw).map_err(|_| EFAULT)
}

impl<B: GpuBackend> KgslDevice<B> {
    /// Creates the device for a powered, started GPU.
    pub const fn new(backend: B, profile: AdrenoProfile) -> Self {
        Self {
            backend,
            profile,
            contexts: [None; MAX_CONTEXTS],
            buffers: [None; MAX_BUFFERS],
            next_id: 1,
        }
    }

    /// Handles one ioctl for the open file `owner`.
    pub fn ioctl(
        &mut self,
        owner: u32,
        command: u32,
        arg: u64,
        user: &mut impl UserMemory,
    ) -> isize {
        let result = match command {
            abi::IOCTL_KGSL_DEVICE_GETPROPERTY => self.get_property(arg, user),
            abi::IOCTL_KGSL_DRAWCTXT_CREATE => self.context_create(owner, arg, user),
            abi::IOCTL_KGSL_DRAWCTXT_DESTROY => self.context_destroy(owner, arg, user),
            abi::IOCTL_KGSL_GPUMEM_ALLOC => self.alloc(owner, arg, user),
            abi::IOCTL_KGSL_GPUMEM_ALLOC_ID => self.alloc_id(owner, arg, user),
            abi::IOCTL_KGSL_SHAREDMEM_FREE => load::<8>(user, arg).and_then(|raw| {
                let gpuaddr = get_u64(&raw, 0);
                self.release(|b| b.owner == owner && b.gpuaddr == gpuaddr)
            }),
            abi::IOCTL_KGSL_GPUMEM_FREE_ID => load::<8>(user, arg).and_then(|raw| {
                let id = get_u32(&raw, 0);
                self.release(|b| b.owner == owner && b.id == id)
            }),
            abi::IOCTL_KGSL_GPU_COMMAND => self.gpu_command(owner, arg, user),
            abi::IOCTL_KGSL_DEVICE_WAITTIMESTAMP_CTXTID => self.wait(owner, arg, user),
            abi::IOCTL_KGSL_CMDSTREAM_READTIMESTAMP_CTXTID => {
                self.read_timestamp(owner, arg, user)
            }
            _ => Err(ENOTTY),
        };
        match result {
            Ok(()) => 0,
            Err(errno) => errno,
        }
    }

    /// Releases everything an open file still holds.
    pub fn close(&mut self, owner: u32) {
        for slot in &mut self.contexts {
            if slot.is_some_and(|c| c.owner == owner) {
                *slot = None;
            }
        }
        while self.release(|b| b.owner == owner).is_ok() {}
    }

    /// GPU range backing `mmap` of `offset` (`id << 12`, or the GPU address).
    pub fn mmap_range(&self, owner: u32, offset: u64) -> Option<(u64, u64)> {
        self.buffers
            .iter()
            .flatten()
            .find(|b| {
                b.owner == owner && (b.gpuaddr == offset || u64::from(b.id) << 12 == offset)
            })
            .map(|b| (b.gpuaddr, b.len))
    }

    fn get_property(&mut self, arg: u64, user: &mut impl UserMemory) -> Result<(), isize> {
        let raw = load::<24>(user, arg)?;
        let (kind, value, size) = (get_u32(&raw, 0), get_u64(&raw, 8), get_u64(&raw, 16));
        let mut out = [0u8; 40];
        let len = match kind {
            abi::KGSL_PROP_DEVICE_INFO => {
                put_u32(&mut out, 4, self.profile.chip_id);
                put_u32(&mut out, 8, 1);
                put_u32(&mut out, 24, self.profile.gpu_id);
                put_u64(&mut out, 32, self.profile.gmem_bytes);
                40
            }
            abi::KGSL_PROP_VERSION => {
                for (i, part) in [3, 14, 3, 14].into_iter().enumerate() {
                    put_u32(&mut out, i * 4, part);
                }
                16
            }
            abi::KGSL_PROP_MMU_ENABLE => {
                put_u32(&mut out, 0, 1);
                4
            }
            _ => return Err(EINVAL),
        };
        if size < len as u64 {
            return Err(EINVAL);
        }
        store(user, value, &out[..len])
    }

    fn context(&self, owner: u32, id: u32) -> Result<(usize, Context), isize> {
        let slot = (id as usize).checked_sub(1).ok_or(EINVAL)?;
        match self.contexts.get(slot) {
            Some(Some(context)) if context.owner == owner => Ok((slot, *context)),
            _ => Err(EINVAL),
        }
    }

    fn context_create(
        &mut self,
        owner: u32,
        arg: u64,
        user: &mut impl UserMemory,
    ) -> Result<(), isize> {
        let mut raw = load::<8>(user, arg)?;
        let slot = self
            .contexts
            .iter()
            .position(Option::is_none)
            .ok_or(ENOMEM)?;
        put_u32(&mut raw, 4, slot as u32 + 1);
        store(user, arg, &raw)?;
        self.backend.reset_slot(slot);
        self.contexts[slot] = Some(Context { owner, issued: 0 });
        Ok(())
    }

    fn context_destroy(
        &mut self,
        owner: u32,
        arg: u64,
        user: &mut impl UserMemory,
    ) -> Result<(), isize> {
        let raw = load::<4>(user, arg)?;
        let (slot, _) = self.context(owner, get_u32(&raw, 0))?;
        self.contexts[slot] = None;
        Ok(())
    }

    fn allocate(&mut self, owner: u32, size: u64, flags: u64) -> Result<Buffer, isize> {
        let len = size.checked_next_multiple_of(PAGE).ok_or(EINVAL)?;
        if len == 0 || flags & abi::KGSL_MEMFLAGS_SECURE != 0 {
            return Err(EINVAL);
        }
        let slot = self
            .buffers
            .iter()
            .position(Option::is_none)
            .ok_or(ENOMEM)?;
        let read_only = flags & abi::KGSL_MEMFLAGS_GPUREADONLY != 0;
        let gpuaddr = self.backend.alloc(len, read_only).ok_or(ENOMEM)?;
        let buffer = Buffer {
            owner,
            id: self.next_id,
            gpuaddr,
            len,
        };
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.buffers[slot] = Some(buffer);
        Ok(buffer)
    }

    /// Frees the first buffer matching `find`.
    fn release(&mut self, find: impl Fn(&Buffer) -> bool) -> Result<(), isize> {
        let slot = self
            .buffers
            .iter()
            .position(|b| b.as_ref().is_some_and(&find))
            .ok_or(EINVAL)?;
        if let Some(buffer) = self.buffers[slot].take() {
            self.backend.free(buffer.gpuaddr, buffer.len);
        }
        Ok(())
    }

    fn alloc(&mut self, owner: u32, arg: u64, user: &mut impl UserMemory) -> Result<(), isize> {
        let mut raw = load::<24>(user, arg)?;
        let buffer = self.allocate(owner, get_u64(&raw, 8), u64::from(get_u32(&raw, 16)))?;
        put_u64(&mut raw, 0, buffer.gpuaddr);
        store(user, arg, &raw).inspect_err(|_| {
            let _ = self.release(|b| b.id == buffer.id);
        })
    }

    fn alloc_id(&mut self, owner: u32, arg: u64, user: &mut impl UserMemory) -> Result<(), isize> {
        let mut raw = load::<48>(user, arg)?;
        let buffer = self.allocate(owner, get_u64(&raw, 8), u64::from(get_u32(&raw, 4)))?;
        put_u32(&mut raw, 0, buffer.id);
        put_u64(&mut raw, 16, buffer.len);
        put_u64(&mut raw, 24, buffer.gpuaddr);
        store(user, arg, &raw).inspect_err(|_| {
            let _ = self.release(|b| b.id == buffer.id);
        })
    }

    /// An IB must lie inside one buffer of the submitting owner.
    fn owns_range(&self, owner: u32, gpuaddr: u64, size: u64) -> bool {
        let Some(end) = gpuaddr.checked_add(size) else {
            return false;
        };
        self.buffers
            .iter()
            .flatten()
            .any(|b| b.owner == owner && gpuaddr >= b.gpuaddr && end <= b.gpuaddr + b.len)
    }

    fn gpu_command(
        &mut self,
        owner: u32,
        arg: u64,
        user: &mut impl UserMemory,
    ) -> Result<(), isize> {
        let mut raw = load::<64>(user, arg)?;
        let (cmdlist, cmdsize, numcmds) =
            (get_u64(&raw, 8), get_u32(&raw, 16), get_u32(&raw, 20) as usize);
        let numsyncs = get_u32(&raw, 52);
        let (slot, context) = self.context(owner, get_u32(&raw, 56))?;
        if numsyncs != 0 || numcmds > MAX_IBS || (numcmds != 0 && cmdsize < 32) {
            return Err(EINVAL);
        }
        let mut ibs = [IndirectBuffer::default(); MAX_IBS];
        for (i, ib) in ibs.iter_mut().enumerate().take(numcmds) {
            let at = cmdlist
                .checked_add(i as u64 * u64::from(cmdsize))
                .ok_or(EFAULT)?;
            let entry = load::<32>(user, at)?;
            let (gpuaddr, size) = (get_u64(&entry, 8), get_u64(&entry, 16));
            if get_u32(&entry, 24) & CMDLIST_IB == 0
                || !(gpuaddr | size).is_multiple_of(4)
                || size == 0
                || size / 4 > 0xF_FFFF
                || !self.owns_range(owner, gpuaddr, size)
            {
                return Err(EINVAL);
            }
            *ib = IndirectBuffer {
                gpuaddr,
                dwords: (size / 4) as u32,
            };
        }
        let timestamp = context.issued.wrapping_add(1);
        put_u32(&mut raw, 60, timestamp);
        store(user, arg, &raw)?;
        self.backend
            .submit(&ibs[..numcmds], slot, timestamp)
            .map_err(|_| EIO)?;
        self.contexts[slot] = Some(Context {
            issued: timestamp,
            ..context
        });
        Ok(())
    }

    fn wait(&mut self, owner: u32, arg: u64, user: &mut impl UserMemory) -> Result<(), isize> {
        let raw = load::<12>(user, arg)?;
        let (slot, context) = self.context(owner, get_u32(&raw, 0))?;
        let (timestamp, timeout) = (get_u32(&raw, 4), get_u32(&raw, 8));
        if !timestamp_reached(context.issued, timestamp) {
            return Err(EINVAL);
        }
        if timestamp_reached(self.backend.retired(slot), timestamp)
            || self.backend.wait(slot, timestamp, timeout)
        {
            Ok(())
        } else {
            Err(ETIMEDOUT)
        }
    }

    fn read_timestamp(
        &mut self,
        owner: u32,
        arg: u64,
        user: &mut impl UserMemory,
    ) -> Result<(), isize> {
        let mut raw = load::<12>(user, arg)?;
        let (slot, context) = self.context(owner, get_u32(&raw, 0))?;
        // Types: 1 consumed, 2 retired, 3 queued.
        let value = match get_u32(&raw, 4) {
            1 | 2 => self.backend.retired(slot),
            3 => context.issued,
            _ => return Err(EINVAL),
        };
        put_u32(&mut raw, 8, value);
        store(user, arg, &raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct User(std::vec::Vec<u8>);
    impl UserMemory for User {
        fn read(&mut self, address: u64, out: &mut [u8]) -> Result<(), UserFault> {
            let at = address as usize;
            out.copy_from_slice(self.0.get(at..at + out.len()).ok_or(UserFault)?);
            Ok(())
        }
        fn write(&mut self, address: u64, data: &[u8]) -> Result<(), UserFault> {
            let at = address as usize;
            self.0
                .get_mut(at..at + data.len())
                .ok_or(UserFault)?
                .copy_from_slice(data);
            Ok(())
        }
    }

    #[derive(Default)]
    struct Gpu {
        next: u64,
        freed: usize,
        submitted: std::vec::Vec<IndirectBuffer>,
        retired: u32,
    }
    impl GpuBackend for Gpu {
        fn alloc(&mut self, len: u64, _read_only: bool) -> Option<u64> {
            self.next += 0x10_0000;
            (len <= 0x10_0000).then_some(self.next)
        }
        fn free(&mut self, _gpuaddr: u64, _len: u64) {
            self.freed += 1;
        }
        fn submit(
            &mut self,
            ibs: &[IndirectBuffer],
            _: usize,
            ts: u32,
        ) -> Result<(), SubmitError> {
            self.submitted.extend_from_slice(ibs);
            self.retired = ts;
            Ok(())
        }
        fn retired(&mut self, _: usize) -> u32 {
            self.retired
        }
        fn reset_slot(&mut self, _: usize) {
            self.retired = 0;
        }
        fn wait(&mut self, _: usize, _: u32, _: u32) -> bool {
            false
        }
    }

    /// Creates a context at offset 0 and a one-page buffer at offset 16.
    fn setup() -> (KgslDevice<Gpu>, User) {
        let mut device = KgslDevice::new(Gpu::default(), AdrenoProfile::a610());
        let mut user = User(std::vec![0; 256]);
        assert_eq!(
            device.ioctl(1, abi::IOCTL_KGSL_DRAWCTXT_CREATE, 0, &mut user),
            0
        );
        put_u64(&mut user.0, 24, 100);
        assert_eq!(
            device.ioctl(1, abi::IOCTL_KGSL_GPUMEM_ALLOC, 16, &mut user),
            0
        );
        (device, user)
    }

    /// Writes a `KGSL_GPU_COMMAND` at 64 pointing to one IB record at 128.
    fn command(user: &mut User, gpuaddr: u64, size: u64) {
        put_u64(&mut user.0, 72, 128);
        put_u32(&mut user.0, 80, 32);
        put_u32(&mut user.0, 84, 1);
        put_u32(&mut user.0, 120, 1);
        put_u64(&mut user.0, 136, gpuaddr);
        put_u64(&mut user.0, 144, size);
        put_u32(&mut user.0, 152, CMDLIST_IB);
    }

    #[test]
    fn submit_wait_and_close() {
        let (mut device, mut user) = setup();
        let gpuaddr = get_u64(&user.0, 16);
        command(&mut user, gpuaddr, 64);
        assert_eq!(
            device.ioctl(1, abi::IOCTL_KGSL_GPU_COMMAND, 64, &mut user),
            0
        );
        assert_eq!(get_u32(&user.0, 124), 1, "timestamp returned");
        assert_eq!(device.backend.submitted[0].dwords, 16);
        put_u32(&mut user.0, 200, 1);
        put_u32(&mut user.0, 204, 1);
        let wait = abi::IOCTL_KGSL_DEVICE_WAITTIMESTAMP_CTXTID;
        assert_eq!(device.ioctl(1, wait, 200, &mut user), 0);
        put_u32(&mut user.0, 204, 2);
        assert_eq!(device.ioctl(1, wait, 200, &mut user), EINVAL);
        device.close(1);
        assert_eq!(device.backend.freed, 1);
    }

    #[test]
    fn foreign_owner_and_out_of_bounds_ib_are_refused() {
        let (mut device, mut user) = setup();
        let gpuaddr = get_u64(&user.0, 16);
        command(&mut user, gpuaddr, 64);
        let submit = abi::IOCTL_KGSL_GPU_COMMAND;
        assert_eq!(device.ioctl(2, submit, 64, &mut user), EINVAL);
        command(&mut user, gpuaddr + PAGE - 32, 64);
        assert_eq!(device.ioctl(1, submit, 64, &mut user), EINVAL);
        assert!(device.backend.submitted.is_empty());
        put_u64(&mut user.0, 200, gpuaddr);
        let free = abi::IOCTL_KGSL_SHAREDMEM_FREE;
        assert_eq!(device.ioctl(2, free, 200, &mut user), EINVAL);
    }

    #[test]
    fn device_info_reports_a610() {
        let (mut device, mut user) = setup();
        put_u32(&mut user.0, 64, abi::KGSL_PROP_DEVICE_INFO);
        put_u64(&mut user.0, 72, 128);
        put_u64(&mut user.0, 80, 40);
        let get = abi::IOCTL_KGSL_DEVICE_GETPROPERTY;
        assert_eq!(device.ioctl(1, get, 64, &mut user), 0);
        assert_eq!(get_u32(&user.0, 132), 0x0601_0000);
        assert_eq!(get_u32(&user.0, 152), 610);
    }
}
