//! `/dev/kgsl-3d0` ioctl handling: contexts, GPU memory and submission.
//!
//! Device-node glue (file operations, `mmap`, sleeping waits) belongs to the
//! VFS side; this layer takes an `owner` per open file and returns negated
//! Linux errno values.
//!
//! Each open file (`owner`) is isolated into its own [`GpuAddressSpace`] at the
//! KGSL software and [`GpuBackend`] boundary:
//! - Context creation or buffer allocation lazily acquires a distinct
//!   [`GpuAddressSpace`] via [`GpuBackend::create_address_space`].
//! - Allocations, frees, [`KgslDevice::mmap_range`] lookups, context
//!   operations, and IndirectBuffer (IB) range validation are scoped strictly
//!   to the calling owner and its address space. Two owners may hold the same
//!   GPU virtual address inside separate address spaces, and foreign, unmapped,
//!   unaligned, or wrapping IB ranges are rejected.
//! - Every [`GpuBackend::submit`] passes the submitting context's
//!   [`GpuAddressSpace`] so the backend binds that owner's page tables before
//!   executing the command stream.
//! - Closing an owner ([`KgslDevice::release_owner`] / [`KgslDevice::close`])
//!   drops its contexts, frees its buffers from its address space, and destroys
//!   that address space without affecting other owners.
//!
//! Hardware note: `rusnux_drv_iommu` provides generic ARM SMMU v2 and LPAE
//! stage-1 page-table helpers (`ArmSmmu`, `IoPageTable`), while a page-backed
//! [`GpuBackend`] is not wired into `/dev/kgsl-3d0` yet.
//! `TODO(re)`: confirm the SM6125 / Adreno 610 hardware per-process `TTBR0`
//! switch sequence and SMMU context-bank programming on silicon before
//! claiming hardware-enforced GPU isolation.

use crate::a6xx::IndirectBuffer;
use crate::kgsl::{self as abi, AdrenoProfile};

/// Operation on an object that does not exist or belongs to another owner.
pub const EINVAL: isize = -22;
/// Out of GPU memory, table slots, address spaces, or ringbuffer space.
pub const ENOMEM: isize = -12;
/// Bad userspace pointer.
pub const EFAULT: isize = -14;
/// Unknown ioctl.
pub const ENOTTY: isize = -25;
/// The GPU rejected, violated isolation invariants, or never finished the work.
pub const EIO: isize = -5;
/// Timestamp did not retire in time.
pub const ETIMEDOUT: isize = -110;

const MAX_CONTEXTS: usize = 32;
const MAX_ADDRESS_SPACES: usize = 32;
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

/// Opaque handle to a backend-managed per-owner GPU virtual address space
/// (for example, an SMMU stage-1 page-table / ASID context).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GpuAddressSpace(pub u32);

impl GpuAddressSpace {
    /// Returns the raw backend address-space identifier.
    pub const fn id(self) -> u32 {
        self.0
    }
}

/// Copies between the caller's address space and the kernel.
pub trait UserMemory {
    /// Fills `out` from `address`.
    fn read(&mut self, address: u64, out: &mut [u8]) -> Result<(), UserFault>;
    /// Copies `data` to `address`.
    fn write(&mut self, address: u64, data: &[u8]) -> Result<(), UserFault>;
}

/// GPU memory, per-owner address spaces, and the command processor.
///
/// Implementations must scope allocations, frees, and command submissions
/// strictly to the provided [`GpuAddressSpace`] so one owner's command stream
/// cannot access another owner's buffers.
pub trait GpuBackend {
    /// Creates an isolated GPU virtual address space for an owner.
    ///
    /// Returns `None` if no address-space slot, ASID, or page-table root is available.
    fn create_address_space(&mut self) -> Option<GpuAddressSpace>;
    /// Destroys a previously created address space after its buffers are freed.
    fn destroy_address_space(&mut self, space: GpuAddressSpace);
    /// Allocates zeroed memory mapped strictly into `space`; returns its GPU address.
    fn alloc(&mut self, space: GpuAddressSpace, len: u64, read_only: bool) -> Option<u64>;
    /// Unmaps and frees an allocation from `space` once the GPU is idle.
    fn free(&mut self, space: GpuAddressSpace, gpuaddr: u64, len: u64);
    /// Binds `space`, queues indirect buffers, then writes `timestamp` for context slot `slot`.
    fn submit(
        &mut self,
        space: GpuAddressSpace,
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
struct OwnerSpace {
    owner: u32,
    handle: GpuAddressSpace,
}

#[derive(Clone, Copy)]
struct Context {
    owner: u32,
    space: GpuAddressSpace,
    issued: u32,
}

#[derive(Clone, Copy)]
struct Buffer {
    owner: u32,
    space: GpuAddressSpace,
    id: u32,
    gpuaddr: u64,
    len: u64,
}

/// State behind `/dev/kgsl-3d0`.
pub struct KgslDevice<B> {
    backend: B,
    profile: AdrenoProfile,
    address_spaces: [Option<OwnerSpace>; MAX_ADDRESS_SPACES],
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
    at.checked_add(N as u64).ok_or(EFAULT)?;
    let mut raw = [0; N];
    user.read(at, &mut raw).map_err(|_| EFAULT)?;
    Ok(raw)
}

fn store(user: &mut impl UserMemory, at: u64, raw: &[u8]) -> Result<(), isize> {
    at.checked_add(raw.len() as u64).ok_or(EFAULT)?;
    user.write(at, raw).map_err(|_| EFAULT)
}

impl<B: GpuBackend> KgslDevice<B> {
    /// Creates the device for a powered, started GPU.
    pub const fn new(backend: B, profile: AdrenoProfile) -> Self {
        Self {
            backend,
            profile,
            address_spaces: [None; MAX_ADDRESS_SPACES],
            contexts: [None; MAX_CONTEXTS],
            buffers: [None; MAX_BUFFERS],
            next_id: 1,
        }
    }

    /// Returns the isolated [`GpuAddressSpace`] currently assigned to `owner`, if any.
    pub fn address_space(&self, owner: u32) -> Option<GpuAddressSpace> {
        self.address_spaces
            .iter()
            .flatten()
            .find(|os| os.owner == owner)
            .map(|os| os.handle)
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

    /// Releases all contexts, GPU buffers, and the isolated address space for `owner`.
    ///
    /// Other owners and their address spaces are untouched.
    pub fn release_owner(&mut self, owner: u32) {
        for slot in &mut self.contexts {
            if slot.is_some_and(|c| c.owner == owner) {
                *slot = None;
            }
        }
        while self.release(|b| b.owner == owner).is_ok() {}
        self.destroy_space(owner);
    }

    /// Releases everything an open file still holds.
    pub fn close(&mut self, owner: u32) {
        self.release_owner(owner);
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

    /// Returns `owner`'s address space, creating one lazily if needed.
    ///
    /// The boolean in the returned tuple is `true` when this call created the space.
    fn acquire_space(&mut self, owner: u32) -> Result<(GpuAddressSpace, bool), isize> {
        if let Some(handle) = self.address_space(owner) {
            return Ok((handle, false));
        }
        let slot = self
            .address_spaces
            .iter()
            .position(Option::is_none)
            .ok_or(ENOMEM)?;
        let handle = self.backend.create_address_space().ok_or(ENOMEM)?;
        if self
            .address_spaces
            .iter()
            .flatten()
            .any(|os| os.handle == handle)
        {
            // Refuse to alias two owners onto the same backend handle.
            return Err(EIO);
        }
        self.address_spaces[slot] = Some(OwnerSpace { owner, handle });
        Ok((handle, true))
    }

    fn destroy_space(&mut self, owner: u32) {
        if let Some(slot) = self
            .address_spaces
            .iter()
            .position(|os| os.is_some_and(|entry| entry.owner == owner))
        {
            if let Some(entry) = self.address_spaces[slot].take() {
                self.backend.destroy_address_space(entry.handle);
            }
        }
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
            Some(Some(context))
                if context.owner == owner && self.address_space(owner) == Some(context.space) =>
            {
                Ok((slot, *context))
            }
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
        let (space, created) = self.acquire_space(owner)?;
        put_u32(&mut raw, 4, slot as u32 + 1);
        if let Err(err) = store(user, arg, &raw) {
            if created {
                self.destroy_space(owner);
            }
            return Err(err);
        }
        self.backend.reset_slot(slot);
        self.contexts[slot] = Some(Context {
            owner,
            space,
            issued: 0,
        });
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

    fn allocate(&mut self, owner: u32, size: u64, flags: u64) -> Result<(Buffer, bool), isize> {
        let len = size.checked_next_multiple_of(PAGE).ok_or(EINVAL)?;
        if len == 0 || flags & abi::KGSL_MEMFLAGS_SECURE != 0 {
            return Err(EINVAL);
        }
        let slot = self
            .buffers
            .iter()
            .position(Option::is_none)
            .ok_or(ENOMEM)?;
        let (space, created) = self.acquire_space(owner)?;
        let read_only = flags & abi::KGSL_MEMFLAGS_GPUREADONLY != 0;
        let Some(gpuaddr) = self.backend.alloc(space, len, read_only) else {
            if created {
                self.destroy_space(owner);
            }
            return Err(ENOMEM);
        };
        let end = gpuaddr.checked_add(len);
        let overlaps_same_space = end.is_some_and(|end| {
            self.buffers.iter().flatten().any(|b| {
                b.space == space
                    && b.gpuaddr
                        .checked_add(b.len)
                        .is_some_and(|b_end| gpuaddr < b_end && end > b.gpuaddr)
            })
        });
        if end.is_none() || !gpuaddr.is_multiple_of(PAGE) || overlaps_same_space {
            self.backend.free(space, gpuaddr, len);
            if created {
                self.destroy_space(owner);
            }
            return Err(EIO);
        }
        let buffer = Buffer {
            owner,
            space,
            id: self.next_id,
            gpuaddr,
            len,
        };
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.buffers[slot] = Some(buffer);
        Ok((buffer, created))
    }

    /// Frees the first buffer matching `find`.
    fn release(&mut self, find: impl Fn(&Buffer) -> bool) -> Result<(), isize> {
        let slot = self
            .buffers
            .iter()
            .position(|b| b.as_ref().is_some_and(&find))
            .ok_or(EINVAL)?;
        if let Some(buffer) = self.buffers[slot].take() {
            self.backend.free(buffer.space, buffer.gpuaddr, buffer.len);
        }
        Ok(())
    }

    fn alloc(&mut self, owner: u32, arg: u64, user: &mut impl UserMemory) -> Result<(), isize> {
        let mut raw = load::<24>(user, arg)?;
        let (buffer, created) =
            self.allocate(owner, get_u64(&raw, 8), u64::from(get_u32(&raw, 16)))?;
        put_u64(&mut raw, 0, buffer.gpuaddr);
        store(user, arg, &raw).inspect_err(|_| {
            let _ = self.release(|b| b.owner == owner && b.id == buffer.id);
            if created {
                self.destroy_space(owner);
            }
        })
    }

    fn alloc_id(&mut self, owner: u32, arg: u64, user: &mut impl UserMemory) -> Result<(), isize> {
        let mut raw = load::<48>(user, arg)?;
        let (buffer, created) =
            self.allocate(owner, get_u64(&raw, 8), u64::from(get_u32(&raw, 4)))?;
        put_u32(&mut raw, 0, buffer.id);
        put_u64(&mut raw, 16, buffer.len);
        put_u64(&mut raw, 24, buffer.gpuaddr);
        store(user, arg, &raw).inspect_err(|_| {
            let _ = self.release(|b| b.owner == owner && b.id == buffer.id);
            if created {
                self.destroy_space(owner);
            }
        })
    }

    /// An IB must lie strictly inside one buffer belonging to both `owner` and `space`.
    fn owns_range(&self, owner: u32, space: GpuAddressSpace, gpuaddr: u64, size: u64) -> bool {
        let Some(end) = gpuaddr.checked_add(size) else {
            return false;
        };
        self.buffers.iter().flatten().any(|b| {
            b.owner == owner
                && b.space == space
                && gpuaddr >= b.gpuaddr
                && b.gpuaddr
                    .checked_add(b.len)
                    .is_some_and(|b_end| end <= b_end)
        })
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
                || !self.owns_range(owner, context.space, gpuaddr, size)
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
            .submit(context.space, &ibs[..numcmds], slot, timestamp)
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

    struct User {
        mem: std::vec::Vec<u8>,
        read_only_range: Option<(usize, usize)>,
    }
    impl User {
        fn new(len: usize) -> Self {
            Self {
                mem: std::vec![0; len],
                read_only_range: None,
            }
        }
    }
    impl UserMemory for User {
        fn read(&mut self, address: u64, out: &mut [u8]) -> Result<(), UserFault> {
            let at = usize::try_from(address).map_err(|_| UserFault)?;
            let end = at.checked_add(out.len()).ok_or(UserFault)?;
            out.copy_from_slice(self.mem.get(at..end).ok_or(UserFault)?);
            Ok(())
        }
        fn write(&mut self, address: u64, data: &[u8]) -> Result<(), UserFault> {
            let at = usize::try_from(address).map_err(|_| UserFault)?;
            let end = at.checked_add(data.len()).ok_or(UserFault)?;
            if let Some((ro_start, ro_end)) = self.read_only_range {
                if at < ro_end && end > ro_start {
                    return Err(UserFault);
                }
            }
            self.mem
                .get_mut(at..end)
                .ok_or(UserFault)?
                .copy_from_slice(data);
            Ok(())
        }
    }

    #[derive(Default)]
    struct Gpu {
        next_as: u32,
        next: u64,
        fixed_gpuaddr: Option<u64>,
        fail_create_as: bool,
        forced_as: Option<GpuAddressSpace>,
        active_spaces: std::vec::Vec<GpuAddressSpace>,
        destroyed_spaces: std::vec::Vec<GpuAddressSpace>,
        allocs: std::vec::Vec<(GpuAddressSpace, u64, u64)>,
        freed: std::vec::Vec<(GpuAddressSpace, u64, u64)>,
        submitted: std::vec::Vec<(GpuAddressSpace, IndirectBuffer)>,
        retired: [u32; MAX_CONTEXTS],
    }
    impl GpuBackend for Gpu {
        fn create_address_space(&mut self) -> Option<GpuAddressSpace> {
            if self.fail_create_as {
                return None;
            }
            let space = if let Some(forced) = self.forced_as.take() {
                forced
            } else {
                self.next_as += 1;
                GpuAddressSpace(self.next_as)
            };
            if !self.active_spaces.contains(&space) {
                self.active_spaces.push(space);
            }
            Some(space)
        }
        fn destroy_address_space(&mut self, space: GpuAddressSpace) {
            let pos = self
                .active_spaces
                .iter()
                .position(|&s| s == space)
                .expect("destroy called for active address space");
            self.active_spaces.remove(pos);
            self.destroyed_spaces.push(space);
        }
        fn alloc(&mut self, space: GpuAddressSpace, len: u64, _read_only: bool) -> Option<u64> {
            assert!(
                self.active_spaces.contains(&space),
                "alloc called on inactive address space"
            );
            let addr = if let Some(fixed) = self.fixed_gpuaddr {
                fixed
            } else {
                self.next += 0x10_0000;
                self.next
            };
            if len <= 0x10_0000 {
                self.allocs.push((space, addr, len));
                Some(addr)
            } else {
                None
            }
        }
        fn free(&mut self, space: GpuAddressSpace, gpuaddr: u64, len: u64) {
            if let Some(pos) = self
                .allocs
                .iter()
                .position(|&entry| entry == (space, gpuaddr, len))
            {
                self.allocs.remove(pos);
            }
            self.freed.push((space, gpuaddr, len));
        }
        fn submit(
            &mut self,
            space: GpuAddressSpace,
            ibs: &[IndirectBuffer],
            slot: usize,
            ts: u32,
        ) -> Result<(), SubmitError> {
            assert!(
                self.active_spaces.contains(&space),
                "submit called on inactive address space"
            );
            for &ib in ibs {
                self.submitted.push((space, ib));
            }
            self.retired[slot] = ts;
            Ok(())
        }
        fn retired(&mut self, slot: usize) -> u32 {
            self.retired[slot]
        }
        fn reset_slot(&mut self, slot: usize) {
            self.retired[slot] = 0;
        }
        fn wait(&mut self, _: usize, _: u32, _: u32) -> bool {
            false
        }
    }

    /// Creates a context at offset 0 and a one-page buffer at offset 16 for owner 1.
    fn setup() -> (KgslDevice<Gpu>, User) {
        let mut device = KgslDevice::new(Gpu::default(), AdrenoProfile::a610());
        let mut user = User::new(256);
        assert_eq!(
            device.ioctl(1, abi::IOCTL_KGSL_DRAWCTXT_CREATE, 0, &mut user),
            0
        );
        put_u64(&mut user.mem, 24, 100);
        assert_eq!(
            device.ioctl(1, abi::IOCTL_KGSL_GPUMEM_ALLOC, 16, &mut user),
            0
        );
        (device, user)
    }

    /// Writes a `KGSL_GPU_COMMAND` at 64 pointing to one IB record at 128.
    fn command(user: &mut User, context_id: u32, gpuaddr: u64, size: u64) {
        put_u64(&mut user.mem, 72, 128);
        put_u32(&mut user.mem, 80, 32);
        put_u32(&mut user.mem, 84, 1);
        put_u32(&mut user.mem, 120, context_id);
        put_u64(&mut user.mem, 136, gpuaddr);
        put_u64(&mut user.mem, 144, size);
        put_u32(&mut user.mem, 152, CMDLIST_IB);
    }

    #[test]
    fn submit_wait_and_close() {
        let (mut device, mut user) = setup();
        let space_a = device.address_space(1).unwrap();
        let gpuaddr = get_u64(&user.mem, 16);
        command(&mut user, 1, gpuaddr, 64);
        assert_eq!(
            device.ioctl(1, abi::IOCTL_KGSL_GPU_COMMAND, 64, &mut user),
            0
        );
        assert_eq!(get_u32(&user.mem, 124), 1, "timestamp returned");
        assert_eq!(device.backend.submitted[0].0, space_a);
        assert_eq!(device.backend.submitted[0].1.dwords, 16);
        put_u32(&mut user.mem, 200, 1);
        put_u32(&mut user.mem, 204, 1);
        let wait = abi::IOCTL_KGSL_DEVICE_WAITTIMESTAMP_CTXTID;
        assert_eq!(device.ioctl(1, wait, 200, &mut user), 0);
        put_u32(&mut user.mem, 204, 2);
        assert_eq!(device.ioctl(1, wait, 200, &mut user), EINVAL);
        device.close(1);
        assert_eq!(device.address_space(1), None);
        assert_eq!(device.backend.freed, std::vec![(space_a, gpuaddr, PAGE)]);
        assert_eq!(device.backend.destroyed_spaces, std::vec![space_a]);
    }

    #[test]
    fn owners_have_isolated_address_spaces_and_cannot_cross_reference() {
        let (mut device, mut user) = setup();
        let ctx_a = get_u32(&user.mem, 4);
        let addr_a = get_u64(&user.mem, 16);
        let space_a = device.address_space(1).unwrap();

        // Owner 1 also allocates a buffer by ID to test FREE_ID and mmap_range isolation.
        put_u64(&mut user.mem, 208, 128);
        assert_eq!(
            device.ioctl(1, abi::IOCTL_KGSL_GPUMEM_ALLOC_ID, 200, &mut user),
            0
        );
        let id_a = get_u32(&user.mem, 200);
        let addr_a_id = get_u64(&user.mem, 224);

        // Owner 2 creates its own context and buffer.
        assert_eq!(
            device.ioctl(2, abi::IOCTL_KGSL_DRAWCTXT_CREATE, 0, &mut user),
            0
        );
        let ctx_b = get_u32(&user.mem, 4);
        put_u64(&mut user.mem, 24, 100);
        assert_eq!(
            device.ioctl(2, abi::IOCTL_KGSL_GPUMEM_ALLOC, 16, &mut user),
            0
        );
        let addr_b = get_u64(&user.mem, 16);
        let space_b = device.address_space(2).unwrap();
        assert_ne!(space_a, space_b);

        // Owner 2 cannot submit an IB pointing into Owner 1's buffer.
        command(&mut user, ctx_b, addr_a, 64);
        let submit = abi::IOCTL_KGSL_GPU_COMMAND;
        assert_eq!(device.ioctl(2, submit, 64, &mut user), EINVAL);
        // Owner 2 cannot submit on Owner 1's context.
        command(&mut user, ctx_a, addr_b, 64);
        assert_eq!(device.ioctl(2, submit, 64, &mut user), EINVAL);
        assert!(device.backend.submitted.is_empty());

        // Owner 2 cannot free or query Owner 1's buffers.
        put_u64(&mut user.mem, 160, addr_a);
        assert_eq!(
            device.ioctl(2, abi::IOCTL_KGSL_SHAREDMEM_FREE, 160, &mut user),
            EINVAL
        );
        put_u32(&mut user.mem, 160, id_a);
        assert_eq!(
            device.ioctl(2, abi::IOCTL_KGSL_GPUMEM_FREE_ID, 160, &mut user),
            EINVAL
        );
        assert_eq!(device.mmap_range(2, addr_a), None);
        assert_eq!(device.mmap_range(2, addr_a_id), None);
        assert_eq!(device.mmap_range(2, u64::from(id_a) << 12), None);
        assert_eq!(device.mmap_range(1, addr_a), Some((addr_a, PAGE)));
        assert_eq!(device.mmap_range(1, u64::from(id_a) << 12), Some((addr_a_id, PAGE)));

        // Owner 2 cannot destroy, wait, or read timestamps on Owner 1's context.
        put_u32(&mut user.mem, 160, ctx_a);
        assert_eq!(
            device.ioctl(2, abi::IOCTL_KGSL_DRAWCTXT_DESTROY, 160, &mut user),
            EINVAL
        );
        put_u32(&mut user.mem, 164, 0);
        put_u32(&mut user.mem, 168, 0);
        assert_eq!(
            device.ioctl(
                2,
                abi::IOCTL_KGSL_DEVICE_WAITTIMESTAMP_CTXTID,
                160,
                &mut user
            ),
            EINVAL
        );
        put_u32(&mut user.mem, 164, 3);
        assert_eq!(
            device.ioctl(
                2,
                abi::IOCTL_KGSL_CMDSTREAM_READTIMESTAMP_CTXTID,
                160,
                &mut user
            ),
            EINVAL
        );

        // Each owner's valid submit binds its own address space handle.
        command(&mut user, ctx_a, addr_a, 64);
        assert_eq!(device.ioctl(1, submit, 64, &mut user), 0);
        command(&mut user, ctx_b, addr_b, 128);
        assert_eq!(device.ioctl(2, submit, 64, &mut user), 0);
        assert_eq!(
            device.backend.submitted,
            std::vec![
                (
                    space_a,
                    IndirectBuffer {
                        gpuaddr: addr_a,
                        dwords: 16
                    }
                ),
                (
                    space_b,
                    IndirectBuffer {
                        gpuaddr: addr_b,
                        dwords: 32
                    }
                ),
            ]
        );
    }

    #[test]
    fn identical_gpu_vas_in_separate_spaces_stay_isolated() {
        let mut device = KgslDevice::new(Gpu::default(), AdrenoProfile::a610());
        device.backend.fixed_gpuaddr = Some(0x10_0000);
        let mut user = User::new(256);

        for owner in [1u32, 2u32] {
            assert_eq!(
                device.ioctl(owner, abi::IOCTL_KGSL_DRAWCTXT_CREATE, 0, &mut user),
                0
            );
            put_u64(&mut user.mem, 24, 64);
            assert_eq!(
                device.ioctl(owner, abi::IOCTL_KGSL_GPUMEM_ALLOC, 16, &mut user),
                0
            );
            assert_eq!(get_u64(&user.mem, 16), 0x10_0000);
        }
        let space_a = device.address_space(1).unwrap();
        let space_b = device.address_space(2).unwrap();
        assert_ne!(space_a, space_b);

        // Freeing 0x10_0000 as owner 2 releases only owner 2's buffer.
        put_u64(&mut user.mem, 200, 0x10_0000);
        assert_eq!(
            device.ioctl(2, abi::IOCTL_KGSL_SHAREDMEM_FREE, 200, &mut user),
            0
        );
        assert_eq!(device.backend.freed, std::vec![(space_b, 0x10_0000, PAGE)]);

        command(&mut user, 2, 0x10_0000, 64);
        assert_eq!(
            device.ioctl(2, abi::IOCTL_KGSL_GPU_COMMAND, 64, &mut user),
            EINVAL
        );
        command(&mut user, 1, 0x10_0000, 64);
        assert_eq!(
            device.ioctl(1, abi::IOCTL_KGSL_GPU_COMMAND, 64, &mut user),
            0
        );
        assert_eq!(device.backend.submitted[0].0, space_a);
    }

    #[test]
    fn foreign_owner_and_out_of_bounds_or_wrapping_ib_are_refused() {
        let (mut device, mut user) = setup();
        let gpuaddr = get_u64(&user.mem, 16);
        let submit = abi::IOCTL_KGSL_GPU_COMMAND;

        // Foreign owner submit and free.
        command(&mut user, 1, gpuaddr, 64);
        assert_eq!(device.ioctl(2, submit, 64, &mut user), EINVAL);
        put_u64(&mut user.mem, 200, gpuaddr);
        assert_eq!(
            device.ioctl(2, abi::IOCTL_KGSL_SHAREDMEM_FREE, 200, &mut user),
            EINVAL
        );

        // Out-of-bounds, unmapped, wrapping, unaligned, zero-size, missing IB flag.
        command(&mut user, 1, gpuaddr + PAGE - 32, 64);
        assert_eq!(device.ioctl(1, submit, 64, &mut user), EINVAL);
        command(&mut user, 1, gpuaddr + PAGE, 64);
        assert_eq!(device.ioctl(1, submit, 64, &mut user), EINVAL);
        command(&mut user, 1, u64::MAX - 3, 8);
        assert_eq!(device.ioctl(1, submit, 64, &mut user), EINVAL);
        command(&mut user, 1, gpuaddr + 2, 4);
        assert_eq!(device.ioctl(1, submit, 64, &mut user), EINVAL);
        command(&mut user, 1, gpuaddr, 6);
        assert_eq!(device.ioctl(1, submit, 64, &mut user), EINVAL);
        command(&mut user, 1, gpuaddr, 0);
        assert_eq!(device.ioctl(1, submit, 64, &mut user), EINVAL);
        command(&mut user, 1, gpuaddr, 64);
        put_u32(&mut user.mem, 152, 0);
        assert_eq!(device.ioctl(1, submit, 64, &mut user), EINVAL);

        // Overflowing cmdlist pointer returns EFAULT.
        command(&mut user, 1, gpuaddr, 64);
        put_u64(&mut user.mem, 72, u64::MAX);
        assert_eq!(device.ioctl(1, submit, 64, &mut user), EFAULT);

        // Spanning across two separate buffers of the same owner is rejected.
        put_u64(&mut user.mem, 24, 64);
        assert_eq!(
            device.ioctl(1, abi::IOCTL_KGSL_GPUMEM_ALLOC, 16, &mut user),
            0
        );
        let addr2 = get_u64(&user.mem, 16);
        command(&mut user, 1, gpuaddr, (addr2 - gpuaddr) + 64);
        assert_eq!(device.ioctl(1, submit, 64, &mut user), EINVAL);

        assert!(device.backend.submitted.is_empty());
    }

    #[test]
    fn release_owner_cleans_only_that_owner_and_destroys_its_space() {
        let (mut device, mut user) = setup();
        let addr_a1 = get_u64(&user.mem, 16);
        put_u64(&mut user.mem, 24, 64);
        assert_eq!(
            device.ioctl(1, abi::IOCTL_KGSL_GPUMEM_ALLOC, 16, &mut user),
            0
        );
        let addr_a2 = get_u64(&user.mem, 16);
        let space_a = device.address_space(1).unwrap();

        assert_eq!(
            device.ioctl(2, abi::IOCTL_KGSL_DRAWCTXT_CREATE, 0, &mut user),
            0
        );
        let ctx_b = get_u32(&user.mem, 4);
        put_u64(&mut user.mem, 24, 64);
        assert_eq!(
            device.ioctl(2, abi::IOCTL_KGSL_GPUMEM_ALLOC, 16, &mut user),
            0
        );
        let addr_b = get_u64(&user.mem, 16);
        let space_b = device.address_space(2).unwrap();

        // Tear down owner 1; repeated teardown must be a no-op.
        device.release_owner(1);
        device.release_owner(1);
        assert_eq!(device.address_space(1), None);
        assert_eq!(device.address_space(2), Some(space_b));
        assert_eq!(device.backend.destroyed_spaces, std::vec![space_a]);
        assert_eq!(
            device.backend.freed,
            std::vec![(space_a, addr_a1, PAGE), (space_a, addr_a2, PAGE)]
        );
        assert_eq!(device.mmap_range(1, addr_a1), None);
        assert_eq!(device.mmap_range(2, addr_b), Some((addr_b, PAGE)));

        // Owner 2 continues submitting cleanly inside its own address space.
        command(&mut user, ctx_b, addr_b, 64);
        assert_eq!(
            device.ioctl(2, abi::IOCTL_KGSL_GPU_COMMAND, 64, &mut user),
            0
        );
        assert_eq!(device.backend.submitted[0].0, space_b);

        // Tear down owner 2.
        device.release_owner(2);
        assert_eq!(device.address_space(2), None);
        assert_eq!(device.backend.destroyed_spaces, std::vec![space_a, space_b]);
        assert!(device.backend.active_spaces.is_empty());
        assert!(device.backend.allocs.is_empty());
    }

    #[test]
    fn backend_space_errors_and_fault_rollbacks() {
        let mut device = KgslDevice::new(Gpu::default(), AdrenoProfile::a610());
        let mut user = User::new(256);

        // Out of address spaces returns ENOMEM.
        device.backend.fail_create_as = true;
        assert_eq!(
            device.ioctl(1, abi::IOCTL_KGSL_DRAWCTXT_CREATE, 0, &mut user),
            ENOMEM
        );
        assert_eq!(device.address_space(1), None);
        device.backend.fail_create_as = false;

        // Faulting store on first context_create rolls back the newly created space.
        user.read_only_range = Some((0, 8));
        assert_eq!(
            device.ioctl(1, abi::IOCTL_KGSL_DRAWCTXT_CREATE, 0, &mut user),
            EFAULT
        );
        assert_eq!(device.address_space(1), None);
        assert_eq!(device.backend.destroyed_spaces.len(), 1);
        user.read_only_range = None;

        // Faulting store on first alloc rolls back both buffer and newly created space.
        put_u64(&mut user.mem, 24, 64);
        user.read_only_range = Some((16, 40));
        assert_eq!(
            device.ioctl(1, abi::IOCTL_KGSL_GPUMEM_ALLOC, 16, &mut user),
            EFAULT
        );
        assert_eq!(device.address_space(1), None);
        assert!(device.backend.allocs.is_empty());
        user.read_only_range = None;

        // Owner 1 gets a valid space; colliding handle for owner 2 is refused safely.
        assert_eq!(
            device.ioctl(1, abi::IOCTL_KGSL_DRAWCTXT_CREATE, 0, &mut user),
            0
        );
        let space_a = device.address_space(1).unwrap();
        device.backend.forced_as = Some(space_a);
        assert_eq!(
            device.ioctl(2, abi::IOCTL_KGSL_DRAWCTXT_CREATE, 0, &mut user),
            EIO
        );
        assert_eq!(device.address_space(1), Some(space_a));
        assert_eq!(device.address_space(2), None);

        // Backend returning an unaligned address fails with EIO and rolls back.
        device.backend.fixed_gpuaddr = Some(0x10_0001);
        put_u64(&mut user.mem, 24, 64);
        assert_eq!(
            device.ioctl(3, abi::IOCTL_KGSL_GPUMEM_ALLOC, 16, &mut user),
            EIO
        );
        assert_eq!(device.address_space(3), None);
        assert!(device.backend.allocs.is_empty());
    }

    #[test]
    fn device_info_reports_a610() {
        let (mut device, mut user) = setup();
        put_u32(&mut user.mem, 64, abi::KGSL_PROP_DEVICE_INFO);
        put_u64(&mut user.mem, 72, 128);
        put_u64(&mut user.mem, 80, 40);
        let get = abi::IOCTL_KGSL_DEVICE_GETPROPERTY;
        assert_eq!(device.ioctl(1, get, 64, &mut user), 0);
        assert_eq!(get_u32(&user.mem, 132), 0x0601_0000);
        assert_eq!(get_u32(&user.mem, 152), 610);
    }
}
