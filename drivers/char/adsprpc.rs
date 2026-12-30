//! Qualcomm ADSP/CDSP FastRPC (`/dev/adsprpc-smd`, `/dev/adsprpc-smd-secure`) ABI & handle table.

use rusnux_uapi::asm_generic::ioctl::{iow, iowr};

/// Base physical address of the CDSP reserved-memory region (`cdsp_regions@53500000`).
pub const CDSP_REGION_BASE: u64 = 0x5350_0000;
/// Base physical address of the ADSP PIL reserved-memory region (`pil_adsp_region@55300000`).
pub const PIL_ADSP_REGION_BASE: u64 = 0x5530_0000;

/// Ioctl type (magic) byte for FastRPC devices (`'R'`).
pub const FASTRPC_IOC_MAGIC: u8 = b'R';

/// Invokes a remote RPC method on a FastRPC handle (`nr = 1`).
pub const FASTRPC_IOCTL_INVOKE: u32 = iowr::<FastRpcInvoke>(FASTRPC_IOC_MAGIC, 1);
/// Maps a DMA/ION buffer into the remote DSP address space (`nr = 2`).
pub const FASTRPC_IOCTL_MMAP: u32 = iowr::<FastRpcMmap>(FASTRPC_IOC_MAGIC, 2);
/// Unmaps a previously mapped buffer from the remote DSP address space (`nr = 3`).
pub const FASTRPC_IOCTL_MUNMAP: u32 = iow::<FastRpcMunmap>(FASTRPC_IOC_MAGIC, 3);
/// Invokes a remote RPC method with attached buffer file descriptors (`nr = 4`).
pub const FASTRPC_IOCTL_INVOKE_FD: u32 = iowr::<FastRpcInvokeFd>(FASTRPC_IOC_MAGIC, 4);
/// Configures the FastRPC execution/QoS mode (`nr = 5`).
pub const FASTRPC_IOCTL_SETMODE: u32 = iow::<u32>(FASTRPC_IOC_MAGIC, 5);
/// Initializes a remote DSP user process domain (`nr = 6`).
pub const FASTRPC_IOCTL_INIT: u32 = iowr::<FastRpcInit>(FASTRPC_IOC_MAGIC, 6);
/// Queries FastRPC driver capability or domain information (`nr = 8`).
pub const FASTRPC_IOCTL_GETINFO: u32 = iowr::<u32>(FASTRPC_IOC_MAGIC, 8);

/// ABI-exact `struct fastrpc_invoke_args`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FastRpcInvokeArgs {
    /// Userspace buffer virtual address.
    pub ptr: u64,
    /// Buffer length in bytes.
    pub length: u64,
    /// Associated DMA/ION file descriptor, or `-1` if none.
    pub fd: i32,
    /// Explicit alignment padding.
    pub _pad: u32,
}

/// ABI-exact `struct fastrpc_invoke`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FastRpcInvoke {
    /// Remote object handle.
    pub handle: u32,
    /// Packed scalars word describing method ID and argument counts.
    pub sc: u32,
    /// Userspace pointer to the [`FastRpcInvokeArgs`] array.
    pub pra: u64,
}

/// ABI-exact `struct fastrpc_invoke_fd`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FastRpcInvokeFd {
    /// Base RPC invocation descriptor.
    pub inv: FastRpcInvoke,
    /// Userspace pointer to an array of per-argument file descriptors.
    pub fds: u64,
}

/// ABI-exact `struct fastrpc_ioctl_mmap`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FastRpcMmap {
    /// File descriptor of the buffer to map on the DSP.
    pub fd: i32,
    /// Mapping flags.
    pub flags: u32,
    /// Input userspace virtual address hint.
    pub vaddrin: u64,
    /// Length in bytes to map.
    pub size: u64,
    /// Output DSP virtual address returned by the driver.
    pub vaddrout: u64,
}

/// ABI-exact `struct fastrpc_ioctl_munmap`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FastRpcMunmap {
    /// DSP virtual address previously returned by [`FASTRPC_IOCTL_MMAP`].
    pub vaddrout: u64,
    /// Length in bytes to unmap.
    pub size: u64,
}

/// ABI-exact `struct fastrpc_ioctl_init`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FastRpcInit {
    /// Process initialization flags.
    pub flags: u32,
    /// Userspace pointer to the remote shell ELF image.
    pub file: u64,
    /// Length in bytes of the shell ELF image.
    pub filelen: u32,
    /// File descriptor backing the shell ELF image.
    pub filefd: i32,
    /// Userspace pointer to the initial DSP heap/code buffer.
    pub mem: u64,
    /// Length in bytes of `mem`.
    pub memlen: u32,
    /// File descriptor backing `mem`.
    pub memfd: i32,
}

/// Entry describing an open FastRPC client session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FastRpcSession {
    /// Local positive handle identifier.
    pub handle: u32,
    /// Target DSP protection domain identifier.
    pub domain: u8,
    /// `true` if opened via the secure FastRPC device node.
    pub secure: bool,
    /// Remote user process identifier on the DSP.
    pub remote_pid: u32,
}

/// Maximum number of concurrent sessions tracked by [`FastRpcHandleTable`].
pub const MAX_FASTRPC_HANDLES: usize = 32;

/// Fixed-capacity `no_std` FastRPC session/handle table.
pub struct FastRpcHandleTable {
    next_handle: u32,
    sessions: [Option<FastRpcSession>; MAX_FASTRPC_HANDLES],
}

impl Default for FastRpcHandleTable {
    fn default() -> Self {
        Self::new()
    }
}

impl FastRpcHandleTable {
    /// Creates an empty handle table starting handle allocation at `1`.
    pub const fn new() -> Self {
        Self {
            next_handle: 1,
            sessions: [None; MAX_FASTRPC_HANDLES],
        }
    }

    /// Allocates and stores a new session entry, returning its handle or `None` if full.
    pub fn open(&mut self, domain: u8, secure: bool, remote_pid: u32) -> Option<u32> {
        let slot = self.sessions.iter_mut().find(|s| s.is_none())?;
        let handle = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1).max(1);
        *slot = Some(FastRpcSession {
            handle,
            domain,
            secure,
            remote_pid,
        });
        Some(handle)
    }

    /// Looks up an active session by `handle`.
    pub fn get(&self, handle: u32) -> Option<FastRpcSession> {
        self.sessions
            .iter()
            .flatten()
            .copied()
            .find(|s| s.handle == handle)
    }

    /// Removes the session matching `handle`, returning `true` if one existed.
    pub fn close(&mut self, handle: u32) -> bool {
        if let Some(idx) = self
            .sessions
            .iter()
            .position(|opt| matches!(opt, Some(s) if s.handle == handle))
        {
            self.sessions[idx] = None;
            true
        } else {
            false
        }
    }
}
