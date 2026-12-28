//! Qualcomm `smcinvoke` (`/dev/smcinvoke`) ioctl ABI structs and object handle table.
//!
//! Verified directly from `work/stock_boot/Image` (`smcinvoke_ioctl`).

/// Verified `/dev/smcinvoke` ioctl magic (`0x98`).
pub const SMCINVOKE_IOC_MAGIC: u8 = 0x98;

/// Verified `smcinvoke_ioctl` invoke request command (`nr = 0`, size `0x18`).
pub const SMCINVOKE_IOCTL_INVOKE_REQ: u32 = 0xc018_9800; // size 0x18
/// Verified `smcinvoke_ioctl` accept callback request command (`nr = 1`, size `0x18`).
pub const SMCINVOKE_IOCTL_ACCEPT_REQ: u32 = 0xc018_9801; // size 0x18
/// Verified `smcinvoke_ioctl` server registration command (`nr = 2`, size `0x30`).
pub const SMCINVOKE_IOCTL_SERVER_REQ: u32 = 0xc030_9802; // size 0x30
/// Verified `smcinvoke_ioctl` acknowledge local object command (`nr = 3`, size `0x04`).
pub const SMCINVOKE_IOCTL_ACK_LOCAL_OBJ: u32 = 0xc004_9803; // size 0x04
/// Verified `smcinvoke_ioctl` diagnostic log command (`nr = 4`, size `0x04`).
pub const SMCINVOKE_IOCTL_LOG: u32 = 0xc004_9804; // size 0x04

/// Argument type tag for an input memory blob.
pub const SMCINVOKE_ARG_TYPE_BLOB_IN: u32 = 0;
/// Argument type tag for an output memory blob.
pub const SMCINVOKE_ARG_TYPE_BLOB_OUT: u32 = 1;
/// Argument type tag for an input object handle.
pub const SMCINVOKE_ARG_TYPE_OBJ_IN: u32 = 2;
/// Argument type tag for an output object handle.
pub const SMCINVOKE_ARG_TYPE_OBJ_OUT: u32 = 3;

/// Single argument descriptor passed to `smcinvoke` calls.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SmcInvokeArg {
    /// Userspace buffer address for blob arguments.
    pub addr: u64,
    /// Size in bytes of the blob buffer.
    pub size: u64,
    /// Object handle file descriptor or table identifier for object arguments.
    pub handle: i32,
    /// Argument direction/kind tag (`SMCINVOKE_ARG_TYPE_*`).
    pub arg_type: u32,
}

/// Request payload for [`SMCINVOKE_IOCTL_INVOKE_REQ`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SmcInvokeReq {
    /// Remote object method opcode.
    pub op: u32,
    /// Packed argument counts (BI/BO/OI/OO).
    pub counts: u32,
    /// Return status populated by TrustZone.
    pub result: i32,
    /// Size in bytes of each entry in `args`.
    pub argsize: u32,
    /// Userspace pointer to the [`SmcInvokeArg`] array.
    pub args: u64,
}

/// Request payload for [`SMCINVOKE_IOCTL_ACCEPT_REQ`] callback server dispatch.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SmcInvokeAcceptReq {
    /// Non-zero when returning a response to the previous callback transaction.
    pub has_resp: i32,
    /// Callback transaction identifier.
    pub txn_id: i32,
    /// Result code for the callback response.
    pub result: i32,
    /// Target local callback object identifier.
    pub cbobj_id: i32,
    /// Requested callback method opcode.
    pub op: u32,
    /// Packed argument counts for the callback request.
    pub counts: u32,
    /// Reserved padding field.
    pub reserved: i32,
    /// Size in bytes of each argument descriptor.
    pub argsize: u32,
    /// Length in bytes of the shared callback buffer.
    pub buf_len: u64,
    /// Userspace address of the shared callback buffer.
    pub buf_addr: u64,
}

/// Request payload for [`SMCINVOKE_IOCTL_SERVER_REQ`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SmcInvokeServerReq {
    /// Requested callback server buffer size in bytes.
    pub cb_buf_size: u32,
    /// Reserved alignment padding field.
    pub reserved: u32,
}

/// Classification of an object stored in [`SmcInvokeObjTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmcInvokeObjectType {
    /// Remote object hosted inside TrustZone.
    TzObject,
    /// Local userspace callback object exposed to TrustZone.
    CallbackObject,
    /// Client environment root object.
    ClientEnv,
    /// Shared memory object.
    MemObject,
}

/// Entry tracked in [`SmcInvokeObjTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmcInvokeHandleEntry {
    /// Local positive handle identifier returned to callers.
    pub handle: i32,
    /// TrustZone-assigned object identifier.
    pub tz_id: u32,
    /// Logical kind of object referenced by this entry.
    pub obj_type: SmcInvokeObjectType,
    /// Active reference count for this handle.
    pub refcount: u32,
}

/// Maximum number of concurrent objects tracked by [`SmcInvokeObjTable`].
pub const MAX_SMCINVOKE_OBJECTS: usize = 64;

/// Fixed-capacity `no_std` handle table for `/dev/smcinvoke` objects.
pub struct SmcInvokeObjTable {
    next_handle: i32,
    entries: [Option<SmcInvokeHandleEntry>; MAX_SMCINVOKE_OBJECTS],
}

impl Default for SmcInvokeObjTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SmcInvokeObjTable {
    /// Creates an empty handle table starting handle allocation at `1`.
    pub const fn new() -> Self {
        Self {
            next_handle: 1,
            entries: [None; MAX_SMCINVOKE_OBJECTS],
        }
    }

    /// Inserts a new object entry with refcount `1`, returning its handle or `None` if full.
    pub fn insert(&mut self, tz_id: u32, obj_type: SmcInvokeObjectType) -> Option<i32> {
        let slot = self.entries.iter_mut().find(|e| e.is_none())?;
        let handle = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1).max(1);
        *slot = Some(SmcInvokeHandleEntry {
            handle,
            tz_id,
            obj_type,
            refcount: 1,
        });
        Some(handle)
    }

    /// Looks up the handle entry matching `handle`.
    pub fn get(&self, handle: i32) -> Option<SmcInvokeHandleEntry> {
        self.entries
            .iter()
            .flatten()
            .copied()
            .find(|e| e.handle == handle)
    }

    /// Saturating-increments the reference count for `handle`, returning `false` if absent.
    pub fn retain(&mut self, handle: i32) -> bool {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .flatten()
            .find(|e| e.handle == handle)
        {
            entry.refcount = entry.refcount.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Decrements the reference count for `handle`, freeing the slot when it reaches zero.
    pub fn release(&mut self, handle: i32) -> bool {
        if let Some(idx) = self
            .entries
            .iter()
            .position(|opt| matches!(opt, Some(e) if e.handle == handle))
        {
            if let Some(entry) = self.entries[idx].as_mut() {
                entry.refcount = entry.refcount.saturating_sub(1);
                if entry.refcount == 0 {
                    self.entries[idx] = None;
                }
                return true;
            }
        }
        false
    }
}
