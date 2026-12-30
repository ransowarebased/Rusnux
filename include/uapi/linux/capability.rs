//! Userspace capability ABI.

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct CapUserHeader {
    pub version: u32,
    pub pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct CapUserData {
    pub effective: u32,
    pub permitted: u32,
    pub inheritable: u32,
}

// Linux capability v3 constant (kept alongside `CapUserHeader`).
pub const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
