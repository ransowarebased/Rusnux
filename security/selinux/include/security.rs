//! Shared SELinux API types and constants.
/// Little-endian magic number at byte offset 0 of a binary SELinux `policydb`.
pub const SELINUX_POLICYDB_MAGIC: u32 = 0xF97C_FF8C;
/// Identification string stored at the start of every SELinux binary policy.
pub const SELINUX_POLICYDB_STRING: &[u8] = b"SE Linux";
/// Minimum supported binary `policydb` format version.
pub const POLICYDB_VERSION_MIN: u32 = 15;
/// Maximum supported binary `policydb` format version.
pub const POLICYDB_VERSION_MAX: u32 = 33;
/// Default reported policy version before a policy is loaded.
pub const DEFAULT_POLICYVERS: u32 = 30;
/// `config` flag indicating Multi-Level Security (MLS) is enabled.
pub const POLICYDB_CONFIG_MLS: u32 = 1 << 0;
/// `config` mask for unknown class/permission handling.
pub const POLICYDB_CONFIG_UNKNOWN_MASK: u32 = 0b11 << 1;
/// `config` value for `handle_unknown = deny` (neither reject nor allow set).
pub const POLICYDB_CONFIG_UNKNOWN_DENY: u32 = 0;
/// `config` value for `handle_unknown = reject`.
pub const POLICYDB_CONFIG_UNKNOWN_REJECT: u32 = 1 << 1;
/// `config` value for `handle_unknown = allow`.
pub const POLICYDB_CONFIG_UNKNOWN_ALLOW: u32 = 1 << 2;
/// Minimum header length: magic (4) + str_len (4) + "SE Linux" (8) + version (4) + config (4).
pub const POLICYDB_MIN_HEADER_LEN: usize = 24;
/// Extended header length including `sym_num` (4) and `ocon_num` (4).
pub const POLICYDB_EXT_HEADER_LEN: usize = 32;
/// Size in bytes of the `/sys/fs/selinux/status` kernel page header.
pub const SELINUX_STATUS_LEN: usize = 20;
/// Kernel status ABI version number.
pub const SELINUX_STATUS_VERSION: u32 = 1;
/// Maximum serialized context length, including an optional NUL.
pub const SELINUX_MAX_CONTEXT_LEN: usize = 4096;

/// SELinux enforcement mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelinuxMode {
    /// Log/count denials but allow all operations.
    Permissive = 0,
    /// Reject denied operations with [`SelinuxError::AccessDenied`].
    Enforcing = 1,
}

impl SelinuxMode {
    /// Convert a numeric flag (`0` or `1`) to a [`SelinuxMode`].
    #[inline]
    pub const fn from_u8(val: u8) -> Result<Self, SelinuxError> {
        match val {
            0 => Ok(Self::Permissive),
            1 => Ok(Self::Enforcing),
            _ => Err(SelinuxError::InvalidValue),
        }
    }

    /// Return `0` for `Permissive`, `1` for `Enforcing`.
    #[inline]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// Errors returned by SELinux policy parsing, node I/O, or access checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelinuxError {
    /// Policy blob was empty.
    EmptyPolicy,
    /// Policy blob ended before the required header fields.
    TruncatedPolicy,
    /// Policy magic did not match [`SELINUX_POLICYDB_MAGIC`].
    BadMagic,
    /// Policy identification string did not match `"SE Linux"`.
    BadPolicyString,
    /// Policy version was outside `15..=33`.
    UnsupportedVersion,
    /// Supplied value was malformed or out of range for the node.
    InvalidValue,
    /// Requested `/sys/fs/selinux/<name>` node does not exist.
    UnknownNode,
    /// Attempted to write to a read-only `/sys/fs/selinux` node.
    ReadOnlyNode,
    /// Attempted to read from a write-only `/sys/fs/selinux` node.
    WriteOnlyNode,
    /// Caller-supplied output buffer was too small for the node payload.
    BufferTooSmall,
    /// Access check denied while in `Enforcing` mode.
    AccessDenied,
}

/// Maximum policy size accepted on the early kernel heap.
pub const MAX_POLICY_BYTES: usize = 2 * 1024 * 1024;
/// Initial SIDs assigned by the policy compiler.
pub const SECINITSID_KERNEL: u32 = 1;
/// Security server SID.
pub const SECINITSID_SECURITY: u32 = 2;
/// Objects without a security label.
pub const SECINITSID_UNLABELED: u32 = 3;
/// Files on a labeled filesystem that carry no xattr.
pub const SECINITSID_FILE: u32 = 5;
