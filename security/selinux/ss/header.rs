//! Header-only inspection for boot probes. Never installs a policy.
use crate::selinux::*;
/// Policy action for unknown security classes and permissions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleUnknown {
    /// Deny unknown classes/permissions at access check time (kernel default).
    Deny,
    /// Reject loading the policy if unknown classes/permissions exist.
    Reject,
    /// Allow unknown classes/permissions.
    Allow,
}

impl HandleUnknown {
    /// Decode unknown-handling mode from a `policydb` `config` bitfield.
    pub const fn from_flags(flags: u32) -> Result<Self, SelinuxError> {
        match flags & POLICYDB_CONFIG_UNKNOWN_MASK {
            POLICYDB_CONFIG_UNKNOWN_DENY => Ok(Self::Deny),
            POLICYDB_CONFIG_UNKNOWN_REJECT => Ok(Self::Reject),
            POLICYDB_CONFIG_UNKNOWN_ALLOW => Ok(Self::Allow),
            _ => Err(SelinuxError::InvalidValue),
        }
    }

    /// Returns `true` when unknown classes/permissions are denied or rejected.
    #[inline]
    pub const fn is_deny(self) -> bool {
        !matches!(self, Self::Allow)
    }

    /// Returns a short lowercase name suitable for boot logs.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Reject => "reject",
            Self::Allow => "allow",
        }
    }
}

/// Summary metadata decoded from a binary SELinux `policydb` header or full blob.
///
/// Stores only fixed-size header fields (zero heap allocation, safe for early
/// boot and multi-MiB binary `policydb` images).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicydbSummary {
    /// Policy format version (`15..=33`).
    pub version: u32,
    /// Raw policy `config` bitfield.
    pub flags: u32,
    /// `true` if `POLICYDB_CONFIG_MLS` is set.
    pub mls: bool,
    /// Decoded `handle_unknown` behavior (`deny`, `reject`, or `allow`).
    pub handle_unknown: HandleUnknown,
    /// `true` if unknown classes/permissions are denied or rejected.
    pub deny_unknown: bool,
    /// Number of symbol tables reported (`0` if only a 24-byte header was provided).
    pub sym_num: u32,
    /// Number of initial ocontext tables reported (`0` if only a 24-byte header was provided).
    pub ocon_num: u32,
    /// `true` if the input contained at least [`POLICYDB_EXT_HEADER_LEN`] bytes
    /// so `sym_num` and `ocon_num` were decoded from the header.
    pub has_ext_header: bool,
    /// Total byte length of the inspected slice (or overridden via [`Self::with_total_len`]).
    pub total_len: usize,
}

impl PolicydbSummary {
    /// Replace `total_len` with the full on-disk file size when only a prefix was parsed.
    #[inline]
    pub const fn with_total_len(mut self, total_len: usize) -> Self {
        self.total_len = total_len;
        self
    }

    /// Convert into [`SelinuxPolicyInfo`] for compatibility with existing callers.
    #[inline]
    pub const fn to_policy_info(self) -> SelinuxPolicyInfo {
        SelinuxPolicyInfo {
            version: self.version,
            flags: self.flags,
            mls: self.mls,
            deny_unknown: self.deny_unknown,
            sym_num: self.sym_num,
            ocon_num: self.ocon_num,
            total_len: self.total_len,
        }
    }
}

/// Parse and validate a binary SELinux `policydb` header (or full policy blob)
/// without allocating or copying the policy body.
///
/// Accepts either a full binary `policydb` blob or a prefix of at least
/// [`POLICYDB_MIN_HEADER_LEN`] bytes (`24` bytes; [`POLICYDB_EXT_HEADER_LEN`] = `32`
/// bytes to also decode `sym_num` and `ocon_num`).
pub fn parse_policydb_summary(bytes: &[u8]) -> Result<PolicydbSummary, SelinuxError> {
    let info = SelinuxPolicyInfo::parse(bytes)?;
    let handle_unknown = HandleUnknown::from_flags(info.flags)?;
    Ok(PolicydbSummary {
        version: info.version,
        flags: info.flags,
        mls: info.mls,
        handle_unknown,
        deny_unknown: handle_unknown.is_deny(),
        sym_num: info.sym_num,
        ocon_num: info.ocon_num,
        has_ext_header: bytes.len() >= POLICYDB_EXT_HEADER_LEN,
        total_len: info.total_len,
    })
}

/// Metadata extracted from a validated binary SELinux `policydb` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelinuxPolicyInfo {
    /// Policy format version (`15..=33`).
    pub version: u32,
    /// Raw policy `config` bitfield (MLS, unknown handling).
    pub flags: u32,
    /// `true` if `POLICYDB_CONFIG_MLS` is set.
    pub mls: bool,
    /// `true` if unknown classes/permissions are denied or rejected.
    pub deny_unknown: bool,
    /// Number of symbol tables reported (0 if only 24-byte header provided).
    pub sym_num: u32,
    /// Number of initial ocontext tables reported (0 if only 24-byte header provided).
    pub ocon_num: u32,
    /// Total byte length of the supplied policy blob.
    pub total_len: usize,
}

#[inline]
fn read_le_u32(data: &[u8], offset: usize) -> Result<u32, SelinuxError> {
    let end = offset.checked_add(4).ok_or(SelinuxError::TruncatedPolicy)?;
    let slice = data.get(offset..end).ok_or(SelinuxError::TruncatedPolicy)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

impl SelinuxPolicyInfo {
    /// Parse and validate a binary SELinux `policydb` header without panicking
    /// on truncated or corrupt input.
    pub fn parse(blob: &[u8]) -> Result<Self, SelinuxError> {
        if blob.is_empty() {
            return Err(SelinuxError::EmptyPolicy);
        }
        if blob.len() < 8 {
            return Err(SelinuxError::TruncatedPolicy);
        }

        let magic = read_le_u32(blob, 0)?;
        if magic != SELINUX_POLICYDB_MAGIC {
            return Err(SelinuxError::BadMagic);
        }

        let str_len = read_le_u32(blob, 4)?;
        if str_len as usize != SELINUX_POLICYDB_STRING.len() {
            return Err(SelinuxError::BadPolicyString);
        }

        let str_end = 8usize
            .checked_add(str_len as usize)
            .ok_or(SelinuxError::TruncatedPolicy)?;
        let ident = blob.get(8..str_end).ok_or(SelinuxError::TruncatedPolicy)?;
        if ident != SELINUX_POLICYDB_STRING {
            return Err(SelinuxError::BadPolicyString);
        }

        if blob.len() < POLICYDB_MIN_HEADER_LEN {
            return Err(SelinuxError::TruncatedPolicy);
        }

        let version = read_le_u32(blob, str_end)?;
        if !(POLICYDB_VERSION_MIN..=POLICYDB_VERSION_MAX).contains(&version) {
            return Err(SelinuxError::UnsupportedVersion);
        }

        let flags = read_le_u32(blob, str_end + 4)?;
        let mls = (flags & POLICYDB_CONFIG_MLS) != 0;
        let deny_unknown = (flags & POLICYDB_CONFIG_UNKNOWN_MASK) != POLICYDB_CONFIG_UNKNOWN_ALLOW;

        let (sym_num, ocon_num) = if blob.len() >= POLICYDB_EXT_HEADER_LEN {
            (
                read_le_u32(blob, str_end + 8)?,
                read_le_u32(blob, str_end + 12)?,
            )
        } else {
            (0, 0)
        };

        Ok(Self {
            version,
            flags,
            mls,
            deny_unknown,
            sym_num,
            ocon_num,
            total_len: blob.len(),
        })
    }
}
