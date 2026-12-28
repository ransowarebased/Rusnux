//! Clean-room Android 11 SELinux (`/sys/fs/selinux`) compatibility layer.
//!
//! Provides `#![no_std]`, `#![forbid(unsafe_code)]` structures and handlers for:
//! - Kernel status page ABI (`SelinuxStatus`: `version`, `sequence`, `enforcing`,
//!   `policyload`, `deny_unknown`)
//! - Binary SELinux `policydb` header parsing & validation (`0xf97c_ff8c`,
//!   `"SE Linux"`, versions `15..=33`)
//! - `/sys/fs/selinux` virtual node reads/writes (`enforce`, `checkreqprot`,
//!   `mls`, `policyvers`, `deny_unknown`, `status`, `load`, `access`, `context`,
//!   `create`, `member`, `relabel`, `user`, `validatetrans`)
//! - Access decision stub that always allows in `Permissive` mode while
//!   counting denials.

use core::mem::{offset_of, size_of};

/// Little-endian magic number at byte offset 0 of a binary SELinux `policydb`.
pub const SELINUX_POLICYDB_MAGIC: u32 = 0xF97C_FF8C;
/// Identification string stored at the start of every SELinux binary policy.
pub const SELINUX_POLICYDB_STRING: &[u8] = b"SE Linux";
/// Minimum supported binary `policydb` format version.
pub const POLICYDB_VERSION_MIN: u32 = 15;
/// Maximum supported binary `policydb` format version.
pub const POLICYDB_VERSION_MAX: u32 = 33;
/// Default reported policy version before a policy is loaded (Android 11).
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
/// Maximum length of a cached context string inside `SelinuxState`.
pub const SELINUX_MAX_CONTEXT_LEN: usize = 64;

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

/// ABI-exact `/sys/fs/selinux/status` kernel status page structure (20 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelinuxStatus {
    /// ABI version (always `1`).
    pub version: u32,
    /// Seqlock counter (even when stable, incremented by 2 on updates).
    pub sequence: u32,
    /// `0` = permissive, `1` = enforcing.
    pub enforcing: u32,
    /// Number of times policy has been loaded/reloaded.
    pub policyload: u32,
    /// Current `deny_unknown` setting (`0` = allow, `1` = deny/reject).
    pub deny_unknown: u32,
}

const _: () = assert!(size_of::<SelinuxStatus>() == SELINUX_STATUS_LEN);
const _: () = assert!(offset_of!(SelinuxStatus, version) == 0);
const _: () = assert!(offset_of!(SelinuxStatus, sequence) == 4);
const _: () = assert!(offset_of!(SelinuxStatus, enforcing) == 8);
const _: () = assert!(offset_of!(SelinuxStatus, policyload) == 12);
const _: () = assert!(offset_of!(SelinuxStatus, deny_unknown) == 16);

impl SelinuxStatus {
    /// Serialize the status struct into its 20-byte little-endian ABI layout.
    pub const fn to_le_bytes(&self) -> [u8; SELINUX_STATUS_LEN] {
        let mut out = [0u8; SELINUX_STATUS_LEN];
        let v = self.version.to_le_bytes();
        let s = self.sequence.to_le_bytes();
        let e = self.enforcing.to_le_bytes();
        let p = self.policyload.to_le_bytes();
        let d = self.deny_unknown.to_le_bytes();

        out[0] = v[0];
        out[1] = v[1];
        out[2] = v[2];
        out[3] = v[3];

        out[4] = s[0];
        out[5] = s[1];
        out[6] = s[2];
        out[7] = s[3];

        out[8] = e[0];
        out[9] = e[1];
        out[10] = e[2];
        out[11] = e[3];

        out[12] = p[0];
        out[13] = p[1];
        out[14] = p[2];
        out[15] = p[3];

        out[16] = d[0];
        out[17] = d[1];
        out[18] = d[2];
        out[19] = d[3];
        out
    }
}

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
/// boot and multi-MiB policies such as Android 11 `precompiled_sepolicy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicydbSummary {
    /// Policy format version (`15..=33`; Android 11 uses `30`).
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
/// Accepts either a full `precompiled_sepolicy` blob or a prefix of at least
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
            (read_le_u32(blob, str_end + 8)?, read_le_u32(blob, str_end + 12)?)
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

/// Write a decimal representation of `value` into `out`, returning byte count.
fn format_u32_decimal(mut value: u32, out: &mut [u8]) -> Result<usize, SelinuxError> {
    let mut tmp = [0u8; 10];
    let mut n = 0usize;
    if value == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while value > 0 {
            tmp[n] = b'0' + (value % 10) as u8;
            value /= 10;
            n += 1;
        }
    }
    if out.len() < n {
        return Err(SelinuxError::BufferTooSmall);
    }
    for i in 0..n {
        out[i] = tmp[n - 1 - i];
    }
    Ok(n)
}

#[inline]
fn copy_bytes(src: &[u8], out: &mut [u8]) -> Result<usize, SelinuxError> {
    if out.len() < src.len() {
        return Err(SelinuxError::BufferTooSmall);
    }
    out[..src.len()].copy_from_slice(src);
    Ok(src.len())
}

/// Parse a boolean flag written to `enforce` or `checkreqprot` (`0`/`1`, `"0"`, `"1"`, optional whitespace/NUL).
fn parse_bool_input(data: &[u8]) -> Result<u8, SelinuxError> {
    if data.is_empty() {
        return Err(SelinuxError::InvalidValue);
    }
    // Strip trailing ASCII whitespace and NUL bytes.
    let mut end = data.len();
    while end > 0 {
        let b = data[end - 1];
        if b == 0 || b == b'\n' || b == b'\r' || b == b' ' || b == b'\t' {
            end -= 1;
        } else {
            break;
        }
    }
    let trimmed = &data[..end];
    match trimmed {
        [0] | b"0" => Ok(0),
        [1] | b"1" => Ok(1),
        _ => Err(SelinuxError::InvalidValue),
    }
}

/// Clean-room Android 11 `/sys/fs/selinux` state machine.
#[derive(Clone, Copy, Debug)]
pub struct SelinuxState {
    mode: SelinuxMode,
    checkreqprot: u32,
    policyvers: u32,
    mls: u32,
    deny_unknown: u32,
    policyload: u32,
    sequence: u32,
    denial_count: u32,
    policy: Option<SelinuxPolicyInfo>,
    last_context: [u8; SELINUX_MAX_CONTEXT_LEN],
    last_context_len: usize,
}

// Keep `SelinuxState` compact so callers never risk large stack/static frames.
const _: () = assert!(size_of::<SelinuxState>() <= 256);

impl Default for SelinuxState {
    fn default() -> Self {
        Self::new()
    }
}

impl SelinuxState {
    /// Default Permissive Android 11-compatible SELinux state.
    pub const fn new() -> Self {
        Self {
            mode: SelinuxMode::Permissive,
            checkreqprot: 0,
            policyvers: DEFAULT_POLICYVERS,
            mls: 1,
            deny_unknown: 0,
            policyload: 0,
            sequence: 0,
            denial_count: 0,
            policy: None,
            last_context: [0u8; SELINUX_MAX_CONTEXT_LEN],
            last_context_len: 0,
        }
    }

    /// Current enforcement mode.
    #[inline]
    pub const fn mode(&self) -> SelinuxMode {
        self.mode
    }

    /// Current `checkreqprot` flag (`0` or `1`).
    #[inline]
    pub const fn checkreqprot(&self) -> u32 {
        self.checkreqprot
    }

    /// Current policy version reported by `/sys/fs/selinux/policyvers`.
    #[inline]
    pub const fn policyvers(&self) -> u32 {
        self.policyvers
    }

    /// Current MLS flag reported by `/sys/fs/selinux/mls`.
    #[inline]
    pub const fn mls(&self) -> u32 {
        self.mls
    }

    /// Current `deny_unknown` flag reported by `/sys/fs/selinux/deny_unknown`.
    #[inline]
    pub const fn deny_unknown(&self) -> u32 {
        self.deny_unknown
    }

    /// Number of successful policy loads.
    #[inline]
    pub const fn policyload(&self) -> u32 {
        self.policyload
    }

    /// Count of access checks that would be denied by policy.
    #[inline]
    pub const fn denial_count(&self) -> u32 {
        self.denial_count
    }

    /// Metadata of the most recently loaded binary policy, if any.
    #[inline]
    pub const fn policy_info(&self) -> Option<SelinuxPolicyInfo> {
        self.policy
    }

    /// Snapshot of the `/sys/fs/selinux/status` kernel page header.
    #[inline]
    pub const fn status(&self) -> SelinuxStatus {
        SelinuxStatus {
            version: SELINUX_STATUS_VERSION,
            sequence: self.sequence,
            enforcing: self.mode.as_u32(),
            policyload: self.policyload,
            deny_unknown: self.deny_unknown,
        }
    }

    /// Update enforcement mode (`0` = permissive, `1` = enforcing).
    pub fn enforce_write(&mut self, val: u8) -> Result<(), SelinuxError> {
        let new_mode = SelinuxMode::from_u8(val)?;
        if new_mode != self.mode {
            self.mode = new_mode;
            self.sequence = self.sequence.wrapping_add(2);
        }
        Ok(())
    }

    /// Validate and load a binary SELinux `policydb`, updating status metadata
    /// and incrementing `policyload`.
    pub fn load_policy(&mut self, blob: &[u8]) -> Result<SelinuxPolicyInfo, SelinuxError> {
        let info = SelinuxPolicyInfo::parse(blob)?;
        self.policyvers = info.version;
        self.mls = u32::from(info.mls);
        self.deny_unknown = u32::from(info.deny_unknown);
        self.policy = Some(info);
        self.policyload = self.policyload.wrapping_add(1);
        self.sequence = self.sequence.wrapping_add(2);
        Ok(info)
    }

    /// Validate and load a binary SELinux `policydb` (such as Android 11
    /// `precompiled_sepolicy`) from `bytes`, returning its [`PolicydbSummary`].
    ///
    /// Stores only fixed-size header metadata inside [`SelinuxState`] and never
    /// copies the policy body.
    pub fn load_policydb_from_bytes(
        &mut self,
        bytes: &[u8],
    ) -> Result<PolicydbSummary, SelinuxError> {
        let summary = parse_policydb_summary(bytes)?;
        self.policyvers = summary.version;
        self.mls = u32::from(summary.mls);
        self.deny_unknown = u32::from(summary.deny_unknown);
        self.policy = Some(summary.to_policy_info());
        self.policyload = self.policyload.wrapping_add(1);
        self.sequence = self.sequence.wrapping_add(2);
        Ok(summary)
    }

    /// Evaluate an SELinux access decision.
    ///
    /// Always returns `Ok(())` in [`SelinuxMode::Permissive`] while counting
    /// denials for non-trivial unprivileged cross-domain requests. In
    /// [`SelinuxMode::Enforcing`], denied requests return
    /// [`SelinuxError::AccessDenied`].
    pub fn check_access(
        &mut self,
        sctx: &str,
        tctx: &str,
        _tclass: &str,
        _perm: &str,
    ) -> Result<(), SelinuxError> {
        let allowed = sctx == tctx
            || sctx.starts_with("u:r:kernel:")
            || sctx.starts_with("u:r:init:");
        if allowed {
            return Ok(());
        }
        self.denial_count = self.denial_count.wrapping_add(1);
        match self.mode {
            SelinuxMode::Permissive => Ok(()),
            SelinuxMode::Enforcing => Err(SelinuxError::AccessDenied),
        }
    }

    fn store_context(&mut self, data: &[u8]) -> Result<usize, SelinuxError> {
        let end = data
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(data.len());
        let ctx = &data[..end];
        if ctx.is_empty() || ctx.len() > SELINUX_MAX_CONTEXT_LEN {
            return Err(SelinuxError::InvalidValue);
        }
        self.last_context[..ctx.len()].copy_from_slice(ctx);
        self.last_context_len = ctx.len();
        Ok(data.len())
    }

    fn read_context(&self, out: &mut [u8]) -> Result<usize, SelinuxError> {
        if self.last_context_len == 0 {
            return copy_bytes(b"u:r:init:s0\0", out);
        }
        let needed = self.last_context_len + 1;
        if out.len() < needed {
            return Err(SelinuxError::BufferTooSmall);
        }
        out[..self.last_context_len].copy_from_slice(&self.last_context[..self.last_context_len]);
        out[self.last_context_len] = 0;
        Ok(needed)
    }

    /// Read a `/sys/fs/selinux/<name>` node into `out`, returning bytes written.
    pub fn read_node(&self, name: &str, out: &mut [u8]) -> Result<usize, SelinuxError> {
        match name {
            "enforce" => format_u32_decimal(self.mode.as_u32(), out),
            "checkreqprot" => format_u32_decimal(self.checkreqprot, out),
            "mls" => format_u32_decimal(self.mls, out),
            "policyvers" => format_u32_decimal(self.policyvers, out),
            "deny_unknown" => format_u32_decimal(self.deny_unknown, out),
            "status" => copy_bytes(&self.status().to_le_bytes(), out),
            "load" | "validatetrans" => Err(SelinuxError::WriteOnlyNode),
            "access" => copy_bytes(b"ffffffff ffffffff ffffffff ffffffff 0 0\0", out),
            "context" | "create" | "member" | "relabel" => self.read_context(out),
            "user" => copy_bytes(b"1\0", out),
            _ => Err(SelinuxError::UnknownNode),
        }
    }

    /// Write `data` to a `/sys/fs/selinux/<name>` node, returning bytes consumed.
    pub fn write_node(&mut self, name: &str, data: &[u8]) -> Result<usize, SelinuxError> {
        match name {
            "enforce" => {
                let val = parse_bool_input(data)?;
                self.enforce_write(val)?;
                Ok(data.len())
            }
            "checkreqprot" => {
                let val = parse_bool_input(data)?;
                self.checkreqprot = u32::from(val);
                Ok(data.len())
            }
            "mls" | "policyvers" | "deny_unknown" | "status" => Err(SelinuxError::ReadOnlyNode),
            "load" => {
                self.load_policy(data)?;
                Ok(data.len())
            }
            "access" | "validatetrans" => Ok(data.len()),
            "context" | "create" | "member" | "relabel" | "user" => self.store_context(data),
            _ => Err(SelinuxError::UnknownNode),
        }
    }
}

/// Build a minimal valid 32-byte binary SELinux `policydb` header for tests.
fn make_test_policy(version: u32, flags: u32, sym_num: u32, ocon_num: u32) -> [u8; 32] {
    let mut buf = [0u8; 32];
    let magic = SELINUX_POLICYDB_MAGIC.to_le_bytes();
    buf[0..4].copy_from_slice(&magic);
    let len = (SELINUX_POLICYDB_STRING.len() as u32).to_le_bytes();
    buf[4..8].copy_from_slice(&len);
    buf[8..16].copy_from_slice(SELINUX_POLICYDB_STRING);
    buf[16..20].copy_from_slice(&version.to_le_bytes());
    buf[20..24].copy_from_slice(&flags.to_le_bytes());
    buf[24..28].copy_from_slice(&sym_num.to_le_bytes());
    buf[28..32].copy_from_slice(&ocon_num.to_le_bytes());
    buf
}

/// Low-stack self-test covering `policydb` parsing, `enforce` toggling,
/// `policyload` increments, `status` page bytes, node R/W, and access checks.
pub fn selftest_selinux() -> bool {
    let mut state = SelinuxState::new();
    let mut buf = [0u8; 64];

    // 1. Default status & nodes.
    if state.mode() != SelinuxMode::Permissive || state.policyload() != 0 {
        return false;
    }
    if state.read_node("enforce", &mut buf) != Ok(1) || buf[0] != b'0' {
        return false;
    }
    if state.read_node("policyvers", &mut buf) != Ok(2) || &buf[..2] != b"30" {
        return false;
    }
    if state.read_node("mls", &mut buf) != Ok(1) || buf[0] != b'1' {
        return false;
    }
    if state.read_node("deny_unknown", &mut buf) != Ok(1) || buf[0] != b'0' {
        return false;
    }

    // 2. Valid policydb load (version 33, MLS=1, unknown=allow).
    let good = make_test_policy(33, POLICYDB_CONFIG_MLS | POLICYDB_CONFIG_UNKNOWN_ALLOW, 8, 7);
    let info = match state.load_policy(&good) {
        Ok(i) => i,
        Err(_) => return false,
    };
    if info.version != 33 || !info.mls || info.deny_unknown || info.sym_num != 8 || info.ocon_num != 7 {
        return false;
    }
    if state.policyload() != 1 || state.policyvers() != 33 {
        return false;
    }

    // 3. Invalid policydb headers rejected safely.
    if SelinuxPolicyInfo::parse(&[]) != Err(SelinuxError::EmptyPolicy) {
        return false;
    }
    if SelinuxPolicyInfo::parse(&good[..12]) != Err(SelinuxError::TruncatedPolicy) {
        return false;
    }
    let mut bad_magic = good;
    bad_magic[0] ^= 0xFF;
    if SelinuxPolicyInfo::parse(&bad_magic) != Err(SelinuxError::BadMagic) {
        return false;
    }
    let mut bad_str = good;
    bad_str[8] = b'X';
    if SelinuxPolicyInfo::parse(&bad_str) != Err(SelinuxError::BadPolicyString) {
        return false;
    }
    let bad_ver = make_test_policy(14, POLICYDB_CONFIG_MLS, 0, 0);
    if SelinuxPolicyInfo::parse(&bad_ver) != Err(SelinuxError::UnsupportedVersion) {
        return false;
    }

    // 4. Write/read `load` (deny_unknown=1 -> version 31, unknown=reject) and `enforce`.
    let good_deny = make_test_policy(31, POLICYDB_CONFIG_UNKNOWN_REJECT, 8, 7);
    if state.write_node("load", &good_deny) != Ok(good_deny.len()) {
        return false;
    }
    if state.policyload() != 2 || state.deny_unknown() != 1 || state.mls() != 0 {
        return false;
    }
    if state.write_node("enforce", b"1\n") != Ok(2) || state.mode() != SelinuxMode::Enforcing {
        return false;
    }
    if state.read_node("enforce", &mut buf) != Ok(1) || buf[0] != b'1' {
        return false;
    }
    if state.write_node("checkreqprot", b"1") != Ok(1) || state.checkreqprot() != 1 {
        return false;
    }
    if state.write_node("mls", b"0") != Err(SelinuxError::ReadOnlyNode) {
        return false;
    }
    if state.read_node("load", &mut buf) != Err(SelinuxError::WriteOnlyNode) {
        return false;
    }
    if state.read_node("nonexistent", &mut buf) != Err(SelinuxError::UnknownNode) {
        return false;
    }

    // 5. Status page ABI layout verification.
    if state.read_node("status", &mut buf) != Ok(SELINUX_STATUS_LEN) {
        return false;
    }
    let st = state.status();
    if st.version != 1
        || st.enforcing != 1
        || st.policyload != 2
        || st.deny_unknown != 1
        || (st.sequence & 1) != 0
        || buf[..SELINUX_STATUS_LEN] != st.to_le_bytes()
    {
        return false;
    }

    // 6. Access check semantics (Enforcing denies unprivileged cross-domain,
    //    Permissive allows while still counting denials).
    if state.check_access("u:r:untrusted_app:s0", "u:object_r:system_data_file:s0", "file", "write")
        != Err(SelinuxError::AccessDenied)
    {
        return false;
    }
    if state.denial_count() != 1 {
        return false;
    }
    if state.enforce_write(0).is_err() {
        return false;
    }
    if state.check_access("u:r:untrusted_app:s0", "u:object_r:system_data_file:s0", "file", "write")
        != Ok(())
    {
        return false;
    }
    if state.denial_count() != 2 {
        return false;
    }
    if state.check_access("u:r:init:s0", "u:object_r:system_data_file:s0", "file", "read")
        != Ok(())
    {
        return false;
    }
    if state.denial_count() != 2 {
        return false;
    }

    // 7. Remaining `/sys/fs/selinux` nodes round-trip cleanly.
    if state.write_node("context", b"u:r:shell:s0\0").is_err() {
        return false;
    }
    if state.read_node("context", &mut buf) != Ok(13) || &buf[..13] != b"u:r:shell:s0\0" {
        return false;
    }
    for ro in ["access", "create", "member", "relabel", "user"] {
        if state.read_node(ro, &mut buf).is_err() {
            return false;
        }
    }
    state.write_node("validatetrans", b"ok") == Ok(2)
}

/// Phase 2 self-test covering Android 11 binary `policydb` (`precompiled_sepolicy`)
/// summary parsing, `handle_unknown` decoding, truncation rejection, and
/// zero-copy metadata loading via [`SelinuxState::load_policydb_from_bytes`].
pub fn selftest_selinux_phase2() -> bool {
    // 1. Android 11 header: version=30, MLS=1, handle_unknown=allow, sym_num=8, ocon_num=7.
    let mut a11_allow = [0u8; 48];
    let hdr_allow = make_test_policy(
        DEFAULT_POLICYVERS,
        POLICYDB_CONFIG_MLS | POLICYDB_CONFIG_UNKNOWN_ALLOW,
        8,
        7,
    );
    a11_allow[..32].copy_from_slice(&hdr_allow);
    let summary = match parse_policydb_summary(&a11_allow) {
        Ok(s) => s,
        Err(_) => return false,
    };
    if summary.version != 30
        || !summary.mls
        || summary.handle_unknown != HandleUnknown::Allow
        || summary.handle_unknown.as_str() != "allow"
        || summary.deny_unknown
        || summary.sym_num != 8
        || summary.ocon_num != 7
        || !summary.has_ext_header
        || summary.total_len != 48
    {
        return false;
    }
    let with_len = summary.with_total_len(524_288);
    if with_len.total_len != 524_288 || with_len.to_policy_info().total_len != 524_288 {
        return false;
    }

    // 2. handle_unknown=deny (0) and handle_unknown=reject (1<<1) with version=30, MLS=1.
    let a11_deny = make_test_policy(
        DEFAULT_POLICYVERS,
        POLICYDB_CONFIG_MLS | POLICYDB_CONFIG_UNKNOWN_DENY,
        8,
        7,
    );
    let s_deny = match parse_policydb_summary(&a11_deny) {
        Ok(s) => s,
        Err(_) => return false,
    };
    if s_deny.handle_unknown != HandleUnknown::Deny
        || s_deny.handle_unknown.as_str() != "deny"
        || !s_deny.deny_unknown
        || !s_deny.mls
    {
        return false;
    }

    let a11_reject = make_test_policy(
        DEFAULT_POLICYVERS,
        POLICYDB_CONFIG_MLS | POLICYDB_CONFIG_UNKNOWN_REJECT,
        8,
        7,
    );
    let s_reject = match parse_policydb_summary(&a11_reject) {
        Ok(s) => s,
        Err(_) => return false,
    };
    if s_reject.handle_unknown != HandleUnknown::Reject
        || s_reject.handle_unknown.as_str() != "reject"
        || !s_reject.deny_unknown
    {
        return false;
    }

    // 3. Invalid combined reject+allow flags rejected cleanly.
    let bad_unknown = make_test_policy(
        DEFAULT_POLICYVERS,
        POLICYDB_CONFIG_MLS | POLICYDB_CONFIG_UNKNOWN_MASK,
        8,
        7,
    );
    if parse_policydb_summary(&bad_unknown) != Err(SelinuxError::InvalidValue) {
        return false;
    }

    // 4. Minimal 24-byte header accepted with has_ext_header=false and zero counts.
    let min_summary = match parse_policydb_summary(&a11_deny[..POLICYDB_MIN_HEADER_LEN]) {
        Ok(s) => s,
        Err(_) => return false,
    };
    if min_summary.has_ext_header
        || min_summary.sym_num != 0
        || min_summary.ocon_num != 0
        || min_summary.version != 30
        || min_summary.total_len != POLICYDB_MIN_HEADER_LEN
    {
        return false;
    }

    // 5. Truncation rejection across key boundaries.
    if parse_policydb_summary(&[]) != Err(SelinuxError::EmptyPolicy) {
        return false;
    }
    for len in [1usize, 4, 7, 8, 12, 16, 20, 23] {
        if parse_policydb_summary(&a11_deny[..len]) != Err(SelinuxError::TruncatedPolicy) {
            return false;
        }
    }

    // 6. Out-of-range versions rejected cleanly.
    let too_old = make_test_policy(POLICYDB_VERSION_MIN - 1, POLICYDB_CONFIG_MLS, 8, 7);
    let too_new = make_test_policy(POLICYDB_VERSION_MAX + 1, POLICYDB_CONFIG_MLS, 8, 7);
    if parse_policydb_summary(&too_old) != Err(SelinuxError::UnsupportedVersion)
        || parse_policydb_summary(&too_new) != Err(SelinuxError::UnsupportedVersion)
    {
        return false;
    }

    // 7. load_policydb_from_bytes updates SelinuxState metadata & seqlock cleanly.
    let mut state = SelinuxState::new();
    let loaded = match state.load_policydb_from_bytes(&a11_allow) {
        Ok(s) => s,
        Err(_) => return false,
    };
    if loaded.version != 30
        || state.policyvers() != 30
        || state.mls() != 1
        || state.deny_unknown() != 0
        || state.policyload() != 1
        || state.policy_info() != Some(loaded.to_policy_info())
        || state.status().sequence != 2
    {
        return false;
    }
    // Reload with deny_unknown=1 bumps policyload and seqlock by 2.
    if state.load_policydb_from_bytes(&a11_reject).is_err() {
        return false;
    }
    state.policyload() == 2 && state.deny_unknown() == 1 && state.status().sequence == 4
}
