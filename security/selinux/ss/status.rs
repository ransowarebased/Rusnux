//! Enforcement state and the status page ABI.
use super::super::*;
use alloc::boxed::Box;
use core::mem::{offset_of, size_of};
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

/// Clean-room Linux `/sys/fs/selinux` state machine.
pub struct SelinuxState {
    mode: SelinuxMode,
    pub(in crate::selinux) checkreqprot: u32,
    policyvers: u32,
    mls: u32,
    deny_unknown: u32,
    reject_unknown: u32,
    policyload: u32,
    sequence: u32,
    pub(in crate::selinux) denial_count: u32,
    policy: Option<SelinuxPolicyInfo>,
    pub(in crate::selinux) server: Option<Box<ss::Policy>>,
    pub(in crate::selinux) avc: avc::Avc,
    pub(in crate::selinux) audit_queue: alloc::vec::Vec<avc::AvcAudit>,
}

// Keep `SelinuxState` compact so callers never risk large stack/static frames.
const _: () = assert!(size_of::<SelinuxState>() <= 256);

impl Default for SelinuxState {
    fn default() -> Self {
        Self::new()
    }
}

impl SelinuxState {
    /// Default Permissive SELinux state.
    pub const fn new() -> Self {
        Self {
            mode: SelinuxMode::Permissive,
            checkreqprot: 0,
            policyvers: DEFAULT_POLICYVERS,
            mls: 1,
            deny_unknown: 0,
            reject_unknown: 0,
            policyload: 0,
            sequence: 0,
            denial_count: 0,
            policy: None,
            server: None,
            avc: avc::Avc::new(),
            audit_queue: alloc::vec::Vec::new(),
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

    /// Current `reject_unknown` flag reported by `/sys/fs/selinux/reject_unknown`.
    #[inline]
    pub const fn reject_unknown(&self) -> u32 {
        self.reject_unknown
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
            self.avc.clear();
        }
        Ok(())
    }

    /// Parse a complete policy before publishing any change to readers.
    pub fn load_policydb_from_bytes(
        &mut self,
        bytes: &[u8],
    ) -> Result<PolicydbSummary, SelinuxError> {
        if bytes.len() > MAX_POLICY_BYTES {
            return Err(SelinuxError::InvalidValue);
        }
        let summary = parse_policydb_summary(bytes)?;
        let mut server = Box::new(ss::Policy::parse(bytes, summary)?);
        if let Some(previous) = &self.server {
            server.migrate(previous)?;
            server.preserve_booleans(previous)?;
        }
        self.server = Some(server);
        self.avc.clear();
        self.policyvers = summary.version;
        self.mls = u32::from(summary.mls);
        self.deny_unknown = u32::from(summary.deny_unknown);
        self.reject_unknown = u32::from(summary.handle_unknown == HandleUnknown::Reject);
        self.policy = Some(summary.to_policy_info());
        self.policyload = self.policyload.wrapping_add(1);
        self.sequence = self.sequence.wrapping_add(2);
        Ok(summary)
    }
    /// Apply every pending boolean value at once.
    pub fn commit_booleans(&mut self) -> Result<(), SelinuxError> {
        self.server
            .as_mut()
            .ok_or(SelinuxError::InvalidValue)?
            .commit_booleans()?;
        self.avc.clear();
        self.policyload = self.policyload.wrapping_add(1);
        self.sequence = self.sequence.wrapping_add(2);
        Ok(())
    }
    /// Install a full binary policy and return its metadata.
    pub fn load_policy(&mut self, bytes: &[u8]) -> Result<SelinuxPolicyInfo, SelinuxError> {
        self.load_policydb_from_bytes(bytes)
            .map(PolicydbSummary::to_policy_info)
    }
}
