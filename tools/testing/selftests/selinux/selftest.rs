#![no_std]
//! Policy and access-vector regression tests.
use rusnux_security::*;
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

/// Phase 2 self-test covering binary SELinux `policydb`
/// summary parsing, `handle_unknown` decoding, truncation rejection, and
/// rejection of header-only loads via [`SelinuxState::load_policydb_from_bytes`].
pub fn selftest_selinux_phase2() -> bool {
    // 1. Sample header: version=30, MLS=1, handle_unknown=allow, sym_num=8, ocon_num=7.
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

    let mut state = SelinuxState::new();
    state.load_policydb_from_bytes(&a11_allow).is_err() && state.policyload() == 0
}

/// Compiled by secilc from test.cil. Exercise numeric AV and MLS decisions.
pub fn selftest_selinux() -> bool {
    let mut state = SelinuxState::new();
    let blob = include_bytes!("policy.30");
    let mut run = || -> Result<(), SelinuxError> {
        state.load_policy(blob)?;
        let file = state.class_id("file").ok_or(SelinuxError::InvalidValue)?;
        let read = state
            .permission(file, "read")
            .ok_or(SelinuxError::InvalidValue)?;
        let write = state
            .permission(file, "write")
            .ok_or(SelinuxError::InvalidValue)?;
        let sid = state.context_to_sid(b"test_u:object_r:data_t:s0\0")?;
        let high = state.context_to_sid(b"test_u:object_r:data_t:s0:c0")?;
        state.has_perm(1, sid, file, write)?;
        state.enforce_write(1)?;
        state.has_perm(1, sid, file, read)?;
        let denied = Err(SelinuxError::AccessDenied);
        if state.has_perm(1, sid, file, read | write) != denied
            || state.has_perm(1, 1, file, read) != denied
            || state.has_perm(1, high, file, read) != denied
            || state.denial_count() != 4
            || state.load_policy(&blob[..blob.len() - 1]).is_ok()
            || state.policyload() != 1
        {
            return Err(SelinuxError::InvalidValue);
        }
        state.has_perm(1, sid, file, read)
    };
    run().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn access_vectors() {
        assert!(selftest_selinux());
        assert!(selftest_selinux_phase2());
    }
    #[test]
    fn every_truncation_is_rejected() {
        let blob = include_bytes!("policy.30");
        let mut s = SelinuxState::new();
        for n in 0..blob.len() {
            assert!(s.load_policy(&blob[..n]).is_err());
        }
        assert_eq!(s.policyload(), 0);
    }
}
