use super::KernelSyscallRuntime;
use rusnux_linux_compat::errno::Errno;
use rusnux_security::selinux::SelinuxError;

pub(super) fn selinux_to_errno(err: SelinuxError) -> Errno {
    match err {
        SelinuxError::UnknownNode => Errno::ENOENT,
        SelinuxError::ReadOnlyNode | SelinuxError::WriteOnlyNode | SelinuxError::AccessDenied => {
            Errno::EACCES
        }
        SelinuxError::BufferTooSmall => Errno::ENOSPC,
        SelinuxError::EmptyPolicy
        | SelinuxError::TruncatedPolicy
        | SelinuxError::BadMagic
        | SelinuxError::BadPolicyString
        | SelinuxError::UnsupportedVersion
        | SelinuxError::InvalidValue => Errno::EINVAL,
    }
}

pub(super) fn is_known_selinux_node(name: &str) -> bool {
    matches!(
        name,
        "enforce"
            | "checkreqprot"
            | "mls"
            | "policyvers"
            | "deny_unknown"
            | "status"
            | "load"
            | "access"
            | "context"
            | "create"
            | "member"
            | "relabel"
            | "user"
            | "validatetrans"
    )
}

impl KernelSyscallRuntime {
    pub(super) fn selinux_node_size(&self, name: &str) -> Option<usize> {
        let mut tmp = [0u8; 128];
        match self.selinux.read_node(name, &mut tmp) {
            Ok(n) => Some(n),
            Err(SelinuxError::WriteOnlyNode) => Some(0),
            Err(_) => None,
        }
    }
}
