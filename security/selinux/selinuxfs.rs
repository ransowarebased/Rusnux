//! SELinux pseudo-file tree, controls and transactions. Paths are relative to
//! the selinuxfs mount point; the root is the empty string.
use super::*;
use alloc::{format, string::String, vec::Vec};

/// Initial SID names in the order the policy compiler numbers them, from 1.
const INITIAL_SIDS: [&str; 27] = [
    "kernel",
    "security",
    "unlabeled",
    "fs",
    "file",
    "file_labels",
    "init",
    "any_socket",
    "port",
    "netif",
    "netmsg",
    "node",
    "igmp_packet",
    "icmp_socket",
    "tcp_socket",
    "sysctl_modprobe",
    "sysctl",
    "sysctl_fs",
    "sysctl_kernel",
    "sysctl_net",
    "sysctl_net_unix",
    "sysctl_vm",
    "sysctl_dev",
    "kmod",
    "policy",
    "scmp_packet",
    "devnull",
];

/// Bit positions of the policy capability bitmap.
const CAPABILITIES: [&str; 8] = [
    "network_peer_controls",
    "open_perms",
    "extended_socket_class",
    "always_check_network",
    "cgroup_seclabel",
    "nnp_nosuid_transition",
    "genfs_seclabel_symlinks",
    "ioctl_skip_cloexec",
];

const ROOT_FILES: [&str; 16] = [
    "access",
    "checkreqprot",
    "commit_pending_bools",
    "context",
    "create",
    "deny_unknown",
    "enforce",
    "load",
    "member",
    "mls",
    "null",
    "policyvers",
    "reject_unknown",
    "relabel",
    "status",
    "validatetrans",
];

const ROOT_DIRS: [&str; 4] = ["booleans", "class", "initial_contexts", "policy_capabilities"];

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

/// Decode the `%XX` and `+` escapes of the object name given to `create`.
fn decode_name(text: &str) -> Result<String, SelinuxError> {
    let mut out = Vec::new();
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        out.push(match b {
            b'+' => b' ',
            b'%' => {
                let digit = |d: Option<u8>| {
                    d.and_then(|d| char::from(d).to_digit(16))
                        .ok_or(SelinuxError::InvalidValue)
                };
                (digit(bytes.next())? * 16 + digit(bytes.next())?) as u8
            }
            other => other,
        });
    }
    String::from_utf8(out).map_err(|_| SelinuxError::InvalidValue)
}

/// The `security` class permission needed to write `path`, if it is writable.
pub fn selinuxfs_write_permission(path: &str) -> Option<&'static str> {
    Some(match path {
        "load" => "load_policy",
        "enforce" => "setenforce",
        "checkreqprot" => "setcheckreqprot",
        "access" => "compute_av",
        "context" => "check_context",
        "create" => "compute_create",
        "member" => "compute_member",
        "relabel" => "compute_relabel",
        "validatetrans" => "validate_trans",
        "commit_pending_bools" => "setbool",
        _ if path.starts_with("booleans/") => "setbool",
        _ => return None,
    })
}

/// Nodes that answer on the same open file instead of changing state.
pub fn selinuxfs_is_transaction(path: &str) -> bool {
    matches!(
        path,
        "access" | "context" | "create" | "member" | "relabel" | "validatetrans"
    )
}

impl SelinuxState {
    /// `Some(true)` for a directory, `Some(false)` for a file.
    pub fn node_is_dir(&self, path: &str) -> Option<bool> {
        if path.is_empty() || ROOT_DIRS.contains(&path) {
            return Some(true);
        }
        if ROOT_FILES.contains(&path) {
            return Some(false);
        }
        let (dir, name) = path.rsplit_once('/')?;
        self.list_dir(dir)?
            .into_iter()
            .find(|(n, _)| n == name)
            .map(|(_, is_dir)| is_dir)
    }

    /// Entries of a directory as `(name, is_directory)`.
    pub fn list_dir(&self, path: &str) -> Option<Vec<(String, bool)>> {
        let files = |names: &mut dyn Iterator<Item = &str>| {
            names.map(|n| (String::from(n), false)).collect::<Vec<_>>()
        };
        let server = self.server.as_deref();
        let mut parts = path.split('/');
        let top = parts.next()?;
        let rest = (parts.next(), parts.next(), parts.next());
        match (top, rest) {
            ("", (None, ..)) => Some(
                ROOT_FILES
                    .iter()
                    .map(|n| (String::from(*n), false))
                    .chain(ROOT_DIRS.iter().map(|n| (String::from(*n), true)))
                    .collect(),
            ),
            ("booleans", (None, ..)) => {
                Some(server.map_or_else(Vec::new, |s| files(&mut s.boolean_names())))
            }
            ("class", (None, ..)) => Some(server.map_or_else(Vec::new, |s| {
                s.class_names()
                    .map(|n| (String::from(n), true))
                    .collect()
            })),
            ("class", (Some(class), None, _)) => {
                server?.class_id(class)?;
                Some(alloc::vec![
                    (String::from("index"), false),
                    (String::from("perms"), true),
                ])
            }
            ("class", (Some(class), Some("perms"), None)) => {
                Some(files(&mut server?.permission_names(class)?))
            }
            ("initial_contexts", (None, ..)) => Some(files(&mut INITIAL_SIDS.iter().copied())),
            ("policy_capabilities", (None, ..)) => Some(files(&mut CAPABILITIES.iter().copied())),
            _ => None,
        }
    }

    /// Contents of a readable node. Transaction nodes are empty until written.
    pub fn read_node(&self, path: &str) -> Result<Vec<u8>, SelinuxError> {
        use SelinuxError::{UnknownNode, WriteOnlyNode};
        let number = |n: u32| Ok(format!("{n}").into_bytes());
        match path {
            "enforce" => return number(self.mode().as_u32()),
            "checkreqprot" => return number(self.checkreqprot()),
            "mls" => return number(self.mls()),
            "policyvers" => return number(self.policyvers()),
            "deny_unknown" => return number(self.deny_unknown()),
            "reject_unknown" => return number(self.reject_unknown()),
            "status" => return Ok(self.status().to_le_bytes().to_vec()),
            "load" | "validatetrans" | "commit_pending_bools" => return Err(WriteOnlyNode),
            "access" | "context" | "create" | "member" | "relabel" | "null" => {
                return Ok(Vec::new())
            }
            _ => (),
        }
        let (dir, name) = path.rsplit_once('/').ok_or(UnknownNode)?;
        if dir == "initial_contexts" {
            let index = INITIAL_SIDS
                .iter()
                .position(|n| *n == name)
                .ok_or(UnknownNode)?;
            return self.sid_to_context(index as u32 + 1);
        }
        if dir == "policy_capabilities" {
            let bit = CAPABILITIES
                .iter()
                .position(|n| *n == name)
                .ok_or(UnknownNode)?;
            let server = self.server.as_deref();
            return number(u32::from(
                server.is_some_and(|s| s.capability(bit as u32)),
            ));
        }
        let server = self.server.as_deref().ok_or(UnknownNode)?;
        if dir == "booleans" {
            let (state, pending) = server.boolean(name).ok_or(UnknownNode)?;
            return Ok(format!("{} {}", u32::from(state), u32::from(pending)).into_bytes());
        }
        let class = dir.strip_prefix("class/").ok_or(UnknownNode)?;
        if name == "index" {
            return number(u32::from(server.class_id(class).ok_or(UnknownNode)?));
        }
        let class = class.strip_suffix("/perms").ok_or(UnknownNode)?;
        let id = server.class_id(class).ok_or(UnknownNode)?;
        let bit = server.permission(id, name).ok_or(UnknownNode)?;
        number(bit.trailing_zeros() + 1)
    }

    /// Write a control. The kernel checks the caller before copying the payload.
    pub fn write_node(&mut self, path: &str, data: &[u8]) -> Result<usize, SelinuxError> {
        match path {
            "null" => (),
            "enforce" => self.enforce_write(parse_bool_input(data)?)?,
            "checkreqprot" => self.checkreqprot = u32::from(parse_bool_input(data)?),
            "load" => {
                self.load_policy(data)?;
            }
            "commit_pending_bools" => {
                if parse_bool_input(data)? != 0 {
                    self.commit_booleans()?;
                }
            }
            _ => {
                let name = path.strip_prefix("booleans/").ok_or(
                    if ROOT_FILES.contains(&path) {
                        SelinuxError::ReadOnlyNode
                    } else {
                        SelinuxError::UnknownNode
                    },
                )?;
                let value = parse_bool_input(data)? != 0;
                self.server
                    .as_mut()
                    .ok_or(SelinuxError::UnknownNode)?
                    .set_pending_boolean(name, value)?;
            }
        }
        Ok(data.len())
    }

    /// The caller stores the response on the open file, never globally.
    pub fn transaction(&mut self, name: &str, data: &[u8]) -> Result<Vec<u8>, SelinuxError> {
        use SelinuxError::InvalidValue;
        if name == "context" {
            let sid = self.context_to_sid(data)?;
            return self.sid_to_context(sid);
        }
        let text = core::str::from_utf8(data.strip_suffix(&[0]).unwrap_or(data))
            .map_err(|_| InvalidValue)?;
        let mut fields = text.split_ascii_whitespace();
        let s = self.context_to_sid(fields.next().ok_or(InvalidValue)?.as_bytes())?;
        let t = self.context_to_sid(fields.next().ok_or(InvalidValue)?.as_bytes())?;
        let class = fields
            .next()
            .ok_or(InvalidValue)?
            .parse::<u16>()
            .map_err(|_| InvalidValue)?;
        match name {
            "access" => {
                if let Some(mask) = fields.next() {
                    u32::from_str_radix(mask, 16).map_err(|_| InvalidValue)?;
                }
                if fields.next().is_some() {
                    return Err(InvalidValue);
                }
                let av = self.compute_av(s, t, class)?;
                Ok(format!(
                    "{:x} ffffffff {:x} {:x} {} {}",
                    av.allowed,
                    av.auditallow,
                    av.auditdeny,
                    self.policyload(),
                    u32::from(av.permissive)
                )
                .into_bytes())
            }
            "create" => {
                let object = fields.next().map(decode_name).transpose()?;
                let sid = self.transition_sid(s, t, class, object.as_deref())?;
                self.sid_to_context(sid)
            }
            "member" | "relabel" => {
                let server = self.server.as_mut().ok_or(InvalidValue)?;
                let sid = server.member_or_change(s, t, class, name == "member")?;
                self.sid_to_context(sid)
            }
            "validatetrans" => {
                let actor = self.context_to_sid(fields.next().ok_or(InvalidValue)?.as_bytes())?;
                self.validate_transition(s, t, actor, class)?;
                Ok(Vec::new())
            }
            _ => Err(SelinuxError::UnknownNode),
        }
    }
}
