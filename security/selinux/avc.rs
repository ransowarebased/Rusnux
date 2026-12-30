//! Access vector cache and its audit records. The cache holds policy decisions;
//! permissive overrides are tracked beside them and dropped on every change of
//! mode, policy or booleans.
use super::*;
use alloc::{format, string::String, vec::Vec};
use core::fmt;
type Result<T> = core::result::Result<T, SelinuxError>;
type Key = (u32, u32, u16);
const SLOTS: usize = 256;
/// Records kept until the kernel collects them.
const MAX_AUDIT: usize = 16;

#[derive(Clone, Copy)]
struct Slot {
    key: Key,
    decision: Decision,
    /// Denials already reported while permissive, as in `avc_denied`.
    reported: u32,
}

pub(super) struct Avc(Vec<Option<Slot>>);
impl Avc {
    pub(super) const fn new() -> Self {
        Self(Vec::new())
    }
    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
}

/// One `avc:` message waiting to be printed by the kernel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvcAudit {
    /// Source security ID.
    pub ssid: u32,
    /// Target security ID.
    pub tsid: u32,
    /// Target class name.
    pub class: String,
    /// Permission names covered by this record.
    pub perms: Vec<String>,
    /// `true` for an `auditallow` record.
    pub granted: bool,
    /// A denial that did not refuse the access.
    pub permissive: bool,
}

fn slot_index((ssid, tsid, class): Key) -> usize {
    (ssid.rotate_left(5) ^ tsid ^ u32::from(class)) as usize % SLOTS
}

impl SelinuxState {
    /// Resolve a serialized security context to a policy-local security ID.
    pub fn context_to_sid(&mut self, label: &[u8]) -> Result<u32> {
        self.server
            .as_mut()
            .ok_or(SelinuxError::InvalidValue)?
            .context_sid(label)
    }
    /// Serialize a valid SID with its terminating NUL.
    pub fn sid_to_context(&self, sid: u32) -> Result<Vec<u8>> {
        self.server
            .as_ref()
            .ok_or(SelinuxError::InvalidValue)?
            .label(sid)
    }
    /// Resolve kernel class and permission names against the loaded symbols.
    pub fn class_id(&self, name: &str) -> Option<u16> {
        self.server.as_ref()?.class_id(name)
    }
    /// Return the AV bit for an inherited or class-specific permission.
    pub fn permission(&self, class: u16, name: &str) -> Option<u32> {
        self.server.as_ref()?.permission(class, name)
    }

    /// Compute a raw decision without applying the current enforcement mode.
    pub fn compute_av(&mut self, ssid: u32, tsid: u32, class: u16) -> Result<Decision> {
        let server = self.server.as_ref().ok_or(SelinuxError::InvalidValue)?;
        let key = (ssid, tsid, class);
        let cache = &mut self.avc.0;
        if cache.is_empty() {
            cache.resize(SLOTS, None);
        }
        if let Some(slot) = cache[slot_index(key)] {
            if slot.key == key {
                return Ok(slot.decision);
            }
        }
        let decision = server
            .compute(ssid, tsid, class)
            .ok_or(SelinuxError::InvalidValue)?;
        cache[slot_index(key)] = Some(Slot {
            key,
            decision,
            reported: 0,
        });
        Ok(decision)
    }

    /// Enforce all requested bits. Invalid SIDs cannot match allow_unknown.
    pub fn has_perm(&mut self, ssid: u32, tsid: u32, class: u16, requested: u32) -> Result<()> {
        let av = self.compute_av(ssid, tsid, class).unwrap_or_default();
        let denied = if requested == 0 {
            u32::MAX
        } else {
            requested & !av.allowed
        };
        if denied == 0 {
            self.audit(ssid, tsid, class, requested & av.auditallow, true, false);
            return Ok(());
        }
        let permissive = av.permissive || self.mode() == SelinuxMode::Permissive;
        let mut fresh = denied;
        if permissive {
            let key = (ssid, tsid, class);
            if let Some(Some(slot)) = self.avc.0.get_mut(slot_index(key)) {
                if slot.key == key {
                    fresh &= !slot.reported;
                    slot.reported |= denied;
                }
            }
        }
        // A permission seen for the first time is reported unless `dontaudit`
        // removed it from the audit vector.
        self.audit(ssid, tsid, class, fresh & av.auditdeny, false, permissive);
        self.denied(av.permissive)
    }

    /// Map kernel permission names before entering the numeric AVC.
    pub fn authorize(&mut self, ssid: u32, tsid: u32, class: &str, perms: &[&str]) -> Result<()> {
        if self.server.is_none() {
            // As in Linux, nothing is mediated before the first policy load.
            return Ok(());
        }
        if ssid == 0 || tsid == 0 {
            return self.refuse(ssid, tsid, class, perms);
        }
        let id = self.class_id(class).unwrap_or(0);
        let mut requested = 0;
        for perm in perms {
            match self.permission(id, perm) {
                Some(bit) => requested |= bit,
                None if self.deny_unknown() == 0 => (),
                None => return self.refuse(ssid, tsid, class, &[perm]),
            }
        }
        if requested == 0 {
            return Ok(());
        }
        self.has_perm(ssid, tsid, id, requested)
    }

    /// Denial that no rule can lift: invalid SID or unknown class/permission.
    fn refuse(&mut self, ssid: u32, tsid: u32, class: &str, perms: &[&str]) -> Result<()> {
        self.push_audit(AvcAudit {
            ssid,
            tsid,
            class: String::from(class),
            perms: perms.iter().map(|&p| String::from(p)).collect(),
            granted: false,
            permissive: self.mode() == SelinuxMode::Permissive,
        });
        self.denied(false)
    }

    fn audit(&mut self, ssid: u32, tsid: u32, class: u16, av: u32, granted: bool, permissive: bool) {
        if av == 0 {
            return;
        }
        let Some(server) = &self.server else { return };
        let (class, perms) = server.av_names(class, av);
        self.push_audit(AvcAudit {
            ssid,
            tsid,
            class,
            perms,
            granted,
            permissive,
        });
    }

    fn push_audit(&mut self, record: AvcAudit) {
        if self.audit_queue.len() < MAX_AUDIT {
            self.audit_queue.push(record);
        }
    }

    /// Remove the records produced by the checks since the previous call.
    pub fn take_audit(&mut self) -> Vec<AvcAudit> {
        core::mem::take(&mut self.audit_queue)
    }

    /// Render a record. `origin` describes the caller and object, for example
    /// `pid=1 comm="init"`.
    pub fn audit_message(&self, record: &AvcAudit, origin: fmt::Arguments<'_>) -> String {
        let context = |sid| match self.sid_to_context(sid) {
            Ok(mut label) => {
                label.pop();
                String::from_utf8(label).unwrap_or_default()
            }
            Err(_) => String::from("<invalid>"),
        };
        let mut message = format!(
            "avc: {} {{ {} }} for {origin} scontext={} tcontext={} tclass={}",
            if record.granted { "granted" } else { "denied" },
            record.perms.join(" "),
            context(record.ssid),
            context(record.tsid),
            record.class,
        );
        if !record.granted {
            message.push_str(if record.permissive {
                " permissive=1"
            } else {
                " permissive=0"
            });
        }
        message
    }

    fn denied(&mut self, permissive: bool) -> Result<()> {
        self.denial_count = self.denial_count.saturating_add(1);
        if permissive || self.mode() == SelinuxMode::Permissive {
            Ok(())
        } else {
            Err(SelinuxError::AccessDenied)
        }
    }

    /// Compute an object or process SID from type/role/range transitions.
    pub fn transition_sid(
        &mut self,
        source: u32,
        target: u32,
        class: u16,
        name: Option<&str>,
    ) -> Result<u32> {
        self.server
            .as_mut()
            .ok_or(SelinuxError::InvalidValue)?
            .transition(source, target, class, name)
    }
    /// Apply validatetrans constraints to a relabel or domain transition.
    pub fn validate_transition(&mut self, old: u32, new: u32, task: u32, class: u16) -> Result<()> {
        match self
            .server
            .as_ref()
            .ok_or(SelinuxError::InvalidValue)?
            .validate_transition(old, new, task, class)
        {
            Err(SelinuxError::AccessDenied) => self.denied(false),
            other => other,
        }
    }
    /// Label of a file on a filesystem named by an `fs_use_*` statement, as
    /// `(behavior, sid)`.
    pub fn fs_use(&mut self, fstype: &str) -> Option<(u32, u32)> {
        self.server.as_mut()?.fs_use(fstype)
    }
    /// Longest `genfscon` match for `path` inside a filesystem of `fstype`.
    pub fn genfs_sid(&mut self, fstype: &str, path: &str, class: u16) -> Option<u32> {
        self.server.as_mut()?.genfs(fstype, path, class)
    }
    /// `true` once the policy defines a context for this initial SID.
    pub fn has_initial_sid(&self, sid: u32) -> bool {
        self.sid_to_context(sid).is_ok()
    }
}
