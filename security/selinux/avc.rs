//! Cache policy decisions only. Permissive overrides are applied after lookup.
use super::*;
use alloc::vec::Vec;
type Result<T> = core::result::Result<T, SelinuxError>;
type Key = (u32, u32, u16);
const SLOTS: usize = 256;

pub(super) struct Avc(Vec<Option<(Key, Decision)>>);
impl Avc {
    pub(super) const fn new() -> Self {
        Self(Vec::new())
    }
    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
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
        let index = (ssid.rotate_left(5) ^ tsid ^ u32::from(class)) as usize % SLOTS;
        let cache = &mut self.avc.0;
        if cache.is_empty() {
            cache.resize(SLOTS, None);
        }
        if let Some((k, av)) = cache[index] {
            if k == key {
                return Ok(av);
            }
        }
        let av = server
            .compute(ssid, tsid, class)
            .ok_or(SelinuxError::InvalidValue)?;
        cache[index] = Some((key, av));
        Ok(av)
    }

    /// Enforce all requested bits. Invalid SIDs cannot match allow_unknown.
    pub fn has_perm(&mut self, ssid: u32, tsid: u32, class: u16, requested: u32) -> Result<()> {
        let av = self.compute_av(ssid, tsid, class).unwrap_or_default();
        if requested != 0 && av.allowed & requested == requested {
            return Ok(());
        }
        self.denied(av.permissive)
    }

    /// Map kernel permission names before entering the numeric AVC.
    pub fn authorize(&mut self, ssid: u32, tsid: u32, class: &str, perms: &[&str]) -> Result<()> {
        if self.server.is_none() {
            // As in Linux, nothing is mediated before the first policy load.
            return Ok(());
        }
        if ssid == 0 || tsid == 0 {
            return self.denied(false);
        }
        let id = self.class_id(class).unwrap_or(0);
        let mut requested = 0;
        for perm in perms {
            match self.permission(id, perm) {
                Some(bit) => requested |= bit,
                None if self.deny_unknown() == 0 => (),
                None => return self.denied(false),
            }
        }
        if requested == 0 {
            return Ok(());
        }
        self.has_perm(ssid, tsid, id, requested)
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
}
