//! Pure-Rust `binderfs` dynamic instance table (`BINDER_CTL_ADD`).

use super::abi::{BinderfsDevice, BINDERFS_MAX_NAME};
use super::defs::MAX_BINDERFS_INSTANCES;
use super::error::BinderError;

/// Default character-device major number assigned to dynamic `binderfs` nodes.
pub const BINDERFS_DEFAULT_MAJOR: u8 = 240;

#[derive(Clone, Copy)]
struct BinderfsEntry {
    name: [u8; BINDERFS_MAX_NAME + 1],
    name_len: usize,
    id: u32,
    major: u8,
    minor: u8,
    in_use: bool,
}

impl BinderfsEntry {
    const fn empty() -> Self {
        Self {
            name: [0u8; BINDERFS_MAX_NAME + 1],
            name_len: 0,
            id: 0,
            major: 0,
            minor: 0,
            in_use: false,
        }
    }

    fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("")
    }
}

/// Fixed-capacity `no_std` table of dynamically created `binderfs` device nodes.
pub struct BinderfsTable<const N: usize = MAX_BINDERFS_INSTANCES> {
    entries: [BinderfsEntry; N],
    next_id: u32,
    next_minor: u8,
}

impl<const N: usize> Default for BinderfsTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> BinderfsTable<N> {
    /// Creates an empty `binderfs` instance table.
    pub const fn new() -> Self {
        Self {
            entries: [BinderfsEntry::empty(); N],
            next_id: 1,
            next_minor: 0,
        }
    }

    /// Returns the number of registered instances.
    pub fn len(&self) -> usize {
        self.entries.iter().filter(|e| e.in_use).count()
    }

    /// Returns `true` if no instances are registered.
    pub fn is_empty(&self) -> bool {
        self.entries.iter().all(|e| !e.in_use)
    }

    /// Returns the maximum number of instances supported by this table.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Registers a new `binderfs` device node named `name`, returning `(id, stored_name)`.
    pub fn ctl_add(&mut self, name: &str) -> Result<(u32, &str), BinderError> {
        let bytes = name.as_bytes();
        if bytes.is_empty()
            || bytes.len() > BINDERFS_MAX_NAME
            || bytes.iter().any(|&b| b == 0 || b == b'/')
        {
            return Err(BinderError::InvalidAllocation);
        }
        if self.lookup_by_name(name).is_some() {
            return Err(BinderError::AlreadyExists);
        }
        let slot_idx = self
            .entries
            .iter()
            .position(|e| !e.in_use)
            .ok_or(BinderError::InstanceLimit)?;
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let minor = self.next_minor;
        self.next_minor = self.next_minor.saturating_add(1);

        let entry = &mut self.entries[slot_idx];
        entry.name.fill(0);
        entry.name[..bytes.len()].copy_from_slice(bytes);
        entry.name_len = bytes.len();
        entry.id = id;
        entry.major = BINDERFS_DEFAULT_MAJOR;
        entry.minor = minor;
        entry.in_use = true;

        Ok((id, entry.name_str()))
    }

    /// Implements `BINDER_CTL_ADD` directly against a UAPI [`BinderfsDevice`] struct,
    /// populating `major` and `minor` on success.
    pub fn ctl_add_device(&mut self, dev: &mut BinderfsDevice) -> Result<u32, BinderError> {
        let end = dev
            .name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(dev.name.len());
        if end == dev.name.len() && end > BINDERFS_MAX_NAME {
            return Err(BinderError::InvalidAllocation);
        }
        let name = core::str::from_utf8(&dev.name[..end])
            .map_err(|_| BinderError::InvalidAllocation)?;
        let (id, _) = self.ctl_add(name)?;
        if let Some((_, major, minor)) = self.lookup_by_id(id) {
            dev.major = major;
            dev.minor = minor;
        }
        Ok(id)
    }

    /// Looks up an instance by name, returning `(id, major, minor)`.
    pub fn lookup_by_name(&self, name: &str) -> Option<(u32, u8, u8)> {
        self.entries
            .iter()
            .find(|e| e.in_use && e.name_str() == name)
            .map(|e| (e.id, e.major, e.minor))
    }

    /// Looks up an instance by numeric ID, returning `(name, major, minor)`.
    pub fn lookup_by_id(&self, id: u32) -> Option<(&str, u8, u8)> {
        self.entries
            .iter()
            .find(|e| e.in_use && e.id == id)
            .map(|e| (e.name_str(), e.major, e.minor))
    }

    /// Removes the instance matching `name`, returning `true` if one was removed.
    pub fn remove_by_name(&mut self, name: &str) -> bool {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| e.in_use && e.name_str() == name)
        {
            *entry = BinderfsEntry::empty();
            return true;
        }
        false
    }
}
