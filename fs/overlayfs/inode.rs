//! Copy-up for mode and time changes, and immutable mounts supplied at boot.
use super::*;
impl<B: BlockDevice, D: BlockDevice> Root<B, D> {
    pub(super) fn check_write(&self, path: &str) -> Result<()> {
        if self.snapshots.contains_key(path) || self.snapshots.contains_key(parent(path)) {
            return Err(Error::ReadOnly);
        }
        Ok(())
    }
    /// Change permission bits or whole-second mtime. Returns the promoted
    /// handle so a caller can keep an existing descriptor attached to it.
    pub fn setattr(&mut self, node: &Node, mode: Option<u32>, mtime: Option<u32>) -> Result<Node> {
        self.check_write(node.path())?;
        if node.path() == "/" || !matches!(node.stat().kind(), DIR | FILE | LINK) {
            return Err(Error::Unsupported);
        }
        if mode.is_some() && node.stat().kind() == LINK {
            return Err(Error::Unsupported);
        }
        if mode.is_none() && mtime.is_none() {
            return Ok(node.clone());
        }
        if matches!(node.obj, Object::Lower(_))
            && self.lookup(node.path(), false)?.stat().ino != node.stat().ino
        {
            return Err(Error::Missing);
        }
        let promoted = self.promote(node.clone(), false)?;
        let Object::Upper(n) = &promoted.obj else {
            return Err(Error::Invalid);
        };
        {
            let mut guard = n.borrow_mut();
            if let Some(bits) = mode {
                guard.stat.mode = guard.stat.kind() | (bits & 0o7777)
            }
            if let Some(sec) = mtime {
                guard.stat.mtime = sec
            }
        }
        self.dirty = true;
        Ok(promoted)
    }

    /// Cover an existing directory with a read-only tree for this boot only.
    /// Supply parents before children. Paths are relative to the mount point.
    /// Entries are never included in checkpoints.
    pub fn mount_snapshot(&mut self, at: &str, entries: &[(&str, u32, &[u8])]) -> Result<()> {
        let mount = self.lookup(at, true)?;
        if mount.stat().kind() != DIR {
            return Err(Error::NotDir);
        }
        if mount.path() == "/" || mount.read_only() {
            return Err(Error::Invalid);
        }
        let base = mount.path();
        if self
            .snapshots
            .keys()
            .any(|p| p.strip_prefix(base).is_some_and(|s| s.starts_with('/')))
        {
            return Err(Error::Exists);
        }
        let mut next = BTreeMap::<String, Rc<Upper>>::new();
        for (relative, mode, data) in
            core::iter::once(("", DIR | 0o555, &[][..])).chain(entries.iter().copied())
        {
            let path = if relative.is_empty() {
                String::from(base)
            } else {
                let mut p = String::from(base);
                for name in relative.split('/') {
                    p = join(&p, name)?
                }
                if !next.get(parent(&p)).is_some_and(|d| d.stat.kind() == DIR) {
                    return Err(Error::NotDir);
                }
                p
            };
            match mode & 0o170000 {
                DIR if data.is_empty() => {}
                FILE if data.len() <= MAX_FILE => {}
                LINK if !data.is_empty() && data.len() <= 4096 && !string(data)?.contains('\0') => {
                }
                _ => return Err(Error::Invalid),
            }
            let stat = Stat {
                ino: SNAPSHOT_START + (self.snapshots.len() + next.len()) as u64,
                mode: mode & !0o222,
                uid: 0,
                gid: 0,
                mtime: self.now,
                size: data.len() as u64,
            };
            let item = Rc::new(Upper {
                stat,
                data: data.to_vec(),
                merge: false,
            });
            if next.insert(path, item).is_some() {
                return Err(Error::Exists);
            }
        }
        self.snapshots.append(&mut next);
        Ok(())
    }
}
