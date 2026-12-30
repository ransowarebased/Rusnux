use super::*;
impl<B: BlockDevice, D: BlockDevice> Root<B, D> {
    /// Create an empty opaque directory in an existing parent.
    pub fn mkdir(&mut self, path: &str, mode: u32) -> Result<()> {
        if path == "/" {
            return Err(Error::Exists);
        }
        let (p, n) = self.walk(path.trim_end_matches('/'), false)?;
        if n.is_some() {
            return Err(Error::Exists);
        }
        self.create(p, DIR | (mode & 0o777), Vec::new())?;
        Ok(())
    }
    /// Create a relative or absolute symlink.
    pub fn symlink(&mut self, path: &str, target: &str) -> Result<()> {
        if target.is_empty() || target.len() > 4096 || target.contains('\0') {
            return Err(Error::Invalid);
        }
        let (p, n) = self.walk(path, false)?;
        if n.is_some() {
            return Err(Error::Exists);
        }
        self.create(p, LINK | 0o777, target.as_bytes().to_vec())?;
        Ok(())
    }
    /// Return merged, sorted children, excluding dot and dot-dot.
    pub fn list(&mut self, dir: &Node) -> Result<Vec<(String, u64)>> {
        if dir.stat().kind() != DIR {
            return Err(Error::NotDir);
        }
        let merge = match &dir.obj {
            Object::Lower(_) => true,
            Object::Upper(n) => n.borrow().merge,
            Object::Snapshot(_) => false,
        };
        let mut map = if merge {
            self.lower_list(dir.path())?
        } else {
            BTreeMap::new()
        };
        for (path, item) in &self.upper {
            if dir.read_only() || parent(path) != dir.path() {
                continue;
            }
            let name = path.rsplit('/').next().ok_or(Error::Invalid)?;
            match item {
                Item::Whiteout => {
                    map.remove(name);
                }
                Item::Upper(node) => {
                    map.insert(name.into(), node.borrow().stat.ino);
                }
            }
        }
        for (path, node) in &self.snapshots {
            if parent(path) == dir.path() {
                let name = path.rsplit('/').next().ok_or(Error::Invalid)?;
                map.insert(name.into(), node.stat.ino);
            }
        }
        Ok(map.into_iter().collect())
    }
    fn has_base(&mut self, p: &str) -> Result<bool> {
        if self.hidden(p) {
            return Ok(false);
        }
        match self.lower_lookup(p) {
            Ok(_) => Ok(true),
            Err(Error::Missing) => Ok(false),
            Err(e) => Err(e),
        }
    }
    fn remove(&mut self, p: &str, whiteout: bool) {
        if whiteout {
            self.upper.insert(p.into(), Item::Whiteout);
        } else {
            self.upper.remove(p);
        }
        self.dirty = true;
    }
    /// Remove a file or empty directory. A whiteout hides any lower copy.
    pub fn unlink(&mut self, path: &str, dir: bool) -> Result<()> {
        if matches!(
            path.trim_end_matches('/').rsplit('/').next(),
            Some("." | "..")
        ) {
            return Err(Error::Invalid);
        }
        let n = self.lookup(path.trim_end_matches('/'), false)?;
        if path.ends_with('/') && n.stat().kind() != DIR {
            return Err(Error::NotDir);
        }
        self.check_write(n.path())?;
        if n.path() == "/" {
            return Err(Error::Invalid);
        }
        if dir {
            if !self.list(&n)?.is_empty() {
                return Err(Error::NotEmpty);
            }
        } else if n.stat().kind() == DIR {
            return Err(Error::IsDir);
        }
        let hide = self.has_base(n.path())?;
        if hide {
            self.ensure(n.path(), 0)?
        }
        if dir {
            let prefix = alloc::format!("{}/", n.path());
            self.upper.retain(|k, _| !k.starts_with(&prefix))
        }
        self.remove(n.path(), hide);
        Ok(())
    }
    /// Atomic in-memory replacement for regular files and symlinks.
    pub fn rename(&mut self, from: &str, to: &str, noreplace: bool) -> Result<()> {
        let source = self.lookup(from, false)?;
        let (dest, old) = self.walk(to, false)?;
        self.check_write(source.path())?;
        self.check_write(&dest)?;
        if old.is_some() && noreplace {
            return Err(Error::Exists);
        }
        if dest == source.path() {
            return Ok(());
        }
        if source.stat().kind() == DIR {
            return Err(Error::CrossDevice);
        }
        if old.is_some_and(|n| n.stat().kind() == DIR) {
            return Err(Error::IsDir);
        }
        let hide = self.has_base(source.path())?;
        let len = source.stat().size as usize;
        let bytes = self.space()
            + HEADER
            + dest.len()
            + len
            + if hide {
                HEADER + source.path().len()
            } else {
                0
            }
            - self
                .upper
                .get(source.path())
                .map_or(0, |n| HEADER + source.path().len() + n.len())
            - self
                .upper
                .get(&dest)
                .map_or(0, |n| HEADER + dest.len() + n.len());
        let count =
            self.upper.len() + usize::from(hide) + usize::from(!self.upper.contains_key(&dest))
                - usize::from(self.upper.contains_key(source.path()));
        if bytes > CAP || count > MAX_ITEMS {
            return Err(Error::NoSpace);
        }
        let moved = self.promote(source, false)?;
        let Object::Upper(item) = moved.obj else {
            return Err(Error::Invalid);
        };
        self.remove(&moved.path, hide);
        self.upper.insert(dest, Item::Upper(item));
        Ok(())
    }
}
