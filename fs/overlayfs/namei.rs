use super::*;
impl<B: BlockDevice, D: BlockDevice> Root<B, D> {
    pub(super) fn lower_lookup(&mut self, path: &str) -> Result<Inode> {
        self.walk_layers(path, false)?.pop().ok_or(Error::Missing)
    }
    pub(super) fn lower_list(&mut self, path: &str) -> Result<BTreeMap<String, u64>> {
        let mut result = BTreeMap::new();
        for dir in self.walk_layers(path, true)? {
            for (name, ino) in self.lower.list(&dir)? {
                result.entry(name).or_insert(ino);
            }
        }
        Ok(result)
    }
    fn walk_layers(&mut self, path: &str, all: bool) -> Result<Vec<Inode>> {
        let mut current = self.lower.roots()?;
        let mut parts = path.split('/').filter(|n| !n.is_empty()).peekable();
        while let Some(name) = parts.next() {
            let mut next = Vec::new();
            for dir in &current {
                let Some(file) = self.lower.child(dir, name)? else {
                    continue;
                };
                if file.stat.kind() != DIR {
                    if next.is_empty() {
                        if parts.peek().is_some() {
                            return Err(Error::NotDir);
                        }
                        return Ok(vec![file]);
                    }
                    break;
                }
                next.push(file);
                if parts.peek().is_none() && !all {
                    break;
                }
            }
            if next.is_empty() {
                return Err(Error::Missing);
            }
            current = next;
        }
        if !all {
            current.truncate(1)
        }
        Ok(current)
    }
    pub(super) fn hidden(&self, path: &str) -> bool {
        // Newly created upper directories are opaque: recreating a removed
        // lower directory must not make its old contents visible again.
        let mut p = parent(path);
        while p != "/" {
            match self.upper.get(p) {
                Some(Item::Upper(node)) if node.borrow().merge => {}
                Some(_) => return true,
                None => {}
            }
            p = parent(p)
        }
        false
    }
    fn raw(&mut self, path: &str) -> Result<Node> {
        if let Some(n) = self.snapshots.get(path) {
            return Ok(Node {
                path: path.into(),
                obj: Object::Snapshot(n.clone()),
            });
        }
        if self.snapshots.contains_key(parent(path)) {
            return Err(Error::Missing);
        }
        let obj = match self.upper.get(path) {
            Some(Item::Whiteout) => return Err(Error::Missing),
            Some(Item::Upper(n)) => Object::Upper(n.clone()),
            None if self.hidden(path) => return Err(Error::Missing),
            None => Object::Lower(self.lower_lookup(path)?),
        };
        Ok(Node {
            path: path.into(),
            obj,
        })
    }
    pub(super) fn walk(&mut self, path: &str, follow: bool) -> Result<(String, Option<Node>)> {
        if !path.starts_with('/') || path.len() > 4096 || path.contains('\0') {
            return Err(Error::Invalid);
        }
        let mut pending: VecDeque<String> = path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let mut current = String::from("/");
        let mut remaining = 40;
        let require_dir = path.ends_with('/');
        while let Some(name) = pending.pop_front() {
            match name.as_str() {
                "." => continue,
                ".." => {
                    current = parent(&current).into();
                    continue;
                }
                _ => {}
            }
            let last = pending.is_empty();
            let full = join(&current, &name)?;
            let node = match self.raw(&full) {
                Err(Error::Missing) if last && !require_dir => return Ok((full, None)),
                other => other?,
            };
            if node.stat().kind() == LINK && (follow || !last || require_dir) {
                if remaining == 0 {
                    return Err(Error::Loop);
                }
                remaining -= 1;
                let link = node.target()?;
                if link.starts_with('/') {
                    current = "/".into()
                }
                for part in link.split('/').rev().filter(|p| !p.is_empty()) {
                    pending.push_front(part.into())
                }
                if pending.len() > 2048 {
                    return Err(Error::Limit);
                }
                continue;
            }
            if (!last || require_dir) && node.stat().kind() != DIR {
                return Err(Error::NotDir);
            }
            if last {
                return Ok((full, Some(node)));
            }
            current = full;
        }
        let node = self.raw(&current)?;
        Ok((current, Some(node)))
    }
    /// Resolve an absolute path with optional final symlink traversal.
    pub fn lookup(&mut self, path: &str, follow: bool) -> Result<Node> {
        self.walk(path, follow)?.1.ok_or(Error::Missing)
    }
}
