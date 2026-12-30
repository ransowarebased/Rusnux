use super::*;
impl<B: BlockDevice, D: BlockDevice> Root<B, D> {
    pub(super) fn space(&self) -> usize {
        4 + self
            .upper
            .iter()
            .map(|(s, item)| s.len() + HEADER + item.len())
            .sum::<usize>()
    }
    pub(super) fn ensure(&self, path: &str, len: usize) -> Result<()> {
        let mut total = self.space();
        if let Some(v) = self.upper.get(path) {
            total -= v.len()
        } else {
            if self.upper.len() >= MAX_ITEMS {
                return Err(Error::NoSpace);
            }
            total += HEADER + path.len()
        }
        if total + len > CAP {
            return Err(Error::NoSpace);
        }
        Ok(())
    }
    fn insert(&mut self, path: String, mut st: Stat, data: Vec<u8>) -> Result<Node> {
        self.check_write(&path)?;
        self.ensure(&path, data.len())?;
        let merge = st.kind() == DIR && st.ino != 0;
        st.ino = self.next;
        self.next = self.next.checked_add(1).ok_or(Error::Limit)?;
        st.size = data.len() as u64;
        let item = Rc::new(RefCell::new(Upper {
            stat: st,
            data,
            merge,
        }));
        self.upper.insert(path.clone(), Item::Upper(item.clone()));
        self.dirty = true;
        Ok(Node {
            path,
            obj: Object::Upper(item),
        })
    }
    pub(super) fn create(&mut self, path: String, mode: u32, data: Vec<u8>) -> Result<Node> {
        self.insert(
            path,
            Stat {
                ino: 0,
                mode,
                uid: 0,
                gid: 0,
                mtime: self.now,
                size: 0,
            },
            data,
        )
    }
    pub(super) fn promote(&mut self, node: Node, discard: bool) -> Result<Node> {
        if node.read_only() {
            return Err(Error::ReadOnly);
        }
        if matches!(node.obj, Object::Upper(_)) {
            if discard {
                self.truncate(&node, 0)?
            }
            return Ok(node);
        }
        let mut st = node.stat();
        let bytes = if discard {
            st.mtime = self.now;
            Vec::new()
        } else if st.kind() == DIR {
            Vec::new()
        } else if st.kind() == LINK {
            node.target()?.into_bytes()
        } else {
            self.contents(&node, MAX_FILE)?
        };
        self.insert(node.path, st, bytes)
    }
    /// Resolve or create a file. Immutable lower data is copied only as needed.
    pub fn open(&mut self, path: &str, flags: Open) -> Result<Node> {
        let (path, found) = self.walk(path, !(flags.no_follow || flags.exclusive))?;
        match found {
            Some(_) if flags.exclusive => Err(Error::Exists),
            Some(n) if n.stat().kind() == LINK => Err(Error::Loop),
            Some(n) if flags.directory && n.stat().kind() != DIR => Err(Error::NotDir),
            Some(n) if n.stat().kind() == DIR && flags.write => Err(Error::IsDir),
            Some(n) if !matches!(n.stat().kind(), FILE | DIR) => Err(Error::Unsupported),
            Some(n) if flags.write => self.promote(n, flags.truncate),
            Some(n) => Ok(n),
            None if flags.directory => Err(Error::Missing),
            None => self.create(
                path,
                FILE | (flags.create.ok_or(Error::Missing)? & 0o777),
                Vec::new(),
            ),
        }
    }
}
