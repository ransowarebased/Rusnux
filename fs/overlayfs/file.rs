use super::*;
impl<B: BlockDevice, D: BlockDevice> Root<B, D> {
    /// Positional read. Optical blocks and packed fragments are decoded lazily.
    pub fn read(&mut self, node: &Node, offset: usize, dst: &mut [u8]) -> Result<usize> {
        match node.stat().kind() {
            DIR => return Err(Error::IsDir),
            FILE => {}
            _ => return Err(Error::Invalid),
        }
        match &node.obj {
            Object::Lower(n) => Ok(self.lower.read(n, offset, dst)?),
            Object::Snapshot(n) => {
                let len = dst.len().min(n.data.len().saturating_sub(offset));
                if len > 0 {
                    dst[..len].copy_from_slice(&n.data[offset..offset + len])
                }
                Ok(len)
            }
            Object::Upper(n) => {
                let guard = n.borrow();
                let len = dst.len().min(guard.data.len().saturating_sub(offset));
                if len > 0 {
                    dst[..len].copy_from_slice(&guard.data[offset..offset + len])
                }
                Ok(len)
            }
        }
    }
    /// Read an executable or copy-up source with an explicit allocation bound.
    pub fn contents(&mut self, node: &Node, limit: usize) -> Result<Vec<u8>> {
        let size = usize::try_from(node.stat().size).map_err(|_| Error::Limit)?;
        if size > limit {
            return Err(Error::Limit);
        }
        let mut data = vec![0; size];
        if self.read(node, 0, &mut data)? != size {
            return Err(Error::Corrupt);
        }
        Ok(data)
    }
    /// Resize a promoted regular file, zeroing any newly allocated bytes.
    pub fn truncate(&mut self, node: &Node, size: usize) -> Result<()> {
        if size > MAX_FILE {
            return Err(Error::Limit);
        }
        let Object::Upper(n) = &node.obj else {
            return Err(Error::Invalid);
        };
        if node.stat().kind() != FILE {
            return Err(Error::Invalid);
        }
        let old = n.borrow().data.len();
        if size > old && self.space() + size - old > CAP {
            return Err(Error::NoSpace);
        }
        let mut file = n.borrow_mut();
        file.data.resize(size, 0);
        file.stat.size = size as u64;
        file.stat.mtime = self.now;
        self.dirty = true;
        Ok(())
    }
    /// Positional write on an upper handle. A caller may implement O_APPEND
    /// by passing the current size while holding the filesystem exclusively.
    pub fn write(&mut self, node: &Node, at: usize, bytes: &[u8]) -> Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let end = at.checked_add(bytes.len()).ok_or(Error::Limit)?;
        let Object::Upper(n) = &node.obj else {
            return Err(Error::Invalid);
        };
        if node.stat().kind() != FILE {
            return Err(Error::Invalid);
        }
        if end > node.stat().size as usize {
            self.truncate(node, end)?
        }
        let mut file = n.borrow_mut();
        file.data[at..end].copy_from_slice(bytes);
        file.stat.mtime = self.now;
        self.dirty = true;
        Ok(bytes.len())
    }
}
