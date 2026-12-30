use super::*;
impl Layer {
    pub(super) fn inode(&mut self, id: Id) -> Result<Inode> {
        let mut c = Cursor::at(
            self.inode_table + (id.reference >> 16),
            (id.reference & 65535) as usize,
        );
        if c.block >= self.dir_table {
            return Err(Error::CorruptMetadata);
        }
        let h = self.read_meta(&mut c, 16)?;
        let kind = u16le(&h, 0)?;
        let mut stat = Stat {
            ino: ((id.layer as u64 + 1) << 32) | u64::from(u32le(&h, 12)?),
            mode: u32::from(u16le(&h, 2)?) & 0xfff,
            uid: *self
                .ids
                .get(usize::from(u16le(&h, 4)?))
                .ok_or(Error::CorruptMetadata)?,
            gid: *self
                .ids
                .get(usize::from(u16le(&h, 6)?))
                .ok_or(Error::CorruptMetadata)?,
            mtime: u32le(&h, 8)?,
            size: 0,
        };
        let payload = match kind {
            1 | 8 => {
                let (start, size, off) = if kind == 1 {
                    let b = self.read_meta(&mut c, 16)?;
                    (u32le(&b, 0)?, u32::from(u16le(&b, 8)?), u16le(&b, 10)?)
                } else {
                    let b = self.read_meta(&mut c, 24)?;
                    (u32le(&b, 8)?, u32le(&b, 4)?, u16le(&b, 18)?)
                };
                let len = size.checked_sub(3).ok_or(Error::CorruptMetadata)? as usize;
                stat.mode |= DIR;
                stat.size = u64::from(size);
                Payload::Directory(
                    Cursor::at(self.dir_table + u64::from(start), usize::from(off)),
                    len,
                )
            }
            2 | 9 => {
                let (start, size, frag, off) = if kind == 2 {
                    let b = self.read_meta(&mut c, 16)?;
                    (
                        u64::from(u32le(&b, 0)?),
                        u64::from(u32le(&b, 12)?),
                        u32le(&b, 4)?,
                        u32le(&b, 8)?,
                    )
                } else {
                    let b = self.read_meta(&mut c, 40)?;
                    (u64le(&b, 0)?, u64le(&b, 8)?, u32le(&b, 28)?, u32le(&b, 32)?)
                };
                if size > u64::from(u32::MAX) || (frag != NO_FRAGMENT && frag >= self.fragments) {
                    return Err(Error::CorruptMetadata);
                }
                stat.mode |= FILE;
                stat.size = size;
                Payload::Regular {
                    start,
                    blocks: c,
                    frag,
                    offset: off as usize,
                }
            }
            3 | 10 => {
                let h = self.read_meta(&mut c, 8)?;
                let n = u32le(&h, 4)? as usize;
                if !(1..=4096).contains(&n) {
                    return Err(Error::CorruptMetadata);
                }
                stat.size = n as u64;
                stat.mode |= LINK;
                Payload::Link(string(&self.read_meta(&mut c, n)?)?)
            }
            4..=7 | 11..=14 => {
                stat.mode |= match kind {
                    4 | 11 => 0o060000,
                    5 | 12 => 0o020000,
                    6 | 13 => 0o010000,
                    _ => 0o140000,
                };
                Payload::Special
            }
            _ => return Err(Error::UnsupportedVersion),
        };
        Ok(Inode { id, stat, payload })
    }
}
