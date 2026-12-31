use super::*;
impl<B: BlockDevice> Reader<B> {
    fn data(&mut self, layer: usize, at: u64, tag: u32) -> Result<Rc<Vec<u8>>> {
        let sfs = &self.layers[layer];
        let len = (tag & (RAW - 1)) as usize;
        let (block_size, compression) = (sfs.block_size, sfs.compression);
        if tag >= 2 * RAW
            || len == 0
            || len > sfs.block_size
            || at < 96
            || at
                .checked_add(len as u64)
                .is_none_or(|end| end > sfs.inode_table)
        {
            return Err(Error::CorruptMetadata);
        }
        let key = sfs.extent.base + at;
        if let Some((_, _, data)) = self.data.iter().find(|(k, t, _)| *k == key && *t == tag) {
            return Ok(data.clone());
        }
        let src = sfs.extent.read(&mut self.dev, at, len)?;
        let buf = Rc::new(if tag & RAW != 0 {
            src
        } else {
            compression.decode(&src, block_size)?
        });
        if self.data.len() == 12 {
            self.data.remove(0);
        }
        self.data.push((key, tag, buf.clone()));
        Ok(buf)
    }
    /// Read a range of an ordinary file, including sparse and fragment data.
    pub fn read(&mut self, file: &Inode, pos: usize, dst: &mut [u8]) -> Result<usize> {
        let Payload::Regular {
            start,
            mut blocks,
            frag,
            offset,
        } = file.payload
        else {
            return Err(Error::InvalidPath);
        };
        let layer = file.id.layer;
        let size = file.stat.size as usize;
        let n = dst.len().min(size.saturating_sub(pos));
        if n == 0 {
            return Ok(0);
        }
        let bs = self.layers[layer].block_size;
        let full = if frag == NO_FRAGMENT {
            size.div_ceil(bs)
        } else {
            size / bs
        };
        let last = (pos + n - 1) / bs;
        let tags = self.layers[layer].read_meta(&mut blocks, 4 * full.min(last + 1))?;
        let mut at = start;
        let mut done = 0;
        for i in 0..=last {
            let (addr, tag, delta) = if i < full {
                let tag = u32le(&tags, 4 * i)?;
                let addr = at;
                at = at
                    .checked_add(u64::from(tag & (RAW - 1)))
                    .ok_or(Error::CorruptMetadata)?;
                (addr, tag, 0)
            } else {
                let (addr, tag) = self.layers[layer].fragment(frag)?;
                (addr, tag, offset)
            };
            if i < pos / bs {
                continue;
            }
            let within = pos + done - i * bs;
            let take = (bs - within).min(n - done);
            if tag == 0 {
                dst[done..done + take].fill(0)
            } else {
                let data = self.data(layer, addr, tag)?;
                let from = delta + within;
                let chunk = data.get(from..from + take).ok_or(Error::CorruptMetadata)?;
                dst[done..done + take].copy_from_slice(chunk);
            }
            done += take;
        }
        Ok(done)
    }
}
