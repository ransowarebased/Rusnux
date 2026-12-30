//! ext4 ibody and external-block security namespace attributes.
use super::*;
use StorageError::CorruptMetadata;

const EA_MAGIC: u32 = 0xea02_0000;
const SECURITY: u8 = 6;

// Value offsets are relative to the first entry for ibody attributes,
// and to the start of the physical block for external attributes.
fn find_label(area: &[u8], mut pos: usize, out: &mut [u8]) -> Result<Option<usize>, StorageError> {
    let mut first_value = area.len();
    let mut result = None;
    loop {
        if pos + 4 > first_value {
            return Err(CorruptMetadata);
        }
        if le_u32(area, pos) == 0 {
            return Ok(result);
        }
        let entry = area.get(pos..pos + 16).ok_or(CorruptMetadata)?;
        let len = usize::from(entry[0]);
        let name = area.get(pos + 16..pos + 16 + len).ok_or(CorruptMetadata)?;
        pos += (16 + len + 3) & !3;
        let is_label = entry[1] == SECURITY && name == b"selinux";
        if le_u32(entry, 4) != 0 {
            // EA_INODE values require another inode lookup. Never silently
            // turn an unsupported external label into an unlabeled file.
            if is_label {
                return Err(CorruptMetadata);
            }
            continue;
        }
        let offset = usize::from(le_u16(entry, 2));
        let size = le_u32(entry, 8) as usize;
        if size != 0 {
            if offset % 4 != 0 || offset > area.len() || size > area.len() - offset {
                return Err(CorruptMetadata);
            }
            first_value = first_value.min(offset);
        }
        if is_label {
            if size == 0 || result.is_some() {
                return Err(CorruptMetadata);
            }
            out.get_mut(..size)
                .ok_or(StorageError::BufferTooSmall)?
                .copy_from_slice(&area[offset..offset + size]);
            result = Some(size);
        }
    }
}

impl<D: BlockDevice + ?Sized> Ext4Volume<'_, D> {
    /// Read the exact security.selinux value, preserving a trailing NUL.
    pub fn read_security_label(
        &mut self,
        path: &str,
        follow: bool,
        out: &mut [u8],
    ) -> Result<Option<usize>, StorageError> {
        let mut resolved = [0; EXT4_MAX_PATH_LEN];
        let (_, number, inode) = self.resolve_inode(path, 8, &mut resolved, follow)?;
        let mut block = [0; EXT4_MAX_BLOCK_SIZE];
        let raw = self.raw_inode(number, &mut block)?;
        if raw.len() >= 132 {
            let start = 128 + usize::from(le_u16(raw, 128));
            if start > raw.len() || start % 4 != 0 {
                return Err(CorruptMetadata);
            }
            if start + 4 <= raw.len() && le_u32(raw, start) == EA_MAGIC {
                let value = find_label(&raw[start + 4..], 0, out)?;
                if value.is_some() {
                    return Ok(value);
                }
            }
        }
        if inode.file_acl == 0 {
            return Ok(None);
        }
        self.read_block(inode.file_acl, &mut block)?;
        if le_u32(&block, 0) != EA_MAGIC || le_u32(&block, 8) != 1 {
            return Err(CorruptMetadata);
        }
        find_label(&block[..self.sb.block_size as usize], 32, out)
    }
}
