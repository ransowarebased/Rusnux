use super::*;
use ruzstd::decoding::FrameDecoder;
/// The subset used by the target images is one complete single-segment frame
/// per compressed block. Validate the declared window before allocating.
pub(super) fn decode(src: &[u8], limit: usize) -> Result<Vec<u8>> {
    if src.get(..4) != Some(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return Err(Error::CorruptMetadata);
    }
    let flags = *src.get(4).ok_or(Error::CorruptMetadata)?;
    if flags & 0x3f != 0x20 {
        return Err(Error::UnsupportedVersion);
    }
    let n = match flags >> 6 {
        0 => usize::from(*src.get(5).ok_or(Error::CorruptMetadata)?),
        1 => usize::from(u16le(src, 5)?) + 256,
        2 => u32le(src, 5)? as usize,
        _ => usize::try_from(u64le(src, 5)?).map_err(|_| Error::CorruptMetadata)?,
    };
    if n == 0 || n > limit {
        return Err(Error::CorruptMetadata);
    }
    let mut bytes = vec![0; n];
    let mut decoder = FrameDecoder::new();
    let (used, out) = decoder
        .decode_from_to(src, &mut bytes)
        .map_err(|_| Error::CorruptMetadata)?;
    if used != src.len() || out != n || !decoder.is_finished() || decoder.can_collect() != 0 {
        return Err(Error::CorruptMetadata);
    }
    Ok(bytes)
}
