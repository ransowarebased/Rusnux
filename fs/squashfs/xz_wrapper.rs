use super::*;
/// Each compressed block is one `.xz` stream of at most `limit` bytes.
pub(super) fn decode(src: &[u8], limit: usize) -> Result<Vec<u8>> {
    let mut bytes = vec![0; limit];
    let n = rusnux_xz::decode(src, &mut bytes).map_err(|error| match error {
        rusnux_xz::XzError::Unsupported => Error::UnsupportedVersion,
        rusnux_xz::XzError::Data | rusnux_xz::XzError::OutputFull => Error::CorruptMetadata,
    })?;
    if n == 0 {
        return Err(Error::CorruptMetadata);
    }
    bytes.truncate(n);
    bytes.shrink_to_fit();
    Ok(bytes)
}
