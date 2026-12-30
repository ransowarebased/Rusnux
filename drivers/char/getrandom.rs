//! Generic `getrandom(2)` loop decoupled from usercopy via [`GetRandomUsercopy`].

/// Host usercopy callbacks required to serve `getrandom(2)`.
pub trait GetRandomUsercopy {
    /// Error type returned on invalid or faulting user buffers.
    type Error;

    /// Error returned for a null destination buffer with non-zero length.
    fn fault_error() -> Self::Error;

    /// Validates that `[addr, addr + len)` is writable user memory.
    fn validate_user_write(&self, addr: usize, len: usize) -> Result<(), Self::Error>;

    /// Copies `src` into user memory starting at `addr`.
    fn copy_to_user(&self, addr: usize, src: &[u8]) -> Result<(), Self::Error>;
}

/// Fills the user buffer `[buf, buf + buflen)` from the global CSPRNG.
pub fn getrandom<U: GetRandomUsercopy>(
    user: &U,
    buf: usize,
    buflen: usize,
    _flags: u32,
) -> Result<usize, U::Error> {
    if buf == 0 && buflen > 0 {
        return Err(U::fault_error());
    }
    if buflen == 0 {
        return Ok(0);
    }
    user.validate_user_write(buf, buflen)?;
    let mut chunk = [0u8; 256];
    let mut total = 0usize;
    while total < buflen {
        let take = (buflen - total).min(chunk.len());
        crate::random::fill_random(&mut chunk[..take]);
        user.copy_to_user(buf + total, &chunk[..take])?;
        total += take;
    }
    Ok(buflen)
}
