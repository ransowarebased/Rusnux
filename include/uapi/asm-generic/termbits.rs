// `termios` flags used by console `read` / `ppoll`.
pub(crate) const ICRNL: u32 = 0x0100;
pub(crate) const ICANON: u32 = 0x0002;
pub(crate) const ECHO: u32 = 0x0008;
