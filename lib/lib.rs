#![no_std]
//! Common software routines shared by the other crates (Linux `lib/`).
//!
//! Nothing here depends on another Rusnux crate unless the optional `global`
//! feature is enabled (which adds `rusnux-locking` for [`global`]).

extern crate alloc;
#[cfg(any(test, feature = "testing"))]
extern crate std;

/// Cipher and hash primitives (Linux `lib/crypto`).
pub mod crypto {
    pub mod aes;
    pub mod modes;
    pub mod sha1;
    pub mod sha256;
}
/// Bitmap fonts (Linux `lib/fonts`).
pub mod fonts {
    pub use rusnux_fonts as font_8x8;
}
#[cfg(feature = "global")]
pub mod global;
pub mod kfifo;
pub mod once;
pub mod regio;
pub mod usercopy;

use crypto::aes;
