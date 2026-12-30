#![no_std]
//! Common software routines shared by the other crates (Linux `lib/`).
//!
//! Nothing here depends on another Rusnux crate.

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
pub mod kfifo;
pub mod once;
pub mod regio;

use crypto::aes;
