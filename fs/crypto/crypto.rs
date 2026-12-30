//! Software core of fscrypt version 1 file-based encryption.
//!
//! Parses the per-inode encryption context, derives per-file keys and encrypts
//! file contents (AES-256-XTS) and names (AES-256-CTS-CBC).
//!
//! Only raw master keys are handled. Hardware-wrapped keys can be used solely
//! by the inline crypto engine that unwraps them and are not supported here.
//! Master key storage and the `FS_IOC_*` ioctls are not implemented either.

use crate::aes::{wipe, Aes};
use crate::modes::{cts_decrypt, cts_encrypt, AesXts};

/// Size of a serialized version 1 encryption context.
pub const CONTEXT_V1_SIZE: usize = 28;
/// `FSCRYPT_MODE_AES_256_XTS`.
pub const MODE_AES_256_XTS: u8 = 1;
/// `FSCRYPT_MODE_AES_256_CTS`.
pub const MODE_AES_256_CTS: u8 = 4;
/// Longest file name, encrypted or not.
pub const NAME_MAX: usize = 255;

const CONTEXT_V1: u8 = 1;
const FLAGS_PAD_MASK: u8 = 0x03;
const XTS_KEY_SIZE: usize = 64;
const CTS_KEY_SIZE: usize = 32;

/// Reason an fscrypt operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FscryptError {
    /// Wrong size, or an unknown context version.
    BadContext,
    /// Encryption mode or policy flag that this code does not implement.
    Unsupported,
    /// Master key shorter than the derived key.
    KeyTooShort,
    /// Buffer or name length outside the allowed range.
    BadLength,
}

/// Version 1 encryption context, as stored in an inode's xattr.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextV1 {
    /// Policy flags; only the name padding bits are accepted.
    pub flags: u8,
    /// Identifies the master key.
    pub master_key_descriptor: [u8; 8],
    /// Random per-file value.
    pub nonce: [u8; 16],
}

impl ContextV1 {
    /// Parses the AES-256-XTS / AES-256-CTS context.
    pub fn parse(raw: &[u8]) -> Result<Self, FscryptError> {
        if raw.len() != CONTEXT_V1_SIZE || raw[0] != CONTEXT_V1 {
            return Err(FscryptError::BadContext);
        }
        if raw[1] != MODE_AES_256_XTS
            || raw[2] != MODE_AES_256_CTS
            || raw[3] & !FLAGS_PAD_MASK != 0
        {
            return Err(FscryptError::Unsupported);
        }
        let mut ctx = Self {
            flags: raw[3],
            master_key_descriptor: [0; 8],
            nonce: [0; 16],
        };
        ctx.master_key_descriptor.copy_from_slice(&raw[4..12]);
        ctx.nonce.copy_from_slice(&raw[12..28]);
        Ok(ctx)
    }

    /// Alignment that encrypted names are padded to.
    pub fn name_padding(&self) -> usize {
        4 << (self.flags & FLAGS_PAD_MASK)
    }
}

/// Version 1 key derivation: AES-128-ECB of the master key, keyed by the
/// file nonce.
fn derive_key(master: &[u8], nonce: &[u8; 16], out: &mut [u8]) -> Result<(), FscryptError> {
    if master.len() < out.len() {
        return Err(FscryptError::KeyTooShort);
    }
    let aes = Aes::new(nonce).ok_or(FscryptError::Unsupported)?;
    for (dst, src) in out.chunks_exact_mut(16).zip(master.chunks_exact(16)) {
        let mut block = [0u8; 16];
        block.copy_from_slice(src);
        aes.encrypt_block(&mut block);
        dst.copy_from_slice(&block);
        wipe(&mut block);
    }
    Ok(())
}

/// Per-file contents key.
pub struct ContentsKey(AesXts);

impl ContentsKey {
    /// Derives the key from a raw master key of at least 64 bytes.
    pub fn derive(master: &[u8], ctx: &ContextV1) -> Result<Self, FscryptError> {
        let mut raw = [0u8; XTS_KEY_SIZE];
        derive_key(master, &ctx.nonce, &mut raw)?;
        let xts = AesXts::new(&raw);
        wipe(&mut raw);
        xts.map(Self).ok_or(FscryptError::Unsupported)
    }

    /// Encrypts the filesystem block at logical block number `lblk`.
    pub fn encrypt_block(&self, lblk: u64, data: &mut [u8]) -> Result<(), FscryptError> {
        if self.0.encrypt(u128::from(lblk), data) {
            Ok(())
        } else {
            Err(FscryptError::BadLength)
        }
    }

    /// Decrypts the filesystem block at logical block number `lblk`.
    pub fn decrypt_block(&self, lblk: u64, data: &mut [u8]) -> Result<(), FscryptError> {
        if self.0.decrypt(u128::from(lblk), data) {
            Ok(())
        } else {
            Err(FscryptError::BadLength)
        }
    }
}

/// Per-directory file name key.
pub struct NameKey {
    aes: Aes,
    padding: usize,
}

impl NameKey {
    /// Derives the key from the directory's context and a raw master key.
    pub fn derive(master: &[u8], ctx: &ContextV1) -> Result<Self, FscryptError> {
        let mut raw = [0u8; CTS_KEY_SIZE];
        derive_key(master, &ctx.nonce, &mut raw)?;
        let aes = Aes::new(&raw);
        wipe(&mut raw);
        Ok(Self {
            aes: aes.ok_or(FscryptError::Unsupported)?,
            padding: ctx.name_padding(),
        })
    }

    /// Pads and encrypts `name` into `out`, returning the ciphertext length.
    /// `.` and `..` are never encrypted; callers must handle them.
    pub fn encrypt_name(
        &self,
        name: &[u8],
        out: &mut [u8; NAME_MAX],
    ) -> Result<usize, FscryptError> {
        if name.is_empty() || name.len() > NAME_MAX {
            return Err(FscryptError::BadLength);
        }
        let len = name.len().max(16).next_multiple_of(self.padding).min(NAME_MAX);
        out.fill(0);
        out[..name.len()].copy_from_slice(name);
        if !cts_encrypt(&self.aes, [0; 16], &mut out[..len]) {
            return Err(FscryptError::BadLength);
        }
        Ok(len)
    }

    /// Decrypts an on-disk name into `out`, returning the length without the
    /// NUL padding.
    pub fn decrypt_name(
        &self,
        cipher: &[u8],
        out: &mut [u8; NAME_MAX],
    ) -> Result<usize, FscryptError> {
        if cipher.len() < 16 || cipher.len() > NAME_MAX {
            return Err(FscryptError::BadLength);
        }
        let plain = &mut out[..cipher.len()];
        plain.copy_from_slice(cipher);
        if !cts_decrypt(&self.aes, [0; 16], plain) {
            return Err(FscryptError::BadLength);
        }
        Ok(plain.iter().position(|&b| b == 0).unwrap_or(plain.len()))
    }
}

/// Known-answer test of AES, both modes and the version 1 key derivation.
/// Expected values come from an independent implementation.
pub fn selftest_fscrypt() -> bool {
    let master: [u8; 64] = core::array::from_fn(|i| i as u8);
    let mut raw = [0u8; CONTEXT_V1_SIZE];
    raw[..4].copy_from_slice(&[CONTEXT_V1, MODE_AES_256_XTS, MODE_AES_256_CTS, 0]);
    for (i, b) in raw[12..].iter_mut().enumerate() {
        *b = 0xa0 + i as u8;
    }
    let Ok(ctx) = ContextV1::parse(&raw) else {
        return false;
    };
    let (Ok(contents), Ok(names)) = (
        ContentsKey::derive(&master, &ctx),
        NameKey::derive(&master, &ctx),
    ) else {
        return false;
    };

    let mut block = [0u8; 4096];
    for (i, b) in block.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    if contents.encrypt_block(5, &mut block).is_err()
        || block[..16] != 0x94abe178_4172e7db_c173e433_d003b2ec_u128.to_be_bytes()
        || contents.decrypt_block(5, &mut block).is_err()
        || block.iter().enumerate().any(|(i, &b)| b != (i % 251) as u8)
    {
        return false;
    }

    let mut cipher = [0u8; NAME_MAX];
    let mut plain = [0u8; NAME_MAX];
    names.encrypt_name(b"hello.txt", &mut cipher) == Ok(16)
        && cipher[..16] == 0x868315dc_11082a16_3120be60_8954a425_u128.to_be_bytes()
        && names.decrypt_name(&cipher[..16], &mut plain) == Ok(9)
        && &plain[..9] == b"hello.txt"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(flags: u8) -> [u8; CONTEXT_V1_SIZE] {
        let mut raw = [0u8; CONTEXT_V1_SIZE];
        raw[..4].copy_from_slice(&[1, 1, 4, flags]);
        for (i, b) in raw[12..].iter_mut().enumerate() {
            *b = 0xa0 + i as u8;
        }
        raw
    }

    fn master() -> [u8; 64] {
        core::array::from_fn(|i| i as u8)
    }

    #[test]
    fn known_answers() {
        assert!(selftest_fscrypt());
    }

    #[test]
    fn names_use_policy_padding_and_stealing() {
        let mut out = [0u8; NAME_MAX];
        for (flags, name, want_len, head) in [
            (
                3,
                &b"IMG_20261229_very_long_camera_name.jpg"[..],
                64,
                0x78dac6ba_2093b9ce_ef5c62a4_66053f1c_u128,
            ),
            (
                0,
                &b"abcdefghijklmnopq"[..],
                20,
                0xd20d89fe_88e5e889_4109c8b6_2dfaa7df_u128,
            ),
        ] {
            let ctx = ContextV1::parse(&context(flags)).unwrap();
            let key = NameKey::derive(&master(), &ctx).unwrap();
            assert_eq!(key.encrypt_name(name, &mut out), Ok(want_len));
            assert_eq!(out[..16], head.to_be_bytes());
            let mut plain = [0u8; NAME_MAX];
            let n = key.decrypt_name(&out[..want_len], &mut plain).unwrap();
            assert_eq!(&plain[..n], name);
        }
    }

    #[test]
    fn maximum_length_name_round_trips() {
        let ctx = ContextV1::parse(&context(3)).unwrap();
        let key = NameKey::derive(&master(), &ctx).unwrap();
        let name = [b'n'; NAME_MAX];
        let (mut cipher, mut plain) = ([0u8; NAME_MAX], [0u8; NAME_MAX]);
        assert_eq!(key.encrypt_name(&name, &mut cipher), Ok(NAME_MAX));
        assert_eq!(key.decrypt_name(&cipher, &mut plain), Ok(NAME_MAX));
        assert_eq!(plain, name);
    }

    #[test]
    fn rejects_what_it_cannot_handle() {
        assert_eq!(
            ContextV1::parse(&context(0)[..27]),
            Err(FscryptError::BadContext)
        );
        // DIRECT_KEY flag, and a vendor inline-crypto contents mode.
        assert_eq!(
            ContextV1::parse(&context(4)),
            Err(FscryptError::Unsupported)
        );
        let mut private = context(0);
        private[1] = 127;
        assert_eq!(ContextV1::parse(&private), Err(FscryptError::Unsupported));

        let ctx = ContextV1::parse(&context(0)).unwrap();
        assert!(matches!(
            ContentsKey::derive(&master()[..32], &ctx),
            Err(FscryptError::KeyTooShort)
        ));
    }
}
