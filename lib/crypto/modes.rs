//! AES block modes used by file-based encryption.
//!
//! XTS (IEEE 1619) protects file contents. CBC with ciphertext stealing in the
//! always-swap (CS3, RFC 3962) form protects file names.

use crate::aes::{xor_block, Aes, AES_BLOCK_SIZE};

const BS: usize = AES_BLOCK_SIZE;

/// XTS key pair: one key for the data and one for the tweak.
pub struct AesXts {
    data: Aes,
    tweak: Aes,
}

impl AesXts {
    /// Splits a 32 byte (AES-128-XTS) or 64 byte (AES-256-XTS) key.
    pub fn new(key: &[u8]) -> Option<Self> {
        if key.len() != 32 && key.len() != 64 {
            return None;
        }
        let (data, tweak) = key.split_at(key.len() / 2);
        Some(Self {
            data: Aes::new(data)?,
            tweak: Aes::new(tweak)?,
        })
    }

    /// Encrypts a data unit in place. Returns `false` unless the length is a
    /// non-zero multiple of 16 bytes.
    #[must_use]
    pub fn encrypt(&self, unit: u128, data: &mut [u8]) -> bool {
        self.crypt(unit, data, Aes::encrypt_block)
    }

    /// Decrypts a data unit in place, with the same length rule as
    /// [`Self::encrypt`].
    #[must_use]
    pub fn decrypt(&self, unit: u128, data: &mut [u8]) -> bool {
        self.crypt(unit, data, Aes::decrypt_block)
    }

    fn crypt(&self, unit: u128, data: &mut [u8], op: fn(&Aes, &mut [u8; BS])) -> bool {
        if data.is_empty() || data.len() % BS != 0 {
            return false;
        }
        let mut t = unit.to_le_bytes();
        self.tweak.encrypt_block(&mut t);
        let mut tweak = u128::from_le_bytes(t);
        for chunk in data.chunks_exact_mut(BS) {
            let t = tweak.to_le_bytes();
            let mut block = [0u8; BS];
            block.copy_from_slice(chunk);
            xor_block(&mut block, &t);
            op(&self.data, &mut block);
            xor_block(&mut block, &t);
            chunk.copy_from_slice(&block);
            // Multiply by x in GF(2^128).
            tweak = (tweak << 1) ^ ((tweak >> 127) * 0x87);
        }
        true
    }
}

fn load(src: &[u8]) -> [u8; BS] {
    let mut block = [0u8; BS];
    block[..src.len()].copy_from_slice(src);
    block
}

/// CBC-CTS (CS3) encryption in place. Returns `false` for inputs shorter than
/// one block.
#[must_use]
pub fn cts_encrypt(aes: &Aes, iv: [u8; BS], data: &mut [u8]) -> bool {
    let len = data.len();
    if len < BS {
        return false;
    }
    // Length of the final, possibly partial, block.
    let tail = if len == BS { 0 } else { (len - 1) % BS + 1 };
    let head = if tail == 0 { BS } else { len - tail - BS };
    let mut chain = iv;
    for chunk in data[..head].chunks_exact_mut(BS) {
        xor_block(&mut chain, &load(chunk));
        aes.encrypt_block(&mut chain);
        chunk.copy_from_slice(&chain);
    }
    if tail != 0 {
        let mut x = load(&data[head..head + BS]);
        xor_block(&mut x, &chain);
        aes.encrypt_block(&mut x);
        let mut y = load(&data[head + BS..]);
        xor_block(&mut y, &x);
        aes.encrypt_block(&mut y);
        data[head..head + BS].copy_from_slice(&y);
        data[head + BS..].copy_from_slice(&x[..tail]);
    }
    true
}

/// Reverses [`cts_encrypt`].
#[must_use]
pub fn cts_decrypt(aes: &Aes, iv: [u8; BS], data: &mut [u8]) -> bool {
    let len = data.len();
    if len < BS {
        return false;
    }
    let tail = if len == BS { 0 } else { (len - 1) % BS + 1 };
    let head = if tail == 0 { BS } else { len - tail - BS };
    let mut chain = iv;
    for chunk in data[..head].chunks_exact_mut(BS) {
        let cipher = load(chunk);
        let mut block = cipher;
        aes.decrypt_block(&mut block);
        xor_block(&mut block, &chain);
        chunk.copy_from_slice(&block);
        chain = cipher;
    }
    if tail != 0 {
        let mut z = load(&data[head..head + BS]);
        aes.decrypt_block(&mut z);
        let mut x = z;
        x[..tail].copy_from_slice(&data[head + BS..]);
        xor_block(&mut z, &x);
        data[head + BS..].copy_from_slice(&z[..tail]);
        aes.decrypt_block(&mut x);
        xor_block(&mut x, &chain);
        data[head..head + BS].copy_from_slice(&x);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ieee1619_vector_1() {
        let xts = AesXts::new(&[0; 32]).unwrap();
        let mut data = [0u8; 32];
        assert!(xts.encrypt(0, &mut data));
        assert_eq!(
            data[..16],
            0x917cf69e_bd68b2ec_9b9fe9a3_eadda692_u128.to_be_bytes()
        );
        assert_eq!(
            data[16..],
            0xcd43d2f5_9598ed85_8c02c265_2fbf922e_u128.to_be_bytes()
        );
        assert!(xts.decrypt(0, &mut data));
        assert_eq!(data, [0; 32]);
        assert!(!xts.encrypt(0, &mut data[..17]));
    }

    #[test]
    fn rfc3962_cts_vectors() {
        let aes = Aes::new(b"chicken teriyaki").unwrap();
        let text = b"I would like the General Gau's C";
        let want: [(usize, &[u8]); 3] = [
            (17, &[
                0xc6, 0x35, 0x35, 0x68, 0xf2, 0xbf, 0x8c, 0xb4, 0xd8, 0xa5, 0x80, 0x36, 0x2d,
                0xa7, 0xff, 0x7f, 0x97,
            ]),
            (31, &[
                0xfc, 0x00, 0x78, 0x3e, 0x0e, 0xfd, 0xb2, 0xc1, 0xd4, 0x45, 0xd4, 0xc8, 0xef,
                0xf7, 0xed, 0x22, 0x97, 0x68, 0x72, 0x68, 0xd6, 0xec, 0xcc, 0xc0, 0xc0, 0x7b,
                0x25, 0xe2, 0x5e, 0xcf, 0xe5,
            ]),
            (32, &[
                0x39, 0x31, 0x25, 0x23, 0xa7, 0x86, 0x62, 0xd5, 0xbe, 0x7f, 0xcb, 0xcc, 0x98,
                0xeb, 0xf5, 0xa8, 0x97, 0x68, 0x72, 0x68, 0xd6, 0xec, 0xcc, 0xc0, 0xc0, 0x7b,
                0x25, 0xe2, 0x5e, 0xcf, 0xe5, 0x84,
            ]),
        ];
        for (len, cipher) in want {
            let mut buf = [0u8; 32];
            buf[..len].copy_from_slice(&text[..len]);
            assert!(cts_encrypt(&aes, [0; 16], &mut buf[..len]));
            assert_eq!(&buf[..len], cipher);
            assert!(cts_decrypt(&aes, [0; 16], &mut buf[..len]));
            assert_eq!(&buf[..len], &text[..len]);
        }
    }

    #[test]
    fn cts_round_trips_every_length() {
        let aes = Aes::new(&[7; 32]).unwrap();
        for len in 16..=80 {
            let plain: [u8; 80] = core::array::from_fn(|i| i as u8);
            let mut buf = plain;
            assert!(cts_encrypt(&aes, [9; 16], &mut buf[..len]));
            assert_ne!(buf[..len], plain[..len]);
            assert!(cts_decrypt(&aes, [9; 16], &mut buf[..len]));
            assert_eq!(buf, plain);
        }
    }
}
