//! Constant-time AES-128 and AES-256 block cipher (FIPS 197).
//!
//! `SubBytes` runs the Boyar-Peralta boolean circuit over bit planes, so no
//! memory access or branch depends on key or data bytes.

use core::sync::atomic::{compiler_fence, Ordering};

/// AES block size in bytes.
pub const AES_BLOCK_SIZE: usize = 16;

const MAX_ROUND_KEYS: usize = 15;

/// Overwrites `buf` with zeros in a way the compiler cannot remove.
pub fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, exclusively borrowed byte.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Expanded AES key. The round keys are wiped on drop.
pub struct Aes {
    round_keys: [[u8; AES_BLOCK_SIZE]; MAX_ROUND_KEYS],
    rounds: usize,
}

impl Aes {
    /// Expands a 16 byte (AES-128) or 32 byte (AES-256) key.
    pub fn new(key: &[u8]) -> Option<Self> {
        let (nk, rounds) = match key.len() {
            16 => (4, 10),
            32 => (8, 14),
            _ => return None,
        };
        let mut aes = Self {
            round_keys: [[0; AES_BLOCK_SIZE]; MAX_ROUND_KEYS],
            rounds,
        };
        let w = aes.round_keys.as_flattened_mut();
        w[..key.len()].copy_from_slice(key);
        let mut rcon = 1u8;
        for i in nk..4 * (rounds + 1) {
            let mut t = [0u8; 4];
            t.copy_from_slice(&w[4 * (i - 1)..4 * i]);
            if i % nk == 0 {
                t.rotate_left(1);
                sbox(&mut t);
                t[0] ^= rcon;
                rcon = xtime(rcon);
            } else if nk == 8 && i % nk == 4 {
                sbox(&mut t);
            }
            for j in 0..4 {
                w[4 * i + j] = w[4 * (i - nk) + j] ^ t[j];
            }
            wipe(&mut t);
        }
        Some(aes)
    }

    /// Encrypts one block in place.
    pub fn encrypt_block(&self, block: &mut [u8; AES_BLOCK_SIZE]) {
        xor_block(block, &self.round_keys[0]);
        for round in 1..=self.rounds {
            sbox(block);
            shift_rows(block);
            if round != self.rounds {
                mix_columns(block);
            }
            xor_block(block, &self.round_keys[round]);
        }
    }

    /// Decrypts one block in place.
    pub fn decrypt_block(&self, block: &mut [u8; AES_BLOCK_SIZE]) {
        for round in (1..=self.rounds).rev() {
            xor_block(block, &self.round_keys[round]);
            if round != self.rounds {
                inv_mix_columns(block);
            }
            inv_shift_rows(block);
            inv_sbox(block);
        }
        xor_block(block, &self.round_keys[0]);
    }
}

impl Drop for Aes {
    fn drop(&mut self) {
        wipe(self.round_keys.as_flattened_mut());
    }
}

/// XORs `other` into `block`.
pub fn xor_block(block: &mut [u8; AES_BLOCK_SIZE], other: &[u8; AES_BLOCK_SIZE]) {
    for (b, o) in block.iter_mut().zip(other) {
        *b ^= o;
    }
}

fn xtime(b: u8) -> u8 {
    (b << 1) ^ (0x1b & 0u8.wrapping_sub(b >> 7))
}

fn shift_rows(s: &mut [u8; AES_BLOCK_SIZE]) {
    let t = *s;
    for c in 0..4 {
        for r in 1..4 {
            s[r + 4 * c] = t[r + 4 * ((c + r) % 4)];
        }
    }
}

fn inv_shift_rows(s: &mut [u8; AES_BLOCK_SIZE]) {
    let t = *s;
    for c in 0..4 {
        for r in 1..4 {
            s[r + 4 * ((c + r) % 4)] = t[r + 4 * c];
        }
    }
}

fn mix_columns(s: &mut [u8; AES_BLOCK_SIZE]) {
    for col in s.chunks_exact_mut(4) {
        let [a0, a1, a2, a3] = [col[0], col[1], col[2], col[3]];
        let all = a0 ^ a1 ^ a2 ^ a3;
        col[0] = a0 ^ all ^ xtime(a0 ^ a1);
        col[1] = a1 ^ all ^ xtime(a1 ^ a2);
        col[2] = a2 ^ all ^ xtime(a2 ^ a3);
        col[3] = a3 ^ all ^ xtime(a3 ^ a0);
    }
}

fn inv_mix_columns(s: &mut [u8; AES_BLOCK_SIZE]) {
    for col in s.chunks_exact_mut(4) {
        let u = xtime(xtime(col[0] ^ col[2]));
        let v = xtime(xtime(col[1] ^ col[3]));
        col[0] ^= u;
        col[1] ^= v;
        col[2] ^= u;
        col[3] ^= v;
    }
    mix_columns(s);
}

/// Inverse affine transform of the AES S-box.
fn inv_affine(bytes: &mut [u8]) {
    for b in bytes {
        *b = b.rotate_left(1) ^ b.rotate_left(3) ^ b.rotate_left(6) ^ 0x05;
    }
}

fn inv_sbox(bytes: &mut [u8]) {
    inv_affine(bytes);
    sbox(bytes);
    inv_affine(bytes);
}

/// Applies the S-box to up to 16 bytes at once.
fn sbox(bytes: &mut [u8]) {
    debug_assert!(bytes.len() <= 16);
    // `u[0]` holds the most significant bit of every byte.
    let mut u = [0u16; 8];
    for (lane, &b) in bytes.iter().enumerate() {
        for (i, plane) in u.iter_mut().enumerate() {
            *plane |= u16::from((b >> (7 - i)) & 1) << lane;
        }
    }
    let s = boyar_peralta(u);
    for (lane, b) in bytes.iter_mut().enumerate() {
        let mut v = 0u8;
        for (i, plane) in s.iter().enumerate() {
            v |= (((plane >> lane) & 1) as u8) << (7 - i);
        }
        *b = v;
    }
}

/// Boyar and Peralta, "A depth-16 circuit for the AES S-box".
#[rustfmt::skip]
fn boyar_peralta(u: [u16; 8]) -> [u16; 8] {
    let [u0, u1, u2, u3, u4, u5, u6, d] = u;

    let t1 = u0 ^ u3;    let t2 = u0 ^ u5;    let t3 = u0 ^ u6;    let t4 = u3 ^ u5;
    let t5 = u4 ^ u6;    let t6 = t1 ^ t5;    let t7 = u1 ^ u2;    let t8 = d ^ t6;
    let t9 = d ^ t7;     let t10 = t6 ^ t7;   let t11 = u1 ^ u5;   let t12 = u2 ^ u5;
    let t13 = t3 ^ t4;   let t14 = t6 ^ t11;  let t15 = t5 ^ t11;  let t16 = t5 ^ t12;
    let t17 = t9 ^ t16;  let t18 = u3 ^ d;    let t19 = t7 ^ t18;  let t20 = t1 ^ t19;
    let t21 = u6 ^ d;    let t22 = t7 ^ t21;  let t23 = t2 ^ t22;  let t24 = t2 ^ t10;
    let t25 = t20 ^ t17; let t26 = t3 ^ t16;  let t27 = t1 ^ t12;

    let m1 = t13 & t6;   let m2 = t23 & t8;   let m3 = t14 ^ m1;   let m4 = t19 & d;
    let m5 = m4 ^ m1;    let m6 = t3 & t16;   let m7 = t22 & t9;   let m8 = t26 ^ m6;
    let m9 = t20 & t17;  let m10 = m9 ^ m6;   let m11 = t1 & t15;  let m12 = t4 & t27;
    let m13 = m12 ^ m11; let m14 = t2 & t10;  let m15 = m14 ^ m11; let m16 = m3 ^ m2;
    let m17 = m5 ^ t24;  let m18 = m8 ^ m7;   let m19 = m10 ^ m15; let m20 = m16 ^ m13;
    let m21 = m17 ^ m15; let m22 = m18 ^ m13; let m23 = m19 ^ t25; let m24 = m22 ^ m23;
    let m25 = m22 & m20; let m26 = m21 ^ m25; let m27 = m20 ^ m21; let m28 = m23 ^ m25;
    let m29 = m28 & m27; let m30 = m26 & m24; let m31 = m20 & m23; let m32 = m27 & m31;
    let m33 = m27 ^ m25; let m34 = m21 & m22; let m35 = m24 & m34; let m36 = m24 ^ m25;
    let m37 = m21 ^ m29; let m38 = m32 ^ m33; let m39 = m23 ^ m30; let m40 = m35 ^ m36;
    let m41 = m38 ^ m40; let m42 = m37 ^ m39; let m43 = m37 ^ m38; let m44 = m39 ^ m40;
    let m45 = m42 ^ m41; let m46 = m44 & t6;  let m47 = m40 & t8;  let m48 = m39 & d;
    let m49 = m43 & t16; let m50 = m38 & t9;  let m51 = m37 & t17; let m52 = m42 & t15;
    let m53 = m45 & t27; let m54 = m41 & t10; let m55 = m44 & t13; let m56 = m40 & t23;
    let m57 = m39 & t19; let m58 = m43 & t3;  let m59 = m38 & t22; let m60 = m37 & t20;
    let m61 = m42 & t1;  let m62 = m45 & t4;  let m63 = m41 & t2;

    let l0 = m61 ^ m62;  let l1 = m50 ^ m56;  let l2 = m46 ^ m48;  let l3 = m47 ^ m55;
    let l4 = m54 ^ m58;  let l5 = m49 ^ m61;  let l6 = m62 ^ l5;   let l7 = m46 ^ l3;
    let l8 = m51 ^ m59;  let l9 = m52 ^ m53;  let l10 = m53 ^ l4;  let l11 = m60 ^ l2;
    let l12 = m48 ^ m51; let l13 = m50 ^ l0;  let l14 = m52 ^ m61; let l15 = m55 ^ l1;
    let l16 = m56 ^ l0;  let l17 = m57 ^ l1;  let l18 = m58 ^ l8;  let l19 = m63 ^ l4;
    let l20 = l0 ^ l1;   let l21 = l1 ^ l7;   let l22 = l3 ^ l12;  let l23 = l18 ^ l2;
    let l24 = l15 ^ l9;  let l25 = l6 ^ l10;  let l26 = l7 ^ l9;   let l27 = l8 ^ l10;
    let l28 = l11 ^ l14; let l29 = l11 ^ l17;

    [
        l6 ^ l24,
        !(l16 ^ l26),
        !(l19 ^ l28),
        l6 ^ l21,
        l20 ^ l22,
        l25 ^ l29,
        !(l13 ^ l27),
        !(l6 ^ l23),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Multiplication in GF(2^8), written independently of the circuit.
    fn gmul(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0;
        while b != 0 {
            if b & 1 != 0 {
                p ^= a;
            }
            a = xtime(a);
            b >>= 1;
        }
        p
    }

    #[test]
    fn sbox_matches_field_definition_for_all_inputs() {
        for x in 0..=255u8 {
            let inv = (1..=255u8).find(|&y| gmul(x, y) == 1).unwrap_or(0);
            let want = inv
                ^ inv.rotate_left(1)
                ^ inv.rotate_left(2)
                ^ inv.rotate_left(3)
                ^ inv.rotate_left(4)
                ^ 0x63;
            let mut s = [x];
            sbox(&mut s);
            assert_eq!(s[0], want, "sbox({x:#04x})");
            inv_sbox(&mut s);
            assert_eq!(s[0], x, "inv_sbox(sbox({x:#04x}))");
        }
    }

    #[test]
    fn fips197_appendix_c() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let plain: [u8; 16] = core::array::from_fn(|i| (i as u8) * 0x11);
        for (len, want) in [
            (16, 0x69c4e0d8_6a7b0430_d8cdb780_70b4c55a_u128),
            (32, 0x8ea2b7ca_516745bf_eafc4990_4b496089_u128),
        ] {
            let aes = Aes::new(&key[..len]).unwrap();
            let mut block = plain;
            aes.encrypt_block(&mut block);
            assert_eq!(block, want.to_be_bytes());
            aes.decrypt_block(&mut block);
            assert_eq!(block, plain);
        }
        assert!(Aes::new(&key[..24]).is_none());
    }
}
