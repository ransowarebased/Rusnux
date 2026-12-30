//! FIPS 180-4 SHA-1, needed to verify AVB hash trees built with `sha1`.
//!
//! SHA-1 is not collision resistant. Use it only where an existing on-disk
//! format requires it.

/// Size of a SHA-1 digest in bytes.
pub const SHA1_DIGEST_SIZE: usize = 20;

const BLOCK: usize = 64;

/// Computes `SHA-1(first || second)` without intermediate copies.
pub fn sha1_pair(first: &[u8], second: &[u8]) -> [u8; SHA1_DIGEST_SIZE] {
    let mut state = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    let mut buf = [0u8; BLOCK];
    let mut used = 0;
    for mut part in [first, second] {
        while !part.is_empty() {
            let take = (BLOCK - used).min(part.len());
            buf[used..used + take].copy_from_slice(&part[..take]);
            used += take;
            part = &part[take..];
            if used == BLOCK {
                compress(&mut state, &buf);
                used = 0;
            }
        }
    }

    let bit_len = ((first.len() + second.len()) as u64).wrapping_mul(8);
    buf[used] = 0x80;
    buf[used + 1..].fill(0);
    if used >= BLOCK - 8 {
        compress(&mut state, &buf);
        buf.fill(0);
    }
    buf[BLOCK - 8..].copy_from_slice(&bit_len.to_be_bytes());
    compress(&mut state, &buf);

    let mut out = [0u8; SHA1_DIGEST_SIZE];
    for (chunk, word) in out.chunks_exact_mut(4).zip(state) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn compress(state: &mut [u32; 5], block: &[u8; BLOCK]) {
    let mut w = [0u32; 80];
    for (slot, bytes) in w.iter_mut().zip(block.chunks_exact(4)) {
        *slot = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for (i, &word) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
            20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
            _ => (b ^ c ^ d, 0xCA62_C1D6),
        };
        let t = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(word);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = t;
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e]) {
        *s = s.wrapping_add(v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips180_vectors() {
        let abc = [
            0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
            0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
        ];
        assert_eq!(sha1_pair(b"abc", b""), abc);
        assert_eq!(sha1_pair(b"a", b"bc"), abc);
        // Two-block message: the length field does not fit in the first block.
        let multi = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(
            sha1_pair(&multi[..3], &multi[3..]),
            [
                0x84, 0x98, 0x3e, 0x44, 0x1c, 0x3b, 0xd2, 0x6e, 0xba, 0xae, 0x4a, 0xa1, 0xf9,
                0x51, 0x29, 0xe5, 0xe5, 0x46, 0x70, 0xf1,
            ]
        );
    }
}
