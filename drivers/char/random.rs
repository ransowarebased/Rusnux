//! Clean-room RFC 8439 ChaCha20 CSPRNG (`no_std`, zero external deps).
//!
//! Mixes optional FDT `/chosen/rng-seed` or `kaslr-seed`, hardware monotonic
//! counter (`timer::ticks()`), `MIDR_EL1`, and a non-zero fallback constant so
//! output is never all-zeros even before external seeding.

use super::{uaccess, KernelSyscallRuntime};
use rusnux_linux_compat::errno::Errno;
use rusnux_arch_aarch64::{sysregs, timer, IrqSafeSpinLock};

/// RFC 8439 "expand 32-byte k" sigma constants.
const CHACHA_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// Non-zero domain-separation fallback key used until external entropy is mixed in.
const FALLBACK_KEY: [u32; 8] = [
    0x4c69_6272, // "Libr"
    0x654b_6572, // "eKer"
    0x6e65_6c43, // "nelC"
    0x5350_524e, // "SPRN"
    0x475f_5345, // "G_SE"
    0x4544_5f56, // "ED_V"
    0x315f_9e37,
    0x79b9_7f4a,
];

#[inline(always)]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

/// Computes a single 64-byte RFC 8439 ChaCha20 block (20 rounds).
fn chacha20_block(key: &[u32; 8], counter: u32, nonce: &[u32; 3]) -> [u8; 64] {
    let mut initial = [0u32; 16];
    initial[0..4].copy_from_slice(&CHACHA_CONSTANTS);
    initial[4..12].copy_from_slice(key);
    initial[12] = counter;
    initial[13..16].copy_from_slice(nonce);

    let mut working = initial;
    for _ in 0..10 {
        // Column rounds
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]);
        let le = word.to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&le);
    }
    out
}

/// RFC 8439 ChaCha20-based CSPRNG state.
pub struct ChaCha20Rng {
    key: [u32; 8],
    nonce: [u32; 3],
    counter: u32,
    buf: [u8; 64],
    buf_pos: usize,
    seeded: bool,
}

impl ChaCha20Rng {
    /// Creates an uninitialized RNG instance with the non-zero fallback key.
    pub const fn new() -> Self {
        Self {
            key: FALLBACK_KEY,
            nonce: [0x243f_6a88, 0x85a3_08d3, 0x1319_8a2e],
            counter: 1,
            buf: [0; 64],
            buf_pos: 64,
            seeded: false,
        }
    }

    /// Creates an RNG initialized directly from a 32-byte key and 12-byte nonce
    /// (useful for RFC 8439 test vectors).
    pub fn from_key_nonce(key_bytes: [u8; 32], nonce_bytes: [u8; 12], counter: u32) -> Self {
        let mut key = [0u32; 8];
        for i in 0..8 {
            key[i] = u32::from_le_bytes([
                key_bytes[i * 4],
                key_bytes[i * 4 + 1],
                key_bytes[i * 4 + 2],
                key_bytes[i * 4 + 3],
            ]);
        }
        let nonce = [
            u32::from_le_bytes([nonce_bytes[0], nonce_bytes[1], nonce_bytes[2], nonce_bytes[3]]),
            u32::from_le_bytes([nonce_bytes[4], nonce_bytes[5], nonce_bytes[6], nonce_bytes[7]]),
            u32::from_le_bytes([nonce_bytes[8], nonce_bytes[9], nonce_bytes[10], nonce_bytes[11]]),
        ];
        Self {
            key,
            nonce,
            counter,
            buf: [0; 64],
            buf_pos: 64,
            seeded: true,
        }
    }

    /// Mixes hardware entropy (`timer::ticks()`, `MIDR_EL1`) into the state.
    fn mix_hw_entropy(&mut self) {
        let ticks = timer::ticks();
        let midr = sysregs::read_midr_el1();
        self.key[0] ^= ticks as u32;
        self.key[1] ^= (ticks >> 32) as u32;
        self.key[2] ^= midr as u32;
        self.key[3] ^= (midr >> 32) as u32;
        self.nonce[0] ^= (ticks.rotate_left(17)) as u32;
        self.nonce[1] ^= (midr.rotate_right(9)) as u32;
        self.nonce[2] = self.nonce[2].wrapping_add(1);
    }

    /// XOR/mixes arbitrary seed bytes (e.g. FDT `/chosen/rng-seed`, `kaslr-seed`,
    /// or writes to `/dev/urandom`) together with hardware timer/MIDR into the
    /// 32-byte key and 12-byte nonce.
    pub fn seed_from_slice(&mut self, seed: &[u8]) {
        self.mix_hw_entropy();

        let mut acc_key = [0u8; 32];
        let mut acc_nonce = [0u8; 12];
        for (i, &b) in seed.iter().enumerate() {
            let slot = i % 32;
            acc_key[slot] ^= b.rotate_left((i / 32) as u32 & 7);
            acc_nonce[i % 12] = acc_nonce[i % 12].wrapping_add(b).rotate_left(3);
        }

        for i in 0..8 {
            self.key[i] ^= u32::from_le_bytes([
                acc_key[i * 4],
                acc_key[i * 4 + 1],
                acc_key[i * 4 + 2],
                acc_key[i * 4 + 3],
            ]);
        }
        for i in 0..3 {
            self.nonce[i] ^= u32::from_le_bytes([
                acc_nonce[i * 4],
                acc_nonce[i * 4 + 1],
                acc_nonce[i * 4 + 2],
                acc_nonce[i * 4 + 3],
            ]);
        }

        // Diffusion step: replace key/nonce using a generated ChaCha20 block.
        let mixed = chacha20_block(&self.key, self.counter, &self.nonce);
        self.counter = self.counter.wrapping_add(1);
        for i in 0..8 {
            self.key[i] ^= u32::from_le_bytes([
                mixed[i * 4],
                mixed[i * 4 + 1],
                mixed[i * 4 + 2],
                mixed[i * 4 + 3],
            ]);
        }
        for (i, nonce_word) in self.nonce.iter_mut().enumerate() {
            let off = 32 + i * 4;
            *nonce_word ^= u32::from_le_bytes([
                mixed[off],
                mixed[off + 1],
                mixed[off + 2],
                mixed[off + 3],
            ]);
        }
        self.buf_pos = 64;
        self.seeded = true;
    }

    /// Fills `out` with pseudorandom bytes, advancing the block counter cleanly.
    pub fn fill_bytes(&mut self, out: &mut [u8]) {
        if !self.seeded {
            self.seed_from_slice(&[]);
        }
        let mut written = 0usize;
        while written < out.len() {
            if self.buf_pos >= 64 {
                self.buf = chacha20_block(&self.key, self.counter, &self.nonce);
                self.counter = self.counter.wrapping_add(1);
                if self.counter == 0 {
                    // Counter wrapped: bump nonce so keystream never repeats.
                    self.nonce[0] = self.nonce[0].wrapping_add(1);
                }
                self.buf_pos = 0;
            }
            let avail = 64 - self.buf_pos;
            let take = avail.min(out.len() - written);
            out[written..written + take].copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + take]);
            self.buf_pos += take;
            written += take;
        }
    }

    /// Returns a single random `u64`.
    pub fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    /// Returns `true` after external entropy or hardware state has been mixed in.
    pub const fn is_seeded(&self) -> bool {
        self.seeded
    }
}

impl Default for ChaCha20Rng {
    fn default() -> Self {
        Self::new()
    }
}

static GLOBAL_RNG: IrqSafeSpinLock<ChaCha20Rng> = IrqSafeSpinLock::new(ChaCha20Rng::new());

/// Mixes `extra_seed` (plus hardware timer/MIDR entropy) into the global CSPRNG.
pub fn seed_global_rng(extra_seed: &[u8]) {
    GLOBAL_RNG.lock().seed_from_slice(extra_seed);
}

/// Convenience helper extracting `/chosen/rng-seed` and `/chosen/kaslr-seed`
/// from a live FDT and mixing them into the global CSPRNG.
pub fn seed_global_rng_from_fdt(fdt: &crate::fdt::Fdt<'_>) {
    if let Some(chosen) = fdt.find_node("/chosen") {
        if let Some(prop) = chosen.property("rng-seed") {
            seed_global_rng(prop.value);
            return;
        }
        if let Some(prop) = chosen.property("kaslr-seed") {
            seed_global_rng(prop.value);
            return;
        }
    }
    seed_global_rng(&[]);
}

/// Fills `out` with bytes from the global ChaCha20 CSPRNG.
pub fn fill_random(out: &mut [u8]) {
    GLOBAL_RNG.lock().fill_bytes(out);
}


pub(super) fn sys_getrandom(
    rt: &mut KernelSyscallRuntime,
    buf: usize,
    buflen: usize,
    _flags: u32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if buf == 0 && buflen > 0 {
        return Err(Errno::EFAULT);
    }
    if buflen == 0 {
        return Ok(0);
    }
    uaccess::validate_user_range(buf, buflen, true)?;
    let mut chunk = [0u8; 256];
    let mut total = 0usize;
    while total < buflen {
        let take = (buflen - total).min(chunk.len());
        fill_random(&mut chunk[..take]);
        uaccess::copy_to_user(buf + total, &chunk[..take])?;
        total += take;
    }
    Ok(buflen)
}
