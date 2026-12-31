//! Hardware random number generation (Linux `arch/x86/include/asm/archrandom.h`).
//!
//! Uses `RDRAND` when `CPUID.01H:ECX.RDRAND` (bit 30) is set on bare-metal/UEFI
//! x86-64 targets, falling back to an `RDTSC`-seeded SplitMix64 stream if
//! `RDRAND` is absent or exhausted. Hosted builds return `false`.

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
const CPUID_01H_ECX_RDRAND: u32 = 1 << 30;
#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
const RDRAND_RETRIES: usize = 10;

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
static FALLBACK_COUNTER: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);

/// Finalizer mixing entropy words (SplitMix64).
#[cfg(any(
    test,
    all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))
))]
#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
#[inline]
fn cpuid(leaf: u32) -> (u32, u32, u32) {
    let eax: u32;
    let ecx: u32;
    let edx: u32;
    // SAFETY: `CPUID` is unprivileged on all x86-64 CPUs; `rbx` is preserved
    // because LLVM reserves it.
    unsafe {
        core::arch::asm!(
            "mov {tmp}, rbx",
            "cpuid",
            "mov rbx, {tmp}",
            tmp = out(reg) _,
            inout("eax") leaf => eax,
            lateout("ecx") ecx,
            lateout("edx") edx,
            options(nomem, nostack, preserves_flags),
        );
    }
    (eax, ecx, edx)
}

/// Returns `true` if the CPU advertises `RDRAND` on bare-metal/UEFI x86-64.
#[inline]
pub fn has_rdrand() -> bool {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    {
        let (max_leaf, _, _) = cpuid(0);
        if max_leaf < 1 {
            return false;
        }
        let (_, ecx, _) = cpuid(1);
        ecx & CPUID_01H_ECX_RDRAND != 0
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    false
}

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
#[inline]
fn rdrand_u64() -> Option<u64> {
    for _ in 0..RDRAND_RETRIES {
        let val: u64;
        let ok: u8;
        // SAFETY: Caller verified `CPUID.01H:ECX.RDRAND == 1`.
        unsafe {
            core::arch::asm!(
                "rdrand {val}",
                "setc {ok}",
                val = out(reg) val,
                ok = out(reg_byte) ok,
                options(nomem, nostack),
            );
        }
        if ok != 0 {
            return Some(val);
        }
        crate::barrier::cpu_relax();
    }
    None
}

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
#[inline]
fn fallback_u64() -> u64 {
    let ctr = FALLBACK_COUNTER.fetch_add(1, Ordering::Relaxed);
    splitmix64(crate::timer::rdtsc() ^ ctr.rotate_left(17))
}

/// Returns a 64-bit random value from `RDRAND` if available (`None` on hosted builds).
#[inline]
pub fn arch_get_random_long() -> Option<u64> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    {
        if has_rdrand() {
            rdrand_u64()
        } else {
            None
        }
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    None
}

/// Fills `dst` with architecture entropy.
///
/// On bare-metal/UEFI x86-64, uses `RDRAND` when supported (falling back to an
/// `RDTSC`-mixed stream if absent or exhausted) and returns `true`.
/// On hosted builds, performs no write and returns `false`.
pub fn arch_get_random_bytes(dst: &mut [u8]) -> bool {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    {
        let use_rdrand = has_rdrand();
        for chunk in dst.chunks_mut(8) {
            let word = if use_rdrand {
                rdrand_u64().unwrap_or_else(fallback_u64)
            } else {
                fallback_u64()
            };
            let bytes = word.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        true
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    {
        let _ = dst;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_stub_returns_false_and_leaves_buffer_untouched() {
        let mut buf = [0xaa; 16];
        assert!(!has_rdrand());
        assert_eq!(arch_get_random_long(), None);
        assert!(!arch_get_random_bytes(&mut buf));
        assert_eq!(buf, [0xaa; 16]);
    }

    #[test]
    fn splitmix64_produces_distinct_mixed_values() {
        let a = splitmix64(0);
        let b = splitmix64(1);
        let c = splitmix64(2);
        assert_ne!(a, 0);
        assert_ne!(a, b);
        assert_ne!(b, c);
    }
}
