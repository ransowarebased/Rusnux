//! Userspace ABI for the selected target. Hosted tests emulate ARM64.

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
mod target {
    /// The standalone x86 boot path does not provide a vDSO yet.
    pub const VDSO: &[u8] = &[];
    /// ELF machine number for x86-64.
    pub const ELF_MACHINE: u16 = 62;
    /// Default `utsname.machine` identifier for x86-64.
    pub const UTS_MACHINE: &str = "x86_64";
    /// Human-readable architecture label for banners.
    pub const ARCH_NAME: &str = "x86-64";
    /// Default `utsname.version` banner for x86-64.
    pub const UTS_VERSION: &str = "#1 SMP PREEMPT Rusnux x86-64";
    /// `clone` takes `tls` last (Linux `CONFIG_CLONE_BACKWARDS` is off).
    pub const CLONE_BACKWARDS: bool = false;
    /// The table has the calls that `asm-generic` replaced, such as `open`.
    pub const HAS_LEGACY_SYSCALLS: bool = true;
    pub use crate::x86::kernel::process_64::do_arch_prctl_64;
    /// Whether `clone` may load `tls`: a non-canonical `FS` base faults.
    pub fn user_tls_ok(tls: usize) -> bool {
        tls < crate::mmu::USER_VA_LIMIT
    }
    /// Arguments of `nr` if it creates a process.
    pub fn clone_args(nr: usize, frame: &TrapFrame) -> Option<CloneArgs> {
        let flags = match nr {
            syscall_nr::SYS_CLONE => return Some(frame.clone_args()),
            syscall_nr::SYS_FORK => SIGCHLD,
            syscall_nr::SYS_VFORK => {
                (CloneFlags::CLONE_VFORK | CloneFlags::CLONE_VM) as usize | SIGCHLD
            }
            _ => return None,
        };
        Some(CloneArgs {
            flags,
            stack: 0,
            parent_tid: 0,
            child_tid: 0,
            tls: 0,
        })
    }
    const SIGCHLD: usize = 17;
    use crate::exceptions::{CloneArgs, TrapFrame};
    pub use rusnux_uapi::asm_generic::fcntl;
    pub use rusnux_uapi::asm_x86::{stat::Stat, unistd_64 as syscall_nr};
    pub use rusnux_uapi::linux::eventpoll::EpollEventPacked as EpollEvent;
    use rusnux_uapi::types::CloneFlags;
    /// Convert the kernel-internal `stat` to the userspace layout.
    pub fn user_stat(st: rusnux_uapi::types::Stat) -> Stat {
        st.into()
    }
}

#[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
mod target {
    /// Linked userspace helper page.
    pub const VDSO: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/vdso.so"));
    /// ELF machine number for AArch64.
    pub const ELF_MACHINE: u16 = super::EM_AARCH64 as u16;
    /// Default `utsname.machine` identifier for AArch64.
    pub const UTS_MACHINE: &str = "aarch64";
    /// Human-readable architecture label for banners.
    pub const ARCH_NAME: &str = "AArch64";
    /// Default `utsname.version` banner for AArch64.
    pub const UTS_VERSION: &str = "#1 SMP PREEMPT Rusnux AArch64";
    /// `clone` takes `tls` before `child_tid` (Linux `CONFIG_CLONE_BACKWARDS`).
    pub const CLONE_BACKWARDS: bool = true;
    /// The table is `asm-generic`, without calls such as `open` or `fork`.
    pub const HAS_LEGACY_SYSCALLS: bool = false;
    /// Arguments of `nr` if it creates a process.
    pub fn clone_args(nr: usize, frame: &TrapFrame) -> Option<CloneArgs> {
        (nr == syscall_nr::SYS_CLONE).then(|| frame.clone_args())
    }
    use crate::exceptions::{CloneArgs, TrapFrame};
    pub use rusnux_uapi::asm_arm64::fcntl;
    pub use rusnux_uapi::linux::eventpoll::EpollEvent;
    pub use rusnux_uapi::{syscall_nr, types::Stat};
    /// `TPIDR_EL0` takes any value.
    pub fn user_tls_ok(_tls: usize) -> bool {
        true
    }
    /// ARM64 has no `arch_prctl`.
    pub fn do_arch_prctl_64(
        _option: usize,
        _arg: usize,
        _put_user: impl FnOnce(usize, u64) -> Result<(), rusnux_uapi::Errno>,
    ) -> Result<usize, rusnux_uapi::Errno> {
        Err(rusnux_uapi::Errno::ENOSYS)
    }
    /// The kernel-internal `stat` already has the userspace layout.
    pub fn user_stat(st: Stat) -> Stat {
        st
    }
}

pub use target::{
    clone_args, do_arch_prctl_64, fcntl, syscall_nr, user_stat, user_tls_ok, EpollEvent, Stat,
};
pub use target::{ARCH_NAME, ELF_MACHINE, UTS_MACHINE, UTS_VERSION, VDSO};
pub use target::{CLONE_BACKWARDS, HAS_LEGACY_SYSCALLS};
/// Audit flag for 64-bit processes.
pub const AUDIT_ARCH_64BIT: u32 = 0x8000_0000;
/// Audit flag for little-endian processes.
pub const AUDIT_ARCH_LE: u32 = 0x4000_0000;
/// Audit architecture of the selected userspace ABI.
pub const AUDIT_ARCH: u32 = AUDIT_ARCH_64BIT | AUDIT_ARCH_LE | ELF_MACHINE as u32;
/// ELF identifier for AArch64.
pub const EM_AARCH64: u32 = 183;
/// Audit identifier for little-endian ARM64.
pub const AUDIT_ARCH_AARCH64: u32 = AUDIT_ARCH_64BIT | AUDIT_ARCH_LE | EM_AARCH64;
