//! Constants and types from `include/uapi/linux`.

/// Android UAPI headers (`include/uapi/linux/android`).
pub mod android {
    pub mod binder;
}
#[allow(missing_docs)]
pub mod bpf;
pub mod capability;
pub mod eventpoll;
pub mod fs;
pub mod msm_kgsl;
pub mod prctl;
pub mod sched;
pub mod seccomp;
pub mod stat;
pub mod types;
