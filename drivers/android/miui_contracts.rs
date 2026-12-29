//! Structured registry of `/dev/*`, `/proc/*`, and `/sys/*` contracts required
//! by Android 11 / MIUI `V12.5.2.0.RCOMIXM` on Redmi Note 8 (`ginkgo` / `SM6125`).
//!
//! Node permissions, ownership, and visibility are grounded directly in
//! `devices/redminote8/docs/kernel-and-mitigations.md`.

/// Known ioctl magic bytes (`_IOC_TYPE`) for Android & Qualcomm character devices.
pub mod ioctl_magic {
    /// Android Binder IPC driver (`binderfs`) ioctl magic (`'b'`).
    pub const BINDER: u8 = b'b';
    /// Android anonymous shared memory (`ashmem`) ioctl magic (`__ASHMEMIOC`).
    pub const ASHMEM: u8 = 0x77; // __ASHMEMIOC
    /// Android ION / dma-buf memory allocator ioctl magic (`'I'`).
    pub const ION: u8 = b'I';
    /// Qualcomm Adreno KGSL 3D GPU driver ioctl magic (`KGSL_IOC_TYPE`).
    pub const KGSL: u8 = 0x09; // KGSL_IOC_TYPE
    /// Qualcomm Secure Execution Environment Communicator ioctl magic (`QSEECOM_IOC_MAGIC`).
    pub const QSEECOM: u8 = 0x97; // QSEECOM_IOC_MAGIC
    /// Qualcomm SMC Invoke object IPC driver ioctl magic (`SMCINVOKE_IOCTL_*`).
    pub const SMCINVOKE: u8 = 0x98; // Verified from stock_boot/Image (SMCINVOKE_IOCTL_*)
    /// Qualcomm Crypto Engine (`qcedev`) ioctl magic.
    pub const QCE: u8 = 0x87; // Verified from stock_boot/Image (qcedev ioctl magic)
    /// Qualcomm FastRPC ADSP/CDSP IPC ioctl magic (`FASTRPC_IOCTL_*`).
    pub const FASTRPC: u8 = b'R'; // FASTRPC_IOCTL_* magic
    /// Linux input event interface (`evdev`) ioctl magic (`'E'`).
    pub const EVDEV: u8 = b'E';
    /// ALSA PCM audio device ioctl magic (`'A'`).
    pub const ALSA_PCM: u8 = b'A';
    /// ALSA control interface ioctl magic (`'U'`).
    pub const ALSA_CTL: u8 = b'U';
    /// Direct Rendering Manager (`DRM`) ioctl magic (`'d'`).
    pub const DRM: u8 = b'd';
    /// Terminal / serial (`TTY`) ioctl magic (`'T'`).
    pub const TTY: u8 = b'T';
    /// Legacy Linux framebuffer (`fbdev`) ioctl magic (`'F'`).
    pub const FB: u8 = b'F';
}

/// Device node class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DevNodeKind {
    /// Character special device node (`S_IFCHR`).
    Char,
    /// Block special device node (`S_IFBLK`).
    Block,
    /// Symbolic link node (`S_IFLNK`).
    Symlink,
    /// Directory node (`S_IFDIR`), such as a filesystem mount point.
    Directory,
}

/// Static specification of a required `/dev/*` node.
#[derive(Clone, Copy, Debug)]
pub struct DevNodeContract {
    /// Absolute path under `/dev` (for example `"/dev/binder"`).
    pub path: &'static str,
    /// Node type (character device, block device, symlink, or directory).
    pub kind: DevNodeKind,
    /// POSIX mode bits (e.g. `0o660`).
    pub mode: u16,
    /// Expected owning user name (for example `"root"` or `"system"`).
    pub owner: &'static str,
    /// Expected owning group name (for example `"drmrpc"` or `"system"`).
    pub group: &'static str,
    /// Primary ioctl magic byte, if applicable.
    pub ioctl_magic: Option<u8>,
    /// Optional symlink target (e.g. `/dev/binderfs/binder`).
    pub symlink_target: Option<&'static str>,
    /// Stable subsystem identifier independent of the source tree layout.
    pub subsystem: &'static str,
    /// Short rationale or SELinux/hardware note for this node.
    pub notes: &'static str,
}

/// `/dev/*` nodes verified on stock Redmi Note 8 (`ginkgo`) MIUI 12.5.2.
pub const REQUIRED_DEV_NODES: &[DevNodeContract] = &[
    DevNodeContract {
        path: "/dev/binderfs",
        kind: DevNodeKind::Directory,
        mode: 0o755,
        owner: "root",
        group: "root",
        ioctl_magic: Some(ioctl_magic::BINDER),
        symlink_target: None,
        subsystem: "drivers/ipc",
        notes: "binderfs mount point (access restricted from shell SELinux domain)",
    },
    DevNodeContract {
        path: "/dev/binder",
        kind: DevNodeKind::Symlink,
        mode: 0o666,
        owner: "root",
        group: "root",
        ioctl_magic: Some(ioctl_magic::BINDER),
        symlink_target: Some("/dev/binderfs/binder"),
        subsystem: "drivers/ipc",
        notes: "Android framework IPC",
    },
    DevNodeContract {
        path: "/dev/hwbinder",
        kind: DevNodeKind::Symlink,
        mode: 0o666,
        owner: "root",
        group: "root",
        ioctl_magic: Some(ioctl_magic::BINDER),
        symlink_target: Some("/dev/binderfs/hwbinder"),
        subsystem: "drivers/ipc",
        notes: "Treble HAL IPC",
    },
    DevNodeContract {
        path: "/dev/vndbinder",
        kind: DevNodeKind::Symlink,
        mode: 0o666,
        owner: "root",
        group: "root",
        ioctl_magic: Some(ioctl_magic::BINDER),
        symlink_target: Some("/dev/binderfs/vndbinder"),
        subsystem: "drivers/ipc",
        notes: "Vendor-to-vendor IPC",
    },
    DevNodeContract {
        path: "/dev/ashmem",
        kind: DevNodeKind::Char,
        mode: 0o666,
        owner: "root",
        group: "root",
        ioctl_magic: Some(ioctl_magic::ASHMEM),
        symlink_target: None,
        subsystem: "drivers/ipc",
        notes: "Anonymous shared memory (pin/unpin)",
    },
    DevNodeContract {
        path: "/dev/ion",
        kind: DevNodeKind::Char,
        mode: 0o664,
        owner: "system",
        group: "system",
        ioctl_magic: Some(ioctl_magic::ION),
        symlink_target: None,
        subsystem: "drivers/ipc",
        notes: "ION/dma-buf allocator for graphics, camera, and secure buffers",
    },
    DevNodeContract {
        path: "/dev/kgsl-3d0",
        kind: DevNodeKind::Char,
        mode: 0o666,
        owner: "system",
        group: "system",
        ioctl_magic: Some(ioctl_magic::KGSL),
        symlink_target: None,
        subsystem: "drivers/gpu",
        notes: "Adreno 610 KGSL 3D GPU command submission",
    },
    DevNodeContract {
        path: "/dev/qseecom",
        kind: DevNodeKind::Char,
        mode: 0o660,
        owner: "system",
        group: "drmrpc",
        ioctl_magic: Some(ioctl_magic::QSEECOM),
        symlink_target: None,
        subsystem: "drivers/trustzone",
        notes: "QSEE / TrustZone shared buffer & TA communication",
    },
    DevNodeContract {
        path: "/dev/smcinvoke",
        kind: DevNodeKind::Char,
        mode: 0o660,
        owner: "system",
        group: "drmrpc",
        ioctl_magic: Some(ioctl_magic::SMCINVOKE),
        symlink_target: None,
        subsystem: "drivers/trustzone",
        notes: "Qualcomm SMC Invoke object IPC",
    },
    DevNodeContract {
        path: "/dev/qce",
        kind: DevNodeKind::Char,
        mode: 0o660,
        owner: "system",
        group: "drmrpc",
        ioctl_magic: Some(ioctl_magic::QCE),
        symlink_target: None,
        subsystem: "drivers/trustzone",
        notes: "Qualcomm Crypto Engine (FBE / Keymaster / inlinecrypt)",
    },
    DevNodeContract {
        path: "/dev/diag",
        kind: DevNodeKind::Char,
        mode: 0o660,
        owner: "system",
        group: "vendor_qti_diag",
        ioctl_magic: None,
        symlink_target: None,
        subsystem: "drivers/modem",
        notes: "Qualcomm diagnostic router",
    },
    DevNodeContract {
        path: "/dev/adsprpc-smd",
        kind: DevNodeKind::Char,
        mode: 0o664,
        owner: "system",
        group: "system",
        ioctl_magic: Some(ioctl_magic::FASTRPC),
        symlink_target: None,
        subsystem: "drivers/audio",
        notes: "FastRPC ADSP/CDSP IPC",
    },
    DevNodeContract {
        path: "/dev/adsprpc-smd-secure",
        kind: DevNodeKind::Char,
        mode: 0o644,
        owner: "system",
        group: "system",
        ioctl_magic: Some(ioctl_magic::FASTRPC),
        symlink_target: None,
        subsystem: "drivers/audio",
        notes: "Secure FastRPC ADSP/CDSP IPC",
    },
    DevNodeContract {
        path: "/dev/ttyMSM0",
        kind: DevNodeKind::Char,
        mode: 0o660,
        owner: "root",
        group: "system",
        ioctl_magic: Some(ioctl_magic::TTY),
        symlink_target: None,
        subsystem: "drivers/console",
        notes: "Primary GENI SE serial console (ro.boot.console=ttyMSM0)",
    },
    DevNodeContract {
        path: "/dev/null",
        kind: DevNodeKind::Char,
        mode: 0o666,
        owner: "root",
        group: "root",
        ioctl_magic: None,
        symlink_target: None,
        subsystem: "kernel/vfs",
        notes: "Discard sink / empty source",
    },
    DevNodeContract {
        path: "/dev/zero",
        kind: DevNodeKind::Char,
        mode: 0o666,
        owner: "root",
        group: "root",
        ioctl_magic: None,
        symlink_target: None,
        subsystem: "kernel/vfs",
        notes: "Zero byte source / anonymous mapping backing",
    },
    DevNodeContract {
        path: "/dev/urandom",
        kind: DevNodeKind::Char,
        mode: 0o666,
        owner: "root",
        group: "root",
        ioctl_magic: None,
        symlink_target: None,
        subsystem: "kernel/vfs",
        notes: "CSPRNG stream for bionic/OpenSSL/BoringSSL",
    },
    DevNodeContract {
        path: "/dev/kmsg",
        kind: DevNodeKind::Char,
        mode: 0o620,
        owner: "root",
        group: "system",
        ioctl_magic: None,
        symlink_target: None,
        subsystem: "kernel/log",
        notes: "Structured kernel log ring buffer (logd/init)",
    },
];

/// Pseudo-filesystem entry specification (`/proc/*` or `/sys/*`).
#[derive(Clone, Copy, Debug)]
pub struct PseudoFsContract {
    /// Absolute path under `/proc` or `/sys`.
    pub path: &'static str,
    /// POSIX permission bits (for example `0o444` or `0o440`).
    pub mode: u16,
    /// Whether the unprivileged `shell` SELinux domain is permitted to read this entry.
    pub shell_readable: bool,
    /// Userspace consumer and expected contents summary.
    pub purpose: &'static str,
}

/// Required `/proc/*` entries expected by Android 11 bionic, `init`, and MIUI tools.
pub const REQUIRED_PROC_ENTRIES: &[PseudoFsContract] = &[
    PseudoFsContract { path: "/proc/version", mode: 0o444, shell_readable: true, purpose: "Kernel release/version string" },
    PseudoFsContract { path: "/proc/cpuinfo", mode: 0o444, shell_readable: true, purpose: "8x Kryo 260 topology & CPU features" },
    PseudoFsContract { path: "/proc/meminfo", mode: 0o444, shell_readable: true, purpose: "RAM totals/availability (~3.7 GiB)" },
    PseudoFsContract { path: "/proc/modules", mode: 0o444, shell_readable: true, purpose: "Loaded modules list (addresses masked to 0)" },
    PseudoFsContract { path: "/proc/config.gz", mode: 0o444, shell_readable: true, purpose: "Kernel configuration snapshot" },
    PseudoFsContract { path: "/proc/mounts", mode: 0o444, shell_readable: true, purpose: "Active mount table (symlink to /proc/self/mounts)" },
    PseudoFsContract { path: "/proc/cmdline", mode: 0o440, shell_readable: false, purpose: "Boot command line (restricted from shell)" },
    PseudoFsContract { path: "/proc/self/maps", mode: 0o444, shell_readable: true, purpose: "Process virtual memory mappings (bionic/ART)" },
    PseudoFsContract { path: "/proc/self/status", mode: 0o444, shell_readable: true, purpose: "UID/GID/CapEff/Seccomp/NoNewPrivs" },
    PseudoFsContract { path: "/proc/sys/kernel/pid_max", mode: 0o644, shell_readable: true, purpose: "Maximum PID limit" },
    PseudoFsContract { path: "/proc/sys/kernel/perf_event_paranoid", mode: 0o644, shell_readable: true, purpose: "Perf restriction knob" },
];

/// Required `/sys/*` entries expected by Android `ueventd`, `init`, and vendor HALs.
pub const REQUIRED_SYS_ENTRIES: &[PseudoFsContract] = &[
    PseudoFsContract { path: "/sys/firmware/devicetree/base", mode: 0o555, shell_readable: true, purpose: "Device Tree node directory names (contents protected)" },
    PseudoFsContract { path: "/sys/fs/selinux", mode: 0o755, shell_readable: true, purpose: "SELinux policy/status mount point" },
    PseudoFsContract { path: "/sys/bus/platform/drivers", mode: 0o755, shell_readable: true, purpose: "Platform driver registry (arm-smmu, qseecom, sde_smmu, subsys-pil-tz)" },
    PseudoFsContract { path: "/sys/devices/platform/soc", mode: 0o755, shell_readable: true, purpose: "SoC platform devices (qseecom, kgsl-smmu, apps-smmu, tz-log)" },
    PseudoFsContract { path: "/sys/kernel/tracing", mode: 0o755, shell_readable: false, purpose: "Tracing hierarchy (protected from shell)" },
    PseudoFsContract { path: "/sys/class/graphics/fb0", mode: 0o755, shell_readable: true, purpose: "Framebuffer/display metadata" },
    PseudoFsContract { path: "/sys/class/power_supply", mode: 0o755, shell_readable: true, purpose: "Battery/charger status (PM6125/PMI632)" },
];

/// Look up a `/dev/*` contract by exact path.
pub fn find_dev_node(path: &str) -> Option<&'static DevNodeContract> {
    let mut i = 0;
    while i < REQUIRED_DEV_NODES.len() {
        if REQUIRED_DEV_NODES[i].path == path {
            return Some(&REQUIRED_DEV_NODES[i]);
        }
        i += 1;
    }
    None
}
