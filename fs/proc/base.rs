//! Virtual `/proc` filesystem (`ProcFs`) exposing standard Linux/Android
//! introspection entries required by bionic and MIUI services.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write;

use rusnux_arch_aarch64::smp::{self, CpuCluster};

use super::{read_slice_at, DirEntry, Filesystem, NodeKind, Stat, VfsError};
use crate::mm::pmm::PMM;

/// Virtual `/proc` filesystem providing:
/// - `/proc/version`
/// - `/proc/cpuinfo`
/// - `/proc/meminfo`
/// - `/proc/cmdline`
/// - `/proc/mounts`
/// - `/proc/self/maps`
pub struct ProcFs {
    cmdline: String,
    mounts: String,
    self_maps: String,
    version: String,
}

impl ProcFs {
    /// Creates a `/proc` instance pre-populated with default mounts and kernel version text.
    pub fn new() -> Self {
        Self {
            cmdline: String::new(),
            mounts: "proc /proc proc rw,nosuid,nodev 0 0\ndevtmpfs /dev devtmpfs rw 0 0\nsysfs /sys sysfs rw 0 0\n".to_string(),
            self_maps: String::new(),
            version: "Rusnux 0.1.0 (aarch64-unknown-none; Android/MIUI ABI compat) #1 SMP PREEMPT\n".to_string(),
        }
    }

    /// Sets the contents exposed by `/proc/cmdline` (appending a trailing newline if absent).
    pub fn set_cmdline(&mut self, cmdline: &str) {
        self.cmdline = cmdline.to_string();
        if !self.cmdline.ends_with('\n') {
            self.cmdline.push('\n');
        }
    }

    /// Sets the contents exposed by `/proc/mounts`.
    pub fn set_mounts(&mut self, mounts: &str) {
        self.mounts = mounts.to_string();
    }

    /// Sets the contents exposed by `/proc/self/maps`.
    pub fn set_self_maps(&mut self, maps: &str) {
        self.self_maps = maps.to_string();
    }

    fn render(&self, rel_path: &str) -> Result<String, VfsError> {
        match rel_path.trim_matches('/') {
            "version" => Ok(self.version.clone()),
            "cmdline" => Ok(self.cmdline.clone()),
            "mounts" => Ok(self.mounts.clone()),
            "self/maps" => Ok(self.self_maps.clone()),
            "cpuinfo" => Ok(render_cpuinfo()),
            "meminfo" => Ok(render_meminfo()),
            _ => Err(VfsError::NotFound),
        }
    }
}

impl Default for ProcFs {
    fn default() -> Self {
        Self::new()
    }
}

fn render_cpuinfo() -> String {
    let mut out = String::new();
    let online = smp::online_cpu_count().max(1);
    for idx in 0..online.min(smp::MAX_CPUS) {
        let cpu = &smp::CPUS[idx];
        let midr = cpu.midr.load(core::sync::atomic::Ordering::Acquire);
        let cluster = match cpu.cluster() {
            CpuCluster::Little => "little",
            CpuCluster::Big => "big",
            CpuCluster::Unknown => "AArch64",
        };
        let impl_id = (midr >> 24) & 0xff;
        let part = (midr >> 4) & 0xfff;
        let _ = writeln!(
            out,
            "processor\t: {idx}\nCPU implementer\t: 0x{impl_id:02x}\nCPU part\t: 0x{part:03x}\nHardware\t: Rusnux ({cluster})\n"
        );
    }
    out
}

fn render_meminfo() -> String {
    let stats = PMM.lock().stats();
    let total_kb = stats.total_ram_bytes / 1024;
    let reserved_kb = stats.reserved_bytes / 1024;
    let used_kb = (stats.allocated_frames * 4096) / 1024;
    let free_kb = total_kb.saturating_sub(reserved_kb).saturating_sub(used_kb);
    format!(
        "MemTotal:       {total_kb:8} kB\nMemFree:        {free_kb:8} kB\nMemAvailable:   {free_kb:8} kB\nReserved:       {reserved_kb:8} kB\n"
    )
}

impl Filesystem for ProcFs {
    fn fs_type(&self) -> &'static str {
        "proc"
    }

    fn lookup(&self, rel_path: &str) -> Result<Stat, VfsError> {
        match rel_path.trim_matches('/') {
            "" => Ok(Stat::new(1, NodeKind::Directory, 0o555, 0, 0)),
            "self" => Ok(Stat::new(2, NodeKind::Directory, 0o555, 0, 0)),
            "version" => Ok(Stat::new(10, NodeKind::Regular, 0o444, 0, self.version.len() as u64)),
            "cmdline" => Ok(Stat::new(11, NodeKind::Regular, 0o444, 0, self.cmdline.len() as u64)),
            "mounts" => Ok(Stat::new(12, NodeKind::Regular, 0o444, 0, self.mounts.len() as u64)),
            "cpuinfo" => Ok(Stat::new(13, NodeKind::Regular, 0o444, 0, 0)),
            "meminfo" => Ok(Stat::new(14, NodeKind::Regular, 0o444, 0, 0)),
            "self/maps" => Ok(Stat::new(15, NodeKind::Regular, 0o444, 0, self.self_maps.len() as u64)),
            _ => Err(VfsError::NotFound),
        }
    }

    fn read(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let content = self.render(rel_path)?;
        Ok(read_slice_at(content.as_bytes(), offset, buf))
    }

    fn write(&self, _rel_path: &str, _offset: u64, _buf: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::ReadOnly)
    }

    fn ioctl(&self, _rel_path: &str, _cmd: u32, _arg: usize) -> Result<isize, VfsError> {
        Err(VfsError::NotSupported)
    }

    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError> {
        match rel_path.trim_matches('/') {
            "" => Ok(vec![
                DirEntry { ino: 10, kind: NodeKind::Regular, name: "version".to_string() },
                DirEntry { ino: 13, kind: NodeKind::Regular, name: "cpuinfo".to_string() },
                DirEntry { ino: 14, kind: NodeKind::Regular, name: "meminfo".to_string() },
                DirEntry { ino: 11, kind: NodeKind::Regular, name: "cmdline".to_string() },
                DirEntry { ino: 12, kind: NodeKind::Regular, name: "mounts".to_string() },
                DirEntry { ino: 2, kind: NodeKind::Directory, name: "self".to_string() },
            ]),
            "self" => Ok(vec![DirEntry {
                ino: 15,
                kind: NodeKind::Regular,
                name: "maps".to_string(),
            }]),
            _ => Err(VfsError::NotADirectory),
        }
    }
}
