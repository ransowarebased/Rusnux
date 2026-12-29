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
use rusnux_arch_aarch64::IrqSafeSpinLock;

struct Process {
    pid: u64,
    parent: u64,
    cmdline: String,
    name: String,
}

static PROCESSES: IrqSafeSpinLock<Vec<Process>> = IrqSafeSpinLock::new(Vec::new());

/// Publish a boot process or replace its command line after exec.
pub fn publish_process(pid: u64, parent: u64, argv: &[&str]) {
    let mut list = PROCESSES.lock();
    list.retain(|p| p.pid != pid);
    let name = argv
        .first()
        .unwrap_or(&"")
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string();
    let mut cmdline = argv.join("\0");
    cmdline.push('\0');
    list.push(Process {
        pid,
        parent,
        cmdline,
        name,
    });
}

/// Publish a fork before the child selects an executable.
pub fn fork_process(pid: u64, parent: u64) {
    let mut list = PROCESSES.lock();
    if let Some(p) = list.iter().find(|p| p.pid == parent) {
        let child = Process {
            pid,
            parent,
            cmdline: p.cmdline.clone(),
            name: p.name.clone(),
        };
        list.push(child);
    }
}

/// Drop a process from the active CPU's procfs view.
pub fn remove_process(pid: u64) {
    PROCESSES.lock().retain(|p| p.pid != pid);
}

fn task_file(path: &str) -> Option<(Stat, String)> {
    let (dir, key) = path.split_once('/').unwrap_or((path, ""));
    let list = PROCESSES.lock();
    let current = list.last()?;
    let p = if dir == "self" {
        current
    } else {
        let id = dir.parse::<u64>().ok()?;
        list.iter().find(|p| p.pid == id)?
    };
    let pid = p.pid;
    let parent = p.parent;
    let name = &p.name;
    let state = if pid == current.pid { 'R' } else { 'S' };
    let ino = 1000 + pid * 8;
    let (off,data)=match key {
        ""=>return Some((Stat::new(ino,NodeKind::Directory,0o555,0,0),String::new())),
        "stat"=>{
            // Linux fields 4..52. Report zero for counters that are not collected yet.
            let mut fields=[0u64;49];
            fields[0]=parent;
            fields[1]=1;
            fields[2]=1;
            fields[14]=20;
            fields[16]=1;
            let mut line=format!("{pid} ({name}) {state}");
            for value in fields {let _=write!(line," {value}");}
            line.push('\n');
            (1,line)
        }
        "status"=>(2,format!("Name:\t{name}\nState:\t{state}\nPid:\t{pid}\nPPid:\t{parent}\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n")),
        "cmdline"=>(3,p.cmdline.clone()),
        "comm"=>(4,format!("{name}\n")),
        _=>return None,
    };
    Some((
        Stat::new(ino + off, NodeKind::Regular, 0o444, 0, data.len() as u64),
        data,
    ))
}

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
            version: "Rusnux 0.1.0 (aarch64-unknown-none)\n".to_string(),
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
        if let Some((_, content)) = task_file(rel_path.trim_matches('/')) {
            return Ok(content);
        }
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
        if let Some((st, _)) = task_file(rel_path.trim_matches('/')) {
            return Ok(st);
        }
        match rel_path.trim_matches('/') {
            "" => Ok(Stat::new(1, NodeKind::Directory, 0o555, 0, 0)),
            "self" => Ok(Stat::new(2, NodeKind::Directory, 0o555, 0, 0)),
            "version" => Ok(Stat::new(
                10,
                NodeKind::Regular,
                0o444,
                0,
                self.version.len() as u64,
            )),
            "cmdline" => Ok(Stat::new(
                11,
                NodeKind::Regular,
                0o444,
                0,
                self.cmdline.len() as u64,
            )),
            "mounts" => Ok(Stat::new(
                12,
                NodeKind::Regular,
                0o444,
                0,
                self.mounts.len() as u64,
            )),
            "cpuinfo" => Ok(Stat::new(13, NodeKind::Regular, 0o444, 0, 0)),
            "meminfo" => Ok(Stat::new(14, NodeKind::Regular, 0o444, 0, 0)),
            "self/maps" => Ok(Stat::new(
                15,
                NodeKind::Regular,
                0o444,
                0,
                self.self_maps.len() as u64,
            )),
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
            "" => {
                let mut entries = vec![
                    DirEntry {
                        ino: 10,
                        kind: NodeKind::Regular,
                        name: "version".to_string(),
                    },
                    DirEntry {
                        ino: 13,
                        kind: NodeKind::Regular,
                        name: "cpuinfo".to_string(),
                    },
                    DirEntry {
                        ino: 14,
                        kind: NodeKind::Regular,
                        name: "meminfo".to_string(),
                    },
                    DirEntry {
                        ino: 11,
                        kind: NodeKind::Regular,
                        name: "cmdline".to_string(),
                    },
                    DirEntry {
                        ino: 12,
                        kind: NodeKind::Regular,
                        name: "mounts".to_string(),
                    },
                    DirEntry {
                        ino: 2,
                        kind: NodeKind::Directory,
                        name: "self".to_string(),
                    },
                ];
                entries.extend(PROCESSES.lock().iter().map(|p| DirEntry {
                    ino: 1000 + p.pid * 8,
                    kind: NodeKind::Directory,
                    name: p.pid.to_string(),
                }));
                Ok(entries)
            }
            dir if task_file(dir).is_some_and(|(st, _)| st.kind == NodeKind::Directory) => {
                let mut entries = Vec::new();
                for key in ["stat", "cmdline", "status", "comm", "maps"] {
                    if let Ok(st) = self.lookup(&format!("{dir}/{key}")) {
                        entries.push(DirEntry {
                            ino: st.ino,
                            kind: st.kind,
                            name: key.to_string(),
                        });
                    }
                }
                Ok(entries)
            }
            "self" => Ok(vec![DirEntry {
                ino: 15,
                kind: NodeKind::Regular,
                name: "maps".to_string(),
            }]),
            _ => Err(VfsError::NotADirectory),
        }
    }
}
