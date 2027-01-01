//! Virtual `/proc` filesystem (`ProcFs`) exposing standard Linux
//! introspection entries required by POSIX userspace tools and libc runtimes.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write;

use rusnux_arch::smp::{self, CpuCluster};
use rusnux_arch::{timer, IrqSafeSpinLock};
use rusnux_net::loopback::{PROC_NET_ARP, PROC_NET_DEV, PROC_NET_IF_INET6, PROC_NET_ROUTE};
use rusnux_security::selinux::{TaskSecurity, SECINITSID_KERNEL};

use crate::vfs::{read_slice_at, DirEntry, Filesystem, NodeKind, Stat, VfsError, VfsStatFs};
use rusnux_mm::pmm::PMM;

const PROC_SUPER_MAGIC: i64 = 0x9fa0;

struct Process {
    pid: u64,
    parent: u64,
    cmdline: String,
    maps: String,
    exe: String,
    auxv: Vec<u8>,
    name: String,
    /// SELinux state, mirrored from the task for labels, `attr` reads and
    /// checks that target it.
    security: TaskSecurity,
}

/// Entries of `/proc/<pid>/attr`.
pub const ATTRS: [&str; 6] = [
    "current",
    "prev",
    "exec",
    "fscreate",
    "keycreate",
    "sockcreate",
];

static PROCESSES: IrqSafeSpinLock<Vec<Process>> = IrqSafeSpinLock::new(Vec::new());

// Per-CPU caller PID so concurrent CPUs resolve `/proc/self` independently.
static CALLER: [core::sync::atomic::AtomicU64; smp::MAX_CPUS] =
    [const { core::sync::atomic::AtomicU64::new(1) }; smp::MAX_CPUS];

#[inline]
fn caller_slot() -> usize {
    let cpu = smp::cpu_id();
    if cpu < smp::MAX_CPUS { cpu } else { 0 }
}

pub fn current_caller() -> u64 {
    CALLER[caller_slot()].load(core::sync::atomic::Ordering::Relaxed)
}

pub fn set_caller(pid: u64) {
    CALLER[caller_slot()].store(pid, core::sync::atomic::Ordering::Relaxed);
}

fn caller(list: &[Process]) -> Option<&Process> {
    let pid = CALLER[caller_slot()].load(core::sync::atomic::Ordering::Relaxed);
    list.iter().find(|p| p.pid == pid).or_else(|| list.last())
}

/// Mount table of the last process that opened a `mounts` file.
static MOUNTS: IrqSafeSpinLock<String> = IrqSafeSpinLock::new(String::new());
/// Mountinfo table of the last process that opened a `mountinfo` file.
static MOUNTINFO: IrqSafeSpinLock<String> = IrqSafeSpinLock::new(String::new());

pub fn update_mounts(mut mounts: String) {
    // The syscall layer serves selinuxfs, so the VFS mount table lacks it.
    mounts.push_str("selinuxfs /sys/fs/selinux selinuxfs rw,relatime 0 0\n");
    *MOUNTS.lock() = mounts;
}

pub fn update_mountinfo(info: String) {
    *MOUNTINFO.lock() = info;
}

pub fn set_task_security(pid: u64, security: TaskSecurity) {
    if let Some(p) = PROCESSES.lock().iter_mut().find(|p| p.pid == pid) {
        p.security = security;
    }
}

/// SELinux state of a task named by a `/proc` directory (`<pid>` or `self`).
pub fn task_security(dir: &str) -> Option<TaskSecurity> {
    let list = PROCESSES.lock();
    let dir = if dir == "thread-self" { "self" } else { dir };
    process_for(&list, dir).map(|p| p.security)
}

/// Domain of a task named by a `/proc` directory.
pub fn task_sid(dir: &str) -> Option<u32> {
    task_security(dir).map(|security| security.sid)
}

pub fn update_maps(pid: u64, maps: String) {
    if let Some(p) = PROCESSES.lock().iter_mut().find(|p| p.pid == pid) {
        p.maps = maps;
    }
}

/// Publish a boot process or replace its command line after exec.
pub fn publish_process(
    pid: u64,
    parent: u64,
    argv: &[&str],
    exe: &str,
    image: &crate::elf_load::LoadedDynamicUserImage,
) {
    let mut list = PROCESSES.lock();
    // A new image keeps the task's domain until `set_task_sid` says otherwise.
    let security = list
        .iter()
        .find(|p| p.pid == pid)
        .map_or(TaskSecurity::new(SECINITSID_KERNEL), |p| p.security);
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
        maps: image.mappings.format_proc_maps(),
        exe: exe.to_string(),
        auxv: image
            .stack
            .auxv
            .iter()
            .flat_map(|entry| {
                entry
                    .key
                    .to_le_bytes()
                    .into_iter()
                    .chain(entry.value.to_le_bytes())
            })
            .collect(),
        name,
        security,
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
            maps: p.maps.clone(),
            exe: p.exe.clone(),
            auxv: p.auxv.clone(),
            name: p.name.clone(),
            security: p.security,
        };
        list.push(child);
    }
}

/// Drop a process from the active CPU's procfs view.
pub fn remove_process(pid: u64) {
    PROCESSES.lock().retain(|p| p.pid != pid);
}

fn process_for<'a>(list: &'a [Process], dir: &str) -> Option<&'a Process> {
    if dir == "self" {
        caller(list)
    } else {
        let id = dir.parse::<u64>().ok()?;
        list.iter().find(|p| p.pid == id)
    }
}

fn task_file(path: &str) -> Option<(Stat, String)> {
    let (dir, key) = path.split_once('/').unwrap_or((path, ""));
    let list = PROCESSES.lock();
    let current = caller(&list)?;
    let p = process_for(&list, dir)?;
    let pid = p.pid;
    let parent = p.parent;
    let name = &p.name;
    let state = if pid == current.pid { 'R' } else { 'S' };
    let ino = 1000 + pid * 16;
    // Contents come from the syscall runtime, which owns the policy.
    if let Some(attr) = key.strip_prefix("attr/") {
        let index = ATTRS.iter().position(|&a| a == attr)? as u64;
        return Some((
            Stat::new(0x10_0000 + pid * 16 + index, NodeKind::Regular, 0o666, 0, 0),
            String::new(),
        ));
    }
    if key == "attr" {
        return Some((
            Stat::new(0x20_0000 + pid, NodeKind::Directory, 0o555, 0, 0),
            String::new(),
        ));
    }
    if let Some(fd_str) = key.strip_prefix("fd/") {
        if let Ok(fd_num @ 0..=2) = fd_str.parse::<u64>() {
            return Some((
                Stat::new(ino + 10 + fd_num, NodeKind::Symlink, 0o777, 0, 12),
                "/dev/console".to_string(),
            ));
        }
        return None;
    }
    let (off, data) = match key {
        "" => return Some((Stat::new(ino, NodeKind::Directory, 0o555, 0, 0), String::new())),
        "fd" => {
            return Some((
                Stat::new(ino + 8, NodeKind::Directory, 0o555, 0, 0),
                String::new(),
            ));
        }
        "stat" => {
            // Linux fields 4..52. Report zero for counters that are not collected yet.
            let mut fields = [0u64; 49];
            fields[0] = parent; // ppid
            fields[1] = 1; // pgrp
            fields[2] = 1; // session
            fields[14] = 20; // priority
            fields[16] = 1; // num_threads
            let mut line = format!("{pid} ({name}) {state}");
            for value in fields {
                let _ = write!(line, " {value}");
            }
            line.push('\n');
            (1, line)
        }
        "status" => (
            2,
            format!(
                "Name:\t{name}\nState:\t{state}\nTgid:\t{pid}\nPid:\t{pid}\nPPid:\t{parent}\nThreads:\t1\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nVmPeak:\t       0 kB\nVmSize:\t       0 kB\nVmRSS:\t       0 kB\n"
            ),
        ),
        "cmdline" => (3, p.cmdline.clone()),
        "comm" => (4, format!("{name}\n")),
        "exe" => return Some((
            Stat::new(ino + 9, NodeKind::Symlink, 0o777, 0, p.exe.len() as u64), p.exe.clone(),
        )),
        "auxv" => return Some((
            Stat::new(ino + 13, NodeKind::Regular, 0o400, 0, 0), String::new(),
        )),
        "mounts" => {
            drop(list);
            let data = MOUNTS.lock().clone();
            return Some((
                Stat::new(ino + 14, NodeKind::Regular, 0o444, 0, data.len() as u64),
                data,
            ));
        }
        "mountinfo" => {
            drop(list);
            let data = MOUNTINFO.lock().clone();
            return Some((
                Stat::new(ino + 15, NodeKind::Regular, 0o444, 0, data.len() as u64),
                data,
            ));
        }
        "cwd" => {
            return Some((
                Stat::new(ino + 5, NodeKind::Symlink, 0o777, 0, 1),
                "/".to_string(),
            ));
        }
        _ => return None,
    };
    Some((
        Stat::new(ino + off, NodeKind::Regular, 0o444, 0, data.len() as u64),
        data,
    ))
}

fn proc_sys_value(key: &str) -> Option<(u64, &'static str)> {
    match key {
        "kernel/ostype" => Some((200, "Linux\n")),
        "kernel/osrelease" => Some((201, "5.15.0-rusnux\n")),
        "kernel/version" => Some((202, "#1 SMP Rusnux\n")),
        "kernel/hostname" => Some((203, "rusnux\n")),
        "kernel/domainname" => Some((204, "(none)\n")),
        "kernel/pid_max" => Some((205, "32768\n")),
        "kernel/threads-max" => Some((206, "1024\n")),
        _ => None,
    }
}

/// Virtual `/proc` filesystem providing:
/// - `/proc/version`, `/proc/cmdline`, `/proc/mounts`, `/proc/filesystems`
/// - `/proc/cpuinfo`, `/proc/meminfo`, `/proc/uptime`, `/proc/loadavg`, `/proc/stat`
/// - `/proc/sys/kernel/*`
/// - `/proc/self/*` and `/proc/<pid>/*`
pub struct ProcFs {
    cmdline: String,
    self_maps: String,
    version: String,
}

impl ProcFs {
    /// Creates a `/proc` instance pre-populated with default mounts and kernel version text.
    pub fn new() -> Self {
        Self {
            cmdline: String::new(),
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

    /// Sets the contents exposed by `/proc/version` (appending a trailing newline if absent).
    pub fn set_version(&mut self, version: &str) {
        self.version = version.to_string();
        if !self.version.ends_with('\n') {
            self.version.push('\n');
        }
    }

    /// Sets the contents exposed by `/proc/self/maps`.
    pub fn set_self_maps(&mut self, maps: &str) {
        self.self_maps = maps.to_string();
    }

    fn render(&self, rel_path: &str) -> Result<String, VfsError> {
        let clean = rel_path.trim_matches('/');
        if let Some((_, content)) = task_file(clean) {
            return Ok(content);
        }
        if let Some(key) = clean.strip_prefix("sys/") {
            if let Some((_, val)) = proc_sys_value(key) {
                return Ok(val.to_string());
            }
        }
        if let Some((dir, key @ ("maps" | "smaps"))) = clean.split_once('/') {
            if dir == "self" || dir.parse::<u64>().is_ok() {
                return Ok(if key == "smaps" {
                    render_smaps(&self.self_maps, dir)
                } else {
                    render_maps(&self.self_maps, dir)
                });
            }
        }
        match clean {
            "version" => Ok(self.version.clone()),
            "cmdline" => Ok(self.cmdline.clone()),
            "mounts" => Ok(MOUNTS.lock().clone()),
            "mountinfo" => Ok(MOUNTINFO.lock().clone()),
            "filesystems" => Ok(render_filesystems()),
            "diskstats" => Ok(String::new()),
            "partitions" => Ok("major minor  #blocks  name\n\n".to_string()),
            "net/dev" => Ok(PROC_NET_DEV.to_string()),
            "net/route" => Ok(PROC_NET_ROUTE.to_string()),
            "net/arp" => Ok(PROC_NET_ARP.to_string()),
            "net/if_inet6" => Ok(PROC_NET_IF_INET6.to_string()),
            "self/maps" => Ok(render_maps(&self.self_maps, "self")),
            "cpuinfo" => Ok(render_cpuinfo()),
            "meminfo" => Ok(render_meminfo()),
            "uptime" => Ok(render_uptime()),
            "loadavg" => Ok(render_loadavg()),
            "stat" => Ok(render_stat()),
            _ => Err(VfsError::NotFound),
        }
    }
}

impl Default for ProcFs {
    fn default() -> Self {
        Self::new()
    }
}

fn render_filesystems() -> String {
    "nodev\trootfs\nnodev\ttmpfs\nnodev\tdevtmpfs\nnodev\tproc\nnodev\tsysfs\nnodev\tselinuxfs\nnodev\toverlay\n\tiso9660\n\tsquashfs\n\text4\n\tf2fs\n"
        .to_string()
}

fn render_maps(override_maps: &str, dir: &str) -> String {
    if !override_maps.is_empty() {
        return override_maps.to_string();
    }
    let list = PROCESSES.lock();
    process_for(&list, dir)
        .map(|p| p.maps.clone())
        .unwrap_or_default()
}

fn render_smaps(override_maps: &str, dir: &str) -> String {
    let header = render_maps(override_maps, dir);
    let mut out = String::new();
    for line in header.lines() {
        let _ = write!(
            out,
            "{line}\n\
             Size:               1024 kB\n\
             KernelPageSize:        4 kB\n\
             MMUPageSize:           4 kB\n\
             Rss:                1024 kB\n\
             Pss:                1024 kB\n\
             Shared_Clean:          0 kB\n\
             Shared_Dirty:          0 kB\n\
             Private_Clean:      1024 kB\n\
             Private_Dirty:         0 kB\n\
             Referenced:         1024 kB\n\
             Anonymous:             0 kB\n\
             Swap:                  0 kB\n"
        );
    }
    out
}

fn render_uptime() -> String {
    let us = timer::uptime_us();
    let secs = us / 1_000_000;
    let centis = (us % 1_000_000) / 10_000;
    format!("{secs}.{centis:02} {secs}.{centis:02}\n")
}

fn render_loadavg() -> String {
    let list = PROCESSES.lock();
    let count = list.len().max(1);
    let last_pid = list.last().map(|p| p.pid).unwrap_or(1);
    format!("0.00 0.00 0.00 1/{count} {last_pid}\n")
}

fn online_cpu_bits() -> u64 {
    let mask = smp::online_cpu_mask();
    if mask == 0 {
        1
    } else {
        mask
    }
}

fn render_stat() -> String {
    use core::sync::atomic::Ordering;

    let mask = online_cpu_bits();
    let idle_ticks = (timer::uptime_us() / 10_000).max(1);
    let mut total_ticks = 0u64;
    let mut total_irqs = 0u64;
    let mut per_cpu = String::new();
    for idx in 0..smp::MAX_CPUS {
        if (mask & (1u64 << idx)) == 0 {
            continue;
        }
        let cpu_ticks = smp::CPUS[idx].tick_count.load(Ordering::Relaxed);
        let cpu_irqs = smp::CPUS[idx].irq_count.load(Ordering::Relaxed);
        total_ticks = total_ticks.saturating_add(cpu_ticks);
        total_irqs = total_irqs.saturating_add(cpu_irqs);
        let _ = writeln!(
            per_cpu,
            "cpu{idx} {cpu_ticks} 0 0 {idle_ticks} 0 {cpu_irqs} 0 0 0 0"
        );
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "cpu  {total_ticks} 0 0 {idle_ticks} 0 {total_irqs} 0 0 0 0"
    );
    out.push_str(&per_cpu);
    let count = PROCESSES.lock().len().max(1);
    let _ = writeln!(out, "intr {total_irqs}");
    let _ = writeln!(out, "ctxt 0");
    let _ = writeln!(out, "btime 0");
    let _ = writeln!(out, "processes {count}");
    let _ = writeln!(out, "procs_running 1");
    let _ = writeln!(out, "procs_blocked 0");
    out
}

fn render_cpuinfo() -> String {
    let mut out = String::new();
    let mask = online_cpu_bits();
    for idx in 0..smp::MAX_CPUS {
        if (mask & (1u64 << idx)) == 0 {
            continue;
        }
        let cpu = &smp::CPUS[idx];
        let midr = cpu.midr.load(core::sync::atomic::Ordering::Acquire);
        let cluster = match cpu.cluster() {
            CpuCluster::Little => "little",
            CpuCluster::Big => "big",
            CpuCluster::Unknown => "generic",
        };
        let impl_id = (midr >> 24) & 0xff;
        let part = (midr >> 4) & 0xfff;
        let _ = writeln!(
            out,
            "processor\t: {idx}\nBogoMIPS\t: 38.40\nFeatures\t: fp asimd\nCPU implementer\t: 0x{impl_id:02x}\nCPU architecture: 8\nCPU part\t: 0x{part:03x}\nHardware\t: Rusnux ({cluster})\n"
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
        "MemTotal:       {total_kb:8} kB\n\
         MemFree:        {free_kb:8} kB\n\
         MemAvailable:   {free_kb:8} kB\n\
         Buffers:               0 kB\n\
         Cached:                0 kB\n\
         SwapCached:            0 kB\n\
         SwapTotal:             0 kB\n\
         SwapFree:              0 kB\n\
         Dirty:                 0 kB\n\
         Writeback:             0 kB\n\
         Shmem:                 0 kB\n\
         SReclaimable:          0 kB\n\
         SUnreclaim:            0 kB\n\
         Reserved:       {reserved_kb:8} kB\n"
    )
}

impl Filesystem for ProcFs {
    fn fs_type(&self) -> &'static str {
        "proc"
    }

    fn lookup(&self, rel_path: &str) -> Result<Stat, VfsError> {
        let clean = rel_path.trim_matches('/');
        if let Some((st, _)) = task_file(clean) {
            return Ok(st);
        }
        if let Some(key) = clean.strip_prefix("sys/") {
            if let Some((ino, val)) = proc_sys_value(key) {
                return Ok(Stat::new(
                    ino,
                    NodeKind::Regular,
                    0o444,
                    0,
                    val.len() as u64,
                ));
            }
            if key == "kernel" {
                return Ok(Stat::new(199, NodeKind::Directory, 0o555, 0, 0));
            }
        }
        if let Some((dir, key @ ("maps" | "smaps"))) = clean.split_once('/') {
            let off = if key == "smaps" { 7 } else { 6 };
            if dir == "self" {
                let ino = if key == "smaps" { 26 } else { 15 };
                return Ok(Stat::new(
                    ino,
                    NodeKind::Regular,
                    0o444,
                    0,
                    if key == "smaps" {
                        0
                    } else {
                        self.self_maps.len() as u64
                    },
                ));
            }
            if let Ok(pid) = dir.parse::<u64>() {
                if task_file(dir).is_some() {
                    return Ok(Stat::new(
                        1000 + pid * 16 + off,
                        NodeKind::Regular,
                        0o444,
                        0,
                        0,
                    ));
                }
            }
        }
        match clean {
            "" => Ok(Stat::new(1, NodeKind::Directory, 0o555, 0, 0)),
            "self" => Ok(Stat::new(2, NodeKind::Directory, 0o555, 0, 0)),
            "sys" => Ok(Stat::new(3, NodeKind::Directory, 0o555, 0, 0)),
            "net" => Ok(Stat::new(4, NodeKind::Directory, 0o555, 0, 0)),
            "net/dev" => Ok(Stat::new(20, NodeKind::Regular, 0o444, 0, 0)),
            "net/route" => Ok(Stat::new(21, NodeKind::Regular, 0o444, 0, 0)),
            "net/arp" => Ok(Stat::new(22, NodeKind::Regular, 0o444, 0, 0)),
            "net/if_inet6" => Ok(Stat::new(23, NodeKind::Regular, 0o444, 0, 0)),
            "diskstats" => Ok(Stat::new(24, NodeKind::Regular, 0o444, 0, 0)),
            "partitions" => Ok(Stat::new(25, NodeKind::Regular, 0o444, 0, 0)),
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
                MOUNTS.lock().len() as u64,
            )),
            "mountinfo" => Ok(Stat::new(
                27,
                NodeKind::Regular,
                0o444,
                0,
                MOUNTINFO.lock().len() as u64,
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
            "uptime" => Ok(Stat::new(16, NodeKind::Regular, 0o444, 0, 0)),
            "loadavg" => Ok(Stat::new(17, NodeKind::Regular, 0o444, 0, 0)),
            "stat" => Ok(Stat::new(18, NodeKind::Regular, 0o444, 0, 0)),
            "filesystems" => Ok(Stat::new(19, NodeKind::Regular, 0o444, 0, 0)),
            _ => Err(VfsError::NotFound),
        }
    }

    fn readlink(&self, rel_path: &str) -> Result<String, VfsError> {
        let clean = rel_path.trim_matches('/');
        if let Some((st, target)) = task_file(clean) {
            if st.kind == NodeKind::Symlink {
                return Ok(target);
            }
        }
        Err(VfsError::InvalidArg)
    }

    fn read(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        if let Some(dir) = rel_path.trim_matches('/').strip_suffix("/auxv") {
            let list = PROCESSES.lock();
            let p = process_for(&list, dir).ok_or(VfsError::NotFound)?;
            return Ok(read_slice_at(&p.auxv, offset, buf));
        }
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
                        ino: 16,
                        kind: NodeKind::Regular,
                        name: "uptime".to_string(),
                    },
                    DirEntry {
                        ino: 17,
                        kind: NodeKind::Regular,
                        name: "loadavg".to_string(),
                    },
                    DirEntry {
                        ino: 18,
                        kind: NodeKind::Regular,
                        name: "stat".to_string(),
                    },
                    DirEntry {
                        ino: 19,
                        kind: NodeKind::Regular,
                        name: "filesystems".to_string(),
                    },
                    DirEntry {
                        ino: 24,
                        kind: NodeKind::Regular,
                        name: "diskstats".to_string(),
                    },
                    DirEntry {
                        ino: 25,
                        kind: NodeKind::Regular,
                        name: "partitions".to_string(),
                    },
                    DirEntry {
                        ino: 2,
                        kind: NodeKind::Directory,
                        name: "self".to_string(),
                    },
                    DirEntry {
                        ino: 3,
                        kind: NodeKind::Directory,
                        name: "sys".to_string(),
                    },
                    DirEntry {
                        ino: 4,
                        kind: NodeKind::Directory,
                        name: "net".to_string(),
                    },
                ];
                entries.extend(PROCESSES.lock().iter().map(|p| DirEntry {
                    ino: 1000 + p.pid * 16,
                    kind: NodeKind::Directory,
                    name: p.pid.to_string(),
                }));
                Ok(entries)
            }
            "net" => Ok(vec![
                DirEntry {
                    ino: 20,
                    kind: NodeKind::Regular,
                    name: "dev".to_string(),
                },
                DirEntry {
                    ino: 21,
                    kind: NodeKind::Regular,
                    name: "route".to_string(),
                },
                DirEntry {
                    ino: 22,
                    kind: NodeKind::Regular,
                    name: "arp".to_string(),
                },
                DirEntry {
                    ino: 23,
                    kind: NodeKind::Regular,
                    name: "if_inet6".to_string(),
                },
            ]),
            "sys" => Ok(vec![DirEntry {
                ino: 199,
                kind: NodeKind::Directory,
                name: "kernel".to_string(),
            }]),
            "sys/kernel" => Ok(vec![
                ("ostype", 200),
                ("osrelease", 201),
                ("version", 202),
                ("hostname", 203),
                ("domainname", 204),
                ("pid_max", 205),
                ("threads-max", 206),
            ]
            .into_iter()
            .map(|(name, ino)| DirEntry {
                ino,
                kind: NodeKind::Regular,
                name: name.to_string(),
            })
            .collect()),
            dir if dir.ends_with("/fd")
                && task_file(dir).is_some_and(|(st, _)| st.kind == NodeKind::Directory) =>
            {
                let base = task_file(dir).map(|(st, _)| st.ino).unwrap_or(1000);
                Ok((0..3)
                    .map(|fd| DirEntry {
                        ino: base + 2 + fd,
                        kind: NodeKind::Symlink,
                        name: fd.to_string(),
                    })
                    .collect())
            }
            dir if dir.ends_with("/attr")
                && task_file(dir).is_some_and(|(st, _)| st.kind == NodeKind::Directory) =>
            {
                Ok(ATTRS
                    .iter()
                    .filter_map(|name| {
                        let (st, _) = task_file(&format!("{dir}/{name}"))?;
                        Some(DirEntry {
                            ino: st.ino,
                            kind: st.kind,
                            name: name.to_string(),
                        })
                    })
                    .collect())
            }
            dir if task_file(dir).is_some_and(|(st, _)| st.kind == NodeKind::Directory) => {
                let mut entries = Vec::new();
                for key in [
                    "stat",
                    "cmdline",
                    "status",
                    "comm",
                    "maps",
                    "smaps",
                    "exe",
                    "auxv",
                    "cwd",
                    "fd",
                    "attr",
                    "mounts",
                    "mountinfo",
                ] {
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

    fn statfs(&self) -> Result<VfsStatFs, VfsError> {
        Ok(VfsStatFs {
            fs_type: PROC_SUPER_MAGIC,
            block_size: 4096,
            blocks: 0,
            bfree: 0,
            bavail: 0,
            files: 0,
            ffree: 0,
            namelen: 255,
            flags: 0,
        })
    }

    fn mount_opts(&self) -> &'static str {
        "rw,nosuid,nodev,noexec,relatime"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::Ordering;

    #[test]
    fn proc_cpuinfo_and_stat_reflect_real_online_cpus_and_counters() {
        let prev_mask = smp::ONLINE_CPU_MASK.swap(0b101, Ordering::AcqRel);
        let prev_t0 = smp::CPUS[0].tick_count.swap(12, Ordering::AcqRel);
        let prev_i0 = smp::CPUS[0].irq_count.swap(30, Ordering::AcqRel);
        let prev_t2 = smp::CPUS[2].tick_count.swap(7, Ordering::AcqRel);
        let prev_i2 = smp::CPUS[2].irq_count.swap(15, Ordering::AcqRel);

        let cpuinfo = render_cpuinfo();
        assert!(cpuinfo.contains("processor\t: 0\n"));
        assert!(!cpuinfo.contains("processor\t: 1\n"));
        assert!(cpuinfo.contains("processor\t: 2\n"));

        let stat = render_stat();
        assert!(stat.contains("cpu  19 0 0 "));
        assert!(stat.contains("cpu0 12 0 0 "));
        assert!(!stat.contains("cpu1 "));
        assert!(stat.contains("cpu2 7 0 0 "));
        assert!(stat.contains("intr 45\n"));

        smp::CPUS[0].tick_count.store(prev_t0, Ordering::Release);
        smp::CPUS[0].irq_count.store(prev_i0, Ordering::Release);
        smp::CPUS[2].tick_count.store(prev_t2, Ordering::Release);
        smp::CPUS[2].irq_count.store(prev_i2, Ordering::Release);
        smp::ONLINE_CPU_MASK.store(prev_mask, Ordering::Release);
    }
}
