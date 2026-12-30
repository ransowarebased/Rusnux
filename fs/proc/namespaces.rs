//! Per pid namespace view of `/proc`, plus `<pid>/ns/` and `<pid>/cgroup`.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::cgroupfs::CGROUPS;
use crate::nsproxy::{self, NsKind, INIT_PID_NS};
use crate::vfs::{DirEntry, Filesystem, NodeKind, ProcFs, Stat, VfsError, VfsStatFs};

/// `/proc` as seen from pid namespace `pidns`.
pub(crate) struct ProcView {
    inner: ProcFs,
    pidns: u32,
}

enum Entry {
    // A path served by the wrapped procfs.
    Inner(String),
    NsDir(u64),
    NsLink(u64, NsKind),
    Cgroup(u64),
}

fn link_target(pid: u64, kind: NsKind) -> Result<String, VfsError> {
    let ns = nsproxy::process_ns(pid).ok_or(VfsError::NotFound)?;
    Ok(format!("{}:[{}]", kind.name(), ns.id(kind)))
}

fn cgroup_text(pid: u64) -> String {
    let cg = CGROUPS.lock();
    cg.proc_cgroup(pid, rusnux_cgroup::V2_ROOT)
}

impl ProcView {
    pub(crate) fn new(inner: ProcFs, pidns: u32) -> Self {
        Self { inner, pidns }
    }

    // Splits off the process directory and translates its pid.
    fn resolve(&self, rel: &str) -> Result<Entry, VfsError> {
        let rel = rel.trim_matches('/');
        let (first, rest) = rel.split_once('/').unwrap_or((rel, ""));
        let pid = if first == "self" {
            crate::vfs::procfs::current_caller()
        } else if let Ok(id) = first.parse::<u64>() {
            nsproxy::global_pid(self.pidns, id).ok_or(VfsError::NotFound)?
        } else {
            return Ok(Entry::Inner(rel.to_string()));
        };
        Ok(match rest {
            "cgroup" => Entry::Cgroup(pid),
            "ns" => Entry::NsDir(pid),
            _ => match rest.strip_prefix("ns/") {
                Some(name) => {
                    let kind = NsKind::ALL.into_iter().find(|k| k.name() == name);
                    Entry::NsLink(pid, kind.ok_or(VfsError::NotFound)?)
                }
                None if first == "self" || rest.is_empty() && self.pidns == INIT_PID_NS => {
                    Entry::Inner(rel.to_string())
                }
                None if rest.is_empty() => Entry::Inner(pid.to_string()),
                None => Entry::Inner(format!("{pid}/{rest}")),
            },
        })
    }

    // Rewrites the pids in `stat` and `status` for a child namespace.
    fn translate(&self, rel: &str, text: &str) -> String {
        let vpid = |s: &str| {
            s.trim()
                .parse()
                .map_or_else(|_| s.to_string(), |p| nsproxy::vpid(self.pidns, p).to_string())
        };
        if rel.ends_with("/status") || rel == "status" {
            return text
                .lines()
                .map(|line| match line.split_once(":\t") {
                    Some((key @ ("Tgid" | "Pid" | "PPid"), v)) => format!("{key}:\t{}\n", vpid(v)),
                    _ => format!("{line}\n"),
                })
                .collect();
        }
        let mut fields: Vec<String> = text.trim_end().split(' ').map(String::from).collect();
        for index in [0, 3] {
            if let Some(field) = fields.get_mut(index) {
                *field = vpid(field);
            }
        }
        fields.join(" ") + "\n"
    }
}

impl Filesystem for ProcView {
    fn fs_type(&self) -> &'static str {
        self.inner.fs_type()
    }

    fn lookup(&self, rel_path: &str) -> Result<Stat, VfsError> {
        match self.resolve(rel_path)? {
            Entry::Inner(p) => self.inner.lookup(&p),
            Entry::NsDir(pid) => {
                self.inner.lookup(&pid.to_string())?;
                Ok(Stat::new(5000 + pid * 8, NodeKind::Directory, 0o511, 0, 0))
            }
            Entry::NsLink(pid, kind) => {
                let len = link_target(pid, kind)?.len() as u64;
                let ino = 5000 + pid * 8 + 1 + kind as u64;
                Ok(Stat::new(ino, NodeKind::Symlink, 0o777, 0, len))
            }
            Entry::Cgroup(pid) => {
                self.inner.lookup(&pid.to_string())?;
                Ok(Stat::new(6000 + pid, NodeKind::Regular, 0o444, 0, 0))
            }
        }
    }

    fn readlink(&self, rel_path: &str) -> Result<String, VfsError> {
        match self.resolve(rel_path)? {
            Entry::Inner(p) => self.inner.readlink(&p),
            Entry::NsLink(pid, kind) => link_target(pid, kind),
            _ => Err(VfsError::InvalidArg),
        }
    }

    fn read(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        match self.resolve(rel_path)? {
            Entry::Cgroup(pid) => Ok(crate::vfs::read_slice_at(
                cgroup_text(pid).as_bytes(),
                offset,
                buf,
            )),
            Entry::Inner(p)
                if self.pidns != INIT_PID_NS
                    && (p.ends_with("/stat") || p.ends_with("/status")) =>
            {
                let mut full = alloc::vec![0u8; 4096];
                let n = self.inner.read(&p, 0, &mut full)?;
                let text = core::str::from_utf8(&full[..n]).map_err(|_| VfsError::IoError)?;
                let text = self.translate(&p, text);
                Ok(crate::vfs::read_slice_at(text.as_bytes(), offset, buf))
            }
            Entry::Inner(p) => self.inner.read(&p, offset, buf),
            _ => Err(VfsError::IsADirectory),
        }
    }

    fn write(&self, rel_path: &str, offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        self.inner.write(rel_path, offset, buf)
    }

    fn ioctl(&self, rel_path: &str, cmd: u32, arg: usize) -> Result<isize, VfsError> {
        self.inner.ioctl(rel_path, cmd, arg)
    }

    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let entry = |ino, kind, name: &str| DirEntry {
            ino,
            kind,
            name: name.to_string(),
        };
        match self.resolve(rel_path)? {
            Entry::NsDir(pid) => Ok(NsKind::ALL
                .into_iter()
                .map(|k| entry(5000 + pid * 8 + 1 + k as u64, NodeKind::Symlink, k.name()))
                .collect()),
            Entry::Inner(p) => {
                let mut list = self.inner.readdir(&p)?;
                if p.is_empty() {
                    list.retain_mut(|e| match e.name.parse::<u64>() {
                        Ok(pid) => {
                            let id = nsproxy::vpid(self.pidns, pid);
                            e.name = id.to_string();
                            id != 0
                        }
                        Err(_) => true,
                    });
                } else if !p.contains('/') && (p == "self" || p.parse::<u64>().is_ok()) {
                    list.push(entry(6000, NodeKind::Regular, "cgroup"));
                    list.push(entry(5000, NodeKind::Directory, "ns"));
                }
                Ok(list)
            }
            _ => Err(VfsError::NotADirectory),
        }
    }

    fn statfs(&self) -> Result<VfsStatFs, VfsError> {
        self.inner.statfs()
    }

    fn mount_opts(&self) -> &'static str {
        self.inner.mount_opts()
    }
}
