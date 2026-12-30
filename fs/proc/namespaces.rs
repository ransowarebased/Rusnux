//! Per pid namespace view of `/proc`, plus `<pid>/ns/` and `<pid>/cgroup`.
//!
//! Process namespace views backed by the kernel namespace and cgroup tables.

shared_operations! {
    use alloc::format;
    use alloc::string::{String, ToString};
    use alloc::vec::Vec;

    use crate::procfs::{self, ProcFs};
    use crate::vfs::{read_slice_at, DirEntry, Filesystem, NodeKind, Stat, VfsError, VfsStatFs};

    /// Kernel namespace and cgroup callbacks consumed by [`ProcView`].
    pub trait ProcNsOps: Send + Sync {
        /// Initial (root) PID namespace ID.
        fn init_pid_ns(&self) -> u32;
        /// Namespace names listed under `/proc/<pid>/ns/`.
        fn ns_names(&self) -> &'static [&'static str];
        /// Formats the symlink target (`"<kind>:[<id>]"`) for `pid`'s namespace `name`.
        fn ns_link_target(&self, pid: u64, name: &str) -> Result<String, VfsError>;
        /// Renders `/proc/<pid>/cgroup`.
        fn cgroup_text(&self, pid: u64) -> String;
        /// Translates a PID inside `pidns` to a global PID.
        fn global_pid(&self, pidns: u32, vpid: u64) -> Option<u64>;
        /// Translates a global PID to its PID inside `pidns`.
        fn vpid(&self, pidns: u32, pid: u64) -> u64;
    }

    /// `/proc` as seen from pid namespace `pidns`.
    pub struct ProcView<O: ProcNsOps> {
        inner: ProcFs,
        pidns: u32,
        ops: O,
    }

    enum Entry {
        // A path served by the wrapped procfs.
        Inner(String),
        NsDir(u64),
        NsLink(u64, usize),
        Cgroup(u64),
    }

    impl<O: ProcNsOps> ProcView<O> {
        /// Wraps `inner` to present PIDs and namespace links from `pidns`.
        pub fn new(inner: ProcFs, pidns: u32, ops: O) -> Self {
            Self { inner, pidns, ops }
        }

        // Splits off the process directory and translates its pid.
        fn resolve(&self, rel: &str) -> Result<Entry, VfsError> {
            let rel = rel.trim_matches('/');
            let (first, rest) = rel.split_once('/').unwrap_or((rel, ""));
            let pid = if first == "self" {
                procfs::current_caller()
            } else if let Ok(id) = first.parse::<u64>() {
                self.ops
                    .global_pid(self.pidns, id)
                    .ok_or(VfsError::NotFound)?
            } else {
                return Ok(Entry::Inner(rel.to_string()));
            };
            Ok(match rest {
                "cgroup" => Entry::Cgroup(pid),
                "ns" => Entry::NsDir(pid),
                _ => match rest.strip_prefix("ns/") {
                    Some(name) => {
                        let idx = self
                            .ops
                            .ns_names()
                            .iter()
                            .position(|&k| k == name)
                            .ok_or(VfsError::NotFound)?;
                        Entry::NsLink(pid, idx)
                    }
                    None if first == "self"
                        || rest.is_empty() && self.pidns == self.ops.init_pid_ns() =>
                    {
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
                s.trim().parse().map_or_else(
                    |_| s.to_string(),
                    |p| self.ops.vpid(self.pidns, p).to_string(),
                )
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

    impl<O: ProcNsOps> Filesystem for ProcView<O> {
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
                Entry::NsLink(pid, idx) => {
                    let name = self.ops.ns_names()[idx];
                    let len = self.ops.ns_link_target(pid, name)?.len() as u64;
                    let ino = 5000 + pid * 8 + 1 + idx as u64;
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
                Entry::NsLink(pid, idx) => self.ops.ns_link_target(pid, self.ops.ns_names()[idx]),
                _ => Err(VfsError::InvalidArg),
            }
        }

        fn read(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
            match self.resolve(rel_path)? {
                Entry::Cgroup(pid) => Ok(read_slice_at(
                    self.ops.cgroup_text(pid).as_bytes(),
                    offset,
                    buf,
                )),
                Entry::Inner(p)
                    if self.pidns != self.ops.init_pid_ns()
                        && (p.ends_with("/stat") || p.ends_with("/status")) =>
                {
                    let mut full = alloc::vec![0u8; 4096];
                    let n = self.inner.read(&p, 0, &mut full)?;
                    let text = core::str::from_utf8(&full[..n]).map_err(|_| VfsError::IoError)?;
                    let text = self.translate(&p, text);
                    Ok(read_slice_at(text.as_bytes(), offset, buf))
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
                Entry::NsDir(pid) => Ok(self
                    .ops
                    .ns_names()
                    .iter()
                    .enumerate()
                    .map(|(idx, &name)| entry(5000 + pid * 8 + 1 + idx as u64, NodeKind::Symlink, name))
                    .collect()),
                Entry::Inner(p) => {
                    let mut list = self.inner.readdir(&p)?;
                    if p.is_empty() {
                        list.retain_mut(|e| match e.name.parse::<u64>() {
                            Ok(pid) => {
                                let id = self.ops.vpid(self.pidns, pid);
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
}

task_operations! {
    use crate::cgroupfs::CGROUPS;
    use crate::nsproxy::{self, NsKind, INIT_PID_NS};
    use crate::vfs::{ProcFs, VfsError};
    use alloc::string::String;
    use rusnux_fs::procns::ProcNsOps;

    // The index also determines the inode number of each namespace link.
    const NS_NAMES: [&str; NsKind::ALL.len()] = {
        let mut names = [""; NsKind::ALL.len()];
        let mut i = 0;
        while i < names.len() {
            names[i] = NsKind::ALL[i].name();
            i += 1;
        }
        names
    };

    /// Kernel implementation of [`ProcNsOps`] backed by `nsproxy` and `cgroupfs`.
    pub(crate) struct KernelProcNsOps;

    impl ProcNsOps for KernelProcNsOps {
        fn init_pid_ns(&self) -> u32 {
            INIT_PID_NS
        }

        fn ns_names(&self) -> &'static [&'static str] {
            &NS_NAMES
        }

        fn ns_link_target(&self, pid: u64, name: &str) -> Result<String, VfsError> {
            let kind = NsKind::ALL
                .into_iter()
                .find(|k| k.name() == name)
                .ok_or(VfsError::NotFound)?;
            let ns = nsproxy::process_ns(pid).ok_or(VfsError::NotFound)?;
            Ok(alloc::format!("{}:[{}]", kind.name(), ns.id(kind)))
        }

        fn cgroup_text(&self, pid: u64) -> String {
            CGROUPS.lock().proc_cgroup(pid, rusnux_cgroup::V2_ROOT)
        }

        fn global_pid(&self, pidns: u32, vpid: u64) -> Option<u64> {
            nsproxy::global_pid(pidns, vpid)
        }

        fn vpid(&self, pidns: u32, pid: u64) -> u64 {
            nsproxy::vpid(pidns, pid)
        }
    }

    pub(crate) type ProcView = rusnux_fs::procns::ProcView<KernelProcNsOps>;

    pub(crate) fn new_proc_view(inner: ProcFs, pidns: u32) -> ProcView {
        rusnux_fs::procns::ProcView::new(inner, pidns, KernelProcNsOps)
    }
}
