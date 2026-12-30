//! Process namespace views backed by the kernel namespace and cgroup tables.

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
