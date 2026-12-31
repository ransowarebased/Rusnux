//! Namespaces (Linux `kernel/nsproxy.c`, `kernel/pid_namespace.c`).
//!
//! The running process keeps its mount table in `rt.vfs` and its host names in
//! `rt.posix`; [`NsTables`] parks the copies of every other namespace and a
//! context switch exchanges them. Network namespaces only need an id, which the
//! socket tables stamp on each socket. User namespaces are not implemented.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::global::Global;
use rusnux_arch::IrqSafeSpinLock;
use rusnux_cgroup::V2_ROOT;
use rusnux_linux_compat::errno::Errno;

use crate::fs::FileOperations;
use crate::runtime::KernelSyscallRuntime;
use crate::runtime::{File, FileRef};
use crate::vfs::ProcFs;
use crate::vfs::Vfs;
use crate::vfs::VfsError;
use rusnux_cgroup::CGROUPS;
use rusnux_fs::internal::Current;
use rusnux_fs::procns::{ProcNsOps, ProcView};
use rusnux_linux::fdtable::FdTable;
use rusnux_linux::file::alloc_file;
use rusnux_linux_compat::types::Stat;

pub(crate) const CLONE_FS: usize = 0x0000_0200;
pub(crate) const CLONE_FILES: usize = 0x0000_0400;
pub(crate) const CLONE_SYSVSEM: usize = 0x0004_0000;
pub(crate) const CLONE_NEWNS: usize = 0x0002_0000;
pub(crate) const CLONE_NEWCGROUP: usize = 0x0200_0000;
pub(crate) const CLONE_NEWUTS: usize = 0x0400_0000;
pub(crate) const CLONE_NEWIPC: usize = 0x0800_0000;
pub(crate) const CLONE_NEWPID: usize = 0x2000_0000;
pub(crate) const CLONE_NEWNET: usize = 0x4000_0000;
/// Namespace flags this kernel implements.
pub(crate) const CLONE_NS_MASK: usize =
    CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWPID | CLONE_NEWNET;

/// Initial namespace ids match the inode numbers Linux reports.
pub(crate) const INIT_PID_NS: u32 = 4_026_531_836;
pub(crate) const INIT_NET_NS: u32 = 4_026_531_992;
const FIRST_DYNAMIC_ID: u32 = 4_026_532_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NsKind {
    Mnt,
    Uts,
    Ipc,
    Net,
    Pid,
    Cgroup,
}

impl NsKind {
    pub(crate) const ALL: [Self; 6] = [
        Self::Mnt,
        Self::Uts,
        Self::Ipc,
        Self::Net,
        Self::Pid,
        Self::Cgroup,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Mnt => "mnt",
            Self::Uts => "uts",
            Self::Ipc => "ipc",
            Self::Net => "net",
            Self::Pid => "pid",
            Self::Cgroup => "cgroup",
        }
    }

    fn flag(self) -> usize {
        match self {
            Self::Mnt => CLONE_NEWNS,
            Self::Uts => CLONE_NEWUTS,
            Self::Ipc => CLONE_NEWIPC,
            Self::Net => CLONE_NEWNET,
            Self::Pid => CLONE_NEWPID,
            Self::Cgroup => CLONE_NEWCGROUP,
        }
    }
}

/// The namespaces of one process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NsProxy {
    pub(crate) mnt: u32,
    pub(crate) uts: u32,
    pub(crate) ipc: u32,
    pub(crate) net: u32,
    pub(crate) pid: u32,
    /// Where children are born; `unshare(CLONE_NEWPID)` changes only this.
    pub(crate) pid_children: u32,
    pub(crate) cgroup: u32,
}

impl NsProxy {
    pub(crate) const INIT: Self = Self {
        mnt: 4_026_531_840,
        uts: 4_026_531_838,
        ipc: 4_026_531_839,
        net: INIT_NET_NS,
        pid: INIT_PID_NS,
        pid_children: INIT_PID_NS,
        cgroup: 4_026_531_835,
    };

    pub(crate) fn id(&self, kind: NsKind) -> u32 {
        match kind {
            NsKind::Mnt => self.mnt,
            NsKind::Uts => self.uts,
            NsKind::Ipc => self.ipc,
            NsKind::Net => self.net,
            NsKind::Pid => self.pid,
            NsKind::Cgroup => self.cgroup,
        }
    }
}

struct Ref<T> {
    refs: usize,
    data: T,
}

/// Global reference-counted namespace tables (mount, UTS, cgroup).
pub(crate) static NS_TABLES: Global<NsTables> = Global::new(NsTables::new);

/// Reference-counted namespace data for mount, UTS and cgroup namespaces.
pub(crate) struct NsTables {
    last_id: u32,
    // `None` while the namespace is the active one.
    mnt: BTreeMap<u32, Ref<Option<Vfs>>>,
    uts: BTreeMap<u32, Ref<(String, String)>>,
    cgroup: BTreeMap<u32, Ref<u64>>,
}

impl NsTables {
    pub(crate) fn new() -> Self {
        let init = NsProxy::INIT;
        let mut tables = Self {
            last_id: FIRST_DYNAMIC_ID,
            mnt: BTreeMap::new(),
            uts: BTreeMap::new(),
            cgroup: BTreeMap::new(),
        };
        tables.mnt.insert(
            init.mnt,
            Ref {
                refs: 1,
                data: None,
            },
        );
        tables.uts.insert(
            init.uts,
            Ref {
                refs: 1,
                data: (String::new(), String::new()),
            },
        );
        tables.cgroup.insert(
            init.cgroup,
            Ref {
                refs: 1,
                data: V2_ROOT,
            },
        );
        tables
    }

    fn next_id(&mut self) -> u32 {
        self.last_id += 1;
        self.last_id
    }

    pub(crate) fn cgroup_root(&self, id: u32) -> u64 {
        self.cgroup.get(&id).map_or(V2_ROOT, |r| r.data)
    }

    pub(crate) fn get(&mut self, kind: NsKind, id: u32) {
        let refs = match kind {
            NsKind::Mnt => self.mnt.get_mut(&id).map(|r| &mut r.refs),
            NsKind::Uts => self.uts.get_mut(&id).map(|r| &mut r.refs),
            NsKind::Cgroup => self.cgroup.get_mut(&id).map(|r| &mut r.refs),
            _ => None,
        };
        if let Some(refs) = refs {
            *refs += 1;
        }
    }

    pub(crate) fn put(&mut self, kind: NsKind, id: u32) {
        fn dec<T>(map: &mut BTreeMap<u32, Ref<T>>, id: u32) {
            if let Some(entry) = map.get_mut(&id) {
                entry.refs -= 1;
                if entry.refs == 0 {
                    map.remove(&id);
                }
            }
        }
        match kind {
            NsKind::Mnt => dec(&mut self.mnt, id),
            NsKind::Uts => dec(&mut self.uts, id),
            NsKind::Cgroup => dec(&mut self.cgroup, id),
            _ => {}
        }
    }

    pub(crate) fn get_proxy(&mut self, ns: NsProxy) {
        for kind in NsKind::ALL {
            self.get(kind, ns.id(kind));
        }
    }

    pub(crate) fn put_proxy(&mut self, ns: NsProxy) {
        for kind in NsKind::ALL {
            self.put(kind, ns.id(kind));
        }
    }
}

// Process ids. Global ids are what the rest of the kernel uses; a process also
// has one id in each pid namespace from its own up to (not including) the
// initial one, where the global id is used.

struct PidNs {
    parent: u32,
    last: u64,
    init_exited: bool,
}

struct Proc {
    ns: NsProxy,
    vpids: Vec<(u32, u64)>,
}

struct PidTable {
    spaces: BTreeMap<u32, PidNs>,
    procs: BTreeMap<u64, Proc>,
    last_ns: u32,
}

static PIDS: IrqSafeSpinLock<PidTable> = IrqSafeSpinLock::new(PidTable {
    spaces: BTreeMap::new(),
    procs: BTreeMap::new(),
    // Separate range from `NsTables` ids so /proc never shows duplicates.
    last_ns: FIRST_DYNAMIC_ID + 0x0800_0000,
});

fn new_pid_ns(parent: u32) -> u32 {
    let mut t = PIDS.lock();
    t.last_ns += 1;
    let id = t.last_ns;
    t.spaces.insert(
        id,
        PidNs {
            parent,
            last: 0,
            init_exited: false,
        },
    );
    id
}

/// Gives `pid` its ids in `ns.pid` and every ancestor namespace.
pub(crate) fn register_process(pid: u64, ns: NsProxy) {
    let mut t = PIDS.lock();
    let mut vpids = Vec::new();
    let mut id = ns.pid;
    while let Some(space) = t.spaces.get_mut(&id) {
        space.last += 1;
        vpids.push((id, space.last));
        id = space.parent;
    }
    t.procs.insert(pid, Proc { ns, vpids });
}

/// Handles the death of `pid`: returns the processes that die with it because
/// it was the init of a pid namespace. The ids stay until [`reap_process`].
pub(crate) fn exit_process(pid: u64) -> Vec<u64> {
    let mut t = PIDS.lock();
    let Some(own) = t.procs.get(&pid).and_then(|p| p.vpids.first().copied()) else {
        return Vec::new();
    };
    if own.1 != 1 {
        return Vec::new();
    }
    if let Some(space) = t.spaces.get_mut(&own.0) {
        space.init_exited = true;
    }
    t.procs
        .iter()
        .filter(|(&p, proc_)| p != pid && proc_.vpids.iter().any(|v| v.0 == own.0))
        .map(|(&p, _)| p)
        .collect()
}

/// Forgets the ids of a reaped process.
pub(crate) fn reap_process(pid: u64) {
    PIDS.lock().procs.remove(&pid);
}

/// Namespaces of a live or zombie process.
pub(crate) fn process_ns(pid: u64) -> Option<NsProxy> {
    PIDS.lock().procs.get(&pid).map(|p| p.ns)
}

/// Id of global `pid` as seen from `ns`; 0 when not visible there.
pub(crate) fn vpid(ns: u32, pid: u64) -> u64 {
    if ns == INIT_PID_NS {
        return pid;
    }
    PIDS.lock()
        .procs
        .get(&pid)
        .and_then(|p| p.vpids.iter().find(|v| v.0 == ns))
        .map_or(0, |v| v.1)
}

/// Global id of the process that `ns` calls `id`.
pub(crate) fn global_pid(ns: u32, id: u64) -> Option<u64> {
    if ns == INIT_PID_NS {
        return Some(id);
    }
    PIDS.lock()
        .procs
        .iter()
        .find(|(_, p)| p.vpids.contains(&(ns, id)))
        .map(|(&pid, _)| pid)
}

pub(super) fn sys_unshare(rt: &mut KernelSyscallRuntime, flags: usize) -> Result<usize, Errno> {
    if flags & !(CLONE_NS_MASK | CLONE_FS | CLONE_FILES | CLONE_SYSVSEM) != 0 {
        return Err(Errno::EINVAL);
    }
    // Linux unshares the filesystem context with the mount namespace.
    let unshare_fs = flags & (CLONE_FS | CLONE_NEWNS) != 0;
    rt.unshare_namespaces(flags & CLONE_NS_MASK)?;
    if unshare_fs {
        rt.unshare_fs();
    }
    if flags & CLONE_FILES != 0 {
        rt.unshare_files();
    }
    Ok(0)
}

pub(super) fn sys_setns(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    nstype: i32,
) -> Result<usize, Errno> {
    let file = &rt.fdget(fd)?.file;
    let Some(&NsFile { kind, id }) = file.private::<NsFile>() else {
        return Err(Errno::EINVAL);
    };
    if nstype != 0 && usize::try_from(nstype).ok() != Some(kind.flag()) {
        return Err(Errno::EINVAL);
    }
    if rt.cred.euid != 0 {
        return Err(Errno::EPERM);
    }
    let mut ns = rt.ns;
    match kind {
        NsKind::Mnt => ns.mnt = id,
        NsKind::Uts => ns.uts = id,
        NsKind::Ipc => ns.ipc = id,
        NsKind::Net => ns.net = id,
        NsKind::Pid => ns.pid_children = id,
        NsKind::Cgroup => ns.cgroup = id,
    }
    rt.switch_namespaces(ns);
    if kind == NsKind::Mnt {
        rt.fs.lock().cwd = String::from("/");
    }
    Ok(0)
}

/// The namespace id behind `/proc/<pid>/ns/<kind>`, if `path` names one.
pub(crate) fn ns_file_id(rt: &KernelSyscallRuntime, path: &str) -> Option<Result<u32, Errno>> {
    let (kind, ns) = lookup_ns_file(rt, path)?;
    Some(ns.map(|ns| ns.id(kind)))
}

fn lookup_ns_file(
    rt: &KernelSyscallRuntime,
    path: &str,
) -> Option<(NsKind, Result<NsProxy, Errno>)> {
    let (pid, name) = path.strip_prefix("/proc/")?.split_once("/ns/")?;
    let kind = NsKind::ALL.into_iter().find(|k| k.name() == name)?;
    let ns = if pid == "self" {
        Some(rt.ns)
    } else {
        pid.parse()
            .ok()
            .and_then(|p| global_pid(rt.ns.pid, p))
            .and_then(process_ns)
    };
    Some((kind, ns.ok_or(Errno::ENOENT)))
}

/// An open `/proc/<pid>/ns/<kind>`, holding a reference on the namespace.
struct NsFile {
    kind: NsKind,
    id: u32,
}

impl FileOperations<KernelSyscallRuntime> for NsFile {
    fn poll(&self, _file: &File, _rt: &mut KernelSyscallRuntime, _requested: i16) -> i16 {
        0
    }

    fn getattr(
        &self,
        _file: &File,
        _rt: &mut KernelSyscallRuntime,
        _fd: i32,
        stat: &mut Stat,
    ) -> Result<(), Errno> {
        stat.st_ino = u64::from(self.id);
        stat.st_mode = 0o100_444;
        Ok(())
    }

    fn release(&self, _file: &File, _rt: &mut KernelSyscallRuntime, _put: &mut Vec<FileRef>) {
        crate::nsproxy::NS_TABLES.lock().put(self.kind, self.id);
    }
}

/// Opens `/proc/<pid>/ns/<kind>` if `path` names one.
pub(crate) fn open_ns_file(
    rt: &mut KernelSyscallRuntime,
    path: &str,
) -> Option<Result<FileRef, Errno>> {
    let (kind, ns) = lookup_ns_file(rt, path)?;
    Some(ns.map(|ns| {
        let id = ns.id(kind);
        crate::nsproxy::NS_TABLES.lock().get(kind, id);
        alloc_file(NsFile { kind, id }, None, 0)
    }))
}

impl KernelSyscallRuntime {
    /// Exchanges the data of the namespaces that differ between `old` and `new`.
    pub(crate) fn switch_ns_data(&mut self, old: NsProxy, new: NsProxy) {
        {
            let mut tables = NS_TABLES.lock();
            if old.mnt != new.mnt {
                let current = self.vfs.take();
                if let Some(slot) = tables.mnt.get_mut(&old.mnt) {
                    slot.data = current;
                }
                self.vfs = tables.mnt.get_mut(&new.mnt).and_then(|s| s.data.take());
            }
            if old.uts != new.uts {
                if let Some(slot) = tables.uts.get_mut(&old.uts) {
                    slot.data = (
                        core::mem::take(&mut self.uts.hostname),
                        core::mem::take(&mut self.uts.domainname),
                    );
                }
                if let Some(slot) = tables.uts.get(&new.uts) {
                    self.uts.hostname.clone_from(&slot.data.0);
                    self.uts.domainname.clone_from(&slot.data.1);
                }
            }
        }
        rusnux_net::af_unix::UNIX_SOCKS.lock().netns = new.net;
        rusnux_net::socket::INET_SOCKS.lock().set_netns(new.net);
    }

    /// Moves the running process into `ns`.
    pub(crate) fn switch_namespaces(&mut self, ns: NsProxy) {
        let old = self.ns;
        NS_TABLES.lock().get_proxy(ns);
        self.ns = ns;
        self.switch_ns_data(old, ns);
        NS_TABLES.lock().put_proxy(old);
        if let Some(p) = PIDS.lock().procs.get_mut(&self.pid) {
            p.ns = ns;
        }
    }

    /// Gives the running process private copies of the namespaces in `flags`.
    pub(crate) fn unshare_namespaces(&mut self, flags: usize) -> Result<(), Errno> {
        if flags == 0 {
            return Ok(());
        }
        if self.cred.euid != 0 {
            return Err(Errno::EPERM);
        }
        let mut ns = self.ns;
        let cgroup_node = (flags & CLONE_NEWCGROUP != 0).then(|| CGROUPS.lock().v2_node(self.pid));
        {
            let mut tables = NS_TABLES.lock();
            if flags & CLONE_NEWNS != 0 {
                ns.mnt = tables.next_id();
                let data = self.vfs.as_ref().map(Vfs::clone_table);
                tables.mnt.insert(ns.mnt, Ref { refs: 0, data });
            }
            if flags & CLONE_NEWUTS != 0 {
                ns.uts = tables.next_id();
                let data = (self.uts.hostname.clone(), self.uts.domainname.clone());
                tables.uts.insert(ns.uts, Ref { refs: 0, data });
            }
            if let Some(data) = cgroup_node {
                ns.cgroup = tables.next_id();
                tables.cgroup.insert(ns.cgroup, Ref { refs: 0, data });
            }
            if flags & CLONE_NEWIPC != 0 {
                ns.ipc = tables.next_id();
            }
            if flags & CLONE_NEWNET != 0 {
                ns.net = tables.next_id();
            }
        }
        if flags & CLONE_NEWPID != 0 {
            ns.pid_children = new_pid_ns(self.ns.pid_children);
        }
        self.switch_namespaces(ns);
        Ok(())
    }

    /// Checks that `fork`/`clone(flags)` may create a process.
    pub(crate) fn check_new_process(&mut self, flags: usize) -> Result<(), Errno> {
        if flags & CLONE_NS_MASK != 0 {
            if self.cred.euid != 0 {
                return Err(Errno::EPERM);
            }
            if flags & CLONE_NEWNS != 0 && flags & CLONE_FS != 0 {
                return Err(Errno::EINVAL);
            }
        }
        let dead = PIDS
            .lock()
            .spaces
            .get(&self.ns.pid_children)
            .is_some_and(|s| s.init_exited);
        if dead {
            return Err(Errno::ENOMEM);
        }
        CGROUPS.lock().can_fork(self.pid).map_err(|_| Errno::EAGAIN)
    }

    /// Finishes creating the running process as a child of `parent`.
    pub(crate) fn enter_child(&mut self, parent: u64, flags: usize) -> Result<(), Errno> {
        CGROUPS.lock().fork(parent, self.pid);
        let mut ns = self.ns;
        ns.pid = if flags & CLONE_NEWPID != 0 {
            ns.pid_children = new_pid_ns(ns.pid_children);
            ns.pid_children
        } else {
            ns.pid_children
        };
        NS_TABLES.lock().get_proxy(ns);
        NS_TABLES.lock().put_proxy(self.ns);
        self.ns = ns;
        register_process(self.pid, ns);
        self.unshare_namespaces(flags & CLONE_NS_MASK & !CLONE_NEWPID)
    }
}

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

/// What `/proc` needs to know about namespaces and cgroups.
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
        let ns = process_ns(pid).ok_or(VfsError::NotFound)?;
        Ok(alloc::format!("{}:[{}]", kind.name(), ns.id(kind)))
    }

    fn cgroup_text(&self, pid: u64) -> String {
        CGROUPS.lock().proc_cgroup(pid, V2_ROOT)
    }

    fn global_pid(&self, pidns: u32, vpid: u64) -> Option<u64> {
        global_pid(pidns, vpid)
    }

    fn vpid(&self, pidns: u32, pid: u64) -> u64 {
        vpid(pidns, pid)
    }
}

/// `procfs` as the pid namespace `pidns` sees it.
pub(crate) fn new_proc_view(inner: ProcFs, pidns: u32) -> ProcView<KernelProcNsOps> {
    ProcView::new(inner, pidns, KernelProcNsOps)
}
