//! Cgroup core: one v2 hierarchy plus on-demand v1 hierarchies.
//!
//! Only controllers that are actually enforced are exposed: `pids`, `cpu`
//! bandwidth, `cpuacct` usage and the freezer. There is no memory, cpuset or
//! io controller, and mounting one fails.
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use rusnux_linux::vfs::{DirEntry, Filesystem, NodeKind, Stat, VfsError, VfsStatFs};
use rusnux_locking::{cpu_id, IrqSafeSpinLock, MAX_CPUS};
use rusnux_uapi::errno::Errno;

/// CPU bandwidth controller bit.
pub const CPU: u8 = 1;
/// CPU accounting controller bit (v1 only).
pub const CPUACCT: u8 = 2;
/// Freezer controller bit (v1 only; built into every v2 cgroup).
pub const FREEZER: u8 = 4;
/// Process number controller bit.
pub const PIDS: u8 = 8;

const V2_CONTROLLERS: u8 = CPU | PIDS;
/// Id of the v2 root cgroup.
pub const V2_ROOT: u64 = 1;
const MAX_NODES: usize = 128;
const DEFAULT_PERIOD_US: u64 = 100_000;
/// Number of BPF attach points (ingress, egress, socket create).
pub const ATTACH_TYPES: usize = 3;

/// Cgroup operation failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// No such cgroup, file, controller or process (`ENOENT`).
    NotFound,
    /// Name already in use (`EEXIST`).
    Exists,
    /// Cgroup not empty or controller in use (`EBUSY`).
    Busy,
    /// Bad value (`EINVAL`).
    Invalid,
    /// `pids.max` would be exceeded (`EAGAIN`).
    Limit,
}

/// Parses a v1 controller name.
pub fn controller_bit(name: &str) -> Option<u8> {
    match name {
        "cpu" => Some(CPU),
        "cpuacct" => Some(CPUACCT),
        "freezer" => Some(FREEZER),
        "pids" => Some(PIDS),
        _ => None,
    }
}

fn controller_names(mask: u8, sep: &str) -> String {
    let mut out = String::new();
    for (bit, name) in [(CPU, "cpu"), (CPUACCT, "cpuacct"), (FREEZER, "freezer"), (PIDS, "pids")] {
        if mask & bit != 0 {
            if !out.is_empty() {
                out.push_str(sep);
            }
            out.push_str(name);
        }
    }
    out
}

#[derive(Debug, Default)]
struct Node {
    // Hierarchy id: 0 is v2.
    hier: u32,
    parent: Option<u64>,
    children: BTreeMap<String, u64>,
    subtree: u8,
    pids_max: Option<u32>,
    quota_us: Option<u64>,
    period_us: u64,
    window_start: u64,
    window_used_ns: u64,
    usage_ns: u64,
    nr_periods: u64,
    nr_throttled: u64,
    frozen: bool,
    progs: [Vec<u32>; ATTACH_TYPES],
    multi: [bool; ATTACH_TYPES],
}

#[derive(Debug)]
struct Hierarchy {
    id: u32,
    mask: u8,
    root: u64,
}

/// All hierarchies and process membership.
#[derive(Debug, Default)]
pub struct Cgroups {
    nodes: BTreeMap<u64, Node>,
    v1: Vec<Hierarchy>,
    // pid -> (hierarchy -> node); a missing hierarchy entry means its root.
    tasks: BTreeMap<u64, BTreeMap<u32, u64>>,
    last_id: u64,
}

impl Cgroups {
    /// Empty state; call [`Cgroups::init`] before use.
    pub const fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
            v1: Vec::new(),
            tasks: BTreeMap::new(),
            last_id: V2_ROOT,
        }
    }

    /// Creates the v2 root once.
    pub fn init(&mut self) {
        self.nodes.entry(V2_ROOT).or_insert_with(|| Node {
            period_us: DEFAULT_PERIOD_US,
            ..Node::default()
        });
    }

    fn node(&self, id: u64) -> Result<&Node, Error> {
        self.nodes.get(&id).ok_or(Error::NotFound)
    }

    fn node_mut(&mut self, id: u64) -> Result<&mut Node, Error> {
        self.nodes.get_mut(&id).ok_or(Error::NotFound)
    }

    fn v1_bound(&self) -> u8 {
        self.v1.iter().fold(0, |m, h| m | h.mask)
    }

    /// Returns the root of the v1 hierarchy with exactly `mask`, creating it.
    pub fn mount_v1(&mut self, mask: u8) -> Result<u64, Error> {
        self.init();
        if mask == 0 {
            return Err(Error::Invalid);
        }
        if let Some(h) = self.v1.iter().find(|h| h.mask == mask) {
            return Ok(h.root);
        }
        if self.v1_bound() & mask != 0 || self.node(V2_ROOT)?.subtree & mask != 0 {
            return Err(Error::Busy);
        }
        let hier = self.v1.len() as u32 + 1;
        let root = self.insert(Node {
            hier,
            period_us: DEFAULT_PERIOD_US,
            ..Node::default()
        })?;
        self.v1.push(Hierarchy { id: hier, mask, root });
        Ok(root)
    }

    fn insert(&mut self, node: Node) -> Result<u64, Error> {
        if self.nodes.len() >= MAX_NODES {
            return Err(Error::Limit);
        }
        self.last_id += 1;
        self.nodes.insert(self.last_id, node);
        Ok(self.last_id)
    }

    /// Controllers whose files exist in `id`.
    pub fn controllers(&self, id: u64) -> u8 {
        let Ok(node) = self.node(id) else { return 0 };
        if node.hier != 0 {
            return self
                .v1
                .iter()
                .find(|h| h.id == node.hier)
                .map_or(0, |h| h.mask);
        }
        match node.parent {
            None => V2_CONTROLLERS & !self.v1_bound(),
            Some(p) => self.node(p).map_or(0, |p| p.subtree),
        }
    }

    /// Creates child `name` of `parent`.
    pub fn mkdir(&mut self, parent: u64, name: &str) -> Result<u64, Error> {
        if name.is_empty() || name.len() > 64 || name.contains('/') || name == "." || name == ".." {
            return Err(Error::Invalid);
        }
        let node = self.node(parent)?;
        if node.children.contains_key(name) || self.files(parent).contains(&name) {
            return Err(Error::Exists);
        }
        let hier = node.hier;
        let id = self.insert(Node {
            hier,
            parent: Some(parent),
            period_us: DEFAULT_PERIOD_US,
            ..Node::default()
        })?;
        self.node_mut(parent)?.children.insert(name.to_string(), id);
        Ok(id)
    }

    /// Removes an empty child and returns the BPF programs it was holding.
    pub fn rmdir(&mut self, parent: u64, name: &str) -> Result<Vec<u32>, Error> {
        let id = *self.node(parent)?.children.get(name).ok_or(Error::NotFound)?;
        let node = self.node(id)?;
        if !node.children.is_empty() || !self.members(id).is_empty() {
            return Err(Error::Busy);
        }
        self.node_mut(parent)?.children.remove(name);
        let node = self.nodes.remove(&id).ok_or(Error::NotFound)?;
        Ok(node.progs.into_iter().flatten().collect())
    }

    /// Resolves a `/`-separated path below `root`.
    pub fn walk(&self, root: u64, path: &str) -> Result<u64, Error> {
        path.split('/')
            .filter(|s| !s.is_empty())
            .try_fold(root, |id, name| {
                self.node(id)?.children.get(name).copied().ok_or(Error::NotFound)
            })
    }

    /// Child cgroups as `(name, id)`.
    pub fn children(&self, id: u64) -> Vec<(String, u64)> {
        self.node(id).map_or_else(
            |_| Vec::new(),
            |n| n.children.iter().map(|(k, v)| (k.clone(), *v)).collect(),
        )
    }

    /// Control files present in `id`.
    pub fn files(&self, id: u64) -> Vec<&'static str> {
        let Ok(node) = self.node(id) else {
            return Vec::new();
        };
        let mask = self.controllers(id);
        let child = node.parent.is_some();
        let mut out = Vec::new();
        out.push("cgroup.procs");
        if node.hier == 0 {
            out.extend(["cgroup.controllers", "cgroup.subtree_control", "cpu.stat"]);
            if child {
                out.extend(["cgroup.events", "cgroup.freeze"]);
                if mask & PIDS != 0 {
                    out.extend(["pids.max", "pids.current"]);
                }
                if mask & CPU != 0 {
                    out.push("cpu.max");
                }
            }
        } else {
            out.push("tasks");
            if mask & CPU != 0 {
                out.extend(["cpu.cfs_quota_us", "cpu.cfs_period_us", "cpu.stat"]);
            }
            if mask & CPUACCT != 0 {
                out.push("cpuacct.usage");
            }
            if child && mask & FREEZER != 0 {
                out.push("freezer.state");
            }
            if child && mask & PIDS != 0 {
                out.extend(["pids.max", "pids.current"]);
            }
        }
        out
    }

    fn node_of(&self, pid: u64, hier: u32) -> u64 {
        self.tasks
            .get(&pid)
            .and_then(|m| m.get(&hier).copied())
            .unwrap_or_else(|| {
                if hier == 0 {
                    V2_ROOT
                } else {
                    self.v1.iter().find(|h| h.id == hier).map_or(V2_ROOT, |h| h.root)
                }
            })
    }

    /// The v2 cgroup of `pid`.
    pub fn v2_node(&self, pid: u64) -> u64 {
        self.node_of(pid, 0)
    }

    fn members(&self, id: u64) -> Vec<u64> {
        let Ok(node) = self.node(id) else {
            return Vec::new();
        };
        self.tasks
            .keys()
            .copied()
            .filter(|&pid| self.node_of(pid, node.hier) == id)
            .collect()
    }

    // `id` and all its ancestors.
    fn chain(&self, mut id: u64) -> Vec<u64> {
        let mut out = Vec::new();
        while let Ok(node) = self.node(id) {
            out.push(id);
            let Some(parent) = node.parent else { break };
            id = parent;
        }
        out
    }

    fn all_chains(&self, pid: u64) -> Vec<u64> {
        let mut out = self.chain(self.node_of(pid, 0));
        for h in &self.v1 {
            out.extend(self.chain(self.node_of(pid, h.id)));
        }
        out
    }

    fn population(&self, id: u64) -> usize {
        self.members(id).len()
            + self
                .node(id)
                .map_or(0, |n| n.children.values().map(|&c| self.population(c)).sum())
    }

    /// Text of control file `file`.
    pub fn read(&self, id: u64, file: &str) -> Result<String, Error> {
        if !self.files(id).contains(&file) {
            return Err(Error::NotFound);
        }
        let node = self.node(id)?;
        let mut out = String::new();
        match file {
            "cgroup.procs" | "tasks" => {
                for pid in self.members(id) {
                    let _ = writeln!(out, "{pid}");
                }
            }
            "cgroup.controllers" => out = controller_names(self.controllers(id), " ") + "\n",
            "cgroup.subtree_control" => out = controller_names(node.subtree, " ") + "\n",
            "cgroup.events" => {
                out = format!(
                    "populated {}\nfrozen {}\n",
                    u8::from(self.population(id) > 0),
                    u8::from(self.frozen(id)),
                );
            }
            "cgroup.freeze" => out = format!("{}\n", u8::from(node.frozen)),
            "freezer.state" => {
                out = String::from(if self.frozen(id) { "FROZEN\n" } else { "THAWED\n" });
            }
            "pids.max" => {
                out = node
                    .pids_max
                    .map_or_else(|| "max\n".to_string(), |v| format!("{v}\n"));
            }
            "pids.current" => out = format!("{}\n", self.population(id)),
            "cpu.max" => {
                let quota = node
                    .quota_us
                    .map_or_else(|| "max".to_string(), |v| v.to_string());
                out = format!("{quota} {}\n", node.period_us);
            }
            "cpu.cfs_quota_us" => {
                out = node
                    .quota_us
                    .map_or_else(|| "-1\n".to_string(), |v| format!("{v}\n"));
            }
            "cpu.cfs_period_us" => out = format!("{}\n", node.period_us),
            "cpuacct.usage" => out = format!("{}\n", node.usage_ns),
            "cpu.stat" => {
                if node.hier == 0 {
                    let us = node.usage_ns / 1000;
                    out = format!("usage_usec {us}\nuser_usec {us}\nsystem_usec 0\n");
                }
                let _ = write!(
                    out,
                    "nr_periods {}\nnr_throttled {}\n",
                    node.nr_periods, node.nr_throttled
                );
            }
            _ => return Err(Error::NotFound),
        }
        Ok(out)
    }

    /// Writes control file `file`. `writer` is what a written pid of `0` means.
    pub fn write(&mut self, id: u64, file: &str, data: &str, writer: u64) -> Result<(), Error> {
        if !self.files(id).contains(&file) {
            return Err(Error::NotFound);
        }
        let value = data.trim();
        let number = || value.parse::<u64>().map_err(|_| Error::Invalid);
        match file {
            "cgroup.procs" | "tasks" => {
                let pid = match number()? {
                    0 => writer,
                    p => p,
                };
                self.move_task(id, pid)?;
            }
            "cgroup.subtree_control" => self.set_subtree(id, value)?,
            "cgroup.freeze" => {
                self.node_mut(id)?.frozen = match value {
                    "0" => false,
                    "1" => true,
                    _ => return Err(Error::Invalid),
                };
            }
            "freezer.state" => {
                self.node_mut(id)?.frozen = match value {
                    "THAWED" => false,
                    "FROZEN" => true,
                    _ => return Err(Error::Invalid),
                };
            }
            "pids.max" => {
                self.node_mut(id)?.pids_max = if value == "max" {
                    None
                } else {
                    Some(u32::try_from(number()?).map_err(|_| Error::Invalid)?)
                };
            }
            "cpu.max" => {
                let mut parts = value.split_whitespace();
                let quota = match parts.next() {
                    Some("max") => None,
                    Some(v) => Some(v.parse().map_err(|_| Error::Invalid)?),
                    None => return Err(Error::Invalid),
                };
                let period = match parts.next() {
                    Some(v) => v.parse().map_err(|_| Error::Invalid)?,
                    None => self.node(id)?.period_us,
                };
                self.set_bandwidth(id, quota, period)?;
            }
            "cpu.cfs_quota_us" => {
                let quota = if value == "-1" { None } else { Some(number()?) };
                let period = self.node(id)?.period_us;
                self.set_bandwidth(id, quota, period)?;
            }
            "cpu.cfs_period_us" => {
                let quota = self.node(id)?.quota_us;
                self.set_bandwidth(id, quota, number()?)?;
            }
            "cpuacct.usage" if value == "0" => self.node_mut(id)?.usage_ns = 0,
            _ => return Err(Error::Invalid),
        }
        Ok(())
    }

    fn set_bandwidth(&mut self, id: u64, quota: Option<u64>, period: u64) -> Result<(), Error> {
        // Same bounds as Linux: 1 ms to 1 s.
        if !(1_000..=1_000_000).contains(&period) || quota.is_some_and(|q| q < 1_000) {
            return Err(Error::Invalid);
        }
        let node = self.node_mut(id)?;
        node.quota_us = quota;
        node.period_us = period;
        node.window_used_ns = 0;
        Ok(())
    }

    fn set_subtree(&mut self, id: u64, value: &str) -> Result<(), Error> {
        let available = self.controllers(id);
        let mut mask = self.node(id)?.subtree;
        for token in value.split_whitespace() {
            let (enable, name) = match token.split_at_checked(1) {
                Some(("+", name)) => (true, name),
                Some(("-", name)) => (false, name),
                _ => return Err(Error::Invalid),
            };
            let bit = controller_bit(name).ok_or(Error::Invalid)?;
            if available & bit == 0 {
                return Err(Error::NotFound);
            }
            if enable {
                mask |= bit;
            } else {
                mask &= !bit;
            }
        }
        let node = self.node(id)?;
        let removed = node.subtree & !mask;
        let children: Vec<u64> = node.children.values().copied().collect();
        // No internal processes outside the root.
        if mask != 0 && node.parent.is_some() && !self.members(id).is_empty() {
            return Err(Error::Busy);
        }
        if children
            .iter()
            .any(|&c| self.node(c).is_ok_and(|c| c.subtree & removed != 0))
        {
            return Err(Error::Busy);
        }
        self.node_mut(id)?.subtree = mask;
        for child in children {
            let child = self.node_mut(child)?;
            if removed & PIDS != 0 {
                child.pids_max = None;
            }
            if removed & CPU != 0 {
                child.quota_us = None;
            }
        }
        Ok(())
    }

    fn move_task(&mut self, id: u64, pid: u64) -> Result<(), Error> {
        let node = self.node(id)?;
        if !self.tasks.contains_key(&pid) {
            return Err(Error::NotFound);
        }
        if node.hier == 0 && node.parent.is_some() && node.subtree != 0 {
            return Err(Error::Busy);
        }
        let hier = node.hier;
        if let Some(map) = self.tasks.get_mut(&pid) {
            map.insert(hier, id);
        }
        Ok(())
    }

    /// Fails when a new child of `parent` would exceed a `pids.max`.
    pub fn can_fork(&self, parent: u64) -> Result<(), Error> {
        for id in self.all_chains(parent) {
            let Some(max) = self.node(id)?.pids_max else {
                continue;
            };
            if self.population(id) >= max as usize {
                return Err(Error::Limit);
            }
        }
        Ok(())
    }

    /// Registers `pid` in the cgroups of `parent`.
    pub fn fork(&mut self, parent: u64, pid: u64) {
        self.init();
        let inherited = self.tasks.get(&parent).cloned().unwrap_or_default();
        self.tasks.insert(pid, inherited);
    }

    /// Forgets an exited process.
    pub fn exit(&mut self, pid: u64) {
        self.tasks.remove(&pid);
    }

    fn frozen(&self, id: u64) -> bool {
        self.chain(id)
            .iter()
            .any(|&n| self.node(n).is_ok_and(|n| n.frozen))
    }

    /// Charges `delta_ns` of CPU time used by `pid`, ending at `now_ns`.
    pub fn charge(&mut self, pid: u64, delta_ns: u64, now_ns: u64) {
        for id in self.all_chains(pid) {
            let Ok(node) = self.node_mut(id) else { continue };
            node.usage_ns = node.usage_ns.saturating_add(delta_ns);
            let Some(quota) = node.quota_us else { continue };
            let period_ns = node.period_us * 1000;
            if now_ns.saturating_sub(node.window_start) >= period_ns {
                node.window_start = now_ns;
                node.window_used_ns = 0;
                node.nr_periods += 1;
            }
            let quota_ns = quota.saturating_mul(1000);
            let before = node.window_used_ns;
            node.window_used_ns = before.saturating_add(delta_ns);
            if before < quota_ns && node.window_used_ns >= quota_ns {
                node.nr_throttled += 1;
            }
        }
    }

    /// False while `pid` is frozen or out of CPU quota.
    pub fn runnable(&self, pid: u64, now_ns: u64) -> bool {
        self.all_chains(pid).iter().all(|&id| {
            self.node(id).is_ok_and(|n| {
                !n.frozen
                    && n.quota_us.is_none_or(|q| {
                        n.window_used_ns < q.saturating_mul(1000)
                            || now_ns.saturating_sub(n.window_start) >= n.period_us * 1000
                    })
            })
        })
    }

    /// `/proc/<pid>/cgroup`, with v2 paths relative to `ns_root`.
    pub fn proc_cgroup(&self, pid: u64, ns_root: u64) -> String {
        let mut out = String::new();
        for h in self.v1.iter().rev() {
            let _ = writeln!(
                out,
                "{}:{}:{}",
                h.id,
                controller_names(h.mask, ","),
                self.path(self.node_of(pid, h.id), h.root)
            );
        }
        let _ = writeln!(out, "0::{}", self.path(self.node_of(pid, 0), ns_root));
        out
    }

    fn path(&self, id: u64, root: u64) -> String {
        let mut names = Vec::new();
        let chain = self.chain(id);
        for &n in &chain {
            if n == root {
                break;
            }
            let parent = self.node(n).ok().and_then(|n| n.parent);
            if let Some(p) = parent.and_then(|p| self.node(p).ok()) {
                if let Some((name, _)) = p.children.iter().find(|(_, &c)| c == n) {
                    names.push(name.clone());
                }
            }
        }
        names.reverse();
        // A cgroup outside the namespace root is shown as escaping it.
        let prefix = if chain.contains(&root) { "/" } else { "/../" };
        format!("{prefix}{}", names.join("/"))
    }

    /// Attaches program `prog` and returns the one it replaced, if any.
    pub fn attach_prog(
        &mut self,
        id: u64,
        attach: usize,
        prog: u32,
        multi: bool,
    ) -> Result<Option<u32>, Error> {
        if attach >= ATTACH_TYPES {
            return Err(Error::Invalid);
        }
        let node = self.node_mut(id)?;
        if node.hier != 0 {
            return Err(Error::Invalid);
        }
        let list = &mut node.progs[attach];
        if !list.is_empty() && node.multi[attach] != multi {
            return Err(Error::Invalid);
        }
        node.multi[attach] = multi;
        if !multi {
            let old = list.pop();
            list.push(prog);
            return Ok(old);
        }
        if list.contains(&prog) || list.len() >= 8 {
            return Err(Error::Invalid);
        }
        list.push(prog);
        Ok(None)
    }

    /// Detaches one program, or the single one when `prog` is `None`.
    pub fn detach_prog(&mut self, id: u64, attach: usize, prog: Option<u32>) -> Result<u32, Error> {
        if attach >= ATTACH_TYPES {
            return Err(Error::Invalid);
        }
        let node = self.node_mut(id)?;
        let list = &mut node.progs[attach];
        let index = match prog {
            Some(p) => list.iter().position(|&x| x == p),
            None => (list.len() == 1).then_some(0),
        }
        .ok_or(Error::NotFound)?;
        Ok(list.remove(index))
    }

    /// Programs that apply to `id`: its own and every ancestor's.
    pub fn effective_progs(&self, id: u64, attach: usize) -> Vec<u32> {
        self.chain(id)
            .iter()
            .filter_map(|&n| self.node(n).ok())
            .flat_map(|n| n.progs[attach].iter().copied())
            .collect()
    }
}

// ---------------------------------------------------------------------------
// The `cgroup` and `cgroup2` filesystems.
// ---------------------------------------------------------------------------

/// Takes over the BPF programs that were attached to a removed cgroup.
pub type ReleaseFn = fn(Vec<u32>);

/// Every hierarchy of the kernel.
pub static CGROUPS: IrqSafeSpinLock<Cgroups> = IrqSafeSpinLock::new(Cgroups::new());

// Filesystem operations carry no credentials, so the syscall entry records them per CPU.
static CALLER_PID: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(1) }; MAX_CPUS];
static CALLER_EUID: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

#[inline]
fn caller_slot() -> usize {
    let cpu = cpu_id();
    if cpu < MAX_CPUS {
        cpu
    } else {
        0
    }
}

/// Records the task whose system call is about to use the filesystem.
pub fn set_caller(pid: u64, euid: u32) {
    let slot = caller_slot();
    CALLER_PID[slot].store(pid, Ordering::Relaxed);
    CALLER_EUID[slot].store(euid, Ordering::Relaxed);
}

/// `statfs` magic of a v1 hierarchy.
pub const CGROUP_SUPER_MAGIC: i64 = 0x0027_e0eb;
/// `statfs` magic of the v2 hierarchy.
pub const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;

fn error(e: Error) -> VfsError {
    match e {
        Error::NotFound => VfsError::NotFound,
        Error::Exists => VfsError::AlreadyExists,
        Error::Busy => VfsError::Busy,
        Error::Invalid => VfsError::InvalidArg,
        Error::Limit => VfsError::NoSpace,
    }
}

fn require_root() -> Result<(), VfsError> {
    if CALLER_EUID[caller_slot()].load(Ordering::Relaxed) == 0 {
        Ok(())
    } else {
        Err(VfsError::PermissionDenied)
    }
}

/// `mount -t cgroup2`: the v2 tree as seen from cgroup `root`.
pub fn cgroup2_get_tree(root: u64, release: ReleaseFn) -> Box<dyn Filesystem> {
    CGROUPS.lock().init();
    Box::new(CgroupFs {
        root,
        v2: true,
        release,
    })
}

/// `mount -t cgroup`: a v1 hierarchy of the controllers named in `options`.
pub fn cgroup1_get_tree(options: &str, release: ReleaseFn) -> Result<Box<dyn Filesystem>, Errno> {
    let mask = controllers(options)?;
    let root = CGROUPS.lock().mount_v1(mask).map_err(|_| Errno::EBUSY)?;
    Ok(Box::new(CgroupFs {
        root,
        v2: false,
        release,
    }))
}

fn controllers(data: &str) -> Result<u8, Errno> {
    let mut mask = 0;
    for option in data.split(',').filter(|o| !o.is_empty()) {
        match controller_bit(option) {
            Some(bit) => mask |= bit,
            // Named hierarchies and unimplemented controllers.
            None => return Err(Errno::EINVAL),
        }
    }
    if mask == 0 {
        return Err(Errno::EINVAL);
    }
    Ok(mask)
}

/// One mounted view of a hierarchy, rooted at `root`.
struct CgroupFs {
    root: u64,
    v2: bool,
    release: ReleaseFn,
}

// Inode numbers carry the cgroup id so a directory fd can be turned back into
// its cgroup: `id << 8` for the directory, plus the file index for files.
fn dir_ino(id: u64) -> u64 {
    id << 8
}

impl CgroupFs {
    fn resolve(&self, cg: &Cgroups, rel: &str) -> Result<(u64, Option<&'static str>), VfsError> {
        let rel = rel.trim_matches('/');
        if let Ok(id) = cg.walk(self.root, rel) {
            return Ok((id, None));
        }
        let (dir, name) = rel.rsplit_once('/').unwrap_or(("", rel));
        let id = cg.walk(self.root, dir).map_err(error)?;
        let file = cg.files(id).into_iter().find(|&f| f == name);
        Ok((id, Some(file.ok_or(VfsError::NotFound)?)))
    }

    fn stat_of(cg: &Cgroups, id: u64, file: Option<&str>) -> Stat {
        match file {
            None => Stat::new(dir_ino(id), NodeKind::Directory, 0o755, 0, 0),
            Some(name) => {
                let index = cg.files(id).iter().position(|&f| f == name).unwrap_or(0);
                let mode = match name {
                    "cgroup.controllers" | "cgroup.events" | "cpu.stat" | "pids.current" => 0o444,
                    _ => 0o644,
                };
                Stat::new(dir_ino(id) + 1 + index as u64, NodeKind::Regular, mode, 0, 0)
            }
        }
    }

    fn split(rel: &str) -> (&str, &str) {
        let rel = rel.trim_matches('/');
        rel.rsplit_once('/').unwrap_or(("", rel))
    }
}

impl Filesystem for CgroupFs {
    fn fs_type(&self) -> &'static str {
        if self.v2 {
            "cgroup2"
        } else {
            "cgroup"
        }
    }

    fn lookup(&self, rel_path: &str) -> Result<Stat, VfsError> {
        let cg = CGROUPS.lock();
        let (id, file) = self.resolve(&cg, rel_path)?;
        Ok(Self::stat_of(&cg, id, file))
    }

    fn read(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let cg = CGROUPS.lock();
        let (id, file) = self.resolve(&cg, rel_path)?;
        let text = cg.read(id, file.ok_or(VfsError::IsADirectory)?).map_err(error)?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX).min(text.len());
        let n = (text.len() - start).min(buf.len());
        buf[..n].copy_from_slice(&text.as_bytes()[start..start + n]);
        Ok(n)
    }

    fn write(&self, rel_path: &str, _offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        require_root()?;
        let text = core::str::from_utf8(buf).map_err(|_| VfsError::InvalidArg)?;
        let mut cg = CGROUPS.lock();
        let (id, file) = self.resolve(&cg, rel_path)?;
        let caller = CALLER_PID[caller_slot()].load(Ordering::Relaxed);
        cg.write(id, file.ok_or(VfsError::IsADirectory)?, text, caller)
            .map_err(error)?;
        Ok(buf.len())
    }

    // `echo x > file` opens with O_TRUNC.
    fn truncate(&self, rel_path: &str, _size: u64) -> Result<(), VfsError> {
        require_root()?;
        self.lookup(rel_path).map(|_| ())
    }

    fn mkdir(&self, rel_path: &str, _mode: u32) -> Result<Stat, VfsError> {
        require_root()?;
        let (dir, name) = Self::split(rel_path);
        let mut cg = CGROUPS.lock();
        let parent = cg.walk(self.root, dir).map_err(error)?;
        let id = cg.mkdir(parent, name).map_err(error)?;
        Ok(Self::stat_of(&cg, id, None))
    }

    fn rmdir(&self, rel_path: &str) -> Result<(), VfsError> {
        require_root()?;
        let (dir, name) = Self::split(rel_path);
        let released = {
            let mut cg = CGROUPS.lock();
            let parent = cg.walk(self.root, dir).map_err(error)?;
            cg.rmdir(parent, name).map_err(error)?
        };
        (self.release)(released);
        Ok(())
    }

    fn ioctl(&self, _rel_path: &str, _cmd: u32, _arg: usize) -> Result<isize, VfsError> {
        Err(VfsError::NotSupported)
    }

    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let cg = CGROUPS.lock();
        let (id, file) = self.resolve(&cg, rel_path)?;
        if file.is_some() {
            return Err(VfsError::NotADirectory);
        }
        let dirs = cg.children(id).into_iter().map(|(name, child)| DirEntry {
            ino: dir_ino(child),
            kind: NodeKind::Directory,
            name,
        });
        let files = cg.files(id).into_iter().enumerate().map(|(i, name)| DirEntry {
            ino: dir_ino(id) + 1 + i as u64,
            kind: NodeKind::Regular,
            name: String::from(name).to_string(),
        });
        Ok(dirs.chain(files).collect())
    }

    fn statfs(&self) -> Result<VfsStatFs, VfsError> {
        Ok(VfsStatFs {
            fs_type: if self.v2 {
                CGROUP2_SUPER_MAGIC
            } else {
                CGROUP_SUPER_MAGIC
            },
            block_size: 4096,
            namelen: 255,
            ..VfsStatFs::default()
        })
    }
}
