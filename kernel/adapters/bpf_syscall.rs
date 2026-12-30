//! `bpf(2)`, bpffs pinning and the socket attach points.

use rusnux_fs::namei::absolute_path;
use rusnux_security::selinux::hooks::MacHooks;
use rusnux_linux::fdtable::FdTable;
use rusnux_linux::uaccess;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rusnux_arch::{timer, IrqSafeSpinLock};
use rusnux_bpf::{Env, Insn, Map, ObjRef, ProgType, Registry, CTX_SIZE};
use crate::global::Global;
use rusnux_linux_compat::errno::Errno;

use crate::cgroupfs::{CGROUP2_SUPER_MAGIC, CGROUPS};
use crate::runtime::{File, FileRef};
use rusnux_linux::file::alloc_file;
use crate::fs::FileOperations;
use rusnux_linux_compat::types::Stat as AbiStat;
use rusnux_fs::namespace::vfs_to_errno;
use crate::runtime::KernelSyscallRuntime;
use crate::vfs::{DirEntry, Filesystem, NodeKind, Stat, VfsError, VfsStatFs};
use crate::{log_info, FD_CLOEXEC};

pub(crate) static BPF: IrqSafeSpinLock<Registry> = IrqSafeSpinLock::new(Registry::new());
/// BPF metadata for `AF_INET` sockets, keyed by socket slot ID.
pub(crate) static INET_META: Global<BTreeMap<usize, SockMeta>> = Global::new(BTreeMap::new);

pub(crate) const ATTACH_INGRESS: usize = 0;
pub(crate) const ATTACH_EGRESS: usize = 1;
pub(crate) const ATTACH_SOCK_CREATE: usize = 2;


/// BPF-relevant facts about one `AF_INET` socket.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SockMeta {
    pub(crate) cookie: u64,
    pub(crate) cgroup: u64,
    pub(crate) uid: u32,
    pub(crate) filter: Option<u32>,
}

#[derive(Clone, Copy, Default)]
struct KernelEnv {
    pid_tgid: u64,
    uid_gid: u64,
    cgroup: u64,
    cookie: u64,
    sock_uid: u32,
}

impl Env for KernelEnv {
    fn ktime_ns(&self) -> u64 {
        timer::uptime_ns()
    }
    fn pid_tgid(&self) -> u64 {
        self.pid_tgid
    }
    fn uid_gid(&self) -> u64 {
        self.uid_gid
    }
    fn cgroup_id(&self) -> u64 {
        self.cgroup
    }
    fn socket_cookie(&self) -> u64 {
        self.cookie
    }
    fn socket_uid(&self) -> u32 {
        self.sock_uid
    }
    fn trace(&mut self, message: &[u8]) {
        if let Ok(text) = core::str::from_utf8(message) {
            log_info!("bpf", "{}", text.trim_end_matches(['\0', '\n']));
        }
    }
}

fn skb_ctx(len: usize) -> [u8; CTX_SIZE] {
    let mut ctx = [0u8; CTX_SIZE];
    ctx[0..4].copy_from_slice(&(len as u32).to_le_bytes());
    ctx[16..20].copy_from_slice(&u32::from(0x0800u16.to_be()).to_le_bytes());
    ctx[40..44].copy_from_slice(&1u32.to_le_bytes()); // ifindex of lo
    ctx
}

/// How many bytes of a datagram reach socket `meta`: its cgroup's ingress
/// programs must all accept, then its own filter may truncate.
///
/// Packets seen by programs are the transport payload; no IP or UDP headers
/// are synthesised.
pub(crate) fn deliver_len(meta: Option<&SockMeta>, data: &[u8]) -> usize {
    let Some(meta) = meta else {
        return data.len();
    };
    let ingress = CGROUPS.lock().effective_progs(meta.cgroup, ATTACH_INGRESS);
    let mut env = KernelEnv {
        cgroup: meta.cgroup,
        cookie: meta.cookie,
        sock_uid: meta.uid,
        ..KernelEnv::default()
    };
    let ctx = skb_ctx(data.len());
    let mut bpf = BPF.lock();
    for prog in ingress {
        if bpf.run(prog, &ctx, data, &mut env) & 1 == 0 {
            return 0;
        }
    }
    meta.filter.map_or(data.len(), |prog| {
        (bpf.run(prog, &ctx, data, &mut env) as u32 as usize).min(data.len())
    })
}

impl KernelSyscallRuntime {
    fn bpf_env(&self) -> KernelEnv {
        KernelEnv {
            pid_tgid: (self.pid << 32) | self.tid,
            uid_gid: (u64::from(self.cred.egid) << 32) | u64::from(self.cred.euid),
            cgroup: CGROUPS.lock().v2_node(self.pid),
            cookie: 0,
            sock_uid: self.cred.euid,
        }
    }

    /// Runs the socket-create programs of the caller's cgroup.
    pub(crate) fn bpf_sock_create(&self, family: i32, ty: i32, protocol: i32) -> Result<(), Errno> {
        let mut env = self.bpf_env();
        let progs = CGROUPS.lock().effective_progs(env.cgroup, ATTACH_SOCK_CREATE);
        let mut ctx = [0u8; CTX_SIZE];
        ctx[4..8].copy_from_slice(&family.to_le_bytes());
        ctx[8..12].copy_from_slice(&ty.to_le_bytes());
        ctx[12..16].copy_from_slice(&protocol.to_le_bytes());
        let mut bpf = BPF.lock();
        for prog in progs {
            if bpf.run(prog, &ctx, &[], &mut env) & 1 == 0 {
                return Err(Errno::EPERM);
            }
        }
        Ok(())
    }

    /// Runs the egress programs of the sending socket's cgroup.
    pub(crate) fn bpf_egress(&self, sock: usize, data: &[u8]) -> Result<(), Errno> {
        let Some(meta) = INET_META.lock().get(&sock).copied() else {
            return Ok(());
        };
        let mut env = self.bpf_env();
        env.cgroup = meta.cgroup;
        env.cookie = meta.cookie;
        env.sock_uid = meta.uid;
        let progs = CGROUPS.lock().effective_progs(meta.cgroup, ATTACH_EGRESS);
        let ctx = skb_ctx(data.len());
        let mut bpf = BPF.lock();
        for prog in progs {
            if bpf.run(prog, &ctx, data, &mut env) & 1 == 0 {
                return Err(Errno::EPERM);
            }
        }
        Ok(())
    }

    /// Records the owner of a new `AF_INET` socket.
    pub(crate) fn init_inet_meta(&mut self, sock: usize, cookie: u64) {
        let meta = SockMeta {
            cookie,
            cgroup: CGROUPS.lock().v2_node(self.pid),
            uid: self.cred.euid,
            filter: None,
        };
        if let Some(old) = INET_META.lock().insert(sock, meta).and_then(|m| m.filter) {
            BPF.lock().put(ObjRef::Prog(old));
        }
    }

    /// Frees the BPF state of a socket slot once the socket is gone.
    pub(crate) fn release_inet_meta(&mut self, sock: usize) {
        if crate::socket::INET_SOCKS.lock().is_open(sock) {
            return;
        }
        if let Some(prog) = INET_META.lock().remove(&sock).and_then(|m| m.filter) {
            BPF.lock().put(ObjRef::Prog(prog));
        }
    }

    /// `SO_ATTACH_BPF` and `SO_DETACH_FILTER` on an `AF_INET` socket.
    pub(crate) fn set_socket_filter(
        &mut self,
        sock: usize,
        attach: bool,
        value: &[u8],
    ) -> Result<(), Errno> {
        let new = if attach {
            let fd = i32::from_ne_bytes(
                value.get(..4).and_then(|v| v.try_into().ok()).ok_or(Errno::EINVAL)?,
            );
            let id = self.bpf_prog_fd(fd)?;
            let mut bpf = BPF.lock();
            if bpf.program(id).map(|p| p.ptype) != Some(ProgType::SocketFilter) {
                return Err(Errno::EINVAL);
            }
            bpf.get(ObjRef::Prog(id));
            Some(id)
        } else {
            None
        };
        let old = {
            let mut metas = INET_META.lock();
            let meta = metas.entry(sock).or_default();
            core::mem::replace(&mut meta.filter, new)
        };
        match old {
            Some(old) => BPF.lock().put(ObjRef::Prog(old)),
            None if !attach => return Err(Errno::ENOENT),
            None => {}
        }
        Ok(())
    }

    fn bpf_obj_fd(&self, fd: i32) -> Result<ObjRef, Errno> {
        let file = &self.fdget(fd)?.file;
        file.private::<BpfFile>()
            .map(|bpf| bpf.0)
            .ok_or(Errno::EINVAL)
    }

    fn bpf_map_fd(&self, fd: i32) -> Result<u32, Errno> {
        match self.bpf_obj_fd(fd)? {
            ObjRef::Map(id) => Ok(id),
            ObjRef::Prog(_) => Err(Errno::EINVAL),
        }
    }

    fn bpf_prog_fd(&self, fd: i32) -> Result<u32, Errno> {
        match self.bpf_obj_fd(fd)? {
            ObjRef::Prog(id) => Ok(id),
            ObjRef::Map(_) => Err(Errno::EINVAL),
        }
    }

    // Takes ownership of one reference to `obj`.
    fn install_bpf_fd(&mut self, obj: ObjRef) -> Result<usize, Errno> {
        let file = alloc_file(BpfFile(obj), None, 0);
        self.fd_install(file, FD_CLOEXEC).map(|fd| fd as usize)
    }

    // The cgroup behind a directory fd of a cgroup2 mount.
    fn cgroup_fd(&self, fd: i32) -> Result<u64, Errno> {
        let file = self.fget(fd)?;
        let path = file.vfs_path().ok_or(Errno::EBADF)?;
        let vfs = self.vfs.as_ref().ok_or(Errno::EBADF)?;
        let magic = vfs.statfs(path).map_err(vfs_to_errno)?.fs_type;
        let stat = vfs.stat(path).map_err(vfs_to_errno)?;
        if magic != CGROUP2_SUPER_MAGIC || stat.kind != NodeKind::Directory {
            return Err(Errno::EBADF);
        }
        Ok(stat.ino >> 8)
    }
}

/// The open file of a map or program, holding one reference to it.
struct BpfFile(ObjRef);

impl FileOperations<KernelSyscallRuntime> for BpfFile {
    fn poll(&self, _file: &File, _rt: &mut KernelSyscallRuntime, _requested: i16) -> i16 {
        0
    }

    fn getattr(&self, _file: &File, _rt: &mut KernelSyscallRuntime, fd: i32, stat: &mut AbiStat) -> Result<(), Errno> {
        stat.st_ino = 4400 + fd as u64;
        stat.st_mode = 0o100_600;
        Ok(())
    }

    fn release(&self, _file: &File, _rt: &mut KernelSyscallRuntime, _put: &mut Vec<FileRef>) {
        BPF.lock().put(self.0);
    }
}

fn errno(e: rusnux_bpf::BpfError) -> Errno {
    use rusnux_bpf::BpfError as E;
    match e {
        E::Invalid => Errno::EINVAL,
        E::NotFound => Errno::ENOENT,
        E::Exists => Errno::EEXIST,
        E::TooBig => Errno::E2BIG,
        E::NoMemory => Errno::ENOMEM,
    }
}

const ATTR_SIZE: usize = 120;

struct Attr([u8; ATTR_SIZE]);

impl Attr {
    fn u32(&self, off: usize) -> u32 {
        let mut b = [0; 4];
        b.copy_from_slice(&self.0[off..off + 4]);
        u32::from_ne_bytes(b)
    }
    fn u64(&self, off: usize) -> u64 {
        let mut b = [0; 8];
        b.copy_from_slice(&self.0[off..off + 8]);
        u64::from_ne_bytes(b)
    }
    fn ptr(&self, off: usize) -> usize {
        self.u64(off) as usize
    }
}

const BPF_MAP_CREATE: i32 = 0;
const BPF_MAP_LOOKUP_ELEM: i32 = 1;
const BPF_MAP_UPDATE_ELEM: i32 = 2;
const BPF_MAP_DELETE_ELEM: i32 = 3;
const BPF_MAP_GET_NEXT_KEY: i32 = 4;
const BPF_PROG_LOAD: i32 = 5;
const BPF_OBJ_PIN: i32 = 6;
const BPF_OBJ_GET: i32 = 7;
const BPF_PROG_ATTACH: i32 = 8;
const BPF_PROG_DETACH: i32 = 9;
const BPF_PROG_TEST_RUN: i32 = 10;

const BPF_F_NO_PREALLOC: u32 = 1;
const BPF_F_ALLOW_OVERRIDE: u32 = 1;
const BPF_F_ALLOW_MULTI: u32 = 2;

pub(crate) fn sys_bpf(
    rt: &mut KernelSyscallRuntime,
    cmd: i32,
    uattr: usize,
    size: u32,
) -> Result<usize, Errno> {
    // Loading programs is privileged; there is no unprivileged mode.
    if rt.cred.euid != 0 {
        return Err(Errno::EPERM);
    }
    if size > 4096 {
        return Err(Errno::E2BIG);
    }
    let mut attr = Attr([0; ATTR_SIZE]);
    let len = (size as usize).min(ATTR_SIZE);
    uaccess::copy_from_user(uattr, &mut attr.0[..len])?;
    match cmd {
        BPF_MAP_CREATE => {
            if attr.u32(16) & !BPF_F_NO_PREALLOC != 0 {
                return Err(Errno::EINVAL);
            }
            let map =
                Map::new(attr.u32(0), attr.u32(4), attr.u32(8), attr.u32(12)).map_err(errno)?;
            let id = BPF.lock().create_map(map).map_err(errno)?;
            rt.install_bpf_fd(ObjRef::Map(id))
        }
        BPF_MAP_LOOKUP_ELEM | BPF_MAP_UPDATE_ELEM | BPF_MAP_DELETE_ELEM
        | BPF_MAP_GET_NEXT_KEY => map_elem(rt, cmd, &attr),
        BPF_PROG_LOAD => prog_load(rt, &attr),
        BPF_OBJ_PIN => obj_pin(rt, &attr),
        BPF_OBJ_GET => obj_get(rt, &attr),
        BPF_PROG_ATTACH | BPF_PROG_DETACH => prog_attach(rt, cmd == BPF_PROG_ATTACH, &attr),
        BPF_PROG_TEST_RUN => test_run(rt, uattr, &attr),
        _ => Err(Errno::EINVAL),
    }
}

fn map_elem(rt: &mut KernelSyscallRuntime, cmd: i32, attr: &Attr) -> Result<usize, Errno> {
    let id = rt.bpf_map_fd(attr.u32(0) as i32)?;
    let (key_size, value_size) = {
        let bpf = BPF.lock();
        let map = bpf.map(id).ok_or(Errno::EBADF)?;
        (map.key_size(), map.value_size())
    };
    // User memory is only touched while the registry lock is dropped.
    let mut key = vec![0u8; key_size];
    let have_key = attr.ptr(8) != 0;
    if have_key {
        uaccess::copy_from_user(attr.ptr(8), &mut key)?;
    } else if cmd != BPF_MAP_GET_NEXT_KEY {
        return Err(Errno::EFAULT);
    }
    match cmd {
        BPF_MAP_LOOKUP_ELEM => {
            let value = BPF
                .lock()
                .map_mut(id)
                .and_then(|m| m.value_mut(&key).map(|v| v.clone()))
                .ok_or(Errno::ENOENT)?;
            uaccess::copy_to_user(attr.ptr(16), &value)?;
        }
        BPF_MAP_UPDATE_ELEM => {
            let mut value = vec![0u8; value_size];
            uaccess::copy_from_user(attr.ptr(16), &mut value)?;
            BPF.lock()
                .map_mut(id)
                .ok_or(Errno::EBADF)?
                .update(&key, &value, attr.u64(24))
                .map_err(errno)?;
        }
        BPF_MAP_DELETE_ELEM => {
            BPF.lock()
                .map_mut(id)
                .ok_or(Errno::EBADF)?
                .delete(&key)
                .map_err(errno)?;
        }
        _ => {
            let next = BPF
                .lock()
                .map(id)
                .ok_or(Errno::EBADF)?
                .next_key(have_key.then_some(&key[..]))
                .map_err(errno)?;
            uaccess::copy_to_user(attr.ptr(16), &next)?;
        }
    }
    Ok(0)
}

fn prog_load(rt: &mut KernelSyscallRuntime, attr: &Attr) -> Result<usize, Errno> {
    let ptype = ProgType::from_raw(attr.u32(0)).ok_or(Errno::EINVAL)?;
    let count = attr.u32(4) as usize;
    if count == 0 || count > rusnux_bpf::insn::MAX_INSNS {
        return Err(Errno::E2BIG);
    }
    let mut raw = vec![0u8; count * 8];
    uaccess::copy_from_user(attr.ptr(8), &mut raw)?;
    let insns: Vec<Insn> = raw
        .chunks_exact(8)
        .filter_map(|c| c.try_into().ok().map(Insn::from_bytes))
        .collect();
    let maps: BTreeMap<i32, u32> = rt
        .files
        .lock()
        .fds
        .iter()
        .enumerate()
        .filter_map(|(fd, e)| match e.as_ref()?.file.private::<BpfFile>()?.0 {
            ObjRef::Map(id) => Some((fd as i32, id)),
            ObjRef::Prog(_) => None,
        })
        .collect();
    let loaded = BPF
        .lock()
        .load_program(ptype, insns, &|fd| maps.get(&fd).copied());
    match loaded {
        Ok(id) => rt.install_bpf_fd(ObjRef::Prog(id)),
        Err(Ok(e)) => Err(errno(e)),
        Err(Err(rejected)) => {
            let (level, size, buf) = (attr.u32(24), attr.u32(28) as usize, attr.ptr(32));
            if level != 0 && buf != 0 && size > 1 {
                let mut text = format!("insn {}: {}\n", rejected.pc, rejected.reason).into_bytes();
                text.truncate(size - 1);
                text.push(0);
                uaccess::copy_to_user(buf, &text)?;
            }
            Err(Errno::EACCES)
        }
    }
}

fn user_path(rt: &KernelSyscallRuntime, ptr: usize) -> Result<String, Errno> {
    Ok(absolute_path(rt, &uaccess::copy_cstr_from_user(ptr, 256)?))
}

fn on_bpffs(rt: &KernelSyscallRuntime, path: &str) -> bool {
    let parent = path.rsplit_once('/').map_or("/", |(p, _)| p);
    let parent = if parent.is_empty() { "/" } else { parent };
    rt.vfs
        .as_ref()
        .and_then(|v| v.statfs(parent).ok())
        .is_some_and(|s| s.fs_type == BPF_FS_MAGIC)
}

fn obj_pin(rt: &mut KernelSyscallRuntime, attr: &Attr) -> Result<usize, Errno> {
    let path = user_path(rt, attr.ptr(0))?;
    let obj = rt.bpf_obj_fd(attr.u32(8) as i32)?;
    if !on_bpffs(rt, &path) {
        return Err(Errno::EPERM);
    }
    rt.mac_path(&path[..path.rfind('/').unwrap_or(0).max(1)], true, &["write"])?;
    BPF.lock().get(obj);
    *PENDING_PIN.lock() = Some(obj);
    let made = rt
        .vfs
        .as_ref()
        .ok_or(Errno::ENOENT)?
        .mknod(&path, NodeKind::Regular, 0o600, 0);
    let unused = PENDING_PIN.lock().take().is_some();
    if made.is_err() || unused {
        BPF.lock().put(obj);
    }
    made.map_err(vfs_to_errno)?;
    Ok(0)
}

fn obj_get(rt: &mut KernelSyscallRuntime, attr: &Attr) -> Result<usize, Errno> {
    let path = user_path(rt, attr.ptr(0))?;
    if !on_bpffs(rt, &path) {
        return Err(Errno::EPERM);
    }
    rt.mac_path(&path, true, &["read"])?;
    let stat = rt
        .vfs
        .as_ref()
        .ok_or(Errno::ENOENT)?
        .lstat(&path)
        .map_err(vfs_to_errno)?;
    let id = stat.rdev as u32;
    let obj = match stat.rdev >> 32 {
        1 => ObjRef::Map(id),
        2 => ObjRef::Prog(id),
        _ => return Err(Errno::EINVAL),
    };
    if !BPF.lock().get(obj) {
        return Err(Errno::ENOENT);
    }
    rt.install_bpf_fd(obj)
}

fn prog_attach(
    rt: &mut KernelSyscallRuntime,
    attach: bool,
    attr: &Attr,
) -> Result<usize, Errno> {
    let cgroup = rt.cgroup_fd(attr.u32(0) as i32)?;
    let (kind, flags) = (attr.u32(8) as usize, attr.u32(12));
    let wanted = match kind {
        ATTACH_INGRESS | ATTACH_EGRESS => ProgType::CgroupSkb,
        ATTACH_SOCK_CREATE => ProgType::CgroupSock,
        _ => return Err(Errno::EINVAL),
    };
    // A zero program fd detaches the single attached program.
    let prog = if attach || attr.u32(4) != 0 {
        let id = rt.bpf_prog_fd(attr.u32(4) as i32)?;
        if BPF.lock().program(id).map(|p| p.ptype) != Some(wanted) {
            return Err(Errno::EINVAL);
        }
        Some(id)
    } else {
        None
    };
    let cg_errno = |e| match e {
        rusnux_cgroup::Error::NotFound => Errno::ENOENT,
        _ => Errno::EINVAL,
    };
    if attach {
        if flags & !(BPF_F_ALLOW_OVERRIDE | BPF_F_ALLOW_MULTI) != 0 {
            return Err(Errno::EINVAL);
        }
        let id = prog.ok_or(Errno::EINVAL)?;
        BPF.lock().get(ObjRef::Prog(id));
        let replaced =
            CGROUPS
                .lock()
                .attach_prog(cgroup, kind, id, flags & BPF_F_ALLOW_MULTI != 0);
        match replaced {
            Ok(Some(old)) => BPF.lock().put(ObjRef::Prog(old)),
            Ok(None) => {}
            Err(e) => {
                BPF.lock().put(ObjRef::Prog(id));
                return Err(cg_errno(e));
            }
        }
    } else {
        let old = CGROUPS
            .lock()
            .detach_prog(cgroup, kind, prog)
            .map_err(cg_errno)?;
        BPF.lock().put(ObjRef::Prog(old));
    }
    Ok(0)
}

fn test_run(rt: &mut KernelSyscallRuntime, uattr: usize, attr: &Attr) -> Result<usize, Errno> {
    let id = rt.bpf_prog_fd(attr.u32(0) as i32)?;
    let size = attr.u32(8) as usize;
    if size > 4096 {
        return Err(Errno::EINVAL);
    }
    let mut data = vec![0u8; size];
    if size != 0 {
        uaccess::copy_from_user(attr.ptr(16), &mut data)?;
    }
    let mut env = rt.bpf_env();
    let ctx = skb_ctx(size);
    let start = timer::uptime_ns();
    let retval = BPF.lock().run(id, &ctx, &data, &mut env) as u32;
    let duration = u32::try_from(timer::uptime_ns() - start).unwrap_or(u32::MAX);
    uaccess::write_user_val(uattr + 4, retval)?;
    uaccess::write_user_val(uattr + 36, duration)?;
    Ok(0)
}

// --- bpffs ---------------------------------------------------------------

pub(crate) const BPF_FS_MAGIC: i64 = 0xcafe_4a11_u32 as i64;

// Set only while BPF_OBJ_PIN creates its node, so mknod(2) cannot forge a pin.
static PENDING_PIN: IrqSafeSpinLock<Option<ObjRef>> = IrqSafeSpinLock::new(None);

struct Node {
    ino: u64,
    pin: Option<ObjRef>,
}

/// bpffs: directories and pinned objects, each pin holding one reference.
pub(crate) struct BpfFs {
    nodes: IrqSafeSpinLock<(u64, BTreeMap<String, Node>)>,
}

impl BpfFs {
    pub(crate) fn boxed() -> Box<Self> {
        Box::new(Self {
            nodes: IrqSafeSpinLock::new((1, BTreeMap::new())),
        })
    }

    fn stat_of(ino: u64, pin: Option<ObjRef>) -> Stat {
        let Some(obj) = pin else {
            return Stat::new(ino, NodeKind::Directory, 0o755, 0, 0);
        };
        let rdev = match obj {
            ObjRef::Map(id) => (1u64 << 32) | u64::from(id),
            ObjRef::Prog(id) => (2u64 << 32) | u64::from(id),
        };
        Stat::new(ino, NodeKind::Regular, 0o600, rdev, 0)
    }

    fn insert(&self, rel: &str, pin: Option<ObjRef>) -> Result<Stat, VfsError> {
        let rel = rel.trim_matches('/');
        let mut guard = self.nodes.lock();
        let (last, nodes) = &mut *guard;
        if let Some((parent, _)) = rel.rsplit_once('/') {
            if !nodes.get(parent).is_some_and(|n| n.pin.is_none()) {
                return Err(VfsError::NotFound);
            }
        }
        if rel.is_empty() || nodes.contains_key(rel) {
            return Err(VfsError::AlreadyExists);
        }
        if nodes.len() >= 256 {
            return Err(VfsError::NoSpace);
        }
        *last += 1;
        nodes.insert(rel.to_string(), Node { ino: *last, pin });
        Ok(Self::stat_of(*last, pin))
    }
}

impl Drop for BpfFs {
    fn drop(&mut self) {
        let pins: Vec<ObjRef> = self.nodes.lock().1.values().filter_map(|n| n.pin).collect();
        let mut bpf = BPF.lock();
        for obj in pins {
            bpf.put(obj);
        }
    }
}

impl Filesystem for BpfFs {
    fn fs_type(&self) -> &'static str {
        "bpf"
    }

    fn lookup(&self, rel_path: &str) -> Result<Stat, VfsError> {
        let rel = rel_path.trim_matches('/');
        if rel.is_empty() {
            return Ok(Self::stat_of(1, None));
        }
        let guard = self.nodes.lock();
        let node = guard.1.get(rel).ok_or(VfsError::NotFound)?;
        Ok(Self::stat_of(node.ino, node.pin))
    }

    fn mkdir(&self, rel_path: &str, _mode: u32) -> Result<Stat, VfsError> {
        self.insert(rel_path, None)
    }

    fn mknod(
        &self,
        rel_path: &str,
        _kind: NodeKind,
        _mode: u32,
        _rdev: u64,
    ) -> Result<Stat, VfsError> {
        let pin = PENDING_PIN.lock().take().ok_or(VfsError::PermissionDenied)?;
        let made = self.insert(rel_path, Some(pin));
        if made.is_err() {
            // Hand the reference back to the caller.
            *PENDING_PIN.lock() = Some(pin);
        }
        made
    }

    fn unlink(&self, rel_path: &str) -> Result<(), VfsError> {
        let rel = rel_path.trim_matches('/');
        let pin = {
            let mut guard = self.nodes.lock();
            if guard.1.get(rel).ok_or(VfsError::NotFound)?.pin.is_none() {
                return Err(VfsError::IsADirectory);
            }
            guard.1.remove(rel).and_then(|n| n.pin)
        };
        if let Some(obj) = pin {
            BPF.lock().put(obj);
        }
        Ok(())
    }

    fn rmdir(&self, rel_path: &str) -> Result<(), VfsError> {
        let rel = rel_path.trim_matches('/');
        let prefix = format!("{rel}/");
        let mut guard = self.nodes.lock();
        if guard.1.get(rel).ok_or(VfsError::NotFound)?.pin.is_some() {
            return Err(VfsError::NotADirectory);
        }
        if guard.1.keys().any(|k| k.starts_with(&prefix)) {
            return Err(VfsError::NotEmpty);
        }
        guard.1.remove(rel);
        Ok(())
    }

    fn read(&self, _rel_path: &str, _offset: u64, _buf: &mut [u8]) -> Result<usize, VfsError> {
        Err(VfsError::PermissionDenied)
    }

    fn write(&self, _rel_path: &str, _offset: u64, _buf: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::PermissionDenied)
    }

    fn ioctl(&self, _rel_path: &str, _cmd: u32, _arg: usize) -> Result<isize, VfsError> {
        Err(VfsError::NotSupported)
    }

    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let rel = rel_path.trim_matches('/');
        let guard = self.nodes.lock();
        Ok(guard
            .1
            .iter()
            .filter_map(|(path, node)| {
                let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
                (parent == rel).then(|| DirEntry {
                    ino: node.ino,
                    kind: Self::stat_of(node.ino, node.pin).kind,
                    name: name.to_string(),
                })
            })
            .collect())
    }

    fn statfs(&self) -> Result<VfsStatFs, VfsError> {
        Ok(VfsStatFs {
            fs_type: BPF_FS_MAGIC,
            block_size: 4096,
            namelen: 255,
            ..VfsStatFs::default()
        })
    }
}
