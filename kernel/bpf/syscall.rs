//! `bpf(2)`: maps, programs and their descriptors.

use crate::{cgroup, inode, Env, Insn, Map, ObjRef, ProgType, Registry};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use rusnux_arch::timer;
use rusnux_cgroup::CGROUPS;
use rusnux_fs::internal::Current;
use rusnux_linux::file::alloc_file;
use rusnux_linux::fs::{File, FileContext, FileOperations};
use rusnux_linux::uaccess;
use rusnux_locking::IrqSafeSpinLock;
use rusnux_printk::log_info;
use rusnux_uapi::asm_generic::fcntl::FD_CLOEXEC;
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::Stat;

/// Every loaded map and program.
pub static BPF: IrqSafeSpinLock<Registry> = IrqSafeSpinLock::new(Registry::new());

/// What `bpf(2)` needs of the calling task beyond [`Current`].
pub trait BpfHost: Current {
    /// Effective group id.
    fn egid(&self) -> u32;
}

/// The kernel facts a run exposes to its program.
#[derive(Clone, Copy, Default)]
pub struct RunEnv {
    /// `tgid << 32 | pid` of the current task.
    pub pid_tgid: u64,
    /// `gid << 32 | uid` of the current task.
    pub uid_gid: u64,
    /// Cgroup v2 id.
    pub cgroup: u64,
    /// Cookie of the socket being filtered.
    pub cookie: u64,
    /// Owner of the socket being filtered.
    pub sock_uid: u32,
}

impl RunEnv {
    /// The environment of a program run by the calling task.
    pub fn current<C: BpfHost>(cx: &C) -> Self {
        Self {
            pid_tgid: (cx.current_pid() << 32) | cx.tid(),
            uid_gid: (u64::from(cx.egid()) << 32) | u64::from(cx.euid()),
            cgroup: CGROUPS.lock().v2_node(cx.current_pid()),
            cookie: 0,
            sock_uid: cx.euid(),
        }
    }
}

impl Env for RunEnv {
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

/// Takes a reference on the socket filter program behind `fd`.
pub fn socket_filter_get<C: Current>(cx: &C, fd: i32) -> Result<u32, Errno> {
    let id = prog_fd(cx, fd)?;
    let mut bpf = BPF.lock();
    if bpf.program(id).map(|p| p.ptype) != Some(ProgType::SocketFilter) {
        return Err(Errno::EINVAL);
    }
    bpf.get(ObjRef::Prog(id));
    Ok(id)
}

/// Drops a reference on a program.
pub fn prog_put(id: u32) {
    BPF.lock().put(ObjRef::Prog(id));
}

/// How many bytes of a datagram socket filter `prog` keeps.
pub fn sk_filter(prog: u32, mut env: RunEnv, data: &[u8]) -> usize {
    let ctx = cgroup::skb_ctx(data.len());
    (BPF.lock().run(prog, &ctx, data, &mut env) as u32 as usize).min(data.len())
}

/// The map or program behind `fd`.
pub(crate) fn obj_fd<C: Current>(cx: &C, fd: i32) -> Result<ObjRef, Errno> {
    let file = cx.fdget(fd)?.file;
    file.private::<BpfFile>()
        .map(|bpf| bpf.0)
        .ok_or(Errno::EINVAL)
}

fn map_fd<C: Current>(cx: &C, fd: i32) -> Result<u32, Errno> {
    match obj_fd(cx, fd)? {
        ObjRef::Map(id) => Ok(id),
        ObjRef::Prog(_) => Err(Errno::EINVAL),
    }
}

/// The program behind `fd`.
pub(crate) fn prog_fd<C: Current>(cx: &C, fd: i32) -> Result<u32, Errno> {
    match obj_fd(cx, fd)? {
        ObjRef::Prog(id) => Ok(id),
        ObjRef::Map(_) => Err(Errno::EINVAL),
    }
}

/// A new descriptor that takes over one reference to `obj`.
pub(crate) fn new_fd<C: Current>(cx: &mut C, obj: ObjRef) -> Result<usize, Errno> {
    let file = alloc_file(BpfFile(obj), None, 0);
    cx.fd_install(file, FD_CLOEXEC)
        .and_then(|fd| usize::try_from(fd).map_err(|_| Errno::EBADF))
}

/// The open file of a map or program, holding one reference to it.
struct BpfFile(ObjRef);

impl<C: FileContext> FileOperations<C> for BpfFile {
    fn poll(&self, _file: &File<C>, _cx: &mut C, _requested: i16) -> i16 {
        0
    }

    fn getattr(&self, _file: &File<C>, _cx: &mut C, fd: i32, stat: &mut Stat) -> Result<(), Errno> {
        let fd_ino = u64::try_from(fd).map_err(|_| Errno::EBADF)?;
        stat.st_ino = 4400 + fd_ino;
        stat.st_mode = 0o100_600;
        Ok(())
    }

    fn release(&self, _file: &File<C>, _cx: &mut C, _put: &mut Vec<alloc::sync::Arc<File<C>>>) {
        BPF.lock().put(self.0);
    }
}

fn errno(e: crate::BpfError) -> Errno {
    use crate::BpfError as E;
    match e {
        E::Invalid => Errno::EINVAL,
        E::NotFound => Errno::ENOENT,
        E::Exists => Errno::EEXIST,
        E::TooBig => Errno::E2BIG,
        E::NoMemory => Errno::ENOMEM,
    }
}

const ATTR_SIZE: usize = 120;

/// The leading bytes of `union bpf_attr`.
pub(crate) struct Attr([u8; ATTR_SIZE]);

impl Attr {
    pub(crate) fn u32(&self, off: usize) -> u32 {
        let mut b = [0; 4];
        b.copy_from_slice(&self.0[off..off + 4]);
        u32::from_ne_bytes(b)
    }
    fn u64(&self, off: usize) -> u64 {
        let mut b = [0; 8];
        b.copy_from_slice(&self.0[off..off + 8]);
        u64::from_ne_bytes(b)
    }
    pub(crate) fn ptr(&self, off: usize) -> usize {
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

/// `bpf(2)`.
pub fn sys_bpf<C: BpfHost>(rt: &mut C, cmd: i32, uattr: usize, size: u32) -> Result<usize, Errno> {
    // Loading programs is privileged; there is no unprivileged mode.
    if rt.euid() != 0 {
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
            new_fd(rt, ObjRef::Map(id))
        }
        BPF_MAP_LOOKUP_ELEM | BPF_MAP_UPDATE_ELEM | BPF_MAP_DELETE_ELEM | BPF_MAP_GET_NEXT_KEY => {
            map_elem(rt, cmd, &attr)
        }
        BPF_PROG_LOAD => prog_load(rt, &attr),
        BPF_OBJ_PIN => inode::obj_pin(rt, &attr),
        BPF_OBJ_GET => inode::obj_get(rt, &attr),
        BPF_PROG_ATTACH | BPF_PROG_DETACH => cgroup::prog_attach(rt, cmd == BPF_PROG_ATTACH, &attr),
        BPF_PROG_TEST_RUN => test_run(rt, uattr, &attr),
        _ => Err(Errno::EINVAL),
    }
}

fn map_elem<C: Current>(rt: &mut C, cmd: i32, attr: &Attr) -> Result<usize, Errno> {
    let id = map_fd(rt, i32::try_from(attr.u32(0)).map_err(|_| Errno::EBADF)?)?;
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

fn prog_load<C: Current>(rt: &mut C, attr: &Attr) -> Result<usize, Errno> {
    let ptype = ProgType::from_raw(attr.u32(0)).ok_or(Errno::EINVAL)?;
    let count = attr.u32(4) as usize;
    if count == 0 || count > crate::insn::MAX_INSNS {
        return Err(Errno::E2BIG);
    }
    let mut raw = vec![0u8; count * 8];
    uaccess::copy_from_user(attr.ptr(8), &mut raw)?;
    let insns: Vec<Insn> = raw
        .chunks_exact(8)
        .filter_map(|c| c.try_into().ok().map(Insn::from_bytes))
        .collect();
    let maps: BTreeMap<i32, u32> = rt
        .files()
        .lock()
        .fds
        .iter()
        .enumerate()
        .filter_map(|(fd, e)| match e.as_ref()?.file.private::<BpfFile>()?.0 {
            ObjRef::Map(id) => Some((i32::try_from(fd).ok()?, id)),
            ObjRef::Prog(_) => None,
        })
        .collect();
    let loaded = BPF
        .lock()
        .load_program(ptype, insns, &|fd| maps.get(&fd).copied());
    match loaded {
        Ok(id) => new_fd(rt, ObjRef::Prog(id)),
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

fn test_run<C: BpfHost>(rt: &mut C, uattr: usize, attr: &Attr) -> Result<usize, Errno> {
    let id = prog_fd(rt, i32::try_from(attr.u32(0)).map_err(|_| Errno::EBADF)?)?;
    let size = attr.u32(8) as usize;
    if size > 4096 {
        return Err(Errno::EINVAL);
    }
    let mut data = vec![0u8; size];
    if size != 0 {
        uaccess::copy_from_user(attr.ptr(16), &mut data)?;
    }
    let mut env = RunEnv::current(rt);
    let ctx = cgroup::skb_ctx(size);
    let start = timer::uptime_ns();
    let retval = BPF.lock().run(id, &ctx, &data, &mut env) as u32;
    let duration = u32::try_from(timer::uptime_ns() - start).unwrap_or(u32::MAX);
    uaccess::write_user_val(uattr + 4, retval)?;
    uaccess::write_user_val(uattr + 36, duration)?;
    Ok(0)
}
