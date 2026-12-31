//! Programs attached to cgroups.

use crate::syscall::{prog_fd, Attr, RunEnv, BPF};
use crate::{ObjRef, ProgType, CTX_SIZE};
use rusnux_cgroup::{CGROUP2_SUPER_MAGIC, CGROUPS};
use rusnux_fs::internal::Current;
use rusnux_fs::namespace::vfs_to_errno;
use rusnux_linux::vfs::NodeKind;
use rusnux_uapi::errno::Errno;

const ATTACH_INGRESS: usize = 0;
const ATTACH_EGRESS: usize = 1;
const ATTACH_SOCK_CREATE: usize = 2;

const BPF_F_ALLOW_OVERRIDE: u32 = 1;
const BPF_F_ALLOW_MULTI: u32 = 2;

/// The `__sk_buff` of a datagram of `len` bytes.
pub(crate) fn skb_ctx(len: usize) -> [u8; CTX_SIZE] {
    let mut ctx = [0u8; CTX_SIZE];
    ctx[0..4].copy_from_slice(&(len as u32).to_le_bytes());
    ctx[16..20].copy_from_slice(&u32::from(0x0800u16.to_be()).to_le_bytes());
    ctx[40..44].copy_from_slice(&1u32.to_le_bytes()); // ifindex of lo
    ctx
}

// Every program of `kind` that applies to the cgroup of `env` must accept.
fn run_all(kind: usize, mut env: RunEnv, ctx: &[u8], data: &[u8]) -> bool {
    let progs = CGROUPS.lock().effective_progs(env.cgroup, kind);
    let mut bpf = BPF.lock();
    progs
        .into_iter()
        .all(|prog| bpf.run(prog, ctx, data, &mut env) & 1 != 0)
}

/// Runs the ingress programs of the receiving socket's cgroup.
///
/// Packets seen by programs are the transport payload; no IP or UDP headers
/// are synthesised.
pub fn run_ingress(env: RunEnv, data: &[u8]) -> bool {
    run_all(ATTACH_INGRESS, env, &skb_ctx(data.len()), data)
}

/// Runs the egress programs of the sending socket's cgroup.
pub fn run_egress(env: RunEnv, data: &[u8]) -> Result<(), Errno> {
    if run_all(ATTACH_EGRESS, env, &skb_ctx(data.len()), data) {
        Ok(())
    } else {
        Err(Errno::EPERM)
    }
}

/// Runs the socket-create programs of the caller's cgroup.
pub fn run_sock_create(env: RunEnv, family: i32, ty: i32, protocol: i32) -> Result<(), Errno> {
    let mut ctx = [0u8; CTX_SIZE];
    ctx[4..8].copy_from_slice(&family.to_le_bytes());
    ctx[8..12].copy_from_slice(&ty.to_le_bytes());
    ctx[12..16].copy_from_slice(&protocol.to_le_bytes());
    if run_all(ATTACH_SOCK_CREATE, env, &ctx, &[]) {
        Ok(())
    } else {
        Err(Errno::EPERM)
    }
}

/// Releases the programs of a removed cgroup.
pub fn offline(progs: alloc::vec::Vec<u32>) {
    let mut bpf = BPF.lock();
    for prog in progs {
        bpf.put(ObjRef::Prog(prog));
    }
}

// The cgroup behind a directory fd of a cgroup2 mount.
fn cgroup_fd<C: Current>(cx: &C, fd: i32) -> Result<u64, Errno> {
    let file = cx.fget(fd)?;
    let path = file.vfs_path().ok_or(Errno::EBADF)?;
    let vfs = cx.vfs().ok_or(Errno::EBADF)?;
    let magic = vfs.statfs(path).map_err(vfs_to_errno)?.fs_type;
    let stat = vfs.stat(path).map_err(vfs_to_errno)?;
    if magic != CGROUP2_SUPER_MAGIC || stat.kind != NodeKind::Directory {
        return Err(Errno::EBADF);
    }
    Ok(stat.ino >> 8)
}

/// `BPF_PROG_ATTACH` and `BPF_PROG_DETACH`.
pub(crate) fn prog_attach<C: Current>(
    rt: &mut C,
    attach: bool,
    attr: &Attr,
) -> Result<usize, Errno> {
    let cgroup = cgroup_fd(rt, i32::try_from(attr.u32(0)).map_err(|_| Errno::EBADF)?)?;
    let (kind, flags) = (attr.u32(8) as usize, attr.u32(12));
    let wanted = match kind {
        ATTACH_INGRESS | ATTACH_EGRESS => ProgType::CgroupSkb,
        ATTACH_SOCK_CREATE => ProgType::CgroupSock,
        _ => return Err(Errno::EINVAL),
    };
    // A zero program fd detaches the single attached program.
    let prog = if attach || attr.u32(4) != 0 {
        let id = prog_fd(rt, i32::try_from(attr.u32(4)).map_err(|_| Errno::EBADF)?)?;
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
        let replaced = CGROUPS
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
