//! Socket filtering of `AF_INET` sockets (Linux `net/core/filter.c`). The
//! programs themselves run behind [`NetHost`].

use crate::inet::InetAddr;
use crate::socket::{net_to_errno, NetHost, INET_SOCKS};
use alloc::collections::BTreeMap;
use rusnux_lib::global::Global;
use rusnux_uapi::errno::Errno;

/// What programs may ask about one socket.
#[derive(Clone, Copy, Debug, Default)]
pub struct SockMeta {
    /// Stable identifier.
    pub cookie: u64,
    /// Cgroup of the creator.
    pub cgroup: u64,
    /// User that created it.
    pub uid: u32,
    /// Attached socket filter program.
    pub filter: Option<u32>,
}

/// Filter state by socket slot.
pub static INET_META: Global<BTreeMap<usize, SockMeta>> = Global::new(BTreeMap::new);

/// Records the owner of a new socket.
pub(crate) fn sk_alloc<C: NetHost>(cx: &mut C, sk: usize) {
    let (cookie, cgroup, uid) = cx.sk_owner();
    let meta = SockMeta {
        cookie,
        cgroup,
        uid,
        filter: None,
    };
    let old = INET_META.lock().insert(sk, meta).and_then(|m| m.filter);
    if let Some(prog) = old {
        cx.bpf_prog_put(prog);
    }
}

/// Frees the state of a socket slot once the socket is gone.
pub(crate) fn sk_free<C: NetHost>(cx: &mut C, sk: usize) {
    if INET_SOCKS.lock().is_open(sk) {
        return;
    }
    let filter = INET_META.lock().remove(&sk).and_then(|m| m.filter);
    if let Some(prog) = filter {
        cx.bpf_prog_put(prog);
    }
}

/// `SO_ATTACH_BPF` with the program descriptor in `value`.
pub(crate) fn sk_attach_bpf<C: NetHost>(cx: &mut C, sk: usize, value: &[u8]) -> Result<(), Errno> {
    let fd = value
        .get(..4)
        .and_then(|v| v.try_into().ok())
        .map(i32::from_ne_bytes)
        .ok_or(Errno::EINVAL)?;
    let prog = cx.bpf_prog_get(fd)?;
    let old = INET_META.lock().entry(sk).or_default().filter.replace(prog);
    if let Some(old) = old {
        cx.bpf_prog_put(old);
    }
    Ok(())
}

/// `SO_DETACH_FILTER`.
pub(crate) fn sk_detach_filter<C: NetHost>(cx: &mut C, sk: usize) -> Result<(), Errno> {
    let old = INET_META.lock().entry(sk).or_default().filter.take();
    cx.bpf_prog_put(old.ok_or(Errno::ENOENT)?);
    Ok(())
}

/// `SO_COOKIE`.
pub(crate) fn sock_cookie(sk: usize) -> u64 {
    INET_META.lock().get(&sk).map_or(0, |m| m.cookie)
}

/// Sends through the egress programs of the sender and the filters of each
/// receiver.
pub(crate) fn sk_send<C: NetHost>(
    cx: &mut C,
    sk: usize,
    data: &[u8],
    dest: Option<InetAddr>,
    flags: i32,
) -> Result<usize, Errno> {
    let meta = INET_META.lock().get(&sk).copied();
    if let Some(meta) = meta {
        cx.bpf_skb_egress(&meta, data)?;
    }
    let metas = INET_META.lock();
    INET_SOCKS
        .lock()
        .sendto_filtered(sk, data, dest, flags, &mut |to, bytes| {
            metas
                .get(&to)
                .map_or(bytes.len(), |meta| C::bpf_deliver_len(meta, bytes))
        })
        .map_err(net_to_errno)
}
