use rusnux_linux::uio;
use rusnux_linux::uaccess;
use crate::scm;
use crate::socket::{
    accept_flags, install_socket, socket_ioctl, NetHost,
    SocketLabel, UNIX_OBJECT,
};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::mem::size_of;
use rusnux_lib::global::Global;
use rusnux_lib::kfifo::ByteRing;
use rusnux_linux::fs::{File, FileOperations, POLLIN, POLLOUT};
use rusnux_linux::net::{MsgHdr, ProtoOps, RecvMsg};
use rusnux_uapi::asm_generic::poll::POLLHUP;
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::Stat;

/// Maximum number of concurrent `AF_UNIX` sockets.
pub const MAX_UNIX_SOCKS: usize = 16;
/// Stream ring buffer capacity per `AF_UNIX` socket.
pub const UNIX_BUF_CAP: usize = 256;
/// Maximum `sun_path` length in bytes.
pub const MAX_UNIX_PATH: usize = 108;
/// Maximum queued pending connections on a listening `AF_UNIX` socket.
pub const MAX_ACCEPT_QUEUE: usize = 4;
const INIT_NET_NS: u32 = 4_026_531_992;

const AF_UNIX: i32 = 1;
const SOCK_STREAM: i32 = 1;
const SOCK_DGRAM: i32 = 2;

const SHUT_RD: i32 = 0;
const SHUT_WR: i32 = 1;
const SHUT_RDWR: i32 = 2;

const MSG_PEEK: i32 = 0x02;
const MSG_TRUNC: i32 = 0x20;
const MSG_DONTWAIT: i32 = 0x40;
const MSG_NOSIGNAL: i32 = 0x4000;

/// Control message truncation flag returned in `msghdr::msg_flags`.
pub const MSG_CTRUNC: i32 = 0x08;
/// Mark file descriptors received via `SCM_RIGHTS` as `FD_CLOEXEC`.
pub const MSG_CMSG_CLOEXEC: i32 = 0x4000_0000;

/// Socket-level option / control-message level (`SOL_SOCKET`).
pub const SOL_SOCKET: i32 = 1;
/// Ancillary control message type carrying file descriptors (`SCM_RIGHTS`).
pub const SCM_RIGHTS: i32 = 1;
/// Maximum number of file descriptors accepted in a single `SCM_RIGHTS` message.
pub const SCM_MAX_FD: usize = 16;
/// Byte alignment for AArch64 `struct cmsghdr` records.
pub const CMSG_ALIGN: usize = 8;

/// ABI-exact AArch64 `struct cmsghdr` (16 bytes, 8-byte aligned).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CmsgHdr {
    /// Total length of the control message including header.
    pub cmsg_len: usize,
    /// Originating protocol level (`SOL_SOCKET`).
    pub cmsg_level: i32,
    /// Protocol-specific type (`SCM_RIGHTS`).
    pub cmsg_type: i32,
}

/// Rounds a control-message length up to [`CMSG_ALIGN`] bytes.
pub const fn cmsg_align(len: usize) -> usize {
    len.saturating_add(CMSG_ALIGN - 1) & !(CMSG_ALIGN - 1)
}

const SO_REUSEADDR: i32 = 2;
const SO_TYPE: i32 = 3;
const SO_ERROR: i32 = 4;
const SO_SNDBUF: i32 = 7;
const SO_RCVBUF: i32 = 8;
const SO_KEEPALIVE: i32 = 9;
const SO_PASSCRED: i32 = 16;
const SO_ACCEPTCONN: i32 = 30;
const SO_PROTOCOL: i32 = 38;
const SO_DOMAIN: i32 = 39;

const MAX_DGRAM_QUEUE: usize = 8;
const MAX_UNIX_DGRAM: usize = 4096;

/// Return tuple of `UnixSocketTable::recvfrom_with_fds`: `(bytes, peer_path, fds)`.
pub type UnixRecvWithFds<F> = Result<(usize, Option<Vec<u8>>, Vec<F>), Errno>;

struct UnixDgram<F> {
    src: Option<Vec<u8>>,
    data: Vec<u8>,
    fds: Vec<F>,
}

enum UnixSockState<F> {
    Unbound,
    Bound {
        path: Vec<u8>,
    },
    Listening {
        path: Vec<u8>,
        accept_queue: Vec<usize>,
    },
    Connected {
        peer: Option<usize>,
        rx: ByteRing,
        rx_len: usize,
        rx_fds: Vec<Vec<F>>,
    },
    Dgram {
        path: Option<Vec<u8>>,
        peer_slot: Option<usize>,
        peer_path: Option<Vec<u8>>,
        queue: Vec<UnixDgram<F>>,
    },
}

struct UnixSockEntry<F> {
    sock_type: i32,
    local_path: Option<Vec<u8>>,
    peer_path: Option<Vec<u8>>,
    shut_rd: bool,
    shut_wr: bool,
    nonblock: bool,
    reuseaddr: bool,
    keepalive: bool,
    passcred: bool,
    rcvbuf: u32,
    sndbuf: u32,
    so_error: i32,
    state: UnixSockState<F>,
    netns: u32,
}

/// Bounded in-kernel `AF_UNIX` socket table supporting `SOCK_STREAM` and `SOCK_DGRAM`.
pub struct UnixSocketTable<F> {
    slots: Vec<Option<UnixSockEntry<F>>>,
    /// Network namespace of the active process; scopes abstract names.
    pub netns: u32,
}

// Filesystem socket names are shared by all network namespaces, abstract
// names (leading NUL) are not.
fn visible<F>(entry: &UnixSockEntry<F>, netns: u32, path: &[u8]) -> bool {
    path.first() != Some(&0) || entry.netns == netns
}

impl<F> Default for UnixSocketTable<F> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F> UnixSocketTable<F> {
    /// Allocates an empty socket table with capacity for `MAX_UNIX_SOCKS` sockets.
    pub fn new() -> Self {
        let mut slots = Vec::with_capacity(MAX_UNIX_SOCKS);
        for _ in 0..MAX_UNIX_SOCKS {
            slots.push(None);
        }
        Self {
            slots,
            netns: INIT_NET_NS,
        }
    }

    fn alloc_slot(&mut self, sock_type: i32, state: UnixSockState<F>) -> Result<usize, Errno> {
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(UnixSockEntry {
                    sock_type,
                    local_path: None,
                    peer_path: None,
                    shut_rd: false,
                    shut_wr: false,
                    nonblock: false,
                    reuseaddr: false,
                    keepalive: false,
                    passcred: false,
                    rcvbuf: UNIX_BUF_CAP as u32,
                    sndbuf: UNIX_BUF_CAP as u32,
                    so_error: 0,
                    state,
                    netns: self.netns,
                });
                return Ok(i);
            }
        }
        Err(Errno::EMFILE)
    }

    /// Creates an unbound `AF_UNIX` `SOCK_STREAM` socket and returns its slot ID.
    pub fn create(&mut self) -> Result<usize, Errno> {
        self.create_with_type(SOCK_STREAM)
    }

    /// Creates an unbound `AF_UNIX` socket with type `SOCK_STREAM` or `SOCK_DGRAM`.
    pub fn create_with_type(&mut self, sock_type: i32) -> Result<usize, Errno> {
        match sock_type {
            SOCK_STREAM => self.alloc_slot(SOCK_STREAM, UnixSockState::Unbound),
            SOCK_DGRAM => self.alloc_slot(
                SOCK_DGRAM,
                UnixSockState::Dgram {
                    path: None,
                    peer_slot: None,
                    peer_path: None,
                    queue: Vec::new(),
                },
            ),
            _ => Err(Errno::EPROTONOSUPPORT),
        }
    }

    /// Creates a connected pair of `AF_UNIX` `SOCK_STREAM` sockets.
    pub fn create_pair(&mut self) -> Result<(usize, usize), Errno> {
        self.create_pair_with_type(SOCK_STREAM)
    }

    /// Creates a connected pair of `AF_UNIX` sockets (`SOCK_STREAM` or `SOCK_DGRAM`).
    pub fn create_pair_with_type(&mut self, sock_type: i32) -> Result<(usize, usize), Errno> {
        match sock_type {
            SOCK_STREAM => {
                let a = self.alloc_slot(
                    SOCK_STREAM,
                    UnixSockState::Connected {
                        peer: None,
                        rx: ByteRing::new(UNIX_BUF_CAP),
                        rx_len: 0,
                        rx_fds: Vec::new(),
                    },
                )?;
                let b = match self.alloc_slot(
                    SOCK_STREAM,
                    UnixSockState::Connected {
                        peer: Some(a),
                        rx: ByteRing::new(UNIX_BUF_CAP),
                        rx_len: 0,
                        rx_fds: Vec::new(),
                    },
                ) {
                    Ok(idx) => idx,
                    Err(e) => {
                        self.slots[a] = None;
                        return Err(e);
                    }
                };
                if let Some(Some(UnixSockEntry {
                    state: UnixSockState::Connected { peer, .. },
                    ..
                })) = self.slots.get_mut(a)
                {
                    *peer = Some(b);
                }
                Ok((a, b))
            }
            SOCK_DGRAM => {
                let a = self.alloc_slot(
                    SOCK_DGRAM,
                    UnixSockState::Dgram {
                        path: None,
                        peer_slot: None,
                        peer_path: None,
                        queue: Vec::new(),
                    },
                )?;
                let b = match self.alloc_slot(
                    SOCK_DGRAM,
                    UnixSockState::Dgram {
                        path: None,
                        peer_slot: Some(a),
                        peer_path: None,
                        queue: Vec::new(),
                    },
                ) {
                    Ok(idx) => idx,
                    Err(e) => {
                        self.slots[a] = None;
                        return Err(e);
                    }
                };
                if let Some(Some(UnixSockEntry {
                    state: UnixSockState::Dgram { peer_slot, .. },
                    ..
                })) = self.slots.get_mut(a)
                {
                    *peer_slot = Some(b);
                }
                Ok((a, b))
            }
            _ => Err(Errno::EPROTONOSUPPORT),
        }
    }

    /// Returns the socket type (`SOCK_STREAM` or `SOCK_DGRAM`) of slot `id`.
    pub fn sock_type(&self, id: usize) -> Result<i32, Errno> {
        self.slots
            .get(id)
            .and_then(|s| s.as_ref())
            .map(|e| e.sock_type)
            .ok_or(Errno::EBADF)
    }

    /// Frees the slot of socket `id`, detaching its peer.
    pub fn close(&mut self, id: usize) {
        let _ = self.close_take_fds(id);
    }

    /// [`Self::close`], returning the unreceived ancillary files for the
    /// caller to release.
    pub fn close_take_fds(&mut self, id: usize) -> Vec<F> {
        let mut drained = Vec::new();
        let mut work = alloc::vec![id];
        while let Some(cur_id) = work.pop() {
            let mut peer_to_detach: Option<usize> = None;
            let mut pending: Vec<usize> = Vec::new();
            let drop_slot = if let Some(Some(s)) = self.slots.get_mut(cur_id) {
                match &mut s.state {
                    UnixSockState::Connected { peer, rx_fds, .. } => {
                        peer_to_detach = *peer;
                        for batch in rx_fds.drain(..) {
                            drained.extend(batch);
                        }
                    }
                    UnixSockState::Dgram {
                        peer_slot, queue, ..
                    } => {
                        peer_to_detach = *peer_slot;
                        for mut dg in queue.drain(..) {
                            drained.append(&mut dg.fds);
                        }
                    }
                    UnixSockState::Listening { accept_queue, .. } => {
                        pending = core::mem::take(accept_queue);
                    }
                    UnixSockState::Unbound | UnixSockState::Bound { .. } => {}
                }
                true
            } else {
                false
            };
            if drop_slot {
                self.slots[cur_id] = None;
                if let Some(pid) = peer_to_detach {
                    if let Some(Some(entry)) = self.slots.get_mut(pid) {
                        match &mut entry.state {
                            UnixSockState::Connected { peer, .. } => {
                                if *peer == Some(cur_id) {
                                    *peer = None;
                                }
                            }
                            UnixSockState::Dgram { peer_slot, .. } => {
                                if *peer_slot == Some(cur_id) {
                                    *peer_slot = None;
                                }
                            }
                            _ => {}
                        }
                    }
                }
                work.extend(pending);
            }
        }
        drained
    }

    /// Binds an unbound socket to a filesystem or abstract-namespace path.
    pub fn bind(&mut self, id: usize, path: &[u8]) -> Result<(), Errno> {
        if path.is_empty() || path.len() > MAX_UNIX_PATH {
            return Err(Errno::EINVAL);
        }
        let sock_type = self
            .slots
            .get(id)
            .and_then(|s| s.as_ref())
            .map(|e| e.sock_type)
            .ok_or(Errno::EBADF)?;
        for (i, slot) in self.slots.iter().enumerate() {
            if i == id {
                continue;
            }
            if let Some(s) = slot {
                if s.sock_type != sock_type || !visible(s, self.netns, path) {
                    continue;
                }
                let bound = match &s.state {
                    UnixSockState::Bound { path: p }
                    | UnixSockState::Listening { path: p, .. }
                    | UnixSockState::Dgram { path: Some(p), .. } => p.as_slice() == path,
                    _ => s.local_path.as_deref() == Some(path),
                };
                if bound {
                    return Err(Errno::EADDRINUSE);
                }
            }
        }
        let Some(Some(s)) = self.slots.get_mut(id) else {
            return Err(Errno::EBADF);
        };
        match &mut s.state {
            UnixSockState::Unbound => {
                s.local_path = Some(path.to_vec());
                s.state = UnixSockState::Bound {
                    path: path.to_vec(),
                };
                Ok(())
            }
            UnixSockState::Dgram { path: dp, .. } => {
                if dp.is_some() {
                    return Err(Errno::EINVAL);
                }
                *dp = Some(path.to_vec());
                s.local_path = Some(path.to_vec());
                Ok(())
            }
            _ => Err(Errno::EINVAL),
        }
    }

    /// Transitions a bound `SOCK_STREAM` socket into the listening state.
    pub fn listen(&mut self, id: usize, _backlog: i32) -> Result<(), Errno> {
        let Some(Some(s)) = self.slots.get_mut(id) else {
            return Err(Errno::EBADF);
        };
        if s.sock_type != SOCK_STREAM {
            return Err(Errno::EOPNOTSUPP);
        }
        let path = match &s.state {
            UnixSockState::Bound { path } => path.clone(),
            UnixSockState::Listening { .. } => return Ok(()),
            _ => return Err(Errno::EINVAL),
        };
        s.state = UnixSockState::Listening {
            path,
            accept_queue: Vec::new(),
        };
        Ok(())
    }

    /// Connects a client socket to the peer bound at `path`.
    ///
    /// For `SOCK_DGRAM`, records the default destination address cleanly.
    pub fn connect(&mut self, client_id: usize, path: &[u8]) -> Result<(), Errno> {
        if path.is_empty() || path.len() > MAX_UNIX_PATH {
            return Err(Errno::EINVAL);
        }
        let (client_type, client_local) = match self.slots.get(client_id) {
            Some(Some(c)) => {
                match c.state {
                    UnixSockState::Connected { .. } => return Err(Errno::EISCONN),
                    UnixSockState::Listening { .. } => return Err(Errno::EINVAL),
                    _ => {}
                }
                (c.sock_type, c.local_path.clone())
            }
            _ => return Err(Errno::EBADF),
        };
        if client_type == SOCK_DGRAM {
            let netns = self.netns;
            let exists = self.slots.iter().any(|slot| {
                slot.as_ref().is_some_and(|e| visible(e, netns, path)) &&
                matches!(
                    slot,
                    Some(UnixSockEntry {
                        state: UnixSockState::Dgram { path: Some(p), .. },
                        ..
                    }) if p.as_slice() == path
                )
            });
            if !exists {
                return Err(Errno::ECONNREFUSED);
            }
            if let Some(Some(c)) = self.slots.get_mut(client_id) {
                c.peer_path = Some(path.to_vec());
                if let UnixSockState::Dgram { peer_path, .. } = &mut c.state {
                    *peer_path = Some(path.to_vec());
                }
            }
            return Ok(());
        }

        let listener_id = self
            .slots
            .iter()
            .position(|slot| {
                slot.as_ref().is_some_and(|e| visible(e, self.netns, path)) && matches!(
                    slot,
                    Some(UnixSockEntry {
                        state: UnixSockState::Listening { path: p, .. },
                        ..
                    }) if p.as_slice() == path
                )
            })
            .ok_or(Errno::ECONNREFUSED)?;

        // Check accept queue capacity before allocating server-side socket.
        let qfull = matches!(
            self.slots.get(listener_id),
            Some(Some(UnixSockEntry {
                state: UnixSockState::Listening { accept_queue, .. },
                ..
            })) if accept_queue.len() >= MAX_ACCEPT_QUEUE
        );
        if qfull {
            return Err(Errno::EAGAIN);
        }
        let server_id = self.alloc_slot(
            SOCK_STREAM,
            UnixSockState::Connected {
                peer: Some(client_id),
                rx: ByteRing::new(UNIX_BUF_CAP),
                rx_len: 0,
                rx_fds: Vec::new(),
            },
        )?;
        if let Some(Some(srv)) = self.slots.get_mut(server_id) {
            srv.local_path = Some(path.to_vec());
            srv.peer_path = client_local;
        }
        if let Some(Some(c)) = self.slots.get_mut(client_id) {
            c.peer_path = Some(path.to_vec());
            c.state = UnixSockState::Connected {
                peer: Some(server_id),
                rx: ByteRing::new(UNIX_BUF_CAP),
                rx_len: 0,
                rx_fds: Vec::new(),
            };
        }
        if let Some(Some(UnixSockEntry {
            state: UnixSockState::Listening { accept_queue, .. },
            ..
        })) = self.slots.get_mut(listener_id)
        {
            accept_queue.push(server_id);
        }
        Ok(())
    }

    /// Dequeues the oldest pending server-side connection from `listener_id`.
    pub fn accept(&mut self, listener_id: usize) -> Result<usize, Errno> {
        self.accept_with_peer(listener_id).map(|(id, _)| id)
    }

    /// Slot listening or receiving datagrams on `path`.
    pub(crate) fn find_bound(&self, path: &[u8]) -> Option<usize> {
        self.slots.iter().position(|slot| {
            matches!(
                slot,
                Some(UnixSockEntry {
                    state: UnixSockState::Listening { path: p, .. }
                        | UnixSockState::Dgram { path: Some(p), .. },
                    ..
                }) if p.as_slice() == path
            )
        })
    }

    /// Slot at the other end of a connected socket.
    pub(crate) fn peer_slot(&self, id: usize) -> Option<usize> {
        match &self.slots.get(id)?.as_ref()?.state {
            UnixSockState::Connected { peer, .. } => *peer,
            UnixSockState::Dgram { peer_slot, .. } => *peer_slot,
            _ => None,
        }
    }

    /// Dequeues the oldest pending connection and returns `(conn_id, peer_path)`.
    pub fn accept_with_peer(
        &mut self,
        listener_id: usize,
    ) -> Result<(usize, Option<Vec<u8>>), Errno> {
        let conn_id = {
            let Some(Some(s)) = self.slots.get_mut(listener_id) else {
                return Err(Errno::EBADF);
            };
            if s.sock_type != SOCK_STREAM {
                return Err(Errno::EOPNOTSUPP);
            }
            let UnixSockState::Listening { accept_queue, .. } = &mut s.state else {
                return Err(Errno::EINVAL);
            };
            if accept_queue.is_empty() {
                return Err(Errno::EAGAIN);
            }
            accept_queue.remove(0)
        };
        let peer_path = self
            .slots
            .get(conn_id)
            .and_then(|s| s.as_ref())
            .and_then(|e| e.peer_path.clone());
        Ok((conn_id, peer_path))
    }

    /// Writes bytes to the connected peer's receive ring, returning `EPIPE` if detached or `EAGAIN` if full.
    pub fn send(&mut self, id: usize, data: &[u8]) -> Result<usize, Errno> {
        self.send_flags(id, data, 0)
    }

    /// Writes bytes on a connected socket with `MSG_NOSIGNAL` / `MSG_DONTWAIT` awareness.
    pub fn send_flags(&mut self, id: usize, data: &[u8], flags: i32) -> Result<usize, Errno> {
        let mut no_fds = Vec::new();
        self.send_flags_with_fds(id, data, flags, &mut no_fds)
    }

    /// Writes bytes and optional `SCM_RIGHTS` file descriptors on a connected socket.
    ///
    /// `fds` is only drained when the message is successfully enqueued; on error the caller
    /// retains ownership and must drop the duplicated references.
    pub fn send_flags_with_fds(
        &mut self,
        id: usize,
        data: &[u8],
        flags: i32,
        fds: &mut Vec<F>,
    ) -> Result<usize, Errno> {
        let _ = (flags & (MSG_NOSIGNAL | MSG_DONTWAIT)) != 0;
        if fds.len() > SCM_MAX_FD {
            return Err(Errno::EINVAL);
        }
        let sock_type = self
            .slots
            .get(id)
            .and_then(|s| s.as_ref())
            .map(|e| e.sock_type)
            .ok_or(Errno::EBADF)?;
        if sock_type == SOCK_DGRAM {
            return self.sendto_with_fds(id, data, None, flags, fds);
        }
        let (peer_id, shut_wr) = match self.slots.get(id) {
            Some(Some(UnixSockEntry {
                shut_wr,
                state: UnixSockState::Connected { peer, .. },
                ..
            })) => (*peer, *shut_wr),
            Some(Some(_)) => return Err(Errno::ENOTCONN),
            _ => return Err(Errno::EBADF),
        };
        if shut_wr {
            return Err(Errno::EPIPE);
        }
        let pid = peer_id.ok_or(Errno::EPIPE)?;
        let Some(Some(UnixSockEntry {
            state:
                UnixSockState::Connected {
                    rx, rx_len, rx_fds, ..
                },
            ..
        })) = self.slots.get_mut(pid)
        else {
            return Err(Errno::EPIPE);
        };
        if data.is_empty() {
            if !fds.is_empty() {
                rx_fds.push(core::mem::take(fds));
            }
            return Ok(0);
        }
        if rx.is_full() {
            return Err(Errno::EAGAIN);
        }
        let n = rx.write(data);
        *rx_len = rx_len.saturating_add(n);
        if !fds.is_empty() {
            rx_fds.push(core::mem::take(fds));
        }
        Ok(n)
    }

    /// Sends bytes on `SOCK_STREAM` or delivers a discrete datagram on `SOCK_DGRAM`.
    pub fn sendto(
        &mut self,
        id: usize,
        data: &[u8],
        dest: Option<&[u8]>,
        flags: i32,
    ) -> Result<usize, Errno> {
        let mut no_fds = Vec::new();
        self.sendto_with_fds(id, data, dest, flags, &mut no_fds)
    }

    /// Sends bytes and optional `SCM_RIGHTS` file descriptors on `SOCK_STREAM` or `SOCK_DGRAM`.
    ///
    /// `fds` is only drained when the message is successfully enqueued; on error the caller
    /// retains ownership and must drop the duplicated references.
    pub fn sendto_with_fds(
        &mut self,
        id: usize,
        data: &[u8],
        dest: Option<&[u8]>,
        flags: i32,
        fds: &mut Vec<F>,
    ) -> Result<usize, Errno> {
        if fds.len() > SCM_MAX_FD {
            return Err(Errno::EINVAL);
        }
        let (sock_type, shut_wr, src_path, peer_slot, peer_path) = match self.slots.get(id) {
            Some(Some(e)) => {
                let (ps, pp) = match &e.state {
                    UnixSockState::Dgram {
                        peer_slot,
                        peer_path,
                        ..
                    } => (*peer_slot, peer_path.clone()),
                    _ => (None, None),
                };
                (e.sock_type, e.shut_wr, e.local_path.clone(), ps, pp)
            }
            _ => return Err(Errno::EBADF),
        };
        if sock_type == SOCK_STREAM {
            return self.send_flags_with_fds(id, data, flags, fds);
        }
        if shut_wr {
            return Err(Errno::EPIPE);
        }
        if data.len() > MAX_UNIX_DGRAM {
            return Err(Errno::EMSGSIZE);
        }
        let target_id = if let Some(path) = dest {
            if path.is_empty() || path.len() > MAX_UNIX_PATH {
                return Err(Errno::EINVAL);
            }
            self.slots
                .iter()
                .position(|slot| {
                    slot.as_ref().is_some_and(|e| visible(e, self.netns, path)) && matches!(
                        slot,
                        Some(UnixSockEntry {
                            state: UnixSockState::Dgram { path: Some(p), .. },
                            ..
                        }) if p.as_slice() == path
                    )
                })
                .ok_or(Errno::ECONNREFUSED)?
        } else if let Some(pid) = peer_slot {
            pid
        } else if let Some(path) = peer_path {
            self.slots
                .iter()
                .position(|slot| {
                    slot.as_ref().is_some_and(|e| visible(e, self.netns, &path)) && matches!(
                        slot,
                        Some(UnixSockEntry {
                            state: UnixSockState::Dgram { path: Some(p), .. },
                            ..
                        }) if p.as_slice() == path.as_slice()
                    )
                })
                .ok_or(Errno::ECONNREFUSED)?
        } else {
            return Err(Errno::EDESTADDRREQ);
        };
        let Some(Some(UnixSockEntry {
            state: UnixSockState::Dgram { queue, .. },
            ..
        })) = self.slots.get_mut(target_id)
        else {
            return Err(Errno::ECONNREFUSED);
        };
        if queue.len() >= MAX_DGRAM_QUEUE {
            return Err(Errno::EAGAIN);
        }
        queue.push(UnixDgram {
            src: src_path,
            data: data.to_vec(),
            fds: core::mem::take(fds),
        });
        Ok(data.len())
    }

    /// Reads bytes from socket `id`, returning `Ok(0)` on peer close or `EAGAIN` if empty.
    pub fn recv(&mut self, id: usize, out: &mut [u8]) -> Result<usize, Errno> {
        self.recv_flags(id, out, 0)
    }

    /// Reads bytes from socket `id` with `MSG_PEEK`, `MSG_TRUNC`, and `MSG_DONTWAIT` support.
    pub fn recv_flags(&mut self, id: usize, out: &mut [u8], flags: i32) -> Result<usize, Errno> {
        self.recvfrom(id, out, flags).map(|(n, _)| n)
    }

    /// Receives bytes and optional sender path from `SOCK_STREAM` or `SOCK_DGRAM` socket `id`.
    pub fn recvfrom(
        &mut self,
        id: usize,
        out: &mut [u8],
        flags: i32,
    ) -> Result<(usize, Option<Vec<u8>>), Errno> {
        let (n, src, _) = self.recvfrom_with_fds(id, out, flags)?;
        Ok((n, src))
    }

    /// Receives bytes, optional sender path, and any queued `SCM_RIGHTS` file descriptors.
    pub(crate) fn recvfrom_with_fds(
        &mut self,
        id: usize,
        out: &mut [u8],
        flags: i32,
    ) -> UnixRecvWithFds<F> {
        let peek = (flags & MSG_PEEK) != 0;
        let trunc = (flags & MSG_TRUNC) != 0;
        let _ = (flags & MSG_DONTWAIT) != 0;

        let (sock_type, shut_rd, peer_slot) = match self.slots.get(id) {
            Some(Some(e)) => {
                let ps = match &e.state {
                    UnixSockState::Connected { peer, .. } => *peer,
                    _ => None,
                };
                (e.sock_type, e.shut_rd, ps)
            }
            _ => return Err(Errno::EBADF),
        };
        if shut_rd {
            return Ok((0, None, Vec::new()));
        }
        let peer_shut_wr = peer_slot
            .and_then(|pid| self.slots.get(pid))
            .and_then(|s| s.as_ref())
            .is_some_and(|p| p.shut_wr);

        let Some(Some(entry)) = self.slots.get_mut(id) else {
            return Err(Errno::EBADF);
        };
        if sock_type == SOCK_DGRAM {
            let UnixSockState::Dgram { queue, .. } = &mut entry.state else {
                return Err(Errno::EINVAL);
            };
            let Some(dg) = queue.first() else {
                return Err(Errno::EAGAIN);
            };
            let full_len = dg.data.len();
            let copy_len = full_len.min(out.len());
            out[..copy_len].copy_from_slice(&dg.data[..copy_len]);
            let src = dg.src.clone();
            let fds = if !peek {
                queue.remove(0).fds
            } else {
                Vec::new()
            };
            return Ok((if trunc { full_len } else { copy_len }, src, fds));
        }

        let peer_path = entry.peer_path.clone();
        let UnixSockState::Connected {
            peer,
            rx,
            rx_len,
            rx_fds,
        } = &mut entry.state
        else {
            return Err(Errno::ENOTCONN);
        };
        if out.is_empty() {
            let fds = if !peek && !rx_fds.is_empty() {
                rx_fds.remove(0)
            } else {
                Vec::new()
            };
            return Ok((0, peer_path, fds));
        }
        if rx.is_empty() {
            if !peek && !rx_fds.is_empty() {
                return Ok((0, peer_path, rx_fds.remove(0)));
            }
            return if peer.is_none() || peer_shut_wr {
                Ok((0, peer_path, Vec::new())) // EOF
            } else {
                Err(Errno::EAGAIN)
            };
        }
        if peek {
            let mut snapshot = alloc::vec![0u8; (*rx_len).max(out.len()).min(rx.cap())];
            let got = rx.read(&mut snapshot);
            let _ = rx.write(&snapshot[..got]);
            let n = got.min(out.len());
            out[..n].copy_from_slice(&snapshot[..n]);
            Ok((n, peer_path, Vec::new()))
        } else {
            let n = rx.read(out);
            *rx_len = rx_len.saturating_sub(n);
            let fds = if !rx_fds.is_empty() {
                rx_fds.remove(0)
            } else {
                Vec::new()
            };
            Ok((n, peer_path, fds))
        }
    }

    /// Shuts down read, write, or both halves of socket `id`.
    pub fn shutdown(&mut self, id: usize, how: i32) -> Result<(), Errno> {
        if !matches!(how, SHUT_RD | SHUT_WR | SHUT_RDWR) {
            return Err(Errno::EINVAL);
        }
        let Some(Some(entry)) = self.slots.get_mut(id) else {
            return Err(Errno::EBADF);
        };
        if entry.sock_type == SOCK_STREAM
            && !matches!(entry.state, UnixSockState::Connected { .. })
        {
            return Err(Errno::ENOTCONN);
        }
        if how == SHUT_RD || how == SHUT_RDWR {
            entry.shut_rd = true;
        }
        if how == SHUT_WR || how == SHUT_RDWR {
            entry.shut_wr = true;
        }
        Ok(())
    }

    /// Returns the local bound path for socket `id` (`None` if unbound).
    pub fn getsockname(&self, id: usize) -> Result<Option<Vec<u8>>, Errno> {
        let Some(Some(entry)) = self.slots.get(id) else {
            return Err(Errno::EBADF);
        };
        Ok(entry.local_path.clone())
    }

    /// Returns the remote peer path for connected socket `id`.
    pub fn getpeername(&self, id: usize) -> Result<Option<Vec<u8>>, Errno> {
        let Some(Some(entry)) = self.slots.get(id) else {
            return Err(Errno::EBADF);
        };
        match &entry.state {
            UnixSockState::Connected { peer: Some(_), .. }
            | UnixSockState::Dgram {
                peer_slot: Some(_), ..
            } => Ok(entry.peer_path.clone()),
            UnixSockState::Dgram {
                peer_path: Some(p), ..
            } => Ok(Some(p.clone())),
            _ => Err(Errno::ENOTCONN),
        }
    }

    /// Updates a `SOL_SOCKET` option on socket `id`.
    pub fn setsockopt(
        &mut self,
        id: usize,
        level: i32,
        optname: i32,
        val: &[u8],
    ) -> Result<(), Errno> {
        let Some(Some(entry)) = self.slots.get_mut(id) else {
            return Err(Errno::EBADF);
        };
        if level != SOL_SOCKET || val.len() < 4 {
            return Err(if level != SOL_SOCKET {
                Errno::ENOPROTOOPT
            } else {
                Errno::EINVAL
            });
        }
        let v = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
        match optname {
            SO_REUSEADDR => entry.reuseaddr = v != 0,
            SO_KEEPALIVE => entry.keepalive = v != 0,
            SO_PASSCRED => entry.passcred = v != 0,
            SO_RCVBUF => entry.rcvbuf = v.clamp(256, 1024 * 1024),
            SO_SNDBUF => entry.sndbuf = v.clamp(256, 1024 * 1024),
            _ => return Err(Errno::ENOPROTOOPT),
        }
        Ok(())
    }

    /// Reads a `SOL_SOCKET` option from socket `id` into `out`.
    pub fn getsockopt(
        &mut self,
        id: usize,
        level: i32,
        optname: i32,
        out: &mut [u8],
    ) -> Result<usize, Errno> {
        let Some(Some(entry)) = self.slots.get_mut(id) else {
            return Err(Errno::EBADF);
        };
        if level != SOL_SOCKET {
            return Err(Errno::ENOPROTOOPT);
        }
        if out.len() < 4 {
            return Err(Errno::EINVAL);
        }
        let val: i32 = match optname {
            SO_REUSEADDR => i32::from(entry.reuseaddr),
            SO_TYPE => entry.sock_type,
            SO_ERROR => {
                let err = entry.so_error;
                entry.so_error = 0;
                err
            }
            SO_SNDBUF => i32::try_from(entry.sndbuf).unwrap_or(i32::MAX),
            SO_RCVBUF => i32::try_from(entry.rcvbuf).unwrap_or(i32::MAX),
            SO_KEEPALIVE => i32::from(entry.keepalive),
            SO_PASSCRED => i32::from(entry.passcred),
            SO_ACCEPTCONN => i32::from(matches!(entry.state, UnixSockState::Listening { .. })),
            SO_PROTOCOL => 0,
            SO_DOMAIN => AF_UNIX,
            _ => return Err(Errno::ENOPROTOOPT),
        };
        out[0..4].copy_from_slice(&val.to_ne_bytes());
        Ok(4)
    }

    /// Returns `(readable, writable, hangup)` readiness for socket `id`.
    pub fn poll_ready(&self, id: usize) -> Result<(bool, bool, bool), Errno> {
        let Some(Some(entry)) = self.slots.get(id) else {
            return Err(Errno::EBADF);
        };
        match &entry.state {
            UnixSockState::Unbound | UnixSockState::Bound { .. } => Ok((false, false, false)),
            UnixSockState::Listening { accept_queue, .. } => {
                Ok((!accept_queue.is_empty(), false, false))
            }
            UnixSockState::Connected {
                peer,
                rx_len,
                rx_fds,
                ..
            } => {
                let peer_entry = peer
                    .and_then(|pid| self.slots.get(pid))
                    .and_then(|s| s.as_ref());
                let peer_shut_wr = peer_entry.is_some_and(|p| p.shut_wr);
                let peer_full = match peer_entry {
                    Some(UnixSockEntry {
                        state: UnixSockState::Connected { rx, .. },
                        ..
                    }) => rx.is_full(),
                    _ => true,
                };
                let readable = *rx_len > 0
                    || !rx_fds.is_empty()
                    || peer.is_none()
                    || peer_shut_wr
                    || entry.shut_rd;
                let writable = peer.is_some() && !entry.shut_wr && !peer_full;
                let hangup = peer.is_none() || (entry.shut_rd && entry.shut_wr);
                Ok((readable, writable, hangup))
            }
            UnixSockState::Dgram { queue, .. } => {
                Ok((!queue.is_empty() || entry.shut_rd, !entry.shut_wr, false))
            }
        }
    }

    /// Returns the number of readable bytes currently queued (`FIONREAD`).
    pub fn bytes_available(&self, id: usize) -> Result<usize, Errno> {
        let Some(Some(entry)) = self.slots.get(id) else {
            return Err(Errno::EBADF);
        };
        match &entry.state {
            UnixSockState::Connected { rx_len, .. } => Ok(*rx_len),
            UnixSockState::Dgram { queue, .. } => Ok(queue.first().map_or(0, |d| d.data.len())),
            _ => Ok(0),
        }
    }

    /// Updates the non-blocking flag mirrored on socket `id`.
    pub fn set_nonblock(&mut self, id: usize, nonblock: bool) -> Result<(), Errno> {
        let Some(Some(entry)) = self.slots.get_mut(id) else {
            return Err(Errno::EBADF);
        };
        entry.nonblock = nonblock;
        Ok(())
    }
}

fn write_sockaddr_un(addr: usize,
    addrlen: usize,
    path: Option<&[u8]>,
) -> Result<(), Errno> {
    let cur_len: u32 = uaccess::read_user_val(addrlen)?;
    let mut raw = [0u8; 110];
    raw[0..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
    let total = if let Some(p) = path {
        let n = p.len().min(MAX_UNIX_PATH);
        raw[2..2 + n].copy_from_slice(&p[..n]);
        if !p.is_empty() && p[0] != 0 && n < MAX_UNIX_PATH {
            2 + n + 1
        } else {
            2 + n
        }
    } else {
        2
    };
    let copy_n = (cur_len as usize).min(total);
    uaccess::copy_to_user(addr, &raw[..copy_n])?;
    uaccess::write_user_val(addrlen, total as u32)?;
    Ok(())
}

fn read_sockaddr_un_path(addr: usize, addrlen: u32) -> Result<Vec<u8>, Errno> {
    if addr == 0 || (addrlen as usize) < 3 {
        return Err(Errno::EINVAL);
    }
    let max_path = ((addrlen as usize) - 2).min(MAX_UNIX_PATH);
    let family: u16 = uaccess::read_user_val(addr)?;
    if i32::from(family) != AF_UNIX {
        return Err(Errno::EAFNOSUPPORT);
    }
    let path_addr = addr.checked_add(2).ok_or(Errno::EFAULT)?;
    let mut raw = alloc::vec![0u8; max_path];
    uaccess::copy_from_user(path_addr, &mut raw)?;
    if raw[0] == 0 {
        // Abstract namespace socket.
        Ok(raw)
    } else {
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        if end == 0 {
            return Err(Errno::EINVAL);
        }
        raw.truncate(end);
        Ok(raw)
    }
}

/// All `AF_UNIX` sockets. Drop the guard before dropping drained files.
pub static UNIX_SOCKS: Global<UnixSocketTable<PassedFile>> = Global::new(UnixSocketTable::new);

/// An open file in flight. The table is shared by every kind of task.
pub type PassedFile = Arc<dyn Any + Send + Sync>;

fn received_files<C: NetHost>(files: Vec<PassedFile>) -> impl Iterator<Item = Arc<File<C>>> {
    files
        .into_iter()
        .filter_map(|file| file.downcast::<File<C>>().ok())
}

/// `unix_dgram_socket { sendto }` toward the receiving socket.
fn mac_unix_sendto<C: NetHost>(cx: &mut C, id: usize, dest: Option<&[u8]>) -> Result<(), Errno> {
    if !cx.mac_active() {
        return Ok(());
    }
    let source = cx.get_object_label((UNIX_OBJECT, id));
    if source.class != "unix_dgram_socket" {
        return Ok(());
    }
    let slot = match dest {
        Some(path) => UNIX_SOCKS.lock().find_bound(path),
        None => UNIX_SOCKS.lock().peer_slot(id),
    };
    let Some(slot) = slot else { return Ok(()) };
    let target = cx.get_object_label((UNIX_OBJECT, slot));
    cx.mac_allow(target.sid, source.class, &["sendto"])
}

/// `read` of a socket: files that came with the data are closed.
fn unix_read<C: NetHost>(cx: &mut C, id: usize, out: &mut [u8]) -> Result<usize, Errno> {
    let (n, _, files) = UNIX_SOCKS.lock().recvfrom_with_fds(id, out, 0)?;
    for file in received_files::<C>(files) {
        cx.fput(file);
    }
    Ok(n)
}

/// The socket in slot `0` of the `AF_UNIX` table.
pub struct UnixSocket(usize);

impl UnixSocket {
    /// A new socket labelled `label`.
    pub fn create<C: NetHost>(
        cx: &mut C,
        sock_type: i32,
        label: SocketLabel,
        nonblock: bool,
    ) -> Result<Self, Errno> {
        let id = UNIX_SOCKS.lock().create_with_type(sock_type)?;
        cx.set_object_label((UNIX_OBJECT, id), label);
        if nonblock {
            let _ = UNIX_SOCKS.lock().set_nonblock(id, true);
        }
        Ok(Self(id))
    }

    /// Two connected sockets, for `socketpair(2)`.
    pub fn pair<C: NetHost>(
        cx: &mut C,
        sock_type: i32,
        label: SocketLabel,
        nonblock: bool,
    ) -> Result<(Self, Self), Errno> {
        let (a, b) = UNIX_SOCKS.lock().create_pair_with_type(sock_type)?;
        for id in [a, b] {
            cx.set_object_label(
                (UNIX_OBJECT, id),
                SocketLabel {
                    peer: label.sid,
                    ..label
                },
            );
        }
        if nonblock {
            let _ = UNIX_SOCKS.lock().set_nonblock(a, true);
            let _ = UNIX_SOCKS.lock().set_nonblock(b, true);
        }
        Ok((Self(a), Self(b)))
    }
}

impl<C: NetHost> FileOperations<C> for UnixSocket {
    fn read(&self, _file: &File<C>, cx: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
        uio::read_to_user(buf, count, false, |chunk| unix_read(cx, self.0, chunk))
    }

    fn write(&self, _file: &File<C>, _cx: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
        let id = self.0;
        uio::write_from_user(buf, count, |chunk| UNIX_SOCKS.lock().send(id, chunk))
    }

    fn read_iter(&self, _file: &File<C>, cx: &mut C, out: &mut [u8]) -> Result<usize, Errno> {
        unix_read(cx, self.0, out)
    }

    fn write_iter(&self, _file: &File<C>, _cx: &mut C, data: &[u8]) -> Result<usize, Errno> {
        UNIX_SOCKS.lock().send(self.0, data)
    }

    fn pread(
        &self,
        _file: &File<C>,
        _cx: &mut C,
        _pos: u64,
        _out: &mut [u8],
    ) -> Result<usize, Errno> {
        Err(Errno::ESPIPE)
    }

    fn pwrite(
        &self,
        _file: &File<C>,
        _cx: &mut C,
        _pos: u64,
        _data: &[u8],
    ) -> Result<usize, Errno> {
        Err(Errno::ESPIPE)
    }

    fn llseek(
        &self,
        _file: &File<C>,
        _cx: &mut C,
        _offset: isize,
        _whence: i32,
    ) -> Result<usize, Errno> {
        Err(Errno::ESPIPE)
    }

    fn poll(&self, _file: &File<C>, _cx: &mut C, requested: i16) -> i16 {
        let mut events = 0;
        if let Ok((r, w, hup)) = UNIX_SOCKS.lock().poll_ready(self.0) {
            if r && (requested & POLLIN) != 0 {
                events |= POLLIN;
            }
            if w && (requested & POLLOUT) != 0 {
                events |= POLLOUT;
            }
            if hup {
                events |= POLLHUP;
            }
        }
        events
    }

    fn unlocked_ioctl(
        &self,
        _file: &File<C>,
        _cx: &mut C,
        cmd: u32,
        arg: usize,
    ) -> Result<usize, Errno> {
        socket_ioctl(cmd, arg)
    }

    fn bytes_available(&self, _file: &File<C>, _cx: &mut C) -> Result<usize, Errno> {
        Ok(UNIX_SOCKS.lock().bytes_available(self.0).unwrap_or(0))
    }

    fn fionbio(&self, _file: &File<C>, _cx: &mut C, nonblock: bool) {
        let _ = UNIX_SOCKS.lock().set_nonblock(self.0, nonblock);
    }

    fn getattr(
        &self,
        _file: &File<C>,
        _cx: &mut C,
        _fd: i32,
        stat: &mut Stat,
    ) -> Result<(), Errno> {
        stat.st_ino = 4000 + self.0 as u64;
        stat.st_mode = 0o140_777; // S_IFSOCK | 0777
        Ok(())
    }

    fn security(&self, _file: &File<C>, cx: &mut C) -> Result<Option<(u32, &'static str)>, Errno> {
        let object = cx.get_object_label((UNIX_OBJECT, self.0));
        Ok(Some((object.sid, object.class)))
    }

    fn socket(&self) -> Option<&dyn ProtoOps<C>> {
        Some(self)
    }

    fn release(&self, _file: &File<C>, _cx: &mut C, put: &mut Vec<Arc<File<C>>>) {
        put.extend(received_files::<C>(UNIX_SOCKS.lock().close_take_fds(self.0)));
    }
}

impl<C: NetHost> ProtoOps<C> for UnixSocket {
    fn object_key(&self) -> (u8, usize) {
        (UNIX_OBJECT, self.0)
    }

    fn bind(&self, _cx: &mut C, addr: usize, addrlen: u32) -> Result<usize, Errno> {
        let path = read_sockaddr_un_path(addr, addrlen)?;
        UNIX_SOCKS.lock().bind(self.0, &path)?;
        Ok(0)
    }

    fn listen(&self, _cx: &mut C, backlog: i32) -> Result<usize, Errno> {
        UNIX_SOCKS.lock().listen(self.0, backlog)?;
        Ok(0)
    }

    fn connect(&self, cx: &mut C, addr: usize, addrlen: u32) -> Result<usize, Errno> {
        let id = self.0;
        let path = read_sockaddr_un_path(addr, addrlen)?;
        let client = cx.get_object_label((UNIX_OBJECT, id));
        let target = UNIX_SOCKS.lock().find_bound(&path);
        let server = target.map(|slot| cx.get_object_label((UNIX_OBJECT, slot)));
        let stream = client.class == "unix_stream_socket";
        if let Some(server) = server {
            if stream && cx.mac_active() {
                cx.mac_allow(server.sid, client.class, &["connectto"])?;
            }
        }
        UNIX_SOCKS.lock().connect(id, &path)?;
        if let Some(server) = server {
            cx.set_object_label(
                (UNIX_OBJECT, id),
                SocketLabel {
                    peer: server.sid,
                    ..client
                },
            );
            // The server end of a stream takes the listener's label.
            if let Some(slot) = UNIX_SOCKS.lock().peer_slot(id).filter(|_| stream) {
                cx.set_object_label(
                    (UNIX_OBJECT, slot),
                    SocketLabel {
                        peer: client.sid,
                        ..server
                    },
                );
            }
        }
        Ok(0)
    }

    fn accept(&self, cx: &mut C, addr: usize, addrlen: usize, flags: i32) -> Result<usize, Errno> {
        let (fd_flags, status_flags) = accept_flags(flags);
        let (conn_id, peer) = UNIX_SOCKS.lock().accept_with_peer(self.0)?;
        if status_flags != 0 {
            let _ = UNIX_SOCKS.lock().set_nonblock(conn_id, true);
        }
        if addr != 0 && addrlen != 0 {
            let _ = write_sockaddr_un(addr, addrlen, peer.as_deref());
        }
        install_socket(cx, UnixSocket(conn_id), fd_flags, status_flags)
    }

    fn sendto(
        &self,
        cx: &mut C,
        buf: usize,
        len: usize,
        flags: i32,
        dest_addr: usize,
        addrlen: u32,
    ) -> Result<usize, Errno> {
        let id = self.0;
        cx.mac_socket((UNIX_OBJECT, self.0), "write")?;
        let dest = if dest_addr != 0 && addrlen >= 3 {
            Some(read_sockaddr_un_path(dest_addr, addrlen)?)
        } else {
            None
        };
        mac_unix_sendto(cx, id, dest.as_deref())?;
        if len == 0 {
            return UNIX_SOCKS.lock().sendto(id, &[], dest.as_deref(), flags);
        }
        uaccess::validate_user_range(buf, len, false)?;
        let mut data = alloc::vec![0u8; len.min(4096)];
        if len <= 4096 {
            uaccess::copy_from_user(buf, &mut data)?;
            return UNIX_SOCKS.lock().sendto(id, &data, dest.as_deref(), flags);
        }
        let mut total = 0usize;
        while total < len {
            let take = (len - total).min(data.len());
            uaccess::copy_from_user(buf + total, &mut data[..take])?;
            match UNIX_SOCKS
                .lock()
                .sendto(id, &data[..take], dest.as_deref(), flags)
            {
                Ok(n) => {
                    total += n;
                    if n < take {
                        break;
                    }
                }
                Err(e) => return if total > 0 { Ok(total) } else { Err(e) },
            }
        }
        Ok(total)
    }

    fn recvfrom(
        &self,
        cx: &mut C,
        buf: usize,
        len: usize,
        flags: i32,
        src_addr: usize,
        addrlen: usize,
    ) -> Result<usize, Errno> {
        if len > 0 {
            uaccess::validate_user_range(buf, len, true)?;
        }
        let mut tmp = alloc::vec![0u8; len.min(4096)];
        // Files sent along need `recvmsg`; here they are closed.
        let (n, peer, files) = UNIX_SOCKS
            .lock()
            .recvfrom_with_fds(self.0, &mut tmp, flags)?;
        for file in received_files::<C>(files) {
            cx.fput(file);
        }
        if n > 0 && len > 0 {
            uaccess::copy_to_user(buf, &tmp[..n.min(len)])?;
        }
        if src_addr != 0 && addrlen != 0 {
            let _ = write_sockaddr_un(src_addr, addrlen, peer.as_deref());
        }
        Ok(n)
    }

    fn shutdown(&self, _cx: &mut C, how: i32) -> Result<usize, Errno> {
        UNIX_SOCKS.lock().shutdown(self.0, how)?;
        Ok(0)
    }

    fn getsockname(&self, _cx: &mut C, addr: usize, addrlen: usize) -> Result<usize, Errno> {
        let path = UNIX_SOCKS.lock().getsockname(self.0)?;
        write_sockaddr_un(addr, addrlen, path.as_deref())?;
        Ok(0)
    }

    fn getpeername(&self, _cx: &mut C, addr: usize, addrlen: usize) -> Result<usize, Errno> {
        let peer = UNIX_SOCKS.lock().getpeername(self.0)?;
        write_sockaddr_un(addr, addrlen, peer.as_deref())?;
        Ok(0)
    }

    fn setsockopt(&self, _cx: &mut C, level: i32, optname: i32, value: &[u8]) -> Result<usize, Errno> {
        UNIX_SOCKS
            .lock()
            .setsockopt(self.0, level, optname, value)?;
        Ok(0)
    }

    fn getsockopt(&self, _cx: &mut C, level: i32, optname: i32, out: &mut [u8]) -> Result<usize, Errno> {
        UNIX_SOCKS
            .lock()
            .getsockopt(self.0, level, optname, out)
    }

    /// `SO_PEERSEC`: the context of the connected peer, NUL included.
    fn peer_context(
        &self,
        cx: &mut C,
        optval: usize,
        optlen: usize,
        capacity: usize,
    ) -> Result<usize, Errno> {
        if !cx.mac_active() || UNIX_SOCKS.lock().peer_slot(self.0).is_none() {
            return Err(Errno::EOPNOTSUPP);
        }
        let peer = cx.get_object_label((UNIX_OBJECT, self.0)).peer;
        let context = cx.sid_to_context(peer)?;
        uaccess::write_user_val(optlen, context.len() as u32)?;
        if context.len() > capacity {
            return Err(Errno::ERANGE);
        }
        uaccess::copy_to_user(optval, &context)?;
        Ok(0)
    }

    fn sendmsg(&self, cx: &mut C, msg: &MsgHdr, data: &[u8], flags: i32) -> Result<usize, Errno> {
        let id = self.0;
        cx.mac_socket((UNIX_OBJECT, self.0), "write")?;
        let mut files = Vec::new();
        let mut passed: Vec<PassedFile> = Vec::new();
        let result = (|| {
            if msg.control != 0 && msg.controllen >= size_of::<CmsgHdr>() {
                let parsed = scm::parse_scm_rights(cx, msg.control, msg.controllen, &mut files);
                passed.extend(files.drain(..).map(|file| file as PassedFile));
                parsed?;
            }
            let dest = if msg.name != 0 && msg.namelen >= 3 {
                Some(read_sockaddr_un_path(msg.name, msg.namelen)?)
            } else {
                None
            };
            mac_unix_sendto(cx, id, dest.as_deref())?;
            UNIX_SOCKS
                .lock()
                .sendto_with_fds(id, data, dest.as_deref(), flags, &mut passed)
        })();
        // Whatever was not queued is released.
        for file in received_files::<C>(passed) {
            cx.fput(file);
        }
        result
    }

    fn accepts_empty_iov(&self) -> bool {
        true
    }

    fn recvmsg(
        &self,
        cx: &mut C,
        msg: &MsgHdr,
        iov_base: usize,
        iov_len: usize,
        flags: i32,
    ) -> Result<RecvMsg, Errno> {
        let mut received = RecvMsg {
            len: 0,
            namelen: msg.namelen,
            controllen: 0,
            flags: 0,
        };
        let mut tmp = alloc::vec![0u8; iov_len.min(8192)];
        let (n, peer, files) = UNIX_SOCKS
            .lock()
            .recvfrom_with_fds(self.0, &mut tmp, flags)?;
        received.len = n;
        let copy_n = n.min(tmp.len());
        if copy_n > 0 {
            if let Err(e) = uaccess::copy_to_user(iov_base, &tmp[..copy_n]) {
                for file in received_files::<C>(files) {
                    cx.fput(file);
                }
                return Err(e);
            }
        }
        if !files.is_empty() {
            let cloexec = (flags & MSG_CMSG_CLOEXEC) != 0;
            received.controllen = scm::encode_scm_rights(
                cx,
                msg.control,
                msg.controllen,
                received_files::<C>(files).collect(),
                cloexec,
                &mut received.flags,
            )?;
        }
        if msg.name != 0 {
            let mut raw = [0u8; 110];
            raw[0..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
            let total = if let Some(p) = peer.as_deref() {
                let plen = p.len().min(MAX_UNIX_PATH);
                raw[2..2 + plen].copy_from_slice(&p[..plen]);
                if !p.is_empty() && p[0] != 0 && plen < MAX_UNIX_PATH {
                    2 + plen + 1
                } else {
                    2 + plen
                }
            } else {
                2
            };
            let w = (msg.namelen as usize).min(total);
            uaccess::copy_to_user(msg.name, &raw[..w])?;
            received.namelen = total as u32;
        }
        Ok(received)
    }
}
