use alloc::vec::Vec;
use rusnux_linux_compat::errno::Errno;

use super::{ByteRing, MAX_ACCEPT_QUEUE, MAX_UNIX_PATH, MAX_UNIX_SOCKS, UNIX_BUF_CAP};

enum UnixSockState {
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
    },
}

struct UnixSockEntry {
    state: UnixSockState,
    refs: usize,
}

/// Bounded in-kernel `AF_UNIX` `SOCK_STREAM` socket table.
pub struct UnixSocketTable {
    slots: Vec<Option<UnixSockEntry>>,
}

impl Default for UnixSocketTable {
    fn default() -> Self {
        Self::new()
    }
}

impl UnixSocketTable {
    /// Allocates an empty socket table with capacity for `MAX_UNIX_SOCKS` sockets.
    pub fn new() -> Self {
        let mut slots = Vec::with_capacity(MAX_UNIX_SOCKS);
        for _ in 0..MAX_UNIX_SOCKS {
            slots.push(None);
        }
        Self { slots }
    }

    fn alloc_slot(&mut self, state: UnixSockState) -> Result<usize, Errno> {
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(UnixSockEntry { state, refs: 1 });
                return Ok(i);
            }
        }
        Err(Errno::EMFILE)
    }

    /// Creates an unbound `AF_UNIX` `SOCK_STREAM` socket and returns its slot ID.
    pub fn create(&mut self) -> Result<usize, Errno> {
        self.alloc_slot(UnixSockState::Unbound)
    }

    /// Creates a connected pair of `AF_UNIX` stream sockets backed by bidirectional rings.
    pub fn create_pair(&mut self) -> Result<(usize, usize), Errno> {
        let a = self.alloc_slot(UnixSockState::Connected {
            peer: None,
            rx: ByteRing::new(UNIX_BUF_CAP),
        })?;
        let b = match self.alloc_slot(UnixSockState::Connected {
            peer: Some(a),
            rx: ByteRing::new(UNIX_BUF_CAP),
        }) {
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

    /// Increments the reference count for socket `id`.
    pub fn inc_ref(&mut self, id: usize) {
        if let Some(Some(s)) = self.slots.get_mut(id) {
            s.refs = s.refs.saturating_add(1);
        }
    }

    /// Drops one reference to socket `id`, detaching its peer and freeing the slot at zero refs.
    pub fn close(&mut self, id: usize) {
        let mut peer_to_detach: Option<usize> = None;
        let drop_slot = if let Some(Some(s)) = self.slots.get_mut(id) {
            s.refs = s.refs.saturating_sub(1);
            if s.refs == 0 {
                if let UnixSockState::Connected { peer, .. } = &s.state {
                    peer_to_detach = *peer;
                }
                true
            } else {
                false
            }
        } else {
            false
        };
        if drop_slot {
            self.slots[id] = None;
            if let Some(pid) = peer_to_detach {
                if let Some(Some(UnixSockEntry {
                    state: UnixSockState::Connected { peer, .. },
                    ..
                })) = self.slots.get_mut(pid)
                {
                    *peer = None;
                }
            }
        }
    }

    /// Binds an unbound socket to a filesystem or abstract-namespace path.
    pub fn bind(&mut self, id: usize, path: &[u8]) -> Result<(), Errno> {
        if path.is_empty() || path.len() > MAX_UNIX_PATH {
            return Err(Errno::EINVAL);
        }
        for (i, slot) in self.slots.iter().enumerate() {
            if i == id {
                continue;
            }
            if let Some(s) = slot {
                let bound = match &s.state {
                    UnixSockState::Bound { path: p }
                    | UnixSockState::Listening { path: p, .. } => p.as_slice() == path,
                    _ => false,
                };
                if bound {
                    return Err(Errno::EADDRINUSE);
                }
            }
        }
        let Some(Some(s)) = self.slots.get_mut(id) else {
            return Err(Errno::EBADF);
        };
        if !matches!(s.state, UnixSockState::Unbound) {
            return Err(Errno::EINVAL);
        }
        s.state = UnixSockState::Bound {
            path: path.to_vec(),
        };
        Ok(())
    }

    /// Transitions a bound socket into the listening state (idempotent if already listening).
    pub fn listen(&mut self, id: usize, _backlog: i32) -> Result<(), Errno> {
        let Some(Some(s)) = self.slots.get_mut(id) else {
            return Err(Errno::EBADF);
        };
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

    /// Connects an unbound client socket to the listener bound at `path`.
    pub fn connect(&mut self, client_id: usize, path: &[u8]) -> Result<(), Errno> {
        if path.is_empty() || path.len() > MAX_UNIX_PATH {
            return Err(Errno::EINVAL);
        }
        let listener_id = self
            .slots
            .iter()
            .position(|slot| {
                matches!(slot, Some(UnixSockEntry { state: UnixSockState::Listening { path: p, .. }, .. }) if p.as_slice() == path)
            })
            .ok_or(Errno::ECONNREFUSED)?;
        if !matches!(
            self.slots.get(client_id),
            Some(Some(UnixSockEntry {
                state: UnixSockState::Unbound,
                ..
            }))
        ) {
            return Err(Errno::EISCONN);
        }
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
        let server_id = self.alloc_slot(UnixSockState::Connected {
            peer: Some(client_id),
            rx: ByteRing::new(UNIX_BUF_CAP),
        })?;
        if let Some(Some(c)) = self.slots.get_mut(client_id) {
            c.state = UnixSockState::Connected {
                peer: Some(server_id),
                rx: ByteRing::new(UNIX_BUF_CAP),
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
        let Some(Some(UnixSockEntry {
            state: UnixSockState::Listening { accept_queue, .. },
            ..
        })) = self.slots.get_mut(listener_id)
        else {
            return Err(Errno::EINVAL);
        };
        if accept_queue.is_empty() {
            return Err(Errno::EAGAIN);
        }
        Ok(accept_queue.remove(0))
    }

    /// Writes bytes to the connected peer's receive ring, returning `EPIPE` if detached or `EAGAIN` if full.
    pub fn send(&mut self, id: usize, data: &[u8]) -> Result<usize, Errno> {
        let peer_id = match self.slots.get(id) {
            Some(Some(UnixSockEntry {
                state: UnixSockState::Connected { peer, .. },
                ..
            })) => peer.ok_or(Errno::EPIPE)?,
            Some(Some(_)) => return Err(Errno::ENOTCONN),
            _ => return Err(Errno::EBADF),
        };
        let Some(Some(UnixSockEntry {
            state: UnixSockState::Connected { rx, .. },
            ..
        })) = self.slots.get_mut(peer_id)
        else {
            return Err(Errno::EPIPE);
        };
        if data.is_empty() {
            return Ok(0);
        }
        if rx.is_full() {
            return Err(Errno::EAGAIN);
        }
        Ok(rx.write(data))
    }

    /// Reads bytes from socket `id`'s receive ring, returning `Ok(0)` on peer close or `EAGAIN` if empty.
    pub fn recv(&mut self, id: usize, out: &mut [u8]) -> Result<usize, Errno> {
        let Some(Some(UnixSockEntry {
            state: UnixSockState::Connected { peer, rx },
            ..
        })) = self.slots.get_mut(id)
        else {
            return match self.slots.get(id) {
                Some(Some(_)) => Err(Errno::ENOTCONN),
                _ => Err(Errno::EBADF),
            };
        };
        if out.is_empty() {
            return Ok(0);
        }
        if rx.is_empty() {
            return if peer.is_none() {
                Ok(0) // EOF
            } else {
                Err(Errno::EAGAIN)
            };
        }
        Ok(rx.read(out))
    }
}
