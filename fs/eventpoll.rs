//! Interest lists of `epoll`, as in Linux `fs/eventpoll.c`.

use alloc::vec::Vec;
use rusnux_arch::abi::EpollEvent;
use rusnux_uapi::errno::Errno;
use rusnux_uapi::linux::eventpoll::{EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD};

#[derive(Clone, Copy, Debug)]
pub struct EpollEntry {
    pub fd: i32,
    pub events: u32,
    pub data: u64,
}

/// `epoll_ctl` on the list `entries`. `EPOLL_CTL_DEL` ignores `event`.
pub fn control(
    entries: &mut Vec<EpollEntry>,
    op: i32,
    fd: i32,
    event: EpollEvent,
    limit: usize,
) -> Result<usize, Errno> {
    let entry = EpollEntry {
        fd,
        events: event.events,
        data: event.data,
    };
    let found = entries.iter().position(|e| e.fd == fd);
    match (op, found) {
        (EPOLL_CTL_ADD, Some(_)) => return Err(Errno::EEXIST),
        (EPOLL_CTL_ADD, None) if entries.len() >= limit => return Err(Errno::ENOSPC),
        (EPOLL_CTL_ADD, None) => entries.push(entry),
        (EPOLL_CTL_MOD, Some(at)) => entries[at] = entry,
        (EPOLL_CTL_DEL, Some(at)) => {
            entries.remove(at);
        }
        (EPOLL_CTL_MOD | EPOLL_CTL_DEL, None) => return Err(Errno::ENOENT),
        _ => return Err(Errno::EINVAL),
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_reports_duplicates_full_sets_and_missing_entries() {
        let mut entries = Vec::new();
        let event = EpollEvent::new(1, 9);
        let mut run = |op, fd| control(&mut entries, op, fd, event, 1);
        assert_eq!(run(EPOLL_CTL_ADD, 3), Ok(0));
        assert_eq!(run(EPOLL_CTL_ADD, 3), Err(Errno::EEXIST));
        assert_eq!(run(EPOLL_CTL_ADD, 4), Err(Errno::ENOSPC));
        assert_eq!(run(EPOLL_CTL_MOD, 4), Err(Errno::ENOENT));
        assert_eq!(run(9, 3), Err(Errno::EINVAL));
        assert_eq!(run(EPOLL_CTL_DEL, 3), Ok(0));
        assert_eq!(run(EPOLL_CTL_DEL, 3), Err(Errno::ENOENT));
        assert!(entries.is_empty());
    }
}
