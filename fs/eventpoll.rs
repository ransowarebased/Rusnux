use alloc::vec::Vec;
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::EpollEvent;
const EPOLL_CTL_ADD: i32 = 1;
const EPOLL_CTL_DEL: i32 = 2;
const EPOLL_CTL_MOD: i32 = 3;
#[derive(Clone, Copy, Debug)]
pub struct EpollEntry {
    pub fd: i32,
    pub events: u32,
    pub data: u64,
}

pub fn control(
    entries: &mut Vec<EpollEntry>,
    op: i32,
    fd: i32,
    event: usize,
    limit: usize,
    read: impl FnOnce(usize) -> Result<EpollEvent, Errno>,
) -> Result<usize, Errno> {
    match op {
        EPOLL_CTL_ADD => {
            if event == 0 {
                return Err(Errno::EFAULT);
            }
            if entries.iter().any(|e| e.fd == fd) {
                return Err(Errno::EEXIST);
            }
            if entries.len() >= limit {
                return Err(Errno::ENOSPC);
            }
            let ev: EpollEvent = read(event)?;
            entries.push(EpollEntry {
                fd,
                events: ev.events,
                data: ev.data,
            });
            Ok(0)
        }
        EPOLL_CTL_MOD => {
            let ev: EpollEvent = read(event)?;
            let entry = entries
                .iter_mut()
                .find(|e| e.fd == fd)
                .ok_or(Errno::ENOENT)?;
            entry.events = ev.events;
            entry.data = ev.data;
            Ok(0)
        }
        EPOLL_CTL_DEL => {
            let pos = entries
                .iter()
                .position(|e| e.fd == fd)
                .ok_or(Errno::ENOENT)?;
            entries.remove(pos);
            Ok(0)
        }
        _ => Err(Errno::EINVAL),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_duplicate_and_full_sets_before_reading_user_data() {
        let mut entries = Vec::new();
        assert_eq!(
            control(&mut entries, EPOLL_CTL_ADD, 3, 1, 1, |_| Ok(EpollEvent {
                events: 1,
                _pad: 0,
                data: 9
            })),
            Ok(0)
        );
        assert_eq!(
            control(&mut entries, EPOLL_CTL_ADD, 3, 1, 1, |_| panic!()),
            Err(Errno::EEXIST)
        );
        assert_eq!(
            control(&mut entries, EPOLL_CTL_ADD, 4, 1, 1, |_| panic!()),
            Err(Errno::ENOSPC)
        );
        assert_eq!(
            control(&mut entries, EPOLL_CTL_DEL, 3, 0, 1, |_| panic!()),
            Ok(0)
        );
        assert!(entries.is_empty());
    }
}
