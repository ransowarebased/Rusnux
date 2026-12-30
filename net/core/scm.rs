//! `SCM_RIGHTS`: open files passed over a socket, as in Linux `net/core/scm.c`.

use rusnux_linux::uaccess;
use crate::af_unix::{cmsg_align, CmsgHdr, MSG_CTRUNC, SCM_MAX_FD, SCM_RIGHTS, SOL_SOCKET};
use crate::socket::NetHost;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_linux::fs::File;
use rusnux_uapi::asm_generic::fcntl::FD_CLOEXEC;
use rusnux_uapi::errno::Errno;

/// Parses `SCM_RIGHTS` control messages from user memory into `out_fds`.
pub fn parse_scm_rights<C: NetHost>(
    cx: &mut C,
    msg_control: usize,
    msg_controllen: usize,
    out_fds: &mut Vec<Arc<File<C>>>,
) -> Result<(), Errno> {
    if msg_controllen > 4096 {
        return Err(Errno::EINVAL);
    }
    let hdr_sz = size_of::<CmsgHdr>();
    let mut offset = 0usize;
    while offset
        .checked_add(hdr_sz)
        .is_some_and(|e| e <= msg_controllen)
    {
        let cmsg_addr = msg_control.checked_add(offset).ok_or(Errno::EFAULT)?;
        let cmsg: CmsgHdr = uaccess::read_user_val(cmsg_addr)?;
        if cmsg.cmsg_len < hdr_sz
            || offset
                .checked_add(cmsg.cmsg_len)
                .is_none_or(|e| e > msg_controllen)
        {
            return Err(Errno::EINVAL);
        }
        if cmsg.cmsg_level == SOL_SOCKET && cmsg.cmsg_type == SCM_RIGHTS {
            let payload_len = cmsg.cmsg_len - hdr_sz;
            if payload_len % size_of::<i32>() != 0 {
                return Err(Errno::EINVAL);
            }
            let fd_count = payload_len / size_of::<i32>();
            if out_fds.len().saturating_add(fd_count) > SCM_MAX_FD {
                return Err(Errno::EINVAL);
            }
            let payload_addr = cmsg_addr.checked_add(hdr_sz).ok_or(Errno::EFAULT)?;
            for k in 0..fd_count {
                let fd_ptr = payload_addr
                    .checked_add(k * size_of::<i32>())
                    .ok_or(Errno::EFAULT)?;
                let fd_num: i32 = uaccess::read_user_val(fd_ptr)?;
                out_fds.push(cx.fget(fd_num)?);
            }
        }
        let step = cmsg_align(cmsg.cmsg_len);
        if step == 0 {
            break;
        }
        offset = match offset.checked_add(step) {
            Some(next) => next,
            None => break,
        };
    }
    Ok(())
}

/// Installs received `SCM_RIGHTS` files and writes their descriptor numbers to user memory.
pub fn encode_scm_rights<C: NetHost>(
    cx: &mut C,
    msg_control: usize,
    msg_controllen: usize,
    rx_fds: Vec<Arc<File<C>>>,
    cloexec: bool,
    out_flags: &mut i32,
) -> Result<usize, Errno> {
    if rx_fds.is_empty() {
        return Ok(0);
    }
    let hdr_sz = size_of::<CmsgHdr>();
    if msg_control == 0 || msg_controllen < hdr_sz {
        *out_flags |= MSG_CTRUNC;
        for file in rx_fds {
            cx.fput(file);
        }
        return Ok(0);
    }
    let max_fit = (msg_controllen - hdr_sz) / size_of::<i32>();
    let deliver_count = rx_fds.len().min(max_fit);
    if deliver_count == 0 {
        *out_flags |= MSG_CTRUNC;
        for file in rx_fds {
            cx.fput(file);
        }
        return Ok(0);
    }
    if deliver_count < rx_fds.len() {
        *out_flags |= MSG_CTRUNC;
    }

    let fd_flags = if cloexec { FD_CLOEXEC } else { 0 };
    let mut installed = Vec::with_capacity(deliver_count);
    let mut iter = rx_fds.into_iter();
    for _ in 0..deliver_count {
        let Some(file) = iter.next() else {
            break;
        };
        match cx.fd_install(file, fd_flags) {
            // The receiver needs access to the file it is handed.
            Ok(fd) if cx.mac_fd(fd, &["read"]).is_err() => {
                let _ = cx.close_fd(fd);
                *out_flags |= MSG_CTRUNC;
            }
            Ok(fd) => installed.push(fd),
            Err(_) => {
                *out_flags |= MSG_CTRUNC;
                break;
            }
        }
    }
    for leftover in iter {
        cx.fput(leftover);
    }
    if installed.is_empty() {
        return Ok(0);
    }

    let payload_len = installed.len() * size_of::<i32>();
    let cmsg_len = hdr_sz + payload_len;
    let aligned_len = cmsg_align(cmsg_len).min(msg_controllen);
    let mut buf = alloc::vec![0u8; aligned_len];
    let cmsg_hdr = CmsgHdr {
        cmsg_len,
        cmsg_level: SOL_SOCKET,
        cmsg_type: SCM_RIGHTS,
    };
    buf[0..8].copy_from_slice(&cmsg_hdr.cmsg_len.to_ne_bytes());
    buf[8..12].copy_from_slice(&cmsg_hdr.cmsg_level.to_ne_bytes());
    buf[12..16].copy_from_slice(&cmsg_hdr.cmsg_type.to_ne_bytes());
    for (idx, fd) in installed.iter().enumerate() {
        let off = hdr_sz + idx * size_of::<i32>();
        buf[off..off + 4].copy_from_slice(&fd.to_ne_bytes());
    }
    if let Err(e) = uaccess::copy_to_user(msg_control, &buf) {
        for fd in installed {
            let _ = cx.close_fd(fd);
        }
        return Err(e);
    }
    Ok(aligned_len)
}
