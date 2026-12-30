//! Kernel runtime adapters for external driver and security crates
//! (`rusnux-tty`, `rusnux-ashmem`, `rusnux-security`).

use crate::file_table::File;
use crate::namespace::vfs_to_errno;
use crate::selinux_hooks::{self as hooks, MacHost, Object, ObjectSecurity};
use crate::selinuxfs::{self, SelinuxFsHost};
use crate::vfs::{NodeKind, VfsError};
use crate::{uaccess, KernelSyscallRuntime, MAX_ASHMEM_BACKING_SIZE};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rusnux_arch::mmu::PageFlags;
use rusnux_arch::usermode;
use rusnux_drv_android::ashmem::ashmem_file::AshmemFileHost;
use rusnux_drv_android::ashmem::{AshmemPin, AshmemRuntimeTable};
use rusnux_lib::global::Global;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Stat;
use rusnux_security::selinux::TaskSecurity;
use rusnux_tty::TtyHost;

impl TtyHost for KernelSyscallRuntime {
    fn user_mode_active(&self) -> bool {
        usermode::is_user_mode_active()
    }

    fn session_id(&self) -> u64 {
        self.signal.lock().sid
    }

    fn vfs_node_rdev(&self, path: &str) -> Option<(NodeKind, u64)> {
        self.vfs
            .as_ref()
            .and_then(|vfs| vfs.stat(path).ok())
            .map(|st| (st.kind, st.rdev))
    }

    fn tty_stat(&self, fd: i32, stat: &mut Stat) {
        if let Some(vst) = self.vfs.as_ref().and_then(|v| v.stat("/dev/console").ok()) {
            stat.st_ino = vst.ino;
            stat.st_mode = 0o020_000 | (vst.mode & 0o7777);
            stat.st_rdev = vst.rdev;
        } else {
            stat.st_ino = (fd + 1) as u64;
            stat.st_mode = 0o020_666; // S_IFCHR | 0666
            stat.st_rdev = 0x0501; // /dev/console (5, 1)
        }
    }

    fn read_user_bytes(&self, addr: usize, dst: &mut [u8]) -> Result<(), Errno> {
        uaccess::copy_from_user(addr, dst)
    }

    fn write_user_bytes(&self, addr: usize, src: &[u8]) -> Result<(), Errno> {
        uaccess::copy_to_user(addr, src)
    }

    fn read_to_user(
        &mut self,
        buf: usize,
        count: usize,
        one_shot: bool,
        mut fill: impl FnMut(&mut Self, &mut [u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        crate::read_write::read_to_user(buf, count, one_shot, |chunk| fill(self, chunk))
    }

    fn write_from_user(
        &mut self,
        buf: usize,
        count: usize,
        mut sink: impl FnMut(&mut Self, &[u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        crate::read_write::write_from_user(buf, count, |chunk| sink(self, chunk))
    }
}

impl AshmemFileHost for KernelSyscallRuntime {
    fn ashmem_table(&self) -> &'static Global<AshmemRuntimeTable> {
        &crate::file::ASHMEM
    }

    fn max_backing_size(&self) -> usize {
        MAX_ASHMEM_BACKING_SIZE
    }

    fn ashmem_rdev(&self) -> u64 {
        crate::vfs::ASHMEM_CHAR_RDEV
    }

    fn euid(&self) -> u32 {
        self.cred.euid
    }

    fn fd_install(&mut self, file: Arc<File>, fd_flags: i32) -> Result<i32, Errno> {
        KernelSyscallRuntime::fd_install(self, file, fd_flags)
    }

    fn read_to_user(
        &mut self,
        buf: usize,
        count: usize,
        mut fill: impl FnMut(&mut Self, &mut [u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        crate::read_write::read_to_user(buf, count, false, |chunk| fill(self, chunk))
    }

    fn write_from_user(
        &mut self,
        buf: usize,
        count: usize,
        mut sink: impl FnMut(&mut Self, &[u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        crate::read_write::write_from_user(buf, count, |chunk| sink(self, chunk))
    }

    fn generic_file_llseek(
        &mut self,
        file: &File,
        offset: isize,
        whence: i32,
        size: impl FnOnce(&mut Self) -> Result<isize, Errno>,
    ) -> Result<usize, Errno> {
        crate::read_write::generic_file_llseek(file, offset, whence, || size(self))
    }

    fn copy_cstr_from_user(&self, addr: usize, dst: &mut [u8]) -> Result<usize, Errno> {
        uaccess::copy_cstr_bytes_from_user(addr, dst)
    }

    fn copy_to_user(&self, dst: usize, src: &[u8]) -> Result<(), Errno> {
        uaccess::copy_to_user(dst, src)
    }

    fn read_pin_from_user(&self, addr: usize) -> Result<AshmemPin, Errno> {
        uaccess::read_user_val::<AshmemPin>(addr)
    }

    fn zero_phys_page(&self, pa: u64) {
        crate::mmap::zero_phys_page(pa);
    }

    fn copy_from_phys_page(&self, pa: u64, off: usize, dst: &mut [u8]) {
        crate::mmap::copy_from_phys_page(pa, off, dst);
    }

    fn copy_to_phys_page(&self, pa: u64, off: usize, src: &[u8]) {
        crate::mmap::copy_to_phys_page(pa, off, src);
    }

    fn map_shared_page(&self, page_va: usize, pa: usize, flags: &PageFlags) -> Result<(), Errno> {
        crate::mmap::map_shared_page_hw(crate::mmap::map_page_cb(), page_va, pa, *flags)
    }

    fn finish_shared_map(&self, flags: &PageFlags) {
        crate::mmap::finish_shared_map_hw(crate::mmap::map_page_cb(), flags.executable);
    }

    fn path_security(&mut self, path: &str, follow: bool) -> Result<Option<(u32, &'static str)>, Errno> {
        KernelSyscallRuntime::path_security(self, path, follow)
    }
}

impl MacHost for KernelSyscallRuntime {
    fn current_security(&self) -> &TaskSecurity {
        &self.cred.security
    }

    fn current_pid(&self) -> u64 {
        self.pid
    }

    fn current_comm(&self) -> &[u8] {
        &self.comm
    }

    fn no_new_privs(&self) -> bool {
        self.no_new_privs
    }

    fn security_object(&mut self, path: &str, follow: bool, ext4: bool) -> Result<Object, Errno> {
        if !ext4 {
            if let Some(vfs) = &self.vfs {
                match vfs.security_inode(path, follow) {
                    Ok((fs, st, rel)) => {
                        return Ok(Object {
                            kind: st.kind,
                            label: fs.security_label(st.ino).map_err(vfs_to_errno)?,
                            readonly: false,
                            fstype: fs.fs_type(),
                            path: alloc::format!("/{rel}"),
                        })
                    }
                    Err(VfsError::NotFound) => (),
                    Err(err) => return Err(vfs_to_errno(err)),
                }
            }
        }
        let mut ro_fs = crate::ext4_file::RO_FS.lock();
        let backend = ro_fs.as_mut().ok_or(Errno::ENOENT)?;
        Ok(Object {
            kind: NodeKind::Regular,
            label: backend.security_label(path, follow)?,
            readonly: true,
            fstype: "ext4",
            path: String::from(path),
        })
    }

    fn proc_task_sid(&self, component: &str) -> Option<u32> {
        crate::vfs::procfs::task_sid(component)
    }

    fn fd_file_security(&mut self, fd: i32) -> Result<Option<(u32, &'static str)>, Errno> {
        self.with_file(fd, |rt, file| file.f_op.security(file, rt))
    }

    fn label_created(&self, path: &str, label: Option<Vec<u8>>) -> Result<(), Errno> {
        let Some(label) = label else { return Ok(()) };
        let vfs = self.vfs.as_ref().ok_or(Errno::ENOENT)?;
        let (fs, st, _) = vfs.security_inode(path, false).map_err(vfs_to_errno)?;
        match fs.set_security_label(st.ino, label) {
            Ok(()) | Err(VfsError::NotSupported) => Ok(()),
            Err(err) => {
                let _ = if st.kind == NodeKind::Directory {
                    vfs.rmdir(path)
                } else {
                    vfs.unlink(path)
                };
                Err(vfs_to_errno(err))
            }
        }
    }

    fn file_access(&self, fd: i32) -> Result<&'static [&'static str], Errno> {
        let flags = self.fdget(fd)?.file.flags();
        Ok(match flags & 3 {
            0 => &["read"],
            1 => &["write"],
            _ => &["read", "write"],
        })
    }
}

impl SelinuxFsHost for KernelSyscallRuntime {
    fn euid(&self) -> u32 {
        self.cred.euid
    }

    fn fd_install(&mut self, file: Arc<File>, fd_flags: i32) -> Result<i32, Errno> {
        KernelSyscallRuntime::fd_install(self, file, fd_flags)
    }

    fn validate_user_range(&self, addr: usize, len: usize, write: bool) -> Result<(), Errno> {
        uaccess::validate_user_range(addr, len, write)
    }

    fn copy_from_user(&self, src: usize, dst: &mut [u8]) -> Result<(), Errno> {
        uaccess::copy_from_user(src, dst)
    }

    fn copy_to_user(&self, dst: usize, src: &[u8]) -> Result<(), Errno> {
        uaccess::copy_to_user(dst, src)
    }

    fn generic_file_llseek(
        &mut self,
        file: &File,
        offset: isize,
        whence: i32,
        size: impl FnOnce(&mut Self) -> Result<isize, Errno>,
    ) -> Result<usize, Errno> {
        crate::read_write::generic_file_llseek(file, offset, whence, || size(self))
    }
}

impl KernelSyscallRuntime {
    pub(crate) fn mac_active(&self) -> bool {
        hooks::mac_active()
    }
    pub(crate) fn security_object(
        &mut self,
        path: &str,
        follow: bool,
        ext4: bool,
    ) -> Result<Object, Errno> {
        <Self as MacHost>::security_object(self, path, follow, ext4)
    }
    pub(crate) fn label_created(&self, path: &str, label: Option<Vec<u8>>) -> Result<(), Errno> {
        <Self as MacHost>::label_created(self, path, label)
    }
    pub(crate) fn mac_allow(
        &mut self,
        target: u32,
        class: &str,
        perms: &[&str],
    ) -> Result<(), Errno> {
        hooks::mac_allow(self, target, class, perms)
    }
    pub(crate) fn inode_sid(&mut self, obj: &Object) -> u32 {
        hooks::inode_sid(self, obj)
    }
    pub(crate) fn avc_check(
        &mut self,
        source: u32,
        target: u32,
        class: &str,
        perms: &[&str],
        path: Option<&str>,
    ) -> Result<(), Errno> {
        hooks::avc_check(self, source, target, class, perms, path)
    }
    pub(crate) fn mac_self(&mut self, perm: &str) -> Result<(), Errno> {
        hooks::mac_self(self, perm)
    }
    pub(crate) fn mac_task(&mut self, target: u32, perm: &str) -> Result<(), Errno> {
        hooks::mac_task(self, target, perm)
    }
    pub(crate) fn mac_signal(&mut self, target: u32, signal: u32) -> Result<(), Errno> {
        hooks::mac_signal(self, target, signal)
    }
    pub(crate) fn mac_capable(&mut self, capability: u32) -> Result<(), Errno> {
        hooks::mac_capable(self, capability)
    }
    pub(crate) fn mac_walk(&mut self, path: &str) -> Result<(), Errno> {
        hooks::mac_walk(self, path)
    }
    pub(crate) fn mac_path(
        &mut self,
        path: &str,
        follow: bool,
        perms: &[&str],
    ) -> Result<(), Errno> {
        hooks::mac_path(self, path, follow, perms)
    }
    pub(crate) fn mac_open(
        &mut self,
        path: &str,
        follow: bool,
        read: bool,
        write: bool,
        append: bool,
    ) -> Result<(), Errno> {
        hooks::mac_open(self, path, follow, read, write, append)
    }
    pub(crate) fn fd_security(&mut self, fd: i32) -> Result<Option<(u32, &'static str)>, Errno> {
        hooks::fd_security(self, fd)
    }
    pub(crate) fn path_security(
        &mut self,
        path: &str,
        ext4: bool,
    ) -> Result<Option<(u32, &'static str)>, Errno> {
        hooks::path_security(self, path, ext4)
    }
    pub(crate) fn or_kernel(&self, sid: u32) -> u32 {
        hooks::or_kernel(sid)
    }
    pub(crate) fn mac_fd(&mut self, fd: i32, perms: &[&str]) -> Result<(), Errno> {
        hooks::mac_fd(self, fd, perms)
    }
    pub(crate) fn mac_create(
        &mut self,
        path: &str,
        kind: NodeKind,
        extra: &[&str],
    ) -> Result<Option<Vec<u8>>, Errno> {
        hooks::mac_create(self, path, kind, extra)
    }
    pub(crate) fn mac_link(&mut self, old: &str, new: &str) -> Result<(), Errno> {
        hooks::mac_link(self, old, new)
    }
    pub(crate) fn mac_unlink(&mut self, path: &str, directory: bool) -> Result<(), Errno> {
        hooks::mac_unlink(self, path, directory)
    }
    pub(crate) fn mac_rename(&mut self, old: &str, new: &str) -> Result<(), Errno> {
        hooks::mac_rename(self, old, new)
    }
    pub(crate) fn mac_map(
        &mut self,
        file: Option<(u32, &'static str)>,
        shared: bool,
        write: bool,
        execute: bool,
    ) -> Result<(), Errno> {
        hooks::mac_map(self, file, shared, write, execute)
    }
    pub(crate) fn object_security(&self, key: (u8, usize)) -> ObjectSecurity {
        hooks::object_security(key)
    }
    pub(crate) fn mac_socket_create(
        &mut self,
        domain: i32,
        kind: i32,
        protocol: i32,
    ) -> Result<ObjectSecurity, Errno> {
        hooks::mac_socket_create(self, domain, kind, protocol)
    }
    pub(crate) fn mac_socket(&mut self, key: (u8, usize), perm: &str) -> Result<(), Errno> {
        hooks::mac_socket(self, key, perm)
    }
    pub(crate) fn mac_netlink_send(&mut self, id: usize, data: &[u8]) -> Result<(), Errno> {
        hooks::mac_netlink_send(self, id, data)
    }
    pub(crate) fn label_memfd(&mut self, id: usize) {
        hooks::label_memfd(self, id);
    }
    pub(crate) fn mac_ptrace(&mut self, tracer: u32, tracee: u32) -> Result<(), Errno> {
        hooks::mac_ptrace(self, tracer, tracee)
    }
    pub(crate) fn mac_mount(&mut self, target: &str) -> Result<(), Errno> {
        hooks::mac_mount(self, target)
    }
    pub(crate) fn mac_exec(&mut self, path: &str) -> Result<u32, Errno> {
        hooks::mac_exec(self, path)
    }
    pub(super) fn open_selinuxfs(
        &mut self,
        rel: &str,
        read: bool,
        write: bool,
        fd_flags: i32,
        status_flags: i32,
    ) -> Result<usize, Errno> {
        selinuxfs::open_selinuxfs(self, rel, read, write, fd_flags, status_flags)
    }
    pub(super) fn stat_selinuxfs(&mut self, rel: &str) -> Result<(u32, usize), Errno> {
        selinuxfs::stat_selinuxfs(self, rel)
    }
}

impl rusnux_drv_android::binder::rust_binder_main::BinderSecurity for KernelSyscallRuntime {
    fn mac_binder_context_mgr(&mut self) -> Result<(), Errno> {
        hooks::mac_binder_context_mgr(self)
    }
    fn mac_binder_transaction(
        &mut self,
        target: u32,
        call: bool,
        transfer: bool,
        fds: &[i32],
    ) -> Result<(), Errno> {
        hooks::mac_binder_transaction(self, target, call, transfer, fds)
    }
}
