//! SELinux host adapters for the kernel syscall runtime.

use rusnux_linux::fdtable::FdTable;
use rusnux_fs::namespace::vfs_to_errno;
use crate::selinux_hooks::{MacHost, Object};
use crate::selinuxfs::SelinuxFsHost;
use crate::vfs::{NodeKind, VfsError};
use crate::KernelSyscallRuntime;
use alloc::string::String;
use alloc::vec::Vec;
use rusnux_linux_compat::errno::Errno;
use rusnux_security::selinux::TaskSecurity;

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
        let mut ro_fs = rusnux_fs::ext4_file::RO_FS.lock();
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
}
