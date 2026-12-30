//! security.selinux through path, l* and f* syscall variants.

shared_operations! {
    use rusnux_security::selinux::SELINUX_MAX_CONTEXT_LEN;
    use rusnux_uapi::errno::Errno;

    pub const NAME: &str = "security.selinux";
    const CREATE: i32 = 1;
    const REPLACE: i32 = 2;

    pub fn output<U: crate::read_write::UserIo>(
        ptr: usize,
        size: usize,
        data: &[u8],
    ) -> Result<usize, Errno> {
        if size > 0 && !data.is_empty() {
            if size < data.len() {
                return Err(Errno::ERANGE);
            }
            U::copy_to_user(ptr, data)?;
        }
        Ok(data.len())
    }

    pub fn validate_set(flags: i32, size: usize, exists: bool) -> Result<(), Errno> {
        if !matches!(flags, 0 | CREATE | REPLACE) || !(1..=SELINUX_MAX_CONTEXT_LEN).contains(&size) {
            return Err(Errno::EINVAL);
        }
        if flags == CREATE && exists {
            return Err(Errno::EEXIST);
        }
        if flags == REPLACE && !exists {
            return Err(Errno::ENODATA);
        }
        Ok(())
    }
}

task_operations! {
    use super::{
        namespace::vfs_to_errno, selinux_hooks::class, selinuxfs::selinux_to_errno, uaccess,
        KernelSyscallRuntime, AT_FDCWD,
    };
    use alloc::vec;
    use rusnux_fs::xattr::{output, validate_set, NAME};
    use rusnux_linux_compat::errno::Errno;

    enum Target {
        Path(usize, bool),
        Fd(i32),
    }
    enum Operation {
        Read(usize, usize),
        List(usize, usize),
        Set(usize, usize, i32),
        Remove,
    }

    fn xattr(
        rt: &mut KernelSyscallRuntime,
        target: Target,
        name: usize,
        op: Operation,
    ) -> Result<usize, Errno> {
        let (path, follow, ext4) = match target {
            Target::Path(ptr, follow) => (rt.resolve_at(AT_FDCWD, ptr)?, follow, false),
            Target::Fd(fd) => match &rt.fdget(fd)?.file.f_path {
                Some(path) => (path.name.clone(), true, path.ext4),
                None => return Err(Errno::EOPNOTSUPP),
            },
        };
        rt.mac_walk(&path)?;
        let obj = rt.security_object(&path, follow, ext4)?;
        if !matches!(op, Operation::List(..)) && rt.read_cstr(name, 255)? != NAME {
            return Err(if matches!(op, Operation::Set(..)) {
                Errno::EOPNOTSUPP
            } else {
                Errno::ENODATA
            });
        }
        let old = rt.inode_sid(&obj);
        let class = class(obj.kind);
        match op {
            Operation::Read(ptr, size) => {
                rt.mac_allow(old, class, &["getattr"])?;
                // With a policy every inode has a context, stored or derived.
                let context = if rt.mac_active() && old != 0 {
                    crate::selinux_hooks::SELINUX
                        .lock()
                        .sid_to_context(old)
                        .map_err(selinux_to_errno)?
                } else {
                    obj.label.clone().ok_or(Errno::ENODATA)?
                };
                output::<KernelSyscallRuntime>(ptr, size, &context)
            }
            Operation::List(ptr, size) => {
                rt.mac_allow(old, class, &["getattr"])?;
                let labeled = obj.label.is_some() || rt.mac_active();
                output::<KernelSyscallRuntime>(
                    ptr,
                    size,
                    if labeled { b"security.selinux\0" } else { b"" },
                )
            }
            // Removing a mandatory label is not a relabel operation.
            Operation::Remove => Err(if obj.readonly {
                Errno::EROFS
            } else if obj.label.is_none() {
                Errno::ENODATA
            } else {
                Errno::EACCES
            }),
            Operation::Set(ptr, size, flags) => {
                if obj.readonly {
                    return Err(Errno::EROFS);
                }
                validate_set(flags, size, obj.label.is_some())?;
                let vfs = rt.vfs.as_ref().ok_or(Errno::ENOENT)?;
                let owner = vfs
                    .security_inode(&path, follow)
                    .map_err(vfs_to_errno)?
                    .1
                    .uid;
                if rt.cred.euid != 0 && rt.cred.euid != owner {
                    return Err(Errno::EPERM);
                }
                let mut data = vec![0; size];
                uaccess::copy_from_user(ptr, &mut data)?;
                if crate::selinux_hooks::SELINUX.lock().policy_info().is_some() {
                    let new = crate::selinux_hooks::SELINUX
                        .lock()
                        .context_to_sid(&data)
                        .map_err(selinux_to_errno)?;
                    let current = rt.cred.security.sid;
                    rt.avc_check(current, old, class, &["relabelfrom"], Some(&path))?;
                    rt.avc_check(current, new, class, &["relabelto"], Some(&path))?;
                    let mut selinux = crate::selinux_hooks::SELINUX.lock();
                    if let Some(id) = selinux.class_id(class) {
                        selinux
                            .validate_transition(old, new, current, id)
                            .map_err(selinux_to_errno)?;
                    }
                } else {
                    if rt.cred.euid != 0 {
                        return Err(Errno::EACCES);
                    }
                    let label = data.strip_suffix(&[0]).unwrap_or(&data);
                    if label.is_empty() || label.contains(&0) || core::str::from_utf8(label).is_err() {
                        return Err(Errno::EINVAL);
                    }
                }
                let vfs = rt.vfs.as_ref().ok_or(Errno::ENOENT)?;
                let (fs, st, _) = vfs.security_inode(&path, follow).map_err(vfs_to_errno)?;
                fs.set_security_label(st.ino, data).map_err(|e| {
                    if e == crate::vfs::VfsError::NotSupported {
                        Errno::EOPNOTSUPP
                    } else {
                        vfs_to_errno(e)
                    }
                })?;
                Ok(0)
            }
        }
    }

    pub(super) fn sys_setxattr(
        rt: &mut KernelSyscallRuntime,
        path: usize,
        name: usize,
        value: usize,
        size: usize,
        flags: i32,
        follow: bool,
    ) -> Result<usize, Errno> {
        xattr(
            rt,
            Target::Path(path, follow),
            name,
            Operation::Set(value, size, flags),
        )
    }
    pub(super) fn sys_fsetxattr(
        rt: &mut KernelSyscallRuntime,
        fd: i32,
        name: usize,
        value: usize,
        size: usize,
        flags: i32,
    ) -> Result<usize, Errno> {
        xattr(rt, Target::Fd(fd), name, Operation::Set(value, size, flags))
    }
    pub(super) fn sys_getxattr(
        rt: &mut KernelSyscallRuntime,
        path: usize,
        name: usize,
        value: usize,
        size: usize,
        follow: bool,
    ) -> Result<usize, Errno> {
        xattr(
            rt,
            Target::Path(path, follow),
            name,
            Operation::Read(value, size),
        )
    }
    pub(super) fn sys_fgetxattr(
        rt: &mut KernelSyscallRuntime,
        fd: i32,
        name: usize,
        value: usize,
        size: usize,
    ) -> Result<usize, Errno> {
        xattr(rt, Target::Fd(fd), name, Operation::Read(value, size))
    }
    pub(super) fn sys_listxattr(
        rt: &mut KernelSyscallRuntime,
        path: usize,
        list: usize,
        size: usize,
        follow: bool,
    ) -> Result<usize, Errno> {
        xattr(
            rt,
            Target::Path(path, follow),
            0,
            Operation::List(list, size),
        )
    }
    pub(super) fn sys_flistxattr(
        rt: &mut KernelSyscallRuntime,
        fd: i32,
        list: usize,
        size: usize,
    ) -> Result<usize, Errno> {
        xattr(rt, Target::Fd(fd), 0, Operation::List(list, size))
    }
    pub(super) fn sys_removexattr(
        rt: &mut KernelSyscallRuntime,
        path: usize,
        name: usize,
        follow: bool,
    ) -> Result<usize, Errno> {
        xattr(rt, Target::Path(path, follow), name, Operation::Remove)
    }
    pub(super) fn sys_fremovexattr(
        rt: &mut KernelSyscallRuntime,
        fd: i32,
        name: usize,
    ) -> Result<usize, Errno> {
        xattr(rt, Target::Fd(fd), name, Operation::Remove)
    }
}
