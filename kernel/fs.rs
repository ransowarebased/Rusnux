//! Kernel runtime adapters for `rusnux-fs` (`procfs`, `procns`, `proc_attr`,
//! `d_path`, `file_table`, `elf_load`).

use crate::cgroupfs::CGROUPS;
use crate::fs::{FileOperations, Path};
use crate::nsproxy::{self, NsKind, INIT_PID_NS};
use crate::vfs::{ProcFs, VfsError};
use crate::{uaccess, KernelSyscallRuntime};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rusnux_arch::mmu::{PageTableAllocator, PageTableBuilder};
use rusnux_arch::usermode;
use rusnux_fs::elf_load::{self as raw_elf, DEFAULT_USER_STACK_PAGES, DEFAULT_USER_STACK_TOP};
use rusnux_fs::proc_attr::{self as raw_proc_attr, ProcAttrHost};
use rusnux_fs::procns::ProcNsOps;
use rusnux_linux_compat::errno::Errno;
use rusnux_security::selinux::TaskSecurity;

/// Built-in vDSO image built by `kernel/build.rs`.
const VDSO: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/vdso.so"));

pub use raw_elf::{
    load_elf_user_image, load_elf_user_image_with_backing, DynamicLoadPlan, LoadedDynamicUserImage,
    LoadedUserImage, DEFAULT_EXE_LOAD_BIAS, DEFAULT_INTERP_LOAD_BIAS,
};

/// Loads a dynamic ELF64 user image, using the built-in vDSO.
///
/// # Safety
/// Same safety requirements as [`raw_elf::load_dynamic_elf_user_image_with_backing`].
pub unsafe fn load_dynamic_elf_user_image_with_backing<
    A: PageTableAllocator,
    F: FnMut() -> Option<usize>,
>(
    plan: &DynamicLoadPlan<'_>,
    pt: &mut PageTableBuilder<'_, A>,
    alloc_pa: F,
) -> Result<LoadedDynamicUserImage, &'static str> {
    // SAFETY: Caller upholds `raw_elf::load_dynamic_elf_user_image_with_backing`.
    unsafe { raw_elf::load_dynamic_elf_user_image_with_backing(plan, pt, alloc_pa, VDSO) }
}

/// Loads `elf_bytes` into EL0 pages via `pt`, resets `runtime`, runs it in EL0,
/// and returns its exit code.
///
/// # Safety
/// Install the SVC handler for this runtime before entering userspace.
/// Same safety requirements as [`load_elf_user_image`] and [`usermode::enter_user_mode`].
pub unsafe fn run_elf_in_el0<A: PageTableAllocator>(
    elf_bytes: &[u8],
    pt: &mut PageTableBuilder<'_, A>,
    runtime: &mut KernelSyscallRuntime,
) -> Result<i32, &'static str> {
    // SAFETY: The loader requires disjoint, writable backing for the mapped pages.
    let loaded = unsafe {
        load_elf_user_image(
            elf_bytes,
            pt,
            DEFAULT_USER_STACK_TOP,
            DEFAULT_USER_STACK_PAGES,
        )
    }?;
    let mmap_base = loaded.brk_base.saturating_add(0x10_0000);
    runtime.reset_for_process(loaded.brk_base, mmap_base);
    runtime.unwind_on_exit = true;
    // SAFETY: The caller guarantees executable user mappings and a valid stack.
    Ok(unsafe { usermode::enter_user_mode(loaded.entry, loaded.stack_top, 0) })
}

pub(crate) mod file_table {
    use super::*;

    /// `struct file` as this kernel instantiates it.
    pub(crate) type File = crate::fs::File<KernelSyscallRuntime>;
    /// A counted reference to an open file. Drop it with [`KernelSyscallRuntime::fput`].
    pub(crate) type FileRef = Arc<File>;

    /// A new open file with one reference.
    pub(crate) fn alloc_file(
        f_op: impl FileOperations<KernelSyscallRuntime>,
        f_path: Option<Path>,
        f_flags: i32,
    ) -> FileRef {
        rusnux_fs::file_table::alloc_file(f_op, f_path, f_flags)
    }

    impl KernelSyscallRuntime {
        /// Drops a reference; the last one releases the file.
        pub(crate) fn fput(&mut self, file: FileRef) {
            rusnux_fs::file_table::fput(self, file);
        }
    }
}

pub(crate) mod d_path {
    use super::*;

    pub(crate) fn sys_getcwd(
        rt: &mut KernelSyscallRuntime,
        buf: usize,
        size: usize,
    ) -> Result<usize, Errno> {
        let cwd = rt.fs.lock().cwd.clone();
        rusnux_fs::d_path::sys_getcwd(&cwd, buf, size, uaccess::copy_to_user)
    }
}

pub(crate) mod procns {
    use super::*;

    // The index also determines the inode number of each namespace link.
    const NS_NAMES: [&str; NsKind::ALL.len()] = {
        let mut names = [""; NsKind::ALL.len()];
        let mut i = 0;
        while i < names.len() {
            names[i] = NsKind::ALL[i].name();
            i += 1;
        }
        names
    };

    /// Kernel implementation of [`ProcNsOps`] backed by `nsproxy` and `cgroupfs`.
    pub(crate) struct KernelProcNsOps;

    impl ProcNsOps for KernelProcNsOps {
        fn init_pid_ns(&self) -> u32 {
            INIT_PID_NS
        }

        fn ns_names(&self) -> &'static [&'static str] {
            &NS_NAMES
        }

        fn ns_link_target(&self, pid: u64, name: &str) -> Result<String, VfsError> {
            let kind = NsKind::ALL
                .into_iter()
                .find(|k| k.name() == name)
                .ok_or(VfsError::NotFound)?;
            let ns = nsproxy::process_ns(pid).ok_or(VfsError::NotFound)?;
            Ok(alloc::format!("{}:[{}]", kind.name(), ns.id(kind)))
        }

        fn cgroup_text(&self, pid: u64) -> String {
            CGROUPS.lock().proc_cgroup(pid, rusnux_cgroup::V2_ROOT)
        }

        fn global_pid(&self, pidns: u32, vpid: u64) -> Option<u64> {
            nsproxy::global_pid(pidns, vpid)
        }

        fn vpid(&self, pidns: u32, pid: u64) -> u64 {
            nsproxy::vpid(pidns, pid)
        }
    }

    pub(crate) type ProcView = rusnux_fs::procns::ProcView<KernelProcNsOps>;

    pub(crate) fn new_proc_view(inner: ProcFs, pidns: u32) -> ProcView {
        rusnux_fs::procns::ProcView::new(inner, pidns, KernelProcNsOps)
    }
}

pub(crate) mod proc_attr {
    use super::*;
    use crate::file_table::File;

    pub(crate) use raw_proc_attr::proc_attr_path;

    impl ProcAttrHost for KernelSyscallRuntime {
        fn current_pid(&self) -> u64 {
            self.pid
        }

        fn current_security(&self) -> TaskSecurity {
            self.cred.security
        }

        fn set_task_security(&mut self, security: TaskSecurity) {
            self.cred_mut().security = security;
            if let Some(task) = crate::task::SCHEDULER.lock().current_mut() {
                task.creds.security.sid = security.sid;
            }
            crate::vfs::procfs::set_task_security(self.pid, security);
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

        fn mac_active(&self) -> bool {
            KernelSyscallRuntime::mac_active(self)
        }

        fn mac_open(&mut self, path: &str, read: bool, write: bool) -> Result<(), Errno> {
            KernelSyscallRuntime::mac_open(self, path, true, read, write, false)
        }

        fn mac_self(&mut self, perm: &str) -> Result<(), Errno> {
            KernelSyscallRuntime::mac_self(self, perm)
        }

        fn mac_task(&mut self, target_sid: u32, perm: &str) -> Result<(), Errno> {
            KernelSyscallRuntime::mac_task(self, target_sid, perm)
        }

        fn sid_to_context(&self, sid: u32) -> Result<Vec<u8>, Errno> {
            crate::selinux_hooks::SELINUX
                .lock()
                .sid_to_context(sid)
                .map_err(crate::selinuxfs::selinux_to_errno)
        }

        fn context_to_sid(&self, ctx: &[u8]) -> Result<u32, Errno> {
            crate::selinux_hooks::SELINUX
                .lock()
                .context_to_sid(ctx)
                .map_err(|_| Errno::EINVAL)
        }
    }

    impl KernelSyscallRuntime {
        #[allow(clippy::too_many_arguments)]
        pub(crate) fn open_proc_attr(
            &mut self,
            path: &str,
            dir: &str,
            attr: usize,
            read: bool,
            write: bool,
            fd_flags: i32,
            status_flags: i32,
        ) -> Result<usize, Errno> {
            raw_proc_attr::open_proc_attr(
                self,
                path,
                dir,
                attr,
                read,
                write,
                fd_flags,
                status_flags,
            )
        }
    }
}

impl rusnux_fs::vfs_file::VfsHost for KernelSyscallRuntime {
    fn mounted_vfs(&self) -> Option<&crate::vfs::Vfs> {
        self.vfs.as_ref()
    }
    fn generic_file_mmap(
        &mut self,
        file: &file_table::File,
        request: &crate::fs::MmapRequest,
        vma: &mut rusnux_mm::vmm::VmArea,
    ) -> Result<(), Errno> {
        KernelSyscallRuntime::generic_file_mmap(self, file, request, vma)
    }
    fn check_write(&mut self, fd: i32) -> Result<(), Errno> {
        self.mac_fd(fd, &["write"])
    }
    fn path_security(&mut self, path: &str) -> Result<Option<(u32, &'static str)>, Errno> {
        KernelSyscallRuntime::path_security(self, path, false)
    }
}
