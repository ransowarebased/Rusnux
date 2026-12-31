//! Kernel-only probes for the boot self-test suite.

use crate::ashmem_file::ASHMEM;

/// Gives a boot self-test subsystem globals of its own. The live state returns
/// when the guard is dropped.
pub fn isolate_subsystems() -> impl Sized {
    (
        (
            crate::trace::TRACE.park(),
            crate::fork::NEXT_PID.park(),
            rusnux_fs::exec::EXECVE_HOOK.park(),
            crate::mm::mmap::MAP_PAGE_CB.park(),
            crate::task::SCHEDULER.park(),
            crate::nsproxy::NS_TABLES.park(),
            crate::selinux_hooks::SELINUX.park(),
            crate::selinux_hooks::OBJECT_LABELS.park(),
            rusnux_fs::ext4_file::RO_FS.park(),
        ),
        (
            rusnux_fs::pipe::PIPES.park(),
            crate::mm::memfd::MEMFDS.park(),
            ASHMEM.park(),
            rusnux_fs::eventfd::EVENTFDS.park(),
            rusnux_net::af_unix::UNIX_SOCKS.park(),
            rusnux_net::socket::NETLINK_SOCKS.park(),
            rusnux_net::socket::INET_SOCKS.park(),
            rusnux_net::filter::INET_META.park(),
            crate::tty_io::TTY.park(),
        ),
    )
}

use crate::entry::SyscallEntry;
use crate::runtime::KernelSyscallRuntime;

/// Inspect seccomp disposition without dispatching a handler.
pub fn enter_syscall(rt: &mut KernelSyscallRuntime, nr: usize, args: [usize; 6]) -> SyscallEntry {
    rt.enter_syscall(nr, args)
}

/// Count the references without cloning the file handle.
pub fn file_refs(rt: &KernelSyscallRuntime, fd: i32) -> Option<usize> {
    let idx = usize::try_from(fd).ok()?;
    let files = rt.files.lock();
    let entry = files.fds.get(idx)?.as_ref()?;
    Some(alloc::sync::Arc::strong_count(&entry.file))
}

/// Locate the ashmem region associated with a descriptor.
pub fn ashmem_id(rt: &KernelSyscallRuntime, fd: i32) -> Option<usize> {
    let idx = usize::try_from(fd).ok()?;
    let files = rt.files.lock();
    let entry = files.fds.get(idx)?.as_ref()?;
    Some(entry.file.private::<crate::ashmem_file::AshmemFile>()?.id)
}

/// Check whether an ashmem entry is live and how many mappings it has.
pub fn ashmem_map_count(id: usize) -> Option<usize> {
    ASHMEM.lock().get(id).map(|entry| entry.map_count())
}

/// Reclaim one unpinned page if the shrinker reports a candidate.
pub fn reclaim_ashmem() -> bool {
    let mut table = ASHMEM.lock();
    table.count_reclaimable_pages() > 0
        && table.shrink_unpinned(1, crate::mm::pmm::pmm_free_frame) > 0
}
