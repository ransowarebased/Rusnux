//! Build the initial task, including its credentials and standard descriptors.

use crate::file::{FdEntry, FdKind};
use crate::itimer::ItimerVal;
use crate::mm::vmm::AddressSpace;
use crate::runtime::*;
use crate::SECCOMP_MODE_DISABLED;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use rusnux_linux_compat::types::{Rlimit, SigAltStack};

impl PosixState {
    fn new() -> Self {
        let mut rlimits = [Rlimit {
            rlim_cur: RLIM_INFINITY,
            rlim_max: RLIM_INFINITY,
        }; RLIM_NLIMITS];
        rlimits[RLIMIT_STACK_IDX] = Rlimit {
            rlim_cur: DEFAULT_STACK_RLIMIT,
            rlim_max: RLIM_INFINITY,
        };
        rlimits[RLIMIT_NOFILE_IDX] = Rlimit {
            rlim_cur: DEFAULT_NOFILE_RLIMIT,
            rlim_max: DEFAULT_NOFILE_RLIMIT * 4,
        };
        Self {
            suid: 0,
            sgid: 0,
            fsuid: 0,
            fsgid: 0,
            groups: Vec::new(),
            pgid: 1,
            sid: 1,
            nice: 0,
            hostname: String::from(rusnux_linux_compat::DEFAULT_COMPAT_NODENAME),
            domainname: String::from(rusnux_linux_compat::DEFAULT_COMPAT_DOMAIN),
            root_dir: String::from("/"),
            rlimits,
            sig_mask: 0,
            sig_pending: 0,
            sig_suspend_saved: None,
            sig_altstack: SigAltStack {
                ss_sp: 0,
                ss_flags: SS_DISABLE,
                _pad: 0,
                ss_size: 0,
            },
            itimers: [ItimerVal::default(); 3],
        }
    }
}

/// Gives a boot self-test subsystem globals of its own. The live state returns
/// when the guard is dropped.
pub(crate) fn isolate_subsystems() -> impl Sized {
    (
        (
            crate::futex::FUTEX_QUEUE.park(),
            crate::trace::TRACE.park(),
            crate::fork::NEXT_PID.park(),
            crate::exec::EXECVE_HOOK.park(),
            crate::mmap::MAP_PAGE_CB.park(),
            crate::task::SCHEDULER.park(),
            crate::nsproxy::NS_TABLES.park(),
            crate::selinux_hooks::SELINUX.park(),
            crate::selinux_hooks::OBJECT_LABELS.park(),
            crate::ext4_file::RO_FS.park(),
        ),
        (
            crate::pipe::PIPES.park(),
            crate::memfd::MEMFDS.park(),
            crate::file::ASHMEM.park(),
            crate::eventfd::EVENTFDS.park(),
            crate::af_unix::UNIX_SOCKS.park(),
            crate::socket::NETLINK_SOCKS.park(),
            crate::socket::INET_SOCKS.park(),
            crate::bpf_syscall::INET_META.park(),
            crate::tty_io::TTY.park(),
        ),
    )
}

impl KernelSyscallRuntime {
    /// Creates a new runtime for PID 1 (`init`) with stdin/stdout/stderr open.
    pub fn new() -> Self {
        let mut fds = Vec::with_capacity(MAX_FDS);
        fds.push(Some(FdEntry::new(FdKind::Stdin, 0, 0)));
        fds.push(Some(FdEntry::new(FdKind::Stdout, 0, 0)));
        fds.push(Some(FdEntry::new(FdKind::Stderr, 0, 0)));
        for _ in 3..MAX_FDS {
            fds.push(None);
        }
        let mut comm = [0u8; 16];
        comm[..4].copy_from_slice(b"init");
        Self {
            pid: 1,
            tid: 1,
            ppid: 0,
            uid: 0,
            euid: 0,
            gid: 0,
            egid: 0,
            clear_child_tid: 0,
            robust_list_head: 0,
            robust_list_len: 0,
            brk_base: DEFAULT_USER_BRK_BASE,
            brk_cur: DEFAULT_USER_BRK_BASE,
            mmap_cursor: DEFAULT_USER_MMAP_BASE,
            exit_status: None,
            unwind_on_exit: true,
            vmm: AddressSpace::new_va39(),
            vfs: None,
            security: rusnux_security::selinux::TaskSecurity::new(
                crate::cred::Creds::root().selinux_sid,
            ),
            seccomp_denials: 0,
            exec_path: String::from("/init"),
            umask: 0o022,
            personality: 0,
            comm,
            dumpable: 1,
            no_new_privs: false,
            seccomp_mode: SECCOMP_MODE_DISABLED,
            seccomp_stack: None,
            seccomp_blocked: None,
            fds,
            fallback_pool: UserPagePool::empty(),
            cwd: String::from("/"),
            zombies: Vec::new(),
            posix: Box::new(PosixState::new()),
            ns: crate::nsproxy::NsProxy::INIT,
        }
    }
}

impl Default for KernelSyscallRuntime {
    fn default() -> Self {
        Self::new()
    }
}
