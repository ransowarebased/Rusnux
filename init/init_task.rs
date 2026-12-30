//! Build the initial task, including its credentials and standard descriptors.

use rusnux_ipc::ashmem::AshmemRuntimeTable;
use crate::file::FdEntry;
use crate::file_table::alloc_file;
use crate::futex::FutexQueue;
use crate::itimer::ItimerVal;
use crate::memfd::MemfdTable;
use crate::mm::vmm::AddressSpace;
use crate::runtime::*;
use crate::task::Scheduler;
use crate::tty_io::{KernelTermios, TtyInput, TtyOutput, WinSize};
use crate::SECCOMP_MODE_DISABLED;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use rusnux_linux_compat::types::{Rlimit, SigAltStack};
use rusnux_net::inet::InetSocketTable;
use rusnux_net::netlink::NetlinkSocketTable;
use rusnux_security::selinux::SelinuxState;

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
        let mut eventfds = Vec::with_capacity(MAX_EVENTFDS);
        for _ in 0..MAX_EVENTFDS {
            eventfds.push(None);
        }
        Self {
            suid: 0,
            sgid: 0,
            fsuid: 0,
            fsgid: 0,
            groups: Vec::new(),
            pgid: 1,
            sid: 1,
            tty_pgid: 1,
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
            termios: KernelTermios::default(),
            winsize: WinSize::default(),
            itimers: [ItimerVal::default(); 3],
            eventfds,
            stdin_peek: None,
        }
    }
}

impl KernelSyscallRuntime {
    /// Creates a new runtime for PID 1 (`init`) with stdin/stdout/stderr open.
    pub fn new() -> Self {
        let mut fds = Vec::with_capacity(MAX_FDS);
        fds.push(Some(FdEntry {
            file: alloc_file(TtyInput, None, 0),
            fd_flags: 0,
        }));
        fds.push(Some(FdEntry {
            file: alloc_file(TtyOutput, None, 0),
            fd_flags: 0,
        }));
        fds.push(Some(FdEntry {
            file: alloc_file(TtyOutput, None, 0),
            fd_flags: 0,
        }));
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
            scheduler: Scheduler::new(),
            vfs: None,
            selinux: SelinuxState::new(),
            security: rusnux_security::selinux::TaskSecurity::new(
                crate::cred::Creds::root().selinux_sid,
            ),
            objects: Default::default(),
            syscall_count: 0,
            seccomp_denials: 0,
            cpu_count: DEFAULT_CPU_COUNT,
            trace_enabled: false,
            exec_path: String::from("/init"),
            umask: 0o022,
            personality: 0,
            trace: None,
            comm,
            dumpable: 1,
            no_new_privs: false,
            seccomp_mode: SECCOMP_MODE_DISABLED,
            seccomp_stack: None,
            seccomp_blocked: None,
            fds,
            pipes: PipeTable::new(),
            memfds: MemfdTable::new(),
            ashmem: AshmemRuntimeTable::new(MAX_ASHMEM),
            ro_fs: None,
            unix_socks: UnixSocketTable::new(),
            netlink_socks: NetlinkSocketTable::new(),
            inet_socks: InetSocketTable::new(),
            futex_waiters: FutexQueue::new(),
            map_page_cb: None,
            fallback_pool: UserPagePool::empty(),
            serial_shell: false,
            cwd: String::from("/"),
            zombies: Vec::new(),
            next_child_pid: 2,
            execve_hook: None,
            posix: Box::new(PosixState::new()),
            ns: crate::nsproxy::NsProxy::INIT,
            namespaces: crate::nsproxy::NsTables::new(),
            inet_meta: alloc::collections::BTreeMap::new(),
        }
    }
}

impl Default for KernelSyscallRuntime {
    fn default() -> Self {
        Self::new()
    }
}
