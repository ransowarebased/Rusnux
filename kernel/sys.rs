use super::{
    CAP_SETGID, CAP_SETUID, CAP_SYS_ADMIN, CAP_SYS_NICE, CAP_SYS_RESOURCE,
    uaccess, KernelSyscallRuntime, PR_GET_NAME, PR_GET_NO_NEW_PRIVS, PR_GET_SECCOMP, PR_SET_NAME,
    PR_SET_NO_NEW_PRIVS, PR_SET_VMA, RLIM_NLIMITS, SECCOMP_MODE_FILTER, SECCOMP_MODE_STRICT,
    SECCOMP_SET_MODE_STRICT,
};
use crate::mm::pmm::PMM;
use core::mem::size_of;
use rusnux_arch_aarch64::mmu::PAGE_SIZE;
use rusnux_arch_aarch64::{timer, IrqSafeSpinLock};
use rusnux_linux_compat::dispatch::{write_default_utsname, DEFAULT_COMPAT_RELEASE};
use rusnux_linux_compat::dispatch::SyscallHandler;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::{Rlimit, Sysinfo, Timeval, UtsName};

// `getpriority` / `setpriority` targets.
const PRIO_PROCESS: i32 = 0;
const PRIO_PGRP: i32 = 1;
const PRIO_USER: i32 = 2;
// `prctl` options.
const PR_GET_DUMPABLE: i32 = 3;
const PR_SET_DUMPABLE: i32 = 4;
const PR_SET_SECCOMP: i32 = 22;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct Tms {
    tms_utime: i64,
    tms_stime: i64,
    tms_cutime: i64,
    tms_cstime: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct Rusage {
    ru_utime: Timeval,
    ru_stime: Timeval,
    ru_maxrss: i64,
    ru_ixrss: i64,
    ru_idrss: i64,
    ru_isrss: i64,
    ru_minflt: i64,
    ru_majflt: i64,
    ru_nswap: i64,
    ru_inblock: i64,
    ru_oublock: i64,
    ru_msgsnd: i64,
    ru_msgrcv: i64,
    ru_nsignals: i64,
    ru_nvcsw: i64,
    ru_nivcsw: i64,
}

const _: () = {
    assert!(size_of::<Tms>() == 32);
    assert!(size_of::<Rusage>() == 144);
};

pub(super) fn sys_prctl(
    rt: &mut KernelSyscallRuntime,
    option: i32,
    arg2: usize,
    arg3: usize,
    _arg4: usize,
    _arg5: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    match option {
        PR_SET_NAME => {
            let mut comm = [0u8; 16];
            uaccess::copy_cstr_bytes_from_user(arg2, &mut comm[..15])?;
            rt.comm = comm;
            Ok(0)
        }
        PR_GET_NAME => {
            uaccess::copy_to_user(arg2, &rt.comm)?;
            Ok(0)
        }
        PR_GET_SECCOMP => Ok(rt.seccomp.mode as usize),
        PR_SET_SECCOMP => match arg2 as u32 {
            SECCOMP_MODE_STRICT => rt.sys_seccomp(SECCOMP_SET_MODE_STRICT, 0, 0),
            SECCOMP_MODE_FILTER => rt.install_seccomp_filter(0, arg3),
            _ => Err(Errno::EINVAL),
        },
        PR_GET_DUMPABLE => Ok(rt.dumpable),
        PR_SET_DUMPABLE => {
            rt.dumpable = if arg2 == 0 { 0 } else { 1 };
            Ok(0)
        }
        PR_SET_NO_NEW_PRIVS => {
            if arg2 != 1 {
                return Err(Errno::EINVAL);
            }
            rt.no_new_privs = true;
            Ok(0)
        }
        PR_GET_NO_NEW_PRIVS => Ok(usize::from(rt.no_new_privs)),
        PR_SET_VMA => Ok(0),
        _ => Err(Errno::EINVAL),
    }
}

pub(super) fn sys_getrlimit(
    rt: &mut KernelSyscallRuntime,
    resource: u32,
    rlim: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if rlim == 0 {
        return Err(Errno::EFAULT);
    }
    let idx = resource as usize;
    if idx >= RLIM_NLIMITS {
        return Err(Errno::EINVAL);
    }
    let lim = rt.signal.lock().rlimits[idx];
    uaccess::write_user_val(rlim, lim)?;
    Ok(0)
}

pub(super) fn sys_setrlimit(
    rt: &mut KernelSyscallRuntime,
    resource: u32,
    rlim: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if rlim == 0 {
        return Err(Errno::EFAULT);
    }
    let idx = resource as usize;
    if idx >= RLIM_NLIMITS {
        return Err(Errno::EINVAL);
    }
    let new_lim: Rlimit = uaccess::read_user_val(rlim)?;
    if new_lim.rlim_cur > new_lim.rlim_max {
        return Err(Errno::EINVAL);
    }
    let max_cur = rt.signal.lock().rlimits[idx].rlim_max;
    if new_lim.rlim_max > max_cur {
        if rt.cred.euid != 0 {
            return Err(Errno::EPERM);
        }
        rt.mac_capable(CAP_SYS_RESOURCE)?;
    }
    rt.signal.lock().rlimits[idx] = new_lim;
    Ok(0)
}

pub(super) fn sys_prlimit64(
    rt: &mut KernelSyscallRuntime,
    pid: i32,
    resource: u32,
    new_limit: usize,
    old_limit: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if pid != 0 && pid as u64 != rt.pid {
        return Err(Errno::ESRCH);
    }
    if old_limit != 0 {
        rt.sys_getrlimit(resource, old_limit)?;
    }
    if new_limit != 0 {
        rt.sys_setrlimit(resource, new_limit)?;
    }
    Ok(0)
}

static COMPAT_RELEASE: IrqSafeSpinLock<Option<&'static str>> = IrqSafeSpinLock::new(None);

/// Overrides the `utsname.release` string reported by `uname(2)` for a
/// platform or userspace compatibility profile (for example `"4.14.190-rusnux-0.1"`).
pub fn set_compat_release(release: &'static str) {
    *COMPAT_RELEASE.lock() = Some(release);
}

/// Returns the active `utsname.release` string reported by `uname(2)`.
pub fn compat_release() -> &'static str {
    COMPAT_RELEASE.lock().unwrap_or(DEFAULT_COMPAT_RELEASE)
}

pub(super) fn sys_uname(rt: &mut KernelSyscallRuntime, buf: usize) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let mut uts = UtsName::default();
    write_default_utsname(&mut uts);
    UtsName::copy_field(&mut uts.release, compat_release());
    UtsName::copy_field(&mut uts.nodename, &rt.uts.hostname);
    UtsName::copy_field(&mut uts.domainname, &rt.uts.domainname);
    rt.write_user_utsname(buf, &uts)?;
    Ok(0)
}

pub(super) fn sys_getpid(rt: &mut KernelSyscallRuntime) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    Ok(rt.pid as usize)
}

pub(super) fn sys_getppid(rt: &mut KernelSyscallRuntime) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    Ok(rt.ppid as usize)
}

pub(super) fn sys_gettid(rt: &mut KernelSyscallRuntime) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    Ok(rt.tid as usize)
}

pub(super) fn sys_getuid(rt: &mut KernelSyscallRuntime) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    Ok(rt.cred.uid as usize)
}

pub(super) fn sys_geteuid(rt: &mut KernelSyscallRuntime) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    Ok(rt.cred.euid as usize)
}

pub(super) fn sys_getgid(rt: &mut KernelSyscallRuntime) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    Ok(rt.cred.gid as usize)
}

pub(super) fn sys_getegid(rt: &mut KernelSyscallRuntime) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    Ok(rt.cred.egid as usize)
}

pub(super) fn sys_umask(rt: &mut KernelSyscallRuntime, mask: u32) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let mut fs = rt.fs.lock();
    let prev = fs.umask;
    fs.umask = mask & 0o777;
    Ok(prev as usize)
}

pub(super) fn sys_times(rt: &mut KernelSyscallRuntime, buf: usize) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let ticks = (timer::uptime_ms() / 10) as i64;
    if buf != 0 {
        uaccess::write_user_val(
            buf,
            Tms {
                tms_utime: ticks,
                tms_stime: 0,
                tms_cutime: 0,
                tms_cstime: 0,
            },
        )?;
    }
    Ok(ticks as usize)
}

pub(super) fn sys_getrusage(
    rt: &mut KernelSyscallRuntime,
    who: i32,
    usage: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if !matches!(who, -1..=1) {
        return Err(Errno::EINVAL);
    }
    if usage == 0 {
        return Err(Errno::EFAULT);
    }
    let ns = timer::uptime_ns();
    let ru = Rusage {
        ru_utime: Timeval {
            tv_sec: (ns / 1_000_000_000) as i64,
            tv_usec: ((ns % 1_000_000_000) / 1_000) as i64,
        },
        ..Rusage::default()
    };
    uaccess::write_user_val(usage, ru)?;
    Ok(0)
}

pub(super) fn sys_getpriority(
    rt: &mut KernelSyscallRuntime,
    which: i32,
    _who: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if !matches!(which, PRIO_PROCESS | PRIO_PGRP | PRIO_USER) {
        return Err(Errno::EINVAL);
    }
    // Linux syscall returns (20 - nice) in [1..=40].
    Ok((20 - rt.nice).clamp(1, 40) as usize)
}

pub(super) fn sys_setpriority(
    rt: &mut KernelSyscallRuntime,
    which: i32,
    _who: i32,
    prio: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if !matches!(which, PRIO_PROCESS | PRIO_PGRP | PRIO_USER) {
        return Err(Errno::EINVAL);
    }
    if prio.clamp(-20, 19) < rt.nice {
        rt.mac_capable(CAP_SYS_NICE)?;
    }
    rt.nice = prio.clamp(-20, 19);
    Ok(0)
}

pub(super) fn sys_setpgid(
    rt: &mut KernelSyscallRuntime,
    pid: i32,
    pgid: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if pid != 0 && pid as u64 != rt.pid {
        return Err(Errno::ESRCH);
    }
    if pgid < 0 {
        return Err(Errno::EINVAL);
    }
    rt.signal.lock().pgid = if pgid == 0 { rt.pid } else { pgid as u64 };
    Ok(0)
}

pub(super) fn sys_getpgid(rt: &mut KernelSyscallRuntime, pid: i32) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if pid != 0 && pid as u64 != rt.pid {
        return Err(Errno::ESRCH);
    }
    Ok(rt.signal.lock().pgid as usize)
}

pub(super) fn sys_getsid(rt: &mut KernelSyscallRuntime, pid: i32) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if pid != 0 && pid as u64 != rt.pid {
        return Err(Errno::ESRCH);
    }
    Ok(rt.signal.lock().sid as usize)
}

pub(super) fn sys_setsid(rt: &mut KernelSyscallRuntime) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    {
        let mut sig = rt.signal.lock();
        sig.pgid = rt.pid;
        sig.sid = rt.pid;
    }
    crate::tty_io::TTY.lock().tty_pgid = rt.pid;
    Ok(rt.pid as usize)
}

pub(super) fn sys_setuid(rt: &mut KernelSyscallRuntime, uid: u32) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if rt.cred.euid == 0 && rt.mac_capable(CAP_SETUID).is_ok() {
        let c = rt.cred_mut();
        c.uid = uid;
        c.euid = uid;
        c.suid = uid;
        c.fsuid = uid;
        Ok(0)
    } else if uid == rt.cred.uid || uid == rt.cred.suid {
        let c = rt.cred_mut();
        c.euid = uid;
        c.fsuid = uid;
        Ok(0)
    } else {
        Err(Errno::EPERM)
    }
}

pub(super) fn sys_setgid(rt: &mut KernelSyscallRuntime, gid: u32) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if rt.cred.euid == 0 && rt.mac_capable(CAP_SETGID).is_ok() {
        let c = rt.cred_mut();
        c.gid = gid;
        c.egid = gid;
        c.sgid = gid;
        c.fsgid = gid;
        Ok(0)
    } else if gid == rt.cred.gid || gid == rt.cred.sgid {
        let c = rt.cred_mut();
        c.egid = gid;
        c.fsgid = gid;
        Ok(0)
    } else {
        Err(Errno::EPERM)
    }
}

pub(super) fn sys_setreuid(
    rt: &mut KernelSyscallRuntime,
    ruid: u32,
    euid: u32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    rt.mac_new_uid(&[ruid, euid])?;
    let c = rt.cred_mut();
    if ruid != u32::MAX {
        c.uid = ruid;
    }
    if euid != u32::MAX {
        c.euid = euid;
        c.fsuid = euid;
    }
    Ok(0)
}

pub(super) fn sys_setregid(
    rt: &mut KernelSyscallRuntime,
    rgid: u32,
    egid: u32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    rt.mac_new_gid(&[rgid, egid])?;
    let c = rt.cred_mut();
    if rgid != u32::MAX {
        c.gid = rgid;
    }
    if egid != u32::MAX {
        c.egid = egid;
        c.fsgid = egid;
    }
    Ok(0)
}

pub(super) fn sys_setresuid(
    rt: &mut KernelSyscallRuntime,
    ruid: u32,
    euid: u32,
    suid: u32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    rt.mac_new_uid(&[ruid, euid, suid])?;
    let c = rt.cred_mut();
    if ruid != u32::MAX {
        c.uid = ruid;
    }
    if euid != u32::MAX {
        c.euid = euid;
        c.fsuid = euid;
    }
    if suid != u32::MAX {
        c.suid = suid;
    }
    Ok(0)
}

pub(super) fn sys_getresuid(
    rt: &mut KernelSyscallRuntime,
    ruid: usize,
    euid: usize,
    suid: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if ruid != 0 {
        uaccess::write_user_val(ruid, rt.cred.uid)?;
    }
    if euid != 0 {
        uaccess::write_user_val(euid, rt.cred.euid)?;
    }
    if suid != 0 {
        uaccess::write_user_val(suid, rt.cred.suid)?;
    }
    Ok(0)
}

pub(super) fn sys_setresgid(
    rt: &mut KernelSyscallRuntime,
    rgid: u32,
    egid: u32,
    sgid: u32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    rt.mac_new_gid(&[rgid, egid, sgid])?;
    let c = rt.cred_mut();
    if rgid != u32::MAX {
        c.gid = rgid;
    }
    if egid != u32::MAX {
        c.egid = egid;
        c.fsgid = egid;
    }
    if sgid != u32::MAX {
        c.sgid = sgid;
    }
    Ok(0)
}

pub(super) fn sys_getresgid(
    rt: &mut KernelSyscallRuntime,
    rgid: usize,
    egid: usize,
    sgid: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if rgid != 0 {
        uaccess::write_user_val(rgid, rt.cred.gid)?;
    }
    if egid != 0 {
        uaccess::write_user_val(egid, rt.cred.egid)?;
    }
    if sgid != 0 {
        uaccess::write_user_val(sgid, rt.cred.sgid)?;
    }
    Ok(0)
}

pub(super) fn sys_setfsuid(rt: &mut KernelSyscallRuntime, fsuid: u32) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let prev = rt.cred.fsuid;
    if rt.cred.euid == 0 || fsuid == rt.cred.uid || fsuid == rt.cred.euid || fsuid == rt.cred.suid {
        rt.cred_mut().fsuid = fsuid;
    }
    Ok(prev as usize)
}

pub(super) fn sys_setfsgid(rt: &mut KernelSyscallRuntime, fsgid: u32) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let prev = rt.cred.fsgid;
    if rt.cred.euid == 0 || fsgid == rt.cred.gid || fsgid == rt.cred.egid || fsgid == rt.cred.sgid {
        rt.cred_mut().fsgid = fsgid;
    }
    Ok(prev as usize)
}

pub(super) fn sys_sethostname(
    rt: &mut KernelSyscallRuntime,
    name: usize,
    len: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if rt.cred.euid != 0 {
        return Err(Errno::EPERM);
    }
    rt.mac_capable(CAP_SYS_ADMIN)?;
    if len > 64 {
        return Err(Errno::EINVAL);
    }
    let mut buf = [0u8; 64];
    uaccess::copy_from_user(name, &mut buf[..len])?;
    let s = core::str::from_utf8(&buf[..len]).map_err(|_| Errno::EINVAL)?;
    rt.uts.hostname.clear();
    rt.uts.hostname.push_str(s);
    Ok(0)
}

pub(super) fn sys_setdomainname(
    rt: &mut KernelSyscallRuntime,
    name: usize,
    len: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if rt.cred.euid != 0 {
        return Err(Errno::EPERM);
    }
    rt.mac_capable(CAP_SYS_ADMIN)?;
    if len > 64 {
        return Err(Errno::EINVAL);
    }
    let mut buf = [0u8; 64];
    uaccess::copy_from_user(name, &mut buf[..len])?;
    let s = core::str::from_utf8(&buf[..len]).map_err(|_| Errno::EINVAL)?;
    rt.uts.domainname.clear();
    rt.uts.domainname.push_str(s);
    Ok(0)
}

pub(super) fn sys_getcpu(
    rt: &mut KernelSyscallRuntime,
    cpu: usize,
    node: usize,
    _tcache: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if cpu != 0 {
        uaccess::write_user_val(cpu, 0u32)?;
    }
    if node != 0 {
        uaccess::write_user_val(node, 0u32)?;
    }
    Ok(0)
}

pub(super) fn sys_sysinfo(rt: &mut KernelSyscallRuntime, info: usize) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if info == 0 {
        return Err(Errno::EFAULT);
    }
    let ps = PMM.lock().stats();
    let used = ps
        .reserved_bytes
        .saturating_add(ps.allocated_frames.saturating_mul(PAGE_SIZE as u64));
    let freeram = ps.total_ram_bytes.saturating_sub(used);
    let si = Sysinfo {
        uptime: (timer::uptime_ns() / 1_000_000_000) as i64,
        loads: [0; 3],
        totalram: ps.total_ram_bytes,
        freeram,
        sharedram: 0,
        bufferram: 0,
        totalswap: 0,
        freeswap: 0,
        procs: 1,
        pad: 0,
        __pad2: 0,
        totalhigh: 0,
        freehigh: 0,
        mem_unit: 1,
        _f: [0; 4],
    };
    uaccess::write_user_val(info, si)?;
    Ok(0)
}

impl KernelSyscallRuntime {
    /// `capability { setuid }` when a call takes an identity the task lacks.
    fn mac_new_uid(&mut self, ids: &[u32]) -> Result<(), Errno> {
        let own = [self.cred.uid, self.cred.euid, self.cred.suid, u32::MAX];
        if ids.iter().all(|id| own.contains(id)) {
            return Ok(());
        }
        self.mac_capable(CAP_SETUID)
    }

    fn mac_new_gid(&mut self, ids: &[u32]) -> Result<(), Errno> {
        let own = [self.cred.gid, self.cred.egid, self.cred.sgid, u32::MAX];
        if ids.iter().all(|id| own.contains(id)) {
            return Ok(());
        }
        self.mac_capable(CAP_SETGID)
    }
}
