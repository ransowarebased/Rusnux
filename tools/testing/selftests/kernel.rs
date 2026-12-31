//! Callable boot-time kernel self-tests returning a structured pass/fail summary.

use alloc::boxed::Box;
use core::alloc::Layout;

use rusnux_arch::timer;

use rusnux_kernel_core::elf::{Elf64Image, AT_ENTRY, AT_NULL, AT_PHNUM, EM_AARCH64, ET_DYN};
use rusnux_kernel_core::fdt::Fdt;
use rusnux_kernel_core::mm::heap::LinkedListHeap;
use rusnux_kernel_core::mm::pmm::FrameAllocator;
use rusnux_kernel_core::mm::vmm::{AddressSpace, VmArea, VmKind, VmProt};
use rusnux_kernel_core::task::Scheduler;
use rusnux_kernel_core::vfs::{DevTmpFs, Filesystem, NodeKind, ProcFs, SysFs, Vfs, VfsError};

use crate::devices;
use crate::futex::functional::futex_wait_wake;

/// Total number of core self-tests executed by [`run_selftests`].
pub const SELFTEST_COUNT: usize = 15;

/// Outcome of an individual boot-time self-test.
#[derive(Clone, Copy, Debug)]
pub struct SelfTestResult {
    /// Short identifier for the subsystem under test.
    pub name: &'static str,
    /// `true` if the self-test met all assertions.
    pub passed: bool,
    /// Brief human-readable explanation of the pass or failure reason.
    pub detail: &'static str,
}

impl SelfTestResult {
    pub(crate) const fn pass(name: &'static str, detail: &'static str) -> Self {
        Self {
            name,
            passed: true,
            detail,
        }
    }

    pub(crate) const fn fail(name: &'static str, detail: &'static str) -> Self {
        Self {
            name,
            passed: false,
            detail,
        }
    }
}

/// Aggregate result returned by [`run_selftests`].
#[derive(Clone, Copy, Debug)]
pub struct SelfTestSummary {
    /// Total number of tests recorded in `results`.
    pub total: usize,
    /// Number of tests that passed.
    pub passed: usize,
    /// Number of tests that failed.
    pub failed: usize,
    /// Per-test outcomes in execution order.
    pub results: [SelfTestResult; SELFTEST_COUNT],
}

impl SelfTestSummary {
    /// Returns `true` if every executed self-test passed.
    pub const fn all_passed(&self) -> bool {
        self.failed == 0
    }
}

/// Runs core kernel self-tests.
///
/// If `dtb_ptr` is provided and points to a valid FDT, the FDT self-test
/// validates that real device tree; otherwise it validates an embedded minimal FDT.
pub fn run_selftests(dtb_ptr: Option<usize>) -> SelfTestSummary {
    let _isolated = rusnux_kernel_core::selftest::isolate_subsystems();
    let results = [
        test_heap_coalescing(),
        test_pmm_reserved(),
        test_vmm_tracking(),
        test_fdt_parser(dtb_ptr),
        test_vfs_devfs_procfs(),
        test_elf64_parser(),
        test_timer_monotonic(),
        test_scheduler_rr(),
        test_runtime_syscalls(),
        test_seccomp_fork(),
        test_devfs_core_char_devices(),
        test_devfs_binderfs_separation(),
        devices::test_devtmpfs(),
        devices::test_sysfs(),
        devices::test_mount_and_uevent(),
    ];

    let mut passed = 0usize;
    for r in &results {
        if r.passed {
            passed += 1;
        }
    }

    SelfTestSummary {
        total: SELFTEST_COUNT,
        passed,
        failed: SELFTEST_COUNT - passed,
        results,
    }
}

fn test_heap_coalescing() -> SelfTestResult {
    #[repr(align(16))]
    struct Buf([u8; 4096]);
    let mut backing = Buf([0u8; 4096]);
    let mut heap = LinkedListHeap::empty();
    // SAFETY: `backing.0` is a live, 16-byte-aligned 4096-byte stack buffer
    // owned exclusively by this test for the lifetime of `heap`.
    unsafe { heap.init(backing.0.as_mut_ptr(), backing.0.len()) };

    let l1 = Layout::from_size_align(128, 16).unwrap();
    let l2 = Layout::from_size_align(256, 64).unwrap();
    let l_big = Layout::from_size_align(3840, 16).unwrap();

    let Some(p1) = heap.allocate(l1) else {
        return SelfTestResult::fail("heap", "alloc p1 failed");
    };
    let Some(p2) = heap.allocate(l2) else {
        return SelfTestResult::fail("heap", "alloc p2 failed");
    };
    if (p2.as_ptr() as usize) % 64 != 0 {
        return SelfTestResult::fail("heap", "alignment violated");
    }
    // SAFETY: `p2` and `p1` were returned by `heap.allocate` with matching
    // layouts `l2` and `l1` and have not been freed yet.
    unsafe {
        heap.deallocate(p2, l2);
        heap.deallocate(p1, l1);
    }
    let stats = heap.stats();
    if stats.free_blocks != 1 || stats.used_bytes != 0 {
        return SelfTestResult::fail("heap", "coalescing failed");
    }
    let Some(pb) = heap.allocate(l_big) else {
        return SelfTestResult::fail("heap", "post-coalesce big alloc failed");
    };
    // SAFETY: `pb` was returned by `heap.allocate(l_big)` and has not been freed.
    unsafe { heap.deallocate(pb, l_big) };
    SelfTestResult::pass("heap", "alloc/align/coalesce ok")
}

fn test_pmm_reserved() -> SelfTestResult {
    let mut pmm = FrameAllocator::new();
    if !pmm.add_ram_region(0x4000_0000, 0x0010_0000) {
        return SelfTestResult::fail("pmm", "add_ram failed");
    }
    // Reserve the first 64 KiB (e.g. hyp/smem/kernel stub).
    if !pmm.reserve_region(0x4000_0000, 0x0001_0000) {
        return SelfTestResult::fail("pmm", "reserve failed");
    }
    let Some(f1) = pmm.alloc_frame() else {
        return SelfTestResult::fail("pmm", "alloc_frame returned None");
    };
    if f1 < 0x4001_0000 {
        return SelfTestResult::fail("pmm", "allocated inside reserved range");
    }
    if !pmm.free_frame(f1) {
        return SelfTestResult::fail("pmm", "free_frame failed");
    }
    let Some(f2) = pmm.alloc_frame() else {
        return SelfTestResult::fail("pmm", "re-alloc returned None");
    };
    if f2 != f1 {
        return SelfTestResult::fail("pmm", "recycled frame mismatch");
    }
    SelfTestResult::pass("pmm", "alloc/free/reserved exclusion ok")
}

fn test_vmm_tracking() -> SelfTestResult {
    let mut vmm = AddressSpace::new_va39();
    let a1 = VmArea::new(0x10_0000, 0x10_4000, VmProt::rx(), VmKind::FileBacked, "text");
    let overlap = VmArea::new(0x10_2000, 0x10_6000, VmProt::rw(), VmKind::Anonymous, "bad");
    if vmm.add_area(a1).is_err() {
        return SelfTestResult::fail("vmm", "add_area failed");
    }
    if vmm.add_area(overlap).is_ok() {
        return SelfTestResult::fail("vmm", "overlap not rejected");
    }
    let Some(gap) = vmm.find_free_gap(0x4000, 0x1000, 0x10_0000) else {
        return SelfTestResult::fail("vmm", "find_free_gap returned None");
    };
    if gap != 0x10_4000 {
        return SelfTestResult::fail("vmm", "unexpected gap address");
    }
    SelfTestResult::pass("vmm", "area/overlap/gap ok")
}

/// Minimal synthetic FDT with root + `/chosen` (`bootargs="ok"`) for fallback testing.
const SYNTH_FDT: [u8; 116] = [
    // Header (40 bytes, 0..40)
    0xd0, 0x0d, 0xfe, 0xed, // magic
    0x00, 0x00, 0x00, 0x74, // totalsize = 116
    0x00, 0x00, 0x00, 0x38, // off_dt_struct = 56
    0x00, 0x00, 0x00, 0x68, // off_dt_strings = 104
    0x00, 0x00, 0x00, 0x28, // off_mem_rsvmap = 40
    0x00, 0x00, 0x00, 0x11, // version = 17
    0x00, 0x00, 0x00, 0x10, // last_comp_version = 16
    0x00, 0x00, 0x00, 0x00, // boot_cpuid_phys = 0
    0x00, 0x00, 0x00, 0x09, // size_dt_strings = 9
    0x00, 0x00, 0x00, 0x30, // size_dt_struct = 48
    // Mem reserve map terminator (16 bytes, 40..56)
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    // Struct block (48 bytes, 56..104)
    0x00, 0x00, 0x00, 0x01, // FDT_BEGIN_NODE
    0x00, 0x00, 0x00, 0x00, // "" root node
    0x00, 0x00, 0x00, 0x01, // FDT_BEGIN_NODE
    b'c', b'h', b'o', b's', b'e', b'n', 0, 0, // "chosen\0" padded
    0x00, 0x00, 0x00, 0x03, // FDT_PROP
    0x00, 0x00, 0x00, 0x03, // len = 3 ("ok\0")
    0x00, 0x00, 0x00, 0x00, // nameoff = 0 ("bootargs")
    b'o', b'k', 0, 0,       // value + pad
    0x00, 0x00, 0x00, 0x02, // FDT_END_NODE (chosen)
    0x00, 0x00, 0x00, 0x02, // FDT_END_NODE (root)
    0x00, 0x00, 0x00, 0x09, // FDT_END
    // Strings block (12 bytes, 104..116): "bootargs\0" + 3 pad bytes
    b'b', b'o', b'o', b't', b'a', b'r', b'g', b's', 0, 0, 0, 0,
];

fn test_fdt_parser(dtb_ptr: Option<usize>) -> SelfTestResult {
    if let Some(ptr) = dtb_ptr {
        if ptr != 0 {
            // SAFETY: Caller of `run_selftests` is responsible for passing a
            // readable DTB address (or `None`).
            if let Ok(fdt) = unsafe { Fdt::from_raw(ptr as *const u8) } {
                if fdt.find_node("/").is_some() {
                    return SelfTestResult::pass("fdt", "live DTB parsed ok");
                }
                return SelfTestResult::fail("fdt", "live DTB missing root node");
            }
        }
    }
    match Fdt::from_bytes(&SYNTH_FDT) {
        Ok(fdt) => match fdt.chosen_bootargs() {
            Some("ok") => SelfTestResult::pass("fdt", "synthetic DTB ok"),
            _ => SelfTestResult::fail("fdt", "synthetic bootargs mismatch"),
        },
        Err(_) => SelfTestResult::fail("fdt", "synthetic DTB parse error"),
    }
}

fn test_vfs_devfs_procfs() -> SelfTestResult {
    let mut vfs = Vfs::new();
    let dev = DevTmpFs::private();
    dev.register_core_nodes();
    dev.register_android_ipc_nodes();
    let proc = ProcFs::new();
    let sys = SysFs::new();

    if vfs.mount("/dev", Box::new(dev)).is_err()
        || vfs.mount("/proc", Box::new(proc)).is_err()
        || vfs.mount("/sys", Box::new(sys)).is_err()
    {
        return SelfTestResult::fail("vfs", "mount failed");
    }
    if vfs.stat("/dev/null").is_err()
        || vfs.stat("/dev/binderfs").is_err()
        || vfs.stat("/dev/binderfs/binder").is_err()
        || vfs.stat("/dev/ashmem").is_err()
    {
        return SelfTestResult::fail("vfs", "missing devtmpfs nodes");
    }
    let mut buf = [0u8; 64];
    match vfs.read("/proc/version", 0, &mut buf) {
        Ok(n) if n > 0 => {}
        _ => return SelfTestResult::fail("vfs", "/proc/version read failed"),
    }
    match vfs.read("/sys/kernel/name", 0, &mut buf) {
        Ok(n) if n > 0 => SelfTestResult::pass("vfs", "devtmpfs/procfs/sysfs ok"),
        _ => SelfTestResult::fail("vfs", "/sys read failed"),
    }
}

fn test_elf64_parser() -> SelfTestResult {
    // 64-byte ELF64 header + 56-byte PT_LOAD program header = 120 bytes.
    let mut img = [0u8; 120];
    img[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
    img[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
    img[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    img[24..32].copy_from_slice(&0x1000u64.to_le_bytes()); // e_entry
    img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    img[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // PT_LOAD covering [0..120]
    img[64..68].copy_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
    img[68..72].copy_from_slice(&5u32.to_le_bytes()); // p_flags = PF_R | PF_X
    img[72..80].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    img[80..88].copy_from_slice(&0x0u64.to_le_bytes()); // p_vaddr
    img[96..104].copy_from_slice(&120u64.to_le_bytes()); // p_filesz
    img[104..112].copy_from_slice(&4096u64.to_le_bytes()); // p_memsz
    img[112..120].copy_from_slice(&4096u64.to_le_bytes()); // p_align

    let Ok(parsed) = Elf64Image::parse(&img) else {
        return SelfTestResult::fail("elf64", "parse failed");
    };
    if parsed.load_segments().len() != 1 || parsed.relocated_entry(0x40_0000) != 0x40_1000 {
        return SelfTestResult::fail("elf64", "segment/entry mismatch");
    }
    let auxv = parsed.build_auxv(0x40_0000, 0, 4096, 0x7fff_0000, 0);
    let has_entry = auxv.iter().any(|e| e.key == AT_ENTRY && e.value == 0x40_1000);
    let has_phnum = auxv.iter().any(|e| e.key == AT_PHNUM && e.value == 1);
    let has_null = auxv.last().map(|e| e.key == AT_NULL).unwrap_or(false);
    if !(has_entry && has_phnum && has_null) {
        return SelfTestResult::fail("elf64", "auxv mismatch");
    }
    SelfTestResult::pass("elf64", "header/phdr/auxv ok")
}

fn test_timer_monotonic() -> SelfTestResult {
    let freq = timer::frequency_hz();
    if freq == 0 {
        return SelfTestResult::pass("timer", "skipped (CNTFRQ_EL0 == 0)");
    }
    let t0 = timer::ticks();
    for _ in 0..64 {
        core::hint::spin_loop();
    }
    let t1 = timer::ticks();
    if t1 >= t0 {
        SelfTestResult::pass("timer", "monotonic ok")
    } else {
        SelfTestResult::fail("timer", "counter moved backward")
    }
}

fn test_scheduler_rr() -> SelfTestResult {
    let mut sched = Scheduler::new();
    sched.set_timeslice(2);
    let a = sched.spawn("idle", 0x1000, 0x4000);
    let b = sched.spawn("init", 0x2000, 0x8000);
    if sched.pick_next() != Some(a) {
        return SelfTestResult::fail("sched", "first pick != a");
    }
    if sched.on_timer_tick() || !sched.on_timer_tick() {
        return SelfTestResult::fail("sched", "timeslice preemption mismatch");
    }
    if sched.pick_next() != Some(b) {
        return SelfTestResult::fail("sched", "round-robin pick != b");
    }
    SelfTestResult::pass("sched", "round-robin tick ok")
}

fn test_runtime_syscalls() -> SelfTestResult {
    use rusnux_linux_compat::dispatch::dispatch_syscall;
    use rusnux_linux_compat::syscall_nr::{
        SYS_CLOSE, SYS_EPOLL_CREATE1, SYS_GETPID, SYS_GETTID, SYS_OPENAT, SYS_UNAME,
    };
    use rusnux_linux_compat::types::UtsName;

    let mut rt = rusnux_kernel_core::runtime::KernelSyscallRuntime::new();
    rt.unwind_on_exit = false;
    rt.attach_vfs(rusnux_kernel_core::runtime::init_vfs_mounts());

    if dispatch_syscall(&mut rt, SYS_GETPID, [0; 6]) != 1
        || dispatch_syscall(&mut rt, SYS_GETTID, [0; 6]) != 1
    {
        return SelfTestResult::fail("runtime", "pid/tid mismatch");
    }
    let mut uts = UtsName::default();
    let uts_ptr = core::ptr::addr_of_mut!(uts) as usize;
    if dispatch_syscall(&mut rt, SYS_UNAME, [uts_ptr, 0, 0, 0, 0, 0]) != 0
        || !uts.sysname.starts_with(b"Rusnux\0")
    {
        return SelfTestResult::fail("runtime", "uname mismatch");
    }
    let Ok(epfd) = usize::try_from(dispatch_syscall(&mut rt, SYS_EPOLL_CREATE1, [0; 6])) else {
        return SelfTestResult::fail("runtime", "epoll_create1/close failed");
    };
    if epfd < 3 || dispatch_syscall(&mut rt, SYS_CLOSE, [epfd, 0, 0, 0, 0, 0]) != 0 {
        return SelfTestResult::fail("runtime", "epoll_create1/close failed");
    }
    if !futex_wait_wake::run(&mut rt) {
        return SelfTestResult::fail("runtime", "futex wait/wake mismatch");
    }
    let path = b"/dev/binder\0";
    let Ok(bfd) = usize::try_from(dispatch_syscall(
        &mut rt,
        SYS_OPENAT,
        [
            (rusnux_kernel_core::runtime::AT_FDCWD as isize).cast_unsigned(),
            path.as_ptr() as usize,
            0,
            0,
            0,
            0,
        ],
    )) else {
        return SelfTestResult::fail("runtime", "openat /dev/binder failed");
    };
    if bfd < 3 || dispatch_syscall(&mut rt, SYS_CLOSE, [bfd, 0, 0, 0, 0, 0]) != 0 {
        return SelfTestResult::fail("runtime", "openat /dev/binder failed");
    }
    SelfTestResult::pass("runtime", "syscalls/epoll/futex/devfs ok")
}

// A filter or `no_new_privs` set by a child is inherited by its own children
// and never reaches its parent, across context switches and exit.
fn test_seccomp_fork() -> SelfTestResult {
    use rusnux_kernel_core::seccomp::{
        SockFilter, SockFprog, BPF_ABS, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W,
        SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO,
    };
    use rusnux_linux_compat::dispatch::{dispatch_syscall, SyscallHandler};
    use rusnux_linux_compat::errno::Errno;
    use rusnux_linux_compat::syscall_nr::SYS_GETPID;

    let fail = |detail| SelfTestResult::fail("seccomp-fork", detail);
    let Ok(eperm) = u32::try_from(Errno::EPERM.code()) else {
        return fail("invalid EPERM code");
    };
    let prog = [
        SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, 0),
        SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_GETPID as u32, 0, 1),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | eperm),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    ];
    let fprog = SockFprog {
        len: prog.len() as u16,
        _pad: [0; 6],
        filter: prog.as_ptr() as u64,
    };
    let fprog_ptr = core::ptr::from_ref(&fprog) as usize;
    // PR_SET_NO_NEW_PRIVS = 38, PR_GET_NO_NEW_PRIVS = 39, PR_SET_SECCOMP = 22.
    let state = |rt: &mut rusnux_kernel_core::runtime::KernelSyscallRuntime| {
        (
            rt.sys_prctl(39, 0, 0, 0, 0),
            rt.seccomp_mode(),
            dispatch_syscall(rt, SYS_GETPID, [0; 6]) == Errno::EPERM.as_isize(),
        )
    };
    let clean = (Ok(0), 0, false);
    let filtered = (Ok(1), 2, true);

    let mut rt = Box::new(rusnux_kernel_core::runtime::KernelSyscallRuntime::new());
    rt.unwind_on_exit = false;
    // SAFETY: the user page pool is empty, so no memory is rebased or touched.
    let mut parent = unsafe { rt.fork_process(0, 0) };
    if rt.sys_prctl(38, 1, 0, 0, 0) != Ok(0)
        || rt.sys_prctl(22, 2, fprog_ptr, 0, 0) != Ok(0)
        || state(&mut rt) != filtered
    {
        return fail("child could not install a filter");
    }
    rt.swap_process_state(&mut parent);
    if state(&mut rt) != clean {
        return fail("child filter visible in parent after a switch");
    }
    rt.swap_process_state(&mut parent);
    // SAFETY: as above.
    let child = unsafe { rt.fork_process(0, 0) };
    if state(&mut rt) != filtered {
        return fail("filter not inherited by fork");
    }
    rt.reap_child(child, 0);
    if state(&mut rt) != filtered {
        return fail("child lost its filter after reaping");
    }
    rt.reap_child(parent, 0);
    if state(&mut rt) != clean {
        return fail("child filter left on parent after exit");
    }
    SelfTestResult::pass("seccomp-fork", "filters and no_new_privs are per process")
}

fn test_devfs_core_char_devices() -> SelfTestResult {
    let vfs = rusnux_kernel_core::runtime::init_vfs_mounts();

    // /dev/null: write succeeds, read returns EOF (0)
    let mut buf = [0xAAu8; 32];
    if vfs.write("/dev/null", 0, b"hello") != Ok(5) || vfs.read("/dev/null", 0, &mut buf) != Ok(0) {
        return SelfTestResult::fail("devfs-char", "/dev/null mismatch");
    }

    // /dev/zero: read fills with zeroes
    if vfs.read("/dev/zero", 0, &mut buf) != Ok(32) || buf.iter().any(|&b| b != 0) {
        return SelfTestResult::fail("devfs-char", "/dev/zero mismatch");
    }

    // /dev/urandom: non-zero, non-repeating, accepts entropy writes
    if vfs.write("/dev/urandom", 0, b"selftest-entropy-seed") != Ok(21) {
        return SelfTestResult::fail("devfs-char", "/dev/urandom write failed");
    }
    let mut r1 = [0u8; 32];
    let mut r2 = [0u8; 32];
    if vfs.read("/dev/urandom", 0, &mut r1) != Ok(32)
        || vfs.read("/dev/urandom", 0, &mut r2) != Ok(32)
    {
        return SelfTestResult::fail("devfs-char", "/dev/urandom read failed");
    }
    if r1.iter().all(|&b| b == 0) || r2.iter().all(|&b| b == 0) || r1 == r2 {
        return SelfTestResult::fail("devfs-char", "/dev/urandom weak/repeating output");
    }

    // /dev/kmsg: write appends to log ring, read returns bytes, EOF works
    let marker = b"selftest-kmsg-marker";
    if vfs.write("/dev/kmsg", 0, marker) != Ok(marker.len()) {
        return SelfTestResult::fail("devfs-char", "/dev/kmsg write failed");
    }
    let mut kbuf = [0u8; 128];
    let n = match vfs.read("/dev/kmsg", 0, &mut kbuf) {
        Ok(n) => n,
        Err(_) => return SelfTestResult::fail("devfs-char", "/dev/kmsg read failed"),
    };
    let ring_total = rusnux_kernel_core::log::ring_len() as u64;
    if n == 0 || vfs.read("/dev/kmsg", ring_total, &mut kbuf) != Ok(0) {
        return SelfTestResult::fail("devfs-char", "/dev/kmsg EOF mismatch");
    }

    SelfTestResult::pass("devfs-char", "null/zero/urandom/kmsg ok")
}

fn test_devfs_binderfs_separation() -> SelfTestResult {
    // 1. Core-only /dev must provide standard Unix nodes and must not expose
    //    vendor or Android IPC nodes.
    let core_dev = DevTmpFs::private();
    core_dev.register_core_nodes();
    let mut core_vfs = Vfs::new();
    if core_vfs.mount("/dev", Box::new(core_dev)).is_err() {
        return SelfTestResult::fail("binderfs", "core /dev mount failed");
    }
    for required in ["/dev/null", "/dev/zero", "/dev/urandom", "/dev/kmsg"] {
        if core_vfs.stat(required).is_err() {
            return SelfTestResult::fail("binderfs", "core node missing");
        }
    }
    for forbidden in ["/dev/diag", "/dev/binder", "/dev/binderfs"] {
        if core_vfs.stat(forbidden) != Err(VfsError::NotFound) {
            return SelfTestResult::fail("binderfs", "unexpected node in core /dev");
        }
    }

    // 2. Kernel Android IPC registration exposes /dev/binderfs/* + /dev/ashmem,
    //    NOT legacy /dev/{binder,hwbinder,vndbinder} directly.
    let dev = DevTmpFs::private();
    dev.register_core_nodes();
    dev.register_android_ipc_nodes();
    let mut ipc_vfs = Vfs::new();
    if ipc_vfs.mount("/dev", Box::new(dev)).is_err() {
        return SelfTestResult::fail("binderfs", "ipc /dev mount failed");
    }
    for node in [
        "/dev/binderfs/binder",
        "/dev/binderfs/hwbinder",
        "/dev/binderfs/vndbinder",
        "/dev/ashmem",
    ] {
        match ipc_vfs.stat(node) {
            Ok(st) if st.kind == NodeKind::CharDevice => {
                if node == "/dev/ashmem" && st.rdev != 0x0a04 {
                    return SelfTestResult::fail("binderfs", "/dev/ashmem rdev mismatch");
                }
            }
            _ => return SelfTestResult::fail("binderfs", "missing binderfs/ashmem char node"),
        }
    }
    for legacy in ["/dev/binder", "/dev/hwbinder", "/dev/vndbinder", "/dev/diag"] {
        if ipc_vfs.stat(legacy) != Err(VfsError::NotFound) {
            return SelfTestResult::fail("binderfs", "kernel unexpectedly exposed legacy node");
        }
    }

    // 3. Userspace (init.rc / ueventd.rc) creates /dev/binder -> /dev/binderfs/binder.
    let user_dev = DevTmpFs::private();
    user_dev.register_core_nodes();
    user_dev.register_android_ipc_nodes();
    if user_dev.symlink("/dev/binderfs/binder", "binder").is_err() {
        return SelfTestResult::fail("binderfs", "userspace symlink failed");
    }
    let mut user_vfs = Vfs::new();
    if user_vfs.mount("/dev", Box::new(user_dev)).is_err() {
        return SelfTestResult::fail("binderfs", "userspace /dev mount failed");
    }
    match user_vfs.lstat("/dev/binder") {
        Ok(st) if st.kind == NodeKind::Symlink => {}
        _ => return SelfTestResult::fail("binderfs", "lstat /dev/binder not symlink"),
    }
    if user_vfs.readlink("/dev/binder").as_deref() != Ok("/dev/binderfs/binder") {
        return SelfTestResult::fail("binderfs", "readlink /dev/binder mismatch");
    }
    let target_stat = match user_vfs.stat("/dev/binderfs/binder") {
        Ok(st) => st,
        Err(_) => return SelfTestResult::fail("binderfs", "stat /dev/binderfs/binder failed"),
    };
    match user_vfs.stat("/dev/binder") {
        Ok(st) if st.kind == NodeKind::CharDevice && st.rdev == target_stat.rdev => {}
        _ => return SelfTestResult::fail("binderfs", "symlink resolution mismatch"),
    }
    if user_vfs.readlink("/dev/binderfs") != Err(VfsError::InvalidArg) {
        return SelfTestResult::fail("binderfs", "readlink on directory should fail EINVAL");
    }
    let dev_entries = match user_vfs.readdir("/dev") {
        Ok(entries) => entries,
        Err(_) => return SelfTestResult::fail("binderfs", "readdir /dev failed"),
    };
    let has_binder_link = dev_entries
        .iter()
        .any(|e| e.name == "binder" && e.kind == NodeKind::Symlink);
    let has_binderfs_dir = dev_entries
        .iter()
        .any(|e| e.name == "binderfs" && e.kind == NodeKind::Directory);
    if !(has_binder_link && has_binderfs_dir) {
        return SelfTestResult::fail("binderfs", "readdir /dev missing binder/binderfs");
    }
    let bfs_entries = match user_vfs.readdir("/dev/binderfs") {
        Ok(entries) => entries,
        Err(_) => return SelfTestResult::fail("binderfs", "readdir /dev/binderfs failed"),
    };
    for name in ["binder", "hwbinder", "vndbinder"] {
        if !bfs_entries
            .iter()
            .any(|e| e.name == name && e.kind == NodeKind::CharDevice)
        {
            return SelfTestResult::fail("binderfs", "readdir /dev/binderfs incomplete");
        }
    }

    // 4. Syscall readlinkat must consult devtmpfs symlinks before virtual binder fallback.
    use rusnux_linux_compat::dispatch::SyscallHandler;
    use rusnux_linux_compat::errno::Errno;
    let binder_link = b"/dev/binder\0";
    let binderfs_dev = b"/dev/binderfs/binder\0";
    let mut rl_buf = [0u8; 64];

    let mut rt_sym = rusnux_kernel_core::runtime::KernelSyscallRuntime::new();
    rt_sym.unwind_on_exit = false;
    rt_sym.attach_vfs(user_vfs);
    let expected = b"/dev/binderfs/binder";
    if rt_sym.sys_readlinkat(
        rusnux_kernel_core::runtime::AT_FDCWD,
        binder_link.as_ptr() as usize,
        rl_buf.as_mut_ptr() as usize,
        rl_buf.len(),
    ) != Ok(expected.len())
        || &rl_buf[..expected.len()] != expected
    {
        return SelfTestResult::fail("binderfs", "sys_readlinkat /dev/binder symlink mismatch");
    }
    if rt_sym.sys_readlinkat(
        rusnux_kernel_core::runtime::AT_FDCWD,
        binderfs_dev.as_ptr() as usize,
        rl_buf.as_mut_ptr() as usize,
        rl_buf.len(),
    ) != Err(Errno::EINVAL)
    {
        return SelfTestResult::fail("binderfs", "sys_readlinkat /dev/binderfs/binder != EINVAL");
    }

    let mut rt_virt = rusnux_kernel_core::runtime::KernelSyscallRuntime::new();
    rt_virt.unwind_on_exit = false;
    rt_virt.attach_vfs(ipc_vfs);
    if rt_virt.sys_readlinkat(
        rusnux_kernel_core::runtime::AT_FDCWD,
        binder_link.as_ptr() as usize,
        rl_buf.as_mut_ptr() as usize,
        rl_buf.len(),
    ) != Err(Errno::EINVAL)
    {
        return SelfTestResult::fail("binderfs", "sys_readlinkat virtual /dev/binder != EINVAL");
    }

    SelfTestResult::pass("binderfs", "core/binderfs/symlink separation ok")
}
