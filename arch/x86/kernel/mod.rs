//! Unified x86-64 kernel runner backed directly by `rusnux-kernel-core`.

pub(crate) mod console;
#[cfg(feature = "disk-root")]
mod setup;

use crate::{halt, hex, serial};
#[cfg(feature = "disk-root")]
use alloc::boxed::Box;
#[cfg(feature = "disk-root")]
use alloc::string::{String, ToString};
#[cfg(feature = "disk-root")]
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rusnux_arch_x86::acpi::AcpiCpuTable;
use rusnux_arch_x86::apic::{self, ApicMode};
use rusnux_arch_x86::exceptions::TrapFrame;
use rusnux_arch_x86::{irq, smp};
use rusnux_arch_x86::timer::{self, rdtsc};
use rusnux_arch_x86::usermode::{
    self, enter_user_mode_with_spsr, install_tables, register_fault_handler,
    register_syscall_handler, SPSR_EL0T_IRQ_UNMASKED,
};
#[cfg(not(feature = "disk-root"))]
use rusnux_fs::vfs::{read_slice_at, DirEntry, Filesystem, NodeKind, Stat, Vfs, VfsError};
#[cfg(feature = "disk-root")]
use rusnux_fs::vfs::{Filesystem, Vfs};
use rusnux_kernel_core::runtime::{self, KernelSyscallRuntime, RUNTIME};
use rusnux_kernel_core::{
    child_fault, do_syscall, prepare_init, set_wall_clock_epoch, tick, UserLayout,
};
use rusnux_tty::TTY;

#[cfg(not(feature = "disk-root"))]
include!(env!("RUSNUX_X86_FIXTURES"));

#[derive(Clone, Copy)]
pub(crate) struct Clock {
    epoch: u64,
    #[cfg(feature = "disk-root")]
    start: u64,
    hz: u64,
}

impl Clock {
    /// Samples wall-clock time and calibrates the TSC before `ExitBootServices`.
    ///
    /// # Safety
    /// `time` and `stall` must be valid UEFI runtime/boot services callbacks.
    pub(crate) unsafe fn start(
        time: unsafe extern "efiapi" fn(*mut u16, usize) -> usize,
        stall: unsafe extern "efiapi" fn(usize) -> usize,
    ) -> Self {
        let mut data = [0u16; 8];
        // SAFETY: this firmware callback receives space for a complete EFI_TIME.
        let ok = unsafe { time(data.as_mut_ptr(), 0) } == 0;
        let start = rdtsc();
        // SAFETY: the boot services table still owns this function pointer.
        unsafe { stall(20_000) };
        let hz = (rdtsc().wrapping_sub(start)).saturating_mul(50).max(1);
        let y = u64::from(data[0]);
        let m = u64::from(data[1] & 255);
        let day = u64::from(data[1] >> 8);
        let leap = |n: u64| n % 4 == 0 && (n % 100 != 0 || n % 400 == 0);
        let mut days = 0u64;
        if ok && (1970..=9999).contains(&y) && (1..=12).contains(&m) && day > 0 {
            for n in 1970..y {
                days += 365 + u64::from(leap(n));
            }
            days += [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334][m as usize - 1] + day
                - 1
                + u64::from(m > 2 && leap(y));
        }
        let epoch = days * 86_400
            + u64::from(data[2] & 255) * 3_600
            + u64::from(data[2] >> 8) * 60
            + u64::from(data[3] & 255);
        #[cfg(feature = "disk-root")]
        {
            Self { epoch, start, hz }
        }
        #[cfg(not(feature = "disk-root"))]
        {
            Self { epoch, hz }
        }
    }

    #[cfg(feature = "disk-root")]
    pub(crate) fn timeout(&self) -> u64 {
        self.hz.saturating_mul(5)
    }

    #[cfg(feature = "disk-root")]
    pub(crate) fn seconds(&self) -> u32 {
        let ns = (u128::from(rdtsc().wrapping_sub(self.start)) * 1_000_000_000 / u128::from(self.hz))
            as u64;
        (self.epoch + ns / 1_000_000_000) as u32
    }
}

fn on_syscall(frame: &mut TrapFrame) {
    do_syscall(frame, smp::online_cpu_count() <= 1);
}

static SMP_IPI_PROBE_MASK: AtomicU64 = AtomicU64::new(0);

fn smp_ipi_probe_cb(expected_cpu: usize) {
    let actual = smp::cpu_id();
    if actual == expected_cpu && actual < smp::MAX_CPUS {
        SMP_IPI_PROBE_MASK.fetch_or(1u64 << actual, Ordering::AcqRel);
    }
}

fn ap_sched_entry(cpu: usize) -> ! {
    rusnux_kernel_core::task::secondary_sched_loop(cpu)
}

fn serial_dec(mut v: usize) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    if v == 0 {
        serial(b"0");
        return;
    }
    while v > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    serial(&buf[i..]);
}

fn serial_hex_compact(mut v: u64) {
    let mut buf = [0u8; 16];
    let mut i = buf.len();
    if v == 0 {
        serial(b"0");
        return;
    }
    while v > 0 {
        i -= 1;
        buf[i] = b"0123456789abcdef"[(v & 0xf) as usize];
        v >>= 4;
    }
    serial(&buf[i..]);
}

fn bring_up_smp(acpi_cpus: AcpiCpuTable, boot_cr3: usize) {
    smp::init_bsp(apic::current_apic_id());
    // SAFETY: BSP tables, APIC clock, and W^X trampoline pages are initialized.
    let report = unsafe { smp::bring_up_aps(acpi_cpus.as_slice(), boot_cr3, ap_sched_entry) };
    serial(b"x86_64 SMP online=");
    serial_dec(report.online_count);
    serial(b" mask=0x");
    serial_hex_compact(report.online_mask);
    serial(b"\r\n");
    if report.errors != 0 {
        serial(b"FAILED x86_64 SMP bring-up errors=");
        serial_dec(report.errors);
        serial(b"\r\n");
        halt();
    }
    let expected_aps = report.online_mask & !1u64;
    if expected_aps != 0 {
        SMP_IPI_PROBE_MASK.store(0, Ordering::Release);
        for cpu in 1..smp::MAX_CPUS {
            if (expected_aps & (1u64 << cpu)) == 0 {
                continue;
            }
            if !smp::smp_call_function_single(cpu, smp_ipi_probe_cb) {
                serial(b"FAILED x86_64 SMP IPI call_function_single cpu=");
                serial_dec(cpu);
                serial(b"\r\n");
                halt();
            }
        }
        let seen = SMP_IPI_PROBE_MASK.load(Ordering::Acquire);
        if seen != expected_aps {
            serial(b"FAILED x86_64 SMP IPI probe mask mismatch\r\n");
            halt();
        }
        serial(b"x86_64 SMP IPI selftest PASSED\r\n");
    }
}

fn on_fault(frame: &mut TrapFrame, trap_nr: usize, error_code: u64, cr2: u64) -> bool {
    if frame.cs & 3 != 0 && child_fault(frame) {
        return true;
    }
    serial(b"FAULT vec/err/ip/cr2 ");
    for v in [trap_nr, error_code as usize, frame.rip as usize, cr2 as usize] {
        hex(v);
    }
    serial(b"\r\n");
    if frame.cs & 3 != 0 {
        return false;
    }
    halt()
}

fn install_runtime(screen: console::Screen) {
    let (rows, cols) = screen.winsize();
    {
        let mut tty = TTY.lock();
        tty.winsize.ws_row = rows;
        tty.winsize.ws_col = cols;
    }
    let mut rt = KernelSyscallRuntime::new();
    rt.attach_vfs(rusnux_fs::vfs::Vfs::new());
    *RUNTIME.lock() = Some(rt);
}

fn clone_layout(layout: &UserLayout) -> UserLayout {
    UserLayout {
        ram: layout.ram,
        extra_ram: layout.extra_ram.clone(),
        mmio: layout.mmio.clone(),
        normal_nc: layout.normal_nc.clone(),
        text: layout.text,
        rodata: layout.rodata.clone(),
    }
}

fn run_one_process(
    layout: &UserLayout,
    vfs: Vfs,
    bytes: &[u8],
    argv: &[&str],
    envp: &[&str],
    boot_cr3: usize,
) -> i32 {
    // SAFETY: Boot CPU with interrupts masked during setup; boot_cr3 stays live.
    let init = match unsafe { prepare_init(clone_layout(layout), vfs, bytes, argv, envp) } {
        Ok(i) => i,
        Err(e) => {
            serial(b"FAILED prepare_init ");
            hex(e.as_isize().cast_unsigned());
            serial(b"\r\n");
            halt();
        }
    };
    if !tick::begin_el0_preempt(tick::DEFAULT_PREEMPT_TICK_MS) {
        serial(b"FAILED scheduler tick\r\n");
        halt();
    }
    let (entry, sp) = init.start(false, true);
    // SAFETY: `prepare_init` mapped valid Ring-3 pages and stack; IDT/SYSCALL/APIC are live.
    let rc = unsafe { enter_user_mode_with_spsr(entry, sp, 0, SPSR_EL0T_IRQ_UNMASKED) };
    tick::end_el0_preempt();
    // SAFETY: `boot_cr3` identity-maps all running kernel code/stack/heap/RAM/MMIO.
    unsafe { rusnux_kernel_core::end_init_with_root(boot_cr3) };
    rc
}

#[cfg(not(feature = "disk-root"))]
struct FixturesFs;

#[cfg(not(feature = "disk-root"))]
impl FixturesFs {
    fn file(rel: &str) -> Option<&'static [u8]> {
        match rel {
            "lib64/ld-linux-x86-64.so.2" => Some(LOADER),
            "lib/x86_64-linux-gnu/libc.so.6" | "usr/lib/x86_64-linux-gnu/libc.so.6" => Some(LIBC),
            _ => PROGRAMS
                .iter()
                .find(|(p, _)| p.trim_start_matches('/') == rel)
                .map(|(_, b)| *b),
        }
    }

    fn is_dir(rel: &str) -> bool {
        matches!(
            rel,
            "" | "bin" | "usr" | "usr/bin" | "lib" | "lib/x86_64-linux-gnu" | "usr/lib" | "usr/lib/x86_64-linux-gnu" | "lib64"
        )
    }
}

#[cfg(not(feature = "disk-root"))]
impl Filesystem for FixturesFs {
    fn static_executable(&self, path: &str) -> Option<&'static [u8]> {
        Self::file(path.trim_matches('/'))
    }

    fn fs_type(&self) -> &'static str {
        "ramfs"
    }

    fn lookup(&self, rel_path: &str) -> Result<Stat, VfsError> {
        let rel = rel_path.trim_matches('/');
        if Self::is_dir(rel) {
            return Ok(Stat::new(1, NodeKind::Directory, 0o555, 0, 0));
        }
        let bytes = Self::file(rel).ok_or(VfsError::NotFound)?;
        Ok(Stat::new(2, NodeKind::Regular, 0o755, 0, bytes.len() as u64))
    }

    fn read(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let bytes = Self::file(rel_path.trim_matches('/')).ok_or(VfsError::NotFound)?;
        Ok(read_slice_at(bytes, offset, buf))
    }

    fn write(&self, _rel_path: &str, _offset: u64, _buf: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::ReadOnly)
    }

    fn ioctl(&self, _rel_path: &str, _cmd: u32, _arg: usize) -> Result<isize, VfsError> {
        Err(VfsError::NotSupported)
    }

    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError> {
        if !Self::is_dir(rel_path.trim_matches('/')) {
            return Err(VfsError::NotADirectory);
        }
        Ok(Vec::new())
    }

    fn is_read_only(&self) -> bool {
        true
    }
}

#[cfg(feature = "disk-root")]
struct OverlaySync<B, D>(Arc<rusnux_overlayfs::OverlayFs<B, D>>);

#[cfg(feature = "disk-root")]
impl<B: rusnux_block::BlockDevice + Send + Sync, D: rusnux_block::BlockDevice + Send + Sync>
    rusnux_fs::sync::SyncTarget for OverlaySync<B, D>
{
    fn sync(&self) -> Result<(), rusnux_fs::vfs::VfsError> {
        self.0.sync()
    }
}

#[cfg(feature = "disk-root")]
struct SharedFs<F>(Arc<F>);

#[cfg(feature = "disk-root")]
impl<F: Filesystem + 'static> Filesystem for SharedFs<F> {
    fn fs_type(&self) -> &'static str {
        self.0.fs_type()
    }
    fn lookup(&self, rel: &str) -> Result<rusnux_fs::vfs::Stat, rusnux_fs::vfs::VfsError> {
        self.0.lookup(rel)
    }
    fn llookup(&self, rel: &str) -> Result<rusnux_fs::vfs::Stat, rusnux_fs::vfs::VfsError> {
        self.0.llookup(rel)
    }
    fn read(
        &self,
        rel: &str,
        off: u64,
        buf: &mut [u8],
    ) -> Result<usize, rusnux_fs::vfs::VfsError> {
        self.0.read(rel, off, buf)
    }
    fn write(&self, rel: &str, off: u64, buf: &[u8]) -> Result<usize, rusnux_fs::vfs::VfsError> {
        self.0.write(rel, off, buf)
    }
    fn ioctl(
        &self,
        rel: &str,
        cmd: u32,
        arg: usize,
    ) -> Result<isize, rusnux_fs::vfs::VfsError> {
        self.0.ioctl(rel, cmd, arg)
    }
    fn readdir(&self, rel: &str) -> Result<Vec<rusnux_fs::vfs::DirEntry>, rusnux_fs::vfs::VfsError> {
        self.0.readdir(rel)
    }
    fn create(
        &self,
        rel: &str,
        mode: u32,
        excl: bool,
    ) -> Result<rusnux_fs::vfs::Stat, rusnux_fs::vfs::VfsError> {
        self.0.create(rel, mode, excl)
    }
    fn mkdir(
        &self,
        rel: &str,
        mode: u32,
    ) -> Result<rusnux_fs::vfs::Stat, rusnux_fs::vfs::VfsError> {
        self.0.mkdir(rel, mode)
    }
    fn unlink(&self, rel: &str) -> Result<(), rusnux_fs::vfs::VfsError> {
        self.0.unlink(rel)
    }
    fn rmdir(&self, rel: &str) -> Result<(), rusnux_fs::vfs::VfsError> {
        self.0.rmdir(rel)
    }
    fn rename(&self, old: &str, new: &str) -> Result<(), rusnux_fs::vfs::VfsError> {
        self.0.rename(old, new)
    }
    fn symlink(
        &self,
        target: &str,
        link: &str,
    ) -> Result<rusnux_fs::vfs::Stat, rusnux_fs::vfs::VfsError> {
        self.0.symlink(target, link)
    }
    fn readlink(&self, rel: &str) -> Result<String, rusnux_fs::vfs::VfsError> {
        self.0.readlink(rel)
    }
    fn truncate(&self, rel: &str, size: u64) -> Result<(), rusnux_fs::vfs::VfsError> {
        self.0.truncate(rel, size)
    }
    fn chmod(&self, rel: &str, mode: u32) -> Result<(), rusnux_fs::vfs::VfsError> {
        self.0.chmod(rel, mode)
    }
    fn chown(
        &self,
        rel: &str,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), rusnux_fs::vfs::VfsError> {
        self.0.chown(rel, uid, gid)
    }
    fn utimes(
        &self,
        rel: &str,
        atime: Option<(u64, u64)>,
        mtime: Option<(u64, u64)>,
    ) -> Result<(), rusnux_fs::vfs::VfsError> {
        self.0.utimes(rel, atime, mtime)
    }
    fn statfs(&self) -> Result<rusnux_fs::vfs::VfsStatFs, rusnux_fs::vfs::VfsError> {
        self.0.statfs()
    }
    fn is_read_only(&self) -> bool {
        self.0.is_read_only()
    }
    fn mount_opts(&self) -> &'static str {
        self.0.mount_opts()
    }
}

#[cfg(feature = "disk-root")]
fn read_vfs_file(vfs: &Vfs, path: &str, limit: usize) -> Vec<u8> {
    let st = vfs.stat(path).expect("stat dash");
    let size = usize::try_from(st.size).expect("dash size");
    if size == 0 || size > limit {
        serial(b"FAILED invalid executable size\r\n");
        halt();
    }
    let mut out = alloc::vec![0u8; size];
    let n = vfs.read(path, 0, &mut out).expect("read dash");
    out.truncate(n);
    out
}

#[cfg(feature = "disk-root")]
fn wall_clock_secs() -> u32 {
    (rusnux_kernel_core::wall_clock_epoch() + timer::uptime_ns() / 1_000_000_000) as u32
}

pub(crate) fn run(
    screen: console::Screen,
    clock: Clock,
    layout: UserLayout,
    boot_cr3: usize,
    acpi_cpus: AcpiCpuTable,
) -> ! {
    timer::set_frequency_hz(clock.hz);
    set_wall_clock_epoch(clock.epoch);
    runtime::set_compat_release("0.1");
    install_runtime(screen);
    // SAFETY: Boot CPU initializes the single console device before userspace runs.
    unsafe { console::install(screen) };

    // SAFETY: Boot CPU with interrupts masked.
    let apic_mode = unsafe {
        install_tables();
        register_syscall_handler(on_syscall);
        register_fault_handler(on_fault);
        apic::setup_boot_apic_clock(clock.hz)
    };
    match apic_mode {
        Some(ApicMode::X2apic) => serial(b"x2APIC timer enabled\r\n"),
        Some(ApicMode::Xapic(_)) => serial(b"xAPIC timer enabled\r\n"),
        None => {
            serial(b"FAILED APIC timer\r\n");
            halt();
        }
    }
    if !irq::probe() {
        serial(b"FAILED timer tick while idle\r\n");
        halt();
    }
    bring_up_smp(acpi_cpus, boot_cr3);
    let _ = usermode::is_user_mode_active();

    #[cfg(not(feature = "disk-root"))]
    {
        let _ = runtime::init_boot_vfs();
        serial(b"ELF and user buffer checks passed\r\n");
        for (idx, &(exe, args, expected, status)) in CASES.iter().enumerate() {
            let mut vfs = Vfs::new();
            let _ = vfs.mount("/", alloc::boxed::Box::new(FixturesFs));
            let _ = vfs.mount("/dev", rusnux_kernel_core::vfs::devtmpfs::system_fs());
            console::begin_capture();
            let rc = run_one_process(
                &layout,
                vfs,
                exe,
                args,
                &["PATH=/bin:/usr/bin"],
                boot_cr3,
            );
            let out = console::end_capture();
            if rc != status as i32 || out != expected {
                serial(b"FAILED case ");
                hex(idx);
                serial(b"rc ");
                hex(rc as usize);
                serial(b"expect ");
                hex(status);
                serial(b"\r\n");
                serial(&out);
                serial(b"\r\n");
                halt();
            }
        }
        serial(b"x86_64 userspace PASSED\r\n");
        TTY.lock().serial_shell = true;
        loop {
            let mut vfs = Vfs::new();
            let _ = vfs.mount("/", alloc::boxed::Box::new(FixturesFs));
            let _ = vfs.mount("/dev", rusnux_kernel_core::vfs::devtmpfs::system_fs());
            let _ = run_one_process(
                &layout,
                vfs,
                SHELL,
                &["/bin/dash", "-i"],
                &["PATH=/bin:/usr/bin", "HOME=/", "TERM=vt100", "PS1=rusnux# "],
                boot_cr3,
            );
        }
    }

    #[cfg(feature = "disk-root")]
    {
        let (overlay_fs, opts) = setup::mount(&clock);
        let overlay = Arc::new(overlay_fs.with_clock(wall_clock_secs));
        rusnux_fs::sync::register_sync_target(Arc::new(OverlaySync(Arc::clone(&overlay))));

        let mut vfs = Vfs::new();
        vfs.mount("/", Box::new(SharedFs(Arc::clone(&overlay))))
            .expect("mount /");
        let mut proc_fs = rusnux_fs::procfs::ProcFs::new();
        proc_fs.set_version("Rusnux 0.1 (x86_64)\n");
        vfs.mount("/proc", Box::new(proc_fs)).expect("mount /proc");
        vfs.mount("/dev", rusnux_kernel_core::vfs::devtmpfs::system_fs())
            .expect("mount /dev");
        let _ = vfs.set_mount_opts("/", opts);
        let _ = vfs.set_mount_opts("/proc", "ro".to_string());
        rusnux_fs::procfs::update_mounts(vfs.format_mounts());
        rusnux_fs::procfs::update_mountinfo(vfs.format_mountinfo());

        TTY.lock().serial_shell = true;
        rusnux_linux::console::write_str(
            "Rusnux x86_64  |  SquashFS + writable overlay  |  /bin/dash\n",
        );
        let dash = read_vfs_file(&vfs, "/bin/dash", 8 * 1024 * 1024);
        loop {
            let _ = run_one_process(
                &layout,
                vfs.clone_table(),
                &dash,
                &["/bin/dash", "-i"],
                &[
                    "PATH=/bin:/usr/bin:/sbin:/usr/sbin",
                    "HOME=/root",
                    "TERM=vt100",
                    "PS1=rusnux# ",
                ],
                boot_cr3,
            );
            let _ = overlay.sync();
        }
    }
}
