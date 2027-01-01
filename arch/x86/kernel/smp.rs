//! x86-64 Symmetric Multi-Processing (Linux `arch/x86/kernel/smpboot.c`).
//!
//! Brings up Application Processors (APs) discovered via ACPI MADT using a
//! position-independent 16-bit Real Mode -> 32-bit Protected Mode -> 64-bit
//! Long Mode trampoline copied into a dedicated low-memory W^X pair (`code_pa`
//! mapped `RO+X`, `data_pa` mapped `RW+NX`), driven by INIT-SIPI-SIPI on both
//! x2APIC and xAPIC.

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};

use crate::kernel::apic::{
    self, IPI_CALL_FUNC_VECTOR, IPI_RESCHEDULE_VECTOR, IPI_STOP_VECTOR,
};
use crate::spinlock::SpinLock;
use crate::{barrier, timer, usermode};

/// Maximum logical CPUs supported by the kernel.
pub const MAX_CPUS: usize = 8;
/// Dedicated `.bss` stack size per secondary CPU (128 KiB, 16-byte aligned).
pub const SECONDARY_STACK_SIZE: usize = 128 * 1024;

/// Software IPI kind: prompt remote CPU to reschedule / pick up ready work.
pub const IPI_RESCHEDULE: u8 = 0;
/// Software IPI kind: execute a registered single-CPU callback on the remote CPU.
pub const IPI_CALL_FUNC: u8 = 1;
/// Software IPI kind: ask a secondary CPU running userspace to unwind cleanly.
pub const IPI_STOP: u8 = 2;

const MAX_IPI_KINDS: usize = 4;

/// CPU performance cluster classification (`rusnux-arch` parity).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpuCluster {
    /// Homogeneous or unclassified x86-64 core.
    Unknown = 0,
    /// Efficiency cluster.
    Little = 1,
    /// Performance cluster.
    Big = 2,
}

impl CpuCluster {
    /// Converts a raw byte into [`CpuCluster`].
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Little,
            2 => Self::Big,
            _ => Self::Unknown,
        }
    }
}

/// Lifecycle state of a logical CPU.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpuState {
    /// CPU has not been started or failed to boot.
    Offline = 0,
    /// INIT-SIPI-SIPI issued; awaiting online publication.
    Booting = 1,
    /// CPU has completed per-CPU init and joined the kernel.
    Online = 2,
    /// CPU is parked in a low-power halt loop.
    Parked = 3,
}

impl CpuState {
    /// Converts a raw atomic byte into [`CpuState`].
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Booting,
            2 => Self::Online,
            3 => Self::Parked,
            _ => Self::Offline,
        }
    }
}

/// Summary returned by secondary CPU bring-up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SmpReport {
    /// Number of APs for which INIT-SIPI-SIPI was attempted.
    pub attempted: usize,
    /// Bitmask of logical CPUs currently online (bit `i` = CPU `i`).
    pub online_mask: u64,
    /// Total number of online CPUs (including BSP).
    pub online_count: usize,
    /// Number of APs that failed or timed out during bring-up.
    pub errors: usize,
}

/// Runtime per-CPU bookkeeping structure.
pub struct PerCpuData {
    state: AtomicU8,
    cluster: AtomicU8,
    /// Hardware Local APIC / x2APIC ID (stored in `mpidr` for cross-arch `/proc` parity).
    pub mpidr: AtomicU64,
    /// CPU identification word (unused on x86-64, retained for `rusnux-arch` parity).
    pub midr: AtomicU64,
    /// Total hardware interrupts serviced on this CPU.
    pub irq_count: AtomicU64,
    /// Total periodic scheduler ticks observed on this CPU.
    pub tick_count: AtomicU64,
    /// PID/TID of the task currently executing on this CPU.
    pub current_task_id: AtomicU64,
}

impl PerCpuData {
    /// Creates a zeroed offline [`PerCpuData`] slot.
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(CpuState::Offline as u8),
            cluster: AtomicU8::new(CpuCluster::Unknown as u8),
            mpidr: AtomicU64::new(0),
            midr: AtomicU64::new(0),
            irq_count: AtomicU64::new(0),
            tick_count: AtomicU64::new(0),
            current_task_id: AtomicU64::new(0),
        }
    }

    /// Reads the current lifecycle [`CpuState`].
    #[inline]
    pub fn state(&self) -> CpuState {
        CpuState::from_u8(self.state.load(Ordering::Acquire))
    }

    /// Updates the lifecycle [`CpuState`].
    #[inline]
    pub fn set_state(&self, state: CpuState) {
        self.state.store(state as u8, Ordering::Release);
    }

    /// Reads the recorded [`CpuCluster`].
    #[inline]
    pub fn cluster(&self) -> CpuCluster {
        CpuCluster::from_u8(self.cluster.load(Ordering::Acquire))
    }
}

impl Default for PerCpuData {
    fn default() -> Self {
        Self::new()
    }
}

/// Secondary CPU entry callback signature (`rusnux-arch` parity).
pub type SecondaryEntryFn = fn(logical_id: usize, mpidr: u64) -> !;

/// Cross-CPU monotonic timestamp signal (`rusnux-arch` parity).
#[repr(align(128))]
pub struct BootSignal(AtomicU64);

impl BootSignal {
    /// Creates an unpublished signal.
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// Publishes a timestamp value.
    pub fn publish(&self, value: u64) {
        self.0.store(value, Ordering::Release);
    }

    /// Samples the signal.
    pub fn sample(&self) -> u64 {
        self.load()
    }

    /// Loads the signal with acquire ordering.
    pub fn load(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    /// Checks whether another CPU advances the signal within 150 ms.
    pub fn advancing(&self) -> bool {
        let first = self.sample();
        let start = timer::uptime_ns();
        while timer::uptime_ns().saturating_sub(start) < 150_000_000 {
            if self.sample() != first {
                return true;
            }
            barrier::cpu_relax();
        }
        false
    }
}

impl Default for BootSignal {
    fn default() -> Self {
        Self::new()
    }
}

/// Number of CPUs currently marked online (starts at 1 for the boot CPU).
pub static ONLINE_CPU_COUNT: AtomicUsize = AtomicUsize::new(1);

/// Bitmask of logical CPUs currently online (bit 0 = BSP).
pub static ONLINE_CPU_MASK: AtomicU64 = AtomicU64::new(1);

/// Global per-CPU state table.
pub static CPUS: [PerCpuData; MAX_CPUS] = [
    PerCpuData::new(),
    PerCpuData::new(),
    PerCpuData::new(),
    PerCpuData::new(),
    PerCpuData::new(),
    PerCpuData::new(),
    PerCpuData::new(),
    PerCpuData::new(),
];

static APIC_IDS: [AtomicU32; MAX_CPUS] = [
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
];

static IPI_HANDLERS: [AtomicPtr<()>; MAX_IPI_KINDS] = [
    AtomicPtr::new(core::ptr::null_mut()),
    AtomicPtr::new(core::ptr::null_mut()),
    AtomicPtr::new(core::ptr::null_mut()),
    AtomicPtr::new(core::ptr::null_mut()),
];

struct CallFuncSlot {
    lock: SpinLock<()>,
    func: AtomicUsize,
    done: AtomicBool,
}

impl CallFuncSlot {
    const fn new() -> Self {
        Self {
            lock: SpinLock::new(()),
            func: AtomicUsize::new(0),
            done: AtomicBool::new(false),
        }
    }
}

static CALL_FUNC: [CallFuncSlot; MAX_CPUS] = [
    CallFuncSlot::new(),
    CallFuncSlot::new(),
    CallFuncSlot::new(),
    CallFuncSlot::new(),
    CallFuncSlot::new(),
    CallFuncSlot::new(),
    CallFuncSlot::new(),
    CallFuncSlot::new(),
];

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
static AP_ENTRY_FN: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
static TRAMPOLINE_CODE_PA: AtomicUsize = AtomicUsize::new(0);
static TRAMPOLINE_DATA_PA: AtomicUsize = AtomicUsize::new(0);

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct ApStack {
    bytes: [u8; SECONDARY_STACK_SIZE],
}

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
impl ApStack {
    const fn zeroed() -> Self {
        Self {
            bytes: [0; SECONDARY_STACK_SIZE],
        }
    }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
#[repr(transparent)]
struct ApStacks(UnsafeCell<[ApStack; MAX_CPUS]>);

// SAFETY: Each slot `cpu_id` is exclusively owned by that AP once started.
#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
unsafe impl Sync for ApStacks {}

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
static AP_STACKS: ApStacks = ApStacks(UnsafeCell::new([ApStack::zeroed(); MAX_CPUS]));

/// Mailbox placed at the dedicated RW+NX `data_pa` page (`code_pa + 0x1000`).
///
/// Offsets are hard-wired into the 16->32->64-bit AP trampoline assembly and
/// verified below by compile-time assertions.
#[repr(C)]
struct TrampolineMailbox {
    /// Temporary flat GDT: null, 32-bit CS (`0x08`), flat DS (`0x10`), 64-bit CS (`0x18`).
    gdt: [u64; 4],
    /// Packed 6-byte GDTR (`limit: u16`, `base: u32`) at offset `0x20`.
    gdtr: [u8; 6],
    _pad0: u16,
    /// Packed 6-byte far pointer (`offset: u32`, `cs: u16 = 0x08`) at offset `0x28`.
    far_jmp32: [u8; 6],
    _pad1: u16,
    /// Packed 6-byte far pointer (`offset: u32`, `cs: u16 = 0x18`) at offset `0x30`.
    far_jmp64: [u8; 6],
    _pad2: u16,
    /// 32-bit physical address of `boot_cr3` at offset `0x38`.
    cr3: u32,
    _pad3: u32,
    /// 64-bit Rust entry function pointer (`ap_rust_entry`) at offset `0x40`.
    entry64: u64,
    /// 64-bit top of this AP's kernel stack at offset `0x48`.
    stack_top: u64,
    /// Logical CPU ID (`1..MAX_CPUS`) passed in `rdi` at offset `0x50`.
    cpu_id: u64,
}

const _: () = {
    use core::mem::offset_of;
    assert!(offset_of!(TrampolineMailbox, gdt) == 0x00);
    assert!(offset_of!(TrampolineMailbox, gdtr) == 0x20);
    assert!(offset_of!(TrampolineMailbox, far_jmp32) == 0x28);
    assert!(offset_of!(TrampolineMailbox, far_jmp64) == 0x30);
    assert!(offset_of!(TrampolineMailbox, cr3) == 0x38);
    assert!(offset_of!(TrampolineMailbox, entry64) == 0x40);
    assert!(offset_of!(TrampolineMailbox, stack_top) == 0x48);
    assert!(offset_of!(TrampolineMailbox, cpu_id) == 0x50);
};

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
mod trampoline_asm {
    use core::arch::global_asm;

    unsafe extern "C" {
        pub(super) static rusnux_x86_ap_trampoline_start: u8;
        pub(super) static rusnux_x86_ap_trampoline_pm32: u8;
        pub(super) static rusnux_x86_ap_trampoline_lm64: u8;
        pub(super) static rusnux_x86_ap_trampoline_end: u8;
    }

    global_asm!(
        r#"
.text
.balign 16
.globl rusnux_x86_ap_trampoline_start
rusnux_x86_ap_trampoline_start:
.code16
    cli
    cld
    mov ax, cs
    add ax, 0x100
    mov ds, ax
    movzx ebx, ax
    shl ebx, 4
    // data32 lgdt [0x20] -> loads full 32-bit GDT base from mailbox at data_pa + 0x20.
    .byte 0x66, 0x0f, 0x01, 0x16, 0x20, 0x00
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    // data32 ljmp far ptr [0x28] -> switches CS to 0x08 (32-bit code) at code_pa + pm32_off.
    .byte 0x66, 0xff, 0x2e, 0x28, 0x00

.balign 8
.globl rusnux_x86_ap_trampoline_pm32
rusnux_x86_ap_trampoline_pm32:
.code32
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax

    // Enable PAE (bit 5), OSFXSR (bit 9), and OSXMMEXCPT (bit 10) for long mode + FXSAVE/SSE.
    mov eax, cr4
    or eax, 0x620
    mov cr4, eax

    // Load 4-level boot CR3 from mailbox [ebx + 0x38].
    mov eax, [ebx + 0x38]
    mov cr3, eax

    // Enable EFER.SCE (bit 0) | EFER.LME (bit 8) | EFER.NXE (bit 11).
    mov ecx, 0xc0000080
    rdmsr
    or eax, 0x901
    wrmsr

    // Clear CR0.EM (bit 2) & CR0.TS (bit 3); set CR0.PG (31) | CR0.WP (16) | CR0.MP (1).
    mov eax, cr0
    and eax, 0xfffffff3
    or eax, 0x80010002
    mov cr0, eax

    // Far jump to 64-bit long mode using [ebx + 0x30] (0x18 : code_pa + lm64_off).
    .byte 0xff, 0x6b, 0x30

.balign 8
.globl rusnux_x86_ap_trampoline_lm64
rusnux_x86_ap_trampoline_lm64:
.code64
    mov ebx, ebx
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    xor ax, ax
    mov fs, ax
    mov gs, ax

    mov rsp, [rbx + 0x48]
    and rsp, -16
    mov rdi, [rbx + 0x50]
    mov rax, [rbx + 0x40]
    call rax
2:
    cli
    hlt
    jmp 2b

.globl rusnux_x86_ap_trampoline_end
rusnux_x86_ap_trampoline_end:
"#
    );
}

/// Copies the 16->32->64-bit AP trampoline into `code_pa` and zeros `data_pa`.
///
/// Must be called BEFORE `boot_cr3` maps `code_pa` `RO+X` and `data_pa` `RW+NX`
/// so W^X holds strictly once `boot_cr3` is active.
///
/// # Safety
/// `code_pa` and `data_pa` must be two distinct 4 KiB-aligned writable
/// conventional RAM pages below 1 MiB with `data_pa == code_pa + 4096`.
pub unsafe fn install_trampoline(code_pa: usize, data_pa: usize) -> bool {
    if code_pa == 0
        || (code_pa & 0xfff) != 0
        || data_pa != code_pa + 0x1000
        || data_pa + 0x1000 > 0x10_0000
    {
        return false;
    }
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    {
        let start = core::ptr::addr_of!(trampoline_asm::rusnux_x86_ap_trampoline_start) as usize;
        let end = core::ptr::addr_of!(trampoline_asm::rusnux_x86_ap_trampoline_end) as usize;
        let len = end.saturating_sub(start);
        if len == 0 || len > 0x1000 {
            return false;
        }
        // SAFETY: Caller guarantees `code_pa` and `data_pa` are exclusive writable 4 KiB RAM pages.
        unsafe {
            core::ptr::write_bytes(code_pa as *mut u8, 0, 0x1000);
            core::ptr::copy_nonoverlapping(start as *const u8, code_pa as *mut u8, len);
            core::ptr::write_bytes(data_pa as *mut u8, 0, 0x1000);
        }
        barrier::mb();
        TRAMPOLINE_CODE_PA.store(code_pa, Ordering::Release);
        TRAMPOLINE_DATA_PA.store(data_pa, Ordering::Release);
        true
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    {
        TRAMPOLINE_CODE_PA.store(code_pa, Ordering::Release);
        TRAMPOLINE_DATA_PA.store(data_pa, Ordering::Release);
        true
    }
}

/// Returns the `(code_pa, data_pa)` low-memory trampoline pages if installed.
pub fn trampoline_pages() -> Option<(usize, usize)> {
    let code = TRAMPOLINE_CODE_PA.load(Ordering::Acquire);
    let data = TRAMPOLINE_DATA_PA.load(Ordering::Acquire);
    (code != 0 && data == code + 0x1000).then_some((code, data))
}

/// Records the boot processor (logical CPU 0) as online with `bsp_apic_id`.
pub fn init_bsp(bsp_apic_id: u32) {
    APIC_IDS[0].store(bsp_apic_id, Ordering::Release);
    CPUS[0].mpidr.store(u64::from(bsp_apic_id), Ordering::Release);
    CPUS[0].set_state(CpuState::Online);
    let prev = ONLINE_CPU_MASK.fetch_or(1, Ordering::AcqRel);
    if (prev & 1) == 0 {
        ONLINE_CPU_COUNT.fetch_add(1, Ordering::AcqRel);
    }
}

/// Returns the calling logical CPU index (`0..MAX_CPUS`).
#[inline]
pub fn cpu_id() -> usize {
    usermode::current_cpu_id()
}

/// Returns the number of online CPUs.
#[inline]
pub fn online_cpu_count() -> usize {
    ONLINE_CPU_COUNT.load(Ordering::Acquire)
}

/// Returns the bitmask of online logical CPUs.
#[inline]
pub fn online_cpu_mask() -> u64 {
    ONLINE_CPU_MASK.load(Ordering::Acquire)
}

/// Returns the hardware Local APIC ID recorded for logical CPU `cpu`.
#[inline]
pub fn apic_id_of(cpu: usize) -> Option<u32> {
    if cpu >= MAX_CPUS || (online_cpu_mask() & (1u64 << cpu)) == 0 {
        return None;
    }
    Some(APIC_IDS[cpu].load(Ordering::Acquire))
}

/// Extracts affinity bits from a hardware CPU ID (`rusnux-arch` parity).
#[inline]
pub const fn mpidr_affinity_key(mpidr: u64) -> u64 {
    mpidr & 0x0000_00FF_00FF_FFFF
}

/// ARM64 exception-vector compatibility no-op.
pub fn set_secondary_vbar(_vbar_addr: usize) {}

/// ARM64 exception-vector compatibility no-op.
pub fn inherit_secondary_exception_vectors() {}

/// Registers an optional secondary CPU entry callback (`rusnux-arch` parity).
pub fn register_secondary_entry(_entry: SecondaryEntryFn) {}

/// Returns the installed low-memory AP trampoline physical address (or `0`).
pub fn secondary_entry_addr() -> usize {
    TRAMPOLINE_CODE_PA.load(Ordering::Acquire)
}

/// PSCI compatibility stub (`rusnux-arch` parity); x86-64 uses [`bring_up_aps`].
pub fn bring_up_secondaries(
    _psci: &crate::psci::PsciClient,
    _boot_mpidr: u64,
    _target_mpidrs: &[u64],
    _timeout_us_per_cpu: u64,
    _delay_us: fn(u64),
) -> SmpReport {
    SmpReport {
        attempted: 0,
        online_mask: online_cpu_mask(),
        online_count: online_cpu_count(),
        errors: 0,
    }
}

/// Increments the hardware IRQ counter for the calling CPU.
#[inline]
pub fn record_irq_on_current_cpu() {
    let cpu = cpu_id();
    if cpu < MAX_CPUS {
        CPUS[cpu].irq_count.fetch_add(1, Ordering::Relaxed);
    }
}

/// Increments the scheduler tick counter for the calling CPU.
#[inline]
pub fn record_tick_on_current_cpu() {
    let cpu = cpu_id();
    if cpu < MAX_CPUS {
        CPUS[cpu].tick_count.fetch_add(1, Ordering::Relaxed);
    }
}

/// Records the currently running task PID/TID for the calling CPU.
#[inline]
pub fn set_current_task_id(pid: u64) {
    let cpu = cpu_id();
    if cpu < MAX_CPUS {
        CPUS[cpu].current_task_id.store(pid, Ordering::Release);
    }
}

/// Registers an optional callback invoked when software IPI `kind` arrives.
pub fn register_ipi_handler(kind: u8, handler: fn(usize)) {
    let idx = usize::from(kind);
    if idx < MAX_IPI_KINDS {
        IPI_HANDLERS[idx].store(handler as *mut (), Ordering::Release);
    }
}

/// Maps a logical IPI kind (`IPI_*`) to its hardware x86-64 IDT vector.
pub const fn ipi_kind_to_vector(kind: u8) -> Option<u8> {
    match kind {
        IPI_RESCHEDULE => Some(IPI_RESCHEDULE_VECTOR),
        IPI_CALL_FUNC => Some(IPI_CALL_FUNC_VECTOR),
        IPI_STOP => Some(IPI_STOP_VECTOR),
        _ => None,
    }
}

/// Sends software IPI `kind` to logical CPU `target_cpu` via the Local APIC.
pub fn send_ipi(target_cpu: usize, kind: u8) -> bool {
    let Some(vector) = ipi_kind_to_vector(kind) else {
        return false;
    };
    let Some(apic_id) = apic_id_of(target_cpu) else {
        return false;
    };
    apic::send_ipi_vector(apic_id, vector)
}

/// Broadcasts software IPI `kind` to all other online CPUs.
pub fn broadcast_ipi_others(kind: u8) {
    if online_cpu_count() <= 1 {
        return;
    }
    if let Some(vector) = ipi_kind_to_vector(kind) {
        let _ = apic::broadcast_ipi_vector_others(vector);
    }
}

/// Runs `func(target_cpu)` synchronously on `target_cpu` via [`IPI_CALL_FUNC`].
pub fn smp_call_function_single(target_cpu: usize, func: fn(usize)) -> bool {
    if target_cpu >= MAX_CPUS {
        return false;
    }
    if target_cpu == cpu_id() {
        func(target_cpu);
        return true;
    }
    if (online_cpu_mask() & (1u64 << target_cpu)) == 0 {
        return false;
    }
    let slot = &CALL_FUNC[target_cpu];
    let _guard = slot.lock.lock();
    slot.done.store(false, Ordering::Release);
    slot.func.store(func as *const () as usize, Ordering::Release);
    if !send_ipi(target_cpu, IPI_CALL_FUNC) {
        slot.func.store(0, Ordering::Release);
        return false;
    }
    let start = timer::uptime_ns();
    let mut spins = 0u32;
    while !slot.done.load(Ordering::Acquire) {
        barrier::cpu_relax();
        spins = spins.wrapping_add(1);
        if timer::frequency_hz() != 0 {
            if timer::uptime_ns().saturating_sub(start) >= 500_000_000 {
                break;
            }
        } else if spins >= 1_000_000 {
            break;
        }
    }
    let completed = slot.done.load(Ordering::Acquire);
    if !completed {
        slot.func.store(0, Ordering::Release);
    }
    completed
}

/// Invoked from the x86-64 IPI IDT entry after `apic::eoi()`.
#[cfg(any(
    test,
    all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))
))]
pub(crate) fn handle_ipi(kind: u8, cpu: usize) {
    if kind == IPI_CALL_FUNC && cpu < MAX_CPUS {
        let slot = &CALL_FUNC[cpu];
        let ptr = slot.func.swap(0, Ordering::AcqRel);
        if ptr != 0 {
            // SAFETY: `smp_call_function_single` only stores valid `fn(usize)` pointers.
            let func: fn(usize) = unsafe { core::mem::transmute(ptr) };
            func(cpu);
            slot.done.store(true, Ordering::Release);
        }
    }
    let idx = usize::from(kind);
    if idx < MAX_IPI_KINDS {
        let ptr = IPI_HANDLERS[idx].load(Ordering::Acquire);
        if !ptr.is_null() {
            // SAFETY: `register_ipi_handler` only stores valid `fn(usize)` pointers.
            let handler: fn(usize) = unsafe { core::mem::transmute(ptr) };
            handler(cpu);
        }
    }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
fn ap_stack_top(cpu: usize) -> Option<u64> {
    if cpu >= MAX_CPUS {
        return None;
    }
    let base = AP_STACKS.0.get() as usize + cpu * SECONDARY_STACK_SIZE;
    Some(((base + SECONDARY_STACK_SIZE) & !0xf) as u64)
}

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
fn prepare_mailbox(
    code_pa: usize,
    data_pa: usize,
    boot_cr3: u32,
    cpu_id: usize,
    stack_top: u64,
) {
    let start = core::ptr::addr_of!(trampoline_asm::rusnux_x86_ap_trampoline_start) as usize;
    let pm32 = core::ptr::addr_of!(trampoline_asm::rusnux_x86_ap_trampoline_pm32) as usize;
    let lm64 = core::ptr::addr_of!(trampoline_asm::rusnux_x86_ap_trampoline_lm64) as usize;
    let pm32_addr = (code_pa + (pm32 - start)) as u32;
    let lm64_addr = (code_pa + (lm64 - start)) as u32;

    let mut gdtr = [0u8; 6];
    gdtr[0..2].copy_from_slice(&31u16.to_le_bytes());
    gdtr[2..6].copy_from_slice(&(data_pa as u32).to_le_bytes());

    let mut far_jmp32 = [0u8; 6];
    far_jmp32[0..4].copy_from_slice(&pm32_addr.to_le_bytes());
    far_jmp32[4..6].copy_from_slice(&0x08u16.to_le_bytes());

    let mut far_jmp64 = [0u8; 6];
    far_jmp64[0..4].copy_from_slice(&lm64_addr.to_le_bytes());
    far_jmp64[4..6].copy_from_slice(&0x18u16.to_le_bytes());

    let mailbox = TrampolineMailbox {
        gdt: [
            0,
            0x00cf_9a00_0000_ffff, // 0x08: 32-bit flat code (DPL0)
            0x00cf_9200_0000_ffff, // 0x10: 32-bit/64-bit flat data (DPL0)
            0x00af_9a00_0000_ffff, // 0x18: 64-bit flat code (DPL0)
        ],
        gdtr,
        _pad0: 0,
        far_jmp32,
        _pad1: 0,
        far_jmp64,
        _pad2: 0,
        cr3: boot_cr3,
        _pad3: 0,
        entry64: ap_rust_entry as *const () as u64,
        stack_top,
        cpu_id: cpu_id as u64,
    };

    // SAFETY: `data_pa` is the exclusive RW+NX trampoline mailbox page; APs are brought up sequentially.
    unsafe {
        (data_pa as *mut TrampolineMailbox).write_volatile(mailbox);
    }
    barrier::mb();
}

/// 64-bit Rust entry point jumped to by the AP trampoline with `rdi = cpu_id`.
#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
extern "sysv64" fn ap_rust_entry(cpu: usize) -> ! {
    if cpu == 0 || cpu >= MAX_CPUS {
        crate::power::park_cpu();
    }
    // SAFETY: AP runs once at ring 0 with interrupts masked; BSP already populated IDT.
    unsafe {
        usermode::install_tables_for_cpu(cpu);
    }
    // SAFETY: Per-CPU IDT is active and BSP already calibrated the APIC mode.
    if !unsafe { apic::setup_secondary_apic() } {
        crate::power::park_cpu();
    }
    let hw_apic_id = apic::current_apic_id();
    APIC_IDS[cpu].store(hw_apic_id, Ordering::Release);
    CPUS[cpu].mpidr.store(u64::from(hw_apic_id), Ordering::Release);
    CPUS[cpu].set_state(CpuState::Online);
    let bit = 1u64 << cpu;
    let prev = ONLINE_CPU_MASK.fetch_or(bit, Ordering::AcqRel);
    if (prev & bit) == 0 {
        ONLINE_CPU_COUNT.fetch_add(1, Ordering::AcqRel);
    }
    barrier::mb();

    let entry_ptr = AP_ENTRY_FN.load(Ordering::Acquire);
    if !entry_ptr.is_null() {
        // SAFETY: `bring_up_aps` stores a valid `fn(usize) -> !` pointer before issuing SIPI.
        let entry: fn(usize) -> ! = unsafe { core::mem::transmute(entry_ptr) };
        entry(cpu);
    }
    loop {
        crate::irqflags::enable_irq();
        barrier::wfi();
    }
}

/// Brings up all Application Processors in `apic_ids` (index 0 = BSP, `1..N` = APs)
/// sequentially via INIT-SIPI-SIPI using the low-memory trampoline.
///
/// Each AP installs its own GDT, TSS, GS base, SYSCALL MSRs, and Local APIC,
/// marks itself online, and enters `ap_entry(cpu_id)`.
///
/// # Safety
/// Must run once on the BSP after `install_tables()`, `setup_boot_apic_clock()`,
/// `init_bsp()`, and `install_trampoline()`, with `boot_cr3` identity-mapping the
/// trampoline code page `RO+X`, data page `RW+NX`, and all kernel memory.
#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
pub unsafe fn bring_up_aps(
    apic_ids: &[u32],
    boot_cr3: usize,
    ap_entry: fn(usize) -> !,
) -> SmpReport {
    let mut report = SmpReport {
        attempted: 0,
        online_mask: online_cpu_mask(),
        online_count: online_cpu_count(),
        errors: 0,
    };

    if apic_ids.len() <= 1 {
        return report;
    }
    let Some((code_pa, data_pa)) = trampoline_pages() else {
        report.errors = apic_ids.len().saturating_sub(1);
        return report;
    };
    let Ok(cr3_32) = u32::try_from(boot_cr3) else {
        report.errors = apic_ids.len().saturating_sub(1);
        return report;
    };
    let start_page = (code_pa >> 12) as u8;
    let bsp_apic_id = APIC_IDS[0].load(Ordering::Acquire);
    AP_ENTRY_FN.store(ap_entry as *mut (), Ordering::Release);

    let count = apic_ids.len().min(MAX_CPUS);
    let mut next_cpu = 1usize;
    for &target_apic_id in &apic_ids[1..count] {
        if target_apic_id == bsp_apic_id || next_cpu >= MAX_CPUS {
            continue;
        }
        let cpu = next_cpu;
        next_cpu += 1;
        let bit = 1u64 << cpu;
        if (ONLINE_CPU_MASK.load(Ordering::Acquire) & bit) != 0 {
            continue;
        }
        let Some(stack_top) = ap_stack_top(cpu) else {
            report.errors += 1;
            continue;
        };

        report.attempted += 1;
        APIC_IDS[cpu].store(target_apic_id, Ordering::Release);
        CPUS[cpu]
            .mpidr
            .store(u64::from(target_apic_id), Ordering::Release);
        CPUS[cpu].set_state(CpuState::Booting);
        prepare_mailbox(code_pa, data_pa, cr3_32, cpu, stack_top);

        if !apic::send_init_ipi(target_apic_id) {
            CPUS[cpu].set_state(CpuState::Offline);
            report.errors += 1;
            continue;
        }
        timer::delay_ms(10);

        if !apic::send_startup_ipi(target_apic_id, start_page) {
            CPUS[cpu].set_state(CpuState::Offline);
            report.errors += 1;
            continue;
        }
        timer::delay_us(200);

        if (ONLINE_CPU_MASK.load(Ordering::Acquire) & bit) == 0 {
            // Intel MP Spec: second SIPI if the AP has not yet signaled online.
            let _ = apic::send_startup_ipi(target_apic_id, start_page);
        }

        let wait_start = timer::uptime_ns();
        while (ONLINE_CPU_MASK.load(Ordering::Acquire) & bit) == 0
            && timer::uptime_ns().saturating_sub(wait_start) < 200_000_000
        {
            barrier::cpu_relax();
        }

        if (ONLINE_CPU_MASK.load(Ordering::Acquire) & bit) == 0 {
            CPUS[cpu].set_state(CpuState::Offline);
            report.errors += 1;
        }
    }

    report.online_mask = ONLINE_CPU_MASK.load(Ordering::Acquire);
    report.online_count = report.online_mask.count_ones() as usize;
    report
}

/// Host stub for [`bring_up_aps`].
///
/// # Safety
/// No-op on hosted builds.
#[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
pub unsafe fn bring_up_aps(
    _apic_ids: &[u32],
    _boot_cr3: usize,
    _ap_entry: fn(usize) -> !,
) -> SmpReport {
    SmpReport {
        attempted: 0,
        online_mask: online_cpu_mask(),
        online_count: online_cpu_count(),
        errors: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static SEEN_CPU: AtomicUsize = AtomicUsize::new(usize::MAX);
    static SEEN_IPI: AtomicUsize = AtomicUsize::new(0);

    fn record_self(cpu: usize) {
        SEEN_CPU.store(cpu, Ordering::Release);
    }

    fn record_ipi_handler(cpu: usize) {
        SEEN_IPI.fetch_add(cpu + 1, Ordering::Relaxed);
    }

    #[test]
    fn ipi_vectors_and_bookkeeping() {
        assert_eq!(ipi_kind_to_vector(IPI_RESCHEDULE), Some(IPI_RESCHEDULE_VECTOR));
        assert_eq!(ipi_kind_to_vector(IPI_CALL_FUNC), Some(IPI_CALL_FUNC_VECTOR));
        assert_eq!(ipi_kind_to_vector(IPI_STOP), Some(IPI_STOP_VECTOR));
        assert_eq!(ipi_kind_to_vector(99), None);

        init_bsp(7);
        assert_eq!(apic_id_of(0), Some(7));
        assert_eq!(apic_id_of(MAX_CPUS), None);

        let before_irq = CPUS[0].irq_count.load(Ordering::Relaxed);
        let before_tick = CPUS[0].tick_count.load(Ordering::Relaxed);
        record_irq_on_current_cpu();
        record_tick_on_current_cpu();
        set_current_task_id(42);
        assert_eq!(CPUS[0].irq_count.load(Ordering::Relaxed), before_irq + 1);
        assert_eq!(CPUS[0].tick_count.load(Ordering::Relaxed), before_tick + 1);
        assert_eq!(CPUS[0].current_task_id.load(Ordering::Acquire), 42);
    }

    #[test]
    fn call_function_self_and_handler_dispatch() {
        SEEN_CPU.store(usize::MAX, Ordering::Release);
        assert!(smp_call_function_single(0, record_self));
        assert_eq!(SEEN_CPU.load(Ordering::Acquire), 0);
        assert!(!smp_call_function_single(MAX_CPUS, record_self));

        SEEN_IPI.store(0, Ordering::Release);
        register_ipi_handler(IPI_RESCHEDULE, record_ipi_handler);
        handle_ipi(IPI_RESCHEDULE, 2);
        assert_eq!(SEEN_IPI.load(Ordering::Acquire), 3);
    }

    #[test]
    fn trampoline_address_validation() {
        // SAFETY: Host stub does not dereference the addresses; tests bounds checking only.
        unsafe {
            assert!(!install_trampoline(0, 0x1000));
            assert!(!install_trampoline(0x8001, 0x9001));
            assert!(!install_trampoline(0x8000, 0xa000));
            assert!(!install_trampoline(0xff_000, 0x100_000));
            assert!(install_trampoline(0x8000, 0x9000));
        }
        assert_eq!(trampoline_pages(), Some((0x8000, 0x9000)));
    }
}
