//! Per-CPU state and PIE-compatible AArch64 SMP secondary-CPU bring-up via
//! `PSCI CPU_ON` (`smc` or `hvc` conduit selected by firmware DT).
//!
//! All bring-up paths are DT/slice-driven with zero hardcoded SoC MPIDRs.
//! Secondary entry trampolines use strictly PC-relative addressing so the
//! kernel image executes cleanly at any 2 MiB-aligned physical address.

use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicU8, AtomicUsize, Ordering};

use crate::gic::Gic;
use crate::once::Once;
use crate::psci::{PsciClient, PsciError};
use crate::{barrier, cacheflush, cputype, cputype::MidrInfo, sysreg};

pub use rusnux_asm::smp::MAX_CPUS;

/// Dedicated `.bss` stack size per secondary CPU (128 KiB, 16-byte aligned).
pub const SECONDARY_STACK_SIZE: usize = 128 * 1024;

/// Software Generated Interrupt (SGI) ID requesting scheduler re-evaluation.
pub const IPI_RESCHEDULE: u8 = 0;
/// Software Generated Interrupt (SGI) ID executing a single-CPU function call.
pub const IPI_CALL_FUNC: u8 = 1;
/// Software Generated Interrupt (SGI) ID requesting secondary user-mode stop/unwind.
pub const IPI_STOP: u8 = 2;

const MAX_IPI_KINDS: usize = 16;

/// `MPIDR_EL1` affinity mask (`Aff3 | Aff2 | Aff1 | Aff0`), ignoring `RES1`
/// bit 31 and `U` (uniprocessor) bit 30 so live `MPIDR_EL1` matches DTB `reg`.
pub const MPIDR_AFFINITY_MASK: u64 = 0x0000_00FF_00FF_FFFF;

/// Extracts `Aff3..Aff0` affinity bits from a raw `MPIDR_EL1` or DTB `reg` value.
#[inline(always)]
pub const fn mpidr_affinity_key(mpidr: u64) -> u64 {
    mpidr & MPIDR_AFFINITY_MASK
}

/// CPU performance cluster classification.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpuCluster {
    /// Unrecognized or homogeneous CPU cluster.
    Unknown = 0,
    /// Efficiency (little) cluster.
    Little = 1,
    /// Performance (big) cluster.
    Big = 2,
}

impl CpuCluster {
    /// Generic fallback classifier returning [`CpuCluster::Unknown`].
    ///
    /// Vendor/SoC code may register a platform classifier via
    /// [`register_cluster_classifier`], queried by [`classify_cluster`].
    pub const fn from_midr(_midr: u64) -> Self {
        Self::Unknown
    }

    /// Converts a raw atomic representation byte into a [`CpuCluster`].
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Little,
            2 => Self::Big,
            _ => Self::Unknown,
        }
    }
}

/// Optional platform callback classifying a CPU cluster from its decoded `MIDR_EL1`.
pub type ClusterClassifierFn = fn(MidrInfo) -> CpuCluster;

static CLUSTER_CLASSIFIER: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Registers an optional platform-specific `MIDR_EL1` cluster classifier.
pub fn register_cluster_classifier(classifier: ClusterClassifierFn) {
    CLUSTER_CLASSIFIER.store(classifier as *mut (), Ordering::Release);
    clean_cache_for_secondary(
        core::ptr::addr_of!(CLUSTER_CLASSIFIER) as usize,
        core::mem::size_of_val(&CLUSTER_CLASSIFIER),
    );
}

/// Classifies a CPU cluster using the registered platform classifier, or [`CpuCluster::Unknown`].
pub fn classify_cluster(midr: u64) -> CpuCluster {
    let ptr = CLUSTER_CLASSIFIER.load(Ordering::Acquire);
    if ptr.is_null() {
        return CpuCluster::Unknown;
    }
    // SAFETY: Only `register_cluster_classifier` writes `ClusterClassifierFn` pointers.
    let f: ClusterClassifierFn = unsafe { core::mem::transmute(ptr) };
    f(MidrInfo::decode(midr))
}

/// Lifecycle state of a logical CPU.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpuState {
    /// CPU has not been started or failed to start.
    Offline = 0,
    /// `PSCI_CPU_ON` has been issued and boot completion is pending.
    Booting = 1,
    /// CPU has completed early entry and recorded its state.
    Online = 2,
    /// CPU is idling in a low-power `wfi`/`wfe` parking loop.
    Parked = 3,
}

impl CpuState {
    /// Converts a raw atomic representation byte into a [`CpuState`].
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Booting,
            2 => Self::Online,
            3 => Self::Parked,
            _ => Self::Offline,
        }
    }
}

/// Static descriptor describing a CPU from DTB or board tables.
#[derive(Clone, Copy, Debug)]
pub struct CpuDescriptor {
    /// Zero-based logical CPU index (`0..MAX_CPUS`).
    pub logical_id: u8,
    /// Target `MPIDR_EL1` / DTB `reg` affinity value.
    pub mpidr: u64,
    /// Performance cluster classification for this core.
    pub cluster: CpuCluster,
    /// Expected `MIDR_EL1.PartNum` (12-bit field).
    pub midr_part: u16,
}

/// Summary returned by [`bring_up_secondaries`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SmpReport {
    /// Number of secondary CPUs for which `PSCI_CPU_ON` was issued.
    pub attempted: usize,
    /// Bitmask of logical CPU indices observed online (bit `i` = CPU `i`).
    pub online_mask: u64,
    /// Total number of online CPUs (including boot CPU if marked online).
    pub online_count: usize,
    /// Number of secondary CPUs that returned a PSCI error or timed out.
    pub errors: usize,
}

/// Runtime per-CPU bookkeeping structure.
pub struct PerCpuData {
    state: AtomicU8,
    cluster: AtomicU8,
    /// Captured `MPIDR_EL1` value for this CPU.
    pub mpidr: AtomicU64,
    /// Captured `MIDR_EL1` value for this CPU.
    pub midr: AtomicU64,
    /// Total hardware interrupts serviced on this CPU.
    pub irq_count: AtomicU64,
    /// Total timer ticks observed on this CPU.
    pub tick_count: AtomicU64,
    /// Identifier of the task currently executing on this CPU.
    pub current_task_id: AtomicU64,
}

impl PerCpuData {
    /// Creates a zeroed, offline [`PerCpuData`] slot.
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

    /// Reads the current lifecycle [`CpuState`] with acquire ordering.
    #[inline]
    pub fn state(&self) -> CpuState {
        CpuState::from_u8(self.state.load(Ordering::Acquire))
    }

    /// Updates the lifecycle [`CpuState`] with release ordering.
    #[inline]
    pub fn set_state(&self, state: CpuState) {
        self.state.store(state as u8, Ordering::Release);
    }

    /// Reads the recorded [`CpuCluster`] with acquire ordering.
    #[inline]
    pub fn cluster(&self) -> CpuCluster {
        CpuCluster::from_u8(self.cluster.load(Ordering::Acquire))
    }

    /// Updates the recorded [`CpuCluster`] with release ordering.
    #[inline]
    pub fn set_cluster(&self, cluster: CpuCluster) {
        self.cluster.store(cluster as u8, Ordering::Release);
    }
}

impl Default for PerCpuData {
    fn default() -> Self {
        Self::new()
    }
}

/// 16-byte-aligned `.bss` boot stack for a single secondary CPU.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct SecondaryStack {
    /// Raw backing storage for this CPU's boot stack (`SECONDARY_STACK_SIZE` bytes).
    pub bytes: [u8; SECONDARY_STACK_SIZE],
}

impl SecondaryStack {
    /// Returns a zero-initialized secondary CPU stack suitable for `.bss`.
    pub const fn zeroed() -> Self {
        Self {
            bytes: [0; SECONDARY_STACK_SIZE],
        }
    }
}

/// `Sync` wrapper for the `.bss` secondary CPU boot stacks symbol.
///
/// Each secondary CPU exclusively uses its own disjoint slot `cpu_idx`
/// (`0..MAX_CPUS`) after PSCI `CPU_ON` passes `cpu_idx` in `x0`.
#[repr(transparent)]
pub struct SecondaryStacks(core::cell::UnsafeCell<[SecondaryStack; MAX_CPUS]>);

// SAFETY: Each slot `cpu_idx` is owned exclusively by that secondary CPU;
// the symbol address is immutable and stored in `.bss`.
unsafe impl Sync for SecondaryStacks {}

impl SecondaryStacks {
    /// Returns the base address of the secondary boot stack array.
    #[inline]
    pub fn as_ptr(&self) -> *const SecondaryStack {
        self.0.get() as *const SecondaryStack
    }
}

/// Dedicated 16 KiB per-CPU boot stacks stored strictly in `.bss` (zero `Image` bloat).
#[no_mangle]
pub static __RUSNUX_SECONDARY_STACKS: SecondaryStacks =
    SecondaryStacks(core::cell::UnsafeCell::new([SecondaryStack::zeroed(); MAX_CPUS]));

/// Optional exception vector table base installed by secondary CPUs.
/// If `0`, `secondary_entry` falls back to PC-relative `exception_vectors`.
#[no_mangle]
pub static __RUSNUX_SECONDARY_VBAR: AtomicU64 = AtomicU64::new(0);

/// Number of CPUs that have transitioned online (including boot CPU).
pub static ONLINE_CPU_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Bitmask of logical CPUs currently online (bit `i` = CPU `i`).
pub static ONLINE_CPU_MASK: AtomicU64 = AtomicU64::new(0);

/// Global per-CPU state array.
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

/// Callback run after a secondary publishes its online state.
pub type SecondaryEntryFn = fn(logical_id: usize, mpidr: u64) -> !;

static SECONDARY_ENTRY: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Registers a callback before PSCI CPU_ON. The secondary initially has no MMU.
pub fn register_secondary_entry(entry: SecondaryEntryFn) {
    SECONDARY_ENTRY.store(entry as *mut (), Ordering::Release);
    clean_cache_for_secondary(
        core::ptr::addr_of!(SECONDARY_ENTRY) as usize,
        core::mem::size_of_val(&SECONDARY_ENTRY),
    );
}

/// Configures the `VBAR_EL1`/`VBAR_EL2` address installed by secondary cores.
/// Pass `0` to use the built-in PC-relative `exception_vectors` table.
pub fn set_secondary_vbar(vbar_addr: usize) {
    __RUSNUX_SECONDARY_VBAR.store(vbar_addr as u64, Ordering::Release);
    clean_cache_for_secondary(
        core::ptr::addr_of!(__RUSNUX_SECONDARY_VBAR) as usize,
        core::mem::size_of::<AtomicU64>(),
    );
}

/// Uses the boot CPU's exception vectors for subsequently started CPUs.
pub fn inherit_secondary_exception_vectors() {
    set_secondary_vbar(crate::sysreg::read_vbar_el1());
}

/// Returns the base address of secondary CPU `cpu_idx`'s `.bss` stack.
#[inline]
pub fn secondary_stack_base(cpu_idx: usize) -> Option<usize> {
    if cpu_idx >= MAX_CPUS {
        return None;
    }
    let base = __RUSNUX_SECONDARY_STACKS.as_ptr() as usize;
    Some(base + cpu_idx * SECONDARY_STACK_SIZE)
}

/// Returns the 16-byte-aligned top address of secondary CPU `cpu_idx`'s stack.
#[inline]
pub fn secondary_stack_top(cpu_idx: usize) -> Option<usize> {
    let base = secondary_stack_base(cpu_idx)?;
    Some((base + SECONDARY_STACK_SIZE) & !0xf)
}

/// Returns the runtime (physical in PIE) address of the PC-relative `secondary_entry` trampoline.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn secondary_entry_addr() -> usize {
    let addr: usize;
    // SAFETY: `secondary_entry` is a valid linked global symbol in `.text`;
    // `adrp`+`add` computes its PC-relative runtime address with no side effects.
    unsafe {
        core::arch::asm!(
            "adrp {tmp}, secondary_entry",
            "add  {tmp}, {tmp}, :lo12:secondary_entry",
            tmp = out(reg) addr,
            options(nomem, nostack, preserves_flags),
        );
    }
    addr
}

/// Host fallback for [`secondary_entry_addr`].
#[cfg(not(target_arch = "aarch64"))]
#[inline]
pub fn secondary_entry_addr() -> usize {
    0
}

#[inline]
fn clean_cache_for_secondary(addr: usize, len: usize) {
    #[cfg(target_arch = "aarch64")]
    {
        if (sysreg::read_sctlr_el1() & sysreg::sctlr::C) != 0 {
            cacheflush::clean_dcache_range(addr, len);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = (addr, len);
    }
}

#[inline]
fn clean_inv_cache_for_poll(addr: usize, len: usize) {
    #[cfg(target_arch = "aarch64")]
    {
        if (sysreg::read_sctlr_el1() & sysreg::sctlr::C) != 0 {
            cacheflush::clean_inv_dcache_range(addr, len);
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = (addr, len);
    }
}

#[inline]
fn sync_online_bookkeeping(logical_id: usize, dcache_on: bool) {
    let bit = 1u64 << logical_id;
    if dcache_on {
        let prev = ONLINE_CPU_MASK.fetch_or(bit, Ordering::AcqRel);
        if (prev & bit) == 0 {
            ONLINE_CPU_COUNT.fetch_add(1, Ordering::AcqRel);
        }
    } else {
        // Fresh PSCI_CPU_ON cores boot with SCTLR_EL1.M=0/C=0 (Device-nGnRnE),
        // where LDXR/STXR exclusives may fault on some ARMv8-A silicon.
        // Single-copy atomic load/store (LDAR/STLR) is safe on Device memory
        // and race-free under sequential bring-up.
        let prev = ONLINE_CPU_MASK.load(Ordering::Acquire);
        if (prev & bit) == 0 {
            ONLINE_CPU_MASK.store(prev | bit, Ordering::Release);
            let cnt = ONLINE_CPU_COUNT.load(Ordering::Acquire);
            ONLINE_CPU_COUNT.store(cnt + 1, Ordering::Release);
        }
    }
}

/// Records the boot CPU as online with its detected `MPIDR_EL1` and `MIDR_EL1`.
pub fn mark_boot_cpu_online(logical_id: usize, mpidr: u64, midr: u64) {
    if logical_id >= MAX_CPUS {
        return;
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `TPIDR_EL1` stores this CPU's logical ID for lock-free O(1) `cpu_id()`.
    unsafe {
        sysreg::write_tpidr_el1(logical_id as u64);
    }

    let cpu = &CPUS[logical_id];
    cpu.mpidr.store(mpidr, Ordering::Release);
    cpu.midr.store(midr, Ordering::Release);
    cpu.set_cluster(classify_cluster(midr));
    cpu.set_state(CpuState::Online);

    #[cfg(target_arch = "aarch64")]
    let dcache_on = (sysreg::read_sctlr_el1() & sysreg::sctlr::C) != 0;
    #[cfg(not(target_arch = "aarch64"))]
    let dcache_on = true;

    sync_online_bookkeeping(logical_id, dcache_on);
}

/// Returns the bitmask of CPUs currently observed online.
#[inline]
pub fn online_cpu_mask() -> u64 {
    ONLINE_CPU_MASK.load(Ordering::Acquire)
}

/// Returns the calling logical CPU index from `TPIDR_EL1` in O(1) time.
#[inline]
pub fn cpu_id() -> usize {
    #[cfg(target_arch = "aarch64")]
    {
        let id = sysreg::read_tpidr_el1() as usize;
        if id < MAX_CPUS {
            id
        } else {
            0
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        0
    }
}

/// Increments the hardware interrupt counter for the calling CPU.
#[inline]
pub fn record_irq_on_current_cpu() {
    CPUS[cpu_id()].irq_count.fetch_add(1, Ordering::Relaxed);
}

/// Increments the timer tick counter for the calling CPU.
#[inline]
pub fn record_tick_on_current_cpu() {
    CPUS[cpu_id()].tick_count.fetch_add(1, Ordering::Relaxed);
}

/// Records the active userspace task PID executing on the calling CPU.
#[inline]
pub fn set_current_task_id(pid: u64) {
    CPUS[cpu_id()].current_task_id.store(pid, Ordering::Release);
}

static IPI_GIC: Once<Gic> = Once::new();
static IPI_READY_MASK: AtomicU64 = AtomicU64::new(0);
static IPI_HANDLERS: [AtomicPtr<()>; MAX_IPI_KINDS] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_IPI_KINDS];

static SECONDARY_MMU_ROOT: AtomicUsize = AtomicUsize::new(0);
static SECONDARY_MMU_TCR: AtomicU64 = AtomicU64::new(0);
static SECONDARY_MMU_MAIR: AtomicU64 = AtomicU64::new(0);

#[repr(align(64))]
struct CallFuncSlot {
    busy: AtomicBool,
    done: AtomicBool,
    func: AtomicPtr<()>,
}

impl CallFuncSlot {
    const fn new() -> Self {
        Self {
            busy: AtomicBool::new(false),
            done: AtomicBool::new(false),
            func: AtomicPtr::new(core::ptr::null_mut()),
        }
    }
}

static CALL_FUNC_SLOTS: [CallFuncSlot; MAX_CPUS] = [const { CallFuncSlot::new() }; MAX_CPUS];

/// Publishes the boot CPU's W^X kernel page-table configuration so secondary
/// scheduler CPUs can enable the EL1 MMU identically.
pub fn publish_secondary_mmu(root_pa: usize, tcr: u64, mair: u64) {
    if root_pa == 0 {
        return;
    }
    SECONDARY_MMU_TCR.store(tcr, Ordering::Release);
    SECONDARY_MMU_MAIR.store(mair, Ordering::Release);
    clean_cache_for_secondary(
        core::ptr::addr_of!(SECONDARY_MMU_TCR) as usize,
        core::mem::size_of::<AtomicU64>(),
    );
    clean_cache_for_secondary(
        core::ptr::addr_of!(SECONDARY_MMU_MAIR) as usize,
        core::mem::size_of::<AtomicU64>(),
    );
    barrier::dsb_sy();
    SECONDARY_MMU_ROOT.store(root_pa, Ordering::Release);
    clean_cache_for_secondary(
        core::ptr::addr_of!(SECONDARY_MMU_ROOT) as usize,
        core::mem::size_of::<AtomicUsize>(),
    );
    barrier::dsb_sy();
    barrier::sev();
}

/// Spins (using `wfe`) until the boot CPU publishes the W^X kernel page tables,
/// then enables the EL1 MMU + caches on the calling secondary CPU.
///
/// Returns the activated kernel root page-table physical address.
pub fn wait_and_enable_secondary_mmu() -> usize {
    let root = loop {
        let pa = SECONDARY_MMU_ROOT.load(Ordering::Acquire);
        if pa != 0 {
            break pa;
        }
        barrier::wfe();
    };
    let tcr = SECONDARY_MMU_TCR.load(Ordering::Acquire);
    let mair = SECONDARY_MMU_MAIR.load(Ordering::Acquire);
    // SAFETY: `publish_secondary_mmu` published the boot CPU's verified W^X
    // identity-mapped kernel page-table root, TCR, and MAIR before setting `root`.
    let _ = unsafe { crate::mmu::enable_mmu_el1(root, tcr, mair) };
    root
}

/// Registers the active GIC handle used for inter-processor interrupts (SGIs).
pub fn register_ipi_controller(gic: Gic) {
    let _ = IPI_GIC.call_once(|| gic);
    clean_cache_for_secondary(
        core::ptr::addr_of!(IPI_GIC) as usize,
        core::mem::size_of_val(&IPI_GIC),
    );
    barrier::dsb_sy();
    barrier::sev();
}

/// Returns the registered IPI interrupt controller, if initialized.
#[inline]
pub fn ipi_controller() -> Option<Gic> {
    IPI_GIC.get().copied()
}

/// Waits until the boot CPU initializes and registers the GIC, then returns it.
pub fn wait_for_ipi_controller() -> Gic {
    loop {
        if let Some(gic) = ipi_controller() {
            return gic;
        }
        barrier::wfe();
    }
}

/// Marks logical CPU `cpu` as having an initialized GIC CPU interface ready for IPIs.
pub fn mark_cpu_ipi_ready(cpu: usize) {
    if cpu < MAX_CPUS {
        IPI_READY_MASK.fetch_or(1u64 << cpu, Ordering::AcqRel);
        barrier::dsb_sy();
        barrier::sev();
    }
}

/// Returns `true` if logical CPU `cpu` has initialized its GIC interface for IPIs.
#[inline]
pub fn is_cpu_ipi_ready(cpu: usize) -> bool {
    cpu < MAX_CPUS && (IPI_READY_MASK.load(Ordering::Acquire) & (1u64 << cpu)) != 0
}

/// Returns the bitmask of logical CPUs whose GIC interfaces are ready for IPIs.
#[inline]
pub fn ipi_ready_mask() -> u64 {
    IPI_READY_MASK.load(Ordering::Acquire)
}

/// Registers a callback invoked when SGI `kind` (`0..16`) is received on any CPU.
pub fn register_ipi_handler(kind: u8, handler: fn(usize)) {
    let idx = usize::from(kind);
    if idx < MAX_IPI_KINDS {
        IPI_HANDLERS[idx].store(handler as *mut (), Ordering::Release);
    }
}

/// Invokes a custom registered IPI handler for `kind`, returning `true` if present.
pub fn invoke_registered_ipi_handler(kind: u8, cpu: usize) -> bool {
    let idx = usize::from(kind);
    if idx >= MAX_IPI_KINDS {
        return false;
    }
    let ptr = IPI_HANDLERS[idx].load(Ordering::Acquire);
    if ptr.is_null() {
        return false;
    }
    // SAFETY: Only `register_ipi_handler` writes `fn(usize)` pointers into `IPI_HANDLERS`.
    let handler: fn(usize) = unsafe { core::mem::transmute(ptr) };
    handler(cpu);
    true
}

/// Sends an inter-processor interrupt (`kind` = SGI `0..15`) to `target_cpu`.
pub fn send_ipi(target_cpu: usize, kind: u8) -> bool {
    if target_cpu >= MAX_CPUS || usize::from(kind) >= MAX_IPI_KINDS {
        return false;
    }
    if (online_cpu_mask() & (1u64 << target_cpu)) == 0 {
        return false;
    }
    let Some(gic) = ipi_controller() else {
        return false;
    };
    let target_mpidr = CPUS[target_cpu].mpidr.load(Ordering::Acquire);
    gic.send_sgi_to(kind, target_cpu, target_mpidr);
    barrier::sev();
    true
}

/// Broadcasts IPI `kind` to all other online, IPI-ready CPUs.
pub fn broadcast_ipi_others(kind: u8) {
    let me = cpu_id();
    let mask = online_cpu_mask() & ipi_ready_mask();
    for cpu in 0..MAX_CPUS {
        if cpu != me && (mask & (1u64 << cpu)) != 0 {
            let _ = send_ipi(cpu, kind);
        }
    }
}

fn wait_with_timeout(timeout_us: u64, mut cond: impl FnMut() -> bool) -> bool {
    let freq = crate::timer::frequency_hz();
    if freq != 0 {
        let start = crate::timer::ticks();
        let limit = crate::timer::us_to_ticks(timeout_us);
        while !cond() {
            if crate::timer::ticks().wrapping_sub(start) >= limit {
                return cond();
            }
            core::hint::spin_loop();
        }
        return true;
    }
    for _ in 0..5_000_000 {
        if cond() {
            return true;
        }
        core::hint::spin_loop();
    }
    cond()
}

/// Executes `func(target_cpu)` on `target_cpu` synchronously via `IPI_CALL_FUNC`.
///
/// Returns `true` if `func` ran to completion within the bounded timeout.
pub fn smp_call_function_single(target_cpu: usize, func: fn(usize)) -> bool {
    if target_cpu >= MAX_CPUS {
        return false;
    }
    let me = cpu_id();
    if target_cpu == me {
        func(me);
        return true;
    }
    if (online_cpu_mask() & (1u64 << target_cpu)) == 0 || !is_cpu_ipi_ready(target_cpu) {
        return false;
    }

    let slot = &CALL_FUNC_SLOTS[target_cpu];
    let acquired = wait_with_timeout(50_000, || {
        slot.busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    });
    if !acquired {
        return false;
    }

    slot.done.store(false, Ordering::Relaxed);
    slot.func.store(func as *mut (), Ordering::Release);
    barrier::dsb_ishst();

    if !send_ipi(target_cpu, IPI_CALL_FUNC) {
        slot.func.store(core::ptr::null_mut(), Ordering::Release);
        slot.busy.store(false, Ordering::Release);
        return false;
    }

    let completed = wait_with_timeout(200_000, || slot.done.load(Ordering::Acquire));
    if !completed {
        let pending = slot.func.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if pending.is_null() {
            // Target already claimed `func`; allow a brief window for completion.
            let late_done = wait_with_timeout(20_000, || slot.done.load(Ordering::Acquire));
            slot.busy.store(false, Ordering::Release);
            return late_done;
        }
        slot.busy.store(false, Ordering::Release);
        return false;
    }

    slot.busy.store(false, Ordering::Release);
    true
}

/// Handles an incoming [`IPI_CALL_FUNC`] on `cpu`, executing the pending callback
/// and signaling completion.
pub fn handle_call_func_ipi(cpu: usize) {
    if cpu >= MAX_CPUS {
        return;
    }
    let slot = &CALL_FUNC_SLOTS[cpu];
    let ptr = slot.func.swap(core::ptr::null_mut(), Ordering::AcqRel);
    if !ptr.is_null() {
        // SAFETY: Only `smp_call_function_single` writes `fn(usize)` pointers into `slot.func`.
        let func: fn(usize) = unsafe { core::mem::transmute(ptr) };
        func(cpu);
        slot.done.store(true, Ordering::Release);
        barrier::dsb_ishst();
    }
}

/// Returns the number of CPUs currently marked online.
#[inline]
pub fn online_cpu_count() -> usize {
    let count = ONLINE_CPU_COUNT.load(Ordering::Acquire);
    if count > 0 {
        count
    } else {
        CPUS.iter()
            .filter(|c| c.state() == CpuState::Online)
            .count()
    }
}

/// Reads the captured `MIDR_EL1` for logical CPU `idx`, if valid.
#[inline]
pub fn read_cpu_midr(idx: usize) -> Option<u64> {
    if idx >= MAX_CPUS {
        return None;
    }
    Some(CPUS[idx].midr.load(Ordering::Acquire))
}

/// Reads the captured `MPIDR_EL1` for logical CPU `idx`, if valid.
#[inline]
pub fn read_cpu_mpidr(idx: usize) -> Option<u64> {
    if idx >= MAX_CPUS {
        return None;
    }
    Some(CPUS[idx].mpidr.load(Ordering::Acquire))
}

/// Issues `PSCI_CPU_ON_64` to start a single secondary CPU at `entry_pa`.
pub fn bring_up_cpu(
    psci: &PsciClient,
    desc: &CpuDescriptor,
    entry_pa: u64,
) -> Result<(), PsciError> {
    let idx = desc.logical_id as usize;
    if idx >= MAX_CPUS {
        return Err(PsciError::InvalidParams);
    }
    CPUS[idx].mpidr.store(desc.mpidr, Ordering::Release);
    CPUS[idx].set_cluster(desc.cluster);
    CPUS[idx].set_state(CpuState::Booting);
    clean_cache_for_secondary(
        core::ptr::addr_of!(CPUS[idx]) as usize,
        core::mem::size_of::<PerCpuData>(),
    );
    match psci.cpu_on(desc.mpidr, entry_pa, idx as u64) {
        Ok(()) => Ok(()),
        Err(e) => {
            CPUS[idx].set_state(CpuState::Offline);
            Err(e)
        }
    }
}

/// Brings up secondary CPUs sequentially using `PSCI CPU_ON` and our
/// PC-relative `secondary_entry` trampoline.
///
/// `target_mpidrs` is typically populated directly from DTB `/cpus/cpu@*/reg`.
/// Any entry whose affinity bits (`Aff3..Aff0`) match `boot_mpidr` is skipped
/// and recorded online.
pub fn bring_up_secondaries(
    psci: &PsciClient,
    boot_mpidr: u64,
    target_mpidrs: &[u64],
    timeout_us_per_cpu: u64,
    delay_us: fn(u64),
) -> SmpReport {
    let boot_aff = mpidr_affinity_key(boot_mpidr);
    let entry_pa = secondary_entry_addr() as u64;
    let mut report = SmpReport::default();

    // Ensure shared state and vector pointer are visible in DRAM before waking cores.
    clean_cache_for_secondary(
        core::ptr::addr_of!(__RUSNUX_SECONDARY_VBAR) as usize,
        core::mem::size_of::<AtomicU64>(),
    );
    clean_cache_for_secondary(
        core::ptr::addr_of!(ONLINE_CPU_MASK) as usize,
        core::mem::size_of::<AtomicU64>(),
    );
    clean_cache_for_secondary(
        core::ptr::addr_of!(ONLINE_CPU_COUNT) as usize,
        core::mem::size_of::<AtomicUsize>(),
    );
    clean_cache_for_secondary(
        core::ptr::addr_of!(CPUS) as usize,
        core::mem::size_of_val(&CPUS),
    );
    barrier::dsb_sy();

    let count = target_mpidrs.len().min(MAX_CPUS);
    let poll_step_us = 100u64;

    for (idx, &target_mpidr) in target_mpidrs.iter().take(count).enumerate() {
        let bit = 1u64 << idx;
        if mpidr_affinity_key(target_mpidr) == boot_aff {
            // Boot CPU is already executing here.
            if (ONLINE_CPU_MASK.load(Ordering::Acquire) & bit) == 0 {
                let midr = cputype::read_midr_el1();
                mark_boot_cpu_online(idx, boot_mpidr, midr);
            }
            continue;
        }

        if (ONLINE_CPU_MASK.load(Ordering::Acquire) & bit) != 0 {
            continue;
        }

        report.attempted += 1;
        CPUS[idx].mpidr.store(target_mpidr, Ordering::Release);
        CPUS[idx].set_state(CpuState::Booting);
        clean_cache_for_secondary(
            core::ptr::addr_of!(CPUS[idx]) as usize,
            core::mem::size_of::<PerCpuData>(),
        );
        barrier::dsb_sy();

        if let Err(_err) = psci.cpu_on(target_mpidr, entry_pa, idx as u64) {
            CPUS[idx].set_state(CpuState::Offline);
            report.errors += 1;
            continue;
        }

        let mut waited = 0u64;
        let mut online = false;
        while waited <= timeout_us_per_cpu {
            clean_inv_cache_for_poll(
                core::ptr::addr_of!(ONLINE_CPU_MASK) as usize,
                core::mem::size_of::<AtomicU64>(),
            );
            clean_inv_cache_for_poll(
                core::ptr::addr_of!(CPUS[idx]) as usize,
                core::mem::size_of::<PerCpuData>(),
            );
            if (ONLINE_CPU_MASK.load(Ordering::Acquire) & bit) != 0
                || CPUS[idx].state() == CpuState::Online
                || CPUS[idx].state() == CpuState::Parked
            {
                online = true;
                break;
            }
            if waited >= timeout_us_per_cpu {
                break;
            }
            let step = poll_step_us.min(timeout_us_per_cpu - waited);
            delay_us(step);
            waited = waited.saturating_add(step);
        }

        if !online {
            report.errors += 1;
        }
    }

    clean_inv_cache_for_poll(
        core::ptr::addr_of!(ONLINE_CPU_MASK) as usize,
        core::mem::size_of::<AtomicU64>(),
    );
    clean_inv_cache_for_poll(
        core::ptr::addr_of!(ONLINE_CPU_COUNT) as usize,
        core::mem::size_of::<AtomicUsize>(),
    );
    report.online_mask = ONLINE_CPU_MASK.load(Ordering::Acquire);
    report.online_count = report.online_mask.count_ones() as usize;
    report
}

/// Safe secondary CPU Rust entry invoked by `secondary_entry`.
///
/// Strictly avoids heap allocation, locks, and UART I/O. Records `MIDR_EL1`
/// and `MPIDR_EL1`, updates `ONLINE_CPU_MASK` / `ONLINE_CPU_COUNT`, executes
/// `dsb sy; sev`, and runs the optional callback or parks.
#[no_mangle]
pub extern "C" fn secondary_rust_entry(cpu_idx: usize) -> ! {
    #[cfg(target_arch = "aarch64")]
    {
        if sysreg::current_el() == 1 {
            // SAFETY: Guarded by `current_el() == 1` immediately above.
            unsafe { sysreg::enable_fp_simd_el1() };
        }
        let mpidr = cputype::read_mpidr_el1();
        let midr = cputype::read_midr_el1();
        let dcache_on = (sysreg::read_sctlr_el1() & sysreg::sctlr::C) != 0;

        if cpu_idx < MAX_CPUS {
            // SAFETY: `TPIDR_EL1` stores this CPU's logical ID for lock-free O(1) `cpu_id()`.
            unsafe { sysreg::write_tpidr_el1(cpu_idx as u64) };
            let cpu = &CPUS[cpu_idx];
            cpu.mpidr.store(mpidr, Ordering::Release);
            cpu.midr.store(midr, Ordering::Release);
            cpu.set_cluster(classify_cluster(midr));
            cpu.set_state(CpuState::Online);
            sync_online_bookkeeping(cpu_idx, dcache_on);
        }

        barrier::dsb_sy();
        barrier::sev();
        run_secondary(cpu_idx, mpidr)
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = cpu_idx;
        loop {
            core::hint::spin_loop();
        }
    }
}

/// Legacy secondary CPU Rust entry hook (kept for compatibility).
#[no_mangle]
pub extern "C" fn __rusnux_secondary_entry(logical_id: usize) -> ! {
    crate::exceptions::install_vectors();
    if sysreg::current_el() == 1 {
        // SAFETY: Guarded by `current_el() == 1` immediately above.
        unsafe { sysreg::enable_fp_simd_el1() };
    }
    let mpidr = cputype::read_mpidr_el1();
    let midr = cputype::read_midr_el1();
    mark_boot_cpu_online(logical_id, mpidr, midr);

    run_secondary(logical_id, mpidr)
}

fn run_secondary(logical_id: usize, mpidr: u64) -> ! {
    let ptr = SECONDARY_ENTRY.load(Ordering::Acquire);
    if !ptr.is_null() {
        // SAFETY: Only `register_secondary_entry` writes `SecondaryEntryFn` pointers to `SECONDARY_ENTRY`.
        let entry: SecondaryEntryFn = unsafe { core::mem::transmute(ptr) };
        entry(logical_id, mpidr)
    }
    barrier::dsb_sy();
    barrier::sev();
    loop {
        barrier::wfi();
    }
}

/// Hardware-free verification of SMP stack layout, affinity matching, and trampoline address.
pub fn selftest_smp_layout() -> bool {
    if MAX_CPUS != 8 || SECONDARY_STACK_SIZE != 128 * 1024 {
        return false;
    }

    let mut prev_top = 0usize;
    for idx in 0..MAX_CPUS {
        let Some(base) = secondary_stack_base(idx) else {
            return false;
        };
        let Some(top) = secondary_stack_top(idx) else {
            return false;
        };
        if base == 0 || (base & 0xf) != 0 || (top & 0xf) != 0 {
            return false;
        }
        if top != base + SECONDARY_STACK_SIZE {
            return false;
        }
        if idx > 0 && base != prev_top {
            return false;
        }
        prev_top = top;
    }

    if secondary_stack_base(MAX_CPUS).is_some() {
        return false;
    }

    // Verify RES1 / U bit masking matches live MPIDR_EL1 (0x8000_0000) to DTB reg (0x0).
    if mpidr_affinity_key(0x8000_0000) != mpidr_affinity_key(0x0000_0000) {
        return false;
    }
    if mpidr_affinity_key(0x8000_0103) == mpidr_affinity_key(0x8000_0003) {
        return false;
    }
    if mpidr_affinity_key(0x01_0000_0000) == mpidr_affinity_key(0x0000_0000) {
        return false;
    }

    let def = SmpReport::default();
    if def.attempted != 0 || def.online_mask != 0 || def.online_count != 0 || def.errors != 0 {
        return false;
    }

    #[cfg(target_arch = "aarch64")]
    {
        let entry = secondary_entry_addr();
        if entry == 0 || (entry & 3) != 0 {
            return false;
        }
    }

    true
}

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".section .text, \"ax\", %progbits",
    ".global secondary_entry",
    ".balign 4",
    "secondary_entry:",
    // x0 = logical CPU index passed via PSCI CPU_ON context_id.
    "    msr  daifset, #0xf",
    "    cmp  x0, #8",
    "    b.hs .Lsec_park",
    // Publish logical CPU ID in TPIDR_EL1 immediately for O(1) cpu_id() and asm indexing.
    "    msr  tpidr_el1, x0",
    // Set sp to dedicated 128 KiB .bss stack top (100% PC-relative).
    "    adrp x9, __RUSNUX_SECONDARY_STACKS",
    "    add  x9, x9, :lo12:__RUSNUX_SECONDARY_STACKS",
    "    add  x10, x0, #1",
    "    lsl  x10, x10, #17",
    "    add  x9, x9, x10",
    "    and  x9, x9, #~0xf",
    "    mov  sp, x9",
    "    mov  x19, x0",
    // Install VBAR from __RUSNUX_SECONDARY_VBAR if non-zero, else PC-relative exception_vectors.
    "    adrp x9, __RUSNUX_SECONDARY_VBAR",
    "    add  x9, x9, :lo12:__RUSNUX_SECONDARY_VBAR",
    "    ldr  x9, [x9]",
    "    cbnz x9, .Lsec_have_vbar",
    "    adrp x9, exception_vectors",
    "    add  x9, x9, :lo12:exception_vectors",
    ".Lsec_have_vbar:",
    "    mrs  x10, CurrentEL",
    "    lsr  x10, x10, #2",
    "    and  x10, x10, #3",
    "    cmp  x10, #2",
    "    b.eq .Lsec_vbar_el2",
    "    msr  vbar_el1, x9",
    "    b    .Lsec_vbar_done",
    ".Lsec_vbar_el2:",
    "    msr  vbar_el2, x9",
    ".Lsec_vbar_done:",
    "    isb",
    "    mov  x0, x19",
    "    bl   secondary_rust_entry",
    ".Lsec_park:",
    "    wfi",
    "    b    .Lsec_park",
);

/// Only one writer per line. The primary switches to cached memory after
/// CPU_ON. Workers stay uncached even if the primary damages its page tables.
#[repr(align(128))]
pub struct BootSignal(AtomicU64);

impl BootSignal {
    /// Start with an unpublished timestamp.
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// Publish a value to the uncached secondary CPUs.
    pub fn publish(&self, value: u64) {
        self.0.store(value, Ordering::Release);
        if sysreg::read_sctlr_el1() & sysreg::sctlr::C != 0 {
            cacheflush::clean_dcache_range(
                core::ptr::from_ref(self) as usize,
                core::mem::size_of::<Self>(),
            );
        } else {
            barrier::dsb_sy();
        }
    }

    /// Observe the peer even after the local CPU enabled its data cache.
    pub fn sample(&self) -> u64 {
        clean_inv_cache_for_poll(
            core::ptr::from_ref(self) as usize,
            core::mem::size_of::<Self>(),
        );
        self.load()
    }

    /// Read a signal on the local writer or an uncached secondary.
    pub fn load(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    /// Check that another CPU advances its timestamp within 150 ms.
    pub fn advancing(&self) -> bool {
        let first = self.sample();
        let start = crate::timer::ticks();
        let limit = crate::timer::us_to_ticks(150_000);
        for _ in 0..1_000_000 {
            if self.sample() > first {
                return true;
            }
            if crate::timer::ticks().wrapping_sub(start) >= limit {
                break;
            }
        }
        false
    }
}

impl Default for BootSignal {
    fn default() -> Self {
        Self::new()
    }
}
