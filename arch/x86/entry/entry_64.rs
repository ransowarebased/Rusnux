//! x86-64 Ring-3 transition and per-CPU `SYSCALL`/IDT tables (Linux
//! `arch/x86/entry/entry_64.S` + `arch/x86/kernel/idt.c`).
//!
//! Operates directly on per-CPU [`TrapFrame`] slots pointed to by `GS`
//! (`MSR_GS_BASE` in Ring 0, swapped via `swapgs` on every Ring-3 <-> Ring-0
//! transition). Each CPU owns its own GDT, TSS, 64 KiB fault/IRQ stack,
//! `TrapFrame` slot, and kernel unwind state; the IDT is shared across CPUs.
//!
//! Public entry signatures match `rusnux_asm_generic::usermode` so the generic
//! `rusnux-arch` facade and `rusnux-kernel-core` compile unchanged across
//! architectures.

use core::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};

use crate::exceptions::TrapFrame;
use crate::kernel::smp::MAX_CPUS;

/// Masked user-mode status constant (ARM64 `SPSR_EL0T_MASKED` parity: bit 7 = IRQ masked).
pub const SPSR_EL0T_MASKED: u64 = 0x3c0;
/// IRQ-unmasked user-mode status constant (bit 7 clear -> enables `RFLAGS.IF`).
pub const SPSR_EL0T_IRQ_UNMASKED: u64 = 0x340;
/// Fully unmasked user-mode status constant (bit 7 clear -> enables `RFLAGS.IF`).
pub const SPSR_EL0T_UNMASKED: u64 = 0x0;

static USER_ACTIVE: [AtomicBool; MAX_CPUS] = [
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
    AtomicBool::new(false),
];
static LAST_EXIT_CODE: [AtomicI32; MAX_CPUS] = [
    AtomicI32::new(0),
    AtomicI32::new(0),
    AtomicI32::new(0),
    AtomicI32::new(0),
    AtomicI32::new(0),
    AtomicI32::new(0),
    AtomicI32::new(0),
    AtomicI32::new(0),
];
static SYSCALL_HANDLER: AtomicUsize = AtomicUsize::new(0);
static FAULT_HANDLER: AtomicUsize = AtomicUsize::new(0);

/// Returns `true` if a process entered via [`enter_user_mode`] or
/// [`enter_user_frame`] is currently active on the calling CPU.
#[inline]
pub fn is_user_mode_active() -> bool {
    let cpu = current_cpu_id();
    USER_ACTIVE[cpu].load(Ordering::Acquire)
}

/// Returns the exit code recorded by the most recent [`exit_user_mode`] call on
/// the calling CPU.
#[inline]
pub fn last_exit_code() -> i32 {
    let cpu = current_cpu_id();
    LAST_EXIT_CODE[cpu].load(Ordering::Acquire)
}

/// Registers the `SYSCALL` handler invoked with the live Ring-3 [`TrapFrame`].
///
/// The handler updates `frame` directly (including `rax`, `rip`, `rsp`, and
/// `fx` for `execve`, `rt_sigreturn`, context switches, or signal delivery).
pub fn register_syscall_handler(f: fn(&mut TrapFrame)) {
    SYSCALL_HANDLER.store(f as *const () as usize, Ordering::Release);
}

/// Registers the CPU exception handler `(frame, trap_nr, error_code, cr2) -> handled`.
pub fn register_fault_handler(f: fn(&mut TrapFrame, usize, u64, u64) -> bool) {
    FAULT_HANDLER.store(f as *const () as usize, Ordering::Release);
}

/// Switches the active page-table root (`CR3`) to `pa` (`asid` is unused without PCID).
///
/// # Safety
/// Same contract as `mmu_context::switch_mm`.
pub unsafe fn set_user_ttbr0(pa: u64, _asid: u16) {
    // SAFETY: Forwarded caller contract.
    let _ = unsafe { crate::mmu_context::switch_mm(pa as usize) };
}

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
mod imp {
    use super::*;
    use core::arch::{asm, global_asm};
    use core::cell::UnsafeCell;
    use core::mem::{offset_of, size_of};

    use crate::exceptions::{FxState, TrapFrame, USER_CS, USER_SS};
    use crate::kernel::apic::{
        self, IPI_CALL_FUNC_VECTOR, IPI_RESCHEDULE_VECTOR, IPI_STOP_VECTOR, LOCAL_TIMER_VECTOR,
        SPURIOUS_APIC_VECTOR,
    };
    use crate::kernel::{irq, smp};
    use crate::msr::{rdmsr, wrmsr};
    use crate::msr_index::{
        EFER_NXE, EFER_SCE, MSR_EFER, MSR_GS_BASE, MSR_KERNEL_GS_BASE, MSR_LSTAR, MSR_STAR,
        MSR_SYSCALL_MASK,
    };
    use crate::{irqflags, processor};

    const EFLAGS_FIXED: u64 = 1 << 1;
    const EFLAGS_IF: u64 = 1 << 9;
    /// ARM64 `SPSR.I` mask bit, reused in the facade signature to control `RFLAGS.IF`.
    const SPSR_I_MASK: u64 = 1 << 7;
    /// `RFLAGS` bits cleared on `SYSCALL`: TF, IF, DF, IOPL, NT, AC.
    const SYSCALL_RFLAGS_MASK: u64 = 0x4_7700;
    const FAULT_STACK_SIZE: usize = 65536;
    const ENOSYS: isize = -38;

    const GDT_TEMPLATE: [u64; 7] = [
        0,
        0x00af_9a00_0000_ffff, // 0x08: kernel CS (64-bit, DPL0)
        0x00cf_9200_0000_ffff, // 0x10: kernel DS (DPL0)
        0x00cf_f200_0000_ffff, // 0x18 / 0x1b: user DS (DPL3)
        0x00af_fa00_0000_ffff, // 0x20 / 0x23: user CS (64-bit, DPL3)
        0,                     // 0x28: TSS low
        0,                     // 0x30: TSS high
    ];

    /// Per-CPU Ring-0 entry state addressed via `GS` (`MSR_GS_BASE`).
    ///
    /// Offsets are referenced directly by `global_asm!` and verified below.
    #[repr(C, align(64))]
    struct PerCpuEntry {
        /// Saved kernel RSP for `syscall_entry` and `exit_user` (`gs:[0]`).
        kernel_sp: u64,
        /// Pointer to this CPU's active `TrapFrame` slot (`gs:[8]`).
        user_frame: u64,
        /// Scratch storage for user RSP during `syscall` entry (`gs:[16]`).
        user_sp_scratch: u64,
        /// Logical CPU index (`0..MAX_CPUS`, read via `gs:[24]`).
        cpu_id: u64,
        _pad: [u64; 4],
        /// 16-byte-aligned 512-byte kernel `FXSAVE64` buffer (`gs:[64]`).
        kernel_fp: [u8; 512],
    }

    impl PerCpuEntry {
        const fn new() -> Self {
            Self {
                kernel_sp: 0,
                user_frame: 0,
                user_sp_scratch: 0,
                cpu_id: 0,
                _pad: [0; 4],
                kernel_fp: [0; 512],
            }
        }
    }

    const _: () = {
        assert!(offset_of!(PerCpuEntry, kernel_sp) == 0);
        assert!(offset_of!(PerCpuEntry, user_frame) == 8);
        assert!(offset_of!(PerCpuEntry, user_sp_scratch) == 16);
        assert!(offset_of!(PerCpuEntry, cpu_id) == 24);
        assert!(offset_of!(PerCpuEntry, kernel_fp) == 64);
        assert!(size_of::<PerCpuEntry>() == 576);
    };

    #[repr(C, packed)]
    struct Descriptor {
        limit: u16,
        base: usize,
    }

    #[repr(align(16))]
    struct FaultStack(UnsafeCell<[u8; FAULT_STACK_SIZE]>);

    impl FaultStack {
        const fn new() -> Self {
            Self(UnsafeCell::new([0; FAULT_STACK_SIZE]))
        }
    }

    // SAFETY: Each element `cpu` is exclusively referenced by `TSS[cpu]` RSP0/IST1.
    unsafe impl Sync for FaultStack {}

    #[repr(transparent)]
    struct BootTable<T>(UnsafeCell<T>);

    impl<T> BootTable<T> {
        const fn new(value: T) -> Self {
            Self(UnsafeCell::new(value))
        }

        fn as_ptr(&self) -> *mut T {
            self.0.get()
        }
    }

    // SAFETY: Per-CPU tables are written only by their owning CPU with IRQs masked,
    // and the shared `IDT` is written once by the BSP before any AP boots.
    unsafe impl<T> Sync for BootTable<T> {}

    #[repr(C, align(16))]
    struct FrameSlot(UnsafeCell<TrapFrame>);

    impl FrameSlot {
        const fn new() -> Self {
            Self(UnsafeCell::new(TrapFrame::empty_user()))
        }
    }

    // SAFETY: Slot `cpu` is owned exclusively by logical CPU `cpu`.
    unsafe impl Sync for FrameSlot {}

    static GS_READY: AtomicBool = AtomicBool::new(false);

    static PER_CPU: [BootTable<PerCpuEntry>; MAX_CPUS] = [
        BootTable::new(PerCpuEntry::new()),
        BootTable::new(PerCpuEntry::new()),
        BootTable::new(PerCpuEntry::new()),
        BootTable::new(PerCpuEntry::new()),
        BootTable::new(PerCpuEntry::new()),
        BootTable::new(PerCpuEntry::new()),
        BootTable::new(PerCpuEntry::new()),
        BootTable::new(PerCpuEntry::new()),
    ];
    static FAULT_STACKS: [FaultStack; MAX_CPUS] = [
        FaultStack::new(),
        FaultStack::new(),
        FaultStack::new(),
        FaultStack::new(),
        FaultStack::new(),
        FaultStack::new(),
        FaultStack::new(),
        FaultStack::new(),
    ];
    static CURRENT_FRAMES: [FrameSlot; MAX_CPUS] = [
        FrameSlot::new(),
        FrameSlot::new(),
        FrameSlot::new(),
        FrameSlot::new(),
        FrameSlot::new(),
        FrameSlot::new(),
        FrameSlot::new(),
        FrameSlot::new(),
    ];
    static GDTS: [BootTable<[u64; 7]>; MAX_CPUS] = [
        BootTable::new(GDT_TEMPLATE),
        BootTable::new(GDT_TEMPLATE),
        BootTable::new(GDT_TEMPLATE),
        BootTable::new(GDT_TEMPLATE),
        BootTable::new(GDT_TEMPLATE),
        BootTable::new(GDT_TEMPLATE),
        BootTable::new(GDT_TEMPLATE),
        BootTable::new(GDT_TEMPLATE),
    ];
    static TSSS: [BootTable<[u8; 104]>; MAX_CPUS] = [
        BootTable::new([0; 104]),
        BootTable::new([0; 104]),
        BootTable::new([0; 104]),
        BootTable::new([0; 104]),
        BootTable::new([0; 104]),
        BootTable::new([0; 104]),
        BootTable::new([0; 104]),
        BootTable::new([0; 104]),
    ];
    static IDT: BootTable<[u128; 256]> = BootTable::new([0; 256]);

    unsafe extern "sysv64" {
        fn rusnux_x86_enter_user(frame: *mut TrapFrame) -> i32;
        fn rusnux_x86_exit_user(code: i32) -> !;
        fn rusnux_x86_syscall_entry();
        fn rusnux_x86_timer_entry();
        fn rusnux_x86_ipi_resched_entry();
        fn rusnux_x86_ipi_call_func_entry();
        fn rusnux_x86_ipi_stop_entry();
        fn rusnux_x86_spurious();
        fn rusnux_x86_fault_stub_0();
        fn rusnux_x86_fault_stub_1();
        fn rusnux_x86_fault_stub_2();
        fn rusnux_x86_fault_stub_3();
        fn rusnux_x86_fault_stub_4();
        fn rusnux_x86_fault_stub_5();
        fn rusnux_x86_fault_stub_6();
        fn rusnux_x86_fault_stub_7();
        fn rusnux_x86_fault_stub_8();
        fn rusnux_x86_fault_stub_9();
        fn rusnux_x86_fault_stub_10();
        fn rusnux_x86_fault_stub_11();
        fn rusnux_x86_fault_stub_12();
        fn rusnux_x86_fault_stub_13();
        fn rusnux_x86_fault_stub_14();
        fn rusnux_x86_fault_stub_15();
        fn rusnux_x86_fault_stub_16();
        fn rusnux_x86_fault_stub_17();
        fn rusnux_x86_fault_stub_18();
        fn rusnux_x86_fault_stub_19();
        fn rusnux_x86_fault_stub_20();
        fn rusnux_x86_fault_stub_21();
        fn rusnux_x86_fault_stub_22();
        fn rusnux_x86_fault_stub_23();
        fn rusnux_x86_fault_stub_24();
        fn rusnux_x86_fault_stub_25();
        fn rusnux_x86_fault_stub_26();
        fn rusnux_x86_fault_stub_27();
        fn rusnux_x86_fault_stub_28();
        fn rusnux_x86_fault_stub_29();
        fn rusnux_x86_fault_stub_30();
        fn rusnux_x86_fault_stub_31();
    }

    const fn idt_gate(handler: u128, attr: u128) -> u128 {
        (handler & 0xffff) | (8 << 16) | (attr << 32) | ((handler >> 16) << 48)
    }

    /// Reads the calling CPU's logical ID from `gs:[24]` once per-CPU GS is installed.
    #[inline]
    pub fn current_cpu_id() -> usize {
        if !GS_READY.load(Ordering::Acquire) {
            return 0;
        }
        let id: u64;
        // SAFETY: `GS_READY` guarantees every online CPU has `MSR_GS_BASE` pointing
        // to its valid `PerCpuEntry` with `cpu_id` at offset 24.
        unsafe {
            asm!(
                "mov {}, gs:[24]",
                out(reg) id,
                options(nostack, readonly, preserves_flags),
            );
        }
        let idx = id as usize;
        if idx < MAX_CPUS {
            idx
        } else {
            0
        }
    }

    /// Populates the shared read-only IDT once on the BSP.
    ///
    /// # Safety
    /// Must be called once on the BSP with interrupts disabled before any AP boots.
    unsafe fn init_shared_idt() {
        let fault_stubs: [unsafe extern "sysv64" fn(); 32] = [
            rusnux_x86_fault_stub_0,
            rusnux_x86_fault_stub_1,
            rusnux_x86_fault_stub_2,
            rusnux_x86_fault_stub_3,
            rusnux_x86_fault_stub_4,
            rusnux_x86_fault_stub_5,
            rusnux_x86_fault_stub_6,
            rusnux_x86_fault_stub_7,
            rusnux_x86_fault_stub_8,
            rusnux_x86_fault_stub_9,
            rusnux_x86_fault_stub_10,
            rusnux_x86_fault_stub_11,
            rusnux_x86_fault_stub_12,
            rusnux_x86_fault_stub_13,
            rusnux_x86_fault_stub_14,
            rusnux_x86_fault_stub_15,
            rusnux_x86_fault_stub_16,
            rusnux_x86_fault_stub_17,
            rusnux_x86_fault_stub_18,
            rusnux_x86_fault_stub_19,
            rusnux_x86_fault_stub_20,
            rusnux_x86_fault_stub_21,
            rusnux_x86_fault_stub_22,
            rusnux_x86_fault_stub_23,
            rusnux_x86_fault_stub_24,
            rusnux_x86_fault_stub_25,
            rusnux_x86_fault_stub_26,
            rusnux_x86_fault_stub_27,
            rusnux_x86_fault_stub_28,
            rusnux_x86_fault_stub_29,
            rusnux_x86_fault_stub_30,
            rusnux_x86_fault_stub_31,
        ];
        // SAFETY: Called once on BSP with interrupts disabled before APs start.
        let idt_table = unsafe { &mut *IDT.as_ptr() };
        for (vec, &stub) in fault_stubs.iter().enumerate() {
            // Linux `idt.c`: `#BP` (3) and `#OF` (4) are DPL3 so Ring 3 can trap.
            let attr = match vec {
                3 | 4 => 0xee01,
                _ => 0x8e01,
            };
            idt_table[vec] = idt_gate(stub as *const () as u128, attr);
        }
        idt_table[usize::from(LOCAL_TIMER_VECTOR)] =
            idt_gate(rusnux_x86_timer_entry as *const () as u128, 0x8e00);
        idt_table[usize::from(IPI_RESCHEDULE_VECTOR)] =
            idt_gate(rusnux_x86_ipi_resched_entry as *const () as u128, 0x8e00);
        idt_table[usize::from(IPI_CALL_FUNC_VECTOR)] =
            idt_gate(rusnux_x86_ipi_call_func_entry as *const () as u128, 0x8e00);
        idt_table[usize::from(IPI_STOP_VECTOR)] =
            idt_gate(rusnux_x86_ipi_stop_entry as *const () as u128, 0x8e00);
        idt_table[usize::from(SPURIOUS_APIC_VECTOR)] =
            idt_gate(rusnux_x86_spurious as *const () as u128, 0x8e00);
    }

    /// Installs the per-CPU GDT, TSS (64 KiB RSP0/IST1), shared IDT,
    /// `MSR_GS_BASE` / `MSR_KERNEL_GS_BASE`, and `SYSCALL` MSRs for logical CPU
    /// `cpu`.
    ///
    /// # Safety
    /// Must be called once on logical CPU `cpu` (`0..MAX_CPUS`) at ring 0 with
    /// interrupts disabled, after [`init_shared_idt`] has populated the IDT.
    pub unsafe fn install_tables_for_cpu(cpu: usize) {
        if cpu >= MAX_CPUS {
            crate::power::park_cpu();
        }
        // SAFETY: Exclusive per-CPU tables for `cpu` with interrupts disabled.
        unsafe {
            let tss_ptr = TSSS[cpu].as_ptr();
            let tss = tss_ptr as u64;
            let tss_bytes = &mut *tss_ptr;
            tss_bytes.fill(0);
            let stack_top = FAULT_STACKS[cpu].0.get().cast::<u8>() as usize + FAULT_STACK_SIZE;
            tss_bytes[4..12].copy_from_slice(&stack_top.to_le_bytes()); // RSP0
            tss_bytes[36..44].copy_from_slice(&stack_top.to_le_bytes()); // IST1
            tss_bytes[102..104].copy_from_slice(&104u16.to_le_bytes()); // IOPB offset

            let gdt_table = &mut *GDTS[cpu].as_ptr();
            *gdt_table = GDT_TEMPLATE;
            gdt_table[5] =
                103 | ((tss & 0xff_ffff) << 16) | (0x89 << 40) | ((tss & 0xff00_0000) << 32);
            gdt_table[6] = tss >> 32;

            let per_cpu_ptr = PER_CPU[cpu].as_ptr();
            (*per_cpu_ptr).kernel_sp = 0;
            (*per_cpu_ptr).user_frame = CURRENT_FRAMES[cpu].0.get() as u64;
            (*per_cpu_ptr).user_sp_scratch = 0;
            (*per_cpu_ptr).cpu_id = cpu as u64;

            let gdt = Descriptor {
                limit: 55,
                base: gdt_table.as_ptr() as usize,
            };
            let idt = Descriptor {
                limit: 4095,
                base: IDT.as_ptr() as usize,
            };
            asm!(
                "lgdt [{}]",
                "lidt [{}]",
                "push 8",
                "lea rax, [rip + 2f]",
                "push rax",
                "retfq",
                "2:",
                "mov ax, 16",
                "mov ss, ax",
                "mov ds, ax",
                "mov es, ax",
                "xor ax, ax",
                "mov fs, ax",
                "mov gs, ax",
                "mov ax, 40",
                "ltr ax",
                in(reg) &gdt,
                in(reg) &idt,
                out("rax") _,
            );
            // Set GS_BASE AFTER zeroing `gs` selector (loading `gs` zeroes GS_BASE).
            wrmsr(MSR_GS_BASE, per_cpu_ptr as u64);
            wrmsr(MSR_KERNEL_GS_BASE, 0);
            wrmsr(MSR_EFER, rdmsr(MSR_EFER) | EFER_SCE | EFER_NXE);
            wrmsr(MSR_STAR, (16 << 48) | (8 << 32));
            wrmsr(MSR_LSTAR, rusnux_x86_syscall_entry as *const () as u64);
            wrmsr(MSR_SYSCALL_MASK, SYSCALL_RFLAGS_MASK);
        }
        if cpu == 0 {
            GS_READY.store(true, Ordering::Release);
        }
    }

    /// Initializes the shared IDT and installs the boot CPU's (CPU 0) GDT, TSS,
    /// GS per-CPU base, and `SYSCALL` MSRs.
    ///
    /// # Safety
    /// Must be called once on the BSP with interrupts disabled before any AP
    /// boots or any user process runs.
    pub unsafe fn install_tables() {
        // SAFETY: Forwarded caller contract (BSP, interrupts disabled).
        unsafe {
            init_shared_idt();
            install_tables_for_cpu(0);
        }
    }

    #[no_mangle]
    extern "sysv64" fn rusnux_x86_syscall_dispatch(frame: &mut TrapFrame) {
        let p = SYSCALL_HANDLER.load(Ordering::Acquire);
        if p == 0 {
            frame.set_return_val(ENOSYS);
            return;
        }
        // SAFETY: `register_syscall_handler` only stores valid `fn(&mut TrapFrame)`.
        let handler: fn(&mut TrapFrame) = unsafe { core::mem::transmute(p) };
        // The entry code is on the kernel stack, which can take an interrupt. The
        // way back to ring 3 is not: it restores from `frame` as a stack.
        irqflags::enable_irq();
        handler(frame);
        irqflags::disable_irq();
        irq::run_deferred_tick(frame);
    }

    #[no_mangle]
    extern "sysv64" fn rusnux_x86_trap_dispatch(
        frame: &mut TrapFrame,
        trap_nr: usize,
        error_code: u64,
        cr2: u64,
    ) -> bool {
        if trap_nr == usize::from(LOCAL_TIMER_VECTOR) {
            apic::eoi();
            irq::on_irq(frame);
            return true;
        }
        if trap_nr == usize::from(IPI_RESCHEDULE_VECTOR) {
            apic::eoi();
            smp::record_irq_on_current_cpu();
            smp::handle_ipi(smp::IPI_RESCHEDULE, current_cpu_id());
            irq::on_resched_ipi(frame);
            return true;
        }
        if trap_nr == usize::from(IPI_CALL_FUNC_VECTOR) {
            apic::eoi();
            smp::record_irq_on_current_cpu();
            smp::handle_ipi(smp::IPI_CALL_FUNC, current_cpu_id());
            return true;
        }
        if trap_nr == usize::from(IPI_STOP_VECTOR) {
            apic::eoi();
            smp::record_irq_on_current_cpu();
            smp::handle_ipi(smp::IPI_STOP, current_cpu_id());
            irq::on_stop_ipi(frame);
            return true;
        }
        let p = FAULT_HANDLER.load(Ordering::Acquire);
        if p == 0 {
            return false;
        }
        // SAFETY: `register_fault_handler` only stores valid callback pointers.
        let handler: fn(&mut TrapFrame, usize, u64, u64) -> bool =
            unsafe { core::mem::transmute(p) };
        handler(frame, trap_nr, error_code, cr2)
    }

    /// Transitions from Ring 0 to Ring 3 at `entry` with `rsp = user_sp`, `rdi = arg0`,
    /// and `RFLAGS.IF` enabled unless bit 7 of `spsr` is set.
    ///
    /// Returns the status passed to [`exit_user_mode`].
    ///
    /// # Safety
    /// [`install_tables`] / [`install_tables_for_cpu`] must have run on this CPU,
    /// and the active `CR3` must map `entry` (user RX) and the stack below
    /// `user_sp` (user RW, 16-byte aligned).
    pub unsafe fn enter_user_mode_with_spsr(
        entry: u64,
        user_sp: u64,
        arg0: u64,
        spsr: u64,
    ) -> i32 {
        let mut frame = TrapFrame::empty_user();
        frame.rdi = arg0;
        frame.rip = entry;
        frame.cs = USER_CS;
        frame.eflags = EFLAGS_FIXED | if spsr & SPSR_I_MASK == 0 { EFLAGS_IF } else { 0 };
        frame.rsp = user_sp & !0xf;
        frame.ss = USER_SS;
        frame.fx = FxState::new();
        // SAFETY: Caller enters a fresh process with zero initial user TLS.
        unsafe { processor::set_user_tls(0) };
        // SAFETY: Forwarded caller contract.
        unsafe { enter_user_frame(&frame) }
    }

    /// Transitions from Ring 0 to Ring 3 restoring all registers and FPU state from
    /// `frame` on the calling CPU, preserving the currently loaded user TLS (`FS_BASE`).
    ///
    /// Returns the status passed to [`exit_user_mode`].
    ///
    /// # Safety
    /// Per-CPU tables must be installed on this CPU, and the active `CR3` must
    /// map `frame.rip` and `frame.rsp` for Ring 3.
    pub unsafe fn enter_user_frame(frame: &TrapFrame) -> i32 {
        let prev_if = irqflags::disable_irq();
        let cpu = current_cpu_id();
        let frame_ptr = CURRENT_FRAMES[cpu].0.get();
        let mut clean = *frame;
        clean.cs = USER_CS;
        clean.ss = USER_SS;
        clean.eflags |= EFLAGS_FIXED;
        // SAFETY: This CPU exclusively owns `CURRENT_FRAMES[cpu]` with IRQs masked.
        unsafe { frame_ptr.write(clean) };
        irq::clear_deferred_on_current_cpu();
        USER_ACTIVE[cpu].store(true, Ordering::Release);

        // SAFETY: Per-CPU tables installed and caller established valid Ring-3 mappings.
        let code = unsafe { rusnux_x86_enter_user(frame_ptr) };

        USER_ACTIVE[cpu].store(false, Ordering::Release);
        LAST_EXIT_CODE[cpu].store(code, Ordering::Release);
        irqflags::restore_daif(prev_if);
        code
    }

    /// Unwinds immediately back to [`enter_user_mode_with_spsr`] / [`enter_user_frame`]
    /// on the calling CPU, returning `code`.
    ///
    /// # Safety
    /// Must only be called on a CPU while a Ring-3 entry invocation is active.
    pub unsafe fn exit_user_mode(code: i32) -> ! {
        let _ = irqflags::disable_irq();
        let cpu = current_cpu_id();
        LAST_EXIT_CODE[cpu].store(code, Ordering::Release);
        if !USER_ACTIVE[cpu].swap(false, Ordering::AcqRel) {
            crate::power::park_cpu();
        }
        // SAFETY: Active transition saved per-CPU kernel RSP/regs/FX state in `GS`.
        unsafe { rusnux_x86_exit_user(code) }
    }

    global_asm!(
        r#"
.text
.globl rusnux_x86_enter_user
rusnux_x86_enter_user:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    fxsave64 gs:[64]
    mov gs:[0], rsp
    mov gs:[8], rdi
    jmp rusnux_x86_return_to_user

.globl rusnux_x86_exit_user
rusnux_x86_exit_user:
    cli
    mov eax, edi
    mov rsp, gs:[0]
    fxrstor64 gs:[64]
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

rusnux_x86_return_to_user:
    mov rsp, gs:[8]
    fxrstor64 [rsp + 192]
    mov r15, [rsp + 0]
    mov r14, [rsp + 8]
    mov r13, [rsp + 16]
    mov r12, [rsp + 24]
    mov rbp, [rsp + 32]
    mov rbx, [rsp + 40]
    mov r11, [rsp + 48]
    mov r10, [rsp + 56]
    mov r9,  [rsp + 64]
    mov r8,  [rsp + 72]
    mov rax, [rsp + 80]
    mov rcx, [rsp + 88]
    mov rdx, [rsp + 96]
    mov rsi, [rsp + 104]
    mov rdi, [rsp + 112]
    add rsp, 128
    swapgs
    iretq

.globl rusnux_x86_syscall_entry
rusnux_x86_syscall_entry:
    swapgs
    cld
    mov gs:[16], rsp
    mov rsp, gs:[8]
    mov [rsp + 0],   r15
    mov [rsp + 8],   r14
    mov [rsp + 16],  r13
    mov [rsp + 24],  r12
    mov [rsp + 32],  rbp
    mov [rsp + 40],  rbx
    mov [rsp + 48],  r11
    mov [rsp + 56],  r10
    mov [rsp + 64],  r9
    mov [rsp + 72],  r8
    mov [rsp + 80],  rax
    mov [rsp + 88],  rcx
    mov [rsp + 96],  rdx
    mov [rsp + 104], rsi
    mov [rsp + 112], rdi
    mov [rsp + 120], rax
    mov [rsp + 128], rcx
    mov qword ptr [rsp + 136], 0x23
    mov [rsp + 144], r11
    mov rax, gs:[16]
    mov [rsp + 152], rax
    mov qword ptr [rsp + 160], 0x1b
    mov qword ptr [rsp + 168], -1
    mov qword ptr [rsp + 176], 0
    mov qword ptr [rsp + 184], 0
    fxsave64 [rsp + 192]
    mov rdi, rsp
    mov rsp, gs:[0]
    and rsp, -16
    call rusnux_x86_syscall_dispatch
    jmp rusnux_x86_return_to_user

.globl rusnux_x86_spurious
rusnux_x86_spurious:
    iretq

.globl rusnux_x86_timer_entry
rusnux_x86_timer_entry:
    push 0
    push 48
    jmp rusnux_x86_trap_common

.globl rusnux_x86_ipi_resched_entry
rusnux_x86_ipi_resched_entry:
    push 0
    push 49
    jmp rusnux_x86_trap_common

.globl rusnux_x86_ipi_call_func_entry
rusnux_x86_ipi_call_func_entry:
    push 0
    push 50
    jmp rusnux_x86_trap_common

.globl rusnux_x86_ipi_stop_entry
rusnux_x86_ipi_stop_entry:
    push 0
    push 51
    jmp rusnux_x86_trap_common

.macro FAULT_NOERR vec
.globl rusnux_x86_fault_stub_\vec
rusnux_x86_fault_stub_\vec:
    push 0
    push \vec
    jmp rusnux_x86_trap_common
.endm

.macro FAULT_ERR vec
.globl rusnux_x86_fault_stub_\vec
rusnux_x86_fault_stub_\vec:
    push \vec
    jmp rusnux_x86_trap_common
.endm

FAULT_NOERR 0
FAULT_NOERR 1
FAULT_NOERR 2
FAULT_NOERR 3
FAULT_NOERR 4
FAULT_NOERR 5
FAULT_NOERR 6
FAULT_NOERR 7
FAULT_ERR   8
FAULT_NOERR 9
FAULT_ERR   10
FAULT_ERR   11
FAULT_ERR   12
FAULT_ERR   13
FAULT_ERR   14
FAULT_NOERR 15
FAULT_NOERR 16
FAULT_ERR   17
FAULT_NOERR 18
FAULT_NOERR 19
FAULT_NOERR 20
FAULT_ERR   21
FAULT_NOERR 22
FAULT_NOERR 23
FAULT_NOERR 24
FAULT_NOERR 25
FAULT_NOERR 26
FAULT_NOERR 27
FAULT_NOERR 28
FAULT_ERR   29
FAULT_ERR   30
FAULT_NOERR 31

rusnux_x86_trap_common:
    cld
    push rax
    push rdx
    test byte ptr [rsp + 40], 3
    jnz 3f
    // From ring 0: GS_BASE is already kernel per-CPU; do NOT swapgs.
    mov rax, rsp
    sub rsp, 704
    and rsp, -16
    mov [rsp + 0],   r15
    mov [rsp + 8],   r14
    mov [rsp + 16],  r13
    mov [rsp + 24],  r12
    mov [rsp + 32],  rbp
    mov [rsp + 40],  rbx
    mov [rsp + 48],  r11
    mov [rsp + 56],  r10
    mov [rsp + 64],  r9
    mov [rsp + 72],  r8
    mov rdx, [rax + 8]
    mov [rsp + 80],  rdx
    mov [rsp + 88],  rcx
    mov rdx, [rax + 0]
    mov [rsp + 96],  rdx
    mov [rsp + 104], rsi
    mov [rsp + 112], rdi
    mov qword ptr [rsp + 120], -1
    mov rdx, [rax + 32]
    mov [rsp + 128], rdx
    mov rdx, [rax + 40]
    mov [rsp + 136], rdx
    mov rdx, [rax + 48]
    mov [rsp + 144], rdx
    mov rdx, [rax + 56]
    mov [rsp + 152], rdx
    mov rdx, [rax + 64]
    mov [rsp + 160], rdx
    mov rsi, [rax + 16]   // trap_nr
    mov [rsp + 168], rsi
    mov rdx, [rax + 24]   // error_code
    mov [rsp + 176], rdx
    xor ecx, ecx
    cmp rsi, 14
    jne 1f
    mov rcx, cr2
1:
    mov [rsp + 184], rcx
    fxsave64 [rsp + 192]
    mov rdi, rsp
    call rusnux_x86_trap_dispatch
    test al, al
    jz 4f
    fxrstor64 [rsp + 192]
    mov r15, [rsp + 0]
    mov r14, [rsp + 8]
    mov r13, [rsp + 16]
    mov r12, [rsp + 24]
    mov rbp, [rsp + 32]
    mov rbx, [rsp + 40]
    mov r11, [rsp + 48]
    mov r10, [rsp + 56]
    mov r9,  [rsp + 64]
    mov r8,  [rsp + 72]
    mov rax, [rsp + 80]
    mov rcx, [rsp + 88]
    mov rdx, [rsp + 96]
    mov rsi, [rsp + 104]
    mov rdi, [rsp + 112]
    add rsp, 128
    iretq
3:
    // From ring 3: swapgs to restore kernel per-CPU GS_BASE, then save into CURRENT_FRAMES[cpu].
    swapgs
    mov rax, gs:[8]
    mov [rax + 0],   r15
    mov [rax + 8],   r14
    mov [rax + 16],  r13
    mov [rax + 24],  r12
    mov [rax + 32],  rbp
    mov [rax + 40],  rbx
    mov [rax + 48],  r11
    mov [rax + 56],  r10
    mov [rax + 64],  r9
    mov [rax + 72],  r8
    mov rdx, [rsp + 8]
    mov [rax + 80],  rdx
    mov [rax + 88],  rcx
    mov rdx, [rsp + 0]
    mov [rax + 96],  rdx
    mov [rax + 104], rsi
    mov [rax + 112], rdi
    mov qword ptr [rax + 120], -1
    mov rdx, [rsp + 32]
    mov [rax + 128], rdx
    mov rdx, [rsp + 40]
    mov [rax + 136], rdx
    mov rdx, [rsp + 48]
    mov [rax + 144], rdx
    mov rdx, [rsp + 56]
    mov [rax + 152], rdx
    mov rdx, [rsp + 64]
    mov [rax + 160], rdx
    mov rsi, [rsp + 16]   // trap_nr
    mov [rax + 168], rsi
    mov rdx, [rsp + 24]   // error_code
    mov [rax + 176], rdx
    xor ecx, ecx
    cmp rsi, 14
    jne 2f
    mov rcx, cr2
2:
    mov [rax + 184], rcx
    fxsave64 [rax + 192]
    add rsp, 72
    mov rdi, rax
    call rusnux_x86_trap_dispatch
    test al, al
    jnz rusnux_x86_return_to_user
    mov edi, -1
    call rusnux_x86_exit_user
4:
    cli
    hlt
    jmp 4b
"#
    );
}

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
pub use imp::{
    current_cpu_id, enter_user_frame, enter_user_mode_with_spsr, exit_user_mode, install_tables,
    install_tables_for_cpu,
};

/// Returns `0` on hosted builds.
#[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
#[inline]
pub fn current_cpu_id() -> usize {
    0
}

/// Host stub for installing GDT/TSS/IDT/`SYSCALL` MSRs on BSP.
///
/// # Safety
/// No-op on hosted builds.
#[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
pub unsafe fn install_tables() {}

/// Host stub for installing per-CPU GDT/TSS/GS/`SYSCALL` MSRs.
///
/// # Safety
/// No-op on hosted builds.
#[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
pub unsafe fn install_tables_for_cpu(_cpu: usize) {}

/// Host stub for entering user mode (always returns `-1`).
///
/// # Safety
/// No-op on hosted builds.
#[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
pub unsafe fn enter_user_mode_with_spsr(
    _entry: u64,
    _user_sp: u64,
    _arg0: u64,
    _spsr: u64,
) -> i32 {
    -1
}

/// Host stub for entering user mode from a saved [`TrapFrame`] (always returns `-1`).
///
/// # Safety
/// No-op on hosted builds.
#[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
pub unsafe fn enter_user_frame(_frame: &TrapFrame) -> i32 {
    -1
}

/// Host stub for unwinding from user mode (parks CPU).
///
/// # Safety
/// No-op unwind stub on hosted builds.
#[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
pub unsafe fn exit_user_mode(code: i32) -> ! {
    let cpu = current_cpu_id();
    LAST_EXIT_CODE[cpu].store(code, Ordering::Release);
    USER_ACTIVE[cpu].store(false, Ordering::Release);
    crate::power::park_cpu()
}

/// Transitions to Ring 3 with interrupts masked ([`SPSR_EL0T_MASKED`]).
///
/// # Safety
/// Same requirements as [`enter_user_mode_with_spsr`].
#[inline]
pub unsafe fn enter_user_mode(entry: u64, user_sp: u64, arg0: u64) -> i32 {
    // SAFETY: Forwarded caller contract.
    unsafe { enter_user_mode_with_spsr(entry, user_sp, arg0, SPSR_EL0T_MASKED) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_syscall(frame: &mut TrapFrame) {
        let nr = frame.syscall_number() as isize;
        frame.set_return_val(nr);
    }
    fn dummy_fault(_frame: &mut TrapFrame, _vec: usize, _err: u64, _cr2: u64) -> bool {
        false
    }

    #[test]
    fn host_stubs_and_handler_registration() {
        assert_eq!(current_cpu_id(), 0);
        assert!(!is_user_mode_active());
        assert_eq!(last_exit_code(), 0);
        register_syscall_handler(dummy_syscall);
        register_fault_handler(dummy_fault);
        // SAFETY: Hosted stubs are no-ops.
        unsafe {
            install_tables();
            install_tables_for_cpu(1);
            set_user_ttbr0(0, 0);
            assert_eq!(enter_user_mode(0, 0, 0), -1);
            assert_eq!(
                enter_user_mode_with_spsr(0, 0, 0, SPSR_EL0T_IRQ_UNMASKED),
                -1
            );
            assert_eq!(enter_user_frame(&TrapFrame::empty_user()), -1);
        }
        assert!(!is_user_mode_active());
    }
}
