//! x86-64 Ring-3 transition, `SYSCALL`/IDT tables, and APIC preemption timer
//! (Linux `arch/x86/entry/entry_64.S` + `arch/x86/kernel/idt.c`).
//!
//! Operates directly on [`TrapFrame`] with no intermediate context struct.
//! All exported symbols use the `rusnux_x86_*` / `RUSNUX_X86_*` prefix so they
//! never collide with the legacy standalone `arch/x86/entry/mod.rs` used by
//! `BOOTX64` until cutover.
//!
//! Public entry signatures match `rusnux_asm_generic::usermode` so the generic
//! `rusnux-arch` facade and `rusnux-kernel-core` compile unchanged across
//! architectures.

use core::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};

use crate::exceptions::TrapFrame;

/// Masked user-mode status constant (ARM64 `SPSR_EL0T_MASKED` parity: bit 7 = IRQ masked).
pub const SPSR_EL0T_MASKED: u64 = 0x3c0;
/// IRQ-unmasked user-mode status constant (bit 7 clear -> enables `RFLAGS.IF`).
pub const SPSR_EL0T_IRQ_UNMASKED: u64 = 0x340;
/// Fully unmasked user-mode status constant (bit 7 clear -> enables `RFLAGS.IF`).
pub const SPSR_EL0T_UNMASKED: u64 = 0x0;

static USER_ACTIVE: AtomicBool = AtomicBool::new(false);
static LAST_EXIT_CODE: AtomicI32 = AtomicI32::new(0);
static SYSCALL_HANDLER: AtomicUsize = AtomicUsize::new(0);
static TIMER_HANDLER: AtomicUsize = AtomicUsize::new(0);
static FAULT_HANDLER: AtomicUsize = AtomicUsize::new(0);

/// Returns `true` if a process entered via [`enter_user_mode`] is currently active.
#[inline]
pub fn is_user_mode_active() -> bool {
    USER_ACTIVE.load(Ordering::Acquire)
}

/// Returns the exit code recorded by the most recent [`exit_user_mode`] call.
#[inline]
pub fn last_exit_code() -> i32 {
    LAST_EXIT_CODE.load(Ordering::Acquire)
}

/// Registers the `SYSCALL` handler invoked with the live Ring-3 [`TrapFrame`].
///
/// The handler updates `frame` directly (including `rax`, `rip`, `rsp`, and
/// `fx` for `execve`, `rt_sigreturn`, context switches, or signal delivery).
pub fn register_syscall_handler(f: fn(&mut TrapFrame)) {
    SYSCALL_HANDLER.store(f as *const () as usize, Ordering::Release);
}

/// Registers the APIC timer preemption handler invoked for Ring-3 ticks.
pub fn register_timer_handler(f: fn(&mut TrapFrame)) {
    TIMER_HANDLER.store(f as *const () as usize, Ordering::Release);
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

    use crate::exceptions::{FxState, TrapFrame, USER_CS, USER_SS};
    use crate::io::outb;
    use crate::msr::{rdmsr, wrmsr};
    use crate::msr_index::{
        EFER_NXE, EFER_SCE, MSR_EFER, MSR_IA32_APICBASE, MSR_LSTAR, MSR_STAR, MSR_SYSCALL_MASK,
    };
    use crate::{irqflags, processor, timer};

    const EFLAGS_FIXED: u64 = 1 << 1;
    const EFLAGS_IF: u64 = 1 << 9;
    /// ARM64 `SPSR.I` mask bit, reused in the facade signature to control `RFLAGS.IF`.
    const SPSR_I_MASK: u64 = 1 << 7;
    /// `RFLAGS` bits cleared on `SYSCALL`: TF, IF, DF, IOPL, NT, RF, AC.
    const SYSCALL_RFLAGS_MASK: u64 = 0x4_7700;
    const APIC_TIMER_VECTOR: u32 = 48;
    const APIC_SPURIOUS_VECTOR: u32 = 255;
    const FAULT_STACK_SIZE: usize = 65536;
    const ENOSYS: isize = -38;

    #[repr(C, packed)]
    struct Descriptor {
        limit: u16,
        base: usize,
    }

    #[repr(align(16))]
    struct FaultStack(UnsafeCell<[u8; FAULT_STACK_SIZE]>);

    // SAFETY: Single-CPU ring-0 stack referenced by TSS RSP0/IST1 after `install_tables()`.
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

    // SAFETY: Single-CPU ring-0 tables initialized once in `install_tables()` with
    // interrupts disabled before any user entry or timer interrupt runs.
    unsafe impl<T> Sync for BootTable<T> {}

    #[repr(C, align(16))]
    struct FrameSlot(UnsafeCell<TrapFrame>);

    // SAFETY: Single active Ring-3 transition guarded by `USER_ACTIVE`.
    unsafe impl Sync for FrameSlot {}

    static FAULT_STACK: FaultStack = FaultStack(UnsafeCell::new([0; FAULT_STACK_SIZE]));
    static CURRENT_FRAME: FrameSlot = FrameSlot(UnsafeCell::new(TrapFrame::empty_user()));
    static GDT: BootTable<[u64; 7]> = BootTable::new([
        0,
        0x00af_9a00_0000_ffff, // 0x08: kernel CS (64-bit, DPL0)
        0x00cf_9200_0000_ffff, // 0x10: kernel DS (DPL0)
        0x00cf_f200_0000_ffff, // 0x18 / 0x1b: user DS (DPL3)
        0x00af_fa00_0000_ffff, // 0x20 / 0x23: user CS (64-bit, DPL3)
        0,                     // 0x28: TSS low
        0,                     // 0x30: TSS high
    ]);
    static TSS: BootTable<[u8; 104]> = BootTable::new([0; 104]);
    static IDT: BootTable<[u128; 256]> = BootTable::new([0; 256]);

    #[no_mangle]
    static RUSNUX_X86_APIC_EOI: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "sysv64" {
        fn rusnux_x86_enter_user(frame: *mut TrapFrame) -> i32;
        fn rusnux_x86_exit_user(code: i32) -> !;
        fn rusnux_x86_syscall_entry();
        fn rusnux_x86_timer_entry();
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

    /// Installs the single-CPU GDT, TSS (64 KiB RSP0/IST1), IDT (vectors 0..32 with
    /// `#BP`/`#OF` DPL3 `0xee01`, vector 48 APIC timer, vector 255 spurious), and
    /// `SYSCALL` MSRs (`EFER.SCE | EFER.NXE`, `STAR`, `LSTAR`, `SYSCALL_MASK`).
    ///
    /// # Safety
    /// Must be called once on the sole CPU with interrupts disabled.
    pub unsafe fn install_tables() {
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

        // SAFETY: Interrupts are disabled on the sole CPU and these tables are static.
        unsafe {
            let tss_ptr = TSS.as_ptr();
            let tss = tss_ptr as u64;
            let tss_bytes = &mut *tss_ptr;
            let gdt_table = &mut *GDT.as_ptr();
            let idt_table = &mut *IDT.as_ptr();
            let stack_top = FAULT_STACK.0.get().cast::<u8>() as usize + FAULT_STACK_SIZE;
            tss_bytes[4..12].copy_from_slice(&stack_top.to_le_bytes()); // RSP0
            tss_bytes[36..44].copy_from_slice(&stack_top.to_le_bytes()); // IST1
            tss_bytes[102..104].copy_from_slice(&104u16.to_le_bytes()); // IOPB offset

            gdt_table[5] =
                103 | ((tss & 0xff_ffff) << 16) | (0x89 << 40) | ((tss & 0xff00_0000) << 32);
            gdt_table[6] = tss >> 32;

            for (vec, &stub) in fault_stubs.iter().enumerate() {
                // Linux `idt.c`: `#BP` (3) and `#OF` (4) are DPL3 so Ring 3 can trap.
                let attr = match vec {
                    3 | 4 => 0xee01,
                    _ => 0x8e01,
                };
                idt_table[vec] = idt_gate(stub as *const () as u128, attr);
            }
            idt_table[APIC_TIMER_VECTOR as usize] =
                idt_gate(rusnux_x86_timer_entry as *const () as u128, 0x8e00);
            idt_table[APIC_SPURIOUS_VECTOR as usize] =
                idt_gate(rusnux_x86_spurious as *const () as u128, 0x8e00);

            let gdt = Descriptor {
                limit: 55,
                base: gdt_table.as_ptr() as usize,
            };
            let idt = Descriptor {
                limit: 4095,
                base: idt_table.as_ptr() as usize,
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
                "mov ax, 40",
                "ltr ax",
                in(reg) &gdt,
                in(reg) &idt,
                out("rax") _,
            );
            wrmsr(MSR_EFER, rdmsr(MSR_EFER) | EFER_SCE | EFER_NXE);
            wrmsr(MSR_STAR, (16 << 48) | (8 << 32));
            wrmsr(MSR_LSTAR, rusnux_x86_syscall_entry as *const () as u64);
            wrmsr(MSR_SYSCALL_MASK, SYSCALL_RFLAGS_MASK);
        }
    }

    /// Calibrates and starts the periodic legacy xAPIC timer on vector 48 (5 ms tick).
    ///
    /// Returns `false` if `tsc_hz == 0`, xAPIC mode is inactive, or calibration fails.
    ///
    /// # Safety
    /// [`install_tables`] must have run first and interrupts must be masked on the sole CPU.
    pub unsafe fn start_apic_timer(tsc_hz: u64) -> bool {
        let wait_ticks = tsc_hz / 200;
        if wait_ticks == 0 {
            return false;
        }
        // SAFETY: Tables are installed and xAPIC MMIO base is checked before access.
        unsafe {
            let apic = rdmsr(MSR_IA32_APICBASE);
            let (low, high) = (apic as u32, (apic >> 32) as u32);
            if high != 0 || low & 0xc00 != 0x800 {
                return false;
            }
            let base = (low as usize) & !4095;
            let write =
                |offset: usize, v: u32| core::ptr::write_volatile((base + offset) as *mut u32, v);
            // Mask legacy 8259 PICs.
            outb(0x21, 0xff);
            outb(0xa1, 0xff);
            RUSNUX_X86_APIC_EOI.store(base + 0xb0, Ordering::Release);
            write(0xf0, 0x100 | APIC_SPURIOUS_VECTOR);
            write(0x320, 0x1_0000 | APIC_TIMER_VECTOR);
            write(0x3e0, 3); // divide by 16
            write(0x380, u32::MAX);
            let start = timer::rdtsc();
            while timer::rdtsc().wrapping_sub(start) < wait_ticks {
                crate::barrier::cpu_relax();
            }
            let count = u32::MAX - core::ptr::read_volatile((base + 0x390) as *const u32);
            if count < 100 || count == u32::MAX {
                return false;
            }
            write(0x320, 0x2_0000 | APIC_TIMER_VECTOR); // periodic, unmasked
            write(0x380, count);
            true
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
        handler(frame);
    }

    #[no_mangle]
    extern "sysv64" fn rusnux_x86_timer_dispatch(frame: &mut TrapFrame) {
        let p = TIMER_HANDLER.load(Ordering::Acquire);
        if p == 0 {
            return;
        }
        // SAFETY: `register_timer_handler` only stores valid `fn(&mut TrapFrame)`.
        let handler: fn(&mut TrapFrame) = unsafe { core::mem::transmute(p) };
        handler(frame);
    }

    #[no_mangle]
    extern "sysv64" fn rusnux_x86_fault_dispatch(
        frame: &mut TrapFrame,
        trap_nr: usize,
        error_code: u64,
        cr2: u64,
    ) -> bool {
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
    /// [`install_tables`] must have run first, and the active `CR3` must map `entry`
    /// (user RX) and the stack below `user_sp` (user RW, 16-byte aligned).
    pub unsafe fn enter_user_mode_with_spsr(
        entry: u64,
        user_sp: u64,
        arg0: u64,
        spsr: u64,
    ) -> i32 {
        let prev_if = irqflags::disable_irq();
        let frame_ptr = CURRENT_FRAME.0.get();
        let mut frame = TrapFrame::empty_user();
        frame.rdi = arg0;
        frame.rip = entry;
        frame.cs = USER_CS;
        frame.eflags = EFLAGS_FIXED | if spsr & SPSR_I_MASK == 0 { EFLAGS_IF } else { 0 };
        frame.rsp = user_sp & !0xf;
        frame.ss = USER_SS;
        frame.fx = FxState::new();
        // SAFETY: Single active Ring-3 transition owns `CURRENT_FRAME`.
        unsafe {
            frame_ptr.write(frame);
            processor::set_user_tls(0);
        }
        USER_ACTIVE.store(true, Ordering::Release);

        // SAFETY: Tables installed and caller established valid Ring-3 mappings.
        let code = unsafe { rusnux_x86_enter_user(frame_ptr) };

        USER_ACTIVE.store(false, Ordering::Release);
        LAST_EXIT_CODE.store(code, Ordering::Release);
        irqflags::restore_daif(prev_if);
        code
    }

    /// Unwinds immediately back to [`enter_user_mode_with_spsr`], returning `code`.
    ///
    /// # Safety
    /// Must only be called while an [`enter_user_mode_with_spsr`] invocation is active.
    pub unsafe fn exit_user_mode(code: i32) -> ! {
        LAST_EXIT_CODE.store(code, Ordering::Release);
        if !USER_ACTIVE.swap(false, Ordering::AcqRel) {
            crate::power::park_cpu();
        }
        // SAFETY: Active transition saved kernel RSP/regs/FX state.
        unsafe { rusnux_x86_exit_user(code) }
    }

    global_asm!(
        r#"
.data
.balign 16
RUSNUX_X86_KERNEL_FP: .zero 512
RUSNUX_X86_KERNEL_SP: .quad 0
RUSNUX_X86_USER_FRAME: .quad 0
RUSNUX_X86_USER_SP_SCRATCH: .quad 0

.text
.globl rusnux_x86_enter_user
rusnux_x86_enter_user:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    fxsave64 [rip + RUSNUX_X86_KERNEL_FP]
    mov [rip + RUSNUX_X86_KERNEL_SP], rsp
    mov [rip + RUSNUX_X86_USER_FRAME], rdi
    jmp rusnux_x86_return_to_user

.globl rusnux_x86_exit_user
rusnux_x86_exit_user:
    cli
    mov eax, edi
    mov rsp, [rip + RUSNUX_X86_KERNEL_SP]
    fxrstor64 [rip + RUSNUX_X86_KERNEL_FP]
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

rusnux_x86_return_to_user:
    mov rsp, [rip + RUSNUX_X86_USER_FRAME]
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

.globl rusnux_x86_syscall_entry
rusnux_x86_syscall_entry:
    cld
    mov [rip + RUSNUX_X86_USER_SP_SCRATCH], rsp
    mov rsp, [rip + RUSNUX_X86_USER_FRAME]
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
    mov rax, [rip + RUSNUX_X86_USER_SP_SCRATCH]
    mov [rsp + 152], rax
    mov qword ptr [rsp + 160], 0x1b
    mov qword ptr [rsp + 168], -1
    mov qword ptr [rsp + 176], 0
    mov qword ptr [rsp + 184], 0
    fxsave64 [rsp + 192]
    mov rdi, rsp
    mov rsp, [rip + RUSNUX_X86_KERNEL_SP]
    and rsp, -16
    call rusnux_x86_syscall_dispatch
    jmp rusnux_x86_return_to_user

.globl rusnux_x86_spurious
rusnux_x86_spurious:
    iretq

.globl rusnux_x86_timer_entry
rusnux_x86_timer_entry:
    push rax
    push rdx
    mov rax, [rip + RUSNUX_X86_APIC_EOI]
    test rax, rax
    jz 1f
    mov dword ptr [rax], 0
1:
    test byte ptr [rsp + 24], 3
    jnz 2f
    pop rdx
    pop rax
    iretq
2:
    cld
    mov rax, [rip + RUSNUX_X86_USER_FRAME]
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
    mov rdx, [rsp + 16]
    mov [rax + 128], rdx
    mov rdx, [rsp + 24]
    mov [rax + 136], rdx
    mov rdx, [rsp + 32]
    mov [rax + 144], rdx
    mov rdx, [rsp + 40]
    mov [rax + 152], rdx
    mov rdx, [rsp + 48]
    mov [rax + 160], rdx
    mov qword ptr [rax + 168], 48
    mov qword ptr [rax + 176], 0
    mov qword ptr [rax + 184], 0
    fxsave64 [rax + 192]
    add rsp, 56
    mov rdi, rax
    call rusnux_x86_timer_dispatch
    jmp rusnux_x86_return_to_user

.macro FAULT_NOERR vec
.globl rusnux_x86_fault_stub_\vec
rusnux_x86_fault_stub_\vec:
    push 0
    push \vec
    jmp rusnux_x86_fault_common
.endm

.macro FAULT_ERR vec
.globl rusnux_x86_fault_stub_\vec
rusnux_x86_fault_stub_\vec:
    push \vec
    jmp rusnux_x86_fault_common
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

rusnux_x86_fault_common:
    cld
    push rax
    push rdx
    test byte ptr [rsp + 40], 3
    jnz 3f
    // Ring-0 fault: materialize a temporary TrapFrame on IST1 stack.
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
    call rusnux_x86_fault_dispatch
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
    // Ring-3 fault: save directly into CURRENT_FRAME.
    mov rax, [rip + RUSNUX_X86_USER_FRAME]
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
    call rusnux_x86_fault_dispatch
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
pub use imp::{enter_user_mode_with_spsr, exit_user_mode, install_tables, start_apic_timer};

/// Host stub for installing GDT/TSS/IDT/`SYSCALL` MSRs.
///
/// # Safety
/// No-op on hosted builds.
#[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
pub unsafe fn install_tables() {}

/// Host stub for calibrating and starting the APIC timer (always returns `false`).
///
/// # Safety
/// No-op on hosted builds.
#[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
pub unsafe fn start_apic_timer(_tsc_hz: u64) -> bool {
    false
}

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

/// Host stub for unwinding from user mode (parks CPU).
///
/// # Safety
/// No-op unwind stub on hosted builds.
#[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
pub unsafe fn exit_user_mode(code: i32) -> ! {
    LAST_EXIT_CODE.store(code, Ordering::Release);
    USER_ACTIVE.store(false, Ordering::Release);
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
    fn dummy_timer(_frame: &mut TrapFrame) {}
    fn dummy_fault(_frame: &mut TrapFrame, _vec: usize, _err: u64, _cr2: u64) -> bool {
        false
    }

    #[test]
    fn host_stubs_and_handler_registration() {
        assert!(!is_user_mode_active());
        assert_eq!(last_exit_code(), 0);
        register_syscall_handler(dummy_syscall);
        register_timer_handler(dummy_timer);
        register_fault_handler(dummy_fault);
        // SAFETY: Hosted stubs are no-ops.
        unsafe {
            install_tables();
            assert!(!start_apic_timer(2_000_000_000));
            set_user_ttbr0(0, 0);
            assert_eq!(enter_user_mode(0, 0, 0), -1);
            assert_eq!(
                enter_user_mode_with_spsr(0, 0, 0, SPSR_EL0T_IRQ_UNMASKED),
                -1
            );
        }
        assert!(!is_user_mode_active());
    }
}
