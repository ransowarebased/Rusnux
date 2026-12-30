//! Single-CPU ring transition. The local APIC preempts ring 3. Kernel entry masks interrupts.
use super::{halt, hex, serial};
use core::{
    arch::{asm, global_asm},
    cell::UnsafeCell,
    sync::atomic::{AtomicUsize, Ordering},
};
use rusnux_arch_x86::exceptions::{FxState, TrapFrame};
use rusnux_arch_x86::io::outb;
use rusnux_arch_x86::msr::{rdmsr, wrmsr};
use rusnux_arch_x86::msr_index::{
    EFER_NXE, EFER_SCE, MSR_EFER, MSR_IA32_APICBASE, MSR_LSTAR, MSR_STAR, MSR_SYSCALL_MASK,
};

#[repr(C, packed)]
struct Descriptor {
    limit: u16,
    base: usize,
}
#[repr(align(16))]
struct FaultStack(UnsafeCell<[u8; 65536]>);

// SAFETY: Single-CPU ring-0 fault stack referenced by TSS RSP0/IST1 after `install()`.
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

// SAFETY: Single-CPU ring-0 tables initialized once in `install()` with interrupts
// disabled before any user entry or timer interrupt runs.
unsafe impl<T> Sync for BootTable<T> {}

static FAULT_STACK: FaultStack = FaultStack(UnsafeCell::new([0; 65536]));
static GDT: BootTable<[u64; 7]> = BootTable::new([
    0,
    0x00af9a000000ffff,
    0x00cf92000000ffff,
    0x00cff2000000ffff,
    0x00affa000000ffff,
    0,
    0,
]);
static TSS: BootTable<[u8; 104]> = BootTable::new([0; 104]);
static IDT: BootTable<[u128; 256]> = BootTable::new([0; 256]);

unsafe extern "sysv64" {
    pub(crate) fn enter(ctx: *mut Context) -> usize;
    fn timer_entry();
    fn spurious();
    fn syscall_entry();
    fn fault_error();
    fn fault_plain();
}

/// Installs the single-CPU GDT, TSS, IDT, and `SYSCALL` MSRs.
///
/// # Safety
/// Must be called once on the sole CPU with interrupts disabled.
pub(crate) unsafe fn install() {
    // SAFETY: interrupts are disabled on the only CPU and these tables are static.
    unsafe {
        let tss_ptr = TSS.as_ptr();
        let tss = tss_ptr as u64;
        let tss_bytes = &mut *tss_ptr;
        let gdt_table = &mut *GDT.as_ptr();
        let idt_table = &mut *IDT.as_ptr();
        let stack = FAULT_STACK.0.get().cast::<u8>() as usize + 65536;
        tss_bytes[4..12].copy_from_slice(&stack.to_le_bytes());
        tss_bytes[36..44].copy_from_slice(&stack.to_le_bytes());
        tss_bytes[102..104].copy_from_slice(&104u16.to_le_bytes());
        gdt_table[5] = 103 | ((tss & 0xffffff) << 16) | (0x89 << 40) | ((tss & 0xff000000) << 32);
        gdt_table[6] = tss >> 32;
        for (n, slot) in idt_table.iter_mut().enumerate().take(32) {
            let f = match n {
                8 | 10..=14 | 17 | 21 | 29 | 30 => fault_error,
                _ => fault_plain,
            } as *const () as u128;
            *slot = (f & 0xffff) | (8 << 16) | (0x8e01 << 32) | ((f >> 16) << 48);
        }
        for (n, f) in [
            (48, timer_entry as *const () as u128),
            (255, spurious as *const () as u128),
        ] {
            idt_table[n] = (f & 0xffff) | (8 << 16) | (0x8e00 << 32) | ((f >> 16) << 48);
        }
        let gdt = Descriptor {
            limit: 55,
            base: gdt_table.as_ptr() as usize,
        };
        let idt = Descriptor {
            limit: 4095,
            base: idt_table.as_ptr() as usize,
        };
        asm!("lgdt [{}]","lidt [{}]","push 8","lea rax, [rip + 2f]","push rax","retfq",
             "2:","mov ax,16","mov ss,ax","mov ds,ax","mov es,ax","mov ax,40","ltr ax",
             in(reg)&gdt,in(reg)&idt,out("rax") _);
        wrmsr(MSR_EFER, rdmsr(MSR_EFER) | EFER_SCE | EFER_NXE);
        wrmsr(MSR_STAR, (16 << 48) | (8 << 32));
        wrmsr(MSR_LSTAR, syscall_entry as *const () as u64);
        wrmsr(MSR_SYSCALL_MASK, 0x47700);
    }
}

#[unsafe(no_mangle)]
extern "sysv64" fn exception(code: usize, ip: usize, cr2: usize) -> ! {
    serial(b"FAULT code/ip/cr2 ");
    for v in [code, ip, cr2] {
        hex(v)
    }
    halt()
}

// SYSCALL and IRET use a private register frame per task. No user stack is
// dereferenced in supervisor mode. Save SSE/x87 state across process switches.
#[derive(Clone, Copy)]
#[repr(C, align(16))]
pub(crate) struct Context {
    pub regs: [usize; 20],
    pub fp: [u8; 512],
}
impl Context {
    pub(crate) fn new(ip: usize, sp: usize) -> Self {
        let mut c = Self {
            regs: [0; 20],
            fp: [0; 512],
        };
        c.regs[13..18].copy_from_slice(&[ip, 35, 0x202, sp, 27]);
        c.fp[..2].copy_from_slice(&0x37fu16.to_le_bytes());
        c.fp[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
        c
    }

    /// The registers as a `TrapFrame`, for the shared signal frame code.
    /// `regs` holds what `enter` pops, the `iretq` frame, `rcx` and `r11`.
    pub(crate) fn trap_frame(&self) -> TrapFrame {
        let r = self.regs.map(|v| v as u64);
        let mut f = TrapFrame::empty_user();
        [f.rax, f.rdi, f.rsi, f.rdx, f.r10, f.r8, f.r9] =
            [r[0], r[1], r[2], r[3], r[4], r[5], r[6]];
        [f.rbp, f.rbx, f.r12, f.r13, f.r14, f.r15] = [r[7], r[8], r[9], r[10], r[11], r[12]];
        [f.rip, f.cs, f.eflags, f.rsp, f.ss] = [r[13], r[14], r[15], r[16], r[17]];
        [f.rcx, f.r11] = [r[18], r[19]];
        f.fx = FxState(self.fp);
        f
    }

    pub(crate) fn set_trap_frame(&mut self, f: &TrapFrame) {
        self.regs = [
            f.rax, f.rdi, f.rsi, f.rdx, f.r10, f.r8, f.r9, f.rbp, f.rbx, f.r12, f.r13, f.r14,
            f.r15, f.rip, f.cs, f.eflags, f.rsp, f.ss, f.rcx, f.r11,
        ]
        .map(|v| v as usize);
        self.fp = f.fx.0;
    }
}
global_asm!(
    r#"
.data
.balign 16
kernel_fp: .zero 512
kernel_sp: .quad 0
frame: .quad 0
user_sp: .quad 0
tick: .byte 0
.text
.globl enter
enter:
 push rbp
 push rbx
 push r12
 push r13
 push r14
 push r15
 fxsave64 [rip+kernel_fp]
 mov [rip+kernel_sp],rsp
 mov [rip+frame],rdi
 mov rsp,rdi
 fxrstor64 [rsp+160]
 pop rax
 pop rdi
 pop rsi
 pop rdx
 pop r10
 pop r8
 pop r9
 pop rbp
 pop rbx
 pop r12
 pop r13
 pop r14
 pop r15
 mov rcx,[rsp+40]
 mov r11,[rsp+48]
 iretq
.globl syscall_entry
syscall_entry:
 mov [rip+user_sp],rsp
 mov rsp,[rip+frame]
 add rsp,144
 fxsave64 [rsp+16]
 mov [rsp],rcx
 mov [rsp+8],r11
 push 27
 push qword ptr [rip+user_sp]
 push r11
 push 35
 push rcx
 mov byte ptr [rip+tick],0
save_regs:
 push r15
 push r14
 push r13
 push r12
 push rbx
 push rbp
 push r9
 push r8
 push r10
 push rdx
 push rsi
 push rdi
 push rax
 mov rsp,[rip+kernel_sp]
 fxrstor64 [rip+kernel_fp]
 pop r15
 pop r14
 pop r13
 pop r12
 pop rbx
 pop rbp
 movzx eax,byte ptr [rip+tick]
 ret
.globl spurious
spurious:
 iretq
.globl timer_entry
timer_entry:
 push rax
 push rcx
 mov rax,[rip+APIC_EOI]
 mov dword ptr [rax],0
 test byte ptr [rsp+24],3
 jnz user_tick
 pop rcx
 pop rax
 iretq
user_tick:
 mov rax,[rip+frame]
 mov rcx,[rsp]
 mov [rax+144],rcx
 mov [rax+152],r11
 fxsave64 [rax+160]
 mov rcx,rsp
 lea rsp,[rax+144]
 push qword ptr [rcx+48]
 push qword ptr [rcx+40]
 push qword ptr [rcx+32]
 push qword ptr [rcx+24]
 push qword ptr [rcx+16]
 mov rax,[rcx+8]
 mov byte ptr [rip+tick],1
 jmp save_regs
.globl fault_plain
fault_plain:
 push 0
.globl fault_error
fault_error:
 cld
 mov rdi,[rsp]
 mov rsi,[rsp+8]
 mov rdx,cr2
 and rsp,-16
 call exception
 ud2
"#
);

#[unsafe(no_mangle)]
static APIC_EOI: AtomicUsize = AtomicUsize::new(0);
/// Calibrates the legacy xAPIC countdown against the EFI-calibrated TSC.
/// Returns `false` if the required timer is unavailable.
///
/// # Safety
/// The IDT must already be installed and interrupts masked on the sole CPU.
pub(crate) unsafe fn timer(clock: &crate::kernel::Clock) -> bool {
    // SAFETY: the IDT is live. Verify xAPIC mode and a low MMIO base before access.
    unsafe {
        let apic = rdmsr(MSR_IA32_APICBASE);
        let (low, high) = (apic as u32, (apic >> 32) as u32);
        if high != 0 || low & 0xc00 != 0x800 {
            return false;
        }
        let base = (low as usize) & !4095;
        let write =
            |offset: usize, v: u32| core::ptr::write_volatile((base + offset) as *mut u32, v);
        outb(0x21, 255);
        outb(0xa1, 255);
        APIC_EOI.store(base + 0xb0, Ordering::Release);
        write(0xf0, 0x1ff);
        write(0x320, 0x10030);
        write(0x3e0, 3);
        write(0x380, u32::MAX);
        let start = clock.ns();
        while clock.ns() - start < 5_000_000 {
            core::hint::spin_loop()
        }
        let count = u32::MAX - core::ptr::read_volatile((base + 0x390) as *const u32);
        if count < 100 || count == u32::MAX {
            return false;
        }
        write(0x320, 0x20030);
        write(0x380, count);
        true
    }
}
