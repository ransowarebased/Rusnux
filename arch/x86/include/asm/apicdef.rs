//! Local APIC registers and bits (Linux `arch/x86/include/asm/apicdef.h`).
//!
//! Registers are named by their offset in the xAPIC page. In x2APIC mode the
//! register at offset `reg` is the MSR `APIC_BASE_MSR + (reg >> 4)`.

/// First MSR of the x2APIC register block.
pub const APIC_BASE_MSR: u32 = 0x800;

/// End of interrupt.
pub const APIC_EOI: u32 = 0xb0;
/// Spurious interrupt vector and software enable.
pub const APIC_SPIV: u32 = 0xf0;
/// `APIC_SPIV`: software enable.
pub const APIC_SPIV_APIC_ENABLED: u32 = 1 << 8;
/// Timer entry of the local vector table.
pub const APIC_LVTT: u32 = 0x320;
/// `APIC_LVTT`: interrupt masked.
pub const APIC_LVT_MASKED: u32 = 1 << 16;
/// `APIC_LVTT`: the timer reloads its initial count.
pub const APIC_LVT_TIMER_PERIODIC: u32 = 1 << 17;
/// Timer initial count. Writing it starts the timer, and zero stops it.
pub const APIC_TMICT: u32 = 0x380;
/// Timer current count.
pub const APIC_TMCCT: u32 = 0x390;
/// Timer clock divider.
pub const APIC_TDCR: u32 = 0x3e0;
/// `APIC_TDCR`: divide by 16.
pub const APIC_TDR_DIV_16: u32 = 3;
