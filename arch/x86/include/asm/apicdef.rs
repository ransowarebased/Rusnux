//! Local APIC registers and bits (Linux `arch/x86/include/asm/apicdef.h`).
//!
//! Registers are named by their offset in the xAPIC page. In x2APIC mode the
//! register at offset `reg` is the MSR `APIC_BASE_MSR + (reg >> 4)`.

/// First MSR of the x2APIC register block.
pub const APIC_BASE_MSR: u32 = 0x800;

/// Local APIC ID register (xAPIC bits 31..24; x2APIC full 32-bit ID).
pub const APIC_ID: u32 = 0x20;
/// End of interrupt.
pub const APIC_EOI: u32 = 0xb0;
/// Spurious interrupt vector and software enable.
pub const APIC_SPIV: u32 = 0xf0;
/// `APIC_SPIV`: software enable.
pub const APIC_SPIV_APIC_ENABLED: u32 = 1 << 8;
/// Interrupt Command Register low 32 bits (and full 64-bit MSR `0x830` in x2APIC).
pub const APIC_ICR: u32 = 0x300;
/// Interrupt Command Register high 32 bits (xAPIC destination field in bits 31..24).
pub const APIC_ICR2: u32 = 0x310;
/// `APIC_ICR`: fixed delivery mode.
pub const APIC_DM_FIXED: u32 = 0x0000_0000;
/// `APIC_ICR`: INIT delivery mode.
pub const APIC_DM_INIT: u32 = 0x0000_0500;
/// `APIC_ICR`: Start-Up IPI (SIPI) delivery mode.
pub const APIC_DM_STARTUP: u32 = 0x0000_0600;
/// `APIC_ICR`: delivery status pending bit (xAPIC only).
pub const APIC_ICR_BUSY: u32 = 1 << 12;
/// `APIC_ICR`: level assert bit.
pub const APIC_INT_ASSERT: u32 = 1 << 14;
/// `APIC_ICR`: level trigger mode bit.
pub const APIC_INT_LEVELTRIG: u32 = 1 << 15;
/// `APIC_ICR`: destination shorthand "All Excluding Self".
pub const APIC_DEST_ALLBUT: u32 = 3 << 18;
/// Timer entry of the local vector table.
pub const APIC_LVTT: u32 = 0x320;
/// `APIC_LVTT`: interrupt masked.
pub const APIC_LVT_MASKED: u32 = 1 << 16;
/// Timer initial count. Writing it starts the timer, and zero stops it.
pub const APIC_TMICT: u32 = 0x380;
/// Timer current count.
pub const APIC_TMCCT: u32 = 0x390;
/// Timer clock divider.
pub const APIC_TDCR: u32 = 0x3e0;
/// `APIC_TDCR`: divide by 16.
pub const APIC_TDR_DIV_16: u32 = 3;
