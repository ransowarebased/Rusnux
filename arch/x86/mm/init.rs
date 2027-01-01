//! Early x86-64 memory setup: heap, PMM, `UserLayout`, and boot W^X `CR3`.
//!
//! Replaces the legacy `linked_list_allocator` wrapper with `rusnux-mm`'s
//! `GLOBAL_HEAP` and `PMM`, mapping the PE32+ `.text` section read-only and
//! executable (`RO+X`), `.data`, stack, heap, and RAM `RW+NX`, and the rest of the
//! image (headers, `.rdata`, `.eh_frame`, `.reloc`) read-only (`RO+NX`).

use crate::kernel::{self, console::Screen, Clock};
use crate::{halt, hex, serial};
use alloc::vec::Vec;
use core::{arch::asm, cell::UnsafeCell};
use rusnux_arch_x86::acpi::AcpiCpuTable;
use rusnux_arch_x86::apic;
use rusnux_arch_x86::boot::pe::LoadedImageInfo;
use rusnux_arch_x86::mmu::{
    self, PageFlags, PageTableAllocator, PageTableBuilder, TranslationTable, VaBits, PAGE_SIZE,
    USER_WINDOW_BASE,
};
use rusnux_arch_x86::{mmu_context, smp};
use rusnux_kernel_core::mm::heap::GLOBAL_HEAP;
use rusnux_kernel_core::mm::pmm::{MAX_RAM_REGIONS, PMM};
use rusnux_kernel_core::{set_current_root_pt, set_kernel_root_pt, UserLayout};

const STACK_SIZE: usize = 2 << 20;
const MIN_RAM_ADDR: usize = 0x10_0000; // 1 MiB
const PREFERRED_TRAMPOLINE_PA: usize = 0x8000;
const LOW_TRAMPOLINE_MIN: usize = 0x2000;
const LOW_TRAMPOLINE_MAX: usize = 0x9_e000;
#[cfg(feature = "disk-root")]
const HEAP_SIZE: usize = 64 << 20;
#[cfg(not(feature = "disk-root"))]
const HEAP_SIZE: usize = 48 << 20;
const MAX_MAP_RANGES: usize = 64;
const BOOT_PT_FRAMES: usize = 256;

#[repr(align(16))]
struct StackBuf(UnsafeCell<[u8; STACK_SIZE]>);
// SAFETY: Owned exclusively by the single boot CPU after `ExitBootServices`.
unsafe impl Sync for StackBuf {}
static STACK: StackBuf = StackBuf(UnsafeCell::new([0; STACK_SIZE]));

#[derive(Clone, Copy, Default)]
struct Range {
    start: usize,
    end: usize,
}

impl Range {
    const fn len(self) -> usize {
        self.end.saturating_sub(self.start)
    }

    const fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }
}

struct EnterArgs {
    screen: Screen,
    clock: Clock,
    loaded: LoadedImageInfo,
    acpi_cpus: AcpiCpuTable,
    trampoline: Option<(usize, usize)>,
    heap_base: usize,
    mapped: [Range; MAX_MAP_RANGES],
    mapped_count: usize,
}

fn align_down(addr: usize) -> usize {
    addr & !(PAGE_SIZE - 1)
}

fn align_up(addr: usize) -> usize {
    addr.saturating_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}

fn sort_and_merge(list: &mut [Range], mut count: usize) -> usize {
    // Insertion sort (small fixed-size UEFI table).
    for i in 1..count {
        let cur = list[i];
        let mut j = i;
        while j > 0 && list[j - 1].start > cur.start {
            list[j] = list[j - 1];
            j -= 1;
        }
        list[j] = cur;
    }
    if count == 0 {
        return 0;
    }
    let mut out = 0;
    for i in 1..count {
        if list[i].start <= list[out].end {
            list[out].end = list[out].end.max(list[i].end);
        } else {
            out += 1;
            list[out] = list[i];
        }
    }
    count = out + 1;
    count
}

fn push_range(list: &mut [Range; MAX_MAP_RANGES], count: &mut usize, start: usize, end: usize) {
    let s = align_down(start).max(MIN_RAM_ADDR);
    let e = align_up(end).min(USER_WINDOW_BASE);
    if e <= s {
        return;
    }
    if *count < MAX_MAP_RANGES {
        list[*count] = Range { start: s, end: e };
        *count += 1;
    }
}

fn is_mapped_ram_type(ty: u32) -> bool {
    matches!(ty, 1..=7 | 9 | 10)
}

struct BootPtAlloc {
    base: usize,
    used: usize,
}

impl PageTableAllocator for BootPtAlloc {
    fn alloc_table(&mut self) -> Option<*mut TranslationTable> {
        if self.used >= BOOT_PT_FRAMES {
            return None;
        }
        let ptr = (self.base + self.used * PAGE_SIZE) as *mut TranslationTable;
        self.used += 1;
        // SAFETY: `base` heads a freshly allocated contiguous PMM arena.
        unsafe { ptr.write(TranslationTable::empty()) };
        Some(ptr)
    }
}

fn trace_val(label: &[u8], v: usize) {
    serial(label);
    serial(b" ");
    hex(v);
    serial(b"\r\n");
}

fn overlaps_any(r: Range, ranges: &[(usize, usize)]) -> bool {
    ranges.iter().any(|&(b, l)| {
        r.overlaps(Range {
            start: b,
            end: b.saturating_add(l),
        })
    })
}

fn build_boot_cr3(layout: &UserLayout, trampoline: Option<(usize, usize)>) -> usize {
    let base = PMM
        .lock()
        .alloc_contiguous(BOOT_PT_FRAMES)
        .expect("boot page-table allocation") as usize;
    let mut alloc = BootPtAlloc { base, used: 0 };
    let root = alloc.alloc_table().expect("boot PML4");
    // SAFETY: Fresh inactive table arena.
    let mut pt = unsafe { PageTableBuilder::new(root, VaBits::Bits48, &mut alloc) };
    if let Some((code_pa, data_pa)) = trampoline {
        // W^X pure AP trampoline: code page RO+X, mailbox data page RW+NX.
        pt.map_page(code_pa, code_pa, PageFlags::kernel_rx())
            .expect("boot trampoline code map");
        pt.map_page(data_pa, data_pa, PageFlags::kernel_rw())
            .expect("boot trampoline data map");
    }
    for &(b, l) in &layout.mmio {
        pt.identity_map_mmio(b, l).expect("boot mmio map");
    }
    for &(b, l) in &layout.normal_nc {
        let mut va = b;
        let end = b + l;
        while va < end {
            pt.map_page(va, va, PageFlags::normal_nc())
                .expect("boot normal_nc map");
            va += PAGE_SIZE;
        }
    }
    for &(b, l) in &layout.extra_ram {
        pt.identity_map_ram(b, l).expect("boot extra_ram map");
    }
    rusnux_arch::map_ram_wx(&mut pt, layout.ram.0, layout.ram.1, layout.text, &layout.rodata)
        .expect("boot ram W^X map");
    base
}

/// Switches onto the 2 MiB kernel stack, verifies live-CR3 hardware W^X, and
/// enters the unified kernel runtime.
///
/// # Safety
/// Must be called once after `ExitBootServices` on the boot CPU with interrupts masked.
unsafe extern "sysv64" fn run(args_ptr: *const EnterArgs) -> ! {
    // SAFETY: `enter` passed a live copyable descriptor struct on the EFI stack.
    let args = unsafe { args_ptr.read() };

    let img = Range {
        start: align_down(args.loaded.image_base),
        end: align_up(args.loaded.image_base.saturating_add(args.loaded.image_size)),
    };
    let text = Range {
        start: args.loaded.text_base,
        end: args.loaded.text_base.saturating_add(args.loaded.text_len),
    };

    let data = Range {
        start: args.loaded.data_base,
        end: args.loaded.data_base.saturating_add(args.loaded.data_len),
    };
    let mut rodata = args.loaded.rodata().to_vec();
    rodata.retain(|r| r.1 != 0);

    // Split merged RAM spans into the primary `ram` (covering `.text` and image) and `extra_ram`.
    let mut primary = None;
    let mut extra_ram = Vec::new();
    for &r in &args.mapped[..args.mapped_count] {
        if r.start <= text.start && text.end <= r.end && primary.is_none() {
            primary = Some((r.start, r.len()));
        } else {
            extra_ram.push((r.start, r.len()));
        }
    }
    let Some(ram) = primary else {
        serial(b"FAILED primary RAM window missing .text\r\n");
        halt();
    };
    if !(ram.0 <= img.start && img.end <= ram.0 + ram.1) {
        serial(b"FAILED primary RAM window missing image\r\n");
        halt();
    }

    let mut mmio = Vec::new();
    if let Some(b) = apic::xapic_page() {
        let l = PAGE_SIZE;
        let r = Range {
            start: b,
            end: b + l,
        };
        if !overlaps_any(r, &[ram]) && !overlaps_any(r, &extra_ram) {
            mmio.push((b, l));
        }
    }
    #[cfg(feature = "disk-root")]
    if let Some(bar) = crate::pci::ahci() {
        let b = align_down(bar);
        let l = 2 * PAGE_SIZE;
        let r = Range {
            start: b,
            end: b + l,
        };
        if !overlaps_any(r, &[ram]) && !overlaps_any(r, &extra_ram) && !overlaps_any(r, &mmio) {
            mmio.push((b, l));
        }
    }

    let mut normal_nc = Vec::new();
    if let Some((fb_base, fb_len)) = args.screen.range() {
        let b = align_down(fb_base);
        let l = align_up(fb_base.saturating_add(fb_len)).saturating_sub(b);
        let r = Range {
            start: b,
            end: b + l,
        };
        if l > 0
            && r.end <= USER_WINDOW_BASE
            && !overlaps_any(r, &[ram])
            && !overlaps_any(r, &extra_ram)
            && !overlaps_any(r, &mmio)
        {
            normal_nc.push((b, l));
        }
    }

    let layout = UserLayout {
        ram,
        extra_ram,
        mmio,
        normal_nc,
        text: Some((text.start, text.len())),
        rodata,
    };

    // Install AP trampoline code into low conventional RAM BEFORE activating the
    // W^X boot CR3 (where `code_pa` becomes RO+X and `data_pa` becomes RW+NX).
    let trampoline = args.trampoline.filter(|&(code_pa, data_pa)| {
        // SAFETY: `enter` verified `[code_pa, data_pa + PAGE_SIZE)` lies in
        // UEFI conventional memory below 1 MiB.
        unsafe { smp::install_trampoline(code_pa, data_pa) }
    });

    // Build and activate the boot kernel CR3 enforcing PE32+ .text RO+X, .data and
    // RAM/stack/heap RW+NX, the rest of the image RO+NX, and AP trampoline RX/RW.
    let boot_cr3 = build_boot_cr3(&layout, trampoline);
    // SAFETY: `boot_cr3` identity-maps all running code, stack, heap, RAM, and MMIO.
    if !unsafe { mmu_context::switch_mm(boot_cr3) } {
        serial(b"FAILED switch_mm(boot_cr3)\r\n");
        halt();
    }
    set_kernel_root_pt(boot_cr3);
    set_current_root_pt(boot_cr3);
    mmu::enable_write_protect();

    let stack_local = 0u64;
    let stack_probe = core::ptr::addr_of!(stack_local) as usize;
    // `(present, writable, executable)` of every page of the range.
    const RX: (bool, bool, bool) = (true, false, true);
    const RO: (bool, bool, bool) = (true, false, false);
    const RW: (bool, bool, bool) = (true, true, false);
    let check = |label: &[u8], range: Range, expected: (bool, bool, bool)| {
        for page in (range.start..range.end).step_by(PAGE_SIZE) {
            if mmu::current_pte_flags(page) != Some(expected) {
                serial(b"FAILED W^X verification\r\n");
                trace_val(label, page);
                halt();
            }
        }
    };
    let page_of = |addr: usize| Range {
        start: align_down(addr),
        end: align_down(addr) + PAGE_SIZE,
    };
    // Every page of the image, headers included.
    for page in (img.start..img.end).step_by(PAGE_SIZE) {
        let page = page_of(page);
        if page.overlaps(text) {
            check(b"text", page, RX);
        } else if page.overlaps(data) {
            check(b"data", page, RW);
        } else {
            check(b"rodata", page, RO);
        }
    }
    check(b"stack", page_of(stack_probe), RW);
    check(b"heap", page_of(args.heap_base), RW);
    if let Some((code_pa, data_pa)) = trampoline {
        check(b"tramp_code", page_of(code_pa), RX);
        check(b"tramp_data", page_of(data_pa), RW);
    }
    serial(b"x86_64 W^X verified (text RX, data/stack/heap RW+NX, rest of the image RO+NX)\r\n");

    kernel::run(args.screen, args.clock, layout, boot_cr3, args.acpi_cpus)
}

fn find_trampoline_pages(descriptors: &[u8], stride: usize) -> Option<(usize, usize)> {
    let mut fallback = None;
    for d in descriptors.chunks_exact(stride) {
        let ty = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
        if ty != 7 {
            continue;
        }
        let phys = u64::from_le_bytes([d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]]);
        let pages = u64::from_le_bytes([d[24], d[25], d[26], d[27], d[28], d[29], d[30], d[31]]);
        let Some(bytes) = pages.checked_mul(PAGE_SIZE as u64) else {
            continue;
        };
        let Some(end) = phys.checked_add(bytes) else {
            continue;
        };
        let (Ok(s), Ok(e)) = (usize::try_from(phys), usize::try_from(end)) else {
            continue;
        };
        if s <= PREFERRED_TRAMPOLINE_PA && PREFERRED_TRAMPOLINE_PA + 2 * PAGE_SIZE <= e {
            return Some((PREFERRED_TRAMPOLINE_PA, PREFERRED_TRAMPOLINE_PA + PAGE_SIZE));
        }
        let cand = align_up(s.max(LOW_TRAMPOLINE_MIN));
        let limit = e.min(LOW_TRAMPOLINE_MAX);
        if fallback.is_none() && cand + 2 * PAGE_SIZE <= limit {
            fallback = Some((cand, cand + PAGE_SIZE));
        }
    }
    fallback
}

/// Parses the UEFI memory map, initializes `GLOBAL_HEAP` and `PMM`, switches to
/// the private 2 MiB kernel stack, and enters `run`.
///
/// # Safety
/// Must be called once after `ExitBootServices` on the boot CPU with interrupts masked.
pub(crate) unsafe fn enter(
    screen: Screen,
    clock: Clock,
    loaded: LoadedImageInfo,
    acpi_cpus: AcpiCpuTable,
    descriptors: &[u8],
    stride: usize,
) -> ! {
    let img = Range {
        start: align_down(loaded.image_base),
        end: align_up(loaded.image_base.saturating_add(loaded.image_size)),
    };

    let mut mapped = [Range::default(); MAX_MAP_RANGES];
    let mut mapped_count = 0usize;
    let mut conv = [Range::default(); MAX_MAP_RANGES];
    let mut conv_count = 0usize;

    for d in descriptors.chunks_exact(stride) {
        let ty = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
        let phys = u64::from_le_bytes([d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]]);
        let pages = u64::from_le_bytes([d[24], d[25], d[26], d[27], d[28], d[29], d[30], d[31]]);
        let Some(bytes) = pages.checked_mul(PAGE_SIZE as u64) else {
            continue;
        };
        let Some(end) = phys.checked_add(bytes) else {
            continue;
        };
        let (Ok(s), Ok(e)) = (usize::try_from(phys), usize::try_from(end)) else {
            continue;
        };
        if is_mapped_ram_type(ty) {
            push_range(&mut mapped, &mut mapped_count, s, e);
        }
        if ty == 7 {
            push_range(&mut conv, &mut conv_count, s, e);
        }
    }
    push_range(&mut mapped, &mut mapped_count, img.start, img.end);
    mapped_count = sort_and_merge(&mut mapped, mapped_count);
    conv_count = sort_and_merge(&mut conv, conv_count);

    // Carve `HEAP_SIZE` from a conventional RAM region strictly disjoint from the image.
    let mut heap_base = 0usize;
    for &r in &conv[..conv_count] {
        let candidates = if r.overlaps(img) {
            [
                Range {
                    start: r.start,
                    end: img.start.min(r.end),
                },
                Range {
                    start: img.end.max(r.start),
                    end: r.end,
                },
            ]
        } else {
            [r, Range::default()]
        };
        for c in candidates {
            if c.len() >= HEAP_SIZE && c.len() >= heap_base.max(1) {
                heap_base = c.start;
                break;
            }
        }
        if heap_base != 0 {
            break;
        }
    }
    if heap_base == 0 {
        serial(b"FAILED heap carve from UEFI memory map\r\n");
        halt();
    }

    // Initialize the single workspace global allocator (`rusnux_mm::heap::GLOBAL_HEAP`).
    // SAFETY: `[heap_base, heap_base + HEAP_SIZE)` is exclusive conventional RAM above 1 MiB.
    unsafe { GLOBAL_HEAP.init(heap_base as *mut u8, HEAP_SIZE) };

    // Sort conventional RAM regions largest-first so PMM tracks the biggest chunks.
    for i in 1..conv_count {
        let cur = conv[i];
        let mut j = i;
        while j > 0 && conv[j - 1].len() < cur.len() {
            conv[j] = conv[j - 1];
            j -= 1;
        }
        conv[j] = cur;
    }
    {
        let mut pmm = PMM.lock();
        for &r in conv[..conv_count].iter().take(MAX_RAM_REGIONS) {
            let _ = pmm.add_ram_region(r.start as u64, r.len() as u64);
        }
        let _ = pmm.reserve_region(img.start as u64, img.len() as u64);
        let _ = pmm.reserve_region(heap_base as u64, HEAP_SIZE as u64);
    }

    let trampoline = find_trampoline_pages(descriptors, stride);

    let args = EnterArgs {
        screen,
        clock,
        loaded,
        acpi_cpus,
        trampoline,
        heap_base,
        mapped,
        mapped_count,
    };
    let sp = STACK.0.get().cast::<u8>() as usize + STACK_SIZE;
    // SAFETY: `STACK` belongs exclusively to the boot CPU, is 16-byte aligned, and `run` never returns.
    unsafe {
        asm!(
            "mov rsp, {sp}",
            "call {run}",
            sp = in(reg) sp,
            run = sym run,
            in("rdi") &args,
            options(noreturn),
        );
    }
}
