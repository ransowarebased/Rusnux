//! Boot-time kernel heap and private stack for the x86-64 storage profile.
use crate::kernel::{self, console::Screen, Clock};
use core::{
    alloc::{GlobalAlloc, Layout},
    arch::asm,
    ptr::{self, NonNull},
};
use linked_list_allocator::Heap;
use rusnux_arch_x86::SpinLock;

const HEAP_SIZE: usize = 96 << 20;
const STACK_SIZE: usize = 2 << 20;

static mut MEMORY: super::Pages<[u8; HEAP_SIZE]> = super::Pages([0; HEAP_SIZE]);
static mut STACK: super::Pages<[u8; STACK_SIZE]> = super::Pages([0; STACK_SIZE]);

struct Allocator(SpinLock<Heap>);
#[global_allocator]
static ALLOCATOR: Allocator = Allocator(SpinLock::new(Heap::empty()));

// SAFETY: a single lock protects all list mutations. Interrupt handlers never allocate.
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.0
            .lock()
            .allocate_first_fit(layout)
            .map_or(ptr::null_mut(), NonNull::as_ptr)
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        // SAFETY: GlobalAlloc requires a live non-null allocation and matching layout.
        unsafe { self.0.lock().deallocate(NonNull::new_unchecked(p), layout) }
    }
}

unsafe extern "sysv64" fn run(args: *const (Screen, Clock)) -> ! {
    // SAFETY: enter passes a live copyable pair. This is the sole heap initialization.
    unsafe {
        let (screen, clock) = args.read();
        ALLOCATOR
            .0
            .lock()
            .init(ptr::addr_of_mut!(MEMORY.0).cast::<u8>(), HEAP_SIZE);
        kernel::run(screen, clock)
    }
}

/// Enter on a 16-byte aligned kernel stack, retaining the EFI arguments until copied.
pub(crate) unsafe fn enter(screen: Screen, clock: Clock) -> ! {
    let args = (screen, clock);
    // SAFETY: STACK belongs exclusively to the boot CPU and is page aligned.
    let sp = unsafe { ptr::addr_of_mut!(STACK.0) as usize + STACK_SIZE };
    // SAFETY: the stack grows down, RDI carries the pair and run never returns.
    unsafe {
        asm!("mov rsp, {sp}","call {run}",sp=in(reg) sp,run=sym run,in("rdi") &args,options(noreturn))
    }
}
