//! Public subsystem interfaces exported by the kernel.

pub use rusnux_linux::{console, kprint, kprintln};
pub mod fs {
    pub use rusnux_linux::fs::{File, FileContext, FileOperations, Path, POLLIN, POLLOUT};
    /// Resolved `mmap(2)` request carrying architecture page-table flags.
    pub type MmapRequest = rusnux_linux::fs::MmapRequest<crate::arch::mmu::PageFlags>;
}
pub use rusnux_drv_base as device;
pub use rusnux_fs::binfmt_elf as elf;
pub use rusnux_linux::net;
pub use rusnux_of::fdt;
pub mod vfs {
    pub use rusnux_drv_android::ashmem::ASHMEM_CHAR_RDEV;
    pub use rusnux_drv_base::devtmpfs::{self, DevTmpFs};
    pub use rusnux_fs::procfs::{self, ProcFs};
    pub use rusnux_fs::vfs::*;
}

pub use rusnux_arch as arch;
pub use rusnux_linux_compat as compat;
pub use rusnux_mm as mm;
pub use rusnux_printk::{log_debug, log_error, log_info, log_trace, log_warn};
