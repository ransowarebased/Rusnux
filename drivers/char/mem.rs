//! Memory and console character devices (Linux `drivers/char/mem.c`) and the
//! table of nodes the driver core registers for them.

use alloc::sync::Arc;
use alloc::vec;

use rusnux_fs::vfs::char_dev::{mkdev, register_chrdev, CharNode};
use rusnux_fs::vfs::{read_slice_at, FileOps, VfsError};
use rusnux_printk::log_info;

const fn node(
    name: &'static str,
    class: &'static str,
    major: u32,
    minor: u32,
    mode: u32,
) -> CharNode {
    CharNode {
        name,
        devname: name,
        class,
        major,
        minor,
        mode,
    }
}

/// Generic Unix character nodes.
pub const CORE_CHAR_NODES: &[CharNode] = &[
    node("null", "mem", 1, 3, 0o666),
    node("zero", "mem", 1, 5, 0o666),
    node("full", "mem", 1, 7, 0o666),
    node("random", "mem", 1, 8, 0o666),
    node("urandom", "mem", 1, 9, 0o666),
    node("kmsg", "mem", 1, 11, 0o644),
    node("tty", "tty", 5, 0, 0o666),
    node("console", "tty", 5, 1, 0o600),
    node("ptmx", "tty", 5, 2, 0o666),
];

const fn binder(name: &'static str, devname: &'static str, minor: u32) -> CharNode {
    CharNode {
        name,
        devname,
        class: "binder",
        major: 10,
        minor,
        mode: 0o666,
    }
}

/// Android IPC nodes.
pub const ANDROID_IPC_NODES: &[CharNode] = &[
    binder("binder", "binderfs/binder", 1),
    binder("hwbinder", "binderfs/hwbinder", 2),
    binder("vndbinder", "binderfs/vndbinder", 3),
    node("ashmem", "misc", 10, 4, 0o666),
];

/// Convenience links userspace shells expect before any device manager runs.
pub const CORE_DEV_LINKS: &[(&str, &str)] = &[
    ("stdin", "/proc/self/fd/0"),
    ("stdout", "/proc/self/fd/1"),
    ("stderr", "/proc/self/fd/2"),
];

struct NullOps;

impl FileOps for NullOps {
    fn read(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, VfsError> {
        Ok(0)
    }
    fn write(&self, _offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        Ok(buf.len())
    }
}

struct ZeroOps {
    full: bool,
}

impl FileOps for ZeroOps {
    fn read(&self, _offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        buf.fill(0);
        Ok(buf.len())
    }
    fn write(&self, _offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        if self.full {
            Err(VfsError::NoSpace)
        } else {
            Ok(buf.len())
        }
    }
}

struct RandomOps;

impl FileOps for RandomOps {
    fn read(&self, _offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        crate::random::fill_random(buf);
        Ok(buf.len())
    }
    fn write(&self, _offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        crate::random::seed_global_rng(buf);
        Ok(buf.len())
    }
}

struct ConsoleOps;

impl FileOps for ConsoleOps {
    fn read(&self, _offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let mut n = 0;
        while n < buf.len() {
            match rusnux_linux::console::read_byte() {
                Some(b) => {
                    buf[n] = b;
                    n += 1;
                }
                None => break,
            }
        }
        Ok(n)
    }
    fn write(&self, _offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        for &b in buf {
            if b == b'\n' {
                rusnux_linux::console::write_byte(b'\r');
            }
            rusnux_linux::console::write_byte(b);
        }
        Ok(buf.len())
    }
}

struct KmsgOps;

impl FileOps for KmsgOps {
    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let total = rusnux_printk::ring_len();
        if total == 0 || (offset as usize) >= total {
            return Ok(0);
        }
        let mut snapshot = vec![0u8; total];
        let copied = rusnux_printk::read_ring(&mut snapshot);
        Ok(read_slice_at(&snapshot[..copied], offset, buf))
    }
    fn write(&self, _offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        let msg = core::str::from_utf8(buf)
            .unwrap_or("<non-utf8>")
            .trim_end_matches(['\r', '\n']);
        log_info!("kmsg", "{}", msg);
        Ok(buf.len())
    }
}

/// `/dev/ptmx` without a PTY layer: probing tools fail cleanly instead of `ENOENT`.
struct PtmxStubOps;

impl FileOps for PtmxStubOps {
    fn read(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, VfsError> {
        Ok(0)
    }
    fn write(&self, _offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        Ok(buf.len())
    }
}

/// `/dev/ashmem` keeps its state per open file in the syscall runtime, so the
/// node itself only has to exist and be openable.
struct AshmemOps;

impl FileOps for AshmemOps {}

/// Binds the drivers for the nodes above. Binder is served by the runtime's
/// own file type and registers no character operations.
pub fn register_drivers() {
    let drivers: [(u32, u32, Arc<dyn FileOps>); 10] = [
        (1, 3, Arc::new(NullOps)),
        (1, 5, Arc::new(ZeroOps { full: false })),
        (1, 7, Arc::new(ZeroOps { full: true })),
        (1, 8, Arc::new(RandomOps)),
        (1, 9, Arc::new(RandomOps)),
        (1, 11, Arc::new(KmsgOps)),
        (5, 0, Arc::new(ConsoleOps)),
        (5, 1, Arc::new(ConsoleOps)),
        (5, 2, Arc::new(PtmxStubOps)),
        (10, 4, Arc::new(AshmemOps)),
    ];
    for (major, minor, ops) in drivers {
        // Only `driver_init` calls this, once.
        let _ = register_chrdev(mkdev(major, minor), ops);
    }
}
