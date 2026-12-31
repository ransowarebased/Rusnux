//! Filesystem sync syscalls (`sync`, `fsync`, `fdatasync`, `syncfs`).

use alloc::sync::Arc;
use alloc::vec::Vec;
use rusnux_arch::IrqSafeSpinLock;
use rusnux_linux::vfs::VfsError;
use rusnux_uapi::errno::Errno;

/// Writeback target invoked by `sync(2)`, `fsync(2)`, `fdatasync(2)`, and `syncfs(2)`.
pub trait SyncTarget: Send + Sync {
    /// Flushes dirty filesystem metadata and data to durable storage.
    fn sync(&self) -> Result<(), VfsError>;
}

static SYNC_TARGETS: IrqSafeSpinLock<Vec<Arc<dyn SyncTarget>>> = IrqSafeSpinLock::new(Vec::new());

/// Registers a persistent filesystem backend to flush on sync syscalls.
pub fn register_sync_target(target: Arc<dyn SyncTarget>) {
    SYNC_TARGETS.lock().push(target);
}

/// Removes all registered sync targets.
pub fn clear_sync_targets() {
    SYNC_TARGETS.lock().clear();
}

/// Flushes every registered sync target.
pub fn sync_all() -> Result<(), Errno> {
    let targets = SYNC_TARGETS.lock().clone();
    for target in targets {
        target.sync().map_err(crate::namespace::vfs_to_errno)?;
    }
    Ok(())
}

/// Implements `sync(2)`.
pub fn sys_sync() -> Result<usize, Errno> {
    sync_all()?;
    Ok(0)
}

/// Implements `fsync(2)` given whether `fd` refers to an open file.
pub fn sys_fsync(fd_open: bool) -> Result<usize, Errno> {
    if !fd_open {
        return Err(Errno::EBADF);
    }
    sync_all()?;
    Ok(0)
}

/// Implements `fdatasync(2)` given whether `fd` refers to an open file.
pub fn sys_fdatasync(fd_open: bool) -> Result<usize, Errno> {
    sys_fsync(fd_open)
}

/// Implements `syncfs(2)` given whether `fd` refers to an open file.
pub fn sys_syncfs(fd_open: bool) -> Result<usize, Errno> {
    sys_fsync(fd_open)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};

    struct CountTarget(AtomicUsize);
    impl SyncTarget for CountTarget {
        fn sync(&self) -> Result<(), VfsError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    struct ErrTarget;
    impl SyncTarget for ErrTarget {
        fn sync(&self) -> Result<(), VfsError> {
            Err(VfsError::IoError)
        }
    }

    #[test]
    fn sync_dispatches_to_registered_targets_and_propagates_errors() {
        clear_sync_targets();
        let target = Arc::new(CountTarget(AtomicUsize::new(0)));
        register_sync_target(Arc::clone(&target) as Arc<dyn SyncTarget>);
        assert_eq!(sys_sync(), Ok(0));
        assert_eq!(sys_fsync(true), Ok(0));
        assert_eq!(sys_fdatasync(true), Ok(0));
        assert_eq!(sys_syncfs(true), Ok(0));
        assert_eq!(sys_fsync(false), Err(Errno::EBADF));
        assert_eq!(target.0.load(Ordering::Relaxed), 4);

        register_sync_target(Arc::new(ErrTarget));
        assert_eq!(sys_sync(), Err(Errno::EIO));
        clear_sync_targets();
    }
}
