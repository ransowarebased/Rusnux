use super::*;

struct TestBinderPair {
    lock: core::sync::atomic::AtomicBool,
    primary: core::cell::UnsafeCell<BinderContext>,
    secondary: core::cell::UnsafeCell<BinderContext>,
}

// SAFETY: access to `primary` and `secondary` is serialized by `lock` (`compare_exchange` with
// `Acquire` ordering on entry and `Release` store on `TestPairGuard::drop`).
unsafe impl Sync for TestBinderPair {}

static TEST_BINDER_PAIR: TestBinderPair = TestBinderPair {
    lock: core::sync::atomic::AtomicBool::new(false),
    primary: core::cell::UnsafeCell::new(BinderContext::new(BinderDomain::Binder)),
    secondary: core::cell::UnsafeCell::new(BinderContext::new(BinderDomain::HwBinder)),
};

struct TestPairGuard;

impl Drop for TestPairGuard {
    fn drop(&mut self) {
        TEST_BINDER_PAIR
            .lock
            .store(false, core::sync::atomic::Ordering::Release);
    }
}

/// Self-test verifying multi-process Binder IPC:
/// - `servicemanager` registration at reserved handle `0`
/// - `BC_TRANSACTION` with `FlatBinderObject` `BINDER -> HANDLE` translation
/// - server `BR_TRANSACTION` read via `process_write_read`
/// - server `BC_REPLY` -> client `BR_REPLY` round-trip
/// - `TF_ONE_WAY` (`BR_TRANSACTION_COMPLETE` only, no reply waiter)
/// - `BinderDomain` isolation (`Binder` vs `HwBinder` vs `VndBinder`)
///
/// Uses `.bss` scratch contexts (`TEST_BINDER_PAIR`) so stack usage stays tiny (< 1 KiB).
pub fn selftest_binder() -> bool {
    if TEST_BINDER_PAIR
        .lock
        .compare_exchange(
            false,
            true,
            core::sync::atomic::Ordering::Acquire,
            core::sync::atomic::Ordering::Relaxed,
        )
        .is_err()
    {
        return false;
    }
    let _guard = TestPairGuard;

    // SAFETY: Exclusive access to `TEST_BINDER_PAIR.primary` and `.secondary` is serialized by
    // `TEST_BINDER_PAIR.lock` (acquired above with `Acquire`) for the lifetime of `_guard`, and
    // the two `UnsafeCell` fields are disjoint. Neither reference escapes this function.
    let ctx = unsafe { &mut *TEST_BINDER_PAIR.primary.get() };
    // SAFETY: See above; disjoint field from `TEST_BINDER_PAIR.primary`.
    let alt_ctx = unsafe { &mut *TEST_BINDER_PAIR.secondary.get() };
    ctx.reset(BinderDomain::Binder);
    alt_ctx.reset(BinderDomain::HwBinder);

    const PID_SM: i32 = 100;
    const PID_CLIENT: i32 = 200;
    const PID_SERVER: i32 = 300;

    if ctx.register_process_with_euid(PID_SM, 1000).is_err()
        || ctx.register_process_with_euid(PID_CLIENT, 10042).is_err()
        || ctx.register_process_with_euid(PID_SERVER, 1000).is_err()
    {
        return false;
    }

    // Register servicemanager at handle 0.
    if ctx.set_context_mgr(PID_SM, 0).is_err() {
        return false;
    }
    if ctx.set_context_mgr(PID_SERVER, 0) != Err(BinderError::AlreadyHasContextMgr) {
        return false;
    }

    // Cross-domain isolation: hwbinder and vndbinder must have NO context manager yet.
    if alt_ctx.context_mgr_node().is_some()
        || alt_ctx.resolve_handle(PID_CLIENT, 0) != Err(BinderError::NoContextMgr)
    {
        return false;
    }
    alt_ctx.reset(BinderDomain::VndBinder);
    if alt_ctx.context_mgr_node().is_some() || alt_ctx.set_context_mgr(PID_SERVER, 0).is_err() {
        return false;
    }

    // Client sends BC_TRANSACTION to handle 0 (servicemanager) with a FlatBinderObject.
    let mut objs = [FlatBinderObject {
        hdr: BinderObjectHeader {
            obj_type: BINDER_TYPE_BINDER,
        },
        flags: FLAT_BINDER_FLAG_ACCEPTS_FDS,
        binder_or_handle: 0x0000_0000_1234_5000,
        cookie: 0xCAFE_BABE,
    }];
    let txn_data = BinderTransactionData {
        target: 0, // servicemanager
        code: 1,
        flags: 0,
        data_size: 16,
        offsets_size: 8,
        data_buffer: 0x1000,
        ..BinderTransactionData::default()
    };
    if ctx
        .send_transaction(PID_CLIENT, 10042, txn_data, Some(&mut objs))
        .is_err()
    {
        return false;
    }
    // Flat object must now be a HANDLE in PID_SM pointing back to PID_CLIENT's node.
    if objs[0].hdr.obj_type != BINDER_TYPE_HANDLE || objs[0].binder_or_handle == 0 {
        return false;
    }
    let resolved = match ctx.resolve_handle(PID_SM, objs[0].binder_or_handle as u32) {
        Ok(n) => n,
        Err(_) => return false,
    };
    if resolved.owner_pid != PID_CLIENT || resolved.ptr != 0x1234_5000 || resolved.cookie != 0xCAFE_BABE {
        return false;
    }

    // Translating the HANDLE back to its owner PID_CLIENT converts it back to BINDER_TYPE_BINDER.
    if ctx.translate_flat_object(PID_SM, PID_CLIENT, &mut objs[0]).is_err() {
        return false;
    }
    if objs[0].hdr.obj_type != BINDER_TYPE_BINDER
        || objs[0].binder_or_handle != 0x1234_5000
        || objs[0].cookie != 0xCAFE_BABE
    {
        return false;
    }

    // Read client's BR_TRANSACTION_COMPLETE via process_write_read.
    let mut rbuf = [0u8; 128];
    let Ok((_, rc)) = ctx.process_write_read(PID_CLIENT, &[], &mut rbuf) else {
        return false;
    };
    if rc != 4 || u32::from_le_bytes([rbuf[0], rbuf[1], rbuf[2], rbuf[3]]) != BR_TRANSACTION_COMPLETE {
        return false;
    }

    // Server (servicemanager) reads BR_TRANSACTION via process_write_read.
    let Ok((_, rs)) = ctx.process_write_read(PID_SM, &[], &mut rbuf) else {
        return false;
    };
    let txn_sz = core::mem::size_of::<BinderTransactionData>();
    if rs != 4 + txn_sz
        || u32::from_le_bytes([rbuf[0], rbuf[1], rbuf[2], rbuf[3]]) != BR_TRANSACTION
    {
        return false;
    }
    let rx_txn = read_unaligned_le::<BinderTransactionData>(&rbuf[4..4 + txn_sz]);
    if rx_txn.sender_pid != PID_CLIENT || rx_txn.sender_euid != 10042 || rx_txn.code != 1 {
        return false;
    }

    // Server replies with BC_REPLY + BC_ENTER_LOOPER + BC_FREE_BUFFER via process_write_read.
    let mut wbuf = [0u8; 128];
    let mut wp = 0usize;
    wbuf[wp..wp + 4].copy_from_slice(&BC_ENTER_LOOPER.to_le_bytes());
    wp += 4;
    wbuf[wp..wp + 4].copy_from_slice(&BC_FREE_BUFFER.to_le_bytes());
    wp += 4;
    wbuf[wp..wp + 8].copy_from_slice(&0x1000u64.to_le_bytes());
    wp += 8;
    wbuf[wp..wp + 4].copy_from_slice(&BC_REPLY.to_le_bytes());
    wp += 4;
    let reply_data = BinderTransactionData {
        code: 0,
        flags: TF_STATUS_CODE,
        data_size: 4,
        data_buffer: 0x2000,
        ..BinderTransactionData::default()
    };
    write_txn_data_le(&reply_data, &mut wbuf[wp..wp + txn_sz]);
    wp += txn_sz;
    let Ok((wc, rs2)) = ctx.process_write_read(PID_SM, &wbuf[..wp], &mut rbuf) else {
        return false;
    };
    if wc != wp
        || rs2 != 4
        || u32::from_le_bytes([rbuf[0], rbuf[1], rbuf[2], rbuf[3]]) != BR_TRANSACTION_COMPLETE
    {
        return false;
    }

    // Client receives BR_REPLY.
    let Ok((_, rc2)) = ctx.process_write_read(PID_CLIENT, &[], &mut rbuf) else {
        return false;
    };
    if rc2 != 4 + txn_sz || u32::from_le_bytes([rbuf[0], rbuf[1], rbuf[2], rbuf[3]]) != BR_REPLY {
        return false;
    }
    let rx_reply = read_unaligned_le::<BinderTransactionData>(&rbuf[4..4 + txn_sz]);
    if rx_reply.sender_pid != PID_SM || rx_reply.data_buffer != 0x2000 {
        return false;
    }

    // TF_ONE_WAY transaction must NOT push a reply waiter.
    let oneway_txn = BinderTransactionData {
        target: 0,
        code: 9,
        flags: TF_ONE_WAY,
        ..BinderTransactionData::default()
    };
    if ctx.send_transaction(PID_CLIENT, 10042, oneway_txn, None).is_err() {
        return false;
    }
    if ctx.send_reply(PID_SM, 1000, reply_data, None) != Err(BinderError::NoPendingReply) {
        return false;
    }

    // Cleanup verification.
    ctx.unregister_process(PID_SM).is_ok() && ctx.context_mgr_node().is_none()
}
