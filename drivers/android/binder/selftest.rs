//! Comprehensive `no_std` self-test suite covering all modular Binder subsystems.

use super::abi::{
    BinderFdArrayObject, BinderFdObject, BinderFreezeInfo, BinderHandleCookie, BinderObjectHeader,
    BinderTransactionData, BinderTransactionDataSg, BinderfsDevice, FlatBinderObject,
    BC_CLEAR_DEATH_NOTIFICATION, BC_DEAD_BINDER_DONE, BC_ENTER_LOOPER, BC_FREE_BUFFER, BC_REPLY,
    BC_REPLY_SG, BC_REQUEST_DEATH_NOTIFICATION, BC_TRANSACTION_SG, BINDER_TYPE_BINDER,
    BINDER_TYPE_FD, BINDER_TYPE_FDA, BINDER_TYPE_HANDLE, BR_CLEAR_DEATH_NOTIFICATION_DONE,
    BR_DEAD_BINDER, BR_FROZEN_REPLY, BR_REPLY, BR_TRANSACTION, BR_TRANSACTION_COMPLETE,
    FLAT_BINDER_FLAG_ACCEPTS_FDS, TF_CLEAR_BUF, TF_ONE_WAY, TF_STATUS_CODE,
};
use super::allocation::{Allocation, AllocationMeta};
use super::binderfs::BinderfsTable;
use super::context::BinderContext;
use super::debug::format_context_summary;
use super::defs::{
    read_unaligned_le, write_flat_obj_le, write_txn_data_le, BinderDomain, BinderReturnEvent,
    PAGE_SIZE,
};
use super::error::BinderError;
use super::range_alloc::RangeAlloc;
use super::thread::{BinderThread, LooperState, TxnStackEntry};
use super::transaction::ArenaCopyOps;

struct MockFramePool {
    frames: [[u8; PAGE_SIZE]; 2],
}

impl MockFramePool {
    const fn zeroed() -> Self {
        Self {
            frames: [[0u8; PAGE_SIZE]; 2],
        }
    }
}

struct TestBinderPair {
    lock: core::sync::atomic::AtomicBool,
    primary: core::cell::UnsafeCell<BinderContext>,
    secondary: core::cell::UnsafeCell<BinderContext>,
    mock_pool: core::cell::UnsafeCell<MockFramePool>,
}

// SAFETY: access to `primary`, `secondary`, and `mock_pool` is serialized by `lock`
// (`compare_exchange` with `Acquire` ordering on entry and `Release` store on `TestPairGuard::drop`).
unsafe impl Sync for TestBinderPair {}

static TEST_BINDER_PAIR: TestBinderPair = TestBinderPair {
    lock: core::sync::atomic::AtomicBool::new(false),
    primary: core::cell::UnsafeCell::new(BinderContext::new(BinderDomain::Binder)),
    secondary: core::cell::UnsafeCell::new(BinderContext::new(BinderDomain::HwBinder)),
    mock_pool: core::cell::UnsafeCell::new(MockFramePool::zeroed()),
};

struct TestPairGuard;

impl Drop for TestPairGuard {
    fn drop(&mut self) {
        TEST_BINDER_PAIR
            .lock
            .store(false, core::sync::atomic::Ordering::Release);
    }
}

/// Self-test verifying the modular Binder IPC engine:
/// - `servicemanager` registration at reserved handle `0` and domain isolation
/// - `BC_TRANSACTION` with `FlatBinderObject` `BINDER -> HANDLE -> BINDER` translation
/// - server `BR_TRANSACTION` / `BC_REPLY` / `BR_REPLY` round-trip and `TF_ONE_WAY`
/// - `range_alloc` alignment, split, coalescing free, double-free, OOB, and high-watermark
/// - `allocation` slice bounds checking
/// - `page_range` map, mark shrinkable, and reclaim accounting
/// - `thread` looper lifecycle, call stack, waiting flag, and inbox
/// - death notifications (`BR_DEAD_BINDER`, `BR_CLEAR_DEATH_NOTIFICATION_DONE`, `BC_DEAD_BINDER_DONE`)
/// - `BINDER_TYPE_FD` / `BINDER_TYPE_FDA` translation callback and `deferred_close` drain
/// - `freeze` / `unfreeze` (sync rejected with `BR_FROZEN_REPLY`, async queued, `get_frozen_info`)
/// - `BC_TRANSACTION_SG` / `BC_REPLY_SG` with arena allocation and `BC_FREE_BUFFER`
/// - `binderfs` `BINDER_CTL_ADD` dynamic node table
/// - `stats` telemetry counters and `debug::format_context_summary` snapshot
///
/// Uses `.bss` scratch contexts (`TEST_BINDER_PAIR`) so stack usage stays minimal.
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

    if !test_core_ipc(ctx, alt_ctx) {
        return false;
    }
    if !test_range_alloc_and_allocation() {
        return false;
    }
    if !test_page_range_tracker(ctx) {
        return false;
    }
    if !test_thread_state() {
        return false;
    }
    if !test_death_notifications(ctx) {
        return false;
    }
    if !test_fd_translation_and_deferred_close(ctx) {
        return false;
    }
    if !test_freeze_and_sg(ctx) {
        return false;
    }
    // SAFETY: See above; disjoint field from `primary` and `secondary`.
    let mock_pool = unsafe { &mut *TEST_BINDER_PAIR.mock_pool.get() };

    if !test_arena_pmm_copy_and_lifecycle(ctx, mock_pool) {
        return false;
    }
    if !test_binderfs_table() {
        return false;
    }
    test_stats_and_debug(ctx)
}

fn test_core_ipc(ctx: &mut BinderContext, alt_ctx: &mut BinderContext) -> bool {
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
    if resolved.owner_pid != PID_CLIENT
        || resolved.ptr != 0x1234_5000
        || resolved.cookie != 0xCAFE_BABE
    {
        return false;
    }

    // Translating the HANDLE back to its owner PID_CLIENT converts it back to BINDER_TYPE_BINDER.
    if ctx
        .translate_flat_object(PID_SM, PID_CLIENT, &mut objs[0])
        .is_err()
    {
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
    if rc != 4
        || u32::from_le_bytes([rbuf[0], rbuf[1], rbuf[2], rbuf[3]]) != BR_TRANSACTION_COMPLETE
    {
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
    if ctx
        .send_transaction(PID_CLIENT, 10042, oneway_txn, None)
        .is_err()
    {
        return false;
    }
    if ctx.send_reply(PID_SM, 1000, reply_data, None) != Err(BinderError::NoPendingReply) {
        return false;
    }

    ctx.unregister_process(PID_SM).is_ok() && ctx.context_mgr_node().is_none()
}

fn test_range_alloc_and_allocation() -> bool {
    let mut ra = RangeAlloc::new(256);
    if ra.alloc(0) != Err(BinderError::InvalidAllocation) {
        return false;
    }
    if ra.alloc(512) != Err(BinderError::BufferOutOfBounds) {
        return false;
    }
    // 5 bytes rounds up to 8-byte alignment.
    let Ok(a0) = ra.alloc(5) else { return false };
    let Ok(a1) = ra.alloc(24) else { return false };
    let Ok(a2) = ra.alloc(32) else { return false };
    if a0 != 0 || a1 != 8 || a2 != 32 {
        return false;
    }
    if ra.used_bytes() != 64 || ra.peak_bytes() != 64 || ra.free_bytes() != 192 {
        return false;
    }
    // Free middle then left then right to verify full coalescing.
    if ra.free(a1, 24).is_err() {
        return false;
    }
    if ra.free(a1, 24) != Err(BinderError::DoubleFree) {
        return false;
    }
    if ra.free(240, 64) != Err(BinderError::BufferOutOfBounds) {
        return false;
    }
    if ra.free(a0, 5).is_err() || ra.free(a2, 32).is_err() {
        return false;
    }
    if ra.used_bytes() != 0 || ra.free_block_count() != 1 || ra.peak_bytes() != 64 {
        return false;
    }

    // Allocation zero-copy slice checks.
    let mut backing = [0u8; 64];
    let alloc = Allocation::new(
        8,
        24,
        8,
        0,
        AllocationMeta {
            sender_pid: 200,
            user_ptr: 0x5000_0008,
            clear_on_free: true,
            free_on_drop: true,
        },
    );
    if alloc.data_size() != 16 || alloc.offsets_start() != 24 || !alloc.is_within(backing.len()) {
        return false;
    }
    if let Ok(buf) = alloc.slice_mut(&mut backing) {
        buf[0] = 0xAB;
    } else {
        return false;
    }
    if alloc.slice(&backing).ok().and_then(|s| s.first().copied()) != Some(0xAB) {
        return false;
    }
    let oob = Allocation::new(
        48,
        32,
        0,
        0,
        AllocationMeta {
            sender_pid: 200,
            user_ptr: 0,
            clear_on_free: false,
            free_on_drop: false,
        },
    );
    oob.slice(&backing) == Err(BinderError::BufferOutOfBounds)
}

fn test_page_range_tracker(ctx: &mut BinderContext) -> bool {
    ctx.reset(BinderDomain::Binder);
    const PID: i32 = 90;
    if ctx.set_mmap_arena(PID, 0x6000_0000, 4 * PAGE_SIZE).is_err() {
        return false;
    }
    let Some(proc_state) = ctx.proc_state_mut(PID) else {
        return false;
    };
    let pt = &mut proc_state.page_range;
    if pt.total_pages() != 4 || pt.mapped_count() != 0 || pt.unmapped_count() != 4 {
        return false;
    }
    if pt.map_range(0, PAGE_SIZE + 16) != Ok(2) {
        return false;
    }
    if pt.mapped_count() != 2 || pt.unmapped_count() != 2 || !pt.is_page_mapped(1) {
        return false;
    }
    if pt.mark_shrinkable(0, PAGE_SIZE) != Ok(1) || pt.shrinkable_count() != 1 {
        return false;
    }
    if pt.reclaim_shrinkable() != 1 || pt.mapped_count() != 1 || pt.shrinkable_count() != 0 {
        return false;
    }
    pt.map_range(3 * PAGE_SIZE, 2 * PAGE_SIZE) == Err(BinderError::BufferOutOfBounds)
}

fn test_thread_state() -> bool {
    let mut th = BinderThread::new(77);
    if th.looper_state != LooperState::None || th.is_looper() {
        return false;
    }
    th.register_looper();
    if th.looper_state != LooperState::Registered || !th.is_looper() {
        return false;
    }
    th.enter_looper();
    th.set_waiting(true);
    if th.looper_state != LooperState::Entered || !th.waiting {
        return false;
    }
    let entry = TxnStackEntry {
        txn_id: 11,
        from_pid: 200,
        from_tid: 201,
        to_pid: 300,
    };
    if th.txn_stack.push(entry).is_err() || th.txn_stack.peek() != Some(&entry) {
        return false;
    }
    if th.txn_stack.pop() != Some(entry) || !th.txn_stack.is_empty() {
        return false;
    }
    if th.push_event(BinderReturnEvent::Noop).is_err() || th.inbox_len() != 1 {
        return false;
    }
    if th.pop_event() != Some(BinderReturnEvent::Noop) {
        return false;
    }
    th.exit_looper();
    th.looper_state == LooperState::Exited && !th.waiting && !th.is_looper()
}

fn test_death_notifications(ctx: &mut BinderContext) -> bool {
    ctx.reset(BinderDomain::Binder);
    const PID_OWNER: i32 = 10;
    const PID_SUB1: i32 = 20;
    const PID_SUB2: i32 = 30;
    if ctx.register_process(PID_OWNER).is_err()
        || ctx.register_process(PID_SUB1).is_err()
        || ctx.register_process(PID_SUB2).is_err()
    {
        return false;
    }
    let Ok(node_id) = ctx.create_node(PID_OWNER, 0xAAAA, 0xBBBB, 0) else {
        return false;
    };
    let Ok(h1) = ctx.create_ref(PID_SUB1, node_id) else {
        return false;
    };
    let Ok(h2) = ctx.create_ref(PID_SUB2, node_id) else {
        return false;
    };

    // Request and then clear on SUB1 -> BR_CLEAR_DEATH_NOTIFICATION_DONE.
    let mut wbuf = [0u8; 64];
    let mut rbuf = [0u8; 64];
    let hc_sz = core::mem::size_of::<BinderHandleCookie>();
    let hc1 = BinderHandleCookie {
        handle: h1,
        cookie: 0x1111_2222_3333_4444,
    };
    wbuf[0..4].copy_from_slice(&BC_REQUEST_DEATH_NOTIFICATION.to_le_bytes());
    // Encode BinderHandleCookie (handle u32 + 4-byte pad + cookie u64) in little-endian.
    let hc1_bytes = [hc1.handle.to_le_bytes(), 0u32.to_le_bytes()];
    wbuf[4..8].copy_from_slice(&hc1_bytes[0]);
    wbuf[8..12].copy_from_slice(&hc1_bytes[1]);
    wbuf[12..20].copy_from_slice(&hc1.cookie.to_le_bytes());
    let mut wp = 4 + hc_sz;
    wbuf[wp..wp + 4].copy_from_slice(&BC_CLEAR_DEATH_NOTIFICATION.to_le_bytes());
    wp += 4;
    wbuf[wp..wp + 4].copy_from_slice(&hc1.handle.to_le_bytes());
    wbuf[wp + 4..wp + 8].copy_from_slice(&0u32.to_le_bytes());
    wbuf[wp + 8..wp + 16].copy_from_slice(&hc1.cookie.to_le_bytes());
    wp += hc_sz;
    let Ok((wc, rc)) = ctx.process_write_read(PID_SUB1, &wbuf[..wp], &mut rbuf) else {
        return false;
    };
    if wc != wp || rc != 12 {
        return false;
    }
    let br = u32::from_le_bytes([rbuf[0], rbuf[1], rbuf[2], rbuf[3]]);
    let cleared_cookie = u64::from_le_bytes([
        rbuf[4], rbuf[5], rbuf[6], rbuf[7], rbuf[8], rbuf[9], rbuf[10], rbuf[11],
    ]);
    if br != BR_CLEAR_DEATH_NOTIFICATION_DONE || cleared_cookie != hc1.cookie {
        return false;
    }

    // Re-subscribe SUB1 and subscribe SUB2; unregister owner -> both receive BR_DEAD_BINDER.
    const COOKIE1: u64 = 0xDEAD_0001;
    const COOKIE2: u64 = 0xDEAD_0002;
    if ctx
        .request_death_notification(PID_SUB1, h1, COOKIE1)
        .is_err()
        || ctx
            .request_death_notification(PID_SUB2, h2, COOKIE2)
            .is_err()
    {
        return false;
    }
    if ctx.unregister_process(PID_OWNER).is_err() {
        return false;
    }
    if ctx.stats().deaths_delivered != 2 {
        return false;
    }
    let Ok((_, rc1)) = ctx.process_write_read(PID_SUB1, &[], &mut rbuf) else {
        return false;
    };
    if rc1 != 12
        || u32::from_le_bytes([rbuf[0], rbuf[1], rbuf[2], rbuf[3]]) != BR_DEAD_BINDER
        || u64::from_le_bytes([
            rbuf[4], rbuf[5], rbuf[6], rbuf[7], rbuf[8], rbuf[9], rbuf[10], rbuf[11],
        ]) != COOKIE1
    {
        return false;
    }
    // Acknowledge with BC_DEAD_BINDER_DONE.
    wbuf[0..4].copy_from_slice(&BC_DEAD_BINDER_DONE.to_le_bytes());
    wbuf[4..12].copy_from_slice(&COOKIE1.to_le_bytes());
    if ctx.process_write_read(PID_SUB1, &wbuf[..12], &mut rbuf).is_err() {
        return false;
    }
    ctx.proc_state(PID_SUB1)
        .is_some_and(|p| p.dead_binder_acks == 1 && p.pending_death_count() == 0)
}

fn test_fd_translation_and_deferred_close(ctx: &mut BinderContext) -> bool {
    const PID_A: i32 = 40;
    const PID_B: i32 = 50;
    if ctx.register_process(PID_A).is_err() || ctx.register_process(PID_B).is_err() {
        return false;
    }
    let mut fd_obj = BinderFdObject {
        hdr: BinderObjectHeader {
            obj_type: BINDER_TYPE_FD,
        },
        fd: 7,
        ..BinderFdObject::default()
    };
    let mut next_fd = 100i32;
    let Ok(mapped_fd) = ctx.translate_fd_object(PID_A, PID_B, &mut fd_obj, |_from, _src| {
        let out = next_fd;
        next_fd += 1;
        Ok(out)
    }) else {
        return false;
    };
    if mapped_fd != 100 || fd_obj.fd != 100 {
        return false;
    }
    let fda = BinderFdArrayObject {
        hdr: BinderObjectHeader {
            obj_type: BINDER_TYPE_FDA,
        },
        num_fds: 2,
        ..BinderFdArrayObject::default()
    };
    let mut fds = [3i32, 4i32];
    let Ok(count) = ctx.translate_fd_array(PID_A, PID_B, &fda, &mut fds, |_from, _src| {
        let out = next_fd;
        next_fd += 1;
        Ok(out)
    }) else {
        return false;
    };
    if count != 2 || fds != [101, 102] {
        return false;
    }
    let mut closed = [0i32; 4];
    let mut closed_len = 0usize;
    let Ok(drained) = ctx.drain_deferred_closes(PID_B, |pid, fd| {
        if pid == PID_B && closed_len < closed.len() {
            closed[closed_len] = fd;
            closed_len += 1;
        }
    }) else {
        return false;
    };
    drained == 3 && closed_len == 3 && closed[..3] == [100, 101, 102]
}

fn test_freeze_and_sg(ctx: &mut BinderContext) -> bool {
    const PID_CLIENT: i32 = 60;
    const PID_SVC: i32 = 70;
    if ctx.register_process(PID_CLIENT).is_err() || ctx.register_process(PID_SVC).is_err() {
        return false;
    }
    if ctx.set_mmap_arena(PID_SVC, 0x7000_0000, 16 * 1024).is_err()
        || ctx.set_mmap_arena(PID_CLIENT, 0x8000_0000, 16 * 1024).is_err()
    {
        return false;
    }
    let Ok(svc_node) = ctx.create_node(PID_SVC, 0x9000, 0x9001, 0) else {
        return false;
    };
    let Ok(h_svc) = ctx.create_ref(PID_CLIENT, svc_node) else {
        return false;
    };

    // Freeze target service.
    if ctx
        .freeze_process(BinderFreezeInfo {
            pid: PID_SVC as u32,
            enable: 1,
            timeout_ms: 0,
        })
        .is_err()
    {
        return false;
    }

    // Sync transaction must be rejected with Frozen and queue BR_FROZEN_REPLY.
    let sync_txn = BinderTransactionData {
        target: u64::from(h_svc),
        code: 5,
        flags: 0,
        data_size: 16,
        ..BinderTransactionData::default()
    };
    if ctx.send_transaction(PID_CLIENT, 1000, sync_txn, None) != Err(BinderError::Frozen) {
        return false;
    }
    let mut rbuf = [0u8; 160];
    let Ok((_, rc)) = ctx.process_write_read(PID_CLIENT, &[], &mut rbuf) else {
        return false;
    };
    if rc != 4 || u32::from_le_bytes([rbuf[0], rbuf[1], rbuf[2], rbuf[3]]) != BR_FROZEN_REPLY {
        return false;
    }

    // One-way transaction must be queued while frozen with async_recv = true.
    let async_txn = BinderTransactionData {
        target: u64::from(h_svc),
        code: 6,
        flags: TF_ONE_WAY,
        data_size: 16,
        ..BinderTransactionData::default()
    };
    if ctx
        .send_transaction(PID_CLIENT, 1000, async_txn, None)
        .is_err()
    {
        return false;
    }
    let Ok(info) = ctx.get_frozen_info(PID_SVC as u32) else {
        return false;
    };
    if info.sync_recv != 1 || info.async_recv != 1 {
        return false;
    }
    if ctx
        .proc_state(PID_SVC)
        .map(|p| p.freeze.pending_async_count)
        != Some(1)
    {
        return false;
    }

    // Unfreeze restores sync delivery and supports BC_TRANSACTION_SG + BC_REPLY_SG.
    if ctx
        .freeze_process(BinderFreezeInfo {
            pid: PID_SVC as u32,
            enable: 0,
            timeout_ms: 0,
        })
        .is_err()
    {
        return false;
    }
    let sg_txn = BinderTransactionDataSg {
        transaction_data: BinderTransactionData {
            target: u64::from(h_svc),
            code: 7,
            flags: TF_CLEAR_BUF,
            data_size: 16,
            offsets_size: 8,
            ..BinderTransactionData::default()
        },
        buffers_size: 64,
    };
    let txn_sz = core::mem::size_of::<BinderTransactionData>();
    let mut wbuf = [0u8; 128];
    wbuf[0..4].copy_from_slice(&BC_TRANSACTION_SG.to_le_bytes());
    write_txn_data_le(&sg_txn.transaction_data, &mut wbuf[4..4 + txn_sz]);
    wbuf[4 + txn_sz..4 + txn_sz + 8].copy_from_slice(&sg_txn.buffers_size.to_le_bytes());
    if ctx
        .process_write_read(PID_CLIENT, &wbuf[..4 + txn_sz + 8], &mut rbuf)
        .is_err()
    {
        return false;
    }
    if ctx
        .proc_state(PID_SVC)
        .map(|p| p.active_allocation_count())
        != Some(2)
    {
        return false;
    }
    // Reply with BC_REPLY_SG and free a tracked buffer.
    let sg_reply = BinderTransactionDataSg {
        transaction_data: BinderTransactionData {
            code: 0,
            flags: TF_STATUS_CODE,
            data_size: 8,
            ..BinderTransactionData::default()
        },
        buffers_size: 16,
    };
    let mut wp = 0usize;
    wbuf[wp..wp + 4].copy_from_slice(&BC_FREE_BUFFER.to_le_bytes());
    wp += 4;
    wbuf[wp..wp + 8].copy_from_slice(&0x7000_0000u64.to_le_bytes());
    wp += 8;
    wbuf[wp..wp + 4].copy_from_slice(&BC_REPLY_SG.to_le_bytes());
    wp += 4;
    write_txn_data_le(&sg_reply.transaction_data, &mut wbuf[wp..wp + txn_sz]);
    wp += txn_sz;
    wbuf[wp..wp + 8].copy_from_slice(&sg_reply.buffers_size.to_le_bytes());
    wp += 8;
    if ctx.process_write_read(PID_SVC, &wbuf[..wp], &mut rbuf).is_err() {
        return false;
    }
    ctx.proc_state(PID_SVC)
        .is_some_and(|p| p.active_allocation_count() == 1)
}

fn test_arena_pmm_copy_and_lifecycle(ctx: &mut BinderContext, mock_pool: &mut MockFramePool) -> bool {
    const PID_OWNER: i32 = 80;
    const PID_SUB: i32 = 81;
    const PA0: u64 = 0x1000_0000;
    const PA1: u64 = 0x2000_0000;
    const SENDER_DATA_VA: u64 = 0x4000_0000;
    const SENDER_OFFS_VA: u64 = 0x4001_0000;

    // 1. Aligned layout never puts `data_offsets` inside alignment padding.
    let Ok((off_pos, total_sz)) = Allocation::aligned_layout(13, 8, 0) else {
        return false;
    };
    if off_pos != 16 || total_sz != 24 {
        return false;
    }
    let Ok((off_pos2, total_sz2)) = Allocation::aligned_layout(1, 8, 3) else {
        return false;
    };
    if off_pos2 != 8 || total_sz2 != 24 {
        return false;
    }

    // 2. Per-PID open_count, waiter_tid, and remove_thread.
    if ctx.inc_open(PID_OWNER) != Ok(1)
        || ctx.inc_open(PID_OWNER) != Ok(2)
        || ctx.dec_open(PID_OWNER) != 1
        || ctx.inc_open(PID_SUB) != Ok(1)
    {
        return false;
    }
    if ctx.set_mmap_arena(PID_OWNER, 0x9000_0000, 2 * PAGE_SIZE).is_err()
        || ctx.set_mmap_arena(PID_SUB, 0xA000_0000, 2 * PAGE_SIZE).is_err()
    {
        return false;
    }
    if let Some(p) = ctx.proc_state_mut(PID_SUB) {
        if p.ensure_thread(501).is_err() {
            return false;
        }
        p.page_range.attach_page(0, PA0);
        p.page_range.attach_page(1, PA1);
        if p.page_range.page_phys(0) != Some(PA0) || p.page_range.page_phys(1) != Some(PA1) {
            return false;
        }
    } else {
        return false;
    }
    if !ctx.remove_thread(PID_SUB, 501) || ctx.remove_thread(PID_SUB, 501) {
        return false;
    }

    // Reset mock backing frames.
    mock_pool.frames[0].fill(0);
    mock_pool.frames[1].fill(0);
    let pool = core::cell::RefCell::new(mock_pool);

    let pa_to_idx = |pa: u64| -> usize { usize::from(pa != PA0) };
    let write_mock_pa = |pa: u64, off: usize, src: &[u8]| {
        let idx = pa_to_idx(pa);
        pool.borrow_mut().frames[idx][off..off + src.len()].copy_from_slice(src);
    };
    let read_mock_pa = |pa: u64, off: usize, dst: &mut [u8]| {
        let idx = pa_to_idx(pa);
        dst.copy_from_slice(&pool.borrow().frames[idx][off..off + dst.len()]);
    };

    // 3. Scattered 4 KiB PMM page write_bytes / read_bytes crossing page boundary.
    let pattern: [u8; 32] = [0x5A; 32];
    if let Some(p) = ctx.proc_state(PID_SUB) {
        if p.page_range
            .write_bytes(PAGE_SIZE - 16, &pattern, write_mock_pa)
            .is_err()
        {
            return false;
        }
        let mut readback = [0u8; 32];
        if p.page_range
            .read_bytes(PAGE_SIZE - 16, &mut readback, read_mock_pa)
            .is_err()
        {
            return false;
        }
        if readback != pattern {
            return false;
        }
    } else {
        return false;
    }

    // 4. `copy_txn_payload_to_arena` with unaligned data_size (29 bytes = 24-byte FlatBinderObject + 5 pad)
    //    verifying 8-byte aligned `data_offsets`, in-place translation, and untouched sender buffer.
    let orig_obj = FlatBinderObject {
        hdr: BinderObjectHeader {
            obj_type: BINDER_TYPE_BINDER,
        },
        flags: FLAT_BINDER_FLAG_ACCEPTS_FDS,
        binder_or_handle: 0x1122_3344_5566_7788,
        cookie: 0xABCD_EF01,
    };
    let mut sender_data = [0u8; 29];
    write_flat_obj_le(&orig_obj, &mut sender_data[0..24]);
    sender_data[24..29].copy_from_slice(b"HELLO");
    let sender_data_snapshot = sender_data;
    let sender_offsets: [u8; 8] = 0u64.to_le_bytes();

    let mut txn_data = BinderTransactionData {
        data_size: sender_data.len() as u64,
        offsets_size: sender_offsets.len() as u64,
        data_buffer: SENDER_DATA_VA,
        data_offsets: SENDER_OFFS_VA,
        flags: TF_CLEAR_BUF,
        ..BinderTransactionData::default()
    };

    let Ok(alloc) = ctx.copy_txn_payload_to_arena(
        PID_OWNER,
        PID_SUB,
        &mut txn_data,
        0,
        ArenaCopyOps {
            read_sender: |addr: u64, dst: &mut [u8]| {
                if addr >= SENDER_DATA_VA
                    && addr + dst.len() as u64 <= SENDER_DATA_VA + sender_data.len() as u64
                {
                    let start = (addr - SENDER_DATA_VA) as usize;
                    dst.copy_from_slice(&sender_data[start..start + dst.len()]);
                    Ok(())
                } else if addr >= SENDER_OFFS_VA
                    && addr + dst.len() as u64 <= SENDER_OFFS_VA + sender_offsets.len() as u64
                {
                    let start = (addr - SENDER_OFFS_VA) as usize;
                    dst.copy_from_slice(&sender_offsets[start..start + dst.len()]);
                    Ok(())
                } else {
                    Err(BinderError::BufferOutOfBounds)
                }
            },
            write_pa: write_mock_pa,
            read_pa: read_mock_pa,
            dup_fd: |_from: i32, fd: i32| Ok(fd + 10),
        },
    ) else {
        return false;
    };

    // Sender buffer MUST remain untouched.
    if sender_data != sender_data_snapshot {
        return false;
    }
    // `offsets_offset` must be aligned up to 32 (8-byte aligned from data_size = 29).
    if alloc.data_size != 29
        || alloc.offsets_offset != 32
        || alloc.size != 40
        || txn_data.data_buffer != alloc.user_ptr
        || txn_data.data_offsets != alloc.user_ptr + 32
        || (txn_data.data_offsets % 8) != 0
    {
        return false;
    }
    // Receiver's PMM copy MUST contain a translated BINDER_TYPE_HANDLE.
    let (rx_obj, tail_ok) = {
        let pool = pool.borrow();
        (
            read_unaligned_le::<FlatBinderObject>(&pool.frames[0][alloc.offset..alloc.offset + 24]),
            &pool.frames[0][alloc.offset + 24..alloc.offset + 29] == b"HELLO",
        )
    };
    if rx_obj.hdr.obj_type != BINDER_TYPE_HANDLE || rx_obj.binder_or_handle == 0 || !tail_ok {
        return false;
    }

    // 5. `BC_FREE_BUFFER` with `clear_on_free` zeroes PMM bytes and marks page shrinkable;
    //    `reclaim_shrinkable_with` frees the real PA!
    let mut freed_pas = [0u64; 4];
    let mut freed_len = 0usize;
    let Ok(freed_alloc) = ctx.free_proc_buffer_with_zero(PID_SUB, alloc.user_ptr, |pa, off, len| {
        let idx = pa_to_idx(pa);
        pool.borrow_mut().frames[idx][off..off + len].fill(0);
    }) else {
        return false;
    };
    let zeroed_ok = pool.borrow().frames[0][alloc.offset..alloc.offset + alloc.size]
        .iter()
        .all(|&b| b == 0);
    if !freed_alloc.clear_on_free || !zeroed_ok {
        return false;
    }
    if let Some(p) = ctx.proc_state_mut(PID_SUB) {
        let reclaimed = p.page_range.reclaim_shrinkable_with(4, |pa| {
            if freed_len < freed_pas.len() {
                freed_pas[freed_len] = pa;
                freed_len += 1;
            }
            true
        });
        if reclaimed != 1 || freed_len != 1 || freed_pas[0] != PA0 {
            return false;
        }
        if p.page_range.page_phys(0).is_some() || p.page_range.page_phys(1) != Some(PA1) {
            return false;
        }
    } else {
        return false;
    }

    // 6. `unregister_process_free_pages` frees owner's real PAs, delivers BR_DEAD_BINDER,
    //    and collects deduplicated subscriber `waiter_tid`s.
    verify_unregister_free_pages(ctx, PID_OWNER, PID_SUB)
}

fn verify_unregister_free_pages(ctx: &mut BinderContext, pid_owner: i32, pid_sub: i32) -> bool {
    const OWNER_PA0: u64 = 0x3000_0000;
    const OWNER_PA1: u64 = 0x4000_0000;
    if let Some(p) = ctx.proc_state_mut(pid_owner) {
        p.page_range.attach_page(0, OWNER_PA0);
        p.page_range.attach_page(1, OWNER_PA1);
    }
    let Ok(owner_node) = ctx.create_node(pid_owner, 0x7777, 0x8888, 0) else {
        return false;
    };
    let Ok(h_owner) = ctx.create_ref(pid_sub, owner_node) else {
        return false;
    };
    if ctx
        .request_death_notification(pid_sub, h_owner, 0xBEEF_DEAD)
        .is_err()
    {
        return false;
    }
    ctx.set_waiter(pid_sub, Some(777));
    let mut owner_freed = [0u64; 4];
    let mut owner_freed_len = 0usize;
    let mut wakes = [0u64; 4];
    let (pages_freed, wake_count) = ctx.unregister_process_free_pages(
        pid_owner,
        |pa| {
            if owner_freed_len < owner_freed.len() {
                owner_freed[owner_freed_len] = pa;
                owner_freed_len += 1;
            }
        },
        &mut wakes,
    );
    if pages_freed != 2
        || owner_freed[..2] != [OWNER_PA0, OWNER_PA1]
        || wake_count != 1
        || wakes[0] != 777
        || ctx.take_waiter(pid_sub).is_some()
        || !ctx.has_pending_work(pid_sub)
    {
        return false;
    }
    let mut saw_dead = false;
    if let Some(p) = ctx.proc_state_mut(pid_sub) {
        while let Some(ev) = p.pop_event() {
            if ev == BinderReturnEvent::DeadBinder(0xBEEF_DEAD) {
                saw_dead = true;
            }
        }
    }
    saw_dead
}

fn test_binderfs_table() -> bool {
    let mut tbl: BinderfsTable<3> = BinderfsTable::new();
    if !tbl.is_empty() || tbl.capacity() != 3 {
        return false;
    }
    let Ok((id1, name1)) = tbl.ctl_add("binder") else {
        return false;
    };
    if id1 == 0 || name1 != "binder" {
        return false;
    }
    if tbl.ctl_add("binder") != Err(BinderError::AlreadyExists) {
        return false;
    }
    if tbl.ctl_add("") != Err(BinderError::InvalidAllocation)
        || tbl.ctl_add("bad/name") != Err(BinderError::InvalidAllocation)
    {
        return false;
    }
    if tbl.ctl_add("hwbinder").is_err() {
        return false;
    }
    let mut dev = BinderfsDevice::default();
    dev.name[..9].copy_from_slice(b"vndbinder");
    let Ok(id3) = tbl.ctl_add_device(&mut dev) else {
        return false;
    };
    if dev.major == 0 || tbl.lookup_by_id(id3).map(|(n, _, _)| n) != Some("vndbinder") {
        return false;
    }
    if tbl.lookup_by_name("vndbinder").map(|(i, _, _)| i) != Some(id3) {
        return false;
    }
    tbl.ctl_add("overflow") == Err(BinderError::InstanceLimit)
}

fn test_stats_and_debug(ctx: &BinderContext) -> bool {
    let s = ctx.stats();
    if s.txns < 2
        || s.sg_txns < 2
        || s.replies < 1
        || s.oneway < 1
        || s.allocs < 3
        || s.frees < 1
        || s.peak_alloc_bytes == 0
        || s.deaths_delivered < 2
        || s.deferred_closes < 3
        || s.frozen_rejects < 1
        || s.frozen_async_queued < 1
    {
        return false;
    }
    let mut full = [0u8; 1280];
    let n = format_context_summary(ctx, &mut full);
    if n == 0 || n > full.len() {
        return false;
    }
    let Ok(text) = core::str::from_utf8(&full[..n]) else {
        return false;
    };
    if !text.contains("binder state:") || !text.contains("stats:") {
        return false;
    }
    // Truncated buffer must never panic.
    let mut tiny = [0u8; 16];
    let nt = format_context_summary(ctx, &mut tiny);
    nt == tiny.len()
}
