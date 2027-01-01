//! Self-contained host regression suite for the x86-64 `disk-root` storage
//! profile (`OverlayFs` + `Vfs` + `ProcFs` + `devtmpfs` + `SyncTarget` +
//! `KernelSyscallRuntime`), covering the three-cold-boot persistence sequence
//! and media-failure scenarios from `tools/testing/test-x86_64-storage.py`.

mod harness;
mod image;

use harness::{mount_raw_root, DiskRootSession};
use image::{build_disk_root_iso, expected_dash_bytes, OpticalDisc, SaveDisk, INITIAL_HOSTNAME, LAYERS};
use rusnux_arch::abi::fcntl::{O_RDONLY, O_WRONLY};
use rusnux_block::StorageError;
use rusnux_fs::sha256::Sha256;
use rusnux_overlayfs::{Error as OverlayError, Open, OVERLAYFS_SUPER_MAGIC};
use rusnux_uapi::errno::Errno;

const PROC_SUPER_MAGIC: i64 = 0x9fa0;
const LARGE_LEN: usize = 9000;
const LARGE_MTIME: i64 = 123_456;
const EXPECTED_MOUNTINFO: &str = "\
1 0 0:1 / / rw - overlay overlay rw,lowerdir=adrv.sfs:puppy.sfs,upperdir=sata0.2\n\
2 1 0:2 / /proc ro - proc proc ro\n\
3 1 0:3 / /dev rw - devtmpfs devtmpfs rw,nosuid,relatime\n";

fn expected_large_bytes() -> Vec<u8> {
    // Matches `/usr/bin/printf '%09000d' 1 > large` in test-x86_64-storage.py.
    let mut bytes = vec![b'0'; LARGE_LEN];
    bytes[LARGE_LEN - 1] = b'1';
    bytes
}

fn verify_pipe_and_dev_nodes(guest: &mut DiskRootSession) {
    let [rfd, wfd] = guest.pipe2(0).expect("pipe2");
    assert_eq!(guest.write_fd(wfd, b"pipe-ok\n"), Ok(8));
    let mut pipe_buf = [0u8; 16];
    let n = guest.read_fd(rfd, &mut pipe_buf).expect("read pipe");
    assert_eq!(&pipe_buf[..n], b"pipe-ok\n");
    guest.close(rfd).expect("close pipe rfd");
    guest.close(wfd).expect("close pipe wfd");

    let null_fd = guest.openat("/dev/null", O_WRONLY, 0).expect("open /dev/null");
    assert_eq!(guest.write_fd(null_fd, b"discarded\n"), Ok(10));
    guest.close(null_fd).expect("close /dev/null");

    let zero_fd = guest.openat("/dev/zero", O_RDONLY, 0).expect("open /dev/zero");
    let mut zeros = [0xffu8; 4];
    assert_eq!(guest.read_fd(zero_fd, &mut zeros), Ok(4));
    assert_eq!(zeros, [0, 0, 0, 0]);
    guest.close(zero_fd).expect("close /dev/zero");
}

fn verify_proc_and_statfs(guest: &mut DiskRootSession) {
    let mountinfo = guest
        .read_all("/proc/self/mountinfo")
        .expect("read /proc/self/mountinfo");
    assert_eq!(
        String::from_utf8(mountinfo).expect("utf8 mountinfo"),
        EXPECTED_MOUNTINFO
    );

    let proc_sf = guest.statfs("/proc").expect("statfs /proc");
    assert_eq!(proc_sf.f_type, PROC_SUPER_MAGIC);

    let root_sf = guest.statfs("/").expect("statfs /");
    assert_eq!(root_sf.f_type, OVERLAYFS_SUPER_MAGIC);
    assert_eq!(root_sf.f_bsize, 4096);
    let total_bytes = root_sf.f_blocks * u64::try_from(root_sf.f_bsize).expect("positive bsize");
    assert!(
        (15_900_000..=16_800_000).contains(&total_bytes),
        "expected ~16 MiB usable bank capacity, got {total_bytes}"
    );
    assert!(root_sf.f_bfree <= root_sf.f_blocks);
    assert_eq!(root_sf.f_bavail, root_sf.f_bfree);
    assert!(root_sf.f_files > 0 && root_sf.f_ffree <= root_sf.f_files);
}

fn verify_boot1_initial_lower_state(guest: &mut DiskRootSession) {
    // Layer precedence: higher `adrv.sfs` overrides `puppy.sfs`.
    assert_eq!(
        guest.readlink("/usr/bin/sha256sum").expect("readlink sha256sum"),
        "sha256sum-FULL"
    );
    assert_eq!(
        guest.read_all("/etc/hostname").expect("read /etc/hostname"),
        INITIAL_HOSTNAME
    );
    assert!(guest.stat("/etc/issue").expect("stat /etc/issue").st_size > 0);
    assert_eq!(guest.stat("/root/phase5"), Err(Errno::ENOENT));
}

fn populate_boot1_upper_mutations(guest: &mut DiskRootSession) {
    guest.mkdir("/root/phase5", 0o755).expect("mkdir /root/phase5");
    guest.chdir("/root/phase5").expect("chdir /root/phase5");
    assert_eq!(guest.getcwd().expect("getcwd"), "/root/phase5");

    guest
        .write_new_file("state", 0o644, b"first\n")
        .expect("create state");
    guest.symlink("state", "link").expect("symlink link -> state");

    // Copy-up append on lower `/etc/hostname` and whiteout on `/etc/issue`.
    guest
        .append_file("/etc/hostname", b"copy-up\n")
        .expect("append /etc/hostname");
    assert_eq!(
        guest.read_all("/etc/hostname").expect("read copied-up hostname"),
        b"puppypc\ncopy-up\n"
    );
    guest.unlink("/etc/issue").expect("unlink /etc/issue");
    assert_eq!(guest.stat("/etc/issue"), Err(Errno::ENOENT));
    assert_eq!(guest.openat("/etc/issue", O_RDONLY, 0), Err(Errno::ENOENT));
    let etc_names = guest.readdir_names("/etc").expect("readdir /etc");
    assert!(!etc_names.iter().any(|n| n == "issue"));
    assert_eq!(
        etc_names.iter().filter(|n| n.as_str() == "hostname").count(),
        1
    );

    // Large multi-sector file + chmod 0600 + utimensat mtime 123456.
    let large = expected_large_bytes();
    guest
        .write_new_file("large", 0o644, &large)
        .expect("write large");
    guest.chmod("large", 0o600).expect("chmod 0600 large");
    guest.set_mtime("large", LARGE_MTIME).expect("utimensat large");

    // Copy executable `/bin/dash` -> `/root/phase5/shell` (mode 0755).
    let dash = guest.read_all("/bin/dash").expect("read /bin/dash");
    assert_eq!(dash, expected_dash_bytes());
    guest
        .write_new_file("shell", 0o755, &dash)
        .expect("copy /bin/dash -> shell");
    assert_eq!(guest.read_all("shell").expect("read shell"), dash);

    guest.chdir("/").expect("chdir /");
    assert_eq!(guest.getcwd().expect("getcwd /"), "/");
}

fn verify_boot1_post_mutation_state(guest: &mut DiskRootSession) {
    assert_eq!(guest.read_all("/root/phase5/state").expect("state"), b"first\n");
    assert_eq!(guest.readlink("/root/phase5/link").expect("readlink"), "state");
    let large_st = guest.stat("/root/phase5/large").expect("stat large");
    assert_eq!(large_st.st_mode & 0o7777, 0o600);
    assert_eq!(large_st.st_mtime, LARGE_MTIME);
    assert_eq!(large_st.st_size, i64::try_from(LARGE_LEN).expect("large len"));
}

fn run_boot_1(iso: &OpticalDisc, save: &SaveDisk) -> u64 {
    let mut guest = DiskRootSession::boot(iso.clone(), &LAYERS, save.clone());
    assert_eq!(guest.generation(), 0);

    verify_boot1_initial_lower_state(&mut guest);
    populate_boot1_upper_mutations(&mut guest);
    verify_pipe_and_dev_nodes(&mut guest);
    verify_proc_and_statfs(&mut guest);
    verify_boot1_post_mutation_state(&mut guest);

    guest.sync().expect("boot 1 sync");
    let gen1 = guest.generation();
    assert!(gen1 > 0, "boot 1 sync must commit generation > 0");
    gen1
}

fn run_boot_2(iso: &OpticalDisc, save: &SaveDisk, boot1_gen: u64) -> u64 {
    let mut guest = DiskRootSession::boot(iso.clone(), &LAYERS, save.clone());
    assert_eq!(guest.generation(), boot1_gen);
    assert!(guest.generation() > 0);

    // Read and append THROUGH symlink `/root/phase5/link`.
    assert_eq!(
        guest.read_all("/root/phase5/link").expect("read through link"),
        b"first\n"
    );
    guest
        .append_file("/root/phase5/link", b"second\n")
        .expect("append through link");
    assert_eq!(
        guest.read_all("/root/phase5/state").expect("read state"),
        b"first\nsecond\n"
    );
    assert_eq!(
        guest.readlink("/root/phase5/link").expect("readlink after append"),
        "state"
    );
    assert_eq!(
        guest.lstat("/root/phase5/link").expect("lstat link").st_mode & 0o170_000,
        0o120_000
    );

    // Rename `/root/phase5/large` -> `/root/phase5/block`.
    guest
        .rename("/root/phase5/large", "/root/phase5/block")
        .expect("rename large -> block");
    assert_eq!(guest.stat("/root/phase5/large"), Err(Errno::ENOENT));

    // Verify copy-up, whiteout, renamed metadata, and executable copy.
    assert_eq!(
        guest.read_all("/etc/hostname").expect("hostname"),
        b"puppypc\ncopy-up\n"
    );
    assert_eq!(guest.stat("/etc/issue"), Err(Errno::ENOENT));
    let block_st = guest.stat("/root/phase5/block").expect("stat block");
    assert_eq!(block_st.st_mode & 0o7777, 0o600);
    assert_eq!(block_st.st_mtime, LARGE_MTIME);
    assert_eq!(block_st.st_size, i64::try_from(LARGE_LEN).expect("large len"));
    assert_eq!(
        guest.read_all("/root/phase5/shell").expect("shell"),
        expected_dash_bytes()
    );

    // Exercise `fsync(2)` on an open file descriptor (and `EBADF` on invalid fd).
    assert_eq!(guest.fsync(-1), Err(Errno::EBADF));
    let fd = guest
        .openat("/root/phase5/state", O_RDONLY, 0)
        .expect("open state for fsync");
    guest.fsync(fd).expect("fsync commits dirty checkpoint");
    guest.close(fd).expect("close state");
    guest.sync().expect("idempotent boot 2 sync");

    let gen2 = guest.generation();
    assert!(gen2 > boot1_gen, "boot 2 must advance generation");
    gen2
}

fn run_boot_3(iso: &OpticalDisc, save: &SaveDisk, boot2_gen: u64) {
    let mut guest = DiskRootSession::boot(iso.clone(), &LAYERS, save.clone());
    assert_eq!(guest.generation(), boot2_gen);

    assert_eq!(guest.stat("/root/phase5/large"), Err(Errno::ENOENT));

    let mut entries = guest
        .readdir_names("/root/phase5")
        .expect("readdir /root/phase5");
    entries.sort();
    assert_eq!(entries, vec!["block", "link", "shell", "state"]);

    assert_eq!(
        guest.read_all("/root/phase5/link").expect("read link"),
        b"first\nsecond\n"
    );
    assert_eq!(guest.readlink("/root/phase5/link").expect("readlink"), "state");

    let block_st = guest.stat("/root/phase5/block").expect("stat block");
    assert_eq!(block_st.st_mode & 0o7777, 0o600);
    assert_eq!(block_st.st_mtime, LARGE_MTIME);
    assert_eq!(block_st.st_size, i64::try_from(LARGE_LEN).expect("large len"));
    assert_eq!(
        guest.read_all("/root/phase5/block").expect("read block"),
        expected_large_bytes()
    );

    let dash = guest.read_all("/bin/dash").expect("read /bin/dash");
    let shell = guest.read_all("/root/phase5/shell").expect("read shell");
    let shell_st = guest.stat("/root/phase5/shell").expect("stat shell");
    assert_eq!(shell_st.st_mode & 0o7777, 0o755);
    assert_eq!(shell, dash);
    assert_eq!(Sha256::digest(&shell), Sha256::digest(&dash));

    assert_eq!(
        guest.read_all("/etc/hostname").expect("hostname"),
        b"puppypc\ncopy-up\n"
    );
    assert_eq!(guest.stat("/etc/issue"), Err(Errno::ENOENT));
    let etc_names = guest.readdir_names("/etc").expect("readdir /etc");
    assert!(!etc_names.iter().any(|n| n == "issue"));
}

#[test]
fn three_cold_boots_overlay_persistence_and_vfs() {
    let iso = build_disk_root_iso();
    let iso_before = iso.snapshot();

    // Lower-only mount resolves `/usr/bin/sha256sum` to `/bin/busybox`.
    {
        let mut lower_only =
            DiskRootSession::boot(iso.clone(), &LAYERS[1..], SaveDisk::new_provisioned());
        assert_eq!(
            lower_only
                .readlink("/usr/bin/sha256sum")
                .expect("lower-only sha256sum"),
            "/bin/busybox"
        );
    }

    let save = SaveDisk::new_provisioned();
    let gen1 = run_boot_1(&iso, &save);
    let gen2 = run_boot_2(&iso, &save, gen1);
    assert!(gen2 > gen1);
    run_boot_3(&iso, &save, gen2);

    assert_eq!(
        iso.snapshot(),
        iso_before,
        "optical ISO bytes must remain 100% immutable across all boots"
    );
}

#[test]
fn reject_foreign_unmarked_disk_without_modifying_bytes() {
    let iso = build_disk_root_iso();
    let foreign = SaveDisk::new_provisioned();
    foreign.overwrite_at(0, b"UNRELATED-MEDIA!");
    foreign.clear_writes();
    let before = foreign.snapshot();

    let err = DiskRootSession::try_boot(iso, &LAYERS, foreign.clone())
        .err()
        .expect("foreign disk must be rejected");
    assert_eq!(err, OverlayError::Unmarked);
    assert_eq!(foreign.write_count(), 0);
    assert_eq!(foreign.snapshot(), before);
}

fn build_two_bank_save(iso: &OpticalDisc) -> (SaveDisk, (u64, usize), (u64, usize)) {
    let save = SaveDisk::new_provisioned();
    let gen1 = run_boot_1(iso, &save);
    let _gen2 = run_boot_2(iso, &save, gen1);
    let banks = save.committed_banks();
    assert_eq!(banks.len(), 2, "expected two committed RXLAYER1 banks");
    assert!(banks[0].0 < banks[1].0);
    (save, banks[0], banks[1])
}

fn assert_recovered_boot1_state(guest: &mut DiskRootSession, older_gen: u64) {
    assert_eq!(guest.generation(), older_gen);
    assert_eq!(
        guest.read_all("/etc/hostname").expect("hostname"),
        b"puppypc\ncopy-up\n"
    );
    assert_eq!(guest.stat("/etc/issue"), Err(Errno::ENOENT));
    let etc_names = guest.readdir_names("/etc").expect("readdir /etc");
    assert!(!etc_names.iter().any(|n| n == "issue"));

    // Boot 1 state survives while Boot 2 mutations (`second\n`, rename) roll back.
    assert_eq!(
        guest.read_all("/root/phase5/state").expect("state"),
        b"first\n"
    );
    assert_eq!(
        guest.read_all("/root/phase5/link").expect("link"),
        b"first\n"
    );
    let large_st = guest.stat("/root/phase5/large").expect("large restored");
    assert_eq!(large_st.st_mode & 0o7777, 0o600);
    assert_eq!(large_st.st_mtime, LARGE_MTIME);
    assert_eq!(large_st.st_size, i64::try_from(LARGE_LEN).expect("large len"));
    assert_eq!(guest.stat("/root/phase5/block"), Err(Errno::ENOENT));
    assert_eq!(
        guest.read_all("/root/phase5/shell").expect("shell"),
        expected_dash_bytes()
    );
}

#[test]
fn recover_older_bank_when_newest_payload_is_damaged() {
    let iso = build_disk_root_iso();
    let (save, older, newer) = build_two_bank_save(&iso);

    let damaged = save.clone_bytes();
    damaged.corrupt_bank_payload_bit(newer.1);
    damaged.clear_writes();
    let before = damaged.snapshot();

    {
        let mut guest = DiskRootSession::boot(iso, &LAYERS, damaged.clone());
        assert_recovered_boot1_state(&mut guest, older.0);
    }

    assert_eq!(damaged.write_count(), 0);
    assert_eq!(
        damaged.snapshot(),
        before,
        "read-only recovery must leave damaged disk evidence untouched"
    );
}

#[test]
fn recover_older_bank_when_newest_header_is_damaged() {
    let iso = build_disk_root_iso();
    let (save, older, newer) = build_two_bank_save(&iso);

    let damaged = save.clone_bytes();
    damaged.corrupt_bank_header_bit(newer.1);
    damaged.clear_writes();
    let before = damaged.snapshot();

    {
        let mut guest = DiskRootSession::boot(iso, &LAYERS, damaged.clone());
        assert_recovered_boot1_state(&mut guest, older.0);
    }

    assert_eq!(damaged.write_count(), 0);
    assert_eq!(damaged.snapshot(), before);
}

#[test]
fn reject_when_both_banks_are_corrupt_without_modifying_bytes() {
    let iso = build_disk_root_iso();
    let (save, older, newer) = build_two_bank_save(&iso);

    let damaged = save.clone_bytes();
    damaged.corrupt_bank_payload_bit(newer.1);
    damaged.corrupt_bank_header_bit(older.1);
    damaged.clear_writes();
    let before = damaged.snapshot();

    let err = DiskRootSession::try_boot(iso, &LAYERS, damaged.clone())
        .err()
        .expect("corrupt dual-bank disk must be rejected");
    assert_eq!(err, OverlayError::Corrupt);
    assert_eq!(damaged.write_count(), 0);
    assert_eq!(damaged.snapshot(), before);
}

#[test]
fn reject_wrong_lower_image_without_modifying_bytes() {
    let iso = build_disk_root_iso();
    let save = SaveDisk::new_provisioned();
    let _gen1 = run_boot_1(&iso, &save);
    save.clear_writes();
    let before = save.snapshot();

    let reversed = [LAYERS[1], LAYERS[0]];
    let err_rev = DiskRootSession::try_boot(iso.clone(), &reversed, save.clone())
        .err()
        .expect("reversed layer order must be rejected");
    assert_eq!(err_rev, OverlayError::WrongImage);
    assert_eq!(save.write_count(), 0);
    assert_eq!(save.snapshot(), before);

    let err_subset = DiskRootSession::try_boot(iso, &LAYERS[1..], save.clone())
        .err()
        .expect("different lower layer subset must be rejected");
    assert_eq!(err_subset, OverlayError::WrongImage);
    assert_eq!(save.write_count(), 0);
    assert_eq!(save.snapshot(), before);
}

#[test]
fn mid_commit_io_error_preserves_last_committed_generation() {
    let iso = build_disk_root_iso();
    let save = SaveDisk::new_provisioned();
    let gen1 = run_boot_1(&iso, &save);

    // Boot 1 committed bank 0 (header LBA 1), so the next commit writes bank 1
    // (header LBA 2). Failing LBA 2 must surface EIO through `sys_sync` and
    // leave generation 1 recoverable on the next cold boot.
    {
        let mut guest = DiskRootSession::boot(iso.clone(), &LAYERS, save.clone());
        guest
            .append_file("/root/phase5/state", b"lost-on-io-err\n")
            .expect("append state before failed commit");
        save.set_fail_lba(Some(2));
        assert_eq!(guest.sync(), Err(Errno::EIO));
    }

    // Also verify the underlying `Root::sync` returns `Error::Device(CommandError)`.
    {
        let clone_disk = save.clone_bytes();
        let mut root = mount_raw_root(iso.clone(), &LAYERS, clone_disk.clone()).expect("raw mount");
        let node = root
            .open(
                "/root/phase5/state",
                Open {
                    write: true,
                    ..Open::default()
                },
            )
            .expect("open state");
        root.write(&node, 0, b"lost").expect("write state");
        clone_disk.set_fail_lba(Some(2));
        assert_eq!(
            root.sync(),
            Err(OverlayError::Device(StorageError::CommandError))
        );
    }

    save.set_fail_lba(None);
    let mut recovered = DiskRootSession::boot(iso, &LAYERS, save);
    assert_recovered_boot1_state(&mut recovered, gen1);
}
