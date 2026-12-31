//! Host verification of mounted layers and persistence.
use rusnux_block::{bio::Media, BlockDevice, StorageError};
use rusnux_overlayfs::*;
use std::{
    env,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::PathBuf,
};

struct Disc(File);
impl BlockDevice for Disc {
    fn block_size(&self) -> usize {
        2048
    }
    fn block_count(&self) -> u64 {
        self.0.metadata().unwrap().len() / 2048
    }
    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> core::result::Result<(), StorageError> {
        assert_eq!(buf.len() % 2048, 0);
        self.0.seek(SeekFrom::Start(lba * 2048)).unwrap();
        self.0.read_exact(buf).unwrap();
        Ok(())
    }
    fn write_blocks(&mut self, _: u64, _: &[u8]) -> core::result::Result<(), StorageError> {
        panic!("attempted to modify optical media")
    }
}
fn disc() -> Disc {
    Disc(File::open(env::var_os("LIVE_ISO").unwrap()).unwrap())
}
fn order() -> Vec<&'static str> {
    include_str!("../../../x86_64/layers.txt").lines().collect()
}

fn mount(order: &[&str], save: Disk) -> Root<Disc, Disk> {
    try_mount(order, save).unwrap()
}
fn try_mount(order: &[&str], save: Disk) -> Result<Root<Disc, Disk>, Error> {
    let mut dev = Media::open(disc()).unwrap();
    let extents: Vec<_> = order
        .iter()
        .map(|s| rusnux_isofs::lookup(&mut dev, s).unwrap())
        .collect();
    Root::mount(dev, &extents, save)
}
#[test]
#[ignore = "requires LIVE_ISO and LIVE_FIXTURES"]
fn original_files() {
    let mut root = mount(&order(), Disk::new());
    let fixtures = PathBuf::from(env::var_os("LIVE_FIXTURES").unwrap());
    for file in [
        "usr/bin/dash",
        "usr/bin/busybox",
        "usr/bin/printf",
        "usr/bin/getconf",
        "usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
        "usr/lib/x86_64-linux-gnu/libc.so.6",
    ] {
        let original = std::fs::read(fixtures.join(file.rsplit('/').next().unwrap())).unwrap();
        let inode = root.lookup(&format!("/{file}"), true).unwrap();
        assert_eq!(inode.stat().size, original.len() as u64);
        let mut buf = vec![0; original.len() + 1];
        for (i, chunk) in buf.chunks_mut(65521).enumerate() {
            let offset = i * 65521;
            let n = root.read(&inode, offset, chunk).unwrap();
            assert_eq!(n, chunk.len().min(original.len() - offset));
            assert!(
                chunk[..n] == original[offset..offset + n],
                "different bytes in {file} at {offset}"
            );
        }
    }
    assert_eq!(
        root.lookup("/usr/bin/sha256sum", false)
            .unwrap()
            .target()
            .unwrap(),
        "sha256sum-FULL"
    );
    let mut puppy = mount(&order()[2..3], Disk::new());
    assert_eq!(
        puppy
            .lookup("/usr/bin/sha256sum", false)
            .unwrap()
            .target()
            .unwrap(),
        "/bin/busybox"
    );
    let dir = root.lookup("/usr/bin", true).unwrap();
    assert!(root.list(&dir).unwrap().iter().any(|(n, _)| n == "dash"));
    for (i, name) in order().iter().enumerate() {
        let mut one = mount(&[*name], Disk::new());
        let dir = one.lookup("/", true).unwrap();
        let top = one.list(&dir).unwrap();
        assert!(!top.is_empty(), "empty layer {i}");
    }
}

use std::{cell::RefCell, rc::Rc};

#[derive(Clone)]
struct Disk(Rc<RefCell<Backing>>);
struct Backing {
    data: Vec<u8>,
    writes: Vec<u64>,
    fail: Option<u64>,
}
impl Disk {
    fn new() -> Self {
        let mut data = vec![0; SAVE_SECTORS as usize * 512];
        data[..16].copy_from_slice(SAVE_MAGIC);
        Self(Rc::new(RefCell::new(Backing {
            data,
            writes: Vec::new(),
            fail: None,
        })))
    }
}
impl BlockDevice for Disk {
    fn block_size(&self) -> usize {
        512
    }
    fn block_count(&self) -> u64 {
        SAVE_SECTORS
    }
    fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> Result<(), StorageError> {
        let at = lba as usize * 512;
        assert_eq!(out.len() % 512, 0);
        out.copy_from_slice(&self.0.borrow().data[at..at + out.len()]);
        Ok(())
    }
    fn write_blocks(&mut self, lba: u64, data: &[u8]) -> Result<(), StorageError> {
        assert_ne!(lba, 0);
        assert_eq!(data.len() % 512, 0);
        let mut d = self.0.borrow_mut();
        if d.fail == Some(lba) {
            return Err(StorageError::CommandError);
        }
        d.writes.push(lba);
        let at = lba as usize * 512;
        d.data[at..at + data.len()].copy_from_slice(data);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), StorageError> {
        self.0.borrow_mut().writes.push(0);
        Ok(())
    }
}
fn bytes(root: &mut Root<Disc, Disk>, path: &str) -> Vec<u8> {
    let node = root.lookup(path, true).unwrap();
    root.contents(&node, 8 * 1024 * 1024).unwrap()
}
const WRITE: Open = Open {
    write: true,
    truncate: false,
    create: Some(0o640),
    no_follow: false,
    directory: false,
    exclusive: false,
};

fn verify_remount_and_unlink(root: &mut Root<Disc, Disk>) {
    assert_eq!(root.generation(), 1);
    assert_eq!(bytes(root, "/etc/hostname"), b"rusnuxc\n");
    assert_eq!(bytes(root, "/root/latest"), b"\0\0\0\0\0saved");
    assert_eq!(
        root.lookup("/root/latest", true).unwrap().stat().mode,
        FILE | 0o640
    );
    assert!(matches!(
        root.lookup("/etc/issue", true),
        Err(Error::Missing)
    ));
    assert!(matches!(
        root.lookup("/root/demo/record", true),
        Err(Error::Missing)
    ));
    let dir = root.lookup("/etc", true).unwrap();
    let names = root.list(&dir).unwrap();
    assert!(!names.iter().any(|(name, _)| name == "issue"));
    assert_eq!(
        names.iter().filter(|(name, _)| name == "hostname").count(),
        1
    );
    let held = root.lookup("/root/demo/state", true).unwrap();
    root.unlink("/root/demo/state", false).unwrap();
    assert_eq!(root.contents(&held, 100).unwrap(), b"\0\0\0\0\0saved");
    root.unlink("/root/demo", true).unwrap();
    root.sync().unwrap();
}

#[test]
#[ignore = "requires LIVE_ISO"]
fn copy_up_whiteouts_and_remount() {
    let disk = Disk::new();
    let mut root = mount(&order(), disk.clone());
    assert_eq!(root.generation(), 0);
    assert_eq!(bytes(&mut root, "/etc/hostname"), b"puppypc\n");
    let name = root.open("/etc/hostname", WRITE).unwrap();
    root.write(&name, 0, b"rusnux").unwrap();
    assert_eq!(bytes(&mut root, "/etc/hostname"), b"rusnuxc\n");
    root.unlink("/etc/issue", false).unwrap();
    root.mkdir("/root/demo", 0o700).unwrap();
    let file = root.open("/root/demo/record", WRITE).unwrap();
    root.write(&file, 5, b"saved").unwrap();
    assert_eq!(root.write(&file, usize::MAX, b"bad"), Err(Error::Limit));
    root.rename("/root/demo/record", "/root/demo/state", false)
        .unwrap();
    root.symlink("/root/latest", "./demo/state").unwrap();
    root.sync().unwrap();
    root.sync().unwrap();
    assert_eq!(&disk.0.borrow().writes, &[8, 0, 1, 0]);
    drop(root);
    let mut root = mount(&order(), disk.clone());
    verify_remount_and_unlink(&mut root);
    drop(root);
    let mut root = mount(&order(), disk);
    assert_eq!(root.generation(), 2);
    assert!(matches!(
        root.lookup("/root/latest", true),
        Err(Error::Missing)
    ));
    let mut fresh = mount(&order(), Disk::new());
    assert_eq!(bytes(&mut fresh, "/etc/hostname"), b"puppypc\n");
    assert!(fresh.lookup("/etc/issue", false).is_ok());
}
#[test]
#[ignore = "requires LIVE_ISO"]
fn failed_commit_falls_back() {
    let disk = Disk::new();
    let mut root = mount(&order(), disk.clone());
    let node = root.open("/root/save", WRITE).unwrap();
    root.write(&node, 0, b"good").unwrap();
    root.sync().unwrap();
    disk.0.borrow_mut().fail = Some(2);
    root.write(&node, 0, b"lost").unwrap();
    assert_eq!(root.sync(), Err(Error::Device(StorageError::CommandError)));
    drop(root);
    let mut root = mount(&order(), disk.clone());
    assert_eq!(bytes(&mut root, "/root/save"), b"good");
    disk.0.borrow_mut().fail = None;
    let file = root.open("/root/save", WRITE).unwrap();
    root.write(&file, 0, b"more").unwrap();
    root.sync().unwrap();
    drop(root);
    let mut root = mount(&order(), disk.clone());
    assert_eq!(bytes(&mut root, "/root/save"), b"more");
    drop(root);
    let bank = disk
        .0
        .borrow()
        .writes
        .iter()
        .copied()
        .rfind(|&n| n >= 8)
        .unwrap();
    disk.0.borrow_mut().data[bank as usize * 512 + 5] ^= 1;
    let mut recovered = mount(&order(), disk.clone());
    assert_eq!(recovered.generation(), 1);
    assert_eq!(bytes(&mut recovered, "/root/save"), b"good");
    disk.0.borrow_mut().data[512] ^= 1;
    assert!(matches!(try_mount(&order(), disk), Err(Error::Corrupt)));
}
#[test]
#[ignore = "requires LIVE_ISO"]
fn reject_wrong_disk_and_bad_links() {
    let disk = Disk::new();
    disk.0.borrow_mut().data[0] = 0;
    assert!(matches!(
        try_mount(&order(), disk.clone()),
        Err(Error::Unmarked)
    ));
    assert!(disk.0.borrow().writes.is_empty());
    disk.0.borrow_mut().data[0] = SAVE_MAGIC[0];
    let mut root = mount(&order(), disk.clone());
    root.symlink("/tmp/loop", "../tmp/loop").unwrap();
    assert!(matches!(root.lookup("/tmp/loop", true), Err(Error::Loop)));
    assert_eq!(
        root.lookup("/bin/../bin/dash", true).unwrap().path(),
        "/usr/bin/dash"
    );
    assert!(matches!(
        root.lookup("/etc/hostname/a", true),
        Err(Error::NotDir)
    ));
    root.sync().unwrap();
    assert!(matches!(
        try_mount(&order()[2..3], disk),
        Err(Error::WrongImage)
    ));
}

#[test]
#[ignore = "requires LIVE_ISO"]
fn metadata_preserves_children_and_snapshots_never_persist() {
    let disk = Disk::new();
    let mut root = mount(&order(), disk.clone());
    root.mount_snapshot(
        "/proc",
        &[
            ("self", DIR | 0o555, b""),
            ("self/mounts", FILE | 0o444, b"mounted\n"),
            ("mounts", LINK | 0o777, b"self/mounts"),
        ],
    )
    .unwrap();
    assert_eq!(bytes(&mut root, "/proc/mounts"), b"mounted\n");
    assert!(matches!(
        root.open("/proc/mounts", WRITE),
        Err(Error::ReadOnly)
    ));
    assert_eq!(root.mkdir("/proc/a", 0o777), Err(Error::ReadOnly));
    assert_eq!(root.unlink("/proc/mounts", false), Err(Error::ReadOnly));
    assert_eq!(
        root.rename("/etc/issue", "/proc/test", false),
        Err(Error::ReadOnly)
    );
    root.sync().unwrap();
    assert!(disk.0.borrow().writes.is_empty());
    let etc = root.lookup("/etc", true).unwrap();
    root.setattr(&etc, Some(0o711), Some(100)).unwrap();
    let name = root.lookup("/etc/hostname", true).unwrap();
    root.setattr(&name, Some(0o600), Some(123456)).unwrap();
    root.sync().unwrap();
    drop(root);
    let mut root = mount(&order(), disk);
    let etc = root.lookup("/etc", true).unwrap();
    assert_eq!(etc.stat().mode, DIR | 0o711);
    assert!(root.list(&etc).unwrap().iter().any(|(n, _)| n == "issue"));
    let name = root.lookup("/etc/hostname", true).unwrap();
    assert_eq!(name.stat().mtime, 123456);
    assert_eq!(name.stat().mode, FILE | 0o600);
    assert_eq!(bytes(&mut root, "/etc/hostname"), b"puppypc\n");
    assert!(matches!(
        root.lookup("/proc/mounts", true),
        Err(Error::Missing)
    ));
}

// Local test image: one directory, one 5-byte regular file and a one-entry
// ID table. Uncompressed metadata lets these tests run without the Puppy ISO.
struct Image(Vec<u8>);
impl BlockDevice for Image {
    fn block_size(&self) -> usize {
        2048
    }
    fn block_count(&self) -> u64 {
        self.0.len() as u64 / 2048
    }
    fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> Result<(), StorageError> {
        let at = lba as usize * 2048;
        assert_eq!(out.len() % 2048, 0);
        out.copy_from_slice(&self.0[at..at + out.len()]);
        Ok(())
    }
    fn write_blocks(&mut self, _: u64, _: &[u8]) -> Result<(), StorageError> {
        panic!("optical media write")
    }
}
fn both(buf: &mut [u8], pos: usize, n: u32) {
    buf[pos..pos + 4].copy_from_slice(&n.to_le_bytes());
    buf[pos + 4..pos + 8].copy_from_slice(&n.to_be_bytes());
}
fn put16(buf: &mut [u8], pos: usize, n: u16) {
    buf[pos..pos + 2].copy_from_slice(&n.to_le_bytes());
}
fn put32(buf: &mut [u8], pos: usize, n: u32) {
    buf[pos..pos + 4].copy_from_slice(&n.to_le_bytes());
}
fn small_image() -> Image {
    let mut image = vec![0; 24 * 2048];
    let pvd = &mut image[16 * 2048..17 * 2048];
    pvd[..7].copy_from_slice(b"\x01CD001\x01");
    both(pvd, 80, 24);
    put16(pvd, 128, 2048);
    pvd[130..132].copy_from_slice(&2048u16.to_be_bytes());
    pvd[156] = 34;
    both(pvd, 158, 17);
    both(pvd, 166, 2048);
    pvd[156 + 25] = 2;
    pvd[156 + 32] = 1;
    for (i, (name, content)) in [(b"ONE.SFS;1", b"first"), (b"TWO.SFS;1", b"other")]
        .iter()
        .enumerate()
    {
        let rec = &mut image[17 * 2048 + 42 * i..][..42];
        rec[0] = 42;
        rec[32] = 9;
        rec[33..].copy_from_slice(*name);
        let sector = 18 + 2 * i as u32;
        both(rec, 2, sector);
        both(rec, 10, 4096);
        let sb = &mut image[sector as usize * 2048..][..4096];
        sb[..4].copy_from_slice(b"hsqs");
        for (pos, value) in [
            (4, 2),
            (8, sector),
            (12, 4096),
            (40, 238),
            (48, 230),
            (64, 128),
            (72, 198),
        ] {
            put32(sb, pos, value);
        }
        for (pos, value) in [(20, 6), (22, 12), (26, 1), (28, 4)] {
            put16(sb, pos, value);
        }
        sb[96..101].copy_from_slice(*content);
        put16(sb, 128, 0x8044);
        let root = &mut sb[130..162];
        put16(root, 0, 1);
        put16(root, 2, 0o755);
        put32(root, 12, 1);
        put16(root, 24, 27);
        let file = &mut sb[162..198];
        put16(file, 0, 2);
        put16(file, 2, 0o644);
        put32(file, 12, 2);
        put32(file, 16, 96);
        put32(file, 20, u32::MAX);
        put32(file, 28, 5);
        put32(file, 32, 0x1000005);
        put16(sb, 198, 0x8018);
        put32(sb, 208, 1);
        put16(sb, 212, 32);
        put16(sb, 214, 1);
        put16(sb, 216, 2);
        put16(sb, 218, 3);
        sb[220..224].copy_from_slice(b"base");
        put16(sb, 224, 0x8004);
        put32(sb, 226, 42);
        put32(sb, 230, 224);
    }
    Image(image)
}

fn small_mount(disk: Disk, reverse: bool) -> Result<Root<Image, Disk>, Error> {
    let mut media = Media::open(small_image())?;
    let mut extents = [
        rusnux_isofs::lookup(&mut media, "one.sfs")?,
        rusnux_isofs::lookup(&mut media, "two.sfs")?,
    ];
    if reverse {
        extents.reverse()
    }
    Root::mount(media, &extents, disk)
}

#[test]
fn independent_layers_and_remount() {
    let save = Disk::new();
    let mut fs = small_mount(save.clone(), false).unwrap();
    let base = fs.lookup("/base", true).unwrap();
    assert_eq!(base.stat().uid, 42);
    assert_eq!(fs.contents(&base, 5).unwrap(), b"first");
    let promoted = fs.open("/base", WRITE).unwrap();
    fs.write(&promoted, 5, b"-saved").unwrap();
    assert_eq!(fs.contents(&base, 5).unwrap(), b"first");
    fs.sync().unwrap();
    drop(fs);
    let mut fs = small_mount(save.clone(), false).unwrap();
    let promoted = fs.lookup("/base", true).unwrap();
    assert_eq!(fs.contents(&promoted, 11).unwrap(), b"first-saved");
    fs.unlink("/base", false).unwrap();
    fs.sync().unwrap();
    drop(fs);
    let mut fs = small_mount(save.clone(), false).unwrap();
    let root = fs.lookup("/", true).unwrap();
    assert_eq!(fs.list(&root).unwrap(), vec![]);
    assert!(matches!(small_mount(save, true), Err(Error::WrongImage)));
    let mut other = small_mount(Disk::new(), true).unwrap();
    let base = other.lookup("/base", true).unwrap();
    assert_eq!(other.contents(&base, 5).unwrap(), b"other");
}

#[test]
fn malformed_extents_and_short_reads() {
    let mut raw = small_image();
    raw.0[17 * 2048 + 6] ^= 1;
    let mut dev = Media::open(raw).unwrap();
    assert!(matches!(
        rusnux_isofs::lookup(&mut dev, "one.sfs"),
        Err(StorageError::CorruptMetadata)
    ));
    assert_eq!(dev.read(u64::MAX, 1), Err(StorageError::CorruptMetadata));
    assert_eq!(
        dev.read(dev.size() - 1, 2),
        Err(StorageError::CorruptMetadata)
    );
    let mut raw = small_image();
    both(&mut raw.0, 17 * 2048 + 2, 23);
    assert!(matches!(
        rusnux_isofs::lookup(&mut Media::open(raw).unwrap(), "one.sfs"),
        Err(StorageError::CorruptMetadata)
    ));
    let mut raw = small_image();
    put32(&mut raw.0, 18 * 2048 + 40, 4097);
    let mut dev = Media::open(raw).unwrap();
    let extent = rusnux_isofs::lookup(&mut dev, "one.sfs").unwrap();
    assert!(matches!(
        Root::mount(dev, &[extent], Disk::new()),
        Err(Error::Corrupt)
    ));
}

#[test]
fn marked_save_only_and_capacity_limits() {
    let disk = Disk::new();
    disk.0.borrow_mut().data[16] = 1;
    assert!(matches!(
        small_mount(disk.clone(), false),
        Err(Error::Unmarked)
    ));
    assert!(disk.0.borrow().writes.is_empty());
    disk.0.borrow_mut().data[16] = 0;
    let mut fs = small_mount(disk.clone(), false).unwrap();
    let a = fs.open("/a", WRITE).unwrap();
    fs.truncate(&a, 8 << 20).unwrap();
    assert_eq!(fs.write(&a, 8 << 20, b"1"), Err(Error::Limit));
    let b = fs.open("/b", WRITE).unwrap();
    assert_eq!(fs.truncate(&b, 8 << 20), Err(Error::NoSpace));
    assert_eq!(b.stat().size, 0);
    fs.truncate(&a, 1).unwrap();
    fs.write(&a, 0, b"X").unwrap();
    fs.sync().unwrap();
    disk.0.borrow_mut().fail = Some(2);
    fs.write(&a, 0, b"Y").unwrap();
    assert!(matches!(
        fs.sync(),
        Err(Error::Device(StorageError::CommandError))
    ));
    drop(fs);
    let mut fs = small_mount(disk, false).unwrap();
    let a = fs.lookup("/a", true).unwrap();
    assert_eq!(fs.contents(&a, 1).unwrap(), b"X");
}
