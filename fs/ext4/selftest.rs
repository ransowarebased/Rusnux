//! In-memory self-test for the clean-room read-only `ext4` driver.
//!
//! Builds a valid 20 KiB (`block_size = 1024`) ext4 image on [`RamBlockDevice`]
//! covering superblock, BGDT (32B and 64B parser check), deleted directory entry
//! skipping, repeated/leading slashes, multi-block depth-0 extents, depth-1 extent
//! tree with an uninitialized (zero-filled) extent, legacy direct block + sparse
//! hole, fast inline symlink, and block-backed symlink.

use crate::ext4::{
    Ext4GroupDesc, Ext4Reader, Ext4Superblock, Ext4Volume, EXT4_EXTENTS_FL, EXT4_EXTENT_MAGIC,
    EXT4_FEATURE_INCOMPAT_64BIT, EXT4_FEATURE_INCOMPAT_EXTENTS, EXT4_FEATURE_INCOMPAT_FILETYPE,
    EXT4_FT_DIR, EXT4_FT_REG_FILE, EXT4_FT_SYMLINK, EXT4_ROOT_INO, EXT4_SUPER_MAGIC, S_IFDIR,
    S_IFLNK, S_IFREG,
};
use crate::{RamBlockDevice, StorageError};

const BS: usize = 1024;
const TOTAL_BLOCKS: usize = 20;
const IMG_SIZE: usize = TOTAL_BLOCKS * BS;

// Disk layout (1024-byte blocks).
const BLK_SUPER: usize = 1;
const BLK_BGDT: usize = 2;
const BLK_INODE_TBL: usize = 5; // Inodes 1..=16 occupy blocks 5..=6 (128B each).
const BLK_ROOT_DIR: usize = 7;
const BLK_SYSTEM_DIR: usize = 8;
const BLK_ETC_DIR: usize = 9;
const BLK_BUILD_PROP_0: usize = 10;
const BLK_BUILD_PROP_1: usize = 11;
const BLK_TREE_LEAF: usize = 12;
const BLK_TREE_DATA_0: usize = 13;
const BLK_TREE_UNINIT: usize = 14; // Intentionally filled with 0xAA; must read as 0x00!
const BLK_LONGLINK: usize = 15;
const BLK_LEGACY_0: usize = 16;

// Inodes.
const INO_SYSTEM: u32 = 3;
const INO_BUILD_PROP: u32 = 4;
const INO_ETC: u32 = 5;
const INO_FAST_LINK: u32 = 6;
const INO_TREE_BIN: u32 = 7;
const INO_LONG_LINK: u32 = 8;
const INO_LEGACY_TXT: u32 = 9;
const INO_REL_LINK: u32 = 10;
const INO_DIR_LINK: u32 = 11;
const INO_CHAIN_LINK: u32 = 12;
const INO_LOOP_A: u32 = 13;
const INO_LOOP_B: u32 = 14;

const BUILD_PROP_TAIL: &[u8] = b"ro.product.device=rusnux-test\nro.build.rusnux=1\n";
const FAST_LINK_TARGET: &[u8] = b"/system/build.prop";
const REL_LINK_TARGET: &[u8] = b"../system/build.prop";
const DIR_LINK_TARGET: &[u8] = b"../system";
const CHAIN_LINK_TARGET: &[u8] = b"link";
const LOOP_A_TARGET: &[u8] = b"loop_b";
const LOOP_B_TARGET: &[u8] = b"loop_a";
const LONG_LINK_TARGET: &[u8] =
    b"/system/vendor/etc/permissions/android.hardware.rusnux.xml.target";
const TREE_DATA_PREFIX: &[u8] = b"EXTENT_DEPTH1_OK";
const LEGACY_DATA: &[u8] = b"LEGACY_DIRECT_OK";

/// Build a tiny valid in-memory ext4 image and verify all read-only operations.
pub fn selftest_ext4() -> Result<(), &'static str> {
    let mut img = [0u8; IMG_SIZE];
    build_test_image(&mut img);

    // 1. Standalone 64-bit superblock + 64-byte BGDT parser check.
    verify_64bit_metadata_parsing()?;

    // 2. Mount image over RamBlockDevice and verify superblock + BGDT.
    let mut dev = RamBlockDevice::new(&mut img, BS).map_err(|_| "ext4: ramdisk init failed")?;
    let sb = Ext4Reader::probe(&mut dev, 0).map_err(|_| "ext4: superblock probe failed")?;
    if sb.magic != EXT4_SUPER_MAGIC
        || sb.block_size != BS as u32
        || !sb.has_extents()
        || sb.volume_name_str() != "rusnux_test"
    {
        return Err("ext4: superblock fields mismatch");
    }

    let mut vol = Ext4Volume::mount(&mut dev, 0).map_err(|_| "ext4: mount failed")?;
    let gd0 = vol
        .read_group_desc(0)
        .map_err(|_| "ext4: read_group_desc(0) failed")?;
    if gd0.inode_table != BLK_INODE_TBL as u64 {
        return Err("ext4: bg_inode_table mismatch");
    }

    // 3. Verify list_dir(2) finds "system" and "etc", skips deleted inode==0 entry.
    let mut found_system = false;
    let mut found_etc = false;
    let mut found_deleted = false;
    let count = vol
        .list_dir(EXT4_ROOT_INO, |e| match e.name_str() {
            "system" if e.inode == INO_SYSTEM && e.is_dir() => found_system = true,
            "etc" if e.inode == INO_ETC && e.is_dir() => found_etc = true,
            "deleted" => found_deleted = true,
            _ => {}
        })
        .map_err(|_| "ext4: list_dir(2) failed")?;
    if count != 4 || !found_system || !found_etc || found_deleted {
        return Err("ext4: root dir entries mismatch");
    }

    // 4. Verify lookup_path handles leading and repeated slashes.
    let bp_ino = vol
        .lookup_path("/system/build.prop")
        .map_err(|_| "ext4: lookup_path(/system/build.prop) failed")?;
    if bp_ino != INO_BUILD_PROP {
        return Err("ext4: build.prop inode mismatch");
    }
    let bp_ino2 = vol
        .lookup_path("///system///build.prop")
        .map_err(|_| "ext4: lookup_path repeated slashes failed")?;
    if bp_ino2 != INO_BUILD_PROP {
        return Err("ext4: repeated-slash lookup mismatch");
    }

    // 5. Verify read_file_by_path across block boundary and at partial offset.
    let expected_len = BS + BUILD_PROP_TAIL.len();
    let mut full = [0u8; BS + 64];
    let n = vol
        .read_file_by_path("/system/build.prop", 0, &mut full)
        .map_err(|_| "ext4: read build.prop failed")?;
    if n != expected_len {
        return Err("ext4: build.prop read length mismatch");
    }
    if full[0] != b'#' || full[1023] != b'Z' || &full[BS..expected_len] != BUILD_PROP_TAIL {
        return Err("ext4: build.prop content mismatch");
    }

    // Partial read straddling the 1024-byte block boundary (offset 1020, len 20).
    let mut partial = [0u8; 20];
    let pn = vol
        .read_file_by_path("/system/build.prop", 1020, &mut partial)
        .map_err(|_| "ext4: partial read failed")?;
    if pn != 20 || partial != full[1020..1040] {
        return Err("ext4: partial-offset read mismatch");
    }

    // Reading at EOF returns 0.
    let eof_n = vol
        .read_file_by_path("/system/build.prop", expected_len as u64, &mut partial)
        .map_err(|_| "ext4: EOF read failed")?;
    if eof_n != 0 {
        return Err("ext4: EOF read expected 0");
    }

    // 6. Verify depth-1 extent tree + uninitialized extent reads as zeroes.
    let mut tree_buf = [0xFFu8; 32];
    let tn = vol
        .read_file_by_path("/system/tree.bin", 0, &mut tree_buf[..TREE_DATA_PREFIX.len()])
        .map_err(|_| "ext4: read tree.bin block 0 failed")?;
    if tn != TREE_DATA_PREFIX.len() || &tree_buf[..tn] != TREE_DATA_PREFIX {
        return Err("ext4: depth-1 extent data mismatch");
    }
    let mut uninit_buf = [0xEEu8; 16];
    let un = vol
        .read_file_by_path("/system/tree.bin", BS as u64, &mut uninit_buf)
        .map_err(|_| "ext4: read tree.bin uninit extent failed")?;
    if un != uninit_buf.len() || uninit_buf.iter().any(|&b| b != 0) {
        return Err("ext4: uninitialized extent must read as zeroes");
    }

    // 7. Verify legacy direct block mapping + sparse zero block.
    let mut leg_buf = [0xEEu8; 16];
    let ln = vol
        .read_file_by_path("/system/legacy.txt", 0, &mut leg_buf)
        .map_err(|_| "ext4: read legacy.txt block 0 failed")?;
    if ln != LEGACY_DATA.len() || leg_buf != LEGACY_DATA {
        return Err("ext4: legacy direct block mismatch");
    }
    let mut sparse_buf = [0xEEu8; 16];
    let sn = vol
        .read_file_by_path("/system/legacy.txt", BS as u64, &mut sparse_buf)
        .map_err(|_| "ext4: read legacy.txt sparse block failed")?;
    if sn != sparse_buf.len() || sparse_buf.iter().any(|&b| b != 0) {
        return Err("ext4: legacy sparse block must read as zeroes");
    }

    // 8. Verify fast inline symlink and block-backed symlink.
    let link_ino = vol
        .lookup_path("/etc/link")
        .map_err(|_| "ext4: lookup_path(/etc/link) failed")?;
    let mut target = [0u8; 128];
    let tlen = vol
        .read_symlink(link_ino, &mut target)
        .map_err(|_| "ext4: read_symlink fast failed")?;
    if tlen != FAST_LINK_TARGET.len() || &target[..tlen] != FAST_LINK_TARGET {
        return Err("ext4: fast symlink target mismatch");
    }

    let long_ino = vol
        .lookup_path("/etc/longlink")
        .map_err(|_| "ext4: lookup_path(/etc/longlink) failed")?;
    let llen = vol
        .read_symlink(long_ino, &mut target)
        .map_err(|_| "ext4: read_symlink block-backed failed")?;
    if llen != LONG_LINK_TARGET.len() || &target[..llen] != LONG_LINK_TARGET {
        return Err("ext4: block-backed symlink target mismatch");
    }

    Ok(())
}

/// Phase 3 self-test covering [`Ext4Volume::read_inode_range`] (partial,
/// cross-block, EOF, sparse/uninitialized holes) and
/// [`Ext4Volume::resolve_path_follow`] (direct, root, `.`/`..`, absolute,
/// relative, intermediate directory, chained, loop rejection, buffer bounds).
pub fn selftest_ext4_phase3() -> bool {
    let mut img = [0u8; IMG_SIZE];
    build_test_image(&mut img);
    let Ok(mut dev) = RamBlockDevice::new(&mut img, BS) else {
        return false;
    };
    let Ok(mut vol) = Ext4Volume::mount(&mut dev, 0) else {
        return false;
    };

    // 1. read_inode_range: partial within block 0, cross-block, EOF, empty out.
    let Ok(bp_inode) = vol.stat_path("/system/build.prop") else {
        return false;
    };
    let mut buf = [0u8; 32];
    if vol.read_inode_range(&bp_inode, 0, &mut []) != Ok(0) {
        return false;
    }
    if vol.read_inode_range(&bp_inode, 0, &mut buf[..4]) != Ok(4) || &buf[..4] != b"#AAA" {
        return false;
    }
    if vol.read_inode_range(&bp_inode, 1020, &mut buf[..20]) != Ok(20) {
        return false;
    }
    if &buf[..4] != b"AAAZ" || buf[4..20] != BUILD_PROP_TAIL[..16] {
        return false;
    }
    if vol.read_inode_range(&bp_inode, bp_inode.size, &mut buf) != Ok(0) {
        return false;
    }
    if vol.read_inode_range(&bp_inode, bp_inode.size + 100, &mut buf) != Ok(0) {
        return false;
    }

    // Sparse hole and uninitialized extent read directly via read_inode_range.
    let Ok(legacy_inode) = vol.stat_path("/system/legacy.txt") else {
        return false;
    };
    buf.fill(0xCC);
    if vol.read_inode_range(&legacy_inode, BS as u64, &mut buf[..16]) != Ok(16)
        || buf[..16].iter().any(|&b| b != 0)
    {
        return false;
    }
    let Ok(tree_inode) = vol.stat_path("/system/tree.bin") else {
        return false;
    };
    buf.fill(0xDD);
    if vol.read_inode_range(&tree_inode, BS as u64, &mut buf[..16]) != Ok(16)
        || buf[..16].iter().any(|&b| b != 0)
    {
        return false;
    }

    // 2. resolve_path_follow cases.
    let mut path_out = [0u8; 128];
    let expect_bp = b"/system/build.prop";
    for input in [
        "/system/build.prop",
        "/system/./../etc/../system/build.prop",
        "/etc/link",
        "/etc/rellink",
        "/etc/sysdir/build.prop",
        "/etc/chain",
    ] {
        match vol.resolve_path_follow(input, 8, &mut path_out) {
            Ok((len, inode)) if &path_out[..len] == expect_bp && inode == bp_inode => {}
            _ => return false,
        }
    }

    // Root normalization.
    match vol.resolve_path_follow("/.././", 8, &mut path_out) {
        Ok((1, inode)) if path_out[0] == b'/' && inode.is_dir() => {}
        _ => return false,
    }

    // Hop limit: `/etc/chain` -> `link` -> `/system/build.prop` needs 2 hops.
    if vol.resolve_path_follow("/etc/chain", 1, &mut path_out) != Err(StorageError::InvalidPath) {
        return false;
    }
    if vol.resolve_path_follow("/etc/chain", 2, &mut path_out).is_err() {
        return false;
    }

    // Symlink loop rejected cleanly without hanging.
    if vol.resolve_path_follow("/etc/loop_a", 8, &mut path_out) != Err(StorageError::InvalidPath) {
        return false;
    }

    // BufferTooSmall and NotFound.
    let mut tiny = [0u8; 4];
    if vol.resolve_path_follow("/system/build.prop", 8, &mut tiny)
        != Err(StorageError::BufferTooSmall)
    {
        return false;
    }
    if vol.resolve_path_follow("/etc/missing", 8, &mut path_out) != Err(StorageError::NotFound) {
        return false;
    }
    true
}

fn verify_64bit_metadata_parsing() -> Result<(), &'static str> {
    let mut sb_raw = [0u8; 1024];
    put_u32(&mut sb_raw, 0x00, 128);
    put_u32(&mut sb_raw, 0x04, 4096);
    put_u32(&mut sb_raw, 0x14, 0);
    put_u32(&mut sb_raw, 0x18, 2); // 4096B blocks
    put_u32(&mut sb_raw, 0x20, 32768);
    put_u32(&mut sb_raw, 0x28, 128);
    put_u16(&mut sb_raw, 0x38, EXT4_SUPER_MAGIC);
    put_u32(&mut sb_raw, 0x4C, 1);
    put_u16(&mut sb_raw, 0x58, 256);
    put_u32(
        &mut sb_raw,
        0x60,
        EXT4_FEATURE_INCOMPAT_64BIT | EXT4_FEATURE_INCOMPAT_EXTENTS,
    );
    put_u16(&mut sb_raw, 0xFE, 64); // s_desc_size = 64
    put_u32(&mut sb_raw, 0x150, 0x0000_0002); // blocks_count_hi

    let sb = Ext4Superblock::parse(&sb_raw).map_err(|_| "ext4: 64-bit sb parse failed")?;
    if !sb.is_64bit()
        || sb.block_size != 4096
        || sb.desc_size != 64
        || sb.inode_size != 256
        || sb.blocks_count != ((2u64 << 32) | 4096)
    {
        return Err("ext4: 64-bit sb fields mismatch");
    }

    let mut gd_raw = [0u8; 64];
    put_u32(&mut gd_raw, 0x08, 0x0000_1234); // bg_inode_table_lo
    put_u32(&mut gd_raw, 0x28, 0x0000_0005); // bg_inode_table_hi
    let gd = Ext4GroupDesc::parse(&gd_raw, true).map_err(|_| "ext4: 64-bit gd parse failed")?;
    if gd.inode_table != ((5u64 << 32) | 0x1234) {
        return Err("ext4: 64-bit bg_inode_table mismatch");
    }
    Ok(())
}

fn build_test_image(img: &mut [u8; IMG_SIZE]) {
    // Superblock at block 1 (byte offset 1024).
    let sb = &mut img[BLK_SUPER * BS..(BLK_SUPER + 1) * BS];
    put_u32(sb, 0x00, 16); // inodes_count
    put_u32(sb, 0x04, TOTAL_BLOCKS as u32); // blocks_count_lo
    put_u32(sb, 0x14, 1); // first_data_block (1 for 1 KiB blocks)
    put_u32(sb, 0x18, 0); // log_block_size -> 1024B
    put_u32(sb, 0x20, 8192); // blocks_per_group
    put_u32(sb, 0x28, 16); // inodes_per_group
    put_u16(sb, 0x38, EXT4_SUPER_MAGIC);
    put_u16(sb, 0x3A, 1); // clean state
    put_u32(sb, 0x4C, 1); // dynamic rev
    put_u16(sb, 0x58, 128); // inode_size
    put_u32(
        sb,
        0x60,
        EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS,
    );
    sb[0x78..0x78 + b"rusnux_test".len()].copy_from_slice(b"rusnux_test");

    // Block Group Descriptor 0 at block 2.
    let gd = &mut img[BLK_BGDT * BS..BLK_BGDT * BS + 32];
    put_u32(gd, 0x00, 3); // block_bitmap
    put_u32(gd, 0x04, 4); // inode_bitmap
    put_u32(gd, 0x08, BLK_INODE_TBL as u32); // inode_table

    // Root directory `/` (inode 2).
    write_inode_extent_leaf(
        img,
        ExtentLeafSpec {
            inode_num: EXT4_ROOT_INO,
            mode: S_IFDIR | 0o755,
            size: BS as u32,
            logical_start: 0,
            len_blocks: 1,
            phys_start: BLK_ROOT_DIR as u64,
            initialized: true,
        },
    );
    {
        let blk = &mut img[BLK_ROOT_DIR * BS..(BLK_ROOT_DIR + 1) * BS];
        let mut off = 0;
        off += put_dirent(blk, off, EXT4_ROOT_INO, EXT4_FT_DIR, b".", false);
        off += put_dirent(blk, off, EXT4_ROOT_INO, EXT4_FT_DIR, b"..", false);
        off += put_dirent(blk, off, 0, EXT4_FT_REG_FILE, b"deleted", false); // Deleted slot!
        off += put_dirent(blk, off, INO_SYSTEM, EXT4_FT_DIR, b"system", false);
        let _ = put_dirent(blk, off, INO_ETC, EXT4_FT_DIR, b"etc", true);
    }

    // `/system` (inode 3).
    write_inode_extent_leaf(
        img,
        ExtentLeafSpec {
            inode_num: INO_SYSTEM,
            mode: S_IFDIR | 0o755,
            size: BS as u32,
            logical_start: 0,
            len_blocks: 1,
            phys_start: BLK_SYSTEM_DIR as u64,
            initialized: true,
        },
    );
    {
        let blk = &mut img[BLK_SYSTEM_DIR * BS..(BLK_SYSTEM_DIR + 1) * BS];
        let mut off = 0;
        off += put_dirent(blk, off, INO_SYSTEM, EXT4_FT_DIR, b".", false);
        off += put_dirent(blk, off, EXT4_ROOT_INO, EXT4_FT_DIR, b"..", false);
        off += put_dirent(blk, off, INO_BUILD_PROP, EXT4_FT_REG_FILE, b"build.prop", false);
        off += put_dirent(blk, off, INO_TREE_BIN, EXT4_FT_REG_FILE, b"tree.bin", false);
        let _ = put_dirent(blk, off, INO_LEGACY_TXT, EXT4_FT_REG_FILE, b"legacy.txt", true);
    }

    // `/etc` (inode 5).
    write_inode_extent_leaf(
        img,
        ExtentLeafSpec {
            inode_num: INO_ETC,
            mode: S_IFDIR | 0o755,
            size: BS as u32,
            logical_start: 0,
            len_blocks: 1,
            phys_start: BLK_ETC_DIR as u64,
            initialized: true,
        },
    );
    {
        let blk = &mut img[BLK_ETC_DIR * BS..(BLK_ETC_DIR + 1) * BS];
        let mut off = 0;
        off += put_dirent(blk, off, INO_ETC, EXT4_FT_DIR, b".", false);
        off += put_dirent(blk, off, EXT4_ROOT_INO, EXT4_FT_DIR, b"..", false);
        off += put_dirent(blk, off, INO_FAST_LINK, EXT4_FT_SYMLINK, b"link", false);
        off += put_dirent(blk, off, INO_LONG_LINK, EXT4_FT_SYMLINK, b"longlink", false);
        off += put_dirent(blk, off, INO_REL_LINK, EXT4_FT_SYMLINK, b"rellink", false);
        off += put_dirent(blk, off, INO_DIR_LINK, EXT4_FT_SYMLINK, b"sysdir", false);
        off += put_dirent(blk, off, INO_CHAIN_LINK, EXT4_FT_SYMLINK, b"chain", false);
        off += put_dirent(blk, off, INO_LOOP_A, EXT4_FT_SYMLINK, b"loop_a", false);
        let _ = put_dirent(blk, off, INO_LOOP_B, EXT4_FT_SYMLINK, b"loop_b", true);
    }

    // `/system/build.prop` (inode 4): contiguous 2-block extent across blocks 10 and 11.
    let bp_size = (BS + BUILD_PROP_TAIL.len()) as u32;
    write_inode_extent_leaf(
        img,
        ExtentLeafSpec {
            inode_num: INO_BUILD_PROP,
            mode: S_IFREG | 0o644,
            size: bp_size,
            logical_start: 0,
            len_blocks: 2,
            phys_start: BLK_BUILD_PROP_0 as u64,
            initialized: true,
        },
    );
    {
        let b0 = &mut img[BLK_BUILD_PROP_0 * BS..(BLK_BUILD_PROP_0 + 1) * BS];
        b0.fill(b'A');
        b0[0] = b'#';
        b0[1023] = b'Z';
        let b1 = &mut img[BLK_BUILD_PROP_1 * BS..BLK_BUILD_PROP_1 * BS + BUILD_PROP_TAIL.len()];
        b1.copy_from_slice(BUILD_PROP_TAIL);
    }

    // `/etc/link` (inode 6) and Phase 3 fast inline symlinks.
    for (ino_num, target) in [
        (INO_FAST_LINK, FAST_LINK_TARGET),
        (INO_REL_LINK, REL_LINK_TARGET),
        (INO_DIR_LINK, DIR_LINK_TARGET),
        (INO_CHAIN_LINK, CHAIN_LINK_TARGET),
        (INO_LOOP_A, LOOP_A_TARGET),
        (INO_LOOP_B, LOOP_B_TARGET),
    ] {
        let ino = inode_slice(img, ino_num);
        put_u16(ino, 0x00, S_IFLNK | 0o777);
        put_u32(ino, 0x04, target.len() as u32);
        put_u16(ino, 0x1A, 1);
        put_u32(ino, 0x1C, 0); // blocks_lo = 0 -> fast inline symlink
        ino[0x28..0x28 + target.len()].copy_from_slice(target);
    }

    // `/system/tree.bin` (inode 7): depth-1 extent tree with initialized block 0 and uninitialized block 1.
    {
        let ino = inode_slice(img, INO_TREE_BIN);
        put_u16(ino, 0x00, S_IFREG | 0o644);
        put_u32(ino, 0x04, (2 * BS) as u32);
        put_u16(ino, 0x1A, 1);
        put_u32(ino, 0x1C, 6);
        put_u32(ino, 0x20, EXT4_EXTENTS_FL);
        // Header (depth = 1, entries = 1, max = 4).
        put_u16(ino, 0x28, EXT4_EXTENT_MAGIC);
        put_u16(ino, 0x2A, 1);
        put_u16(ino, 0x2C, 4);
        put_u16(ino, 0x2E, 1);
        // Internal index entry -> BLK_TREE_LEAF.
        put_u32(ino, 0x34, 0); // ei_block
        put_u32(ino, 0x38, BLK_TREE_LEAF as u32); // ei_leaf_lo
        put_u16(ino, 0x3C, 0); // ei_leaf_hi

        // Leaf block at BLK_TREE_LEAF (depth = 0, entries = 2).
        let leaf = &mut img[BLK_TREE_LEAF * BS..(BLK_TREE_LEAF + 1) * BS];
        put_u16(leaf, 0x00, EXT4_EXTENT_MAGIC);
        put_u16(leaf, 0x02, 2);
        put_u16(leaf, 0x04, 84);
        put_u16(leaf, 0x06, 0);
        // Entry 0: lblock 0, len 1 (initialized), phys BLK_TREE_DATA_0.
        put_u32(leaf, 12, 0);
        put_u16(leaf, 16, 1);
        put_u16(leaf, 18, 0);
        put_u32(leaf, 20, BLK_TREE_DATA_0 as u32);
        // Entry 1: lblock 1, len 32768 + 1 (UNINITIALIZED), phys BLK_TREE_UNINIT.
        put_u32(leaf, 24, 1);
        put_u16(leaf, 28, 32768 + 1);
        put_u16(leaf, 30, 0);
        put_u32(leaf, 32, BLK_TREE_UNINIT as u32);

        img[BLK_TREE_DATA_0 * BS..BLK_TREE_DATA_0 * BS + TREE_DATA_PREFIX.len()]
            .copy_from_slice(TREE_DATA_PREFIX);
        img[BLK_TREE_UNINIT * BS..(BLK_TREE_UNINIT + 1) * BS].fill(0xAA);
    }

    // `/etc/longlink` (inode 8): block-backed symlink (> 60 bytes).
    write_inode_extent_leaf(
        img,
        ExtentLeafSpec {
            inode_num: INO_LONG_LINK,
            mode: S_IFLNK | 0o777,
            size: LONG_LINK_TARGET.len() as u32,
            logical_start: 0,
            len_blocks: 1,
            phys_start: BLK_LONGLINK as u64,
            initialized: true,
        },
    );
    img[BLK_LONGLINK * BS..BLK_LONGLINK * BS + LONG_LINK_TARGET.len()]
        .copy_from_slice(LONG_LINK_TARGET);

    // `/system/legacy.txt` (inode 9): legacy direct block pointer (no EXT4_EXTENTS_FL) + sparse hole at block 1.
    {
        let ino = inode_slice(img, INO_LEGACY_TXT);
        put_u16(ino, 0x00, S_IFREG | 0o644);
        put_u32(ino, 0x04, (2 * BS) as u32);
        put_u16(ino, 0x1A, 1);
        put_u32(ino, 0x1C, 2);
        put_u32(ino, 0x20, 0); // no EXT4_EXTENTS_FL
        put_u32(ino, 0x28, BLK_LEGACY_0 as u32); // i_block[0]
        put_u32(ino, 0x2C, 0); // i_block[1] -> sparse zero hole
        img[BLK_LEGACY_0 * BS..BLK_LEGACY_0 * BS + LEGACY_DATA.len()].copy_from_slice(LEGACY_DATA);
    }
}

fn inode_slice(img: &mut [u8], inode_num: u32) -> &mut [u8] {
    let start = BLK_INODE_TBL * BS + ((inode_num - 1) as usize) * 128;
    &mut img[start..start + 128]
}

struct ExtentLeafSpec {
    inode_num: u32,
    mode: u16,
    size: u32,
    logical_start: u32,
    len_blocks: u16,
    phys_start: u64,
    initialized: bool,
}

fn write_inode_extent_leaf(img: &mut [u8], spec: ExtentLeafSpec) {
    let ino = inode_slice(img, spec.inode_num);
    put_u16(ino, 0x00, spec.mode);
    put_u32(ino, 0x04, spec.size);
    put_u16(ino, 0x1A, 1);
    put_u32(ino, 0x1C, u32::from(spec.len_blocks) * 2);
    put_u32(ino, 0x20, EXT4_EXTENTS_FL);
    put_u16(ino, 0x28, EXT4_EXTENT_MAGIC);
    put_u16(ino, 0x2A, 1); // entries
    put_u16(ino, 0x2C, 4); // max
    put_u16(ino, 0x2E, 0); // depth = 0
    put_u32(ino, 0x34, spec.logical_start);
    let raw_len = if spec.initialized {
        spec.len_blocks
    } else {
        spec.len_blocks + 32768
    };
    put_u16(ino, 0x38, raw_len);
    put_u16(ino, 0x3A, (spec.phys_start >> 32) as u16);
    put_u32(ino, 0x3C, spec.phys_start as u32);
}

fn put_dirent(
    blk: &mut [u8],
    off: usize,
    inode: u32,
    file_type: u8,
    name: &[u8],
    is_last: bool,
) -> usize {
    let rec_len = if is_last {
        blk.len() - off
    } else {
        (8 + name.len() + 3) & !3
    };
    put_u32(blk, off, inode);
    put_u16(blk, off + 4, rec_len as u16);
    blk[off + 6] = name.len() as u8;
    blk[off + 7] = file_type;
    blk[off + 8..off + 8 + name.len()].copy_from_slice(name);
    rec_len
}

#[inline]
fn put_u16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

#[inline]
fn put_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}
