#![no_std]
//! Compatibility exports and the GPT-to-ext4 integration test.

use rusnux_block::{BlockDevice, StorageError};
pub use rusnux_block::gpt::*;

/// Hardware-free self-test verifying `scan_gpt_partitions`, `PartitionView` bounds
/// and read-only enforcement, CRC32 tamper rejection, and `probe_ext4_paths` over a
/// GPT-sliced ext4 partition.
pub fn selftest_partition_view() -> bool {
    if !test_gpt_and_view_bounds() {
        return false;
    }
    test_probe_ext4_over_partition_view()
}

#[inline(never)]
fn test_gpt_and_view_bounds() -> bool {
    use rusnux_drv_brd::RamBlockDevice;

    const BS: usize = 512;
    const SECTORS: usize = 10;
    let mut disk = [0u8; SECTORS * BS];

    write_test_gpt(
        &mut disk,
        &[("system", 4, 7), ("vendor", 8, 9)],
        SECTORS as u64,
    );

    let Ok(mut dev) = RamBlockDevice::new(&mut disk, BS) else {
        return false;
    };

    // Full scan into a 2-entry caller slice.
    let mut entries = [GptEntry::default(); 2];
    let Ok(summary) = scan_gpt_partitions_summary(&mut dev, &mut entries) else {
        return false;
    };
    if !summary.crc_ok
        || summary.live_partitions != 2
        || summary.stored_partitions != 2
        || !entries[0].name_eq("system")
        || !entries[1].name_eq("vendor")
    {
        return false;
    }

    // Smaller caller slice still verifies CRC and stores the first entry.
    let mut one = [GptEntry::default(); 1];
    let Ok(count_one) = scan_gpt_partitions(&mut dev, &mut one) else {
        return false;
    };
    if count_one != 1 || !one[0].name_eq("system") {
        return false;
    }

    // Populate unique marker bytes in "system" (LBA 4..=7) and "vendor" (LBA 8..=9).
    let mut marker = [0u8; BS];
    marker[0] = 0x5A;
    marker[BS - 1] = 0xA5;
    if dev.write_blocks(4, &marker).is_err() {
        return false;
    }
    marker[0] = 0x77;
    if dev.write_blocks(8, &marker).is_err() {
        return false;
    }

    // PartitionView translates LBAs, rejects out-of-range reads, and rejects all writes.
    {
        let Ok(mut view) = PartitionView::from_entry(&mut dev, &entries[0]) else {
            return false;
        };
        if view.start_lba() != 4 || view.sector_count() != 4 || view.block_count() != 4 {
            return false;
        }
        let mut buf = [0u8; BS];
        if view.read_blocks(0, &mut buf).is_err() || buf[0] != 0x5A || buf[BS - 1] != 0xA5 {
            return false;
        }
        if view.read_blocks(4, &mut buf) != Err(StorageError::OutOfBounds) {
            return false;
        }
        let mut two = [0u8; BS * 2];
        if view.read_blocks(3, &mut two) != Err(StorageError::OutOfBounds) {
            return false;
        }
        if view.write_blocks(0, &buf) != Err(StorageError::ReadOnly) {
            return false;
        }
    }

    // PartitionView::new rejects ranges extending past the underlying device.
    if PartitionView::new(&mut dev, 8, 4).err() != Some(StorageError::OutOfBounds) {
        return false;
    }

    // 1-bit tamper in GPT entry array must fail CRC32 check.
    disk[2 * BS + 60] ^= 0x01;
    let Ok(mut tampered_dev) = RamBlockDevice::new(&mut disk, BS) else {
        return false;
    };
    scan_gpt_partitions(&mut tampered_dev, &mut entries) == Err(StorageError::BadChecksum)
}

/// Run a boot check on a temporary GPT disk with an ext4 system partition and an empty init.
#[inline(never)]
pub fn with_ext4_test_disk(check: impl FnOnce(&mut dyn BlockDevice) -> bool) -> bool {
    use rusnux_fs::ext4::{
        EXT4_EXTENTS_FL, EXT4_EXTENT_MAGIC, EXT4_FEATURE_INCOMPAT_EXTENTS,
        EXT4_FEATURE_INCOMPAT_FILETYPE, EXT4_FT_DIR, EXT4_FT_REG_FILE, EXT4_ROOT_INO,
        EXT4_SUPER_MAGIC, S_IFDIR, S_IFREG,
    };
    use rusnux_drv_brd::RamBlockDevice;

    const SEC: usize = 512;
    const FS_BS: usize = 1024;
    // LBA 0..4: MBR + GPT hdr + GPT entries; LBA 4..20: 8 ext4 blocks of 1024B.
    const PART_START: usize = 4;
    const FS_BLOCKS: usize = 8;
    const TOTAL_SECS: usize = PART_START + FS_BLOCKS * 2;
    let mut disk = [0u8; TOTAL_SECS * SEC];

    write_test_gpt(
        &mut disk,
        &[("system", PART_START as u64, (TOTAL_SECS - 1) as u64)],
        TOTAL_SECS as u64,
    );

    let fs = &mut disk[PART_START * SEC..];
    // Block 1: superblock.
    let sb = &mut fs[FS_BS..2 * FS_BS];
    sb[0x00..0x04].copy_from_slice(&8u32.to_le_bytes()); // inodes_count
    sb[0x04..0x08].copy_from_slice(&(FS_BLOCKS as u32).to_le_bytes()); // blocks_count
    sb[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // first_data_block
    sb[0x18..0x1C].copy_from_slice(&0u32.to_le_bytes()); // 1024B blocks
    sb[0x20..0x24].copy_from_slice(&8192u32.to_le_bytes()); // blocks_per_group
    sb[0x28..0x2C].copy_from_slice(&8u32.to_le_bytes()); // inodes_per_group
    sb[0x38..0x3A].copy_from_slice(&EXT4_SUPER_MAGIC.to_le_bytes());
    sb[0x4C..0x50].copy_from_slice(&1u32.to_le_bytes()); // dynamic rev
    sb[0x58..0x5A].copy_from_slice(&128u16.to_le_bytes()); // inode_size
    let incompat = EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS;
    sb[0x60..0x64].copy_from_slice(&incompat.to_le_bytes());

    // Block 2: BGDT (inode_table = block 3).
    fs[2 * FS_BS + 8..2 * FS_BS + 12].copy_from_slice(&3u32.to_le_bytes());

    // Helper for 1-block leaf extent inodes inside inode table at block 3.
    let write_ino = |fs: &mut [u8], ino_num: u32, mode: u16, size: u32, data_blk: u32| {
        let base = 3 * FS_BS + (ino_num as usize - 1) * 128;
        let ino = &mut fs[base..base + 128];
        ino[0x00..0x02].copy_from_slice(&mode.to_le_bytes());
        ino[0x04..0x08].copy_from_slice(&size.to_le_bytes());
        ino[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes());
        ino[0x1C..0x20].copy_from_slice(&2u32.to_le_bytes());
        ino[0x20..0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
        ino[0x28..0x2A].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
        ino[0x2A..0x2C].copy_from_slice(&1u16.to_le_bytes());
        ino[0x2C..0x2E].copy_from_slice(&4u16.to_le_bytes());
        ino[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes());
        ino[0x3C..0x40].copy_from_slice(&data_blk.to_le_bytes());
    };
    let put_de = |blk: &mut [u8], off: usize, ino: u32, ft: u8, name: &[u8], last: bool| -> usize {
        let rec_len = if last {
            blk.len() - off
        } else {
            (8 + name.len() + 3) & !3
        };
        blk[off..off + 4].copy_from_slice(&ino.to_le_bytes());
        blk[off + 4..off + 6].copy_from_slice(&(rec_len as u16).to_le_bytes());
        blk[off + 6] = name.len() as u8;
        blk[off + 7] = ft;
        blk[off + 8..off + 8 + name.len()].copy_from_slice(name);
        rec_len
    };

    // Inode 2: `/`, inode 3: `/rootfs`, inode 4: `/rootfs/bin`, inode 5: `/rootfs/bin/init`, inode 6: `/rootfs/config.txt`.
    write_ino(fs, EXT4_ROOT_INO, S_IFDIR | 0o755, FS_BS as u32, 4);
    write_ino(fs, 3, S_IFDIR | 0o755, FS_BS as u32, 5);
    write_ino(fs, 4, S_IFDIR | 0o755, FS_BS as u32, 6);
    write_ino(fs, 5, S_IFREG | 0o755, 0, 7);
    write_ino(fs, 6, S_IFREG | 0o644, 0, 7);

    // Block 4: `/` -> `.`, `..`, `rootfs`.
    {
        let blk = &mut fs[4 * FS_BS..5 * FS_BS];
        let mut off = 0;
        off += put_de(blk, off, EXT4_ROOT_INO, EXT4_FT_DIR, b".", false);
        off += put_de(blk, off, EXT4_ROOT_INO, EXT4_FT_DIR, b"..", false);
        let _ = put_de(blk, off, 3, EXT4_FT_DIR, b"rootfs", true);
    }
    // Block 5: `/rootfs` -> `.`, `..`, `bin`, `config.txt`.
    {
        let blk = &mut fs[5 * FS_BS..6 * FS_BS];
        let mut off = 0;
        off += put_de(blk, off, 3, EXT4_FT_DIR, b".", false);
        off += put_de(blk, off, EXT4_ROOT_INO, EXT4_FT_DIR, b"..", false);
        off += put_de(blk, off, 4, EXT4_FT_DIR, b"bin", false);
        let _ = put_de(blk, off, 6, EXT4_FT_REG_FILE, b"config.txt", true);
    }
    // Block 6: `/rootfs/bin` -> `.`, `..`, `init`.
    {
        let blk = &mut fs[6 * FS_BS..7 * FS_BS];
        let mut off = 0;
        off += put_de(blk, off, 4, EXT4_FT_DIR, b".", false);
        off += put_de(blk, off, 3, EXT4_FT_DIR, b"..", false);
        let _ = put_de(blk, off, 5, EXT4_FT_REG_FILE, b"init", true);
    }

    let Ok(mut dev) = RamBlockDevice::new(&mut disk, SEC) else {
        return false;
    };
    check(&mut dev)
}

fn test_probe_ext4_over_partition_view() -> bool {
    use rusnux_fs::ext4::{probe_ext4_paths, EXT4_FT_DIR};
    with_ext4_test_disk(|dev| {
        let mut parts = [GptEntry::default(); 1];
        let Ok(n) = scan_gpt_partitions(dev, &mut parts) else {
            return false;
        };
        if n != 1 {
            return false;
        }
        let Ok(mut view) = PartitionView::from_entry(dev, &parts[0]) else {
            return false;
        };

        let mut saw_rootfs = false;
        let mut has_init = false;
        let mut has_cfg = false;
        let Ok(root) = probe_ext4_paths(
            &mut view,
            &["/rootfs/bin/init", "/rootfs/config.txt"],
            |name, ino, ft| {
                if name == "rootfs" && ino == 3 && ft == EXT4_FT_DIR {
                    saw_rootfs = true;
                }
            },
            |path, found| {
                if path == "/rootfs/bin/init" {
                    has_init = found;
                } else if path == "/rootfs/config.txt" {
                    has_cfg = found;
                }
            },
        ) else {
            return false;
        };

        saw_rootfs
            && root.block_size == 1024
            && root.inode_count == 8
            && root.block_count == 8
            && root.dir_entry_count == 3
            && root.matched_count == 2
            && has_init
            && has_cfg
    })
}

fn write_test_gpt(disk: &mut [u8], parts: &[(&str, u64, u64)], total_sectors: u64) {
    const BS: usize = 512;
    let num_entries = parts.len() as u32;
    let entry_size = GPT_ENTRY_MIN_SIZE;

    // Entry array at LBA 2.
    let arr_start = 2 * BS;
    for (idx, &(name, first, last)) in parts.iter().enumerate() {
        let e = &mut disk[arr_start + idx * entry_size..arr_start + (idx + 1) * entry_size];
        e[0] = 0xAA; // non-zero type GUID -> live entry
        e[16] = (idx as u8) + 1; // unique GUID
        e[32..40].copy_from_slice(&first.to_le_bytes());
        e[40..48].copy_from_slice(&last.to_le_bytes());
        for (i, b) in name.bytes().enumerate() {
            let off = 56 + i * 2;
            e[off] = b;
            e[off + 1] = 0;
        }
    }
    let arr_crc = crc32_ieee(&disk[arr_start..arr_start + parts.len() * entry_size]);

    // Header at LBA 1.
    let hdr = &mut disk[BS..BS + GPT_HEADER_MIN_SIZE];
    hdr[0..8].copy_from_slice(&GPT_SIGNATURE);
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&(GPT_HEADER_MIN_SIZE as u32).to_le_bytes());
    hdr[24..32].copy_from_slice(&1u64.to_le_bytes()); // current_lba
    hdr[32..40].copy_from_slice(&(total_sectors - 1).to_le_bytes()); // backup_lba
    hdr[40..48].copy_from_slice(&4u64.to_le_bytes()); // first_usable_lba
    hdr[48..56].copy_from_slice(&(total_sectors - 1).to_le_bytes()); // last_usable_lba
    hdr[72..80].copy_from_slice(&2u64.to_le_bytes()); // partition_entry_lba
    hdr[80..84].copy_from_slice(&num_entries.to_le_bytes());
    hdr[84..88].copy_from_slice(&(entry_size as u32).to_le_bytes());
    hdr[88..92].copy_from_slice(&arr_crc.to_le_bytes());
    let hdr_crc = crc32_ieee(&hdr[..GPT_HEADER_MIN_SIZE]);
    hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
}
