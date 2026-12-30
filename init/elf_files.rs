//! Read the initial executable and its interpreter through an ext4 partition view.
//! The normal ELF parser validates both files, including headers outside the first page.

use rusnux_arch_aarch64::mmu::PAGE_SIZE;
use rusnux_fs::ext4::{Ext4Inode, EXT4_MAX_PATH_LEN};
use rusnux_fs::{BlockDevice, Ext4Volume, GptEntry, PartitionView};
use rusnux_kernel_core::elf::Elf64Image;
use rusnux_kernel_core::log_info;
use rusnux_kernel_core::mm::pmm::PMM;

const MAX_ELF_FILE_BYTES: u64 = 4 * 1024 * 1024;

pub(super) struct InitFiles<'a> {
    pub(super) path: &'a str,
    pub(super) executable: &'static [u8],
    pub(super) interp_path: &'static str,
    pub(super) interpreter: &'static [u8],
}

pub(super) fn read_init<'a>(
    disk: &mut dyn BlockDevice,
    root: &GptEntry,
    candidates: &[&'a str],
    poll: fn(),
) -> Result<InitFiles<'a>, &'static str> {
    let mut view = PartitionView::from_entry(disk, root).map_err(|_| "invalid root partition")?;
    let mut vol = Ext4Volume::mount(&mut view, 0).map_err(|_| "root mount failed")?;
    let mut resolved = [0; EXT4_MAX_PATH_LEN];
    let (path, inode) = candidates
        .iter()
        .find_map(|&p| {
            let (_, inode) = vol.resolve_path_follow(p, 8, &mut resolved).ok()?;
            (inode.is_file() && inode.mode & 0o111 != 0).then_some((p, inode))
        })
        .ok_or("init not found")?;
    let (executable, interp) = read_elf(&mut vol, inode, path, "init", poll)?;
    let interp_path = interp.ok_or("init missing PT_INTERP")?;
    let (_, inode) = vol
        .resolve_path_follow(interp_path, 8, &mut resolved)
        .map_err(|_| "interpreter not found")?;
    let (interpreter, _) = read_elf(&mut vol, inode, interp_path, "interp", poll)?;
    Ok(InitFiles {
        path,
        executable,
        interp_path,
        interpreter,
    })
}

type ElfFile = (&'static [u8], Option<&'static str>);

fn read_elf<D: BlockDevice + ?Sized>(
    vol: &mut Ext4Volume<'_, D>,
    inode: Ext4Inode,
    path: &str,
    tag: &str,
    poll: fn(),
) -> Result<ElfFile, &'static str> {
    if !inode.is_file() || inode.mode & 0o111 == 0 {
        return Err("ELF is not an executable regular file");
    }
    let file_size = inode.size;
    if file_size == 0 || file_size > MAX_ELF_FILE_BYTES {
        return Err("ELF size out of bounds");
    }
    let pages = (file_size as usize).div_ceil(PAGE_SIZE);
    let pa = PMM
        .lock()
        .alloc_contiguous(pages)
        .ok_or("PMM contiguous alloc failed")? as usize;
    // SAFETY: `PMM::alloc_contiguous(pages)` returned a unique, writable, page-aligned
    // DDR buffer of `pages * PAGE_SIZE` bytes inside our mapped RAM window.
    let buf = unsafe { core::slice::from_raw_parts_mut(pa as *mut u8, file_size as usize) };
    let mut read_total = 0usize;
    while read_total < buf.len() {
        let want = (buf.len() - read_total).min(32 * 1024);
        let got = vol
            .read_inode_range(
                &inode,
                read_total as u64,
                &mut buf[read_total..read_total + want],
            )
            .map_err(|_| "read_inode_range failed")?;
        if got == 0 {
            return Err("unexpected EOF reading ELF");
        }
        read_total += got;
        poll();
    }
    // The one-shot boot loader retains these frames for the lifetime of the kernel.
    let bytes: &'static [u8] = buf;
    let elf = Elf64Image::parse(bytes).map_err(|_| "invalid ELF64")?;
    let loads = (0..elf.header().e_phnum)
        .filter(|&i| elf.phdr(i).is_some_and(|ph| ph.is_load()))
        .count();
    let interp = elf.interp();
    log_info!(
        "elf",
        "{} {} sz={} t={} e=0x{:x} ld={} i={}",
        tag,
        path,
        file_size,
        elf.header().e_type,
        elf.entry(),
        loads,
        interp.unwrap_or("none")
    );
    Ok((bytes, interp))
}
