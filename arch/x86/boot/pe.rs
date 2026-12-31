//! UEFI PE32+ `.text` section extractor and `EFI_LOADED_IMAGE_PROTOCOL` layout.
//!
//! Used during early boot to discover the exact read-only/executable code range
//! of `BOOTX64.EFI` for hardware W^X page-table mapping without hardcoding linker
//! addresses or mapping `.text` writable.

use core::mem::{offset_of, size_of};

const PAGE_SIZE: usize = 4096;
const PE32_PLUS_MAGIC: u16 = 0x020b;
const SECTION_HEADER_SIZE: usize = 40;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// UEFI GUID (`EFI_GUID`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EfiGuid {
    /// Low 32 bits of the GUID.
    pub data1: u32,
    /// Middle 16 bits of the GUID.
    pub data2: u16,
    /// High 16 bits of the GUID.
    pub data3: u16,
    /// Final 8 bytes of the GUID.
    pub data4: [u8; 8],
}

/// `EFI_LOADED_IMAGE_PROTOCOL_GUID` (`5B1B31A1-9562-11d2-8E3F-00A0C969723B`).
pub const EFI_LOADED_IMAGE_PROTOCOL_GUID: EfiGuid = EfiGuid {
    data1: 0x5b1b_31a1,
    data2: 0x9562,
    data3: 0x11d2,
    data4: [0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};

/// `EFI_LOADED_IMAGE_PROTOCOL` layout (UEFI Specification, Section 9.1).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct LoadedImageProtocol {
    /// Protocol revision.
    pub revision: u32,
    /// Parent image handle.
    pub parent_handle: usize,
    /// Firmware system table pointer.
    pub system_table: usize,
    /// Device handle the image was loaded from.
    pub device_handle: usize,
    /// Device path pointer.
    pub file_path: usize,
    /// Reserved by UEFI.
    pub reserved: usize,
    /// Size of load options buffer in bytes.
    pub load_options_size: u32,
    /// Pointer to load options buffer.
    pub load_options: usize,
    /// Base address where the image was loaded in memory.
    pub image_base: usize,
    /// Size of the loaded image in bytes.
    pub image_size: u64,
    /// Memory type used for code sections.
    pub image_code_type: u32,
    /// Memory type used for data sections.
    pub image_data_type: u32,
    /// Optional image unload callback.
    pub unload: usize,
}

const _: () = {
    assert!(size_of::<LoadedImageProtocol>() == 96);
    assert!(offset_of!(LoadedImageProtocol, image_base) == 64);
    assert!(offset_of!(LoadedImageProtocol, image_size) == 72);
};

/// Signature of `EFI_BOOT_SERVICES.HandleProtocol`.
pub type HandleProtocolFn = unsafe extern "efiapi" fn(usize, *const EfiGuid, *mut usize) -> usize;

#[inline]
fn read_u16(bytes: &[u8], off: usize) -> Option<u16> {
    let s = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn read_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let s = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Parses a PE32+ image in memory and returns the page-aligned `(base, len)`
/// virtual address range covering its executable (`.text`) section(s).
///
/// Fails closed (returns `None`) if:
/// - headers are missing, truncated, or not PE32+ (`0x020b`),
/// - no non-empty executable section exists,
/// - any executable section also carries `IMAGE_SCN_MEM_WRITE`, or
/// - any writable section overlaps the resulting page-aligned code range.
pub fn pe_text_range(image_base: usize, image_bytes: &[u8]) -> Option<(usize, usize)> {
    if image_bytes.get(0..2)? != b"MZ" {
        return None;
    }
    let pe_off = read_u32(image_bytes, 0x3c)? as usize;
    if image_bytes.get(pe_off..pe_off.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let coff_off = pe_off.checked_add(4)?;
    let num_sections = read_u16(image_bytes, coff_off.checked_add(2)?)? as usize;
    let opt_size = read_u16(image_bytes, coff_off.checked_add(16)?)? as usize;
    if num_sections == 0 || opt_size < 2 {
        return None;
    }
    let opt_off = coff_off.checked_add(20)?;
    if read_u16(image_bytes, opt_off)? != PE32_PLUS_MAGIC {
        return None;
    }
    let sec_table = opt_off.checked_add(opt_size)?;
    let sec_table_len = num_sections.checked_mul(SECTION_HEADER_SIZE)?;
    if sec_table.checked_add(sec_table_len)? > image_bytes.len() {
        return None;
    }

    let mut min_rva = usize::MAX;
    let mut max_end = 0usize;
    for i in 0..num_sections {
        let off = sec_table + i * SECTION_HEADER_SIZE;
        let vsize = read_u32(image_bytes, off + 8)? as usize;
        let rva = read_u32(image_bytes, off + 12)? as usize;
        let chars = read_u32(image_bytes, off + 36)?;
        if chars & IMAGE_SCN_MEM_EXECUTE == 0 || vsize == 0 {
            continue;
        }
        if chars & IMAGE_SCN_MEM_WRITE != 0 {
            return None;
        }
        let end = rva.checked_add(vsize)?;
        if rva < min_rva {
            min_rva = rva;
        }
        if end > max_end {
            max_end = end;
        }
    }

    if min_rva == usize::MAX || min_rva >= max_end {
        return None;
    }

    let start = min_rva & !(PAGE_SIZE - 1);
    let end = max_end.checked_add(PAGE_SIZE - 1)? & !(PAGE_SIZE - 1);
    let len = end.checked_sub(start)?;
    if len == 0 {
        return None;
    }

    // Reject images where a writable section shares any page with the executable range.
    for i in 0..num_sections {
        let off = sec_table + i * SECTION_HEADER_SIZE;
        let vsize = read_u32(image_bytes, off + 8)? as usize;
        let rva = read_u32(image_bytes, off + 12)? as usize;
        let chars = read_u32(image_bytes, off + 36)?;
        if chars & IMAGE_SCN_MEM_WRITE == 0 || vsize == 0 {
            continue;
        }
        let w_end = rva.checked_add(vsize)?;
        if rva < end && w_end > start {
            return None;
        }
    }

    let base = image_base.checked_add(start)?;
    Some((base, len))
}

/// Loaded PE32+ image bounds and page-aligned executable `.text` range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadedImageInfo {
    /// Base virtual address where UEFI loaded the image.
    pub image_base: usize,
    /// Total image size in bytes reported by firmware.
    pub image_size: usize,
    /// Page-aligned base virtual address of the executable `.text` section(s).
    pub text_base: usize,
    /// Page-aligned length of the executable `.text` section(s) in bytes.
    pub text_len: usize,
}

/// Queries `EFI_LOADED_IMAGE_PROTOCOL` for `image_handle` and extracts the
/// loaded image bounds and page-aligned `.text` range.
///
/// # Safety
/// Must be called before `ExitBootServices` with valid `handle_protocol` and
/// `image_handle` values supplied by UEFI firmware.
pub unsafe fn loaded_image_info(
    handle_protocol: HandleProtocolFn,
    image_handle: usize,
) -> Option<LoadedImageInfo> {
    let mut proto_ptr = 0usize;
    // SAFETY: Caller guarantees valid boot-services callback and image handle.
    let status = unsafe {
        handle_protocol(
            image_handle,
            &EFI_LOADED_IMAGE_PROTOCOL_GUID,
            &mut proto_ptr,
        )
    };
    if status != 0 || proto_ptr == 0 {
        return None;
    }
    // SAFETY: Successful `HandleProtocol` filled a valid `LoadedImageProtocol`.
    let info = unsafe { &*(proto_ptr as *const LoadedImageProtocol) };
    let size = usize::try_from(info.image_size).ok()?;
    if info.image_base == 0 || size == 0 {
        return None;
    }
    // SAFETY: Loaded image spans `[image_base, image_base + image_size)`.
    let bytes = unsafe { core::slice::from_raw_parts(info.image_base as *const u8, size) };
    let (text_base, text_len) = pe_text_range(info.image_base, bytes)?;
    Some(LoadedImageInfo {
        image_base: info.image_base,
        image_size: size,
        text_base,
        text_len,
    })
}

/// Queries `EFI_LOADED_IMAGE_PROTOCOL` for `image_handle` and extracts the
/// page-aligned `(text_base, text_len)` range of the loaded PE32+ image.
///
/// # Safety
/// Must be called before `ExitBootServices` with valid `handle_protocol` and
/// `image_handle` values supplied by UEFI firmware.
pub unsafe fn loaded_image_text(
    handle_protocol: HandleProtocolFn,
    image_handle: usize,
) -> Option<(usize, usize)> {
    // SAFETY: Forwarded caller contract.
    let info = unsafe { loaded_image_info(handle_protocol, image_handle) }?;
    Some((info.text_base, info.text_len))
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn build_pe(sections: &[([u8; 8], u32, u32, u32)]) -> Vec<u8> {
        let pe_off = 0x80usize;
        let opt_size = 112usize;
        let sec_off = pe_off + 24 + opt_size;
        let mut img = vec![0u8; sec_off + sections.len() * SECTION_HEADER_SIZE];
        img[0..2].copy_from_slice(b"MZ");
        img[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
        img[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        img[pe_off + 6..pe_off + 8].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        img[pe_off + 20..pe_off + 22].copy_from_slice(&(opt_size as u16).to_le_bytes());
        img[pe_off + 24..pe_off + 26].copy_from_slice(&PE32_PLUS_MAGIC.to_le_bytes());
        for (idx, (name, vsize, rva, chars)) in sections.iter().enumerate() {
            let off = sec_off + idx * SECTION_HEADER_SIZE;
            img[off..off + 8].copy_from_slice(name);
            img[off + 8..off + 12].copy_from_slice(&vsize.to_le_bytes());
            img[off + 12..off + 16].copy_from_slice(&rva.to_le_bytes());
            img[off + 36..off + 40].copy_from_slice(&chars.to_le_bytes());
        }
        img
    }

    #[test]
    fn extracts_aligned_text_range() {
        let img = build_pe(&[
            (*b".text\0\0\0", 0x2345, 0x1000, IMAGE_SCN_MEM_EXECUTE | 0x4000_0020),
            (*b".rdata\0\0", 0x1000, 0x4000, 0x4000_0040),
            (*b".data\0\0\0", 0x2000, 0x5000, IMAGE_SCN_MEM_WRITE | 0x4000_0040),
        ]);
        assert_eq!(pe_text_range(0x1000_0000, &img), Some((0x1000_1000, 0x3000)));
    }

    #[test]
    fn merges_multiple_executable_sections() {
        let img = build_pe(&[
            (*b".text\0\0\0", 0x1200, 0x1000, IMAGE_SCN_MEM_EXECUTE),
            (*b".text2\0\0", 0x0500, 0x3000, IMAGE_SCN_MEM_EXECUTE),
            (*b".data\0\0\0", 0x1000, 0x5000, IMAGE_SCN_MEM_WRITE),
        ]);
        assert_eq!(pe_text_range(0x0200_0000, &img), Some((0x0200_1000, 0x3000)));
    }

    #[test]
    fn rejects_rwx_or_overlapping_writable_sections() {
        let rwx = build_pe(&[(
            *b".text\0\0\0",
            0x1000,
            0x1000,
            IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE,
        )]);
        assert_eq!(pe_text_range(0x1000_0000, &rwx), None);

        let shared_page = build_pe(&[
            (*b".text\0\0\0", 0x0800, 0x1000, IMAGE_SCN_MEM_EXECUTE),
            (*b".data\0\0\0", 0x0800, 0x1800, IMAGE_SCN_MEM_WRITE),
        ]);
        assert_eq!(pe_text_range(0x1000_0000, &shared_page), None);
    }

    #[test]
    fn rejects_bad_headers_and_missing_exec_section() {
        assert_eq!(pe_text_range(0, b""), None);
        assert_eq!(pe_text_range(0, b"NOPE"), None);
        let mut bad_sig = build_pe(&[(*b".text\0\0\0", 0x1000, 0x1000, IMAGE_SCN_MEM_EXECUTE)]);
        bad_sig[0x80] = b'X';
        assert_eq!(pe_text_range(0, &bad_sig), None);

        let mut pe32 = build_pe(&[(*b".text\0\0\0", 0x1000, 0x1000, IMAGE_SCN_MEM_EXECUTE)]);
        pe32[0x80 + 24..0x80 + 26].copy_from_slice(&0x010bu16.to_le_bytes());
        assert_eq!(pe_text_range(0, &pe32), None);

        let no_exec = build_pe(&[(*b".data\0\0\0", 0x1000, 0x1000, IMAGE_SCN_MEM_WRITE)]);
        assert_eq!(pe_text_range(0, &no_exec), None);
    }
}
