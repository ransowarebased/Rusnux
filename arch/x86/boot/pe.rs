//! UEFI PE32+ code and data sections and `EFI_LOADED_IMAGE_PROTOCOL` layout.
//!
//! Used during early boot to discover the exact `.text` and `.data` ranges of
//! `BOOTX64.EFI` for hardware W^X page-table mapping without hardcoding linker
//! addresses.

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

/// A non-empty section, as the pages it occupies relative to the image base.
#[derive(Clone, Copy)]
struct Section {
    start: usize,
    end: usize,
    flags: u32,
}

impl Section {
    const fn is_writable(&self) -> bool {
        self.flags & IMAGE_SCN_MEM_WRITE != 0
    }

    const fn is_executable(&self) -> bool {
        self.flags & IMAGE_SCN_MEM_EXECUTE != 0
    }

    const fn overlaps(&self, start: usize, end: usize) -> bool {
        self.start < end && start < self.end
    }
}

/// Section headers of a PE32+ image in memory.
struct Sections<'a>(&'a [u8]);

impl<'a> Sections<'a> {
    /// `None` if the headers are missing, truncated, or not PE32+ (`0x020b`), or
    /// if a section has an invalid range.
    fn parse(image: &'a [u8]) -> Option<Self> {
        if image.get(0..2)? != b"MZ" {
            return None;
        }
        let pe_off = read_u32(image, 0x3c)? as usize;
        if image.get(pe_off..pe_off.checked_add(4)?)? != b"PE\0\0" {
            return None;
        }
        let coff_off = pe_off.checked_add(4)?;
        let num_sections = read_u16(image, coff_off.checked_add(2)?)? as usize;
        let opt_size = read_u16(image, coff_off.checked_add(16)?)? as usize;
        let opt_off = coff_off.checked_add(20)?;
        if opt_size < 2 || read_u16(image, opt_off)? != PE32_PLUS_MAGIC {
            return None;
        }
        let start = opt_off.checked_add(opt_size)?;
        let len = num_sections.checked_mul(SECTION_HEADER_SIZE)?;
        let headers = image.get(start..start.checked_add(len)?)?;
        headers
            .chunks_exact(SECTION_HEADER_SIZE)
            .all(|h| Self::decode(h).is_some())
            .then_some(Self(headers))
    }

    fn decode(header: &[u8]) -> Option<Section> {
        let vsize = read_u32(header, 8)? as usize;
        let rva = read_u32(header, 12)? as usize;
        let end = rva.checked_add(vsize)?.checked_add(PAGE_SIZE - 1)?;
        Some(Section {
            start: rva & !(PAGE_SIZE - 1),
            end: if vsize == 0 {
                0
            } else {
                end & !(PAGE_SIZE - 1)
            },
            flags: read_u32(header, 36)?,
        })
    }

    fn iter(&self) -> impl Iterator<Item = Section> + 'a {
        self.0
            .chunks_exact(SECTION_HEADER_SIZE)
            .filter_map(Self::decode)
            .filter(|s| s.end != 0)
    }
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
    let sections = Sections::parse(image_bytes)?;
    let code = || sections.iter().filter(Section::is_executable);
    let start = code().map(|s| s.start).min()?;
    let end = code().map(|s| s.end).max()?;
    if sections
        .iter()
        .any(|s| s.is_writable() && (s.is_executable() || s.overlaps(start, end)))
    {
        return None;
    }
    Some((image_base.checked_add(start)?, end - start))
}

/// Parses a PE32+ image in memory and returns the page-aligned `(base, len)`
/// virtual address range covering its writable (`.data`) section(s).
///
/// Fails closed (returns `None`) if the headers are invalid, no such section
/// exists, or the headers or a section that is not writable lie in the range.
pub fn pe_data_range(image_base: usize, image_bytes: &[u8]) -> Option<(usize, usize)> {
    let sections = Sections::parse(image_bytes)?;
    let data = || sections.iter().filter(Section::is_writable);
    let start = data().map(|s| s.start).min()?;
    let end = data().map(|s| s.end).max()?;
    if start == 0
        || sections
            .iter()
            .any(|s| !s.is_writable() && s.overlaps(start, end))
    {
        return None;
    }
    Some((image_base.checked_add(start)?, end - start))
}

/// Loaded PE32+ image bounds and page-aligned code and data ranges.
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
    /// Page-aligned base virtual address of the writable `.data` section(s).
    pub data_base: usize,
    /// Page-aligned length of the writable `.data` section(s) in bytes.
    pub data_len: usize,
}

impl LoadedImageInfo {
    /// The `(base, len)` ranges of the image that are neither code nor writable
    /// data: the PE headers, `.rdata`, `.eh_frame`, `.reloc` and any gap. Empty
    /// ranges have a `len` of zero.
    pub fn rodata(&self) -> [(usize, usize); 3] {
        let start = self.image_base & !(PAGE_SIZE - 1);
        let end = self.image_base.saturating_add(self.image_size);
        let end = end.saturating_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let mut used = [
            (self.text_base, self.text_base + self.text_len),
            (self.data_base, self.data_base + self.data_len),
        ];
        used.sort_unstable();
        let gap = |from: usize, to: usize| (from, to.saturating_sub(from));
        [
            gap(start, used[0].0),
            gap(used[0].1, used[1].0),
            gap(used[1].1, end),
        ]
    }
}

/// Queries `EFI_LOADED_IMAGE_PROTOCOL` for `image_handle` and extracts the
/// loaded image bounds and page-aligned code and data ranges.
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
    let (data_base, data_len) = pe_data_range(info.image_base, bytes)?;
    Some(LoadedImageInfo {
        image_base: info.image_base,
        image_size: size,
        text_base,
        text_len,
        data_base,
        data_len,
    })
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
            (
                *b".text\0\0\0",
                0x2345,
                0x1000,
                IMAGE_SCN_MEM_EXECUTE | 0x4000_0020,
            ),
            (*b".rdata\0\0", 0x1000, 0x4000, 0x4000_0040),
            (
                *b".data\0\0\0",
                0x2000,
                0x5000,
                IMAGE_SCN_MEM_WRITE | 0x4000_0040,
            ),
        ]);
        assert_eq!(
            pe_text_range(0x1000_0000, &img),
            Some((0x1000_1000, 0x3000))
        );
    }

    #[test]
    fn merges_multiple_executable_sections() {
        let img = build_pe(&[
            (*b".text\0\0\0", 0x1200, 0x1000, IMAGE_SCN_MEM_EXECUTE),
            (*b".text2\0\0", 0x0500, 0x3000, IMAGE_SCN_MEM_EXECUTE),
            (*b".data\0\0\0", 0x1000, 0x5000, IMAGE_SCN_MEM_WRITE),
        ]);
        assert_eq!(
            pe_text_range(0x0200_0000, &img),
            Some((0x0200_1000, 0x3000))
        );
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

    /// The section layout of `BOOTX64.EFI`, mapped at 0x1000_0000.
    fn bootx64() -> LoadedImageInfo {
        let img = build_pe(&[
            (
                *b".text\0\0\0",
                0x2345,
                0x1000,
                IMAGE_SCN_MEM_EXECUTE | 0x4000_0020,
            ),
            (*b".rdata\0\0", 0x1730, 0x4000, 0x4000_0040),
            (
                *b".data\0\0\0",
                0x2000,
                0x6000,
                IMAGE_SCN_MEM_WRITE | 0x4000_0040,
            ),
            (*b".eh_fram", 0x0040, 0x8000, 0x4000_0040),
            (*b".reloc\0\0", 0x0d04, 0x9000, 0x4200_0040),
        ]);
        let image_base = 0x1000_0000;
        let (text_base, text_len) = pe_text_range(image_base, &img).unwrap();
        let (data_base, data_len) = pe_data_range(image_base, &img).unwrap();
        LoadedImageInfo {
            image_base,
            image_size: 0xa000,
            text_base,
            text_len,
            data_base,
            data_len,
        }
    }

    #[test]
    fn everything_but_text_and_data_is_rodata() {
        let info = bootx64();
        assert_eq!((info.data_base, info.data_len), (0x1000_6000, 0x2000));
        assert_eq!(
            info.rodata(),
            [
                (0x1000_0000, 0x1000), // headers
                (0x1000_4000, 0x2000), // .rdata
                (0x1000_8000, 0x2000), // .eh_frame, .reloc
            ]
        );
        // Every page belongs to exactly one range.
        let mut ranges = info.rodata().to_vec();
        ranges.push((info.text_base, info.text_len));
        ranges.push((info.data_base, info.data_len));
        for page in (0x1000_0000..0x1000_a000).step_by(PAGE_SIZE) {
            let owners = ranges.iter().filter(|(b, l)| (*b..b + l).contains(&page));
            assert_eq!(owners.count(), 1, "{page:#x}");
        }

        // Data first and directly before the code, ending the image.
        let info = LoadedImageInfo {
            image_size: 0x4000,
            data_base: 0x1000_1000,
            data_len: 0x1000,
            text_base: 0x1000_2000,
            text_len: 0x2000,
            ..info
        };
        assert_eq!(info.rodata()[0], (0x1000_0000, 0x1000));
        assert!(info.rodata()[1..].iter().all(|r| r.1 == 0));
    }

    #[test]
    fn rejects_missing_or_shared_data() {
        let none = build_pe(&[
            (*b".text\0\0\0", 0x1000, 0x1000, IMAGE_SCN_MEM_EXECUTE),
            (*b".data\0\0\0", 0, 0x2000, IMAGE_SCN_MEM_WRITE),
        ]);
        assert_eq!(pe_data_range(0, &none), None);
        // A page shared with constants, and constants between two data sections.
        for (size, rva) in [(0x0800, 0x2800), (0x1000, 0x3000)] {
            let shared = build_pe(&[
                (*b".data\0\0\0", 0x1800, 0x1000, IMAGE_SCN_MEM_WRITE),
                (*b".rdata\0\0", size, rva, 0x4000_0040),
                (*b".data2\0\0", 0x1000, 0x4000, IMAGE_SCN_MEM_WRITE),
            ]);
            assert_eq!(pe_data_range(0, &shared), None);
        }
        // Over the headers.
        let headers = build_pe(&[(*b".data\0\0\0", 0x1000, 0x0800, IMAGE_SCN_MEM_WRITE)]);
        assert_eq!(pe_data_range(0, &headers), None);
        assert_eq!(pe_data_range(0, b"NOPE"), None);
    }
}
