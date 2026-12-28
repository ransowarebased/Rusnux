//! Pure-Rust ELF64 AArch64 parser, validator, and auxiliary vector (`auxv`)
//! builder for loading Android `init` and `/system/bin/linker64`.

use alloc::vec::Vec;

/// Four-byte ELF identification magic (`\x7fELF`).
pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
/// `EI_CLASS` value for 64-bit ELF objects (`ELFCLASS64`).
pub const ELFCLASS64: u8 = 2;
/// `EI_DATA` value for little-endian two's-complement encoding (`ELFDATA2LSB`).
pub const ELFDATA2LSB: u8 = 1;
/// `EI_VERSION` / `e_version` value for the current ELF specification (`EV_CURRENT`).
pub const EV_CURRENT: u8 = 1;

/// `e_type` for fixed-address executables (`ET_EXEC`).
pub const ET_EXEC: u16 = 2;
/// `e_type` for shared objects and position-independent executables (`ET_DYN`).
pub const ET_DYN: u16 = 3;
/// `e_machine` identifier for 64-bit ARM (`EM_AARCH64`).
pub const EM_AARCH64: u16 = 183;

/// Program header type: unused entry (`PT_NULL`).
pub const PT_NULL: u32 = 0;
/// Program header type: loadable memory segment (`PT_LOAD`).
pub const PT_LOAD: u32 = 1;
/// Program header type: dynamic linking metadata (`PT_DYNAMIC`).
pub const PT_DYNAMIC: u32 = 2;
/// Program header type: dynamic linker path (`PT_INTERP`).
pub const PT_INTERP: u32 = 3;
/// Program header type: auxiliary note section (`PT_NOTE`).
pub const PT_NOTE: u32 = 4;
/// Program header type: location of the program header table itself (`PT_PHDR`).
pub const PT_PHDR: u32 = 6;
/// Program header type: thread-local storage template (`PT_TLS`).
pub const PT_TLS: u32 = 7;
/// Program header type: GNU stack executability flags (`PT_GNU_STACK`).
pub const PT_GNU_STACK: u32 = 0x6474_e551;
/// Program header type: region made read-only after relocations (`PT_GNU_RELRO`).
pub const PT_GNU_RELRO: u32 = 0x6474_e552;

/// Segment permission flag: executable (`PF_X`).
pub const PF_X: u32 = 1 << 0;
/// Segment permission flag: writable (`PF_W`).
pub const PF_W: u32 = 1 << 1;
/// Segment permission flag: readable (`PF_R`).
pub const PF_R: u32 = 1 << 2;

// Linux AArch64 auxiliary vector keys
/// End-of-vector terminator (`AT_NULL`).
pub const AT_NULL: u64 = 0;
/// Virtual address of the program header table (`AT_PHDR`).
pub const AT_PHDR: u64 = 3;
/// Size in bytes of one program header entry (`AT_PHENT`).
pub const AT_PHENT: u64 = 4;
/// Number of program header entries (`AT_PHNUM`).
pub const AT_PHNUM: u64 = 5;
/// System page size in bytes (`AT_PAGESZ`).
pub const AT_PAGESZ: u64 = 6;
/// Load base address of the dynamic linker (`AT_BASE`).
pub const AT_BASE: u64 = 7;
/// Flags field (`AT_FLAGS`).
pub const AT_FLAGS: u64 = 8;
/// Entry-point virtual address of the executable (`AT_ENTRY`).
pub const AT_ENTRY: u64 = 9;
/// Real user ID (`AT_UID`).
pub const AT_UID: u64 = 11;
/// Effective user ID (`AT_EUID`).
pub const AT_EUID: u64 = 12;
/// Real group ID (`AT_GID`).
pub const AT_GID: u64 = 13;
/// Effective group ID (`AT_EGID`).
pub const AT_EGID: u64 = 14;
/// Non-zero when the executable should run in secure mode (`AT_SECURE`).
pub const AT_SECURE: u64 = 23;
/// Address of 16 random bytes for stack canaries and pointer guards (`AT_RANDOM`).
pub const AT_RANDOM: u64 = 25;
/// Address of the NUL-terminated executable path string (`AT_EXECFN`).
pub const AT_EXECFN: u64 = 31;

/// Errors returned when validating an ELF64 AArch64 image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    /// Input buffer is shorter than [`Elf64Ehdr`].
    TooSmall,
    /// Leading identification bytes did not match [`ELF_MAGIC`].
    BadMagic,
    /// `e_ident[EI_CLASS]` is not [`ELFCLASS64`].
    NotElf64,
    /// `e_ident[EI_DATA]` is not [`ELFDATA2LSB`].
    NotLittleEndian,
    /// `e_ident[EI_VERSION]` is not [`EV_CURRENT`].
    UnsupportedVersion,
    /// `e_type` is neither [`ET_EXEC`] nor [`ET_DYN`].
    UnsupportedType(u16),
    /// `e_machine` is not [`EM_AARCH64`].
    UnsupportedArch(u16),
    /// Program header entry size is invalid or the table overflows the input buffer.
    BadPhdrTable,
    /// A `PT_LOAD` or `PT_INTERP` segment extends beyond the input buffer.
    SegmentOutOfBounds,
}

/// ELF64 file header (`Elf64_Ehdr`), little-endian ABI layout.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Elf64Ehdr {
    /// ELF identification bytes (magic, class, endianness, version, OS ABI).
    pub e_ident: [u8; 16],
    /// Object file type (e.g. [`ET_EXEC`], [`ET_DYN`]).
    pub e_type: u16,
    /// Target instruction set architecture ([`EM_AARCH64`] for ARM64).
    pub e_machine: u16,
    /// Object file format version.
    pub e_version: u32,
    /// Entry-point virtual address (relative to load bias for `ET_DYN`).
    pub e_entry: u64,
    /// File offset in bytes of the program header table.
    pub e_phoff: u64,
    /// File offset in bytes of the section header table.
    pub e_shoff: u64,
    /// Processor-specific flags.
    pub e_flags: u32,
    /// Size in bytes of this ELF header (64 bytes for ELF64).
    pub e_ehsize: u16,
    /// Size in bytes of each program header entry.
    pub e_phentsize: u16,
    /// Number of entries in the program header table.
    pub e_phnum: u16,
    /// Size in bytes of each section header entry.
    pub e_shentsize: u16,
    /// Number of entries in the section header table.
    pub e_shnum: u16,
    /// Section header table index of the section-name string table.
    pub e_shstrndx: u16,
}

/// ELF64 program header entry (`Elf64_Phdr`), little-endian ABI layout.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Elf64Phdr {
    /// Segment type (e.g. [`PT_LOAD`], [`PT_INTERP`], [`PT_DYNAMIC`]).
    pub p_type: u32,
    /// Bitmask of [`PF_R`], [`PF_W`], and [`PF_X`] permissions.
    pub p_flags: u32,
    /// File offset in bytes where segment data begins.
    pub p_offset: u64,
    /// Segment virtual address (relative to load bias for `ET_DYN`).
    pub p_vaddr: u64,
    /// Segment physical address (typically unused on Linux/Android userspace).
    pub p_paddr: u64,
    /// Number of bytes occupied by the segment in the file image.
    pub p_filesz: u64,
    /// Number of bytes occupied by the segment in memory (zero-filled beyond `p_filesz`).
    pub p_memsz: u64,
    /// Required segment alignment in memory and in the file.
    pub p_align: u64,
}

impl Elf64Phdr {
    /// Returns `true` if this segment has type [`PT_LOAD`].
    pub const fn is_load(&self) -> bool {
        self.p_type == PT_LOAD
    }
    /// Returns `true` if [`PF_R`] is set.
    pub const fn is_readable(&self) -> bool {
        (self.p_flags & PF_R) != 0
    }
    /// Returns `true` if [`PF_W`] is set.
    pub const fn is_writable(&self) -> bool {
        (self.p_flags & PF_W) != 0
    }
    /// Returns `true` if [`PF_X`] is set.
    pub const fn is_executable(&self) -> bool {
        (self.p_flags & PF_X) != 0
    }
}

/// Single key/value entry in the initial Linux AArch64 auxiliary vector (`auxv`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuxvEntry {
    /// Auxiliary vector tag (one of the `AT_*` constants).
    pub key: u64,
    /// Tag payload (integer value or userspace virtual pointer).
    pub value: u64,
}

/// Validated zero-copy view over an ELF64 AArch64 image.
#[derive(Clone, Copy, Debug)]
pub struct Elf64Image<'a> {
    bytes: &'a [u8],
    header: Elf64Ehdr,
}

impl<'a> Elf64Image<'a> {
    /// Parses and validates an ELF64 AArch64 executable or shared object (`ET_EXEC`/`ET_DYN`).
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ElfError> {
        if bytes.len() < core::mem::size_of::<Elf64Ehdr>() {
            return Err(ElfError::TooSmall);
        }
        if bytes[0..4] != ELF_MAGIC {
            return Err(ElfError::BadMagic);
        }
        if bytes[4] != ELFCLASS64 {
            return Err(ElfError::NotElf64);
        }
        if bytes[5] != ELFDATA2LSB {
            return Err(ElfError::NotLittleEndian);
        }
        if bytes[6] != EV_CURRENT {
            return Err(ElfError::UnsupportedVersion);
        }

        let header = Elf64Ehdr {
            e_ident: bytes[0..16].try_into().unwrap(),
            e_type: le_u16(bytes, 16),
            e_machine: le_u16(bytes, 18),
            e_version: le_u32(bytes, 20),
            e_entry: le_u64(bytes, 24),
            e_phoff: le_u64(bytes, 32),
            e_shoff: le_u64(bytes, 40),
            e_flags: le_u32(bytes, 48),
            e_ehsize: le_u16(bytes, 52),
            e_phentsize: le_u16(bytes, 54),
            e_phnum: le_u16(bytes, 56),
            e_shentsize: le_u16(bytes, 58),
            e_shnum: le_u16(bytes, 60),
            e_shstrndx: le_u16(bytes, 62),
        };

        if header.e_type != ET_EXEC && header.e_type != ET_DYN {
            return Err(ElfError::UnsupportedType(header.e_type));
        }
        if header.e_machine != EM_AARCH64 {
            return Err(ElfError::UnsupportedArch(header.e_machine));
        }
        let ph_size = core::mem::size_of::<Elf64Phdr>();
        if (header.e_phentsize as usize) < ph_size && header.e_phnum > 0 {
            return Err(ElfError::BadPhdrTable);
        }
        let ph_total = u64::from(header.e_phentsize)
            .checked_mul(u64::from(header.e_phnum))
            .ok_or(ElfError::BadPhdrTable)?;
        let ph_end = header
            .e_phoff
            .checked_add(ph_total)
            .ok_or(ElfError::BadPhdrTable)?;
        if ph_end as usize > bytes.len() {
            return Err(ElfError::BadPhdrTable);
        }

        let img = Self { bytes, header };
        for i in 0..header.e_phnum {
            let ph = img.phdr(i).ok_or(ElfError::BadPhdrTable)?;
            if ph.p_type == PT_LOAD || ph.p_type == PT_INTERP {
                let end = ph
                    .p_offset
                    .checked_add(ph.p_filesz)
                    .ok_or(ElfError::SegmentOutOfBounds)?;
                if end as usize > bytes.len() {
                    return Err(ElfError::SegmentOutOfBounds);
                }
            }
        }
        Ok(img)
    }

    /// Returns a reference to the parsed ELF64 file header.
    pub const fn header(&self) -> &Elf64Ehdr {
        &self.header
    }

    /// Returns `true` if the object is position-independent / shared (`ET_DYN`).
    pub const fn is_pie(&self) -> bool {
        self.header.e_type == ET_DYN
    }

    /// Returns the raw unrelocated `e_entry` field from the ELF header.
    pub const fn entry(&self) -> u64 {
        self.header.e_entry
    }

    /// Reads program header `index`.
    pub fn phdr(&self, index: u16) -> Option<Elf64Phdr> {
        if index >= self.header.e_phnum {
            return None;
        }
        let off = self
            .header
            .e_phoff
            .checked_add(u64::from(index) * u64::from(self.header.e_phentsize))?
            as usize;
        if off + core::mem::size_of::<Elf64Phdr>() > self.bytes.len() {
            return None;
        }
        Some(Elf64Phdr {
            p_type: le_u32(self.bytes, off),
            p_flags: le_u32(self.bytes, off + 4),
            p_offset: le_u64(self.bytes, off + 8),
            p_vaddr: le_u64(self.bytes, off + 16),
            p_paddr: le_u64(self.bytes, off + 24),
            p_filesz: le_u64(self.bytes, off + 32),
            p_memsz: le_u64(self.bytes, off + 40),
            p_align: le_u64(self.bytes, off + 48),
        })
    }

    /// Returns all program headers with type [`PT_LOAD`].
    pub fn load_segments(&self) -> Vec<Elf64Phdr> {
        let mut out = Vec::new();
        for i in 0..self.header.e_phnum {
            if let Some(ph) = self.phdr(i) {
                if ph.p_type == PT_LOAD {
                    out.push(ph);
                }
            }
        }
        out
    }

    /// Returns the first program header matching `p_type`, if present.
    pub fn find_phdr(&self, p_type: u32) -> Option<Elf64Phdr> {
        for i in 0..self.header.e_phnum {
            if let Some(ph) = self.phdr(i) {
                if ph.p_type == p_type {
                    return Some(ph);
                }
            }
        }
        None
    }

    /// Returns `true` if the image contains a [`PT_DYNAMIC`] segment.
    pub fn has_dynamic(&self) -> bool {
        self.find_phdr(PT_DYNAMIC).is_some()
    }

    /// Returns `true` if the image contains a [`PT_PHDR`] segment.
    pub fn has_phdr(&self) -> bool {
        self.find_phdr(PT_PHDR).is_some()
    }

    /// Returns the dynamic linker path from `PT_INTERP` (e.g. `"/system/bin/linker64"`).
    pub fn interp(&self) -> Option<&'a str> {
        let ph = self.find_phdr(PT_INTERP)?;
        let start = ph.p_offset as usize;
        let end = start + ph.p_filesz as usize;
        let slice = self.bytes.get(start..end)?;
        let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        core::str::from_utf8(&slice[..nul]).ok()
    }

    /// Computes effective entry VA given a load bias (`0` for `ET_EXEC`, base for `ET_DYN`).
    pub const fn relocated_entry(&self, load_bias: u64) -> u64 {
        if self.is_pie() {
            load_bias.wrapping_add(self.header.e_entry)
        } else {
            self.header.e_entry
        }
    }

    /// Computes the virtual address of the program header table in memory.
    pub fn phdr_vaddr(&self, load_bias: u64) -> u64 {
        if let Some(ph) = self.find_phdr(PT_PHDR) {
            if self.is_pie() {
                return load_bias.wrapping_add(ph.p_vaddr);
            }
            return ph.p_vaddr;
        }
        if let Some(first_load) = self.find_phdr(PT_LOAD) {
            let base = if self.is_pie() {
                load_bias.wrapping_add(first_load.p_vaddr)
            } else {
                first_load.p_vaddr
            };
            return base.wrapping_add(self.header.e_phoff.saturating_sub(first_load.p_offset));
        }
        load_bias.wrapping_add(self.header.e_phoff)
    }

    /// Builds the initial Linux AArch64 auxiliary vector (`auxv`) terminated by `AT_NULL`.
    pub fn build_auxv(
        &self,
        load_bias: u64,
        interp_base: u64,
        page_size: u64,
        random_ptr: u64,
        execfn_ptr: u64,
    ) -> Vec<AuxvEntry> {
        let mut auxv = Vec::with_capacity(14);
        auxv.push(AuxvEntry {
            key: AT_PHDR,
            value: self.phdr_vaddr(load_bias),
        });
        auxv.push(AuxvEntry {
            key: AT_PHENT,
            value: u64::from(self.header.e_phentsize),
        });
        auxv.push(AuxvEntry {
            key: AT_PHNUM,
            value: u64::from(self.header.e_phnum),
        });
        auxv.push(AuxvEntry {
            key: AT_PAGESZ,
            value: page_size,
        });
        auxv.push(AuxvEntry {
            key: AT_BASE,
            value: interp_base,
        });
        auxv.push(AuxvEntry {
            key: AT_FLAGS,
            value: 0,
        });
        auxv.push(AuxvEntry {
            key: AT_ENTRY,
            value: self.relocated_entry(load_bias),
        });
        auxv.push(AuxvEntry { key: AT_UID, value: 0 });
        auxv.push(AuxvEntry {
            key: AT_EUID,
            value: 0,
        });
        auxv.push(AuxvEntry { key: AT_GID, value: 0 });
        auxv.push(AuxvEntry {
            key: AT_EGID,
            value: 0,
        });
        auxv.push(AuxvEntry {
            key: AT_SECURE,
            value: 0,
        });
        auxv.push(AuxvEntry {
            key: AT_RANDOM,
            value: random_ptr,
        });
        if execfn_ptr != 0 {
            auxv.push(AuxvEntry {
                key: AT_EXECFN,
                value: execfn_ptr,
            });
        }
        auxv.push(AuxvEntry {
            key: AT_NULL,
            value: 0,
        });
        auxv
    }
}

#[inline]
fn le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}
