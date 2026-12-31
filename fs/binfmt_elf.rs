//! Pure-Rust ELF64 AArch64 parser, validator, and auxiliary vector (`auxv`)
//! builder for loading static and dynamic AArch64 userspace executables.

use alloc::vec::Vec;
use rusnux_arch::abi::ELF_MACHINE;
use rusnux_uapi::types::AuxvType;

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

// Dynamic table (`PT_DYNAMIC`) entry tags (`Elf64_Dyn::d_tag`).
/// Marks the end of the `_DYNAMIC` array (`DT_NULL`).
pub const DT_NULL: i64 = 0;
/// String-table offset of a needed shared library name (`DT_NEEDED`).
pub const DT_NEEDED: i64 = 1;
/// Total size in bytes of PLT relocation entries (`DT_PLTRELSZ`).
pub const DT_PLTRELSZ: i64 = 2;
/// Address associated with PLT/GOT (`DT_PLTGOT`).
pub const DT_PLTGOT: i64 = 3;
/// Address of the System V symbol hash table (`DT_HASH`).
pub const DT_HASH: i64 = 4;
/// Address of the dynamic string table (`DT_STRTAB`).
pub const DT_STRTAB: i64 = 5;
/// Address of the dynamic symbol table (`DT_SYMTAB`).
pub const DT_SYMTAB: i64 = 6;
/// Address of `Elf64_Rela` relocation table (`DT_RELA`).
pub const DT_RELA: i64 = 7;
/// Total size in bytes of `DT_RELA` table (`DT_RELASZ`).
pub const DT_RELASZ: i64 = 8;
/// Size in bytes of one `Elf64_Rela` entry (`DT_RELAENT`).
pub const DT_RELAENT: i64 = 9;
/// Size in bytes of the dynamic string table (`DT_STRSZ`).
pub const DT_STRSZ: i64 = 10;
/// Size in bytes of one dynamic symbol table entry (`DT_SYMENT`).
pub const DT_SYMENT: i64 = 11;
/// Address of initialization function (`DT_INIT`).
pub const DT_INIT: i64 = 12;
/// Address of termination function (`DT_FINI`).
pub const DT_FINI: i64 = 13;
/// String-table offset of shared object name (`DT_SONAME`).
pub const DT_SONAME: i64 = 14;
/// Address of `Elf64_Rel` relocation table (`DT_REL`).
pub const DT_REL: i64 = 17;
/// Total size in bytes of `DT_REL` table (`DT_RELSZ`).
pub const DT_RELSZ: i64 = 18;
/// Size in bytes of one `Elf64_Rel` entry (`DT_RELENT`).
pub const DT_RELENT: i64 = 19;
/// Address of initialization function pointer array (`DT_INIT_ARRAY`).
pub const DT_INIT_ARRAY: i64 = 25;
/// Address of termination function pointer array (`DT_FINI_ARRAY`).
pub const DT_FINI_ARRAY: i64 = 26;
/// Size in bytes of `DT_INIT_ARRAY` (`DT_INIT_ARRAYSZ`).
pub const DT_INIT_ARRAYSZ: i64 = 27;
/// Size in bytes of `DT_FINI_ARRAY` (`DT_FINI_ARRAYSZ`).
pub const DT_FINI_ARRAYSZ: i64 = 28;
/// Dynamic linker flags (`DT_FLAGS`).
pub const DT_FLAGS: i64 = 30;
/// Address of pre-initialization function pointer array (`DT_PREINIT_ARRAY`).
pub const DT_PREINIT_ARRAY: i64 = 32;
/// Size in bytes of `DT_PREINIT_ARRAY` (`DT_PREINIT_ARRAYSZ`).
pub const DT_PREINIT_ARRAYSZ: i64 = 33;
/// Total size in bytes of compact relative relocation table (`DT_RELRSZ`).
pub const DT_RELRSZ: i64 = 35;
/// Address of compact relative relocation table (`DT_RELR`).
pub const DT_RELR: i64 = 36;
/// Size in bytes of one `DT_RELR` entry (`DT_RELRENT`).
pub const DT_RELRENT: i64 = 37;
/// Address of GNU symbol hash table (`DT_GNU_HASH`).
pub const DT_GNU_HASH: i64 = 0x6fff_fef5;
/// Extended dynamic linker flags (`DT_FLAGS_1`).
pub const DT_FLAGS_1: i64 = 0x6fff_fffb;

/// Default 4 KiB page size used by AArch64 Linux/Android userspace.
pub const ELF_PAGE_SIZE: u64 = 4096;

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
/// Address of the ELF header of the kernel-provided vDSO.
pub const AT_SYSINFO_EHDR: u64 = AuxvType::AT_SYSINFO_EHDR as u64;
const MAX_AUXV: usize = 19;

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
    /// `e_machine` is not the machine of the selected userspace ABI.
    UnsupportedArch(u16),
    /// Program header entry size is invalid or the table overflows the input buffer.
    BadPhdrTable,
    /// A `PT_LOAD` or `PT_INTERP` segment extends beyond the input buffer.
    SegmentOutOfBounds,
    /// A `PT_LOAD` segment has incompatible `p_vaddr`/`p_offset` alignment.
    BadSegmentAlignment,
    /// Duplicate, unterminated or otherwise unusable interpreter path.
    BadInterpreter,
    /// Invalid thread-local storage template.
    BadTls,
}

/// Errors returned when constructing an initial Linux AArch64 user stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StackError {
    /// The provided stack buffer is too small to hold strings, random bytes, and tables.
    StackTooSmall,
    /// The supplied `(stack_top, stack_buf.len())` range underflows or is invalid.
    InvalidStackRange,
}

/// ELF64 dynamic linking table entry (`Elf64_Dyn`), little-endian ABI layout.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Elf64Dyn {
    /// Entry tag (`DT_*`).
    pub d_tag: i64,
    /// Integer value or virtual address payload (`d_un.d_val` / `d_un.d_ptr`).
    pub d_val: u64,
}

/// Parsed summary of a `PT_DYNAMIC` segment and its `Elf64_Dyn` entries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DynamicSummary {
    /// Raw `p_vaddr` of the `PT_DYNAMIC` segment (add `load_bias` for `ET_DYN`).
    pub vaddr: u64,
    /// File offset of the `PT_DYNAMIC` segment.
    pub offset: u64,
    /// Size of the `PT_DYNAMIC` segment in the file image.
    pub filesz: u64,
    /// Size of the `PT_DYNAMIC` segment in memory.
    pub memsz: u64,
    /// Number of non-`DT_NULL` dynamic entries decoded.
    pub entry_count: usize,
    /// Number of `DT_NEEDED` entries recorded.
    pub needed_count: usize,
    /// Whether `DT_RELA` is present.
    pub has_rela: bool,
    /// Whether `DT_RELR` compact relative relocations are present.
    pub has_relr: bool,
    /// Whether `DT_INIT_ARRAY` is present.
    pub has_init_array: bool,
    /// Whether `DT_GNU_HASH` is present.
    pub has_gnu_hash: bool,
    /// Raw `DT_STRTAB` address, if present.
    pub strtab: Option<u64>,
    /// `DT_STRSZ` size in bytes, if present.
    pub strsz: Option<u64>,
    /// Raw `DT_SYMTAB` address, if present.
    pub symtab: Option<u64>,
    /// Combined `DT_FLAGS` value (`0` if absent).
    pub flags: u64,
    /// Combined `DT_FLAGS_1` value (`0` if absent).
    pub flags_1: u64,
}

/// Summary of a `PT_TLS` thread-local storage template segment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TlsSummary {
    /// Raw `p_vaddr` of the TLS initialization template.
    pub vaddr: u64,
    /// File offset of the TLS initialization template.
    pub offset: u64,
    /// Initialized TLS template byte length (`p_filesz`).
    pub filesz: u64,
    /// Total TLS block byte length including zero-filled TBSS (`p_memsz`).
    pub memsz: u64,
    /// Required alignment of the TLS block (`p_align`).
    pub align: u64,
    /// Segment permission flags (`p_flags`).
    pub flags: u32,
}

/// Summary of a `PT_GNU_STACK` program header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GnuStackSummary {
    /// Raw `p_flags` value from `PT_GNU_STACK`.
    pub flags: u32,
    /// `true` if `PF_X` is set (executable stack requested).
    pub executable: bool,
}

/// Summary of a `PT_GNU_RELRO` segment (read-only after relocations).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GnuRelroSummary {
    /// Raw `p_vaddr` of the RELRO range (add `load_bias` for `ET_DYN`).
    pub vaddr: u64,
    /// File offset of the RELRO range.
    pub offset: u64,
    /// Byte size in file image (`p_filesz`).
    pub filesz: u64,
    /// Byte size in memory (`p_memsz`).
    pub memsz: u64,
    /// Segment alignment (`p_align`).
    pub align: u64,
}

/// Combined dynamic-linking metadata for an [`Elf64Image`] at a given `load_bias`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ElfDynamicInfo<'a> {
    /// Dynamic linker path from `PT_INTERP`, if present.
    pub interp: Option<&'a str>,
    /// Computed virtual address of the program header table (`AT_PHDR`).
    pub phdr_vaddr: u64,
    /// Relocated virtual entry-point address (`AT_ENTRY`).
    pub entry_vaddr: u64,
    /// Parsed `PT_DYNAMIC` summary, if present and bounds-valid.
    pub dynamic: Option<DynamicSummary>,
    /// `PT_TLS` template summary, if present.
    pub tls: Option<TlsSummary>,
    /// `PT_GNU_STACK` flags summary, if present.
    pub gnu_stack: Option<GnuStackSummary>,
    /// `PT_GNU_RELRO` region summary, if present.
    pub gnu_relro: Option<GnuRelroSummary>,
    /// Count of `PT_LOAD` program headers.
    pub load_count: usize,
    /// Whether an explicit `PT_PHDR` entry was present.
    pub has_pt_phdr: bool,
}

/// Parameters controlling auxiliary vector and credential entries on the initial stack.
#[derive(Clone, Copy, Debug)]
pub struct InitialStackParams<'a> {
    /// Load bias applied to the main executable (`0` for `ET_EXEC`, base VA for `ET_DYN`).
    pub load_bias: u64,
    /// Load base virtual address of the dynamic linker (`AT_BASE`), or `0` if static.
    pub interp_base: u64,
    /// Zero when no vDSO has been installed.
    pub vdso: u64,
    /// System page size (`AT_PAGESZ`), normally `4096`.
    pub page_size: u64,
    /// Real user ID (`AT_UID`).
    pub uid: u64,
    /// Effective user ID (`AT_EUID`).
    pub euid: u64,
    /// Real group ID (`AT_GID`).
    pub gid: u64,
    /// Effective group ID (`AT_EGID`).
    pub egid: u64,
    /// Secure-execution flag (`AT_SECURE`, `0` for normal execution).
    pub secure: u64,
    /// 16 random bytes written onto the stack and referenced by `AT_RANDOM`.
    pub random: [u8; 16],
    /// NUL-terminated executable path written onto the stack for `AT_EXECFN` (skipped if empty).
    pub execfn: &'a str,
}

impl<'a> InitialStackParams<'a> {
    /// Builds default root-credential stack parameters with `page_size = 4096` and `secure = 0`.
    pub const fn new(load_bias: u64, interp_base: u64, random: [u8; 16], execfn: &'a str) -> Self {
        Self {
            load_bias,
            interp_base,
            vdso: 0,
            page_size: ELF_PAGE_SIZE,
            uid: 0,
            euid: 0,
            gid: 0,
            egid: 0,
            secure: 0,
            random,
            execfn,
        }
    }
}

/// Metadata describing a populated Linux AArch64 initial user stack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitialStackLayout {
    /// Final 16-byte-aligned userspace stack pointer (`SP`) pointing at `argc`.
    pub sp: u64,
    /// Number of `argv` entries placed (excluding trailing `NULL`).
    pub argc: usize,
    /// Number of `envp` entries placed (excluding trailing `NULL`).
    pub envc: usize,
    /// Userspace virtual address of the 16-byte `AT_RANDOM` buffer.
    pub random_ptr: u64,
    /// Userspace virtual address of the NUL-terminated `AT_EXECFN` string (`0` if omitted).
    pub execfn_ptr: u64,
    /// Userspace virtual address of the `auxv[]` array.
    pub auxv_ptr: u64,
    /// Total bytes occupied downward from the 16-byte-aligned `stack_top`.
    pub bytes_used: usize,
    /// Exact auxiliary vector written onto the stack (terminated by `AT_NULL`).
    pub auxv: Vec<AuxvEntry>,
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
        if header.e_machine != ELF_MACHINE {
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
        if ph_end > bytes.len() as u64 {
            return Err(ElfError::BadPhdrTable);
        }

        let img = Self { bytes, header };
        let mut has_interp = false;
        let mut has_tls = false;
        for i in 0..header.e_phnum {
            let ph = img.phdr(i).ok_or(ElfError::BadPhdrTable)?;
            if matches!(ph.p_type, PT_LOAD | PT_INTERP | PT_TLS) {
                let end = ph
                    .p_offset
                    .checked_add(ph.p_filesz)
                    .ok_or(ElfError::SegmentOutOfBounds)?;
                if end > bytes.len() as u64 {
                    return Err(ElfError::SegmentOutOfBounds);
                }
            }
            if ph.p_type == PT_INTERP {
                if has_interp || !(2..=4096).contains(&ph.p_filesz) || img.interp().is_none() {
                    return Err(ElfError::BadInterpreter);
                }
                has_interp = true;
            }
            if ph.p_type == PT_TLS {
                if has_tls || (ph.p_align > 1 && !ph.p_align.is_power_of_two()) {
                    return Err(ElfError::BadTls);
                }
                has_tls = true;
            }
            if matches!(ph.p_type, PT_LOAD | PT_TLS) {
                if ph.p_memsz < ph.p_filesz {
                    return Err(ElfError::SegmentOutOfBounds);
                }
                ph.p_vaddr
                    .checked_add(ph.p_memsz)
                    .ok_or(ElfError::SegmentOutOfBounds)?;
            }
        }
        Ok(img)
    }

    /// Validate the mappings used by the entry point and by libc/ld.so.
    /// Only the initialized TLS prefix needs to be present in a PT_LOAD.
    pub fn validate_exec(&self, bias: u64, limit: u64) -> Result<(), ElfError> {
        let h = self.header();
        if h.e_phentsize != 56
            || usize::from(h.e_phnum) > 65536 / 56
            || h.e_ehsize != 64
            || h.e_version != 1
        {
            return Err(ElfError::BadPhdrTable);
        }
        let (start, end) = self
            .load_span(ELF_PAGE_SIZE)
            .ok_or(ElfError::SegmentOutOfBounds)?;
        if bias & (ELF_PAGE_SIZE - 1) != 0
            || end
                > limit
                    .checked_sub(bias)
                    .ok_or(ElfError::SegmentOutOfBounds)?
            || start + bias < ELF_PAGE_SIZE
        {
            return Err(ElfError::SegmentOutOfBounds);
        }
        self.validate_page_alignment(ELF_PAGE_SIZE)?;
        let loads = self.load_segments();
        if !loads
            .iter()
            .any(|p| p.is_executable() && (p.p_vaddr..p.p_vaddr + p.p_memsz).contains(&h.e_entry))
        {
            return Err(ElfError::SegmentOutOfBounds);
        }
        let in_file = |va: u64, offset: u64, size: u64| {
            loads.iter().any(|p| {
                p.p_offset <= offset
                    && offset + size <= p.p_offset + p.p_filesz
                    && p.p_vaddr + (offset - p.p_offset) == va
            })
        };
        if !in_file(self.phdr_vaddr(0), h.e_phoff, u64::from(h.e_phnum) * 56) {
            return Err(ElfError::BadPhdrTable);
        }
        if let Some(tls) = self.tls_summary() {
            if tls.filesz > 0 && !in_file(tls.vaddr, tls.offset, tls.filesz) {
                return Err(ElfError::BadTls);
            }
        }
        Ok(())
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

    /// Returns the dynamic linker path from `PT_INTERP` (e.g. `"/lib/ld-rusnux.so"`).
    pub fn interp(&self) -> Option<&'a str> {
        let ph = self.find_phdr(PT_INTERP)?;
        let end = ph.p_offset.checked_add(ph.p_filesz)?;
        let start = usize::try_from(ph.p_offset).ok()?;
        let end = usize::try_from(end).ok()?;
        let path = self.bytes.get(start..end)?.strip_suffix(&[0])?;
        if path.is_empty() || path.contains(&0) {
            return None;
        }
        core::str::from_utf8(path).ok()
    }

    /// Alias for [`Self::interp`] returning the `PT_INTERP` dynamic linker path.
    pub fn interp_path(&self) -> Option<&'a str> {
        self.interp()
    }

    /// Returns `true` when every non-empty `PT_LOAD` segment satisfies
    /// `p_vaddr % page_size == p_offset % page_size`.
    pub fn is_page_aligned(&self, page_size: u64) -> bool {
        if page_size == 0 || !page_size.is_power_of_two() {
            return false;
        }
        let mask = page_size - 1;
        for i in 0..self.header.e_phnum {
            let Some(ph) = self.phdr(i) else {
                return false;
            };
            if ph.p_type == PT_LOAD && ph.p_memsz > 0 && (ph.p_vaddr & mask) != (ph.p_offset & mask)
            {
                return false;
            }
        }
        true
    }

    /// Validates that every non-empty `PT_LOAD` segment is congruent modulo `page_size`.
    pub fn validate_page_alignment(&self, page_size: u64) -> Result<(), ElfError> {
        if self.is_page_aligned(page_size) {
            Ok(())
        } else {
            Err(ElfError::BadSegmentAlignment)
        }
    }

    /// Returns the page-aligned `(min_vaddr, max_vaddr)` span across all non-empty `PT_LOAD`
    /// segments, before applying any `load_bias`.
    pub fn load_span(&self, page_size: u64) -> Option<(u64, u64)> {
        if page_size == 0 || !page_size.is_power_of_two() {
            return None;
        }
        let mask = page_size - 1;
        let mut min_va = u64::MAX;
        let mut max_va = 0u64;
        let mut found = false;
        for i in 0..self.header.e_phnum {
            let ph = self.phdr(i)?;
            if ph.p_type == PT_LOAD && ph.p_memsz > 0 {
                let end = ph.p_vaddr.checked_add(ph.p_memsz)?;
                let page_start = ph.p_vaddr & !mask;
                let page_end = end.checked_add(mask)? & !mask;
                min_va = min_va.min(page_start);
                max_va = max_va.max(page_end);
                found = true;
            }
        }
        if found {
            Some((min_va, max_va))
        } else {
            None
        }
    }

    /// Decodes all bounds-checked `Elf64_Dyn` entries from `PT_DYNAMIC` up to `DT_NULL`.
    pub fn dynamic_entries(&self) -> Vec<Elf64Dyn> {
        let mut out = Vec::new();
        let Some(ph) = self.find_phdr(PT_DYNAMIC) else {
            return out;
        };
        let Some(end) = ph.p_offset.checked_add(ph.p_filesz) else {
            return out;
        };
        let (Ok(start), Ok(end)) = (usize::try_from(ph.p_offset), usize::try_from(end)) else {
            return out;
        };
        let Some(slice) = self.bytes.get(start..end) else {
            return out;
        };
        let mut off = 0usize;
        while off + 16 <= slice.len() {
            let d_tag = le_u64(slice, off).cast_signed();
            let d_val = le_u64(slice, off + 8);
            if d_tag == DT_NULL {
                break;
            }
            out.push(Elf64Dyn { d_tag, d_val });
            off += 16;
        }
        out
    }

    /// Summarizes the `PT_DYNAMIC` segment and key dynamic linker tags, if present and valid.
    pub fn dynamic_summary(&self) -> Option<DynamicSummary> {
        let ph = self.find_phdr(PT_DYNAMIC)?;
        let end = ph.p_offset.checked_add(ph.p_filesz)?;
        let start = usize::try_from(ph.p_offset).ok()?;
        let end = usize::try_from(end).ok()?;
        let slice = self.bytes.get(start..end)?;

        let mut summary = DynamicSummary {
            vaddr: ph.p_vaddr,
            offset: ph.p_offset,
            filesz: ph.p_filesz,
            memsz: ph.p_memsz,
            ..DynamicSummary::default()
        };
        let mut off = 0usize;
        while off + 16 <= slice.len() {
            let d_tag = le_u64(slice, off).cast_signed();
            let d_val = le_u64(slice, off + 8);
            if d_tag == DT_NULL {
                break;
            }
            summary.entry_count += 1;
            match d_tag {
                DT_NEEDED => summary.needed_count += 1,
                DT_RELA => summary.has_rela = true,
                DT_RELR => summary.has_relr = true,
                DT_INIT_ARRAY => summary.has_init_array = true,
                DT_GNU_HASH => summary.has_gnu_hash = true,
                DT_STRTAB => summary.strtab = Some(d_val),
                DT_STRSZ => summary.strsz = Some(d_val),
                DT_SYMTAB => summary.symtab = Some(d_val),
                DT_FLAGS => summary.flags |= d_val,
                DT_FLAGS_1 => summary.flags_1 |= d_val,
                _ => {}
            }
            off += 16;
        }
        Some(summary)
    }

    /// Returns a summary of the `PT_TLS` segment, if present.
    pub fn tls_summary(&self) -> Option<TlsSummary> {
        let ph = self.find_phdr(PT_TLS)?;
        Some(TlsSummary {
            vaddr: ph.p_vaddr,
            offset: ph.p_offset,
            filesz: ph.p_filesz,
            memsz: ph.p_memsz,
            align: ph.p_align,
            flags: ph.p_flags,
        })
    }

    /// Returns a summary of the `PT_GNU_STACK` segment, if present.
    pub fn gnu_stack_summary(&self) -> Option<GnuStackSummary> {
        let ph = self.find_phdr(PT_GNU_STACK)?;
        Some(GnuStackSummary {
            flags: ph.p_flags,
            executable: ph.is_executable(),
        })
    }

    /// Returns a summary of the `PT_GNU_RELRO` segment, if present.
    pub fn gnu_relro_summary(&self) -> Option<GnuRelroSummary> {
        let ph = self.find_phdr(PT_GNU_RELRO)?;
        Some(GnuRelroSummary {
            vaddr: ph.p_vaddr,
            offset: ph.p_offset,
            filesz: ph.p_filesz,
            memsz: ph.p_memsz,
            align: ph.p_align,
        })
    }

    /// Returns combined dynamic-linking metadata computed for `load_bias`.
    pub fn dynamic_info(&self, load_bias: u64) -> ElfDynamicInfo<'a> {
        let mut load_count = 0usize;
        for i in 0..self.header.e_phnum {
            if let Some(ph) = self.phdr(i) {
                if ph.p_type == PT_LOAD {
                    load_count += 1;
                }
            }
        }
        ElfDynamicInfo {
            interp: self.interp_path(),
            phdr_vaddr: self.phdr_vaddr(load_bias),
            entry_vaddr: self.relocated_entry(load_bias),
            dynamic: self.dynamic_summary(),
            tls: self.tls_summary(),
            gnu_stack: self.gnu_stack_summary(),
            gnu_relro: self.gnu_relro_summary(),
            load_count,
            has_pt_phdr: self.has_phdr(),
        }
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
        let ph_bytes =
            u64::from(self.header.e_phnum).saturating_mul(u64::from(self.header.e_phentsize));
        let ph_end = self.header.e_phoff.saturating_add(ph_bytes);
        for i in 0..self.header.e_phnum {
            if let Some(seg) = self.phdr(i) {
                if seg.p_type == PT_LOAD {
                    let seg_file_end = seg.p_offset.saturating_add(seg.p_filesz);
                    if self.header.e_phoff >= seg.p_offset && ph_end <= seg_file_end {
                        let base = if self.is_pie() {
                            load_bias.wrapping_add(seg.p_vaddr)
                        } else {
                            seg.p_vaddr
                        };
                        return base.wrapping_add(self.header.e_phoff - seg.p_offset);
                    }
                }
            }
        }
        if let Some(first_load) = self.find_phdr(PT_LOAD) {
            let base = if self.is_pie() {
                load_bias.wrapping_add(first_load.p_vaddr)
            } else {
                first_load.p_vaddr
            };
            return base.wrapping_add(self.header.e_phoff.saturating_sub(first_load.p_offset));
        }
        if self.is_pie() {
            load_bias.wrapping_add(self.header.e_phoff)
        } else {
            self.header.e_phoff
        }
    }

    /// Builds the auxiliary vector using explicit [`InitialStackParams`].
    fn build_auxv_for_params(
        &self,
        params: &InitialStackParams<'_>,
        random_ptr: u64,
        execfn_ptr: u64,
    ) -> Vec<AuxvEntry> {
        let mut auxv = Vec::with_capacity(MAX_AUXV);
        auxv.push(AuxvEntry {
            key: AT_PHDR,
            value: self.phdr_vaddr(params.load_bias),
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
            value: params.page_size,
        });
        auxv.push(AuxvEntry {
            key: AT_BASE,
            value: params.interp_base,
        });
        auxv.push(AuxvEntry {
            key: AT_FLAGS,
            value: 0,
        });
        auxv.push(AuxvEntry {
            key: AT_ENTRY,
            value: self.relocated_entry(params.load_bias),
        });
        auxv.push(AuxvEntry {
            key: AT_UID,
            value: params.uid,
        });
        auxv.push(AuxvEntry {
            key: AT_EUID,
            value: params.euid,
        });
        auxv.push(AuxvEntry {
            key: AT_GID,
            value: params.gid,
        });
        auxv.push(AuxvEntry {
            key: AT_EGID,
            value: params.egid,
        });
        auxv.push(AuxvEntry {
            key: AT_SECURE,
            value: params.secure,
        });
        auxv.push(AuxvEntry {
            key: AT_RANDOM,
            value: random_ptr,
        });
        // AArch64 FP + ASIMD are enabled by the kernel. No optional ISA
        // extensions are assumed across different CPUs.
        auxv.push(AuxvEntry {
            key: AuxvType::AT_HWCAP as u64,
            value: 3,
        });
        auxv.push(AuxvEntry {
            key: AuxvType::AT_CLKTCK as u64,
            value: 100,
        });
        auxv.push(AuxvEntry {
            key: AuxvType::AT_HWCAP2 as u64,
            value: 0,
        });
        if params.vdso != 0 {
            auxv.push(AuxvEntry {
                key: AT_SYSINFO_EHDR,
                value: params.vdso,
            });
        }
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

    /// Builds the initial Linux AArch64 auxiliary vector (`auxv`) terminated by `AT_NULL`.
    pub fn build_auxv(
        &self,
        load_bias: u64,
        interp_base: u64,
        page_size: u64,
        random_ptr: u64,
        execfn_ptr: u64,
    ) -> Vec<AuxvEntry> {
        let mut params = InitialStackParams::new(load_bias, interp_base, [0; 16], "");
        params.page_size = page_size;
        self.build_auxv_for_params(&params, random_ptr, execfn_ptr)
    }
}

/// Computes a conservative upper bound in bytes for [`build_initial_stack`].
pub fn estimate_initial_stack_bytes(argv: &[&str], envp: &[&str], execfn: &str) -> Option<usize> {
    let mut info = 0usize;
    if !execfn.is_empty() {
        info = info.checked_add(execfn.len().checked_add(1)?)?;
    }
    for s in argv {
        info = info.checked_add(s.len().checked_add(1)?)?;
    }
    for s in envp {
        info = info.checked_add(s.len().checked_add(1)?)?;
    }
    // 16 bytes for AT_RANDOM + up to 15 bytes alignment before AT_RANDOM.
    info = info.checked_add(31)?;
    // argc + argv + NULL + envp + NULL + up to MAX_AUXV auxv (key, value) pairs.
    let table_words = 1usize
        .checked_add(argv.len())?
        .checked_add(1)?
        .checked_add(envp.len())?
        .checked_add(1)?
        .checked_add(MAX_AUXV * 2)?;
    let table_bytes = table_words.checked_mul(8)?;
    // Up to 15 bytes top alignment + 15 bytes final SP alignment.
    let total = info.checked_add(table_bytes)?.checked_add(32)?;
    Some((total + 15) & !15)
}

/// Builds a 16-byte-aligned Linux AArch64 initial user stack inside `stack_buf`.
///
/// `stack_buf` corresponds to the userspace virtual address range
/// `[stack_top - stack_buf.len(), stack_top)`. `stack_top` is aligned down to
/// 16 bytes before data is placed. On success, `layout.sp` points directly at
/// `argc` and is guaranteed to satisfy `layout.sp % 16 == 0`.
pub fn build_initial_stack(
    image: &Elf64Image<'_>,
    argv: &[&str],
    envp: &[&str],
    params: &InitialStackParams<'_>,
    stack_top: u64,
    stack_buf: &mut [u8],
) -> Result<InitialStackLayout, StackError> {
    let stack_base = stack_top
        .checked_sub(stack_buf.len() as u64)
        .ok_or(StackError::InvalidStackRange)?;
    let aligned_top = stack_top & !0xf;
    if aligned_top < stack_base {
        return Err(StackError::StackTooSmall);
    }

    let mut cursor = aligned_top;
    let push_bytes =
        |buf: &mut [u8], cur: &mut u64, data: &[u8], nul: bool| -> Result<u64, StackError> {
            let need = data
                .len()
                .checked_add(usize::from(nul))
                .ok_or(StackError::StackTooSmall)?;
            let next = cur
                .checked_sub(need as u64)
                .ok_or(StackError::StackTooSmall)?;
            if next < stack_base {
                return Err(StackError::StackTooSmall);
            }
            let off = (next - stack_base) as usize;
            buf[off..off + data.len()].copy_from_slice(data);
            if nul {
                buf[off + data.len()] = 0;
            }
            *cur = next;
            Ok(next)
        };

    // 1. Information block (high addresses): AT_EXECFN, envp strings, argv strings, AT_RANDOM.
    let execfn_ptr = if params.execfn.is_empty() {
        0
    } else {
        push_bytes(stack_buf, &mut cursor, params.execfn.as_bytes(), true)?
    };

    let mut env_ptrs = Vec::with_capacity(envp.len());
    for s in envp.iter().rev() {
        env_ptrs.push(push_bytes(stack_buf, &mut cursor, s.as_bytes(), true)?);
    }
    env_ptrs.reverse();

    let mut arg_ptrs = Vec::with_capacity(argv.len());
    for s in argv.iter().rev() {
        arg_ptrs.push(push_bytes(stack_buf, &mut cursor, s.as_bytes(), true)?);
    }
    arg_ptrs.reverse();

    // Align the 16-byte AT_RANDOM payload cleanly on a 16-byte boundary.
    let rand_pad_base = cursor & !0xf;
    if rand_pad_base < stack_base {
        return Err(StackError::StackTooSmall);
    }
    let rand_gap_off = (rand_pad_base - stack_base) as usize;
    let rand_gap_len = (cursor - rand_pad_base) as usize;
    stack_buf[rand_gap_off..rand_gap_off + rand_gap_len].fill(0);
    cursor = rand_pad_base;
    let random_ptr = push_bytes(stack_buf, &mut cursor, &params.random, false)?;

    // 2. Build auxiliary vector with final stack pointers.
    let auxv = image.build_auxv_for_params(params, random_ptr, execfn_ptr);

    // 3. Reserve contiguous argc / argv[] / NULL / envp[] / NULL / auxv[] block with 16-byte SP.
    let table_words = 1usize
        .checked_add(arg_ptrs.len())
        .and_then(|v| v.checked_add(1))
        .and_then(|v| v.checked_add(env_ptrs.len()))
        .and_then(|v| v.checked_add(1))
        .and_then(|v| v.checked_add(auxv.len().checked_mul(2)?))
        .ok_or(StackError::StackTooSmall)?;
    let table_bytes = table_words
        .checked_mul(8)
        .ok_or(StackError::StackTooSmall)? as u64;
    let sp_raw = cursor
        .checked_sub(table_bytes)
        .ok_or(StackError::StackTooSmall)?;
    let sp = sp_raw & !0xf;
    if sp < stack_base {
        return Err(StackError::StackTooSmall);
    }

    // Zero any alignment padding between the end of auxv[] and the info block.
    let pad_start = (sp + table_bytes - stack_base) as usize;
    let pad_end = (cursor - stack_base) as usize;
    stack_buf[pad_start..pad_end].fill(0);

    // Write pointer/auxv tables starting at `sp`.
    let auxv_ptr = sp + ((1 + arg_ptrs.len() + 1 + env_ptrs.len() + 1) * 8) as u64;
    let mut off = (sp - stack_base) as usize;
    let mut write_u64 = |val: u64| {
        stack_buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
        off += 8;
    };

    write_u64(arg_ptrs.len() as u64);
    for p in &arg_ptrs {
        write_u64(*p);
    }
    write_u64(0);
    for p in &env_ptrs {
        write_u64(*p);
    }
    write_u64(0);
    for entry in &auxv {
        write_u64(entry.key);
        write_u64(entry.value);
    }

    Ok(InitialStackLayout {
        sp,
        argc: arg_ptrs.len(),
        envc: env_ptrs.len(),
        random_ptr,
        execfn_ptr,
        auxv_ptr,
        bytes_used: (aligned_top - sp) as usize,
        auxv,
    })
}

const TEST_EXE_BIAS: u64 = 0x0040_0000;
const TEST_INTERP_BIAS: u64 = 0x2000_0000;
const TEST_STACK_TOP: u64 = 0x0080_0000;
const TEST_PHOFF: usize = 64;

fn build_test_dynamic_exe() -> Vec<u8> {
    const INTERP_STR: &[u8] = b"/lib/ld-rusnux.so\0";
    let phnum: usize = 8;
    let phent: usize = 56;
    let interp_off: usize = TEST_PHOFF + phnum * phent; // 512 (0x200)
    let dyn_off: usize = 0x220;
    let dyn_bytes: usize = 3 * 16; // DT_NEEDED, DT_RELR, DT_NULL
    let mut exe = alloc::vec![0u8; dyn_off + dyn_bytes];

    write_ehdr(&mut exe, ET_DYN, 0x1200, TEST_PHOFF as u64, phnum as u16);
    let specs = [
        // 0: PT_PHDR
        PhdrSpec {
            p_type: PT_PHDR,
            p_flags: PF_R,
            p_offset: TEST_PHOFF as u64,
            p_vaddr: TEST_PHOFF as u64,
            p_filesz: (phnum * phent) as u64,
            p_memsz: (phnum * phent) as u64,
            p_align: 8,
        },
        // 1: PT_INTERP
        PhdrSpec {
            p_type: PT_INTERP,
            p_flags: PF_R,
            p_offset: interp_off as u64,
            p_vaddr: interp_off as u64,
            p_filesz: INTERP_STR.len() as u64,
            p_memsz: INTERP_STR.len() as u64,
            p_align: 1,
        },
        // 2: PT_LOAD (RX) covering headers + interp
        PhdrSpec {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_X,
            p_offset: 0,
            p_vaddr: 0,
            p_filesz: 0x220,
            p_memsz: 0x1200,
            p_align: 0x1000,
        },
        // 3: PT_LOAD (RW) with non-zero p_vaddr and unaligned p_offset (0x220 % 4096 == 0x1220 % 4096)
        PhdrSpec {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_W,
            p_offset: dyn_off as u64,
            p_vaddr: 0x1220,
            p_filesz: dyn_bytes as u64,
            p_memsz: 0x100,
            p_align: 0x1000,
        },
        // 4: PT_DYNAMIC
        PhdrSpec {
            p_type: PT_DYNAMIC,
            p_flags: PF_R | PF_W,
            p_offset: dyn_off as u64,
            p_vaddr: 0x1220,
            p_filesz: dyn_bytes as u64,
            p_memsz: dyn_bytes as u64,
            p_align: 8,
        },
        // 5: PT_TLS
        PhdrSpec {
            p_type: PT_TLS,
            p_flags: PF_R,
            p_offset: dyn_off as u64,
            p_vaddr: 0x1220,
            p_filesz: 8,
            p_memsz: 32,
            p_align: 8,
        },
        // 6: PT_GNU_STACK (non-executable)
        PhdrSpec {
            p_type: PT_GNU_STACK,
            p_flags: PF_R | PF_W,
            p_offset: 0,
            p_vaddr: 0,
            p_filesz: 0,
            p_memsz: 0,
            p_align: 16,
        },
        // 7: PT_GNU_RELRO
        PhdrSpec {
            p_type: PT_GNU_RELRO,
            p_flags: PF_R,
            p_offset: dyn_off as u64,
            p_vaddr: 0x1220,
            p_filesz: dyn_bytes as u64,
            p_memsz: dyn_bytes as u64,
            p_align: 1,
        },
    ];
    for (index, ph) in specs.into_iter().enumerate() {
        write_phdr(&mut exe, index, ph);
    }

    exe[interp_off..interp_off + INTERP_STR.len()].copy_from_slice(INTERP_STR);
    // Dynamic entries: DT_NEEDED(1), DT_RELR(0x1200), DT_NULL(0)
    write_dyn(&mut exe, dyn_off, DT_NEEDED, 1);
    write_dyn(&mut exe, dyn_off + 16, DT_RELR, 0x1200);
    write_dyn(&mut exe, dyn_off + 32, DT_NULL, 0);
    exe
}

fn verify_test_initial_stack(main_img: &Elf64Image<'_>) -> bool {
    let argv = ["/bin/init", "second_stage"];
    let envp = ["PATH=/bin", "ROOT=/"];
    let random = [
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe,
        0x0f,
    ];
    let mut params = InitialStackParams::new(TEST_EXE_BIAS, TEST_INTERP_BIAS, random, "/bin/init");
    params.vdso = TEST_STACK_TOP - 0x4000;
    let mut stack_buf = alloc::vec![0xaau8; 4096];
    let stack_base = TEST_STACK_TOP - stack_buf.len() as u64;

    let Ok(layout) = build_initial_stack(
        main_img,
        &argv,
        &envp,
        &params,
        TEST_STACK_TOP,
        &mut stack_buf,
    ) else {
        return false;
    };
    if (layout.sp & 0xf) != 0 || layout.argc != 2 || layout.envc != 2 {
        return false;
    }

    let read_u64 = |va: u64| -> Option<u64> {
        let off = usize::try_from(va.checked_sub(stack_base)?).ok()?;
        let bytes = stack_buf.get(off..off + 8)?;
        Some(le_u64(bytes, 0))
    };
    let read_cstr = |va: u64| -> Option<&str> {
        let off = usize::try_from(va.checked_sub(stack_base)?).ok()?;
        let tail = stack_buf.get(off..)?;
        let nul = tail.iter().position(|&b| b == 0)?;
        core::str::from_utf8(&tail[..nul]).ok()
    };

    let mut cur = layout.sp;
    if read_u64(cur) != Some(2) {
        return false;
    }
    cur += 8;
    for expected in argv {
        let Some(ptr) = read_u64(cur) else {
            return false;
        };
        if read_cstr(ptr) != Some(expected) {
            return false;
        }
        cur += 8;
    }
    if read_u64(cur) != Some(0) {
        return false;
    }
    cur += 8;
    for expected in envp {
        let Some(ptr) = read_u64(cur) else {
            return false;
        };
        if read_cstr(ptr) != Some(expected) {
            return false;
        }
        cur += 8;
    }
    if read_u64(cur) != Some(0) {
        return false;
    }
    cur += 8;
    if cur != layout.auxv_ptr {
        return false;
    }

    let mut seen_base = false;
    let mut seen_entry = false;
    let mut seen_phdr = false;
    let mut seen_random = false;
    let mut seen_execfn = false;
    let mut seen_vdso = false;
    let mut seen_null = false;
    for _ in 0..32 {
        let (Some(k), Some(v)) = (read_u64(cur), read_u64(cur + 8)) else {
            return false;
        };
        cur += 16;
        match k {
            AT_SYSINFO_EHDR => seen_vdso = v == params.vdso,
            AT_BASE => seen_base = v == TEST_INTERP_BIAS,
            AT_ENTRY => seen_entry = v == TEST_EXE_BIAS + 0x1200,
            AT_PHDR => seen_phdr = v == TEST_EXE_BIAS + TEST_PHOFF as u64,
            AT_RANDOM => {
                if let Some(off) = v
                    .checked_sub(stack_base)
                    .and_then(|o| usize::try_from(o).ok())
                {
                    seen_random = stack_buf.get(off..off + 16) == Some(&random[..]);
                }
            }
            AT_EXECFN => seen_execfn = read_cstr(v) == Some("/bin/init"),
            AT_NULL => {
                seen_null = v == 0;
                break;
            }
            _ => {}
        }
    }
    if !(seen_base
        && seen_entry
        && seen_phdr
        && seen_random
        && seen_execfn
        && seen_vdso
        && seen_null)
    {
        return false;
    }

    // Verify unaligned stack_top still yields a 16-byte-aligned SP.
    let mut unaligned_buf = alloc::vec![0u8; 4096];
    let Ok(unaligned_layout) = build_initial_stack(
        main_img,
        &argv,
        &envp,
        &params,
        TEST_STACK_TOP + 8,
        &mut unaligned_buf,
    ) else {
        return false;
    };
    (unaligned_layout.sp & 0xf) == 0
}

/// Self-test verifying dynamic ELF64 parsing (`PT_INTERP`, `PT_PHDR`, `PT_DYNAMIC`,
/// `PT_TLS`, `PT_GNU_STACK`, `PT_GNU_RELRO`, non-zero/unaligned `PT_LOAD`) and the
/// 16-byte-aligned AArch64 initial stack builder (`argc`, `argv`, `envp`, `auxv`).
pub fn selftest_elf_dynamic() -> bool {
    let exe = build_test_dynamic_exe();

    // Build synthetic ET_DYN interpreter (linker64 stub) with non-zero base p_vaddr = 0x1000.
    let mut interp = alloc::vec![0u8; 64 + 56];
    write_ehdr(&mut interp, ET_DYN, 0x2340, 64, 1);
    write_phdr(
        &mut interp,
        0,
        PhdrSpec {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_X,
            p_offset: 0,
            p_vaddr: 0x1000,
            p_filesz: (64 + 56) as u64,
            p_memsz: 0x2000,
            p_align: 0x1000,
        },
    );

    let Ok(main_img) = Elf64Image::parse(&exe) else {
        return false;
    };
    let Ok(interp_img) = Elf64Image::parse(&interp) else {
        return false;
    };

    if main_img.interp_path() != Some("/lib/ld-rusnux.so") {
        return false;
    }
    if main_img.phdr_vaddr(TEST_EXE_BIAS) != TEST_EXE_BIAS + TEST_PHOFF as u64 {
        return false;
    }
    if main_img.relocated_entry(TEST_EXE_BIAS) != TEST_EXE_BIAS + 0x1200 {
        return false;
    }
    if !main_img.is_page_aligned(ELF_PAGE_SIZE) {
        return false;
    }
    if main_img.load_span(ELF_PAGE_SIZE) != Some((0, 0x2000)) {
        return false;
    }
    let Some(dyn_sum) = main_img.dynamic_summary() else {
        return false;
    };
    if dyn_sum.entry_count != 2 || dyn_sum.needed_count != 1 || !dyn_sum.has_relr {
        return false;
    }
    if main_img.tls_summary().map(|t| t.memsz) != Some(32) {
        return false;
    }
    if main_img.gnu_stack_summary().map(|s| s.executable) != Some(false) {
        return false;
    }
    if main_img.gnu_relro_summary().map(|r| r.vaddr) != Some(0x1220) {
        return false;
    }
    if interp_img.interp_path().is_some()
        || interp_img.relocated_entry(TEST_INTERP_BIAS) != TEST_INTERP_BIAS + 0x2340
    {
        return false;
    }

    // Verify phdr_vaddr() fallback when PT_PHDR is absent.
    let mut no_pt_phdr = alloc::vec![0u8; 64 + 56];
    write_ehdr(&mut no_pt_phdr, ET_DYN, 0x100, 64, 1);
    write_phdr(
        &mut no_pt_phdr,
        0,
        PhdrSpec {
            p_type: PT_LOAD,
            p_flags: PF_R | PF_X,
            p_offset: 0,
            p_vaddr: 0x1000,
            p_filesz: 120,
            p_memsz: 4096,
            p_align: 4096,
        },
    );
    let Ok(fallback_img) = Elf64Image::parse(&no_pt_phdr) else {
        return false;
    };
    if fallback_img.phdr_vaddr(TEST_EXE_BIAS) != TEST_EXE_BIAS + 0x1040 {
        return false;
    }

    verify_test_initial_stack(&main_img)
}

fn write_ehdr(buf: &mut [u8], e_type: u16, e_entry: u64, e_phoff: u64, e_phnum: u16) {
    buf[0..4].copy_from_slice(&ELF_MAGIC);
    buf[4] = ELFCLASS64;
    buf[5] = ELFDATA2LSB;
    buf[6] = EV_CURRENT;
    buf[16..18].copy_from_slice(&e_type.to_le_bytes());
    buf[18..20].copy_from_slice(&ELF_MACHINE.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&e_entry.to_le_bytes());
    buf[32..40].copy_from_slice(&e_phoff.to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&e_phnum.to_le_bytes());
}

struct PhdrSpec {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

fn write_phdr(buf: &mut [u8], index: usize, ph: PhdrSpec) {
    let off = 64 + index * 56;
    buf[off..off + 4].copy_from_slice(&ph.p_type.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&ph.p_flags.to_le_bytes());
    buf[off + 8..off + 16].copy_from_slice(&ph.p_offset.to_le_bytes());
    buf[off + 16..off + 24].copy_from_slice(&ph.p_vaddr.to_le_bytes());
    buf[off + 24..off + 32].copy_from_slice(&ph.p_vaddr.to_le_bytes());
    buf[off + 32..off + 40].copy_from_slice(&ph.p_filesz.to_le_bytes());
    buf[off + 40..off + 48].copy_from_slice(&ph.p_memsz.to_le_bytes());
    buf[off + 48..off + 56].copy_from_slice(&ph.p_align.to_le_bytes());
}

fn write_dyn(buf: &mut [u8], off: usize, d_tag: i64, d_val: u64) {
    buf[off..off + 8].copy_from_slice(&d_tag.cast_unsigned().to_le_bytes());
    buf[off + 8..off + 16].copy_from_slice(&d_val.to_le_bytes());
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
