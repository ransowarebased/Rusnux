//! ACPI RSDP / XSDT / RSDT / MADT CPU discovery (Linux `arch/x86/kernel/acpi/`).
//!
//! Discovers usable Local APIC and x2APIC IDs from the firmware ACPI MADT
//! (`"APIC"`) table before `ExitBootServices`, storing the result into a small
//! fixed-size [`AcpiCpuTable`] so the kernel never depends on ACPI tables
//! remaining mapped after firmware handoff.

use crate::boot::pe::EfiGuid;
use crate::smp::MAX_CPUS;

/// UEFI `EFI_ACPI_20_TABLE_GUID` (`8868e871-e4f1-11d3-bc22-0080c73c8881`).
pub const EFI_ACPI_20_TABLE_GUID: EfiGuid = EfiGuid {
    data1: 0x8868_e871,
    data2: 0xe4f1,
    data3: 0x11d3,
    data4: [0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81],
};

/// UEFI `ACPI_TABLE_GUID` (`eb9d2d30-2d88-11d3-9a16-0090273fc14d`, ACPI 1.0).
pub const EFI_ACPI_10_TABLE_GUID: EfiGuid = EfiGuid {
    data1: 0xeb9d_2d30,
    data2: 0x2d88,
    data3: 0x11d3,
    data4: [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
};

/// UEFI `EFI_CONFIGURATION_TABLE` entry (UEFI Spec Section 4.6).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EfiConfigurationTable {
    /// Vendor GUID identifying the table format.
    pub vendor_guid: EfiGuid,
    /// Physical/identity-mapped address of the firmware table.
    pub vendor_table: usize,
}

const _: () = {
    assert!(core::mem::size_of::<EfiConfigurationTable>() == 24);
};

const RSDP_V1_LEN: usize = 20;
const RSDP_V2_MIN_LEN: usize = 36;
const RSDP_MAX_LEN: usize = 4096;
const SDT_HEADER_LEN: usize = 36;
const SDT_MAX_LEN: usize = 1024 * 1024;
const MADT_HEADER_LEN: usize = 44;

const MADT_TYPE_LOCAL_APIC: u8 = 0;
const MADT_TYPE_LAPIC_ADDR_OVERRIDE: u8 = 5;
const MADT_TYPE_LOCAL_X2APIC: u8 = 9;
/// Bit 0 = Processor Enabled, Bit 1 = Online Capable (ACPI 6.3+).
const MADT_LAPIC_USABLE_MASK: u32 = 0x3;

/// Parsed RSDP root table physical addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RsdpInfo {
    /// ACPI revision (`0` for 1.0, `>= 2` for 2.0+).
    pub revision: u8,
    /// 32-bit physical address of the RSDT (0 if absent).
    pub rsdt_addr: u64,
    /// 64-bit physical address of the XSDT (0 if ACPI 1.0 or absent).
    pub xsdt_addr: u64,
}

/// Fixed-size list of usable Local APIC IDs extracted from the ACPI MADT.
///
/// Logical CPU `0` is always the BSP (`apic_ids[0] == bsp_apic_id`), followed
/// by all distinct enabled / online-capable APs up to [`MAX_CPUS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcpiCpuTable {
    /// Local APIC / x2APIC IDs indexed by logical CPU ID.
    pub apic_ids: [u32; MAX_CPUS],
    /// Number of valid entries in `apic_ids` (`1..=MAX_CPUS`).
    pub count: usize,
    /// Local APIC MMIO base address reported by the MADT (or 0 if unavailable).
    pub lapic_addr: u64,
}

impl AcpiCpuTable {
    /// Creates a fallback table containing only the boot processor.
    pub const fn single_bsp(bsp_apic_id: u32) -> Self {
        let mut apic_ids = [0u32; MAX_CPUS];
        apic_ids[0] = bsp_apic_id;
        Self {
            apic_ids,
            count: 1,
            lapic_addr: 0,
        }
    }

    /// Returns the slice of discovered Local APIC IDs (BSP first).
    #[inline]
    pub fn as_slice(&self) -> &[u32] {
        let len = self.count.min(MAX_CPUS);
        &self.apic_ids[..len]
    }

    fn push_unique(&mut self, apic_id: u32) {
        if self.count >= MAX_CPUS {
            return;
        }
        if self.apic_ids[..self.count].contains(&apic_id) {
            return;
        }
        self.apic_ids[self.count] = apic_id;
        self.count += 1;
    }
}

#[inline]
fn checksum_ok(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b)) == 0
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let s = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let s = bytes.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Validates an ACPI RSDP byte buffer and extracts its RSDT/XSDT addresses.
pub fn parse_rsdp(bytes: &[u8]) -> Option<RsdpInfo> {
    if bytes.len() < RSDP_V1_LEN || &bytes[0..8] != b"RSD PTR " {
        return None;
    }
    if !checksum_ok(&bytes[..RSDP_V1_LEN]) {
        return None;
    }
    let revision = bytes[15];
    let rsdt_addr = u64::from(read_u32_le(bytes, 16)?);
    if revision < 2 {
        return Some(RsdpInfo {
            revision,
            rsdt_addr,
            xsdt_addr: 0,
        });
    }
    if bytes.len() < RSDP_V2_MIN_LEN {
        return None;
    }
    let length = read_u32_le(bytes, 20)? as usize;
    if !(RSDP_V2_MIN_LEN..=RSDP_MAX_LEN).contains(&length) || bytes.len() < length {
        return None;
    }
    if !checksum_ok(&bytes[..length]) {
        return None;
    }
    let xsdt_addr = read_u64_le(bytes, 24)?;
    Some(RsdpInfo {
        revision,
        rsdt_addr,
        xsdt_addr,
    })
}

/// Validates a standard 36-byte ACPI SDT header and returns `(signature, length)`.
pub fn validate_sdt_header(bytes: &[u8]) -> Option<([u8; 4], usize)> {
    if bytes.len() < SDT_HEADER_LEN {
        return None;
    }
    let sig = [bytes[0], bytes[1], bytes[2], bytes[3]];
    let len = read_u32_le(bytes, 4)? as usize;
    if !(SDT_HEADER_LEN..=SDT_MAX_LEN).contains(&len) || bytes.len() < len {
        return None;
    }
    if !checksum_ok(&bytes[..len]) {
        return None;
    }
    Some((sig, len))
}

/// Parses an ACPI MADT (`"APIC"`) table into an [`AcpiCpuTable`], placing
/// `bsp_apic_id` at logical index `0` and appending all other enabled /
/// online-capable Local APIC and x2APIC IDs up to [`MAX_CPUS`].
pub fn parse_madt(bytes: &[u8], bsp_apic_id: u32) -> Option<AcpiCpuTable> {
    let (sig, len) = validate_sdt_header(bytes)?;
    if &sig != b"APIC" || len < MADT_HEADER_LEN {
        return None;
    }
    let mut table = AcpiCpuTable::single_bsp(bsp_apic_id);
    table.lapic_addr = u64::from(read_u32_le(bytes, 36)?);

    let mut off = MADT_HEADER_LEN;
    while off < len {
        let entry_type = *bytes.get(off)?;
        let entry_len = usize::from(*bytes.get(off + 1)?);
        if entry_len < 2 || off.checked_add(entry_len)? > len {
            return None;
        }
        let rec = &bytes[off..off + entry_len];
        match entry_type {
            MADT_TYPE_LOCAL_APIC if entry_len >= 8 => {
                let apic_id = u32::from(rec[3]);
                let flags = read_u32_le(rec, 4)?;
                if (flags & MADT_LAPIC_USABLE_MASK) != 0 {
                    table.push_unique(apic_id);
                }
            }
            MADT_TYPE_LAPIC_ADDR_OVERRIDE if entry_len >= 12 => {
                table.lapic_addr = read_u64_le(rec, 4)?;
            }
            MADT_TYPE_LOCAL_X2APIC if entry_len >= 16 => {
                let x2apic_id = read_u32_le(rec, 4)?;
                let flags = read_u32_le(rec, 8)?;
                if (flags & MADT_LAPIC_USABLE_MASK) != 0 {
                    table.push_unique(x2apic_id);
                }
            }
            _ => {}
        }
        off += entry_len;
    }
    Some(table)
}

/// Locates the RSDP physical address in the UEFI configuration table array,
/// preferring ACPI 2.0 (`EFI_ACPI_20_TABLE_GUID`) over ACPI 1.0.
pub fn find_rsdp_in_config_table(entries: &[EfiConfigurationTable]) -> Option<usize> {
    let mut acpi1 = None;
    for entry in entries {
        if entry.vendor_table == 0 {
            continue;
        }
        if entry.vendor_guid == EFI_ACPI_20_TABLE_GUID {
            return Some(entry.vendor_table);
        }
        if entry.vendor_guid == EFI_ACPI_10_TABLE_GUID && acpi1.is_none() {
            acpi1 = Some(entry.vendor_table);
        }
    }
    acpi1
}

/// Reads an ACPI SDT at physical/identity-mapped address `addr` and returns a
/// slice over its full validated table length.
///
/// # Safety
/// `addr` must point to readable identity-mapped firmware ACPI memory.
unsafe fn read_sdt_slice<'a>(addr: u64) -> Option<&'a [u8]> {
    let ptr = usize::try_from(addr).ok()?;
    if ptr == 0 {
        return None;
    }
    // SAFETY: Caller guarantees `addr` points to readable firmware ACPI memory.
    let hdr = unsafe { core::slice::from_raw_parts(ptr as *const u8, SDT_HEADER_LEN) };
    let len = read_u32_le(hdr, 4)? as usize;
    if !(SDT_HEADER_LEN..=SDT_MAX_LEN).contains(&len) {
        return None;
    }
    // SAFETY: Firmware SDT header declared `len` bytes within the bounded ACPI table.
    let full = unsafe { core::slice::from_raw_parts(ptr as *const u8, len) };
    validate_sdt_header(full).map(|_| full)
}

/// Scans an XSDT or RSDT slice for an `"APIC"` (MADT) child table and parses it.
///
/// # Safety
/// Child table addresses in `sdt` must point to readable identity-mapped ACPI memory.
unsafe fn find_madt_from_sdt(sdt: &[u8], entry_size: usize, bsp_apic_id: u32) -> Option<AcpiCpuTable> {
    let payload = sdt.get(SDT_HEADER_LEN..)?;
    for chunk in payload.chunks_exact(entry_size) {
        let addr = match entry_size {
            8 => u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]),
            4 => u64::from(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])),
            _ => return None,
        };
        // SAFETY: Forwarded caller contract for ACPI firmware pointers.
        if let Some(child) = unsafe { read_sdt_slice(addr) } {
            if child.get(0..4) == Some(b"APIC") {
                if let Some(parsed) = parse_madt(child, bsp_apic_id) {
                    return Some(parsed);
                }
            }
        }
    }
    None
}

/// Discovers usable CPUs from the UEFI `SystemTable` configuration table array
/// BEFORE `ExitBootServices`.
///
/// Falls back cleanly to a single-BSP [`AcpiCpuTable`] if ACPI tables are
/// absent or fail checksum/bounds validation.
///
/// # Safety
/// Must be called before `ExitBootServices` with `config_table` and
/// `num_entries` taken directly from a live UEFI `EFI_SYSTEM_TABLE`.
pub unsafe fn discover_cpus_from_efi(
    num_entries: usize,
    config_table: *const EfiConfigurationTable,
    bsp_apic_id: u32,
) -> AcpiCpuTable {
    let fallback = AcpiCpuTable::single_bsp(bsp_apic_id);
    if config_table.is_null() || num_entries == 0 || num_entries > 4096 {
        return fallback;
    }
    // SAFETY: Caller supplies a valid live UEFI configuration table array.
    let entries = unsafe { core::slice::from_raw_parts(config_table, num_entries) };
    let Some(rsdp_addr) = find_rsdp_in_config_table(entries) else {
        return fallback;
    };
    // SAFETY: UEFI firmware guarantees the ACPI RSDP pointer is readable before ExitBootServices.
    let rsdp_head = unsafe { core::slice::from_raw_parts(rsdp_addr as *const u8, RSDP_V2_MIN_LEN) };
    let rsdp_len = if rsdp_head[15] >= 2 {
        let declared = read_u32_le(rsdp_head, 20).unwrap_or(0) as usize;
        if (RSDP_V2_MIN_LEN..=RSDP_MAX_LEN).contains(&declared) {
            declared
        } else {
            return fallback;
        }
    } else {
        RSDP_V1_LEN
    };
    // SAFETY: RSDP length was bounds-checked against `[RSDP_V1_LEN, RSDP_MAX_LEN]`.
    let rsdp_bytes = unsafe { core::slice::from_raw_parts(rsdp_addr as *const u8, rsdp_len) };
    let Some(rsdp) = parse_rsdp(rsdp_bytes) else {
        return fallback;
    };
    if rsdp.xsdt_addr != 0 {
        // SAFETY: Validated RSDP points to firmware XSDT.
        if let Some(xsdt) = unsafe { read_sdt_slice(rsdp.xsdt_addr) } {
            if xsdt.get(0..4) == Some(b"XSDT") {
                // SAFETY: Validated XSDT entries point to firmware SDTs.
                if let Some(cpus) = unsafe { find_madt_from_sdt(xsdt, 8, bsp_apic_id) } {
                    return cpus;
                }
            }
        }
    }
    if rsdp.rsdt_addr != 0 {
        // SAFETY: Validated RSDP points to firmware RSDT.
        if let Some(rsdt) = unsafe { read_sdt_slice(rsdp.rsdt_addr) } {
            if rsdt.get(0..4) == Some(b"RSDT") {
                // SAFETY: Validated RSDT entries point to firmware SDTs.
                if let Some(cpus) = unsafe { find_madt_from_sdt(rsdt, 4, bsp_apic_id) } {
                    return cpus;
                }
            }
        }
    }
    fallback
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn fix_checksum(buf: &mut [u8], csum_off: usize) {
        buf[csum_off] = 0;
        let sum = buf.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        buf[csum_off] = sum.wrapping_neg();
    }

    fn build_rsdp_v2(rsdt: u32, xsdt: u64) -> Vec<u8> {
        let mut buf = vec![0u8; 36];
        buf[0..8].copy_from_slice(b"RSD PTR ");
        buf[15] = 2;
        buf[16..20].copy_from_slice(&rsdt.to_le_bytes());
        buf[20..24].copy_from_slice(&36u32.to_le_bytes());
        buf[24..32].copy_from_slice(&xsdt.to_le_bytes());
        fix_checksum(&mut buf[..20], 8);
        fix_checksum(&mut buf, 32);
        buf
    }

    fn build_madt(lapic_addr: u32, records: &[Vec<u8>]) -> Vec<u8> {
        let payload_len: usize = records.iter().map(Vec::len).sum();
        let total = MADT_HEADER_LEN + payload_len;
        let mut buf = vec![0u8; total];
        buf[0..4].copy_from_slice(b"APIC");
        buf[4..8].copy_from_slice(&(total as u32).to_le_bytes());
        buf[36..40].copy_from_slice(&lapic_addr.to_le_bytes());
        let mut off = MADT_HEADER_LEN;
        for r in records {
            buf[off..off + r.len()].copy_from_slice(r);
            off += r.len();
        }
        fix_checksum(&mut buf, 9);
        buf
    }

    fn lapic_rec(apic_id: u8, flags: u32) -> Vec<u8> {
        let mut r = vec![0u8; 8];
        r[0] = MADT_TYPE_LOCAL_APIC;
        r[1] = 8;
        r[3] = apic_id;
        r[4..8].copy_from_slice(&flags.to_le_bytes());
        r
    }

    fn x2apic_rec(x2apic_id: u32, flags: u32) -> Vec<u8> {
        let mut r = vec![0u8; 16];
        r[0] = MADT_TYPE_LOCAL_X2APIC;
        r[1] = 16;
        r[4..8].copy_from_slice(&x2apic_id.to_le_bytes());
        r[8..12].copy_from_slice(&flags.to_le_bytes());
        r
    }

    fn lapic_override_rec(addr: u64) -> Vec<u8> {
        let mut r = vec![0u8; 12];
        r[0] = MADT_TYPE_LAPIC_ADDR_OVERRIDE;
        r[1] = 12;
        r[4..12].copy_from_slice(&addr.to_le_bytes());
        r
    }

    #[test]
    fn parses_rsdp_v1_and_v2_and_rejects_bad_checksums() {
        let mut v2 = build_rsdp_v2(0x1234_0000, 0x0000_0001_5678_0000);
        let parsed = parse_rsdp(&v2).unwrap();
        assert_eq!(parsed.revision, 2);
        assert_eq!(parsed.rsdt_addr, 0x1234_0000);
        assert_eq!(parsed.xsdt_addr, 0x0000_0001_5678_0000);

        v2[31] ^= 1;
        assert_eq!(parse_rsdp(&v2), None);

        let mut v1 = vec![0u8; 20];
        v1[0..8].copy_from_slice(b"RSD PTR ");
        v1[15] = 0;
        v1[16..20].copy_from_slice(&0xfeed_0000u32.to_le_bytes());
        fix_checksum(&mut v1, 8);
        let parsed_v1 = parse_rsdp(&v1).unwrap();
        assert_eq!(parsed_v1.revision, 0);
        assert_eq!(parsed_v1.rsdt_addr, 0xfeed_0000);
        assert_eq!(parsed_v1.xsdt_addr, 0);
    }

    #[test]
    fn parses_madt_lapic_and_x2apic_and_orders_bsp_first() {
        let madt = build_madt(
            0xfee0_0000,
            &[
                lapic_rec(0, 1),                // enabled
                lapic_rec(2, 1),                // enabled (BSP in this test!)
                lapic_rec(3, 0),                // disabled -> skipped
                lapic_rec(4, 2),                // online capable -> included
                x2apic_rec(0x105, 1),           // x2APIC enabled -> included
                x2apic_rec(2, 1),               // duplicate BSP -> deduplicated
                lapic_override_rec(0xfef0_0000), // override base
            ],
        );
        let cpus = parse_madt(&madt, 2).unwrap();
        assert_eq!(cpus.as_slice(), &[2, 0, 4, 0x105]);
        assert_eq!(cpus.lapic_addr, 0xfef0_0000);
    }

    #[test]
    fn rejects_corrupted_or_truncated_madt() {
        let mut madt = build_madt(0xfee0_0000, &[lapic_rec(0, 1), lapic_rec(1, 1)]);
        madt[0] = b'X';
        assert_eq!(parse_madt(&madt, 0), None);

        let mut bad_csum = build_madt(0xfee0_0000, &[lapic_rec(0, 1)]);
        bad_csum[40] ^= 0xff;
        assert_eq!(parse_madt(&bad_csum, 0), None);

        // Zero-length MADT entry must fail instead of looping forever.
        let mut zero_rec = build_madt(0xfee0_0000, &[vec![0, 0, 0, 0]]);
        fix_checksum(&mut zero_rec, 9);
        assert_eq!(parse_madt(&zero_rec, 0), None);
    }

    #[test]
    fn config_table_prefers_acpi_20_over_10() {
        let entries = [
            EfiConfigurationTable {
                vendor_guid: EFI_ACPI_10_TABLE_GUID,
                vendor_table: 0x1000,
            },
            EfiConfigurationTable {
                vendor_guid: EFI_ACPI_20_TABLE_GUID,
                vendor_table: 0x2000,
            },
        ];
        assert_eq!(find_rsdp_in_config_table(&entries), Some(0x2000));
        assert_eq!(find_rsdp_in_config_table(&entries[..1]), Some(0x1000));
        assert_eq!(find_rsdp_in_config_table(&[]), None);
    }
}
