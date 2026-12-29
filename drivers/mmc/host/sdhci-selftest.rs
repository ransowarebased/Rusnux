use super::*;

/// Hardware-free self-test (< 1 KiB stack) verifying `SdhciProfile`, command
/// encoding, read-only write/erase rejection, `SdhciDiag`, and ADMA2 descriptors.
pub fn selftest_sdhci() -> bool {
    // Synthetic addresses verify that the driver preserves caller-supplied resources.
    let profile = SdhciProfile::msm_v5_emmc(0x1000, 0x3000, 37);
    if profile.base != 0x1000
        || profile.cmdq_base != Some(0x3000)
        || profile.spi_irq != 37
        || !profile.reuse_bootloader_init
        || profile.vendor_regs.is_none()
    {
        return false;
    }

    // Verify command encoding.
    let cmd17 = SdhciCmd::read_blocks(0x10, 1);
    if cmd17.index != CMD17_READ_SINGLE_BLOCK
        || cmd17.arg != 0x10
        || !cmd17.has_data
        || (cmd17.transfer_mode & TRNS_READ) == 0
        || (cmd17.transfer_mode & TRNS_MULTI) != 0
        || cmd17.encoded_cmd_reg() != ((17u16 << 8) | (RespType::R1.flags() | CMD_DATA))
    {
        return false;
    }
    let cmd18 = SdhciCmd::read_blocks(0x20, 4);
    if cmd18.index != CMD18_READ_MULTIPLE_BLOCK
        || (cmd18.transfer_mode & (TRNS_READ | TRNS_MULTI | TRNS_BLK_CNT_EN | TRNS_AUTO_CMD12))
            != (TRNS_READ | TRNS_MULTI | TRNS_BLK_CNT_EN | TRNS_AUTO_CMD12)
    {
        return false;
    }
    let cmd13 = SdhciCmd::send_status(2);
    if cmd13.index != CMD13_SEND_STATUS || cmd13.arg != (2u32 << 16) || cmd13.has_data {
        return false;
    }

    // Verify strict read-only rejection on zero-base host (touches zero MMIO).
    // SAFETY: `base == 0` and `cmdq_base == None` disable all MMIO dereferences in `SdhciHost`.
    let mut host = unsafe { SdhciHost::from_profile(SdhciProfile::generic_mmio(0, 0)) };
    if host.probe() != Err(StorageError::NotInitialized) {
        return false;
    }
    for bad_cmd in [
        CMD24_WRITE_SINGLE_BLOCK,
        CMD25_WRITE_MULTIPLE_BLOCK,
        CMD26_PROGRAM_CID,
        CMD27_PROGRAM_CSD,
        CMD35_ERASE_GROUP_START,
        CMD36_ERASE_GROUP_END,
        CMD38_ERASE,
        CMD42_LOCK_UNLOCK,
        CMD43_Q_MANAGEMENT,
    ] {
        if !is_forbidden_write_cmd(bad_cmd) {
            return false;
        }
        if host.issue_cmd(bad_cmd, 0, RespType::R1) != Err(StorageError::ReadOnly) {
            return false;
        }
    }
    let dummy = [0u8; SECTOR_SIZE];
    if host.write_blocks(0, &dummy) != Err(StorageError::ReadOnly) {
        return false;
    }

    // Verify 1.8V-only caps0 selection (SM6125 live value 0x742dc8b2) and clock encoding.
    if SdhciHost::select_power_ctrl_from_caps(0x742D_C8B2) != PWR_1P8_ON {
        return false;
    }
    if SdhciHost::select_power_ctrl_from_caps(CAPS0_VOLT_3P3 | CAPS0_VOLT_1P8) != PWR_3P3_ON {
        return false;
    }
    if SdhciHost::encode_clk_ctrl(CLOCK_DIV_400KHZ_200MHZ, true, true) != 0xFA05 {
        return false;
    }
    if SdhciHost::encode_clk_ctrl(CLOCK_DIV_25MHZ_200MHZ, true, true) != 0x0405 {
        return false;
    }

    // Verify EXT_CSD[215:212] SEC_COUNT parsing.
    let mut fake_ext_csd = [0u8; SECTOR_SIZE];
    let sample_secs: u32 = 122_142_720; // ~58.2 GiB
    fake_ext_csd[212..216].copy_from_slice(&sample_secs.to_le_bytes());
    if SdhciHost::parse_ext_csd_sec_count(&fake_ext_csd) != u64::from(sample_secs) {
        return false;
    }

    // Verify SdhciDiag default and ADMA2 descriptor layouts.
    let diag = host.diag();
    if diag != SdhciDiag::default() || diag.blocks_read != 0 {
        return false;
    }
    let d32 = Adma2Desc::transfer(0x4000_0000, 512, true);
    let d64 = Adma2Desc64::transfer(0x0001_0000_4000_0000, 512, true);
    core::mem::size_of::<Adma2Desc>() == 8
        && core::mem::size_of::<Adma2Desc64>() == 16
        && (d32.attr & (ADMA2_ATTR_VALID | ADMA2_ATTR_END | ADMA2_ATTR_ACT_TRAN))
            == (ADMA2_ATTR_VALID | ADMA2_ATTR_END | ADMA2_ATTR_ACT_TRAN)
        && d64.addr_hi == 0x0001_0000
        && d64.addr_lo == 0x4000_0000
        && core::mem::size_of::<SdhciHost>() <= 512
}

#[cfg(test)]
#[test]
fn read_only_host_without_mmio() {
    assert!(selftest_sdhci());
    // SAFETY: Zero base and no CQE or vendor mappings. Only guarded paths run.
    let mut host = unsafe { SdhciHost::new(0) };
    host.set_card_geometry(16, SECTOR_SIZE, true);
    assert_eq!(host.snapshot_diag().total_blocks, 16);
    assert_eq!(
        host.read_ext_csd_sec_count(),
        Err(StorageError::NotInitialized)
    );
    let mut data = [0; SECTOR_SIZE];
    assert_eq!(
        host.read_blocks(0, &mut data),
        Err(StorageError::NotInitialized)
    );
    assert_eq!(
        host.read_blocks(16, &mut data),
        Err(StorageError::OutOfBounds)
    );
    assert_eq!(host.write_blocks(0, &data), Err(StorageError::ReadOnly));
    assert_eq!(host.diag().blocks_read, 0);
}
