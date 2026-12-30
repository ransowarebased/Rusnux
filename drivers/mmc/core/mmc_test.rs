//! Exercise the MMC protocol with a scripted host and no controller registers.

extern crate std;
use self::std::vec::Vec;
use super::{
    block::{read_blocks, MAX_MULTI_BLOCKS},
    card::{CardState, MmcCard, SECTOR_SIZE},
    host::{MmcHostOps, Timing},
    mmc::{self, Identification},
    mmc_ops::*,
};
use crate::StorageError;

struct TestHost {
    card: MmcCard,
    commands: Vec<MmcCommand>,
    timing: Vec<Timing>,
    ocr: u32,
    status: u32,
    device_type: u8,
    fail_command: Option<u8>,
    fail_clock: bool,
}

impl TestHost {
    fn new() -> Self {
        Self {
            card: MmcCard::new(3, true),
            commands: Vec::new(),
            timing: Vec::new(),
            ocr: 0xc000_0000,
            status: 3 << 9,
            device_type: 2,
            fail_command: None,
            fail_clock: false,
        }
    }

    fn indices(&self) -> Vec<u8> {
        self.commands.iter().map(|cmd| cmd.index).collect()
    }
}

impl MmcHostOps for TestHost {
    fn card(&mut self) -> &mut MmcCard {
        &mut self.card
    }
    fn prepare_read(&mut self) -> Result<(), StorageError> {
        Ok(())
    }
    fn delay_us(&self, _: u64) {}
    fn set_timing(&mut self, timing: Timing) -> Result<(), StorageError> {
        self.timing.push(timing);
        if self.fail_clock && timing != Timing::Identification {
            return Err(StorageError::Timeout);
        }
        Ok(())
    }

    fn request(
        &mut self,
        cmd: MmcCommand,
        data: Option<&mut [u8]>,
    ) -> Result<[u32; 4], StorageError> {
        assert!(!is_forbidden_write_cmd(cmd.index));
        self.commands.push(cmd);
        if self.fail_command == Some(cmd.index) {
            return Err(StorageError::CommandError);
        }
        let mut response = [0; 4];
        match cmd.index {
            CMD1_SEND_OP_COND => response[0] = self.ocr,
            CMD13_SEND_STATUS => response[0] = self.status,
            CMD8_SEND_EXT_CSD => {
                let ext = data.unwrap();
                assert_eq!(ext.len(), SECTOR_SIZE);
                ext[196] = self.device_type;
                ext[212..216].copy_from_slice(&4096u32.to_le_bytes());
            }
            CMD17_READ_SINGLE_BLOCK | CMD18_READ_MULTIPLE_BLOCK => {
                let buf = data.unwrap();
                assert_eq!(
                    cmd.index == CMD17_READ_SINGLE_BLOCK,
                    buf.len() == SECTOR_SIZE
                );
                buf.fill(cmd.arg as u8);
            }
            _ => assert!(data.is_none()),
        }
        Ok(response)
    }
}

#[test]
fn cold_init_discovers_capacity_and_negotiates_high_speed() {
    let mut host = TestHost::new();
    mmc::init_card(&mut host).unwrap();
    assert_eq!(host.indices(), [0, 1, 2, 3, 7, 8, 6]);
    assert_eq!(host.commands[3].arg, 3 << 16);
    assert_eq!(host.commands[6].arg, 0x03b9_0100);
    assert_eq!(host.commands[6].response, RespType::R1b);
    assert_eq!(host.card.block_count, 4096);
    assert_eq!(host.card.state, CardState::Transfer);
    assert_eq!(host.card.init_stage, mmc::INIT_STAGE_READY);
    assert_eq!(host.timing, [Timing::HighSpeed]);
}

#[test]
fn cold_init_handles_byte_addressing_and_optional_ext_csd() {
    let mut host = TestHost::new();
    host.ocr = 1 << 31;
    host.fail_command = Some(CMD8_SEND_EXT_CSD);
    mmc::init_card(&mut host).unwrap();
    assert_eq!(host.indices(), [0, 1, 2, 3, 7, 16, 8]);
    assert_eq!(host.commands[5].arg, 512);
    assert_eq!(host.timing, [Timing::Legacy]);
    assert_eq!(host.card.address(2), Ok(1024));
    assert_eq!(host.card.address(1 << 23), Err(StorageError::OutOfBounds));
}

#[test]
fn speed_falls_back_on_switch_or_clock_error() {
    let mut host = TestHost::new();
    host.fail_command = Some(CMD6_SWITCH);
    mmc::init_card(&mut host).unwrap();
    assert_eq!(host.timing, [Timing::Legacy]);
    let mut host = TestHost::new();
    host.fail_clock = true;
    mmc::init_card(&mut host).unwrap();
    assert_eq!(
        host.timing,
        [Timing::HighSpeed, Timing::Legacy, Timing::Identification]
    );
}

#[test]
fn identification_stops_at_poll_limit() {
    let mut host = TestHost::new();
    host.ocr = 0;
    assert_eq!(
        mmc::identify(&mut host, Identification::Minimal { attempts: 2 }),
        Err(StorageError::Timeout)
    );
    assert_eq!(host.indices(), [0, 1, 1]);
    assert_eq!(host.card.state, CardState::Idle);
}

#[test]
fn handoff_selects_only_standby_cards() {
    let mut host = TestHost::new();
    mmc::resume_card(&mut host);
    assert_eq!(host.indices(), [13, 7]);
    assert_eq!(host.card.state, CardState::Transfer);
    host.status = 4 << 9;
    mmc::resume_card(&mut host);
    assert_eq!(host.indices(), [13, 7, 13]);
}

#[test]
fn reads_split_at_transfer_limit() {
    let mut host = TestHost::new();
    let mut buf = [0; (MAX_MULTI_BLOCKS + 1) * SECTOR_SIZE];
    read_blocks(&mut host, 7, &mut buf).unwrap();
    assert_eq!(host.indices(), [18, 17]);
    let last = 7 + MAX_MULTI_BLOCKS as u32;
    assert_eq!(host.commands[1].arg, last);
    assert_eq!(buf[0], 7);
    assert_eq!(buf[MAX_MULTI_BLOCKS * SECTOR_SIZE], last as u8);
}

#[test]
fn failed_multiblock_retries_each_sector() {
    let mut host = TestHost::new();
    host.fail_command = Some(CMD18_READ_MULTIPLE_BLOCK);
    let mut buf = [0; 2 * SECTOR_SIZE];
    read_blocks(&mut host, 10, &mut buf).unwrap();
    assert_eq!(host.indices(), [18, 17, 17]);
    assert_eq!(buf[..SECTOR_SIZE], [10; SECTOR_SIZE]);
    assert_eq!(buf[SECTOR_SIZE..], [11; SECTOR_SIZE]);
}

#[test]
fn invalid_ranges_do_not_reach_the_host() {
    let mut host = TestHost::new();
    host.card.block_count = 2;
    let mut buf = [0; 2 * SECTOR_SIZE];
    assert_eq!(
        read_blocks(&mut host, 1, &mut buf),
        Err(StorageError::OutOfBounds)
    );
    assert_eq!(
        read_blocks(&mut host, u64::MAX, &mut buf),
        Err(StorageError::OutOfBounds)
    );
    assert_eq!(
        read_blocks(&mut host, 0, &mut buf[1..]),
        Err(StorageError::UnalignedBuffer)
    );
    assert_eq!(read_blocks(&mut host, 0, &mut []), Ok(()));
    assert!(host.commands.is_empty());
}
