#![no_std]
//! Device-mapper targets stacked on [`BlockDevice`].

use rusnux_block::{BlockDevice, StorageError};
use rusnux_drv_brd as ramdisk;
use rusnux_lib::crypto::{sha1, sha256};

pub mod dm_verity_target;

pub use dm_verity_target as verity;
