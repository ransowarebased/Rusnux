#![no_std]
//! Device-mapper targets stacked on [`BlockDevice`].

use rusnux_block::{ramdisk, BlockDevice, StorageError};
use rusnux_lib::crypto::{sha1, sha256};

#[path = "dm-verity-target.rs"]
pub mod verity;
