#![no_std]
//! Device-mapper targets stacked on [`BlockDevice`].

use rusnux_block::{BlockDevice, StorageError};
use rusnux_drv_brd as ramdisk;
use rusnux_lib::crypto::{sha1, sha256};

// Hyphenated upstream filename retained without renaming.
#[path = "dm-verity-target.rs"]
pub mod verity;
