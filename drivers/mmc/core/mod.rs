//! Host-independent MMC protocol and read-only block I/O.
#![forbid(unsafe_code)]

pub(crate) mod block;
pub(crate) mod card;
pub(crate) mod host;
pub(crate) mod mmc;
pub(crate) mod mmc_ops;

#[cfg(test)]
mod mmc_test;
