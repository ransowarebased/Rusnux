//! Cgroup core: one v2 hierarchy plus on-demand v1 hierarchies.
//!
//! Only controllers that are actually enforced are exposed: `pids`, `cpu`
//! bandwidth, `cpuacct` usage and the freezer. There is no memory, cpuset or
//! io controller, and mounting one fails.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod cgroup_core;
#[cfg(test)]
mod tests;

pub use cgroup_core::*;
