//! MultiNet Local — shared core.
//!
//! MultiNet Local is a **link-aware segmented download engine, a multipath local proxy and a
//! fast failover layer**. It never claims to bond a single TCP stream: that requires a
//! cooperating endpoint on the far side, which this software does not have.

#![forbid(unsafe_op_in_unsafe_fn)]

pub mod config;
pub mod dial;
pub mod discover;
pub mod dns;
pub mod health;
pub mod meter;
pub mod model;
pub mod platform;
pub mod secrets;
pub mod util;

pub use model::*;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const USER_AGENT: &str = concat!("MultiNet-Local/", env!("CARGO_PKG_VERSION"));
