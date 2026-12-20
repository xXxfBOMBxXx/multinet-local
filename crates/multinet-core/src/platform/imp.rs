//! Selects the platform implementation at compile time.
//!
//! The public surface is identical on every platform so the rest of the core never branches
//! on the operating system.

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod sys;

#[cfg(windows)]
#[path = "windows.rs"]
mod sys;

#[cfg(not(any(target_os = "linux", windows)))]
#[path = "unsupported.rs"]
mod sys;

pub use sys::*;
