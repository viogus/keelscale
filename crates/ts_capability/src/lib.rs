#![doc = include_str!("../README.md")]
#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

#[cfg(any(feature = "node", feature = "peer"))]
extern crate alloc;

pub mod version;
pub use version::CapabilityVersion;

#[cfg(feature = "node")]
pub mod node;

#[cfg(feature = "peer")]
pub mod peer;
