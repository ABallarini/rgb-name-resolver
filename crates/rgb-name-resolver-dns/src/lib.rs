#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
//! BIP 353 names, TXT selection, local DNSSEC verification and transports.
//!
//! The recursive resolver is transport only. `mock` is test-only and off by
//! default.

mod clock;
mod name;
mod proof;
mod resolver;
mod source;
mod txt;

pub use clock::{FixedClock, SystemClock};
pub use name::{ParsedName, parse_name};
pub use proof::{VerifiedRecord, verify};
#[cfg(feature = "mock")]
pub use resolver::MockResolver;
pub use resolver::{DnsAnswer, DnsResolver};
#[cfg(feature = "doh")]
pub use source::DohSource;
pub use source::{DnssecSource, SharedSource};
#[cfg(feature = "mock")]
pub use source::{MockAnswer, MockSource};
