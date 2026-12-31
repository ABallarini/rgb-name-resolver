#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
//! Core types, input detection, BIP 321 parsing and RGB invoice policy.
//!
//! No network and no tokio. The only dependency that pulls cryptographic code
//! is `rgb-invoicing`, used to parse RGB invoices.

mod bip321;
mod detect;
mod error;
mod name;
mod rgb;
mod types;

pub use bip321::parse_bip321;
pub use detect::detect;
pub use error::Error;
pub use name::{ParsedName, parse_name};
pub use rgb::parse_rgb_invoice;
pub use types::{
    Assignment, Clock, Detected, DnsName, Encryption, MAX_INPUT_LEN, Network, NoopRecordVerifier,
    Options, ParseOptions, PaymentUri, Proof, ProofFuture, ProofSource, RecordContext,
    RecordVerifier, Resolution, RgbInvoiceInfo, RgbPolicy, Source, SourceError, UriParam,
    VerificationLevel, VerifyError, Warning,
};
