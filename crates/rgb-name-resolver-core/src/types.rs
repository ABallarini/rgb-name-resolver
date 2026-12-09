use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Maximum accepted input length before any parsing.
pub const MAX_INPUT_LEN: usize = 4096;

/// Syntactic detection result. Detection never performs I/O.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Detected {
    Bip353 { name: String },
    Bip321Uri,
    RgbInvoice,
    Unsupported,
    Invalid,
}

/// How a resolution was obtained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Source {
    Bip353 { name: String, dns_name: String },
    Bip321Uri,
    RgbInvoice,
}

/// Bitcoin network of a parsed RGB invoice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    Mainnet,
    Testnet,
    Testnet4,
    Signet,
    Regtest,
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Testnet4 => "testnet4",
            Self::Signet => "signet",
            Self::Regtest => "regtest",
        };
        f.write_str(s)
    }
}

/// Strength of the evidence behind a resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationLevel {
    /// No DNSSEC proof (raw URI or raw invoice).
    Unverified,
    /// The record was covered by a locally validated DNSSEC proof.
    DnssecZone,
    /// Additionally covered by a publisher record signature.
    DnssecZoneWithRecordSignature,
    /// Ownership of the name was proved.
    OwnershipVerified,
}

/// Non-fatal observations about a resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Warning {
    MultipleTransportEndpoints { count: usize },
    UnverifiedSource,
}

/// One decoded BIP 321 query parameter, in input order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UriParam {
    /// Decoded key, original casing preserved.
    pub key: String,
    /// Decoded value, `None` for a parameter without `=`.
    pub value: Option<String>,
}

/// Parsed BIP 321 `bitcoin:` URI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentUri {
    /// On-chain address in the URI body, if any.
    pub address: Option<String>,
    /// Decimal BTC amount string as written, if valid.
    pub amount_btc: Option<String>,
    pub label: Option<String>,
    pub message: Option<String>,
    /// Decoded value of `rgb`/`req-rgb`, if present.
    pub rgb: Option<String>,
    /// All parameters not consumed by the typed fields, in input order.
    pub params: Vec<UriParam>,
}

/// RGB assignment requested by an invoice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "amount")]
pub enum Assignment {
    Any,
    Fungible(u64),
    NonFungible,
    InflationRight(u64),
    MintRight,
    LinkRight,
}

/// Encryption preference carried by an invoice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Encryption {
    Required,
    Optional,
    Unsupported,
}

/// Parsed and policy-checked RGB invoice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RgbInvoiceInfo {
    pub recipient_id: String,
    pub asset_schema: Option<String>,
    pub asset_id: Option<String>,
    pub assignment: Assignment,
    pub assignment_name: Option<String>,
    pub network: Network,
    pub expiration_timestamp: Option<u64>,
    pub transport_endpoints: Vec<String>,
    pub public_key: Option<String>,
    pub encryption: Encryption,
    /// Unknown RGB query parameters, in input order.
    pub unknown_params: Vec<(String, String)>,
}

/// Policy applied to an RGB invoice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RgbPolicy {
    pub expected_network: Option<Network>,
    pub now_unix: u64,
    /// Minimum remaining invoice life after the policy check.
    pub min_remaining_life: Duration,
    pub require_expiry: bool,
    pub require_transport_endpoints: bool,
    pub allowed_asset_ids: Option<Vec<String>>,
}

impl RgbPolicy {
    pub fn new(now_unix: u64) -> Self {
        Self {
            expected_network: None,
            now_unix,
            min_remaining_life: Duration::from_secs(0),
            require_expiry: true,
            require_transport_endpoints: true,
            allowed_asset_ids: None,
        }
    }

    pub fn with_network(mut self, network: Network) -> Self {
        self.expected_network = Some(network);
        self
    }

    pub fn with_min_remaining_life(mut self, life: Duration) -> Self {
        self.min_remaining_life = life;
        self
    }
}

/// BIP 321 parser options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ParseOptions {
    /// Preserve unknown `req-*` parameters instead of rejecting them.
    pub allow_unknown_required: bool,
}

/// Options for a resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Options {
    pub parse: ParseOptions,
    pub rgb: RgbPolicy,
    pub min_verification: VerificationLevel,
    /// Require an `rgb` parameter in a BIP 321 URI.
    pub require_rgb: bool,
}

impl Options {
    pub fn new(now_unix: u64) -> Self {
        Self {
            parse: ParseOptions::default(),
            rgb: RgbPolicy::new(now_unix),
            min_verification: VerificationLevel::Unverified,
            require_rgb: false,
        }
    }
}

/// Result of a successful resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolution {
    pub source: Source,
    pub uri: Option<PaymentUri>,
    pub rgb: Option<RgbInvoiceInfo>,
    pub verification: VerificationLevel,
    pub ttl: Option<Duration>,
    pub valid_until: Option<u64>,
    /// RFC 9102 proof bytes when DNSSEC was involved.
    pub evidence: Option<Vec<u8>>,
    pub warnings: Vec<Warning>,
}

/// A validated DNS name, with trailing dot.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DnsName(String);

impl DnsName {
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for DnsName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Transport failure from a proof source. Never a validation result.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SourceError {
    #[error("resolver unavailable")]
    Unavailable(String),
    #[error("resolver timed out")]
    Timeout,
}

/// RFC 9102 proof bytes plus the resolver's TTL hint, if the transport has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    pub bytes: Vec<u8>,
    pub ttl_hint: Option<u32>,
}

/// A source of RFC 9102 proof bytes for a DNS name.
pub type ProofFuture<'a> = Pin<Box<dyn Future<Output = Result<Proof, SourceError>> + Send + 'a>>;

pub trait ProofSource: Send + Sync {
    fn txt_proof<'a>(&'a self, dns_name: &'a DnsName) -> ProofFuture<'a>;
}

/// Time source, injectable for tests and offline verification.
pub trait Clock: Send + Sync {
    fn now_unix(&self) -> u64;
}

/// Inputs available to a record verifier.
pub struct RecordContext<'a> {
    pub name: &'a str,
    pub dns_name: &'a DnsName,
    pub invoice: Option<&'a RgbInvoiceInfo>,
    pub proof: Option<&'a [u8]>,
}

/// Failure of a record verifier.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    #[error("record signature is invalid")]
    InvalidSignature,
    #[error("ownership proof is invalid")]
    InvalidOwnership,
    #[error("verification is not available")]
    Unavailable,
}

/// Reserved extension point for rgb-name-service-style proofs.
pub trait RecordVerifier: Send + Sync {
    fn verify(&self, ctx: &RecordContext<'_>) -> Result<VerificationLevel, VerifyError>;
}

/// A verifier that never upgrades evidence.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopRecordVerifier;

impl RecordVerifier for NoopRecordVerifier {
    fn verify(&self, _ctx: &RecordContext<'_>) -> Result<VerificationLevel, VerifyError> {
        Ok(VerificationLevel::DnssecZone)
    }
}
