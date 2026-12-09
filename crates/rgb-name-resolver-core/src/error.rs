use thiserror::Error;

use crate::types::VerificationLevel;

/// One error type for the whole library, with stable machine codes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Error {
    #[error("invalid input")]
    InvalidInput,
    #[error("unsupported input")]
    UnsupportedInput,
    #[error("invalid name")]
    InvalidName(String),
    #[error("non-ASCII names are not supported")]
    UnsupportedIdn,
    #[error("DNSSEC validation failed")]
    DnssecFailed(String),
    #[error("no bitcoin: TXT record")]
    NoRecord,
    #[error("more than one bitcoin: TXT record")]
    MultipleRecords,
    #[error("TXT record too large: {size} bytes, limit {limit}")]
    RecordTooLarge { size: usize, limit: usize },
    #[error("invalid URI")]
    InvalidUri(String),
    #[error("unknown required parameter: {0}")]
    UnsupportedRequiredParam(String),
    #[error("missing rgb parameter")]
    MissingRgbParam,
    #[error("duplicate rgb parameter")]
    DuplicateRgbParam,
    #[error("invalid RGB invoice")]
    InvalidRgbInvoice(String),
    #[error("network mismatch: expected {expected}, got {actual}")]
    NetworkMismatch { expected: String, actual: String },
    #[error("invoice expired: expires {expires}, now {now}")]
    InvoiceExpired { expires: u64, now: u64 },
    #[error("invoice has no expiry")]
    MissingExpiry,
    #[error("invoice has no transport endpoint")]
    NoTransportEndpoints,
    #[error("verification too weak: required {required:?}, got {actual:?}")]
    VerificationTooWeak {
        required: VerificationLevel,
        actual: VerificationLevel,
    },
    #[error("resolver unavailable")]
    ResolverUnavailable(String),
    #[error("resolver timed out")]
    Timeout,
}

impl Error {
    /// Stable machine-readable code. These strings are API.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput => "invalid_input",
            Self::UnsupportedInput => "unsupported_input",
            Self::InvalidName(_) => "invalid_name",
            Self::UnsupportedIdn => "unsupported_idn",
            Self::DnssecFailed(_) => "dnssec_failed",
            Self::NoRecord => "no_record",
            Self::MultipleRecords => "multiple_records",
            Self::RecordTooLarge { .. } => "record_too_large",
            Self::InvalidUri(_) => "invalid_uri",
            Self::UnsupportedRequiredParam(_) => "unsupported_required_param",
            Self::MissingRgbParam => "missing_rgb_param",
            Self::DuplicateRgbParam => "duplicate_rgb_param",
            Self::InvalidRgbInvoice(_) => "invalid_rgb_invoice",
            Self::NetworkMismatch { .. } => "network_mismatch",
            Self::InvoiceExpired { .. } => "invoice_expired",
            Self::MissingExpiry => "missing_expiry",
            Self::NoTransportEndpoints => "no_transport_endpoints",
            Self::VerificationTooWeak { .. } => "verification_too_weak",
            Self::ResolverUnavailable(_) => "resolver_unavailable",
            Self::Timeout => "timeout",
        }
    }
}

impl From<crate::types::SourceError> for Error {
    fn from(value: crate::types::SourceError) -> Self {
        match value {
            crate::types::SourceError::Unavailable(_) => {
                Self::ResolverUnavailable("resolver unavailable".into())
            }
            crate::types::SourceError::Timeout => Self::Timeout,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_is_stable_and_unique() {
        let errors = [
            Error::InvalidInput,
            Error::UnsupportedInput,
            Error::InvalidName("x".into()),
            Error::UnsupportedIdn,
            Error::DnssecFailed("x".into()),
            Error::NoRecord,
            Error::MultipleRecords,
            Error::RecordTooLarge { size: 2, limit: 1 },
            Error::InvalidUri("x".into()),
            Error::UnsupportedRequiredParam("x".into()),
            Error::MissingRgbParam,
            Error::DuplicateRgbParam,
            Error::InvalidRgbInvoice("x".into()),
            Error::NetworkMismatch {
                expected: "a".into(),
                actual: "b".into(),
            },
            Error::InvoiceExpired { expires: 1, now: 2 },
            Error::MissingExpiry,
            Error::NoTransportEndpoints,
            Error::VerificationTooWeak {
                required: VerificationLevel::DnssecZone,
                actual: VerificationLevel::Unverified,
            },
            Error::ResolverUnavailable("x".into()),
            Error::Timeout,
        ];
        let mut codes: Vec<_> = errors.iter().map(Error::code).collect();
        let len = codes.len();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), len);
        assert_eq!(Error::UnsupportedIdn.code(), "unsupported_idn");
        assert_eq!(Error::DuplicateRgbParam.code(), "duplicate_rgb_param");
    }
}
