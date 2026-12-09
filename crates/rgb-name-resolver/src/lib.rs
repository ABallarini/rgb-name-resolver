#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
//! Client-side resolver for RGB payment instructions.
//!
//! One input string is detected and resolved through a BIP 353 name, a BIP 321
//! URI or a raw RGB invoice. DNSSEC proofs are validated locally; unknown
//! BIP 321 parameters are preserved; quota is never returned.
//!
//! Inspired by [rgb-name-service](https://github.com/gofman8/rgb-name-service)
//! for the idea of publishing RGB payment instructions under BIP 353 names and
//! resolving them client-side.
//!
//! This project is independent. It does not implement registration, renewal,
//! indexing, name tokens or ownership verification; `RecordVerifier` is
//! reserved for such proofs.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

pub use rgb_name_resolver_core::{
    Assignment, Clock, Detected, DnsName, Encryption, Error, Network, Options, ParseOptions,
    PaymentUri, Proof, ProofSource, RecordContext, RecordVerifier, Resolution, RgbInvoiceInfo,
    RgbPolicy, Source, SourceError, UriParam, VerificationLevel, VerifyError, Warning, detect,
    parse_bip321, parse_rgb_invoice,
};

/// Transport configuration for the facade's convenience functions.
#[derive(Debug, Clone)]
pub struct ResolverConfig {
    /// Recursive resolver used as transport only.
    pub resolver: SocketAddr,
    /// Optional DoH endpoint (requires the `doh` feature).
    pub doh_endpoint: Option<String>,
    pub timeout: Duration,
    pub max_txt_bytes: usize,
    pub ttl_cap: u32,
    /// Extra life required after the DNS TTL.
    pub margin: Duration,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            resolver: SocketAddr::from(([9, 9, 9, 9], 53)),
            doh_endpoint: None,
            timeout: Duration::from_secs(5),
            max_txt_bytes: 1024,
            ttl_cap: 300,
            margin: Duration::from_secs(60),
        }
    }
}

/// Detect and resolve one input with the default transport.
pub async fn resolve(input: &str, opts: &Options) -> Result<Resolution, Error> {
    resolve_with_config(input, opts, &ResolverConfig::default()).await
}

/// Detect and resolve one input with an explicit transport.
pub async fn resolve_with_config(
    input: &str,
    opts: &Options,
    config: &ResolverConfig,
) -> Result<Resolution, Error> {
    match detect(input) {
        Detected::Bip353 { name } => resolve_bip353_with_config(&name, opts, config).await,
        Detected::Bip321Uri => resolve_bip321(input, opts),
        Detected::RgbInvoice => resolve_raw(input, opts),
        Detected::Unsupported => Err(Error::UnsupportedInput),
        Detected::Invalid => Err(Error::InvalidInput),
    }
}

/// Resolve a BIP 353 name with the default transport.
#[cfg(feature = "dns")]
pub async fn resolve_bip353(name: &str, opts: &Options) -> Result<Resolution, Error> {
    resolve_bip353_with_config(name, opts, &ResolverConfig::default()).await
}

/// Resolve a BIP 353 name with an explicit transport.
#[cfg(feature = "dns")]
pub async fn resolve_bip353_with_config(
    name: &str,
    opts: &Options,
    config: &ResolverConfig,
) -> Result<Resolution, Error> {
    let source = make_source(config)?;
    let resolver = rgb_name_resolver_dns::DnsResolver::new(
        source,
        Arc::new(rgb_name_resolver_dns::SystemClock),
    )
    .with_limits(config.max_txt_bytes, config.ttl_cap);
    resolve_bip353_with_dns(name, opts, &resolver, config.margin).await
}

/// Resolve with a caller-provided DNS resolver (useful for mock/test sources).
#[cfg(feature = "dns")]
pub async fn resolve_bip353_with_dns(
    name: &str,
    opts: &Options,
    resolver: &rgb_name_resolver_dns::DnsResolver,
    margin: Duration,
) -> Result<Resolution, Error> {
    let answer = resolver.resolve(name).await?;
    resolve_dns_answer(answer, opts, margin)
}

#[cfg(feature = "dns")]
fn resolve_dns_answer(
    answer: rgb_name_resolver_dns::DnsAnswer,
    opts: &Options,
    margin: Duration,
) -> Result<Resolution, Error> {
    let uri = parse_bip321(&answer.record, &opts.parse)?;
    let mut warnings = Vec::new();
    let rgb = match uri.rgb.as_deref() {
        Some(value) => {
            let policy = policy_with_ttl(&opts.rgb, answer.ttl, margin);
            let info = parse_rgb_invoice(value, &policy)?;
            if info.transport_endpoints.len() > 1 {
                warnings.push(Warning::MultipleTransportEndpoints {
                    count: info.transport_endpoints.len(),
                });
            }
            Some(info)
        }
        None if opts.require_rgb => return Err(Error::MissingRgbParam),
        None => None,
    };
    let verification = VerificationLevel::DnssecZone;
    if opts.min_verification > verification {
        return Err(Error::VerificationTooWeak {
            required: opts.min_verification,
            actual: verification,
        });
    }
    Ok(Resolution {
        source: Source::Bip353 {
            name: answer.name,
            dns_name: answer.dns_name.to_string(),
        },
        uri: Some(uri),
        rgb,
        verification,
        ttl: Some(Duration::from_secs(u64::from(answer.ttl))),
        valid_until: Some(answer.valid_until),
        evidence: Some(answer.evidence),
        warnings,
    })
}

/// Resolve with a caller-provided mock resolver (test-only feature).
#[cfg(feature = "mock")]
pub async fn resolve_bip353_with_mock(
    name: &str,
    opts: &Options,
    resolver: &rgb_name_resolver_dns::MockResolver,
    margin: Duration,
) -> Result<Resolution, Error> {
    let answer = resolver.resolve(name).await?;
    resolve_dns_answer(answer, opts, margin)
}

fn resolve_bip321(input: &str, opts: &Options) -> Result<Resolution, Error> {
    if opts.min_verification > VerificationLevel::Unverified {
        return Err(Error::VerificationTooWeak {
            required: opts.min_verification,
            actual: VerificationLevel::Unverified,
        });
    }
    let uri = parse_bip321(input, &opts.parse)?;
    let mut warnings = vec![Warning::UnverifiedSource];
    let rgb = match uri.rgb.as_deref() {
        Some(value) => {
            let info = parse_rgb_invoice(value, &opts.rgb)?;
            if info.transport_endpoints.len() > 1 {
                warnings.push(Warning::MultipleTransportEndpoints {
                    count: info.transport_endpoints.len(),
                });
            }
            Some(info)
        }
        None if opts.require_rgb => return Err(Error::MissingRgbParam),
        None => None,
    };
    Ok(Resolution {
        source: Source::Bip321Uri,
        uri: Some(uri),
        rgb,
        verification: VerificationLevel::Unverified,
        ttl: None,
        valid_until: None,
        evidence: None,
        warnings,
    })
}

fn resolve_raw(input: &str, opts: &Options) -> Result<Resolution, Error> {
    if opts.min_verification > VerificationLevel::Unverified {
        return Err(Error::VerificationTooWeak {
            required: opts.min_verification,
            actual: VerificationLevel::Unverified,
        });
    }
    let info = parse_rgb_invoice(input, &opts.rgb)?;
    let mut warnings = vec![Warning::UnverifiedSource];
    if info.transport_endpoints.len() > 1 {
        warnings.push(Warning::MultipleTransportEndpoints {
            count: info.transport_endpoints.len(),
        });
    }
    Ok(Resolution {
        source: Source::RgbInvoice,
        uri: None,
        rgb: Some(info),
        verification: VerificationLevel::Unverified,
        ttl: None,
        valid_until: None,
        evidence: None,
        warnings,
    })
}

fn policy_with_ttl(base: &RgbPolicy, ttl: u32, margin: Duration) -> RgbPolicy {
    let mut policy = base.clone();
    let required = Duration::from_secs(u64::from(ttl)).saturating_add(margin);
    policy.min_remaining_life = policy.min_remaining_life.max(required);
    policy
}

#[cfg(feature = "dns")]
fn make_source(config: &ResolverConfig) -> Result<Arc<dyn ProofSource>, Error> {
    #[cfg(feature = "doh")]
    if let Some(endpoint) = &config.doh_endpoint {
        return Ok(Arc::new(rgb_name_resolver_dns::DohSource::new(
            endpoint.clone(),
            config.timeout,
        )?));
    }
    #[cfg(not(feature = "doh"))]
    if config.doh_endpoint.is_some() {
        return Err(Error::UnsupportedInput);
    }
    Ok(Arc::new(rgb_name_resolver_dns::DnssecSource::new(
        config.resolver,
        config.timeout,
    )))
}

/// Re-export of the detection helper.
pub fn detect_input(input: &str) -> Detected {
    detect(input)
}

/// Re-export of the BIP 321 parser for callers that already have a URI.
pub fn parse_uri(uri: &str, opts: &ParseOptions) -> Result<PaymentUri, Error> {
    parse_bip321(uri, opts)
}

/// Re-export of the RGB invoice parser for callers that already have an invoice.
pub fn parse_invoice(invoice: &str, policy: &RgbPolicy) -> Result<RgbInvoiceInfo, Error> {
    parse_rgb_invoice(invoice, policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    const INVOICE: &str = "rgb:~/~/~/bcrt:utxob:VPDMhBsw-juFFR10-72jA2do-jHBWgqh-d~k6UPl-AiWHPvy-Nr68s?expiry=1796735817&pk=6b46f76be4e25598b66eb7d77220ce2db29aa08897662b6eeaa9bcf76a5adea1&endpoints=rpc://127.0.0.1:3000/json-rpc";
    const ADDR: &str = "bcrt1qzdaqkffh3v8psz359c4c0kvhlhl07hm8v7k26x";

    fn opts(now: u64) -> Options {
        let mut opts = Options::new(now);
        opts.rgb = opts.rgb.with_network(Network::Regtest);
        opts
    }

    #[test]
    fn resolves_a_raw_invoice() {
        let resolution = resolve_raw(INVOICE, &opts(1_700_000_000)).unwrap();
        assert_eq!(resolution.source, Source::RgbInvoice);
        assert!(resolution.rgb.is_some());
        assert_eq!(resolution.verification, VerificationLevel::Unverified);
        assert!(resolution.uri.is_none());
    }

    #[test]
    fn resolves_a_uri_without_rgb_but_with_a_payment_instruction() {
        let input = format!("bitcoin:{ADDR}?amount=1&lno=lno1x&foo=bar");
        let resolution = resolve_bip321(&input, &opts(1_700_000_000)).unwrap();
        assert_eq!(resolution.source, Source::Bip321Uri);
        assert!(resolution.rgb.is_none());
        assert_eq!(resolution.uri.unwrap().params.len(), 2);
        assert!(resolution.warnings.contains(&Warning::UnverifiedSource));
    }

    #[test]
    fn require_rgb_is_honored() {
        let mut opts = opts(1_700_000_000);
        opts.require_rgb = true;
        let input = format!("bitcoin:{ADDR}?amount=1");
        assert_eq!(
            resolve_bip321(&input, &opts).unwrap_err(),
            Error::MissingRgbParam
        );
    }

    #[test]
    fn detection_errors_are_stable() {
        assert_eq!(detect("hello"), Detected::Unsupported);
        assert_eq!(detect(""), Detected::Invalid);
        let err = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(resolve_with_config(
                "hello",
                &opts(1),
                &ResolverConfig::default(),
            ))
            .unwrap_err();
        assert_eq!(err.code(), "unsupported_input");
    }

    #[cfg(feature = "mock")]
    #[tokio::test]
    async fn resolves_bip353_through_the_mock_source() {
        let record = rgb_name_resolver_record::build_txt_record(INVOICE).unwrap();
        let mock = std::sync::Arc::new(rgb_name_resolver_dns::MockSource::new());
        let dns_name = DnsName::new("alice.user._bitcoin-payment.example.com.");
        mock.insert(
            &dns_name,
            rgb_name_resolver_dns::MockAnswer {
                record: record.uri.clone(),
                valid_from: 1,
                expires: 1_796_735_817,
                ttl: 30,
            },
        );
        let resolver = rgb_name_resolver_dns::MockResolver::new(
            mock,
            std::sync::Arc::new(rgb_name_resolver_dns::FixedClock(1_700_000_000)),
        );
        let resolution = resolve_bip353_with_mock(
            "alice@example.com",
            &opts(1_700_000_000),
            &resolver,
            Duration::from_secs(60),
        )
        .await
        .unwrap();
        assert!(matches!(resolution.source, Source::Bip353 { .. }));
        assert_eq!(resolution.verification, VerificationLevel::DnssecZone);
        assert_eq!(resolution.ttl, Some(Duration::from_secs(30)));
        assert!(resolution.rgb.is_some());
    }

    #[cfg(feature = "mock")]
    #[tokio::test]
    async fn bip353_without_rgb_is_allowed_unless_required() {
        let mock = std::sync::Arc::new(rgb_name_resolver_dns::MockSource::new());
        let dns_name = DnsName::new("alice.user._bitcoin-payment.example.com.");
        mock.insert(
            &dns_name,
            rgb_name_resolver_dns::MockAnswer {
                record: "bitcoin:?lno=lno1x".into(),
                valid_from: 1,
                expires: 1_796_735_817,
                ttl: 30,
            },
        );
        let resolver = rgb_name_resolver_dns::MockResolver::new(
            mock,
            std::sync::Arc::new(rgb_name_resolver_dns::FixedClock(1_700_000_000)),
        );
        let resolution = resolve_bip353_with_mock(
            "alice@example.com",
            &opts(1_700_000_000),
            &resolver,
            Duration::from_secs(60),
        )
        .await
        .unwrap();
        assert!(resolution.rgb.is_none());
        let mut strict = opts(1_700_000_000);
        strict.require_rgb = true;
        assert_eq!(
            resolve_bip353_with_mock(
                "alice@example.com",
                &strict,
                &resolver,
                Duration::from_secs(60)
            )
            .await
            .unwrap_err(),
            Error::MissingRgbParam
        );
    }
}
