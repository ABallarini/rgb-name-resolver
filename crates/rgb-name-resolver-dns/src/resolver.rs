use std::sync::Arc;

use rgb_name_resolver_core::{Clock, DnsName, Error};

use crate::name::{ParsedName, parse_name};
use crate::proof::{VerifiedRecord, verify};
use crate::source::SharedSource;

/// Raw output of BIP 353 resolution, before BIP 321/RGB policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    pub name: String,
    pub dns_name: DnsName,
    pub record: String,
    pub ttl: u32,
    pub valid_until: u64,
    pub evidence: Vec<u8>,
}

/// BIP 353 resolver: name rules, transport proof, local verification and TXT
/// selection. It does not parse the URI or the RGB invoice.
pub struct DnsResolver {
    source: SharedSource,
    clock: Arc<dyn Clock>,
    max_txt_bytes: usize,
    ttl_cap: u32,
}

impl DnsResolver {
    pub fn new(source: SharedSource, clock: Arc<dyn Clock>) -> Self {
        Self {
            source,
            clock,
            max_txt_bytes: 1024,
            ttl_cap: 300,
        }
    }

    pub fn with_limits(mut self, max_txt_bytes: usize, ttl_cap: u32) -> Self {
        self.max_txt_bytes = max_txt_bytes;
        self.ttl_cap = ttl_cap;
        self
    }

    pub async fn resolve(&self, name: &str) -> Result<DnsAnswer, Error> {
        let parsed = parse_name(name)?;
        let proof = self
            .source
            .txt_proof(&parsed.dns_name)
            .await
            .map_err(Error::from)?;
        let verified: VerifiedRecord = verify(
            &proof.bytes,
            &parsed.dns_name,
            self.clock.as_ref(),
            self.max_txt_bytes,
            self.ttl_cap,
            proof.ttl_hint,
        )?;
        Ok(answer(parsed, verified))
    }
}

fn answer(parsed: ParsedName, verified: VerifiedRecord) -> DnsAnswer {
    DnsAnswer {
        name: parsed.name,
        dns_name: parsed.dns_name,
        record: verified.record,
        ttl: verified.ttl,
        valid_until: verified.valid_until,
        evidence: verified.proof,
    }
}

/// Test-only resolver backed by `MockSource`; it still checks the clock window.
#[cfg(feature = "mock")]
pub struct MockResolver {
    mock: Arc<crate::source::MockSource>,
    clock: Arc<dyn Clock>,
}

#[cfg(feature = "mock")]
impl MockResolver {
    pub fn new(mock: Arc<crate::source::MockSource>, clock: Arc<dyn Clock>) -> Self {
        Self { mock, clock }
    }

    pub async fn resolve(&self, name: &str) -> Result<DnsAnswer, Error> {
        let parsed = parse_name(name)?;
        let answer = self.mock.answer(&parsed.dns_name).ok_or(Error::NoRecord)?;
        let now = self.clock.now_unix();
        if now < answer.valid_from {
            return Err(Error::DnssecFailed("proof is not yet valid".into()));
        }
        if now > answer.expires {
            return Err(Error::DnssecFailed("proof has expired".into()));
        }
        Ok(DnsAnswer {
            name: parsed.name,
            dns_name: parsed.dns_name,
            record: answer.record,
            ttl: answer.ttl,
            valid_until: answer
                .expires
                .min(now.saturating_add(u64::from(answer.ttl))),
            evidence: Vec::new(),
        })
    }
}
