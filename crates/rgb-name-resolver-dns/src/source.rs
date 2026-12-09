#[cfg(feature = "doh")]
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use dnssec_prover::query;
#[cfg(feature = "doh")]
use dnssec_prover::query::{ProofBuilder, QueryBuf};
use dnssec_prover::rr::Name;
#[cfg(feature = "doh")]
use dnssec_prover::rr::TXT_TYPE;
use rgb_name_resolver_core::{DnsName, Proof, ProofFuture, ProofSource, SourceError};

/// DNS-over-TCP/UDP transport that builds an RFC 9102 proof with `dnssec-prover`.
pub struct DnssecSource {
    resolver: SocketAddr,
    timeout: Duration,
}

impl DnssecSource {
    pub fn new(resolver: SocketAddr, timeout: Duration) -> Self {
        Self { resolver, timeout }
    }
}

impl ProofSource for DnssecSource {
    fn txt_proof<'a>(&'a self, dns_name: &'a DnsName) -> ProofFuture<'a> {
        Box::pin(async move {
            let name = Name::try_from(dns_name.as_str())
                .map_err(|_| SourceError::Unavailable("invalid DNS name".into()))?;
            let built = tokio::time::timeout(
                self.timeout,
                query::build_txt_proof_async(self.resolver, &name),
            )
            .await
            .map_err(|_| SourceError::Timeout)?
            .map_err(|e| SourceError::Unavailable(e.to_string()))?;
            let (bytes, ttl) = built;
            Ok(Proof {
                bytes,
                ttl_hint: Some(ttl),
            })
        })
    }
}

/// DNS-over-HTTPS (RFC 8484) transport. The endpoint is configured by the
/// caller; the answer is validated locally like any other proof.
#[cfg(feature = "doh")]
pub struct DohSource {
    endpoint: String,
    client: reqwest::Client,
    timeout: Duration,
}

#[cfg(feature = "doh")]
impl DohSource {
    pub fn new(endpoint: impl Into<String>, timeout: Duration) -> Result<Self, SourceError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| SourceError::Unavailable(e.to_string()))?;
        Ok(Self {
            endpoint: endpoint.into(),
            client,
            timeout,
        })
    }
}

#[cfg(feature = "doh")]
impl ProofSource for DohSource {
    fn txt_proof<'a>(&'a self, dns_name: &'a DnsName) -> ProofFuture<'a> {
        Box::pin(async move {
            let name = Name::try_from(dns_name.as_str())
                .map_err(|_| SourceError::Unavailable("invalid DNS name".into()))?;
            let (mut builder, first) = ProofBuilder::new(&name, TXT_TYPE);
            let mut queue = VecDeque::from([first]);
            let mut steps = 0u32;
            while let Some(query) = queue.pop_front() {
                steps += 1;
                if steps > 64 {
                    return Err(SourceError::Unavailable("too many proof steps".into()));
                }
                let request = self
                    .client
                    .post(&self.endpoint)
                    .header("content-type", "application/dns-message")
                    .header("accept", "application/dns-message")
                    .body(query.into_vec());
                let mut response = tokio::time::timeout(self.timeout, request.send())
                    .await
                    .map_err(|_| SourceError::Timeout)?
                    .map_err(|e| SourceError::Unavailable(e.to_string()))?;
                if !response.status().is_success() {
                    return Err(SourceError::Unavailable(format!(
                        "DoH status {}",
                        response.status()
                    )));
                }
                let mut body = Vec::new();
                loop {
                    let chunk = tokio::time::timeout(self.timeout, response.chunk())
                        .await
                        .map_err(|_| SourceError::Timeout)?
                        .map_err(|e| SourceError::Unavailable(e.to_string()))?;
                    let Some(chunk) = chunk else { break };
                    body.extend_from_slice(&chunk);
                    if body.len() > u16::MAX as usize {
                        return Err(SourceError::Unavailable("oversized DNS response".into()));
                    }
                }
                let mut buf = QueryBuf::new_zeroed(body.len() as u16);
                buf.extend_from_slice(&body);
                let next = builder
                    .process_response(&buf)
                    .map_err(|e| SourceError::Unavailable(e.to_string()))?;
                queue.extend(next);
            }
            let (bytes, ttl) = builder
                .finish_proof()
                .map_err(|()| SourceError::Unavailable("incomplete proof".into()))?;
            Ok(Proof {
                bytes,
                ttl_hint: Some(ttl),
            })
        })
    }
}

/// Test-only in-memory source. Never enabled by default.
#[cfg(feature = "mock")]
#[derive(Debug, Default)]
pub struct MockSource {
    entries: std::sync::Mutex<std::collections::HashMap<String, MockAnswer>>,
}

#[cfg(feature = "mock")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockAnswer {
    pub record: String,
    pub valid_from: u64,
    pub expires: u64,
    pub ttl: u32,
}

#[cfg(feature = "mock")]
impl MockSource {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, dns_name: &DnsName, answer: MockAnswer) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.insert(dns_name.as_str().to_owned(), answer);
        }
    }

    pub fn answer(&self, dns_name: &DnsName) -> Option<MockAnswer> {
        self.entries
            .lock()
            .ok()
            .and_then(|entries| entries.get(dns_name.as_str()).cloned())
    }
}

/// Shared source handle used by the resolver.
pub type SharedSource = Arc<dyn ProofSource>;
