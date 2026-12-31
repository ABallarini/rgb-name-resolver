//! Local test-only mock DNS source and resolver.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rgb_name_resolver_core::{Clock, DnsName, Error, ParsedName, parse_name};

/// Pinned clock for mock resolution and tests.
#[derive(Debug, Clone, Copy, Default)]
pub struct FixedClock(pub u64);

impl Clock for FixedClock {
    fn now_unix(&self) -> u64 {
        self.0
    }
}

/// Test-only in-memory source. Never enabled by default.
#[derive(Debug, Default)]
pub struct MockSource {
    entries: Mutex<HashMap<String, MockAnswer>>,
}

/// Static answer served by [`MockSource`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockAnswer {
    pub record: String,
    pub valid_from: u64,
    pub expires: u64,
    pub ttl: u32,
}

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

/// Test-only resolver backed by [`MockSource`]; it still checks the clock window.
pub struct MockResolver {
    mock: Arc<MockSource>,
    clock: Arc<dyn Clock>,
}

/// Raw mock answer with parsed name and effective validity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockResolution {
    pub parsed: ParsedName,
    pub record: String,
    pub ttl: u32,
    pub valid_until: u64,
}

impl MockResolver {
    pub fn new(mock: Arc<MockSource>, clock: Arc<dyn Clock>) -> Self {
        Self { mock, clock }
    }

    pub fn resolve(&self, name: &str) -> Result<MockResolution, Error> {
        let parsed = parse_name(name)?;
        let answer = self.mock.answer(&parsed.dns_name).ok_or(Error::NoRecord)?;
        let now = self.clock.now_unix();
        if now < answer.valid_from {
            return Err(Error::DnssecFailed("proof is not yet valid".into()));
        }
        if now > answer.expires {
            return Err(Error::DnssecFailed("proof has expired".into()));
        }
        Ok(MockResolution {
            parsed,
            record: answer.record,
            ttl: answer.ttl,
            valid_until: answer
                .expires
                .min(now.saturating_add(u64::from(answer.ttl))),
        })
    }
}
