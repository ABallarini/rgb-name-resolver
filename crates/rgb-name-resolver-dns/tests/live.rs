#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Opt-in live BIP 353 check. It is skipped unless `RGB_NAME_RESOLVER_LIVE=1`.
//!
//! The name can be overridden with `RGB_NAME_RESOLVER_LIVE_NAME` and the
//! resolver with `RGB_NAME_RESOLVER_LIVE_RESOLVER` (default `9.9.9.9:53`).

use std::sync::Arc;
use std::time::Duration;

use rgb_name_resolver_dns::{DnsResolver, DnssecSource, SystemClock};

#[test]
fn live_bip353_is_opt_in() {
    if std::env::var("RGB_NAME_RESOLVER_LIVE").as_deref() != Ok("1") {
        return;
    }
    let name = std::env::var("RGB_NAME_RESOLVER_LIVE_NAME")
        .unwrap_or_else(|_| "simple@dnssec_proof_tests.bitcoin.ninja".to_owned());
    let resolver: std::net::SocketAddr = std::env::var("RGB_NAME_RESOLVER_LIVE_RESOLVER")
        .unwrap_or_else(|_| "9.9.9.9:53".to_owned())
        .parse()
        .expect("live resolver address");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let source = Arc::new(DnssecSource::new(resolver, Duration::from_secs(10)));
    let dns = DnsResolver::new(source, Arc::new(SystemClock));
    let answer = runtime
        .block_on(dns.resolve(&name))
        .expect("live BIP 353 resolution");
    assert!(
        answer
            .record
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("bitcoin:")),
        "record must be a bitcoin: URI"
    );
    assert!(answer.ttl > 0);
}
