#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use rgb_name_resolver_core::{DnsName, Error};
use rgb_name_resolver_dns::{FixedClock, verify};

const NOW: u64 = 1_754_600_000; // 2025-08-07, inside both vector windows

fn proof(file: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/bip353")
        .join(file);
    let hex = std::fs::read_to_string(path).expect("fixture reads");
    let raw = hex::decode(hex.trim()).expect("fixture is hex");
    // BIP 353 PSBT field: one-byte-length-prefixed name, then the RFC 9102 chain.
    let len = usize::from(raw[0]);
    raw[1 + len..].to_vec()
}

fn dns(name: &str) -> DnsName {
    DnsName::new(name)
}

fn check(file: &str, name: &str) -> Result<String, Error> {
    verify(
        &proof(file),
        &dns(name),
        &FixedClock(NOW),
        1024,
        300,
        Some(300),
    )
    .map(|r| r.record)
}

#[test]
fn simple_vector_verifies() {
    let record = check(
        "simple.hex",
        "simple.user._bitcoin-payment.dnssec_proof_tests.bitcoin.ninja.",
    )
    .expect("valid vector");
    assert!(record.starts_with("bitcoin:"));
}

#[test]
fn cname_and_wildcard_vectors_verify() {
    for (file, name) in [
        (
            "cname-wildcard-typed.hex",
            "override.x_domain_cname_wild.user._bitcoin-payment.dnssec_proof_tests.bitcoin.ninja.",
        ),
        (
            "cname-wildcard-a.hex",
            "a.x_domain_cname_wild.user._bitcoin-payment.dnssec_proof_tests.bitcoin.ninja.",
        ),
    ] {
        let record = check(file, name).unwrap_or_else(|e| panic!("{file}: {e:?}"));
        assert!(
            record
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("bitcoin:")),
            "{file}: {record}"
        );
    }
}

#[test]
fn invalid_two_bitcoin_records_are_rejected() {
    assert_eq!(
        check(
            "invalid.hex",
            "invalid.user._bitcoin-payment.dnssec_proof_tests.bitcoin.ninja."
        )
        .unwrap_err(),
        Error::MultipleRecords
    );
}

#[test]
fn missing_nsec3_wildcard_proof_is_rejected() {
    assert!(matches!(
        check(
            "cname-wildcard-missing.hex",
            "a.x_domain_cname_wild.user._bitcoin-payment.dnssec_proof_tests.bitcoin.ninja."
        )
        .unwrap_err(),
        Error::DnssecFailed(_)
    ));
}

#[test]
fn clock_outside_the_window_is_rejected() {
    let name = dns("simple.user._bitcoin-payment.dnssec_proof_tests.bitcoin.ninja.");
    let result = verify(
        &proof("simple.hex"),
        &name,
        &FixedClock(1_700_000_000),
        1024,
        300,
        Some(300),
    );
    assert!(matches!(result, Err(Error::DnssecFailed(_))));
}

#[test]
fn truncated_proof_is_rejected() {
    let mut bytes = proof("simple.hex");
    bytes.truncate(bytes.len() / 2);
    let name = dns("simple.user._bitcoin-payment.dnssec_proof_tests.bitcoin.ninja.");
    assert!(matches!(
        verify(&bytes, &name, &FixedClock(NOW), 1024, 300, None),
        Err(Error::DnssecFailed(_))
    ));
}
