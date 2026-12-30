use bitcoin_payment_instructions::verify_proof_with_ttl;
use dnssec_prover::rr::Name;
use rgb_name_resolver_core::{Clock, DnsName, Error};

/// A record accepted after local DNSSEC verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRecord {
    pub record: String,
    pub ttl: u32,
    pub valid_until: u64,
    pub proof: Vec<u8>,
}

/// Verify proof bytes with the shared parser and enforce local cache policy.
pub fn verify(
    proof: &[u8],
    dns_name: &DnsName,
    clock: &dyn Clock,
    max_txt_bytes: usize,
    ttl_cap: u32,
    ttl_hint: Option<u32>,
) -> Result<VerifiedRecord, Error> {
    let name = Name::try_from(dns_name.as_str())
        .map_err(|_| Error::DnssecFailed("invalid DNS name".into()))?;
    let now = clock.now_unix();
    let verified =
        verify_proof_with_ttl(&name, proof.to_vec(), now, ttl_hint).map_err(map_proof_error)?;
    if verified.result.len() > max_txt_bytes {
        return Err(Error::RecordTooLarge {
            size: verified.result.len(),
            limit: max_txt_bytes,
        });
    }
    let ttl = verified
        .signed_ttl
        .min(verified.resolver_ttl.unwrap_or(u32::MAX))
        .min(ttl_cap);
    if ttl == 0 {
        return Err(Error::DnssecFailed("no cache TTL".into()));
    }
    Ok(VerifiedRecord {
        record: verified.result,
        ttl,
        valid_until: verified.expires.min(now.saturating_add(u64::from(ttl))),
        proof: verified.proof,
    })
}

fn map_proof_error(err: &'static str) -> Error {
    if err.contains("Multiple TXT") {
        Error::MultipleRecords
    } else if err.contains("No validated TXT") {
        Error::NoRecord
    } else {
        Error::DnssecFailed(err.into())
    }
}
