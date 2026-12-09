use dnssec_prover::rr::{Name, RR};
use dnssec_prover::{ser, validation};
use rgb_name_resolver_core::{Clock, DnsName, Error};

use crate::txt::select_bitcoin_record;

/// A record accepted after local DNSSEC verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRecord {
    pub record: String,
    pub ttl: u32,
    pub valid_until: u64,
    pub proof: Vec<u8>,
}

/// Verify proof bytes, enforce the signature window, and select the TXT record.
pub fn verify(
    proof: &[u8],
    dns_name: &DnsName,
    clock: &dyn Clock,
    max_txt_bytes: usize,
    ttl_cap: u32,
    ttl_hint: Option<u32>,
) -> Result<VerifiedRecord, Error> {
    let rrs =
        ser::parse_rr_stream(proof).map_err(|()| Error::DnssecFailed("malformed proof".into()))?;
    for rr in &rrs {
        match rr {
            RR::RRSig(sig) if sig.alg == 5 || sig.alg == 7 => {
                return Err(Error::DnssecFailed(
                    "SHA-1 signatures are not accepted".into(),
                ));
            }
            RR::DnsKey(key) if matches!(key.alg, 5 | 7 | 8 | 10) => {
                let bits = rsa_bits(&key.pubkey)
                    .ok_or_else(|| Error::DnssecFailed("malformed RSA DNSKEY".into()))?;
                if bits < 1024 {
                    return Err(Error::DnssecFailed(
                        "RSA keys shorter than 1024 bits are not accepted".into(),
                    ));
                }
            }
            _ => {}
        }
    }
    let stream = validation::verify_rr_stream(&rrs)
        .map_err(|_| Error::DnssecFailed("invalid DNSSEC chain".into()))?;
    let now = clock.now_unix();
    if now < stream.valid_from {
        return Err(Error::DnssecFailed("proof is not yet valid".into()));
    }
    if now > stream.expires {
        return Err(Error::DnssecFailed("proof has expired".into()));
    }
    let name = Name::try_from(dns_name.as_str())
        .map_err(|_| Error::DnssecFailed("invalid DNS name".into()))?;
    let records = stream.resolve_name(&name);
    if records.is_empty() {
        return Err(Error::NoRecord);
    }
    let record = select_bitcoin_record(&records, max_txt_bytes)?;
    let ttl = stream
        .max_cache_ttl
        .min(ttl_hint.unwrap_or(u32::MAX))
        .min(ttl_cap);
    if ttl == 0 {
        return Err(Error::DnssecFailed("no cache TTL".into()));
    }
    Ok(VerifiedRecord {
        record,
        ttl,
        valid_until: stream.expires.min(now.saturating_add(u64::from(ttl))),
        proof: proof.to_vec(),
    })
}

/// RSA modulus size in bits from a DNSKEY public key (RFC 3110 encoding).
fn rsa_bits(pubkey: &[u8]) -> Option<usize> {
    let (exponent_len, header_len): (usize, usize) = match pubkey.first()? {
        0 => {
            let len = pubkey.get(1..3)?;
            (usize::from(u16::from_be_bytes([len[0], len[1]])), 3)
        }
        first => (usize::from(*first), 1),
    };
    let modulus_start = header_len.checked_add(exponent_len)?;
    if modulus_start >= pubkey.len() {
        return None;
    }
    Some((pubkey.len() - modulus_start) * 8)
}
