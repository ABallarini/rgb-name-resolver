# Security notes and review record

Scope: the resolver only. It holds no keys, signs nothing and never sends a
payment. This is a design and code review record, not an external audit.

## Threat model

| Input / dependency | Threat | Control |
|---|---|---|
| Handle / URI / invoice | Parser panic, unbounded work | 4096-byte input cap; proptest + fuzz target; no `unwrap` in non-test code |
| DNS answer | Forged record | RFC 9102 proof verified locally against built-in root anchors; AD bit ignored |
| DNS answer | Replay after expiry | `valid_from <= now <= expires`; cache TTL clamped by `max_cache_ttl` and the configured cap |
| DNS answer | SHA-1 / weak RSA | SHA-1 RRSig algorithms are rejected; RSA DNSKEY length checked; other algorithm decisions delegated to `dnssec-prover` |
| DNS transport | Redirect / huge response (DoH) | Redirects refused; one DNS message cap; per-request timeout |
| TXT record | Two records / huge record | Exactly one `bitcoin:` record; configurable byte cap |
| BIP 321 URI | Duplicate `rgb`, parser differential | One decode, duplicate rejected, missing handled by policy |
| RGB invoice | Wrong network, expired invoice, no endpoint | Policy checks before returning |
| Multiple endpoints | False single quota | Warning only; quota is never inferred |
| Logging | Name/invoice leak | Library has no logging of inputs; CLI prints only on explicit request |
| Configuration | SSRF via resolver/DoH | Endpoint is operator config, never caller-controlled; no redirects |
| Supply chain | Malicious dependency | `cargo audit`; exact pins for dnssec-prover and rgb-invoicing |

## Fail-closed rules

- A proof that cannot be verified is `dnssec_failed`; it is never a warning or
  a fallback to plain DNS.
- Transport failure is `resolver_unavailable`/`timeout`; it is distinct from a
  bad proof.
- Missing/duplicate `rgb` is an error when RGB is required; unknown `req-*` is
  an error unless explicitly allowed.
- No silent fallback to LNURL or Lightning Address. The extension seam is
  disabled by default.
- No quota is invented; no ownership proof is claimed.

## Review record

| Phase | Date | Result | Notes |
|---|---|---|---|
| Static review #1 (after DNS) | 2026-12-09 | Pass with fixes | DoH redirect/body cap fixed before this record; SHA-1 RRSig and RSA length checks added |
| Static review #2 (before docs) | 2026-12-09 | Pass | No non-test `unwrap`/`expect`/`panic`; all crates `#![forbid(unsafe_code)]`; input caps present |

### Open security items (non-blocking)

1. **RSA modulus parsing** approximates bits from the DNSKEY length; leading
   zero bytes are not normalized. A pathological key could be mis-sized. The
   DNSSEC library also validates the key; flagged for a dedicated test.
2. **dnssec-prover 0.6.11** was published 2026-12-07 and its docs.rs build
   failed. The crate compiles and the BIP vectors pass, but it is young.
3. **No live DNS test** was run in this environment; the opt-in test is
   `RGB_NAME_RESOLVER_LIVE=1`.
4. **No external audit**; the fuzz target exists and CI runs a 1000-run smoke,
   but the local sanitizer build did not complete inside the verification
   window.
5. **Cache** is the caller's responsibility; this crate exposes TTL/`valid_until`
   and does not cache.

## Reporting

Security issues should be reported privately to the repository owner. Do not
open a public issue containing a live invoice, proof or name that could be
used to redirect a payment.
