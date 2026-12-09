# Sources

Read for Phase 0 on 2026-12-09. Every row states what the source says, what we
rely on, and the verification status. Versions are pinned where the source is mutable.

## Bitcoin specifications

| Source | Version / reference | What it says | What we rely on | Status |
|---|---|---|---|---|
| [BIP 353](https://github.com/bitcoin/bips/blob/master/bip-0353.mediawiki) | `bitcoin/bips` master, read 2026-12-09 | Record at `user.user._bitcoin-payment.domain`; one TXT RR made of ≤255-byte character-strings; ignore non-`bitcoin:` TXT, reject multiple `bitcoin:` TXT; concatenate fields of one record only; CNAME/DNAME allowed if signed; full local DNSSEC validation, no delegation; no SHA-1/RSA<1024; TTL cap; address rotation; `₿` display; RFC 9102 proof framing with a one-byte name prefix | Every BIP 353 rule in `normative-rules.md`; proof-vector framing | Verified against the fetched text |
| [BIP 353 Security Considerations PR #2272](https://github.com/bitcoin/bips/pull/2272) | closed, unmerged | Proposes text: pay the record the proof covered; the AD bit is unsigned; fallback is a downgrade; offline validation needs a frozen anchor and a clock | Motivation for strict "verified record only", local validation, and no-silent-fallback | **Non-normative**: closed unmerged. Treated as security rationale only |
| [BIP 321](https://github.com/bitcoin/bips/blob/master/bip-0321.mediawiki) | `bitcoin/bips` master, read 2026-12-09 | `bitcoin:` URI; scheme and parameter keys case-insensitive; values case-sensitive; percent-encoding; empty body allowed with at least one payment instruction; duplicate keys allowed for unknown optional params, forbidden for `label`/`message`/`pop`; unknown optional ignored; unknown `req-` invalidates the URI; `pop` rules | URI parser tiers, duplicate policy, `req-` rejection | Verified |
| [RFC 9102](https://www.rfc-editor.org/rfc/rfc9102.html) | RFC | DNSSEC AuthenticationChain as an unsorted series of RRs; RRSIG inception/expiration and original TTL are the validity inputs | Proof format and validity/TTL fields via `dnssec-prover` | Verified at spec level; field semantics implemented by the crate |
| [Cashu NUT-26](https://github.com/cashubtc/nuts/blob/main/26.md) | `cashubtc/nuts` main, read 2026-12-09 | Example of documenting a BIP 321 extension: the `creq` parameter, bech32m, uppercase for QR, decoders accept both cases, ignore unknown tags | Precedent for our `docs/spec/rgb-uri-parameter.md`; provider fixture for `creq=` | Verified |

## RGB specifications and code

| Source | Version / reference | What it says | What we rely on | Status |
|---|---|---|---|---|
| [rgb-name-service](https://github.com/gofman8/rgb-name-service) | concept note, read 2026-12-09 | Concept note for a permissionless naming system: Bitcoin-payment registration, RGB UDA name token, indexer publishing a BIP 353 record, off-chain signed records, wallet resolver | Inspiration only: BIP 353 publication layer, record shape, wallet-resolver role, open `rgb` parameter decision | Verified; concept only, no code |
| [rgb-name-service Issue #1](https://github.com/gofman8/rgb-name-service/issues/1) | open, created 2026-12-08 | Quotes the "Open decisions" line about an `rgb` BIP 321 parameter and asks for a standard; the only comment links `RGB-WG/RFC` | Confirms no `rgb` parameter standard exists and the question is open | Verified; no resolution |
| [RGB-WG/RFC](https://github.com/RGB-WG/RFC) | read 2026-12-09 | Lists RGB-24 "Standard for decentralized global name system" as Draft; no `RGB-0024.md` file exists | No normative naming or `rgb` URI parameter text | Verified by file listing; RGB-24 is title-only |
| [rgb-lib Issue #125](https://github.com/RGB-Tools/rgb-lib/issues/125) | closed 2026-12-01 | Proposes `quota` on `blind_receive`/`witness_receive`; no mention of encoding it in the invoice string; reusable invoices require transport endpoints | Quota is a receive-call parameter, not invoice data | Verified |
| [rgb-lib PR #124](https://github.com/RGB-Tools/rgb-lib/pull/124) | merged in rgb-lib master | Adds invoice reuse: `quota`, invoice table, proxy `invoice.prepare`, per-transfer discovery | Quota semantics and proxy interaction | Verified in our earlier read-only quota analysis; see also `rgb-lib` `offline.rs` below |
| [rgb-lib PR #139](https://github.com/RGB-Tools/rgb-lib/pull/139) | merged | Repeat payer to a reusable blind invoice, paying with change of a previous payment | Context only; not a dependency | Verified title/body |
| [rgb-lib #117](https://github.com/RGB-Tools/rgb-lib/issues/117) / [PR #119](https://github.com/RGB-Tools/rgb-lib/pull/119) | PR #119 closed, not merged; address reuse landed later | Witness address reuse and a nonce/query-parameter question | Why v1 does not implement witness-address reuse | PR state verified; later landing **UNVERIFIED** here |
| [rgb-http-json-rpc](https://github.com/RGB-Tools/rgb-http-json-rpc) | read 2026-12-09 | Protocol v1.0: `invoice.prepare` carries `quota`; `invoice.check` returns only `unknown`/`available`/`full`; `consignment.post` rejects a full invoice with `-112` | Quota is enforced by the recipient proxy; a sender can only learn available/full | Verified in the spec README |
| [rgb-invoicing](https://crates.io/crates/rgb-invoicing) | `0.11.2-rc.2`, Apache-2.0, MSRV 1.85.0; tag `0.11.2-rc.2` | `RgbInvoice` fields: transports, contract, schema, assignment, beneficiary, expiry, public key, encryption, `unknown_query`; builder has no quota; unknown query values are preserved and re-emitted | Invoice parsing, unknown-param preservation, no quota field | Verified by source and a compile/run spike |
| [rgb-lib](https://github.com/RGB-Tools/rgb-lib) | master, read 2026-12-09 | Builds the invoice with beneficiary/schema/contract/transport/amount/expiry/public key/encryption; `quota` goes to the local DB and `invoice.prepare`, never into the invoice string | Confirms quota is not in the invoice; invoice wire format | Verified in the prior read-only quota analysis and re-checked at that revision |

## DNS / BIP 353 implementations

| Source | Version | What it says | What we rely on | Status |
|---|---|---|---|---|
| [dnssec-prover](https://docs.rs/dnssec-prover) | `0.6.11`, MIT OR Apache-2.0, MSRV 1.61.0 | Proof building (`ProofBuilder`, `build_txt_proof_async`), parsing (`parse_rr_stream`), verification (`verify_rr_stream`), `VerifiedRRStream { verified_rrs, valid_from, expires, max_cache_ttl }`, root hints; features `validation`, `std`, `tokio` | All DNSSEC proof and validity work | Verified by source and compile spikes; docs.rs build for 0.6.11 failed, source builds |
| [bitcoin-payment-instructions](https://docs.rs/bitcoin-payment-instructions) | `0.8.0`, MIT OR Apache-2.0 | Unified detector/parser; `HrnResolution::DNSSEC { proof, result }`; unknown optional params are silently ignored; unknown `req-` rejected; RGB-only URI is not a payment method | Behavioral reference; rejected as a dependency (see Phase 0 Spike A) | Verified by source and compiled spike |
| [bip353-rs](https://crates.io/crates/bip353-rs) | `0.1.1`, MIT | Integration layer over `bitcoin-payment-instructions`: config, DNS/HTTP resolver, cache, metrics, FFI | Behavioral reference only | Verified from crate source/Cargo info; does not preserve unknown params because its parser does not |
| [btc-go/bip353](https://pkg.go.dev/github.com/btc-go/bip353) | `v0.2.6`, MIT | Full local DNSSEC chain validation via dnssec-prover, TTL, DoH, Tor, offline `VerifyProof`, `req-` rejection, case-insensitive keys, multi-method records | Cross-implementation behavior checklist | Verified from package documentation; not compiled here |
| [rust-lightning HRN type](https://docs.rs/lightning/0.1.7/src/lightning/onion_message/dns_resolution.rs.html) | `0.1.7` source | `HumanReadableName`: user+domain ≤232 bytes, both plain ASCII, optional `₿` stripped, `user@domain` only | Name-length and ASCII/homograph precedent | Verified in the shown source |
| [Cashu CDK BIP 321 helper](https://docs.rs/crate/cdk/latest/source/src/wallet/bip321.rs) | CDK source, read 2026-12-09 | Uses `bitcoin-payment-instructions`; builds/parses `creq`; does not expose unknown optional params | Precedent for extension-parameter UX; confirms the parser limitation | Verified from shown source; CDK details not checked (UNVERIFIED) |
| [Cake Wallet address lookup](https://docs.cakewallet.com/features/advanced/address-lookup-services) | docs, read 2026-12-09 | Multi-scheme address lookup UX precedent | Product framing only | **UNVERIFIED** details beyond the page summary |
| BIP 353 public test zone `dnssec_proof_tests.bitcoin.ninja` | referenced by BIP 353 | Public zone used by the BIP vectors and optional live tests | Opt-in live test only | Referenced; live behavior not exercised in Phase 0 |

## Version decisions

- `dnssec-prover = "=0.6.11"` (exact; 0.6.10 is the fallback if BIP vectors fail).
- `rgb-invoicing = "=0.11.2-rc.2"` (exact; matches rgb-lib master's lock; rc.3 exists but is newer than the lock we target).
- `bitcoin-payment-instructions`: **not a dependency** (Spike A).
- `bip353-rs`: not a dependency; its parser inherits the same limitations.
- Workspace MSRV: `1.89.0` (resolved RGB dependency tree; edition-2024 floor).
