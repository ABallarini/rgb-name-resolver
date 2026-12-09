# Normative rules and ambiguities

Inputs: BIP 353 and BIP 321 from `bitcoin/bips`; RFC 9102; `dnssec-prover`
0.6.11; `rgb-invoicing` 0.11.2-rc.2; rgb-lib master. Citations to BIP text use
the section names of the fetched documents; crate citations use the
crate/version and file:line.

```mermaid
flowchart TD
  A["user@domain"] --> B["parse name<br/>ASCII, labels, trailing dot"]
  B --> C["DNS name<br/>user.user._bitcoin-payment.domain."]
  C --> D["RFC 9102 proof<br/>resolver is transport only"]
  D --> E["verify_rr_stream<br/>root anchors + clock"]
  E --> F["TXT selection<br/>one bitcoin: record"]
  F --> G["BIP 321 parser<br/>strict percent-decode"]
  G --> H["rgb= value<br/>RGB invoice"]
  H --> I["rgb-invoicing<br/>fields + unknown params"]
  I --> J["policy<br/>network, expiry, endpoints"]
  J --> K["Resolution<br/>ttl, verification, warnings"]
```


## 1. BIP 353 (DNS Payment Instructions)

### 1.1 Record location and format

- The record is `<user>.user._bitcoin-payment.<domain>` in a single TXT RR
  (BIP 353, "Records").
- RDATA is one or more `<character-string>`s, each ≤255 bytes (same section).
- The TXT RR is DNSSEC-signed (same section).
- CNAME/DNAME is allowed only when every record in the chain is DNSSEC-signed
  (same section).
- Non-ASCII user/domain identifiers must be punycode (RFC 3492/5891); wallets
  SHOULD avoid non-ASCII identifiers (same section).
- For instructions with built-in expiry, the DNS record must expire before the
  instruction expires (same section).
- Display: `₿user@domain`; parse both `user@domain` and `₿user@domain`; `₿` is
  never part of the DNS label ("Display").

### 1.2 Resolution

- Ignore TXT records that do not begin with `bitcoin:` (ASCII
  case-insensitive).
- Two or more `bitcoin:`-matching TXT records at the same label are invalid;
  refuse all of them.
- Concatenate the character-strings of **one** record in RDATA order, with no
  separator. Never concatenate across TXT RRs.
- Fully validate DNSSEC to the root; do not trust a remote resolver's
  validation; reject SHA-1 signatures and RSA keys shorter than 1024 bits
  (SHA-1 DS records are allowed).
- Support CNAME/DNAME resolution.
- Cache no longer than the resolver TTL and no longer than the lowest initial
  TTL in the signed chain ("Resolution").
- Address-reuse rule: rotate re-used on-chain instructions, use a short TTL,
  or keep the URI path empty ("Address Reuse").

All from BIP 353 "Resolution" and "Address Reuse" sections.

### 1.3 Proof framing and offline validation

- BIP 353's PSBT output field (`PSBT_OUT_DNSSEC_PROOF = 0x35`) carries a
  one-byte-length-prefixed name (without `₿`) followed by an RFC 9102
  AuthenticationChain ("PSBT types"). Our vector loader must strip that prefix;
  `dnssec-prover::ser::parse_rr_stream` expects the raw chain.
- The PSBT text requires RRSIG inception no later than now and expiry no
  earlier than one hour in the past, with a narrow allowance for signing delay
  (same section). This is the offline rule, not necessarily the online one.

### 1.4 Project decisions for v1

| Topic | Rule |
|---|---|
| ASCII | Reject non-ASCII with `unsupported_idn`; no IDN in v1 |
| `₿` | Strip an optional leading `₿`; echo the original input separately |
| Case | Lowercase the DNS name for lookup; preserve the input for display |
| `_` and dotted user | Accept (BIP's test zone uses `x_domain_cname_wild` and `override.x_domain_cname_wild`); each label ≤63, total name ≤255 |
| Multiple TXT | Reject with `multiple_records` |
| TXT cap | Default 1024 bytes, `record_too_large` above it (project bound, not BIP) |
| DNS TTL | `min(resolver TTL, lowest signed TTL, configured cap)`, and require invoice life > TTL + margin |
| Clock | Injectable; online resolution requires `valid_from <= now <= expires` |
| Resolver | Configured in code; never chosen by the caller of `resolve()` |

## 2. BIP 321 (URI scheme)

- Scheme `bitcoin:` and query **keys** are case-insensitive; values and
  address fields may be case-sensitive ("ABNF grammar").
- Percent-encode query values per RFC 3986 ("General Format").
- The body may be empty when at least one payment instruction is in a query
  parameter ("Bitcoin Address").
- Duplicate keys: allowed for unknown optional parameters; forbidden for
  `label`, `message`, `pop`; allowed or not for future/instruction parameters
  as their definitions say ("ABNF grammar").
- Unknown optional parameters are safe to ignore. Unknown `req-` parameters
  make the URI invalid ("Forward compatibility").
- `pop`/`req-pop`: value is a percent-decoded URI prefix; only local-app
  schemes; `req-pop` that cannot be honored must abort payment ("Proof of
  Payment").
- `lightning`, `lno`, `pay`, `sp` are defined payment instructions; new
  bech32/bech32m instructions SHOULD reuse their HRP as the key ("Query Keys").

### 2.1 Project decisions

- Parse into three tiers: typed (`amount`, `label`, `message`, `rgb`,
  address), known extensions (returned raw, optional handlers), unknown
  optional (preserved in order, duplicates preserved, never an error).
- Unknown `req-*` → `unsupported_required_param` unless
  `ParseOptions::allow_unknown_required`.
- Strict percent-decoding; a stray/non-hex escape is `invalid_uri`; `+` is not
  a space (RFC 3986).
- Duplicate `rgb` is always `duplicate_rgb_param` (security choice; BIP 321
  would allow duplicates for an unknown optional key).
- A URI with no address and only unknown params parses successfully; the
  caller decides whether it is useful.

## 3. RFC 9102 and dnssec-prover

- A proof is a series of unsorted `AuthenticationChain` records; the final
  records are the TXT RRset plus the chain to a configured trust anchor
  (RFC 9102 §3, "DNSSEC Authentication Chain Extension").
- RRSIG inception and expiration bound the proof; `VerifiedRRStream` exposes
  `valid_from`, `expires`, `max_cache_ttl`, and `verified_rrs`
  (`dnssec-prover-0.6.11/src/validation.rs:245-272`).
- Verification is local: `verify_rr_stream` validates from the built-in root
  hints (`validation.rs:18`, `:343`); the resolver is transport only.
- Proof building: `ProofBuilder` (`src/query.rs:294`) and
  `build_txt_proof_async` (`src/query.rs:527`). The latter returns
  `(proof_bytes, resolver_ttl)`.
- Features: `validation` (required), `std`, `tokio` (`Cargo.toml:93-107`).
  `validation` alone builds `no_std`; `std`/`tokio` are needed only for the
  network proof builder.
- TXT RR extraction: `RR::Txt(Txt)`; `TxtBytes::as_vec()` returns the RDATA
  bytes with the record's character-strings already concatenated.

### 3.1 Project decisions

- Pin `=0.6.11`. If the BIP vectors fail, fall back to `=0.6.10` and record the
  reason.
- DoH (RFC 8484) is our transport, not dnssec-prover's; fetch wire-format
  responses and pass the proof to the same verifier. For wasm, the host fetches
  DoH and calls the verifier with bytes.
- Keep `dnssec_failed` distinct from `resolver_unavailable`; never downgrade a
  bad proof to a warning.

## 4. RGB invoice and `rgb=` parameter

- `rgb-invoicing` `RgbInvoice` fields: `transports`, `contract`, `schema`,
  `assignment_name`, `assignment_state`, `beneficiary`, `expiry`,
  `public_key`, `encryption`, `unknown_query`
  (`rgb-invoicing-0.11.2-rc.2/src/invoice.rs:241-253`).
- Unknown query parameters are stored in `unknown_query`
  (`invoice.rs:252`), populated on parse (`src/parse.rs:579`), and re-emitted on
  display (`src/parse.rs:180`). A manually appended `quota=3` survives parse and
  display as an unknown parameter; it is not interpreted.
- The builder has no quota setter (`src/builder.rs:36-120`).
- rgb-lib builds the invoice from beneficiary, schema, contract, transports,
  amount, expiry, public key and encryption; `quota` is only passed to the
  local DB and to `invoice.prepare`
  (`rgb-lib` `src/wallet/offline.rs:1504-1553`, `:1591-1596`).
- The invoice table stores `quota` (`src/database/entities/invoice.rs:17`);
  `invoice.prepare` sends it to the proxy (`src/api/proxy.rs:497-514`); the
  proxy rejects a full invoice at `consignment.post` with `-112`
  (`rgb-http-json-rpc` README, "consignment.post" and "Invoice quota exceeded").
- Therefore quota is **not** in the RGB invoice string or in `InvoiceData`.
  The library must not invent or return a quota. `InvoiceData` in rgb-lib also
  has no quota field (`rgb-lib` `src/no_wallet/mod.rs:437-460`).

### 4.1 Project decisions

- `rgb=` is the only RGB parameter in v1. It is unregistered in BIP 321; our
  spec draft defines it (`docs/spec/rgb-uri-parameter.md`).
- `rgb` value must be percent-decoded strictly and must start with `rgb:`
  (case-insensitive scheme).
- Missing `rgb` is only an error when `Options::require_rgb`; duplicate `rgb`
  is always an error.
- Preserve every other URI parameter; never interpret `quota`, `endpoints` or
  asset inside the URI outside the RGB invoice.
- Policy: expected network; expiry present and remaining life > TTL + margin;
  at least one transport endpoint; optional allowed asset IDs.
- More than one transport endpoint yields `Warning::MultipleTransportEndpoints`;
  each proxy enforces its own quota, so a single global quota is not implied.
- No quota in `Resolution`; no inference from the invoice.

## 5. Ambiguities and open questions

1. **Signed-record layout from rgb-name-service.** It says the record "adds
   the root, the label, a sequence number and an expiry" and is signed
   off-chain (`DETAILS.md:61,71`), but does not define whether those
   fields are extra URI query parameters or an outer envelope. BIP 353 requires
   the TXT RDATA to start with `bitcoin:`. We reserve `RecordVerifier` and do
   not implement it.
2. **`_` and dotted user.** BIP text says `user`; its test zone uses
   `x_domain_cname_wild` and `override.x_domain_cname_wild`
   (BIP 353 example proofs). This project accepts them.
3. **Name length.** BIP does not give a total limit beyond DNS; lightning uses
   232 bytes for user+domain
   (`lightning-0.1.7/.../dns_resolution.rs:184-208`). We use DNS limits
   (labels ≤63, name ≤255) and document the choice.
4. **Case normalization.** BIP says nothing; DNS is case-insensitive. We
   lowercase for lookup and keep the input for display.
5. **Duplicate `rgb`.** BIP 321 allows duplicates for unknown optional keys;
   we reject them. This is a deliberate, documented deviation for a security
   reason.
6. **`req-rgb`.** Not defined by BIP 321. Default: unknown `req-` → error; with
   `allow_unknown_required`, preserve but do not treat as `rgb`.
7. **Online vs offline validity window.** BIP 353's PSBT text permits an
   expiry up to one hour in the past for offline signing; the general
   resolution rule requires validation at the time of use. Online resolver:
   strict `now`; offline verifier (future) may opt into the one-hour grace.
8. **DNS TTL vs invoice life.** BIP requires the record to expire before the
   instruction; the exact margin is ours (default 60 s, configurable). The
   projection uses `ttl_cap` and `clock_skew_margin`.
9. **TXT size cap.** No BIP cap; we cap at 1024 bytes by default to bound work.
10. **Multiple transport endpoints.** BIP does not limit them; the proxy
    protocol enforces quota per proxy. Our warning documents the gap.
11. **Record signature and ownership.** BIP 322/SSI signature and name-token
    ownership are not implemented; reserved for `RecordVerifier`.
12. **Fallback to Lightning Address/LNURL.** BIP 353 allows a fallback but warns
    it is a downgrade and an IP leak; v1 has a disabled seam only. No silent
    fallback.
13. **`bitcoin-payment-instructions`.** It rejects an RGB-only URI and drops
    unknown optional params (Spike A). We do not depend on it; its
    `HrnResolution::DNSSEC { proof, result }` is a useful shape reference.
14. **Non-ASCII.** BIP allows punycode; v1 rejects with `unsupported_idn` to
    avoid homograph handling. Documented as a limitation.
15. **Cache key.** Normalized DNS name; the proof and URI are not logged.
