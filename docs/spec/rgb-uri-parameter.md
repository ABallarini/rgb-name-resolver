# Proposed `rgb` parameter for BIP 321

Status: proposal for this project, not a registered BIP. BIP 321 does not
define an RGB parameter; RGB-24 has no text (`RGB-WG/RFC` `README.md:29`, no `RGB-0024.md`). Discussion: rgb-name-service Issue #1.

## Definition

| Item | Rule |
|---|---|
| Parameter key | `rgb` (case-insensitive, as all BIP 321 keys) |
| Required form | `req-rgb`, treated as the same parameter; duplicate detection is shared |
| Value | A percent-encoded RGB invoice string that starts with `rgb:` |
| Encoding | RFC 3986 percent-encoding; `+` is a literal plus |
| Duplicates | More than one `rgb`/`req-rgb` → invalid, even if identical |
| Missing | Not an error at parse time; a resolver that requires RGB returns `missing_rgb_param` |
| Other params | Allowed; unknown optional params are preserved, unknown non-`rgb` `req-*` are rejected by default |
| Quota | Not encoded here and not in the invoice; see below |

## Wire shape

```mermaid
flowchart LR
  T["TXT RDATA<br/>one bitcoin: URI"] --> U["bitcoin:?rgb=&lt;encoded&gt;"]
  U --> P["strict percent-decode"]
  P --> R["RGB invoice<br/>rgb:..."]
  R --> V["rgb-invoicing parser"]
  V --> I["RgbInvoiceInfo"]
  I --> C["policy: network / expiry / endpoints"]
```

```text
bitcoin:?rgb=rgb%3A%2F%2F%2Futxob%3Aabc%3Fexpiry%3D1796735817%26endpoints%3Drpc%3A%2F%2F...
```

The nested invoice contains `?`, `&` and `=`, so its value MUST be
percent-encoded. Double-encoding is not accepted: the value is decoded exactly
once, then parsed as an RGB invoice.

## Rules

1. Parse the BIP 321 URI normally: scheme/key case-insensitive, strict
   percent-decoding, `+` literal.
2. Collect `rgb` and `req-rgb`. Zero → leave `rgb` empty. Two or more →
   `duplicate_rgb_param`.
3. The decoded value must start with `rgb:` (case-insensitive scheme); otherwise
   `invalid_rgb_invoice`.
4. Hand the decoded string to the RGB invoice parser. Its unknown query
   parameters are preserved, never interpreted.
5. Policy checks run after parsing: expected network, expiry vs TTL+margin,
   at least one transport endpoint, optional allowed asset IDs.
6. Multiple transport endpoints produce `multiple_transport_endpoints`; each
   proxy enforces its own quota. There is no global quota.
7. Quota is never returned or inferred. rgb-lib keeps it in its database and
   sends it to the proxy; the invoice string does not carry it. See
   `docs/spec/normative-rules.md` §4 and `docs/sources.md`.

## Why not a `quota` parameter

A quota is a publisher/proxy claim, not invoice data. Advertising it in the
outer URI would be advisory only and cannot say how many slots remain. This
proposal deliberately omits it; a future BIP can add an outer parameter if a
standard emerges.

## Coexistence with other BIP 321 parameters

`lno`, `lightning`, `sp`, `ark`, `creq`, `pay`, `bc` and `tb` can sit beside
`rgb` and remain available to the caller. A URI without `rgb` is still a valid
BIP 321 URI; only `Options::require_rgb` turns a missing `rgb` into an error.
This lets a wallet show an RGB payment when present and fall back to another
method by policy without a silent downgrade inside the resolver.

## Security notes

- Decode once; do not feed the decoded value back into a URI parser that
  decodes again.
- Bound the input before decoding (4096 bytes).
- Reject duplicates to avoid parser differentials.
- Do not log the URI or invoice in library code.
- A BIP 353 record is authenticated by DNSSEC; a raw URI is not. The
  `VerificationLevel` says which one was obtained.

## Open questions

1. Standardization: a BIP or an RGB-WG document is needed for `rgb` to be more
   than a de-facto extension.
2. Required form: should `req-rgb` be mandatory support, or optional like
   `rgb`? This project accepts it as an alias.
3. Quota advertisement and remaining slots: no standard exists.
4. Signed record layout from rgb-name-service: inside-URI fields or an outer
   wrapper? The former is compatible with BIP 353; the latter is not.
