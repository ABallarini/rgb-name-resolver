# Relationship to rgb-name-service

rgb-name-resolver took inspiration from
[rgb-name-service](https://github.com/gofman8/rgb-name-service) for the idea of
publishing RGB payment instructions under BIP 353 names and resolving them
client-side.

This project is independent. It resolves names published by any provider. It
does not implement registration, renewal, indexers, name tokens or ownership
verification; `RecordVerifier` is reserved for such proofs.

Terminology: their `label` is the user part of `label@domain`; our public term
is **name** (`user@domain`), with the API `resolve_bip353(name, ...)`,
`Source::Bip353 { name, dns_name }` and error code `invalid_name`. We use
"label" only for a DNS label.

## What this project does

- Resolves BIP 353 names to `bitcoin:` records and validates DNSSEC locally.
- Parses BIP 321 URIs and preserves unknown optional parameters.
- Parses RGB invoices and applies network, expiry and transport-endpoint
  policy.
- Never returns or infers a transfer quota.
- Does not register, renew, transfer or verify ownership of a name.
- Does not implement fallback to LNURL or Lightning Address in v1.
