# Acknowledgements

This project took inspiration from
[rgb-name-service](https://github.com/gofman8/rgb-name-service) for the idea of
publishing RGB payment instructions under BIP 353 names and resolving them
client-side.

The project is independent and does not implement name registration, renewal,
indexing, name tokens or ownership verification.

## Standards and libraries

- BIP 353 and BIP 321 authors and reviewers.
- `dnssec-prover` for local RFC 9102 validation.
- `rgb-invoicing` / RGB-Tools for the RGB invoice grammar.
- The authors of `bitcoin-payment-instructions`, `bip353-rs` and
  `btc-go/bip353`, whose public behavior informed the comparison.
