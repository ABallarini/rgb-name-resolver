# rgb-name-resolver

Client-side resolver for RGB payment instructions: BIP 353 names, BIP 321 URIs
and raw RGB invoices. Inspired by rgb-name-service.

Status: implemented; tests passing locally. Not published.

## What it does

One input string in, one verified and policy-checked resolution out, regardless
of which provider published it.

```mermaid
flowchart LR
  IN["input string"] --> DET{"detect()"}
  DET -->|"bitcoin:"| U["BIP 321 URI parser<br/>core"]
  DET -->|"rgb:"| R["RGB invoice parser<br/>core"]
  DET -->|"user@domain"| D["BIP 353 resolution<br/>bitcoin-payment-instructions"]
  D -->|"DNS / DoH"| V["DNSSEC verify + TXT selection<br/>bitcoin-payment-instructions"]
  V -->|"verified bitcoin: record"| U
  U -->|"rgb="| R
  R --> P["policy<br/>network / expiry / endpoints"]
  P --> O["Resolution<br/>source + uri + rgb + verification"]
```

| Input shape | Detected as | Network I/O |
|---|---|---|
| `bitcoin:...` | BIP 321 URI | none |
| `rgb:...` | raw RGB invoice | none |
| optional `₿`, one `@`, no `:` | BIP 353 name | DNS via `bitcoin-payment-instructions` |
| `lightning:`, `lnbc…`, `lno1…`, `lnurl…`, `cashu…`, anything else | unsupported | none |
| empty, whitespace, too long | invalid | none |

`user@domain` is only BIP 353 in v1. There is no fallback to Lightning Address
or LNURL; the extension seam is disabled by default.

## Guarantees

- DNSSEC is validated locally by `bitcoin-payment-instructions`. The recursive
  resolver is transport only; its AD bit is never trusted.
- Fail closed: a bad proof, a missing record, a broken invoice or a failed
  policy check is an error, never a degraded success.
- Unknown optional BIP 321 parameters are preserved in order and never break
  resolution. Unknown `req-*` parameters are rejected by default.
- The `rgb=` value is strictly percent-decoded; missing and duplicate `rgb`
  are handled explicitly.
- Quota is never returned or inferred: it is not in the invoice string, and the
  proxy only reports available/full.
- Library code never logs names, invoices or proofs.

Detailed rules: [`docs/spec/normative-rules.md`](docs/spec/normative-rules.md).
The `rgb=` parameter proposal: [`docs/spec/rgb-uri-parameter.md`](docs/spec/rgb-uri-parameter.md).
Sources and pins: [`docs/sources.md`](docs/sources.md).

## Quick start

```rust,no_run
use std::time::Duration;
use rgb_name_resolver::{Network, Options, resolve};

# async fn run() -> Result<(), Box<dyn std::error::Error>> {
let now = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)?
    .as_secs();
let mut opts = Options::new(now);
opts.rgb = opts.rgb.with_network(Network::Mainnet);
opts.require_rgb = true;
opts.rgb = opts.rgb.with_min_remaining_life(Duration::from_secs(120));

let resolution = resolve("₿alice@example.com", &opts).await?;
println!("{:?}", resolution.verification);
if let Some(rgb) = resolution.rgb {
    println!("invoice recipient: {}", rgb.recipient_id);
}
# Ok(())
# }
```

`resolve` detects all three input forms. Use `parse_bip321` or
`parse_rgb_invoice` when the input is already of one form, and
`resolve_bip353` for an explicit name. Transport selection is documented in
[`docs/integration.md`](docs/integration.md).

## Bindings

The Rust API is the source of truth. A C ABI (`cdylib`/`staticlib`) and a
Python `ctypes` wrapper live under [`bindings/`](bindings/):

```sh
cargo build -p rgb-name-resolver-ffi --release
gcc bindings/c/test.c -I bindings/c -L target/release \
  -lrgb_name_resolver_ffi -Wl,-rpath,"$PWD/target/release" \
  -o /tmp/rgb-name-resolver-c-test
/tmp/rgb-name-resolver-c-test

RGB_NAME_RESOLVER_LIB="$PWD/target/release/librgb_name_resolver_ffi.so" \
PYTHONPATH=bindings/python \
python3 -m unittest discover -s bindings/python/tests
```

The C ABI exchanges JSON and returns an owned string; free it with
`rgb_name_resolver_string_free`. See [`bindings/README.md`](bindings/README.md).

## Workspace

```text
crates/rgb-name-resolver-core    detection, names, BIP 321 adapter, RGB policy
crates/rgb-name-resolver-record  build/chunk bitcoin:?rgb= TXT records
crates/rgb-name-resolver         facade and re-exports
crates/rgb-name-resolver-cli     rgb-resolve binary
crates/rgb-name-resolver-ffi     C ABI library and JSON boundary
bindings/                        C header/test and Python ctypes wrapper
conformance/                     language-neutral JSON vectors
```

Core has no tokio and no OS I/O. DNS/DoH resolution and proof verification live
in `bitcoin-payment-instructions`. `mock` is local, test-only and off by
default.

## What this library does NOT do

- No payment execution, wallet state, registration, renewal, indexing, name
  tokens or ownership verification.
- No quota knowledge or advertisement.
- No LNURL/Lightning-address/NIP-05 fallback in v1.
- No language bindings yet (roadmap only).

## Inspiration

rgb-name-resolver takes inspiration from
[rgb-name-service](https://github.com/gofman8/rgb-name-service) for the idea of
publishing RGB payment instructions under BIP 353 names and resolving them
client-side.

This project is independent. It is a client-side library that resolves names
published by any provider. It does not implement name registration, renewal,
indexing, name tokens or ownership verification; a verifier extension point is
reserved so such proofs can be added later without breaking the API.
