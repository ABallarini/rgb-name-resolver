# Integration guide

This crate is a client-side resolver. It replaces an in-process BIP 353/RGB
parser; it does not replace a wallet, a node, a publisher or a proxy.

```mermaid
sequenceDiagram
  participant App
  participant R as rgb-name-resolver
  participant D as DNS (transport)
  participant P as RGB proxy
  App->>R: resolve("alice@example.com", options)
  R->>D: RFC 9102 proof query
  D-->>R: proof bytes
  R->>R: verify locally, select TXT, parse URI
  R->>R: parse rgb=, apply policy
  R-->>App: Resolution {invoice, verification, ttl, warnings}
  App->>P: send the invoice with the wallet
```

## Minimal use

```rust,no_run
use std::time::Duration;
use rgb_name_resolver::{Options, Network, resolve};

# async fn run() -> Result<(), Box<dyn std::error::Error>> {
let now = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)?
    .as_secs();
let mut opts = Options::new(now);
opts.rgb = opts.rgb.with_network(Network::Mainnet);
opts.require_rgb = true;
opts.rgb = opts.rgb.with_min_remaining_life(Duration::from_secs(120));

let resolution = resolve("₿alice@example.com", &opts).await?;
if let Some(rgb) = &resolution.rgb {
    // Hand rgb to the existing send path; this crate does not sign or send.
}
# Ok(())
# }
```

For a raw URI or raw invoice, the same `resolve` call works: detection needs
no network. For a caller that already has one form, use `parse_bip321` or
`parse_rgb_invoice`.

## Choosing a transport

`ResolverConfig` defaults to `9.9.9.9:53` over TCP/UDP. A node should set its
own recursive resolver or an internal one:

```rust,no_run
use std::net::SocketAddr;
use std::time::Duration;
use rgb_name_resolver::{Options, ResolverConfig, resolve_with_config};

# async fn run(opts: Options) -> Result<(), Box<dyn std::error::Error>> {
let config = ResolverConfig {
    resolver: "127.0.0.1:53".parse::<SocketAddr>()?,
    timeout: Duration::from_secs(3),
    ..ResolverConfig::default()
};
let resolution = resolve_with_config("alice@example.com", &opts, &config).await?;
# Ok(())
# }
```

Build with `--features doh` and set `doh_endpoint` for DNS-over-HTTPS. The DoH
server is transport only; the proof is verified locally. Redirects are refused
and responses are capped at one DNS message.

## Handling failures

Every failure is an `Error` with a stable `code()`:

```rust,no_run
# use rgb_name_resolver::{Error, Options, resolve};
# async fn run(opts: Options, input: &str) {
match resolve(input, &opts).await {
    Ok(resolution) => {
        // Show resolution.verification and resolution.warnings to the user.
    }
    Err(error) => match error.code() {
        "dnssec_failed" | "no_record" | "multiple_records" => {
            // Do not fall back silently. Tell the user the name did not verify.
        }
        "resolver_unavailable" | "timeout" => {
            // Retry is a policy decision; never retry with a weaker transport.
        }
        _ => { /* show the error, keep the user in control */ }
    },
}
# }
```

- `dnssec_failed` and `resolver_unavailable` are distinct: a bad proof is not a
  network error.
- `verification_too_weak` means the caller required a level the source cannot
  provide (for example DNSSEC for a raw URI).
- `invoice_expired` and `missing_expiry` are policy failures; do not send.
- `multiple_transport_endpoints` is a warning, not an error.

## What not to do

- Do not use `resolve` as payment authorization. It returns the invoice; the
  wallet still parses, displays and signs.
- Do not cache longer than `Resolution::ttl` / `valid_until`.
- Do not log names, URIs, invoices or proof bytes.
- Do not retry a failed DNSSEC path with a plain DNS lookup or an HTTP
  Lightning-address fallback.
- Do not assume a quota; the field does not exist.
