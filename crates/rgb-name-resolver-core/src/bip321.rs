use std::str::FromStr;

use rgbinvoice::bitcoin::Address;

use crate::error::Error;
use crate::types::{ParseOptions, PaymentUri, UriParam};

/// Parse a BIP 321 `bitcoin:` URI. Pure: no I/O, no network checks.
pub fn parse_bip321(input: &str, opts: &ParseOptions) -> Result<PaymentUri, Error> {
    let uri = input.trim();
    if uri.len() > crate::types::MAX_INPUT_LEN {
        return Err(Error::InvalidInput);
    }
    let rest = uri
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("bitcoin:"))
        .map(|_| &uri[8..])
        .ok_or_else(|| Error::InvalidUri("missing bitcoin: scheme".into()))?;
    if rest.contains('#') {
        return Err(Error::InvalidUri("fragments are not allowed".into()));
    }
    let (body, query) = match rest.split_once('?') {
        Some((body, query)) => (body, Some(query)),
        None => (rest, None),
    };
    let address = if body.is_empty() {
        None
    } else {
        Address::from_str(body).map_err(|_| Error::InvalidUri("invalid address".into()))?;
        Some(body.to_owned())
    };

    let mut amount_btc = None;
    let mut label = None;
    let mut message = None;
    let mut rgb = None;
    let mut params = Vec::new();
    let mut pop_seen = false;

    if let Some(query) = query {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (raw_key, raw_value) = match pair.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (pair, None),
            };
            let key = pct_decode(raw_key)?;
            if key.is_empty() {
                return Err(Error::InvalidUri("empty parameter key".into()));
            }
            let value = raw_value.map(pct_decode).transpose()?;
            let lower = key.to_ascii_lowercase();
            let (base, required) = match lower.strip_prefix("req-") {
                Some(base) => (base, true),
                None => (lower.as_str(), false),
            };

            match base {
                "amount" => {
                    if amount_btc.is_some() {
                        return Err(Error::InvalidUri("duplicate amount".into()));
                    }
                    let v = value
                        .as_deref()
                        .ok_or_else(|| Error::InvalidUri("amount without value".into()))?;
                    if !valid_btc_amount(v) {
                        return Err(Error::InvalidUri("invalid amount".into()));
                    }
                    amount_btc = Some(v.to_owned());
                }
                "label" => {
                    if label.is_some() {
                        return Err(Error::InvalidUri("duplicate label".into()));
                    }
                    let v = value
                        .as_deref()
                        .ok_or_else(|| Error::InvalidUri("label without value".into()))?;
                    label = Some(v.to_owned());
                }
                "message" => {
                    if message.is_some() {
                        return Err(Error::InvalidUri("duplicate message".into()));
                    }
                    let v = value
                        .as_deref()
                        .ok_or_else(|| Error::InvalidUri("message without value".into()))?;
                    message = Some(v.to_owned());
                }
                "rgb" => {
                    if rgb.is_some() {
                        return Err(Error::DuplicateRgbParam);
                    }
                    let v = value
                        .as_deref()
                        .ok_or_else(|| Error::InvalidUri("rgb without value".into()))?;
                    rgb = Some(v.to_owned());
                }
                "pop" => {
                    if required && !opts.allow_unknown_required {
                        return Err(Error::UnsupportedRequiredParam(key));
                    }
                    if pop_seen {
                        return Err(Error::InvalidUri("duplicate pop".into()));
                    }
                    pop_seen = true;
                    params.push(UriParam { key, value });
                }
                _ if required && !opts.allow_unknown_required && !is_known_payment_key(base) => {
                    return Err(Error::UnsupportedRequiredParam(key));
                }
                _ => params.push(UriParam { key, value }),
            }
        }
    }

    if address.is_none() && rgb.is_none() && params.is_empty() {
        return Err(Error::InvalidUri("no payment instruction".into()));
    }

    Ok(PaymentUri {
        address,
        amount_btc,
        label,
        message,
        rgb,
        params,
    })
}

fn is_known_payment_key(key: &str) -> bool {
    matches!(
        key,
        "lno" | "lightning" | "sp" | "ark" | "creq" | "pay" | "bc" | "tb"
    )
}

fn valid_btc_amount(value: &str) -> bool {
    if value.is_empty() || value.starts_with('+') || value.starts_with('-') {
        return false;
    }
    let (whole, frac) = match value.split_once('.') {
        Some((whole, frac)) => (whole, Some(frac)),
        None => (value, None),
    };
    if !whole.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match frac {
        None => !whole.is_empty(),
        Some(frac) => {
            !(whole.is_empty() && frac.is_empty())
                && frac.len() <= 8
                && frac.bytes().all(|b| b.is_ascii_digit())
        }
    }
}

/// Strict RFC 3986 percent-decoding. `+` is a literal plus.
pub(crate) fn pct_decode(input: &str) -> Result<String, Error> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = bytes
                .get(i + 1)
                .and_then(|b| (*b as char).to_digit(16))
                .ok_or_else(|| Error::InvalidUri("bad percent escape".into()))?;
            let lo = bytes
                .get(i + 2)
                .and_then(|b| (*b as char).to_digit(16))
                .ok_or_else(|| Error::InvalidUri("bad percent escape".into()))?;
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| Error::InvalidUri("invalid UTF-8 escape".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDR: &str = "bcrt1qzdaqkffh3v8psz359c4c0kvhlhl07hm8v7k26x";
    const RGB: &str = "rgb%3A%2F%2F%2Futxob%3Aabc%3Fexpiry%3D1";

    fn parse(s: &str) -> Result<PaymentUri, Error> {
        parse_bip321(s, &ParseOptions::default())
    }

    #[test]
    fn parses_typed_fields_and_rgb() {
        let uri = parse(&format!(
            "BITCOIN:{ADDR}?amount=0.001&label=Alice&message=Hi&rgb={RGB}"
        ))
        .unwrap();
        assert_eq!(uri.address.as_deref(), Some(ADDR));
        assert_eq!(uri.amount_btc.as_deref(), Some("0.001"));
        assert_eq!(uri.label.as_deref(), Some("Alice"));
        assert_eq!(uri.message.as_deref(), Some("Hi"));
        assert_eq!(uri.rgb.as_deref(), Some("rgb:///utxob:abc?expiry=1"));
        assert!(uri.params.is_empty());
    }

    #[test]
    fn preserves_unknown_params_in_order_and_duplicates() {
        let uri = parse(&format!("bitcoin:{ADDR}?amount=1&foo=a&lno=x&foo=b&weird")).unwrap();
        assert_eq!(
            uri.params,
            vec![
                UriParam {
                    key: "foo".into(),
                    value: Some("a".into())
                },
                UriParam {
                    key: "lno".into(),
                    value: Some("x".into())
                },
                UriParam {
                    key: "foo".into(),
                    value: Some("b".into())
                },
                UriParam {
                    key: "weird".into(),
                    value: None
                },
            ]
        );
    }

    #[test]
    fn rejects_duplicates_for_typed_keys() {
        for uri in [
            format!("bitcoin:{ADDR}?amount=1&amount=2"),
            format!("bitcoin:{ADDR}?label=a&label=b"),
            format!("bitcoin:{ADDR}?message=a&message=b"),
            format!("bitcoin:{ADDR}?pop=a&pop=b"),
            format!("bitcoin:{ADDR}?rgb={RGB}&rgb={RGB}"),
            format!("bitcoin:{ADDR}?rgb={RGB}&req-rgb={RGB}"),
            format!("bitcoin:{ADDR}?req-pop=app%3A"),
        ] {
            assert!(parse(&uri).is_err(), "{uri}");
        }
    }

    #[test]
    fn handles_required_params() {
        assert_eq!(
            parse(&format!("bitcoin:{ADDR}?req-foo=1")).unwrap_err(),
            Error::UnsupportedRequiredParam("req-foo".into())
        );
        let opts = ParseOptions {
            allow_unknown_required: true,
        };
        let uri = parse_bip321(&format!("bitcoin:{ADDR}?req-foo=1"), &opts).unwrap();
        assert_eq!(uri.params[0].key, "req-foo");
        assert!(parse(&format!("bitcoin:{ADDR}?req-amount=1")).is_ok());
        assert!(parse(&format!("bitcoin:{ADDR}?req-rgb={RGB}")).is_ok());
    }

    #[test]
    fn rejects_bad_escapes_and_fragments() {
        for uri in [
            "bitcoin:?rgb=rgb%ZZ",
            "bitcoin:?rgb=rgb%3",
            "bitcoin:?rgb=rgb%3A#x",
        ] {
            assert!(parse(uri).is_err(), "{uri}");
        }
    }

    #[test]
    fn plus_is_literal() {
        let uri = parse(&format!("bitcoin:{ADDR}?label=a+b")).unwrap();
        assert_eq!(uri.label.as_deref(), Some("a+b"));
    }

    #[test]
    fn empty_body_rules() {
        assert!(parse("bitcoin:").is_err());
        assert!(parse("bitcoin:?").is_err());
        assert!(parse("bitcoin:?label=x").is_err());
        assert!(parse("bitcoin:?foo=bar").is_ok());
        assert!(parse(&format!("bitcoin:?rgb={RGB}")).is_ok());
        assert!(parse("bitcoin:?lno=lno1x").is_ok());
    }

    #[test]
    fn amount_validation() {
        for good in [
            "amount=1",
            "amount=0.1",
            "amount=0.00000001",
            "amount=1.",
            "amount=.1",
        ] {
            assert!(parse(&format!("bitcoin:{ADDR}?{good}")).is_ok(), "{good}");
        }
        for bad in [
            "amount=",
            "amount=-1",
            "amount=+1",
            "amount=.",
            "amount=1,000",
            "amount=0.000000001",
            "amount=abc",
        ] {
            assert!(parse(&format!("bitcoin:{ADDR}?{bad}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_invalid_addresses_and_http() {
        assert!(parse("bitcoin:notanaddress?amount=1").is_err());
        assert!(parse("http://example.com").is_err());
    }
}
