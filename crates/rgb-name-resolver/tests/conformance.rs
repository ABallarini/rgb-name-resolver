#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use rgb_name_resolver_core::{Detected, Error, ParseOptions, detect, parse_bip321};
use serde_json::Value;

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/vectors.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("vectors read"))
        .expect("vectors parse")
}

fn detect_name(value: &Value) -> &'static str {
    match value {
        Value::String(s) => match detect(s) {
            Detected::Bip353 { .. } => "bip353",
            Detected::Bip321Uri => "bip321_uri",
            Detected::RgbInvoice => "rgb_invoice",
            Detected::Unsupported => "unsupported",
            Detected::Invalid => "invalid",
        },
        _ => panic!("input is a string"),
    }
}

#[test]
fn detection_vectors() {
    let v = vectors();
    for case in v["detect"].as_array().expect("detect array") {
        assert_eq!(
            detect_name(&case["input"]),
            case["expected"].as_str().expect("expected"),
            "{}",
            case["input"]
        );
    }
}

#[cfg(feature = "dns")]
#[test]
fn name_vectors() {
    for case in vectors()["names"].as_array().expect("names array") {
        let input = case["input"].as_str().expect("input");
        match rgb_name_resolver_core::parse_name(input) {
            Ok(parsed) => assert_eq!(
                parsed.dns_name.as_str(),
                case["dns_name"].as_str().expect("dns_name"),
                "{input}"
            ),
            Err(err) => assert_eq!(
                err.code(),
                case["error"].as_str().expect("error"),
                "{input}"
            ),
        }
    }
}

#[test]
fn bip321_vectors() {
    for case in vectors()["bip321"].as_array().expect("bip321 array") {
        let input = case["input"].as_str().expect("input");
        let result = parse_bip321(input, &ParseOptions::default());
        match case.get("error").and_then(Value::as_str) {
            Some(expected) => {
                assert_eq!(result.unwrap_err().code(), expected, "{input}");
            }
            None => {
                let uri = result.unwrap_or_else(|e| panic!("{input}: {e:?}"));
                assert_eq!(
                    uri.params.len(),
                    case["params"].as_u64().expect("params") as usize,
                    "{input}"
                );
                if case["rgb"].is_null() {
                    assert!(uri.rgb.is_none(), "{input}");
                } else {
                    assert_eq!(uri.rgb.as_deref(), case["rgb"].as_str(), "{input}");
                }
            }
        }
    }
}

#[test]
fn unknown_required_can_be_allowed() {
    let opts = ParseOptions {
        allow_unknown_required: true,
    };
    let uri = parse_bip321("bitcoin:?req-foo=bar", &opts).unwrap();
    assert_eq!(uri.params[0].key, "req-foo");
    assert!(matches!(
        parse_bip321("bitcoin:?req-foo=bar", &ParseOptions::default()),
        Err(Error::UnsupportedRequiredParam(_))
    ));
}
