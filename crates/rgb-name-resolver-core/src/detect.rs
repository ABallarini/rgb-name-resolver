use crate::types::{Detected, MAX_INPUT_LEN};

/// Classify an input without any network access.
///
/// Detection is intentionally permissive for name-shaped input: `resolve_bip353`
/// performs the full grammar check and returns the precise error.
pub fn detect(input: &str) -> Detected {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_INPUT_LEN {
        return Detected::Invalid;
    }
    if starts_with_ascii_case(trimmed, "bitcoin:") {
        return Detected::Bip321Uri;
    }
    if starts_with_ascii_case(trimmed, "rgb:") {
        return Detected::RgbInvoice;
    }
    if trimmed.contains(':') {
        return Detected::Unsupported;
    }
    let mut parts = trimmed.split('@');
    let user = parts.next().unwrap_or_default();
    let domain = parts.next();
    if !user.is_empty() && domain.is_some_and(|d| !d.is_empty()) && parts.next().is_none() {
        return Detected::Bip353 {
            name: trimmed.to_owned(),
        };
    }
    Detected::Unsupported
}

fn starts_with_ascii_case(input: &str, prefix: &str) -> bool {
    input
        .get(..prefix.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_every_row_of_the_table() {
        assert_eq!(detect("bitcoin:?rgb=x"), Detected::Bip321Uri);
        assert_eq!(detect("BITCOIN:?rgb=x"), Detected::Bip321Uri);
        assert_eq!(detect("rgb:foo"), Detected::RgbInvoice);
        assert_eq!(
            detect("alice@example.com"),
            Detected::Bip353 {
                name: "alice@example.com".into()
            }
        );
        assert_eq!(
            detect("₿alice@example.com"),
            Detected::Bip353 {
                name: "₿alice@example.com".into()
            }
        );
        for unsupported in [
            "lightning:lnbc1",
            "lnbc1abc",
            "lno1abc",
            "lnurl1abc",
            "cashu:abc",
            "hello",
            "alice@",
            "@example.com",
            "a@b@c",
            "https://example.com",
        ] {
            assert_eq!(detect(unsupported), Detected::Unsupported, "{unsupported}");
        }
        for invalid in ["", "   ", "\n\t"] {
            assert_eq!(detect(invalid), Detected::Invalid, "{invalid:?}");
        }
        assert_eq!(detect(&"a".repeat(MAX_INPUT_LEN + 1)), Detected::Invalid);
    }

    #[test]
    fn trims_and_keeps_the_name() {
        assert_eq!(
            detect("  alice@example.com \n"),
            Detected::Bip353 {
                name: "alice@example.com".into()
            }
        );
    }

    #[test]
    fn does_not_do_network_or_name_validation() {
        assert!(matches!(detect("a b@example.com"), Detected::Bip353 { .. }));
        assert!(matches!(
            detect("alice@exämple.com"),
            Detected::Bip353 { .. }
        ));
    }
}
