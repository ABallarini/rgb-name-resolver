use rgb_name_resolver_core::{DnsName, Error};

/// A name parsed into its public form and DNS name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedName {
    /// Trimmed input, including an optional `₿`.
    pub name: String,
    /// Lowercased DNS name with a trailing dot.
    pub dns_name: DnsName,
}

/// Parse `user@domain` or `₿user@domain` into the BIP 353 DNS name.
///
/// `_` and dotted user parts are accepted because BIP 353's own test vectors
/// use them. Non-ASCII is rejected in v1.
pub fn parse_name(input: &str) -> Result<ParsedName, Error> {
    let input = input.trim();
    if input.is_empty() {
        return Err(Error::InvalidName("empty name".into()));
    }
    let without_prefix = input.strip_prefix('₿').unwrap_or(input);
    if !without_prefix.is_ascii() {
        return Err(Error::UnsupportedIdn);
    }
    let (user, domain) = without_prefix
        .split_once('@')
        .ok_or_else(|| Error::InvalidName("missing @".into()))?;
    if user.is_empty() || domain.is_empty() {
        return Err(Error::InvalidName("empty user or domain".into()));
    }
    if domain.contains('@') {
        return Err(Error::InvalidName("more than one @".into()));
    }
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    if domain.is_empty() {
        return Err(Error::InvalidName("empty domain".into()));
    }
    for label in user.split('.') {
        check_label(label)?;
    }
    for label in domain.split('.') {
        check_label(label)?;
    }
    let dns = format!(
        "{}.user._bitcoin-payment.{}.",
        user.to_ascii_lowercase(),
        domain.to_ascii_lowercase()
    );
    if dns.len() > 255 {
        return Err(Error::InvalidName("DNS name longer than 255 bytes".into()));
    }
    if dnssec_prover::rr::Name::try_from(dns.as_str()).is_err() {
        return Err(Error::InvalidName("not a valid DNS name".into()));
    }
    Ok(ParsedName {
        name: input.to_owned(),
        dns_name: DnsName::new(dns),
    })
}

fn check_label(label: &str) -> Result<(), Error> {
    if label.is_empty() {
        return Err(Error::InvalidName("empty label".into()));
    }
    if label.len() > 63 {
        return Err(Error::InvalidName("label longer than 63 bytes".into()));
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(Error::InvalidName("label starts or ends with -".into()));
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(Error::InvalidName("label has an invalid character".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_the_dns_name_and_strips_the_prefix() {
        for input in ["alice@example.com", "₿alice@example.com"] {
            let parsed = parse_name(input).unwrap();
            assert_eq!(
                parsed.dns_name.as_str(),
                "alice.user._bitcoin-payment.example.com."
            );
            assert_eq!(parsed.name, input);
        }
    }

    #[test]
    fn accepts_underscores_and_dotted_users() {
        let parsed =
            parse_name("override.x_domain_cname_wild@dnssec_proof_tests.bitcoin.ninja").unwrap();
        assert_eq!(
            parsed.dns_name.as_str(),
            "override.x_domain_cname_wild.user._bitcoin-payment.dnssec_proof_tests.bitcoin.ninja."
        );
    }

    #[test]
    fn lowercases_and_strips_one_trailing_dot() {
        let parsed = parse_name("Alice@Example.COM.").unwrap();
        assert_eq!(
            parsed.dns_name.as_str(),
            "alice.user._bitcoin-payment.example.com."
        );
        assert_eq!(parsed.name, "Alice@Example.COM.");
    }

    #[test]
    fn rejects_non_ascii_and_bad_shapes() {
        assert_eq!(
            parse_name("alice@exämple.com").unwrap_err(),
            Error::UnsupportedIdn
        );
        for bad in [
            "",
            "alice",
            "@example.com",
            "alice@",
            "a@b@example.com",
            "a b@example.com",
            "alice@-example.com",
            "alice@example-.com",
            "alice@exa..mple.com",
            "alice@exa!mple.com",
        ] {
            assert!(parse_name(bad).is_err(), "{bad}");
        }
        assert!(parse_name(&format!("{}@example.com", "a".repeat(64))).is_err());
    }

    #[test]
    fn rejects_a_name_over_255_bytes() {
        let user = "a.".repeat(200) + "a";
        assert!(parse_name(&format!("{user}@example.com")).is_err());
    }
}
