use dnssec_prover::rr::RR;
use rgb_name_resolver_core::Error;

/// Select the single `bitcoin:` TXT record and concatenate its character-strings.
pub fn select_bitcoin_record(records: &[&RR], max_bytes: usize) -> Result<String, Error> {
    let mut selected: Option<Vec<u8>> = None;
    for rr in records {
        let RR::Txt(txt) = rr else { continue };
        let data = txt.data.as_vec();
        if !starts_with_bitcoin(&data) {
            continue;
        }
        if data.len() > max_bytes {
            return Err(Error::RecordTooLarge {
                size: data.len(),
                limit: max_bytes,
            });
        }
        if selected.is_some() {
            return Err(Error::MultipleRecords);
        }
        selected = Some(data);
    }
    let data = selected.ok_or(Error::NoRecord)?;
    String::from_utf8(data).map_err(|_| Error::InvalidUri("TXT record is not UTF-8".into()))
}

fn starts_with_bitcoin(data: &[u8]) -> bool {
    data.len() >= 8 && data[..8].eq_ignore_ascii_case(b"bitcoin:")
}

#[cfg(test)]
mod tests {
    use super::*;
    use dnssec_prover::rr::{Name, Txt, TxtBytes};

    fn txt(data: &str) -> RR {
        RR::Txt(Txt {
            name: Name::try_from("alice.user._bitcoin-payment.example.com.").unwrap(),
            data: TxtBytes::try_from(data).unwrap(),
        })
    }

    #[test]
    fn ignores_non_bitcoin_and_accepts_one() {
        let a = txt("hello");
        let b = txt("BITCOIN:?rgb=x");
        assert_eq!(
            select_bitcoin_record(&[&a, &b], 1024).unwrap(),
            "BITCOIN:?rgb=x"
        );
    }

    #[test]
    fn rejects_two_matches() {
        let a = txt("bitcoin:a");
        let b = txt("bitcoin:b");
        assert_eq!(
            select_bitcoin_record(&[&a, &b], 1024).unwrap_err(),
            Error::MultipleRecords
        );
    }

    #[test]
    fn rejects_missing_and_oversized() {
        let a = txt("lno1x");
        assert_eq!(
            select_bitcoin_record(&[&a], 1024).unwrap_err(),
            Error::NoRecord
        );
        let b = txt("bitcoin:abc");
        assert!(matches!(
            select_bitcoin_record(&[&b], 4).unwrap_err(),
            Error::RecordTooLarge { .. }
        ));
    }
}
