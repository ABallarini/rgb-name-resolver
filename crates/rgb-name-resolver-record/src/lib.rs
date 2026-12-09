#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
use rgb_name_resolver_core::Error;

/// One TXT RR for a BIP 353 record: the URI and its character-strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxtRecord {
    pub uri: String,
    pub chunks: Vec<String>,
}

/// Build `bitcoin:?rgb=<percent-encoded invoice>` and chunk it into one TXT RR.
pub fn build_txt_record(invoice: &str) -> Result<TxtRecord, Error> {
    build_txt_record_with_chunk_size(invoice, 255)
}

/// Same as [`build_txt_record`] with an explicit character-string size.
pub fn build_txt_record_with_chunk_size(
    invoice: &str,
    chunk_size: usize,
) -> Result<TxtRecord, Error> {
    if invoice.is_empty() {
        return Err(Error::InvalidInput);
    }
    if chunk_size == 0 || chunk_size > 255 {
        return Err(Error::InvalidInput);
    }
    let uri = format!("bitcoin:?rgb={}", percent_encode(invoice));
    let chunks = uri
        .as_bytes()
        .chunks(chunk_size)
        .map(|chunk| String::from_utf8(chunk.to_vec()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Error::InvalidInput)?;
    Ok(TxtRecord { uri, chunks })
}

/// RFC 3986 percent-encoding with the unreserved set preserved.
pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

/// Decode a strict percent-encoded string.
pub fn percent_decode(input: &str) -> Result<String, Error> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = bytes
                .get(i + 1)
                .and_then(|b| (*b as char).to_digit(16))
                .ok_or(Error::InvalidInput)?;
            let lo = bytes
                .get(i + 2)
                .and_then(|b| (*b as char).to_digit(16))
                .ok_or(Error::InvalidInput)?;
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| Error::InvalidInput)
}

#[cfg(test)]
mod tests {
    use super::*;

    const INVOICE: &str =
        "rgb:~/~/~/bcrt:utxob:abc-def?expiry=1&endpoints=rpc://127.0.0.1:3000/json-rpc";

    #[test]
    fn builds_and_decodes_the_uri() {
        let record = build_txt_record(INVOICE).unwrap();
        assert!(record.uri.starts_with("bitcoin:?rgb=rgb%3A"));
        let encoded = record.uri.strip_prefix("bitcoin:?rgb=").unwrap();
        assert_eq!(percent_decode(encoded).unwrap(), INVOICE);
        assert_eq!(record.chunks.concat(), record.uri);
        assert!(record.chunks.iter().all(|c| c.len() <= 255));
    }

    #[test]
    fn chunks_a_long_invoice() {
        let invoice = format!("rgb:{INVOICE}{}", "x".repeat(600));
        let record = build_txt_record_with_chunk_size(&invoice, 40).unwrap();
        assert!(record.chunks.len() > 1);
        assert!(record.chunks.iter().all(|c| c.len() <= 40));
        assert_eq!(record.chunks.concat(), record.uri);
    }

    #[test]
    fn rejects_empty_and_bad_sizes() {
        assert_eq!(build_txt_record("").unwrap_err(), Error::InvalidInput);
        assert_eq!(
            build_txt_record_with_chunk_size(INVOICE, 0).unwrap_err(),
            Error::InvalidInput
        );
        assert_eq!(
            build_txt_record_with_chunk_size(INVOICE, 256).unwrap_err(),
            Error::InvalidInput
        );
    }

    #[test]
    fn reserves_the_unreserved_set() {
        assert_eq!(percent_encode("aZ09-._~"), "aZ09-._~");
        assert_eq!(percent_encode(":/?&="), "%3A%2F%3F%26%3D");
    }
}
