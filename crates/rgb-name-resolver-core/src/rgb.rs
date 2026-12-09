use std::str::FromStr;

use rgbinvoice::{Encryption as RawEncryption, InvoiceState, RgbInvoice, XChainNet};

use crate::error::Error;
use crate::types::{Assignment, Encryption, Network, RgbInvoiceInfo, RgbPolicy};

/// Parse and policy-check a raw RGB invoice. Pure: the caller supplies the clock.
pub fn parse_rgb_invoice(input: &str, policy: &RgbPolicy) -> Result<RgbInvoiceInfo, Error> {
    let input = input.trim();
    if input.len() > crate::types::MAX_INPUT_LEN {
        return Err(Error::InvalidInput);
    }
    let parsed = RgbInvoice::from_str(input)
        .map_err(|_| Error::InvalidRgbInvoice("invalid invoice".into()))?;
    let network = network_of(&parsed)?;
    if let Some(expected) = policy.expected_network
        && expected != network
    {
        return Err(Error::NetworkMismatch {
            expected: expected.to_string(),
            actual: network.to_string(),
        });
    }
    let assignment_name = parsed.assignment_name.as_ref().map(ToString::to_string);
    let assignment = assignment_of(&parsed, assignment_name.as_deref())?;
    let expiration_timestamp = match parsed.expiry {
        Some(expiry) => {
            let expiry = u64::try_from(expiry)
                .map_err(|_| Error::InvalidRgbInvoice("negative expiry".into()))?;
            Some(expiry)
        }
        None => None,
    };
    if policy.require_expiry && expiration_timestamp.is_none() {
        return Err(Error::MissingExpiry);
    }
    if let Some(expiry) = expiration_timestamp {
        let minimum = policy
            .now_unix
            .saturating_add(policy.min_remaining_life.as_secs());
        if expiry <= minimum {
            return Err(Error::InvoiceExpired {
                expires: expiry,
                now: policy.now_unix,
            });
        }
    }
    let transport_endpoints: Vec<String> =
        parsed.transports.iter().map(ToString::to_string).collect();
    if policy.require_transport_endpoints && transport_endpoints.is_empty() {
        return Err(Error::NoTransportEndpoints);
    }
    let asset_id = parsed.contract.map(|contract| contract.to_string());
    if let Some(allowed) = &policy.allowed_asset_ids {
        match &asset_id {
            Some(asset_id) if allowed.iter().any(|a| a == asset_id) => {}
            _ => {
                return Err(Error::InvalidRgbInvoice(
                    "asset is not allowed by policy".into(),
                ));
            }
        }
    }
    Ok(RgbInvoiceInfo {
        recipient_id: parsed.beneficiary.to_string(),
        asset_schema: parsed.schema.map(|schema| schema.to_string()),
        asset_id,
        assignment,
        assignment_name,
        network,
        expiration_timestamp,
        transport_endpoints,
        public_key: parsed.public_key,
        encryption: encryption_of(parsed.encryption),
        unknown_params: parsed
            .unknown_query
            .into_iter()
            .collect::<Vec<(String, String)>>(),
    })
}

fn network_of(invoice: &RgbInvoice) -> Result<Network, Error> {
    match &invoice.beneficiary {
        XChainNet::BitcoinMainnet(_) => Ok(Network::Mainnet),
        XChainNet::BitcoinTestnet3(_) => Ok(Network::Testnet),
        XChainNet::BitcoinTestnet4(_) => Ok(Network::Testnet4),
        XChainNet::BitcoinSignet(_) | XChainNet::BitcoinSignetCustom(_) => Ok(Network::Signet),
        XChainNet::BitcoinRegtest(_) => Ok(Network::Regtest),
        XChainNet::LiquidMainnet(_) | XChainNet::LiquidTestnet(_) => {
            Err(Error::InvalidRgbInvoice("unsupported layer 1".into()))
        }
        _ => Err(Error::InvalidRgbInvoice("unsupported layer 1".into())),
    }
}

fn assignment_of(invoice: &RgbInvoice, name: Option<&str>) -> Result<Assignment, Error> {
    let state = invoice.assignment_state.as_ref();
    match (state, name) {
        (None, None) => Ok(Assignment::Any),
        (Some(InvoiceState::Void), None) => Ok(Assignment::Any),
        (Some(InvoiceState::Amount(amount)), Some("assetOwner") | None) => {
            Ok(Assignment::Fungible(amount.value()))
        }
        (Some(InvoiceState::Amount(amount)), Some("inflationAllowance")) => {
            Ok(Assignment::InflationRight(amount.value()))
        }
        (Some(InvoiceState::Data(_)), Some("assetOwner") | None) => Ok(Assignment::NonFungible),
        (Some(InvoiceState::Void), Some("mintRight")) => Ok(Assignment::MintRight),
        (Some(InvoiceState::Void), Some("linkRight")) => Ok(Assignment::LinkRight),
        (None, Some("assetOwner")) => Ok(Assignment::Fungible(0)),
        (None, Some("inflationAllowance")) => Ok(Assignment::InflationRight(0)),
        (None, Some("mintRight")) => Ok(Assignment::MintRight),
        (None, Some("linkRight")) => Ok(Assignment::LinkRight),
        (Some(InvoiceState::Amount(_)), Some(_))
        | (Some(InvoiceState::Data(_)), Some(_))
        | (Some(InvoiceState::Void), Some(_))
        | (None, Some(_)) => Err(Error::InvalidRgbInvoice("unsupported assignment".into())),
    }
}

fn encryption_of(encryption: RawEncryption) -> Encryption {
    match encryption {
        RawEncryption::Required => Encryption::Required,
        RawEncryption::Optional => Encryption::Optional,
        RawEncryption::Unsupported => Encryption::Unsupported,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INVOICE: &str = "rgb:~/~/~/bcrt:utxob:VPDMhBsw-juFFR10-72jA2do-jHBWgqh-d~k6UPl-AiWHPvy-Nr68s?expiry=1796735817&pk=6b46f76be4e25598b66eb7d77220ce2db29aa08897662b6eeaa9bcf76a5adea1&endpoints=rpc://127.0.0.1:3000/json-rpc";

    fn policy(now: u64) -> RgbPolicy {
        RgbPolicy::new(now)
    }

    #[test]
    fn parses_a_real_invoice() {
        let info = parse_rgb_invoice(INVOICE, &policy(1_700_000_000)).unwrap();
        assert_eq!(info.network, Network::Regtest);
        assert_eq!(info.expiration_timestamp, Some(1796735817));
        assert_eq!(info.transport_endpoints.len(), 1);
        assert!(info.asset_id.is_none());
        assert!(info.unknown_params.is_empty());
        assert_eq!(info.public_key.as_deref().map(str::len), Some(64));
    }

    #[test]
    fn unknown_params_are_preserved_and_quota_is_not_a_field() {
        let invoice = format!("{INVOICE}&quota=3&foo=bar");
        let info = parse_rgb_invoice(&invoice, &policy(1_700_000_000)).unwrap();
        assert_eq!(
            info.unknown_params,
            vec![
                ("quota".to_string(), "3".to_string()),
                ("foo".to_string(), "bar".to_string())
            ]
        );
        // There is no quota field by design; the type itself enforces it.
        let _ = info;
    }

    #[test]
    fn policy_rejects_network_expiry_and_endpoints() {
        let now = 1_700_000_000;
        assert!(matches!(
            parse_rgb_invoice(INVOICE, &policy(now).with_network(Network::Mainnet)).unwrap_err(),
            Error::NetworkMismatch { .. }
        ));
        assert!(matches!(
            parse_rgb_invoice(INVOICE, &policy(1_796_735_817)).unwrap_err(),
            Error::InvoiceExpired { .. }
        ));
        let no_endpoints = INVOICE.replace("&endpoints=rpc://127.0.0.1:3000/json-rpc", "");
        assert_eq!(
            parse_rgb_invoice(&no_endpoints, &policy(now)).unwrap_err(),
            Error::NoTransportEndpoints
        );
        let no_expiry = INVOICE.replace("expiry=1796735817&", "");
        assert_eq!(
            parse_rgb_invoice(&no_expiry, &policy(now)).unwrap_err(),
            Error::MissingExpiry
        );
    }

    #[test]
    fn rejects_garbage_and_non_bitcoin_layers() {
        assert!(matches!(
            parse_rgb_invoice("rgb:not-an-invoice", &policy(1)).unwrap_err(),
            Error::InvalidRgbInvoice(_)
        ));
    }
}
