use std::sync::Arc;
use std::time::Duration;

use rgb_name_resolver::mock::{FixedClock, MockAnswer, MockResolver, MockSource};
use rgb_name_resolver::{
    DnsName, Network, Options, Source, VerificationLevel, resolve_bip353_with_mock,
};

const INVOICE: &str = "rgb:~/~/~/bcrt:utxob:VPDMhBsw-juFFR10-72jA2do-jHBWgqh-d~k6UPl-AiWHPvy-Nr68s?expiry=1796735817&pk=6b46f76be4e25598b66eb7d77220ce2db29aa08897662b6eeaa9bcf76a5adea1&endpoints=rpc://127.0.0.1:3000/json-rpc";

#[tokio::test]
async fn mock_registration_end_to_end() {
    let now = 1_700_000_000;

    let record =
        rgb_name_resolver_record::build_txt_record(INVOICE).expect("build TXT record");

    let mock = Arc::new(MockSource::new());
    mock.insert(
        &DnsName::new("alice.user._bitcoin-payment.example.com."),
        MockAnswer {
            record: record.uri,
            valid_from: 1,
            expires: 1_796_735_817,
            ttl: 30,
        },
    );

    let resolver = MockResolver::new(mock, Arc::new(FixedClock(now)));

    let mut opts = Options::new(now);
    opts.rgb = opts.rgb.with_network(Network::Regtest);
    opts.require_rgb = true;

    let resolution =
        resolve_bip353_with_mock("alice@example.com", &opts, &resolver, Duration::from_secs(60))
            .await
            .expect("mock resolution");

    assert!(matches!(resolution.source, Source::Bip353 { .. }));
    assert_eq!(resolution.verification, VerificationLevel::DnssecZone);
    assert!(resolution.rgb.is_some());
    assert_eq!(
        resolution.uri.as_ref().and_then(|u| u.rgb.as_deref()),
        Some(INVOICE)
    );
}
