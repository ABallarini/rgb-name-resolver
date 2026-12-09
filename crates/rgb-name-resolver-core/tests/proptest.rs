use proptest::prelude::*;
use rgb_name_resolver_core::{ParseOptions, detect, parse_bip321};

proptest! {
    #[test]
    fn detection_and_parser_never_panic(input in any::<String>()) {
        let _ = detect(&input);
        let _ = parse_bip321(&input, &ParseOptions::default());
        let _ = parse_bip321(
            &format!("bitcoin:{input}"),
            &ParseOptions { allow_unknown_required: true },
        );
    }
}
