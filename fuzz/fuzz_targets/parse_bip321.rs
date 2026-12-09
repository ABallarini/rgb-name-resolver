#![no_main]

use libfuzzer_sys::fuzz_target;
use rgb_name_resolver_core::{ParseOptions, detect, parse_bip321};

fuzz_target!(|data: &[u8]| {
    if let Ok(input) = std::str::from_utf8(data) {
        let _ = detect(input);
        let _ = parse_bip321(input, &ParseOptions::default());
    }
});
