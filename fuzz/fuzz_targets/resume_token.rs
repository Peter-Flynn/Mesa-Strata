// SPDX-License-Identifier: CC0-1.0

#![no_main]
use libfuzzer_sys::fuzz_target;
use strata_zstream::token::ResumeToken;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data)
        && let Ok(tok) = ResumeToken::decode(s)
    {
        assert_eq!(ResumeToken::decode(&tok.encode()).unwrap(), tok);
    }
});
