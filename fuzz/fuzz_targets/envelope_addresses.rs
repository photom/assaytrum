//! PATH-090: the parsers of envelope paths, HELO names and the DKIM tags that
//! hold domain names and addresses, on any input. The macro takes its input in
//! the syntax of a closure, the one exception to the rule of ADR 0064 against
//! closures (ADR 0069).

#![no_main]

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    assert!(assaytrum::fuzz::envelope_addresses(input));
});
