//! CAN-367: the header fields of earlier DKIM2 versions, with any header
//! section and any recipes. The macro takes its input in the syntax of a
//! closure, the one exception to the rule of ADR 0064 against closures
//! (ADR 0069).

#![no_main]

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    assert!(assaytrum::fuzz::header_versions(input));
});
