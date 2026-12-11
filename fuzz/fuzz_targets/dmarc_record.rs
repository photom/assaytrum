//! DMR-081: the DMARC record parser of assaytrum, on any input after
//! `v=DMARC1;`. The macro takes its input in the syntax of a closure, the one
//! exception to the rule of ADR 0064 against closures (ADR 0069).

#![no_main]

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    assert!(assaytrum::fuzz::dmarc_record(input));
});
