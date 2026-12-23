//! FLD-081 and CAN-284: the header section parser and the header canonicalizers
//! of assaytrum, on any input. The macro takes its input in the syntax of a
//! closure, the one exception to the rule of ADR 0064 against closures
//! (ADR 0069).

#![no_main]

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    assert!(assaytrum::fuzz::header_section(input));
});
