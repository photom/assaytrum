//! DOM-090: the conversion of a domain name to its lookup form in assaytrum, on
//! any UTF-8 input. The macro takes its input in the syntax of a closure, the
//! one exception to the rule of ADR 0064 against closures (ADR 0069).

#![no_main]

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    assert!(assaytrum::fuzz::domain_name(input));
});
