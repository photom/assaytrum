//! SPR-102: the IPv6 address parser of assaytrum, on any input. The macro takes
//! its input in the syntax of a closure, the one exception to the rule of ADR
//! 0064 against closures (ADR 0069).

#![no_main]

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    assert!(assaytrum::fuzz::ipv6_address(input));
});
