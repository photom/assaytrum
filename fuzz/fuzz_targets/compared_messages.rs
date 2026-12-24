//! SIGN-122: the comparison of a message as it arrived with the message as it goes
//! out. The macro takes its input in the syntax of a closure, the one exception to
//! the rule of ADR 0064 against closures (ADR 0069).

#![no_main]

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    assert!(assaytrum::fuzz::compared_messages(input));
});
