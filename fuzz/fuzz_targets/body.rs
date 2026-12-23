//! CAN-091: the body canonicalizers, on any body in chunks of any size. The
//! macro takes its input in the syntax of a closure, the one exception to the
//! rule of ADR 0064 against closures (ADR 0069).

#![no_main]

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    assert!(assaytrum::fuzz::body(input));
});
