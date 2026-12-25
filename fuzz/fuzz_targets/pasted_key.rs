//! DEMO-107: the reader of pasted keys in the demo, on any text, on any DER, and
//! on the keys that RFCs print with a part replaced. The macro takes its input
//! in the syntax of a closure, the one exception to the rule of ADR 0064 against
//! closures (ADR 0069).

#![no_main]

use assaytrum::{RandomFailure, RandomSource};
use assaytrum_wasm::CheckFailure;
use assaytrum_wasm::test_key::TestKey;

/// The keys that RFCs print, each below a line with its name and place. The unit
/// tests of the reader take them too.
const KEYS: &str = include_str!("../../crates/assaytrum-wasm/src/test_key/rfc_keys.txt");

/// Reading a key draws no random octets, so a draw is a fault.
struct NoRandom;

impl RandomSource for NoRandom {
    fn fill(&self, _value: &mut [u8; 32]) -> Result<(), RandomFailure> {
        panic!("reading a key drew random octets")
    }
}

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    check(TestKey::pkcs8(input, Box::new(NoRandom)));
    if let Ok(text) = core::str::from_utf8(input) {
        check(TestKey::pasted(text, Box::new(NoRandom)));
    }
    if let Some(text) = changed_key(input) {
        check(TestKey::pasted(&text, Box::new(NoRandom)));
    }
});

/// A printed key with a part replaced. The first octet of `input` picks the key,
/// the next two give the place, and the rest is the new part. Without a rest,
/// the key stays as it is.
fn changed_key(input: &[u8]) -> Option<String> {
    let ([key, high, low], part) = input.split_first_chunk()?;
    let printed = KEYS.split("\n\n").nth(usize::from(*key))?;
    let (_, text) = printed.split_once(")\n")?;
    let mut text = text.as_bytes().to_vec();
    let start = usize::from(u16::from_be_bytes([*high, *low]));
    let end = start.saturating_add(part.len());
    text.get_mut(start..end)?.copy_from_slice(part);
    String::from_utf8(text).ok()
}

/// A key has a public key, and a failure has a code of the page or of the
/// library's signer.
fn check(key: Result<TestKey, CheckFailure>) {
    match key {
        Ok(key) => assert!(!key.statement.public_key.is_empty()),
        Err(error) => {
            assert!(error.code.starts_with("demo.key_") || error.code.starts_with("key."));
            assert!(error.text.starts_with(&error.code));
        }
    }
}
