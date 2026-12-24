//! Tests of the keys of the sign screen. The scenarios are in docs/testing/demo.md.

use std::sync::Mutex;

use assaytrum::{RandomFailure, RandomSource};
use base64ct::{Base64, Encoding as _};

use super::TestKey;

/// The keys that RFCs print, each below a line with its name and place.
const KEYS: &str = include_str!("rfc_keys.txt");

/// The key called `name`, as the RFC prints it.
pub(crate) fn printed(name: &str) -> &'static str {
    let (_, rest) = KEYS.split_once(&format!("\n{name} (")).unwrap();
    let (_, rest) = rest.split_once(")\n").unwrap();
    rest.split_once("\n\n").unwrap().0
}

/// The octets of the key called `name`.
fn octets(name: &str) -> Vec<u8> {
    let mut base64 = String::new();
    for line in printed(name).lines() {
        if !line.starts_with("-----") {
            base64.push_str(line);
        }
    }
    Base64::decode_vec(&base64).unwrap()
}

/// `id-ecPublicKey` in DER (RFC 5480 §2.1.1). The object identifier of a curve follows it.
const EC: [u8; 9] = [6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];

/// A source that gives its values in turn, the last one first, and then fails.
pub(crate) struct Given(Mutex<Vec<[u8; 32]>>);

impl Given {
    pub(crate) fn new(values: &[u8]) -> Box<Given> {
        Box::new(Given(Mutex::new(values.as_chunks().0.to_vec())))
    }
}

impl RandomSource for Given {
    fn fill(&self, value: &mut [u8; 32]) -> Result<(), RandomFailure> {
        let Some(given) = self.0.lock().unwrap().pop() else {
            return Err(RandomFailure::new("no more values".to_owned()));
        };
        *value = given;
        Ok(())
    }
}

/// `content` with its tag and its length in DER (X.690 §8.1).
fn element(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = u16::try_from(content.len()).unwrap().to_be_bytes();
    let mut der = vec![tag];
    match length {
        [0, small @ 0..0x80] => der.push(small),
        [0, _] => der.extend([0x81, length[1]]),
        _ => der.extend([0x82, length[0], length[1]]),
    }
    der.extend(content);
    der
}

/// `key` as a PrivateKeyInfo of `algorithm`, the content of its AlgorithmIdentifier (RFC 5958 §2).
fn private_key_info(algorithm: &[u8], key: &[u8]) -> String {
    let parts = [&[2, 1, 0], &*element(0x30, algorithm), &*element(4, key)];
    let base64 = Base64::encode_string(&element(0x30, &parts.concat()));
    format!("-----BEGIN PRIVATE KEY-----\n{base64}\n-----END PRIVATE KEY-----")
}

/// DEMO-083, DEM-006, RFC 8463 Appendix A.1, RFC 9500 §2.3, RFC 9881 Appendix C.1.1.1: a key from
/// random octets.
#[test]
fn demo_083_keys_from_random_octets() {
    let key = TestKey::ed25519(&*Given::new(&octets("RFC 8463, Ed25519"))).unwrap();
    let public = octets("RFC 8463, Ed25519 public");
    assert_eq!(key.statement.public_key, public);

    let seed = Vec::from_iter(0..32);
    let key = TestKey::mldsa44(&*Given::new(&seed)).unwrap();
    assert!(octets("RFC 9881, public").ends_with(&key.statement.public_key));

    // The number d stands after a header of 8 octets. The source gives the last value first.
    let p384 = octets("RFC 9500, P-384");
    let values = [&p384[40..56], &[7; 16], &p384[8..40], &[0xff; 64]].concat();
    let key = TestKey::nistp384(&*Given::new(&values)).unwrap();
    assert!(p384.ends_with(&key.statement.public_key));

    let one = Given::new(&seed);
    let failure = TestKey::nistp384(&*one).err().unwrap();
    assert_eq!(failure.code, "demo.no_random");
    assert!(TestKey::ed25519(&*one).is_err());
    assert!(TestKey::mldsa44(&*one).is_err());
}

/// DEMO-084, DEM-006, RFC 5915 §4, RFC 5958 §2, RFC 7468 §10, RFC 8410 §7, RFC 8463 Appendix A.1,
/// RFC 9500 §2.3, RFC 9881 §6: a pasted key.
#[test]
fn demo_084_pasted_keys() {
    let rsa = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 13, 1, 1, 1, 5, 0];
    let rsa = private_key_info(&rsa, &octets("RFC 8463, RSA"));
    let p384 = [&EC[..], &[6, 5, 0x2b, 0x81, 4, 0, 34]].concat();
    let p384 = private_key_info(&p384, &octets("RFC 9500, P-384"));
    let curve = "-----BEGIN EC PARAMETERS-----\nBgUrgQQAIg==\n-----END EC PARAMETERS-----";
    let with_curve = format!("{curve}\n{}\n{curve}", printed("RFC 9500, P-384"));
    let spaced = printed("RFC 8463, Ed25519").replace("kuw", "k uw");
    // The octets of the second name end with the public key of the first key.
    for (text, public) in [
        (printed("RFC 8463, Ed25519"), "RFC 8463, Ed25519 public"),
        (&spaced, "RFC 8463, Ed25519 public"),
        (printed("RFC 8463, RSA"), "RFC 8463, RSA public"),
        (&rsa, "RFC 8463, RSA public"),
        (printed("RFC 8410, seed"), "RFC 8410, all parts"),
        (printed("RFC 8410, all parts"), "RFC 8410, all parts"),
        (printed("RFC 9500, P-384"), "RFC 9500, P-384"),
        (&with_curve, "RFC 9500, P-384"),
        (&p384, "RFC 9500, P-384"),
        (printed("RFC 9881, seed"), "RFC 9881, public"),
        (printed("RFC 9881, both"), "RFC 9881, public"),
    ] {
        let indented = format!("\n\n   {}\n\n", text.replace('\n', " \r\n   "));
        for text in [text, &indented] {
            let key = TestKey::pasted(text, Given::new(&[])).unwrap();
            let key = key.statement.public_key;
            assert!(octets(public).ends_with(&key), "{public}: {key:?}");
        }
    }
}

/// DEMO-085, DEM-006, SEC-002, RFC 9881 §6: text that is no key for the page. The failure holds no
/// part of it.
#[test]
fn demo_085_text_that_is_no_key() {
    let short = Base64::encode_string(&[7; 31]);
    let whole = printed("RFC 8410, seed");
    let p521 = [&EC[..], &[6, 5, 0x2b, 0x81, 4, 0, 35]].concat();
    let p521 = private_key_info(&p521, &octets("RFC 9500, P-384"));
    for (text, code) in [
        ("", "demo.key_form"),
        ("Hello Bob", "demo.key_form"),
        (&short, "demo.key_form"),
        (printed("RFC 7468, encrypted"), "demo.key_form"),
        (printed("RFC 9881, public"), "demo.key_form"),
        (printed("RFC 9500, DSA"), "demo.key_form"),
        (&whole.replace("EdVhC", ""), "demo.key_form"),
        (&whole.replace("EdVhC", "EdVA"), "demo.key_form"),
        (printed("RFC 9500, P-256"), "demo.key_algorithm"),
        (&p521, "demo.key_algorithm"),
        (printed("RFC 9881, ML-DSA-65"), "demo.key_algorithm"),
        (printed("RFC 9881, expanded"), "demo.key_seed"),
    ] {
        let failure = TestKey::pasted(text, Given::new(&[])).err().unwrap();
        assert_eq!(failure.code, code, "{text}");
        for part in text.lines() {
            assert!(part.is_empty() || !failure.text.contains(part), "{part}");
        }
    }
}
