//! What the sign screen sees: a test key, what a signing needs, and the signed message.

use assaytrum::{RandomFailure, RandomSource};
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;

use super::CheckFailure;
use crate::sign;
use crate::test_key::TestKey;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = crypto, js_name = getRandomValues, catch)]
    fn get_random_values(octets: &mut [u8]) -> Result<(), JsValue>;
}

/// The random source of the browser (ADR 0133).
struct Browser;

impl RandomSource for Browser {
    fn fill(&self, value: &mut [u8; 32]) -> Result<(), RandomFailure> {
        match get_random_values(value) {
            Ok(()) => Ok(()),
            Err(_) => Err(RandomFailure::new(
                "the browser gave no random octets".to_owned(),
            )),
        }
    }
}

/// A test key, which stays in the memory of the page (DEM-006, ADR 0133).
#[wasm_bindgen]
pub struct SigningKey {
    key: TestKey,
}

#[wasm_bindgen]
impl SigningKey {
    /// Makes an Ed25519 key.
    pub fn ed25519() -> Result<SigningKey, CheckFailure> {
        let key = TestKey::ed25519(&Browser)?;
        Ok(SigningKey { key })
    }

    /// Makes a P-384 key.
    pub fn nistp384() -> Result<SigningKey, CheckFailure> {
        let key = TestKey::nistp384(&Browser)?;
        Ok(SigningKey { key })
    }

    /// Makes an ML-DSA-44 key.
    pub fn mldsa44() -> Result<SigningKey, CheckFailure> {
        let key = TestKey::mldsa44(&Browser)?;
        Ok(SigningKey { key })
    }

    /// Reads a key as the browser exports it, in PKCS #8. The page makes its RSA keys so.
    #[wasm_bindgen(js_name = fromPkcs8)]
    pub fn from_pkcs8(der: &[u8]) -> Result<SigningKey, CheckFailure> {
        let key = TestKey::pkcs8(der, Box::new(Browser))?;
        Ok(SigningKey { key })
    }

    /// Reads the key that the user pasted.
    pub fn pasted(text: &str) -> Result<SigningKey, CheckFailure> {
        let key = TestKey::pasted(text, Box::new(Browser))?;
        Ok(SigningKey { key })
    }

    /// Adds a DKIM signature to `message`, which has CRLF line endings. DKIM uses no MAIL FROM and
    /// no RCPT TO.
    #[wasm_bindgen(js_name = signDkim)]
    pub fn sign_dkim(
        &self,
        message: &[u8],
        input: &SignInput,
    ) -> Result<SignedMessage, CheckFailure> {
        sign::dkim(&self.key, message, input, &Browser)
    }

    /// Adds a DKIM2 signature to `message`, which has CRLF line endings.
    #[wasm_bindgen(js_name = signDkim2)]
    pub fn sign_dkim2(
        &self,
        message: &[u8],
        input: &SignInput,
    ) -> Result<SignedMessage, CheckFailure> {
        sign::dkim2(&self.key, message, input, &Browser)
    }
}

/// What a signing needs besides the message and the key (DEM-019).
#[wasm_bindgen(getter_with_clone)]
#[derive(Debug, Clone)]
pub struct SignInput {
    /// The signing domain, `d=`.
    pub domain: String,
    /// The selector.
    pub selector: String,
    /// The signing time, in seconds since 1970-01-01T00:00:00Z.
    pub time: u64,
    /// The MAIL FROM path, with or without its angle brackets. `<>` is the null reverse-path.
    pub mail_from: Option<String>,
    /// The RCPT TO paths, with or without their angle brackets.
    pub rcpt_to: Vec<String>,
}

#[wasm_bindgen]
impl SignInput {
    /// Input for a signing at `time` with no envelope.
    #[wasm_bindgen(constructor)]
    pub fn new(domain: String, selector: String, time: u64) -> SignInput {
        SignInput {
            domain,
            selector,
            time,
            mail_from: None,
            rcpt_to: Vec::new(),
        }
    }
}

/// A signed message and the record that verifies it.
#[wasm_bindgen(getter_with_clone)]
#[derive(Debug, Clone)]
pub struct SignedMessage {
    /// The new fields, then the message as the page gave it.
    pub message: Vec<u8>,
    /// The number of octets of the new fields.
    pub added: usize,
    /// The DNS record of the key, in the format of `CheckInput.records`.
    pub record: String,
}
