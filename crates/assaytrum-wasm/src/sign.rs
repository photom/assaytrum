//! Signing a message with a test key, and the DNS record of that key (DEM-019).

use assaytrum::{
    Algorithm, Dkim2Signer, Dkim2Signing, DkimSigning, RandomSource, SignatureError, Signing,
    SigningError, SigningOptions, SigningOptionsError, SigningOutcome, SigningRequest,
    VerificationTime,
};
use base64ct::{Base64, Encoding as _};

use crate::check::path;
use crate::page::{CheckFailure, SignInput, SignedMessage};
use crate::test_key::{TestKey, draw, unknown_algorithm};

#[cfg(test)]
mod tests;

/// The octets that one string of a TXT record holds at most (RFC 1035 §3.3).
const STRING_SIZE: usize = 255;

/// Adds a DKIM signature of `key` to `message`.
pub(crate) fn dkim(
    key: &TestKey,
    message: &[u8],
    input: &SignInput,
    source: &dyn RandomSource,
) -> Result<SignedMessage, CheckFailure> {
    let selector = input.selector.clone().into_bytes();
    let signing = DkimSigning::new(input.domain.clone(), selector, key.statement.clone());
    let mut options = SigningOptions::new(VerificationTime::from_unix_seconds(input.time)?);
    options.dkim = vec![signing];
    sign(key, message, options, source)
}

/// Adds a DKIM2 signature of `key` to `message`, for the transaction with MAIL FROM and RCPT TO of
/// `input` (draft-12 §10.5, §10.6).
pub(crate) fn dkim2(
    key: &TestKey,
    message: &[u8],
    input: &SignInput,
    source: &dyn RandomSource,
) -> Result<SignedMessage, CheckFailure> {
    let selector = input.selector.clone().into_bytes();
    let signer = Dkim2Signer::new(selector, key.statement.clone());
    let mut signing = Dkim2Signing::new(input.domain.clone(), vec![vec![signer]]);
    if let Some(mail_from) = &input.mail_from {
        signing.mail_from = Some(path(mail_from));
    }
    for rcpt_to in &input.rcpt_to {
        signing.rcpt_to.push(path(rcpt_to));
    }
    let mut options = SigningOptions::new(VerificationTime::from_unix_seconds(input.time)?);
    options.dkim2 = Some(signing);
    sign(key, message, options, source)
}

/// Signs `message` with `key`, and puts the new fields above it, as RFC 6376 §3.5 asks.
///
/// An ML-DSA-44 signature takes 32 octets of `source` (draft-12 §3.5).
fn sign(
    key: &TestKey,
    message: &[u8],
    options: SigningOptions,
    source: &dyn RandomSource,
) -> Result<SignedMessage, CheckFailure> {
    let mut signing = Signing::new(options)?;
    signing.whole_message(message)?;
    let mut record = String::new();
    for request in signing.take_requests() {
        record.push_str(&key_record(&request)?);
        let signature = match request.statement.algorithm {
            Algorithm::Mldsa44 => key.signer.sign_now(&request, Some(&*draw(source)?)),
            _ => key.signer.sign_now(&request, None),
        };
        signing.answer(request.id, signature)?;
    }
    let results = signing.take_results()?;
    let mut signed = Vec::new();
    for outcome in [results.dkim, results.dkim2] {
        match outcome {
            Some(SigningOutcome::Written(fields)) => {
                for field in fields {
                    signed.extend_from_slice(field.name().as_bytes());
                    signed.push(b':');
                    signed.extend_from_slice(field.value());
                    signed.extend_from_slice(b"\r\n");
                }
            }
            Some(SigningOutcome::Stopped(error)) => return Err(error.into()),
            None => {}
        }
    }
    let added = signed.len();
    signed.extend_from_slice(message);
    Ok(SignedMessage {
        message: signed,
        added,
        record,
    })
}

/// The DNS record of the key that `request` asks a signature of, in the format of
/// [`CheckInput::records`](crate::CheckInput::records) (RFC 6376 §3.6.1, dns-04 §4).
fn key_record(request: &SigningRequest) -> Result<String, CheckFailure> {
    let key_type = match request.statement.algorithm {
        Algorithm::RsaSha256 => "rsa",
        Algorithm::Ed25519Sha256 => "ed25519",
        Algorithm::Nistp384Sha384 => "nistp384",
        Algorithm::Mldsa44 => "mldsa44",
        _ => return Err(unknown_algorithm()),
    };
    let key = Base64::encode_string(&request.statement.public_key);
    let text = format!("v=DKIM1; k={key_type}; p={key}");
    let selector = request.selector.escape_ascii();
    let mut record = format!("{selector}._domainkey.{}. TXT \"", request.domain);
    for (place, character) in text.chars().enumerate() {
        if place > 0 && place.is_multiple_of(STRING_SIZE) {
            record.push_str("\" \"");
        }
        record.push(character);
    }
    record.push('"');
    Ok(record)
}

impl From<SigningOptionsError> for CheckFailure {
    fn from(error: SigningOptionsError) -> CheckFailure {
        CheckFailure::new(error.code(), error.to_string())
    }
}

impl From<SigningError> for CheckFailure {
    fn from(error: SigningError) -> CheckFailure {
        CheckFailure::new(error.code(), error.to_string())
    }
}

impl From<SignatureError> for CheckFailure {
    fn from(error: SignatureError) -> CheckFailure {
        CheckFailure::new(error.code(), error.to_string())
    }
}
