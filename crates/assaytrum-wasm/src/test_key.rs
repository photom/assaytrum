//! The key of the sign screen: a new one from random octets, or one that the user pastes (DEM-006,
//! ADR 0133).

use assaytrum::{KeyError, MemorySigner, RandomSource, RsaPrimeWidth, SignerStatement};
use base64ct::{Base64, Encoding as _};
use pkcs8::der::asn1::{AnyRef, OctetStringRef};
use pkcs8::der::zeroize::Zeroizing;
use pkcs8::der::{self, Decode as _, SliceReader, Tag, TagNumber, Tagged as _};
use pkcs8::{ObjectIdentifier, PrivateKeyInfoRef};
use sec1::EcPrivateKey;

use crate::page::CheckFailure;

#[cfg(test)]
pub(crate) mod tests;

/// `rsaEncryption` (RFC 8017 Appendix A.1).
const RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
/// `id-Ed25519` (RFC 8410 §3).
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
/// `id-ecPublicKey`, whose parameter names the curve (RFC 5480 §2.1.1).
const EC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
/// `secp384r1`, which is P-384 (RFC 5480 §2.1.1.1).
const P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
/// `id-ml-dsa-44` (RFC 9881 §2).
const MLDSA44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");

/// A signer that holds one key.
pub struct TestKey {
    /// The signer.
    pub signer: MemorySigner,
    /// The algorithm and the public key.
    pub statement: SignerStatement,
}

impl TestKey {
    /// Makes an Ed25519 key from 32 octets of `source` (RFC 8032 §5.1.5).
    pub fn ed25519(source: &dyn RandomSource) -> Result<TestKey, CheckFailure> {
        let mut signer = MemorySigner::new();
        let statement = signer.add_ed25519_key(&*draw(source)?)?;
        Ok(TestKey { signer, statement })
    }

    /// Makes an ML-DSA-44 key from a seed of 32 octets of `source` (FIPS 204 Algorithm 1).
    pub fn mldsa44(source: &dyn RandomSource) -> Result<TestKey, CheckFailure> {
        let mut signer = MemorySigner::new();
        let statement = signer.add_mldsa44_key(&*draw(source)?)?;
        Ok(TestKey { signer, statement })
    }

    /// Makes a P-384 key from 48 octets of `source`. While the number in them is no key, it takes
    /// new octets (FIPS 186-5 Appendix A.2.2).
    pub fn nistp384(source: &dyn RandomSource) -> Result<TestKey, CheckFailure> {
        let mut signer = MemorySigner::new();
        loop {
            let mut key = Zeroizing::new([0; 48]);
            let (first, last) = key.split_at_mut(32);
            first.copy_from_slice(&*draw(source)?);
            last.copy_from_slice(draw(source)?.split_at(16).0);
            match signer.add_nistp384_key(&key) {
                Err(KeyError::Invalid) => {}
                Err(error) => return Err(error.into()),
                Ok(statement) => return Ok(TestKey { signer, statement }),
            }
        }
    }

    /// Reads a key as the browser exports it, a PrivateKeyInfo in DER (RFC 5958 §2). An RSA key
    /// takes the octets of its blinding from `source`.
    pub fn pkcs8(key: &[u8], source: Box<dyn RandomSource>) -> Result<TestKey, CheckFailure> {
        let mut signer = MemorySigner::with_random(source);
        let statement = add_pkcs8(&mut signer, key)?;
        Ok(TestKey { signer, statement })
    }

    /// Reads the key in `text`, in one of the forms that ADR 0133 lists, with `source` as for
    /// [`pkcs8`](Self::pkcs8).
    pub fn pasted(text: &str, source: Box<dyn RandomSource>) -> Result<TestKey, CheckFailure> {
        let (label, base64) = split(text);
        let Ok(key) = Base64::decode_vec(&base64) else {
            return Err(unknown_form());
        };
        let key = Zeroizing::new(key);
        let mut signer = MemorySigner::with_random(source);
        let statement = match label {
            None => add_ed25519(&mut signer, &key)?,
            Some("RSA PRIVATE KEY") => signer.add_rsa_key(&key, RsaPrimeWidth::Half)?,
            Some("EC PRIVATE KEY") => add_ec(&mut signer, &key, None)?,
            // The octets below any other label but PRIVATE KEY are no PrivateKeyInfo.
            Some(_) => add_pkcs8(&mut signer, &key)?,
        };
        Ok(TestKey { signer, statement })
    }
}

/// The label of the first private key in `text` and its Base64 without white space. Without a
/// `BEGIN` line, all of `text` is Base64.
///
/// What stands outside the key is no error, and neither is white space in a line, so a user can paste
/// a key as an RFC prints it (RFC 7468 §2).
fn split(text: &str) -> (Option<&str>, Zeroizing<String>) {
    let mut label = None;
    let mut base64 = Zeroizing::new(String::new());
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            label = rest.strip_suffix("-----");
            base64.clear();
        } else if line.starts_with("-----END ") {
            // The parameters of a curve can stand before its key (RFC 5915 §4).
            if matches!(label, Some(label) if label.ends_with("PRIVATE KEY")) {
                break;
            }
        } else {
            for part in line.split_whitespace() {
                base64.push_str(part);
            }
        }
    }
    (label, base64)
}

/// Adds the key in a PrivateKeyInfo, which names its algorithm (RFC 5958 §2).
fn add_pkcs8(signer: &mut MemorySigner, der: &[u8]) -> Result<SignerStatement, CheckFailure> {
    let info = PrivateKeyInfoRef::from_der(der)?;
    let key = info.private_key.as_bytes();
    match info.algorithm.oid {
        RSA => Ok(signer.add_rsa_key(key, RsaPrimeWidth::Half)?),
        // The key is an OCTET STRING in the OCTET STRING (RFC 8410 §7).
        ED25519 => add_ed25519(signer, <&OctetStringRef>::from_der(key)?.as_bytes()),
        EC => add_ec(signer, key, info.algorithm.parameters),
        MLDSA44 => Ok(signer.add_mldsa44_key(seed(key)?)?),
        _ => Err(unknown_algorithm()),
    }
}

fn add_ed25519(signer: &mut MemorySigner, key: &[u8]) -> Result<SignerStatement, CheckFailure> {
    match key.try_into() {
        Ok(key) => Ok(signer.add_ed25519_key(key)?),
        Err(_) => Err(unknown_form()),
    }
}

/// Adds the key in an ECPrivateKey (RFC 5915 §3). A PrivateKeyInfo gives its curve in `parameters`,
/// and the key alone names its own.
fn add_ec(
    signer: &mut MemorySigner,
    der: &[u8],
    parameters: Option<AnyRef<'_>>,
) -> Result<SignerStatement, CheckFailure> {
    let key = EcPrivateKey::from_der(der)?;
    let curve = match (parameters, key.parameters) {
        (Some(parameters), _) => parameters.decode_as::<ObjectIdentifier>()?,
        (None, Some(sec1::EcParameters::NamedCurve(curve))) => curve,
        (None, None) => return Err(unknown_form()),
    };
    if curve != P384 {
        return Err(unknown_algorithm());
    }
    match key.private_key.try_into() {
        Ok(number) => Ok(signer.add_nistp384_key(number)?),
        Err(_) => Err(unknown_form()),
    }
}

/// The seed of an ML-DSA-44 key, which stands alone or before the expanded key (RFC 9881 §6).
///
/// It doesn't compare the two, as RFC 9881 §8.2 recommends, because the signer makes its key from
/// the seed alone (ADR 0133).
fn seed(key: &[u8]) -> Result<&[u8; 32], CheckFailure> {
    const SEED: Tag = Tag::ContextSpecific {
        constructed: false,
        number: TagNumber(0),
    };
    let key = AnyRef::from_der(key)?;
    let seed = match key.tag() {
        SEED => key.value(),
        Tag::Sequence => <&OctetStringRef>::decode(&mut SliceReader::new(key.value())?)?.as_bytes(),
        _ => {
            return Err(failure(
                "demo.key_seed",
                "the ML-DSA-44 key has no seed, and the page needs the seed to sign",
            ));
        }
    };
    match seed.try_into() {
        Ok(seed) => Ok(seed),
        Err(_) => Err(unknown_form()),
    }
}

/// 32 octets of `source`.
pub(crate) fn draw(source: &dyn RandomSource) -> Result<Zeroizing<[u8; 32]>, CheckFailure> {
    let mut octets = Zeroizing::new([0; 32]);
    match source.fill(&mut octets) {
        Ok(()) => Ok(octets),
        Err(_) => Err(failure(
            "demo.no_random",
            "the browser gave no random octets for a key",
        )),
    }
}

/// The failure for text that is no key in a form that the page reads. It names no part of the text
/// (SEC-002).
fn unknown_form() -> CheckFailure {
    failure(
        "demo.key_form",
        "the page can't read this key. It reads a private key without a password that starts with \
         BEGIN PRIVATE KEY, BEGIN RSA PRIVATE KEY or BEGIN EC PRIVATE KEY, and the 32 octets of an \
         Ed25519 key in Base64",
    )
}

/// The failure for a key that no signature of the page uses.
pub(crate) fn unknown_algorithm() -> CheckFailure {
    failure(
        "demo.key_algorithm",
        "the page signs with RSA, Ed25519, P-384 and ML-DSA-44 keys, and this one is of another \
         kind",
    )
}

fn failure(code: &str, reason: &str) -> CheckFailure {
    CheckFailure::new(code, format!("{code}: {reason}"))
}

impl From<KeyError> for CheckFailure {
    fn from(error: KeyError) -> CheckFailure {
        CheckFailure::new(error.code(), error.to_string())
    }
}

impl From<der::Error> for CheckFailure {
    fn from(_: der::Error) -> CheckFailure {
        unknown_form()
    }
}
