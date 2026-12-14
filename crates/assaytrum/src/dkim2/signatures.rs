//! The signatures of a DKIM2-Signature (draft-09 §14.6): each sig-set of `s=` checked with the
//! key of its selector over the signing input of §12.8, which gives the set its intermediate
//! result.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use super::key::{Algorithm, Key, KeyFault};
use super::keys::KeyFailure;
use crate::crypto::rsa::{KeyData, PublicKey};
use crate::crypto::sha256;
use crate::tags::groups::SignatureValue;
use crate::{Limit, Limits};

/// The fewest bits of an RSA modulus that draft-09 §3.2 lets a signer use. DKIM has its own
/// floor from RFC 8301 §3.2, which a later revision of either text can move apart.
const RSA_FEWEST_BITS: u64 = 1024;

/// The intermediate result of one sig-set whose sig-name names an algorithm (draft-09 §14.6),
/// with the string of §14.6 or §14.5 that follows `DKIM2-Signature i=<x>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SetResult {
    /// PASS: the signature verifies.
    Pass,
    /// FAIL: it doesn't: `selector <s1> incorrect signature`.
    Incorrect,
    /// PERMERROR: an RSA modulus of `bits`, fewer than 1,024: `public key <s1> too short`
    /// (§3.2, ADR 0090).
    TooShort { bits: u64 },
    /// PERMERROR: an RSA modulus of `bits`, more than `limit` allows, for which the draft has no
    /// string (SAF-002).
    OverLimit { limit: Limit, bits: u64 },
    /// TEMPERROR or PERMERROR: the selector's key couldn't be had (§14.5).
    Key(KeyFailure),
}

/// The signature algorithm of the sig-set `set` of `field`: `rsa-sha256`, `ed25519-sha256` or
/// `mldsa44`, matched as written, or `None` for another sig-name (draft-09 §2.14, §3).
pub(crate) fn algorithm(field: &[u8], set: &SignatureValue) -> Option<Algorithm> {
    match field.get(set.algorithm.clone()) {
        Some(b"rsa-sha256") => Some(Algorithm::RsaSha256),
        Some(b"ed25519-sha256") => Some(Algorithm::Ed25519Sha256),
        Some(b"mldsa44") => Some(Algorithm::MlDsa44),
        _ => None,
    }
}

/// The intermediate result of `signature`, a signature made with `algorithm`, checked with
/// `key`, the key of its selector for that algorithm, over `input`, the signing input.
pub(crate) fn check_set(
    algorithm: Algorithm,
    key: &Result<Key, KeyFailure>,
    input: &[u8],
    signature: &[u8],
    limits: &Limits,
) -> SetResult {
    let key = match key {
        Ok(key) => key,
        Err(failure) => return SetResult::Key(failure.clone()),
    };
    let verified = match (algorithm, key) {
        (Algorithm::RsaSha256, Key::Rsa { der, modulus_bits }) => {
            // The sizes come before the key is built, whose arithmetic grows with the modulus.
            let bits = *modulus_bits;
            if bits < RSA_FEWEST_BITS {
                return SetResult::TooShort { bits };
            }
            if bits > u64::from(limits.rsa_key_bits) {
                let limit = Limit::RsaKeyBits;
                return SetResult::OverLimit { limit, bits };
            }
            // The key check decoded this key data already, so only the arithmetic can refuse
            // it here. Such key data can't be used, which is what `is malformed` says (§14.5).
            let Some(public) = rsa_key(der) else {
                return SetResult::Key(KeyFailure::Key(KeyFault::Malformed));
            };
            public.verify_sha256(&sha256(input), signature)
        }
        // draft-09 §3.3: Ed25519 signs the SHA-256 of the signing input.
        (Algorithm::Ed25519Sha256, Key::Ed25519(public)) => {
            public.verify(&sha256(input), signature)
        }
        // draft-09 §3.4: pure ML-DSA signs the signing input itself.
        (Algorithm::MlDsa44, Key::MlDsa44(public)) => public.verify(input, signature),
        // The key check fits the key to the algorithm, so this is a key of another type, which
        // verifies nothing (§14.5).
        (_, Key::Rsa { .. } | Key::Ed25519(_) | Key::MlDsa44(_)) => {
            return SetResult::Key(KeyFailure::Key(KeyFault::Type));
        }
    };
    match verified {
        true => SetResult::Pass,
        false => SetResult::Incorrect,
    }
}

/// The RSA key of `der`, key data that the key check of `dkim2::key` decoded, or `None` when it
/// can't be built.
fn rsa_key(der: &[u8]) -> Option<PublicKey> {
    let data = KeyData::decode(der).ok()?;
    PublicKey::new(&data)
}

#[cfg(test)]
mod tests {
    use super::{SetResult, algorithm, check_set};
    use crate::crypto::rsa::secret::tests::{Counter, signer};
    use crate::crypto::{ed25519, mldsa, sha256};
    use crate::dkim2::key::{Algorithm, Key, KeyFault};
    use crate::dkim2::keys::KeyFailure;
    use crate::tags::groups::SignatureValue;
    use crate::{Limit, Limits};

    /// The signing input of the scenarios.
    const INPUT: &[u8] = b"message-instance:m=1;h=sha256:AAAA:BBBB\r\n";

    /// Another signing input.
    const OTHER: &[u8] = b"message-instance:m=2;h=sha256:AAAA:BBBB\r\n";

    /// The result of `signature` over `input` with `key`, at the default limits.
    fn check(algorithm: Algorithm, key: &Key, input: &[u8], signature: &[u8]) -> SetResult {
        let key = Ok(key.clone());
        check_set(algorithm, &key, input, signature, &Limits::default())
    }

    /// DV2-024, DK2-009, draft-09 §2.14, §3: the sig-names.
    #[test]
    fn dv2_024_the_sig_names() {
        let cases = [
            ("rsa-sha256", Some(Algorithm::RsaSha256)),
            ("ed25519-sha256", Some(Algorithm::Ed25519Sha256)),
            ("mldsa44", Some(Algorithm::MlDsa44)),
            ("RSA-SHA256", None),
            ("rsa-sha1", None),
        ];
        for (name, expected) in cases {
            let set = SignatureValue {
                selector: 0..0,
                algorithm: 0..name.len(),
                written: 0..0,
                signature: Vec::new(),
            };
            assert_eq!(algorithm(name.as_bytes(), &set), expected, "{name}");
        }
    }

    /// DV2-025, DK2-009, draft-09 §3.3, §14.6: an `ed25519-sha256` signature.
    #[test]
    fn dv2_025_ed25519() {
        let secret = ed25519::SecretKey::from_bytes(&[7; 32]);
        let key = Key::Ed25519(secret.public_key());
        let signature = secret.sign(&sha256(INPUT));
        let ed25519 = Algorithm::Ed25519Sha256;
        assert_eq!(check(ed25519, &key, INPUT, &signature), SetResult::Pass);
        assert_eq!(
            check(ed25519, &key, OTHER, &signature),
            SetResult::Incorrect
        );
        let short = check(ed25519, &key, INPUT, &signature[..63]);
        assert_eq!(short, SetResult::Incorrect);
    }

    /// DV2-026, DK2-009, DK2-010, SAF-002, draft-09 §3.2, §14.6: an `rsa-sha256` signature, and
    /// the sizes of an RSA key.
    #[test]
    fn dv2_026_rsa() {
        let (secret, der) = signer(1024, 7);
        let signature = secret
            .sign_sha256(&sha256(INPUT), &mut Counter::new(0))
            .unwrap();
        let rsa = Algorithm::RsaSha256;
        assert_eq!(
            check(rsa, &rsa_key(&der, 1024), INPUT, &signature),
            SetResult::Pass
        );
        let other = check(rsa, &rsa_key(&der, 1024), OTHER, &signature);
        assert_eq!(other, SetResult::Incorrect);
        let short = check(rsa, &rsa_key(&der, 1023), INPUT, &signature);
        assert_eq!(short, SetResult::TooShort { bits: 1023 });
        let limits = Limits {
            rsa_key_bits: 1024,
            ..Limits::default()
        };
        let over = check_set(rsa, &Ok(rsa_key(&der, 1025)), INPUT, &signature, &limits);
        let limit = Limit::RsaKeyBits;
        assert_eq!(over, SetResult::OverLimit { limit, bits: 1025 });
    }

    /// An RSA key of `der` whose modulus size is given as `modulus_bits`, which the size checks
    /// read before they build the key.
    fn rsa_key(der: &[u8], modulus_bits: u64) -> Key {
        Key::Rsa {
            der: der.to_vec(),
            modulus_bits,
        }
    }

    /// DV2-027, DK2-009, draft-09 §3.4, §14.6: an `mldsa44` signature.
    #[test]
    fn dv2_027_ml_dsa_44() {
        let secret = mldsa::SecretKey::from_seed(&[9; 32]);
        let key = Key::MlDsa44(Box::new(secret.public_key()));
        let signature = secret.sign(INPUT, &[3; 32]).unwrap();
        let mldsa = Algorithm::MlDsa44;
        assert_eq!(check(mldsa, &key, INPUT, &signature), SetResult::Pass);
        assert_eq!(check(mldsa, &key, OTHER, &signature), SetResult::Incorrect);
    }

    /// DV2-028, draft-09 §14.5, §14.6: a key failure, and a key of another type.
    #[test]
    fn dv2_028_key_failures() {
        let failed = Err(KeyFailure::Failed(None));
        let ed25519 = Algorithm::Ed25519Sha256;
        let limits = Limits::default();
        let result = check_set(ed25519, &failed, INPUT, &[0; 64], &limits);
        assert_eq!(result, SetResult::Key(KeyFailure::Failed(None)));
        let rsa = Key::Rsa {
            der: Vec::new(),
            modulus_bits: 1024,
        };
        let mismatch = SetResult::Key(KeyFailure::Key(KeyFault::Type));
        assert_eq!(check(ed25519, &rsa, INPUT, &[0; 64]), mismatch);
    }
}
