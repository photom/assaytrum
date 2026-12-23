//! The key checks of one DKIM key record against the signature that names it (REC-050, REC-051,
//! DKV-003). The hash, the revoked key and the key type come in the order of the steps of
//! RFC 6376 §6.1.2, then the `s` flag, the key data and the RSA sizes. The first that fails
//! decides.

use super::field::{Field, SigningAlgorithm};
use super::key::{KeyData, KeyRecord, KeyType};
use crate::crypto::ed25519;
use crate::crypto::rsa::{self, KeyForm};
use crate::{DkimKeyCheck, Limits};

/// The fewest bits of an RSA modulus that verifies or signs (RFC 8301 §3.2,
/// DKV-003, VAL-224).
pub(crate) const RSA_FEWEST_BITS: u64 = 1024;

/// A key that passed the key checks, ready to verify the signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VerifyingKey {
    /// An RSA key, with the facts the trace records.
    Rsa(rsa::PublicKey, RsaFacts),
    /// An Ed25519 key (RFC 8463).
    Ed25519(ed25519::PublicKey),
}

/// The facts of RSA key data that decoded, which the trace records (ADR 0026).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RsaFacts {
    /// The form of the key data.
    pub(crate) form: KeyForm,
    /// The bits of the modulus.
    pub(crate) bits: u64,
}

/// The key check that failed for one record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyFailure {
    /// `p=` is empty: "key revoked".
    Revoked,
    /// `k=` doesn't fit `a=`: "inappropriate key algorithm".
    KeyAlgorithm,
    /// `h=` doesn't list the hash of `a=`: "inappropriate hash algorithm".
    HashAlgorithm,
    /// The key has `t=s`, and the domain of `i=` isn't `d=` (ADR 0044).
    DomainMismatch,
    /// The key data doesn't decode to its form: "key syntax error".
    Syntax,
    /// The RSA modulus has fewer than 1,024 bits (RFC 8301 §3.2).
    KeyTooSmall(RsaFacts),
    /// The RSA modulus has more bits than `rsa_key_bits`.
    KeyTooLarge(RsaFacts),
    /// The RSA public exponent has more bits than `rsa_exponent_bits` (ADR 0043).
    ExponentTooLarge(RsaFacts),
}

impl KeyFailure {
    /// The check as the results name it.
    pub(crate) fn check(&self) -> DkimKeyCheck {
        match self {
            KeyFailure::Revoked => DkimKeyCheck::Revoked,
            KeyFailure::KeyAlgorithm => DkimKeyCheck::KeyAlgorithm,
            KeyFailure::HashAlgorithm => DkimKeyCheck::HashAlgorithm,
            KeyFailure::DomainMismatch => DkimKeyCheck::DomainMismatch,
            KeyFailure::Syntax => DkimKeyCheck::Syntax,
            KeyFailure::KeyTooSmall(_) | KeyFailure::KeyTooLarge(_) => DkimKeyCheck::KeySize,
            KeyFailure::ExponentTooLarge(_) => DkimKeyCheck::ExponentSize,
        }
    }
}

/// Runs the key checks of `record` against `field`, the signature that names it, under
/// `limits`.
pub(crate) fn check_key(
    record: &KeyRecord,
    field: &Field,
    limits: &Limits,
) -> Result<VerifyingKey, KeyFailure> {
    // RFC 6376 §6.1.2 step 6: h= must list the hash of a=. Both algorithms assaytrum verifies
    // hash with SHA-256.
    if !record.allows_sha256 {
        return Err(KeyFailure::HashAlgorithm);
    }
    // Step 7: an empty p= is a revoked key.
    let KeyData::Data(data) = &record.data else {
        return Err(KeyFailure::Revoked);
    };
    // Step 8, RFC 8463 §4: the key type must be the one of a=.
    let fits = matches!(
        (field.algorithm, record.key_type),
        (SigningAlgorithm::RsaSha256, KeyType::Rsa)
            | (SigningAlgorithm::Ed25519Sha256, KeyType::Ed25519)
    );
    if !fits {
        return Err(KeyFailure::KeyAlgorithm);
    }
    // RFC 6376 §3.6.1, ADR 0044: with t=s, the domain of i= must be d= itself. A signature
    // without i= has the default @d.
    if record.strict
        && let Some(auid) = &field.identity
        && !auid.lookup.eq_ignore_ascii_case(&field.domain_lookup)
    {
        return Err(KeyFailure::DomainMismatch);
    }
    match field.algorithm {
        SigningAlgorithm::Ed25519Sha256 => match ed25519::PublicKey::from_bytes(data) {
            Ok(key) => Ok(VerifyingKey::Ed25519(key)),
            Err(_) => Err(KeyFailure::Syntax),
        },
        SigningAlgorithm::RsaSha256 => rsa_key(data, limits),
    }
}

/// The RSA key of `data`, once it decodes and its sizes fit `limits` (DKV-003, ADR 0026,
/// ADR 0043). The sizes come first, since the key's arithmetic grows with the modulus.
fn rsa_key(data: &[u8], limits: &Limits) -> Result<VerifyingKey, KeyFailure> {
    let Ok(decoded) = rsa::KeyData::decode(data) else {
        return Err(KeyFailure::Syntax);
    };
    let facts = RsaFacts {
        form: decoded.form(),
        bits: decoded.modulus_bits(),
    };
    if facts.bits < RSA_FEWEST_BITS {
        return Err(KeyFailure::KeyTooSmall(facts));
    }
    if facts.bits > u64::from(limits.rsa_key_bits) {
        return Err(KeyFailure::KeyTooLarge(facts));
    }
    if decoded.exponent_bits() > u64::from(limits.rsa_exponent_bits) {
        return Err(KeyFailure::ExponentTooLarge(facts));
    }
    let Some(key) = rsa::PublicKey::new(&decoded) else {
        return Err(KeyFailure::Syntax);
    };
    Ok(VerifyingKey::Rsa(key, facts))
}

#[cfg(test)]
mod tests {
    use super::{KeyFailure, RsaFacts, VerifyingKey, check_key};
    use crate::crypto::rsa::KeyForm;
    use crate::crypto::rsa::tests::{RFC_6376, RSA_ENCRYPTION, key, spki};
    use crate::dkim::field::{Field, check_field};
    use crate::dkim::key::{KeyRead, KeyRecord, read_key};
    use crate::dkim::values::decode_values;
    use crate::tags::{Grammar, TagList};
    use crate::{DkimKeyCheck, Limits, base64};

    /// The tags of an `rsa-sha256` signature that passes every field check.
    const RSA: &str = "v=1; a=rsa-sha256; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj";

    /// The Ed25519 public key of RFC 8463 Appendix A.2.
    const ED25519: &str = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

    /// The signature `text`, checked.
    fn field(text: &str) -> Field {
        let list = TagList::parse(text.as_bytes(), Grammar::Dkim).unwrap();
        let values = decode_values(text.as_bytes(), &list, Grammar::Dkim).unwrap();
        check_field(text.as_bytes(), values).unwrap()
    }

    /// The key record with `tags` and the key data `data`.
    fn record(tags: &str, data: &[u8]) -> KeyRecord {
        let mut encoded = Vec::new();
        base64::encode(data, &mut encoded);
        let text = format!("v=DKIM1; {tags}p={}", String::from_utf8(encoded).unwrap());
        match read_key(text.as_bytes()) {
            KeyRead::Key(key) => key,
            other => panic!("{text}: {other:?}"),
        }
    }

    /// An RSAPublicKey with a modulus of `bits` bits and the exponent `exponent`.
    fn rsa_key(bits: usize, exponent: &[u8]) -> Vec<u8> {
        let mut modulus = vec![0xff_u8; bits / 8];
        if let Some(last) = modulus.last_mut() {
            *last |= 1;
        }
        key(&modulus, exponent)
    }

    /// The checks of `record` against `RSA` under `limits`.
    fn rsa(record: &KeyRecord, limits: &Limits) -> Result<VerifyingKey, KeyFailure> {
        check_key(record, &field(RSA), limits)
    }

    /// REC-051, ADR 0026, RFC 8463 §4.2: RSA key data in either form and an Ed25519 key give a
    /// key to verify, with the form and the bits of an RSA key (KEY-020, KEY-021, KEY-022,
    /// KEY-026).
    #[test]
    fn key_020_021_022_026_keys() {
        let limits = Limits::default();
        let plain = record("", &rsa_key(2048, &[1, 0, 1]));
        let Ok(VerifyingKey::Rsa(_, facts)) = rsa(&plain, &limits) else {
            panic!("{plain:?}");
        };
        let expected = RsaFacts {
            form: KeyForm::RsaPublicKey,
            bits: 2048,
        };
        assert_eq!(facts, expected);
        let spki = base64::decode(RFC_6376.as_bytes()).unwrap();
        let Ok(VerifyingKey::Rsa(_, facts)) = rsa(&record("", &spki), &limits) else {
            panic!("{RFC_6376}");
        };
        assert_eq!(facts.form, KeyForm::SubjectPublicKeyInfo);
        assert_eq!(facts.bits, 1024);
        let data = base64::decode(ED25519.as_bytes()).unwrap();
        let signature = RSA.replace("a=rsa-sha256", "a=ed25519-sha256");
        let found = check_key(&record("k=ed25519; ", &data), &field(&signature), &limits);
        assert!(matches!(found, Ok(VerifyingKey::Ed25519(_))), "{found:?}");
    }

    /// RFC 6376 §6.1.2 steps 6 to 8, REC-051: `h=` must list the hash of `a=`, then an empty `p=`
    /// is a revoked key, then the key type must fit `a=` (KEY-006, KEY-028, KEY-029).
    #[test]
    fn key_006_028_029_record_checks() {
        let limits = Limits::default();
        let data = rsa_key(2048, &[1, 0, 1]);
        let revoked = read_key(b"v=DKIM1; k=ed25519; p=");
        let KeyRead::Key(revoked) = revoked else {
            panic!("{revoked:?}");
        };
        assert_eq!(rsa(&revoked, &limits), Err(KeyFailure::Revoked));
        let hashed = read_key(b"v=DKIM1; h=sha1; p=");
        let KeyRead::Key(hashed) = hashed else {
            panic!("{hashed:?}");
        };
        assert_eq!(rsa(&hashed, &limits), Err(KeyFailure::HashAlgorithm));
        let ed25519 = base64::decode(ED25519.as_bytes()).unwrap();
        let found = rsa(&record("k=ed25519; ", &ed25519), &limits);
        assert_eq!(found, Err(KeyFailure::KeyAlgorithm));
        let found = rsa(&record("k=x-new; ", &data), &limits);
        assert_eq!(found, Err(KeyFailure::KeyAlgorithm));
        let signature = RSA.replace("a=rsa-sha256", "a=ed25519-sha256");
        let found = check_key(&record("", &data), &field(&signature), &limits);
        assert_eq!(found, Err(KeyFailure::KeyAlgorithm));
        let found = rsa(&record("h=sha1; ", &data), &limits);
        assert_eq!(found, Err(KeyFailure::HashAlgorithm));
        assert_eq!(
            KeyFailure::HashAlgorithm.check(),
            DkimKeyCheck::HashAlgorithm
        );
    }

    /// RFC 6376 §3.6.1, REC-050, ADR 0044: with `t=s`, the domain of `i=` must be `d=` itself,
    /// without regard to case, and a signature without `i=` passes (KEY-012, KEY-013).
    #[test]
    fn key_012_013_strict_flag() {
        let limits = Limits::default();
        let strict = record("t=s; ", &rsa_key(2048, &[1, 0, 1]));
        let signature = format!("{RSA}; i=user@mail.void.test");
        let found = check_key(&strict, &field(&signature), &limits);
        assert_eq!(found, Err(KeyFailure::DomainMismatch));
        assert!(rsa(&strict, &limits).is_ok());
        let signature = format!("{RSA}; i=@VOID.test");
        assert!(check_key(&strict, &field(&signature), &limits).is_ok());
        let loose = record("", &rsa_key(2048, &[1, 0, 1]));
        let signature = format!("{RSA}; i=user@mail.void.test");
        assert!(check_key(&loose, &field(&signature), &limits).is_ok());
    }

    /// REC-051, ADR 0026, RFC 8463 §4.2: key data that doesn't decode to its form is a key syntax
    /// error (KEY-025, KEY-027).
    #[test]
    fn key_025_027_key_data() {
        let limits = Limits::default();
        let mut longer = rsa_key(2048, &[1, 0, 1]);
        longer.push(0);
        assert_eq!(rsa(&record("", &longer), &limits), Err(KeyFailure::Syntax));
        assert_eq!(rsa(&record("", b"abc"), &limits), Err(KeyFailure::Syntax));
        let signature = RSA.replace("a=rsa-sha256", "a=ed25519-sha256");
        let short = [7_u8; 31];
        let found = check_key(&record("k=ed25519; ", &short), &field(&signature), &limits);
        assert_eq!(found, Err(KeyFailure::Syntax));
    }

    /// REC-051, ADR 0026, RFC 4055 §1.2: a SubjectPublicKeyInfo must name `rsaEncryption` with
    /// NULL parameters. One that names `id-RSASSA-PSS`, or has no parameters, is a key syntax
    /// error.
    #[test]
    fn key_022_to_024_the_algorithm_of_a_subject_public_key_info() {
        let inner = rsa_key(2048, &[1, 0, 1]);
        let named = [&[0x06, 0x09], &RSA_ENCRYPTION[..]].concat();
        let with_null = [&named[..], &[0x05, 0x00]].concat();
        let mut pss = with_null.clone();
        pss[10] = 0x0a;
        let limits = Limits::default();
        let info = record("", &spki(&with_null, 0, &inner));
        assert!(rsa(&info, &limits).is_ok());
        for algorithm in [pss, named] {
            let info = record("", &spki(&algorithm, 0, &inner));
            assert_eq!(rsa(&info, &limits), Err(KeyFailure::Syntax));
        }
    }

    /// DKV-005, DKV-009, RFC 6376 §3.6.1: a key record with the flags `y` and `s`, and a signature
    /// whose `i=` domain is `d=` itself.
    #[test]
    fn pol_022_the_flags_y_and_s() {
        let key = record("t=y:s; ", &rsa_key(2048, &[1, 0, 1]));
        assert!(key.testing && key.strict);
        let signature = format!("{RSA}; i=@void.test");
        assert!(check_key(&key, &field(&signature), &Limits::default()).is_ok());
    }

    /// DKV-003, REC-051, RFC 8301 §3.2, ADR 0043: an RSA modulus from 1,024 bits to
    /// `rsa_key_bits`, and an exponent of at most `rsa_exponent_bits`, which a caller may raise
    /// (KEY-040 to KEY-045).
    #[test]
    fn key_040_to_045_rsa_sizes() {
        let limits = Limits::default();
        let small = rsa(&record("", &rsa_key(512, &[1, 0, 1])), &limits);
        let facts = RsaFacts {
            form: KeyForm::RsaPublicKey,
            bits: 512,
        };
        assert_eq!(small, Err(KeyFailure::KeyTooSmall(facts)));
        for bits in [1024, 4096] {
            assert!(rsa(&record("", &rsa_key(bits, &[1, 0, 1])), &limits).is_ok());
        }
        let large = record("", &rsa_key(8192, &[1, 0, 1]));
        let Err(KeyFailure::KeyTooLarge(facts)) = rsa(&large, &limits) else {
            panic!("8192 bits");
        };
        assert_eq!(facts.bits, 8192);
        let raised = Limits {
            rsa_key_bits: 8192,
            ..Limits::default()
        };
        assert!(rsa(&large, &raised).is_ok());
        let wide = record("", &rsa_key(2048, &[3, 0xff, 0xff, 0xff, 0xff]));
        let facts = RsaFacts {
            form: KeyForm::RsaPublicKey,
            bits: 2048,
        };
        assert_eq!(
            rsa(&wide, &limits),
            Err(KeyFailure::ExponentTooLarge(facts))
        );
        assert_eq!(
            KeyFailure::ExponentTooLarge(facts).check(),
            DkimKeyCheck::ExponentSize
        );
        let both = record("", &rsa_key(512, &[3, 0xff, 0xff, 0xff, 0xff]));
        let Err(failure) = rsa(&both, &limits) else {
            panic!("a small key with a large exponent");
        };
        assert_eq!(failure.check(), DkimKeyCheck::KeySize);
        let raised = Limits {
            rsa_exponent_bits: 40,
            ..Limits::default()
        };
        assert!(rsa(&wide, &raised).is_ok());
        assert!(rsa(&record("", &rsa_key(2048, &[3])), &limits).is_ok());
    }
}
