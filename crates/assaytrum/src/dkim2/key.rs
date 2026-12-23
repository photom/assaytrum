//! DKIM2 key records (dns-04 §3, §4, REC-053): the TXT records at a selector, the one record
//! that applies, its tags, and the key check, which decodes the key data of `p=` for the
//! signature's algorithm. Each problem names the string of draft-12 §14.5 for it.

use crate::base64::{self, Base64Error};
use crate::crypto::rsa::KeyData;
use crate::crypto::{ed25519, mldsa, nistp384};
use crate::tags::groups::fws;
use crate::tags::{Grammar, Rule, TagList, TagListError};

/// What the TXT records at a selector gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeyRead {
    /// The one record that applies, with its values.
    Key(KeyRecord),
    /// A problem with the records.
    Problem(Problem),
}

/// A key record that passed its checks, with the values the key check reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyRecord {
    /// `k=`.
    pub(crate) key_type: KeyType,
    /// `p=`, decoded, which isn't empty.
    pub(crate) data: Vec<u8>,
}

/// The key type of `k=`, compared as written (dns-04 §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyType {
    /// `rsa`, also when the record has no `k=`.
    Rsa,
    /// `ed25519`.
    Ed25519,
    /// `nistp384`.
    NistP384,
    /// `mldsa44`.
    MlDsa44,
    /// Another type, which fits no signature algorithm.
    Other,
}

/// A problem with the records at a selector, with the string of draft-12 §14.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Problem {
    /// No record is left once those whose first tag is `v=` with another value than `DKIM1`
    /// are dropped: `does not exist`.
    Missing,
    /// More than one record is left: `has multiple records`.
    Multiple,
    /// The record breaks a rule, at this offset of the record: `has a syntax error`.
    Syntax(KeyRule, usize),
    /// `p=` is empty: `has been revoked`.
    Revoked,
}

/// A rule of a DKIM2 key record (draft-12 §8, dns-04 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyRule {
    /// A rule of the tag list.
    List(Rule),
    /// A tag named twice.
    Duplicate,
    /// `key-v-tag`: a `v=` that isn't the first tag.
    VersionPlace,
    /// `key-k-tag`: a `k=` that isn't a hyphenated-word.
    KeyType,
    /// `key-p-tag`: a `p=` that isn't a base64string, or no `p=` at all.
    KeyData,
}

/// Reads `records`, the TXT records at a selector, each with its strings joined (dns-04 §3).
pub(crate) fn read(records: &[&[u8]]) -> KeyRead {
    let mut left = None;
    for record in records {
        if discarded(record) {
            continue;
        }
        if left.is_some() {
            return KeyRead::Problem(Problem::Multiple);
        }
        left = Some(*record);
    }
    let Some(record) = left else {
        return KeyRead::Problem(Problem::Missing);
    };
    match read_record(record) {
        Ok(key) => KeyRead::Key(key),
        Err(problem) => KeyRead::Problem(problem),
    }
}

/// Whether `record` is discarded: it begins with `v=` and another value than `DKIM1`, whatever
/// the rest of it holds (dns-04 §3, §4.1).
pub(crate) fn discarded(record: &[u8]) -> bool {
    !matches!(version(record), None | Some(b"DKIM1"))
}

/// Reads the tags of `record`, the one record left, in the order of the record.
fn read_record(record: &[u8]) -> Result<KeyRecord, Problem> {
    let list = match TagList::parse(record, Grammar::Dkim2) {
        Ok(list) => list,
        Err(TagListError::Syntax(rule, offset)) => {
            return Err(Problem::Syntax(KeyRule::List(rule), offset));
        }
        Err(TagListError::Duplicate(name)) => {
            return Err(Problem::Syntax(KeyRule::Duplicate, name.start));
        }
    };
    // dns-04 §4.2: with no `k=`, the key type is `rsa`.
    let mut key_type = KeyType::Rsa;
    let mut data = None;
    for (index, tag) in list.tags().iter().enumerate() {
        let (Some(name), Some(value)) =
            (record.get(tag.name.clone()), record.get(tag.value.clone()))
        else {
            continue;
        };
        match name {
            // dns-04 §4.1: v= "MUST be the first tag in the record".
            b"v" if index > 0 => {
                return Err(Problem::Syntax(KeyRule::VersionPlace, tag.name.start));
            }
            b"k" => key_type = read_key_type(value, tag.value.start)?,
            b"p" => data = Some(read_data(value, tag.value.start)?),
            // dns-04 §4: DKIM2 ignores `h=`, `n=`, `s=` and `t=`, and draft-12 §8 a tag it
            // doesn't know.
            _ => {}
        }
    }
    // dns-04 §4: the p= tag MUST be present.
    let Some(data) = data else {
        return Err(Problem::Syntax(KeyRule::KeyData, record.len()));
    };
    // dns-04 §4.3: an empty value means that the key has been revoked.
    if data.is_empty() {
        return Err(Problem::Revoked);
    }
    Ok(KeyRecord { key_type, data })
}

/// Reads `k=`, a hyphenated-word (dns-04 §2.3, §4.2), whose value starts at `start` in the
/// record, and compares it as written.
fn read_key_type(value: &[u8], start: usize) -> Result<KeyType, Problem> {
    match hyphenated_word(value, 0) {
        Ok(end) if end == value.len() => {}
        Ok(at) | Err(at) => return Err(Problem::Syntax(KeyRule::KeyType, start + at)),
    }
    Ok(match value {
        b"rsa" => KeyType::Rsa,
        b"ed25519" => KeyType::Ed25519,
        b"nistp384" => KeyType::NistP384,
        b"mldsa44" => KeyType::MlDsa44,
        _ => KeyType::Other,
    })
}

/// Reads `p=`, a base64string or nothing (dns-04 §4.3), whose value starts at `start` in the
/// record. An empty value gives no octets.
fn read_data(value: &[u8], start: usize) -> Result<Vec<u8>, Problem> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    match base64::decode(value) {
        Ok(octets) => Ok(octets),
        Err(Base64Error::Syntax(at) | Base64Error::Padding(at) | Base64Error::PadBits(at)) => {
            Err(Problem::Syntax(KeyRule::KeyData, start + at))
        }
    }
}

/// Reads the hyphenated-word at `at` in `value` (dns-04 §2.3) and gives the offset after it, or
/// the offset of the first octet that breaks the rule: the octet at `at` when it isn't a letter,
/// the octet after a `-` when it can't go on with the word, or a `-` that ends the value.
pub(super) fn hyphenated_word(value: &[u8], at: usize) -> Result<usize, usize> {
    match value.get(at) {
        Some(octet) if octet.is_ascii_alphabetic() => {}
        _ => return Err(at),
    }
    let mut end = at + 1;
    while let Some(octet) = value.get(end) {
        if !octet.is_ascii_alphanumeric() && *octet != b'-' {
            break;
        }
        end += 1;
    }
    // A hyphenated-word ends with a letter or a digit.
    match (value.get(end - 1), value.get(end)) {
        (Some(b'-'), Some(_)) => Err(end),
        (Some(b'-'), None) => Err(end - 1),
        _ => Ok(end),
    }
}

/// The value of the `v=` that `record` begins with, past one FWS, or `None` when its first tag
/// isn't `v=`. It's read without the tag-list grammar, so a record that breaks the grammar
/// still has one (dns-04 §3, §4.1, §5).
pub(super) fn version(record: &[u8]) -> Option<&[u8]> {
    let name = fws(record, 0, 1);
    if record.get(name) != Some(&b'v') {
        return None;
    }
    let equals = fws(record, name + 1, 1);
    if record.get(equals) != Some(&b'=') {
        return None;
    }
    let start = fws(record, equals + 1, 1);
    let mut end = start;
    while let Some(octet) = record.get(end) {
        if *octet == b';' {
            break;
        }
        end += 1;
    }
    while end > start && matches!(record.get(end - 1), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        end -= 1;
    }
    record.get(start..end)
}

/// A signature algorithm that DKIM2 verifies (draft-12 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Algorithm {
    /// `rsa-sha256`.
    RsaSha256,
    /// `ed25519-sha256`.
    Ed25519Sha256,
    /// `nistp384-sha384`.
    NistP384Sha384,
    /// `mldsa44`.
    MlDsa44,
}

impl Algorithm {
    /// The sig-name of `s=` (draft-12 §10.9).
    pub(crate) fn name(self) -> &'static str {
        match self {
            Algorithm::RsaSha256 => "rsa-sha256",
            Algorithm::Ed25519Sha256 => "ed25519-sha256",
            Algorithm::NistP384Sha384 => "nistp384-sha384",
            Algorithm::MlDsa44 => "mldsa44",
        }
    }
}

/// A key, decoded for its type, that fits the signature algorithm it was checked for.
#[derive(Debug, Clone)]
pub(crate) enum Key {
    /// An RSA key in one of the two forms of ADR 0026, whose public exponent is 65537. The
    /// signature step checks the size of the modulus before it builds the key.
    Rsa {
        /// The key data, DER.
        der: Vec<u8>,
        /// The bits of the modulus.
        modulus_bits: u64,
    },
    /// An Ed25519 key.
    Ed25519(ed25519::PublicKey),
    /// A P-384 key.
    NistP384(nistp384::PublicKey),
    /// An ML-DSA-44 key, boxed: its expanded form is far larger than the other keys.
    MlDsa44(Box<mldsa::PublicKey>),
}

/// Why a key record's key can't verify a signature, with the string of draft-12 §14.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyFault {
    /// `k=` names another type than the signature's algorithm takes: `algorithm mismatch`.
    Type,
    /// An RSA key whose public exponent isn't 65537 (draft-12 §3.2, ADR 0043): `algorithm
    /// mismatch`. Only key data that passes the checks of [`KeyFault::Malformed`] gets here.
    Exponent,
    /// Key data of the wrong form or size for its type, or with values that no key of the type
    /// has (dns-04 §4.2, §4.3, RFC 8017 §3.1, RFC 8032 §5.1.3): `is malformed`.
    Malformed,
}

/// Checks the key of `record` for a signature made with `algorithm`.
pub(crate) fn check(record: KeyRecord, algorithm: Algorithm) -> Result<Key, KeyFault> {
    match (record.key_type, algorithm) {
        (KeyType::Rsa, Algorithm::RsaSha256) => check_rsa(record.data),
        (KeyType::Ed25519, Algorithm::Ed25519Sha256) => {
            match ed25519::PublicKey::from_bytes(&record.data) {
                Ok(key) => Ok(Key::Ed25519(key)),
                Err(_) => Err(KeyFault::Malformed),
            }
        }
        (KeyType::NistP384, Algorithm::NistP384Sha384) => {
            match nistp384::PublicKey::from_bytes(&record.data) {
                Ok(key) => Ok(Key::NistP384(key)),
                Err(_) => Err(KeyFault::Malformed),
            }
        }
        (KeyType::MlDsa44, Algorithm::MlDsa44) => {
            match mldsa::PublicKey::from_bytes(&record.data) {
                Ok(key) => Ok(Key::MlDsa44(Box::new(key))),
                Err(_) => Err(KeyFault::Malformed),
            }
        }
        (
            KeyType::Rsa | KeyType::Ed25519 | KeyType::NistP384 | KeyType::MlDsa44 | KeyType::Other,
            _,
        ) => Err(KeyFault::Type),
    }
}

/// Checks `der`, the key data of an `rsa` record: one of the two forms of ADR 0026, with the
/// public exponent 65537 (draft-12 §3.2, ADR 0043).
fn check_rsa(der: Vec<u8>) -> Result<Key, KeyFault> {
    let (modulus_bits, exponent) = match KeyData::decode(&der) {
        Ok(data) => (data.modulus_bits(), data.exponent_is_65537()),
        Err(_) => return Err(KeyFault::Malformed),
    };
    if !exponent {
        return Err(KeyFault::Exponent);
    }
    Ok(Key::Rsa { der, modulus_bits })
}

impl KeyFault {
    /// The string of draft-12 §14.5 that follows `public key <s1>`.
    pub(crate) fn text(self) -> &'static str {
        match self {
            KeyFault::Type | KeyFault::Exponent => "algorithm mismatch",
            KeyFault::Malformed => "is malformed",
        }
    }
}

impl Problem {
    /// The string of draft-12 §14.5 that follows `public key <s1>`.
    pub(crate) fn text(self) -> &'static str {
        match self {
            Problem::Missing => "does not exist",
            Problem::Multiple => "has multiple records",
            Problem::Syntax(..) => "has a syntax error",
            Problem::Revoked => "has been revoked",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Algorithm, Key, KeyRead, KeyRecord, KeyRule, KeyType, Problem, check, read};
    use crate::base64;
    use crate::crypto::mldsa::SecretKey;
    use crate::crypto::nistp384;
    use crate::crypto::rsa::tests::{RFC_8463, SPKI_HEAD, key as rsa_key};

    /// The string for `records`, which must give a problem.
    fn text(records: &[&str]) -> &'static str {
        let mut bytes = Vec::new();
        for record in records {
            bytes.push(record.as_bytes());
        }
        match read(&bytes) {
            KeyRead::Problem(problem) => problem.text(),
            KeyRead::Key(key) => panic!("a key: {key:?}"),
        }
    }

    /// The key record of `records`, which must give one.
    fn key(records: &[&str]) -> KeyRecord {
        let mut bytes = Vec::new();
        for record in records {
            bytes.push(record.as_bytes());
        }
        match read(&bytes) {
            KeyRead::Key(key) => key,
            KeyRead::Problem(problem) => panic!("a problem: {problem:?}"),
        }
    }

    /// The octets of `AAAA`.
    const ZEROS: [u8; 3] = [0, 0, 0];

    /// REC-053, dns-04 §2.1, §3, §4.1, draft-12 §14.5: the record that applies.
    #[test]
    fn key_062_the_record_that_applies() {
        assert_eq!(text(&[]), "does not exist");
        assert_eq!(text(&["v=DKIM2; p=AAAA"]), "does not exist");
        assert_eq!(text(&["v=DKIM1; p=AAAA", "p=BBBB"]), "has multiple records");
        let other = key(&["v=DKIM2; p=AAAA", "v=DKIM1; k=ed25519; p=BBBB"]);
        assert_eq!(other.key_type, KeyType::Ed25519);
        let broken = key(&["v=DKIM2 ;; broken", "p=AAAA"]);
        assert_eq!(
            (broken.key_type, broken.data),
            (KeyType::Rsa, ZEROS.to_vec())
        );
        for other in ["\nv=DKIM2; p=AAAA", "\r\n \r\n v=DKIM2; p=AAAA"] {
            assert_eq!(text(&[other, "v=DKIM1; p=BBBB"]), "has multiple records");
        }
    }

    /// REC-053, dns-04 §2.4, §4, §4.1 to §4.3: records that break a rule.
    #[test]
    fn key_063_syntax_errors() {
        let cases = [
            ("k=ed25519; v=DKIM1; p=AAAA", KeyRule::VersionPlace, 11),
            ("v=DKIM1; k=-x; p=AAAA", KeyRule::KeyType, 11),
            ("v=DKIM1; k=ab-_; p=AAAA", KeyRule::KeyType, 14),
            ("v=DKIM1; p=QQ", KeyRule::KeyData, 13),
            ("v=DKIM1; k=ed25519", KeyRule::KeyData, 18),
            ("v=DKIM1; p=AAAA; p=BBBB", KeyRule::Duplicate, 17),
        ];
        for (record, rule, offset) in cases {
            assert_eq!(text(&[record]), "has a syntax error", "{record}");
            let problem = KeyRead::Problem(Problem::Syntax(rule, offset));
            assert_eq!(read(&[record.as_bytes()]), problem, "{record}");
        }
    }

    /// REC-053, DK2-011, dns-04 §4, §4.2, §4.3: a revoked key, the key types, and the tags
    /// DKIM2 ignores.
    #[test]
    fn key_064_revoked_keys_and_key_types() {
        assert_eq!(text(&["v=DKIM1; k=ed25519; p="]), "has been revoked");
        assert_eq!(
            key(&["p=AAAA"]),
            KeyRecord {
                key_type: KeyType::Rsa,
                data: ZEROS.to_vec()
            }
        );
        for (name, key_type) in [
            ("nistp384", KeyType::NistP384),
            ("mldsa44", KeyType::MlDsa44),
            ("future-type", KeyType::Other),
        ] {
            let record = format!("v=DKIM1; k={name}; p=AAAA");
            assert_eq!(key(&[&record]).key_type, key_type);
        }
        let ignored = key(&["v=DKIM1; k=ed25519; h=:; n==; s=@; t=*; p=AAAA"]);
        assert_eq!(ignored.key_type, KeyType::Ed25519);
    }

    /// The key record of type `key_type` with the octets `data`.
    fn record(key_type: KeyType, data: Vec<u8>) -> KeyRecord {
        KeyRecord { key_type, data }
    }

    /// The Ed25519 public key of RFC 8463 Appendix A.2.
    const ED25519: &str = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

    /// DK2-011, ADR 0026, dns-04 §4.2, §4.3: keys of each type that fit their algorithms.
    #[test]
    fn key_065_keys_of_each_type() {
        let spki = base64::decode(RFC_8463.as_bytes()).unwrap();
        let bare = spki[SPKI_HEAD..].to_vec();
        for data in [spki, bare] {
            let key = check(record(KeyType::Rsa, data.clone()), Algorithm::RsaSha256);
            let Ok(Key::Rsa { der, modulus_bits }) = key else {
                panic!("{key:?}");
            };
            assert_eq!((der, modulus_bits), (data, 1024));
        }
        let ed25519 = base64::decode(ED25519.as_bytes()).unwrap();
        let key = check(
            record(KeyType::Ed25519, ed25519.clone()),
            Algorithm::Ed25519Sha256,
        );
        let Ok(Key::Ed25519(public)) = key else {
            panic!("{key:?}");
        };
        assert_eq!(public.to_bytes().to_vec(), ed25519);
        let p384 = nistp384::tests::public_key();
        let key = check(record(KeyType::NistP384, p384), Algorithm::NistP384Sha384);
        assert!(matches!(key, Ok(Key::NistP384(_))), "{key:?}");
        let mldsa = SecretKey::from_seed(&[7; 32])
            .public_key()
            .to_bytes()
            .to_vec();
        let key = check(record(KeyType::MlDsa44, mldsa.clone()), Algorithm::MlDsa44);
        let Ok(Key::MlDsa44(public)) = key else {
            panic!("{key:?}");
        };
        assert_eq!(public.to_bytes().to_vec(), mldsa);
    }

    /// REC-053, DK2-011, dns-04 §4.2, §4.3, draft-12 §14.5, RFC 8017 §3.1, RFC 8032 §5.1.3:
    /// key data of the wrong form or size, or values that no key of its type has.
    #[test]
    fn key_066_malformed_key_data() {
        // y = 2 has no x on the curve (RFC 8032 §5.1.3).
        let mut no_point = vec![0; 32];
        no_point[0] = 2;
        // The last octet of the rsaEncryption OID, 1.2.840.113549.1.1.1, made 11.
        let mut other_oid = base64::decode(RFC_8463.as_bytes()).unwrap();
        assert_eq!(other_oid[15], 1);
        other_oid[15] = 11;
        let cases = [
            (
                "short",
                KeyType::Ed25519,
                vec![1; 31],
                Algorithm::Ed25519Sha256,
            ),
            (
                "no point",
                KeyType::Ed25519,
                no_point,
                Algorithm::Ed25519Sha256,
            ),
            (
                "no point",
                KeyType::NistP384,
                vec![4; 97],
                Algorithm::NistP384Sha384,
            ),
            ("short", KeyType::MlDsa44, vec![1; 1311], Algorithm::MlDsa44),
            ("no DER", KeyType::Rsa, vec![0; 3], Algorithm::RsaSha256),
            ("other OID", KeyType::Rsa, other_oid, Algorithm::RsaSha256),
            (
                "exponent 1",
                KeyType::Rsa,
                rsa_key(&[0xff; 128], &[1]),
                Algorithm::RsaSha256,
            ),
        ];
        for (label, key_type, data, algorithm) in cases {
            let fault = check(record(key_type, data), algorithm).unwrap_err();
            assert_eq!(fault.text(), "is malformed", "{label} {key_type:?}");
        }
    }

    /// REC-053, ADR 0043, draft-12 §3.2, §14.5: a key type that doesn't fit, and an RSA key
    /// whose exponent isn't 65537.
    #[test]
    fn key_067_algorithm_mismatches() {
        let ed25519 = base64::decode(ED25519.as_bytes()).unwrap();
        let p384 = nistp384::tests::public_key();
        let cases = [
            (KeyType::Ed25519, ed25519, Algorithm::MlDsa44),
            (KeyType::NistP384, p384, Algorithm::Ed25519Sha256),
            (KeyType::Other, vec![1; 32], Algorithm::RsaSha256),
            (
                KeyType::Rsa,
                rsa_key(&[0xff; 128], &[3]),
                Algorithm::RsaSha256,
            ),
        ];
        for (key_type, data, algorithm) in cases {
            let fault = check(record(key_type, data), algorithm).unwrap_err();
            assert_eq!(fault.text(), "algorithm mismatch", "{key_type:?}");
        }
    }
}
