//! RSA: the key data of a `k=rsa` key record, as an RSAPublicKey or a SubjectPublicKeyInfo
//! ([ADR 0026]), and RSASSA-PKCS1-v1_5 verification with SHA-256 (RFC 8017 §8.2.2), which
//! `rsa-sha256` uses in DKIM (RFC 6376 §3.3.1) and DKIM2 (draft-09 §3.2).
//!
//! Reading key data applies no size limit. It gives the sizes of the modulus and the exponent,
//! so the DKIM and DKIM2 steps apply their limits (DKV-003, [ADR 0043]) before a [`PublicKey`]
//! does any arithmetic.
//!
//! [ADR 0026]: https://github.com/photom/assaytrum/blob/main/docs/adr/0026-rsa-keys-in-key-records-may-be-rsapublickey-or-subjectpublickeyinfo.md
//! [ADR 0043]: https://github.com/photom/assaytrum/blob/main/docs/adr/0043-rsa-public-exponents-have-a-size-limit-in-dkim-and-must-be-65537-in-dkim2.md

pub(crate) mod secret;

use rsa::pkcs1::der::Decode as _;
use rsa::pkcs1::{ALGORITHM_ID, RsaPublicKeyRef};
use rsa::pkcs8::{EncodePublicKey as _, SubjectPublicKeyInfoRef};
use rsa::sha2::Sha256;
use rsa::{BoxedUint, Pkcs1v15Sign};

/// The form that RSA key data takes ([ADR 0026]).
///
/// [ADR 0026]: https://github.com/photom/assaytrum/blob/main/docs/adr/0026-rsa-keys-in-key-records-may-be-rsapublickey-or-subjectpublickeyinfo.md
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyForm {
    /// An RSAPublicKey (RFC 8017 Appendix A.1.1).
    RsaPublicKey,
    /// A SubjectPublicKeyInfo that holds one (RFC 5280 §4.1).
    SubjectPublicKeyInfo,
}

/// Why octets aren't RSA key data ([ADR 0026]).
///
/// [ADR 0026]: https://github.com/photom/assaytrum/blob/main/docs/adr/0026-rsa-keys-in-key-records-may-be-rsapublickey-or-subjectpublickeyinfo.md
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyDataError {
    /// Neither form in DER, or octets after it.
    Malformed,
    /// A SubjectPublicKeyInfo whose algorithm isn't `rsaEncryption` with NULL parameters
    /// (RFC 4055 §1.2).
    Algorithm,
    /// A modulus that isn't odd, or a public exponent that isn't odd, from 3 and below the
    /// modulus (RFC 8017 §3.1).
    Values,
}

/// RSA key data that is DER in one of the two forms, with values that a key can have. It
/// borrows the octets of the modulus and the exponent, without leading zeros.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyData<'a> {
    /// The form.
    form: KeyForm,
    /// The modulus n, big-endian.
    modulus: &'a [u8],
    /// The public exponent e, big-endian.
    exponent: &'a [u8],
    /// The bits of the modulus.
    modulus_bits: u64,
    /// The bits of the exponent.
    exponent_bits: u64,
}

/// An RSA public key, ready to verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PublicKey(rsa::PublicKey);

impl<'a> KeyData<'a> {
    /// Reads the key data in `der`.
    pub(crate) fn decode(der: &'a [u8]) -> Result<Self, KeyDataError> {
        // An RSAPublicKey starts with an INTEGER, and a SubjectPublicKeyInfo with its
        // AlgorithmIdentifier, a SEQUENCE. So at most one of the two reads, and the first
        // element decides the form.
        if let Ok(key) = RsaPublicKeyRef::from_der(der) {
            return Self::new(KeyForm::RsaPublicKey, &key);
        }
        let Ok(info) = SubjectPublicKeyInfoRef::from_der(der) else {
            return Err(KeyDataError::Malformed);
        };
        if info.algorithm != ALGORITHM_ID {
            return Err(KeyDataError::Algorithm);
        }
        let Some(inner) = info.subject_public_key.as_bytes() else {
            return Err(KeyDataError::Malformed);
        };
        let Ok(key) = RsaPublicKeyRef::from_der(inner) else {
            return Err(KeyDataError::Malformed);
        };
        Self::new(KeyForm::SubjectPublicKeyInfo, &key)
    }

    /// The key data of `key`, if its values are those of a key.
    fn new(form: KeyForm, key: &RsaPublicKeyRef<'a>) -> Result<Self, KeyDataError> {
        let modulus = key.modulus.as_bytes();
        let exponent = key.public_exponent.as_bytes();
        if !values(modulus, exponent) {
            return Err(KeyDataError::Values);
        }
        // Both are odd, so neither is empty, and their first octets aren't 0.
        let (Some(modulus_bits), Some(exponent_bits)) = (bits(modulus), bits(exponent)) else {
            return Err(KeyDataError::Values);
        };
        Ok(Self {
            form,
            modulus,
            exponent,
            modulus_bits,
            exponent_bits,
        })
    }

    /// The form of the key data, which the trace records.
    pub(crate) fn form(&self) -> KeyForm {
        self.form
    }

    /// The bits of the modulus, the key size of DKV-003.
    pub(crate) fn modulus_bits(&self) -> u64 {
        self.modulus_bits
    }

    /// The octets of the modulus, k of RFC 8017 §8.2.1: the size of each signature that the key
    /// gives. Its first octet isn't 0.
    pub(crate) fn modulus_octets(&self) -> usize {
        self.modulus.len()
    }

    /// The bits of the public exponent, which ADR 0043 limits for DKIM.
    pub(crate) fn exponent_bits(&self) -> u64 {
        self.exponent_bits
    }

    /// Whether the public exponent is 65537, which DKIM2 requires (draft-09 §3.2).
    #[cfg_attr(
        not(any(test, feature = "unstable-dkim2", feature = "fuzzing")),
        expect(dead_code, reason = "only DKIM2 asks for it")
    )]
    pub(crate) fn exponent_is_65537(&self) -> bool {
        self.exponent == [0x01, 0x00, 0x01]
    }

    /// Whether the data keeps the promises of the type: values a key can have, octets with no
    /// leading zero, and the bits of each (KEY-091).
    #[cfg(any(test, feature = "fuzzing"))]
    pub(crate) fn keeps_its_promises(&self) -> bool {
        values(self.modulus, self.exponent)
            && self.modulus.first() != Some(&0)
            && self.exponent.first() != Some(&0)
            && bits(self.modulus) == Some(self.modulus_bits)
            && bits(self.exponent) == Some(self.exponent_bits)
    }
}

impl PublicKey {
    /// The key of `data`. Its arithmetic grows with the modulus, so the caller checks the
    /// sizes first.
    pub(crate) fn new(data: &KeyData<'_>) -> Option<Self> {
        let n = uint(data.modulus)?;
        let exponent = uint(data.exponent)?;
        // `KeyData` holds an odd modulus and an odd exponent from 3 below it, the checks that
        // `new_unchecked` leaves out besides the sizes.
        Some(Self(rsa::PublicKey::new_unchecked(n, exponent)))
    }

    /// The SubjectPublicKeyInfo of this key in DER (RFC 5280 §4.1): `rsaEncryption` with NULL
    /// parameters (RFC 4055 §1.2), and the RSAPublicKey of the modulus and the public exponent
    /// in a BIT STRING with no unused bits. DER gives each key one encoding, so equal octets
    /// mean equal keys. `None` when `rsa` can't encode the key.
    pub(crate) fn subject_public_key_info(&self) -> Option<Vec<u8>> {
        match self.0.to_public_key_der() {
            Ok(document) => Some(document.into_vec()),
            Err(_) => None,
        }
    }

    /// Whether `signature` is this key's RSASSA-PKCS1-v1_5 signature of the SHA-256 `digest`
    /// (RFC 8017 §8.2.2). A signature that isn't as long as the modulus doesn't verify.
    pub(crate) fn verify_sha256(&self, digest: &[u8; 32], signature: &[u8]) -> bool {
        let scheme = Pkcs1v15Sign::new::<Sha256>();
        self.0.verify(scheme, digest, signature).is_ok()
    }
}

/// Whether the big-endian `modulus` and `exponent`, with no leading zeros, are values that a
/// key can have: an odd modulus, and an odd exponent from 3 below it (RFC 8017 §3.1).
fn values(modulus: &[u8], exponent: &[u8]) -> bool {
    let below = match exponent.len().cmp(&modulus.len()) {
        core::cmp::Ordering::Less => true,
        core::cmp::Ordering::Equal => exponent < modulus,
        core::cmp::Ordering::Greater => false,
    };
    odd(modulus) && odd(exponent) && exponent != [1] && below
}

/// Whether the big-endian `value` is odd. No octets is 0, which is even.
fn odd(value: &[u8]) -> bool {
    let Some(last) = value.last() else {
        return false;
    };
    last & 1 == 1
}

/// The bits of the big-endian `value`, whose first octet isn't 0, or `None` if it has no
/// octets.
fn bits(value: &[u8]) -> Option<u64> {
    let first = value.first()?;
    let octets = u64::try_from(value.len()).ok()?.checked_mul(8)?;
    octets.checked_sub(u64::from(first.leading_zeros()))
}

/// The big-endian `value` as a number of its own width.
fn uint(value: &[u8]) -> Option<BoxedUint> {
    let width = u32::try_from(value.len()).ok()?.checked_mul(8)?;
    BoxedUint::from_be_slice(value, width).ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{KeyData, KeyDataError, KeyForm, PublicKey};
    use crate::base64;

    /// The key data in `p=` of RFC 6376 Appendix C, a SubjectPublicKeyInfo.
    pub(crate) const RFC_6376: &str = concat!(
        "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDwIRP/UC3SBsEmGqZ9ZJW3/DkMoGeLnQg1fWn7/zYt",
        "IxN2SnFCjxOCKG9v3b4jYfcTNh5ijSsq631uBItLa7od+v/RtdC2UzJ1lWT947qR+Rcac2gbto/NMqJ0",
        "fzfVjH4OuKhitdY9tf6mcwGjaNBcWToIMmPSPDdQPNUYckcQ2QIDAQAB",
    );

    /// The key data in `p=` of the `test` selector of RFC 8463 Appendix A.2.
    pub(crate) const RFC_8463: &str = concat!(
        "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWRiGs5V6NpP3idY6Wk08a5qhdR6wy5bd",
        "OKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutACDfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4h",
        "stT5QjvHO9PzoxZyVYLzBfO2EeC3Ip3G+2kryOTIKT+l/K4w3QIDAQAB",
    );

    /// The octets of the SubjectPublicKeyInfo before its RSAPublicKey: the SEQUENCE header,
    /// the AlgorithmIdentifier, the BIT STRING header and its octet of unused bits.
    pub(crate) const SPKI_HEAD: usize = 22;

    /// The DER of `tag` and `content`.
    pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(u8::try_from(len).unwrap());
        } else if len < 0x100 {
            out.extend_from_slice(&[0x81, u8::try_from(len).unwrap()]);
        } else {
            out.extend_from_slice(&[0x82, u8::try_from(len >> 8).unwrap()]);
            out.push(u8::try_from(len & 0xff).unwrap());
        }
        out.extend_from_slice(content);
        out
    }

    /// The DER INTEGER of the unsigned big-endian `value`.
    pub(crate) fn integer(value: &[u8]) -> Vec<u8> {
        let mut content = Vec::new();
        if let Some(first) = value.first()
            && *first >= 0x80
        {
            content.push(0);
        }
        content.extend_from_slice(value);
        tlv(0x02, &content)
    }

    /// An RSAPublicKey with `modulus` and `exponent`.
    pub(crate) fn key(modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
        let mut content = integer(modulus);
        content.extend_from_slice(&integer(exponent));
        tlv(0x30, &content)
    }

    /// A SubjectPublicKeyInfo with the AlgorithmIdentifier content `algorithm`, and `unused`
    /// bits in front of `inner`.
    pub(crate) fn spki(algorithm: &[u8], unused: u8, inner: &[u8]) -> Vec<u8> {
        let mut bits = vec![unused];
        bits.extend_from_slice(inner);
        let mut content = tlv(0x30, algorithm);
        content.extend_from_slice(&tlv(0x03, &bits));
        tlv(0x30, &content)
    }

    /// The OID content of rsaEncryption, 1.2.840.113549.1.1.1 (RFC 8017 Appendix C).
    pub(crate) const RSA_ENCRYPTION: [u8; 9] =
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

    /// RFC 8017 Appendix A.1.1, RFC 5280 §4.1 and ADR 0026: both published keys read as a
    /// SubjectPublicKeyInfo, and the RSAPublicKey inside each reads with the same modulus.
    #[test]
    fn key_046_the_published_keys_in_both_forms() {
        for text in [RFC_6376, RFC_8463] {
            let der = base64::decode(text.as_bytes()).unwrap();
            let outer = KeyData::decode(&der).unwrap();
            assert_eq!(outer.form(), KeyForm::SubjectPublicKeyInfo);
            assert_eq!(outer.modulus_bits(), 1024);
            assert_eq!(outer.exponent_bits(), 17);
            assert!(outer.exponent_is_65537());
            assert!(outer.keeps_its_promises());
            let inner = KeyData::decode(&der[SPKI_HEAD..]).unwrap();
            assert_eq!(inner.form(), KeyForm::RsaPublicKey);
            assert_eq!(inner.modulus, outer.modulus);
            assert_eq!(inner.exponent, [1, 0, 1]);
            assert!(PublicKey::new(&inner).is_some());
        }
    }

    /// ADR 0026, RFC 4055 §1.2 and RFC 8017 §3.1.
    #[test]
    fn key_047_key_data_that_is_refused() {
        let der = base64::decode(RFC_6376.as_bytes()).unwrap();
        let inner = &der[SPKI_HEAD..];
        let mut trailing = inner.to_vec();
        trailing.push(0);
        // The RSAPublicKey's length in long form, 82 00 89 for 81 89.
        let mut long = vec![0x30, 0x82, 0x00];
        long.extend_from_slice(&inner[2..]);
        let negative = [0x30, 0x06, 0x02, 0x01, 0x81, 0x02, 0x01, 0x03];
        let mut pss = RSA_ENCRYPTION.to_vec();
        pss[8] = 0x0a;
        let mut null = tlv(0x06, &RSA_ENCRYPTION);
        null.extend_from_slice(&[0x05, 0x00]);
        let modulus = [0xc5; 64];
        let mut even = modulus;
        even[63] = 0xc4;
        let malformed = [
            Vec::new(),
            trailing,
            long,
            negative.to_vec(),
            spki(&null, 1, inner),
        ];
        for data in &malformed {
            assert_eq!(
                KeyData::decode(data),
                Err(KeyDataError::Malformed),
                "{data:x?}"
            );
        }
        let algorithm = [
            spki(&tlv(0x06, &pss), 0, inner),
            spki(&tlv(0x06, &RSA_ENCRYPTION), 0, inner),
        ];
        for data in &algorithm {
            assert_eq!(
                KeyData::decode(data),
                Err(KeyDataError::Algorithm),
                "{data:x?}"
            );
        }
        let values = [
            key(&even, &[1, 0, 1]),
            key(&modulus, &[1]),
            key(&modulus, &[4]),
            key(&modulus, &[0]),
            key(&modulus, &modulus),
            key(&[0x03], &[0x05]),
        ];
        for data in &values {
            assert_eq!(
                KeyData::decode(data),
                Err(KeyDataError::Values),
                "{data:x?}"
            );
        }
        assert!(KeyData::decode(&spki(&null, 0, inner)).is_ok());
    }

    /// RFC 8301 §3.2, draft-09 §3.2 and ADR 0043: the key sizes and exponents that a verifier
    /// accepts are limits of the DKIM and DKIM2 steps, so reading applies none and gives the
    /// sizes.
    #[test]
    fn key_049_sizes_outside_the_limits_are_read() {
        let modulus = [0xff; 64];
        let exponent = [0x02, 0x00, 0x00, 0x00, 0x01];
        let der = key(&modulus, &exponent);
        let data = KeyData::decode(&der).unwrap();
        assert_eq!(data.modulus_bits(), 512);
        assert_eq!(data.exponent_bits(), 34);
        assert!(!data.exponent_is_65537());
        assert!(data.keeps_its_promises());
        assert!(PublicKey::new(&data).is_some());
        let der = key(&[0x01, 0xff, 0xff], &[0x01, 0x01]);
        let data = KeyData::decode(&der).unwrap();
        assert_eq!(data.modulus_bits(), 17);
        assert_eq!(data.exponent_bits(), 9);
    }
}
