//! ECDSA on the curve P-384 with SHA-384 (FIPS 186-5 §6) for DKIM2's `nistp384-sha384` (draft-12
//! §3.4): the public key of a `k=nistp384` key record, and verification.

use p384::ecdsa::signature::hazmat::PrehashVerifier as _;
use p384::ecdsa::{Signature, VerifyingKey};

/// Octets of a public key: 0x04, then x and y of 48 octets each (dns-04 §4.2).
pub(crate) const PUBLIC_KEY_LEN: usize = 97;

/// Octets of a signature: r and s of 48 octets each (draft-12 §3.4).
pub(crate) const SIGNATURE_LEN: usize = 96;

/// Octets of a SHA-384 hash (FIPS 180-4).
pub(crate) const HASH_LEN: usize = 48;

/// Why octets aren't a P-384 public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PublicKeyError {
    /// Not 97 octets (dns-04 §4.3): the number of octets given.
    Length(usize),
    /// 97 octets that don't start with 0x04, or whose x and y aren't those of a point of the
    /// curve (dns-04 §4.3).
    NotAPoint,
}

/// A P-384 public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PublicKey(VerifyingKey);

impl PublicKey {
    /// Decodes the public key in `bytes`, the uncompressed form of a point (dns-04 §4.2).
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, PublicKeyError> {
        // `p384` also reads the compressed form, which has 49 octets.
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(PublicKeyError::Length(bytes.len()));
        }
        match VerifyingKey::from_sec1_bytes(bytes) {
            Ok(key) => Ok(Self(key)),
            Err(_) => Err(PublicKeyError::NotAPoint),
        }
    }

    /// Whether `signature` is this key's signature of `hash`, a SHA-384 hash (FIPS 186-5
    /// §6.4.2). A signature is r and s, each a big-endian number of 48 octets (draft-12 §3.4).
    /// One of another length, or whose r or s isn't from 1 to n - 1, doesn't verify.
    pub(crate) fn verify_sha384(&self, hash: &[u8; HASH_LEN], signature: &[u8]) -> bool {
        let Ok(signature) = Signature::from_slice(signature) else {
            return false;
        };
        self.0.verify_prehash(hash, &signature).is_ok()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{HASH_LEN, PUBLIC_KEY_LEN, PublicKey, PublicKeyError};
    use crate::crypto::sha384;
    use p384::ecdsa::signature::hazmat::PrehashSigner as _;
    use p384::ecdsa::{Signature, SigningKey};

    /// The private key x of RFC 6979 Appendix A.2.6.
    const SECRET: &str = concat!(
        "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8",
        "96D5724E4C70A825F872C9EA60D2EDF5",
    );

    /// 0x04 and the public key Ux and Uy of RFC 6979 Appendix A.2.6.
    const PUBLIC: &str = concat!(
        "04",
        "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64",
        "DEF8F0EA9055866064A254515480BC13",
        "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1",
        "288B231C3AE0D4FE7344FD2533264720",
    );

    /// The messages of RFC 6979 Appendix A.2.6 with r and s of their signatures with SHA-384.
    const SIGNATURES: [(&str, &str); 2] = [
        (
            "sample",
            concat!(
                "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C",
                "81A648152E44ACF96E36DD1E80FABE46",
                "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F",
                "A329C145786E679E7B82C71A38628AC8",
            ),
        ),
        (
            "test",
            concat!(
                "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB",
                "0542A7F0812998DA8F1DD3CA3CF023DB",
                "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E0",
                "6A739F040649A667BF3B828246BAA5A5",
            ),
        ),
    ];

    /// n, the order of the base point of P-384 (RFC 6979 Appendix A.2.6, q).
    const ORDER: &str = concat!(
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF",
        "581A0DB248B0A77AECEC196ACCC52973",
    );

    /// The octets that `hex` writes.
    fn octets(hex: &str) -> Vec<u8> {
        let mut octets = Vec::with_capacity(hex.len() / 2);
        for pair in hex.as_bytes().chunks(2) {
            let pair = str::from_utf8(pair).unwrap();
            octets.push(u8::from_str_radix(pair, 16).unwrap());
        }
        octets
    }

    /// The octets of the public key of RFC 6979 Appendix A.2.6.
    pub(crate) fn public_key() -> Vec<u8> {
        octets(PUBLIC)
    }

    /// The signature of `hash` with the private key of RFC 6979 Appendix A.2.6.
    pub(crate) fn sign(hash: &[u8; HASH_LEN]) -> Vec<u8> {
        let key = SigningKey::from_slice(&octets(SECRET)).unwrap();
        let signature: Signature = key.sign_prehash(hash).unwrap();
        signature.to_bytes().to_vec()
    }

    /// KEY-097, DK2-011, dns-04 §4.2, §4.3, draft-12 §14.5: the uncompressed form of a point,
    /// and nothing else.
    #[test]
    fn key_097_p384_key_data() {
        let valid = public_key();
        assert!(PublicKey::from_bytes(&valid).is_ok());
        let longer = [&valid[..], &[0]].concat();
        let mut compressed = valid[..=HASH_LEN].to_vec();
        compressed[0] = 2;
        for wrong in [
            &valid[..PUBLIC_KEY_LEN - 1],
            &longer,
            &valid[1..],
            &compressed,
        ] {
            let expected = Err(PublicKeyError::Length(wrong.len()));
            assert_eq!(PublicKey::from_bytes(wrong), expected);
        }
        let mut other = valid.clone();
        for first in 0..=u8::MAX {
            other[0] = first;
            assert_eq!(PublicKey::from_bytes(&other).is_ok(), first == 4, "{first}");
        }
        let mut next = valid.clone();
        next[PUBLIC_KEY_LEN - 1] ^= 1;
        let mut large = valid;
        large[1..=HASH_LEN].fill(0xff);
        for bytes in [next, large] {
            assert_eq!(
                PublicKey::from_bytes(&bytes),
                Err(PublicKeyError::NotAPoint)
            );
        }
    }

    /// KEY-098, DK2-009, draft-12 §3.4, RFC 6979 Appendix A.2.6: the published signatures with
    /// SHA-384, and signatures that don't verify.
    #[test]
    fn key_098_ecdsa_p384_with_sha384() {
        let key = PublicKey::from_bytes(&public_key()).unwrap();
        for (message, signature) in SIGNATURES {
            let (hash, signature) = (sha384(message.as_bytes()), octets(signature));
            assert!(key.verify_sha384(&hash, &signature), "{message}");
            assert!(!key.verify_sha384(&sha384(b"other"), &signature));
            for at in 0..signature.len() {
                let mut changed = signature.clone();
                changed[at] ^= 1;
                assert!(!key.verify_sha384(&hash, &changed), "{message} {at}");
            }
            let longer = [&signature[..], &[0]].concat();
            for wrong in [&signature[..95], &longer, &[]] {
                assert!(!key.verify_sha384(&hash, wrong), "{message}");
            }
            // The signature is r and then s.
            let (first, last) = signature.split_at(HASH_LEN);
            let (zero, order) = ([0; HASH_LEN], octets(ORDER));
            for pair in [
                [&zero[..], last],
                [first, &zero],
                [&order, last],
                [first, &order],
            ] {
                assert!(!key.verify_sha384(&hash, &pair.concat()), "{message}");
            }
        }
    }
}
