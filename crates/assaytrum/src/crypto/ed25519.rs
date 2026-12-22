//! Ed25519 (RFC 8032 §5.1): the public key of a `k=ed25519` key record, verification, and
//! signing with a secret key held in memory. DKIM's `ed25519-sha256` signs the SHA-256 hash
//! of the header hash input as the Ed25519 message (RFC 8463 §3).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the checks and signings come later")
)]

use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use zeroize::{Zeroizing, zeroize_stack};

/// Octets of a public key and of a secret key (RFC 8032 §5.1.5).
pub(crate) const KEY_LEN: usize = 32;

/// Octets of a signature (RFC 8032 §5.1.6).
pub(crate) const SIGNATURE_LEN: usize = 64;

/// Octets of the stack that are zeroed after `ed25519-dalek` has worked with a secret key (ADR
/// 0109). In a debug build on x86-64, it uses less than 16 KiB. SIGN-069 fails if it uses more
/// than this.
const STACK: usize = 32 << 10;

/// Why octets aren't an Ed25519 public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PublicKeyError {
    /// Not 32 octets (RFC 8463 §4.2): the number of octets given.
    Length(usize),
    /// 32 octets that don't decode to a point of the curve (RFC 8032 §5.1.3): no point has that
    /// y, y isn't below p, or x is 0 and its sign bit is set.
    NotAPoint,
}

/// An Ed25519 public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PublicKey(VerifyingKey);

/// An Ed25519 secret key, held for signing. The key is zeroed when dropped, and the stack is
/// zeroed after each call to `ed25519-dalek` that works with it (SEC-001, ADR 0109). Its `Debug`
/// output shows none of it.
///
/// It holds the 32 octets on the heap, so moving it copies none of them. A `SigningKey` holds
/// its secret inline, and each move of it can leave a copy that nothing zeroes, so each use
/// makes one from the octets and drops it where it was made.
pub(crate) struct SecretKey(Box<Zeroizing<[u8; KEY_LEN]>>);

impl PublicKey {
    /// Decodes the public key in `bytes` (RFC 8032 §5.1.3). Only the one encoding of each point
    /// decodes.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, PublicKeyError> {
        let Ok(bytes) = <&[u8; KEY_LEN]>::try_from(bytes) else {
            return Err(PublicKeyError::Length(bytes.len()));
        };
        let Ok(key) = VerifyingKey::from_bytes(bytes) else {
            return Err(PublicKeyError::NotAPoint);
        };
        // `from_bytes` reduces a y of p or more and ignores the sign bit when x is 0. Decoding
        // fails for both (RFC 8032 §5.1.3), and the point of either encodes to other octets.
        if key.to_edwards().compress().to_bytes() != *bytes {
            return Err(PublicKeyError::NotAPoint);
        }
        Ok(Self(key))
    }

    /// The 32 octets of the key.
    pub(crate) fn to_bytes(self) -> [u8; KEY_LEN] {
        self.0.to_bytes()
    }

    /// Whether `signature` is this key's signature of `message` (RFC 8032 §5.1.7). A signature
    /// that isn't 64 octets, or whose S isn't below L, doesn't verify.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        let Ok(signature) = Signature::from_slice(signature) else {
            return false;
        };
        self.0.verify(message, &signature).is_ok()
    }
}

impl SecretKey {
    /// The secret key whose 32 octets are `bytes` (RFC 8032 §5.1.5). The caller keeps its own
    /// copy and zeroes it.
    pub(crate) fn from_bytes(bytes: &[u8; KEY_LEN]) -> Self {
        // The box comes first, so the octets go straight to the heap.
        let mut secret = Box::new(Zeroizing::new([0; KEY_LEN]));
        secret.copy_from_slice(bytes);
        Self(secret)
    }

    /// The public key of this secret key (RFC 8032 §5.1.5).
    pub(crate) fn public_key(&self) -> PublicKey {
        let key = verifying_key(&self.0);
        zeroize_stack::<STACK>();
        PublicKey(key)
    }

    /// The signature of `message` (RFC 8032 §5.1.6). Ed25519 draws no random numbers, so the
    /// same key and message always give the same signature.
    pub(crate) fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        let signature = signature(&self.0, message);
        zeroize_stack::<STACK>();
        signature
    }
}

/// The public key of `secret`. Like [`signature`], it isn't inlined, so what `ed25519-dalek`
/// leaves lies below the frame of the caller, where the caller zeroes it.
#[inline(never)]
fn verifying_key(secret: &[u8; KEY_LEN]) -> VerifyingKey {
    SigningKey::from_bytes(secret).verifying_key()
}

/// The signature of `message` by `secret`.
#[inline(never)]
fn signature(secret: &[u8; KEY_LEN], message: &[u8]) -> [u8; SIGNATURE_LEN] {
    SigningKey::from_bytes(secret).sign(message).to_bytes()
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretKey").finish_non_exhaustive()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{KEY_LEN, PublicKey, PublicKeyError, SIGNATURE_LEN, STACK, SecretKey};
    use super::{signature, verifying_key};
    use crate::crypto::tests::alone;
    use std::thread::Builder;

    /// A test of RFC 8032 §7.1, in hex.
    pub(crate) struct Vector {
        pub(crate) secret: &'static str,
        pub(crate) public: &'static str,
        message: &'static str,
        signature: &'static str,
    }

    /// Tests 1, 2, 3 and SHA(abc) of RFC 8032 §7.1.
    pub(crate) const VECTORS: [Vector; 4] = [
        Vector {
            secret: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            public: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            message: "",
            signature: concat!(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
        },
        Vector {
            secret: "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            public: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            message: "72",
            signature: concat!(
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da",
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
        },
        Vector {
            secret: "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            public: "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            message: "af82",
            signature: concat!(
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac",
                "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        },
        Vector {
            secret: "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
            public: "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
            message: concat!(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a",
                "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            ),
            signature: concat!(
                "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589",
                "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
            ),
        },
    ];

    /// The octets that `text` writes in hex.
    pub(crate) fn hex(text: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        for pair in text.as_bytes().chunks(2) {
            let pair = std::str::from_utf8(pair).unwrap();
            bytes.push(u8::from_str_radix(pair, 16).unwrap());
        }
        bytes
    }

    /// RFC 8032 §5.1.7 and §7.1: each test's signature verifies under its public key, and no
    /// signature with a bit of one octet changed, or with L added to its S, does.
    #[test]
    fn key_036_the_tests_of_rfc_8032_verify() {
        for vector in &VECTORS {
            let key = PublicKey::from_bytes(&hex(vector.public)).unwrap();
            let message = hex(vector.message);
            let signature = hex(vector.signature);
            assert!(key.verify(&message, &signature), "{}", vector.public);
            for at in 0..signature.len() {
                let mut changed = signature.clone();
                changed[at] ^= 1 << (at % 8);
                assert!(!key.verify(&message, &changed), "octet {at}");
            }
            let mut other = message.clone();
            other.push(0);
            assert!(!key.verify(&other, &signature));
            assert!(!key.verify(&message, &signature[..63]));
            assert!(!key.verify(&message, &add_l(&signature)));
        }
    }

    /// `signature` with the group order L added to its S, the last 32 octets in little-endian
    /// order (RFC 8032 §5.1.6). S is below L, so the sum fits.
    fn add_l(signature: &[u8]) -> Vec<u8> {
        let order = hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        let mut changed = signature.to_vec();
        let mut carry = 0;
        for (at, octet) in order.iter().enumerate() {
            let sum = u16::from(changed[32 + at]) + u16::from(*octet) + carry;
            changed[32 + at] = u8::try_from(sum & 0xff).unwrap();
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);
        changed
    }

    /// RFC 8463 §4.2 and RFC 8032 §5.1.3.
    #[test]
    fn key_038_key_data_that_is_not_an_ed25519_public_key() {
        assert_eq!(
            PublicKey::from_bytes(&[0; 31]),
            Err(PublicKeyError::Length(31))
        );
        assert_eq!(
            PublicKey::from_bytes(&[0; 33]),
            Err(PublicKeyError::Length(33))
        );
        // y = 2 gives an x^2 that has no square root modulo 2^255 - 19.
        let mut y = [0; KEY_LEN];
        y[0] = 2;
        assert_eq!(PublicKey::from_bytes(&y), Err(PublicKeyError::NotAPoint));
        // y = p, which is y = 0 reduced, and y = 1 with the sign bit set when x is 0.
        let field_prime = hex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        assert_eq!(
            PublicKey::from_bytes(&field_prime),
            Err(PublicKeyError::NotAPoint)
        );
        let mut x_zero = [0; KEY_LEN];
        x_zero[0] = 1;
        x_zero[31] = 0x80;
        assert_eq!(
            PublicKey::from_bytes(&x_zero),
            Err(PublicKeyError::NotAPoint)
        );
        // Their points have other encodings, which decode.
        x_zero[31] = 0;
        assert!(PublicKey::from_bytes(&x_zero).is_ok());
        assert!(PublicKey::from_bytes(&[0; KEY_LEN]).is_ok());
        let public = hex(VECTORS[0].public);
        let key = PublicKey::from_bytes(&public).unwrap();
        assert_eq!(key.to_bytes().as_slice(), public);
    }

    /// RFC 8032 §5.1.5, §5.1.6 and §7.1: each test's secret key gives its public key and signs
    /// its message with its signature.
    #[test]
    fn sign_030_the_secret_keys_of_rfc_8032_sign_their_tests() {
        for vector in &VECTORS {
            let secret: [u8; KEY_LEN] = hex(vector.secret).try_into().unwrap();
            let key = SecretKey::from_bytes(&secret);
            assert_eq!(key.public_key().to_bytes().as_slice(), hex(vector.public));
            let signature = key.sign(&hex(vector.message));
            assert_eq!(signature.as_slice(), hex(vector.signature));
            assert_eq!(key.sign(&hex(vector.message)), signature);
        }
    }

    /// SEC-001: `Debug` shows no byte of the secret key.
    #[test]
    fn sign_031_debug_shows_no_byte_of_a_secret_key() {
        let secret: [u8; KEY_LEN] = hex(VECTORS[0].secret).try_into().unwrap();
        let text = format!("{:?}", SecretKey::from_bytes(&secret));
        assert_eq!(text, "SecretKey { .. }");
    }

    /// Has `ed25519-dalek` compute a public key, then sign.
    fn crate_calls() {
        let secret = [7; KEY_LEN];
        let public = PublicKey(verifying_key(&secret));
        let signature = signature(&secret, b"message");
        assert_ne!(public.to_bytes(), secret);
        assert_ne!(signature, [0; SIGNATURE_LEN]);
    }

    /// Has a held key do the same, and zero the stack after each.
    fn key_calls() {
        let key = SecretKey::from_bytes(&[7; KEY_LEN]);
        assert_ne!(key.public_key().to_bytes(), [7; KEY_LEN]);
        assert_ne!(key.sign(b"message"), [0; SIGNATURE_LEN]);
    }

    /// SEC-001 and ADR 0109: `ed25519-dalek` uses no more of the stack than is zeroed after it.
    #[test]
    fn sign_069_the_zeroed_stack_covers_ed25519_dalek() {
        if alone("crypto::ed25519::tests::sign_069_the_zeroed_stack_covers_ed25519_dalek") {
            let thread = Builder::new().stack_size(STACK).spawn(crate_calls);
            thread.unwrap().join().unwrap();
        }
    }

    /// SEC-001 and ADR 0109: a key works with the stack that the API reference asks for.
    #[test]
    fn sign_070_the_stack_that_an_ed25519_key_needs() {
        if alone("crypto::ed25519::tests::sign_070_the_stack_that_an_ed25519_key_needs") {
            let thread = Builder::new().stack_size(64 << 10).spawn(key_calls);
            thread.unwrap().join().unwrap();
        }
    }
}
