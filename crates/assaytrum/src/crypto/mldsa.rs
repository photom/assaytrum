//! ML-DSA-44 (FIPS 204) for DKIM2's `mldsa44` (draft-09 §3.4): the public key of a
//! `k=mldsa44` key record, verification, and signing with a key held in memory. DKIM2 uses pure
//! ML-DSA, ML-DSA.Sign and ML-DSA.Verify (FIPS 204 Algorithms 2 and 3), over the signing input
//! unhashed and with the context string `DKIM2`.
//!
//! Signing uses the hedged variant that draft-09 §3.4 recommends, with a 32-octet random value
//! that the signing caller gives for each signature ([ADR 0071]).
//!
//! [ADR 0071]: https://github.com/photom/assaytrum/blob/main/docs/adr/0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md

#![cfg_attr(not(test), expect(dead_code, reason = "DKIM2 comes in phase 12"))]

use ml_dsa::signature::rand_core::{TryCryptoRng, TryRng};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, Signature, VerifyingKey,
};

/// Octets of a public key (FIPS 204 Table 2, dkim2-dns-03 §4.3).
pub(crate) const PUBLIC_KEY_LEN: usize = 1312;

/// Octets of a signature (FIPS 204 Table 2).
pub(crate) const SIGNATURE_LEN: usize = 2420;

/// Octets of a seed and of a random value (FIPS 204 Algorithms 2 and 6).
pub(crate) const SEED_LEN: usize = 32;

/// The context string of every DKIM2 signature (draft-09 §3.4).
const CONTEXT: &[u8] = b"DKIM2";

/// Why octets aren't an ML-DSA-44 public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PublicKeyError {
    /// Not 1,312 octets (draft-09 §14.5, dkim2-dns-03 §4.3): the number of octets given.
    Length(usize),
}

/// An ML-DSA-44 public key.
#[derive(Clone)]
pub(crate) struct PublicKey(VerifyingKey<MlDsa44>);

/// An ML-DSA-44 key held for signing, made from its seed, with its public key. The key is
/// zeroed when dropped (SEC-001), but `ml-dsa` leaves values on the stack that it made the key
/// from (ADR 0108). Its `Debug` output shows none of it.
pub(crate) struct SecretKey {
    /// The key.
    key: ExpandedSigningKey<MlDsa44>,
    /// Its public key, computed once: each computation expands the matrix of FIPS 204
    /// Algorithm 32.
    public: PublicKey,
}

impl PublicKey {
    /// The public key that `bytes` encode (FIPS 204 Algorithm 23). Every 1,312 octets decode.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, PublicKeyError> {
        let Ok(encoded) = EncodedVerifyingKey::<MlDsa44>::try_from(bytes) else {
            return Err(PublicKeyError::Length(bytes.len()));
        };
        Ok(Self(VerifyingKey::decode(&encoded)))
    }

    /// The 1,312 octets of the key (FIPS 204 Algorithm 22).
    pub(crate) fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0.encode().into()
    }

    /// Whether `signature` is this key's signature of `message` with the context string
    /// `DKIM2` (FIPS 204 Algorithm 3). A signature that isn't 2,420 octets doesn't verify.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        self.verify_with(message, CONTEXT, signature)
    }

    /// Whether `signature` is this key's signature of `message` with the context string
    /// `context`.
    fn verify_with(&self, message: &[u8], context: &[u8], signature: &[u8]) -> bool {
        let Ok(encoded) = EncodedSignature::<MlDsa44>::try_from(signature) else {
            return false;
        };
        let Some(signature) = Signature::decode(&encoded) else {
            return false;
        };
        self.0.verify_with_context(message, context, &signature)
    }
}

impl SecretKey {
    /// The key that `seed`, the ξ of FIPS 204 Algorithm 6, gives. The caller keeps its own
    /// copy and zeroes it.
    pub(crate) fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        // The seed is passed by reference, so there is no copy here to zero.
        let key = ExpandedSigningKey::<MlDsa44>::from_seed(seed.into());
        let public = PublicKey(key.verifying_key());
        Self { key, public }
    }

    /// The public key of this key.
    pub(crate) fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    /// The signature of `message` with the context string `DKIM2`, by the hedged variant of
    /// ML-DSA.Sign with `random` as its 32-octet random value (FIPS 204 Algorithm 2, draft-09
    /// §3.4). `None` if the signing loop finds no signature, which FIPS 204 §3.6.3 allows.
    pub(crate) fn sign(
        &self,
        message: &[u8],
        random: &[u8; SEED_LEN],
    ) -> Option<[u8; SIGNATURE_LEN]> {
        let mut once = Once(Some(random));
        let signed = self.key.sign_randomized(message, CONTEXT, &mut once);
        let Ok(signature) = signed else {
            return None;
        };
        Some(signature.encode().into())
    }
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_struct("PublicKey").finish_non_exhaustive()
    }
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_struct("SecretKey").finish_non_exhaustive()
    }
}

/// The generator that ML-DSA.Sign draws its random value from: the 32 octets the caller gave,
/// once. A second draw, or a draw of another length, fails rather than invent octets.
struct Once<'a>(Option<&'a [u8; SEED_LEN]>);

/// The error of [`Once`] once its value is used.
#[derive(Debug)]
struct Used;

impl core::fmt::Display for Used {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("the random value is used")
    }
}

impl core::error::Error for Used {}

impl TryRng for Once<'_> {
    type Error = Used;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Err(Used)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Err(Used)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let Some(value) = self.0.take() else {
            return Err(Used);
        };
        let Ok(dst) = <&mut [u8; SEED_LEN]>::try_from(dst) else {
            return Err(Used);
        };
        *dst = *value;
        Ok(())
    }
}

impl TryCryptoRng for Once<'_> {}

#[cfg(test)]
mod tests {
    use super::{PUBLIC_KEY_LEN, PublicKey, PublicKeyError, SIGNATURE_LEN, SecretKey};
    use sha2::{Digest as _, Sha256};

    /// The 32 octets of the SHA-256 of `label`, as a seed or a random value.
    fn octets(label: &str) -> [u8; 32] {
        Sha256::digest(label.as_bytes()).into()
    }

    /// draft-09 §14.5 and dkim2-dns-03 §4.3.
    #[test]
    fn key_060_ml_dsa_44_key_data_has_1312_octets() {
        let public = SecretKey::from_seed(&octets("KEY-060"))
            .public_key()
            .to_bytes();
        let read = PublicKey::from_bytes(&public).unwrap();
        assert_eq!(read.to_bytes(), public);
        let short = public.get(..PUBLIC_KEY_LEN - 1).unwrap();
        assert_eq!(
            PublicKey::from_bytes(short).err(),
            Some(PublicKeyError::Length(1311))
        );
        let mut long = public.to_vec();
        long.push(0);
        assert_eq!(
            PublicKey::from_bytes(&long).err(),
            Some(PublicKeyError::Length(1313))
        );
    }

    /// draft-09 §3.4 and FIPS 204 Algorithm 3.
    #[test]
    fn key_061_ml_dsa_44_signatures_verify_with_the_dkim2_context() {
        let key = SecretKey::from_seed(&octets("KEY-061"));
        let public = PublicKey::from_bytes(&key.public_key().to_bytes()).unwrap();
        let message = b"dkim2-signature:i=1;m=1;d=void.test;s=sel:mldsa44:\r\n";
        let signature = key.sign(message, &octets("random")).unwrap();
        assert!(public.verify(message, &signature));
        assert!(!public.verify_with(message, b"", &signature));
        let mut changed = signature;
        changed[100] ^= 1;
        assert!(!public.verify(message, &changed));
        assert!(!public.verify(message, &signature[..SIGNATURE_LEN - 1]));
        assert!(!public.verify(b"another message", &signature));
    }

    /// draft-09 §3.4: the hedged variant takes the caller's random value.
    #[test]
    fn sign_039_ml_dsa_44_signs_with_the_callers_random_value() {
        let key = SecretKey::from_seed(&octets("SIGN-039"));
        let public = key.public_key().to_bytes();
        assert_eq!(key.public_key().to_bytes(), public);
        let read = PublicKey::from_bytes(&public).unwrap();
        let message = b"dkim2-signature:i=1;m=1;d=void.test;s=sel:mldsa44:\r\n";
        let first = key.sign(message, &octets("first")).unwrap();
        let again = key.sign(message, &octets("first")).unwrap();
        let second = key.sign(message, &octets("second")).unwrap();
        assert_eq!(first, again);
        assert_ne!(first, second);
        assert!(read.verify(message, &first));
        assert!(read.verify(message, &second));
    }

    /// SEC-001.
    #[test]
    fn sign_040_an_ml_dsa_44_key_shows_no_byte_in_debug() {
        let key = SecretKey::from_seed(&octets("SIGN-039"));
        assert_eq!(format!("{key:?}"), "SecretKey { .. }");
    }
}
