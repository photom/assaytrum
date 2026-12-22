//! RSA private keys that the memory signer holds: an RSAPrivateKey with two primes (RFC 8017
//! Appendix A.1.2), whose parts agree, and RSASSA-PKCS1-v1_5 signatures of SHA-256 digests
//! (RFC 8017 §8.2.1), blinded with the random values of a generator that the caller passes
//! ([ADR 0071]).
//!
//! Reading applies no size limit. It gives the bits of the modulus, so the memory signer
//! applies VAL-402 before a [`SecretKey`] does any arithmetic.
//!
//! [ADR 0071]: https://github.com/photom/assaytrum/blob/main/docs/adr/0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md

// Without the fuzzing feature, the module `rsa` expects the dead code.
#![cfg_attr(
    all(not(test), feature = "fuzzing"),
    expect(dead_code, reason = "signing comes in phase 14")
)]

use super::{PublicKey, bits, uint, values};
use rsa::pkcs1::der::Decode as _;
use rsa::pkcs1::{RsaPrivateKeyRef, Version};
use rsa::rand_core::TryCryptoRng;
use rsa::sha2::Sha256;
use rsa::traits::PrivateKeyParts as _;
use rsa::{BoxedUint, Pkcs1v15Sign};
use zeroize::Zeroizing;

/// Why octets aren't an RSA private key that a signer can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrivateKeyError {
    /// Not an RSAPrivateKey with two primes in DER (RFC 8017 Appendix A.1.2), or octets after
    /// it.
    Malformed,
    /// Parts that don't agree (RFC 8017 §3.2 and Appendix A.1.2).
    Parts,
    /// At [`PrimeWidth::Half`], a prime with more than half the bits of the modulus, rounded
    /// up. RFC 8017 allows it, and [`PrimeWidth::Modulus`] holds it.
    Primes,
    /// At [`PrimeWidth::Modulus`], a public exponent above 2^33 - 1, which `rsa` doesn't hold at
    /// that width.
    Exponent,
    /// A prime with more than half the bits of the modulus and a public exponent above
    /// 2^33 - 1, which neither width holds.
    Unsupported,
}

/// How wide `rsa` holds the primes and CRT exponents of a key ([ADR 0072]). The caller chooses
/// it, and nothing here chooses it from the sizes of the primes.
///
/// [ADR 0072]: https://github.com/photom/assaytrum/blob/main/docs/adr/0072-the-signing-caller-chooses-how-wide-the-memory-signer-holds-the-primes-of-an-rsa-key.md
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrimeWidth {
    /// Half the bits of the modulus, rounded up, with any public exponent.
    Half,
    /// The bits of the modulus, with a public exponent of at most 2^33 - 1. Signing is slower.
    Modulus,
}

/// Why a key gave no signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignError {
    /// The generator failed, so blinding got no random values.
    Random,
    /// `rsa` refused: a modulus too short for the DigestInfo of SHA-256 (RFC 8017 §9.2), or a
    /// private operation whose check failed.
    Key,
}

/// An RSAPrivateKey with two primes in DER, before any arithmetic. It borrows the octets of
/// the key, and its `Debug` output shows only the bits of the modulus.
pub(crate) struct PrivateKeyData<'a> {
    /// The decoded key.
    key: RsaPrivateKeyRef<'a>,
    /// The bits of the modulus.
    modulus_bits: u64,
}

/// An RSA private key with two primes, held for signing. `rsa` zeroes the parts of a dropped
/// key (SEC-001), but leaves copies of the primes when it makes, uses and drops the key (ADR
/// 0108). Its `Debug` output shows none of them.
pub(crate) struct SecretKey(rsa::PrivateKey);

impl<'a> PrivateKeyData<'a> {
    /// Reads the RSAPrivateKey in `der`.
    pub(crate) fn decode(der: &'a [u8]) -> Result<Self, PrivateKeyError> {
        let Ok(key) = RsaPrivateKeyRef::from_der(der) else {
            return Err(PrivateKeyError::Malformed);
        };
        // `rsa` holds two primes only. Version 1 is a key with more (RFC 8017 Appendix A.1.2).
        if key.version() != Version::TwoPrime {
            return Err(PrivateKeyError::Malformed);
        }
        // DER keeps no leading zero octet, so the bits come from the first octet. A modulus of
        // no octets is 0, which no key has.
        let Some(modulus_bits) = bits(key.modulus.as_bytes()) else {
            return Err(PrivateKeyError::Parts);
        };
        Ok(Self { key, modulus_bits })
    }

    /// The bits of the modulus, which VAL-402 limits.
    pub(crate) fn modulus_bits(&self) -> u64 {
        self.modulus_bits
    }
}

impl core::fmt::Debug for PrivateKeyData<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrivateKeyData")
            .field("modulus_bits", &self.modulus_bits)
            .finish_non_exhaustive()
    }
}

impl SecretKey {
    /// The key of `data` at `width`, if its parts agree. Its arithmetic grows with the
    /// modulus, so the caller checks the size first.
    ///
    /// When `width` doesn't hold the key, the key is checked once at the other width, which
    /// is then dropped: the error of the width comes only for a key whose parts agree
    /// ([ADR 0072]).
    ///
    /// [ADR 0072]: https://github.com/photom/assaytrum/blob/main/docs/adr/0072-the-signing-caller-chooses-how-wide-the-memory-signer-holds-the-primes-of-an-rsa-key.md
    pub(crate) fn new(
        data: &PrivateKeyData<'_>,
        width: PrimeWidth,
    ) -> Result<Self, PrivateKeyError> {
        shape(data)?;
        let (primes_fit, exponent_fits) = fits(data)?;
        let (holds, other, error) = match width {
            PrimeWidth::Half => (primes_fit, PrimeWidth::Modulus, PrivateKeyError::Primes),
            PrimeWidth::Modulus => (exponent_fits, PrimeWidth::Half, PrivateKeyError::Exponent),
        };
        if holds {
            return build(data, width);
        }
        let other_holds = match other {
            PrimeWidth::Half => primes_fit,
            PrimeWidth::Modulus => exponent_fits,
        };
        if !other_holds {
            return Err(PrivateKeyError::Unsupported);
        }
        // This build only checks the parts, so that the error of `width` comes only for a
        // valid key, and the key is dropped. It runs only on the way to refusing the key, whose
        // error already tells the caller which limit the key passes. The width that holds a key
        // stays the caller's choice, as `rsa` advises.
        build(data, other)?;
        Err(error)
    }

    /// The public key of this key.
    pub(crate) fn public_key(&self) -> PublicKey {
        PublicKey(self.0.to_public_key())
    }

    /// The RSASSA-PKCS1-v1_5 signature of the SHA-256 `digest` (RFC 8017 §8.2.1), as long as
    /// the modulus, blinded with values from `random`.
    ///
    /// `rsa` draws blinding values until one works, so `random` has to vary its output. A
    /// generator that gives the same octets each time can keep the signature from finishing
    /// ([ADR 0071]).
    ///
    /// [ADR 0071]: https://github.com/photom/assaytrum/blob/main/docs/adr/0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md
    pub(crate) fn sign_sha256<R: TryCryptoRng + ?Sized>(
        &self,
        digest: &[u8; 32],
        random: &mut R,
    ) -> Result<Vec<u8>, SignError> {
        let scheme = Pkcs1v15Sign::new::<Sha256>();
        match self.0.sign_with_rng(random, scheme, digest) {
            Ok(signature) => Ok(signature),
            Err(rsa::Error::Rng) => Err(SignError::Random),
            Err(_) => Err(SignError::Key),
        }
    }
}

/// Checks the shape of the parts of `data` before any arithmetic: an odd modulus, an odd
/// public exponent from 3 below it (RFC 8017 §3.1), and no other part with more octets than
/// the modulus, since each is below it (RFC 8017 §3.2). This keeps the arithmetic within the
/// size that VAL-402 checked.
fn shape(data: &PrivateKeyData<'_>) -> Result<(), PrivateKeyError> {
    let key = &data.key;
    let modulus = key.modulus.as_bytes();
    if !values(modulus, key.public_exponent.as_bytes()) {
        return Err(PrivateKeyError::Parts);
    }
    let parts = [
        &key.private_exponent,
        &key.prime1,
        &key.prime2,
        &key.exponent1,
        &key.exponent2,
        &key.coefficient,
    ];
    for part in parts {
        if part.as_bytes().len() > modulus.len() {
            return Err(PrivateKeyError::Parts);
        }
    }
    Ok(())
}

/// Whether half width fits the primes of `data`, each with at most half the bits of the
/// modulus, rounded up, and whether modulus width fits its public exponent, at most 2^33 - 1,
/// which has 33 bits ([ADR 0072]). These compare bit counts only. DER keeps no leading zero
/// octet, so the bits come from the first octet, and a prime of no octets is 0, which no key
/// has.
///
/// [ADR 0072]: https://github.com/photom/assaytrum/blob/main/docs/adr/0072-the-signing-caller-chooses-how-wide-the-memory-signer-holds-the-primes-of-an-rsa-key.md
fn fits(data: &PrivateKeyData<'_>) -> Result<(bool, bool), PrivateKeyError> {
    let key = &data.key;
    let half = data.modulus_bits.div_ceil(2);
    let (Some(first), Some(second), Some(exponent)) = (
        bits(key.prime1.as_bytes()),
        bits(key.prime2.as_bytes()),
        bits(key.public_exponent.as_bytes()),
    ) else {
        return Err(PrivateKeyError::Parts);
    };
    Ok((first <= half && second <= half, exponent <= 33))
}

/// The key of `data` at `width`, whose limit [`fits`] has checked, if its parts agree.
fn build(data: &PrivateKeyData<'_>, width: PrimeWidth) -> Result<SecretKey, PrivateKeyError> {
    let key = &data.key;
    // The private exponent and the primes move into `rsa`, which zeroes them in the key it
    // builds. When it refuses them before building one, it drops them without zeroing
    // (ADR 0108).
    let (Some(n), Some(public_exponent), Some(private_exponent)) = (
        uint(key.modulus.as_bytes()),
        uint(key.public_exponent.as_bytes()),
        uint(key.private_exponent.as_bytes()),
    ) else {
        return Err(PrivateKeyError::Parts);
    };
    let (Some(prime1), Some(prime2)) = (uint(key.prime1.as_bytes()), uint(key.prime2.as_bytes()))
    else {
        return Err(PrivateKeyError::Parts);
    };
    // Both constructors check that the primes multiply to the modulus and that the exponents
    // invert each other (RFC 8017 §3.2). The half-width one sets no bound on the public
    // exponent, which `shape` has checked from below.
    let primes = vec![prime1, prime2];
    let built = match width {
        PrimeWidth::Half => rsa::PrivateKey::from_components_with_large_exponent(
            n,
            public_exponent,
            private_exponent,
            primes,
        ),
        PrimeWidth::Modulus => rsa::PrivateKey::from_components_with_wide_primes(
            n,
            public_exponent,
            private_exponent,
            primes,
        ),
    };
    let Ok(secret) = built else {
        return Err(PrivateKeyError::Parts);
    };
    // `rsa` computes the CRT values itself. The RSAPrivateKey holds them too, and they have to
    // agree (RFC 8017 Appendix A.1.2).
    if !crt_values_agree(&secret, data) {
        return Err(PrivateKeyError::Parts);
    }
    Ok(SecretKey(secret))
}

/// Whether `exponent1`, `exponent2` and `coefficient` of `data` are the CRT values that
/// `secret` computed. Each comparison takes the same time whatever the values, and all three
/// run.
fn crt_values_agree(secret: &rsa::PrivateKey, data: &PrivateKeyData<'_>) -> bool {
    let key = &data.key;
    let (Some(dp), Some(dq), Some(qinv)) = (secret.dp(), secret.dq(), secret.qinv()) else {
        return false;
    };
    // `crt_coefficient` would compute it again, and leave copies of it and of the primes.
    let qinv = Zeroizing::new(qinv.retrieve());
    let (Some(exponent1), Some(exponent2), Some(coefficient)) = (
        uint(key.exponent1.as_bytes()),
        uint(key.exponent2.as_bytes()),
        uint(key.coefficient.as_bytes()),
    ) else {
        return false;
    };
    let exponent1 = Zeroizing::new(exponent1);
    let exponent2 = Zeroizing::new(exponent2);
    let coefficient = Zeroizing::new(coefficient);
    let same: [bool; 3] = [
        same_value(dp, &exponent1),
        same_value(dq, &exponent2),
        same_value(&qinv, &coefficient),
    ];
    same == [true; 3]
}

/// Whether `first` and `second` hold the same number, in a time that doesn't depend on it:
/// `BoxedUint`'s `==` is `ct_eq` in `crypto-bigint`, which `rsa` builds. A direct call to
/// `ct_eq` would make `crypto-bigint` a dependency of this crate, which ADR 0049 doesn't list.
fn same_value(first: &BoxedUint, second: &BoxedUint) -> bool {
    first == second
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretKey").finish_non_exhaustive()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::tests::{integer, key, tlv};
    use super::super::{KeyData, PublicKey};
    use super::{PrimeWidth, PrivateKeyData, PrivateKeyError, SecretKey, SignError};
    use crypto_bigint::{ConcatenatingMul as _, NonZero, Resize as _};
    use rsa::BoxedUint;
    use rsa::pkcs1::der::Decode as _;
    use rsa::pkcs1::{EncodeRsaPrivateKey as _, RsaPrivateKeyRef};
    use rsa::rand_core::{TryCryptoRng, TryRng};
    use rsa::traits::PrivateKeyParts as _;
    use sha2::{Digest as _, Sha256};

    /// A generator whose octets are the SHA-256 of a counter, so a test gets the same values on
    /// every run, and different values from one call to the next (testing rule 9).
    pub(crate) struct Counter(u64);

    impl Counter {
        /// A generator that counts from `start`.
        pub(crate) fn new(start: u64) -> Self {
            Self(start)
        }
    }

    impl TryRng for Counter {
        type Error = core::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut octets = [0; 4];
            self.try_fill_bytes(&mut octets)?;
            Ok(u32::from_be_bytes(octets))
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut octets = [0; 8];
            self.try_fill_bytes(&mut octets)?;
            Ok(u64::from_be_bytes(octets))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            for chunk in dst.chunks_mut(32) {
                let block = Sha256::digest(self.0.to_be_bytes());
                self.0 += 1;
                chunk.copy_from_slice(&block[..chunk.len()]);
            }
            Ok(())
        }
    }

    impl TryCryptoRng for Counter {}

    /// The failure of [`Broken`].
    #[derive(Debug)]
    struct Failure;

    impl core::fmt::Display for Failure {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("no random values")
        }
    }

    impl core::error::Error for Failure {}

    /// A generator that always fails.
    struct Broken;

    impl TryRng for Broken {
        type Error = Failure;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Err(Failure)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Err(Failure)
        }

        fn try_fill_bytes(&mut self, _dst: &mut [u8]) -> Result<(), Self::Error> {
            Err(Failure)
        }
    }

    impl TryCryptoRng for Broken {}

    /// The DER of an RSA private key of `bits` generated from a counter that starts at `seed`.
    pub(crate) fn generate(bits: usize, seed: u64) -> Vec<u8> {
        let key = rsa::PrivateKey::new(&mut Counter::new(seed), bits).unwrap();
        key.to_pkcs1_der().unwrap().as_bytes().to_vec()
    }

    /// The DER of an RSA private key of `bits`, which may be fewer than the 1,024 that
    /// `rsa::PrivateKey::new` takes at least, generated from a counter that starts at `seed`.
    pub(crate) fn generate_small(bits: usize, seed: u64) -> Vec<u8> {
        let key = rsa::PrivateKey::new_unchecked(&mut Counter::new(seed), bits).unwrap();
        key.to_pkcs1_der().unwrap().as_bytes().to_vec()
    }

    /// The big-endian `value` plus `add`.
    pub(crate) fn plus(value: &[u8], add: u8) -> Vec<u8> {
        let mut out = value.to_vec();
        let mut carry = u16::from(add);
        for octet in out.iter_mut().rev() {
            let sum = u16::from(*octet) + carry;
            *octet = u8::try_from(sum & 0xff).unwrap();
            carry = sum >> 8;
        }
        if carry > 0 {
            out.insert(0, u8::try_from(carry).unwrap());
        }
        out
    }

    /// An RSAPrivateKey with the nine values in `parts`, version first.
    fn private_key(parts: &[&[u8]]) -> Vec<u8> {
        let mut content = Vec::new();
        for part in parts {
            content.extend_from_slice(&integer(part));
        }
        tlv(0x30, &content)
    }

    /// The nine values of the RSAPrivateKey in `der`, version first.
    pub(crate) fn parts(der: &[u8]) -> Vec<Vec<u8>> {
        let key = RsaPrivateKeyRef::from_der(der).unwrap();
        let values = [
            key.modulus,
            key.public_exponent,
            key.private_exponent,
            key.prime1,
            key.prime2,
            key.exponent1,
            key.exponent2,
            key.coefficient,
        ];
        let mut out = vec![vec![0]];
        for value in values {
            out.push(value.as_bytes().to_vec());
        }
        out
    }

    /// The DER of `parts` with the value at `index` replaced by `value`.
    pub(crate) fn changed(parts: &[Vec<u8>], index: usize, value: &[u8]) -> Vec<u8> {
        let mut refs: Vec<&[u8]> = Vec::new();
        for (at, part) in parts.iter().enumerate() {
            if at == index {
                refs.push(value);
            } else {
                refs.push(part);
            }
        }
        private_key(&refs)
    }

    /// The DER of `der` with the value at `index` raised by 1.
    pub(crate) fn broken(der: &[u8], index: usize) -> Vec<u8> {
        let parts = parts(der);
        changed(&parts, index, &plus(&parts[index], 1))
    }

    /// A key of `bits` generated from a counter that starts at `seed`, with the RSAPublicKey of
    /// its modulus and public exponent, for the tests of verification.
    pub(crate) fn signer(bits: usize, seed: u64) -> (SecretKey, Vec<u8>) {
        let der = generate(bits, seed);
        let parts = parts(&der);
        (hold(&der).unwrap(), key(&parts[1], &parts[2]))
    }

    /// The key that `der` holds, read and built.
    fn hold(der: &[u8]) -> Result<SecretKey, PrivateKeyError> {
        hold_at(der, PrimeWidth::Half)
    }

    /// The key that `der` holds, read and built at `width`.
    fn hold_at(der: &[u8], width: PrimeWidth) -> Result<SecretKey, PrivateKeyError> {
        SecretKey::new(&PrivateKeyData::decode(der)?, width)
    }

    /// The bits of the modulus that `der` gives.
    fn modulus_bits(der: &[u8]) -> u64 {
        PrivateKeyData::decode(der).unwrap().modulus_bits()
    }

    #[test]
    fn sign_033_rsa_private_keys_sign_sha_256_digests() {
        let digest: [u8; 32] = Sha256::digest(b"SIGN-033").into();
        for (bits, seed) in [(1024, 1), (2048, 2)] {
            let der = generate(bits, seed);
            assert_eq!(modulus_bits(&der), u64::try_from(bits).unwrap());
            let key = hold(&der).unwrap();
            let first = key.sign_sha256(&digest, &mut Counter::new(0)).unwrap();
            let second = key.sign_sha256(&digest, &mut Counter::new(1000)).unwrap();
            assert_eq!(first, second);
            assert_eq!(first.len(), bits / 8);
            assert!(key.public_key().verify_sha256(&digest, &first));
            assert!(read_public_key(&der).verify_sha256(&digest, &first));
        }
    }

    /// The public key of the RSAPrivateKey in `der`, read back from an RSAPublicKey of its
    /// modulus and public exponent.
    fn read_public_key(der: &[u8]) -> PublicKey {
        let parts = parts(der);
        let public = key(&parts[1], &parts[2]);
        PublicKey::new(&KeyData::decode(&public).unwrap()).unwrap()
    }

    #[test]
    fn sign_034_an_rsa_private_key_shows_no_byte_in_debug() {
        let der = generate(1024, 1);
        let data = PrivateKeyData::decode(&der).unwrap();
        assert_eq!(data.modulus_bits(), 1024);
        assert_eq!(
            format!("{data:?}"),
            "PrivateKeyData { modulus_bits: 1024, .. }"
        );
        let key = SecretKey::new(&data, PrimeWidth::Half).unwrap();
        assert_eq!(format!("{key:?}"), "SecretKey { .. }");
    }

    #[test]
    fn sign_035_an_rsa_signature_stops_when_the_generator_fails() {
        let key = hold(&generate(1024, 1)).unwrap();
        let digest: [u8; 32] = Sha256::digest(b"SIGN-035").into();
        assert_eq!(
            key.sign_sha256(&digest, &mut Broken),
            Err(SignError::Random)
        );
    }

    /// The DER of the RSAPrivateKey with the primes `prime1` and `prime2` and the public
    /// exponent `exponent`, or `None` if `exponent` has no inverse. With `wide`, `rsa` checks the
    /// key with primes as wide as the modulus, which allows an exponent of up to 2^33 - 1 only.
    fn from_primes(
        prime1: &BoxedUint,
        prime2: &BoxedUint,
        exponent: &BoxedUint,
        wide: bool,
    ) -> Option<Vec<u8>> {
        let one = BoxedUint::one();
        let n = prime1.concatenating_mul(prime2);
        let prime1_less_one = prime1.wrapping_sub(&one);
        let prime2_less_one = prime2.wrapping_sub(&one);
        let totient = NonZero::new(prime1_less_one.concatenating_mul(&prime2_less_one)).unwrap();
        let wide_exponent = exponent
            .clone()
            .try_resize(totient.bits_precision())
            .unwrap();
        let private_exponent = wide_exponent.invert_mod(&totient).into_option()?;
        let exponent1 = private_exponent.rem(&NonZero::new(prime1_less_one).unwrap());
        let exponent2 = private_exponent.rem(&NonZero::new(prime2_less_one).unwrap());
        let prime1_modulus = NonZero::new(prime1.clone()).unwrap();
        let prime2_mod_prime1 = prime2
            .rem(&prime1_modulus)
            .try_resize(prime1.bits_precision())
            .unwrap();
        let coefficient = prime2_mod_prime1.invert_mod(&prime1_modulus).unwrap();
        if wide {
            let primes = vec![prime1.clone(), prime2.clone()];
            let (wide_modulus, wide_private_exponent) = (n.clone(), private_exponent.clone());
            rsa::PrivateKey::from_components_with_wide_primes(
                wide_modulus,
                exponent.clone(),
                wide_private_exponent,
                primes,
            )
            .unwrap();
        }
        let mut owned = vec![vec![0]];
        for value in [
            &n,
            exponent,
            &private_exponent,
            prime1,
            prime2,
            &exponent1,
            &exponent2,
            &coefficient,
        ] {
            owned.push(value.to_be_bytes_trimmed_vartime().to_vec());
        }
        Some(changed(&owned, 0, &[0]))
    }

    /// The first prime of a key of `bits` generated from a counter that starts at `seed`.
    fn prime(bits: usize, seed: u64) -> BoxedUint {
        let key = rsa::PrivateKey::new_unchecked(&mut Counter::new(seed), bits).unwrap();
        key.primes()[0].clone().get()
    }

    /// The DER of the key in `der` as version 1, with its second prime again in an
    /// `otherPrimeInfos`, which a key with two primes doesn't have (RFC 8017 Appendix A.1.2).
    pub(crate) fn multi_prime(der: &[u8]) -> Vec<u8> {
        let parts = parts(der);
        let mut multi = integer(&[1]);
        for part in parts.iter().skip(1) {
            multi.extend_from_slice(&integer(part));
        }
        let mut other = integer(&parts[4]);
        other.extend_from_slice(&integer(&parts[6]));
        other.extend_from_slice(&integer(&parts[8]));
        multi.extend_from_slice(&tlv(0x30, &tlv(0x30, &other)));
        tlv(0x30, &multi)
    }

    /// The DER of a valid 2,048-bit key with the public exponent 65,537 whose primes have 512
    /// and 1,536 bits.
    pub(crate) fn unbalanced() -> Vec<u8> {
        let exponent = BoxedUint::from(65_537_u64);
        from_primes(&prime(512, 3), &prime(1536, 4), &exponent, true).unwrap()
    }

    #[test]
    fn sign_036_rsa_private_keys_that_are_refused() {
        let der = generate(1024, 1);
        let parts = parts(&der);
        assert!(hold(&changed(&parts, 0, &[0])).is_ok());
        for (index, add) in [(5, 2), (6, 1), (7, 1), (8, 1)] {
            let der = changed(&parts, index, &plus(&parts[index], add));
            assert_eq!(hold(&der).err(), Some(PrivateKeyError::Parts), "{index}");
        }
        let multi = multi_prime(&der);
        let mut exponent_one = parts.clone();
        for index in [2, 3, 6, 7] {
            exponent_one[index] = vec![1];
        }
        let mut long = vec![1];
        long.extend_from_slice(&parts[1]);
        let exponent_one = changed(&exponent_one, 0, &[0]);
        assert_eq!(hold(&exponent_one).err(), Some(PrivateKeyError::Parts));
        // A part longer than the modulus is refused before the rule of either width.
        let long = changed(&parts, 5, &long);
        for width in [PrimeWidth::Half, PrimeWidth::Modulus] {
            assert_eq!(hold_at(&long, width).err(), Some(PrivateKeyError::Parts));
        }
        let mut after = der;
        after.push(0);
        for der in [multi, after, Vec::new()] {
            assert_eq!(hold(&der).err(), Some(PrivateKeyError::Malformed));
        }
        let unbalanced = unbalanced();
        assert_eq!(hold(&unbalanced).err(), Some(PrivateKeyError::Primes));
        // Half width reports a wide prime only for a key whose parts agree.
        assert_eq!(
            hold(&broken(&unbalanced, 6)).err(),
            Some(PrivateKeyError::Parts)
        );
    }

    /// The DER of a 1,024-bit key with the public exponent 2^34 + 1 and balanced primes.
    pub(crate) fn large_exponent() -> Vec<u8> {
        let exponent = BoxedUint::from((1_u64 << 34) + 1);
        // The exponent has no inverse when it shares a factor with p - 1 or q - 1, so the test
        // tries seeds until a key fits it, and fails if none of 40 does.
        let mut found = None;
        for seed in 5..45 {
            let generated = rsa::PrivateKey::new(&mut Counter::new(seed), 1024).unwrap();
            let prime1 = generated.primes()[0].clone().get();
            let prime2 = generated.primes()[1].clone().get();
            found = from_primes(&prime1, &prime2, &exponent, false);
            if found.is_some() {
                break;
            }
        }
        found.unwrap()
    }

    /// The DER of a 2,048-bit key with the public exponent 2^34 + 25 whose primes have 512 and
    /// 1,536 bits, which neither width holds. The exponent is prime, so it has an inverse unless it
    /// divides p - 1 or q - 1.
    pub(crate) fn unbalanced_large_exponent() -> Vec<u8> {
        let exponent = BoxedUint::from((1_u64 << 34) + 25);
        from_primes(&prime(512, 3), &prime(1536, 4), &exponent, false).unwrap()
    }

    #[test]
    fn sign_037_an_rsa_private_key_with_a_35_bit_exponent_signs() {
        let der = large_exponent();
        let der = der.as_slice();
        let secret = hold(der).unwrap();
        let digest: [u8; 32] = Sha256::digest(b"SIGN-037").into();
        let signature = secret.sign_sha256(&digest, &mut Counter::new(0)).unwrap();
        assert!(secret.public_key().verify_sha256(&digest, &signature));
        assert!(read_public_key(der).verify_sha256(&digest, &signature));
        let parts = parts(der);
        let public = key(&parts[1], &parts[2]);
        let data = KeyData::decode(&public).unwrap();
        assert_eq!(data.exponent_bits(), 35);
    }

    #[test]
    fn sign_038_modulus_width_holds_unbalanced_primes() {
        let digest: [u8; 32] = Sha256::digest(b"SIGN-038").into();
        for der in [unbalanced(), generate(1024, 1)] {
            let secret = hold_at(&der, PrimeWidth::Modulus).unwrap();
            let signature = secret.sign_sha256(&digest, &mut Counter::new(0)).unwrap();
            assert!(read_public_key(&der).verify_sha256(&digest, &signature));
        }
        let refused = hold_at(&large_exponent(), PrimeWidth::Modulus).err();
        assert_eq!(refused, Some(PrivateKeyError::Exponent));
        // Modulus width reports a large exponent only for a key whose parts agree.
        let refused = hold_at(&broken(&large_exponent(), 6), PrimeWidth::Modulus).err();
        assert_eq!(refused, Some(PrivateKeyError::Parts));
        let neither = unbalanced_large_exponent();
        for width in [PrimeWidth::Half, PrimeWidth::Modulus] {
            let refused = hold_at(&neither, width).err();
            assert_eq!(refused, Some(PrivateKeyError::Unsupported));
        }
    }
}
