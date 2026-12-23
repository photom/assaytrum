//! The signer for keys held in memory. The private key types inside it stay
//! crate-private.

use crate::crypto::ed25519;
use crate::crypto::rsa::secret::{
    PrimeWidth, PrivateKeyData, PrivateKeyError, SecretKey, SignError,
};
use crate::crypto::rsa::{KeyData, PublicKey};
#[cfg(feature = "unstable-dkim2")]
use crate::crypto::{mldsa, nistp384};
use crate::{Algorithm, Signature, Signer, SignerFailure, SignerStatement, SigningRequest};
use rsa::rand_core::{TryCryptoRng, TryRng};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use zeroize::Zeroizing;

/// The library's signer for keys held in memory, which tests and the demo
/// use (SGN-005,
/// [ADR 0071](https://github.com/photom/assaytrum/blob/main/docs/adr/0071-signing-goes-through-a-signer-the-caller-supplies-the-caller-can-have-each-signature-verified-and-the-memory-signer-takes-random-values-from-the-caller.md)).
///
/// It implements [`Signer`]. It implements neither `Debug` nor `Clone`, and it
/// is `Send` and `Sync`
/// ([Concurrency](https://github.com/photom/assaytrum/blob/main/docs/reference/design/concurrency.md#send-and-sync)).
///
/// | Rule | Requirements |
/// |---|---|
/// | It keeps each key under its decoded public key, so it refuses a key it already holds and finds the key of a request's statement in either RSA form | SGN-003, [ADR 0107](https://github.com/photom/assaytrum/blob/main/docs/adr/0107-the-memory-signer-states-an-rsa-key-as-a-subjectpublickeyinfo-and-finds-a-key-by-its-decoded-public-key.md) |
/// | It draws no random number. ML-DSA-44 uses the hedged variant with a random value from the signing caller: the `random` parameter of [`sign_now`](Self::sign_now), or the [`RandomSource`] through the [`Signer`] trait | SGN-005, IO-001 |
/// | It computes the secret number of a P-384 signature from the key and the hash, so the same request gives the same signature | SGN-005, [ADR 0123](https://github.com/photom/assaytrum/blob/main/docs/adr/0123-the-memory-signer-makes-the-secret-number-of-a-p-384-signature-from-the-key-and-the-hash.md) |
/// | It blinds each RSA signature with octets from its [`RandomSource`], through [`sign_now`](Self::sign_now) and through the [`Signer`] trait | SGN-005, SEC-003 |
/// | Its keys neither print nor format, and no error holds a byte of a key | SEC-001, SEC-002 |
/// | assaytrum zeroes its own copies of a key, and the stack after each call that works with an Ed25519, P-384 or ML-DSA-44 key. Such a call needs a thread with enough free stack, which its documentation states | SEC-001, [ADR 0122](https://github.com/photom/assaytrum/blob/main/docs/adr/0122-assaytrum-zeroes-the-stack-after-a-cryptography-crate-has-worked-with-an-ed25519-p-384-or-ml-dsa-44-key.md) |
/// | `rsa` can leave parts of an RSA key in memory that it has freed: when a key is added, at each signature, and when the signer is dropped. A signing caller that can't accept that supplies its own [`Signer`] | SEC-001, ADR 0122 |
/// | It doesn't verify its own signatures at run time. Tests do | ADR 0071 |
pub struct MemorySigner {
    /// The RSA keys, each under the SubjectPublicKeyInfo of its modulus and public exponent,
    /// which is also the public key of its statement (ADR 0107).
    rsa: BTreeMap<Vec<u8>, SecretKey>,
    /// The Ed25519 keys, each under its public key.
    ed25519: BTreeMap<[u8; ed25519::KEY_LEN], ed25519::SecretKey>,
    /// The P-384 keys, each under the 97 octets of its public key.
    #[cfg(feature = "unstable-dkim2")]
    nistp384: BTreeMap<Vec<u8>, nistp384::SecretKey>,
    /// The ML-DSA-44 keys, each under the 1,312 octets of its public key.
    #[cfg(feature = "unstable-dkim2")]
    mldsa44: BTreeMap<Vec<u8>, mldsa::SecretKey>,
    /// The signing caller's source of random values, for a signer made by
    /// [`with_random`](Self::with_random).
    source: Option<Box<dyn RandomSource>>,
}

/// The fewest bits of the modulus of an RSA key that the signer holds (VAL-402, RFC 8301
/// §3.2).
const RSA_MIN_BITS: u64 = 1_024;

/// The most bits of the modulus of an RSA key that the signer holds (VAL-402).
const RSA_MAX_BITS: u64 = 16_384;

impl MemorySigner {
    /// Makes a signer with no keys.
    ///
    /// It can't sign RSA, which blinds with values from a [`RandomSource`]
    /// (VAL-412, VAL-413). Through the [`Signer`] trait, it can't sign
    /// ML-DSA-44 either, which needs a random value (VAL-412).
    ///
    /// Requirements: SGN-005.
    #[expect(
        clippy::new_without_default,
        reason = "a default signer would hide whether it has a source for RSA and ML-DSA-44"
    )]
    pub fn new() -> MemorySigner {
        MemorySigner {
            rsa: BTreeMap::new(),
            ed25519: BTreeMap::new(),
            #[cfg(feature = "unstable-dkim2")]
            nistp384: BTreeMap::new(),
            #[cfg(feature = "unstable-dkim2")]
            mldsa44: BTreeMap::new(),
            source: None,
        }
    }

    /// Makes a signer with no keys that blinds RSA signatures, and signs
    /// ML-DSA-44 through the [`Signer`] trait, with random values from
    /// `source`.
    ///
    /// The signer can't tell a source that repeats its output from a random
    /// one, so this function has no rule to check. [`RandomSource`] says what
    /// a source has to give.
    ///
    /// # Parameters
    ///
    /// - `source`: the signing caller's source of random values for RSA and
    ///   ML-DSA-44.
    ///
    /// Requirements: SGN-005, SEC-003, IO-001.
    pub fn with_random(source: Box<dyn RandomSource>) -> MemorySigner {
        let mut signer = MemorySigner::new();
        signer.source = Some(source);
        signer
    }

    /// Adds an RSA private key, and gives its statement, whose public key is
    /// a SubjectPublicKeyInfo in DER (RFC 5280 §4.1): the form of the `p=`
    /// that the procedure of RFC 6376 Appendix C makes
    /// ([ADR 0107](https://github.com/photom/assaytrum/blob/main/docs/adr/0107-the-memory-signer-states-an-rsa-key-as-a-subjectpublickeyinfo-and-finds-a-key-by-its-decoded-public-key.md)).
    ///
    /// It reads the DER first, then checks the size of the modulus (VAL-402)
    /// and the shape of the parts (VAL-401) before any arithmetic with the
    /// key. If `width` holds the key, it checks that the parts agree
    /// (VAL-401). If not, it checks the key once at the other width, which it
    /// then drops, and gives the code of `width` only for a key whose parts
    /// agree (VAL-406, VAL-407). A key that neither width holds gets
    /// `key.rsa_unsupported` (VAL-408). It never chooses the width from the
    /// sizes of the primes
    /// ([ADR 0072](https://github.com/photom/assaytrum/blob/main/docs/adr/0072-the-signing-caller-chooses-how-wide-the-memory-signer-holds-the-primes-of-an-rsa-key.md)).
    ///
    /// With [`RsaPrimeWidth::Half`] the public exponent has no limit, and with
    /// [`RsaPrimeWidth::Modulus`] it is at most 2^33 − 1 (VAL-407). A key
    /// whose exponent has more than 32 bits signs, but assaytrum's own verification refuses its
    /// signatures at the default `rsa_exponent_bits` of 32, which a verifying
    /// caller can set from 2 to 16,384 bits
    /// ([ADR 0043](https://github.com/photom/assaytrum/blob/main/docs/adr/0043-rsa-public-exponents-have-a-size-limit-in-dkim-and-must-be-65537-in-dkim2.md)).
    ///
    /// # Parameters
    ///
    /// - `der`: an RSAPrivateKey in DER (RFC 8017 Appendix A.1.2). The signer
    ///   copies it, and the signing caller zeroes its own copy.
    /// - `width`: how wide the signer holds the primes and CRT exponents of
    ///   the key. [`RsaPrimeWidth::Half`], the default, takes any public
    ///   exponent. [`RsaPrimeWidth::Modulus`] takes primes of any size.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-401 | `der` | Decodes as an RSAPrivateKey with two primes whose parts agree: an odd modulus, an odd public exponent from 3 below it, no other part longer than the modulus, and the parts of RFC 8017 §3.2 and Appendix A.1.2 | [`key.invalid`](KeyError::Invalid) | SGN-005, RFC 8017 §3.1, RFC 8017 §3.2, RFC 8017 Appendix A.1.2 | API-401 |
    /// | VAL-402 | `der` | The modulus has from 1,024 to 16,384 bits | [`key.rsa_size`](KeyError::RsaSize) | DKS-001, RFC 8301 §3.2 | API-402 |
    /// | VAL-406 | `der`, `width` | With [`Half`](RsaPrimeWidth::Half), each prime has at most half the bits of the modulus, rounded up | [`key.rsa_primes`](KeyError::RsaPrimes), for a key whose parts agree at modulus width | SGN-005, ADR 0072 | API-406 |
    /// | VAL-407 | `der`, `width` | With [`Modulus`](RsaPrimeWidth::Modulus), the public exponent is at most 2^33 − 1 | [`key.rsa_exponent`](KeyError::RsaExponent), for a key whose parts agree at half width | SGN-005, ADR 0072 | API-407 |
    /// | VAL-408 | `der` | Some width holds the key: no key has both a prime of more than half the bits of the modulus and a public exponent above 2^33 − 1 | [`key.rsa_unsupported`](KeyError::RsaUnsupported) | SGN-005, ADR 0072 | API-408 |
    /// | VAL-403 | `der` | The signer holds no key with the same public key | [`key.duplicate`](KeyError::Duplicate) | SGN-005 | API-403 |
    ///
    /// Requirements: SGN-005, SEC-001.
    pub fn add_rsa_key(
        &mut self,
        der: &[u8],
        width: RsaPrimeWidth,
    ) -> Result<SignerStatement, KeyError> {
        let data = match PrivateKeyData::decode(der) {
            Ok(data) => data,
            Err(error) => return Err(KeyError::of_rsa(error)),
        };
        // The arithmetic of the checks below grows with the modulus.
        if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&data.modulus_bits()) {
            return Err(KeyError::RsaSize);
        }
        let width = match width {
            RsaPrimeWidth::Half => PrimeWidth::Half,
            RsaPrimeWidth::Modulus => PrimeWidth::Modulus,
        };
        let key = match SecretKey::new(&data, width) {
            Ok(key) => key,
            Err(error) => return Err(KeyError::of_rsa(error)),
        };
        // `rsa` encodes the modulus and exponent of every key whose parts agree, so this is
        // impossible, and it gives the error of such a key (ADR 0004).
        let Some(public) = key.public_key().subject_public_key_info() else {
            return Err(KeyError::Invalid);
        };
        match self.rsa.entry(public) {
            Entry::Occupied(_) => Err(KeyError::Duplicate),
            Entry::Vacant(slot) => {
                let statement = SignerStatement::new(Algorithm::RsaSha256, slot.key().clone());
                slot.insert(key);
                Ok(statement)
            }
        }
    }

    /// Adds an Ed25519 private key, and gives its statement, whose public key
    /// has 32 octets (RFC 8032 §5.1.5).
    ///
    /// The type takes exactly 32 octets, so no other rule applies.
    ///
    /// # Parameters
    ///
    /// - `key`: a private key (RFC 8032 §5.1.5). The signer copies it, and the
    ///   signing caller zeroes its own copy.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-404 | `key` | The signer holds no key with the same public key | [`key.duplicate`](KeyError::Duplicate) | SGN-005 | API-404 |
    ///
    /// # Stack
    ///
    /// The call needs 64 KiB of free stack, because it zeroes the stack that
    /// it has worked on
    /// ([ADR 0122](https://github.com/photom/assaytrum/blob/main/docs/adr/0122-assaytrum-zeroes-the-stack-after-a-cryptography-crate-has-worked-with-an-ed25519-p-384-or-ml-dsa-44-key.md)).
    /// A thread with less overflows its stack, which ends the process. The
    /// call returns no error for it.
    ///
    /// Requirements: SGN-005, SEC-001.
    pub fn add_ed25519_key(&mut self, key: &[u8; 32]) -> Result<SignerStatement, KeyError> {
        let secret = ed25519::SecretKey::from_bytes(key);
        let public = secret.public_key().to_bytes();
        match self.ed25519.entry(public) {
            Entry::Occupied(_) => Err(KeyError::Duplicate),
            Entry::Vacant(slot) => {
                slot.insert(secret);
                let statement = SignerStatement::new(Algorithm::Ed25519Sha256, public.to_vec());
                Ok(statement)
            }
        }
    }

    /// Adds a P-384 private key, and gives its statement, whose public key has
    /// 97 octets: 0x04, then x and y of 48 octets each (dns-04 §4.2). Available
    /// with the `unstable-dkim2` feature.
    ///
    /// # Parameters
    ///
    /// - `key`: a private key, the d of FIPS 186-5 §6.2.1, as a big-endian
    ///   number. The signer copies it, and the signing caller zeroes its own
    ///   copy.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-416 | `key` | It holds a number from 1 to n − 1, where n is the order of the base point of P-384 | [`key.invalid`](KeyError::Invalid) | SGN-005, FIPS 186-5 §6.2.1 | API-416 |
    /// | VAL-417 | `key` | The signer holds no key with the same public key | [`key.duplicate`](KeyError::Duplicate) | SGN-005 | API-417 |
    ///
    /// # Stack
    ///
    /// The call needs 64 KiB of free stack, because it zeroes the stack that
    /// it has worked on
    /// ([ADR 0122](https://github.com/photom/assaytrum/blob/main/docs/adr/0122-assaytrum-zeroes-the-stack-after-a-cryptography-crate-has-worked-with-an-ed25519-p-384-or-ml-dsa-44-key.md)).
    /// A thread with less overflows its stack, which ends the process. The
    /// call returns no error for it.
    ///
    /// Requirements: SGN-005, SEC-001, DK2-009.
    #[cfg(feature = "unstable-dkim2")]
    pub fn add_nistp384_key(&mut self, key: &[u8; 48]) -> Result<SignerStatement, KeyError> {
        let Some((secret, public)) = nistp384::SecretKey::from_bytes(key) else {
            return Err(KeyError::Invalid);
        };
        match self.nistp384.entry(public.to_bytes()) {
            Entry::Occupied(_) => Err(KeyError::Duplicate),
            Entry::Vacant(slot) => {
                let public = slot.key().clone();
                slot.insert(secret);
                Ok(SignerStatement::new(Algorithm::Nistp384Sha384, public))
            }
        }
    }

    /// Adds an ML-DSA-44 key pair made from a seed, and gives its statement,
    /// whose public key has 1,312 octets (dns-04 §4.2). Available with the
    /// `unstable-dkim2` feature.
    ///
    /// # Parameters
    ///
    /// - `seed`: a seed for the ML-DSA-44 key pair (FIPS 204 Algorithm 6). The
    ///   signer makes the key from it, and the signing caller zeroes its own
    ///   copy.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-405 | `seed` | The signer holds no key with the same public key | [`key.duplicate`](KeyError::Duplicate) | SGN-005 | API-405 |
    ///
    /// # Stack
    ///
    /// The call needs 576 KiB of free stack, because it zeroes the stack that
    /// it has worked on
    /// ([ADR 0122](https://github.com/photom/assaytrum/blob/main/docs/adr/0122-assaytrum-zeroes-the-stack-after-a-cryptography-crate-has-worked-with-an-ed25519-p-384-or-ml-dsa-44-key.md)).
    /// A thread with less overflows its stack, which ends the process. The
    /// call returns no error for it.
    ///
    /// Requirements: SGN-005, SEC-001, DK2-009.
    #[cfg(feature = "unstable-dkim2")]
    pub fn add_mldsa44_key(&mut self, seed: &[u8; 32]) -> Result<SignerStatement, KeyError> {
        let secret = mldsa::SecretKey::from_seed(seed);
        let public = secret.public_key().to_bytes().to_vec();
        match self.mldsa44.entry(public) {
            Entry::Occupied(_) => Err(KeyError::Duplicate),
            Entry::Vacant(slot) => {
                let statement = SignerStatement::new(Algorithm::Mldsa44, slot.key().clone());
                slot.insert(secret);
                Ok(statement)
            }
        }
    }

    /// Signs a request at once, with the random value of ML-DSA-44 as a
    /// parameter.
    ///
    /// [`Signer::sign`] does the same through the trait, and takes the random
    /// value from the signer's [`RandomSource`]. RSA takes its blinding values
    /// from the signer's [`RandomSource`] in both. A broken rule gives a
    /// [`SignerFailure`] whose description names the code, so the signing
    /// caller can hand it to the signing as it is (SGN-004).
    ///
    /// # Parameters
    ///
    /// - `request`: a signing request from a signing.
    /// - `random`: for `Mldsa44`, the random value of the hedged variant
    ///   (draft-12 §3.5). `None` for the other algorithms.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-410 | `request` | The signer holds the key of the request's statement | `signer.key_unknown`, in a [`SignerFailure`] | SGN-005 | API-410 |
    /// | VAL-411 | `random` | `Some` when the algorithm is `Mldsa44`, and `None` otherwise | `signer.random_mismatch`, in a [`SignerFailure`] | SGN-005 | API-411 |
    /// | VAL-414 | `request` | The data of an `RsaSha256` or `Ed25519Sha256` request has 32 octets, the size of a SHA-256 hash, and that of a `Nistp384Sha384` request has 48 octets, the size of a SHA-384 hash | `signer.data_size`, in a [`SignerFailure`] | SGN-002, SGN-005 | API-414 |
    /// | VAL-413 | The signer | An `RsaSha256` request needs a [`RandomSource`] whose `fill` succeeds | `signer.random_unavailable`, in a [`SignerFailure`] | SGN-005, SEC-003 | API-413 |
    /// | VAL-415 | The key | It gives a signature. An RSA key gives none when `rsa` refuses the private operation or its result, a P-384 key when r or s of FIPS 186-5 §6.4.1 is 0, and an ML-DSA-44 key when the signing loop reaches the limit that FIPS 204 Appendix C allows | `signer.key_failed`, in a [`SignerFailure`] | SGN-004, SGN-005 | API-415 |
    ///
    /// It checks the rules in the order of the table, and gives the first that
    /// a request breaks.
    ///
    /// # Stack
    ///
    /// The call zeroes the stack that it has worked on, except for RSA
    /// ([ADR 0122](https://github.com/photom/assaytrum/blob/main/docs/adr/0122-assaytrum-zeroes-the-stack-after-a-cryptography-crate-has-worked-with-an-ed25519-p-384-or-ml-dsa-44-key.md)).
    /// It needs 64 KiB of free stack for `Ed25519Sha256` and
    /// `Nistp384Sha384`, and 384 KiB for `Mldsa44`. A thread with less
    /// overflows its stack, which ends the process. The call returns no error
    /// for it.
    ///
    /// Requirements: SGN-005, SEC-001.
    pub fn sign_now(
        &self,
        request: &SigningRequest,
        random: Option<&[u8; 32]>,
    ) -> Result<Signature, SignerFailure> {
        let public = request.statement.public_key.as_slice();
        match request.statement.algorithm {
            Algorithm::RsaSha256 => {
                let Some(key) = self.rsa_key(public) else {
                    return Err(key_unknown());
                };
                self.sign_rsa(key, hash_of(request, random)?)
            }
            Algorithm::Ed25519Sha256 => {
                let Some(key) = self.ed25519.get(public) else {
                    return Err(key_unknown());
                };
                let hash: &[u8; 32] = hash_of(request, random)?;
                let signature = key.sign(hash);
                Ok(Signature::new(signature.to_vec()))
            }
            #[cfg(feature = "unstable-dkim2")]
            Algorithm::Nistp384Sha384 => {
                let Some(key) = self.nistp384.get(public) else {
                    return Err(key_unknown());
                };
                match key.sign_sha384(hash_of(request, random)?) {
                    Some(signature) => Ok(Signature::new(signature.to_vec())),
                    None => Err(key_failed()),
                }
            }
            #[cfg(feature = "unstable-dkim2")]
            Algorithm::Mldsa44 => {
                let Some(key) = self.mldsa44.get(public) else {
                    return Err(key_unknown());
                };
                let Some(random) = random else {
                    let message = "an mldsa44 request needs a random value";
                    return Err(failure("signer.random_mismatch", message));
                };
                match key.sign(&request.data, random) {
                    Some(signature) => Ok(Signature::new(signature.to_vec())),
                    None => Err(key_failed()),
                }
            }
        }
    }

    /// The RSA key whose public key `public` holds, as an RSAPublicKey or a
    /// SubjectPublicKeyInfo (ADR 0107).
    fn rsa_key(&self, public: &[u8]) -> Option<&SecretKey> {
        let Ok(data) = KeyData::decode(public) else {
            return None;
        };
        // The signer holds no key of another size, and the arithmetic below grows with the
        // modulus.
        if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&data.modulus_bits()) {
            return None;
        }
        let public = PublicKey::new(&data)?.subject_public_key_info()?;
        self.rsa.get(&public)
    }

    /// The ML-DSA-44 signature that `request` asks for, with a random value of
    /// the source (VAL-410, VAL-412, VAL-415).
    #[cfg(feature = "unstable-dkim2")]
    fn sign_mldsa44(&self, request: &SigningRequest) -> Result<Signature, SignerFailure> {
        // The rule for the key comes before the one for the source.
        if !self.mldsa44.contains_key(&request.statement.public_key) {
            return Err(key_unknown());
        }
        let Some(source) = &self.source else {
            let message =
                "the signer has no RandomSource, which an mldsa44 request through the trait needs";
            return Err(failure("signer.random_unavailable", message));
        };
        let mut random = Zeroizing::new([0; 32]);
        match source.fill(&mut random) {
            Ok(()) => self.sign_now(request, Some(&random)),
            Err(error) => Err(failure("signer.random_unavailable", &error.description)),
        }
    }

    /// The RSASSA-PKCS1-v1_5 signature of `hash` by `key`, blinded with octets
    /// of the source (VAL-413, VAL-415).
    fn sign_rsa(&self, key: &SecretKey, hash: &[u8; 32]) -> Result<Signature, SignerFailure> {
        let Some(source) = &self.source else {
            let message = "the signer has no RandomSource, which an rsa-sha256 request needs";
            return Err(failure("signer.random_unavailable", message));
        };
        let mut octets = SourceOctets {
            source: source.as_ref(),
            failure: String::new(),
        };
        match key.sign_sha256(hash, &mut octets) {
            Ok(signature) => Ok(Signature::new(signature)),
            Err(SignError::Random) => Err(failure("signer.random_unavailable", &octets.failure)),
            Err(SignError::Key) => Err(key_failed()),
        }
    }
}

/// The hash of `LEN` octets that `request` asks to sign, a SHA-256 or SHA-384
/// hash, for an algorithm that takes no random value (VAL-411, VAL-414).
fn hash_of<'a, const LEN: usize>(
    request: &'a SigningRequest,
    random: Option<&[u8; 32]>,
) -> Result<&'a [u8; LEN], SignerFailure> {
    if random.is_some() {
        let message = "only an mldsa44 request takes a random value";
        return Err(failure("signer.random_mismatch", message));
    }
    match request.data.as_slice().try_into() {
        Ok(hash) => Ok(hash),
        Err(_) => {
            let octets = request.data.len();
            let bits = LEN * 8;
            let message =
                format!("the data to sign has {octets} octets, not the {LEN} of a SHA-{bits} hash");
            Err(failure("signer.data_size", &message))
        }
    }
}

/// The failure of a broken rule: its code, then `message`.
fn failure(code: &str, message: &str) -> SignerFailure {
    SignerFailure::new(format!("{code}: {message}"))
}

/// The failure of a request for a key that the signer doesn't hold (VAL-410).
fn key_unknown() -> SignerFailure {
    let message = "the signer holds no key with the algorithm and public key of the request";
    failure("signer.key_unknown", message)
}

/// The failure of a key that gave no signature (VAL-415).
fn key_failed() -> SignerFailure {
    failure("signer.key_failed", "the key gave no signature")
}

/// The octets of a [`RandomSource`], as the generator that `rsa` blinds with
/// (ADR 0071).
struct SourceOctets<'a> {
    /// The signing caller's source.
    source: &'a dyn RandomSource,
    /// Why the source failed, which `rsa` doesn't pass on. Empty until then.
    failure: String,
}

impl TryRng for SourceOctets<'_> {
    type Error = SourceFailed;

    fn try_next_u32(&mut self) -> Result<u32, SourceFailed> {
        let mut octets = Zeroizing::new([0; 4]);
        self.try_fill_bytes(octets.as_mut())?;
        Ok(u32::from_le_bytes(*octets))
    }

    fn try_next_u64(&mut self) -> Result<u64, SourceFailed> {
        let mut octets = Zeroizing::new([0; 8]);
        self.try_fill_bytes(octets.as_mut())?;
        Ok(u64::from_le_bytes(*octets))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), SourceFailed> {
        for part in dst.chunks_mut(32) {
            // `rsa` zeroes the octets that it blinds the exponents and primes with, and
            // the adapter does the same with its copy.
            let mut value = Zeroizing::new([0; 32]);
            if let Err(error) = self.source.fill(&mut value) {
                self.failure = error.description;
                return Err(SourceFailed);
            }
            for (to, from) in part.iter_mut().zip(value.iter()) {
                *to = *from;
            }
        }
        Ok(())
    }
}

impl TryCryptoRng for SourceOctets<'_> {}

/// The error of [`SourceOctets`], whose `failure` says why the source failed.
#[derive(Debug)]
struct SourceFailed;

impl core::fmt::Display for SourceFailed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the source of random values failed")
    }
}

impl core::error::Error for SourceFailed {}

impl Signer for MemorySigner {
    /// Signs a request, with a future that is ready at once.
    ///
    /// A broken rule gives a [`SignerFailure`] whose description names the
    /// code.
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-410 | `request` | The signer holds the key of the request's statement | `signer.key_unknown`, in a [`SignerFailure`] | SGN-005 | API-410 |
    /// | VAL-414 | `request` | The data of an `RsaSha256` or `Ed25519Sha256` request has 32 octets, and that of a `Nistp384Sha384` request has 48 | `signer.data_size`, in a [`SignerFailure`] | SGN-002, SGN-005 | API-414 |
    /// | VAL-412 | The signer | An `RsaSha256` or `Mldsa44` request needs a [`RandomSource`] whose `fill` succeeds | `signer.random_unavailable`, in a [`SignerFailure`] | SGN-005, SEC-003, IO-001 | API-412, API-413 |
    /// | VAL-415 | The key | It gives a signature, as for [`sign_now`](MemorySigner::sign_now) | `signer.key_failed`, in a [`SignerFailure`] | SGN-004, SGN-005 | API-415 |
    ///
    /// The thread that polls the future needs as much free stack as
    /// [`sign_now`](MemorySigner::sign_now) does.
    async fn sign(&self, request: SigningRequest) -> Result<Signature, SignerFailure> {
        match request.statement.algorithm {
            Algorithm::RsaSha256 | Algorithm::Ed25519Sha256 => self.sign_now(&request, None),
            #[cfg(feature = "unstable-dkim2")]
            Algorithm::Nistp384Sha384 => self.sign_now(&request, None),
            #[cfg(feature = "unstable-dkim2")]
            Algorithm::Mldsa44 => self.sign_mldsa44(&request),
        }
    }
}

/// The signing caller's source of random values, for blinding RSA signatures
/// and for ML-DSA-44 signing through the [`Signer`] trait (SGN-005, SEC-003,
/// IO-001).
///
/// Its octets must be random. RSA blinding draws until a value works, so a
/// source that gives the same octets each time can keep an RSA signature from
/// finishing. A test that needs repeatable values uses a source whose output
/// varies, such as a counter or a generator started from a fixed seed, never a
/// constant value.
///
/// The trait requires `Send` and `Sync`, so a [`MemorySigner`] that holds one
/// stays `Send` and `Sync`.
pub trait RandomSource: Send + Sync {
    /// Writes 32 random octets into `value`. An RSA signature calls it as
    /// often as blinding needs octets.
    ///
    /// The signing caller implements it, and a failure stops that signature
    /// with `signer.random_unavailable` (VAL-412, VAL-413).
    fn fill(&self, value: &mut [u8; 32]) -> Result<(), RandomFailure>;
}

/// Why a [`RandomSource`] gave no value (SGN-005).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RandomFailure {
    /// Why the source gave no value.
    pub description: String,
}

impl RandomFailure {
    /// Makes a failure of a [`RandomSource`].
    ///
    /// # Parameters
    ///
    /// - `description`: text for the signing caller's logs.
    ///
    /// Requirements: SGN-005.
    pub fn new(description: String) -> RandomFailure {
        RandomFailure { description }
    }
}

/// How wide [`MemorySigner`] holds the primes and CRT exponents of an RSA key
/// ([ADR 0072](https://github.com/photom/assaytrum/blob/main/docs/adr/0072-the-signing-caller-chooses-how-wide-the-memory-signer-holds-the-primes-of-an-rsa-key.md)).
///
/// RFC 8017 §3.2 doesn't require the two primes of a key to have the same
/// number of bits. The width is the signing caller's choice for each key,
/// because the signer never chooses it from the sizes of the secret primes.
///
/// | Width | Primes | Public exponent | Signing |
/// |---|---|---|---|
/// | [`Half`](Self::Half) | Each at most half the bits of the modulus, rounded up (VAL-406) | Any that agrees with the other parts | Faster |
/// | [`Modulus`](Self::Modulus) | Any two that multiply to the modulus | At most 2^33 − 1 (VAL-407) | Slower |
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum RsaPrimeWidth {
    /// Half the bits of the modulus, rounded up, the default. Key
    /// generators usually give each prime that many bits.
    #[default]
    Half,
    /// The bits of the modulus, for a key whose primes differ in size.
    Modulus,
}

/// The error of the methods of [`MemorySigner`] that add a key (SGN-005).
///
/// No error holds a byte of a key (SEC-002).
///
/// | Code | Variant | Given by | Rules | Requirements |
/// |---|---|---|---|---|
/// | `key.invalid` | [`Invalid`](Self::Invalid) | [`MemorySigner::add_rsa_key`], `MemorySigner::add_nistp384_key` | VAL-401, VAL-416 | SGN-005 |
/// | `key.rsa_size` | [`RsaSize`](Self::RsaSize) | [`MemorySigner::add_rsa_key`] | VAL-402 | DKS-001 |
/// | `key.rsa_primes` | [`RsaPrimes`](Self::RsaPrimes) | [`MemorySigner::add_rsa_key`] | VAL-406 | SGN-005 |
/// | `key.rsa_exponent` | [`RsaExponent`](Self::RsaExponent) | [`MemorySigner::add_rsa_key`] | VAL-407 | SGN-005 |
/// | `key.rsa_unsupported` | [`RsaUnsupported`](Self::RsaUnsupported) | [`MemorySigner::add_rsa_key`] | VAL-408 | SGN-005 |
/// | `key.duplicate` | [`Duplicate`](Self::Duplicate) | [`MemorySigner::add_rsa_key`], [`MemorySigner::add_ed25519_key`], `MemorySigner::add_nistp384_key`, `MemorySigner::add_mldsa44_key` | VAL-403 to VAL-405, VAL-417 | SGN-005 |
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyError {
    /// `key.invalid`: key data that doesn't decode, an RSA key whose parts
    /// don't agree (VAL-401), or a number that isn't a P-384 key (VAL-416).
    Invalid,
    /// `key.rsa_size`: an RSA key outside 1,024 to 16,384 bits.
    RsaSize,
    /// `key.rsa_primes`: with [`RsaPrimeWidth::Half`], a valid RSA key with
    /// a prime of more than half the bits of its modulus, rounded up. Its
    /// parts agree, RFC 8017 allows such a key, and
    /// [`RsaPrimeWidth::Modulus`] holds it. `Display` says so.
    RsaPrimes,
    /// `key.rsa_exponent`: with [`RsaPrimeWidth::Modulus`], a valid RSA key
    /// whose public exponent is above 2^33 − 1, which that width can't hold.
    /// Its parts agree, and [`RsaPrimeWidth::Half`] holds it. `Display` says
    /// so.
    RsaExponent,
    /// `key.rsa_unsupported`: an RSA key with both a prime of more than half
    /// the bits of its modulus and a public exponent above 2^33 − 1, which
    /// neither width holds. Without a width that holds it, the signer can't
    /// check whether its parts agree, and `Display` says so.
    RsaUnsupported,
    /// `key.duplicate`: a key the signer already holds.
    Duplicate,
}

impl KeyError {
    /// The error's code, such as `key.duplicate` (STB-001).
    pub fn code(&self) -> &'static str {
        match self {
            KeyError::Invalid => "key.invalid",
            KeyError::RsaSize => "key.rsa_size",
            KeyError::RsaPrimes => "key.rsa_primes",
            KeyError::RsaExponent => "key.rsa_exponent",
            KeyError::RsaUnsupported => "key.rsa_unsupported",
            KeyError::Duplicate => "key.duplicate",
        }
    }

    /// The error for an RSA key that the crate's key types refuse.
    fn of_rsa(error: PrivateKeyError) -> KeyError {
        match error {
            PrivateKeyError::Malformed | PrivateKeyError::Parts => KeyError::Invalid,
            PrivateKeyError::Primes => KeyError::RsaPrimes,
            PrivateKeyError::Exponent => KeyError::RsaExponent,
            PrivateKeyError::Unsupported => KeyError::RsaUnsupported,
        }
    }
}

impl core::fmt::Display for KeyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: ", self.code())?;
        let message = match self {
            KeyError::Invalid => {
                "the key data isn't a private key: an RSA key is an RSAPrivateKey with two primes whose parts agree, and a P-384 key is a number from 1 to n - 1"
            }
            KeyError::RsaSize => {
                "the modulus of the RSA key has fewer than 1,024 or more than 16,384 bits"
            }
            KeyError::RsaPrimes => {
                "a prime of the RSA key has more than half the bits of the modulus, which RFC 8017 allows, and RsaPrimeWidth::Modulus holds it"
            }
            KeyError::RsaExponent => {
                "RsaPrimeWidth::Modulus can't hold a public exponent above 2^33 - 1, and RsaPrimeWidth::Half holds it"
            }
            KeyError::RsaUnsupported => {
                "the RSA key has a prime of more than half the bits of the modulus and a public exponent above 2^33 - 1, and neither RsaPrimeWidth holds it"
            }
            KeyError::Duplicate => "the signer already holds a key with the same public key",
        };
        f.write_str(message)
    }
}

impl std::error::Error for KeyError {}

#[cfg(test)]
mod tests {
    use super::{KeyError, MemorySigner, RandomFailure, RandomSource, RsaPrimeWidth};
    use super::{PrimeWidth, PrivateKeyData, SecretKey, SourceOctets};
    use crate::crypto::ed25519;
    use crate::crypto::ed25519::tests::{VECTORS, hex};
    use crate::crypto::rsa::secret::tests::{
        broken, changed, generate, generate_small, large_exponent, multi_prime, parts, plus,
        unbalanced, unbalanced_large_exponent,
    };
    use crate::crypto::rsa::tests::{RFC_6376, SPKI_HEAD, key};
    use crate::crypto::rsa::{KeyData, KeyForm, PublicKey};
    use crate::crypto::tests::alone;
    #[cfg(feature = "unstable-dkim2")]
    use crate::crypto::{mldsa, nistp384::tests as p384};
    use crate::{
        Algorithm, Answer, Check, CheckOptions, DkimOutcome, DkimResult, DkimSigning, Envelope,
        Kind, Level, Record, Request, RequestId, Signature, Signer as _, SignerFailure,
        SignerStatement, Signing, SigningKind, SigningOptions, SigningOutcome, SigningRequest,
        TraceRead, VerificationTime, base64,
    };
    use rsa::rand_core::TryRng as _;
    use sha2::{Digest as _, Sha256};
    use std::collections::BTreeSet;
    use std::pin::pin;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::task::{Context, Poll, Waker};
    use std::thread::Builder;

    /// The private key of RFC 6376 Appendix C, an RSAPrivateKey.
    const RFC_6376_PRIVATE: &str = concat!(
        "MIICXwIBAAKBgQDwIRP/UC3SBsEmGqZ9ZJW3/DkMoGeLnQg1fWn7/zYtIxN2SnFC",
        "jxOCKG9v3b4jYfcTNh5ijSsq631uBItLa7od+v/RtdC2UzJ1lWT947qR+Rcac2gb",
        "to/NMqJ0fzfVjH4OuKhitdY9tf6mcwGjaNBcWToIMmPSPDdQPNUYckcQ2QIDAQAB",
        "AoGBALmn+XwWk7akvkUlqb+dOxyLB9i5VBVfje89Teolwc9YJT36BGN/l4e0l6QX",
        "/1//6DWUTB3KI6wFcm7TWJcxbS0tcKZX7FsJvUz1SbQnkS54DJck1EZO/BLa5ckJ",
        "gAYIaqlA9C0ZwM6i58lLlPadX/rtHb7pWzeNcZHjKrjM461ZAkEA+itss2nRlmyO",
        "n1/5yDyCluST4dQfO8kAB3toSEVc7DeFeDhnC1mZdjASZNvdHS4gbLIA1hUGEF9m",
        "3hKsGUMMPwJBAPW5v/U+AWTADFCS22t72NUurgzeAbzb1HWMqO4y4+9Hpjk5wvL/",
        "eVYizyuce3/fGke7aRYw/ADKygMJdW8H/OcCQQDz5OQb4j2QDpPZc0Nc4QlbvMsj",
        "7p7otWRO5xRa6SzXqqV3+F0VpqvDmshEBkoCydaYwc2o6WQ5EBmExeV8124XAkEA",
        "qZzGsIxVP+sEVRWZmW6KNFSdVUpk3qzK0Tz/WjQMe5z0UunY9Ax9/4PVhp/j61bf",
        "eAYXunajbBSOLlx4D+TunwJBANkPI5S9iylsbLs6NkaMHV6k5ioHBBmgCak95JGX",
        "GMot/L2x0IYyMLAz6oLWh2hm7zwtb0CgOrPo1ke44hFYnfc=",
    );

    /// The error that adding `der` at `width` to a new signer gives.
    fn refused(der: &[u8], width: RsaPrimeWidth) -> KeyError {
        MemorySigner::new().add_rsa_key(der, width).unwrap_err()
    }

    /// API-401, SGN-005, SEC-002 and RFC 8017 §3.2: a key whose parts don't
    /// agree, or with more than two primes, is invalid.
    #[test]
    fn api_401_an_rsa_key_whose_parts_disagree() {
        let der = generate(1024, 1);
        let parts = parts(&der);
        let raised = changed(&parts, 5, &plus(&parts[5], 2));
        for der in [raised, broken(&der, 6), multi_prime(&der)] {
            let error = refused(&der, RsaPrimeWidth::Half);
            assert_eq!(error, KeyError::Invalid);
            assert_eq!(error.code(), "key.invalid");
        }
    }

    /// API-402, DKS-001 and SEC-002: the size of the modulus comes before
    /// its parts, and 16,384 bits pass it.
    #[test]
    fn api_402_rsa_keys_outside_the_size() {
        let der = generate_small(512, 1);
        let mut parts = parts(&der);
        parts[1] = vec![0xff; 2048];
        // An even modulus fails the parts before any arithmetic.
        parts[1][2047] = 0xfe;
        let largest = changed(&parts, 1, &parts[1]);
        assert_eq!(refused(&largest, RsaPrimeWidth::Half), KeyError::Invalid);
        parts[1].insert(0, 1);
        let over = changed(&parts, 1, &parts[1]);
        for der in [broken(&der, 6), der, over] {
            let error = refused(&der, RsaPrimeWidth::Half);
            assert_eq!(error, KeyError::RsaSize);
            assert_eq!(error.code(), "key.rsa_size");
        }
    }

    /// API-403 and SGN-005: an RSA key the signer holds is refused, at
    /// either width.
    #[test]
    fn api_403_an_rsa_key_added_again() {
        let mut signer = MemorySigner::new();
        let der = generate(1024, 2);
        assert!(signer.add_rsa_key(&der, RsaPrimeWidth::Half).is_ok());
        let error = signer
            .add_rsa_key(&der, RsaPrimeWidth::Modulus)
            .unwrap_err();
        assert_eq!(error, KeyError::Duplicate);
        assert_eq!(error.code(), "key.duplicate");
        assert!(
            signer
                .add_rsa_key(&generate(1024, 3), RsaPrimeWidth::Half)
                .is_ok()
        );
    }

    /// API-404 and SGN-005: an Ed25519 key the signer holds is refused.
    #[test]
    fn api_404_an_ed25519_key_added_again() {
        let mut signer = MemorySigner::new();
        assert!(signer.add_ed25519_key(&[7; 32]).is_ok());
        let again = signer.add_ed25519_key(&[7; 32]);
        assert_eq!(again, Err(KeyError::Duplicate));
        assert!(signer.add_ed25519_key(&[8; 32]).is_ok());
    }

    /// API-405 and SGN-005: an ML-DSA-44 key the signer holds is refused.
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn api_405_an_ml_dsa_44_key_added_again() {
        let mut signer = MemorySigner::new();
        assert!(signer.add_mldsa44_key(&[7; 32]).is_ok());
        let again = signer.add_mldsa44_key(&[7; 32]);
        assert_eq!(again, Err(KeyError::Duplicate));
        assert!(signer.add_mldsa44_key(&[8; 32]).is_ok());
    }

    /// API-406 and ADR 0072: half width refuses a valid key with a wide
    /// prime, and modulus width holds it.
    #[test]
    fn api_406_unbalanced_primes() {
        let der = unbalanced();
        let error = refused(&der, RsaPrimeWidth::Half);
        assert_eq!(error, KeyError::RsaPrimes);
        assert_eq!(error.code(), "key.rsa_primes");
        let shown = error.to_string();
        assert!(shown.starts_with("key.rsa_primes: "), "{shown}");
        assert!(shown.contains("RFC 8017 allows"), "{shown}");
        assert!(shown.contains("RsaPrimeWidth::Modulus holds it"), "{shown}");
        let statement = MemorySigner::new().add_rsa_key(&der, RsaPrimeWidth::Modulus);
        assert_eq!(statement.unwrap().algorithm, Algorithm::RsaSha256);
    }

    /// API-407 and ADR 0072: modulus width refuses a valid key with a 35-bit
    /// exponent, and half width holds it.
    #[test]
    fn api_407_a_large_exponent() {
        let der = large_exponent();
        let error = refused(&der, RsaPrimeWidth::Modulus);
        assert_eq!(error, KeyError::RsaExponent);
        assert_eq!(error.code(), "key.rsa_exponent");
        let shown = error.to_string();
        assert!(
            shown.contains("RsaPrimeWidth::Modulus can't hold"),
            "{shown}"
        );
        assert!(shown.contains("RsaPrimeWidth::Half holds it"), "{shown}");
        let statement = MemorySigner::new().add_rsa_key(&der, RsaPrimeWidth::Half);
        assert_eq!(statement.unwrap().algorithm, Algorithm::RsaSha256);
    }

    /// API-408 and ADR 0072: a key that neither width holds.
    #[test]
    fn api_408_a_key_neither_width_holds() {
        let der = unbalanced_large_exponent();
        for width in [RsaPrimeWidth::Half, RsaPrimeWidth::Modulus] {
            let error = refused(&der, width);
            assert_eq!(error, KeyError::RsaUnsupported);
            assert_eq!(error.code(), "key.rsa_unsupported");
            let shown = error.to_string();
            assert!(shown.contains("neither RsaPrimeWidth holds it"), "{shown}");
            assert!(!shown.contains("agree"), "{shown}");
        }
    }

    /// API-409, SGN-003, ADR 0107 and RFC 6376 Appendix C: the statement of
    /// an RSA key holds the `p=` that the appendix publishes for it.
    #[test]
    fn api_409_the_statement_of_an_rsa_key() {
        let der = base64::decode(RFC_6376_PRIVATE.as_bytes()).unwrap();
        let rsa = MemorySigner::new().add_rsa_key(&der, RsaPrimeWidth::Half);
        let published = base64::decode(RFC_6376.as_bytes()).unwrap();
        assert_eq!(
            rsa,
            Ok(SignerStatement::new(Algorithm::RsaSha256, published))
        );
    }

    /// API-409, SGN-003 and RFC 8032 §7.1: the statement of an Ed25519 key
    /// holds the public key that Test 1 gives for it.
    #[test]
    fn api_409_the_statement_of_an_ed25519_key() {
        let secret: [u8; 32] = hex(VECTORS[0].secret).try_into().unwrap();
        let statement = MemorySigner::new().add_ed25519_key(&secret);
        let public = hex(VECTORS[0].public);
        assert_eq!(
            statement,
            Ok(SignerStatement::new(Algorithm::Ed25519Sha256, public))
        );
    }

    /// API-409, SGN-003 and DK2-009: the statement of an ML-DSA-44 key holds
    /// the public key of the pair that its seed makes.
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn api_409_the_statement_of_an_ml_dsa_44_key() {
        let statement = MemorySigner::new().add_mldsa44_key(&[3; 32]);
        let public = mldsa::SecretKey::from_seed(&[3; 32]).public_key();
        let public = public.to_bytes().to_vec();
        assert_eq!(public.len(), 1312);
        assert_eq!(
            statement,
            Ok(SignerStatement::new(Algorithm::Mldsa44, public))
        );
    }

    /// API-409, SGN-003 and RFC 6979 Appendix A.2.6: the statement of a P-384
    /// key holds the public key that the appendix gives for it.
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn api_409_the_statement_of_a_p_384_key() {
        let statement = MemorySigner::new().add_nistp384_key(&p384::secret_key());
        let expected = SignerStatement::new(Algorithm::Nistp384Sha384, p384::public_key());
        assert_eq!(statement, Ok(expected));
    }

    /// API-416, SGN-005, SEC-002 and FIPS 186-5 §6.2.1: a P-384 key is a number
    /// from 1 to n - 1.
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn api_416_a_number_that_is_not_a_p_384_key() {
        let mut signer = MemorySigner::new();
        let mut key = p384::order();
        for number in [[0; 48], key, [0xff; 48]] {
            let error = signer.add_nistp384_key(&number).unwrap_err();
            assert_eq!(error, KeyError::Invalid);
            let shown = error.to_string();
            assert!(shown.starts_with("key.invalid: "), "{shown}");
            assert!(shown.ends_with("a number from 1 to n - 1"), "{shown}");
        }
        key[47] -= 1;
        assert!(signer.add_nistp384_key(&key).is_ok());
    }

    /// API-417 and SGN-005: a P-384 key the signer holds is refused.
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn api_417_a_p_384_key_added_again() {
        let mut signer = MemorySigner::new();
        assert!(signer.add_nistp384_key(&[7; 48]).is_ok());
        let again = signer.add_nistp384_key(&[7; 48]);
        assert_eq!(again, Err(KeyError::Duplicate));
        assert!(signer.add_nistp384_key(&[8; 48]).is_ok());
    }

    /// A source whose octets are the SHA-256 of a counter, so that a test gets
    /// the same values on every run (testing rule 9).
    struct Counter(AtomicU64);

    impl RandomSource for Counter {
        fn fill(&self, value: &mut [u8; 32]) -> Result<(), RandomFailure> {
            let count = self.0.fetch_add(1, Ordering::Relaxed);
            *value = Sha256::digest(count.to_be_bytes()).into();
            Ok(())
        }
    }

    /// A source that always fails.
    struct Broken;

    impl RandomSource for Broken {
        fn fill(&self, _value: &mut [u8; 32]) -> Result<(), RandomFailure> {
            Err(RandomFailure::new("no entropy".to_owned()))
        }
    }

    /// A signer whose source counts from `start`.
    fn counting(start: u64) -> MemorySigner {
        MemorySigner::with_random(Box::new(Counter(AtomicU64::new(start))))
    }

    /// A request for a signature of `data` by the key of `statement`.
    fn request(statement: &SignerStatement, data: &[u8]) -> SigningRequest {
        SigningRequest {
            id: RequestId::of(0),
            kind: SigningKind::Dkim,
            statement: statement.clone(),
            domain: "void.test".to_owned(),
            selector: b"sel".to_vec(),
            data: data.to_vec(),
        }
    }

    /// The SHA-256 hash of `data`.
    fn hash(data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }

    /// Whether assaytrum verifies `signature` of `hash` by the RSA key of
    /// `statement`.
    fn verifies(statement: &SignerStatement, hash: &[u8; 32], signature: &[u8]) -> bool {
        let data = KeyData::decode(&statement.public_key).unwrap();
        let key = PublicKey::new(&data).unwrap();
        key.verify_sha256(hash, signature)
    }

    /// What `signer` gives for `request` through the [`Signer`] trait, whose
    /// future is ready at the first poll.
    fn through_the_trait(
        signer: &MemorySigner,
        request: &SigningRequest,
    ) -> Result<Signature, SignerFailure> {
        let mut future = pin!(signer.sign(request.clone()));
        let mut context = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut context) {
            Poll::Ready(signed) => signed,
            Poll::Pending => panic!("the future is ready at once"),
        }
    }

    /// The start of what `signer` says when it refuses `request`, up to the
    /// message.
    fn refused_for(
        signer: &MemorySigner,
        request: &SigningRequest,
        random: Option<&[u8; 32]>,
    ) -> String {
        let description = signer.sign_now(request, random).unwrap_err().description;
        let (code, message) = description.split_once(": ").unwrap();
        assert!(!message.is_empty());
        code.to_owned()
    }

    /// API-410 and SGN-005: a request for a key that the signer doesn't hold, or
    /// whose statement holds no key, is refused before the other rules.
    #[test]
    fn api_410_a_key_the_signer_does_not_hold() {
        let mut signer = counting(0);
        signer.add_ed25519_key(&[7; 32]).unwrap();
        let mut statements = Vec::new();
        statements.push(MemorySigner::new().add_ed25519_key(&[8; 32]).unwrap());
        let rfc = base64::decode(RFC_6376.as_bytes()).unwrap();
        for public in [rfc, key(&[0xff; 60], &[1, 0, 1]), vec![1, 2]] {
            statements.push(SignerStatement::new(Algorithm::RsaSha256, public));
        }
        for statement in statements {
            let request = request(&statement, b"no hash");
            let code = refused_for(&signer, &request, Some(&[9; 32]));
            assert_eq!(code, "signer.key_unknown");
        }
        #[cfg(feature = "unstable-dkim2")]
        {
            for (algorithm, public) in [
                (Algorithm::Nistp384Sha384, p384::public_key()),
                (Algorithm::Mldsa44, vec![0; 1312]),
            ] {
                let request = request(&SignerStatement::new(algorithm, public), b"input");
                let code = refused_for(&signer, &request, None);
                assert_eq!(code, "signer.key_unknown");
                let refused = through_the_trait(&MemorySigner::new(), &request).unwrap_err();
                assert!(refused.description.starts_with("signer.key_unknown: "));
            }
        }
    }

    /// API-411 and SGN-005: ML-DSA-44 needs a random value from the signing
    /// caller, and the other algorithms take none. The signer checks that
    /// before the size of the data.
    #[test]
    fn api_411_a_random_value_for_the_wrong_algorithm() {
        let mut signer = counting(0);
        let ed25519 = signer.add_ed25519_key(&[7; 32]).unwrap();
        let rsa = signer.add_rsa_key(&generate(1024, 1), RsaPrimeWidth::Half);
        for statement in [ed25519, rsa.unwrap()] {
            let request = request(&statement, b"no hash");
            let code = refused_for(&signer, &request, Some(&[9; 32]));
            assert_eq!(code, "signer.random_mismatch");
        }
        #[cfg(feature = "unstable-dkim2")]
        {
            let nistp384 = signer.add_nistp384_key(&[7; 48]).unwrap();
            let code = refused_for(&signer, &request(&nistp384, b"no hash"), Some(&[9; 32]));
            assert_eq!(code, "signer.random_mismatch");
            let mldsa44 = signer.add_mldsa44_key(&[7; 32]).unwrap();
            let code = refused_for(&signer, &request(&mldsa44, b"input"), None);
            assert_eq!(code, "signer.random_mismatch");
        }
    }

    /// API-412, SEC-003 and IO-001: through the trait, ML-DSA-44 takes its
    /// random value from the source, and `sign_now` takes it from the signing
    /// caller and needs no source.
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn api_412_where_an_ml_dsa_44_signature_gets_its_random_value() {
        let mut without = MemorySigner::new();
        let mut broken = MemorySigner::with_random(Box::new(Broken));
        let mut counting = counting(0);
        let statement = without.add_mldsa44_key(&[7; 32]).unwrap();
        broken.add_mldsa44_key(&[7; 32]).unwrap();
        counting.add_mldsa44_key(&[7; 32]).unwrap();
        let request = request(&statement, b"API-412");
        let refused = through_the_trait(&without, &request).unwrap_err();
        assert!(
            refused
                .description
                .starts_with("signer.random_unavailable: ")
        );
        let refused = through_the_trait(&broken, &request).unwrap_err();
        assert_eq!(refused.description, "signer.random_unavailable: no entropy");
        let signed = through_the_trait(&counting, &request).unwrap();
        assert_eq!(signed.bytes.len(), 2420);
        let first = hash(&0_u64.to_be_bytes());
        assert_eq!(without.sign_now(&request, Some(&first)), Ok(signed));
    }

    /// API-413, SGN-005 and SEC-003: an RSA request stops without a source,
    /// and when the source fails, with the text of the source.
    #[test]
    fn api_413_an_rsa_signature_needs_a_source_that_works() {
        let der = generate(2048, 1);
        let mut without = MemorySigner::new();
        let mut broken = MemorySigner::with_random(Box::new(Broken));
        let statement = without.add_rsa_key(&der, RsaPrimeWidth::Half).unwrap();
        broken.add_rsa_key(&der, RsaPrimeWidth::Half).unwrap();
        let request = request(&statement, &hash(b"API-413"));
        let code = refused_for(&without, &request, None);
        assert_eq!(code, "signer.random_unavailable");
        let refused = through_the_trait(&without, &request).unwrap_err();
        assert!(
            refused
                .description
                .starts_with("signer.random_unavailable: ")
        );
        for signed in [
            broken.sign_now(&request, None),
            through_the_trait(&broken, &request),
        ] {
            let refused = signed.unwrap_err().description;
            assert_eq!(refused, "signer.random_unavailable: no entropy");
        }
    }

    /// API-414, SGN-002 and SGN-005: RSA and Ed25519 sign a SHA-256 hash and
    /// P-384 a SHA-384 hash, so data of another size is refused, before the
    /// source is asked.
    #[test]
    fn api_414_data_that_is_not_a_hash() {
        let mut signer = MemorySigner::with_random(Box::new(Broken));
        let ed25519 = signer.add_ed25519_key(&[7; 32]).unwrap();
        let rsa = signer.add_rsa_key(&generate(1024, 1), RsaPrimeWidth::Half);
        for statement in [ed25519, rsa.unwrap()] {
            for size in [0, 31, 33] {
                let request = request(&statement, &vec![9; size]);
                let description = signer.sign_now(&request, None).unwrap_err().description;
                assert!(description.starts_with("signer.data_size: "));
                assert!(description.contains(&format!(" {size} octets")));
            }
        }
        #[cfg(feature = "unstable-dkim2")]
        {
            let nistp384 = signer.add_nistp384_key(&[7; 48]).unwrap();
            for size in [0, 32, 47, 49] {
                let request = request(&nistp384, &vec![9; size]);
                let description = signer.sign_now(&request, None).unwrap_err().description;
                let message = format!("has {size} octets, not the 48 of a SHA-384 hash");
                assert!(description.starts_with("signer.data_size: "));
                assert!(description.ends_with(&message), "{description}");
            }
        }
    }

    /// API-415, SGN-004 and SGN-005: an RSA key whose private operation gives
    /// no signature. A modulus of 480 bits is too short for the DigestInfo of
    /// SHA-256 (RFC 8017 §9.2). `add_rsa_key` refuses such a key, so the test
    /// hands it to the RSA signing itself.
    #[test]
    fn api_415_a_key_that_gives_no_signature() {
        let der = generate_small(480, 1);
        let data = PrivateKeyData::decode(&der).unwrap();
        let key = SecretKey::new(&data, PrimeWidth::Half).unwrap();
        let hash = hash(b"API-415");
        let failure = counting(0).sign_rsa(&key, &hash).unwrap_err();
        assert!(failure.description.starts_with("signer.key_failed: "));
    }

    /// SIGN-010, SGN-005 and draft-12 §3.5: two random values give two
    /// ML-DSA-44 signatures of the same input, and both verify.
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn sign_010_two_random_values_give_two_ml_dsa_44_signatures() {
        let mut signer = MemorySigner::new();
        let statement = signer.add_mldsa44_key(&[7; 32]).unwrap();
        let request = request(&statement, b"SIGN-010");
        let first = signer.sign_now(&request, Some(&[1; 32])).unwrap().bytes;
        let second = signer.sign_now(&request, Some(&[2; 32])).unwrap().bytes;
        assert_ne!(first, second);
        let public = mldsa::PublicKey::from_bytes(&statement.public_key).unwrap();
        assert!(public.verify(b"SIGN-010", &first));
        assert!(public.verify(b"SIGN-010", &second));
    }

    /// The message of SIGN-011 and SIGN-019.
    const MESSAGE: &[u8] = b"From: a@void.test\r\nSubject: Hi\r\n\r\nHello\r\n";

    /// DKIM signing for `void.test` and `sel` with the key of `statement`.
    fn entry(statement: SignerStatement) -> DkimSigning {
        DkimSigning::new("void.test".to_owned(), b"sel".to_vec(), statement)
    }

    /// The signing of `message` with `entry` at the full trace level, once
    /// `signer` has answered.
    fn answered(signer: &MemorySigner, entry: DkimSigning, message: &[u8]) -> Signing {
        let mut options = SigningOptions::new(VerificationTime::from_unix_seconds(0).unwrap());
        options.dkim.push(entry);
        options.trace_level = Level::Full;
        let mut signing = Signing::new(options).unwrap();
        signing.whole_message(message).unwrap();
        for request in signing.take_requests() {
            let answer = through_the_trait(signer, &request);
            signing.answer(request.id, answer).unwrap();
        }
        signing
    }

    /// The whole trace that `read` holds, given the buffer it was read into.
    fn text(buffer: &[u8], read: TraceRead) -> &str {
        assert!(read.complete);
        str::from_utf8(&buffer[..read.written]).unwrap()
    }

    /// The DKIM results of `message` behind the field that `signing` wrote, and
    /// the full trace of the check. The key record of `sel` holds the Ed25519
    /// key `public`, and no other name has a record.
    fn checked(signing: &mut Signing, message: &[u8], public: &[u8]) -> (Vec<DkimResult>, String) {
        let results = signing.take_results().unwrap();
        let Some(SigningOutcome::Written(fields)) = results.dkim else {
            panic!("a field: {results:?}");
        };
        let field = [fields[0].name().as_bytes(), b":", fields[0].value()].concat();
        let time = VerificationTime::from_unix_seconds(0).unwrap();
        let mut options = CheckOptions::new(vec![Kind::Dkim], time);
        options.trace_level = Level::Full;
        let mut check = Check::new(options).unwrap();
        check.envelope(Envelope::default()).unwrap();
        let signed = [field.as_slice(), b"\r\n", message].concat();
        check.whole_message(&signed).unwrap();
        let mut record = b"v=DKIM1; k=ed25519; p=".to_vec();
        base64::encode(public, &mut record);
        for request in check.take_requests() {
            let Request::Question(question) = request else {
                panic!("a DNS question");
            };
            let answer = match question.name.as_slice() {
                b"sel._domainkey.void.test" => {
                    Answer::Records(vec![Record::Txt(vec![record.clone()])])
                }
                _ => Answer::NoRecords,
            };
            check.answer(question.id, answer).unwrap();
        }
        let results = check.take_results().unwrap().dkim.unwrap();
        let mut trace = vec![0; 1 << 20];
        let read = check.read_trace(&mut trace).unwrap();
        (results.signatures, text(&trace, read).to_owned())
    }

    /// SIGN-011, SGN-005 and DKS-001: assaytrum verifies a message that the
    /// memory signer signed.
    #[test]
    fn sign_011_a_check_verifies_what_the_signer_signed() {
        let mut signer = MemorySigner::new();
        let statement = signer.add_ed25519_key(&[7; 32]).unwrap();
        let public = statement.public_key.clone();
        let mut signing = answered(&signer, entry(statement), MESSAGE);
        let (results, _) = checked(&mut signing, MESSAGE, &public);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].outcome, DkimOutcome::Success);
    }

    /// SIGN-015, DKS-006, HCN-004 and RFC 6376 §5.4: a signature that covers the
    /// DKIM-Signature field of another signer verifies, and no name in its `h=`
    /// reaches its own field.
    #[test]
    fn sign_015_a_signature_over_an_older_one_verifies() {
        let older = b"DKIM-Signature: v=1; a=ed25519-sha256; d=void.test; s=older; h=from; bh=YWJj; b=YWJj\r\n";
        let message = [older.as_slice(), MESSAGE].concat();
        let mut signer = MemorySigner::new();
        let statement = signer.add_ed25519_key(&[7; 32]).unwrap();
        let public = statement.public_key.clone();
        let mut entry = entry(statement);
        entry.headers = vec!["From".to_owned(), "DKIM-Signature".to_owned()];
        entry.oversign = vec!["From".to_owned()];
        let mut signing = answered(&signer, entry, &message);
        let (results, trace) = checked(&mut signing, &message, &public);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].outcome, DkimOutcome::Success);
        assert!(trace.contains("h=from:from:dkim-signature;"), "{trace}");
        assert!(trace.contains(r#""instance":1,"field":{"text":"dkim-signature:v=1; a=ed25519-sha256; d=void.test; s=older;"#));
        assert!(!trace.contains("own_field"));
    }

    /// `octets` in hex, in base64 and as the numbers that `Debug` prints.
    fn written(octets: &[u8]) -> [String; 3] {
        let mut hex = String::new();
        for octet in octets {
            hex.push_str(&format!("{octet:02x}"));
        }
        let mut encoded = Vec::new();
        base64::encode(octets, &mut encoded);
        let numbers = format!("{octets:?}");
        let numbers = numbers.trim_matches(['[', ']']).to_owned();
        [hex, String::from_utf8(encoded).unwrap(), numbers]
    }

    /// Whether `text` holds 12 octets of `secret` in a row, raw or in a form of
    /// `written`.
    fn holds(text: &str, secret: &[u8]) -> bool {
        let lower = text.to_lowercase();
        let runs: BTreeSet<&[u8]> = text.as_bytes().windows(12).collect();
        for octets in secret.windows(12) {
            let [hex, encoded, numbers] = written(octets);
            if runs.contains(octets) || lower.contains(&hex) {
                return true;
            }
            if text.contains(&encoded) || text.contains(&numbers) {
                return true;
            }
        }
        false
    }

    /// SIGN-019, SEC-002, SGN-003 and TRC-006: neither the full trace of a
    /// signing nor the error for a refused key holds the private key.
    #[test]
    fn sign_019_no_trace_and_no_error_holds_the_private_key() {
        let der = generate(2048, 1);
        let mut signer = counting(0);
        let statement = signer.add_rsa_key(&der, RsaPrimeWidth::Half).unwrap();
        let mut signing = answered(&signer, entry(statement), MESSAGE);
        assert!(signing.take_results().is_ok());
        let mut trace = vec![0; 1 << 20];
        let read = signing.read_trace(&mut trace).unwrap();
        let trace = text(&trace, read);
        assert!(trace.contains("dkim.sign.signature"));
        for part in &parts(&der)[3..] {
            assert!(!holds(trace, part));
            for text in written(part) {
                assert!(holds(&text, part));
            }
        }
        let small = generate_small(512, 1);
        let error = signer.add_rsa_key(&small, RsaPrimeWidth::Half);
        let error = error.unwrap_err();
        let texts = format!("{error} {error:?}");
        for part in &parts(&small)[3..] {
            assert!(!holds(&texts, part));
        }
    }

    /// SIGN-032, SGN-005 and SEC-003: the blinding values don't reach an RSA
    /// signature (RFC 8017 §8 and §9.2).
    #[test]
    fn sign_032_an_rsa_signature_does_not_depend_on_the_source() {
        let der = generate(2048, 1);
        let hash = hash(b"SIGN-032");
        let mut signatures = Vec::new();
        for start in [0, 1000] {
            let mut signer = counting(start);
            let statement = signer.add_rsa_key(&der, RsaPrimeWidth::Half).unwrap();
            let signature = signer.sign_now(&request(&statement, &hash), None);
            let signature = signature.unwrap().bytes;
            assert!(verifies(&statement, &hash, &signature));
            signatures.push(signature);
        }
        assert_eq!(signatures[0], signatures[1]);
    }

    /// SIGN-071, SGN-003, SGN-005 and ADR 0107: the signer finds an RSA key by
    /// either form of its public key, and an Ed25519 key signs the hash.
    #[test]
    fn sign_071_each_form_of_a_public_key_finds_its_key() {
        let mut signer = counting(0);
        let hash = hash(b"SIGN-071");
        let info = signer.add_rsa_key(&generate(1024, 1), RsaPrimeWidth::Half);
        let info = info.unwrap();
        // The RSAPublicKey is the content of the BIT STRING of the SubjectPublicKeyInfo.
        let inner = info.public_key[SPKI_HEAD..].to_vec();
        let inner = SignerStatement::new(Algorithm::RsaSha256, inner);
        assert_eq!(
            KeyData::decode(&inner.public_key).unwrap().form(),
            KeyForm::RsaPublicKey
        );
        for statement in [info, inner] {
            let signature = signer.sign_now(&request(&statement, &hash), None);
            assert!(verifies(&statement, &hash, &signature.unwrap().bytes));
        }
        let ed25519 = signer.add_ed25519_key(&[7; 32]).unwrap();
        let signature = signer.sign_now(&request(&ed25519, &hash), None).unwrap();
        let public = ed25519::PublicKey::from_bytes(&ed25519.public_key).unwrap();
        assert!(public.verify(&hash, &signature.bytes));
    }

    /// SIGN-072, SGN-005 and SEC-003: every octet that `rsa` asks for comes from
    /// the source.
    #[test]
    fn sign_072_the_source_fills_every_octet() {
        let source = Counter(AtomicU64::new(0));
        let mut octets = SourceOctets {
            source: &source,
            failure: String::new(),
        };
        let mut filled = [0; 70];
        octets.try_fill_bytes(&mut filled).unwrap();
        let small = octets.try_next_u32().unwrap().to_le_bytes();
        let large = octets.try_next_u64().unwrap().to_le_bytes();
        let mut values = Vec::new();
        for count in 0..5_u64 {
            values.push(hash(&count.to_be_bytes()));
        }
        assert_eq!(filled[..32], values[0]);
        assert_eq!(filled[32..64], values[1]);
        assert_eq!(filled[64..], values[2][..6]);
        assert_eq!(small, values[3][..4]);
        assert_eq!(large, values[4][..8]);
    }

    /// The signer of the stack tests and the statement of its key, which their
    /// threads can't take as arguments.
    static SIGNER: OnceLock<(MemorySigner, SignerStatement)> = OnceLock::new();

    /// Signs a hash with the Ed25519 key of [`SIGNER`].
    fn sign_a_hash() {
        let (signer, statement) = SIGNER.get().unwrap();
        let request = request(statement, &hash(b"SIGN-070"));
        assert!(signer.sign_now(&request, None).is_ok());
        assert!(through_the_trait(signer, &request).is_ok());
    }

    /// SEC-001 and ADR 0122: an Ed25519 key signs with the stack that the API
    /// reference asks for.
    #[test]
    fn sign_070_the_stack_that_an_ed25519_signature_needs() {
        if alone("keys::tests::sign_070_the_stack_that_an_ed25519_signature_needs") {
            let mut signer = MemorySigner::new();
            let statement = signer.add_ed25519_key(&[7; 32]).unwrap();
            assert!(SIGNER.set((signer, statement)).is_ok());
            let thread = Builder::new().stack_size(64 << 10);
            thread.spawn(sign_a_hash).unwrap().join().unwrap();
        }
    }

    /// Signs a hash with the P-384 key of [`SIGNER`].
    #[cfg(feature = "unstable-dkim2")]
    fn sign_a_sha_384_hash() {
        let (signer, statement) = SIGNER.get().unwrap();
        let request = request(statement, &[9; 48]);
        assert!(signer.sign_now(&request, None).is_ok());
        assert!(through_the_trait(signer, &request).is_ok());
    }

    /// SEC-001 and ADR 0122: a P-384 key signs with the stack that the API
    /// reference asks for.
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn sign_070_the_stack_that_a_p_384_signature_needs() {
        if alone("keys::tests::sign_070_the_stack_that_a_p_384_signature_needs") {
            let mut signer = MemorySigner::new();
            let statement = signer.add_nistp384_key(&[7; 48]).unwrap();
            assert!(SIGNER.set((signer, statement)).is_ok());
            let thread = Builder::new().stack_size(64 << 10);
            thread.spawn(sign_a_sha_384_hash).unwrap().join().unwrap();
        }
    }

    /// Signs with the ML-DSA-44 key of [`SIGNER`].
    #[cfg(feature = "unstable-dkim2")]
    fn sign_an_input() {
        let (signer, statement) = SIGNER.get().unwrap();
        let request = request(statement, b"SIGN-070");
        assert!(signer.sign_now(&request, Some(&[9; 32])).is_ok());
        assert!(through_the_trait(signer, &request).is_ok());
    }

    /// SEC-001 and ADR 0122: an ML-DSA-44 key signs with the stack that the API
    /// reference asks for.
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn sign_070_the_stack_that_an_ml_dsa_44_signature_needs() {
        if alone("keys::tests::sign_070_the_stack_that_an_ml_dsa_44_signature_needs") {
            let mut signer = counting(0);
            let statement = signer.add_mldsa44_key(&[7; 32]).unwrap();
            assert!(SIGNER.set((signer, statement)).is_ok());
            let thread = Builder::new().stack_size(384 << 10);
            thread.spawn(sign_an_input).unwrap().join().unwrap();
        }
    }

    /// Adds an Ed25519 key to a new signer.
    fn add_an_ed25519_key() {
        assert!(MemorySigner::new().add_ed25519_key(&[7; 32]).is_ok());
    }

    /// SEC-001 and ADR 0122: an Ed25519 key is added with the stack that the
    /// API reference asks for.
    #[test]
    fn sign_070_the_stack_that_adding_an_ed25519_key_needs() {
        if alone("keys::tests::sign_070_the_stack_that_adding_an_ed25519_key_needs") {
            let thread = Builder::new().stack_size(64 << 10);
            thread.spawn(add_an_ed25519_key).unwrap().join().unwrap();
        }
    }

    /// Adds a P-384 key to a new signer.
    #[cfg(feature = "unstable-dkim2")]
    fn add_a_p_384_key() {
        assert!(MemorySigner::new().add_nistp384_key(&[7; 48]).is_ok());
    }

    /// SEC-001 and ADR 0122: a P-384 key is added with the stack that the API
    /// reference asks for.
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn sign_070_the_stack_that_adding_a_p_384_key_needs() {
        if alone("keys::tests::sign_070_the_stack_that_adding_a_p_384_key_needs") {
            let thread = Builder::new().stack_size(64 << 10);
            thread.spawn(add_a_p_384_key).unwrap().join().unwrap();
        }
    }

    /// Adds an ML-DSA-44 key to a new signer.
    #[cfg(feature = "unstable-dkim2")]
    fn add_an_ml_dsa_44_key() {
        assert!(MemorySigner::new().add_mldsa44_key(&[7; 32]).is_ok());
    }

    /// SEC-001 and ADR 0122: an ML-DSA-44 key is added with the stack that
    /// the API reference asks for.
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn sign_070_the_stack_that_adding_an_ml_dsa_44_key_needs() {
        if alone("keys::tests::sign_070_the_stack_that_adding_an_ml_dsa_44_key_needs") {
            let thread = Builder::new().stack_size(576 << 10);
            thread.spawn(add_an_ml_dsa_44_key).unwrap().join().unwrap();
        }
    }
}
