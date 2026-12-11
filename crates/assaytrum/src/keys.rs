//! The signer for keys held in memory. The private key types inside it stay
//! crate-private.

use crate::{Signature, Signer, SignerFailure, SignerStatement, SigningRequest};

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
/// | It finds the key by the public key in the request's statement | SGN-003 |
/// | It draws no random number. ML-DSA-44 uses the hedged variant with a random value from the signing caller: the `random` parameter of [`sign_now`](Self::sign_now), or the [`RandomSource`] through the [`Signer`] trait | SGN-005, IO-001 |
/// | It blinds each RSA signature with octets from its [`RandomSource`], through [`sign_now`](Self::sign_now) and through the [`Signer`] trait | SGN-005, SEC-003 |
/// | Its keys neither print nor format, and their memory is zeroed when the signer is dropped. No error holds a byte of a key | SEC-001, SEC-002 |
/// | It doesn't verify its own signatures at run time. Tests do | ADR 0071 |
pub struct MemorySigner {
    keys: (),
}

impl MemorySigner {
    /// Makes a signer with no keys.
    ///
    /// It can't sign RSA, which blinds with values from a [`RandomSource`]
    /// (VAL-412, VAL-413). Through the [`Signer`] trait, it can't sign
    /// ML-DSA-44 either, which needs a random value (VAL-412).
    ///
    /// Requirements: SGN-005.
    pub fn new() -> MemorySigner {
        unimplemented!()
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
        unimplemented!()
    }

    /// Adds an RSA private key, and gives its statement.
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
        unimplemented!()
    }

    /// Adds an Ed25519 private key, and gives its statement.
    ///
    /// The type takes exactly 32 octets, so no other rule applies.
    ///
    /// # Parameters
    ///
    /// - `key`: a private key (RFC 8032 §5.1.5).
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-404 | `key` | The signer holds no key with the same public key | [`key.duplicate`](KeyError::Duplicate) | SGN-005 | API-404 |
    ///
    /// Requirements: SGN-005, SEC-001.
    pub fn add_ed25519_key(&mut self, key: &[u8; 32]) -> Result<SignerStatement, KeyError> {
        unimplemented!()
    }

    /// Adds an ML-DSA-44 key pair made from a seed, and gives its statement.
    /// Available with the `unstable-dkim2` feature.
    ///
    /// # Parameters
    ///
    /// - `seed`: a seed for the ML-DSA-44 key pair.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-405 | `seed` | The signer holds no key with the same public key | [`key.duplicate`](KeyError::Duplicate) | SGN-005 | API-405 |
    ///
    /// Requirements: SGN-005, DK2-009.
    #[cfg(feature = "unstable-dkim2")]
    pub fn add_mldsa44_key(&mut self, seed: &[u8; 32]) -> Result<SignerStatement, KeyError> {
        unimplemented!()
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
    ///   (draft-09 §3.4). `None` for the other algorithms.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-410 | `request` | The signer holds the key of the request's statement | `signer.key_unknown`, in a [`SignerFailure`] | SGN-005 | API-410 |
    /// | VAL-411 | `random` | `Some` when the algorithm is `Mldsa44`, and `None` otherwise | `signer.random_mismatch`, in a [`SignerFailure`] | SGN-005 | API-411 |
    /// | VAL-413 | The signer | An `Rsa` request needs a [`RandomSource`] whose `fill` succeeds | `signer.random_unavailable`, in a [`SignerFailure`] | SGN-005, SEC-003 | API-413 |
    ///
    /// It checks the rules in the order of the table, and gives the first that
    /// a request breaks.
    ///
    /// Requirements: SGN-005.
    pub fn sign_now(
        &self,
        request: &SigningRequest,
        random: Option<&[u8; 32]>,
    ) -> Result<Signature, SignerFailure> {
        unimplemented!()
    }
}

impl Signer for MemorySigner {
    /// Signs a request, with a future that is ready at once.
    ///
    /// A broken rule gives a [`SignerFailure`] whose description names the
    /// code.
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-410 | `request` | The signer holds the key of the request's statement | `signer.key_unknown`, in a [`SignerFailure`] | SGN-005 | API-410 |
    /// | VAL-412 | The signer | An `Rsa` or `Mldsa44` request needs a [`RandomSource`] whose `fill` succeeds | `signer.random_unavailable`, in a [`SignerFailure`] | SGN-005, SEC-003, IO-001 | API-412, API-413 |
    async fn sign(&self, request: SigningRequest) -> Result<Signature, SignerFailure> {
        unimplemented!()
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
        unimplemented!()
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
/// | `key.invalid` | [`Invalid`](Self::Invalid) | [`MemorySigner::add_rsa_key`] | VAL-401 | SGN-005 |
/// | `key.rsa_size` | [`RsaSize`](Self::RsaSize) | [`MemorySigner::add_rsa_key`] | VAL-402 | DKS-001 |
/// | `key.rsa_primes` | [`RsaPrimes`](Self::RsaPrimes) | [`MemorySigner::add_rsa_key`] | VAL-406 | SGN-005 |
/// | `key.rsa_exponent` | [`RsaExponent`](Self::RsaExponent) | [`MemorySigner::add_rsa_key`] | VAL-407 | SGN-005 |
/// | `key.rsa_unsupported` | [`RsaUnsupported`](Self::RsaUnsupported) | [`MemorySigner::add_rsa_key`] | VAL-408 | SGN-005 |
/// | `key.duplicate` | [`Duplicate`](Self::Duplicate) | [`MemorySigner::add_rsa_key`], [`MemorySigner::add_ed25519_key`], `MemorySigner::add_mldsa44_key` | VAL-403 to VAL-405 | SGN-005 |
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyError {
    /// `key.invalid`: key data that doesn't decode, or an RSA key whose parts
    /// don't agree (VAL-401).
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
        unimplemented!()
    }
}

impl core::fmt::Display for KeyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        unimplemented!()
    }
}

impl std::error::Error for KeyError {}
