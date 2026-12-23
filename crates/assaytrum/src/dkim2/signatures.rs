//! The signatures of a DKIM2-Signature (draft-12 §14.6): each sig-set of `s=` checked with the
//! key of its selector over the signing input of §12.8, which gives the set its intermediate
//! result, and the sets combined by `sig-all` and `sig-any`, with the string of the set that
//! decides (ADR 0090).

use core::ops::Range;

use super::State;
use super::custody::digits;
use super::fields::set::Fields;
use super::key::{Algorithm, Key, KeyFault};
use super::keys::{KeyFailure, public_key_text};
use crate::crypto::rsa::{KeyData, PublicKey};
use crate::crypto::{sha256, sha384};
use crate::tags::groups::{Groups, OneOrMore, SignatureValue};
use crate::{Limit, Limits};

/// The fewest bits of an RSA modulus that draft-12 §3.2 lets a signer use. DKIM has its own
/// floor from RFC 8301 §3.2, which a later revision of either text can move apart.
const RSA_FEWEST_BITS: u64 = 1024;

/// The intermediate result of one sig-set (draft-12 §14.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SetResult {
    /// PASS: the signature verifies.
    Pass,
    /// FAIL: it doesn't: `selector <s1> incorrect signature`.
    Incorrect,
    /// TEMPERROR or PERMERROR.
    Error(SetError),
}

/// Why a sig-set has TEMPERROR or PERMERROR (draft-12 §14.5, §14.6), with the string that
/// follows `DKIM2-Signature i=<x>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SetError {
    /// PERMERROR: the sig-name names no algorithm of draft-12 §3: `selector <s1> algorithm
    /// unknown`. The evaluation gives it to a set whose [`algorithm`] is `None`, which needs
    /// no key, in place of [`check_set`].
    Unknown,
    /// PERMERROR: an RSA modulus of `bits`, fewer than 1,024: `public key <s1> too short`
    /// (§3.2, ADR 0090).
    TooShort { bits: u64 },
    /// PERMERROR: an RSA modulus of `bits`, more than `rsa_key_bits` allows, for which the draft
    /// has no string (SAF-002).
    OverLimit { bits: u64 },
    /// TEMPERROR or PERMERROR: the selector's key couldn't be had (§14.5).
    Key(KeyFailure),
    /// PERMERROR: the selector's key was found for the algorithm but can't check the signature
    /// (§14.6 step 3), with the string of §14.5 for `fault`.
    KeyIssue(KeyFault),
}

/// One sig-set with its intermediate result, for the combination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Checked {
    /// The selector, a range of the DKIM2-Signature field.
    pub(crate) selector: Range<usize>,
    /// The sig-name as written, a range of the field.
    pub(crate) algorithm: Range<usize>,
    /// The intermediate result.
    pub(crate) result: SetResult,
}

/// Why the sig-sets of a DKIM2-Signature don't give PASS (draft-12 §14.6, ADR 0090).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Failed {
    /// FAIL with one group: the first set in it that failed.
    Incorrect { selector: Range<usize> },
    /// FAIL with more than one group.
    NoGroupPassed,
    /// TEMPERROR or PERMERROR: the first set with that result, within the first group with that
    /// result.
    Error {
        selector: Range<usize>,
        error: SetError,
    },
}

/// One DKIM2-Signature with the combined result of its sig-sets, for the combination of the
/// signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignatureCheck {
    /// `i=`, which runs from 1 to the count of signatures once the fields are valid (draft-12
    /// §14.2), so the place of the field in `Fields::signature_order` is one less.
    pub(crate) number: usize,
    /// The place of the field in `Fields::signatures`.
    pub(crate) at: usize,
    /// PASS, or why its sig-sets don't give PASS.
    pub(crate) result: Result<(), Failed>,
}

/// The sig-sets of one DKIM2-Signature with their intermediate results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignatureSets {
    /// `i=`, as in [`SignatureCheck`].
    pub(crate) number: usize,
    /// The place of the field in `Fields::signatures`.
    pub(crate) at: usize,
    /// The sig-sets of `s=`, in the order of the field.
    pub(crate) sets: Groups<Checked>,
}

impl SignatureSets {
    /// The signature with the combined result of its sets (draft-12 §14.6).
    pub(crate) fn check(&self) -> SignatureCheck {
        let result = combine(&self.sets);
        SignatureCheck {
            number: self.number,
            at: self.at,
            result,
        }
    }
}

/// The DKIM2-Signature whose failure decides the result of the signatures (ADR 0095).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignatureFailed {
    /// The place of the field in `Fields::signatures`.
    pub(crate) at: usize,
    /// Why its sig-sets don't give PASS.
    pub(crate) failed: Failed,
}

/// The signature algorithm of the sig-set `set` of `field`: `rsa-sha256`, `ed25519-sha256`,
/// `nistp384-sha384` or `mldsa44`, matched as written, or `None` for another sig-name (draft-12
/// §2.14, §3).
pub(crate) fn algorithm(field: &[u8], set: &SignatureValue) -> Option<Algorithm> {
    match field.get(set.algorithm.clone()) {
        Some(b"rsa-sha256") => Some(Algorithm::RsaSha256),
        Some(b"ed25519-sha256") => Some(Algorithm::Ed25519Sha256),
        Some(b"nistp384-sha384") => Some(Algorithm::NistP384Sha384),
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
        Err(failure) => return SetResult::Error(SetError::Key(failure.clone())),
    };
    let verified = match (algorithm, key) {
        (Algorithm::RsaSha256, Key::Rsa { der, modulus_bits }) => {
            // The sizes come before the key is built, whose arithmetic grows with the modulus.
            let bits = *modulus_bits;
            if bits < RSA_FEWEST_BITS {
                return SetResult::Error(SetError::TooShort { bits });
            }
            if bits > u64::from(limits.rsa_key_bits) {
                return SetResult::Error(SetError::OverLimit { bits });
            }
            // The key check decoded this key data already, so only the arithmetic can refuse
            // it here. Such key data can't be used, which is what `is malformed` says (§14.5).
            let Some(public) = rsa_key(der) else {
                return SetResult::Error(SetError::KeyIssue(KeyFault::Malformed));
            };
            public.verify_sha256(&sha256(input), signature)
        }
        // draft-12 §3.3: Ed25519 signs the SHA-256 of the signing input.
        (Algorithm::Ed25519Sha256, Key::Ed25519(public)) => {
            public.verify(&sha256(input), signature)
        }
        // draft-12 §3.4: ECDSA on P-384 signs the SHA-384 of the signing input.
        (Algorithm::NistP384Sha384, Key::NistP384(public)) => {
            public.verify_sha384(&sha384(input), signature)
        }
        // draft-12 §3.5: pure ML-DSA signs the signing input itself.
        (Algorithm::MlDsa44, Key::MlDsa44(public)) => public.verify(input, signature),
        // The key check fits the key to the algorithm, so this is a key of another type, which
        // verifies nothing (§14.5).
        (_, Key::Rsa { .. } | Key::Ed25519(_) | Key::NistP384(_) | Key::MlDsa44(_)) => {
            return SetResult::Error(SetError::KeyIssue(KeyFault::Type));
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

/// Combines `groups`, the sig-sets of `s=` with their results, by `sig-all` and `sig-any`
/// (draft-12 §14.6).
pub(crate) fn combine(groups: &Groups<Checked>) -> Result<(), Failed> {
    let Some(mut decided) = group(&groups.first) else {
        return Ok(());
    };
    for sets in &groups.rest {
        let Some(next) = group(sets) else {
            return Ok(());
        };
        // TEMPERROR outranks FAIL, which outranks PERMERROR, and the first group with the
        // result that wins names it.
        decided = match (decided, next) {
            (kept @ Decided::Temp(_), _) => kept,
            (_, next @ Decided::Temp(_)) => next,
            (kept @ Decided::Fail(_), _) => kept,
            (_, next @ Decided::Fail(_)) => next,
            (kept @ Decided::Perm(_), Decided::Perm(_)) => kept,
        };
    }
    let several = !groups.rest.is_empty();
    match decided {
        Decided::Fail(_) if several => Err(Failed::NoGroupPassed),
        Decided::Fail(set) => Err(Failed::Incorrect {
            selector: set.selector.clone(),
        }),
        Decided::Temp((selector, error)) | Decided::Perm((selector, error)) => Err(Failed::Error {
            selector: selector.clone(),
            error: error.clone(),
        }),
    }
}

/// Combines `checks`, the DKIM2-Signature fields, as `sig-all` in draft-12 §14.6 step 6
/// (ADR 0095): FAIL when a signature fails, TEMPERROR when every signature that doesn't pass is
/// TEMPERROR, and PERMERROR otherwise. The lowest `i=` whose state is the combined one decides,
/// in whatever order `checks` holds them, also when the draft has no string for it.
pub(crate) fn combine_signatures(checks: &[SignatureCheck]) -> Result<(), SignatureFailed> {
    let (mut fail, mut temporary, mut permanent) = (None, None, None);
    for check in checks {
        let Err(why) = &check.result else {
            continue;
        };
        let lowest = match why.state() {
            State::Fail => &mut fail,
            State::Temporary => &mut temporary,
            State::Permanent => &mut permanent,
        };
        let number = check.number;
        if !matches!(lowest, Some((kept, _, _)) if *kept <= number) {
            *lowest = Some((number, check.at, why));
        }
    }
    let Some((_, at, why)) = fail.or(permanent).or(temporary) else {
        return Ok(());
    };
    let failed = why.clone();
    Err(SignatureFailed { at, failed })
}

/// The selector of the set that names the result of `sets`, a group joined by `,`, as that
/// result alone would name it (ADR 0090), or `None` when every set passes.
pub(crate) fn named(sets: &OneOrMore<Checked>) -> Option<&Range<usize>> {
    match group(sets)? {
        Decided::Fail(set) => Some(&set.selector),
        Decided::Temp((selector, _)) | Decided::Perm((selector, _)) => Some(selector),
    }
}

/// The result of a group that doesn't pass, with the set that names it.
enum Decided<'a> {
    /// TEMPERROR: every set that doesn't pass is TEMPERROR.
    Temp((&'a Range<usize>, &'a SetError)),
    /// FAIL: a set fails.
    Fail(&'a Checked),
    /// PERMERROR.
    Perm((&'a Range<usize>, &'a SetError)),
}

/// The result of `sets`, a group joined by `,` (draft-12 §14.6 step 6), or `None` when every set
/// passes. Each result names the first set in the group that has it.
fn group(sets: &OneOrMore<Checked>) -> Option<Decided<'_>> {
    let (mut failed, mut temporary, mut permanent) = (None, None, None);
    for set in sets {
        match &set.result {
            SetResult::Pass => {}
            SetResult::Incorrect => {
                failed.get_or_insert(set);
            }
            SetResult::Error(error) if error.temporary() => {
                temporary.get_or_insert((&set.selector, error));
            }
            SetResult::Error(error) => {
                permanent.get_or_insert((&set.selector, error));
            }
        }
    }
    match (failed, temporary, permanent) {
        (None, None, None) => None,
        (None, Some(set), None) => Some(Decided::Temp(set)),
        (Some(set), _, _) => Some(Decided::Fail(set)),
        (None, _, Some(set)) => Some(Decided::Perm(set)),
    }
}

impl SetError {
    /// The limit that decided the PERMERROR (ADR 0098).
    pub(crate) fn limit(&self) -> Option<Limit> {
        match self {
            SetError::OverLimit { .. } => Some(Limit::RsaKeyBits),
            SetError::Key(failure) => failure.limit(),
            SetError::Unknown | SetError::TooShort { .. } | SetError::KeyIssue(_) => None,
        }
    }

    /// Whether the error is TEMPERROR, which only a key question that failed gives (§14.5).
    pub(crate) fn temporary(&self) -> bool {
        match self {
            SetError::Key(failure) => failure.temporary(),
            SetError::Unknown
            | SetError::TooShort { .. }
            | SetError::OverLimit { .. }
            | SetError::KeyIssue(_) => false,
        }
    }
}

impl Failed {
    /// The limit that decided the PERMERROR of the set that decides (ADR 0098).
    pub(crate) fn limit(&self) -> Option<Limit> {
        match self {
            Failed::Error { error, .. } => error.limit(),
            Failed::Incorrect { .. } | Failed::NoGroupPassed => None,
        }
    }

    /// The state of the signature (draft-12 §14.6).
    pub(crate) fn state(&self) -> State {
        match self {
            Failed::Incorrect { .. } | Failed::NoGroupPassed => State::Fail,
            Failed::Error { error, .. } if error.temporary() => State::Temporary,
            Failed::Error { .. } => State::Permanent,
        }
    }

    /// The string of draft-12 §14.6 or §14.5 for the signature at `at` of `fields`, with the
    /// `i=` digits and the selector as the header section `raw` writes them (ADR 0080), or
    /// `None` for a limit, for which the draft has no string, or when `raw` doesn't hold them.
    pub(crate) fn draft_text(&self, raw: &[u8], fields: &Fields, at: usize) -> Option<String> {
        let digits = digits(raw, fields, at)?;
        let field = raw.get(fields.signatures.get(at)?.value.clone())?;
        let (selector, error) = match self {
            Failed::NoGroupPassed => {
                return Some(format!(
                    "FAIL: DKIM2-Signature i={digits} no group of signatures passed"
                ));
            }
            Failed::Incorrect { selector } => {
                let name = core::str::from_utf8(field.get(selector.clone())?).ok()?;
                return Some(format!(
                    "FAIL: DKIM2-Signature i={digits} selector {name} incorrect signature"
                ));
            }
            Failed::Error { selector, error } => (selector, error),
        };
        let name = core::str::from_utf8(field.get(selector.clone())?).ok()?;
        match error {
            SetError::Unknown => Some(format!(
                "PERMERROR: DKIM2-Signature i={digits} selector {name} algorithm unknown"
            )),
            SetError::TooShort { .. } => Some(format!(
                "PERMERROR: DKIM2-Signature i={digits} public key {name} too short"
            )),
            SetError::OverLimit { .. } => None,
            SetError::Key(failure) => failure.draft_text(raw, fields, at, selector),
            SetError::KeyIssue(fault) => {
                let failure = KeyFailure::Key(*fault);
                failure.draft_text(raw, fields, at, selector)
            }
        }
    }

    /// The text for the signature at `at` of `fields` (ADR 0117): the draft string, or a string
    /// of assaytrum's own with the value that `limits` sets, for a key over `rsa_key_bits` or a
    /// key question refused past `dns_question_count`.
    pub(crate) fn text(
        &self,
        raw: &[u8],
        fields: &Fields,
        at: usize,
        limits: &Limits,
    ) -> Option<String> {
        let (selector, error) = match self {
            Failed::NoGroupPassed | Failed::Incorrect { .. } => {
                return self.draft_text(raw, fields, at);
            }
            Failed::Error { selector, error } => (selector, error),
        };
        match error {
            SetError::OverLimit { .. } => {
                let problem = format!("has more than {} bits", limits.rsa_key_bits);
                public_key_text(raw, fields, (at, selector), ("PERMERROR", &problem))
            }
            SetError::Key(failure) => failure.text(raw, fields, (at, selector), limits),
            SetError::Unknown | SetError::TooShort { .. } | SetError::KeyIssue(_) => {
                self.draft_text(raw, fields, at)
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{
        Checked, Failed, SetError, SetResult, SignatureCheck, algorithm, check_set, combine,
        combine_signatures,
    };
    use crate::Limits;
    use crate::crypto::rsa::secret::tests::{Counter, signer};
    use crate::crypto::{ed25519, mldsa, nistp384, sha256, sha384};
    use crate::dkim2::custody::digits;
    use crate::dkim2::fields::set::{Fields, read};
    use crate::dkim2::key::{Algorithm, Key, KeyFault};
    use crate::dkim2::keys::KeyFailure;
    use crate::header::section::split;
    use crate::tags::groups::{Groups, OneOrMore, SignatureValue};

    /// The signing input of the scenarios.
    const INPUT: &[u8] = b"message-instance:m=1;h=sha256:AAAA:BBBB\r\n";

    /// Another signing input.
    const OTHER: &[u8] = b"message-instance:m=2;h=sha256:AAAA:BBBB\r\n";

    /// The result of `signature` over `input` with `key`, at the default limits.
    fn check(algorithm: Algorithm, key: &Key, input: &[u8], signature: &[u8]) -> SetResult {
        let key = Ok(key.clone());
        check_set(algorithm, &key, input, signature, &Limits::default())
    }

    /// DV2-024, DK2-009, draft-12 §2.14, §3: the sig-names.
    #[test]
    fn dv2_024_the_sig_names() {
        let cases = [
            ("rsa-sha256", Some(Algorithm::RsaSha256)),
            ("ed25519-sha256", Some(Algorithm::Ed25519Sha256)),
            ("nistp384-sha384", Some(Algorithm::NistP384Sha384)),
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

    /// DV2-025, DK2-009, draft-12 §3.3, §14.6: an `ed25519-sha256` signature.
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

    /// DV2-026, DK2-009, DK2-010, SAF-002, draft-12 §3.2, §14.6: an `rsa-sha256` signature, and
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
        assert_eq!(short, SetResult::Error(SetError::TooShort { bits: 1023 }));
        let limits = Limits {
            rsa_key_bits: 1024,
            ..Limits::default()
        };
        let over = check_set(rsa, &Ok(rsa_key(&der, 1025)), INPUT, &signature, &limits);
        let expected = SetResult::Error(SetError::OverLimit { bits: 1025 });
        assert_eq!(over, expected);
    }

    /// An RSA key of `der` whose modulus size is given as `modulus_bits`, which the size checks
    /// read before they build the key.
    fn rsa_key(der: &[u8], modulus_bits: u64) -> Key {
        Key::Rsa {
            der: der.to_vec(),
            modulus_bits,
        }
    }

    /// DV2-027, DK2-009, draft-12 §3.5, §14.6: an `mldsa44` signature.
    #[test]
    fn dv2_027_ml_dsa_44() {
        let secret = mldsa::SecretKey::from_seed(&[9; 32]);
        let key = Key::MlDsa44(Box::new(secret.public_key()));
        let signature = secret.sign(INPUT, &[3; 32]).unwrap();
        let mldsa = Algorithm::MlDsa44;
        assert_eq!(check(mldsa, &key, INPUT, &signature), SetResult::Pass);
        assert_eq!(check(mldsa, &key, OTHER, &signature), SetResult::Incorrect);
    }

    /// DV2-076, DK2-009, draft-12 §3.4, §14.6: a `nistp384-sha384` signature, which signs the
    /// SHA-384 of the signing input.
    #[test]
    fn dv2_076_p384() {
        let public = nistp384::PublicKey::from_bytes(&nistp384::tests::public_key());
        let key = Key::NistP384(public.unwrap());
        let signature = nistp384::tests::sign(&sha384(INPUT));
        let p384 = Algorithm::NistP384Sha384;
        assert_eq!(check(p384, &key, INPUT, &signature), SetResult::Pass);
        assert_eq!(check(p384, &key, OTHER, &signature), SetResult::Incorrect);
        let short = check(p384, &key, INPUT, &signature[..95]);
        assert_eq!(short, SetResult::Incorrect);
    }

    /// DV2-028, draft-12 §14.5, §14.6: a key failure, and a key of another type.
    #[test]
    fn dv2_028_key_failures() {
        let failed = Err(KeyFailure::Failed(None));
        let ed25519 = Algorithm::Ed25519Sha256;
        let limits = Limits::default();
        let result = check_set(ed25519, &failed, INPUT, &[0; 64], &limits);
        let expected = SetResult::Error(SetError::Key(KeyFailure::Failed(None)));
        assert_eq!(result, expected);
        let rsa = Key::Rsa {
            der: Vec::new(),
            modulus_bits: 1024,
        };
        let mismatch = SetResult::Error(SetError::KeyIssue(KeyFault::Type));
        assert_eq!(check(ed25519, &rsa, INPUT, &[0; 64]), mismatch);
    }

    /// The result that gives a set TEMPERROR: its key question failed.
    fn temporary() -> SetResult {
        SetResult::Error(SetError::Key(KeyFailure::Failed(None)))
    }

    /// The result of a set with an unknown sig-name.
    fn unknown() -> SetResult {
        SetResult::Error(SetError::Unknown)
    }

    /// The result of a set whose RSA key has 1,023 bits.
    fn short() -> SetResult {
        SetResult::Error(SetError::TooShort { bits: 1023 })
    }

    /// The header section of a DKIM2-Signature `i=1` whose `s=` is `value`, and its DKIM2 fields.
    pub(crate) fn signed(value: &str) -> (String, Fields) {
        let raw = format!(
            "Message-Instance: m=1; h=sha256:AAAA:BBBB\r\nDKIM2-Signature: i=1; m=1; \
             t=1700000000; s={value}; d=void.test; mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg==\r\n"
        );
        let bytes = raw.as_bytes();
        let fields = read(bytes, &split(bytes), &Limits::default())
            .unwrap()
            .unwrap();
        (raw, fields)
    }

    /// The sig-sets of the signature at `at` of `fields`, whose results are `results` in the
    /// order of `s=`.
    pub(crate) fn checked(fields: &Fields, at: usize, results: &[SetResult]) -> Groups<Checked> {
        let mut results = results.iter();
        let mut groups = Vec::new();
        for sets in &fields.signatures[at].field.signatures {
            let mut checked = Vec::new();
            for set in sets {
                checked.push(Checked {
                    selector: set.selector.clone(),
                    algorithm: set.algorithm.clone(),
                    result: results.next().unwrap().clone(),
                });
            }
            let mut checked = checked.into_iter();
            let first = checked.next().unwrap();
            groups.push(OneOrMore {
                first,
                rest: checked.collect(),
            });
        }
        assert!(results.next().is_none());
        let mut groups = groups.into_iter();
        let first = groups.next().unwrap();
        OneOrMore {
            first,
            rest: groups.collect(),
        }
    }

    /// The combination of the sets of `s=`, `value`, in a DKIM2-Signature `i=1`, whose results
    /// are `results` in the order of `s=`: `Ok` for PASS, or the string, if any.
    fn combined(value: &str, results: &[SetResult]) -> Result<(), Option<String>> {
        let (raw, fields) = signed(value);
        match combine(&checked(&fields, 0, results)) {
            Ok(()) => Ok(()),
            Err(failed) => Err(failed.draft_text(raw.as_bytes(), &fields, 0)),
        }
    }

    /// `<state>: DKIM2-Signature i=1 <problem>`.
    fn text(state: &str, problem: &str) -> Result<(), Option<String>> {
        Err(Some(format!("{state}: DKIM2-Signature i=1 {problem}")))
    }

    /// The `s=` value of the sets `a` and `b` in one group.
    const ONE_GROUP: &str = "a:ed25519-sha256:AAAA,b:ed25519-sha256:AAAA";

    /// The `s=` value of the groups `a` and `b`.
    const TWO_GROUPS: &str = "a:ed25519-sha256:AAAA|b:ed25519-sha256:AAAA";

    /// DV2-029, DK2-010, draft-12 §14.6, ADR 0090: one group of sets.
    #[test]
    fn dv2_029_one_group() {
        let (pass, fail) = (SetResult::Pass, SetResult::Incorrect);
        assert_eq!(combined(ONE_GROUP, &[pass.clone(), pass.clone()]), Ok(()));
        let fail_b = text("FAIL", "selector b incorrect signature");
        assert_eq!(combined(ONE_GROUP, &[pass.clone(), fail.clone()]), fail_b);
        let fetched = text("TEMPERROR", "public key a could not be fetched");
        assert_eq!(combined(ONE_GROUP, &[temporary(), pass.clone()]), fetched);
        let fail_a = text("FAIL", "selector a incorrect signature");
        assert_eq!(combined(ONE_GROUP, &[fail, temporary()]), fail_a);
        let unknown_a = text("PERMERROR", "selector a algorithm unknown");
        assert_eq!(combined(ONE_GROUP, &[unknown(), temporary()]), unknown_a);
        let too_short = text("PERMERROR", "public key a too short");
        assert_eq!(combined(ONE_GROUP, &[short(), pass.clone()]), too_short);
        let over = SetResult::Error(SetError::OverLimit { bits: 4097 });
        assert_eq!(combined(ONE_GROUP, &[over, pass]), Err(None));
    }

    /// DV2-030, DK2-010, draft-12 §14.6, ADR 0090: several groups.
    #[test]
    fn dv2_030_several_groups() {
        let (pass, fail) = (SetResult::Pass, SetResult::Incorrect);
        assert_eq!(combined(TWO_GROUPS, &[fail.clone(), pass]), Ok(()));
        let none = text("FAIL", "no group of signatures passed");
        assert_eq!(combined(TWO_GROUPS, &[fail.clone(), fail.clone()]), none);
        assert_eq!(combined(TWO_GROUPS, &[fail.clone(), unknown()]), none);
        let unknown_a = text("PERMERROR", "selector a algorithm unknown");
        assert_eq!(combined(TWO_GROUPS, &[unknown(), short()]), unknown_a);
        let fetched_a = text("TEMPERROR", "public key a could not be fetched");
        assert_eq!(
            combined(TWO_GROUPS, &[temporary(), fail.clone()]),
            fetched_a
        );
        let value = "a:ed25519-sha256:AAAA,b:ed25519-sha256:AAAA|c:ed25519-sha256:AAAA";
        let fetched_c = text("TEMPERROR", "public key c could not be fetched");
        let results = [fail, temporary(), temporary()];
        assert_eq!(combined(value, &results), fetched_c);
    }

    /// The header section of DV2-044: the DKIM2-Signature `i=2` with the sig-set `b`, above
    /// `i=1` with the sig-set `a`.
    const TWO_SIGNATURES: &str = "Message-Instance: m=1; h=sha256:AAAA:BBBB\r\n\
        DKIM2-Signature: i=2; m=1; t=1700000000; s=b:ed25519-sha256:AAAA; d=void.test; \
        mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg==\r\n\
        DKIM2-Signature: i=1; m=1; t=1700000000; s=a:ed25519-sha256:AAAA; d=void.test; \
        mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg==\r\n";

    /// What the sig-sets of a signature give.
    #[derive(Clone, Copy)]
    enum Gives {
        Pass,
        Fail,
        NoGroup,
        Temporary,
        Unknown,
        Short,
        Over,
    }

    /// The result of the signature at `at` of `fields`, whose one sig-set gives `gives`.
    fn result(fields: &Fields, at: usize, gives: Gives) -> Result<(), Failed> {
        let set = &fields.signatures[at].field.signatures.first.first;
        let selector = set.selector.clone();
        let error = match gives {
            Gives::Pass => return Ok(()),
            Gives::Fail => return Err(Failed::Incorrect { selector }),
            Gives::NoGroup => return Err(Failed::NoGroupPassed),
            Gives::Temporary => SetError::Key(KeyFailure::Failed(None)),
            Gives::Unknown => SetError::Unknown,
            Gives::Short => SetError::TooShort { bits: 1023 },
            Gives::Over => SetError::OverLimit { bits: 4097 },
        };
        Err(Failed::Error { selector, error })
    }

    /// The `i=` of the signature that decides, with its string, if any.
    type Decided = (String, Option<String>);

    /// The signatures of DV2-044 combined, whose sig-sets give `lowest` for `i=1` and `highest`
    /// for `i=2`, handed over in the order of the header section, `i=2` first.
    fn signatures((lowest, highest): (Gives, Gives)) -> Result<(), Decided> {
        let bytes = TWO_SIGNATURES.as_bytes();
        let fields = read(bytes, &split(bytes), &Limits::default())
            .unwrap()
            .unwrap();
        let mut checks = Vec::new();
        for (number, gives) in [(2, highest), (1, lowest)] {
            let at = fields.signature_order[number - 1];
            let result = result(&fields, at, gives);
            checks.push(SignatureCheck { number, at, result });
        }
        let failed = match combine_signatures(&checks) {
            Ok(()) => return Ok(()),
            Err(failed) => failed,
        };
        let number = digits(bytes, &fields, failed.at).unwrap().to_owned();
        Err((number, failed.failed.draft_text(bytes, &fields, failed.at)))
    }

    /// `<state>: DKIM2-Signature i=<number> <problem>`, decided by `i=<number>`.
    fn decided(number: &str, state: &str, problem: &str) -> Result<(), Decided> {
        let text = format!("{state}: DKIM2-Signature i={number} {problem}");
        Err((number.to_owned(), Some(text)))
    }

    /// DV2-044, DK2-010, draft-12 §13, §14.6, ADR 0095: two signatures combine as sig-all.
    #[test]
    fn dv2_044_signatures_combine_as_sig_all() {
        assert_eq!(signatures((Gives::Pass, Gives::Pass)), Ok(()));
        let fail_b = decided("2", "FAIL", "selector b incorrect signature");
        assert_eq!(signatures((Gives::Temporary, Gives::Fail)), fail_b);
        let fetched_a = decided("1", "TEMPERROR", "public key a could not be fetched");
        assert_eq!(signatures((Gives::Temporary, Gives::Temporary)), fetched_a);
        let unknown_b = decided("2", "PERMERROR", "selector b algorithm unknown");
        assert_eq!(signatures((Gives::Temporary, Gives::Unknown)), unknown_b);
        assert_eq!(signatures((Gives::Short, Gives::Fail)), fail_b);
        let fetched_b = decided("2", "TEMPERROR", "public key b could not be fetched");
        assert_eq!(signatures((Gives::Pass, Gives::Temporary)), fetched_b);
    }

    /// DV2-045, draft-12 §13, §14.6, ADR 0095: the lowest `i=` with the combined state decides,
    /// also when it has no string.
    #[test]
    fn dv2_045_the_lowest_signature_decides() {
        let over = signatures((Gives::Over, Gives::Unknown));
        assert_eq!(over, Err(("1".to_owned(), None)));
        let fail_a = decided("1", "FAIL", "selector a incorrect signature");
        assert_eq!(signatures((Gives::Fail, Gives::NoGroup)), fail_a);
    }

    /// The draft string and the text of the combination of the sets of `s=`, `value`, in a
    /// DKIM2-Signature `i=1`, whose results are `results`, with `limits`. The sets must not pass.
    fn strings(
        value: &str,
        results: &[SetResult],
        limits: &Limits,
    ) -> (Option<String>, Option<String>) {
        let (raw, fields) = signed(value);
        let failed = combine(&checked(&fields, 0, results)).unwrap_err();
        let raw = raw.as_bytes();
        let draft = failed.draft_text(raw, &fields, 0);
        (draft, failed.text(raw, &fields, 0, limits))
    }

    /// DV2-051, SAF-002, ADR 0117, draft-12 §3.2, §14.5, §14.6: a key over `rsa_key_bits` and a
    /// refused key question give the limit that the caller set, and a set with a draft string
    /// takes it as its text.
    #[test]
    fn dv2_051_the_text_of_a_set() {
        let limits = Limits {
            rsa_key_bits: 2048,
            ..Limits::default()
        };
        let over = SetResult::Error(SetError::OverLimit { bits: 4097 });
        let bits = "PERMERROR: DKIM2-Signature i=1 public key a has more than 2048 bits";
        let given = strings(ONE_GROUP, &[over, SetResult::Pass], &limits);
        assert_eq!(given, (None, Some(bits.to_owned())));
        let incorrect = "FAIL: DKIM2-Signature i=1 selector a incorrect signature";
        let incorrect = Some(incorrect.to_owned());
        let given = strings(ONE_GROUP, &[SetResult::Incorrect, SetResult::Pass], &limits);
        assert_eq!(given, (incorrect.clone(), incorrect));
        let refused = SetResult::Error(SetError::Key(KeyFailure::Refused));
        let count = limits.dns_question_count;
        let text = format!(
            "PERMERROR: DKIM2-Signature i=1 public key a not fetched, past the verifier's limit \
             of {count} distinct DNS queries for the message"
        );
        let given = strings(ONE_GROUP, &[refused, SetResult::Pass], &limits);
        assert_eq!(given, (None, Some(text)));
    }
}
