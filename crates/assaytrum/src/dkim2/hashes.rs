//! The comparison of the hash-sets in a Message-Instance's `h=` with the header and body hashes
//! of the version it describes (draft-09 §14.7), and the string of §14.7 for a result other than
//! PASS.

use core::ops::Range;

use super::fields::instance::MessageInstance;
use super::header_sets::HeaderSet;
use super::recipe::BrokenStep;
use crate::crypto::{Digest, HashAlgorithm};
use crate::tags::groups::{HashValues, OneOrMore};

/// The header and body digests of one version for one algorithm (draft-09 §6.1, §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Digests {
    /// The digest of the header hash input.
    pub(crate) header: Digest,
    /// The digest of the canonical body.
    pub(crate) body: Digest,
}

/// The digests of the version of one Message-Instance, for both hashes of draft-09 §3.1, which
/// every verifier implements (§3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Computed {
    /// The `sha256` digests.
    pub(crate) sha256: Digests,
    /// The `sha512` digests.
    pub(crate) sha512: Digests,
}

/// Why a Message-Instance doesn't give PASS in the hash check (draft-09 §14.7, ADR 0088,
/// ADR 0096). Each `algorithm` is the range of a hash-name in the field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Failed {
    /// FAIL: `h=` has one group, and the first hash-set in it that fails has a header hash that
    /// differs.
    HeaderMismatch { algorithm: Range<usize> },
    /// FAIL: `h=` has one group, and the first hash-set in it that fails has a header hash that
    /// matches and a body hash that differs.
    BodyMismatch { algorithm: Range<usize> },
    /// FAIL: `h=` has more than one group, none passes, and a group fails.
    NoGroupPassed,
    /// PERMERROR: no group passes or fails, and `algorithm` holds the first hash-name in `h=`
    /// that names no hash of draft-09 §3.1.
    Unknown { algorithm: Range<usize> },
    /// PERMERROR: the instance's own hashes pass, and `step`, a `c` step of its recipes, names a
    /// body line or a header field past the end of the version it reads (ADR 0096).
    Recipe { step: BrokenStep },
}

/// One Message-Instance with the result of its hash check, for the combination of the
/// instances.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InstanceCheck {
    /// `m=`, which runs from 1 to the count of instances once the fields are valid (draft-09
    /// §14.2).
    pub(crate) number: usize,
    /// The place of the field in `Fields::instances`.
    pub(crate) at: usize,
    /// PASS, or why not, as [`holder`] gives it, or `None` when a recipe of a higher instance
    /// went past the end, so the version of this one isn't built (ADR 0096).
    pub(crate) result: Option<Result<(), Failed>>,
}

/// The hashes of one Message-Instance, as the check compared them, for the combination of the
/// instances and for the trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InstanceHashes<'f> {
    /// `m=`, which runs from 1 to the count of instances once the fields are valid (draft-09
    /// §14.2).
    pub(crate) number: usize,
    /// The place of the field in `Fields::instances`.
    pub(crate) at: usize,
    /// The version that the instance describes, if it was built.
    pub(crate) version: Version<'f>,
}

/// The version that a Message-Instance describes (draft-09 §13), whose header recipes live as
/// long as `'f`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Version<'f> {
    /// The version was built: `computed` holds its digests, boxed as they outweigh the other
    /// variant, `header` the fields its header hash took (HCN-009), `octets` the canonical
    /// octets its body hash took (§6.1), and `broken` the `c` step of the instance's recipes
    /// that went past the end of the version it reads, if any (ADR 0096).
    Built {
        computed: Box<Computed>,
        header: HeaderSet<'f>,
        octets: u64,
        broken: Option<BrokenStep>,
    },
    /// A recipe of a higher instance went past the end, so the version isn't built (ADR 0096).
    NotBuilt,
}

/// The Message-Instance whose failure decides the hash check (ADR 0096).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InstanceFailed {
    /// The place of the field in `Fields::instances`.
    pub(crate) at: usize,
    /// Why it doesn't give PASS.
    pub(crate) failed: Failed,
}

/// What a hash-set compares with the digests of its version (draft-09 §14.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SetHashes {
    /// `sha256` or `sha512`: whether its header hash and its body hash match the computed ones.
    Compared { header: bool, body: bool },
    /// Another hash-name, which names no hash of draft-09 §3.1.
    Unknown,
}

/// The intermediate result of a hash-set, or of a group of them (draft-09 §14.7).
enum Verdict {
    /// PASS.
    Pass,
    /// FAIL, from the first hash-set that fails.
    Fail(Failed),
    /// PERMERROR, with the first hash-name that names no hash of draft-09 §3.1.
    Unknown(Range<usize>),
}

/// The algorithm of the hash-set `set` of `field`: `sha256` or `sha512`, matched as written, or
/// `None` for another hash-name (draft-09 §2.14, §3.1).
pub(crate) fn algorithm(field: &[u8], set: &HashValues) -> Option<HashAlgorithm> {
    match field.get(set.algorithm.clone()) {
        Some(b"sha256") => Some(HashAlgorithm::Sha256),
        Some(b"sha512") => Some(HashAlgorithm::Sha512),
        _ => None,
    }
}

/// Compares the hash-sets of `instance`, read from `field`, with `computed`. `h=` passes when any
/// group passes, and fails when any group fails. Any other result is PERMERROR (draft-09 §14.7).
pub(crate) fn compare(
    field: &[u8],
    instance: &MessageInstance,
    computed: &Computed,
) -> Result<(), Failed> {
    let groups = &instance.hashes;
    let mut verdict = group(field, &groups.first, computed);
    for sets in &groups.rest {
        verdict = match (verdict, group(field, sets, computed)) {
            (Verdict::Pass, _) | (_, Verdict::Pass) => return Ok(()),
            (Verdict::Unknown(_), next @ Verdict::Fail(_)) => next,
            (kept, _) => kept,
        };
    }
    match verdict {
        Verdict::Pass => Ok(()),
        Verdict::Fail(_) if !groups.rest.is_empty() => Err(Failed::NoGroupPassed),
        Verdict::Fail(failed) => Err(failed),
        Verdict::Unknown(algorithm) => Err(Failed::Unknown { algorithm }),
    }
}

/// Whether the header hashes in `h=` of `instance`, read from `field`, fail against `computed`, as
/// [`compare`] combines them. The body hashes take no part, for a version whose body isn't known.
pub(crate) fn header_fails(field: &[u8], instance: &MessageInstance, computed: &Computed) -> bool {
    let mut any_fails = false;
    for sets in &instance.hashes {
        let (mut fails, mut unknown) = (false, false);
        for set in sets {
            match set_hashes(field, set, computed) {
                SetHashes::Compared { header, .. } => fails |= !header,
                SetHashes::Unknown => unknown = true,
            }
        }
        if !fails && !unknown {
            return false;
        }
        any_fails |= fails;
    }
    any_fails
}

/// The result of a Message-Instance whose own hashes give `hashes`, and one of whose recipes holds
/// `broken`, a `c` step that went past the end, if any (ADR 0096). Its own FAIL
/// or PERMERROR stands, as §14.7 ranks FAIL above PERMERROR within one instance, and the
/// recipe's PERMERROR stands only when its own hashes pass.
pub(crate) fn holder(hashes: Result<(), Failed>, broken: Option<BrokenStep>) -> Result<(), Failed> {
    match (hashes, broken) {
        (Ok(()), Some(step)) => Err(Failed::Recipe { step }),
        (own, _) => own,
    }
}

/// Combines `checks`, the Message-Instances, as `hash-all` in draft-09 §14.7 step 4 (ADR 0096):
/// FAIL when an instance fails, and PERMERROR otherwise. An instance whose version isn't built
/// takes no part. The highest `m=` whose state is the combined one decides, in whatever order
/// `checks` holds them.
pub(crate) fn combine_instances(checks: &[InstanceCheck]) -> Result<(), InstanceFailed> {
    let (mut fail, mut permanent) = (None, None);
    for check in checks {
        let Some(Err(why)) = &check.result else {
            continue;
        };
        let highest = match why.fails() {
            true => &mut fail,
            false => &mut permanent,
        };
        let number = check.number;
        if !matches!(highest, Some((kept, _, _)) if *kept >= number) {
            *highest = Some((number, check.at, why));
        }
    }
    let Some((_, at, why)) = fail.or(permanent) else {
        return Ok(());
    };
    let failed = why.clone();
    Err(InstanceFailed { at, failed })
}

/// The intermediate result of `sets`, a group read from `field`: PASS when every set passes,
/// FAIL when any set fails, otherwise PERMERROR (draft-09 §14.7).
fn group(field: &[u8], sets: &OneOrMore<HashValues>, computed: &Computed) -> Verdict {
    let mut verdict = set_verdict(field, &sets.first, computed);
    for set in &sets.rest {
        verdict = match (verdict, set_verdict(field, set, computed)) {
            (Verdict::Pass, next) | (Verdict::Unknown(_), next @ Verdict::Fail(_)) => next,
            (kept, _) => kept,
        };
    }
    verdict
}

/// The intermediate result of `set`, read from `field`.
fn set_verdict(field: &[u8], set: &HashValues, computed: &Computed) -> Verdict {
    match set_hashes(field, set, computed).result(&set.algorithm) {
        Ok(()) => Verdict::Pass,
        Err(Failed::Unknown { algorithm }) => Verdict::Unknown(algorithm),
        Err(failed) => Verdict::Fail(failed),
    }
}

/// What `set`, read from `field`, compares with `computed`.
pub(crate) fn set_hashes(field: &[u8], set: &HashValues, computed: &Computed) -> SetHashes {
    let digests = match algorithm(field, set) {
        Some(HashAlgorithm::Sha256) => &computed.sha256,
        Some(HashAlgorithm::Sha512) => &computed.sha512,
        None => return SetHashes::Unknown,
    };
    SetHashes::Compared {
        header: set.header.as_slice() == digests.header.as_bytes(),
        body: set.body.as_slice() == digests.body.as_bytes(),
    }
}

/// The hash-name of the set that names the result of `sets`, a group joined by `,` read from
/// `field`, as that result alone would name it (ADR 0088), or `None` when every set passes.
pub(crate) fn named(
    field: &[u8],
    sets: &OneOrMore<HashValues>,
    computed: &Computed,
) -> Option<Range<usize>> {
    match group(field, sets, computed) {
        Verdict::Pass => None,
        Verdict::Fail(failed) => failed.hash_name().cloned(),
        Verdict::Unknown(algorithm) => Some(algorithm),
    }
}

impl InstanceHashes<'_> {
    /// The check of the instance, for [`combine_instances`]: `instance`, read from `field`,
    /// compared with the digests of its version, as [`holder`] gives the result, or no result
    /// when the version isn't built (ADR 0096).
    pub(crate) fn check(&self, field: &[u8], instance: &MessageInstance) -> InstanceCheck {
        let result = match &self.version {
            Version::Built {
                computed, broken, ..
            } => {
                let own = compare(field, instance, computed);
                Some(holder(own, *broken))
            }
            Version::NotBuilt => None,
        };
        let (number, at) = (self.number, self.at);
        InstanceCheck { number, at, result }
    }
}

impl SetHashes {
    /// The intermediate result of the hash-set whose hash-name is `algorithm`. The header hash
    /// is compared first (draft-09 §14.7, ADR 0088).
    pub(crate) fn result(self, algorithm: &Range<usize>) -> Result<(), Failed> {
        let algorithm = algorithm.clone();
        match self {
            SetHashes::Compared {
                header: true,
                body: true,
            } => Ok(()),
            SetHashes::Compared { header: false, .. } => Err(Failed::HeaderMismatch { algorithm }),
            SetHashes::Compared { body: false, .. } => Err(Failed::BodyMismatch { algorithm }),
            SetHashes::Unknown => Err(Failed::Unknown { algorithm }),
        }
    }
}

impl Failed {
    /// Whether the result is FAIL, and not PERMERROR (draft-09 §14.7). Hashes give no TEMPERROR.
    pub(crate) fn fails(&self) -> bool {
        match self {
            Failed::HeaderMismatch { .. } | Failed::BodyMismatch { .. } | Failed::NoGroupPassed => {
                true
            }
            Failed::Unknown { .. } | Failed::Recipe { .. } => false,
        }
    }

    /// The hash-name of the set that the result names, or `None` for a result that names no set.
    pub(crate) fn hash_name(&self) -> Option<&Range<usize>> {
        match self {
            Failed::HeaderMismatch { algorithm }
            | Failed::BodyMismatch { algorithm }
            | Failed::Unknown { algorithm } => Some(algorithm),
            Failed::NoGroupPassed | Failed::Recipe { .. } => None,
        }
    }

    /// The string of draft-09 §14.7, or of §14.2 for a recipe step, with the `m=` digits and the
    /// hash-name as `field` writes them (ADR 0080), or `None` when `field` isn't the field that
    /// `instance` was read from, or when its recipes hold no `c` step that a recipe's result
    /// names.
    pub(crate) fn draft_text(&self, field: &[u8], instance: &MessageInstance) -> Option<String> {
        let digits = written(field, &instance.number.written)?;
        let text = match self {
            Failed::HeaderMismatch { algorithm } => {
                let name = written(field, algorithm)?;
                format!("FAIL: Message-Instance m={digits} header hash {name} mismatch")
            }
            Failed::BodyMismatch { algorithm } => {
                let name = written(field, algorithm)?;
                format!("FAIL: Message-Instance m={digits} body hash {name} mismatch")
            }
            Failed::NoGroupPassed => {
                format!("FAIL: Message-Instance m={digits} no group of hashes passed")
            }
            Failed::Unknown { algorithm } => {
                let name = written(field, algorithm)?;
                format!("PERMERROR: Message-Instance m={digits} algorithm {name} unknown")
            }
            // draft-09 §14.2 gives the string of an invalid recipe step (ADR 0096).
            Failed::Recipe { step } => {
                let quoted = instance.recipes.as_ref()?.quote(*step)?;
                format!("PERMERROR: Message-Instance m={digits} recipe {quoted} is invalid")
            }
        };
        Some(text)
    }
}

/// The octets of `field` in `range`, which the field's ASCII check makes text.
fn written<'a>(field: &'a [u8], range: &Range<usize>) -> Option<&'a str> {
    core::str::from_utf8(field.get(range.clone())?).ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{
        Computed, Digests, Failed, InstanceCheck, combine_instances, compare, header_fails, holder,
    };
    use crate::Limits;
    use crate::base64;
    use crate::crypto::{Digest, HashAlgorithm, HashState};
    use crate::dkim2::fields::instance::{MessageInstance, read};
    use crate::dkim2::recipe::{BrokenStep, Recipe};

    /// The digest of `input`.
    pub(crate) fn hash(algorithm: HashAlgorithm, input: &[u8]) -> Digest {
        let mut state = HashState::new(algorithm);
        state.update(input);
        state.finish()
    }

    /// The digests that the verifier computed for `algorithm`.
    fn digests(algorithm: HashAlgorithm) -> Digests {
        Digests {
            header: hash(algorithm, b"header"),
            body: hash(algorithm, b"body"),
        }
    }

    /// The digests of both algorithms.
    pub(crate) fn both() -> Computed {
        Computed {
            sha256: digests(HashAlgorithm::Sha256),
            sha512: digests(HashAlgorithm::Sha512),
        }
    }

    /// A digest that differs from both of `digests`.
    fn other(algorithm: HashAlgorithm) -> Vec<u8> {
        hash(algorithm, b"other").as_bytes().to_vec()
    }

    /// The hash-set `name`, with the header and body hashes `header` and `body`.
    fn set(name: &str, header: &[u8], body: &[u8]) -> String {
        let mut text = format!("{name}:").into_bytes();
        base64::encode(header, &mut text);
        text.push(b':');
        base64::encode(body, &mut text);
        String::from_utf8(text).unwrap()
    }

    /// The hash-set `name` with the digests that the verifier computed for `algorithm`.
    pub(crate) fn good(name: &str, algorithm: HashAlgorithm) -> String {
        let computed = digests(algorithm);
        set(name, computed.header.as_bytes(), computed.body.as_bytes())
    }

    /// The hash-set of `algorithm` with another header hash.
    pub(crate) fn bad_header(name: &str, algorithm: HashAlgorithm) -> String {
        let computed = digests(algorithm);
        set(name, &other(algorithm), computed.body.as_bytes())
    }

    /// The hash-set of `algorithm` with another body hash.
    pub(crate) fn bad_body(name: &str, algorithm: HashAlgorithm) -> String {
        let computed = digests(algorithm);
        set(name, computed.header.as_bytes(), &other(algorithm))
    }

    /// The Message-Instance `m=<number>; h=<hashes>` compared with `computed`, with the string
    /// of a result other than PASS.
    fn check(number: &str, hashes: &str, computed: &Computed) -> Result<(), String> {
        let field = format!("m={number}; h={hashes}");
        let instance = read(field.as_bytes(), &Limits::default()).unwrap();
        match compare(field.as_bytes(), &instance, computed) {
            Ok(()) => Ok(()),
            Err(failed) => Err(failed.draft_text(field.as_bytes(), &instance).unwrap()),
        }
    }

    /// `FAIL: Message-Instance m=1 <problem>`.
    fn fail(problem: &str) -> Result<(), String> {
        Err(format!("FAIL: Message-Instance m=1 {problem}"))
    }

    /// `PERMERROR: Message-Instance m=<number> algorithm <name> unknown`.
    fn unknown(number: &str, name: &str) -> Result<(), String> {
        Err(format!(
            "PERMERROR: Message-Instance m={number} algorithm {name} unknown"
        ))
    }

    /// DV2-017, draft-09 §6.1, §6.2, §14.7: one hash-set.
    #[test]
    fn dv2_017_one_hash_set() {
        let sha256 = HashAlgorithm::Sha256;
        let computed = both();
        let good = good("sha256", sha256);
        assert_eq!(check("1", &good, &computed), Ok(()));
        let header = fail("header hash sha256 mismatch");
        assert_eq!(check("1", &bad_header("sha256", sha256), &computed), header);
        let body = fail("body hash sha256 mismatch");
        assert_eq!(check("1", &bad_body("sha256", sha256), &computed), body);
        let neither = set("sha256", &other(sha256), &other(sha256));
        assert_eq!(check("1", &neither, &computed), header);
        let body_digest = digests(sha256).body;
        let short = set("sha256", &[0; 31], body_digest.as_bytes());
        assert_eq!(check("1", &short, &computed), header);
    }

    /// DV2-018, DK2-010, draft-09 §2.14, §3.1, §14.7, ADR 0080: hash-names that name no hash.
    #[test]
    fn dv2_018_unknown_hash_names() {
        let computed = both();
        let sha1 = good("sha1", HashAlgorithm::Sha256);
        assert_eq!(check("01", &sha1, &computed), unknown("01", "sha1"));
        let upper = good("SHA256", HashAlgorithm::Sha256);
        assert_eq!(check("01", &upper, &computed), unknown("01", "SHA256"));
    }

    /// DV2-019, DK2-010, draft-09 §14.7: one group of several hash-sets.
    #[test]
    fn dv2_019_one_group() {
        let (sha256, sha512) = (HashAlgorithm::Sha256, HashAlgorithm::Sha512);
        let computed = both();
        let hashes = format!("{},{}", good("sha256", sha256), good("sha512", sha512));
        assert_eq!(check("1", &hashes, &computed), Ok(()));
        let hashes = format!("{},{}", good("sha256", sha256), bad_body("sha512", sha512));
        assert_eq!(
            check("1", &hashes, &computed),
            fail("body hash sha512 mismatch")
        );
        let hashes = format!("{},{}", good("sha1", sha256), good("sha256", sha256));
        assert_eq!(check("1", &hashes, &computed), unknown("1", "sha1"));
        let hashes = format!("{},{}", good("sha1", sha256), bad_header("sha256", sha256));
        let expected = fail("header hash sha256 mismatch");
        assert_eq!(check("1", &hashes, &computed), expected);
        let first = bad_header("sha512", sha512);
        let hashes = format!("{first},{}", bad_header("sha256", sha256));
        let expected = fail("header hash sha512 mismatch");
        assert_eq!(check("1", &hashes, &computed), expected);
        let hashes = format!("{},{}", good("sha256", sha256), good("sha1", sha256));
        assert_eq!(check("1", &hashes, &computed), unknown("1", "sha1"));
        let hashes = format!("{},{}", bad_header("sha256", sha256), good("sha1", sha256));
        let expected = fail("header hash sha256 mismatch");
        assert_eq!(check("1", &hashes, &computed), expected);
    }

    /// SIGN-098, DK2-014 and draft-09 §14.7: the header hashes of a group, without its body hashes.
    #[test]
    fn sign_098_header_hashes_without_body_hashes() {
        let (sha256, sha512) = (HashAlgorithm::Sha256, HashAlgorithm::Sha512);
        for (first, second, fails) in [
            (bad_body("sha256", sha256), good("sha512", sha512), false),
            (bad_header("sha256", sha256), good("sha512", sha512), true),
            (good("sha256", sha256), bad_header("sha512", sha512), true),
        ] {
            let field = format!(" m=1; h={first},{second}");
            let instance = read(field.as_bytes(), &Limits::default()).unwrap();
            assert_eq!(header_fails(field.as_bytes(), &instance, &both()), fails);
        }
    }

    /// DV2-020, DK2-010, draft-09 §14.7: several groups.
    #[test]
    fn dv2_020_several_groups() {
        let (sha256, sha512) = (HashAlgorithm::Sha256, HashAlgorithm::Sha512);
        let computed = both();
        let hashes = format!("{}|{}", good("sha1", sha256), good("sha256", sha256));
        assert_eq!(check("1", &hashes, &computed), Ok(()));
        let hashes = format!("{}|{}", bad_body("sha256", sha256), good("sha512", sha512));
        assert_eq!(check("1", &hashes, &computed), Ok(()));
        let hashes = format!(
            "{}|{}",
            bad_body("sha256", sha256),
            bad_body("sha512", sha512)
        );
        let none = fail("no group of hashes passed");
        assert_eq!(check("1", &hashes, &computed), none);
        let hashes = format!("{}|{}", good("sha1", sha256), bad_header("sha256", sha256));
        assert_eq!(check("1", &hashes, &computed), none);
        let hashes = format!("{}|{}", bad_header("sha256", sha256), good("sha1", sha256));
        assert_eq!(check("1", &hashes, &computed), none);
        let hashes = format!("{}|{}", good("sha1", sha256), good("sha3", sha256));
        assert_eq!(check("1", &hashes, &computed), unknown("1", "sha1"));
    }

    /// The `c` step of DV2-047, past the end of the version it reads.
    const PAST_END: &str = r#"{"c":[3,9]}"#;

    /// The first step of the body recipe.
    const BODY_STEP: BrokenStep = BrokenStep {
        recipe: Recipe::Body,
        step: 0,
    };

    /// One Message-Instance of the tests: `m=`, the field and what it reads to, and its result.
    #[derive(Clone)]
    struct Compared {
        number: usize,
        field: String,
        instance: MessageInstance,
        result: Result<(), Failed>,
    }

    /// The Message-Instance `m=<number>; h=<hashes>` compared with [`both`], whose body recipe
    /// holds only `broken`, a step past the end, if any.
    fn compared(number: usize, hashes: &str, broken: Option<&str>) -> Compared {
        match broken {
            Some(step) => holding(number, hashes, (&format!(r#"{{"b":[{step}]}}"#), BODY_STEP)),
            None => build(format!("m={number}; h={hashes}"), number, None),
        }
    }

    /// The Message-Instance `m=<number>; h=<hashes>` compared with [`both`], whose `r=` encodes
    /// `json`, where `broken` went past the end.
    fn holding(number: usize, hashes: &str, (json, broken): (&str, BrokenStep)) -> Compared {
        let mut encoded = Vec::new();
        base64::encode(json.as_bytes(), &mut encoded);
        let encoded = String::from_utf8(encoded).unwrap();
        let field = format!("m={number}; h={hashes}; r={encoded}");
        build(field, number, Some(broken))
    }

    /// The Message-Instance `field`, numbered `number`, compared with [`both`], with `broken`.
    fn build(field: String, number: usize, broken: Option<BrokenStep>) -> Compared {
        let instance = read(field.as_bytes(), &Limits::default()).unwrap();
        let own = compare(field.as_bytes(), &instance, &both());
        let result = holder(own, broken);
        Compared {
            number,
            field,
            instance,
            result,
        }
    }

    /// The string of `failed`, the result of `compared`.
    fn string(compared: &Compared, failed: &Failed) -> String {
        let field = compared.field.as_bytes();
        failed.draft_text(field, &compared.instance).unwrap()
    }

    /// The result of `compared`, with its string.
    fn text(compared: &Compared) -> Result<(), String> {
        match &compared.result {
            Ok(()) => Ok(()),
            Err(failed) => Err(string(compared, failed)),
        }
    }

    /// The combined result of `instances`, handed over in that order, and of `unbuilt`, the
    /// `m=` of an instance whose version isn't built, with the string of the one that decides.
    fn combined(instances: &[Compared], unbuilt: Option<usize>) -> Result<(), String> {
        let mut checks = Vec::new();
        for (at, compared) in instances.iter().enumerate() {
            let (number, result) = (compared.number, Some(compared.result.clone()));
            checks.push(InstanceCheck { number, at, result });
        }
        if let Some(number) = unbuilt {
            let (at, result) = (instances.len(), None);
            checks.push(InstanceCheck { number, at, result });
        }
        match combine_instances(&checks) {
            Ok(()) => Ok(()),
            Err(decided) => Err(string(&instances[decided.at], &decided.failed)),
        }
    }

    /// `FAIL: Message-Instance m=<number> <problem>`.
    fn failed(number: usize, problem: &str) -> Result<(), String> {
        Err(format!("FAIL: Message-Instance m={number} {problem}"))
    }

    /// `PERMERROR: Message-Instance m=<number> recipe <PAST_END> is invalid`.
    fn invalid(number: usize) -> Result<(), String> {
        Err(format!(
            "PERMERROR: Message-Instance m={number} recipe {PAST_END} is invalid"
        ))
    }

    /// DK2-010, draft-09 §13, §14.7, ADR 0096: the instances combine as hash-all, and the
    /// highest `m=` with the combined state decides (DV2-046).
    #[test]
    fn dv2_046_the_highest_instance_decides() {
        let sha256 = HashAlgorithm::Sha256;
        let (good, sha1) = (good("sha256", sha256), good("sha1", sha256));
        let all = [
            compared(3, &good, None),
            compared(2, &good, None),
            compared(1, &good, None),
        ];
        assert_eq!(combined(&all, None), Ok(()));
        let failing = [
            compared(3, &sha1, None),
            compared(2, &bad_body("sha256", sha256), None),
            compared(1, &bad_header("sha256", sha256), None),
        ];
        let body = failed(2, "body hash sha256 mismatch");
        assert_eq!(combined(&failing, None), body);
        let unknown_twice = [
            compared(3, &good, None),
            compared(2, &sha1, None),
            compared(1, &sha1, None),
        ];
        assert_eq!(combined(&unknown_twice, None), unknown("2", "sha1"));
    }

    /// DK2-007, draft-09 §14.2, §14.7, ADR 0096: a recipe past the end gives the instance that
    /// holds it PERMERROR only when its own hashes pass (DV2-047).
    #[test]
    fn dv2_047_a_recipe_past_the_end() {
        let sha256 = HashAlgorithm::Sha256;
        let good = compared(2, &good("sha256", sha256), Some(PAST_END));
        assert_eq!(text(&good), invalid(2));
        let header = compared(2, &bad_header("sha256", sha256), Some(PAST_END));
        assert_eq!(text(&header), failed(2, "header hash sha256 mismatch"));
        let sha1 = compared(2, &self::good("sha1", sha256), Some(PAST_END));
        assert_eq!(text(&sha1), unknown("2", "sha1"));
    }

    /// draft-09 §13, §14.7, ADR 0096: an instance whose version isn't built takes no part
    /// (DV2-048).
    #[test]
    fn dv2_048_versions_that_are_not_built() {
        let sha256 = HashAlgorithm::Sha256;
        let good = good("sha256", sha256);
        let holder = compared(2, &good, Some(PAST_END));
        let passing = [compared(3, &good, None), holder.clone()];
        assert_eq!(combined(&passing, Some(1)), invalid(2));
        let failing = [compared(3, &bad_body("sha256", sha256), None), holder];
        let body = failed(3, "body hash sha256 mismatch");
        assert_eq!(combined(&failing, Some(1)), body);
    }

    /// DK2-007, draft-09 §14.2, ADR 0081, ADR 0096: the string quotes the step past the end with
    /// its numbers as written, and the place in its recipe names it (DV2-049).
    #[test]
    fn dv2_049_the_step_as_written() {
        let good = good("sha256", HashAlgorithm::Sha256);
        let body = r#"{"b":[{"c":[2,18446744073709551616]}]}"#;
        let quoted = r#"recipe {"c":[2,18446744073709551616]} is invalid"#;
        let expected = Err(format!("PERMERROR: Message-Instance m=2 {quoted}"));
        assert_eq!(text(&holding(2, &good, (body, BODY_STEP))), expected);
        let header = r#"{"h":{"subject":[{"d":["Old"]},{"c":[1,4]}]}}"#;
        let second = BrokenStep {
            recipe: Recipe::Header(0),
            step: 1,
        };
        let expected = Err(String::from(
            r#"PERMERROR: Message-Instance m=2 recipe {"c":[1,4]} is invalid"#,
        ));
        assert_eq!(text(&holding(2, &good, (header, second))), expected);
    }
}
