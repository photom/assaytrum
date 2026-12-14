//! The comparison of the hash-sets in a Message-Instance's `h=` with the header and body hashes
//! of the version it describes (draft-09 §14.7), and the string of §14.7 for a result other than
//! PASS.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use core::ops::Range;

use super::fields::instance::MessageInstance;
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

/// Why the hash-sets of a Message-Instance don't give PASS (draft-09 §14.7, ADR 0088). Each
/// `algorithm` is the range of a hash-name in the field.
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

/// The intermediate result of `set`, read from `field`. The header hash is compared first
/// (draft-09 §14.7, ADR 0088).
fn set_verdict(field: &[u8], set: &HashValues, computed: &Computed) -> Verdict {
    let digests = match algorithm(field, set) {
        Some(HashAlgorithm::Sha256) => &computed.sha256,
        Some(HashAlgorithm::Sha512) => &computed.sha512,
        None => return Verdict::Unknown(set.algorithm.clone()),
    };
    let algorithm = set.algorithm.clone();
    if set.header.as_slice() != digests.header.as_bytes() {
        Verdict::Fail(Failed::HeaderMismatch { algorithm })
    } else if set.body.as_slice() != digests.body.as_bytes() {
        Verdict::Fail(Failed::BodyMismatch { algorithm })
    } else {
        Verdict::Pass
    }
}

impl Failed {
    /// The string of draft-09 §14.7, with the `m=` digits and the hash-name as `field` writes
    /// them (ADR 0080), or `None` when `field` isn't the field that `instance` was read from.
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
        };
        Some(text)
    }
}

/// The octets of `field` in `range`, which the field's ASCII check makes text.
fn written<'a>(field: &'a [u8], range: &Range<usize>) -> Option<&'a str> {
    core::str::from_utf8(field.get(range.clone())?).ok()
}

#[cfg(test)]
mod tests {
    use super::{Computed, Digests, compare};
    use crate::Limits;
    use crate::base64;
    use crate::crypto::{Digest, HashAlgorithm, HashState};
    use crate::dkim2::fields::instance::read;

    /// The digest of `input`.
    fn hash(algorithm: HashAlgorithm, input: &[u8]) -> Digest {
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
    fn both() -> Computed {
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
    fn good(name: &str, algorithm: HashAlgorithm) -> String {
        let computed = digests(algorithm);
        set(name, computed.header.as_bytes(), computed.body.as_bytes())
    }

    /// The hash-set of `algorithm` with another header hash.
    fn bad_header(name: &str, algorithm: HashAlgorithm) -> String {
        let computed = digests(algorithm);
        set(name, &other(algorithm), computed.body.as_bytes())
    }

    /// The hash-set of `algorithm` with another body hash.
    fn bad_body(name: &str, algorithm: HashAlgorithm) -> String {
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
}
