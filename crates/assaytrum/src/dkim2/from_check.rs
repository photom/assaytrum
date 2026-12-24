//! The From check of draft-12 §11 and §14.8 as the evaluation runs it: the From fields of each
//! version, read and checked against `d=` when the header section ends, the policy names of the
//! versions whose `d=` matches the From domain as its subdomain, and the check of each version
//! once those names have their answers (ADR 0124, ADR 0094).

use std::collections::BTreeMap;

use super::authentic::{
    Change, FromCheck, Matched, NotAuthentic, Relevant, Unauthentic, check, relevant,
};
use super::bodies::BodyHashes;
use super::fields::set::Fields;
use super::header_sets::HeaderSet;
use super::policy::{PolicyQuestion, authorized, policy_question};
use super::policy_steps::Asked;
use super::questions::Answers;
use super::recipe::{BrokenStep, Recipes};
use crate::Limits;
use crate::address::header::ListLimits;
use crate::header::section::HeaderLine;
use crate::limits::as_size;
use crate::tags::groups::OneOrMore;

/// The name of the From field.
const FROM: &[u8] = b"From";

/// The header section as received and its lines.
type Section<'a> = (&'a [u8], &'a [HeaderLine]);

/// The From fields of each version, version `k` at place `k-1`, each from the bottom up: in the
/// form of draft-12 §6.2, which tells whether a version changed them, and as written, which the
/// check reads.
type FromFields<'v> = (Vec<Vec<Vec<u8>>>, Vec<Vec<&'v [u8]>>);

/// The check of one version's From fields against the `d=` of its signature, before the answer
/// to its policy question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VersionCheck {
    /// The version, and the signature it's checked against.
    pub(crate) relevant: Relevant,
    /// The match of the From domain with `d=`, or why the From fields don't match.
    pub(crate) matched: Result<Matched, NotAuthentic>,
}

/// Why the From check can't read the versions of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NotBuilt {
    /// `step`, a `c` step in the header recipes of the Message-Instance at the place `at` of
    /// [`Fields::instances`], goes past the end, so the versions below it aren't built.
    Recipe { at: usize, step: BrokenStep },
    /// The fields don't come from the header section.
    OtherSection,
}

/// What the From check gives once its policy names have their answers: the check of each
/// version, and the policy name and answer of each version whose `d=` matches the From domain as
/// its subdomain, by version, for the trace.
pub(crate) type Checked<'a> = (OneOrMore<FromCheck>, BTreeMap<usize, Asked<'a>>);

/// The checks of the versions of `fields` that the From check reads, in ascending order, from
/// the header section `raw`, split into `lines`, with the address lists read under `limits`
/// (draft-12 §11, §14.8, ADR 0124), or why the From check doesn't run.
pub(crate) fn versions(
    section: Section<'_>,
    fields: &Fields,
    limits: &Limits,
) -> Result<OneOrMore<VersionCheck>, NotBuilt> {
    let (relaxed, values) = from_fields(section, fields)?;
    let relevant = relevant(fields, &relaxed).ok_or(NotBuilt::OtherSection)?;
    let limits = ListLimits {
        comment_depth: as_size(limits.comment_depth),
        mailbox_count: as_size(limits.mailbox_count),
        address_size: as_size(limits.address_size),
    };
    let first = version_check(relevant.first, fields, &values, &limits)?;
    let mut rest = Vec::with_capacity(relevant.rest.len());
    for found in relevant.rest {
        rest.push(version_check(found, fields, &values, &limits)?);
    }
    Ok(OneOrMore { first, rest })
}

/// The From fields of each version of `fields`, from the header section `raw`, split into
/// `lines`, or why a version isn't built.
fn from_fields<'v>(
    (raw, lines): Section<'v>,
    fields: &'v Fields,
) -> Result<FromFields<'v>, NotBuilt> {
    let mut set = HeaderSet::current(raw, lines).ok_or(NotBuilt::OtherSection)?;
    let count = fields.instance_order.len();
    let (mut relaxed, mut values) = (Vec::with_capacity(count), Vec::with_capacity(count));
    // The versions from the highest down: the header recipes of `m=k` rebuild version `k-1`
    // (§5.1), and no version comes before `m=1` (§9.2).
    for (place, at) in fields.instance_order.iter().enumerate().rev() {
        let version = (set.relaxed(FROM, raw, lines), set.values(FROM, raw, lines));
        let (Some(form), Some(written)) = version else {
            return Err(NotBuilt::OtherSection);
        };
        relaxed.push(form);
        values.push(written);
        if place == 0 {
            break;
        }
        let instance = fields.instances.get(*at).ok_or(NotBuilt::OtherSection)?;
        set = match &instance.field.recipes {
            Some(Recipes {
                header: Some(recipes),
                ..
            }) => match set.earlier(recipes) {
                Ok(earlier) => earlier,
                Err(step) => return Err(NotBuilt::Recipe { at: *at, step }),
            },
            // §5.1: no `h` means no change to the header fields.
            Some(Recipes { header: None, .. }) | None => set,
        };
    }
    relaxed.reverse();
    values.reverse();
    Ok((relaxed, values))
}

/// The check of the From fields of `found`, among `values` by version, against the `d=` of its
/// signature in `fields`, with the address list read under `limits`.
fn version_check(
    found: Relevant,
    fields: &Fields,
    values: &[Vec<&[u8]>],
    limits: &ListLimits,
) -> Result<VersionCheck, NotBuilt> {
    // The versions count from 1, and `values` holds each of them.
    let written = values.get(found.version.wrapping_sub(1));
    let (Some(written), Some(signature)) = (written, fields.signatures.get(found.at)) else {
        return Err(NotBuilt::OtherSection);
    };
    Ok(VersionCheck {
        relevant: found,
        matched: check(written, &signature.field.domain, limits),
    })
}

/// The policy names of `checks`, in lookup form, by ascending version: one for each version whose
/// `d=` matches the From domain as its subdomain, unless the name has no lookup form (dns-04 §5,
/// ADR 0094). Two versions with the same From domain give the name twice.
pub(crate) fn policy_names(checks: &OneOrMore<VersionCheck>) -> Vec<String> {
    let mut names = Vec::new();
    for version in checks {
        if let Ok(Matched::Subdomain { domain, .. }) = &version.matched
            && let PolicyQuestion::Ask(name) = policy_question(domain)
        {
            names.push(name);
        }
    }
    names
}

/// The From checks of `versions` with the answers to their policy names in `answers` (draft-12
/// §11.1, §14.8): a version whose `d=` matches the From domain as its subdomain is Authentic when
/// the answer authorizes the subdomains. `bodies` holds the body hashes of each version by `m=`
/// from 1, and a version read for its body has no check when they show the body of the version
/// before (§11.2). `None` when a policy name has no answer.
pub(crate) fn checked<'a>(
    versions: OneOrMore<VersionCheck>,
    answers: &Answers<'a>,
    bodies: &[Option<BodyHashes>],
) -> Option<Checked<'a>> {
    let mut policies = BTreeMap::new();
    let first = from_check(versions.first, answers, &mut policies)?;
    let mut rest = Vec::with_capacity(versions.rest.len());
    for version in versions.rest {
        if version.relevant.change == Change::Body && same_body(version.relevant.version, bodies) {
            continue;
        }
        rest.push(from_check(version, answers, &mut policies)?);
    }
    Some((OneOrMore { first, rest }, policies))
}

/// Whether `bodies`, the body hashes of each version, show that `version` has the body of the
/// version before. Below a null body recipe they hold neither (draft-12 §5.2), and the body counts
/// as changed (ADR 0124).
fn same_body(version: usize, bodies: &[Option<BodyHashes>]) -> bool {
    // The versions count from 1, and the one before `version` stands two places below it.
    let before = version.wrapping_sub(2);
    match (bodies.get(before), bodies.get(version.wrapping_sub(1))) {
        (Some(Some(before)), Some(Some(now))) => before == now,
        _ => false,
    }
}

/// The From check of `version` with the answer to its policy name in `answers`, which goes into
/// `policies` when `d=` matches the From domain as its subdomain. `None` when the name has no
/// answer.
fn from_check<'a>(
    version: VersionCheck,
    answers: &Answers<'a>,
    policies: &mut BTreeMap<usize, Asked<'a>>,
) -> Option<FromCheck> {
    let relevant = version.relevant;
    let result = match version.matched {
        Ok(Matched::Subdomain { removed, domain }) => {
            let asked = match policy_question(&domain) {
                // ADR 0094: no question goes out, and the domain has no policy.
                PolicyQuestion::NoPolicy(_) => None,
                PolicyQuestion::Ask(name) => Some(answers.lookup(&name)?),
            };
            policies.insert(relevant.version, asked);
            let failure = match asked {
                Some((_, lookup)) => authorized(lookup).err(),
                None => None,
            };
            match failure {
                None => Ok(Matched::Subdomain { removed, domain }),
                Some(failure) => Err(Unauthentic::Policy {
                    removed,
                    domain,
                    failure,
                }),
            }
        }
        Ok(matched @ Matched::Authentic { .. }) => Ok(matched),
        Err(why) => Err(Unauthentic::Fields(why)),
    };
    Some(FromCheck { relevant, result })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;

    use super::{NotBuilt, VersionCheck, checked, policy_names, versions};
    use crate::base64;
    use crate::crypto::HashAlgorithm;
    use crate::dkim2::State;
    use crate::dkim2::authentic::{Change, FromCheck, Matched, Relevant, Unauthentic, combine};
    use crate::dkim2::bodies::BodyHashes;
    use crate::dkim2::custody::tests::{envelope, null};
    use crate::dkim2::fields::set::{Fields, read};
    use crate::dkim2::hashes::tests::{body, hash};
    use crate::dkim2::policy::PolicyFailure;
    use crate::dkim2::policy_steps::Asked;
    use crate::dkim2::questions::asked;
    use crate::dkim2::recipe::{BrokenStep, Recipe};
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};
    use crate::header::section::split;
    use crate::tags::groups::OneOrMore;
    use crate::{Limit, Limits};

    /// The header recipe of DV2-067 that gives version 1 its own From field.
    pub(crate) const NEWS: &str = r#"{"h":{"from":[{"d":[" b@News.void.test"]}]}}"#;

    /// A header recipe whose `c` step names a From field past the one there is.
    pub(crate) const PAST: &str = r#"{"h":{"from":[{"c":[2,2]}]}}"#;

    /// A header section with the From field `a@<from>`, the Message-Instance fields `m=2`, with
    /// the recipes `recipes` as JSON, and `m=1`, and the DKIM2-Signatures `i=2` with `m=2`,
    /// `d=<high>` and `two`, and `i=1` with `m=1`, `d=<low>` and `one`, each for `ed25519-sha256`
    /// with `t=1700000000`. The chain of custody holds for MAIL FROM `<>` and RCPT TO
    /// `<b@void.test>` when `rt=<b@mail.void.test>` of `i=1` matches `d=<high>`.
    pub(crate) fn two_versions(from: &str, recipes: &str, (low, high): (&str, &str)) -> String {
        let mut encoded = Vec::new();
        base64::encode(recipes.as_bytes(), &mut encoded);
        let recipes = String::from_utf8(encoded).unwrap();
        let (top, below) = (null(), envelope("<>", &["<b@mail.void.test>"]));
        let tags = "t=1700000000; s=";
        format!(
            "From: a@{from}\r\n\
             Message-Instance: m=2; h=sha256:AAAA:BBBB; r={recipes}\r\n\
             Message-Instance: m=1; h=sha256:AAAA:BBBB\r\n\
             DKIM2-Signature: i=2; m=2; {tags}two:ed25519-sha256:AAAA; d={high}; {top}\r\n\
             DKIM2-Signature: i=1; m=1; {tags}one:ed25519-sha256:AAAA; d={low}; {below}\r\n"
        )
    }

    /// The DKIM2 fields of `raw` and the checks of its versions.
    fn read_versions(raw: &str) -> (Fields, Result<OneOrMore<VersionCheck>, NotBuilt>) {
        let (bytes, limits) = (raw.as_bytes(), Limits::default());
        let section = split(bytes);
        let fields = read(bytes, &section, &limits).unwrap().unwrap();
        let checks = versions((bytes, section.lines()), &fields, &limits);
        (fields, checks)
    }

    /// The check of `version` against the signature `i=<sequence>` of `fields`, which match.
    fn version(
        fields: &Fields,
        (version, sequence): (usize, usize),
        matched: Matched,
    ) -> VersionCheck {
        let at = fields.signature_order[sequence - 1];
        let change = Change::From;
        let relevant = Relevant {
            version,
            at,
            change,
        };
        let matched = Ok(matched);
        VersionCheck { relevant, matched }
    }

    /// A match of `d=` with the From domain `domain` once one label is gone.
    fn subdomain(domain: &str) -> Matched {
        let domain = domain.to_owned();
        Matched::Subdomain { removed: 1, domain }
    }

    /// A From domain of 243 octets, whose policy name goes over 253 octets.
    fn long() -> String {
        let labels = [
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(60),
        ];
        labels.join(".")
    }

    /// DV2-067, DK2-012, DNS-008, ADR 0124, ADR 0094, dns-04 §5, draft-12 §11, §14.8: the
    /// versions that the From check reads when the header section ends, and their policy
    /// names by ascending version.
    #[test]
    fn dv2_067_the_versions_and_their_policy_names() {
        let low = "x.news.void.test";
        let raw = two_versions("void.test", NEWS, (low, "mail.void.test"));
        let (fields, checks) = read_versions(&raw);
        let checks = checks.unwrap();
        let first = version(&fields, (1, 1), subdomain("News.void.test"));
        let second = version(&fields, (2, 2), subdomain("void.test"));
        let expected = OneOrMore {
            first,
            rest: vec![second],
        };
        assert_eq!(checks, expected);
        let names = ["_domainkey.News.void.test", "_domainkey.void.test"];
        assert_eq!(policy_names(&checks), names);
        let raw = two_versions("void.test", NEWS, (low, "void.test"));
        let (fields, checks) = read_versions(&raw);
        let checks = checks.unwrap();
        let domain = String::from("void.test");
        let authentic = Matched::Authentic { removed: 0, domain };
        assert_eq!(checks.rest, [version(&fields, (2, 2), authentic)]);
        assert_eq!(policy_names(&checks), ["_domainkey.News.void.test"]);
        let raw = two_versions(&long(), NEWS, (low, &format!("x.{}", long())));
        let (fields, checks) = read_versions(&raw);
        let checks = checks.unwrap();
        assert_eq!(checks.rest, [version(&fields, (2, 2), subdomain(&long()))]);
        assert_eq!(policy_names(&checks), ["_domainkey.News.void.test"]);
        let raw = two_versions("void.test", PAST, (low, "mail.void.test"));
        let (fields, checks) = read_versions(&raw);
        let recipe = Recipe::Header(0);
        let step = BrokenStep { recipe, step: 0 };
        let at = fields.instance_order[1];
        assert_eq!(checks, Err(NotBuilt::Recipe { at, step }));
    }

    /// The policy name and the place of the answer of each version in `policies`, with `lookups`
    /// the answers.
    fn shown(policies: &BTreeMap<usize, Asked<'_>>, lookups: &[Lookup<'_>]) -> ShownPolicies {
        let mut shown = Vec::new();
        for (version, asked) in policies {
            let Some((name, lookup)) = asked else {
                shown.push((*version, None));
                continue;
            };
            let place = place(lookup, lookups);
            shown.push((*version, Some(((*name).to_owned(), place))));
        }
        shown
    }

    /// The place of `lookup` among `lookups`, which hold it.
    fn place(lookup: &Lookup<'_>, lookups: &[Lookup<'_>]) -> usize {
        for (at, given) in lookups.iter().enumerate() {
            if std::ptr::eq(lookup, given) {
                return at;
            }
        }
        panic!("the lookups hold the answer");
    }

    /// Each version with its policy name and the place of its answer, if it asked one.
    type ShownPolicies = Vec<(usize, Option<(String, usize)>)>;

    /// DV2-068, DK2-012, REC-054, ADR 0094, dns-04 §5, draft-12 §11.1, §14.8: the From check
    /// with the answers to its policy names.
    #[test]
    fn dv2_068_the_policy_answers() {
        let low = "x.news.void.test";
        let raw = two_versions("void.test", NEWS, (low, "mail.void.test"));
        let (fields, checks) = read_versions(&raw);
        let checks = checks.unwrap();
        let mut questions = asked(raw.as_bytes(), &fields);
        questions.ask_policies(policy_names(&checks));
        let strict = Answer::Records(vec![Record::Txt(vec![b"v=DKIM1; f=strict".to_vec()])]);
        let (none, absent) = (Answer::NoRecords, Answer::NameNotFound);
        let lookups = [
            Lookup::Answer(&none),
            Lookup::Answer(&none),
            Lookup::Answer(&absent),
            Lookup::Answer(&strict),
        ];
        let (from, policies) = checked(checks.clone(), &questions.answers(&lookups), &[]).unwrap();
        let first = FromCheck {
            relevant: Relevant {
                version: 1,
                at: fields.signature_order[0],
                change: Change::From,
            },
            result: Ok(subdomain("News.void.test")),
        };
        let failure = PolicyFailure::Strict;
        let domain = String::from("void.test");
        let second = FromCheck {
            relevant: Relevant {
                version: 2,
                at: fields.signature_order[1],
                change: Change::From,
            },
            result: Err(Unauthentic::Policy {
                removed: 1,
                domain,
                failure,
            }),
        };
        assert_eq!(from.first, first);
        assert_eq!(from.rest, [second]);
        let news = Some((String::from("_domainkey.News.void.test"), 2));
        let void = Some((String::from("_domainkey.void.test"), 3));
        assert_eq!(shown(&policies, &lookups), [(1, news), (2, void)]);
        // SAF-002: the check passes a question that it refused as a lookup that reached the limit.
        let refused = [
            Lookup::Answer(&none),
            Lookup::Answer(&none),
            Lookup::Answer(&absent),
            Lookup::Limited(Limit::DnsQuestionCount),
        ];
        let (from, _) = checked(checks.clone(), &questions.answers(&refused), &[]).unwrap();
        let domain = String::from("void.test");
        let failure = PolicyFailure::Refused;
        let why = Unauthentic::Policy {
            removed: 1,
            domain,
            failure,
        };
        assert_eq!(why.state(Change::From), State::Permanent);
        assert_eq!(from.rest[0].result, Err(why));
        let unanswered = questions.answers(&lookups[..3]);
        assert!(checked(checks, &unanswered, &[]).is_none());
        let raw = two_versions(&long(), NEWS, (low, &format!("x.{}", long())));
        let (fields, checks) = read_versions(&raw);
        let checks = checks.unwrap();
        let mut questions = asked(raw.as_bytes(), &fields);
        questions.ask_policies(policy_names(&checks));
        let (from, policies) = checked(checks, &questions.answers(&lookups[1..]), &[]).unwrap();
        assert_eq!(from.rest[0].result, Ok(subdomain(&long())));
        // The key name of `i=2` has no lookup form, so the policy name is the second question.
        let news = Some((String::from("_domainkey.News.void.test"), 1));
        assert_eq!(shown(&policies, &lookups[1..]), [(1, news), (2, None)]);
    }

    /// The string of the From check, or `None` when it passes, of a message whose version 2 has a
    /// body recipe and the From field of version 1, and whose signature `i=2` has `d=<high>`.
    /// `bodies` are the body hashes of both versions, and `policy` answers for `void.test`.
    fn kept(high: &str, bodies: [Option<BodyHashes>; 2], policy: &Answer) -> Option<String> {
        let raw = two_versions("void.test", r#"{"b":[{"c":[1,1]}]}"#, ("void.test", high));
        let (fields, checks) = read_versions(&raw);
        let checks = checks.unwrap();
        let mut questions = asked(raw.as_bytes(), &fields);
        questions.ask_policies(policy_names(&checks));
        let mut lookups = Vec::new();
        for _ in questions.names() {
            lookups.push(Lookup::Answer(policy));
        }
        let answers = questions.answers(&lookups);
        let (from, _) = checked(checks, &answers, &bodies).unwrap();
        let failed = combine(&from).err()?;
        assert_eq!(failed.relevant.version, 2);
        failed.draft_text(raw.as_bytes(), &fields)
    }

    /// DV2-078, DK2-012, DNS-005, REC-054, draft-12 §11.2, §14.8, ADR 0124: the From field of
    /// version 1 under the body of version 2.
    #[test]
    fn dv2_078_the_body_of_the_version_before() {
        let (lists, mail) = ("lists.test", "mail.void.test");
        let changed = BodyHashes {
            sha256: hash(HashAlgorithm::Sha256, b"changed"),
            sha512: hash(HashAlgorithm::Sha512, b"changed"),
            octets: 4,
        };
        let (same, other) = ([Some(body(4)); 2], [Some(body(4)), Some(changed)]);
        let absent = Answer::NameNotFound;
        let unchanged = "PERMERROR: Message-Instance m=2 From header field is unchanged";
        let strict = Record::Txt(vec![b"v=DKIM1; f=strict".to_vec()]);
        let strict = Answer::Records(vec![strict]);
        let plain = Record::Txt(vec![b"v=DKIM1".to_vec()]);
        let several = Answer::Records(vec![plain.clone(), plain]);
        let unavailable = "TEMPERROR: DKIM2-Signature i=2 policy for void.test unavailable";
        let multiple = "PERMERROR: DKIM2-Signature i=2 multiple records for void.test policy";
        for (high, bodies, policy, expected) in [
            (lists, same, &absent, None),
            (lists, other, &absent, Some(unchanged)),
            (lists, [None, None], &absent, Some(unchanged)),
            (mail, other, &absent, None),
            (mail, other, &strict, Some(unchanged)),
            (mail, same, &strict, None),
            (
                mail,
                other,
                &Answer::TemporaryFailure(None),
                Some(unavailable),
            ),
            (mail, other, &several, Some(multiple)),
        ] {
            assert_eq!(kept(high, bodies, policy).as_deref(), expected, "{high}");
        }
    }
}
