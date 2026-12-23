//! DKIM2 Domain Policy Records (dns-03 §5, REC-054): the name that the question asks for, the TXT
//! records at `_domainkey` under a From domain, the one record that applies, whether its `f=`
//! holds `strict`, and the string of §14.8 when the answer doesn't authorize subdomains.

use super::custody::digits;
use super::fields::set::Fields;
use super::key::{hyphenated_word, version};
use super::keys::{not_fetched, record_texts};
use crate::dns::Answer;
use crate::dns::codes::Lookup;
use crate::idna::lookup::{NoLookupForm, lookup_form};
use crate::tags::groups::fws;
use crate::tags::{Grammar, Rule, TagList, TagListError};
use crate::{Limit, Limits};

/// The question that the policy step of the From check asks for a From domain (dns-03 §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PolicyQuestion {
    /// Ask for the TXT records at this name, `_domainkey.<domain>` in lookup form (DNS-008).
    Ask(String),
    /// The policy name has no lookup form within ADS-004, for this reason. No question goes out,
    /// and the domain has no Domain Policy Record, so its subdomains are authorized (ADR 0094).
    NoPolicy(NoLookupForm),
}

/// Why the answer to a policy question doesn't let the subdomains of the From domain make a From
/// field that uses it Authentic (draft-09 §3.8, §11.1, §14.8). `<value>` in each string is the
/// From domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PolicyFailure {
    /// `f=` holds `strict`: FAIL `From <value> forbids subdomain signing`.
    Strict,
    /// The check refused the question, past `dns_question_count`: PERMERROR with the limit, for
    /// which the draft has no string (SAF-002).
    Refused,
    /// The question failed, with the resolver's description, if any (DNS-009): TEMPERROR
    /// `policy for <value> unavailable`.
    Failed(Option<Vec<u8>>),
    /// The answer went over this limit, such as `answer_size`, which the check takes as a
    /// temporary failure that names the limit (GEN-005): TEMPERROR `policy for <value>
    /// unavailable`. Never `dns_question_count`, which [`authorized`] turns into
    /// [`PolicyFailure::Refused`].
    Limited(Limit),
    /// More than one record applies: PERMERROR `multiple records for <value> policy`.
    Multiple,
    /// The record breaks this rule, at this offset of the record: PERMERROR with no draft text
    /// (ADR 0027).
    Malformed(PolicyRule, usize),
}

/// Why the answer to a policy question lets the subdomains of the From domain make a From field
/// that uses it Authentic (dns-03 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Authorized {
    /// The domain has no Domain Policy Record: the name doesn't exist, it has no TXT records, or
    /// none of them applies.
    Absent,
    /// The one record that applies doesn't hold `strict` among its flags (dns-03 §5.2).
    NotStrict,
}

/// What the TXT records at `_domainkey.<domain>` gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyRead {
    /// No record is left once those whose first tag isn't `v=DKIM1` are dropped, so the domain
    /// has no policy and its subdomains are authorized (dns-03 §5).
    Absent,
    /// The one record that applies.
    Policy(Policy),
    /// More than one record is left: PERMERROR `multiple records for <value> policy`
    /// (draft-09 §14.8).
    Multiple,
    /// The record breaks a rule, at this offset of the record: PERMERROR with no draft text
    /// (ADR 0027).
    Malformed(PolicyRule, usize),
}

/// A Domain Policy Record that passed its checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Policy {
    /// Whether `f=` holds `strict`, so the domain's subdomains aren't authorized
    /// (dns-03 §5.2).
    pub(crate) strict: bool,
}

/// A rule of a Domain Policy Record (draft-09 §8, dns-03 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyRule {
    /// A rule of the tag list.
    List(Rule),
    /// A tag named twice.
    Duplicate,
    /// `dpr-f-tag`: an `f=` that isn't a list of hyphenated-words joined by `:`.
    Flags,
}

/// The question for the Domain Policy Record of `domain`, a From domain in lookup form: the
/// policy name `_domainkey.<domain>` in lookup form, or why it has none within ADS-004 (dns-03 §5,
/// DNS-008, ADR 0094).
pub(crate) fn policy_question(domain: &str) -> PolicyQuestion {
    match lookup_form(&format!("_domainkey.{domain}")) {
        Ok(name) => PolicyQuestion::Ask(name),
        Err(reason) => PolicyQuestion::NoPolicy(reason),
    }
}

/// Why `lookup`, the answer to a policy question, lets the subdomains of its domain make a From
/// field that uses the domain Authentic, or why it doesn't (draft-09 §3.8, §11.1, dns-03 §5).
pub(crate) fn authorized(lookup: &Lookup<'_>) -> Result<Authorized, PolicyFailure> {
    let records = match lookup {
        // The check passes a question that it refused as a lookup that reached this limit.
        Lookup::Limited(Limit::DnsQuestionCount) => return Err(PolicyFailure::Refused),
        Lookup::Limited(limit) => return Err(PolicyFailure::Limited(*limit)),
        Lookup::Answer(Answer::TemporaryFailure(description)) => {
            return Err(PolicyFailure::Failed(description.clone()));
        }
        // dns-03 §5: with no Domain Policy Record, subdomains are authorized.
        Lookup::Answer(Answer::NameNotFound | Answer::NoRecords) => return Ok(Authorized::Absent),
        Lookup::Answer(Answer::Records(records)) => records,
    };
    let texts = record_texts(records);
    let mut joined = Vec::with_capacity(texts.len());
    for text in &texts {
        joined.push(text.as_slice());
    }
    match read(&joined) {
        PolicyRead::Absent => Ok(Authorized::Absent),
        PolicyRead::Policy(Policy { strict: false }) => Ok(Authorized::NotStrict),
        PolicyRead::Policy(Policy { strict: true }) => Err(PolicyFailure::Strict),
        PolicyRead::Multiple => Err(PolicyFailure::Multiple),
        PolicyRead::Malformed(rule, offset) => Err(PolicyFailure::Malformed(rule, offset)),
    }
}

impl PolicyFailure {
    /// The limit that decided the PERMERROR (ADR 0098). An answer over a limit is a TEMPERROR,
    /// which keeps the reason of its step.
    pub(crate) fn limit(&self) -> Option<Limit> {
        match self {
            PolicyFailure::Refused => Some(Limit::DnsQuestionCount),
            PolicyFailure::Strict
            | PolicyFailure::Failed(_)
            | PolicyFailure::Limited(_)
            | PolicyFailure::Multiple
            | PolicyFailure::Malformed(..) => None,
        }
    }

    /// Whether the failure is TEMPERROR (draft-09 §14.8, GEN-005). Of the others, `Strict` is
    /// FAIL and the rest are PERMERROR.
    pub(crate) fn temporary(&self) -> bool {
        matches!(self, PolicyFailure::Failed(_) | PolicyFailure::Limited(_))
    }

    /// The string of draft-09 §14.8 for the signature at `at` of `fields`, with the `i=` digits
    /// as the header section `raw` writes them (ADR 0080) and `domain`, the From domain, as
    /// `<value>`. `None` for a refused question and a malformed record, for which the draft has
    /// no string, or when `raw` doesn't hold the digits.
    pub(crate) fn draft_text(
        &self,
        raw: &[u8],
        fields: &Fields,
        at: usize,
        domain: &str,
    ) -> Option<String> {
        let (state, text) = match self {
            PolicyFailure::Strict => ("FAIL", format!("From {domain} forbids subdomain signing")),
            PolicyFailure::Failed(_) | PolicyFailure::Limited(_) => {
                ("TEMPERROR", format!("policy for {domain} unavailable"))
            }
            PolicyFailure::Multiple => {
                ("PERMERROR", format!("multiple records for {domain} policy"))
            }
            PolicyFailure::Refused | PolicyFailure::Malformed(..) => return None,
        };
        let digits = digits(raw, fields, at)?;
        Some(format!("{state}: DKIM2-Signature i={digits} {text}"))
    }

    /// The text for the signature at `at` of `fields` and the From domain `domain` (ADR 0103):
    /// the draft string, or a string of assaytrum's own for a malformed record, and for a
    /// question refused past `dns_question_count`, with the value that `limits` sets.
    pub(crate) fn text(
        &self,
        raw: &[u8],
        fields: &Fields,
        (at, domain): (usize, &str),
        limits: &Limits,
    ) -> Option<String> {
        let problem = match self {
            PolicyFailure::Refused => format!("policy for {domain} {}", not_fetched(limits)),
            PolicyFailure::Malformed(..) => format!("policy for {domain} has a syntax error"),
            PolicyFailure::Strict
            | PolicyFailure::Failed(_)
            | PolicyFailure::Limited(_)
            | PolicyFailure::Multiple => return self.draft_text(raw, fields, at, domain),
        };
        let digits = digits(raw, fields, at)?;
        Some(format!("PERMERROR: DKIM2-Signature i={digits} {problem}"))
    }
}

/// Whether `record`, a TXT record at `_domainkey.<domain>` with its strings joined, applies:
/// dns-03 §5 ignores records "that do not begin with v=DKIM1", whatever the rest of them holds,
/// and a record begins with its first tag (ADR 0083).
pub(crate) fn applies(record: &[u8]) -> bool {
    matches!(version(record), Some(b"DKIM1"))
}

/// Reads `records`, the TXT records at `_domainkey.<domain>`, each with its strings joined.
pub(crate) fn read(records: &[&[u8]]) -> PolicyRead {
    let mut left = None;
    for record in records {
        if !applies(record) {
            continue;
        }
        if left.is_some() {
            return PolicyRead::Multiple;
        }
        left = Some(*record);
    }
    let Some(record) = left else {
        return PolicyRead::Absent;
    };
    match read_record(record) {
        Ok(policy) => PolicyRead::Policy(policy),
        Err((rule, offset)) => PolicyRead::Malformed(rule, offset),
    }
}

/// Reads the tags of `record`, the one record that applies, in the order of the record. Its
/// first tag is `v=DKIM1`, since [`read`] dropped every other record.
fn read_record(record: &[u8]) -> Result<Policy, (PolicyRule, usize)> {
    let list = match TagList::parse(record, Grammar::Dkim2) {
        Ok(list) => list,
        Err(TagListError::Syntax(rule, offset)) => return Err((PolicyRule::List(rule), offset)),
        Err(TagListError::Duplicate(name)) => return Err((PolicyRule::Duplicate, name.start)),
    };
    let mut strict = false;
    for tag in list.tags() {
        let (Some(name), Some(value)) =
            (record.get(tag.name.clone()), record.get(tag.value.clone()))
        else {
            continue;
        };
        // draft-09 §8: DKIM2 ignores a tag it doesn't know, and tag names match as written.
        if name == b"f" {
            strict = read_flags(value, tag.value.start)?;
        }
    }
    Ok(Policy { strict })
}

/// Whether the `f=` value `value`, which starts at `start` in the record, holds `strict`. The
/// value is empty, or hyphenated-words joined by `[FWS] ":" [FWS]`, and a flag the reader
/// doesn't know is ignored (dns-03 §5.2).
fn read_flags(value: &[u8], start: usize) -> Result<bool, (PolicyRule, usize)> {
    if value.is_empty() {
        return Ok(false);
    }
    let mut strict = false;
    let mut at = 0;
    loop {
        let end = match hyphenated_word(value, at) {
            Ok(end) => end,
            Err(broke) => return Err((PolicyRule::Flags, start + broke)),
        };
        if value.get(at..end) == Some(b"strict".as_slice()) {
            strict = true;
        }
        let after = fws(value, end, 1);
        match value.get(after) {
            // The tag list leaves the FWS at the end of a value out of it.
            None => return Ok(strict),
            Some(b':') => at = fws(value, after + 1, 1),
            Some(_) => return Err((PolicyRule::Flags, start + after)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Policy, PolicyRead, PolicyRule, read};
    use crate::tags::Rule;

    /// What the records `records` give.
    fn policy(records: &[&str]) -> PolicyRead {
        let mut octets = Vec::new();
        for record in records {
            octets.push(record.as_bytes());
        }
        read(&octets)
    }

    /// Whether the one record `record` sets `strict`.
    fn strict(record: &str) -> bool {
        match policy(&[record]) {
            PolicyRead::Policy(Policy { strict }) => strict,
            other => panic!("{record}: {other:?}"),
        }
    }

    /// REC-054, ADR 0083, dns-03 §5, §5.1, draft-09 §14.8: the records that apply.
    #[test]
    fn key_080_records_that_apply() {
        let absent: [&[&str]; 7] = [
            &[],
            &["f=strict"],
            &["v=DKIM2; f=strict"],
            &["v=DKIM1x; f=strict"],
            &["v=DKIM10; f=strict"],
            &["x=y; v=DKIM1; f=strict"],
            &["V=DKIM1; f=strict"],
        ];
        for records in absent {
            assert_eq!(policy(records), PolicyRead::Absent, "{records:?}");
        }
        let broken = policy(&["v=DKIM2 ;; broken", "v=DKIM1"]);
        assert_eq!(broken, PolicyRead::Policy(Policy { strict: false }));
        assert!(strict(" v = DKIM1 ; f = strict"));
        let two = policy(&["v=DKIM1", "v=DKIM1; f=strict"]);
        assert_eq!(two, PolicyRead::Multiple);
    }

    /// REC-054, dns-03 §5.2, draft-09 §8: `f=`, and the flags and tags the reader ignores.
    #[test]
    fn key_081_flags() {
        let cases = [
            ("v=DKIM1", false),
            ("v=DKIM1; f=", false),
            ("v=DKIM1; f=strict", true),
            ("v=DKIM1; f=future-flag : strict", true),
            ("v=DKIM1; f=STRICT", false),
            ("v=DKIM1; F=strict", false),
            ("v=DKIM1; x=1; f=strict", true),
        ];
        for (record, expected) in cases {
            assert_eq!(strict(record), expected, "{record}");
        }
    }

    /// REC-054, ADR 0027, dns-03 §5.2, draft-09 §8: malformed records, each with the rule and
    /// the offset of the first octet that broke it.
    #[test]
    fn key_082_malformed_records() {
        let cases = [
            ("v=DKIM1; f=strict; f=strict", PolicyRule::Duplicate, 19),
            ("v=DKIM1; v=DKIM1", PolicyRule::Duplicate, 9),
            ("v=DKIM1; f=1x", PolicyRule::Flags, 11),
            ("v=DKIM1; f=:strict", PolicyRule::Flags, 11),
            ("v=DKIM1; f=strict:", PolicyRule::Flags, 18),
            ("v=DKIM1; f=strict x", PolicyRule::Flags, 18),
            ("v=DKIM1; f=strict-", PolicyRule::Flags, 17),
        ];
        for (record, rule, offset) in cases {
            let read = policy(&[record]);
            assert_eq!(read, PolicyRead::Malformed(rule, offset), "{record}");
        }
        let list = policy(&["v=DKIM1;; f=strict"]);
        assert_eq!(list, PolicyRead::Malformed(PolicyRule::List(Rule::Name), 8));
    }

    /// REC-054, ADR 0083, dns-03 §2.1, §5.2: an FWS holds one fold at most.
    #[test]
    fn key_086_one_fold_on_each_side_of_a_colon() {
        assert!(strict("v=DKIM1; f=a\r\n :\r\n strict"));
        for (record, offset) in [
            ("v=DKIM1; f=a\r\n \r\n :strict", 15),
            ("v=DKIM1; f=a:\r\n \r\n strict", 16),
        ] {
            let malformed = PolicyRead::Malformed(PolicyRule::Flags, offset);
            assert_eq!(policy(&[record]), malformed, "{record:?}");
        }
        let folds = policy(&["\r\n \r\n v=DKIM1; f=strict"]);
        assert_eq!(folds, PolicyRead::Absent);
    }
}
