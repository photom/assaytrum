//! The public key of each selector of a DKIM2 signature (draft-09 §14.5, dns-03 §3, REC-053): the
//! key name that the question asks for, and the key that the answer gives for the signature's
//! algorithm, or why it gives none, with the string of §14.5.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use core::ops::Range;

use super::custody::digits;
use super::fields::set::Fields;
use super::key::{self, Algorithm, Key, KeyFault, KeyRead, Problem};
use crate::dns::codes::Lookup;
use crate::dns::{Answer, Record};
use crate::idna::lookup::lookup_form;
use crate::{Limit, Limits};

/// Why a selector has no key to verify with (draft-09 §14.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeyFailure {
    /// The key name has no lookup form within ADS-004, so no question goes out (ADR 0089):
    /// PERMERROR, `does not exist`.
    NoLookupForm,
    /// The check refused the question, past `dns_question_count`: PERMERROR with the limit, for
    /// which the draft has no string (SAF-002).
    Refused,
    /// The question failed, with the resolver's description, if any (DNS-009): TEMPERROR,
    /// `could not be fetched`.
    Failed(Option<Vec<u8>>),
    /// The answer went over this limit, such as `answer_size`, which the check takes as a
    /// temporary failure that names the limit (GEN-005): TEMPERROR, `could not be fetched`.
    /// Never `dns_question_count`, which [`key`] turns into [`KeyFailure::Refused`].
    Limited(Limit),
    /// A problem with the records: PERMERROR.
    Records(Problem),
    /// The record's key doesn't fit the algorithm or doesn't decode: PERMERROR.
    Key(KeyFault),
}

/// The lookup form of the key name `<selector>._domainkey.<domain>`, or `None` when it has none
/// within ADS-004 (dns-03 §3, DNS-008).
pub(crate) fn key_name(selector: &[u8], domain: &[u8]) -> Option<String> {
    let selector = core::str::from_utf8(selector).ok()?;
    let domain = core::str::from_utf8(domain).ok()?;
    lookup_form(&format!("{selector}._domainkey.{domain}")).ok()
}

/// The key that `lookup`, the answer to a key question, gives for a signature made with
/// `algorithm`.
pub(crate) fn key(lookup: &Lookup<'_>, algorithm: Algorithm) -> Result<Key, KeyFailure> {
    let records = match lookup {
        // The check passes a question that it refused as a lookup that reached this limit.
        Lookup::Limited(Limit::DnsQuestionCount) => return Err(KeyFailure::Refused),
        Lookup::Limited(limit) => return Err(KeyFailure::Limited(*limit)),
        Lookup::Answer(Answer::TemporaryFailure(description)) => {
            return Err(KeyFailure::Failed(description.clone()));
        }
        // REC-053: a name that doesn't exist, or that has no TXT records, has no key.
        Lookup::Answer(Answer::NameNotFound | Answer::NoRecords) => {
            return Err(KeyFailure::Records(Problem::Missing));
        }
        Lookup::Answer(Answer::Records(records)) => records,
    };
    let texts = record_texts(records);
    let mut joined = Vec::with_capacity(texts.len());
    for text in &texts {
        joined.push(text.as_slice());
    }
    match key::read(&joined) {
        KeyRead::Key(record) => match key::check(record, algorithm) {
            Ok(found) => Ok(found),
            Err(fault) => Err(KeyFailure::Key(fault)),
        },
        KeyRead::Problem(problem) => Err(KeyFailure::Records(problem)),
    }
}

/// The text of each TXT record of `records`, with its strings joined with nothing between them
/// (dns-03 §3, §5).
pub(super) fn record_texts(records: &[Record]) -> Vec<Vec<u8>> {
    let mut texts = Vec::with_capacity(records.len());
    for record in records {
        // VAL-120 to VAL-125: the answer to a TXT question holds TXT records only.
        if let Record::Txt(strings) = record {
            texts.push(strings.concat());
        }
    }
    texts
}

impl KeyFailure {
    /// The limit that decided the PERMERROR (ADR 0098). An answer over a limit is a TEMPERROR,
    /// which keeps the reason of its step.
    pub(crate) fn limit(&self) -> Option<Limit> {
        match self {
            KeyFailure::Refused => Some(Limit::DnsQuestionCount),
            KeyFailure::NoLookupForm
            | KeyFailure::Failed(_)
            | KeyFailure::Limited(_)
            | KeyFailure::Records(_)
            | KeyFailure::Key(_) => None,
        }
    }

    /// Whether the failure is TEMPERROR, which a later question can turn into a key (draft-09
    /// §14.5, §14.6).
    pub(crate) fn temporary(&self) -> bool {
        matches!(self, KeyFailure::Failed(_) | KeyFailure::Limited(_))
    }

    /// The string of draft-09 §14.5 for the signature at `at` of `fields`, with the `i=` digits
    /// and the selector `selector`, a range of the signature's field, as the header section `raw`
    /// writes them (ADR 0080). `None` for a refused question, for which the draft has no string,
    /// or when `raw` doesn't hold them.
    pub(crate) fn draft_text(
        &self,
        raw: &[u8],
        fields: &Fields,
        at: usize,
        selector: &Range<usize>,
    ) -> Option<String> {
        let (state, problem) = match self {
            KeyFailure::NoLookupForm => ("PERMERROR", Problem::Missing.text()),
            KeyFailure::Refused => return None,
            KeyFailure::Failed(_) | KeyFailure::Limited(_) => ("TEMPERROR", "could not be fetched"),
            KeyFailure::Records(problem) => ("PERMERROR", problem.text()),
            KeyFailure::Key(fault) => ("PERMERROR", fault.text()),
        };
        public_key_text(raw, fields, (at, selector), (state, problem))
    }

    /// The text for the signature at `at` of `fields` and the selector `selector` (ADR 0093):
    /// the draft string, or for a refused question, a string of assaytrum's own with the value
    /// that `limits` sets for `dns_question_count`.
    pub(crate) fn text(
        &self,
        raw: &[u8],
        fields: &Fields,
        (at, selector): (usize, &Range<usize>),
        limits: &Limits,
    ) -> Option<String> {
        match self {
            KeyFailure::Refused => {
                let problem = not_fetched(limits);
                public_key_text(raw, fields, (at, selector), ("PERMERROR", &problem))
            }
            KeyFailure::NoLookupForm
            | KeyFailure::Failed(_)
            | KeyFailure::Limited(_)
            | KeyFailure::Records(_)
            | KeyFailure::Key(_) => self.draft_text(raw, fields, at, selector),
        }
    }
}

/// `<state>: DKIM2-Signature i=<x> public key <s1> <problem>`, the form of draft-09 §14.5, for
/// the signature at `at` of `fields` and the selector `selector`, a range of the signature's
/// field, with the `i=` digits and the selector as the header section `raw` writes them (ADR
/// 0080). `None` when `raw` doesn't hold them.
pub(super) fn public_key_text(
    raw: &[u8],
    fields: &Fields,
    (at, selector): (usize, &Range<usize>),
    (state, problem): (&str, &str),
) -> Option<String> {
    let digits = digits(raw, fields, at)?;
    let field = raw.get(fields.signatures.get(at)?.value.clone())?;
    let name = core::str::from_utf8(field.get(selector.clone())?).ok()?;
    Some(format!(
        "{state}: DKIM2-Signature i={digits} public key {name} {problem}"
    ))
}

/// The end of the text for a question that the check refused, with the value that `limits`
/// sets for `dns_question_count` (ADR 0093).
pub(super) fn not_fetched(limits: &Limits) -> String {
    let count = limits.dns_question_count;
    format!(
        "not fetched, past the verifier's limit of {count} distinct DNS queries for the message"
    )
}

#[cfg(test)]
mod tests {
    use super::{KeyFailure, key, key_name};
    use crate::dkim2::fields::set::{Fields, read};
    use crate::dkim2::key::{Algorithm, Key, KeyFault, Problem};
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};
    use crate::header::section::split;
    use crate::{Limit, Limits};

    /// The Ed25519 public key of RFC 8463 Appendix A.2.
    const ED25519: &str = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

    /// The key that the answer of TXT records `records`, each given as its strings, gives for an
    /// `ed25519-sha256` signature.
    fn from_records(records: &[&[&str]]) -> Result<Key, KeyFailure> {
        let mut answer = Vec::new();
        for strings in records {
            let mut texts = Vec::new();
            for text in *strings {
                texts.push(text.as_bytes().to_vec());
            }
            answer.push(Record::Txt(texts));
        }
        let answer = Answer::Records(answer);
        key(&Lookup::Answer(&answer), Algorithm::Ed25519Sha256)
    }

    /// The key that `answer` gives for an `ed25519-sha256` signature.
    fn from_answer(answer: &Answer) -> Result<Key, KeyFailure> {
        key(&Lookup::Answer(answer), Algorithm::Ed25519Sha256)
    }

    /// DKIM2-Signature `i=01` with the selector `sel`, in a header section.
    const HEADER: &str = concat!(
        "Message-Instance: m=1; h=sha256:AAAA:BBBB\r\n",
        "DKIM2-Signature: i=01; m=1; t=1700000000; s=sel:ed25519-sha256:AAAA; d=void.test; ",
        "mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg==\r\n",
    );

    /// The DKIM2 fields of `HEADER`.
    fn fields() -> Fields {
        let bytes = HEADER.as_bytes();
        read(bytes, &split(bytes), &Limits::default())
            .unwrap()
            .unwrap()
    }

    /// The string of `failure` for the selector of `HEADER`.
    fn text(failure: &KeyFailure) -> Option<String> {
        strings(failure, &Limits::default()).0
    }

    /// The draft string and the text of `failure` for the selector of `HEADER`, with `limits`.
    fn strings(failure: &KeyFailure, limits: &Limits) -> (Option<String>, Option<String>) {
        let fields = fields();
        let selector = fields.signatures[0]
            .field
            .signatures
            .first
            .first
            .selector
            .clone();
        let raw = HEADER.as_bytes();
        let draft = failure.draft_text(raw, &fields, 0, &selector);
        (draft, failure.text(raw, &fields, (0, &selector), limits))
    }

    /// KEY-083, dns-03 §3, DNS-008, ADS-004, ADR 0089, RFC 1035 §2.3.4: the key name.
    #[test]
    fn key_083_the_key_name() {
        let name = key_name(b"sel", b"void.test");
        assert_eq!(name.as_deref(), Some("sel._domainkey.void.test"));
        let name = key_name(b"sel.Sub", b"VOID.test");
        assert_eq!(name.as_deref(), Some("sel.Sub._domainkey.VOID.test"));
        let long = "a".repeat(64);
        assert_eq!(key_name(long.as_bytes(), b"void.test"), None);
        let label = "b".repeat(60);
        let domain = [label.as_str(); 4].join(".");
        assert_eq!(key_name(b"sel", domain.as_bytes()), None);
    }

    /// KEY-084, REC-053, GEN-005, dns-03 §3, draft-09 §14.5: the key that an answer gives.
    #[test]
    fn key_084_the_key_of_an_answer() {
        let record = format!("v=DKIM1; k=ed25519; p={ED25519}");
        let (head, tail) = record.split_at(12);
        let joined = from_records(&[&[head, tail]]);
        assert!(matches!(joined, Ok(Key::Ed25519(_))), "{joined:?}");
        let missing = Err(KeyFailure::Records(Problem::Missing));
        assert_eq!(fault(from_answer(&Answer::NameNotFound)), missing);
        assert_eq!(fault(from_answer(&Answer::NoRecords)), missing);
        let timeout = Some(b"timeout".to_vec());
        let failed = from_answer(&Answer::TemporaryFailure(timeout.clone()));
        assert_eq!(fault(failed), Err(KeyFailure::Failed(timeout)));
        let limited = key(
            &Lookup::Limited(Limit::AnswerSize),
            Algorithm::Ed25519Sha256,
        );
        assert_eq!(fault(limited), Err(KeyFailure::Limited(Limit::AnswerSize)));
        let refused = Lookup::Limited(Limit::DnsQuestionCount);
        let refused = key(&refused, Algorithm::Ed25519Sha256);
        assert_eq!(fault(refused), Err(KeyFailure::Refused));
        let two = from_records(&[&[&record], &[&record]]);
        assert_eq!(fault(two), Err(KeyFailure::Records(Problem::Multiple)));
    }

    /// The failure of `result`, with no key, which has no equality.
    fn fault(result: Result<Key, KeyFailure>) -> Result<(), KeyFailure> {
        match result {
            Ok(_) => Ok(()),
            Err(failure) => Err(failure),
        }
    }

    /// KEY-085, draft-09 §14.5, ADR 0080, ADR 0089, SAF-002: the string of each key failure.
    #[test]
    fn key_085_the_strings() {
        let expected = "PERMERROR: DKIM2-Signature i=01 public key sel does not exist";
        assert_eq!(text(&KeyFailure::NoLookupForm).as_deref(), Some(expected));
        let expected = "TEMPERROR: DKIM2-Signature i=01 public key sel could not be fetched";
        assert_eq!(text(&KeyFailure::Failed(None)).as_deref(), Some(expected));
        assert!(KeyFailure::Failed(None).temporary());
        assert_eq!(text(&KeyFailure::Refused), None);
        assert!(!KeyFailure::Refused.temporary());
        let mismatch = KeyFailure::Key(KeyFault::Type);
        let expected = "PERMERROR: DKIM2-Signature i=01 public key sel algorithm mismatch";
        assert_eq!(text(&mismatch).as_deref(), Some(expected));
        assert!(!mismatch.temporary());
    }

    /// DV2-051, SAF-002, ADR 0093, draft-09 §14.5: a refused key question gives the limit that
    /// the caller set, and a failure with a draft string takes it as its text.
    #[test]
    fn dv2_051_the_text_of_a_key() {
        let four = Limits {
            dns_question_count: 4,
            ..Limits::default()
        };
        let refused = concat!(
            "PERMERROR: DKIM2-Signature i=01 public key sel not fetched, past the verifier's ",
            "limit of 4 distinct DNS queries for the message"
        );
        let refused = (None, Some(refused.to_owned()));
        assert_eq!(strings(&KeyFailure::Refused, &four), refused);
        let missing = "PERMERROR: DKIM2-Signature i=01 public key sel does not exist";
        let missing = Some(missing.to_owned());
        let both = (missing.clone(), missing);
        assert_eq!(strings(&KeyFailure::NoLookupForm, &four), both);
    }
}
