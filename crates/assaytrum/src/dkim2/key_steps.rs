//! The trace steps of the key of one sig-set (draft-09 §14.5, dns-03 §3, §4): `dkim2.key` at
//! child 1 of `dkim2.sig_set`, the `dns.txt` question under it, and a `dkim2.key_record` for
//! each TXT record of the answer (TRC-002, REC-053).

use core::ops::Range;

use super::codes::{Dkim2Code, count, keyword, sender_data, step};
use super::fields::set::Fields;
use super::key::{Key, KeyFault, KeyRule, Problem, discarded};
use super::keys::{KeyFailure, record_texts};
use crate::dns::codes::{Lookup, dns_data, record_lookup};
use crate::dns::{Answer, QuestionType};
use crate::trace::recorder::Recorder;
use crate::{Limit, Parties, Value};

/// `dkim2.key`, child 1 of `dkim2.sig_set`, and `dns.txt`, child 1 of `dkim2.key`
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim2-tree)).
const FIRST: u64 = 1;

/// The cites of `dkim2.key`.
const KEY_CITES: [&str; 2] = [
    "draft-ietf-dkim-dkim2-spec-09 §14.5",
    "draft-ietf-dkim-dkim2-dns-03 §3",
];

/// The cites of `dkim2.key_record`, and the one it adds for `exponent`: the exponent that the
/// signing algorithm uses (ADR 0043).
const RECORD_CITES: [&str; 3] = [
    "draft-ietf-dkim-dkim2-dns-03 §3",
    "draft-ietf-dkim-dkim2-dns-03 §4",
    "draft-ietf-dkim-dkim2-spec-09 §14.5",
];
const EXPONENT_CITE: &str = "draft-ietf-dkim-dkim2-spec-09 §3.2";

/// The parties of a key name, which `s=` and `d=` of the sender build, or of a policy name,
/// which the From domain builds (DNS-008).
pub(super) const FROM_SENDER: Parties = Parties {
    caller: false,
    dns: false,
    sender: true,
};

/// The parameters of a step, in the order its entry lists them.
type Params = Vec<(&'static str, Value)>;

/// A selector of a sig-set: the header section, the DKIM2 fields read from it, the place of the
/// signature in `Fields::signatures`, and the selector, a range of its field.
pub(crate) type Selector<'a> = ((&'a [u8], &'a Fields), usize, &'a Range<usize>);

/// Records `dkim2.key` at child 1 of the sig-set at `set`, which `deciding` says is on the
/// decided path or not, for `key`, the key of `selector`. `asked` holds the key name in lookup
/// form and the answer to its question, or `None` when the name has no lookup form, which asks
/// nothing (ADR 0089).
pub(crate) fn record_key(
    recorder: &mut Recorder,
    (set, deciding): (&[u64], bool),
    selector: Selector<'_>,
    (asked, key): (Option<(&str, &Lookup<'_>)>, &Result<Key, KeyFailure>),
) {
    if !recorder.records() {
        return;
    }
    let position = [set, &[FIRST]].concat();
    // With no key, the key decides the set's result, and so do the steps that explain why.
    let decided = deciding && key.is_err();
    if let Some(asked) = asked {
        record_answer(recorder, &position, asked, (key, decided));
    }
    let mut params = Vec::new();
    let outcome = match key {
        Ok(_) => "found",
        Err(failure) => {
            push_failure(&mut params, failure);
            let ((raw, fields), at, range) = selector;
            if let Some(text) = failure.draft_text(raw, fields, at, range) {
                params.push(("draft_text", sender_data(text.as_bytes())));
            }
            match failure.temporary() {
                true => "temperror",
                false => "permerror",
            }
        }
    };
    let code = &Dkim2Code::Key;
    recorder.record(&step(
        &position,
        code,
        Some(outcome),
        &params,
        &KEY_CITES,
        decided,
    ));
}

/// The step that decided the TEMPERROR or PERMERROR of the key of the sig-set at `set`, which
/// `asked`, the key name and the answer to its question, if any, gave as `failure`: the
/// `dkim2.key_record` of the one record left that failed its checks, or else the `dkim2.key`,
/// since a `dns.txt` outcome isn't a DKIM2 state.
pub(crate) fn failed_step(
    set: &[u64],
    (asked, failure): (Option<(&str, &Lookup<'_>)>, &KeyFailure),
) -> Vec<u64> {
    let key = [set, &[FIRST]].concat();
    let one_record = match failure {
        KeyFailure::Records(Problem::Syntax(..) | Problem::Revoked) | KeyFailure::Key(_) => true,
        KeyFailure::Records(Problem::Missing | Problem::Multiple) => false,
        KeyFailure::NoLookupForm | KeyFailure::Refused => false,
        KeyFailure::Failed(_) | KeyFailure::Limited(_) => false,
    };
    let (true, Some((_, Lookup::Answer(Answer::Records(records))))) = (one_record, asked) else {
        return key;
    };
    // The records in the order of `record_answer`, which gives each a child after `dns.txt`.
    let mut texts = record_texts(records);
    texts.sort_unstable();
    let mut child = FIRST;
    for text in &texts {
        child = child.saturating_add(1);
        if !discarded(text) {
            return [key.as_slice(), &[child]].concat();
        }
    }
    key
}

/// Adds `problem`, or `limit` for a question that the check refused.
fn push_failure(params: &mut Params, failure: &KeyFailure) {
    let problem = match failure {
        KeyFailure::NoLookupForm => "no_lookup_form",
        KeyFailure::Refused => {
            params.push(("limit", keyword(Limit::DnsQuestionCount.name())));
            return;
        }
        // The `dns.txt` step shows why the question failed.
        KeyFailure::Failed(_) | KeyFailure::Limited(_) => return,
        KeyFailure::Records(problem) => problem_keyword(*problem),
        KeyFailure::Key(fault) => fault_keyword(*fault),
    };
    params.push(("problem", keyword(problem)));
}

/// Records `dns.txt` at child 1 of `key_position` for the question of `name` and its answer in
/// `lookup`, and a `dkim2.key_record` for each TXT record of the answer, in ascending order of
/// their octets, so the order of the answer changes no position. `decided` says whether the
/// missing key decides the set's result.
fn record_answer(
    recorder: &mut Recorder,
    key_position: &[u64],
    (name, lookup): (&str, &Lookup<'_>),
    (key, decided): (&Result<Key, KeyFailure>, bool),
) {
    let records = match lookup {
        // A refused question has no lookup step (SAF-002).
        Lookup::Limited(Limit::DnsQuestionCount) => return,
        Lookup::Answer(Answer::Records(records)) => records.as_slice(),
        Lookup::Answer(_) | Lookup::Limited(_) => &[],
    };
    // With no records, the answer explains the missing key.
    let asked = (QuestionType::Txt, name.as_bytes(), FROM_SENDER);
    let answer_decides = decided && records.is_empty();
    record_lookup(
        recorder,
        (key_position, FIRST),
        asked,
        lookup,
        answer_decides,
    );
    let mut texts = record_texts(records);
    texts.sort_unstable();
    let mut child = FIRST;
    for text in &texts {
        child = child.saturating_add(1);
        let position = [key_position, &[child]].concat();
        record_key_record(recorder, &position, text, (key, decided));
    }
}

/// Records the `dkim2.key_record` at `position` for the TXT record `text`, which gave `key`.
/// When no key comes out, the steps that explain why decide: the record left with a problem,
/// each record left when there are several, and each drop when none is left.
fn record_key_record(
    recorder: &mut Recorder,
    position: &[u64],
    text: &[u8],
    (key, decided): (&Result<Key, KeyFailure>, bool),
) {
    let mut params = vec![("record", dns_data(text))];
    let mut cite = RECORD_CITES.to_vec();
    // The outcome, and whether the record explains a missing key.
    let (outcome, explains) = match (discarded(text), key) {
        (true, _) => {
            let missing = matches!(key, Err(KeyFailure::Records(Problem::Missing)));
            ("dropped", missing)
        }
        (false, Ok(_)) => ("passed", false),
        (false, Err(KeyFailure::Records(Problem::Multiple))) => ("multiple", true),
        (false, Err(KeyFailure::Records(problem))) => {
            params.push(("problem", keyword(problem_keyword(*problem))));
            if let Problem::Syntax(rule, offset) = problem {
                params.push(("rule", keyword(rule_keyword(*rule))));
                params.push(("offset", count(*offset)));
            }
            ("permerror", true)
        }
        (false, Err(KeyFailure::Key(fault))) => {
            params.push(("problem", keyword(fault_keyword(*fault))));
            if matches!(fault, KeyFault::Exponent) {
                cite.push(EXPONENT_CITE);
            }
            ("permerror", true)
        }
        // A record comes only from an answer, so the question was asked and answered.
        (false, Err(KeyFailure::NoLookupForm | KeyFailure::Refused)) => return,
        (false, Err(KeyFailure::Failed(_) | KeyFailure::Limited(_))) => return,
    };
    let code = &Dkim2Code::KeyRecord;
    recorder.record(&step(
        position,
        code,
        Some(outcome),
        &params,
        &cite,
        decided && explains,
    ));
}

/// The keyword of `problem` ([DKIM2 key problems](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#dkim2-key-problems)).
fn problem_keyword(problem: Problem) -> &'static str {
    match problem {
        Problem::Missing => "missing",
        Problem::Multiple => "multiple",
        Problem::Syntax(..) => "syntax",
        Problem::Revoked => "revoked",
    }
}

/// The keyword of `fault`.
pub(crate) fn fault_keyword(fault: KeyFault) -> &'static str {
    match fault {
        KeyFault::Type => "key_type",
        KeyFault::Exponent => "exponent",
        KeyFault::Malformed => "malformed",
    }
}

/// The keyword of `rule`: the tag-list rule of draft-09 §8, or the rule of dns-03 §4.
fn rule_keyword(rule: KeyRule) -> &'static str {
    match rule {
        KeyRule::List(rule) => rule.keyword(),
        KeyRule::Duplicate => "duplicate",
        KeyRule::VersionPlace => "key-v-tag",
        KeyRule::KeyType => "key-k-tag",
        KeyRule::KeyData => "key-p-tag",
    }
}

#[cfg(test)]
mod tests {
    use super::record_key;
    use crate::crypto::rsa::tests::key as rsa_key;
    use crate::dkim2::codes::{Dkim2Code, step};
    use crate::dkim2::field_steps::tests::{Events, at, events, has};
    use crate::dkim2::fields::set::read;
    use crate::dkim2::key::Algorithm;
    use crate::dkim2::keys::{KeyFailure, key, key_name};
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};
    use crate::header::section::split;
    use crate::trace::recorder::Recorder;
    use crate::{Level, Limit, Limits, base64};

    /// The Ed25519 public key of RFC 8463 Appendix A.2.
    const ED25519: &str = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

    /// The positions of the sig-set, its `dkim2.key` and its `dns.txt`.
    const SET: [u64; 4] = [4, 4, 1, 1];
    const KEY: [u64; 5] = [4, 4, 1, 1, 1];
    const LOOKUP: [u64; 6] = [4, 4, 1, 1, 1, 1];

    /// The code of a key record step, and the positions of the first two.
    const KEY_RECORD: &str = "dkim2.key_record";
    const FIRST_RECORD: [u64; 6] = [4, 4, 1, 1, 1, 2];
    const SECOND_RECORD: [u64; 6] = [4, 4, 1, 1, 1, 3];

    /// A sig-set: its selector, its sig-name, and the algorithm that the sig-name names.
    type Set<'a> = (&'a str, &'a str, Algorithm);

    /// The sig-set `sel:ed25519-sha256`.
    const SEL: Set<'static> = ("sel", "ed25519-sha256", Algorithm::Ed25519Sha256);

    /// An answer of TXT records `texts`, each one string.
    fn records(texts: &[&str]) -> Answer {
        let mut records = Vec::new();
        for text in texts {
            records.push(Record::Txt(vec![text.as_bytes().to_vec()]));
        }
        Answer::Records(records)
    }

    /// The steps that recording the key of `set`, the sig-set of a DKIM2-Signature `i=1` with
    /// `d=void.test`, gives for the answer `lookup` at `level`, with the set on the decided path
    /// or not. At the summary level, stand-ins for the steps above the set are on the path.
    fn steps(set: Set<'_>, lookup: &Lookup<'_>, (level, deciding): (Level, bool)) -> Events {
        let (selector, sig_name, algorithm) = set;
        let raw = format!(
            "Message-Instance: m=1; h=sha256:AAAA:BBBB\r\nDKIM2-Signature: i=1; m=1; \
             t=1700000000; s={selector}:{sig_name}:AAAA; d=void.test; mf=PD4=; \
             rt=PGJAdm9pZC50ZXN0Pg==\r\n"
        );
        let bytes = raw.as_bytes();
        let fields = read(bytes, &split(bytes), &Limits::default());
        let fields = fields.unwrap().unwrap();
        let range = &fields
            .signatures
            .first()
            .unwrap()
            .field
            .signatures
            .first
            .first
            .selector;
        let name = key_name(selector.as_bytes(), b"void.test");
        let (asked, found) = match &name {
            Some(name) => (Some((name.as_str(), lookup)), key(lookup, algorithm)),
            None => (None, Err(KeyFailure::NoLookupForm)),
        };
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let selector = ((bytes, &fields), 0, range);
        record_key(&mut recorder, (&SET, deciding), selector, (asked, &found));
        if level == Level::Summary {
            for (end, decided) in [(1, false), (2, true), (3, true), (4, deciding)] {
                let above = step(&SET[..end], &Dkim2Code::Tag, None, &[], &[], decided);
                recorder.record(&above);
            }
        }
        events(&mut recorder)
    }

    /// The steps at the full level for `set` and the TXT records `texts`.
    fn full(set: Set<'_>, texts: &[&str]) -> Events {
        steps(set, &Lookup::Answer(&records(texts)), (Level::Full, true))
    }

    /// The parameters of a key with `problem`, and the string of draft-09 §14.5 in `state`, for
    /// the selector `sel`, that ends with `end`.
    fn problem(problem: &str, (state, end): (&str, &str)) -> String {
        let text = format!("{state}: DKIM2-Signature i=1 public key sel {end}");
        format!(r#"{{"problem":"{problem}","draft_text":{{"text":"{text}","from":["sender"]}}}}"#)
    }

    /// REC-053, DK2-011, ADR 0043, dns-03 §3, §4, draft-09 §14.5: a key found, and each problem
    /// of the records that leaves the set with no key (STEP-206).
    #[test]
    fn step_206_the_key_of_the_records() {
        let found = format!("k=ed25519; p={ED25519}");
        let events = full(SEL, &[&found]);
        has(&events, &KEY, ("dkim2.key", "found"), "{}");
        let lookup = format!(
            r#"{{"name":{{"text":"sel._domainkey.void.test","from":["sender"]}},"records":[[{{"text":"{found}","from":["dns"]}}]]}}"#
        );
        has(&events, &LOOKUP, ("dns.txt", "records"), &lookup);
        let (noted, other_type) = (format!("{found}; n=x"), format!("k=rsa; p={ED25519}"));
        let cases: [(&[&str], &str, &str); 6] = [
            (&[&found, &noted], "multiple", "has multiple records"),
            (&["k=ed25519; p=@"], "syntax", "has a syntax error"),
            (&[&other_type], "key_type", "algorithm mismatch"),
            (&["k=ed25519; p="], "revoked", "has been revoked"),
            (&["k=ed25519; p=AAAA"], "malformed", "is malformed"),
            (&["v=DKIM2; p=AAAA"], "missing", "does not exist"),
        ];
        for (texts, keyword, end) in cases {
            let params = problem(keyword, ("PERMERROR", end));
            has(&full(SEL, texts), &KEY, ("dkim2.key", "permerror"), &params);
        }
        let mut data = Vec::new();
        base64::encode(&rsa_key(&[0xff; 128], &[3]), &mut data);
        let exponent = format!("p={}", String::from_utf8(data).unwrap());
        let rsa = ("sel", "rsa-sha256", Algorithm::RsaSha256);
        let params = problem("exponent", ("PERMERROR", "algorithm mismatch"));
        has(
            &full(rsa, &[&exponent]),
            &KEY,
            ("dkim2.key", "permerror"),
            &params,
        );
    }

    /// REC-053, SAF-002, draft-09 §14.5, ADR 0089: no records, a question that failed or that
    /// the check refused, and a key name with no lookup form (STEP-207).
    #[test]
    fn step_207_no_records() {
        let full_level = (Level::Full, true);
        let events = steps(SEL, &Lookup::Answer(&Answer::NameNotFound), full_level);
        let params = problem("missing", ("PERMERROR", "does not exist"));
        has(&events, &KEY, ("dkim2.key", "permerror"), &params);
        let name = r#"{"name":{"text":"sel._domainkey.void.test","from":["sender"]}}"#;
        has(&events, &LOOKUP, ("dns.txt", "nxdomain"), name);
        let failed = Answer::TemporaryFailure(None);
        let events = steps(SEL, &Lookup::Answer(&failed), full_level);
        let text = "TEMPERROR: DKIM2-Signature i=1 public key sel could not be fetched";
        let params = format!(r#"{{"draft_text":{{"text":"{text}","from":["sender"]}}}}"#);
        has(&events, &KEY, ("dkim2.key", "temperror"), &params);
        has(&events, &LOOKUP, ("dns.txt", "tempfail"), name);
        let refused = Lookup::Limited(Limit::DnsQuestionCount);
        let events = steps(SEL, &refused, full_level);
        let limit = r#"{"limit":"dns_question_count"}"#;
        has(&events, &KEY, ("dkim2.key", "permerror"), limit);
        assert!(at(&events, &LOOKUP).is_none());
        let long = "a".repeat(64);
        let set = (long.as_str(), "ed25519-sha256", Algorithm::Ed25519Sha256);
        let events = steps(set, &Lookup::Answer(&Answer::NameNotFound), full_level);
        let text = format!("PERMERROR: DKIM2-Signature i=1 public key {long} does not exist");
        let params = format!(
            r#"{{"problem":"no_lookup_form","draft_text":{{"text":"{text}","from":["sender"]}}}}"#
        );
        has(&events, &KEY, ("dkim2.key", "permerror"), &params);
        assert!(at(&events, &LOOKUP).is_none());
    }

    /// The parameters of a `dkim2.key_record` for the record `text`, then the members `more`.
    fn key_record(text: &str, more: &str) -> String {
        format!(r#"{{"record":{{"text":"{text}","from":["dns"]}}{more}}}"#)
    }

    /// REC-053, DNS-006, dns-03 §3, §4.1: the records of the answer in ascending order of their
    /// octets, one that passed and one dropped (STEP-209).
    #[test]
    fn step_209_the_records_in_order() {
        let found = format!("k=ed25519; p={ED25519}");
        let dropped = "v=DKIM2; p=AAAA";
        let events = full(SEL, &[dropped, &found]);
        let params = key_record(&found, "");
        has(&events, &FIRST_RECORD, (KEY_RECORD, "passed"), &params);
        let params = key_record(dropped, "");
        has(&events, &SECOND_RECORD, (KEY_RECORD, "dropped"), &params);
    }

    /// REC-053, PAR-001, dns-03 §3, §4.2, §4.3, draft-09 §14.5: records left with a problem,
    /// and a record dropped (STEP-210).
    #[test]
    fn step_210_the_records_with_problems() {
        let found = format!("k=ed25519; p={ED25519}");
        let noted = format!("{found}; n=x");
        let events = full(SEL, &[&found, &noted]);
        let code = (KEY_RECORD, "multiple");
        has(&events, &FIRST_RECORD, code, &key_record(&found, ""));
        has(&events, &SECOND_RECORD, code, &key_record(&noted, ""));
        let syntax = r#","problem":"syntax","rule":"key-p-tag","offset":13"#;
        let other_type = format!("k=rsa; p={ED25519}");
        let cases: [(&str, &str, &str); 4] = [
            ("k=ed25519; p=@", "permerror", syntax),
            (&other_type, "permerror", r#","problem":"key_type""#),
            ("k=ed25519; p=", "permerror", r#","problem":"revoked""#),
            ("v=DKIM2; p=AAAA", "dropped", ""),
        ];
        for (text, outcome, more) in cases {
            let (events, params) = (full(SEL, &[text]), key_record(text, more));
            has(&events, &FIRST_RECORD, (KEY_RECORD, outcome), &params);
        }
    }

    /// The positions below the set that the summary sends for `answer`, with the set on the
    /// decided path or not.
    fn below(answer: &Answer, deciding: bool) -> Vec<Vec<u64>> {
        let events = steps(SEL, &Lookup::Answer(answer), (Level::Summary, deciding));
        let mut positions = Vec::new();
        for (position, _) in events {
            if position.len() > SET.len() {
                positions.push(position);
            }
        }
        positions
    }

    /// TRC-004, draft-09 §14.5: at the summary level, a key that gives no key is on the decided
    /// path below a set on it, with the steps that explain why: its `dns.txt` when the answer
    /// has no records, else its records. Nothing is below a set off it (STEP-208).
    #[test]
    fn step_208_the_decided_path() {
        let found = format!("k=ed25519; p={ED25519}");
        assert!(below(&records(&[&found]), true).is_empty());
        let multiple = records(&[&found, &found]);
        let both = vec![KEY.to_vec(), FIRST_RECORD.to_vec(), SECOND_RECORD.to_vec()];
        assert_eq!(below(&multiple, true), both);
        let first = vec![KEY.to_vec(), FIRST_RECORD.to_vec()];
        assert_eq!(below(&records(&["k=ed25519; p=@"]), true), first);
        assert_eq!(below(&records(&["v=DKIM2; p=AAAA"]), true), first);
        let nxdomain = vec![KEY.to_vec(), LOOKUP.to_vec()];
        assert_eq!(below(&Answer::NameNotFound, true), nxdomain);
        assert!(below(&multiple, false).is_empty());
    }
}
