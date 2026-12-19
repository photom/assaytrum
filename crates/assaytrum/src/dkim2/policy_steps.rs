//! The trace steps of the Domain Policy Record of a From domain (draft-09 §11.1, dns-03 §5):
//! `dkim2.policy` at child 1 of `dkim2.from_version`, the `dns.txt` question under it, and a
//! `dkim2.policy_record` for each TXT record of the answer (REC-054).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use super::codes::{Dkim2Code, count, keyword, step};
use super::key_steps::FROM_SENDER;
use super::keys::record_texts;
use super::policy::{Authorized, PolicyFailure, PolicyRule, applies, authorized};
use crate::dns::codes::{Lookup, dns_data, record_lookup};
use crate::dns::{Answer, QuestionType};
use crate::trace::recorder::Recorder;
use crate::{Limit, Value};

/// `dkim2.policy`, child 1 of `dkim2.from_version`, and `dns.txt`, child 1 of `dkim2.policy`
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim2-tree)).
const FIRST: u64 = 1;

/// The cites of `dkim2.policy`.
const POLICY_CITES: [&str; 2] = [
    "draft-ietf-dkim-dkim2-spec-09 §11.1",
    "draft-ietf-dkim-dkim2-dns-03 §5",
];

/// The cites of `dkim2.policy_record`.
const RECORD_CITES: [&str; 3] = [
    "draft-ietf-dkim-dkim2-dns-03 §5",
    "draft-ietf-dkim-dkim2-dns-03 §5.1",
    "draft-ietf-dkim-dkim2-dns-03 §5.2",
];

/// The parameters of a step, in the order its entry lists them.
type Params = Vec<(&'static str, Value)>;

/// What the answer to a policy question gave.
type Answered = Result<Authorized, PolicyFailure>;

/// The policy question of a version whose `d=` matched the From domain as its subdomain: the
/// policy name in lookup form and the answer to its question, or `None` when the name has no
/// lookup form, which asks nothing (ADR 0094).
pub(crate) type Asked<'a> = Option<(&'a str, &'a Lookup<'a>)>;

/// Records `dkim2.policy` at child 1 of the version at `version`, for the policy question
/// `asked`. `deciding` says whether the version decides the From check.
pub(crate) fn record_policy(
    recorder: &mut Recorder,
    (version, deciding): (&[u64], bool),
    asked: Asked<'_>,
) {
    if !recorder.records() {
        return;
    }
    let position = [version, &[FIRST]].concat();
    let mut params = Vec::new();
    let (outcome, decided) = match asked {
        // ADR 0094: no question goes out, and the domain has no policy.
        None => {
            params.push(("policy", keyword("no_lookup_form")));
            ("authorized", false)
        }
        Some((name, lookup)) => {
            let answered = authorized(lookup);
            let decided = deciding && answered.is_err();
            record_answer(recorder, &position, (name, lookup), (&answered, decided));
            (push_case(&mut params, &answered), decided)
        }
    };
    let code = &Dkim2Code::Policy;
    let step = step(
        &position,
        code,
        Some(outcome),
        &params,
        &POLICY_CITES,
        decided,
    );
    recorder.record(&step);
}

/// The step that decided the From check of the version at `version` with `failure`, which the
/// answer in `asked` gave: the `dkim2.policy_record` of the one record that applies and breaks a
/// rule, or else the version's `dkim2.policy`, since a `dns.txt` outcome isn't a DKIM2 state.
pub(crate) fn failed_step(
    version: &[u64],
    (asked, failure): (Asked<'_>, &PolicyFailure),
) -> Vec<u64> {
    let policy = [version, &[FIRST]].concat();
    let (PolicyFailure::Malformed(..), Some((_, Lookup::Answer(Answer::Records(records))))) =
        (failure, asked)
    else {
        return policy;
    };
    // The records in the order of `record_answer`, which gives each a child after `dns.txt`.
    let mut texts = record_texts(records);
    texts.sort_unstable();
    let mut child = FIRST;
    for text in &texts {
        child = child.saturating_add(1);
        if applies(text) {
            return [policy.as_slice(), &[child]].concat();
        }
    }
    policy
}

/// Adds `policy` for `answered`, or `limit` for a question that the check refused, and gives
/// the outcome.
fn push_case(params: &mut Params, answered: &Answered) -> &'static str {
    let (outcome, case) = match answered {
        Ok(Authorized::Absent) => ("authorized", "absent"),
        Ok(Authorized::NotStrict) => ("authorized", "not_strict"),
        Err(PolicyFailure::Strict) => ("fail", "strict"),
        Err(PolicyFailure::Multiple) => ("permerror", "multiple"),
        Err(PolicyFailure::Malformed(..)) => ("permerror", "syntax"),
        Err(PolicyFailure::Refused) => {
            params.push(("limit", keyword(Limit::DnsQuestionCount.name())));
            return "permerror";
        }
        // The `dns.txt` step shows why the question failed.
        Err(PolicyFailure::Failed(_) | PolicyFailure::Limited(_)) => return "temperror",
    };
    params.push(("policy", keyword(case)));
    outcome
}

/// Records `dns.txt` at child 1 of `policy` for the question of `name` and its answer in
/// `lookup`, and a `dkim2.policy_record` for each TXT record of the answer, in ascending order
/// of their octets, so the order of the answer changes no position. `decided` says whether the
/// policy decides the From check.
fn record_answer(
    recorder: &mut Recorder,
    policy: &[u64],
    (name, lookup): (&str, &Lookup<'_>),
    (answered, decided): (&Answered, bool),
) {
    let records = match lookup {
        // A refused question has no lookup step (SAF-002).
        Lookup::Limited(Limit::DnsQuestionCount) => return,
        Lookup::Answer(Answer::Records(records)) => records.as_slice(),
        Lookup::Answer(_) | Lookup::Limited(_) => &[],
    };
    // With no records, the answer explains a policy that decides.
    let asked = (QuestionType::Txt, name.as_bytes(), FROM_SENDER);
    let answer_decides = decided && records.is_empty();
    record_lookup(recorder, (policy, FIRST), asked, lookup, answer_decides);
    let mut texts = record_texts(records);
    texts.sort_unstable();
    let mut child = FIRST;
    for text in &texts {
        child = child.saturating_add(1);
        let position = [policy, &[child]].concat();
        record_record(recorder, &position, text, (answered, decided));
    }
}

/// Records the `dkim2.policy_record` at `position` for the TXT record `text` of an answer that
/// gave `answered`. When the policy decides, so do the records that explain why: the one that
/// applies with `strict` or with a rule that it broke, and each one that applies when there
/// are several.
fn record_record(
    recorder: &mut Recorder,
    position: &[u64],
    text: &[u8],
    (answered, decided): (&Answered, bool),
) {
    let mut params = vec![("record", dns_data(text))];
    let (outcome, explains) = match (applies(text), answered) {
        (false, _) => ("dropped", false),
        (true, Ok(Authorized::NotStrict)) => ("passed", false),
        (true, Err(PolicyFailure::Strict)) => ("passed", true),
        (true, Err(PolicyFailure::Multiple)) => ("multiple", true),
        (true, Err(PolicyFailure::Malformed(rule, offset))) => {
            params.push(("rule", keyword(rule_keyword(*rule))));
            params.push(("offset", count(*offset)));
            ("permerror", true)
        }
        // A record that applies gives the domain a policy, and records come only from an
        // answer that the check read.
        (true, Ok(Authorized::Absent)) => return,
        (true, Err(PolicyFailure::Refused | PolicyFailure::Failed(_))) => return,
        (true, Err(PolicyFailure::Limited(_))) => return,
    };
    let code = &Dkim2Code::PolicyRecord;
    let decided = decided && explains;
    let step = step(
        position,
        code,
        Some(outcome),
        &params,
        &RECORD_CITES,
        decided,
    );
    recorder.record(&step);
}

/// The keyword of `rule`: the tag-list rule of draft-09 §8, or the rule of dns-03 §5.2.
fn rule_keyword(rule: PolicyRule) -> &'static str {
    match rule {
        PolicyRule::List(rule) => rule.keyword(),
        PolicyRule::Duplicate => "duplicate",
        PolicyRule::Flags => "dpr-f-tag",
    }
}

#[cfg(test)]
mod tests {
    use super::{Asked, record_policy};
    use crate::dkim2::codes::{Dkim2Code, step};
    use crate::dkim2::field_steps::tests::{Events, at, events, has, holds};
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};
    use crate::trace::recorder::Recorder;
    use crate::{Level, Limit};

    /// The positions of the version, its `dkim2.policy`, its `dns.txt`, and its first two
    /// records.
    const VERSION: [u64; 3] = [4, 6, 2];
    const POLICY: [u64; 4] = [4, 6, 2, 1];
    const LOOKUP: [u64; 5] = [4, 6, 2, 1, 1];
    const FIRST_RECORD: [u64; 5] = [4, 6, 2, 1, 2];
    const SECOND_RECORD: [u64; 5] = [4, 6, 2, 1, 3];

    /// The codes of the steps.
    const CODE: &str = "dkim2.policy";
    const RECORD: &str = "dkim2.policy_record";

    /// The policy name of `void.test`.
    const NAME: &str = "_domainkey.void.test";

    /// An answer of TXT records `texts`, each one string.
    fn records(texts: &[&str]) -> Answer {
        let mut answer = Vec::new();
        for text in texts {
            answer.push(Record::Txt(vec![text.as_bytes().to_vec()]));
        }
        Answer::Records(answer)
    }

    /// The steps of the policy question `asked` at `level`, for a version that decides the From
    /// check or not. At the summary level, stand-in steps above the version keep the path.
    fn steps(asked: Asked<'_>, (level, deciding): (Level, bool)) -> Events {
        let mut recorder = Recorder::new(level, None, 1 << 20);
        record_policy(&mut recorder, (&VERSION, deciding), asked);
        if level == Level::Summary {
            for (end, decided) in [(1, false), (2, true), (3, deciding)] {
                let above = step(&VERSION[..end], &Dkim2Code::Key, None, &[], &[], decided);
                recorder.record(&above);
            }
        }
        events(&mut recorder)
    }

    /// The steps at the full level of a version that decides, for the answer `answer`.
    fn full(answer: &Answer) -> Events {
        let lookup = Lookup::Answer(answer);
        steps(Some((NAME, &lookup)), (Level::Full, true))
    }

    /// The parameters of a step with the case `case`.
    fn case(case: &str) -> String {
        format!(r#"{{"policy":"{case}"}}"#)
    }

    /// The parameters of a record step for `text`.
    fn record(text: &str) -> String {
        format!(r#"{{"record":{{"text":"{text}","from":["dns"]}}}}"#)
    }

    /// DK2-012, REC-054, ADR 0083, ADR 0094, dns-03 §5, draft-09 §11.1: each case that
    /// authorizes the subdomains (STEP-242).
    #[test]
    fn step_242_authorized() {
        let events = steps(None, (Level::Full, true));
        has(
            &events,
            &POLICY,
            (CODE, "authorized"),
            &case("no_lookup_form"),
        );
        assert!(at(&events, &LOOKUP).is_none());
        let cites =
            r#""cite":["draft-ietf-dkim-dkim2-spec-09 §11.1","draft-ietf-dkim-dkim2-dns-03 §5"]"#;
        holds(&events, &POLICY, &[cites], &[r#""decided""#]);
        let answers = [
            (Answer::NameNotFound, "nxdomain"),
            (Answer::NoRecords, "nodata"),
        ];
        for (answer, outcome) in answers {
            let events = full(&answer);
            has(&events, &POLICY, (CODE, "authorized"), &case("absent"));
            holds(&events, &LOOKUP, &[outcome], &[]);
        }
        let events = full(&records(&["f=strict"]));
        has(&events, &POLICY, (CODE, "authorized"), &case("absent"));
        has(
            &events,
            &FIRST_RECORD,
            (RECORD, "dropped"),
            &record("f=strict"),
        );
        let events = full(&records(&["v=DKIM1"]));
        has(&events, &POLICY, (CODE, "authorized"), &case("not_strict"));
        has(
            &events,
            &FIRST_RECORD,
            (RECORD, "passed"),
            &record("v=DKIM1"),
        );
        let cites = r#""cite":["draft-ietf-dkim-dkim2-dns-03 §5","draft-ietf-dkim-dkim2-dns-03 §5.1","draft-ietf-dkim-dkim2-dns-03 §5.2"]"#;
        holds(&events, &FIRST_RECORD, &[cites], &[]);
    }

    /// REC-054, SAF-002, ADR 0027, dns-03 §5.2: each case that doesn't authorize the
    /// subdomains (STEP-243).
    #[test]
    fn step_243_not_authorized() {
        let strict = "v=DKIM1; f=strict";
        let events = full(&records(&[strict]));
        has(&events, &POLICY, (CODE, "fail"), &case("strict"));
        has(&events, &FIRST_RECORD, (RECORD, "passed"), &record(strict));
        let events = full(&records(&["v=DKIM1", strict]));
        has(&events, &POLICY, (CODE, "permerror"), &case("multiple"));
        has(
            &events,
            &FIRST_RECORD,
            (RECORD, "multiple"),
            &record("v=DKIM1"),
        );
        has(
            &events,
            &SECOND_RECORD,
            (RECORD, "multiple"),
            &record(strict),
        );
        let events = full(&records(&["v=DKIM1; f=1x"]));
        has(&events, &POLICY, (CODE, "permerror"), &case("syntax"));
        let broken =
            r#"{"record":{"text":"v=DKIM1; f=1x","from":["dns"]},"rule":"dpr-f-tag","offset":11}"#;
        has(&events, &FIRST_RECORD, (RECORD, "permerror"), broken);
        let refused = Lookup::Limited(Limit::DnsQuestionCount);
        let events = steps(Some((NAME, &refused)), (Level::Full, true));
        let limit = r#"{"limit":"dns_question_count"}"#;
        has(&events, &POLICY, (CODE, "permerror"), limit);
        assert!(at(&events, &LOOKUP).is_none());
        let events = full(&Answer::TemporaryFailure(None));
        has(&events, &POLICY, (CODE, "temperror"), "{}");
        holds(&events, &LOOKUP, &["tempfail"], &[]);
    }

    /// DNS-006, REC-054, dns-03 §5: the records in ascending order of their octets
    /// (STEP-244).
    #[test]
    fn step_244_records_in_order() {
        let (strict, dropped) = ("v=DKIM1; f=strict", "f=strict");
        for texts in [[strict, dropped], [dropped, strict]] {
            let events = full(&records(&texts));
            has(
                &events,
                &FIRST_RECORD,
                (RECORD, "dropped"),
                &record(dropped),
            );
            has(&events, &SECOND_RECORD, (RECORD, "passed"), &record(strict));
        }
    }

    /// The positions below the version that the summary sends for `answer`, with the version
    /// deciding the From check or not.
    fn below(answer: &Answer, deciding: bool) -> Vec<Vec<u64>> {
        let lookup = Lookup::Answer(answer);
        let events = steps(Some((NAME, &lookup)), (Level::Summary, deciding));
        let mut positions = Vec::new();
        for (position, _) in events {
            if position.len() > VERSION.len() {
                positions.push(position);
            }
        }
        positions
    }

    /// TRC-004, REC-054: at the summary level, a policy that doesn't authorize the subdomains is
    /// on the decided path below a version on it, with the steps that explain why (STEP-243).
    #[test]
    fn step_243_the_decided_path() {
        let strict = "v=DKIM1; f=strict";
        assert!(below(&records(&["v=DKIM1"]), true).is_empty());
        let one = vec![POLICY.to_vec(), FIRST_RECORD.to_vec()];
        assert_eq!(below(&records(&[strict]), true), one);
        let both = vec![
            POLICY.to_vec(),
            FIRST_RECORD.to_vec(),
            SECOND_RECORD.to_vec(),
        ];
        assert_eq!(below(&records(&["v=DKIM1", strict]), true), both);
        assert_eq!(
            below(&records(&["f=strict", "v=DKIM1; f=1x"]), true),
            [POLICY.to_vec(), SECOND_RECORD.to_vec()]
        );
        let failed = vec![POLICY.to_vec(), LOOKUP.to_vec()];
        assert_eq!(below(&Answer::TemporaryFailure(None), true), failed);
        assert!(below(&records(&[strict]), false).is_empty());
    }
}
