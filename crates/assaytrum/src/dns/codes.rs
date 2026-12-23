//! The codes of the `dns` area, and the step that records one lookup: the
//! question and the answer as the resolver gave it (TRC-008,
//! [ADR 0112](https://github.com/photom/assaytrum/blob/main/docs/adr/0112-each-context-owns-its-trace-codes-and-a-table-of-their-english-texts-and-the-english-renderer-sits-in-the-application-layer.md)).

use super::{Answer, QuestionType, Record};
use crate::trace::codes::{CodeEntry, ParamType, Text};
use crate::trace::recorder::{Code, Recorder};
use crate::trace::writer::Step;
use crate::{Data, EventKind, Limit, Parties, Value};

/// The codes of the `dns` area, one for each question type
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#dns)).
pub(crate) struct DnsCode(QuestionType);

/// The entries of the `dns` codes, in the order of the page.
pub(crate) const DNS_CODES: &[CodeEntry] = &[
    CodeEntry {
        code: "dns.txt",
        params: &[
            ("name", ParamType::Data),
            ("description", ParamType::Data),
            ("limit", ParamType::Keyword),
            (
                "records",
                ParamType::List(&ParamType::List(&ParamType::Data)),
            ),
        ],
    },
    CodeEntry {
        code: "dns.a",
        params: &[
            ("name", ParamType::Data),
            ("description", ParamType::Data),
            ("limit", ParamType::Keyword),
            ("records", ParamType::List(&ParamType::Address)),
        ],
    },
    CodeEntry {
        code: "dns.aaaa",
        params: &[
            ("name", ParamType::Data),
            ("description", ParamType::Data),
            ("limit", ParamType::Keyword),
            ("records", ParamType::List(&ParamType::Address)),
        ],
    },
    CodeEntry {
        code: "dns.mx",
        params: &[
            ("name", ParamType::Data),
            ("description", ParamType::Data),
            ("limit", ParamType::Keyword),
            ("preferences", ParamType::List(&ParamType::Count)),
            ("exchanges", ParamType::List(&ParamType::Data)),
        ],
    },
    CodeEntry {
        code: "dns.ptr",
        params: &[
            ("name", ParamType::Data),
            ("description", ParamType::Data),
            ("limit", ParamType::Keyword),
            ("records", ParamType::List(&ParamType::Data)),
        ],
    },
];

/// The English texts of the `dns` codes, in the order of the page.
#[rustfmt::skip]
pub(crate) const DNS_TEXTS: &[Text] = &[
    Text("dns.txt", &[], "TXT {name}: {outcome}."),
    Text("dns.txt", &[], " The resolver says {description}."),
    Text("dns.txt", &[], " The answer reached the limit {limit}."),
    Text("dns.a", &[], "A {name}: {outcome}."),
    Text("dns.a", &[], " The resolver says {description}."),
    Text("dns.a", &[], " The answer reached the limit {limit}."),
    Text("dns.aaaa", &[], "AAAA {name}: {outcome}."),
    Text("dns.aaaa", &[], " The resolver says {description}."),
    Text("dns.aaaa", &[], " The answer reached the limit {limit}."),
    Text("dns.mx", &[], "MX {name}: {outcome}."),
    Text("dns.mx", &[], " The resolver says {description}."),
    Text("dns.mx", &[], " The answer reached the limit {limit}."),
    Text("dns.ptr", &[], "PTR {name}: {outcome}."),
    Text("dns.ptr", &[], " The resolver says {description}."),
    Text("dns.ptr", &[], " The answer reached the limit {limit}."),
];

impl Code for DnsCode {
    fn text(&self) -> &'static str {
        match self.0 {
            QuestionType::Txt => "dns.txt",
            QuestionType::A => "dns.a",
            QuestionType::Aaaa => "dns.aaaa",
            QuestionType::Mx => "dns.mx",
            QuestionType::Ptr => "dns.ptr",
        }
    }
}

/// What the check took for one question: the resolver's answer, or a
/// temporary failure because the answer went over a limit, such as
/// `answer_size` (GEN-005, SAF-004).
pub(crate) enum Lookup<'a> {
    /// The answer as the resolver gave it.
    Answer(&'a Answer),
    /// The answer went over the limit.
    Limited(Limit),
}

/// The parties of a value that a DNS publisher controls (TRC-013).
const FROM_DNS: Parties = Parties {
    caller: false,
    dns: true,
    sender: false,
};

/// Records the lookup of `name` for `record_type` at child `child` of
/// `parent`, under the step that read the answer. `name` is in lookup form
/// (DNS-008), and `from` gives the parties of the value it was built from.
/// The answer passed VAL-120 to VAL-125, so its records are of `record_type`
/// and there is at least one. The function takes no question identifier, so
/// the step can't hold one (DNS-007). It builds the step only when the
/// recorder records, so a call allocates nothing at the off level (TRC-004).
pub(crate) fn record_lookup(
    recorder: &mut Recorder,
    (parent, child): (&[u64], u64),
    (record_type, name, from): (QuestionType, &[u8], Parties),
    lookup: &Lookup<'_>,
    decided: bool,
) {
    if !recorder.records() {
        return;
    }
    let position = [parent, &[child]].concat();
    let name = Data {
        bytes: name.to_vec(),
        from,
    };
    let mut params = vec![("name", Value::Data(name))];
    let outcome = match lookup {
        Lookup::Answer(Answer::Records(records)) => {
            records_params(record_type, records, &mut params);
            "records"
        }
        Lookup::Answer(Answer::NameNotFound) => "nxdomain",
        Lookup::Answer(Answer::NoRecords) => "nodata",
        Lookup::Answer(Answer::TemporaryFailure(description)) => {
            if let Some(bytes) = description {
                params.push(("description", dns_data(bytes)));
            }
            "tempfail"
        }
        Lookup::Limited(limit) => {
            params.push(("limit", Value::Keyword(limit.name().to_owned())));
            "tempfail"
        }
    };
    let step = Step {
        position: &position,
        kind: EventKind::Fact,
        code: &DnsCode(record_type),
        outcome: Some(outcome),
        params: &params,
        cite: &[],
        decided,
    };
    recorder.record(&step);
}

/// Adds the records of an answer: `preferences` and `exchanges` for MX, whose
/// n-th items form the n-th record, and `records` for the other types, each
/// TXT record as its strings, not joined (DNS-006).
fn records_params(
    record_type: QuestionType,
    records: &[Record],
    params: &mut Vec<(&'static str, Value)>,
) {
    let mut values = Vec::with_capacity(records.len());
    let mut preferences = Vec::new();
    for record in records {
        match record {
            Record::Txt(strings) => {
                let mut parts = Vec::with_capacity(strings.len());
                for string in strings {
                    parts.push(dns_data(string));
                }
                values.push(Value::List(parts));
            }
            Record::A(address) => values.push(Value::Address((*address).into())),
            Record::Aaaa(address) => values.push(Value::Address((*address).into())),
            Record::Mx {
                preference,
                exchange,
            } => {
                preferences.push(Value::Count(u64::from(*preference)));
                values.push(dns_data(exchange));
            }
            Record::Ptr(target) => values.push(dns_data(target)),
        }
    }
    if record_type == QuestionType::Mx {
        params.push(("preferences", Value::List(preferences)));
        params.push(("exchanges", Value::List(values)));
    } else {
        params.push(("records", Value::List(values)));
    }
}

/// Bytes that a DNS publisher controls, as a data value.
pub(crate) fn dns_data(bytes: &[u8]) -> Value {
    Value::Data(dns(bytes))
}

/// Bytes that a DNS publisher controls.
pub(crate) fn dns(bytes: &[u8]) -> Data {
    Data {
        bytes: bytes.to_vec(),
        from: FROM_DNS,
    }
}

#[cfg(test)]
mod tests {
    use super::{Lookup, record_lookup};
    use crate::dns::{Answer, Question, QuestionId, QuestionType, Record};
    use crate::trace::recorder::Recorder;
    use crate::{DocumentLimits, Level, Limit, Parties, Snapshot, SnapshotResolver};

    /// The parties of a name asked from the sender's input.
    const SENDER: Parties = Parties {
        caller: false,
        dns: false,
        sender: true,
    };

    /// An MX record.
    fn mx(preference: u16, exchange: &str) -> Record {
        Record::Mx {
            preference,
            exchange: exchange.as_bytes().to_vec(),
        }
    }

    /// The whole trace of `recorder` once it finishes.
    fn finished(mut recorder: Recorder) -> Vec<u8> {
        recorder.finish();
        let mut trace = Vec::new();
        let mut buffer = [0_u8; 512];
        loop {
            let length = recorder.read(&mut buffer);
            if length == 0 {
                return trace;
            }
            trace.extend_from_slice(&buffer[..length]);
        }
    }

    /// TRC-008, DNS-004, DNS-006 and DNS-009: each answer reads back from a
    /// snapshot of the trace, and a limit shows in its step (RES-048).
    #[test]
    fn res_048_lookup_steps_give_back_each_answer() {
        let answers = [
            (
                QuestionType::Txt,
                "void.test",
                Answer::Records(vec![Record::Txt(vec![
                    b"v=spf1 ".to_vec(),
                    b"-all".to_vec(),
                ])]),
            ),
            (
                QuestionType::A,
                "a.void.test",
                Answer::Records(vec![Record::A("192.0.2.1".parse().unwrap())]),
            ),
            (
                QuestionType::Aaaa,
                "a.void.test",
                Answer::Records(vec![Record::Aaaa("2001:db8::1".parse().unwrap())]),
            ),
            (
                QuestionType::Mx,
                "void.test",
                Answer::Records(vec![mx(10, "mx1.void.test"), mx(20, "mx2.void.test")]),
            ),
            (
                QuestionType::Ptr,
                "1.2.0.192.in-addr.arpa",
                Answer::Records(vec![Record::Ptr(b"a.void.test".to_vec())]),
            ),
            (QuestionType::Txt, "none.void.test", Answer::NameNotFound),
            (QuestionType::A, "void.test", Answer::NoRecords),
            (
                QuestionType::Txt,
                "fail.void.test",
                Answer::TemporaryFailure(Some(b"SERVFAIL from 192.0.2.53".to_vec())),
            ),
        ];
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        for (index, (record_type, asked, answer)) in answers.iter().enumerate() {
            let lookup = Lookup::Answer(answer);
            let question = (*record_type, asked.as_bytes(), SENDER);
            record_lookup(
                &mut recorder,
                (&[2, 1], index as u64 + 1),
                question,
                &lookup,
                true,
            );
        }
        let trace = finished(recorder);
        let snapshot = Snapshot::from_trace(&trace, &DocumentLimits::default()).unwrap();
        let resolver = SnapshotResolver::new(snapshot);
        for (record_type, asked, answer) in answers {
            let question = Question {
                id: QuestionId::of(1),
                record_type,
                name: asked.as_bytes().to_vec(),
            };
            assert_eq!(resolver.answer(&question), answer, "{asked}");
        }
        let mut limited = Recorder::new(Level::Full, None, 1 << 20);
        let lookup = Lookup::Limited(Limit::AnswerSize);
        let big = (QuestionType::Txt, b"big.void.test".as_slice(), SENDER);
        record_lookup(&mut limited, (&[2, 1], 2), big, &lookup, true);
        let text = String::from_utf8(finished(limited)).unwrap();
        let expected = concat!(
            r#""code":"dns.txt","outcome":"tempfail","params":{"name":"#,
            r#"{"text":"big.void.test","from":["sender"]},"limit":"answer_size"}}"#,
        );
        assert!(text.contains(expected), "{text}");
    }

    /// TRC-004: at the off level, a lookup step builds nothing: its place and
    /// its name are built only once the recorder records (part of STEP-003).
    #[test]
    fn step_003_a_lookup_step_allocates_nothing_at_the_off_level() {
        let answer = Answer::Records(vec![Record::Txt(vec![b"v=spf1 -all".to_vec()])]);
        let lookup = Lookup::Answer(&answer);
        let mut recorder = Recorder::new(Level::Off, None, 1 << 20);
        let question = (QuestionType::Txt, b"void.test".as_slice(), SENDER);
        let before = assaytrum_test_alloc::allocations();
        record_lookup(&mut recorder, (&[2, 1], 2), question, &lookup, true);
        assert_eq!(assaytrum_test_alloc::allocations() - before, 0);
    }
}
