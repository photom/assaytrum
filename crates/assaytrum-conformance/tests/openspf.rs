//! The SPF check of the `assaytrum` crate against the openspf test suite for RFC 7208 (TST-002,
//! ADR 0039).

#![forbid(clippy::disallowed_methods)]
#![expect(
    clippy::panic,
    clippy::unwrap_used,
    reason = "a suite that a helper can't read fails the test"
)]

use assaytrum::{
    Answer, Check, CheckOptions, DocumentLimits, Envelope, Kind, Level, Question, QuestionType,
    Record, Request, Snapshot, SnapshotResolver, SpfOutcome, SpfResult, VerificationTime, io,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use yaml_rust2::{Yaml, YamlLoader};

/// The suite, copied unchanged.
const SUITE: &str = include_str!("../rfc7208-tests.yml");

/// The one case whose expected result isn't the one of RFC 7208 (SPR-113).
const UPPERCASE_HEX: &str = "v-macro-ip6";

/// One entry of a name in the suite's `zonedata`.
enum Entry {
    /// `TIMEOUT`: a question that no earlier entry of the name answers gets no answer.
    Timeout,
    /// The name that a CNAME record leads to.
    Alias(String),
    /// A record.
    Record(Record),
}

/// The `zonedata` of one document of the suite, by lowercase name.
type Zone = BTreeMap<String, Vec<Entry>>;

/// What answers the questions of a check.
enum Source<'a> {
    /// The records of the suite.
    Zone(&'a Zone),
    /// The answers that the trace of an earlier check holds.
    Trace(SnapshotResolver),
}

/// What a case says about the explanation.
enum Explanation {
    /// Nothing.
    Unnamed,
    /// `DEFAULT`: the domain publishes none that can be used.
    Absent,
    /// The text.
    Text(String),
}

/// One case of the suite.
struct Case {
    name: String,
    client_ip: IpAddr,
    helo: Vec<u8>,
    mail_from: Vec<u8>,
    /// The results that the case accepts.
    outcomes: Vec<SpfOutcome>,
    explanation: Explanation,
}

/// The text of a scalar. An empty value is the empty text.
fn text(value: &Yaml) -> &str {
    match value {
        Yaml::String(text) => text,
        Yaml::Null => "",
        other => panic!("{other:?} is no text"),
    }
}

/// The octets of a scalar: `\xEF` in the suite stands for one octet.
fn octets(value: &Yaml) -> Vec<u8> {
    let mut octets = Vec::new();
    for character in text(value).chars() {
        octets.push(u8::try_from(u32::from(character)).unwrap());
    }
    octets
}

/// The values of a list, or the one value that stands for a list of one.
fn list(value: &Yaml) -> &[Yaml] {
    match value {
        Yaml::Array(values) => values,
        _ => std::slice::from_ref(value),
    }
}

/// A name in a record, without a final dot.
fn name(value: &Yaml) -> Vec<u8> {
    let name = octets(value);
    match name.strip_suffix(b".") {
        Some(rest) => rest.to_vec(),
        None => name,
    }
}

/// The entries of one name. An SPF record is a TXT record too, unless the name has a TXT entry:
/// the header of the suite asks its reader for this copy, since RFC 7208 §3.1 leaves only TXT.
fn entries(values: &[Yaml]) -> Vec<Entry> {
    let mut has_txt = false;
    for value in values {
        has_txt |= !value["TXT"].is_badvalue();
    }
    let mut entries = Vec::new();
    for value in values {
        let Yaml::Hash(records) = value else {
            assert_eq!(text(value), "TIMEOUT");
            entries.push(Entry::Timeout);
            continue;
        };
        for (record_type, data) in records {
            match text(record_type) {
                // A TXT entry with no record in it.
                "TXT" if data.as_str() == Some("NONE") => {}
                "SPF" if has_txt => {}
                record_type => entries.push(entry(record_type, data)),
            }
        }
    }
    entries
}

/// The entry for one record.
fn entry(record_type: &str, data: &Yaml) -> Entry {
    Entry::Record(match record_type {
        "CNAME" => {
            let target = String::from_utf8(name(data)).unwrap();
            return Entry::Alias(target.to_ascii_lowercase());
        }
        "SPF" | "TXT" => {
            let mut strings = Vec::new();
            for string in list(data) {
                strings.push(octets(string));
            }
            Record::Txt(strings)
        }
        "A" => Record::A(text(data).parse().unwrap()),
        "AAAA" => Record::Aaaa(text(data).parse().unwrap()),
        "MX" => Record::Mx {
            preference: u16::try_from(data[0].as_i64().unwrap()).unwrap(),
            exchange: name(&data[1]),
        },
        "PTR" => Record::Ptr(name(data)),
        other => panic!("the record type {other} is new"),
    })
}

/// Whether `record` answers a question for `record_type`.
fn has_type(record: &Record, record_type: QuestionType) -> bool {
    match record {
        Record::Txt(_) => record_type == QuestionType::Txt,
        Record::A(_) => record_type == QuestionType::A,
        Record::Aaaa(_) => record_type == QuestionType::Aaaa,
        Record::Mx { .. } => record_type == QuestionType::Mx,
        Record::Ptr(_) => record_type == QuestionType::Ptr,
    }
}

/// The answer of `zone` to `question`. It follows a CNAME record to the name it gives, and a
/// loop of them is an error (RFC 1034 §3.6.2).
fn answer(zone: &Zone, question: &Question) -> Answer {
    let mut name = String::from_utf8(question.name.clone())
        .unwrap()
        .to_ascii_lowercase();
    let mut asked = BTreeSet::new();
    loop {
        let Some(entries) = zone.get(&name) else {
            return Answer::NameNotFound;
        };
        let mut records = Vec::new();
        let mut alias = None;
        for entry in entries {
            match entry {
                Entry::Timeout if records.is_empty() => return Answer::TemporaryFailure(None),
                Entry::Timeout => break,
                Entry::Alias(target) => alias = Some(target.clone()),
                Entry::Record(record) if has_type(record, question.record_type) => {
                    records.push(record.clone());
                }
                Entry::Record(_) => {}
            }
        }
        if !records.is_empty() {
            return Answer::Records(records);
        }
        let Some(target) = alias else {
            return Answer::NoRecords;
        };
        if !asked.insert(target.clone()) {
            return Answer::TemporaryFailure(None);
        }
        name = target;
    }
}

/// The result that the suite writes as `word`, a word of RFC 7208 §2.6.
fn outcome(word: &str) -> SpfOutcome {
    match word {
        "none" => SpfOutcome::None,
        "neutral" => SpfOutcome::Neutral,
        "pass" => SpfOutcome::Pass,
        "fail" => SpfOutcome::Fail,
        "softfail" => SpfOutcome::Softfail,
        "temperror" => SpfOutcome::Temperror,
        "permerror" => SpfOutcome::Permerror,
        other => panic!("{other} is no result of SPF"),
    }
}

/// The case `name` with the values of `fields`.
fn case(name: &str, fields: &Yaml) -> Case {
    let mut outcomes = Vec::new();
    for word in list(&fields["result"]) {
        outcomes.push(outcome(text(word)));
    }
    Case {
        name: name.to_owned(),
        client_ip: text(&fields["host"]).parse().unwrap(),
        helo: octets(&fields["helo"]),
        mail_from: [b"<", octets(&fields["mailfrom"]).as_slice(), b">"].concat(),
        outcomes,
        explanation: match &fields["explanation"] {
            Yaml::BadValue => Explanation::Unnamed,
            value if text(value) == "DEFAULT" => Explanation::Absent,
            value => Explanation::Text(text(value).to_owned()),
        },
    }
}

/// The documents of the suite: the cases of each, and the records that they read.
fn suite() -> Vec<(Vec<Case>, Zone)> {
    let mut documents = Vec::new();
    for document in YamlLoader::load_from_str(SUITE).unwrap() {
        let mut cases = Vec::new();
        for (name, fields) in document["tests"].as_hash().unwrap() {
            cases.push(case(text(name), fields));
        }
        let mut zone = Zone::new();
        for (name, values) in document["zonedata"].as_hash().unwrap() {
            let name = text(name).to_ascii_lowercase();
            zone.insert(name, entries(values.as_vec().unwrap()));
        }
        documents.push((cases, zone));
    }
    documents
}

/// The result of SPF for the MAIL FROM of `case`, with the DNS answers of `source`, and the trace.
/// For a null reverse-path it checks `postmaster` at the HELO name (RFC 7208 §2.4).
fn spf(case: &Case, source: &Source<'_>) -> (SpfResult, Vec<u8>) {
    let time = VerificationTime::from_unix_seconds(0).unwrap();
    let mut options = CheckOptions::new(vec![Kind::SpfMailFrom], time);
    options.trace_level = Level::Full;
    let mut check = Check::new(options).unwrap();
    let mut envelope = Envelope::default();
    envelope.client_ip = Some(case.client_ip);
    envelope.helo = Some(case.helo.clone());
    envelope.mail_from = Some(case.mail_from.clone());
    check.envelope(envelope).unwrap();
    loop {
        let requests = check.take_requests();
        if requests.is_empty() {
            let result = check.take_results().unwrap().spf_mail_from.unwrap();
            let mut trace = Vec::new();
            io::write_trace(&mut check, &mut trace, &mut [0; 4_096]).unwrap();
            return (result, trace);
        }
        for request in requests {
            let Request::Question(question) = request else {
                panic!("SPF asks only DNS questions");
            };
            let answer = match source {
                Source::Zone(zone) => answer(zone, &question),
                Source::Trace(resolver) => resolver.answer(&question),
            };
            check.answer(question.id, answer).unwrap();
        }
    }
}

/// The text of the explanation in `result`.
fn explained(result: &SpfResult) -> Option<&str> {
    let data = result.explanation.as_ref()?;
    Some(str::from_utf8(&data.bytes).unwrap())
}

/// The openspf suite: each case gets a result that it accepts, and its explanation.
#[test]
fn spr_112_the_openspf_suite() {
    let suite = suite();
    let mut count = 0;
    let mut differ = Vec::new();
    for (cases, zone) in &suite {
        for case in cases {
            count += 1;
            let (result, _) = spf(case, &Source::Zone(zone));
            let explained = explained(&result);
            let same_explanation = match &case.explanation {
                Explanation::Unnamed => true,
                Explanation::Absent => explained.is_none(),
                Explanation::Text(text) => explained == Some(text),
            };
            if !case.outcomes.contains(&result.outcome) || !same_explanation {
                differ.push(case.name.as_str());
                println!("{}: {:?}, {explained:?}", case.name, result.reason);
            }
        }
    }
    assert_eq!(count, 203);
    assert_eq!(differ, [UPPERCASE_HEX]);
}

/// RFC 7208 §7.4: `%{ir}` expands an IPv6 address to lowercase hex digits. The suite expects
/// uppercase ones in the explanation of this case.
#[test]
fn spr_113_the_case_with_uppercase_hex_digits() {
    let mut results = Vec::new();
    for (cases, zone) in &suite() {
        for case in cases {
            if case.name == UPPERCASE_HEX {
                results.push(spf(case, &Source::Zone(zone)));
            }
        }
    }
    let [(result, _)] = results.as_slice() else {
        panic!("the suite has the case once");
    };
    assert_eq!(result.outcome, SpfOutcome::Fail);
    let name = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.e.b.a.b.e.f.a.c.ip6.arpa";
    let expected = format!("cafe:babe::1 is queried as {name}");
    assert_eq!(explained(result), Some(expected.as_str()));
}

/// TRC-008: the trace of each case holds the answers that its result rests on. A check with those
/// answers alone gives the same result and the same trace.
#[test]
fn spr_114_a_replay_of_each_case() {
    let limits = DocumentLimits::default();
    for (cases, zone) in &suite() {
        for case in cases {
            let (result, trace) = spf(case, &Source::Zone(zone));
            let snapshot = match Snapshot::from_trace(&trace, &limits) {
                Ok(snapshot) => snapshot,
                Err(error) => panic!("{}: {error}", case.name),
            };
            let replay = spf(case, &Source::Trace(SnapshotResolver::new(snapshot)));
            assert_eq!(replay, (result, trace), "{}", case.name);
        }
    }
}
