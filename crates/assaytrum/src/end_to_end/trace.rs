//! The scenarios of the trace: the order in which its events go out, its levels and its size.

use super::{
    Fixed, answer, below, encoded, enveloped, events, options, read_trace, sign, started, txt,
};
use crate::json::{self, Json};
use crate::{
    Answer, Check, CheckOptions, DkimSigning, DocumentLimits, Kind, Level, MemorySigner,
    SigningOptions, VerificationTime, sort_trace,
};

/// The message of [`signatures_of`] for a short text.
pub(super) fn two_signatures() -> (Vec<u8>, [(&'static str, Answer); 2]) {
    signatures_of("From: a@void.test\r\n\r\nHi\r\n")
}

/// `message` below DKIM signatures of the selectors `one` and `two`, and the answers of their key
/// questions.
pub(super) fn signatures_of(message: &str) -> (Vec<u8>, [(&'static str, Answer); 2]) {
    let mut keys = MemorySigner::with_random(Box::new(Fixed));
    let mut options = SigningOptions::new(VerificationTime::from_unix_seconds(1_000).unwrap());
    let mut records = Vec::new();
    for (selector, seed) in [("one", 1), ("two", 2)] {
        let statement = keys.add_ed25519_key(&[seed; 32]).unwrap();
        let key = encoded(&statement.public_key);
        records.push(txt(&[&format!("k=ed25519; p={key}")]));
        let selector = selector.as_bytes().to_vec();
        options.dkim.push(DkimSigning::new(
            "void.test".to_owned(),
            selector,
            statement,
        ));
    }
    let results = sign(&keys, options, message);
    let [one, two] = records.try_into().unwrap();
    let answers = [
        ("one._domainkey.void.test", one),
        ("two._domainkey.void.test", two),
    ];
    (below(&results.dkim.unwrap(), message), answers)
}

/// The options of a DKIM check at `level`.
fn dkim(level: Level) -> CheckOptions {
    let mut options = options(vec![Kind::Dkim]);
    options.trace_level = level;
    options
}

/// The whole trace of `check`, whose results are ready, in the order in which it goes out.
fn finished(mut check: Check) -> Vec<u8> {
    check.take_results().unwrap();
    read_trace(&mut check)
}

/// `trace` with its events in the order of their positions.
fn sorted(trace: &[u8]) -> Vec<u8> {
    sort_trace(trace, &DocumentLimits::default()).unwrap()
}

/// TRC-012, ADR 0031: the order of the answers changes the order in which the events go out, and
/// not the sorted trace.
#[test]
fn step_040_the_key_answers_in_either_order() {
    let (message, answers) = two_signatures();
    let mut traces = Vec::new();
    for reversed in [false, true] {
        let mut check = started(dkim(Level::Full), &message);
        let asked = answer(&mut check, &answers, reversed);
        assert_eq!(asked.len(), 2);
        traces.push(finished(check));
    }
    assert_ne!(traces[0], traces[1]);
    assert_eq!(sorted(&traces[0]), sorted(&traces[1]));
}

/// TRC-004, ADR 0031: at the full level, the events of a finished step go out while other steps
/// wait for an answer. At the summary level, no event goes out before the check ends, and then
/// they go in the order of their positions.
#[test]
fn step_041_042_the_events_before_the_answers() {
    let (message, answers) = two_signatures();
    let mut check = started(dkim(Level::Full), &message);
    let early = String::from_utf8(read_trace(&mut check)).unwrap();
    assert_eq!(check.take_requests().len(), 2);
    for position in ["[3,1,1]", "[3,2,1]"] {
        let step = format!("\"pos\":{position},\"kind\":\"fact\",\"code\":\"dkim.tags\"");
        assert!(early.contains(&step), "{early}");
    }
    assert!(events(&early, "dkim.key").is_empty());
    let mut check = started(dkim(Level::Summary), &message);
    assert!(read_trace(&mut check).is_empty());
    answer(&mut check, &answers, false);
    let trace = finished(check);
    let text = String::from_utf8(trace.clone()).unwrap();
    assert_eq!(events(&text, "trace").len(), 1);
    assert_eq!(events(&text, "dkim.signature").len(), 2);
    assert_eq!(sorted(&trace), trace);
}

/// TRC-014: each event carries the message ID that the caller gave, and none without one.
#[test]
fn step_045_the_message_id() {
    let (message, answers) = two_signatures();
    for id in [Some("4XyZ12"), None] {
        let mut options = dkim(Level::Full);
        options.message_id = match id {
            Some(id) => Some(id.to_owned()),
            None => None,
        };
        let mut check = started(options, &message);
        answer(&mut check, &answers, false);
        let trace = String::from_utf8(finished(check)).unwrap();
        let count = trace.matches('\x1e').count();
        let with_id = trace
            .matches("{\"v\":[1,1],\"msg\":\"4XyZ12\",\"pos\":")
            .count();
        let without = trace.matches("{\"v\":[1,1],\"pos\":").count();
        let expected = match id {
            Some(_) => (count, 0),
            None => (0, count),
        };
        assert_eq!((with_id, without), expected);
    }
}

/// TRC-004, TRC-005, TRC-007, RFC 7464 §2.2: each record of a trace is RS, one object and LF, and
/// the root event goes out last at the full level, with the number of the others.
#[test]
fn step_046_050_the_records_and_the_root_event() {
    let (message, answers) = two_signatures();
    let mut check = started(dkim(Level::Full), &message);
    answer(&mut check, &answers, false);
    let trace = String::from_utf8(finished(check)).unwrap();
    let mut records = trace.split('\x1e');
    assert_eq!(records.next(), Some(""));
    let (mut count, mut last) = (0, "");
    for record in records {
        let text = record.strip_suffix('\n').unwrap();
        assert!(matches!(
            json::read(text.as_bytes(), 16),
            Ok(Json::Object(_))
        ));
        (count, last) = (count + 1, text);
    }
    let others = count - 1;
    let root = format!(
        "{{\"v\":[1,1],\"pos\":[],\"kind\":\"fact\",\"code\":\"trace\",\"params\":\
         {{\"level\":\"full\",\"events\":{others},\"cut_short\":false}}}}"
    );
    assert_eq!(last, root);
}

/// The answers of two SPF records that include others.
fn spf_answers() -> [(&'static str, Answer); 5] {
    [
        (
            "void.test",
            txt(&["v=spf1 include:a.void.test include:b.void.test -all"]),
        ),
        ("mx.void.test", txt(&["v=spf1 include:c.void.test -all"])),
        ("a.void.test", txt(&["v=spf1 ip4:198.51.100.0/24 -all"])),
        ("b.void.test", txt(&["v=spf1 ip4:192.0.2.0/24 -all"])),
        ("c.void.test", txt(&["v=spf1 ip4:192.0.2.0/24 -all"])),
    ]
}

/// TRC-008, DNS-007: the identifiers of the questions depend on the order of the answers, and the
/// sorted trace doesn't.
#[test]
fn step_047_the_question_identifiers_stay_out() {
    let (mut identifiers, mut traces) = (Vec::new(), Vec::new());
    for reversed in [false, true] {
        let mut options = options(vec![Kind::SpfHelo, Kind::SpfMailFrom]);
        options.trace_level = Level::Full;
        let mut check = enveloped(options);
        let mut asked = Vec::new();
        for question in answer(&mut check, &spf_answers(), reversed) {
            asked.push((question.name, question.id));
        }
        asked.sort();
        identifiers.push(asked);
        traces.push(sorted(&finished(check)));
    }
    assert_eq!(identifiers[0].len(), 5);
    assert_ne!(identifiers[0], identifiers[1]);
    assert_eq!(traces[0], traces[1]);
}

/// TRC-005: a trace that would go over its size limit ends early and says so, and the result is
/// the one of a check with no trace.
#[test]
fn step_005_a_trace_cut_short() {
    let (mut results, mut traces) = (Vec::new(), Vec::new());
    let default = options(Vec::new()).limits.trace_size;
    for (level, trace_size) in [
        (Level::Off, default),
        (Level::Full, default),
        (Level::Full, 1_024),
    ] {
        let mut options = options(vec![Kind::SpfMailFrom]);
        options.trace_level = level;
        options.limits.trace_size = trace_size;
        let mut check = enveloped(options);
        answer(&mut check, &spf_answers(), false);
        results.push(check.take_results().unwrap());
        traces.push(String::from_utf8(read_trace(&mut check)).unwrap());
    }
    assert!(traces[0].is_empty());
    assert!(traces[1].contains("\"cut_short\":false"), "{}", traces[1]);
    let (others, root) = traces[2].rsplit_once('\x1e').unwrap();
    assert!(root.contains("\"pos\":[],"), "{root}");
    assert!(root.contains("\"cut_short\":true"), "{root}");
    assert!(others.len() <= 1_024 && traces[1].starts_with(others));
    assert_eq!(results[0], results[1]);
    assert_eq!(results[0], results[2]);
}

/// GEN-001: a check that runs SPF alone has no step for the header section.
#[test]
fn step_122_spf_alone_reads_no_header_section() {
    let mut options = options(vec![Kind::SpfHelo, Kind::SpfMailFrom]);
    options.trace_level = Level::Full;
    let mut check = enveloped(options);
    answer(&mut check, &spf_answers(), false);
    let trace = String::from_utf8(finished(check)).unwrap();
    assert!(trace.contains("\"pos\":[2]"), "{trace}");
    assert!(!trace.contains("\"pos\":[8"), "{trace}");
}
