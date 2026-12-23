//! The properties that a check keeps for any message and any DNS answers.

use super::trace::signatures_of;
#[cfg(feature = "unstable-dkim2")]
use super::{Fixed, encoded};
use super::{enveloped, options, read_trace, txt};
use crate::json::{self, Json};
use crate::random::Random;
use crate::{
    Answer, Check, CheckOptions, CheckResults, DkimOutcome, DmarcOutcome, DmarcReason,
    DocumentLimits, HeaderLimit, Kind, Level, Request, sort_trace,
};
#[cfg(feature = "unstable-dkim2")]
use crate::{Dkim2State, MemorySigner};

/// A header section, a body, and the answers of the names that their checks ask about.
struct Case {
    header: Vec<u8>,
    body: Vec<u8>,
    answers: Vec<(&'static str, Answer)>,
}

/// A signed message whose body is drawn from `random`, and which has up to three octets changed,
/// put in or taken out, with the answers of its checks, some of them wrong.
fn case(random: &mut Random) -> Case {
    // A third of the bodies are short, so that some have no canonical line in `relaxed`.
    let end = [3, 24, 24][random.below(3)];
    let count = random.below(end);
    let body = random.text(&["A", "b", " ", "\t", "\r", "\n", "\r\n", "\r\n"], count);
    let text = format!("From: a@void.test\r\nSubject: Hi\r\n\r\n{body}");
    let (message, keys) = signatures_of(&text);
    let mut answers = vec![
        ("void.test", txt(&["v=spf1 include:a.void.test ?all"])),
        ("a.void.test", txt(&["v=spf1 ip4:192.0.2.0/24 -all"])),
        ("mx.void.test", txt(&["v=spf1 a:%{l}..test -all"])),
        ("_dmarc.void.test", txt(&["v=DMARC1; p=reject; adkim=s"])),
    ];
    answers.extend(keys);
    #[cfg(feature = "unstable-dkim2")]
    let message = with_dkim2(&message, &mut answers);
    let mut message = message;
    for _ in 0..random.below(4) {
        let at = random.below(message.len());
        let octet = b"\r\n\t ;=:<>@.a1\"\xff\0"[random.below(16)];
        match random.below(3) {
            0 => message[at] = octet,
            1 => message.insert(at, octet),
            _ => {
                message.remove(at);
            }
        }
    }
    for (_, answer) in &mut answers {
        match random.below(24) {
            0 => *answer = Answer::NameNotFound,
            1 => *answer = Answer::NoRecords,
            2 => *answer = Answer::TemporaryFailure(None),
            3 => *answer = Answer::TemporaryFailure(Some(b"timeout".to_vec())),
            4 => *answer = txt(&["v=spf1 v=DMARC1; p=x", "k=y"]),
            _ => {}
        }
    }
    let body = message.split_off(end_of_header(&message));
    Case {
        header: message,
        body,
        answers,
    }
}

/// `message` below the DKIM2 fields of the selector `sel`, whose key record goes into `answers`.
#[cfg(feature = "unstable-dkim2")]
fn with_dkim2(message: &[u8], answers: &mut Vec<(&'static str, Answer)>) -> Vec<u8> {
    let mut keys = MemorySigner::with_random(Box::new(Fixed));
    let statement = keys.add_ed25519_key(&[3; 32]).unwrap();
    let record = format!("k=ed25519; p={}", encoded(&statement.public_key));
    answers.push(("sel._domainkey.void.test", txt(&[&record])));
    super::dkim2::signed(&keys, &statement, str::from_utf8(message).unwrap())
}

/// The offset after the empty line that ends the header section of `message`, or its length.
fn end_of_header(message: &[u8]) -> usize {
    if message.starts_with(b"\r\n") {
        return 2;
    }
    for (at, octets) in message.windows(4).enumerate() {
        if octets == b"\r\n\r\n" {
            return at + 4;
        }
    }
    message.len()
}

/// The options of a check of every kind at `level`.
fn every_kind(level: Level) -> CheckOptions {
    let kinds = [
        Kind::SpfHelo,
        Kind::SpfMailFrom,
        Kind::Dkim,
        #[cfg(feature = "unstable-dkim2")]
        Kind::Dkim2,
        Kind::Dmarc,
    ];
    let mut options = options(kinds.to_vec());
    options.trace_level = level;
    options
}

/// The results and the trace of a check of `case` with `options`, whose body comes in chunks of
/// `size` octets, and whose questions get their answers in an order that `random` draws.
fn run(
    case: &Case,
    options: CheckOptions,
    size: usize,
    random: &mut Random,
) -> (CheckResults, Vec<u8>) {
    let mut check = enveloped(options);
    check.header_section(&case.header).unwrap();
    for chunk in case.body.chunks(size) {
        check.body_chunk(chunk).unwrap();
    }
    check.end_of_message().unwrap();
    let mut open = check.take_requests();
    while !open.is_empty() {
        let request = open.remove(random.below(open.len()));
        give(&mut check, &request, &case.answers);
        open.extend(check.take_requests());
    }
    let results = check.take_results().unwrap();
    (results, read_trace(&mut check))
}

/// Answers `request` from `answers`.
fn give(check: &mut Check, request: &Request, answers: &[(&str, Answer)]) {
    let Request::Question(question) = request else {
        panic!("a public suffix question");
    };
    let answer = super::answer_to(&question.name, answers);
    check.answer(question.id, answer).unwrap();
}

/// `trace` with its events in the order of their positions.
fn sorted(trace: &[u8]) -> Vec<u8> {
    sort_trace(trace, &DocumentLimits::default()).unwrap()
}

/// TRC-004, TRC-005: neither the level of the trace nor its size limit changes a result.
#[test]
fn step_006_the_trace_changes_no_result() {
    let mut random = Random::new(0x2545_f491_4f6c_dd1d);
    let mut outcomes = Vec::new();
    for _ in 0..40 {
        let case = case(&mut random);
        let (results, trace) = run(&case, every_kind(Level::Off), 64, &mut random);
        assert!(trace.is_empty());
        let mut tiny = every_kind(Level::Full);
        tiny.limits.trace_size = 1_024;
        for options in [every_kind(Level::Summary), every_kind(Level::Full), tiny] {
            assert_eq!(run(&case, options, 64, &mut random).0, results);
        }
        for signature in &results.dkim.as_ref().unwrap().signatures {
            outcomes.push(signature.outcome);
        }
    }
    for outcome in [
        DkimOutcome::Success,
        DkimOutcome::Permfail,
        DkimOutcome::Tempfail,
    ] {
        assert!(outcomes.contains(&outcome), "no case gave {outcome:?}");
    }
}

/// TRC-012, STR-005: the chunks of the body and the order of the answers leave the sorted trace
/// as it is.
#[test]
fn step_015_the_chunks_and_the_order_of_the_answers() {
    let mut random = Random::new(0x9e37_79b9_7f4a_7c15);
    for _ in 0..8 {
        let case = case(&mut random);
        let whole = case.body.len().max(1);
        let (_, first) = run(&case, every_kind(Level::Full), whole, &mut random);
        for size in 1..whole {
            let (_, trace) = run(&case, every_kind(Level::Full), size, &mut random);
            assert_eq!(sorted(&trace), sorted(&first));
        }
    }
}

/// TRC-012 and the bytes of Trace format: two writings of one trace are the same, with no white
/// space between tokens, no `null`, and integers of digits alone.
#[test]
fn step_058_the_form_of_the_bytes() {
    let mut random = Random::new(0xd1b5_4a32_d192_ed03);
    for _ in 0..40 {
        let case = case(&mut random);
        let (_, trace) = run(&case, every_kind(Level::Full), 64, &mut random);
        let trace = sorted(&trace);
        let (_, again) = run(&case, every_kind(Level::Full), 64, &mut random);
        assert_eq!(sorted(&again), trace);
        let trace = String::from_utf8(trace).unwrap();
        for record in trace.split('\x1e').skip(1) {
            let text = record.strip_suffix('\n').unwrap().as_bytes();
            let event = json::read(text, 16).unwrap();
            assert_fixed(&event);
            let mut written = Vec::new();
            event.write(&mut written);
            assert_eq!(written, text);
        }
    }
}

/// Fails the test when `value` holds a `null`, or a number that isn't a plain integer.
fn assert_fixed(value: &Json) {
    match value {
        Json::Null => panic!("a null"),
        Json::Number(text) => {
            let number: u64 = text.parse().unwrap();
            assert_eq!(&number.to_string(), text);
        }
        Json::Array(items) => {
            for item in items {
                assert_fixed(item);
            }
        }
        Json::Object(members) => {
            for (_, member) in members {
                assert_fixed(member);
            }
        }
        Json::Bool(_) | Json::String(_) => {}
    }
}

/// TRC-012, CHK-003, RFC 7208 §5.2: every order of the answers gives the same sorted trace, in
/// which each answer is below the `include` that asked for it. An SPF check asks about one
/// `include` at a time, so a check of each identity runs here.
#[test]
fn step_013_every_order_of_the_answers() {
    let answers = [
        (
            "void.test",
            txt(&["v=spf1 include:a.void.test include:b.void.test -all"]),
        ),
        ("a.void.test", txt(&["v=spf1 -all"])),
        ("b.void.test", txt(&["v=spf1 ip4:192.0.2.0/24 -all"])),
        ("mx.void.test", txt(&["v=spf1 include:c.void.test -all"])),
        ("c.void.test", txt(&["v=spf1 include:b.void.test -all"])),
    ];
    let mut options = options(vec![Kind::SpfHelo, Kind::SpfMailFrom]);
    options.trace_level = Level::Full;
    let mut traces = Vec::new();
    for reversed in [false, true] {
        let mut check = enveloped(options.clone());
        super::answer(&mut check, &answers, reversed);
        check.take_results().unwrap();
        traces.push(sorted(&read_trace(&mut check)));
    }
    // At each step, the place of the question to answer among the open ones, and their number.
    let mut choices = Vec::new();
    loop {
        let mut check = enveloped(options.clone());
        let mut open = check.take_requests();
        let mut step = 0;
        while !open.is_empty() {
            if step == choices.len() {
                choices.push((0, open.len()));
            }
            let request = open.remove(choices[step].0);
            give(&mut check, &request, &answers);
            open.extend(check.take_requests());
            step += 1;
        }
        check.take_results().unwrap();
        traces.push(sorted(&read_trace(&mut check)));
        if !next_order(&mut choices) {
            break;
        }
    }
    // Both answers of each pair together, then the 14 orders of one answer at a time.
    assert_eq!(traces.len(), 2 + 14);
    for trace in &traces {
        assert_eq!(trace, &traces[0]);
    }
    let text = String::from_utf8(traces.remove(0)).unwrap();
    let lookups = super::events(&text, "dns.txt");
    for (position, name) in [
        ("[1,1,5,2,2]", "c.void.test"),
        ("[2,1,5,2,2]", "a.void.test"),
        ("[2,1,6,2,2]", "b.void.test"),
    ] {
        let mut asked = Vec::new();
        for lookup in &lookups {
            if lookup.contains(&format!("\"pos\":{position},")) {
                asked.push(lookup.contains(&format!("{{\"text\":\"{name}\"")));
            }
        }
        assert_eq!(asked, [true], "{name} at {position}");
    }
}

/// Moves `choices` to the next order: the last step that has another question to answer takes it,
/// and the steps after it start again. `false` when no step has one.
fn next_order(choices: &mut Vec<(usize, usize)>) -> bool {
    while let Some((place, count)) = choices.pop() {
        if place + 1 < count {
            choices.push((place + 1, count));
            return true;
        }
    }
    false
}

/// PAR-004, SAF-002: a lower limit holds for the call that has it, where each kind that reads the
/// header section gives its error result and a step names the limit.
#[test]
fn prs_004_a_limit_for_one_call() {
    let message = b"From: a@void.test\r\nA: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\nE: 5\r\n\r\n";
    let limit = HeaderLimit::HeaderFieldCount;
    let mut options = every_kind(Level::Full);
    options.limits.header_field_count = 5;
    let (results, trace) = super::finished(super::started(options, message), &[]);
    assert_eq!(results.dkim.unwrap().stopped, Some(limit));
    let dmarc = results.dmarc.unwrap();
    assert_eq!(dmarc.outcome, DmarcOutcome::Threat);
    let DmarcReason::Threat(threat) = dmarc.reason else {
        panic!("{:?}", dmarc.reason);
    };
    assert_eq!(threat.header_limit, Some(limit));
    #[cfg(feature = "unstable-dkim2")]
    assert_eq!(results.dkim2.unwrap().state, Dkim2State::Permerror);
    let section = super::events(&trace, "header.section")[0];
    assert!(
        section.contains("\"limit\":\"header_field_count\""),
        "{section}"
    );
    let (results, trace) = super::finished(super::started(every_kind(Level::Full), message), &[]);
    assert_eq!(results.dkim.unwrap().stopped, None);
    let section = super::events(&trace, "header.section")[0];
    assert!(section.contains("\"fields\":6"), "{section}");
}
