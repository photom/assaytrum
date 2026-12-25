//! The scenarios of SPF.

use super::{enveloped, enveloped_from, events, finished, options, txt};
use crate::{
    Answer, AuthenticationResults, AuthservId, CheckOptions, DkimSource, DmarcOutcome,
    DocumentLimits, Event, FieldForm, Kind, LeadingSpace, Level, LineBreak, Record, Request,
    Snapshot, SnapshotResolver, SpfOutcome,
};

/// The options of an SPF check for the MAIL FROM identity at the full trace level.
fn spf() -> CheckOptions {
    let mut options = options(vec![Kind::SpfMailFrom]);
    options.trace_level = Level::Full;
    options
}

/// DNS-006, RFC 7208 §3.3: the strings of an SPF record join with nothing between them. The client
/// 192.0.2.1 is in both networks, so the record in the trace tells them apart.
#[test]
fn res_002_a_record_of_two_strings() {
    let strings = vec![b"v=spf1 ip4:192.0.2.0/2".to_vec(), b"4 -all".to_vec()];
    let answer = Answer::Records(vec![Record::Txt(strings)]);
    let (results, trace) = finished(enveloped(spf()), &[("void.test", answer)]);
    let result = results.spf_mail_from.unwrap();
    assert_eq!(result.outcome, SpfOutcome::Pass);
    let record = events(&trace, "spf.record")[0];
    let text = "\"record\":{\"text\":\"v=spf1 ip4:192.0.2.0/24 -all\",\"from\":[\"dns\"]}";
    assert!(record.contains(text), "{record}");
}

/// The macros `%{l}`, `%{s}` and `%{o}` for MAIL FROM `mail_from`, whose domain has the lookup form
/// `domain`: an SPF `fail` has them as its explanation.
fn expanded(mail_from: &str, domain: &str) -> String {
    let answers = [
        (domain, txt(&["v=spf1 -all exp=exp.void.test"])),
        ("exp.void.test", txt(&["%{l} %{s} %{o}"])),
    ];
    let (results, _) = finished(enveloped_from(spf(), mail_from), &answers);
    let explanation = results.spf_mail_from.unwrap().explanation.unwrap();
    String::from_utf8(explanation.bytes).unwrap()
}

/// ADS-023, ADR 0015, RFC 7208 §7.2 and §7.3: `%{l}` and `%{s}` hold the local part as written.
#[test]
fn path_041_a_quoted_local_part() {
    assert_eq!(
        expanded("<\"john smith\"@void.test>", "void.test"),
        "\"john smith\" \"john smith\"@void.test void.test"
    );
}

/// ADS-023, ADR 0015, RFC 8616 §4: `%{s}` and `%{o}` hold the domain in its lookup form.
#[test]
fn path_042_a_domain_of_u_labels() {
    assert_eq!(
        expanded("<a@例え.test>", "xn--r8jz45g.test"),
        "a a@xn--r8jz45g.test xn--r8jz45g.test"
    );
}

/// RFC 7208 §4.3, ADR 0139: the macros of a MAIL FROM whose local part doesn't parse hold it as
/// written, and `postmaster` when it is empty.
#[test]
fn path_046_a_broken_local_part() {
    let cases = [
        ("<a..b@void.test>", "a..b"),
        ("<a b@void.test>", "a b"),
        ("<@void.test>", "postmaster"),
        ("<@relay.test:b..c@void.test>", "b..c"),
    ];
    for (mail_from, local) in cases {
        let expected = format!("{local} {local}@void.test void.test");
        assert_eq!(expanded(mail_from, "void.test"), expected);
    }
}

/// ADS-030, ADR 0139, RFC 5321 §4.1.2: the step of a MAIL FROM whose local part doesn't parse names
/// the rule and the offset, whether SPF looks its domain up or not.
#[test]
fn step_290_the_rule_that_mail_from_broke() {
    let cases = [
        ("a..b@void.test", "dot_string", 3, "neutral"),
        ("a..b@[192.0.2.1]", "dot_string", 3, "none"),
        ("a@b@void.test", "path", 4, "neutral"),
    ];
    for (address, rule, offset, outcome) in cases {
        let check = enveloped_from(spf(), &format!("<{address}>"));
        let (_, trace) = finished(check, &[("void.test", txt(&["v=spf1"]))]);
        let step = events(&trace, "spf.mail_from")[0];
        let sender = format!("\"sender\":{{\"text\":\"{address}\",\"from\":[\"sender\"]}}");
        assert!(step.contains(&sender), "{step}");
        let broke = format!("\"rule\":\"{rule}\",\"offset\":{offset}}}");
        assert!(step.contains(&broke), "{step}");
        let event = Event::parse(step.trim().as_bytes(), &DocumentLimits::default()).unwrap();
        let english = format!(
            "SPF for the MAIL FROM identity \"{address}\", from 192.0.2.1: {outcome}. MAIL FROM \
             doesn't parse ({rule} at octet {offset}), but its domain does."
        );
        assert_eq!(event.render_english(), english);
    }
}

/// DMC-005, AR-006, ADR 0139, RFC 9989 §4.4.2: an SPF `pass` for a MAIL FROM whose local part
/// doesn't parse gives DMARC its domain, and the Authentication-Results field names the domain.
#[test]
fn path_047_the_domain_of_a_broken_mail_from_in_the_results() {
    let mut options = options(vec![Kind::SpfMailFrom, Kind::Dmarc]);
    options.dmarc_dkim = DkimSource::Absent;
    let mut check = enveloped_from(options, "<a..b@void.test>");
    check.whole_message(b"From: a@void.test\r\n\r\n").unwrap();
    let answers = [
        ("void.test", txt(&["v=spf1 ip4:192.0.2.1 -all"])),
        ("_dmarc.void.test", txt(&["v=DMARC1; p=reject"])),
    ];
    let (results, _) = finished(check, &answers);
    let outcome = results.dmarc.as_ref().unwrap().outcome;
    assert_eq!(outcome, DmarcOutcome::Pass);
    let form = FieldForm {
        folds: LineBreak::Crlf,
        leading_space: LeadingSpace::Kept,
    };
    let id = AuthservId::new(b"mx.void.test").unwrap();
    let field = AuthenticationResults::generate(&results, &id, form);
    let value = String::from_utf8(field.value().to_vec()).unwrap();
    assert!(value.contains("smtp.mailfrom=void.test"), "{value}");
    assert!(!value.contains("a..b"), "{value}");
}

/// The sorted trace of an SPF check with `answers`. A replay from the snapshot of this trace gives
/// the same results and the same trace.
fn replayed(answers: &[(&str, Answer)]) -> String {
    let (results, trace) = finished(enveloped(spf()), answers);
    let limits = DocumentLimits::default();
    let snapshot = Snapshot::from_trace(trace.as_bytes(), &limits).unwrap();
    let resolver = SnapshotResolver::new(Snapshot::parse(&snapshot.to_bytes(), &limits).unwrap());
    let mut replay = enveloped(spf());
    loop {
        let requests = replay.take_requests();
        if requests.is_empty() {
            break;
        }
        for request in requests {
            let Request::Question(question) = request else {
                panic!("a public suffix question");
            };
            let answer = resolver.answer(&question);
            replay.answer(question.id, answer).unwrap();
        }
    }
    assert_eq!(finished(replay, &[]), (results, trace.clone()));
    trace
}

/// TRC-008, DNS-008, RFC 7208 §7.3: the step of a DNS question has the name asked, without the dot
/// that ends the target.
#[test]
fn res_054_a_replay_of_targets_that_end_in_a_dot() {
    let address = Answer::Records(vec![Record::A("192.0.2.1".parse().unwrap())]);
    let cases = [
        ("a:mail.void.test. -all", address.clone()),
        ("exists:mail.void.test. -all", address),
        ("mx:mail.void.test. -all", Answer::NoRecords),
        ("ptr:mail.void.test. -all", Answer::NoRecords),
        ("include:mail.void.test. -all", txt(&["v=spf1 -all"])),
        ("redirect=mail.void.test.", txt(&["v=spf1 -all"])),
        ("-all exp=mail.void.test.", txt(&["not allowed"])),
    ];
    for (terms, answer) in cases {
        let record = txt(&[&format!("v=spf1 {terms}")]);
        let trace = replayed(&[("void.test", record), ("mail.void.test", answer)]);
        let target = events(&trace, "spf.target")[0];
        assert!(target.contains("\"name\":{\"text\":\"mail.void.test.\""));
        let asked = trace.contains("\"params\":{\"name\":{\"text\":\"mail.void.test\"");
        assert_eq!(asked, !terms.starts_with("ptr"), "{trace}");
    }
}

/// TRC-008, DNS-006, RFC 1035 §3.3.14: a TXT record with no strings, which a resolver can hand
/// over, is an empty list in the trace and in the snapshot.
#[test]
fn res_055_a_replay_of_a_txt_record_with_no_strings() {
    let records = vec![
        Record::Txt(vec![b"v=spf1 -all".to_vec()]),
        Record::Txt(Vec::new()),
    ];
    let trace = replayed(&[("void.test", Answer::Records(records))]);
    let records = "\"records\":[[{\"text\":\"v=spf1 -all\",\"from\":[\"dns\"]}],[]]";
    assert!(trace.contains(records), "{trace}");
    assert!(trace.contains("\"code\":\"spf.record\",\"outcome\":\"dropped\""));
}

/// DNS-002, DNS-009, DNS-004: a snapshot keeps a temporary failure with its description and a name
/// that doesn't exist, and a replay gets both.
#[test]
fn res_026_a_replay_of_failures() {
    let mut options = spf();
    options.kinds = vec![Kind::SpfHelo, Kind::SpfMailFrom];
    let timeout = Answer::TemporaryFailure(Some(b"timeout".to_vec()));
    let answers = [("void.test", timeout.clone())];
    let (results, trace) = finished(enveloped(options.clone()), &answers);
    let limits = DocumentLimits::default();
    let bytes = Snapshot::from_trace(trace.as_bytes(), &limits)
        .unwrap()
        .to_bytes();
    let resolver = SnapshotResolver::new(Snapshot::parse(&bytes, &limits).unwrap());
    let text = String::from_utf8(bytes).unwrap();
    let description = "\"result\":\"tempfail\",\"description\":{\"text\":\"timeout\"";
    assert!(text.contains(description), "{text}");
    assert!(text.contains("\"result\":\"nxdomain\""), "{text}");
    let mut replay = enveloped(options);
    let mut given = Vec::new();
    for request in replay.take_requests() {
        let Request::Question(question) = request else {
            panic!("a public suffix question");
        };
        let answer = resolver.answer(&question);
        replay.answer(question.id, answer.clone()).unwrap();
        given.push((question.name, answer));
    }
    let expected = [
        (b"mx.void.test".to_vec(), Answer::NameNotFound),
        (b"void.test".to_vec(), timeout),
    ];
    assert_eq!(given, expected);
    assert_eq!(finished(replay, &[]), (results, trace));
}
