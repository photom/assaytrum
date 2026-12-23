//! The scenarios of SPF.

use super::{enveloped, enveloped_from, events, finished, options, txt};
use crate::{
    Answer, CheckOptions, DocumentLimits, Kind, Level, Record, Request, Snapshot, SnapshotResolver,
    SpfOutcome,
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
