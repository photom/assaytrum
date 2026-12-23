//! Tests of the English renderer on the trace of a check, through the public API.

#![forbid(clippy::disallowed_methods)]
#![expect(
    clippy::unwrap_used,
    reason = "a step that goes wrong in a helper fails the test"
)]

use assaytrum::{
    Check, CheckOptions, DocumentLimits, Envelope, Event, Kind, Level, PastedRecords, Request,
    SnapshotResolver, Value, VerificationTime, sort_trace,
};

/// The events of the sorted trace of STEP-010: an SPF record with eleven terms that cause a DNS
/// lookup.
fn step_010() -> Vec<Event> {
    let limits = DocumentLimits::default();
    let mut records = String::from("void.test. IN TXT \"v=spf1");
    records.push_str(&" a:e.void.test".repeat(11));
    records.push_str(" -all\"\ne.void.test. IN A 192.0.2.9\n");
    let resolver = SnapshotResolver::new(PastedRecords::parse(&records, &limits).unwrap());
    let time = VerificationTime::from_unix_seconds(0).unwrap();
    let mut options = CheckOptions::new(vec![Kind::SpfMailFrom], time);
    options.trace_level = Level::Full;
    let mut check = Check::new(options).unwrap();
    let mut envelope = Envelope::default();
    envelope.client_ip = Some("192.0.2.1".parse().unwrap());
    envelope.helo = Some(b"mail.void.test".to_vec());
    envelope.mail_from = Some(b"<b@void.test>".to_vec());
    check.envelope(envelope).unwrap();
    loop {
        let requests = check.take_requests();
        if requests.is_empty() {
            break;
        }
        for request in requests {
            if let Request::Question(question) = request {
                check
                    .answer(question.id, resolver.answer(&question))
                    .unwrap();
            }
        }
    }
    let mut trace = vec![0; 65536];
    let read = check.read_trace(&mut trace).unwrap();
    assert!(read.complete);
    trace.truncate(read.written);
    let trace = String::from_utf8(sort_trace(&trace, &limits).unwrap()).unwrap();
    let mut events = Vec::new();
    for record in trace.split('\u{1e}').skip(1) {
        events.push(Event::parse(record.as_bytes(), &limits).unwrap());
    }
    events
}

/// The text of `event` in other words than the library's.
fn other_words(event: &Event) -> String {
    let mut words = match event.code.as_str() {
        "spf.limit.lookups" => String::from("Too many DNS questions."),
        code => format!("Step {code}."),
    };
    for param in &event.params {
        if let Value::Count(count) = &param.value {
            words.push_str(&format!(" {}: {count}.", param.name));
        }
    }
    words
}

/// TRC-011: two renderers read the same codes and parameters, and change neither.
#[test]
fn step_011_two_renderers() {
    let events = step_010();
    let before = events.clone();
    let mut limit = Vec::new();
    for event in &events {
        let texts = (event.render_english(), other_words(event));
        if event.code == "spf.limit.lookups" {
            limit.push(texts);
        }
    }
    let english = "This is term 11 that causes a DNS lookup, over the limit of 10.";
    let other = "Too many DNS questions. count: 11.";
    assert_eq!(limit, [(english.to_owned(), other.to_owned())]);
    assert_eq!(events, before);
}
