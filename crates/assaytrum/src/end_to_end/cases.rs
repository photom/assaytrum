//! The scenario of a replay from a demo case.

use super::dkim::{KEY_NAME, signed};
use super::{finished, options, started, txt};
use crate::{
    Check, DemoCase, DmarcOutcome, DocumentLimits, Envelope, Kind, Level, LineEndings, Request,
    Snapshot, SnapshotResolver, VerificationTime,
};

/// DEM-004, DNS-004: a demo case holds all that the check needs to give the same results and the
/// same steps again.
#[test]
fn res_028_a_replay_from_a_demo_case() {
    let (message, key) = signed("From: a@void.test\r\n\r\nHi\r\n", "");
    let kinds = vec![Kind::SpfHelo, Kind::SpfMailFrom, Kind::Dkim, Kind::Dmarc];
    let mut options = options(kinds);
    // The signature is from the future then, which a check with time checks would say.
    options.time = VerificationTime::from_unix_seconds(500).unwrap();
    options.time_checks = false;
    options.trace_level = Level::Full;
    let answers = [
        ("void.test", txt(&["v=spf1 -all"])),
        (KEY_NAME, key),
        ("_dmarc.void.test", txt(&["v=DMARC1; p=reject"])),
    ];
    let check = started(options.clone(), message.as_bytes());
    let (results, trace) = finished(check, &answers);
    // SPF fails, so DMARC passes with the signature.
    assert_eq!(results.dmarc.as_ref().unwrap().outcome, DmarcOutcome::Pass);

    let limits = DocumentLimits::default();
    let case = DemoCase::new(
        message.replace("\r\n", "\n").into_bytes(),
        LineEndings::Lf,
        Envelope {
            client_ip: Some("192.0.2.1".parse().unwrap()),
            helo: Some(b"mx.void.test".to_vec()),
            mail_from: Some(b"<a@void.test>".to_vec()),
            rcpt_to: vec![b"<b@next.test>".to_vec()],
        },
        &options,
        Snapshot::from_trace(trace.as_bytes(), &limits).unwrap(),
    );
    let again = DemoCase::parse(&case.to_bytes(), &limits).unwrap();
    assert_eq!(again, case);

    let mut options = again.options();
    options.trace_level = Level::Full;
    let mut replay = Check::new(options).unwrap();
    replay.envelope(again.envelope.clone()).unwrap();
    replay.whole_message(&again.checked_message()).unwrap();
    let resolver = SnapshotResolver::new(again.snapshot);
    loop {
        let requests = replay.take_requests();
        if requests.is_empty() {
            break;
        }
        for request in requests {
            if let Request::Question(question) = request {
                let answer = resolver.answer(&question);
                replay.answer(question.id, answer).unwrap();
            }
        }
    }
    assert_eq!(finished(replay, &[]), (results, trace));
}
