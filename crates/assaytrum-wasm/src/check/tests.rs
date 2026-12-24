//! Tests of the check binding. The scenarios are in docs/testing/demo.md.

use assaytrum::{DocumentLimits, Event};

use super::{CheckFailure, CheckInput, check_message};
use crate::page::Step;

/// The position of `step`, whose text is the English form of its event.
fn position(step: &Step) -> Vec<u64> {
    let event = Event::parse(step.event.as_bytes(), &DocumentLimits::default()).unwrap();
    assert_eq!(event.render_english(), step.text);
    event.position.path
}

/// The slot under the root of each step in `steps`, without repeats (Trace codes).
fn slots(steps: &[Step]) -> Vec<u64> {
    let mut slots = Vec::new();
    for step in steps {
        if let Some(slot) = position(step).first()
            && !slots.contains(slot)
        {
            slots.push(*slot);
        }
    }
    slots
}

/// DEMO-010, DEM-001, DEM-013, TRC-004, TRC-012: the binding gives the steps of both levels in the
/// order of their positions, and the full level has each step of the summary level.
#[test]
fn demo_010_the_report_has_the_steps_of_both_levels() {
    let mut input = CheckInput::new(1_800_000_060);
    input.client_ip = Some("192.0.2.1".to_owned());
    input.helo = Some("mail.void.test".to_owned());
    input.mail_from = Some("a@void.test".to_owned());
    input.records = "void.test. TXT \"v=spf1 ip4:192.0.2.1 -all\"\n\
                     _dmarc.void.test. TXT \"v=DMARC1; p=reject\"\n"
        .to_owned();
    let report = check_message(b"From: a@void.test\r\n\r\nHello\r\n", &input).unwrap();
    let mut all = Vec::new();
    for step in &report.all_steps {
        all.push(position(step));
    }
    let mut deciding = Vec::new();
    for step in &report.deciding_steps {
        deciding.push(position(step));
        assert!(all.contains(&position(step)), "{step:?}");
    }
    assert!(all.is_sorted() && deciding.is_sorted());
    assert!(!deciding.is_empty() && deciding.len() < all.len());
}

/// DEMO-011, DEM-001: a mechanism without its parts of the envelope doesn't run. The slot of SPF is
/// 2 and that of DKIM2 is 4.
#[test]
fn demo_011_a_mechanism_runs_when_the_envelope_has_its_parts() {
    let message = b"From: a@void.test\r\n\r\nHello\r\n";
    let mut input = CheckInput::new(1_800_000_060);
    let report = check_message(message, &input).unwrap();
    let ran = slots(&report.all_steps);
    assert!(!ran.contains(&2) && !ran.contains(&4), "{ran:?}");

    input.client_ip = Some("192.0.2.1".to_owned());
    input.helo = Some("mail.void.test".to_owned());
    input.mail_from = Some("a@void.test".to_owned());
    let report = check_message(message, &input).unwrap();
    let ran = slots(&report.all_steps);
    assert!(ran.contains(&2) && !ran.contains(&4), "{ran:?}");

    input.client_ip = None;
    input.rcpt_to = vec!["b@next.test".to_owned()];
    let report = check_message(message, &input).unwrap();
    let ran = slots(&report.all_steps);
    assert!(!ran.contains(&2) && ran.contains(&4), "{ran:?}");
}

/// DEMO-013, DEM-002, DNS-010: a line that is no record gives its number.
#[test]
fn demo_013_a_line_that_is_no_record() {
    let mut input = CheckInput::new(1_800_000_060);
    input.records = "void.test. TXT \"v=spf1 -all\"\nvoid.test TXT\n".to_owned();
    let failure = check_message(b"From: a@void.test\r\n\r\n", &input).unwrap_err();
    assert_eq!(
        (failure.code.as_str(), failure.line),
        ("document.line_invalid", Some(2))
    );
    assert!(failure.text.ends_with("at offset 0"), "{}", failure.text);
}

/// DEMO-014, DEM-001: a client IP address that isn't one.
#[test]
fn demo_014_a_client_ip_address_that_is_none() {
    let mut input = CheckInput::new(1_800_000_060);
    input.client_ip = Some("198.51.100".to_owned());
    let failure = check_message(b"From: a@void.test\r\n\r\n", &input).unwrap_err();
    let expected = CheckFailure {
        code: "demo.client_ip".to_owned(),
        text: "demo.client_ip: \"198.51.100\" is no IPv4 or IPv6 address".to_owned(),
        line: None,
    };
    assert_eq!(failure, expected);
}
