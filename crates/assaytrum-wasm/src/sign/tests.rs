//! Tests of the signing binding. The scenarios are in docs/testing/demo.md.

use super::dkim2;
use crate::check::check_message;
use crate::page::{CheckInput, CheckReport, Dkim2StateWord, SignInput, SignedMessage};
use crate::test_key::TestKey;
use crate::test_key::tests::{Given, printed};

/// The message of the sign screen.
const MESSAGE: &str = "From: Alice <alice@void.test>\r\n\
                       To: lunch@lists.test\r\n\
                       Subject: Lunch on Friday\r\n\
                       Date: Fri, 15 Jan 2027 08:00:00 +0000\r\n\
                       Message-ID: <1@void.test>\r\n\
                       \r\n\
                       See you at noon.\r\n";

/// What the sign screen gives when it opens.
fn input() -> SignInput {
    let mut input = SignInput::new("void.test".into(), "lunch".into(), 1_800_000_000);
    input.mail_from = Some("alice@void.test".to_owned());
    input.rcpt_to = vec!["lunch@lists.test".to_owned()];
    input
}

/// A source with more values than a key and a signature take.
fn source() -> Box<Given> {
    Given::new(&[7; 1024])
}

/// The key called `name`, which RSA blinds with [`source`].
fn pasted(name: &str) -> TestKey {
    TestKey::pasted(printed(name), source()).unwrap()
}

/// The report about `signed` with its record alone, and with the envelope of [`input`].
fn checked(signed: &SignedMessage) -> CheckReport {
    let sent = input();
    let mut check = CheckInput::new(sent.time);
    check.records = signed.record.clone();
    check.mail_from = sent.mail_from;
    check.rcpt_to = sent.rcpt_to;
    check_message(&signed.message, &check).unwrap()
}

/// The names of the fields that `signed` has above [`MESSAGE`].
fn added(signed: &SignedMessage) -> Vec<&str> {
    let (fields, message) = signed.message.split_at(signed.added);
    assert_eq!(message, MESSAGE.as_bytes());
    let mut names = Vec::new();
    for line in str::from_utf8(fields).unwrap().split_terminator("\r\n") {
        if !line.starts_with([' ', '\t']) {
            names.push(line.split_once(':').unwrap().0);
        }
    }
    names
}

/// Checks that `signed` has a record of a `key_type` key, in strings of at most 255 octets.
fn assert_record(signed: &SignedMessage, key_type: &str) {
    let start = format!("lunch._domainkey.void.test. TXT \"v=DKIM1; k={key_type}; p=");
    assert!(signed.record.starts_with(&start), "{}", signed.record);
    let (_, strings) = signed.record.split_once(" TXT ").unwrap();
    for string in strings.split('"') {
        assert!(string.len() <= 255, "{string}");
    }
}

/// DEMO-087, DEM-019, DK2-009, draft-12 §10.5, §10.6: DKIM2 with each key type.
#[test]
fn demo_087_a_message_signed_with_dkim2_passes_with_its_record() {
    for (key, key_type) in [
        (TestKey::ed25519(&*source()).unwrap(), "ed25519"),
        (TestKey::nistp384(&*source()).unwrap(), "nistp384"),
        (TestKey::mldsa44(&*source()).unwrap(), "mldsa44"),
        (pasted("RFC 8463, RSA"), "rsa"),
    ] {
        let signed = dkim2(&key, MESSAGE.as_bytes(), &input(), &*source()).unwrap();
        assert_eq!(added(&signed), ["DKIM2-Signature", "Message-Instance"]);
        assert_record(&signed, key_type);
        let state = checked(&signed).dkim2.unwrap().state;
        assert_eq!(state, Dkim2StateWord::Pass, "{key_type}");
    }
}

/// DEMO-088, DEM-019, SGN-004: a signing that stops gives the reason of the library.
#[test]
fn demo_088_a_signing_that_stops_gives_its_code() {
    let key = pasted("RFC 8463, Ed25519");
    let mldsa44 = TestKey::mldsa44(&*source()).unwrap();
    let message = MESSAGE.as_bytes();
    let mut late = input();
    late.time = u64::MAX;
    let mut other_sender = input();
    other_sender.mail_from = Some("alice@next.test".to_owned());
    let mut no_sender = input();
    no_sender.mail_from = None;
    let empty = Given::new(&[]);
    for (result, code) in [
        (dkim2(&key, message, &late, &*empty), "time.out_of_range"),
        (
            dkim2(&key, message, &no_sender, &*empty),
            "signing_options.dkim2_envelope_invalid",
        ),
        (
            dkim2(&key, message, &other_sender, &*empty),
            "signing_options.mail_from_mismatch",
        ),
        (
            dkim2(&mldsa44, message, &input(), &*empty),
            "demo.no_random",
        ),
    ] {
        assert_eq!(result.unwrap_err().code, code);
    }
}
