//! Tests of the check that takes one response at a time. The scenarios are in docs/testing/demo.md.

use assaytrum::QuestionType;

use super::super::lookup::LookupCheck;
use super::check_message;
use super::examples::examples;
use crate::dns_query::query;
use crate::page::{
    CheckInput, DmarcOutcomeWord, DmarcReasonWord, Lookup, SpfOutcomeWord, SuffixList,
};

/// The server of the tests.
const SERVER: &str = "https://dns.test/dns-query";
/// The media type of its responses.
const DNS_MESSAGE: &str = "application/dns-message";

/// The response to `lookup` from a server that knows `records`, all of which are TXT records with an
/// owner in lowercase. The case of the name in the question doesn't count (RFC 4343).
fn response(lookup: &Lookup, records: &str) -> Vec<u8> {
    let mut message = query(QuestionType::Txt, lookup.name.as_bytes()).unwrap();
    let name = lookup.name.to_ascii_lowercase();
    let owner = format!("{name}. TXT \"");
    for line in records.lines() {
        if let Some(text) = line.strip_prefix(&owner) {
            let text = text.strip_suffix('"').unwrap();
            let size = u8::try_from(text.len()).unwrap();
            // The name is that of the question, which starts at octet 12.
            message.extend_from_slice(b"\xc0\x0c\x00\x10\x00\x01\x00\x00\x00\x3c");
            message.extend_from_slice(&u16::to_be_bytes(u16::from(size) + 1));
            message.push(size);
            message.extend_from_slice(text.as_bytes());
            message[7] += 1;
        }
    }
    // RFC 8020 §2: a name above one that exists exists.
    let exists = message[7] > 0 || records.contains(&format!(".{name}. "));
    message[2..4].copy_from_slice(if exists { b"\x81\x80" } else { b"\x81\x83" });
    message
}

/// Gives `check` the responses of a server that knows `records`, the last lookup of each round first.
fn answer_all(check: &mut LookupCheck, records: &str) {
    let mut lookups = check.take_lookups().unwrap();
    assert!(!lookups.is_empty());
    while let Some(lookup) = lookups.pop() {
        let start = "https://dns.test/dns-query?dns=AAABAAAB";
        assert!(lookup.url.starts_with(start), "{}", lookup.url);
        assert_eq!(lookup.record_type, "TXT");
        let body = response(&lookup, records);
        check
            .respond(lookup.number, 200, DNS_MESSAGE, &body)
            .unwrap();
        lookups.extend(check.take_lookups().unwrap());
    }
}

/// DEMO-046, DEM-013, DEM-016, CHK-003: the report of a check that gets the records of an example
/// as DNS messages, the last question of each round first, is the one with pasted records.
#[test]
fn demo_046_the_report_is_that_of_pasted_records() {
    for example in examples() {
        let input = example.input();
        let message = example.message.as_bytes();
        let mut check = LookupCheck::new(message, &input, SERVER.to_owned()).unwrap();
        answer_all(&mut check, &input.records);
        let expected = check_message(message, &input).unwrap();
        assert_eq!(check.events().unwrap().len(), expected.all_steps.len());
        let report = check.report().unwrap();
        assert_eq!(format!("{report:?}"), format!("{expected:?}"));
    }
}

/// A check of SPF for `a@void.test`, and the lookup of its SPF record.
fn spf_lookup() -> (LookupCheck, Lookup) {
    let mut input = CheckInput::new(1_800_000_060);
    input.client_ip = Some("192.0.2.1".to_owned());
    input.helo = Some("mail.void.test".to_owned());
    input.mail_from = Some("a@void.test".to_owned());
    let message = b"From: a@void.test\r\n\r\n";
    let mut check = LookupCheck::new(message, &input, SERVER.to_owned()).unwrap();
    let mut spf = None;
    for lookup in check.take_lookups().unwrap() {
        match lookup.name.as_str() {
            "void.test" => spf = Some(lookup),
            _ => check.fail(lookup.number, "not part of the test").unwrap(),
        }
    }
    (check, spf.unwrap())
}

/// The result of SPF, and whether an event of `check` holds `text`.
fn spf_with(mut check: LookupCheck, text: &str) -> (SpfOutcomeWord, bool) {
    let mut found = false;
    assert!(check.take_lookups().unwrap().is_empty());
    for event in check.events().unwrap() {
        found |= event.contains(text);
    }
    (check.report().unwrap().spf.unwrap().outcome, found)
}

/// DEMO-053, DNS-009, RFC 8484 §4.2.1 and §6: a response counts with a status of 2xx and the media
/// type of a DNS message. In place of a response, the page gives a reason.
#[test]
fn demo_053_status_media_type_and_reason() {
    let records = "void.test. TXT \"v=spf1 ip4:192.0.2.1 -all\"";
    for (status, media_type, outcome, text) in [
        (
            503,
            DNS_MESSAGE,
            SpfOutcomeWord::Temperror,
            "the response has the HTTP status 503",
        ),
        (
            304,
            DNS_MESSAGE,
            SpfOutcomeWord::Temperror,
            "the response has the HTTP status 304",
        ),
        (
            200,
            "",
            SpfOutcomeWord::Temperror,
            "the response has no media type",
        ),
        (
            200,
            "text/html",
            SpfOutcomeWord::Temperror,
            "the response has the media type text/html",
        ),
        (
            200,
            "Application/DNS-Message; x=1",
            SpfOutcomeWord::Pass,
            "v=spf1 ip4:192.0.2.1",
        ),
    ] {
        let (mut check, lookup) = spf_lookup();
        let body = response(&lookup, records);
        check
            .respond(lookup.number, status, media_type, &body)
            .unwrap();
        assert_eq!(
            spf_with(check, text),
            (outcome, true),
            "{status} {media_type}"
        );
    }
    let (mut check, lookup) = spf_lookup();
    check.fail(lookup.number, "you skipped the lookup").unwrap();
    let expected = (SpfOutcomeWord::Temperror, true);
    assert_eq!(spf_with(check, "you skipped the lookup"), expected);
}

/// DEMO-054, CHK-002, CHK-004: a call out of turn is an error, and the check goes on.
#[test]
fn demo_054_a_call_out_of_turn() {
    let input = examples()[0].input();
    let message = b"From: a@void.test\r\n\r\n";
    let mut check = LookupCheck::new(message, &input, SERVER.to_owned()).unwrap();
    assert_eq!(check.fail(0, "").unwrap_err().code, "demo.unknown_lookup");
    let lookups = check.take_lookups().unwrap();
    assert_eq!(check.report().unwrap_err().code, "check.not_finished");
    for lookup in &lookups {
        check.fail(lookup.number, "no server").unwrap();
        let second = check.fail(lookup.number, "").unwrap_err();
        assert_eq!(second.code, "check.already_answered");
    }
    assert!(check.take_lookups().unwrap().is_empty());
    let spf = check.report().unwrap().spf.unwrap();
    assert_eq!(spf.outcome, SpfOutcomeWord::Temperror);
}

/// A message, and the input of its check in RFC 7489 mode. Its MAIL FROM domain and its From domain
/// share an organizational domain when `co.test` is a public suffix, whatever the case of its letters.
pub(super) fn relaxed() -> (&'static [u8], CheckInput) {
    let mut input = CheckInput::new(1_800_000_060);
    input.client_ip = Some("192.0.2.1".to_owned());
    input.helo = Some("mail.void.co.test".to_owned());
    input.mail_from = Some("a@bounce.void.CO.test".to_owned());
    input.records = concat!(
        "bounce.void.co.test. TXT \"v=spf1 ip4:192.0.2.1 -all\"\n",
        "_dmarc.void.co.test. TXT \"v=DMARC1; p=reject\"\n",
    )
    .to_owned();
    input.rfc7489 = true;
    (b"From: a@news.Void.Co.Test\r\n\r\n", input)
}

/// DEMO-077, DEM-009, DMC-010, DMC-011: the list gives the public suffixes of a check with pasted
/// records and of one with lookups. Without a list, the result is a temporary error.
#[test]
fn demo_077_public_suffixes_from_the_list() {
    let (message, mut input) = relaxed();
    for list in [None, Some("// VERSION: 7\ntest\nco.test\n")] {
        let mut expected = (
            DmarcOutcomeWord::Temperror,
            DmarcReasonWord::SuffixUnavailable,
        );
        if let Some(list) = list {
            input.use_suffix_list(&SuffixList::new(list.as_bytes()).unwrap());
            expected = (DmarcOutcomeWord::Pass, DmarcReasonWord::AlignedPass);
        }
        let mut check = LookupCheck::new(message, &input, SERVER.to_owned()).unwrap();
        answer_all(&mut check, &input.records);
        for report in [
            check.report().unwrap(),
            check_message(message, &input).unwrap(),
        ] {
            let mut named = false;
            for step in report.all_steps {
                named |= step.event.contains("Public Suffix List 7");
            }
            let dmarc = report.dmarc.unwrap();
            assert_eq!((dmarc.outcome, dmarc.reason), expected);
            assert_eq!(named, list.is_some());
        }
    }
}
