//! Tests of saved cases. The scenarios are in docs/testing/demo.md.

use super::examples::examples;
use super::lookup::relaxed;
use super::{CheckInput, check_message};
use crate::page::{
    CheckReport, DmarcOutcomeWord, SavedCase, SpfOutcomeWord, SuffixList, save_case,
};

/// The file of the check of `message` with `input`, whose report is `report`.
fn saved(message: &[u8], converted: bool, input: &CheckInput, report: &CheckReport) -> Vec<u8> {
    let mut events = Vec::new();
    for step in &report.all_steps {
        events.push(step.event.clone());
    }
    save_case(message, converted, input, events).unwrap()
}

/// DEMO-062, DEM-004, DNS-004: a case from a file gives the report that the user saved, and what
/// the form showed.
#[test]
fn demo_062_a_case_gives_the_check_again() {
    for example in examples() {
        let mut input = example.input();
        // The signatures of the examples are 400 days old then.
        input.time += 400 * 86_400;
        input.time_checks = false;
        let report = check_message(example.message.as_bytes(), &input).unwrap();
        let pasted = example.message.replace("\r\n", "\n");
        let file = saved(pasted.as_bytes(), true, &input, &report);
        let case = SavedCase::new(&file).unwrap();
        assert_eq!(
            format!("{:?}", case.check().unwrap()),
            format!("{report:?}")
        );
        assert_eq!(case.message(), pasted.as_bytes());
        assert!(case.converted());
        assert_eq!(case.checked_message(), example.message.as_bytes());
        assert!(case.unknown_options().is_empty());

        let mut again = case.input().unwrap();
        let answers = String::from_utf8(again.snapshot.take().unwrap()).unwrap();
        assert!(answers.contains("\"type\":\"snapshot\""), "{answers}");
        input.records.clear();
        assert_eq!(format!("{again:?}"), format!("{input:?}"));
    }
}

/// DEMO-063, DEM-004, DNS-009: the answers of a case serve a check with another envelope. A question
/// that the case has no answer for is a temporary failure.
#[test]
fn demo_063_an_edited_case_keeps_its_answers() {
    let [example, ..] = &examples()[..] else {
        panic!("no example");
    };
    let message = example.message.as_bytes();
    let report = check_message(message, &example.input()).unwrap();
    let file = saved(message, false, &example.input(), &report);
    let mut input = SavedCase::new(&file).unwrap().input().unwrap();
    input.client_ip = Some("192.0.2.99".to_owned());
    let spf = check_message(message, &input).unwrap().spf.unwrap();
    assert_eq!(spf.outcome, SpfOutcomeWord::Fail);
    input.mail_from = Some("<>".to_owned());
    input.helo = Some("other.test".to_owned());
    let spf = check_message(message, &input).unwrap().spf.unwrap();
    assert_eq!(spf.outcome, SpfOutcomeWord::Temperror);
}

/// DEMO-064, DEM-004, ADR 0131: the binding names an option that it doesn't know, and refuses a case
/// that the page can't show.
#[test]
fn demo_064_cases_of_another_program() {
    let mut input = CheckInput::new(1_800_000_060);
    input.helo = Some("mx.void.test".to_owned());
    input.mail_from = Some("<>".to_owned());
    input.rfc7489 = true;
    let message = b"From: a@void.test\r\n\r\n";
    let report = check_message(message, &input).unwrap();
    let file = String::from_utf8(saved(message, false, &input, &report)).unwrap();

    let later = file.replacen("\"rfc7489\"", "\"rfc7489\",\"spf_scope\":\"all\"", 1);
    let case = SavedCase::new(later.as_bytes()).unwrap();
    assert_eq!(case.unknown_options(), ["spf_scope"]);
    assert!(!case.converted());
    let again = case.input().unwrap();
    assert_eq!(again.mail_from.as_deref(), Some("<>"));
    assert!(again.rfc7489);
    let dmarc = case.check().unwrap().dmarc.unwrap();
    assert_eq!(dmarc.outcome, DmarcOutcomeWord::Temperror);

    let bare = file.replacen("\"dkim\",\"dmarc\"", "\"dkim\"", 1);
    let failure = SavedCase::new(bare.as_bytes()).err().unwrap();
    assert_eq!(failure.code, "demo.case_kinds");
    let octets = file.replacen("\"text\":\"mx.void.test\"", "\"base64url\":\"_w\"", 1);
    let case = SavedCase::new(octets.as_bytes()).unwrap();
    assert_eq!(case.input().unwrap_err().code, "demo.case_text");
    let failure = SavedCase::new(message).err().unwrap();
    assert_eq!(failure.code, "document.syntax");
}

/// DEMO-078, DEM-009, DNS-004, ADR 0077: a case has its public suffixes, and they come before those
/// of the list that the page has.
#[test]
fn demo_078_a_case_keeps_its_public_suffixes() {
    let (message, mut input) = relaxed();
    input.use_suffix_list(&SuffixList::new(b"// VERSION: 7\nco.test\n").unwrap());
    let report = check_message(message, &input).unwrap();
    let case = SavedCase::new(&saved(message, false, &input, &report)).unwrap();
    let mut again = case.input().unwrap();
    again.use_suffix_list(&SuffixList::new(b"// VERSION: 8\ntest\n").unwrap());
    for replay in [
        case.check().unwrap(),
        check_message(message, &again).unwrap(),
    ] {
        assert_eq!(format!("{replay:?}"), format!("{report:?}"));
    }
}
