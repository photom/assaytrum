//! The scenarios of DMARC.

use super::trace::two_signatures;
use super::{answer, check, enveloped, events, finished, options, started, txt};
use crate::{
    Answer, Check, CheckOptions, DkimSource, DmarcMode, DmarcOutcome, DmarcReason, DmarcResult,
    Kind, Level, NotApplied, PolicyTag, PolicyTagName, Position, QuestionType, Record, Request,
    SpfSource, SuffixAnswer,
};

/// The DMARC record name of the messages of this module.
const RECORD_NAME: &str = "_dmarc.void.test";

/// The options of a DMARC check at the full trace level that has no authenticated identifier.
fn dmarc() -> CheckOptions {
    let mut options = options(vec![Kind::Dmarc]);
    options.dmarc_spf = SpfSource::Absent;
    options.dmarc_dkim = DkimSource::Absent;
    options.trace_level = Level::Full;
    options
}

/// The DMARC result and the trace of a check with `options` of a message from `void.test`, whose
/// DMARC record is `record`.
fn evaluated(options: CheckOptions, record: Answer) -> (DmarcResult, String) {
    let check = started(options, b"From: a@void.test\r\n\r\n");
    let (results, trace) = finished(check, &[(RECORD_NAME, record)]);
    (results.dmarc.unwrap(), trace)
}

/// The published value of the policy tag that `result` names, and the tag.
fn applied(result: &DmarcResult) -> (PolicyTagName, &[u8]) {
    let PolicyTag::Applied { tag, value } = &result.policy_tag else {
        panic!("{result:?}");
    };
    (*tag, &value.bytes)
}

/// REC-033, RFC 9989 §4.8: `rua` holds two valid URIs, one of them with an obsolete size.
#[test]
fn dmr_050_the_reporting_uris() {
    let uris = "mailto:a@void.test , mailto:b@void.test!10m";
    let record = format!("v=DMARC1; p=reject; rua={uris}");
    let (result, trace) = evaluated(dmarc(), txt(&[&record]));
    assert_eq!(applied(&result), (PolicyTagName::P, &b"reject"[..]));
    let tag = events(&trace, "dmarc.tag")[2];
    let value = format!("\"value\":{{\"text\":\"{uris}\",\"from\":[\"dns\"]}}");
    assert!(tag.contains(&value), "{tag}");
    assert!(tag.contains("\"outcome\":\"valid\""), "{tag}");
    assert!(!tag.contains("invalid_uris"), "{tag}");
}

/// REC-032, RFC 7489 §6.6.3: an invalid `sp` and no `rua` leave DMARC unapplied.
#[test]
fn dmr_061_an_invalid_sp_in_rfc_7489_mode() {
    let mut options = dmarc();
    options.dmarc_mode = DmarcMode::Rfc7489;
    let mut check = started(options, b"From: a@void.test\r\n\r\n");
    for request in check.take_requests() {
        match request {
            Request::Question(question) => {
                assert_eq!(question.name, RECORD_NAME.as_bytes());
                let record = txt(&["v=DMARC1; p=reject; sp=bogus"]);
                check.answer(question.id, record).unwrap();
            }
            Request::Suffix(question) => {
                let (labels, list) = (1, None);
                let suffix = SuffixAnswer::Suffix { labels, list };
                check.answer_suffix(question.id, suffix).unwrap();
            }
        }
    }
    let result = check.take_results().unwrap().dmarc.unwrap();
    let reason = DmarcReason::NotApplied(NotApplied::NoValidPolicy);
    assert_eq!(
        (result.outcome, result.reason),
        (DmarcOutcome::NotApplied, reason)
    );
}

/// DNS-006, RFC 9989 §4.5: the strings of a DMARC record join with nothing between them.
#[test]
fn res_003_a_record_of_two_strings() {
    let strings = vec![b"v=DMARC1; p=rej".to_vec(), b"ect".to_vec()];
    let answer = Answer::Records(vec![Record::Txt(strings)]);
    let (result, _) = evaluated(dmarc(), answer);
    assert_eq!(applied(&result), (PolicyTagName::P, &b"reject"[..]));
}

/// DNS-008, RFC 9989 §4.5 and §4.10: policy discovery starts at the author domain itself.
#[test]
fn res_012_the_first_question() {
    let mut check = started(dmarc(), b"From: a@mail.void.test\r\n\r\n");
    let asked = answer(&mut check, &[], false);
    let first = (asked[0].name.as_slice(), asked[0].record_type);
    assert_eq!(first, (&b"_dmarc.mail.void.test"[..], QuestionType::Txt));
}

/// DMC-010, ADR 0077: relaxed alignment of two different domains needs their organizational domains,
/// and in RFC 9989 mode DNS gives them. [`answer`] fails the test at a public suffix question.
#[test]
fn dmr_069_no_public_suffix_question() {
    let mut options = options(vec![Kind::SpfMailFrom, Kind::Dmarc]);
    options.dmarc_dkim = DkimSource::Absent;
    let mut check = started(options, b"From: a@mail.void.test\r\n\r\n");
    let answers = [
        ("void.test", txt(&["v=spf1 ip4:192.0.2.0/24 -all"])),
        (RECORD_NAME, txt(&["v=DMARC1; p=reject"])),
    ];
    answer(&mut check, &answers, false);
    let result = check.take_results().unwrap().dmarc.unwrap();
    assert_eq!(result.outcome, DmarcOutcome::Pass);
}

/// TRC-013, ADS-011: the display name is in the trace as written, marked as from the sender.
#[test]
fn step_020_the_display_name() {
    let message = b"From: \"<b>x</b>\" <a@void.test>\r\n\r\n";
    let (_, trace) = finished(started(dmarc(), message), &[]);
    let mailbox = events(&trace, "dmarc.mailbox")[0];
    let name = r#""display_name":{"text":"\"<b>x</b>\"","from":["sender"]}"#;
    assert!(mailbox.contains(name), "{mailbox}");
}

/// REC-031, REC-033, ADR 0024, RFC 9989 §4.8: the step of each tag of a record.
#[test]
fn step_139_the_tags_of_a_record() {
    let record = "v=DMARC1; p=reject; v=DMARC2; foo=bar; adkim=s; adkim=r; \
                  rua=not a uri, mailto:dmarc@void.test";
    let (result, trace) = evaluated(dmarc(), txt(&[record]));
    assert_eq!(result.outcome, DmarcOutcome::Fail);
    let steps = events(&trace, "dmarc.tag");
    assert_eq!(steps.len(), 7);
    let expected = [
        ("v", "valid", "\"end\":8}"),
        ("p", "valid", "\"start\":12,\"end\":18}"),
        ("v", "ignored", "}"),
        ("foo", "unknown", "}"),
        ("adkim", "repeated", "\"default\":\"r\"}"),
        ("adkim", "repeated", "\"default\":\"r\"}"),
        ("rua", "valid", "\"invalid_uris\":[1]}"),
    ];
    for (index, (name, outcome, end)) in expected.iter().enumerate() {
        let step = steps[index];
        let child = index + 1;
        for part in [
            format!("\"pos\":[5,2,2,{child}],"),
            format!("\"outcome\":\"{outcome}\",\"params\":{{\"name\":{{\"text\":\"{name}\","),
            format!("{end},\"cite\""),
        ] {
            assert!(step.contains(&part), "{part} {step}");
        }
    }
}

/// DMC-005, GEN-001: DMARC names each result of an earlier check by its position, and the step at
/// that position in the trace of the DKIM check has the `d=` and `s=` of the signature.
#[test]
fn pol_010_results_of_earlier_checks() {
    let mut earlier = enveloped(options(vec![Kind::SpfMailFrom]));
    let record = txt(&["v=spf1 ip4:192.0.2.0/24 -all"]);
    answer(&mut earlier, &[("void.test", record)], false);
    let spf = earlier.take_results().unwrap().spf_mail_from.unwrap();
    let (message, answers) = two_signatures();
    let (results, dkim_trace) = check(vec![Kind::Dkim], &message, &answers);
    let mut options = dmarc();
    options.dmarc_spf = SpfSource::Earlier(spf);
    options.dmarc_dkim = DkimSource::Earlier(results.dkim.unwrap().signatures);
    let (_, trace) = evaluated(options, txt(&["v=DMARC1; p=reject"]));
    let steps = events(&trace, "dmarc.identifier");
    let positions = ["[2]", "[3,1]", "[3,2]"];
    assert_eq!(steps.len(), positions.len());
    for (step, position) in steps.iter().zip(positions) {
        let member = format!("\"params\":{{\"result\":{position},");
        assert!(step.contains(&member), "{step}");
    }
    let signatures = events(&dkim_trace, "dkim.signature");
    assert_eq!(signatures.len(), 2);
    for (index, selector) in ["one", "two"].iter().enumerate() {
        let position = format!("\"pos\":{},", positions[index + 1]);
        let domain = "\"domain\":{\"text\":\"void.test\"";
        let selector = format!("\"selector\":{{\"text\":\"{selector}\"");
        for part in [position.as_str(), domain, &selector] {
            assert!(signatures[index].contains(part), "{}", signatures[index]);
        }
    }
}

/// GEN-006, DMC-006, RFC 9989 §5.4: the result holds the published value of the policy tag, and no
/// field tells the verifying caller what to do with the message. The pattern names each field, so
/// a new one has to pass this test. A check borrows the message, so it can't change it.
#[test]
fn pol_011_the_result_holds_no_verdict() {
    let (result, _) = evaluated(dmarc(), txt(&["v=DMARC1; p=reject"]));
    assert_eq!(applied(&result), (PolicyTagName::P, &b"reject"[..]));
    let DmarcResult {
        author_domain,
        outcome,
        reason,
        policy_tag: _,
        published,
        test_mode,
        rests_on_testing_keys,
        alignments,
        position,
    } = result;
    assert_eq!(author_domain.unwrap().written.bytes, b"void.test");
    assert_eq!(
        (outcome, reason),
        (DmarcOutcome::Fail, DmarcReason::NoAlignedPass)
    );
    assert_eq!(published.p[0].bytes, b"reject");
    assert_eq!((published.sp.len(), published.np.len()), (0, 0));
    assert_eq!((test_mode, rests_on_testing_keys), (None, false));
    assert!(alignments.is_empty());
    assert_eq!(position.path, [5, 2]);
}

/// The outcome and the reason of the DMARC result that `check` has once it has the `answers`.
fn concluded(mut check: Check, answers: &[(&str, Answer)]) -> (DmarcOutcome, DmarcReason) {
    answer(&mut check, answers, false);
    let result = check.take_results().unwrap().dmarc.unwrap();
    (result.outcome, result.reason)
}

/// `temperror`, with the result at `path` as the unfinished one.
fn unfinished(path: &[u64]) -> (DmarcOutcome, DmarcReason) {
    let path = path.to_vec();
    let result = Position { path };
    let reason = DmarcReason::UnfinishedResult { result };
    (DmarcOutcome::Temperror, reason)
}

/// A temporary failure without a description.
fn failure() -> Answer {
    Answer::TemporaryFailure(None)
}

/// DMC-013, GEN-005, RFC 9989 §5.3.6: a temporary DNS error of SPF or DKIM at the
/// author domain gives `temperror`, and a permanent one `fail`.
#[test]
fn dmr_118_temporary_and_permanent_errors_in_one_check() {
    let (message, _) = two_signatures();
    let record = (RECORD_NAME, txt(&["v=DMARC1; p=reject"]));
    let refused = ("void.test", txt(&["v=spf1 -all"]));
    let cases = [
        (vec![("void.test", failure())], unfinished(&[2])),
        (
            vec![refused, ("two._domainkey.void.test", failure())],
            unfinished(&[3, 2]),
        ),
        (
            vec![("void.test", txt(&["v=spf1 bogus"]))],
            (DmarcOutcome::Fail, DmarcReason::NoAlignedPass),
        ),
    ];
    for (mut answers, expected) in cases {
        answers.push(record.clone());
        let options = options(vec![Kind::SpfMailFrom, Kind::Dkim, Kind::Dmarc]);
        let check = started(options, &message);
        assert_eq!(concluded(check, &answers), expected);
    }
}

/// DMC-013, GEN-001, RFC 9989 §5.3.6: a temporary error in the results of an earlier check gives
/// `temperror`, as one in the same check does.
#[test]
fn run_051_temporary_errors_of_earlier_checks() {
    let record = [(RECORD_NAME, txt(&["v=DMARC1; p=reject"]))];
    let author = b"From: a@void.test\r\n\r\n";
    let mut earlier = enveloped(options(vec![Kind::SpfMailFrom]));
    answer(&mut earlier, &[("void.test", failure())], false);
    let spf = earlier.take_results().unwrap().spf_mail_from.unwrap();
    let mut options = dmarc();
    options.dmarc_spf = SpfSource::Earlier(spf);
    let found = concluded(started(options, author), &record);
    assert_eq!(found, unfinished(&[2]));
    let (message, _) = two_signatures();
    let answers = [("two._domainkey.void.test", failure())];
    let (results, _) = check(vec![Kind::Dkim], &message, &answers);
    let mut options = dmarc();
    options.dmarc_dkim = DkimSource::Earlier(results.dkim.unwrap().signatures);
    let found = concluded(started(options, author), &record);
    assert_eq!(found, unfinished(&[3, 2]));
}
