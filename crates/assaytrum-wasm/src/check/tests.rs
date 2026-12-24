//! Tests of the check binding. The scenarios are in docs/testing/demo.md.

use assaytrum::{DocumentLimits, Event};

use super::{CheckFailure, CheckInput, check_message};
use crate::page::{
    AlignmentWord, CheckReport, Dkim2ReasonWord, Dkim2StateWord, DkimOutcomeWord, DkimReasonWord,
    DmarcOutcomeWord, DmarcReasonWord, SpfOutcomeWord, SpfReasonWord, Step,
};

mod cases;
mod examples;
mod lookup;

/// The position of `step`, whose text is the English form of its event.
fn position(step: &Step) -> Vec<u64> {
    let event = Event::parse(step.event.as_bytes(), &DocumentLimits::default()).unwrap();
    assert_eq!(event.render_english(), step.text);
    event.position.path
}

/// The report of the example `id`.
fn example(id: &str) -> CheckReport {
    for example in examples::examples() {
        if example.id == id {
            return check_message(example.message.as_bytes(), &example.input()).unwrap();
        }
    }
    panic!("no example {id}");
}

/// DEMO-010, DEM-001, DEM-013, TRC-004, TRC-012: the binding gives the results, and the steps of
/// both levels in the order of their positions. The full level has each step of the summary level.
#[test]
fn demo_010_the_report_has_the_results_and_both_levels() {
    let report = example("mailing-list");
    let spf = report.spf.unwrap();
    assert_eq!(
        (spf.outcome, spf.reason),
        (SpfOutcomeWord::Pass, SpfReasonWord::Matched)
    );
    assert_eq!(
        (spf.domain.as_str(), spf.position.as_str()),
        ("lists.test", "2")
    );
    assert_eq!(report.dkim.len(), 1);
    let dkim = &report.dkim[0];
    assert_eq!(
        (dkim.outcome, dkim.reason),
        (DkimOutcomeWord::Permfail, DkimReasonWord::BodyHash)
    );
    assert_eq!(dkim.domain.as_deref(), Some("void.test"));
    assert_eq!(dkim.selector.as_deref(), Some("lunch"));
    assert_eq!(dkim.position, "3.1");
    assert_eq!(report.dkim2.unwrap().state, Dkim2StateWord::None);
    let dmarc = report.dmarc.unwrap();
    assert_eq!(
        (dmarc.outcome, dmarc.reason),
        (DmarcOutcomeWord::Fail, DmarcReasonWord::NoAlignedPass)
    );
    assert_eq!(dmarc.author_domain.as_deref(), Some("void.test"));
    assert_eq!(
        (dmarc.policy_tag.as_deref(), dmarc.policy.as_deref()),
        (Some("p"), Some("reject"))
    );
    assert_eq!(dmarc.alignments[0].status, AlignmentWord::NotAligned);
    assert_eq!(dmarc.alignments[0].identifier, spf.position);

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
    assert!(deciding.len() < all.len());
    for reason_step in [spf.reason_step, dkim.reason_step.clone()] {
        let mut path = Vec::new();
        for count in reason_step.unwrap().split('.') {
            path.push(count.parse::<u64>().unwrap());
        }
        assert!(deciding.contains(&path), "{path:?}");
    }
}

/// DEMO-011, DEM-001: a mechanism without its parts of the envelope doesn't run.
#[test]
fn demo_011_a_mechanism_runs_when_the_envelope_has_its_parts() {
    let message = b"From: a@void.test\r\n\r\nHello\r\n";
    let mut input = CheckInput::new(1_800_000_060);
    let report = check_message(message, &input).unwrap();
    assert!(report.spf.is_none() && report.dkim2.is_none());
    assert_eq!(report.dmarc.unwrap().outcome, DmarcOutcomeWord::None);

    input.client_ip = Some("192.0.2.1".to_owned());
    input.helo = Some("mail.void.test".to_owned());
    input.mail_from = Some("a@void.test".to_owned());
    let report = check_message(message, &input).unwrap();
    assert_eq!(report.spf.unwrap().outcome, SpfOutcomeWord::None);
    assert!(report.dkim2.is_none());

    input.client_ip = None;
    input.rcpt_to = vec!["b@next.test".to_owned()];
    let report = check_message(message, &input).unwrap();
    assert!(report.spf.is_none());
    let dkim2 = report.dkim2.unwrap();
    assert_eq!(
        (dkim2.state, dkim2.reason, dkim2.position.as_str()),
        (Dkim2StateWord::None, Dkim2ReasonWord::NoFields, "4.7")
    );
}

/// DEMO-012, DEM-001, ADS-020, RFC 7208 §2.4: MAIL FROM needs no brackets, and `<>` is the null
/// reverse-path.
#[test]
fn demo_012_mail_from_with_and_without_brackets() {
    let cases = [
        ("lunch-bounces@lists.test", "lists.test"),
        ("<lunch-bounces@lists.test>", "lists.test"),
        ("<>", "mx.lists.test"),
    ];
    for (mail_from, domain) in cases {
        let mut input = CheckInput::new(1_800_000_060);
        input.client_ip = Some("198.51.100.7".to_owned());
        input.helo = Some("mx.lists.test".to_owned());
        input.mail_from = Some(mail_from.to_owned());
        input.records = format!("{domain}. TXT \"v=spf1 ip4:198.51.100.7 -all\"");
        let spf = check_message(b"From: a@void.test\r\n\r\n", &input)
            .unwrap()
            .spf
            .unwrap();
        assert_eq!(
            (spf.outcome, spf.domain.as_str()),
            (SpfOutcomeWord::Pass, domain)
        );
    }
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
    let text = "the pasted records broke the rule domain-name at offset 0";
    assert!(failure.text.ends_with(text), "{}", failure.text);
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

/// DEMO-015, DEM-011: the example that a mailing list changed fails, and the other two show what
/// their names say.
#[test]
fn demo_015_the_result_of_each_example() {
    let report = example("passes");
    assert_eq!(report.spf.unwrap().outcome, SpfOutcomeWord::Pass);
    assert_eq!(report.dkim[0].outcome, DkimOutcomeWord::Success);
    assert_eq!(report.dkim2.unwrap().state, Dkim2StateWord::Pass);
    assert_eq!(report.dmarc.unwrap().outcome, DmarcOutcomeWord::Pass);

    let report = example("dkim2-forwarder");
    assert_eq!(report.spf.unwrap().outcome, SpfOutcomeWord::Pass);
    assert_eq!(report.dkim[0].outcome, DkimOutcomeWord::Permfail);
    assert_eq!(report.dkim[0].reason, DkimReasonWord::Signature);
    assert_eq!(report.dkim2.unwrap().state, Dkim2StateWord::Pass);
    assert_eq!(report.dmarc.unwrap().outcome, DmarcOutcomeWord::Fail);
}

/// DEMO-032, DEM-012, DMC-002, RFC 9989 §11.5: a From field that DMARC can't use is a threat, and
/// the report names the case.
#[test]
fn demo_032_the_report_names_the_case_of_a_threat() {
    let cases = [
        (
            "From: a@void.test\r\nFrom: b@next.test\r\n\r\n",
            [true, true, false],
        ),
        (
            "From: a@void.test, b@next.test\r\n\r\n",
            [true, false, false],
        ),
        (
            "From: a@void.test\r\nFrom: b@void.test\r\n\r\n",
            [false, true, false],
        ),
        ("From: a@void.test b\r\n\r\n", [false, false, true]),
    ];
    for (message, expected) in cases {
        let report = check_message(message.as_bytes(), &CheckInput::new(1_800_000_060)).unwrap();
        let dmarc = report.dmarc.unwrap();
        assert_eq!(
            (dmarc.outcome, dmarc.reason),
            (DmarcOutcomeWord::Threat, DmarcReasonWord::Threat)
        );
        let threat = dmarc.threat.unwrap();
        assert_eq!(
            [
                threat.several_domains,
                threat.several_from_fields,
                threat.from_unparsable
            ],
            expected,
            "{message:?}"
        );
    }
}
