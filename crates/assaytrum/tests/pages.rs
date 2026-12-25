//! The pages in `docs/` that hold programs: each shows the code that a test runs here, and what it
//! prints.

#![forbid(clippy::disallowed_methods)]
#![expect(
    clippy::unwrap_used,
    reason = "a step that goes wrong in a helper fails the test"
)]

#[expect(dead_code, reason = "the test calls what `main` calls")]
#[path = "../examples/check.rs"]
mod check;
#[cfg(feature = "unstable-dkim2")]
#[path = "pages/forward.rs"]
mod forward;
#[cfg(feature = "unstable-dkim2")]
#[path = "pages/forward_test.rs"]
mod forward_test;
#[path = "pages/replay.rs"]
mod replay;
#[path = "pages/resolver.rs"]
mod resolver;
#[expect(dead_code, reason = "the test calls what `main` calls")]
#[path = "../examples/sign.rs"]
mod sign;
#[path = "pages/signer.rs"]
mod signer;
#[path = "pages/suffixes.rs"]
mod suffixes;

use std::io;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use assaytrum::{
    Algorithm, Check, CheckOptions, DkimOutcome, DkimSource, DmarcMode, DocumentLimits, Envelope,
    Kind, Level, NoSuffixSource, PastedRecords, QuestionType, Record, SignatureError,
    SignerStatement, Snapshot, SnapshotResolver, SpfOutcome, SpfSource, VerificationTime,
    drive_check,
};
use ed25519_dalek::{Signer as _, SigningKey};
use replay::{Kept, changed_steps, replay, with_the_new_record};
use resolver::{Client, ClientResolver, Response};
use signer::{KeyService, ServiceKey, ServiceSigner, sign_message};
use suffixes::SuffixList;

/// The code blocks of `page` that start with a fence of `language`.
fn blocks(page: &str, language: &str) -> Vec<String> {
    let fence = format!("```{language}");
    let mut blocks = Vec::new();
    let mut open = None;
    for line in page.lines() {
        open = match open {
            None if line == fence => Some(String::new()),
            None => None,
            Some(block) if line == "```" => {
                blocks.push(block);
                None
            }
            Some(block) => Some(block + line + "\n"),
        };
    }
    blocks
}

/// What the program `check` prints for `message`.
fn checked(message: &str) -> String {
    let mut out = Vec::new();
    check::check(message.as_bytes(), &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

/// CHK-001, DKS-005, TRC-002: the programs of the tutorial are those of `examples/`, and they print
/// what the page shows.
#[test]
fn run_040_the_tutorial_shows_its_programs_and_their_output() {
    let page = include_str!("../../../docs/tutorials/sign-and-check-a-message.md");
    let programs = [
        include_str!("../examples/sign.rs"),
        include_str!("../examples/check.rs"),
    ];
    assert_eq!(blocks(page, "rust"), programs);
    let signed = sign::sign().unwrap();
    let output = blocks(page, "text");
    let [message, passes, fails, reason] = output.as_slice() else {
        panic!("{output:?}");
    };
    assert_eq!(*message, signed.replace("\r\n", "\n"));
    assert_eq!(*passes, checked(&signed));
    let changed = signed.replace("noon", "one");
    assert_ne!(changed, signed);
    let changed = checked(&changed);
    assert!(changed.starts_with(fails), "{changed}");
    assert!(changed.contains(reason), "{changed}");
}

/// A DNS client that gives one response, and keeps the queries it gets.
struct Fixed {
    response: Mutex<Option<io::Result<Response>>>,
    queries: Mutex<Vec<(Vec<u8>, QuestionType)>>,
}

impl Client for Fixed {
    async fn query(
        &self,
        name: &[u8],
        record_type: QuestionType,
        limit: Duration,
    ) -> io::Result<Response> {
        assert!(limit > Duration::from_secs(10) && limit <= Duration::from_secs(20));
        self.queries
            .lock()
            .unwrap()
            .push((name.to_vec(), record_type));
        self.response.lock().unwrap().take().unwrap()
    }
}

/// What `future` gives at its first poll, or `None` when it waits.
fn ready<F: Future>(future: F) -> Option<F::Output> {
    let mut context = Context::from_waker(Waker::noop());
    match pin!(future).poll(&mut context) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

/// The outcome of an SPF check for `void.test` that `client` answers until `deadline`, and its
/// `dns.txt` step. Without a deadline, the guide's `run` sets it.
fn spf(client: &Fixed, deadline: Option<Instant>) -> (SpfOutcome, String) {
    let time = VerificationTime::from_unix_seconds(1_800_000_000).unwrap();
    let mut options = CheckOptions::new(vec![Kind::SpfMailFrom], time);
    options.trace_level = Level::Full;
    let mut envelope = Envelope::default();
    envelope.client_ip = Some("192.0.2.1".parse().unwrap());
    envelope.helo = Some(b"mx.void.test".into());
    envelope.mail_from = Some(b"<a@void.test>".into());
    let mut check = Check::new(options).unwrap();
    check.envelope(envelope).unwrap();
    let driven = match deadline {
        Some(deadline) => {
            let resolver = ClientResolver { client, deadline };
            let driver = drive_check(&mut check, &resolver, None::<&NoSuffixSource>, 1);
            ready(driver)
        }
        None => ready(resolver::run(&mut check, client)),
    };
    assert_eq!(driven, Some(Ok(())));
    let results = check.take_results().unwrap();
    let mut trace = Vec::new();
    assaytrum::io::write_trace(&mut check, &mut trace, &mut [0; 512]).unwrap();
    let mut step = None;
    for line in String::from_utf8(trace).unwrap().lines() {
        if line.contains("\"code\":\"dns.txt\"") {
            step = Some(line.to_owned());
        }
    }
    (results.spf_mail_from.unwrap().outcome, step.unwrap())
}

/// A client that gives `response` to its first query.
fn fixed(response: io::Result<Response>) -> Fixed {
    Fixed {
        response: Mutex::new(Some(response)),
        queries: Mutex::new(Vec::new()),
    }
}

/// DNS-001, DNS-002, DNS-009, CHK-005, RFC 7208 §4.4 and §4.6.4: the guide shows the code of
/// `pages/resolver.rs`, and that code gives each response the answer that the guide says.
#[test]
fn run_041_the_guide_to_a_dns_client() {
    let page = include_str!("../../../docs/how-to/answer-dns-questions.md");
    let code = include_str!("pages/resolver.rs");
    let shown = blocks(page, "rust");
    assert_eq!(shown.len(), 4);
    for block in shown {
        assert!(code.contains(&block), "{block}");
    }
    let passes = Record::Txt(vec![b"v=spf1 ip4:192.0.2.1 -all".to_vec()]);
    let cases = [
        (0, vec![passes], SpfOutcome::Pass, "records", None),
        (0, vec![], SpfOutcome::None, "nodata", None),
        (3, vec![], SpfOutcome::None, "nxdomain", None),
        (
            2,
            vec![],
            SpfOutcome::Temperror,
            "tempfail",
            Some("RCODE 2"),
        ),
    ];
    for (rcode, records, outcome, answer, reason) in cases {
        let client = fixed(Ok(Response { rcode, records }));
        let (spf, step) = spf(&client, None);
        assert_eq!(spf, outcome, "{step}");
        assert_step(&step, answer, reason);
        let queries = client.queries.into_inner().unwrap();
        assert_eq!(queries, [(b"void.test".to_vec(), QuestionType::Txt)]);
    }
    let client = fixed(Err(io::Error::new(io::ErrorKind::TimedOut, "timed out")));
    let (outcome, step) = spf(&client, None);
    assert_eq!(outcome, SpfOutcome::Temperror);
    assert_step(&step, "tempfail", Some("timed out"));
    let client = fixed(Ok(Response {
        rcode: 3,
        records: vec![],
    }));
    let (outcome, step) = spf(&client, Some(Instant::now()));
    assert_eq!(outcome, SpfOutcome::Temperror);
    assert_step(&step, "tempfail", Some("no time left for this check"));
    assert_eq!(client.queries.into_inner().unwrap(), []);
}

/// Fails the test unless `step`, a trace record, has this outcome, and this reason or none.
fn assert_step(step: &str, outcome: &str, reason: Option<&str>) {
    assert!(
        step.contains(&format!("\"outcome\":\"{outcome}\"")),
        "{step}"
    );
    match reason {
        Some(reason) => {
            let description = format!("\"description\":{{\"text\":\"{reason}\"");
            assert!(step.contains(&description), "{step}");
        }
        None => assert!(!step.contains("\"description\""), "{step}"),
    }
}

/// DNS-004, TRC-008, CHK-003: the guide shows the code of `pages/replay.rs`, whose replay gives the
/// results and the trace of the check, and whose list of steps leads to a changed answer.
#[test]
fn run_042_the_guide_to_a_replay() {
    let page = include_str!("../../../docs/how-to/run-a-check-again.md");
    let code = include_str!("pages/replay.rs");
    let shown = blocks(page, "rust");
    assert_eq!(shown.len(), 4);
    for block in shown {
        assert!(code.contains(&block), "{block}");
    }
    let limits = DocumentLimits::default();
    let records = "void.test. TXT \"v=spf1 ip4:192.0.2.1 -all\"\n\
                   _dmarc.void.test. TXT \"v=DMARC1; p=reject\"\n";
    let time = VerificationTime::from_unix_seconds(1_800_000_000).unwrap();
    let mut options = CheckOptions::new(vec![Kind::SpfMailFrom, Kind::Dkim, Kind::Dmarc], time);
    options.trace_level = Level::Full;
    let mut envelope = Envelope::default();
    envelope.client_ip = Some("192.0.2.7".parse().unwrap());
    envelope.helo = Some(b"mx.void.test".into());
    envelope.mail_from = Some(b"<a@void.test>".into());
    let mut kept = Kept {
        message: b"From: a@void.test\r\n\r\nHi\r\n".to_vec(),
        envelope,
        options,
        trace: Vec::new(),
    };
    let live = PastedRecords::parse(records, &limits).unwrap();
    let (results, trace) = replay(&kept, live).unwrap();
    assert_eq!(
        results.spf_mail_from.as_ref().unwrap().outcome,
        SpfOutcome::Fail
    );
    kept.trace = trace;
    let snapshot = Snapshot::from_trace(&kept.trace, &limits).unwrap();
    let (again, trace) = replay(&kept, snapshot).unwrap();
    assert_eq!(again, results);
    assert_eq!(changed_steps(&kept.trace, &trace).unwrap(), "");
    assert_eq!(blocks(page, "text"), [with_the_new_record(&kept).unwrap()]);
}

/// The `dmarc.suffix` step of a DMARC check in RFC 7489 mode for a message from `a@domain`, whose
/// public suffixes come from `list`.
fn suffix_step(list: &SuffixList, domain: &str) -> Option<String> {
    let time = VerificationTime::from_unix_seconds(1_800_000_000).unwrap();
    let mut options = CheckOptions::new(vec![Kind::Dmarc], time);
    options.dmarc_mode = DmarcMode::Rfc7489;
    options.dmarc_spf = SpfSource::Absent;
    options.dmarc_dkim = DkimSource::Absent;
    options.trace_level = Level::Full;
    let mut check = Check::new(options).unwrap();
    check.envelope(Envelope::default()).unwrap();
    let message = format!("From: a@{domain}\r\n\r\n");
    check.whole_message(message.as_bytes()).unwrap();
    let records = PastedRecords::parse("", &DocumentLimits::default()).unwrap();
    let resolver = SnapshotResolver::new(records);
    let driven = ready(suffixes::run(&mut check, &resolver, list));
    assert_eq!(driven, Some(Ok(())));
    let mut trace = Vec::new();
    assaytrum::io::write_trace(&mut check, &mut trace, &mut [0; 512]).unwrap();
    for line in String::from_utf8(trace).unwrap().lines() {
        if line.contains("\"code\":\"dmarc.suffix\"") {
            return Some(line.to_owned());
        }
    }
    None
}

/// DMC-010, DMC-011, ADS-009, RFC 7489 §3.2: the guide shows the code of `pages/suffixes.rs`, and
/// that code finds the public suffix by the format of the list.
#[test]
fn run_052_the_guide_to_a_suffix_list() {
    let page = include_str!("../../../docs/how-to/answer-public-suffix-questions.md");
    let code = include_str!("pages/suffixes.rs");
    let shown = blocks(page, "rust");
    assert_eq!(shown.len(), 4);
    for block in shown {
        assert!(code.contains(&block), "{block}");
    }
    let text = "// a comment\n\ntest\nco.test and more\n*.wild.test\n!not.wild.test\n名.test\n";
    let list = SuffixList::parse("test-1", text).unwrap();
    for (domain, labels, organizational) in [
        ("void.test", 1, "void.test"),
        ("a.Void.CO.Test", 2, "Void.CO.Test"),
        ("a.b.c.wild.test", 3, "b.c.wild.test"),
        ("a.not.wild.test", 2, "not.wild.test"),
        ("a.b.xn--eqr.test", 2, "b.xn--eqr.test"),
        ("a.void.other", 1, "void.other"),
    ] {
        let step = suffix_step(&list, domain).unwrap();
        for part in [
            format!("\"labels\":{labels},"),
            format!("\"organizational\":{{\"text\":\"{organizational}\""),
            "\"list\":{\"text\":\"test-1\"".to_owned(),
        ] {
            assert!(step.contains(&part), "{part} {step}");
        }
    }
    let error = SuffixList::parse("test-2", "test\nÜ.test\n").err().unwrap();
    assert!(
        error.starts_with("line 2: domain.label_invalid: "),
        "{error}"
    );
}

/// The private key of RFC 8463 Appendix A.1.
const PRIVATE_KEY: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];

/// A key service with one Ed25519 key, or one that fails. It keeps the names of the keys it's
/// asked for.
struct Service {
    key: [u8; 32],
    error: Option<&'static str>,
    names: Mutex<Vec<String>>,
}

impl KeyService for Service {
    async fn sign(
        &self,
        key: &str,
        algorithm: Algorithm,
        data: Vec<u8>,
        limit: Duration,
    ) -> io::Result<Vec<u8>> {
        assert_eq!(algorithm, Algorithm::Ed25519Sha256);
        assert!(limit > Duration::from_secs(10) && limit <= Duration::from_secs(20));
        self.names.lock().unwrap().push(key.to_owned());
        match self.error {
            Some(error) => Err(io::Error::other(error)),
            None => Ok(SigningKey::from_bytes(&self.key)
                .sign(&data)
                .to_bytes()
                .into()),
        }
    }
}

/// What the guide's `sign_message` gives for a message with a service that has the private key
/// `key`, or that fails with `error`. The service lists the key of RFC 8463, unless `listed` is
/// false. The signer has `seconds` to sign. The second value is the names that the service got.
fn signed(
    key: [u8; 32],
    error: Option<&'static str>,
    listed: bool,
    seconds: u64,
) -> (Result<String, SignatureError>, Vec<String>) {
    let public = SigningKey::from_bytes(&PRIVATE_KEY).verifying_key();
    let statement = SignerStatement::new(Algorithm::Ed25519Sha256, public.to_bytes().into());
    let mut keys = Vec::new();
    if listed {
        keys.push(ServiceKey {
            name: "dkim/2027".into(),
            statement: statement.clone(),
        });
    }
    let service = Service {
        key,
        error,
        names: Mutex::new(Vec::new()),
    };
    let signer = ServiceSigner {
        service: &service,
        keys: &keys,
        deadline: Instant::now() + Duration::from_secs(seconds),
    };
    let time = VerificationTime::from_unix_seconds(1_800_000_000).unwrap();
    let message = b"From: a@void.test\r\n\r\nHi\r\n";
    let signed = match ready(sign_message(message, statement, &signer, time)).unwrap() {
        Ok(signed) => Ok(String::from_utf8(signed).unwrap()),
        Err(error) => Err(*error.downcast::<SignatureError>().unwrap()),
    };
    (signed, service.names.into_inner().unwrap())
}

/// SGN-001, SGN-002, SGN-004, SGN-006, CHK-005, RFC 8463 §3: the guide shows the code of
/// `pages/signer.rs`, which signs with a key in a service and reports what goes wrong there.
#[test]
fn run_043_the_guide_to_a_key_service() {
    let page = include_str!("../../../docs/how-to/sign-with-a-key-service.md");
    let code = include_str!("pages/signer.rs");
    let shown = blocks(page, "rust");
    assert_eq!(shown.len(), 3);
    for block in shown {
        assert!(code.contains(&block), "{block}");
    }
    let (message, names) = signed(PRIVATE_KEY, None, true, 20);
    let message = message.unwrap();
    assert!(message.starts_with("DKIM-Signature:"), "{message}");
    assert_eq!(names, ["dkim/2027"]);
    // The public key of RFC 8463 Appendix A.2.
    let records = "mail-2027._domainkey.void.test. TXT \
                   \"v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\"";
    let records = PastedRecords::parse(records, &DocumentLimits::default()).unwrap();
    let time = VerificationTime::from_unix_seconds(1_800_000_000).unwrap();
    let mut check = Check::new(CheckOptions::new(vec![Kind::Dkim], time)).unwrap();
    check.envelope(Envelope::default()).unwrap();
    check.whole_message(message.as_bytes()).unwrap();
    let resolver = SnapshotResolver::new(records);
    let driver = drive_check(&mut check, &resolver, None::<&NoSuffixSource>, 1);
    assert_eq!(ready(driver), Some(Ok(())));
    let results = check.take_results().unwrap().dkim.unwrap();
    let [result] = results.signatures.as_slice() else {
        panic!("{results:?}");
    };
    assert_eq!(result.outcome, DkimOutcome::Success);

    let failed = [
        (Some("no route"), true, 20, "dkim/2027: no route", 1),
        (None, false, 20, "no such key", 0),
        (None, true, 0, "no time left to sign", 0),
    ];
    for (error, listed, seconds, reason, requests) in failed {
        let (error, names) = signed(PRIVATE_KEY, error, listed, seconds);
        let expected = SignatureError::SignerFailed {
            domain: "void.test".into(),
            selector: b"mail-2027".into(),
            description: reason.into(),
        };
        assert_eq!(error, Err(expected));
        assert_eq!(names.len(), requests, "{reason}");
    }
    let (error, _) = signed([1; 32], None, true, 20);
    let not_verified = SignatureError::NotVerified {
        domain: "void.test".into(),
        selector: b"mail-2027".into(),
    };
    assert_eq!(error, Err(not_verified));
}
