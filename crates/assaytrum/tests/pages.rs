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
#[path = "pages/replay.rs"]
mod replay;
#[path = "pages/resolver.rs"]
mod resolver;
#[expect(dead_code, reason = "the test calls what `main` calls")]
#[path = "../examples/sign.rs"]
mod sign;

use std::io;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use assaytrum::{
    Check, CheckOptions, DocumentLimits, Envelope, Kind, Level, NoSuffixSource, PastedRecords,
    QuestionType, Record, Snapshot, SpfOutcome, VerificationTime, drive_check,
};
use replay::{Kept, changed_steps, replay, with_the_new_record};
use resolver::{Client, ClientResolver, Response};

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
