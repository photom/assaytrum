//! `drive_check` through the public API, with an executor and resolvers of this file.

#![forbid(clippy::disallowed_methods)]
#![expect(
    clippy::unwrap_used,
    reason = "a step that goes wrong in a helper fails the test"
)]

use assaytrum::{
    Answer, Check, CheckError, CheckOptions, DkimSource, DmarcMode, DocumentLimits, DriveError,
    Envelope, Kind, NoSuffixSource, PastedRecords, Question, Record, Resolver, SnapshotResolver,
    SpfOutcome, VerificationTime, drive_check,
};
use std::net::Ipv4Addr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Wake, Waker};

/// Says that a future woke its task.
struct Woken(AtomicBool);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Runs `future` to the end on this thread. No other thread works for it here, so a future that
/// waits without a call of its waker would wait for ever, and fails the test.
fn run<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let woken = Arc::new(Woken(AtomicBool::new(false)));
    let waker = Waker::from(Arc::clone(&woken));
    let mut context = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
        assert!(woken.0.swap(false, Ordering::Relaxed), "nothing woke it");
    }
}

/// A future that is ready the second time it is polled.
struct Later {
    polled: bool,
}

impl Future for Later {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        if self.polled {
            return Poll::Ready(());
        }
        self.polled = true;
        context.waker().wake_by_ref();
        Poll::Pending
    }
}

/// The resolver for the zone data `records`.
fn zone(records: &str) -> SnapshotResolver {
    SnapshotResolver::new(PastedRecords::parse(records, &DocumentLimits::default()).unwrap())
}

/// The options of a check of `kinds` in 1970.
fn options(kinds: Vec<Kind>) -> CheckOptions {
    CheckOptions::new(kinds, VerificationTime::from_unix_seconds(0).unwrap())
}

/// A check with `options` that has taken `mail_from` and the client 192.0.2.1.
fn with_envelope(options: CheckOptions, mail_from: &str) -> Check {
    let mut check = Check::new(options).unwrap();
    let mut envelope = Envelope::default();
    envelope.client_ip = Some("192.0.2.1".parse().unwrap());
    envelope.helo = Some(b"mail.void.test".to_vec());
    envelope.mail_from = Some(mail_from.as_bytes().to_vec());
    check.envelope(envelope).unwrap();
    check
}

/// An SPF record whose check asks a second question once it has the record.
const SPF: &str = concat!(
    "void.test. IN TXT \"v=spf1 a:mx.void.test -all\"\n",
    "mx.void.test. IN A 192.0.2.1\n",
);

/// A resolver whose answer is ready the second time its future is polled.
struct Slow {
    records: SnapshotResolver,
}

impl Resolver for Slow {
    async fn resolve(&self, question: Question) -> Answer {
        Later { polled: false }.await;
        self.records.answer(&question)
    }
}

/// CHK-005 and DNS-003: the executor above is all that the driver needs, and no crate of the
/// workspace depends on an async runtime.
#[test]
fn run_012_no_async_runtime() {
    let mut check = with_envelope(options(vec![Kind::SpfMailFrom]), "<b@void.test>");
    let resolver = Slow { records: zone(SPF) };
    let driven = run(drive_check(
        &mut check,
        &resolver,
        None::<&NoSuffixSource>,
        1,
    ));
    assert_eq!(driven, Ok(()));
    let spf = check.take_results().unwrap().spf_mail_from.unwrap();
    assert_eq!(spf.outcome, SpfOutcome::Pass);
    let lock = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock");
    let lock = std::fs::read_to_string(lock).unwrap();
    assert!(lock.contains("name = \"assaytrum\""));
    for runtime in ["tokio", "async-std", "smol", "async-executor", "futures"] {
        assert!(!lock.contains(&format!("name = \"{runtime}")), "{runtime}");
    }
}

/// The check of RUN-014 after its envelope.
fn run_014() -> Check {
    let mut options = options(vec![Kind::SpfMailFrom, Kind::Dmarc]);
    options.dmarc_mode = DmarcMode::Rfc7489;
    options.dmarc_dkim = DkimSource::Absent;
    with_envelope(options, "<b@mail.void.test>")
}

/// The records of RUN-014.
const RUN_014: &str = concat!(
    "mail.void.test. IN TXT \"v=spf1 ip4:192.0.2.1 -all\"\n",
    "_dmarc.void.test. IN TXT \"v=DMARC1; p=reject\"\n",
);

/// CHK-005: VAL-801.
#[test]
fn api_801_futures_out_of_range() {
    let resolver = zone(SPF);
    for count in [0, 1_025] {
        let mut check = with_envelope(options(vec![Kind::SpfMailFrom]), "<b@void.test>");
        let driven = drive_check(&mut check, &resolver, None::<&NoSuffixSource>, count);
        let error = run(driven).unwrap_err();
        assert_eq!(error, DriveError::InFlightCountOutOfRange);
        assert_eq!(error.code(), "driver.in_flight_count_out_of_range");
        assert!(error.to_string().starts_with(error.code()), "{error}");
        assert_eq!(check.take_requests().len(), 1);
    }
    let mut check = with_envelope(options(vec![Kind::SpfMailFrom]), "<b@void.test>");
    let driven = drive_check(&mut check, &resolver, None::<&NoSuffixSource>, 1_024);
    assert_eq!(run(driven), Ok(()));
}

/// DMC-010 and CHK-005: VAL-802, only for DMARC in RFC 7489 mode.
#[test]
fn api_802_no_suffix_source() {
    let resolver = zone(RUN_014);
    let mut check = run_014();
    let error = run(drive_check(
        &mut check,
        &resolver,
        None::<&NoSuffixSource>,
        16,
    ));
    let error = error.unwrap_err();
    assert_eq!(error, DriveError::SuffixSourceMissing);
    assert_eq!(error.code(), "driver.suffix_source_missing");
    assert!(error.to_string().starts_with(error.code()), "{error}");
    assert_eq!(check.take_requests().len(), 1);
    let mut options = options(vec![Kind::SpfMailFrom]);
    options.dmarc_mode = DmarcMode::Rfc7489;
    let mut check = with_envelope(options, "<b@mail.void.test>");
    let driven = drive_check(&mut check, &resolver, None::<&NoSuffixSource>, 16);
    assert_eq!(run(driven), Ok(()));
}

/// A resolver that answers every question with an A record.
struct Addresses;

impl Resolver for Addresses {
    async fn resolve(&self, _: Question) -> Answer {
        Answer::Records(vec![Record::A(Ipv4Addr::new(192, 0, 2, 1))])
    }
}

/// CHK-004: VAL-804.
#[test]
fn api_804_an_answer_that_the_check_refuses() {
    let mut check = with_envelope(options(vec![Kind::SpfMailFrom]), "<b@void.test>");
    let open = check.waiting().questions;
    let driven = drive_check(&mut check, &Addresses, None::<&NoSuffixSource>, 16);
    let error = run(driven).unwrap_err();
    assert_eq!(
        error,
        DriveError::AnswerRefused(CheckError::AnswerTypeMismatch)
    );
    assert_eq!(error.code(), "driver.answer_refused");
    assert!(error.to_string().starts_with(error.code()), "{error}");
    let source = std::error::Error::source(&error).unwrap();
    assert!(source.to_string().starts_with("check.answer_type_mismatch"));
    assert_eq!(check.waiting().questions, open);
}
