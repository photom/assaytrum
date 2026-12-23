//! `drive_check` and `drive_signing` through the public API, with an executor, resolvers and signers
//! of this file.

#![forbid(clippy::disallowed_methods)]
#![expect(
    clippy::unwrap_used,
    reason = "a step that goes wrong in a helper fails the test"
)]

use assaytrum::{
    Answer, Check, CheckError, CheckOptions, CheckResults, DkimSigning, DkimSource, DmarcMode,
    DmarcOutcome, DocumentLimits, DriveError, Envelope, Kind, Level, MemorySigner, NoSuffixSource,
    PastedRecords, Question, QuestionId, Record, Request, RequestId, Resolver, Signature,
    SignatureError, Signer, SignerFailure, Signing, SigningOptions, SigningOutcome, SigningRequest,
    SnapshotResolver, SpfOutcome, SuffixAnswer, SuffixQuestion, SuffixSource, VerificationTime,
    drive_check, drive_signing, sort_trace,
};
use std::net::Ipv4Addr;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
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

/// The options of a check of `kinds` in 1970 at the full trace level.
fn options(kinds: Vec<Kind>) -> CheckOptions {
    let time = VerificationTime::from_unix_seconds(0).unwrap();
    let mut options = CheckOptions::new(kinds, time);
    options.trace_level = Level::Full;
    options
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

/// The results and the sorted trace of `check`, which is Finished.
fn finished(mut check: Check) -> (CheckResults, Vec<u8>) {
    let mut trace = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        let read = check.read_trace(&mut buffer).unwrap();
        trace.extend_from_slice(buffer.get(..read.written).unwrap());
        if read.complete {
            break;
        }
    }
    let trace = sort_trace(&trace, &DocumentLimits::default()).unwrap();
    (check.take_results().unwrap(), trace)
}

/// The records of RUN-008.
const RUN_008: &str = concat!(
    "void.test. IN TXT \"v=spf1 ip4:192.0.2.1 -all\"\n",
    "_dmarc.void.test. IN TXT \"v=DMARC1; p=reject; np=reject\"\n",
);

/// The DMARC check of RUN-008, with its whole input.
fn run_008() -> Check {
    let kinds = vec![Kind::SpfMailFrom, Kind::Dkim, Kind::Dmarc];
    let mut check = with_envelope(options(kinds), "<b@void.test>");
    let message = concat!(
        "From: a@mail.void.test\r\n",
        "DKIM-Signature: v=1; a=rsa-sha256; c=simple/simple; d=void.test; s=sel; h=from;",
        " bh=YWJj; b=YWJj\r\n\r\nHi.\r\n",
    );
    check.whole_message(message.as_bytes()).unwrap();
    check
}

/// The results and the sorted trace of the check of RUN-008 with the snapshot resolver.
fn run_008_in_order() -> (CheckResults, Vec<u8>) {
    let mut check = run_008();
    let resolver = zone(RUN_008);
    let driven = run(drive_check(
        &mut check,
        &resolver,
        None::<&NoSuffixSource>,
        16,
    ));
    assert_eq!(driven, Ok(()));
    let finished = finished(check);
    let dmarc = finished.0.dmarc.as_ref().unwrap();
    assert_eq!(dmarc.outcome, DmarcOutcome::Pass);
    finished
}

/// A resolver that answers the last question it was asked first.
struct Reversed {
    records: SnapshotResolver,
    /// The questions without an answer, in the order asked.
    open: Mutex<Vec<QuestionId>>,
    /// The questions in the order of their answers.
    answered: Mutex<Vec<QuestionId>>,
}

impl Resolver for Reversed {
    async fn resolve(&self, question: Question) -> Answer {
        self.open.lock().unwrap().push(question.id);
        loop {
            Later { polled: false }.await;
            let mut open = self.open.lock().unwrap();
            if open.last() == Some(&question.id) {
                open.pop();
                self.answered.lock().unwrap().push(question.id);
                return self.records.answer(&question);
            }
        }
    }
}

/// CHK-005 and CHK-003: the order in which the futures complete changes neither the results nor
/// the sorted trace.
#[test]
fn run_011_answers_in_reverse_order() {
    let mut check = run_008();
    let resolver = Reversed {
        records: zone(RUN_008),
        open: Mutex::new(Vec::new()),
        answered: Mutex::new(Vec::new()),
    };
    let first = check.waiting().questions;
    assert!(first.len() > 1);
    let driven = run(drive_check(
        &mut check,
        &resolver,
        None::<&NoSuffixSource>,
        16,
    ));
    assert_eq!(driven, Ok(()));
    let answered = resolver.answered.into_inner().unwrap();
    assert_eq!(answered.first(), first.last());
    assert_eq!(finished(check), run_008_in_order());
}

/// A source with a public suffix of one label, which keeps the domains it was asked for.
struct OneLabel {
    asked: Mutex<Vec<Vec<u8>>>,
}

impl SuffixSource for OneLabel {
    async fn suffix(&self, question: SuffixQuestion) -> SuffixAnswer {
        Later { polled: false }.await;
        self.asked.lock().unwrap().push(question.domain);
        SuffixAnswer::Suffix {
            labels: 1,
            list: None,
        }
    }
}

/// The message of RUN-014.
const MESSAGE: &[u8] = b"From: a@void.test\r\n\r\nHi.\r\n";

/// CHK-005 and DMC-010: the driver asks a resolver and a suffix source for what the check asks, and
/// can run before the input is complete.
#[test]
fn run_015_a_suffix_source() {
    let resolver = zone(RUN_014);
    let mut by_hand = run_014();
    by_hand.whole_message(MESSAGE).unwrap();
    loop {
        let requests = by_hand.take_requests();
        if requests.is_empty() {
            break;
        }
        for request in requests {
            match request {
                Request::Question(question) => {
                    let answer = resolver.answer(&question);
                    by_hand.answer(question.id, answer).unwrap();
                }
                Request::Suffix(question) => {
                    let (labels, list) = (1, None);
                    let answer = SuffixAnswer::Suffix { labels, list };
                    by_hand.answer_suffix(question.id, answer).unwrap();
                }
                other => assert_eq!(format!("{other:?}"), ""),
            }
        }
    }
    let source = OneLabel {
        asked: Mutex::new(Vec::new()),
    };
    let mut check = run_014();
    let driven = run(drive_check(&mut check, &resolver, Some(&source), 16));
    assert_eq!(driven, Ok(()));
    assert_eq!(check.waiting().questions, []);
    assert!(check.waiting().input.is_some());
    check.whole_message(MESSAGE).unwrap();
    let driven = run(drive_check(&mut check, &resolver, Some(&source), 16));
    assert_eq!(driven, Ok(()));
    let finished_by_driver = finished(check);
    let dmarc = finished_by_driver.0.dmarc.as_ref().unwrap();
    assert_eq!(dmarc.outcome, DmarcOutcome::Pass);
    assert_eq!(finished_by_driver, finished(by_hand));
    let asked = source.asked.into_inner().unwrap();
    assert_eq!(asked, [b"void.test".to_vec(), b"mail.void.test".to_vec()]);
}

/// A resolver that counts its pending futures. No name exists for it.
struct Counting {
    /// The pending futures, and the most that were pending at once.
    pending: Mutex<(usize, usize)>,
}

impl Resolver for Counting {
    async fn resolve(&self, _: Question) -> Answer {
        {
            let mut pending = self.pending.lock().unwrap();
            pending.0 += 1;
            pending.1 = pending.1.max(pending.0);
        }
        Later { polled: false }.await;
        self.pending.lock().unwrap().0 -= 1;
        Answer::NameNotFound
    }
}

/// CHK-005 and CHK-003: the driver keeps `in_flight_count` futures pending and no more.
#[test]
fn run_036_futures_in_flight() {
    let mut message = String::from("From: a@void.test\r\n");
    for selector in ["one", "two", "three"] {
        message
            .push_str("DKIM-Signature: v=1; a=rsa-sha256; d=void.test; h=from; bh=YWJj; b=YWJj;");
        message.push_str(&format!(" s={selector}\r\n"));
    }
    message.push_str("\r\nHi.\r\n");
    let mut all = Vec::new();
    for count in 1..=3 {
        let mut check = with_envelope(options(vec![Kind::Dkim]), "<b@void.test>");
        check.whole_message(message.as_bytes()).unwrap();
        let resolver = Counting {
            pending: Mutex::new((0, 0)),
        };
        let driven = run(drive_check(
            &mut check,
            &resolver,
            None::<&NoSuffixSource>,
            count,
        ));
        assert_eq!(driven, Ok(()));
        let (pending, most) = resolver.pending.into_inner().unwrap();
        assert_eq!((pending, most), (0, usize::try_from(count).unwrap()));
        all.push(finished(check));
    }
    assert_eq!(all[0].0.dkim.as_ref().unwrap().signatures.len(), 3);
    assert_eq!(all[0], all[1]);
    assert_eq!(all[1], all[2]);
}

/// A resolver that keeps the questions it was asked, and answers the first `answers` of them.
struct Logged {
    records: SnapshotResolver,
    answers: usize,
    asked: Mutex<Vec<QuestionId>>,
}

impl Resolver for Logged {
    async fn resolve(&self, question: Question) -> Answer {
        let place = {
            let mut asked = self.asked.lock().unwrap();
            asked.push(question.id);
            asked.len()
        };
        if place > self.answers {
            std::future::pending::<()>().await;
        }
        self.records.answer(&question)
    }
}

/// The resolver of RUN-037 that answers the first `answers` questions.
fn logged(answers: usize) -> Logged {
    Logged {
        records: zone(RUN_008),
        answers,
        asked: Mutex::new(Vec::new()),
    }
}

/// CHK-005 and DNS-007: a caller that drops the driver's future can drive the check again, and
/// each open question gets a future again.
#[test]
fn run_037_drive_again_after_a_drop() {
    let mut check = run_008();
    let stuck = logged(1);
    {
        let mut driving = pin!(drive_check(&mut check, &stuck, None::<&NoSuffixSource>, 16));
        let mut context = Context::from_waker(Waker::noop());
        assert!(driving.as_mut().poll(&mut context).is_pending());
    }
    let open = check.waiting().questions;
    assert!(!open.is_empty());
    let first = stuck.asked.into_inner().unwrap();
    assert!(!open.contains(&first[0]));
    let resolver = logged(usize::MAX);
    let driven = run(drive_check(
        &mut check,
        &resolver,
        None::<&NoSuffixSource>,
        16,
    ));
    assert_eq!(driven, Ok(()));
    let again = resolver.asked.into_inner().unwrap();
    assert_eq!(again[..open.len()], open);
    assert!(!again.contains(&first[0]));
    assert_eq!(finished(check), run_008_in_order());
}

/// The options of a DKIM signing with a signature for each of three selectors by the Ed25519 key
/// of `keys`.
fn three_signatures(keys: &mut MemorySigner) -> SigningOptions {
    let statement = keys.add_ed25519_key(&[7; 32]).unwrap();
    let mut options = SigningOptions::new(VerificationTime::from_unix_seconds(0).unwrap());
    for selector in ["one", "two", "three"] {
        let selector = selector.as_bytes().to_vec();
        let signing = DkimSigning::new("void.test".to_owned(), selector, statement.clone());
        options.dkim.push(signing);
    }
    options
}

/// The signing of SIGN-107 with its message, and the signer that holds its key.
fn sign_107() -> (Signing, MemorySigner) {
    let mut keys = MemorySigner::new();
    let mut signing = Signing::new(three_signatures(&mut keys)).unwrap();
    signing.whole_message(MESSAGE).unwrap();
    (signing, keys)
}

/// The outcome of the signing of SIGN-107 whose requests the test answers itself.
fn sign_107_by_hand() -> Option<SigningOutcome> {
    let (mut signing, keys) = sign_107();
    for request in signing.take_requests() {
        let answer = keys.sign_now(&request, None);
        signing.answer(request.id, answer).unwrap();
    }
    let outcome = signing.take_results().unwrap().dkim;
    let Some(SigningOutcome::Written(fields)) = &outcome else {
        return None;
    };
    assert_eq!(fields.len(), 3);
    outcome
}

/// CHK-005: VAL-805.
#[test]
fn api_805_futures_out_of_range() {
    let (mut signing, keys) = sign_107();
    for count in [0, 1_025] {
        let error = run(drive_signing(&mut signing, &keys, count)).unwrap_err();
        assert_eq!(error, DriveError::InFlightCountOutOfRange);
    }
    assert_eq!(signing.take_requests().len(), 3);
    let (mut signing, keys) = sign_107();
    assert_eq!(run(drive_signing(&mut signing, &keys, 1_024)), Ok(()));
}

/// A signer that answers the last request it was asked first.
struct ReversedSigner {
    keys: MemorySigner,
    /// The requests without an answer, in the order asked.
    open: Mutex<Vec<RequestId>>,
    /// The most requests that were open at once.
    most: Mutex<usize>,
}

impl Signer for ReversedSigner {
    async fn sign(&self, request: SigningRequest) -> Result<Signature, SignerFailure> {
        {
            let mut open = self.open.lock().unwrap();
            open.push(request.id);
            let mut most = self.most.lock().unwrap();
            *most = (*most).max(open.len());
        }
        loop {
            Later { polled: false }.await;
            let mut open = self.open.lock().unwrap();
            if open.last() == Some(&request.id) {
                open.pop();
                return self.keys.sign_now(&request, None);
            }
        }
    }
}

/// SGN-001, CHK-005 and CHK-003: the driver signs with futures that complete in any order.
#[test]
fn sign_107_answers_in_reverse_order() {
    let by_hand = sign_107_by_hand();
    assert!(by_hand.is_some());
    for count in 1..=3 {
        let mut keys = MemorySigner::new();
        let mut signing = Signing::new(three_signatures(&mut keys)).unwrap();
        let signer = ReversedSigner {
            keys,
            open: Mutex::new(Vec::new()),
            most: Mutex::new(0),
        };
        signing.header_section(b"From: a@void.test\r\n").unwrap();
        assert_eq!(run(drive_signing(&mut signing, &signer, count)), Ok(()));
        assert_eq!(*signer.most.lock().unwrap(), 0);
        signing.body_chunk(b"Hi.\r\n").unwrap();
        signing.end_of_message().unwrap();
        assert_eq!(run(drive_signing(&mut signing, &signer, count)), Ok(()));
        let most = *signer.most.lock().unwrap();
        assert_eq!(most, usize::try_from(count).unwrap());
        assert_eq!(signing.take_results().unwrap().dkim, by_hand);
    }
}

/// A signer that keeps the requests it was asked, fails for the first `failures` of them, and
/// answers none after the first `answers`.
struct LoggedSigner {
    keys: MemorySigner,
    failures: usize,
    answers: usize,
    asked: Mutex<Vec<RequestId>>,
}

impl Signer for LoggedSigner {
    async fn sign(&self, request: SigningRequest) -> Result<Signature, SignerFailure> {
        let place = {
            let mut asked = self.asked.lock().unwrap();
            asked.push(request.id);
            asked.len()
        };
        if place > self.answers {
            std::future::pending::<()>().await;
        }
        if place <= self.failures {
            return Err(SignerFailure::new("no key".to_owned()));
        }
        self.keys.sign_now(&request, None)
    }
}

/// SGN-004 and CHK-005: a signer that fails gives an answer, and the driver goes on.
#[test]
fn sign_108_a_signer_that_fails() {
    let (mut signing, keys) = sign_107();
    let signer = LoggedSigner {
        keys,
        failures: 1,
        answers: usize::MAX,
        asked: Mutex::new(Vec::new()),
    };
    let open = signing.waiting().requests;
    assert_eq!(run(drive_signing(&mut signing, &signer, 1)), Ok(()));
    assert_eq!(signer.asked.into_inner().unwrap(), open);
    let outcome = signing.take_results().unwrap().dkim.unwrap();
    let stopped = SignatureError::SignerFailed {
        domain: "void.test".to_owned(),
        selector: b"one".to_vec(),
        description: "no key".to_owned(),
    };
    assert_eq!(outcome, SigningOutcome::Stopped(stopped));
}

/// SGN-001 and CHK-005: a caller that drops the driver's future can drive the signing again, and
/// each open request gets a future again.
#[test]
fn sign_109_drive_again_after_a_drop() {
    let (mut signing, keys) = sign_107();
    let mut signer = LoggedSigner {
        keys,
        failures: 0,
        answers: 1,
        asked: Mutex::new(Vec::new()),
    };
    let all = signing.waiting().requests;
    {
        let mut driving = pin!(drive_signing(&mut signing, &signer, 16));
        let mut context = Context::from_waker(Waker::noop());
        assert!(driving.as_mut().poll(&mut context).is_pending());
    }
    let open = signing.waiting().requests;
    assert_eq!(open, all[1..]);
    signer.answers = usize::MAX;
    signer.asked = Mutex::new(Vec::new());
    assert_eq!(run(drive_signing(&mut signing, &signer, 16)), Ok(()));
    assert_eq!(signer.asked.into_inner().unwrap(), open);
    assert_eq!(signing.take_results().unwrap().dkim, sign_107_by_hand());
}
