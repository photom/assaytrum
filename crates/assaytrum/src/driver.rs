//! The drivers and the traits a caller implements for them.

use crate::limits::as_size;
use crate::{
    Answer, Check, CheckError, DmarcMode, Kind, Question, QuestionId, Request, RequestId,
    Signature, SignerFailure, Signing, SigningRequest, SuffixAnswer, SuffixQuestion,
};
#[cfg(doc)]
use crate::{MemorySigner, SnapshotResolver};
use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::VecDeque;

/// Resolves the DNS questions of a check for [`drive_check`] (DNS-001,
/// DNS-003).
///
/// The trait requires `Send` and `Sync`, and its method returns a future that
/// is `Send`, so the driver can hold a shared reference across an await and
/// its own future is `Send`
/// ([ADR 0048](https://github.com/photom/assaytrum/blob/main/docs/adr/0048-the-resolver-the-suffix-source-and-the-signer-return-futures-that-are-send.md)).
/// [`SnapshotResolver`] implements it. The guide
/// [Answer DNS questions with your DNS client](https://github.com/photom/assaytrum/blob/main/docs/how-to/answer-dns-questions.md)
/// implements it for a DNS client.
pub trait Resolver: Send + Sync {
    /// Resolves one question. The future gives its answer.
    ///
    /// The method takes the question by value, so the future owns what it
    /// needs. The resolver applies its own time limits, such as the one RFC
    /// 7208 §4.6.4 asks for, and reports a timeout as
    /// [`Answer::TemporaryFailure`] (DNS-009).
    fn resolve(&self, question: Question) -> impl Future<Output = Answer> + Send;
}

/// Answers the public suffix questions of a check for [`drive_check`]
/// (DMC-010).
///
/// A check asks them only in RFC 7489 mode. The trait requires `Send` and
/// `Sync`, and its method returns a future that is `Send` (ADR 0048).
/// [`SnapshotResolver`] implements it, and [`NoSuffixSource`] stands for none.
/// The guide
/// [Answer public suffix questions from a list](https://github.com/photom/assaytrum/blob/main/docs/how-to/answer-public-suffix-questions.md)
/// implements it for the Public Suffix List.
pub trait SuffixSource: Send + Sync {
    /// Answers one public suffix question. The future gives its answer.
    ///
    /// The method takes the question by value, so the future owns what it
    /// needs.
    fn suffix(&self, question: SuffixQuestion) -> impl Future<Output = SuffixAnswer> + Send;
}

/// Signs the signing requests of a signing for [`drive_signing`] (SGN-001).
///
/// The signing caller supplies the signer, which can keep its key in memory,
/// in a hardware security module or in a remote key service, and can answer
/// at once or later. The trait requires `Send` and `Sync`, and its method
/// returns a future that is `Send` (ADR 0048). [`MemorySigner`] implements
/// it. The guide
/// [Sign with a key in a key service](https://github.com/photom/assaytrum/blob/main/docs/how-to/sign-with-a-key-service.md)
/// implements it for a key that the program doesn't hold.
pub trait Signer: Send + Sync {
    /// Signs one request. The future gives the signature, or the signer's
    /// failure.
    ///
    /// The method takes the request by value, so the future owns what it
    /// needs.
    fn sign(
        &self,
        request: SigningRequest,
    ) -> impl Future<Output = Result<Signature, SignerFailure>> + Send;
}

/// A [`SuffixSource`] that has no value, for a verifying caller that passes no
/// suffix source to [`drive_check`] (CHK-005).
///
/// The verifying caller names the type in `None::<&NoSuffixSource>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NoSuffixSource {}

impl SuffixSource for NoSuffixSource {
    async fn suffix(&self, _: SuffixQuestion) -> SuffixAnswer {
        match *self {}
    }
}

/// Runs a check with a resolver, and when it needs one, a suffix source, until
/// the check has no open question (CHK-005, DNS-003).
///
/// The check is then Finished if its input was complete. `drive_check`
/// depends on no async runtime, and its future is `Send`.
/// [Lifecycle](https://github.com/photom/assaytrum/blob/main/docs/reference/design/lifecycle.md#driver)
/// gives the driver's states, and
/// [Concurrency](https://github.com/photom/assaytrum/blob/main/docs/reference/design/concurrency.md#the-driver)
/// its rules.
///
/// | Rule | Requirements |
/// |---|---|
/// | `drive_check` hands each answer to the check as its future completes | CHK-003 |
/// | It resolves every question without an answer, so a caller that dropped its future can drive the check again. A question that the caller took with [`Check::take_requests`] and hasn't answered is one of them | CHK-005 |
/// | `drive_check` reads no clock. The resolver applies its own time limits | DNS-009 |
///
/// # Parameters
///
/// - `check`: the check to run. Its message input may be complete or still to
///   come.
/// - `resolver`: resolves each DNS question.
/// - `suffix_source`: answers each public suffix question. Needed for DMARC in
///   RFC 7489 mode.
/// - `in_flight_count`: how many futures the driver keeps pending at once, the
///   `driver_in_flight_count` of
///   [Limits](https://github.com/photom/assaytrum/blob/main/docs/reference/design/limits.md#limits-outside-a-check-or-a-signing).
///
/// # Validation
///
/// `drive_check` checks VAL-801 and VAL-802 before it takes any request.
///
/// | ID | Input | Rule | Error code | Requirement | Scenario |
/// |---|---|---|---|---|---|
/// | VAL-801 | `in_flight_count` | From 1 to 1,024, the range of `driver_in_flight_count` | [`driver.in_flight_count_out_of_range`](DriveError::InFlightCountOutOfRange) | CHK-005 | API-801 |
/// | VAL-802 | `suffix_source` | `Some` when the check runs DMARC in RFC 7489 mode | [`driver.suffix_source_missing`](DriveError::SuffixSourceMissing) | DMC-010, CHK-005 | API-802 |
/// | VAL-804 | Each answer a future gives | The check takes it: the rules of VAL-120 to VAL-134 of [`Check`] | [`driver.answer_refused`](DriveError::AnswerRefused), which carries the [`CheckError`] | CHK-004 | API-804 |
///
/// Requirements: CHK-005, DNS-003.
pub async fn drive_check<R: Resolver, S: SuffixSource>(
    check: &mut Check,
    resolver: &R,
    suffix_source: Option<&S>,
    in_flight_count: u32,
) -> Result<(), DriveError> {
    if !IN_FLIGHT_COUNT.contains(&in_flight_count) {
        return Err(DriveError::InFlightCountOutOfRange);
    }
    let options = check.options();
    let asks_suffixes =
        options.dmarc_mode == DmarcMode::Rfc7489 && options.kinds.contains(&Kind::Dmarc);
    if asks_suffixes && suffix_source.is_none() {
        return Err(DriveError::SuffixSourceMissing);
    }
    let mut requests = VecDeque::from(check.take_open_requests());
    let mut in_flight = Vec::new();
    loop {
        while in_flight.len() < as_size(in_flight_count)
            && let Some(request) = requests.pop_front()
        {
            in_flight.push(Box::pin(answer(resolver, suffix_source, request)));
        }
        let first = FirstDone {
            futures: &mut in_flight,
        };
        let Some(given) = first.await else {
            return Ok(());
        };
        let taken = match given? {
            Given::Answer(id, answer) => check.answer(id, answer),
            Given::Suffix(id, answer) => check.answer_suffix(id, answer),
        };
        if let Err(error) = taken {
            return Err(DriveError::AnswerRefused(error));
        }
        requests.extend(check.take_requests());
    }
}

/// The range of `driver_in_flight_count` (VAL-801, VAL-805).
const IN_FLIGHT_COUNT: std::ops::RangeInclusive<u32> = 1..=1_024;

/// The answer to one request of a check.
enum Given {
    /// To a DNS question.
    Answer(QuestionId, Answer),
    /// To a public suffix question.
    Suffix(QuestionId, SuffixAnswer),
}

/// Gives the answer of `resolver` or `suffix_source` to `request`.
async fn answer<R: Resolver, S: SuffixSource>(
    resolver: &R,
    suffix_source: Option<&S>,
    request: Request,
) -> Result<Given, DriveError> {
    match request {
        Request::Question(question) => {
            let id = question.id;
            Ok(Given::Answer(id, resolver.resolve(question).await))
        }
        Request::Suffix(question) => {
            let Some(source) = suffix_source else {
                return Err(DriveError::SuffixSourceMissing);
            };
            let id = question.id;
            Ok(Given::Suffix(id, source.suffix(question).await))
        }
    }
}

/// Waits for the first of `futures` that completes, takes it out, and gives its output. Each poll
/// polls them in turn. Gives `None` when there are none.
struct FirstDone<'a, F> {
    futures: &'a mut Vec<Pin<Box<F>>>,
}

impl<F: Future> Future for FirstDone<'_, F> {
    type Output = Option<F::Output>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<F::Output>> {
        if self.futures.is_empty() {
            return Poll::Ready(None);
        }
        for (place, future) in self.futures.iter_mut().enumerate() {
            if let Poll::Ready(output) = future.as_mut().poll(context) {
                drop(self.futures.remove(place));
                return Poll::Ready(Some(output));
            }
        }
        Poll::Pending
    }
}

/// Runs a signing with a signer until the signing has no open request
/// (CHK-005, SGN-001).
///
/// The signing is then Finished if its input was complete. `drive_signing`
/// depends on no async runtime, and its future is `Send`.
///
/// | Rule | Requirements |
/// |---|---|
/// | `drive_signing` hands each signature to the signing as its future completes | CHK-003 |
/// | It signs every request without an answer, so a caller that dropped its future can drive the signing again. A request that the caller took with [`Signing::take_requests`] and hasn't answered is one of them | CHK-005 |
/// | A signer failure is an answer, and `drive_signing` goes on | SGN-004 |
///
/// # Parameters
///
/// - `signing`: the signing to run. Its message input may be complete or
///   still to come.
/// - `signer`: signs each signing request.
/// - `in_flight_count`: how many futures the driver keeps pending at once, the
///   `driver_in_flight_count` of
///   [Limits](https://github.com/photom/assaytrum/blob/main/docs/reference/design/limits.md#limits-outside-a-check-or-a-signing).
///
/// # Validation
///
/// `drive_signing` checks VAL-805 before it takes any request.
///
/// | ID | Input | Rule | Error code | Requirement | Scenario |
/// |---|---|---|---|---|---|
/// | VAL-805 | `in_flight_count` | From 1 to 1,024, the range of `driver_in_flight_count` | [`driver.in_flight_count_out_of_range`](DriveError::InFlightCountOutOfRange) | CHK-005 | API-805 |
///
/// The signing always takes a signature from a future: the driver answers
/// only the requests that the signing gave, each once, and a signature of the
/// wrong size or one that doesn't verify stops that signing instead
/// (VAL-142, VAL-143).
///
/// Requirements: CHK-005, SGN-001.
pub async fn drive_signing<G: Signer>(
    signing: &mut Signing,
    signer: &G,
    in_flight_count: u32,
) -> Result<(), DriveError> {
    if !IN_FLIGHT_COUNT.contains(&in_flight_count) {
        return Err(DriveError::InFlightCountOutOfRange);
    }
    // An answer never adds a request, so these are all.
    let mut requests = VecDeque::from(signing.take_open_requests());
    let mut in_flight = Vec::new();
    loop {
        while in_flight.len() < as_size(in_flight_count)
            && let Some(request) = requests.pop_front()
        {
            in_flight.push(Box::pin(signature(signer, request)));
        }
        let first = FirstDone {
            futures: &mut in_flight,
        };
        let Some((id, answer)) = first.await else {
            return Ok(());
        };
        // The signing gave this request and has no answer to it, so it can't refuse this one
        // (VAL-140, VAL-141).
        let _ = signing.answer(id, answer);
    }
}

/// Gives the answer of `signer` to `request`, with the request's ID.
async fn signature<G: Signer>(
    signer: &G,
    request: SigningRequest,
) -> (RequestId, Result<Signature, SignerFailure>) {
    let id = request.id;
    (id, signer.sign(request).await)
}

/// The error of [`drive_check`] and [`drive_signing`] (CHK-005).
///
/// | Code | Variant | Given by | Rules | Requirements |
/// |---|---|---|---|---|
/// | `driver.in_flight_count_out_of_range` | [`InFlightCountOutOfRange`](Self::InFlightCountOutOfRange) | [`drive_check`], [`drive_signing`] | VAL-801, VAL-805 | CHK-005 |
/// | `driver.suffix_source_missing` | [`SuffixSourceMissing`](Self::SuffixSourceMissing) | [`drive_check`] | VAL-802 | DMC-010 |
/// | `driver.answer_refused` | [`AnswerRefused`](Self::AnswerRefused) | [`drive_check`] | VAL-804 | CHK-004 |
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DriveError {
    /// `driver.in_flight_count_out_of_range`: a count of pending futures
    /// outside 1 to 1,024.
    InFlightCountOutOfRange,
    /// `driver.suffix_source_missing`: no suffix source for DMARC in RFC 7489
    /// mode.
    SuffixSourceMissing,
    /// `driver.answer_refused`: the check refused an answer from a future.
    /// [`std::error::Error::source`] gives the [`CheckError`].
    AnswerRefused(CheckError),
}

impl DriveError {
    /// The error's code, such as `driver.answer_refused` (STB-001).
    pub fn code(&self) -> &'static str {
        match self {
            DriveError::InFlightCountOutOfRange => "driver.in_flight_count_out_of_range",
            DriveError::SuffixSourceMissing => "driver.suffix_source_missing",
            DriveError::AnswerRefused(_) => "driver.answer_refused",
        }
    }
}

impl core::fmt::Display for DriveError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let code = self.code();
        match self {
            DriveError::InFlightCountOutOfRange => {
                write!(f, "{code}: the count of pending futures is from 1 to 1,024")
            }
            DriveError::SuffixSourceMissing => {
                write!(f, "{code}: DMARC in RFC 7489 mode needs a suffix source")
            }
            DriveError::AnswerRefused(error) => write!(f, "{code}: {error}"),
        }
    }
}

impl std::error::Error for DriveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            DriveError::AnswerRefused(error) => Some(error),
            DriveError::InFlightCountOutOfRange | DriveError::SuffixSourceMissing => None,
        }
    }
}
