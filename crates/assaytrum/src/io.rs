//! Adapters that run a check or a signing with a standard blocking reader and
//! writer, for callers that don't need async (STR-004).
//!
//! A stream error never becomes a protocol result or a signing outcome
//! (STR-006), and the check or the signing stays as the last successful call
//! left it. When the reader fails inside the header section, the octets it gave
//! are lost, so another call needs a reader that starts the message again.

use crate::header::input::empty_line_after;
use crate::limits::as_size;
use crate::{Check, CheckError, ExpectedInput, Limits, Signing, SigningError};
use core::ops::Range;
use std::io::ErrorKind;

/// Passes a whole message from `reader` to `check`: the header section in one
/// call, then the body in chunks the size of `buffer`, then the end of the
/// message.
///
/// It returns once the check has taken the end of the message. It repeats a
/// read that gives [`ErrorKind::Interrupted`], as [`std::io::Read`] asks.
///
/// # Parameters
///
/// - `check`: a check in Envelope.
/// - `reader`: gives the whole message, with CRLF line endings.
/// - `buffer`: the verifying caller's buffer for each read.
///
/// # Validation
///
/// The adapter checks VAL-810 and VAL-811 before it reads.
///
/// | ID | Input | Rule | Error code | Requirement | Scenario |
/// |---|---|---|---|---|---|
/// | VAL-810 | `buffer` | Holds at least 1 byte | [`stream.buffer_empty`](StreamError::BufferEmpty) | STR-004 | API-810 |
/// | VAL-811 | `check` | In Envelope (VAL-109 of [`Check::header_section`]) | [`stream.check_refused`](StreamError::CheckRefused), which carries the [`CheckError`] | CHK-004 | API-811 |
/// | VAL-812 | `reader` | Reads without error, and counts no more octets than `buffer` holds | [`stream.source_failed`](StreamError::SourceFailed), which names the reader's error kind, or `InvalidData` for the count | STR-006 | API-812 |
/// | VAL-813 | The header section | Holds at most `header_section_size` octets before its empty line | Not an error: the adapter passes the first `header_section_size` + 2 octets as the header section, which goes over the limit, then the end of the message, and reads no more | SAF-002, SAF-004 | API-813 |
///
/// Requirements: STR-004, STR-006, CHK-001.
pub fn read_message<R: std::io::Read>(
    check: &mut Check,
    reader: &mut R,
    buffer: &mut [u8],
) -> Result<(), StreamError> {
    if buffer.is_empty() {
        return Err(StreamError::BufferEmpty);
    }
    if check.waiting().input != Some(ExpectedInput::Header) {
        return Err(StreamError::CheckRefused(CheckError::OutOfOrder));
    }
    let Start { header, body } = read_start(reader, buffer, &check.options().limits)?;
    checked(check.header_section(&header))?;
    // The check has its own copy now.
    drop(header);
    if let Some(body) = body {
        if let Some(chunk) = buffer.get(body) {
            checked(check.body_chunk(chunk))?;
        }
        loop {
            let chunk = read_some(reader, buffer)?;
            if chunk.is_empty() {
                break;
            }
            checked(check.body_chunk(chunk))?;
        }
    }
    checked(check.end_of_message())
}

/// What a call to a check gave, as the result of an adapter.
fn checked(taken: Result<(), CheckError>) -> Result<(), StreamError> {
    match taken {
        Ok(()) => Ok(()),
        Err(error) => Err(StreamError::CheckRefused(error)),
    }
}

/// The start of a message, as [`read_start`] took it from a reader.
struct Start {
    /// The header section, with its empty line if the message has one. A header section over
    /// `header_section_size` ends two octets past it, as in a check or a signing.
    header: Vec<u8>,
    /// Where the first octets of the body are in the buffer. `None` when no body follows, because
    /// the input ended or the header section went over the limit.
    body: Option<Range<usize>>,
}

/// Reads the header section from `reader` within `limits` (HDR-001, SAF-002).
fn read_start<R: std::io::Read>(
    reader: &mut R,
    buffer: &mut [u8],
    limits: &Limits,
) -> Result<Start, StreamError> {
    let most = as_size(limits.header_section_size).saturating_add(2);
    let mut header = Vec::new();
    while header.len() < most {
        let read = read_some(reader, buffer)?;
        if read.is_empty() {
            break;
        }
        let before = header.len();
        header.extend_from_slice(match read.get(..most - before) {
            Some(within) => within,
            None => read,
        });
        if let Some(start) = empty_line_after(&header, before) {
            let end = start + 2;
            header.truncate(end);
            let body = Some(end - before..read.len());
            return Ok(Start { header, body });
        }
    }
    Ok(Start { header, body: None })
}

/// Reads the next octets from `reader` into `buffer`, and gives them: none at the end of the
/// input.
fn read_some<'a, R: std::io::Read>(
    reader: &mut R,
    buffer: &'a mut [u8],
) -> Result<&'a [u8], StreamError> {
    loop {
        match reader.read(buffer) {
            Ok(count) => {
                return match buffer.get(..count) {
                    Some(read) => Ok(read),
                    // The reader claims more octets than the buffer has room for.
                    None => Err(StreamError::SourceFailed(ErrorKind::InvalidData)),
                };
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(StreamError::SourceFailed(error.kind())),
        }
    }
}

/// Passes a whole message from `reader` to `signing`: the header section in
/// one call, then the body in chunks the size of `buffer`, then the end of the
/// message.
///
/// It returns once the signing has taken the end of the message. It repeats a
/// read that gives [`ErrorKind::Interrupted`], as [`std::io::Read`] asks.
///
/// # Parameters
///
/// - `signing`: a signing in Created.
/// - `reader`: gives the whole message, with CRLF line endings.
/// - `buffer`: the signing caller's buffer for each read.
///
/// # Validation
///
/// The adapter checks VAL-814 and VAL-815 before it reads.
///
/// | ID | Input | Rule | Error code | Requirement | Scenario |
/// |---|---|---|---|---|---|
/// | VAL-814 | `buffer` | Holds at least 1 byte | [`stream.buffer_empty`](StreamError::BufferEmpty) | STR-004 | API-814 |
/// | VAL-815 | `signing` | In Created (VAL-172 of [`Signing::header_section`]) | [`stream.signing_refused`](StreamError::SigningRefused), which carries the [`SigningError`] | CHK-004 | API-815 |
/// | VAL-816 | `reader` | Reads without error, and counts no more octets than `buffer` holds | [`stream.source_failed`](StreamError::SourceFailed), which names the reader's error kind, or `InvalidData` for the count | STR-006 | API-816 |
/// | VAL-817 | The header section | Holds at most `header_section_size` octets before its empty line | Not an error: the adapter passes the first `header_section_size` + 2 octets as the header section, which goes over the limit, then the end of the message, and reads no more | SAF-002, SAF-004 | API-817 |
///
/// Requirements: STR-004, STR-006, CHK-006.
pub fn read_message_to_sign<R: std::io::Read>(
    signing: &mut Signing,
    reader: &mut R,
    buffer: &mut [u8],
) -> Result<(), StreamError> {
    if buffer.is_empty() {
        return Err(StreamError::BufferEmpty);
    }
    if signing.waiting().input != Some(ExpectedInput::Header) {
        return Err(StreamError::SigningRefused(SigningError::OutOfOrder));
    }
    let Start { header, body } = read_start(reader, buffer, &signing.options().limits)?;
    signed(signing.header_section(&header))?;
    // The signing has its own copy now.
    drop(header);
    if let Some(body) = body {
        if let Some(chunk) = buffer.get(body) {
            signed(signing.body_chunk(chunk))?;
        }
        loop {
            let chunk = read_some(reader, buffer)?;
            if chunk.is_empty() {
                break;
            }
            signed(signing.body_chunk(chunk))?;
        }
    }
    signed(signing.end_of_message())
}

/// What a call to a signing gave, as the result of an adapter.
fn signed(taken: Result<(), SigningError>) -> Result<(), StreamError> {
    match taken {
        Ok(()) => Ok(()),
        Err(error) => Err(StreamError::SigningRefused(error)),
    }
}

/// Writes the trace bytes that `check` has now to `writer`, and returns when
/// none is left.
///
/// It doesn't flush `writer`. A check gives each trace byte once, so the bytes
/// of a write that fails are lost.
///
/// # Parameters
///
/// - `check`: any check.
/// - `writer`: takes the trace bytes.
/// - `buffer`: the verifying caller's buffer for each write.
///
/// # Validation
///
/// | ID | Input | Rule | Error code | Requirement | Scenario |
/// |---|---|---|---|---|---|
/// | VAL-820 | `buffer` | Holds at least 1 byte | [`stream.buffer_empty`](StreamError::BufferEmpty) | STR-004 | API-820 |
/// | VAL-821 | `writer` | Writes without error | [`stream.sink_failed`](StreamError::SinkFailed), which names the writer's error kind | STR-006 | API-821 |
///
/// Requirements: STR-004, STR-006.
pub fn write_trace<W: std::io::Write>(
    check: &mut Check,
    writer: &mut W,
    buffer: &mut [u8],
) -> Result<(), StreamError> {
    loop {
        // A buffer of 0 bytes is all that `read_trace` refuses.
        let Ok(read) = check.read_trace(buffer) else {
            return Err(StreamError::BufferEmpty);
        };
        if read.written == 0 {
            return Ok(());
        }
        write_out(writer, buffer, read.written)?;
    }
}

/// Writes the first `count` octets of `buffer` to `writer`.
fn write_out<W: std::io::Write>(
    writer: &mut W,
    buffer: &[u8],
    count: usize,
) -> Result<(), StreamError> {
    if let Some(bytes) = buffer.get(..count)
        && let Err(error) = writer.write_all(bytes)
    {
        return Err(StreamError::SinkFailed(error.kind()));
    }
    Ok(())
}

/// Writes the trace bytes that `signing` has now to `writer`, and returns when
/// none is left.
///
/// It doesn't flush `writer`. A signing gives each trace byte once, so the
/// bytes of a write that fails are lost.
///
/// # Parameters
///
/// - `signing`: any signing.
/// - `writer`: takes the trace bytes.
/// - `buffer`: the signing caller's buffer for each write.
///
/// # Validation
///
/// | ID | Input | Rule | Error code | Requirement | Scenario |
/// |---|---|---|---|---|---|
/// | VAL-822 | `buffer` | Holds at least 1 byte | [`stream.buffer_empty`](StreamError::BufferEmpty) | STR-004 | API-822 |
/// | VAL-823 | `writer` | Writes without error | [`stream.sink_failed`](StreamError::SinkFailed), which names the writer's error kind | STR-006 | API-823 |
///
/// Requirements: STR-004, STR-006.
pub fn write_signing_trace<W: std::io::Write>(
    signing: &mut Signing,
    writer: &mut W,
    buffer: &mut [u8],
) -> Result<(), StreamError> {
    loop {
        // A buffer of 0 bytes is all that `read_trace` refuses.
        let Ok(read) = signing.read_trace(buffer) else {
            return Err(StreamError::BufferEmpty);
        };
        if read.written == 0 {
            return Ok(());
        }
        write_out(writer, buffer, read.written)?;
    }
}

/// The error of the adapters of this module (STR-006).
///
/// | Code | Variant | Given by | Rules | Requirements |
/// |---|---|---|---|---|
/// | `stream.buffer_empty` | [`BufferEmpty`](Self::BufferEmpty) | Every adapter | VAL-810, VAL-814, VAL-820, VAL-822 | STR-004 |
/// | `stream.check_refused` | [`CheckRefused`](Self::CheckRefused) | [`read_message`] | VAL-811 | CHK-004 |
/// | `stream.signing_refused` | [`SigningRefused`](Self::SigningRefused) | [`read_message_to_sign`] | VAL-815 | CHK-004 |
/// | `stream.source_failed` | [`SourceFailed`](Self::SourceFailed) | [`read_message`], [`read_message_to_sign`] | VAL-812, VAL-816 | STR-006 |
/// | `stream.sink_failed` | [`SinkFailed`](Self::SinkFailed) | [`write_trace`], [`write_signing_trace`] | VAL-821, VAL-823 | STR-006 |
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamError {
    /// `stream.buffer_empty`: a buffer of 0 bytes.
    BufferEmpty,
    /// `stream.check_refused`: the check refused the message input.
    /// [`std::error::Error::source`] gives the [`CheckError`].
    CheckRefused(CheckError),
    /// `stream.signing_refused`: the signing refused the message input.
    /// [`std::error::Error::source`] gives the [`SigningError`].
    SigningRefused(SigningError),
    /// `stream.source_failed`: the reader gave an error of this kind.
    SourceFailed(std::io::ErrorKind),
    /// `stream.sink_failed`: the writer gave an error of this kind.
    SinkFailed(std::io::ErrorKind),
}

impl StreamError {
    /// The error's code, such as `stream.source_failed` (STB-001).
    pub fn code(&self) -> &'static str {
        match self {
            StreamError::BufferEmpty => "stream.buffer_empty",
            StreamError::CheckRefused(_) => "stream.check_refused",
            StreamError::SigningRefused(_) => "stream.signing_refused",
            StreamError::SourceFailed(_) => "stream.source_failed",
            StreamError::SinkFailed(_) => "stream.sink_failed",
        }
    }
}

impl core::fmt::Display for StreamError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let code = self.code();
        match self {
            StreamError::BufferEmpty => write!(f, "{code}: a buffer of 0 bytes"),
            StreamError::CheckRefused(error) => write!(f, "{code}: {error}"),
            StreamError::SigningRefused(error) => write!(f, "{code}: {error}"),
            StreamError::SourceFailed(kind) => write!(f, "{code}: the reader failed: {kind}"),
            StreamError::SinkFailed(kind) => write!(f, "{code}: the writer failed: {kind}"),
        }
    }
}

impl std::error::Error for StreamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            StreamError::CheckRefused(error) => Some(error),
            StreamError::SigningRefused(error) => Some(error),
            StreamError::BufferEmpty
            | StreamError::SourceFailed(_)
            | StreamError::SinkFailed(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        StreamError, read_message, read_message_to_sign, write_signing_trace, write_trace,
    };
    use crate::dkim::header_hash::tests::{RFC_8463, RFC_8463_BODY};
    use crate::{
        Check, CheckError, CheckOptions, CheckResults, DkimOutcome, DkimSigning, DocumentLimits,
        Envelope, ExpectedInput, HeaderLimit, Kind, Level, Limits, MemorySigner, PastedRecords,
        Request, SignatureError, Signing, SigningError, SigningOptions, SigningOutcome,
        SigningResults, SnapshotResolver, VerificationTime,
    };
    use std::error::Error as _;
    use std::io::{ErrorKind, Read, Write};

    /// A DKIM check in Envelope at the full trace level, with `limits`.
    fn limited(limits: Limits) -> Check {
        let time = VerificationTime::from_unix_seconds(1_700_000_000).unwrap();
        let mut options = CheckOptions::new(vec![Kind::Dkim], time);
        options.trace_level = Level::Full;
        options.limits = limits;
        let mut check = Check::new(options).unwrap();
        check.envelope(Envelope::default()).unwrap();
        check
    }

    /// A DKIM check in Envelope at the full trace level.
    fn dkim() -> Check {
        limited(Limits::default())
    }

    /// Answers the questions of `check` with the keys of RFC 8463 Appendix A.2.
    fn answer_all(check: &mut Check) {
        let rsa = crate::crypto::rsa::tests::RFC_8463;
        let records = format!(
            "{} IN TXT \"v=DKIM1; k=ed25519; p={}\"\n{} IN TXT \"v=DKIM1; k=rsa; p={rsa}\"\n",
            "brisbane._domainkey.football.example.com.",
            "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
            "test._domainkey.football.example.com.",
        );
        let records = PastedRecords::parse(&records, &DocumentLimits::default()).unwrap();
        let resolver = SnapshotResolver::new(records);
        for request in check.take_requests() {
            let Request::Question(question) = request else {
                panic!("{request:?}");
            };
            let answer = resolver.answer(&question);
            check.answer(question.id, answer).unwrap();
        }
    }

    /// The trace bytes that `check` has now.
    fn trace(check: &mut Check) -> Vec<u8> {
        let mut trace = Vec::new();
        let mut buffer = [0; 4096];
        loop {
            let read = check.read_trace(&mut buffer).unwrap();
            if read.written == 0 {
                return trace;
            }
            trace.extend_from_slice(&buffer[..read.written]);
        }
    }

    /// The results and the trace of `check` once every question has its answer.
    fn finished(mut check: Check) -> (CheckResults, Vec<u8>) {
        answer_all(&mut check);
        (check.take_results().unwrap(), trace(&mut check))
    }

    /// The results and the trace of `check` once it has `header` and `body` in one call each.
    fn by_hand(mut check: Check, header: &[u8], body: &[u8]) -> (CheckResults, Vec<u8>) {
        check.header_section(header).unwrap();
        check.body_chunk(body).unwrap();
        check.end_of_message().unwrap();
        finished(check)
    }

    /// A reader that gives at most one octet more with each read, and an interruption before each.
    struct Growing<'a> {
        input: &'a [u8],
        most: usize,
        interrupted: bool,
    }

    impl<'a> Growing<'a> {
        fn new(input: &'a [u8]) -> Growing<'a> {
            let (most, interrupted) = (1, false);
            Growing {
                input,
                most,
                interrupted,
            }
        }
    }

    impl Read for Growing<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.interrupted = !self.interrupted;
            if self.interrupted {
                return Err(ErrorKind::Interrupted.into());
            }
            let size = self.most.min(buffer.len());
            self.most += 1;
            self.input.read(&mut buffer[..size])
        }
    }

    /// A reader or a writer that only fails.
    struct Broken;

    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(ErrorKind::ConnectionReset.into())
        }
    }

    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(ErrorKind::StorageFull.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A reader that claims one octet more than the buffer holds.
    struct Overcounting;

    impl Read for Overcounting {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            Ok(buffer.len() + 1)
        }
    }

    /// STR-004, STR-005, CHK-001 and HDR-001: however the reader and the buffer cut the message,
    /// the check takes its header section and its body.
    #[test]
    fn run_038_a_message_from_a_reader() {
        let header = format!("{RFC_8463}\r\n");
        let messages = [
            (header.as_str(), RFC_8463_BODY),
            (RFC_8463, ""),
            ("\r\n", RFC_8463_BODY),
            (header.as_str(), "\r\n\r\nHi.\r\n"),
            ("", ""),
        ];
        for (header, body) in messages {
            let expected = by_hand(dkim(), header.as_bytes(), body.as_bytes());
            let message = format!("{header}{body}");
            for size in [1, 2, 3, 5, 4_096] {
                let mut check = dkim();
                let mut reader = Growing::new(message.as_bytes());
                let mut buffer = vec![0; size];
                read_message(&mut check, &mut reader, &mut buffer).unwrap();
                assert_eq!(finished(check), expected, "{size} {message:?}");
            }
        }
        let (results, _) = by_hand(dkim(), header.as_bytes(), RFC_8463_BODY.as_bytes());
        for signature in results.dkim.unwrap().signatures {
            assert_eq!(signature.outcome, DkimOutcome::Success);
        }
    }

    /// Runs `read_message` with `check` and a reader that must not be read, and gives its error.
    fn refused(check: &mut Check, buffer: &mut [u8]) -> StreamError {
        let error = read_message(check, &mut Broken, buffer).unwrap_err();
        assert!(error.to_string().starts_with(error.code()), "{error}");
        error
    }

    /// STR-004: VAL-810.
    #[test]
    fn api_810_an_empty_buffer_to_read_into() {
        let mut check = dkim();
        let error = refused(&mut check, &mut []);
        assert_eq!(error, StreamError::BufferEmpty);
        assert_eq!(error.code(), "stream.buffer_empty");
        assert!(error.source().is_none());
        assert_eq!(check.waiting().input, Some(ExpectedInput::Header));
    }

    /// CHK-004: VAL-811.
    #[test]
    fn api_811_a_check_that_takes_no_header_section() {
        let mut created = Check::new(dkim().options().clone()).unwrap();
        let mut body = dkim();
        body.header_section(b"From: a@void.test\r\n").unwrap();
        for check in [&mut created, &mut body] {
            let error = refused(check, &mut [0; 8]);
            assert_eq!(error, StreamError::CheckRefused(CheckError::OutOfOrder));
            assert_eq!(error.code(), "stream.check_refused");
            let source = error.source().unwrap().to_string();
            assert!(source.starts_with("check.out_of_order"), "{source}");
        }
    }

    /// STR-006: VAL-812.
    #[test]
    fn api_812_a_reader_that_fails() {
        let starts: [(&[u8], ExpectedInput); 2] = [
            (b"From: a@vo", ExpectedInput::Header),
            (b"From: a@void.test\r\n\r\nHi", ExpectedInput::Body),
        ];
        for (start, input) in starts {
            let mut check = dkim();
            let mut reader = start.chain(Broken);
            let error = read_message(&mut check, &mut reader, &mut [0; 4]).unwrap_err();
            assert_eq!(error, StreamError::SourceFailed(ErrorKind::ConnectionReset));
            assert_eq!(error.code(), "stream.source_failed");
            assert!(error.to_string().starts_with(error.code()), "{error}");
            assert_eq!(check.waiting().input, Some(input));
            let results = check.take_results();
            assert!(matches!(results, Err(CheckError::NotFinished(_))));
        }
        let read = read_message(&mut dkim(), &mut Overcounting, &mut [0; 4]);
        assert_eq!(read, Err(StreamError::SourceFailed(ErrorKind::InvalidData)));
    }

    /// SAF-002 and SAF-004: VAL-813, at the limit, one octet over it and well over it.
    #[test]
    fn api_813_a_header_section_over_its_limit() {
        let limits = Limits {
            header_field_size: 1_024,
            header_section_size: 1_024,
            ..Limits::default()
        };
        for size in [1_024, 1_025, 2_000] {
            let mut header = String::new();
            while header.len() + 64 < size {
                header.push_str(&format!("X: {}\r\n", "x".repeat(45)));
            }
            let rest = size - header.len() - 5;
            header.push_str(&format!("X: {}\r\n", "x".repeat(rest)));
            assert_eq!(header.len(), size);
            header.push_str("\r\n");
            let over = size > 1_024;
            let expected = match over {
                true => by_hand(limited(limits.clone()), &header.as_bytes()[..1_026], b""),
                false => by_hand(limited(limits.clone()), header.as_bytes(), b"Hi.\r\n"),
            };
            let limit = expected.0.dkim.as_ref().unwrap().stopped;
            assert_eq!(limit, over.then_some(HeaderLimit::HeaderSectionSize));
            let message = format!("{header}Hi.\r\n");
            let mut check = limited(limits.clone());
            let mut reader = message.as_bytes();
            read_message(&mut check, &mut reader, &mut [0; 7]).unwrap();
            assert_eq!(finished(check), expected);
            // Reads of 7 octets reach the 1,026th with the 1,029th.
            let left = if over { message.len() - 1_029 } else { 0 };
            assert_eq!(reader.len(), left);
        }
    }

    /// A writer that takes at most 2 octets with each write.
    struct Narrow(Vec<u8>);

    impl Write for Narrow {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let size = bytes.len().min(2);
            self.0.extend_from_slice(&bytes[..size]);
            Ok(size)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The check of RUN-039 with its message.
    fn run_039() -> Check {
        let mut check = dkim();
        let message = format!("{RFC_8463}\r\n{RFC_8463_BODY}");
        check.whole_message(message.as_bytes()).unwrap();
        check
    }

    /// STR-002, STR-004 and STR-005: the writer gets each trace byte once, whatever the buffer.
    #[test]
    fn run_039_a_trace_to_a_writer() {
        let (_, expected) = finished(run_039());
        for size in [1, 7, 4_096] {
            let mut check = run_039();
            let mut writer = Narrow(Vec::new());
            let mut buffer = vec![0; size];
            write_trace(&mut check, &mut writer, &mut buffer).unwrap();
            assert!(!writer.0.is_empty() && writer.0.len() < expected.len());
            answer_all(&mut check);
            write_trace(&mut check, &mut writer, &mut buffer).unwrap();
            assert_eq!(writer.0, expected);
            let read = check.read_trace(&mut buffer).unwrap();
            assert!(read.complete && read.written == 0);
        }
    }

    /// STR-004 and STR-006: VAL-820 and VAL-821. An error leaves the results as they are.
    #[test]
    fn api_820_821_an_empty_buffer_and_a_writer_that_fails() {
        let mut check = run_039();
        answer_all(&mut check);
        let error = write_trace(&mut check, &mut Broken, &mut []).unwrap_err();
        assert_eq!(error, StreamError::BufferEmpty);
        let error = write_trace(&mut check, &mut Broken, &mut [0; 8]).unwrap_err();
        assert_eq!(error, StreamError::SinkFailed(ErrorKind::StorageFull));
        assert_eq!(error.code(), "stream.sink_failed");
        assert!(error.to_string().starts_with(error.code()), "{error}");
        assert_eq!(check.take_results().unwrap(), finished(run_039()).0);
    }

    /// A DKIM signing in Created at the full trace level with `limits`, and the signer that holds
    /// its key.
    fn to_sign(limits: Limits) -> (Signing, MemorySigner) {
        let mut signer = MemorySigner::new();
        let statement = signer.add_ed25519_key(&[7; 32]).unwrap();
        let time = VerificationTime::from_unix_seconds(1_700_000_000).unwrap();
        let mut options = SigningOptions::new(time);
        options.trace_level = Level::Full;
        options.limits = limits;
        let signing = DkimSigning::new("void.test".to_owned(), b"sel".to_vec(), statement);
        options.dkim.push(signing);
        (Signing::new(options).unwrap(), signer)
    }

    /// Answers the requests of `signing` with `signer`.
    fn sign_all(signing: &mut Signing, signer: &MemorySigner) {
        for request in signing.take_requests() {
            let answer = signer.sign_now(&request, None);
            signing.answer(request.id, answer).unwrap();
        }
    }

    /// The results and the trace of `signing` once `signer` has answered every request.
    fn signed_by(mut signing: Signing, signer: &MemorySigner) -> (SigningResults, Vec<u8>) {
        sign_all(&mut signing, signer);
        let mut trace = Vec::new();
        let mut buffer = [0; 4096];
        loop {
            let read = signing.read_trace(&mut buffer).unwrap();
            if read.written == 0 {
                return (signing.take_results().unwrap(), trace);
            }
            trace.extend_from_slice(&buffer[..read.written]);
        }
    }

    /// The results and the trace of a signing with `limits` that takes `header` and `body` in one
    /// call each.
    fn signed_by_hand(limits: Limits, header: &[u8], body: &[u8]) -> (SigningResults, Vec<u8>) {
        let (mut signing, signer) = to_sign(limits);
        signing.header_section(header).unwrap();
        signing.body_chunk(body).unwrap();
        signing.end_of_message().unwrap();
        signed_by(signing, &signer)
    }

    /// STR-004, STR-005 and CHK-006: however the reader and the buffer cut the message, the signing
    /// takes its header section and its body.
    #[test]
    fn sign_110_a_message_from_a_reader() {
        // One read of `Growing` gives the end of the header section and the start of the body.
        let header = "From: a@void.test\r\nTo: b@void.test\r\n";
        for (end, body) in [("\r\n", "Hi.\r\n\r\nBye.\r\n"), ("\r\n", ""), ("", "")] {
            let header = format!("{header}{end}");
            let expected = signed_by_hand(Limits::default(), header.as_bytes(), body.as_bytes());
            assert!(matches!(expected.0.dkim, Some(SigningOutcome::Written(_))));
            let message = format!("{header}{body}");
            for size in [1, 3, 4_096] {
                let (mut signing, signer) = to_sign(Limits::default());
                let mut reader = Growing::new(message.as_bytes());
                let mut buffer = vec![0; size];
                read_message_to_sign(&mut signing, &mut reader, &mut buffer).unwrap();
                assert_eq!(signed_by(signing, &signer), expected, "{size} {message:?}");
            }
        }
    }

    /// STR-004 and CHK-004: VAL-814 and VAL-815, with a reader that must not be read.
    #[test]
    fn api_814_815_a_signing_that_can_not_be_read_into() {
        let (mut signing, _) = to_sign(Limits::default());
        let error = read_message_to_sign(&mut signing, &mut Broken, &mut []).unwrap_err();
        assert_eq!(error, StreamError::BufferEmpty);
        assert_eq!(signing.waiting().input, Some(ExpectedInput::Header));
        signing.header_section(b"From: a@void.test\r\n").unwrap();
        let error = read_message_to_sign(&mut signing, &mut Broken, &mut [0; 8]).unwrap_err();
        assert_eq!(error, StreamError::SigningRefused(SigningError::OutOfOrder));
        assert_eq!(error.code(), "stream.signing_refused");
        assert!(error.to_string().starts_with(error.code()), "{error}");
        let source = error.source().unwrap().to_string();
        assert!(source.starts_with("signing.out_of_order"), "{source}");
    }

    /// STR-006: VAL-816.
    #[test]
    fn api_816_a_reader_that_fails() {
        let starts: [(&[u8], ExpectedInput); 2] = [
            (b"From: a@vo", ExpectedInput::Header),
            (b"From: a@void.test\r\n\r\nHi", ExpectedInput::Body),
        ];
        for (start, input) in starts {
            let (mut signing, _) = to_sign(Limits::default());
            let mut reader = start.chain(Broken);
            let error = read_message_to_sign(&mut signing, &mut reader, &mut [0; 4]).unwrap_err();
            assert_eq!(error, StreamError::SourceFailed(ErrorKind::ConnectionReset));
            assert_eq!(signing.waiting().input, Some(input));
            let results = signing.take_results();
            assert!(matches!(results, Err(SigningError::NotFinished(_))));
        }
        let (mut signing, _) = to_sign(Limits::default());
        let read = read_message_to_sign(&mut signing, &mut Overcounting, &mut [0; 4]);
        assert_eq!(read, Err(StreamError::SourceFailed(ErrorKind::InvalidData)));
    }

    /// SAF-002 and SAF-004: VAL-817, at the limit, one octet over it and well over it.
    #[test]
    fn api_817_a_header_section_over_its_limit() {
        let limits = Limits {
            header_field_size: 1_024,
            header_section_size: 1_024,
            ..Limits::default()
        };
        for size in [1_024, 1_025, 2_000] {
            let start = format!("From: a@void.test\r\nX: {}\r\n", "x".repeat(900));
            let rest = "y".repeat(size - start.len() - 5);
            let message = format!("{start}Y: {rest}\r\n\r\nHi.\r\n");
            let (mut signing, signer) = to_sign(limits.clone());
            let mut reader = message.as_bytes();
            read_message_to_sign(&mut signing, &mut reader, &mut [0; 7]).unwrap();
            let (results, _) = signed_by(signing, &signer);
            if size == 1_024 {
                assert!(matches!(results.dkim, Some(SigningOutcome::Written(_))));
                assert_eq!(reader.len(), 0);
            } else {
                let error = SignatureError::HeaderLimit(HeaderLimit::HeaderSectionSize);
                assert_eq!(results.dkim, Some(SigningOutcome::Stopped(error)));
                // Reads of 7 octets reach the 1,026th with the 1,029th.
                assert_eq!(reader.len(), message.len() - 1_029);
            }
        }
    }

    /// The signing of SIGN-111 with its message, and the signer that holds its key.
    fn sign_111() -> (Signing, MemorySigner) {
        let (mut signing, signer) = to_sign(Limits::default());
        let message = b"From: a@void.test\r\n\r\nHi.\r\n";
        signing.whole_message(message).unwrap();
        (signing, signer)
    }

    /// STR-002, STR-004 and STR-005: the writer gets each trace byte once, whatever the buffer.
    #[test]
    fn sign_111_a_trace_to_a_writer() {
        let (signing, signer) = sign_111();
        let expected = signed_by(signing, &signer);
        for size in [1, 7, 4_096] {
            let (mut signing, signer) = sign_111();
            let mut writer = Narrow(Vec::new());
            let mut buffer = vec![0; size];
            write_signing_trace(&mut signing, &mut writer, &mut buffer).unwrap();
            assert!(!writer.0.is_empty() && writer.0.len() < expected.1.len());
            sign_all(&mut signing, &signer);
            write_signing_trace(&mut signing, &mut writer, &mut buffer).unwrap();
            assert_eq!(writer.0, expected.1);
            let read = signing.read_trace(&mut buffer).unwrap();
            assert!(read.complete && read.written == 0);
        }
    }

    /// STR-004 and STR-006: VAL-822 and VAL-823. An error leaves the results as they are.
    #[test]
    fn api_822_823_an_empty_buffer_and_a_writer_that_fails() {
        let (mut signing, signer) = sign_111();
        sign_all(&mut signing, &signer);
        let error = write_signing_trace(&mut signing, &mut Broken, &mut []).unwrap_err();
        assert_eq!(error, StreamError::BufferEmpty);
        let error = write_signing_trace(&mut signing, &mut Broken, &mut [0; 8]).unwrap_err();
        assert_eq!(error, StreamError::SinkFailed(ErrorKind::StorageFull));
        let (whole, signer) = sign_111();
        assert_eq!(signing.take_results().unwrap(), signed_by(whole, &signer).0);
    }
}
