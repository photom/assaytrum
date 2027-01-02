//! Email sender authentication: SPF, DKIM, DKIM2 and DMARC.
//!
//! assaytrum verifies SPF, DKIM, DKIM2 and DMARC, signs messages with DKIM and
//! DKIM2, and records a trace that explains every step of every check and
//! signing. The core does no I/O of its own: its callers supply the message as
//! a stream, the time, DNS answers and signatures. The same code runs natively
//! and in WebAssembly.
//!
//! The version is below 1.0.0, so the API can still change. A release that
//! breaks code outside `unstable-dkim2` raises the second number, such as from
//! 0.1 to 0.2. Releases with the same first two numbers, such as 0.1.0 and
//! 0.1.1, are compatible (STB-001).
//!
//! # Overview
//!
//! Verification and signing have separate entry types
//! ([ADR 0062](https://github.com/photom/assaytrum/blob/main/docs/adr/0062-verification-and-signing-have-separate-entry-types.md)).
//!
//! A verifying caller builds [`CheckOptions`], creates a [`Check`], and passes
//! it an [`Envelope`] and the message. The check hands out [`Request`]s: DNS
//! questions and public suffix questions. The verifying caller answers each
//! one, and when the check finishes, takes the [`CheckResults`] and reads the
//! trace.
//!
//! A signing caller builds [`SigningOptions`], creates a [`Signing`], and
//! passes it the message. The signing hands out [`SigningRequest`]s, which the
//! signing caller's signer answers, and when the signing finishes, the signing
//! caller takes the [`SigningResults`], which hold the header fields to add.
//!
//! The tutorial
//! [Sign a message and check it](https://github.com/photom/assaytrum/blob/main/docs/tutorials/sign-and-check-a-message.md)
//! has a small program for each of them.
//!
//! [Lifecycle](https://github.com/photom/assaytrum/blob/main/docs/reference/design/lifecycle.md#a-check-from-start-to-end)
//! draws the calls of a check in order, and
//! [those of a signing](https://github.com/photom/assaytrum/blob/main/docs/reference/design/lifecycle.md#signing).
//! The
//! [domain model](https://github.com/photom/assaytrum/blob/main/docs/reference/design/domain-model.md#what-the-core-and-the-caller-exchange)
//! draws the values that pass between the core and the caller.
//! [Glossary](https://github.com/photom/assaytrum/blob/main/docs/reference/glossary.md)
//! defines the words these docs use with a meaning of their own, such as
//! verifying caller, step and replay.
//!
//! | Tool | Works on |
//! |---|---|
//! | [`drive_check`], with a [`Resolver`] and a [`SuffixSource`] | A check, with the verifying caller's resolver and suffix source |
//! | [`drive_signing`], with a [`Signer`] | A signing, with the signing caller's signer |
//! | [`io::read_message`], [`io::write_trace`] | A check, with a standard blocking reader and writer |
//! | [`io::read_message_to_sign`], [`io::write_signing_trace`] | A signing, with a standard blocking reader and writer |
//! | [`AuthenticationResults`] | Authentication-Results header fields, written from results or read from upstream |
//! | [`Canonicalizer`] | A body, outside any check or signing |
//! | [`sort_trace`], [`Event`] | Trace bytes |
//! | [`Snapshot`], [`SnapshotResolver`], [`PastedRecords`] | DNS answers kept for replay |
//! | [`MemorySigner`] | Keys held in memory |
//! | [`lookup_form`] | The caller's own domain names, before it compares them with those of a check |
//!
//! # How to read an entry
//!
//! The doc comment of a function or method says what it does, which states
//! accept it when its type has states, and the meaning and form of each
//! parameter. A table then gives its validation rules, with these columns:
//!
//! | Column | Content |
//! |---|---|
//! | ID | `VAL-` and three digits, unique across the crate |
//! | Input | The parameter or the state that the rule reads |
//! | Rule | The condition that must hold |
//! | Error code | The code that a broken rule gives, linked to its variant, or "Not an error" and what happens instead |
//! | Requirement | The requirement or the section of a specification behind the rule |
//! | Scenario | The test: an `API-` scenario with the rule's number, or a scenario in another file |
//!
//! A function or method with no rule to check says so. IDs such as CHK-004
//! name [requirements](https://github.com/photom/assaytrum/blob/main/docs/reference/design/README.md#requirements),
//! and scenario IDs such as API-101 name the
//! [test scenarios](https://github.com/photom/assaytrum/blob/main/docs/testing/README.md).
//! The `API-` scenarios are in
//! [api.md](https://github.com/photom/assaytrum/blob/main/docs/testing/api.md).
//! Each field and variant names the requirements behind it in parentheses.
//!
//! # Conventions
//!
//! | Item | Convention |
//! |---|---|
//! | Rule order | A method checks its rules in the order its table lists them and gives the code of the first one broken |
//! | Strong types | A rule that a type already enforces, such as a 32-octet key or a `Kind` that exists only with `unstable-dkim2`, gets no row |
//! | Errors | A function that can fail returns `Result`, and its error type is an enum with one variant for each code |
//! | Panics | No function or method panics on any input (SAF-001, [ADR 0004](https://github.com/photom/assaytrum/blob/main/docs/adr/0004-no-input-makes-assaytrum-panic.md)), so no entry has a Panics section |
//! | Closures | No API takes a closure, a function pointer or a type bound on `Fn` ([ADR 0064](https://github.com/photom/assaytrum/blob/main/docs/adr/0064-rust-code-is-procedural-and-lints-types-and-size-limits-keep-it-efficient-and-reviewable.md)). A caller supplies behavior by implementing a trait |
//! | `unstable-dkim2` | APIs, fields and variants that say they are available with the feature exist only when it is on, and can change in any release (DK2-005) |
//!
//! # Types
//!
//! | Written in a signature | Meaning |
//! |---|---|
//! | `&[u8]` | Bytes the call borrows and doesn't keep past its return (STR-007). Any octet is allowed unless the parameter says otherwise |
//! | `Vec<u8>` | Bytes a value owns |
//! | `&str`, `String` | UTF-8 text, borrowed or owned |
//! | `&mut [u8]` | A buffer the call writes into, from its start |
//! | `u64`, `usize` | `usize` counts bytes in memory, and `u64` counts octets and positions in input |
//!
//! | Rule | Why |
//! |---|---|
//! | Plain data types have public fields | The caller reads each field by name |
//! | Types that assaytrum builds, such as results and requests, are `#[non_exhaustive]`, so the caller reads their fields and can't build them | A compatible release can add a field (STB-001) |
//! | Types that the caller builds, such as [`Envelope`], are `#[non_exhaustive]` and have a `new` function or implement `Default`. The caller starts from that value and sets the public fields | A compatible release can add a field with a default (STB-001) |
//! | Enums whose values a specification fixes, such as [`SpfOutcome`], are exhaustive. Reason enums and error enums are `#[non_exhaustive]` | STB-001 |
//! | An enum with a variant that exists only with `unstable-dkim2`, such as [`Kind`], is `#[non_exhaustive]` | Another crate in the build can turn the feature on, and a `match` without a wildcard arm would then stop compiling |
//! | Every public type implements `Debug`. Plain data types also implement `Clone`, `PartialEq` and `Eq` | Tests compare requests and results |
//! | Types that hold a private key implement neither `Debug` nor `Clone` | SEC-001, SEC-002 |
//!
//! [Concurrency](https://github.com/photom/assaytrum/blob/main/docs/reference/design/concurrency.md#send-and-sync)
//! gives which types are `Send` and `Sync`.
//!
//! # Errors
//!
//! | Where a failure comes from | What happens |
//! |---|---|
//! | The caller breaks a rule of an API | The call returns an error, and the value called stays as it was |
//! | The signer fails, or its signature is wrong | That signing stops, with a [`SignatureError`] in the results |
//! | The message, the envelope or a DNS record | The protocol's result, and a trace step |
//! | A limit on the work of a check or a signing | The protocol's error result, or a stopped signing, and a trace step that names the limit |
//! | The trace limit | The trace is cut short, and the results stay the same |
//! | The caller's reader or writer | An [`io::StreamError`] that names the stream |
//!
//! | Rule | Requirements |
//! |---|---|
//! | An error returned from a call never becomes a protocol result, and a protocol result never comes back as an error | CHK-004, INV-010 |
//! | A call that returns an error changes nothing in the value called | CHK-004, INV-003 |
//! | Input from a sender or a DNS publisher never gives a returned error. It gives a protocol result | GEN-005, SAF-001 |
//! | No error, in its text, its data or its `Debug` output, holds a byte of a private key | SEC-002, THR-012 |
//! | An error names input by its role and offset, such as the header field and the byte, and doesn't copy body content | PAR-001, TRC-010 |
//!
//! Each error type is a `#[non_exhaustive]` enum with one variant for each of
//! its codes, and its doc comment lists the codes with the APIs and rules
//! that give them. A variant's fields hold the data its code needs: the
//! limit, the offset, the line, the member, or the error underneath. Each
//! error type has a `code` method, which gives the code as text, such as
//! `check.out_of_order`. It implements `Display`, which writes English text
//! from the code and the data, and `std::error::Error`, whose `source` gives
//! the error that a variant carries.
//!
//! | Type | Returned by | Code prefix |
//! |---|---|---|
//! | [`CheckError`] | Every method of [`Check`] except [`Check::new`] | `check.` |
//! | [`CheckOptionsError`] | [`Check::new`] | `check_options.` |
//! | [`SigningError`] | Every method of [`Signing`] except [`Signing::new`] | `signing.` |
//! | [`SigningOptionsError`] | [`Signing::new`] | `signing_options.` |
//! | [`SignatureError`] | Held in [`SigningOutcome::Stopped`] in the results | `signature.` |
//! | [`TimeError`] | [`VerificationTime::from_unix_seconds`] | `time.` |
//! | [`LimitsError`] | [`Limits::validate`] and [`DocumentLimits::validate`], and inside the `LimitsInvalid` variant of every API that takes limits | `limits.` |
//! | [`HeaderFieldError`] | [`HeaderFieldOut::read_value`] | `header_field.` |
//! | [`DomainError`] | [`lookup_form`] | `domain.` |
//! | [`KeyError`] | The methods of [`MemorySigner`] that add a key | `key.` |
//! | [`TraceError`] | [`sort_trace`], [`Event::parse`] | `trace.` |
//! | [`CanonicalizerError`] | Every method of [`Canonicalizer`] | `canonicalizer.` |
//! | [`AuthResError`] | [`AuthservId::new`], [`AuthenticationResults::parse`], [`AuthenticationResults::carries_authserv_id`], [`AuthenticationResults::parse_version`] | `authres.` |
//! | [`DriveError`] | [`drive_check`], [`drive_signing`] | `driver.` |
//! | [`io::StreamError`] | [`io::read_message`], [`io::read_message_to_sign`], [`io::write_trace`], [`io::write_signing_trace`] | `stream.` |
//! | [`DocumentError`] | [`Snapshot::parse`], [`Snapshot::from_trace`], [`PastedRecords::parse`], [`DemoCase::parse`] | `document.` |
//!
//! [`SignerFailure`] is a struct. [`MemorySigner`] puts the code of a broken
//! rule, a `signer.` code, in its description.
//!
//! A code keeps its meaning in every compatible release, and such a release
//! can add codes and variants (STB-001). The codes of DKIM2 features
//! can change in any release while `unstable-dkim2` lasts (DK2-005). Error
//! codes are separate from trace codes, and the trace format's version
//! doesn't cover them.
//!
//! # Features
//!
//! | Feature | Default | Turns on |
//! |---|---|---|
//! | `unstable-dkim2` | Off | DKIM2 verification and signing, P-384, ML-DSA-44, the DKIM2 mode of the canonicalizer, and the `dkim2` method of Authentication-Results (DK2-001, DK2-005) |

// No file in this crate can allow or expect clippy::disallowed_methods
// (ADR 0064). Integration tests and benchmarks are crates of their own, and
// each forbids the lint itself. assaytrum-wasm can't forbid it, because the
// macros of wasm-bindgen emit #[allow(clippy::all)] on imported functions,
// which a forbidden lint rejects.
#![forbid(clippy::disallowed_methods)]

// The tests count the allocations of their own thread (STEP-003).
#[cfg(test)]
#[global_allocator]
static ALLOCATOR: assaytrum_test_alloc::Counting = assaytrum_test_alloc::Counting;

mod address;
mod authres;
mod base64;
mod canonical;
mod canonicalizer;
mod check;
mod crypto;
mod dkim;
#[cfg(feature = "unstable-dkim2")]
mod dkim2;
mod dmarc;
mod dns;
mod driver;
#[cfg(test)]
mod end_to_end;
mod event;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzz;
mod header;
mod idna;
pub mod io;
mod ip;
mod json;
mod keys;
mod limits;
mod parse;
#[cfg(test)]
mod random;
mod render;
mod sign;
mod signing;
mod snapshot;
mod spf;
mod suffix;
mod tags;
mod time;
mod trace;
mod write_once;

pub use address::Domain;
pub use authres::{AuthResError, AuthenticationResults, AuthservId, MethodResult, Property};
pub use canonicalizer::{
    Canonicalizer, CanonicalizerError, CanonicalizerMode, Finish, Progress, Rebuild,
};
pub use check::{
    Check, CheckError, CheckOptions, CheckOptionsError, CheckResults, DkimSource, DmarcMode,
    DmarcSource, Envelope, EnvelopeField, ExpectedInput, Kind, Request, SpfSource, TraceRead,
    Waiting,
};
pub use dkim::signing::options::{CanonAlgorithm, DkimCanonicalization, DkimSigning};
pub use dkim::{DkimFieldCheck, DkimKeyCheck};
pub use dkim::{DkimKeyRecord, DkimOutcome, DkimReason, DkimResult, DkimResults};
pub use dmarc::{
    Alignment, AlignmentMode, AlignmentStatus, DmarcOutcome, DmarcReason, DmarcResult, FromThreat,
    NotApplied, PolicyTag, PolicyTagName, PublishedPolicy, TestModeTag,
};
pub use dns::{Answer, Question, QuestionId, QuestionType, Record};
pub use driver::{
    DriveError, NoSuffixSource, Resolver, Signer, SuffixSource, drive_check, drive_signing,
};
pub use header::{FieldForm, HeaderFieldError, HeaderFieldOut, LeadingSpace, LineBreak};
pub use idna::public::{DomainError, lookup_form};
pub use keys::{KeyError, MemorySigner, RandomFailure, RandomSource, RsaPrimeWidth};
pub use limits::{DocumentLimits, HeaderLimit, Limit, Limits, LimitsError};
pub use parse::ParseError;
pub use sign::{
    SignaturePlace, Signing, SigningError, SigningOptions, SigningOptionsError, SigningOutcome,
    SigningResults, SigningWaiting,
};
pub use signing::error::SignatureError;
pub use signing::{
    Algorithm, RequestId, Signature, SignerFailure, SignerStatement, SigningKind, SigningRequest,
};
pub use snapshot::{
    DemoCase, DocumentError, LineEndings, PastedRecords, Snapshot, SnapshotResolver,
};
pub use spf::{SpfIdentity, SpfOutcome, SpfReason, SpfResult};
pub use suffix::{SuffixAnswer, SuffixQuestion};
pub use time::{TimeError, VerificationTime};
pub use trace::{Data, Event, EventKind, Level, Param, Parties, Place, Position};
pub use trace::{TraceError, Value, Version, sort_trace};

#[cfg(feature = "unstable-dkim2")]
pub use dkim2::signing::options::{
    BodyRevision, Dkim2Flags, Dkim2Signer, Dkim2Signing, EarlierLines, FieldRevision, Revision,
};
#[cfg(feature = "unstable-dkim2")]
pub use dkim2::{Dkim2NullRecipe, Dkim2Reason, Dkim2Result, Dkim2State};
#[cfg(feature = "unstable-dkim2")]
pub use sign::{EarlierBody, RevisionError};

#[cfg(test)]
mod tests {
    #[cfg(feature = "unstable-dkim2")]
    use crate::Dkim2Result;
    use crate::{
        Answer, Canonicalizer, Check, CheckOptions, CheckResults, DkimResult, DkimResults,
        DkimSigning, DmarcResult, DocumentLimits, Envelope, Event, Kind, Limits, MemorySigner,
        PastedRecords, Position, Question, Signature, Signing, SigningOptions, SigningOutcome,
        SigningRequest, SigningResults, Snapshot, SnapshotResolver, SpfResult, SuffixAnswer,
        SuffixQuestion, VerificationTime, drive_check, drive_signing,
    };

    /// Compiles only for a type that threads can both move and share.
    fn send_and_sync<T: Send + Sync>() {}

    /// Compiles only for a value that a thread can move to another one.
    fn send<T: Send>(_: &T) {}

    /// The rows of the table in concurrency.md, in its order.
    #[test]
    fn run_035_public_types_are_send_and_sync() {
        send_and_sync::<Check>();
        send_and_sync::<Signing>();

        send_and_sync::<CheckOptions>();
        send_and_sync::<SigningOptions>();
        send_and_sync::<Limits>();
        send_and_sync::<Envelope>();
        send_and_sync::<VerificationTime>();

        send_and_sync::<Question>();
        send_and_sync::<Answer>();
        send_and_sync::<SuffixQuestion>();
        send_and_sync::<SuffixAnswer>();
        send_and_sync::<SigningRequest>();
        send_and_sync::<Signature>();

        send_and_sync::<CheckResults>();
        send_and_sync::<SpfResult>();
        send_and_sync::<DkimResults>();
        send_and_sync::<DkimResult>();
        #[cfg(feature = "unstable-dkim2")]
        send_and_sync::<Dkim2Result>();
        send_and_sync::<DmarcResult>();
        send_and_sync::<SigningResults>();
        send_and_sync::<SigningOutcome>();

        send_and_sync::<Position>();
        send_and_sync::<Event>();
        send_and_sync::<Canonicalizer>();
        send_and_sync::<Snapshot>();
        send_and_sync::<SnapshotResolver>();
        send_and_sync::<MemorySigner>();

        let time = VerificationTime::from_unix_seconds(0).unwrap();
        let mut check = Check::new(CheckOptions::new(vec![Kind::Dkim], time)).unwrap();
        let records = PastedRecords::parse("", &DocumentLimits::default()).unwrap();
        let resolver = SnapshotResolver::new(records);
        send(&drive_check(&mut check, &resolver, Some(&resolver), 1));
        let mut signer = MemorySigner::new();
        let statement = signer.add_ed25519_key(&[7; 32]).unwrap();
        let mut options = SigningOptions::new(time);
        let signing = DkimSigning::new("void.test".to_owned(), b"sel".to_vec(), statement);
        options.dkim.push(signing);
        let mut signing = Signing::new(options).unwrap();
        send(&drive_signing(&mut signing, &signer, 1));
    }
}
