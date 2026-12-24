//! Checks of whole messages from the envelope to the results, for the scenarios in which a message
//! is verified. A signing of this crate writes the DKIM2 messages.

mod cases;
mod dkim;
#[cfg(feature = "unstable-dkim2")]
mod dkim2;
mod dmarc;
mod properties;
mod spf;
mod trace;

use crate::{
    Algorithm, Answer, Check, CheckOptions, CheckResults, DocumentLimits, Envelope, Kind, Level,
    MemorySigner, Question, RandomFailure, RandomSource, Record, Request, Signing, SigningOptions,
    SigningOutcome, SigningResults, VerificationTime, base64, sort_trace,
};

/// The results of a check of `kinds` over `message` at the full trace level, and its sorted trace.
/// Only the names of `answers` exist.
fn check(kinds: Vec<Kind>, message: &[u8], answers: &[(&str, Answer)]) -> (CheckResults, String) {
    let mut options = options(kinds);
    options.trace_level = Level::Full;
    finished(started(options, message), answers)
}

/// The results of `check` once it has the `answers`, and its sorted trace.
fn finished(mut check: Check, answers: &[(&str, Answer)]) -> (CheckResults, String) {
    answer(&mut check, answers, false);
    let results = check.take_results().unwrap();
    let trace = sort_trace(&read_trace(&mut check), &DocumentLimits::default()).unwrap();
    (results, String::from_utf8(trace).unwrap())
}

/// The options of a check of `kinds` at the time of the signatures of this module.
fn options(kinds: Vec<Kind>) -> CheckOptions {
    CheckOptions::new(kinds, VerificationTime::from_unix_seconds(1_000).unwrap())
}

/// A check with `options` that has `message` after the envelope of [`enveloped`], and no answer
/// yet.
fn started(options: CheckOptions, message: &[u8]) -> Check {
    let mut check = enveloped(options);
    check.whole_message(message).unwrap();
    check
}

/// A check with `options` of a message from `<a@void.test>` to `<b@next.test>`, which 192.0.2.1
/// sends.
fn enveloped(options: CheckOptions) -> Check {
    enveloped_from(options, "<a@void.test>")
}

/// The check of [`enveloped`] with `mail_from` for MAIL FROM.
fn enveloped_from(options: CheckOptions, mail_from: &str) -> Check {
    let mut check = Check::new(options).unwrap();
    let envelope = Envelope {
        client_ip: Some("192.0.2.1".parse().unwrap()),
        helo: Some(b"mx.void.test".to_vec()),
        mail_from: Some(mail_from.as_bytes().to_vec()),
        rcpt_to: vec![b"<b@next.test>".to_vec()],
    };
    check.envelope(envelope).unwrap();
    check
}

/// Answers the questions of `check` from `answers` until it has no more, and gives them as it
/// asked them. When several wait, the last one gets its answer first if `reversed` says so.
fn answer(check: &mut Check, answers: &[(&str, Answer)], reversed: bool) -> Vec<Question> {
    let mut asked = Vec::new();
    loop {
        let mut requests = check.take_requests();
        if requests.is_empty() {
            return asked;
        }
        if reversed {
            requests.reverse();
        }
        for request in requests {
            let Request::Question(question) = request else {
                panic!("a public suffix question");
            };
            let answer = answer_to(&question.name, answers);
            check.answer(question.id, answer).unwrap();
            asked.push(question);
        }
    }
}

/// The octets of the trace that `check` has now.
fn read_trace(check: &mut Check) -> Vec<u8> {
    let (mut trace, mut buffer) = (Vec::new(), [0; 4_096]);
    loop {
        let read = check.read_trace(&mut buffer).unwrap();
        if read.written == 0 {
            return trace;
        }
        trace.extend_from_slice(&buffer[..read.written]);
    }
}

/// The answer that `answers` has for `name`, or that the name doesn't exist.
fn answer_to(name: &[u8], answers: &[(&str, Answer)]) -> Answer {
    for (known, answer) in answers {
        if name == known.as_bytes() {
            return answer.clone();
        }
    }
    Answer::NameNotFound
}

/// An answer of one TXT record that holds `text` for each entry of `records`.
fn txt(records: &[&str]) -> Answer {
    let mut answer = Vec::new();
    for record in records {
        let mut strings = Vec::new();
        for string in record.as_bytes().chunks(255) {
            strings.push(string.to_vec());
        }
        answer.push(Record::Txt(strings));
    }
    Answer::Records(answer)
}

/// `octets` in base64.
fn encoded(octets: &[u8]) -> String {
    let mut text = Vec::new();
    base64::encode(octets, &mut text);
    String::from_utf8(text).unwrap()
}

/// The events of `trace` with the code `code`, in the order of the trace.
fn events<'t>(trace: &'t str, code: &str) -> Vec<&'t str> {
    let member = format!("\"code\":\"{code}\"");
    let mut found = Vec::new();
    for event in trace.split('\x1e') {
        if event.contains(&member) {
            found.push(event);
        }
    }
    found
}

/// A source that gives the same value each time, which is fit for tests alone.
struct Fixed;

impl RandomSource for Fixed {
    fn fill(&self, value: &mut [u8; 32]) -> Result<(), RandomFailure> {
        *value = [1; 32];
        Ok(())
    }
}

/// The results of a signing with `options` over `message`, whose hashes `keys` signs.
fn sign(keys: &MemorySigner, options: SigningOptions, message: &str) -> SigningResults {
    let mut signing = Signing::new(options).unwrap();
    signing.whole_message(message.as_bytes()).unwrap();
    for request in signing.take_requests() {
        // RSA blinding takes its values from the source of `keys` (SGN-005).
        let random = match request.statement.algorithm {
            #[cfg(feature = "unstable-dkim2")]
            Algorithm::Mldsa44 => Some(&[1; 32]),
            #[cfg(feature = "unstable-dkim2")]
            Algorithm::Nistp384Sha384 => None,
            Algorithm::RsaSha256 | Algorithm::Ed25519Sha256 => None,
        };
        let answer = keys.sign_now(&request, random);
        signing.answer(request.id, answer).unwrap();
    }
    signing.take_results().unwrap()
}

/// `message` below the fields that `outcome` holds.
fn below(outcome: &SigningOutcome, message: &str) -> Vec<u8> {
    let SigningOutcome::Written(fields) = outcome else {
        panic!("{outcome:?}");
    };
    let mut signed = Vec::new();
    for field in fields {
        signed.extend_from_slice(field.name().as_bytes());
        signed.push(b':');
        signed.extend_from_slice(field.value());
        signed.extend_from_slice(b"\r\n");
    }
    signed.extend_from_slice(message.as_bytes());
    signed
}
