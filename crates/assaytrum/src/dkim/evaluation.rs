//! The DKIM evaluation of one message (DKV-001, DKV-004). It reads each DKIM-Signature field of
//! the header section, up to `dkim_signature_count`, runs its tag, field and time checks, and
//! gives the result of each signature that fails them. The others wait for their key, with one
//! question for each key name (DNS-007), and for the body. The steps go under the `dkim` slot.

use super::body_steps::{record_body_hash, record_l_tag};
use super::codes::DkimCode;
use super::field::{Field, check_field};
use super::header_hash::{Signature as Signed, hash_input};
use super::header_steps::{record_from_not_oversigned, record_header_hash};
use super::key_lookup::{Checked, KeyLookup, look_up_key};
use super::key_steps::Unverified;
use super::lookup_steps::record_key_lookup;
use super::result::HEADER_HASH;
use super::result::{
    Properties, UNREAD, field_failed, key_failed, over_limit, properties, record_signature,
    signature_checked,
};
use super::steps::{Read, count, keyword, record_fields, record_tags, record_times, step, written};
use super::time::check_times;
use super::values::{Decimal, decode_values};
use super::verify::{BodyHash, SignatureOutcome, Verification, verify_signature};
use super::verify_steps::record_verification;
use crate::canonical::body::BodyMode;
use crate::canonical::pipeline::{BodyPipeline, Form, FormId, Forms, Output, PipelineEnd};
use crate::crypto::{Digest, HashAlgorithm, HashState};
use crate::dns::codes::Lookup;
use crate::header::section::{HeaderLine, HeaderSection, LineKind};
use crate::tags::canon::Algorithm;
use crate::tags::number::Number;
use crate::tags::{Grammar, Tag, TagList};
use crate::trace::recorder::Recorder;
use crate::{DkimFieldCheck, DkimResult, DkimResults, HeaderLimit, Limits, VerificationTime};

/// The position of the `dkim` slot under the root.
const SLOT: u64 = 3;

/// The name of the field that holds a DKIM signature (RFC 6376 §3.5), which compares without
/// regard to case.
const FIELD_NAME: &[u8] = b"DKIM-Signature";

/// The cites of `dkim.verify`.
const VERIFY_CITES: &[&str] = &["RFC 6376 §6"];

/// The grammar of every DKIM-Signature field. A field that holds UTF-8 is itself an
/// internationalized header field (RFC 6532 §3), so its values may hold UTF-8 as RFC 8616 §5
/// allows; a field that holds none reads the same under either grammar.
const GRAMMAR: Grammar = Grammar::DkimUtf8;

/// A signature that passed its field and time checks, which waits for its key and the body.
struct Pending {
    /// Its position, `[3,k]`.
    position: Vec<u64>,
    /// Its line among the lines of the header section.
    line: usize,
    /// The field value, which the ranges of `field` index.
    text: Vec<u8>,
    /// The checked field.
    field: Field,
    /// Its `b=` tag, whose value the header hash input leaves out (RFC 6376 §3.7).
    b_tag: Tag,
    /// The tags its result shows.
    shown: Properties,
    /// Its key question, by its place in the questions of the evaluation.
    question: usize,
    /// Its body form in the pipeline of the evaluation.
    form: FormId,
    /// Its key.
    key: Key,
}

/// The key of a waiting signature.
enum Key {
    /// Its key question has no answer yet.
    Asking,
    /// The lookup found a record that passed its key checks.
    Found(KeyLookup),
}

/// One key question (DNS-007).
struct Question {
    /// The key name, in lookup form.
    name: String,
    /// Whether its answer came.
    answered: bool,
}

/// The body, which hashes as it arrives, once for each form the waiting signatures need
/// (STR-010).
enum Body {
    /// Chunks pass through the pipeline, and each form's output goes to its hash.
    Reading {
        pipeline: BodyPipeline,
        /// One SHA-256 state for each form, by its place.
        hashes: Vec<HashState>,
    },
    /// The body ended.
    Ended {
        /// The end of the pipeline, with the places and canonical length of each form.
        end: PipelineEnd,
        /// The digest of each form, by its place.
        digests: Vec<Digest>,
    },
    /// Only while the body moves from reading to ended.
    Moving,
}

/// Where one signature stands.
enum Signature {
    /// Decided before its key question.
    Done(Box<DkimResult>),
    /// Waits for its key and the body.
    Waiting(Box<Pending>),
}

/// The DKIM evaluation of a message from its first state, in which it waits
/// for the end of the header section (ADR 0101).
pub(crate) enum Dkim {
    /// The header section hasn't ended.
    Header,
    /// The evaluation runs, or has its results.
    Running(Box<Evaluation>),
}

impl Dkim {
    /// Starts the evaluation once the header section ends, as [`Evaluation::start`] does.
    pub(crate) fn start(
        &mut self,
        header: (&[u8], &HeaderSection),
        header_limit: Option<HeaderLimit>,
        context: (&Limits, VerificationTime, bool),
        recorder: &mut Recorder,
    ) {
        if let Dkim::Header = self {
            let evaluation = Evaluation::start(header, header_limit, context, recorder);
            *self = Dkim::Running(Box::new(evaluation));
        }
    }

    /// The key names that the signatures ask about and that have no answer.
    pub(crate) fn questions(&self) -> Vec<&str> {
        match self {
            Dkim::Header => Vec::new(),
            Dkim::Running(evaluation) => evaluation.questions(),
        }
    }

    /// Takes `lookup`, the answer to the key question `name`, as [`Evaluation::answer`] does,
    /// with the header section that the check lends.
    pub(crate) fn answer(
        &mut self,
        name: &str,
        lookup: &Lookup<'_>,
        (header, limits): ((&[u8], &HeaderSection), &Limits),
        recorder: &mut Recorder,
    ) {
        if let Dkim::Running(evaluation) = self {
            evaluation.answer(name, lookup, (header, limits), recorder);
        }
    }

    /// Takes the next chunk of the body.
    pub(crate) fn body(&mut self, chunk: &[u8]) {
        if let Dkim::Running(evaluation) = self {
            evaluation.body(chunk);
        }
    }

    /// Ends the body, as [`Evaluation::end_body`] does, with the header section that the check
    /// lends.
    pub(crate) fn end_body(&mut self, header: (&[u8], &HeaderSection), recorder: &mut Recorder) {
        if let Dkim::Running(evaluation) = self {
            evaluation.end_body(header, recorder);
        }
    }

    /// The results, once every signature has one.
    pub(crate) fn results(&self) -> Option<DkimResults> {
        match self {
            Dkim::Header => None,
            Dkim::Running(evaluation) => evaluation.results(),
        }
    }
}

/// The DKIM evaluation of one message.
pub(crate) struct Evaluation {
    /// Each DKIM-Signature field, in header order.
    signatures: Vec<Signature>,
    /// The distinct key names, in the order the signatures first need them.
    questions: Vec<Question>,
    /// The header limit that stopped DKIM before any signature (SAF-002).
    stopped: Option<HeaderLimit>,
    /// The body.
    body: Body,
}

impl Evaluation {
    /// Starts the evaluation of `input`, the header section that `section` splits, with
    /// `header_limit`, the header limit that stopped the splitter, if one did (SAF-002), under
    /// `limits`, at `time`, with time checks on or off. It records `dkim.verify`, and the steps
    /// of each field up to its key question.
    pub(crate) fn start(
        (input, section): (&[u8], &HeaderSection),
        header_limit: Option<HeaderLimit>,
        (limits, time, time_checks): (&Limits, VerificationTime, bool),
        recorder: &mut Recorder,
    ) -> Evaluation {
        let mut signatures = Vec::new();
        let mut questions = Vec::new();
        let mut forms = Forms::new();
        // The body steps need the places only when the trace records (TRC-010).
        let place_count = match recorder.records() {
            true => usize::try_from(limits.trace_place_count).ok(),
            false => None,
        };
        if let Some(limit) = header_limit {
            if recorder.records() {
                let params = [("limit", keyword(limit.name()))];
                let outcome = Some("permerror");
                let verify = step(
                    &[SLOT],
                    &DkimCode::Verify,
                    outcome,
                    &params,
                    VERIFY_CITES,
                    true,
                );
                recorder.record(&verify);
            }
            return Evaluation {
                signatures,
                questions,
                stopped: header_limit,
                body: reading(&forms, place_count),
            };
        }
        let mut fields = 0;
        for (index, line) in section.lines.iter().enumerate() {
            let Some(value) = signature_value(input, line) else {
                continue;
            };
            fields += 1;
            let position = vec![SLOT, fields];
            let signature = if fields > u64::from(limits.dkim_signature_count) {
                let result = over_limit(&position);
                record_signature(recorder, &result);
                Signature::Done(Box::new(result))
            } else {
                let time = (time, time_checks);
                let open = (&mut questions, &mut forms, &mut *recorder);
                Evaluation::read((value, index), position, time, open)
            };
            signatures.push(signature);
        }
        let params = [("signatures", count(signatures.len()))];
        let verify = step(
            &[SLOT],
            &DkimCode::Verify,
            Some("checked"),
            &params,
            VERIFY_CITES,
            true,
        );
        recorder.record(&verify);
        Evaluation {
            signatures,
            questions,
            stopped: None,
            body: reading(&forms, place_count),
        }
    }

    /// The key names, in lookup form, that the signatures ask about and that have no answer
    /// yet, each once (DNS-007).
    pub(crate) fn questions(&self) -> Vec<&str> {
        let mut open = Vec::new();
        for question in &self.questions {
            if !question.answered {
                open.push(question.name.as_str());
            }
        }
        open
    }

    /// Takes `lookup`, the answer to the key question `name`, under `limits` (DNS-007). Each
    /// signature that asks about it gets its key lookup and the steps of `dkim.key`. One with
    /// no key gets its result and no hash step (RFC 6376 §6.1.2); one with a key waits for the
    /// body, or gets checked against `header`, the header section that the evaluation started
    /// with, once the body has ended. An answer to a name that wasn't asked, or that has its
    /// answer, changes nothing.
    pub(crate) fn answer(
        &mut self,
        name: &str,
        lookup: &Lookup<'_>,
        (header, limits): ((&[u8], &HeaderSection), &Limits),
        recorder: &mut Recorder,
    ) {
        let Some(place) = self.open_question(name) else {
            return;
        };
        for signature in &mut self.signatures {
            let Signature::Waiting(pending) = signature else {
                continue;
            };
            if pending.question != place {
                continue;
            }
            let found = look_up_key(lookup, &pending.field, limits);
            record_key_lookup(
                recorder,
                &pending.position,
                (&pending.field, lookup),
                &found,
            );
            match key_failed(&pending.shown, &pending.position, &found) {
                Some(result) => {
                    record_signature(recorder, &result);
                    *signature = Signature::Done(Box::new(result));
                }
                None => pending.key = Key::Found(found),
            }
        }
        self.check_ready(header, recorder);
    }

    /// Takes the next chunk of the body.
    pub(crate) fn body(&mut self, chunk: &[u8]) {
        let Body::Reading { pipeline, hashes } = &mut self.body else {
            return;
        };
        let mut pass = pipeline.pass(chunk);
        while let Some(output) = pass.output() {
            hash(hashes, &output);
        }
    }

    /// Ends the body: each form's hash takes what the pipeline held back, and finishes. Each
    /// signature that has its key then gets checked against `header`, the header section that
    /// the evaluation started with.
    pub(crate) fn end_body(&mut self, header: (&[u8], &HeaderSection), recorder: &mut Recorder) {
        self.body = match core::mem::replace(&mut self.body, Body::Moving) {
            Body::Reading {
                pipeline,
                mut hashes,
            } => {
                let mut end = pipeline.finish();
                while let Some(output) = end.drain() {
                    hash(&mut hashes, &output);
                }
                let mut digests = Vec::with_capacity(hashes.len());
                for state in hashes {
                    digests.push(state.finish());
                }
                Body::Ended { end, digests }
            }
            other => other,
        };
        self.check_ready(header, recorder);
    }

    /// Checks each signature that has its key against `header`, the header section that the
    /// check lends (ADR 0101), once the body has ended, and records its result (RFC 6376
    /// §6.1.3).
    fn check_ready(&mut self, header: (&[u8], &HeaderSection), recorder: &mut Recorder) {
        let Body::Ended { end, digests } = &self.body else {
            return;
        };
        for signature in &mut self.signatures {
            let Signature::Waiting(pending) = signature else {
                continue;
            };
            let Key::Found(found) = &pending.key else {
                continue;
            };
            let result = match check(pending, found, (header, end, digests), recorder) {
                Some(result) => result,
                // No input gets here; the signature fails as one that didn't verify, so the
                // evaluation still finishes.
                None => unchecked(pending, found, recorder),
            };
            record_signature(recorder, &result);
            *signature = Signature::Done(Box::new(result));
        }
    }

    /// The results, once no signature waits.
    pub(crate) fn results(&self) -> Option<DkimResults> {
        let mut signatures = Vec::with_capacity(self.signatures.len());
        for signature in &self.signatures {
            match signature {
                Signature::Done(result) => signatures.push(DkimResult::clone(result)),
                Signature::Waiting(_) => return None,
            }
        }
        Some(DkimResults {
            signatures,
            stopped: self.stopped,
        })
    }

    /// Reads the field at `position`, on the line at `index`, whose value `text` starts at
    /// `base` in the raw field. It records the steps up to the key question, and gives where the
    /// signature stands. The time checks run at `time`, when `time_checks` is on (TIM-002,
    /// TIM-005). A signature that waits gets its place among `questions` and `forms`.
    fn read(
        ((text, base), index): ((&[u8], usize), usize),
        position: Vec<u64>,
        (time, time_checks): (VerificationTime, bool),
        (questions, forms, recorder): (&mut Vec<Question>, &mut Forms, &mut Recorder),
    ) -> Signature {
        let list = match TagList::parse(text, GRAMMAR) {
            Ok(list) => list,
            Err(error) => {
                record_tags(recorder, &position, (text, base), Read::List(&error));
                return failed(recorder, (UNREAD, &position), DkimFieldCheck::Syntax);
            }
        };
        let shown = properties(text, &list, GRAMMAR);
        let values = match decode_values(text, &list, GRAMMAR) {
            Ok(values) => values,
            Err(error) => {
                record_tags(
                    recorder,
                    &position,
                    (text, base),
                    Read::Tags(&list, Some(&error)),
                );
                return failed(recorder, (shown, &position), DkimFieldCheck::Syntax);
            }
        };
        record_tags(recorder, &position, (text, base), Read::Tags(&list, None));
        let field = match check_field(text, values) {
            Ok(field) => field,
            Err(failure) => {
                record_fields(recorder, &position, (text, base), Some(&failure));
                return failed(recorder, (shown, &position), failure.check());
            }
        };
        record_fields(recorder, &position, (text, base), None);
        let times = check_times(&field, time, time_checks);
        record_times(recorder, &position, text, &times);
        if let Some(check) = times.failure() {
            return failed(recorder, (shown, &position), check);
        }
        // The field check required `b=`, so the tag is there.
        let Some(b_tag) = b_tag(&list, text).cloned() else {
            return failed(recorder, (shown, &position), DkimFieldCheck::MissingTag);
        };
        let question = Evaluation::question(questions, &field.key_name);
        let form = forms.add(form(&field));
        Signature::Waiting(Box::new(Pending {
            position,
            line: index,
            text: text.to_vec(),
            field,
            shown,
            question,
            form,
            key: Key::Asking,
            b_tag,
        }))
    }

    /// The place among `questions` of the key question for `key_name`, which it adds the first
    /// time (DNS-007). Key names compare without regard to ASCII case (ADS-003, RFC 4343).
    fn question(questions: &mut Vec<Question>, key_name: &str) -> usize {
        for (place, asked) in questions.iter().enumerate() {
            if asked.name.eq_ignore_ascii_case(key_name) {
                return place;
            }
        }
        questions.push(Question {
            name: key_name.to_owned(),
            answered: false,
        });
        questions.len() - 1
    }

    /// The place of the key question `name` while it has no answer, which it marks answered.
    /// Names compare without regard to ASCII case (ADS-003, RFC 4343).
    fn open_question(&mut self, name: &str) -> Option<usize> {
        for (place, question) in self.questions.iter_mut().enumerate() {
            if !question.answered && question.name.eq_ignore_ascii_case(name) {
                question.answered = true;
                return Some(place);
            }
        }
        None
    }
}

/// A body that starts reading through a pipeline of `forms`, which keeps `place_count` places
/// when given, with a SHA-256 state for each form (RFC 6376 §3.7).
fn reading(forms: &Forms, place_count: Option<usize>) -> Body {
    let pipeline = match place_count {
        Some(count) => BodyPipeline::with_place_count(forms, count),
        None => BodyPipeline::new(forms),
    };
    let mut hashes = Vec::with_capacity(forms.len());
    for _ in 0..forms.len() {
        hashes.push(HashState::new(HashAlgorithm::Sha256));
    }
    Body::Reading { pipeline, hashes }
}

/// Adds `output` to the hash of its form.
fn hash(hashes: &mut [HashState], output: &Output<'_>) {
    if let Some(state) = hashes.get_mut(output.form.place()) {
        state.update(output.bytes);
    }
}

/// The result of the signature `pending`, whose key lookup `found` found a key, against
/// `header` and the body that `end` ended, with the digest of each form. It records the header
/// hash, the body hash, the signature check, and the cautions of a signature that passed.
/// `None` only when these inputs disagree with each other, which the evaluation doesn't let
/// happen: the header section and its lines come from one split, the signature's line is a
/// DKIM-Signature field whose `b=` the field check required, its form is a form of the pipeline,
/// and `found` holds a record that passed its key checks.
fn check(
    pending: &Pending,
    found: &KeyLookup,
    ((input, section), end, digests): ((&[u8], &HeaderSection), &PipelineEnd, &[Digest]),
    recorder: &mut Recorder,
) -> Option<DkimResult> {
    let (field, text, position) = (&pending.field, &pending.text, &pending.position);
    let mut names = Vec::with_capacity(field.headers.len());
    for range in &field.headers {
        names.push(written(text, range));
    }
    let signed = Signed {
        line: pending.line,
        names: &names,
        b_tag: &pending.b_tag,
        header: field.canonicalization.header,
    };
    let mut hashed = Vec::new();
    let picks = hash_input(input, &section.lines, &signed, &mut hashed)?;
    // The field check lets only `rsa-sha256` and `ed25519-sha256` through (DKV-002), so both
    // hashes are SHA-256.
    let mut state = HashState::new(HashAlgorithm::Sha256);
    state.update(&hashed);
    let digest: [u8; 32] = state.finish().as_bytes().try_into().ok()?;
    let computed: [u8; 32] = digests
        .get(pending.form.place())?
        .as_bytes()
        .try_into()
        .ok()?;
    let canonical_len = end.canonical_len(pending.form)?;
    let body = match computed.as_slice() == field.body_hash.octets.as_slice() {
        true => BodyHash::Matched,
        false => BodyHash::Mismatched,
    };
    let checked = verify_signature(found, body, &digest, &field.signature)?;
    let lines = (input, section.lines.as_slice());
    let header_hash = (position.as_slice(), HEADER_HASH);
    record_header_hash(
        recorder,
        header_hash,
        lines,
        (&signed, &picks),
        (&hashed, &digest),
    );
    if let Some(facts) = end.facts(pending.form) {
        let read = (facts, canonical_len);
        record_body_hash(recorder, position, (text, field), read, (&computed, body));
    }
    record_verification(recorder, position, (text, field), found, &checked);
    if let SignatureOutcome::Verified { .. } = checked.outcome {
        record_from_not_oversigned(recorder, header_hash, (&signed, &picks));
        record_l_tag(recorder, position, (field, canonical_len));
    }
    let unsigned = unsigned_body(field, canonical_len);
    let shown = pending.shown.clone();
    Some(signature_checked(
        shown,
        position,
        (found, &checked),
        unsigned,
    ))
}

/// The result of the signature `pending`, whose key lookup `found` found a key, when `check`
/// couldn't check it: PERMFAIL, as a signature that didn't verify (RFC 6376 §6.1.3), with
/// `dkim.verification` for the first record that passed its key checks, which the reason names.
/// No record gets a verdict, so the result lists no record that passed.
fn unchecked(pending: &Pending, found: &KeyLookup, recorder: &mut Recorder) -> DkimResult {
    let checked = Verification {
        verdicts: Vec::new(),
        outcome: SignatureOutcome::Failed {
            index: first_passed(found),
            why: Unverified::Signature,
        },
    };
    let read = (pending.text.as_slice(), &pending.field);
    record_verification(recorder, &pending.position, read, found, &checked);
    let shown = pending.shown.clone();
    signature_checked(shown, &pending.position, (found, &checked), None)
}

/// The place of the first record of `found` that passed its key checks; 0 when none did,
/// which a found key rules out.
fn first_passed(found: &KeyLookup) -> usize {
    if let KeyLookup::Records(records) = found {
        for (index, answered) in records.iter().enumerate() {
            if let Checked::Passed(..) = answered.checked {
                return index;
            }
        }
    }
    0
}

/// The `b=` tag of `list`, a tag list of `text`.
fn b_tag<'a>(list: &'a TagList, text: &[u8]) -> Option<&'a Tag> {
    for tag in list.tags() {
        if text.get(tag.name.clone()) == Some(b"b".as_slice()) {
            return Some(tag);
        }
    }
    None
}

/// The canonical octets after the `l=` cut of `field`, out of `canonical_len`, when it has
/// `l=`: none when `l=` covers the body (DKV-006).
fn unsigned_body(field: &Field, canonical_len: u64) -> Option<u64> {
    let length = field.length.as_ref()?;
    let unsigned = match length.value {
        Number::Finite(octets) => canonical_len.saturating_sub(octets),
        Number::Infinite => 0,
    };
    Some(unsigned)
}

/// The body form of `field`: its body canonicalization, and the canonical octets that `l=`
/// covers, every octet when it has none or one too large for 64 bits, which exceeds any body
/// (RFC 6376 §3.4, §3.5).
fn form(field: &Field) -> Form {
    let mode = match field.canonicalization.body {
        Algorithm::Simple => BodyMode::Simple,
        Algorithm::Relaxed => BodyMode::Relaxed,
    };
    let length = match &field.length {
        Some(Decimal {
            value: Number::Finite(octets),
            ..
        }) => Some(*octets),
        Some(_) | None => None,
    };
    Form { mode, length }
}

/// The value of the field on `line` of `input`, and where it starts in the raw field, when the
/// line is a DKIM-Signature field.
fn signature_value<'a>(input: &'a [u8], line: &HeaderLine) -> Option<(&'a [u8], usize)> {
    let LineKind::Field { name, value } = &line.kind else {
        return None;
    };
    let name = input.get(name.clone())?;
    if !name.eq_ignore_ascii_case(FIELD_NAME) {
        return None;
    }
    let text = input.get(value.clone())?;
    Some((text, value.start.saturating_sub(line.raw.start)))
}

/// The result of the signature at `position`, with the tags `shown`, that failed `check` before
/// its key question, which it records.
fn failed(
    recorder: &mut Recorder,
    (shown, position): (Properties, &[u64]),
    check: DkimFieldCheck,
) -> Signature {
    let result = field_failed(shown, position, check);
    record_signature(recorder, &result);
    Signature::Done(Box::new(result))
}

#[cfg(test)]
mod tests {
    use super::{Body, Evaluation, Key, Signature};
    use crate::crypto::{HashAlgorithm, HashState, rsa};
    use crate::dkim::header_hash::tests::RFC_8463;
    use crate::dkim::key_lookup::LookupOutcome;
    use crate::dkim::lookup_steps::tests::{Events, at, holds, records, rsa_record};
    use crate::dns::codes::Lookup;
    use crate::header::section::split;
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};
    use crate::{
        Answer, DkimFieldCheck, DkimOutcome, DkimReason, HeaderLimit, Level, Limits, Position,
        VerificationTime,
    };

    /// The tags of an `rsa-sha256` signature that passes every field check.
    const RSA: &str = "v=1; a=rsa-sha256; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj";

    /// The verification time of the tests.
    const NOW: u64 = 1_700_000_000;

    /// A header section with one From field and a DKIM-Signature field for each of `tags`.
    fn header(tags: &[&str]) -> String {
        let mut text = String::from("From: a@void.test\r\n");
        for each in tags {
            text.push_str(&format!("DKIM-Signature: {each}\r\n"));
        }
        text.push_str("\r\n");
        text
    }

    /// Starts the evaluation of `text` at `level` under `limits`, with time checks on and the
    /// header limit `stopped`, and gives it with the recorder that holds its steps.
    fn begin(
        text: &str,
        (level, limits): (Level, &Limits),
        stopped: Option<HeaderLimit>,
    ) -> (Evaluation, Recorder) {
        let section = split(text.as_bytes());
        let time = VerificationTime::from_unix_seconds(NOW).unwrap();
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let evaluation = Evaluation::start(
            (text.as_bytes(), &section),
            stopped,
            (limits, time, true),
            &mut recorder,
        );
        (evaluation, recorder)
    }

    /// The events that `recorder` holds, once it finishes.
    fn events(mut recorder: Recorder) -> Events {
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let length = recorder.read(&mut buffer);
        let mut events = Vec::new();
        for (offset, event) in split_records(&buffer[..length]).unwrap() {
            let position = event_position(event, offset, 16).unwrap().path;
            events.push((position, String::from_utf8(event.to_vec()).unwrap()));
        }
        events
    }

    /// Starts the evaluation of `text` as [`begin`] does, and gives it with its events.
    fn start(
        text: &str,
        (level, limits): (Level, &Limits),
        stopped: Option<HeaderLimit>,
    ) -> (Evaluation, Events) {
        let (evaluation, recorder) = begin(text, (level, limits), stopped);
        (evaluation, events(recorder))
    }

    /// Starts the evaluation of `tags` at the full level with the default limits.
    fn full(tags: &[&str]) -> (Evaluation, Events) {
        start(&header(tags), (Level::Full, &Limits::default()), None)
    }

    /// TRC-012, RFC 6376 §6.1: a field that passes its checks gets `dkim.verify`, `dkim.tags`
    /// and `dkim.fields`, no time step without `t=` or `x=`, and waits for its key question,
    /// which names the key in lookup form (the start of STEP-100).
    #[test]
    fn step_100_a_field_that_waits_for_its_key() {
        let (evaluation, events) = full(&[RSA]);
        let verify = r#""code":"dkim.verify","outcome":"checked","params":{"signatures":1},"cite":["RFC 6376 §6"]"#;
        holds(&events, &[3], &[verify]);
        holds(
            &events,
            &[3, 1, 1],
            &[r#""code":"dkim.tags","outcome":"parsed""#],
        );
        holds(
            &events,
            &[3, 1, 2],
            &[r#""code":"dkim.fields","outcome":"passed""#],
        );
        for left in [[3_u64, 1, 3], [3, 1, 4]] {
            assert!(at(&events, &left).is_none(), "{left:?}: {events:?}");
        }
        assert!(at(&events, &[3, 1]).is_none(), "{events:?}");
        assert_eq!(evaluation.questions(), ["sel._domainkey.void.test"]);
        assert_eq!(evaluation.results(), None);
    }

    /// TIM-002, RFC 6376 §6.1.1: a field whose tags, field checks or time checks fail gets its
    /// result and `dkim.signature` at once, asks no key question, and its step names the check
    /// (STEP-102, STEP-104 and STEP-105).
    #[test]
    fn step_102_104_105_fields_that_fail_before_the_key() {
        let expired = format!("{RSA}; x={}", NOW - 86_400);
        let twice = RSA.replace("d=void.test", "d=void.test; d=void.test");
        let no_bh = RSA.replace(" bh=YWJj;", "");
        // The second `d=` of `twice` starts at octet 48 of the raw field, which the name and
        // the colon start.
        let duplicate = r#""outcome":"permfail","params":{"rule":"duplicate","tag":{"text":"d","from":["sender"]},"offset":48}"#;
        let failed = r#""outcome":"permfail""#;
        let cases = [
            (expired.as_str(), DkimFieldCheck::Expired, 3, failed),
            (twice.as_str(), DkimFieldCheck::Syntax, 1, duplicate),
            (no_bh.as_str(), DkimFieldCheck::MissingTag, 2, failed),
        ];
        for (tags, check, child, expected) in cases {
            let (evaluation, events) = full(&[tags]);
            let step = [3, 1, child];
            holds(&events, &step, &[expected]);
            let signature = r#""code":"dkim.signature","outcome":"permfail""#;
            holds(&events, &[3, 1], &[signature]);
            assert!(at(&events, &[3, 1, 5]).is_none(), "{events:?}");
            assert!(evaluation.questions().is_empty());
            let results = evaluation.results().unwrap();
            let result = &results.signatures[0];
            assert_eq!(result.outcome, DkimOutcome::Permfail);
            let step = Position {
                path: step.to_vec(),
            };
            assert_eq!(result.reason, DkimReason::Field { check, step });
        }
    }

    /// DKV-004, SAF-002: the fields after `dkim_signature_count` get PERMFAIL that names the
    /// limit, with nothing under their step, while the first waits for its key (STEP-106).
    #[test]
    fn step_106_a_field_after_the_limit() {
        let limits = Limits {
            dkim_signature_count: 1,
            ..Limits::default()
        };
        let other = RSA.replace("s=sel", "s=other");
        let text = header(&[RSA, &other]);
        let (evaluation, events) = start(&text, (Level::Full, &limits), None);
        holds(&events, &[3], &[r#""params":{"signatures":2}"#]);
        let limited = r#""code":"dkim.signature","outcome":"permfail","params":{"limit":"dkim_signature_count"}"#;
        holds(&events, &[3, 2], &[limited]);
        assert!(at(&events, &[3, 2, 1]).is_none(), "{events:?}");
        assert_eq!(evaluation.questions(), ["sel._domainkey.void.test"]);
        assert_eq!(evaluation.results(), None);
    }

    /// SAF-002: a header limit that stopped the splitter gives `dkim.verify` the outcome
    /// `permerror` with the limit, no signature step, and results with no signature (STEP-107).
    #[test]
    fn step_107_a_header_limit_stops_dkim() {
        let stopped = Some(HeaderLimit::HeaderFieldCount);
        let text = header(&[RSA]);
        let (evaluation, events) = start(&text, (Level::Full, &Limits::default()), stopped);
        let verify =
            r#""code":"dkim.verify","outcome":"permerror","params":{"limit":"header_field_count"}"#;
        holds(&events, &[3], &[verify]);
        assert!(at(&events, &[3, 1]).is_none(), "{events:?}");
        assert!(evaluation.questions().is_empty());
        let results = evaluation.results().unwrap();
        assert!(results.signatures.is_empty());
        assert_eq!(results.stopped, stopped);
    }

    /// DNS-007, ADS-003: two signatures with the same `s=` and `d=` share one key question, also
    /// when the case of `s=` differs, and another selector asks its own; field names compare
    /// without regard to case (the evaluation part of RUN-009).
    #[test]
    fn run_009_signatures_share_a_key_question() {
        let again = RSA.replace("h=from", "h=from:to");
        let other = RSA.replace("s=sel", "s=other");
        let upper = RSA.replace("s=sel", "s=SEL");
        let mut text = header(&[RSA, &again, &upper]);
        // The empty line that ends the header section goes after the third field.
        text.truncate(text.len() - 2);
        text.push_str(&format!("dkim-signature: {other}\r\n\r\n"));
        let (evaluation, events) = start(&text, (Level::Full, &Limits::default()), None);
        holds(&events, &[3], &[r#""params":{"signatures":4}"#]);
        let names = ["sel._domainkey.void.test", "other._domainkey.void.test"];
        assert_eq!(evaluation.questions(), names);
        let mut places = Vec::new();
        for signature in &evaluation.signatures {
            if let Signature::Waiting(pending) = signature {
                places.push(pending.question);
            }
        }
        assert_eq!(places, [0, 0, 0, 1]);
    }

    /// RFC 6532 §3, RFC 8616 §5: a field that holds UTF-8 is read with the grammar of
    /// internationalized header fields, with no input that says so (VER-023).
    #[test]
    fn ver_023_a_field_with_utf_8() {
        let tags = RSA.replace("d=void.test", "d=例え.test; i=@例え.test");
        let (evaluation, events) = full(&[&tags]);
        holds(&events, &[3, 1, 1], &[r#""outcome":"parsed""#]);
        holds(&events, &[3, 1, 2], &[r#""outcome":"passed""#]);
        assert_eq!(evaluation.questions(), ["sel._domainkey.xn--r8jz45g.test"]);
    }

    /// TRC-004: the summary keeps `dkim.verify` and the result of a signature that failed, and
    /// none of the steps of one that waits.
    #[test]
    fn the_summary_keeps_the_results() {
        let no_bh = RSA.replace(" bh=YWJj;", "");
        let text = header(&[RSA, &no_bh]);
        let (_, events) = start(&text, (Level::Summary, &Limits::default()), None);
        for kept in [&[3_u64][..], &[3, 2], &[3, 2, 2]] {
            assert!(at(&events, kept).is_some(), "{kept:?}: {events:?}");
        }
        for left in [&[3_u64, 1][..], &[3, 1, 1], &[3, 1, 2]] {
            assert!(at(&events, left).is_none(), "{left:?}: {events:?}");
        }
    }

    /// Answers the key question `name` of `evaluation`, whose header section is `text`, with
    /// `answer`, under the default limits.
    fn answer(
        evaluation: &mut Evaluation,
        text: &str,
        (name, answer): (&str, &Answer),
        recorder: &mut Recorder,
    ) {
        let lookup = Lookup::Answer(answer);
        let section = split(text.as_bytes());
        let header = (text.as_bytes(), &section);
        evaluation.answer(name, &lookup, (header, &Limits::default()), recorder);
    }

    /// Ends the body of `evaluation`, whose header section is `text`.
    fn end_the_body(evaluation: &mut Evaluation, text: &str, recorder: &mut Recorder) {
        let section = split(text.as_bytes());
        evaluation.end_body((text.as_bytes(), &section), recorder);
    }

    /// TRC-008, RFC 6376 §6.1.2: a signature whose key lookup gives no key gets `dkim.key` and
    /// its result, PERMFAIL with no record and TEMPFAIL when the question failed, and no hash
    /// step (STEP-116).
    #[test]
    fn step_116_a_signature_that_stops_at_its_key() {
        let missing = Answer::NameNotFound;
        let failed = Answer::TemporaryFailure(Some(b"timeout".to_vec()));
        let cases = [
            (&missing, "no_key", "permfail"),
            (&failed, "tempfail", "tempfail"),
        ];
        for (given, key, outcome) in cases {
            let text = header(&[RSA]);
            let (mut evaluation, mut recorder) =
                begin(&text, (Level::Full, &Limits::default()), None);
            answer(
                &mut evaluation,
                &text,
                ("sel._domainkey.void.test", given),
                &mut recorder,
            );
            let events = events(recorder);
            let key = format!(r#""code":"dkim.key","outcome":"{key}""#);
            holds(&events, &[3, 1, 5], &[&key]);
            holds(&events, &[3, 1, 5, 1], &[r#""code":"dns.txt""#]);
            let signature = format!(r#""code":"dkim.signature","outcome":"{outcome}""#);
            holds(&events, &[3, 1], &[&signature]);
            for left in [[3_u64, 1, 6], [3, 1, 7], [3, 1, 8]] {
                assert!(at(&events, &left).is_none(), "{left:?}: {events:?}");
            }
            assert!(evaluation.questions().is_empty());
            assert!(evaluation.results().is_some());
        }
    }

    /// DNS-007: one answer serves every signature that asks about its key name, and a key that
    /// passes its key checks leaves them waiting for the body; the question is no longer open,
    /// and an answer to a name never asked changes nothing (the evaluation part of RUN-009).
    #[test]
    fn run_009_one_answer_for_two_signatures() {
        let again = RSA.replace("h=from", "h=from:to");
        let other = RSA.replace("s=sel", "s=other");
        let text = header(&[RSA, &again, &other]);
        let (mut evaluation, mut recorder) = begin(&text, (Level::Full, &Limits::default()), None);
        let key = records(&[&rsa_record(0xc0)]);
        // DNS names compare without regard to case, so an answer under any case reaches the
        // question.
        let name = "SEL._domainkey.Void.TEST";
        answer(&mut evaluation, &text, (name, &key), &mut recorder);
        let never = ("never.asked.test", &key);
        answer(&mut evaluation, &text, never, &mut recorder);
        let events = events(recorder);
        for signature in [1_u64, 2] {
            let found = r#""code":"dkim.key","outcome":"found""#;
            holds(&events, &[3, signature, 5], &[found]);
        }
        assert!(at(&events, &[3, 3, 5]).is_none(), "{events:?}");
        assert_eq!(evaluation.questions(), ["other._domainkey.void.test"]);
        let mut found = 0;
        for signature in &evaluation.signatures {
            if let Signature::Waiting(pending) = signature
                && let Key::Found(lookup) = &pending.key
            {
                assert_eq!(lookup.outcome(), LookupOutcome::Found);
                found += 1;
            }
        }
        assert_eq!(found, 2);
        assert_eq!(evaluation.results(), None);
    }

    /// STR-010, RFC 6376 §3.4.5: the body passes once through one canonicalizer for each form
    /// that the waiting signatures need, and each form gets the SHA-256 of its canonical body
    /// (VER-024).
    #[test]
    fn ver_024_one_body_hash_for_each_form() {
        let relaxed = format!("{RSA}; c=relaxed/relaxed");
        let simple = format!("{RSA}; c=simple/simple");
        let again = relaxed.replace("h=from", "h=from:to");
        let text = header(&[&relaxed, &again, &simple]);
        let (mut evaluation, _) = start(&text, (Level::Full, &Limits::default()), None);
        let body = b" C \r\nD \t E\r\n\r\n\r\n";
        for chunk in body.chunks(1) {
            evaluation.body(chunk);
        }
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        end_the_body(&mut evaluation, &text, &mut recorder);
        let Body::Ended { end, digests } = &evaluation.body else {
            panic!("the body hasn't ended");
        };
        // Each signature reads the canonical length of its own form.
        let mut lengths = Vec::new();
        for signature in &evaluation.signatures {
            if let Signature::Waiting(pending) = signature {
                lengths.push(end.canonical_len(pending.form));
            }
        }
        assert_eq!(lengths, [Some(9), Some(9), Some(12)]);
        let mut expected = Vec::new();
        for canonical in [&b" C\r\nD E\r\n"[..], b" C \r\nD \t E\r\n"] {
            let mut state = HashState::new(HashAlgorithm::Sha256);
            state.update(canonical);
            expected.push(state.finish());
        }
        assert_eq!(digests, &expected);
    }

    /// The body of RFC 8463 Appendix A.3, whose last line a blank line follows.
    const RFC_8463_BODY: &str =
        "Hi.\r\n\r\nWe lost the game.  Are you hungry yet?\r\n\r\nJoe.\r\n\r\n";

    /// Verifies the message of RFC 8463 Appendix A.3 at the full level, as [`rfc_8463_at`] does.
    fn rfc_8463(header: &str, body: &str, answers_first: bool) -> (Evaluation, Events) {
        rfc_8463_at(Level::Full, (header, body), answers_first)
    }

    /// Verifies the message of RFC 8463 Appendix A.3 at `level`, whose header section is
    /// `header`, with `body` and the key records of A.2, answered before the body when
    /// `answers_first`, and gives the evaluation with its events in the order they came.
    fn rfc_8463_at(
        level: Level,
        (header, body): (&str, &str),
        answers_first: bool,
    ) -> (Evaluation, Events) {
        let text = format!("{header}\r\n");
        let (mut evaluation, mut recorder) = begin(&text, (level, &Limits::default()), None);
        if answers_first {
            rfc_8463_keys(&mut evaluation, &text, &mut recorder);
        }
        for chunk in body.as_bytes().chunks(7) {
            evaluation.body(chunk);
        }
        end_the_body(&mut evaluation, &text, &mut recorder);
        if !answers_first {
            rfc_8463_keys(&mut evaluation, &text, &mut recorder);
        }
        (evaluation, events(recorder))
    }

    /// Answers the two key questions of RFC 8463 Appendix A.3, whose header section is `text`,
    /// with the records of A.2.
    fn rfc_8463_keys(evaluation: &mut Evaluation, text: &str, recorder: &mut Recorder) {
        let ed25519 = "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
        let rsa = format!("v=DKIM1; k=rsa; p={}", rsa::tests::RFC_8463);
        let brisbane = "brisbane._domainkey.football.example.com";
        answer(evaluation, text, (brisbane, &records(&[ed25519])), recorder);
        let test = "test._domainkey.football.example.com";
        answer(evaluation, text, (test, &records(&[&rsa])), recorder);
    }

    /// DKV-001, DKV-010, RFC 8463 Appendix A: both signatures of the published message pass,
    /// whether the keys come before the body or after it, and the 1,024-bit RSA key gets its
    /// caution (VER-025).
    #[test]
    fn ver_025_the_signatures_of_rfc_8463_pass() {
        let (evaluation, mut first) = rfc_8463(RFC_8463, RFC_8463_BODY, true);
        let (_, mut second) = rfc_8463(RFC_8463, RFC_8463_BODY, false);
        // At the full level, events come in the order of the answers and the body.
        first.sort();
        second.sort();
        assert_eq!(first, second);
        for signature in [1_u64, 2] {
            let success = r#""code":"dkim.signature","outcome":"success""#;
            holds(&first, &[3, signature], &[success]);
            holds(
                &first,
                &[3, signature, 6],
                &[r#""code":"dkim.header_hash""#],
            );
            holds(&first, &[3, signature, 7], &[r#""outcome":"match""#]);
            holds(&first, &[3, signature, 8], &[r#""outcome":"verified""#]);
        }
        holds(
            &first,
            &[3, 2, 8, 4],
            &[r#""code":"dkim.caution.short_key""#],
        );
        let results = evaluation.results().unwrap();
        for result in &results.signatures {
            assert_eq!(
                (result.outcome, &result.reason),
                (DkimOutcome::Success, &DkimReason::Verified)
            );
        }
        assert_eq!(results.signatures.len(), 2);
    }

    /// RFC 6376 §6.1.3, DKV-013: a changed body fails each signature at its body hash, with
    /// the hint, and no signature check follows (VER-025, and the evaluation part of VER-018).
    #[test]
    fn ver_025_a_changed_body() {
        let body = RFC_8463_BODY.replace("Joe.", "Jim.");
        let (evaluation, events) = rfc_8463(RFC_8463, &body, true);
        for signature in [1_u64, 2] {
            holds(&events, &[3, signature, 7], &[r#""outcome":"mismatch""#]);
            holds(
                &events,
                &[3, signature, 7, 9],
                &[r#""code":"dkim.hint.body_changed""#],
            );
            assert!(at(&events, &[3, signature, 8]).is_none(), "{events:?}");
            let step = Position {
                path: vec![3, signature, 7],
            };
            let index = usize::try_from(signature - 1).unwrap();
            let result = &evaluation.results().unwrap().signatures[index];
            assert_eq!(result.reason, DkimReason::BodyHash { step });
        }
    }

    /// RFC 6376 §6.1.3, DKV-012: a changed Subject leaves the body hash matching and fails the
    /// signature, with what that shows and the hint about mailing lists (VER-025, and the
    /// evaluation part of STEP-035).
    #[test]
    fn ver_025_a_changed_subject() {
        let header = RFC_8463.replace("Subject: Is dinner", "Subject: [list] Is dinner");
        let (evaluation, events) = rfc_8463(&header, RFC_8463_BODY, true);
        for signature in [1_u64, 2] {
            holds(&events, &[3, signature, 7], &[r#""outcome":"match""#]);
            holds(&events, &[3, signature, 8], &[r#""outcome":"failed""#]);
            holds(
                &events,
                &[3, signature, 8, 1],
                &[r#""code":"dkim.header_changed""#],
            );
            let fields = r#""code":"dkim.hint.list_header_change","params":{"fields":["subject"]}"#;
            holds(&events, &[3, signature, 8, 2], &[fields]);
            let step = Position {
                path: vec![3, signature, 8],
            };
            let index = usize::try_from(signature - 1).unwrap();
            let result = &evaluation.results().unwrap().signatures[index];
            assert_eq!(result.reason, DkimReason::Signature { step });
        }
    }

    /// RFC 6376 §6.1.3: a signature that the evaluation couldn't check, which no input reaches,
    /// still gets PERMFAIL as one that didn't verify, with the step its reason names, so the
    /// results come.
    #[test]
    fn a_signature_that_cant_be_checked_still_fails() {
        let text = header(&[RSA]);
        let (mut evaluation, mut recorder) = begin(&text, (Level::Full, &Limits::default()), None);
        let key = records(&[&rsa_record(0xc0)]);
        answer(
            &mut evaluation,
            &text,
            ("sel._domainkey.void.test", &key),
            &mut recorder,
        );
        let Some(Signature::Waiting(pending)) = evaluation.signatures.first() else {
            panic!("the signature doesn't wait");
        };
        let Key::Found(found) = &pending.key else {
            panic!("the key wasn't found");
        };
        let result = super::unchecked(pending, found, &mut recorder);
        assert_eq!(result.outcome, DkimOutcome::Permfail);
        let step = Position {
            path: vec![3, 1, 8],
        };
        assert_eq!(result.reason, DkimReason::Signature { step });
        let events = events(recorder);
        let verification =
            r#""code":"dkim.verification","outcome":"failed","params":{"key":[3,1,5,2]}"#;
        holds(&events, &[3, 1, 8], &[verification]);
    }

    /// The positions of `events`, in their order.
    fn positions(events: &Events) -> Vec<Vec<u64>> {
        let mut list = Vec::new();
        for (position, _) in events {
            list.push(position.clone());
        }
        list
    }

    /// TRC-004, RFC 6376 §6.1.3: at the summary level, a signature whose body hash didn't match
    /// keeps the top step, its signature step and its body hash step, and leaves out the key
    /// lookup and the header hash, which the full level holds (STEP-001 and STEP-002).
    #[test]
    fn step_001_002_the_summary_of_a_body_hash_mismatch() {
        let body = RFC_8463_BODY.replace("Joe.", "Jim.");
        // The message of RFC 8463 Appendix A.3 with its Ed25519 signature alone.
        let (ed25519, rest) = RFC_8463
            .split_once("DKIM-Signature: v=1; a=rsa-sha256")
            .unwrap();
        let (_, fields) = rest.split_once("From: ").unwrap();
        let only = format!("{ed25519}From: {fields}");
        let (_, summary) = rfc_8463_at(Level::Summary, (&only, &body), true);
        // The root event comes first in every trace.
        let kept = [vec![], vec![3], vec![3, 1], vec![3, 1, 7]];
        assert_eq!(positions(&summary), kept, "{summary:?}");
        holds(
            &summary,
            &[3, 1],
            &[r#""code":"dkim.signature","outcome":"permfail""#],
        );
        holds(
            &summary,
            &[3, 1, 7],
            &[r#""code":"dkim.body_hash","outcome":"mismatch""#],
        );
        let (_, full) = rfc_8463_at(Level::Full, (&only, &body), true);
        let steps = [
            (&[3_u64, 1, 5][..], "dkim.key"),
            (&[3, 1, 5, 1], "dns.txt"),
            (&[3, 1, 6], "dkim.header_hash"),
            (&[3, 1, 7], "dkim.body_hash"),
        ];
        for (step, code) in steps {
            holds(&full, step, &[&format!(r#""code":"{code}""#)]);
        }
    }

    /// TRC-004, DKV-010, RFC 6376 §6.1.3: the summary of a message whose signatures pass keeps
    /// each signature step and its signature check, and the caution of the 1,024-bit RSA key, in
    /// position order (STEP-117).
    #[test]
    fn step_117_the_summary_of_two_passes() {
        let (_, summary) = rfc_8463_at(Level::Summary, (RFC_8463, RFC_8463_BODY), true);
        let kept = [
            vec![],
            vec![3],
            vec![3, 1],
            vec![3, 1, 8],
            vec![3, 2],
            vec![3, 2, 8],
            vec![3, 2, 8, 4],
        ];
        assert_eq!(positions(&summary), kept, "{summary:?}");
    }

    /// TRC-004, REC-050, RFC 6376 §6.1.2: the summary of a signature whose key name doesn't exist
    /// keeps the key lookup and the DNS answer that decided it (STEP-118).
    #[test]
    fn step_118_the_summary_of_a_missing_key() {
        let text = header(&[RSA]);
        let (mut evaluation, mut recorder) =
            begin(&text, (Level::Summary, &Limits::default()), None);
        let name = "sel._domainkey.void.test";
        answer(
            &mut evaluation,
            &text,
            (name, &Answer::NameNotFound),
            &mut recorder,
        );
        end_the_body(&mut evaluation, &text, &mut recorder);
        let summary = events(recorder);
        let kept = [vec![], vec![3], vec![3, 1], vec![3, 1, 5], vec![3, 1, 5, 1]];
        assert_eq!(positions(&summary), kept, "{summary:?}");
        holds(&summary, &[3, 1, 5], &[r#""outcome":"no_key""#]);
        holds(&summary, &[3, 1, 5, 1], &[r#""outcome":"nxdomain""#]);
    }
}
