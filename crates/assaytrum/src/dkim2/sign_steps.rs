//! The trace steps of DKIM2 signing: `dkim2.sign` at `[7]`, and the places of the steps below it
//! (TRC-002, ADR 0118,
//! [Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#dkim2-signing)).

use super::bodies::Bodies;
use super::body_steps::record_body_hash;
use super::codes::{Dkim2Code, FROM_CALLER, FROM_SENDER, count, data, keyword, step};
use super::digests::Section;
use super::hashes::Computed;
use super::header_sets::HeaderSet;
use super::header_steps::record_header_hash;
use super::key::Algorithm;
use super::recipe::{BrokenStep, Recipes};
use super::recipe_steps::record_recipes;
use super::signing::fields::Numbers;
use super::signing::{Answered, Checked, SignerTags};
use crate::trace::recorder::Recorder;
use crate::{HeaderFieldOut, Signature, SignatureError, SignerFailure, Value};

/// The trace slot of DKIM2 signing.
const SLOT: u64 = 7;

/// `dkim2.fields` of the message to sign, `dkim2.custody` and `dkim2.from` with the new signature,
/// `dkim2.instance` of the highest Message-Instance of the message, `dkim2.sign.instance`, and
/// `dkim2.sign.signature`
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim2-signing-tree)).
pub(crate) const FIELDS: [u64; 2] = [SLOT, 1];
pub(crate) const CUSTODY: [u64; 2] = [SLOT, 2];
pub(crate) const FROM: [u64; 2] = [SLOT, 3];
pub(crate) const INSTANCE: [u64; 2] = [SLOT, 4];
pub(crate) const NEW_INSTANCE: [u64; 2] = [SLOT, 5];
const NEW_SIGNATURE: [u64; 2] = [SLOT, 6];

/// The cites of `dkim2.sign.instance`.
const NEW_INSTANCE_CITES: [&str; 2] = [
    "draft-ietf-dkim-dkim2-spec-12 §9",
    "draft-ietf-dkim-dkim2-spec-12 §12.1",
];

/// The cites of `dkim2.sign.signature`.
const NEW_SIGNATURE_CITES: [&str; 2] = [
    "draft-ietf-dkim-dkim2-spec-12 §10",
    "draft-ietf-dkim-dkim2-spec-12 §12.8",
];

/// Records `dkim2.sign` for DKIM2 signing with `signers` signers, which `stopped` stopped if it
/// is given. It names the limit of an error that comes from one.
pub(crate) fn record_sign(
    recorder: &mut Recorder,
    signers: usize,
    stopped: Option<&SignatureError>,
) {
    if !recorder.records() {
        return;
    }
    let mut params = vec![("signers", count(signers))];
    let outcome = match stopped {
        None => "written",
        Some(error) => {
            params.push(("error", keyword(error.code())));
            match error {
                SignatureError::HeaderLimit(limit) => params.push(("limit", keyword(limit.name()))),
                SignatureError::Limit(limit) => params.push(("limit", keyword(limit.name()))),
                SignatureError::SignerFailed { .. }
                | SignatureError::WrongSize { .. }
                | SignatureError::NotVerified { .. }
                | SignatureError::FromCount { .. }
                | SignatureError::FirstLineFolded
                | SignatureError::ExplodedFirstSignature
                | SignatureError::RevisionMismatch
                | SignatureError::Dkim2FieldsInvalid { .. }
                | SignatureError::CustodyBroken { .. }
                | SignatureError::FromNotAuthentic { .. }
                | SignatureError::FromUnchanged { .. } => {}
            }
            "stopped"
        }
    };
    let (code, cites) = (&Dkim2Code::Sign, ["draft-ietf-dkim-dkim2-spec-12 §12"]);
    let sign = step(&[SLOT], code, Some(outcome), &params, &cites, true);
    recorder.record(&sign);
}

/// Records the hashes `digests` that a new Message-Instance has, as children of its
/// `dkim2.sign.instance`: those of the message to sign, with the header section `section`, whose
/// fields are `set`, and `bodies`.
pub(crate) fn record_new_hashes(
    recorder: &mut Recorder,
    section: Section<'_>,
    (set, digests): (&HeaderSet<'_>, &Computed),
    bodies: &Bodies,
) {
    let place = (NEW_INSTANCE.as_slice(), false);
    record_header_hash(recorder, place, section, (set, FROM_SENDER), digests);
    if let Some(sent) = &digests.body {
        record_body_hash(recorder, place, sent, bodies.facts());
    }
}

/// Records `recipes`, those of a new Message-Instance as the revision describes them, as children
/// of its `dkim2.sign.instance`, with the notes of `bodies`. `broken` is the `c` step that went past
/// the end, if any. It stops signing, so it is on the decided path.
pub(crate) fn record_new_recipes(
    recorder: &mut Recorder,
    recipes: &Recipes,
    broken: Option<BrokenStep>,
    bodies: &Bodies,
) {
    if !recorder.records() {
        return;
    }
    let mut notes = Vec::with_capacity(bodies.notes.len());
    for (_, note) in &bodies.notes {
        notes.push(*note);
    }
    let recipes = (0, recipes, FROM_CALLER);
    let ran = (broken, Some(notes.as_slice()));
    record_recipes(recorder, (&NEW_INSTANCE, true), recipes, ran);
}

/// Records `dkim2.sign.instance` for the new Message-Instance numbered `number`, with `field`, the
/// field that signing writes, or `None` when it stopped. `decided` says whether the step is on the
/// decided path.
pub(crate) fn record_new_instance(
    recorder: &mut Recorder,
    (number, decided): (u64, bool),
    field: Option<&HeaderFieldOut>,
) {
    if !recorder.records() {
        return;
    }
    let mut params = vec![("number", Value::Number(number.to_string()))];
    let outcome = match field {
        Some(field) => {
            params.push(("field", field_data(field)));
            "written"
        }
        None => "stopped",
    };
    let (code, cites) = (&Dkim2Code::SignInstance, &NEW_INSTANCE_CITES);
    let new = step(&NEW_INSTANCE, code, Some(outcome), &params, cites, decided);
    recorder.record(&new);
}

/// `field`, a field that signing writes, as a data value.
fn field_data(field: &HeaderFieldOut) -> Value {
    let bytes = [field.name().as_bytes(), b":", field.value()].concat();
    data(&bytes, FROM_CALLER)
}

/// Records `dkim2.sign.signature` for the new DKIM2-Signature with `numbers`, whose signing input
/// has the SHA-256 hash `hash`, after a `dkim2.sign.sig_set` for each signer that `checked` lists.
/// `answers` pairs each request with its answer in the order of `s=`, and `taken` holds the
/// signature that signing took from each, or the error. `field` is the field that signing writes, or
/// `None` when a signer stopped it. The first signer that did is on the decided path (SGN-004).
pub(crate) fn record_new_signature(
    recorder: &mut Recorder,
    (checked, numbers, hash): (&Checked, Numbers, &[u8; 32]),
    (answers, taken): (&[Answered<'_>], &[Result<&Signature, SignatureError>]),
    field: Option<&HeaderFieldOut>,
) {
    if !recorder.records() {
        return;
    }
    let mut signed = answers.iter().zip(taken);
    let (mut group, mut set, mut stopped) = (0, 0, None);
    for signers in &checked.groups {
        group += 1;
        for signer in signers {
            set += 1;
            let Some(((_, answer), taken)) = signed.next() else {
                return;
            };
            let decided = stopped.is_none() && taken.is_err();
            if decided {
                stopped = Some(set);
            }
            let source = (group, signer, checked.verify);
            record_sig_set(recorder, (set, decided), source, (answer, taken.is_ok()));
        }
    }
    let mut params = vec![
        ("number", Value::Number(numbers.sequence.to_string())),
        ("instance", Value::Number(numbers.instance.to_string())),
        ("domain", data(checked.tags.domain.as_bytes(), FROM_CALLER)),
        ("hash", Value::Hash(hash.to_vec())),
    ];
    if let Some(set) = stopped {
        params.push(("set", Value::Count(set)));
    }
    let outcome = match field {
        Some(field) => {
            params.push(("field", field_data(field)));
            "written"
        }
        None => "stopped",
    };
    let (code, cites) = (&Dkim2Code::SignSignature, &NEW_SIGNATURE_CITES);
    let new = step(&NEW_SIGNATURE, code, Some(outcome), &params, cites, true);
    recorder.record(&new);
}

/// Records the `dkim2.sign.sig_set` number `set` for `signer`, one of `group`, which gave `answer`.
/// `taken` says whether signing took its signature, and `verify` whether the signature had to
/// verify for that (SGN-006). The signer's description of a failure stays out (SEC-002).
fn record_sig_set(
    recorder: &mut Recorder,
    (set, decided): (u64, bool),
    (group, signer, verify): (u64, &SignerTags, bool),
    (answer, taken): (&Result<Signature, SignerFailure>, bool),
) {
    let mut params = vec![
        ("group", Value::Count(group)),
        ("selector", data(signer.selector.as_bytes(), FROM_CALLER)),
        ("algorithm", keyword(signer.algorithm.name())),
    ];
    let mut outcome = "failed";
    if let Ok(signature) = answer {
        let size = signature.bytes.len();
        params.push(("size", count(size)));
        params.push(("expected", count(signer.signature_size)));
        outcome = match (size == signer.signature_size, taken) {
            (false, _) => "wrong_size",
            (true, true) => "signed",
            (true, false) => "not_verified",
        };
        if verify && outcome != "wrong_size" {
            params.push(("verified", Value::Boolean(taken)));
        }
    }
    let cite = match signer.algorithm {
        Algorithm::RsaSha256 => "draft-ietf-dkim-dkim2-spec-12 §3.2",
        Algorithm::Ed25519Sha256 => "draft-ietf-dkim-dkim2-spec-12 §3.3",
        Algorithm::NistP384Sha384 => "draft-ietf-dkim-dkim2-spec-12 §3.4",
        Algorithm::MlDsa44 => "draft-ietf-dkim-dkim2-spec-12 §3.5",
    };
    let position = [NEW_SIGNATURE.as_slice(), &[set]].concat();
    let (code, cites) = (&Dkim2Code::SignSigSet, [cite]);
    let sig_set = step(&position, code, Some(outcome), &params, &cites, decided);
    recorder.record(&sig_set);
}

#[cfg(test)]
mod tests {
    use crate::base64::{decode, encode};
    use crate::crypto::rsa::tests::key;
    use crate::crypto::{ed25519, nistp384, sha256};
    use crate::dkim2::field_steps::tests::{Events, at, has, has_step, holds};
    use crate::dkim2::fields::set::tests::{instance, null_instance, section, signature};
    use crate::dkim2::from_check::tests::{PAST, two_versions};
    use crate::dkim2::signing::options::{
        BodyRevision, Dkim2Signer, Dkim2Signing, EarlierLines, FieldRevision, Revision,
    };
    use crate::trace::{event_position, split_records};
    use crate::{
        Algorithm, Level, Limits, Signature, SignerFailure, SignerStatement, Signing,
        SigningOptions, SigningOutcome, VerificationTime,
    };

    /// What a test signer answers.
    type Answer = Result<Signature, SignerFailure>;

    /// The From field of a message to sign.
    const FROM: &str = "From: a@void.test\r\n";

    /// DKIM2 signing for `domain` with one Ed25519 signer and an envelope from `mail_from` to
    /// `rcpt_to`.
    fn signing(domain: &str, mail_from: &str, rcpt_to: &str) -> Dkim2Signing {
        let statement = SignerStatement::new(Algorithm::Ed25519Sha256, vec![0; 32]);
        let signer = Dkim2Signer::new(b"sel".to_vec(), statement);
        let mut signing = Dkim2Signing::new(domain.to_owned(), vec![vec![signer]]);
        signing.mail_from = Some(mail_from.as_bytes().to_vec());
        signing.rcpt_to = vec![rcpt_to.as_bytes().to_vec()];
        signing
    }

    /// A signature of 64 octets, the size that an Ed25519 key gives.
    fn answered() -> Answer {
        Ok(Signature { bytes: vec![0; 64] })
    }

    /// The outcome of DKIM2 signing with `signing` under `limits` of the message with the header
    /// section `raw` and no body, and its steps at `level`. Each signer gives `answer`.
    fn signed(
        signing: Dkim2Signing,
        raw: &str,
        mode: (&Limits, Level),
        answer: &Answer,
    ) -> (SigningOutcome, Events) {
        signed_by(signing, raw, mode, core::slice::from_ref(answer))
    }

    /// What [`signed`] gives when the signers take turns through `answers`.
    fn signed_by(
        signing: Dkim2Signing,
        raw: &str,
        (limits, level): (&Limits, Level),
        answers: &[Answer],
    ) -> (SigningOutcome, Events) {
        let time = VerificationTime::from_unix_seconds(0).unwrap();
        let mut options = SigningOptions::new(time);
        options.dkim2 = Some(signing);
        options.limits = limits.clone();
        options.trace_level = level;
        let mut signing = Signing::new(options).unwrap();
        let message = [raw, "\r\n"].concat();
        signing.whole_message(message.as_bytes()).unwrap();
        let requests = signing.take_requests();
        for (request, answer) in requests.iter().zip(answers.iter().cycle()) {
            signing.answer(request.id, answer.clone()).unwrap();
        }
        let mut buffer = vec![0_u8; 1 << 16];
        let read = signing.read_trace(&mut buffer).unwrap();
        assert!(read.complete);
        let mut events = Vec::new();
        for (offset, event) in split_records(&buffer[..read.written]).unwrap() {
            let position = event_position(event, offset, 16).unwrap().path;
            events.push((position, String::from_utf8(event.to_vec()).unwrap()));
        }
        let outcome = signing.take_results().unwrap().dkim2.unwrap();
        (outcome, events)
    }

    /// The header section `raw` with the fields on top that `outcome` holds.
    fn with_fields(outcome: &SigningOutcome, raw: &str) -> String {
        let SigningOutcome::Written(fields) = outcome else {
            panic!("DKIM2 signing stopped: {outcome:?}");
        };
        let mut section = String::new();
        for field in fields {
            let value = String::from_utf8(field.value().to_vec()).unwrap();
            section.push_str(&format!("{}:{value}\r\n", field.name()));
        }
        section.push_str(raw);
        section
    }

    /// DKIM2 signing for `lists.test`, which got the message of `first`.
    fn later() -> Dkim2Signing {
        signing("lists.test", "<b@lists.test>", "<c@next.test>")
    }

    /// The header section of a message that DKIM2 signing for `void.test` signed for
    /// `<list@lists.test>`.
    fn first() -> String {
        let signing = signing("void.test", "<a@void.test>", "<list@lists.test>");
        let mode = (&Limits::default(), Level::Off);
        let (outcome, _) = signed(signing, FROM, mode, &answered());
        with_fields(&outcome, FROM)
    }

    /// DKIM2 signing for `void.test` with the Ed25519 signer `sel` in one group, and `two` and
    /// `three` in another.
    fn two_groups() -> Dkim2Signing {
        let mut signing = signing("void.test", "<a@void.test>", "<list@lists.test>");
        let mut group = Vec::new();
        for selector in ["two", "three"] {
            let statement = SignerStatement::new(Algorithm::Ed25519Sha256, vec![0; 32]);
            group.push(Dkim2Signer::new(selector.into(), statement));
        }
        signing.groups.push(group);
        signing
    }

    /// STEP-269, TRC-002, DK2-003, draft-12 §12, §14.2: a first signature, and a later one with
    /// the steps of the fields that the message has.
    #[test]
    fn step_269_dkim2_signing() {
        let limits = Limits::default();
        let (full, summary) = ((&limits, Level::Full), (&limits, Level::Summary));
        let (outcome, events) = signed(two_groups(), FROM, full, &answered());
        has(&events, &[7], ("dkim2.sign", "written"), r#"{"signers":3}"#);
        assert!(at(&events, &[7, 1]).is_none());
        let raw = with_fields(&outcome, FROM);
        let (outcome, events) = signed(later(), &raw, full, &answered());
        assert!(matches!(outcome, SigningOutcome::Written(_)));
        has(&events, &[7, 1], ("dkim2.fields", "valid"), "{}");
        let signature = r#""kind":"signature","number":"1""#;
        holds(&events, &[7, 1, 1], &[signature], &[]);
        let instance = r#""kind":"message_instance","number":"1""#;
        holds(&events, &[7, 1, 2], &[instance], &[]);
        assert!(at(&events, &[7, 1, 2, 1]).is_some());
        let (_, events) = signed(later(), &raw, summary, &answered());
        assert!(at(&events, &[7]).is_some());
        assert!(at(&events, &[7, 1]).is_none());
    }

    /// STEP-270, DK2-015, draft-12 §14.2: fields that break a rule stop signing, and an earlier
    /// null body recipe breaks none.
    #[test]
    fn step_270_the_fields_of_the_message() {
        let limits = Limits::default();
        let signing = signing("void.test", "<a@void.test>", "<c@next.test>");
        let raw = section(&[signature("2", "1"), instance("1")]);
        let summary = (&limits, Level::Summary);
        let (_, events) = signed(signing.clone(), &raw, summary, &answered());
        let error = r#"{"signers":1,"error":"signature.dkim2_fields_invalid"}"#;
        has(&events, &[7], ("dkim2.sign", "stopped"), error);
        let rule = r#""params":{"rule":"signature_missing","number":"1","draft_text""#;
        holds(&events, &[7, 1], &["dkim2.fields", "permerror", rule], &[]);
        let signatures = [signature("2", "2"), signature("1", "1")];
        let raw = section(&[signatures.concat(), null_instance("2"), instance("1")]);
        let (_, events) = signed(signing, &raw, (&limits, Level::Full), &answered());
        has(&events, &[7, 1], ("dkim2.fields", "valid"), "{}");
    }

    /// STEP-271, SAF-002, DK2-016, SEC-002: `dkim2.sign` names the limit of an error that has one,
    /// and leaves out the description of the signer.
    #[test]
    fn step_271_the_limit_of_an_error() {
        let first_signature = signing("void.test", "<a@void.test>", "<list@lists.test>");
        let failure = Err(SignerFailure {
            description: "HSM offline".to_owned(),
        });
        let one_field = Limits {
            header_field_count: 1,
            ..Limits::default()
        };
        let one_signature = Limits {
            dkim2_signature_count: 1,
            ..Limits::default()
        };
        let two = [FROM, "Subject: Hi\r\n"].concat();
        for (signing, raw, limits, answer, expected) in [
            (
                first_signature.clone(),
                two,
                one_field,
                answered(),
                r#""signature.header_limit","limit":"header_field_count""#,
            ),
            (
                later(),
                first(),
                one_signature,
                answered(),
                r#""signature.limit","limit":"dkim2_signature_count""#,
            ),
            (
                first_signature,
                FROM.to_owned(),
                Limits::default(),
                failure,
                r#""signature.signer_failed""#,
            ),
        ] {
            let mode = (&limits, Level::Full);
            let (_, events) = signed(signing, &raw, mode, &answer);
            let expected = format!(r#"{{"signers":1,"error":{expected}}}"#);
            has(&events, &[7], ("dkim2.sign", "stopped"), &expected);
            for (_, event) in &events {
                assert!(!event.contains("HSM offline"), "{event}");
            }
        }
    }

    /// STEP-272, TRC-002, DK2-015, draft-12 §7.1, §14.4: the chain of custody of a first and of a
    /// later signature, and one that the new signature breaks.
    #[test]
    fn step_272_the_chain_of_custody() {
        let limits = Limits::default();
        let signing_first = signing("void.test", "<a@void.test>", "<list@lists.test>");
        let (_, events) = signed(signing_first, FROM, (&limits, Level::Full), &answered());
        has(&events, &[7, 2], ("dkim2.custody", "holds"), "{}");
        let domains = r#"{"number":"1","mail_from":{"text":"<a@void.test>","from":["caller"]},"domain":{"text":"void.test","from":["caller"]}}"#;
        has(
            &events,
            &[7, 2, 2],
            ("dkim2.domain_match", "matched"),
            domains,
        );
        for position in [&[7, 2, 1][..], &[7, 2, 3]] {
            assert!(at(&events, position).is_none(), "{position:?}");
        }
        let raw = first();
        let (_, events) = signed(later(), &raw, (&limits, Level::Full), &answered());
        has(&events, &[7, 2], ("dkim2.custody", "holds"), "{}");
        let (one, two) = (r#""number":"1""#, r#""number":"2""#);
        holds(&events, &[7, 2, 2], &[one, "sender"], &["caller"]);
        holds(&events, &[7, 2, 3], &[two, "caller"], &["sender"]);
        let link = r#"{"number":"2","below":"1","compared":"mail_from"}"#;
        has(&events, &[7, 2, 4], ("dkim2.link", "matched"), link);
        let other = signing("other.test", "<a@other.test>", "<c@next.test>");
        let (_, events) = signed(other, &raw, (&limits, Level::Summary), &answered());
        let error = r#"{"signers":1,"error":"signature.custody_broken"}"#;
        has(&events, &[7], ("dkim2.sign", "stopped"), error);
        has(
            &events,
            &[7, 2],
            ("dkim2.custody", "fail"),
            r#"{"check":4}"#,
        );
        let text = "FAIL: DKIM2-Signature i=2 mf= does not match the rt= of i=1";
        holds(&events, &[7, 2, 4], &["dkim2.link", text], &[]);
        assert!(at(&events, &[7, 2, 3]).is_none());
    }

    /// STEP-273, TRC-002, DK2-015, draft-12 §11, §11.2, §12.4, ADR 0125: the From fields that the
    /// new signature covers, and a `d=` below the From domain.
    #[test]
    fn step_273_the_from_check() {
        let limits = Limits::default();
        let mode = (&limits, Level::Full);
        let (from, version) = ("dkim2.from", "dkim2.from_version");
        for (domain, outcomes, matched) in [
            (
                "void.test",
                ("passed", "authentic"),
                r#""match":"from_domain","removed":0"#,
            ),
            (
                "mail.void.test",
                ("undecided", "undecided"),
                r#""match":"subdomain","removed":1"#,
            ),
        ] {
            let signing = signing(domain, &format!("<a@{domain}>"), "<list@lists.test>");
            let (outcome, events) = signed(signing, FROM, mode, &answered());
            assert!(matches!(outcome, SigningOutcome::Written(_)));
            has(&events, &[7, 3], (from, outcomes.0), "{}");
            let sender = r#"{"text":"void.test","from":["sender"]}"#;
            let params = format!(
                r#"{{"number":"1","signing_domain":{{"text":"{domain}","from":["caller"]}},"domain":{sender},{matched}}}"#
            );
            has(&events, &[7, 3, 1], (version, outcomes.1), &params);
        }
        let raw = first();
        let (_, events) = signed(later(), &raw, mode, &answered());
        assert!(at(&events, &[7, 3]).is_none());
        let subject = FieldRevision {
            name: "Subject".to_owned(),
            earlier_values: Vec::new(),
        };
        let subject = Revision {
            body: None,
            header_fields: vec![subject],
        };
        let null = Revision {
            body: Some(BodyRevision::NullRecipe),
            header_fields: Vec::new(),
        };
        let added = raw.replace(FROM, &[FROM, "Subject: New\r\n"].concat());
        for (revision, raw, body) in [(null, &raw, "null_recipe"), (subject, &added, "unchanged")] {
            let mut revised = later();
            revised.revision = Some(revision);
            let (outcome, events) = signed(revised, raw, mode, &answered());
            assert!(matches!(outcome, SigningOutcome::Written(_)));
            has(&events, &[7, 3], (from, "passed"), "{}");
            assert!(at(&events, &[7, 3, 1]).is_none());
            let params = format!(r#"{{"body":"{body}"}}"#);
            has(&events, &[7, 3, 2], (version, "unchanged"), &params);
        }
    }

    /// STEP-287, TRC-004, DK2-015, draft-12 §11.2, §14.8, ADR 0124, ADR 0125: a revision that changes
    /// the body and keeps the From field, for a `d=` that matches it and for one that doesn't.
    #[test]
    fn step_287_a_changed_body_under_the_same_from_field() {
        let limits = Limits::default();
        let mode = (&limits, Level::Full);
        let (raw, _, _) = first_of(WITH_BODY, mode);
        let (from, version) = ("dkim2.from", "dkim2.from_version");
        let copied = EarlierLines::Unchanged { first: 1, last: 2 };
        let copied = BodyRevision::Earlier(vec![copied]);
        let (outcome, events) = signed(revised(copied.clone()), &raw, mode, &answered());
        assert!(matches!(outcome, SigningOutcome::Written(_)));
        has(&events, &[7, 3], (from, "passed"), "{}");
        let changed = r#""body":"changed","number":"2""#;
        let parts = [version, "authentic", changed, "§11.2"];
        holds(&events, &[7, 3, 2], &parts, &[]);
        let mut list = later();
        list.revision = revised(copied).revision;
        let (_, events) = signed(list, &raw, (&limits, Level::Summary), &answered());
        let error = r#"{"signers":1,"error":"signature.from_unchanged"}"#;
        has(&events, &[7], ("dkim2.sign", "stopped"), error);
        has(&events, &[7, 3], (from, "permerror"), r#"{"version":2}"#);
        let text = "PERMERROR: Message-Instance m=2 From header field is unchanged";
        let parts = [version, "permerror", changed, "no_match", text, "§11.2"];
        holds(&events, &[7, 3, 2], &parts, &[]);
    }

    /// STEP-274, TRC-004, DK2-015, draft-12 §5.1, §14.2, §14.8, ADR 0096: a From domain that `d=`
    /// doesn't match, and a header recipe past the end.
    #[test]
    fn step_274_a_from_check_that_stops_signing() {
        let limits = Limits::default();
        let mode = (&limits, Level::Summary);
        let other = signing("other.test", "<a@other.test>", "<list@lists.test>");
        let (_, events) = signed(other, FROM, mode, &answered());
        let error = r#"{"signers":1,"error":"signature.from_not_authentic"}"#;
        has(&events, &[7], ("dkim2.sign", "stopped"), error);
        has(&events, &[7, 3], ("dkim2.from", "fail"), r#"{"version":1}"#);
        let text = "FAIL: DKIM2-Signature i=1 matching From is not authentic";
        let problem = r#""problem":"no_match""#;
        let parts = ["dkim2.from_version", problem, "void.test", text];
        holds(&events, &[7, 3, 1], &parts, &[]);
        let raw = two_versions("void.test", PAST, ("void.test", "mail.void.test"));
        let third = signing("void.test", "<b@void.test>", "<c@next.test>");
        for level in [Level::Summary, Level::Full] {
            let (_, events) = signed(third.clone(), &raw, (&limits, level), &answered());
            let error = r#"{"signers":1,"error":"signature.dkim2_fields_invalid"}"#;
            has(&events, &[7], ("dkim2.sign", "stopped"), error);
            let text = r#"PERMERROR: Message-Instance m=2 recipe {\"c\":[2,2]} is invalid"#;
            holds(&events, &[7, 3], &["dkim2.from", "permerror", text], &[]);
            for version in 1..=2 {
                assert!(at(&events, &[7, 3, version]).is_none(), "{version}");
            }
        }
    }

    /// The first DKIM2 signing, whose message also goes to `<b@void.test>`.
    fn first_signing() -> Dkim2Signing {
        let mut signing = signing("void.test", "<a@void.test>", "<list@lists.test>");
        signing.rcpt_to.push(b"<b@void.test>".to_vec());
        signing
    }

    /// The message of [`first_signing`] with the Subject `Old` and the body `Hi`, CRLF, CRLF.
    fn first_with_body() -> String {
        let raw = format!("{FROM}Subject: Old\r\n\r\nHi\r\n");
        let mode = (&Limits::default(), Level::Off);
        let (outcome, _) = signed(first_signing(), &raw, mode, &answered());
        with_fields(&outcome, &raw)
    }

    /// DKIM2 signing for `<b@void.test>` with a revision that describes the body as `body`. The From
    /// field is already Authentic for `void.test`, so it can stay (draft-12 §11.2).
    fn revised(body: BodyRevision) -> Dkim2Signing {
        let mut signing = signing("void.test", "<b@void.test>", "<c@next.test>");
        signing.revision = Some(Revision {
            body: Some(body),
            ..Revision::default()
        });
        signing
    }

    /// STEP-275, TRC-002, TRC-010, DK2-014, draft-12 §12.1, §14.7: the hashes of the highest
    /// Message-Instance, with the body and below a null body recipe.
    #[test]
    fn step_275_the_highest_message_instance() {
        let limits = Limits::default();
        let mode = (&limits, Level::Full);
        let (_, events) = signed(first_signing(), FROM, mode, &answered());
        assert!(at(&events, &[7, 4]).is_none());
        let raw = first_with_body();
        let (_, events) = signed(later(), &raw, mode, &answered());
        let number = r#"{"number":"1"}"#;
        has(&events, &[7, 4], ("dkim2.instance", "passed"), number);
        holds(&events, &[7, 4, 1], &["dkim2.header_hash"], &[]);
        let octets = r#""octets":4}"#;
        holds(&events, &[7, 4, 2], &["dkim2.body_hash", octets], &[]);
        holds(&events, &[7, 4, 2, 2], &["body.empty_lines"], &[]);
        let set = r#""outcome":"passed""#;
        let both = r#""header":"match","body":"match""#;
        holds(&events, &[7, 4, 3], &["dkim2.hash_set", set, both], &[]);
        let (_, events) = signed(later(), &raw, (&limits, Level::Summary), &answered());
        assert!(at(&events, &[7, 4]).is_none());
        let mut null = revised(BodyRevision::NullRecipe);
        let subject = FieldRevision {
            name: "Subject".to_owned(),
            earlier_values: vec![b" Old".to_vec()],
        };
        null.revision.as_mut().unwrap().header_fields.push(subject);
        let changed = raw.replace("Subject: Old", "Subject: New");
        let (_, events) = signed(null, &changed, mode, &answered());
        has(&events, &[7, 4], ("dkim2.instance", "passed"), number);
        assert!(at(&events, &[7, 4, 2]).is_none());
        let taken = r#""source":"header","line":8,"field":{"text":"from:a@void.test\r\n","from":["sender"]}"#;
        holds(&events, &[7, 4, 1, 1], &[taken], &[]);
        let taken = r#""source":"recipe","field":{"text":"subject:Old\r\n","from":["caller"]}"#;
        holds(&events, &[7, 4, 1, 2], &[taken], &[]);
        let header = r#""header":"match""#;
        let parts = ["dkim2.hash_set", set, header];
        holds(&events, &[7, 4, 3], &parts, &[r#""body""#]);
        let copied = EarlierLines::Unchanged { first: 1, last: 2 };
        let copied = revised(BodyRevision::Earlier(vec![copied]));
        let (outcome, events) = signed(copied, &raw, mode, &answered());
        holds(&events, &[7, 4, 2], &["dkim2.body_hash", octets], &[]);
        assert!(at(&events, &[7, 4, 2, 2]).is_none());
        let raw = with_fields(&outcome, &raw);
        let third = signing("next.test", "<d@next.test>", "<e@other.test>");
        let (_, events) = signed(third, &raw, mode, &answered());
        let number = r#"{"number":"2"}"#;
        has(&events, &[7, 4], ("dkim2.instance", "passed"), number);
        assert!(at(&events, &[7, 4, 3]).is_some());
        assert!(at(&events, &[7, 4, 4]).is_none());
    }

    /// STEP-276, TRC-004, DK2-014, draft-12 §12.1, §14.7, ADR 0088, ADR 0096: hashes that differ,
    /// a version that the revision can't rebuild, and a hash that assaytrum doesn't know.
    #[test]
    fn step_276_a_message_instance_that_does_not_match() {
        let limits = Limits::default();
        let summary = (&limits, Level::Summary);
        let raw = first_with_body();
        let mismatch = r#"{"signers":1,"error":"signature.revision_mismatch"}"#;
        let null = revised(BodyRevision::NullRecipe);
        for (signing, new, hash, other, name) in [
            (later(), "Old\r\n\r\nHo\r\n", 2, 1, "body"),
            (null, "New\r\n\r\nHi\r\n", 1, 2, "header"),
        ] {
            let changed = raw.replace("Old\r\n\r\nHi\r\n", new);
            let (_, events) = signed(signing, &changed, summary, &answered());
            has(&events, &[7], ("dkim2.sign", "stopped"), mismatch);
            let text = format!("FAIL: Message-Instance m=1 {name} hash sha256 mismatch");
            let params = format!(
                r#"{{"number":"1","set":3,"draft_text":{{"text":"{text}","from":["sender"]}}}}"#
            );
            has(&events, &[7, 4], ("dkim2.instance", "fail"), &params);
            for position in [&[7, 4, hash][..], &[7, 4, 3]] {
                assert!(at(&events, position).is_some(), "{name} {position:?}");
            }
            assert!(at(&events, &[7, 4, other]).is_none(), "{name}");
        }
        let full = (&limits, Level::Full);
        let past = EarlierLines::Unchanged { first: 1, last: 3 };
        let past = revised(BodyRevision::Earlier(vec![past]));
        let (_, events) = signed(past, &raw, full, &answered());
        has(&events, &[7], ("dkim2.sign", "stopped"), mismatch);
        let number = r#"{"number":"1"}"#;
        has(&events, &[7, 4], ("dkim2.instance", "skipped"), number);
        assert!(at(&events, &[7, 4, 1]).is_none());
        let unknown = instance("1").replace("sha256:", "sha3:");
        let raw = section(&[signature("1", "1"), unknown]);
        let signing = signing("void.test", "<a@void.test>", "<c@next.test>");
        let (outcome, events) = signed(signing, &raw, full, &answered());
        assert!(matches!(outcome, SigningOutcome::Written(_)));
        let text = "PERMERROR: Message-Instance m=1 algorithm sha3 unknown";
        holds(
            &events,
            &[7, 4],
            &["dkim2.instance", "permerror", text],
            &[],
        );
    }

    /// The From field, and the body `Hi`, CRLF, CRLF with the CRLF that [`signed`] adds.
    const WITH_BODY: &str = "From: a@void.test\r\n\r\nHi\r\n";

    /// The message `raw` as [`first_signing`] signed it, with the new Message-Instance field and the
    /// steps.
    fn first_of(raw: &str, mode: (&Limits, Level)) -> (String, String, Events) {
        let (outcome, events) = signed(first_signing(), raw, mode, &answered());
        (with_fields(&outcome, raw), new_instance(&outcome), events)
    }

    /// The Message-Instance field of `outcome`, as `dkim2.sign.instance` holds it.
    fn new_instance(outcome: &SigningOutcome) -> String {
        let SigningOutcome::Written(fields) = outcome else {
            panic!("DKIM2 signing stopped: {outcome:?}");
        };
        let field = fields.last().unwrap();
        let value = String::from_utf8(field.value().to_vec()).unwrap();
        format!("{}:{value}", field.name())
    }

    /// The parameters of a `dkim2.sign.instance` that wrote `field` with the number `number`.
    fn written(number: &str, field: &str) -> String {
        format!(r#"{{"number":"{number}","field":{}}}"#, by_caller(field))
    }

    /// The data value `text` from the caller.
    fn by_caller(text: &str) -> String {
        let text = text.replace("\r\n", "\\r\\n").replace('\t', "\\t");
        format!(r#"{{"text":"{text}","from":["caller"]}}"#)
    }

    /// `field` without its folds and other white space.
    fn unfolded(field: &str) -> String {
        field.replace(['\r', '\n', ' ', '\t'], "")
    }

    /// The base64 of `octets`.
    fn encoded(octets: &[u8]) -> String {
        let mut out = Vec::new();
        encode(octets, &mut out);
        String::from_utf8(out).unwrap()
    }

    /// The `sha256` parameter of the event at `position`.
    fn hash<'e>(events: &'e Events, position: &[u64]) -> &'e str {
        let event = at(events, position).unwrap();
        let (_, after) = event.split_once(r#""sha256":""#).unwrap();
        after.split_once('"').unwrap().0
    }

    /// STEP-277, TRC-002, TRC-010, DK2-003, draft-12 §12.1: the first Message-Instance with its
    /// hashes, and signings that add none.
    #[test]
    fn step_277_a_new_message_instance() {
        let limits = Limits::default();
        let (first, field, events) = first_of(WITH_BODY, (&limits, Level::Full));
        let new = ("dkim2.sign.instance", "written");
        has(&events, &[7, 5], new, &written("1", &field));
        let octets = r#""octets":4}"#;
        holds(&events, &[7, 5, 2], &["dkim2.body_hash", octets], &[]);
        holds(&events, &[7, 5, 2, 2], &["body.empty_lines"], &[]);
        let hashes = (hash(&events, &[7, 5, 1]), hash(&events, &[7, 5, 2]));
        assert_eq!(hashes.1, encoded(&sha256(b"Hi\r\n")));
        let tag = format!("h=sha256:{}:{}", hashes.0, hashes.1);
        assert!(unfolded(&field).contains(&tag), "{field}");
        let (_, field, events) = first_of(WITH_BODY, (&limits, Level::Summary));
        has(&events, &[7, 5], new, &written("1", &field));
        assert!(at(&events, &[7, 5, 1]).is_none());
        for body in ["\r\nHi\r\n", "\r\nHo\r\n"] {
            let raw = first.replace("\r\nHi\r\n", body);
            let (_, events) = signed(later(), &raw, (&limits, Level::Full), &answered());
            assert!(at(&events, &[7, 4]).is_some());
            for (position, _) in &events {
                assert!(!position.starts_with(&[7, 5]), "{position:?}");
            }
        }
    }

    /// STEP-278, TRC-012, DK2-014, draft-12 §5.1, §5.2, ADR 0008: the recipes that a revision
    /// describes, a line that the field gives in a `d` step, and a null body recipe.
    #[test]
    fn step_278_the_recipes_of_a_revision() {
        let limits = Limits::default();
        let mode = (&limits, Level::Full);
        let (first, _, _) = first_of(WITH_BODY, mode);
        let raw = first.replace(FROM, &[FROM, "Subject: New\r\n"].concat());
        let copied = EarlierLines::Unchanged { first: 1, last: 2 };
        let mut copying = revised(BodyRevision::Earlier(vec![copied]));
        let mut null = revised(BodyRevision::NullRecipe);
        for signing in [&mut copying, &mut null] {
            let subject = FieldRevision {
                name: "Subject".to_owned(),
                earlier_values: Vec::new(),
            };
            signing.revision.as_mut().unwrap().header_fields = vec![subject];
        }
        let new = ("dkim2.sign.instance", "written");
        let (recipe, applied) = ("dkim2.recipe", "applied");
        let subject = r#"{"kind":"header","name":{"text":"subject","from":["caller"]}}"#;
        let (outcome, events) = signed(copying, &raw, mode, &answered());
        let field = new_instance(&outcome);
        has(&events, &[7, 5], new, &written("2", &field));
        has(&events, &[7, 5, 3], (recipe, applied), subject);
        assert!(at(&events, &[7, 5, 3, 1]).is_none());
        let body = r#"{"kind":"body"}"#;
        has(&events, &[7, 5, 4], (recipe, applied), body);
        let copy = r#"{"key":"c","start":"1","end":"2","count":2}"#;
        let step = ("dkim2.recipe_step", applied);
        has(&events, &[7, 5, 4, 1], step, copy);
        let line = ("dkim2.raw_line", None);
        has_step(&events, &[7, 5, 4, 1, 1], line, r#"{"line":2}"#);
        let json = br#"{"h":{"subject":[]},"b":[{"c":[1,1]},{"d":[""]}]}"#;
        let recipes = format!("r={}", encoded(json));
        assert!(unfolded(&field).contains(&recipes), "{field}");
        let (outcome, events) = signed(null, &raw, mode, &answered());
        let written = written("2", &new_instance(&outcome));
        has(&events, &[7, 5], new, &written);
        assert_eq!(hash(&events, &[7, 5, 2]), encoded(&sha256(b"Hi\r\n")));
        has(&events, &[7, 5, 3], (recipe, applied), subject);
        has(&events, &[7, 5, 4], (recipe, "null"), body);
        assert!(at(&events, &[7, 5, 4, 1]).is_none());
    }

    /// STEP-279, TRC-004, DK2-014, DK2-016, ADR 0096: the new Message-Instance is on the decided
    /// path only when it is the reason that signing stopped.
    #[test]
    fn step_279_a_message_instance_that_is_not_written() {
        let limits = Limits::default();
        let mut small = limits.clone();
        small.recipe_size = 19;
        let (raw, _, _) = first_of(WITH_BODY, (&limits, Level::Off));
        let copy = EarlierLines::Unchanged { first: 1, last: 2 };
        let copy = revised(BodyRevision::Earlier(vec![copy]));
        let past = EarlierLines::Unchanged { first: 1, last: 3 };
        let past = revised(BodyRevision::Earlier(vec![past]));
        let other = EarlierLines::Replaced(vec![b"Ho".to_vec()]);
        let other = revised(BodyRevision::Earlier(vec![other]));
        let failure = Err(SignerFailure {
            description: "HSM offline".to_owned(),
        });
        let mismatch = r#""signature.revision_mismatch""#;
        let size = r#""signature.limit","limit":"recipe_size""#;
        let failed = r#""signature.signer_failed""#;
        for (signing, limits, answer, error, decided) in [
            (past, &limits, answered(), mismatch, true),
            (other, &limits, answered(), mismatch, false),
            (copy.clone(), &small, answered(), size, true),
            (copy, &limits, failure, failed, false),
        ] {
            let (_, events) = signed(signing.clone(), &raw, (limits, Level::Summary), &answer);
            let error = format!(r#"{{"signers":1,"error":{error}}}"#);
            has(&events, &[7], ("dkim2.sign", "stopped"), &error);
            assert_eq!(at(&events, &[7, 5]).is_some(), decided, "{error}");
            let past = limits.recipe_size > 19 && decided;
            for position in [&[7, 5, 3][..], &[7, 5, 3, 1]] {
                assert_eq!(at(&events, position).is_some(), past, "{error}");
            }
            let (_, events) = signed(signing, &raw, (limits, Level::Full), &answer);
            let new = ("dkim2.sign.instance", "stopped");
            has(&events, &[7, 5], new, r#"{"number":"2"}"#);
            let ran = if past { "past_end" } else { "applied" };
            holds(&events, &[7, 5, 3, 1], &["recipe_step", ran], &[]);
        }
    }

    /// CAN-261, HCN-006, ADR 0029, draft-12 §2.7, §6.2: the new Message-Instance hashes no line
    /// that isn't a field, and the trace has a caution for it.
    #[test]
    fn can_261_signing_leaves_out_a_line_that_is_no_field() {
        let limits = Limits::default();
        let raw = "Subject: Hi\r\nnot a field\r\nFrom: a@void.test\r\n";
        let (_, field, events) = first_of(raw, (&limits, Level::Full));
        let expected = encoded(&sha256(b"from:a@void.test\r\nsubject:Hi\r\n"));
        let tag = format!("h=sha256:{expected}:");
        assert!(unfolded(&field).contains(&tag), "{field}");
        let caution = [
            r#""kind":"caution","code":"dkim2.caution.not_a_field""#,
            r#""text":"not a field\r\n""#,
        ];
        holds(&events, &[7, 5, 1, 3, 1], &caution, &[]);
    }

    /// The code of the step of one signer.
    const SIG_SET: &str = "dkim2.sign.sig_set";

    /// The parameters of a [`SIG_SET`] for the Ed25519 signer `selector` of `group`, with `more`
    /// at the end.
    fn sig_set(group: u64, selector: &str, more: &str) -> String {
        let selector = by_caller(selector);
        format!(r#"{{"group":{group},"selector":{selector},"algorithm":"ed25519-sha256"{more}}}"#)
    }

    /// DKIM2 signing for `void.test` with the signer `sel`, which has `public_key`.
    fn one_signer(algorithm: Algorithm, public_key: Vec<u8>) -> Dkim2Signing {
        let mut signing = signing("void.test", "<a@void.test>", "<list@lists.test>");
        let statement = SignerStatement::new(algorithm, public_key);
        signing.groups = vec![vec![Dkim2Signer::new(b"sel".to_vec(), statement)]];
        signing
    }

    /// STEP-280, TRC-002, DK2-003, DK2-009, draft-12 §3.2 to §3.5, §12.8: the new
    /// DKIM2-Signature with the hash of its signing input, and a step for each signer.
    #[test]
    fn step_280_a_new_dkim2_signature() {
        let limits = Limits::default();
        let mldsa = one_signer(Algorithm::Mldsa44, vec![0; 1_312]);
        let p384 = one_signer(Algorithm::Nistp384Sha384, nistp384::tests::public_key());
        let rsa = one_signer(Algorithm::RsaSha256, key(&[0xff; 256], &[1, 0, 1]));
        let (one, two) = (vec![(1, "sel")], vec![(1, "sel"), (2, "two"), (2, "three")]);
        for (signing, (algorithm, cite), size, signers) in [
            (two_groups(), ("ed25519-sha256", "§3.3"), 64, two),
            (mldsa, ("mldsa44", "§3.5"), 2_420, one.clone()),
            (p384, ("nistp384-sha384", "§3.4"), 96, one.clone()),
            (rsa, ("rsa-sha256", "§3.2"), 256, one),
        ] {
            let answer = Ok(Signature::new(vec![0; size]));
            let summary = (&limits, Level::Summary);
            let (_, events) = signed(signing.clone(), FROM, summary, &answer);
            holds(&events, &[7, 6], &[r#""outcome":"written""#], &[]);
            assert!(at(&events, &[7, 6, 1]).is_none());
            let (outcome, events) = signed(signing, FROM, (&limits, Level::Full), &answer);
            let added = with_fields(&outcome, "");
            let (field, instance) = added.split_once("\r\nMessage-Instance:").unwrap();
            let value = field.strip_prefix("DKIM2-Signature:").unwrap();
            let value = unfolded(value).replace(&encoded(&vec![0; size]), "");
            let instance = unfolded(instance);
            let input = format!("message-instance:{instance}\r\ndkim2-signature:{value}\r\n");
            let hash = encoded(&sha256(input.as_bytes()));
            let (domain, field) = (by_caller("void.test"), by_caller(field));
            let params = format!(
                r#"{{"number":"1","instance":"1","domain":{domain},"hash":"{hash}","field":{field}}}"#
            );
            let new = ("dkim2.sign.signature", "written");
            has(&events, &[7, 6], new, &params);
            let sizes = format!(r#","size":{size},"expected":{size}"#);
            let mut child = 0;
            for (group, selector) in signers {
                child += 1;
                let params = sig_set(group, selector, &sizes).replace("ed25519-sha256", algorithm);
                has(&events, &[7, 6, child], (SIG_SET, "signed"), &params);
                holds(&events, &[7, 6, child], &[cite], &[]);
            }
        }
        let (raw, _, _) = first_of(FROM, (&limits, Level::Full));
        let (_, events) = signed(later(), &raw, (&limits, Level::Full), &answered());
        let numbers = r#""number":"2","instance":"1""#;
        holds(&events, &[7, 6], &[numbers], &[]);
    }

    /// STEP-281, SGN-004, SEC-002, TRC-004: the first signer that gives no signature stops signing
    /// and is on the decided path, and each signer has its step.
    #[test]
    fn step_281_signers_that_stop_signing() {
        let limits = Limits::default();
        let failure = Err(SignerFailure {
            description: "HSM offline".to_owned(),
        });
        let answers = [answered(), failure, Ok(Signature::new(vec![0; 63]))];
        for level in [Level::Summary, Level::Full] {
            let (_, events) = signed_by(two_groups(), FROM, (&limits, level), &answers);
            let error = r#"{"signers":3,"error":"signature.signer_failed"}"#;
            has(&events, &[7], ("dkim2.sign", "stopped"), error);
            let stopped = [r#""outcome":"stopped""#, r#""set":2}"#];
            holds(&events, &[7, 6], &stopped, &["field"]);
            let failed = sig_set(2, "two", "");
            has(&events, &[7, 6, 2], (SIG_SET, "failed"), &failed);
            for (_, event) in &events {
                assert!(!event.contains("HSM offline"), "{event}");
            }
            if level == Level::Summary {
                assert!(at(&events, &[7, 6, 1]).is_none());
                assert!(at(&events, &[7, 6, 3]).is_none());
                continue;
            }
            let first = sig_set(1, "sel", r#","size":64,"expected":64"#);
            has(&events, &[7, 6, 1], (SIG_SET, "signed"), &first);
            let third = sig_set(2, "three", r#","size":63,"expected":64"#);
            has(&events, &[7, 6, 3], (SIG_SET, "wrong_size"), &third);
        }
    }

    /// STEP-282, SGN-006, draft-12 §3.3: with `verify` on, the step says whether the signature
    /// verified, unless it has the wrong size. The key signs the hash that the trace has.
    #[test]
    fn step_282_verified_signatures() {
        let limits = Limits::default();
        let mode = (&limits, Level::Full);
        let secret = ed25519::SecretKey::from_bytes(&[1; 32]);
        let public_key = secret.public_key().to_bytes().to_vec();
        let mut signing = one_signer(Algorithm::Ed25519Sha256, public_key);
        signing.verify = true;
        let (_, events) = signed(signing.clone(), FROM, mode, &answered());
        let (_, hash) = at(&events, &[7, 6])
            .unwrap()
            .split_once(r#""hash":""#)
            .unwrap();
        let hash = decode(hash.split_once('"').unwrap().0.as_bytes()).unwrap();
        for (bytes, outcome, more) in [
            (
                secret.sign(&hash).to_vec(),
                "signed",
                r#","size":64,"expected":64,"verified":true"#,
            ),
            (
                vec![0; 64],
                "not_verified",
                r#","size":64,"expected":64,"verified":false"#,
            ),
            (vec![0; 63], "wrong_size", r#","size":63,"expected":64"#),
        ] {
            let answer = Ok(Signature::new(bytes));
            let (_, events) = signed(signing.clone(), FROM, mode, &answer);
            has(
                &events,
                &[7, 6, 1],
                (SIG_SET, outcome),
                &sig_set(1, "sel", more),
            );
        }
    }
}
