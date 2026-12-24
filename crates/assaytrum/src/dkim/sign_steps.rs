//! The trace steps of DKIM signing: `dkim.sign` at `[6]`, with a `dkim.sign.signature` for each
//! entry of the options, in their order, and below each the steps of the signer's answer
//! (TRC-002,
//! [Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#dkim-signing)).

use super::codes::{DkimCode, FROM_CALLER, caller_data};
use super::field::SigningAlgorithm;
use super::header_hash::Pick;
use super::header_steps::{Hashed, record_header_hash};
use super::signing::field::{EntryTags, FieldTags};
use super::signing::{Answered, Entry};
use super::steps::{count, keyword, step};
use crate::canonical::codes::record_body_facts;
use crate::canonical::places::BodyFacts;
use crate::header::section::HeaderLine;
use crate::tags::canon::Algorithm;
use crate::trace::recorder::Recorder;
use crate::{HeaderFieldOut, SignatureError, Value};

/// The trace slot of DKIM signing.
const SLOT: u64 = 6;

/// The section that `dkim.sign` and `dkim.sign.signature` cite.
const SIGN_CITES: &[&str] = &["RFC 6376 §5"];

/// The sections that `dkim.sign.body_hash` cites.
const BODY_CITES: &[&str] = &["RFC 6376 §3.4.3", "RFC 6376 §3.4.4", "RFC 6376 §3.7"];

/// The children of `dkim.sign.signature`: `dkim.sign.h`, `dkim.header_hash`, then
/// `dkim.sign.request`, `dkim.sign.check` and `dkim.sign.field`
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-signing-tree)).
const H_TAG: u64 = 1;
const BODY_HASH: u64 = 2;
const HEADER_HASH: u64 = 3;
const REQUEST: u64 = 4;
const CHECK: u64 = 5;
const FIELD: u64 = 6;

/// Records a `dkim.sign.signature` for each entry of the options, with its tag values in
/// `tags` and what it gave in `entries`, then `dkim.sign`, which holds the error of the lowest
/// entry that stopped (SGN-004). Each stopped signature holds the code of its own error.
pub(crate) fn record_signing(recorder: &mut Recorder, tags: &[EntryTags], entries: &[Entry<'_>]) {
    if !recorder.records() {
        return;
    }
    let lowest = lowest_error(entries);
    let mut place = 0;
    for (index, (tags, entry)) in tags.iter().zip(entries).enumerate() {
        place += 1;
        // Trace format §Levels and order: written fields need every signature, and the
        // lowest entry that stopped gives the error of a stopped signing.
        let decided = match lowest {
            None => true,
            Some((first, _)) => index == first,
        };
        let position = [SLOT, place];
        if let Some(answered) = entry.answered {
            record_answer(recorder, &position, tags, (answered, &entry.result));
        }
        record_signature(
            recorder,
            (&position, decided),
            tags,
            entry.result.as_ref().err(),
        );
    }
    let mut params = vec![("signatures", count(entries.len()))];
    let outcome = match lowest {
        None => "written",
        Some((_, error)) => {
            params.push(("error", keyword(error.code())));
            if let SignatureError::HeaderLimit(limit) = error {
                params.push(("limit", keyword(limit.name())));
            }
            "stopped"
        }
    };
    let code = &DkimCode::Sign;
    recorder.record(&step(
        &[SLOT],
        code,
        Some(outcome),
        &params,
        SIGN_CITES,
        true,
    ));
}

/// The place, from 0, and the error of the lowest entry of `entries` that stopped.
fn lowest_error<'a>(entries: &'a [Entry<'_>]) -> Option<(usize, &'a SignatureError)> {
    for (index, entry) in entries.iter().enumerate() {
        if let Err(error) = &entry.result {
            return Some((index, error));
        }
    }
    None
}

/// Records `dkim.sign.signature` at `position`, on the decided path when `decided`, for the
/// entry with the tag values `tags`, which `error` stopped if one is given. It names the
/// signer by `d=` and `s=` as the signing caller gave them, which the header section doesn't
/// change.
fn record_signature(
    recorder: &mut Recorder,
    (position, decided): (&[u64], bool),
    tags: &EntryTags,
    error: Option<&SignatureError>,
) {
    let (domain, selector) = &tags.names.given;
    let mut params = vec![
        ("domain", caller_data(domain.as_bytes())),
        ("selector", caller_data(selector.as_bytes())),
        ("algorithm", keyword(tags.algorithm.name())),
    ];
    let outcome = match error {
        None => "written",
        Some(error) => {
            params.push(("error", keyword(error.code())));
            "stopped"
        }
    };
    let code = &DkimCode::SignSignature;
    recorder.record(&step(
        position,
        code,
        Some(outcome),
        &params,
        SIGN_CITES,
        decided,
    ));
}

/// Records the steps of the signer's answer below the signature at `signature`, for the entry
/// with the tag values `tags`, whose request and answer `answered` gave `result`:
/// `dkim.sign.request`, then `dkim.sign.check` when the signer answered with a signature, and
/// `dkim.sign.field` when the field is written. The step that gave the signature's outcome is
/// on the decided path. The signer's description of a failure stays out (SEC-002).
fn record_answer(
    recorder: &mut Recorder,
    signature: &[u64],
    tags: &EntryTags,
    ((request, answer), result): (Answered<'_>, &Result<HeaderFieldOut, SignatureError>),
) {
    let mut cite = vec!["RFC 6376 §3.3"];
    if tags.algorithm == SigningAlgorithm::Ed25519Sha256 {
        cite.push("RFC 8463 §3");
    }
    let params = [
        ("algorithm", keyword(tags.algorithm.name())),
        ("hash", Value::Hash(request.data.clone())),
    ];
    let position = [signature, &[REQUEST]].concat();
    let code = &DkimCode::SignRequest;
    let Ok(answer) = answer else {
        recorder.record(&step(&position, code, Some("failed"), &params, &cite, true));
        return;
    };
    recorder.record(&step(
        &position,
        code,
        Some("answered"),
        &params,
        &cite,
        false,
    ));
    let mut params = vec![
        ("size", count(answer.bytes.len())),
        ("expected", count(tags.signature_size)),
    ];
    let (outcome, verified, decided) = match result {
        Err(SignatureError::WrongSize { .. }) => ("wrong_size", None, true),
        Err(SignatureError::NotVerified { .. }) => ("not_verified", Some(false), true),
        // The signature passed the check: the field is written, or a step that no input
        // fails stopped it (ADR 0004).
        Ok(_)
        | Err(
            SignatureError::SignerFailed { .. }
            | SignatureError::HeaderLimit(_)
            | SignatureError::FromCount { .. }
            | SignatureError::FirstLineFolded
            | SignatureError::ExplodedFirstSignature
            | SignatureError::RevisionMismatch
            | SignatureError::Dkim2FieldsInvalid { .. }
            | SignatureError::CustodyBroken { .. }
            | SignatureError::FromNotAuthentic { .. }
            | SignatureError::FromUnchanged { .. }
            | SignatureError::Limit(_),
        ) => ("passed", Some(true), false),
    };
    if let (true, Some(verified)) = (tags.verify, verified) {
        params.push(("verified", Value::Boolean(verified)));
    }
    let position = [signature, &[CHECK]].concat();
    let code = &DkimCode::SignCheck;
    recorder.record(&step(&position, code, Some(outcome), &params, &[], decided));
    if let Ok(field) = result {
        let bytes = [field.name().as_bytes(), b":", field.value()].concat();
        let params = [("field", caller_data(&bytes))];
        let position = [signature, &[FIELD]].concat();
        let code = &DkimCode::SignField;
        recorder.record(&step(
            &position,
            code,
            None,
            &params,
            &["RFC 6376 §3.5"],
            true,
        ));
    }
}

/// Records the steps of the hashes of the signature at `place`, from 1, whose field has the
/// tag values `field`. `dkim.sign.h` lists the names of `h=`, and `oversigned` counts those
/// that selected no field, which an oversigned name finds (RFC 6376 §5.4).
/// `dkim.sign.body_hash` has `bh=` and the canonical octets of `octets`, with the steps of
/// `facts` below it when the body kept places (TRC-010). `dkim.header_hash` has the input
/// `hashed` over the header section `input` split into `lines`, what each name selected in
/// `picks`, and its SHA-256 hash `digest`, with the names and the signature field from the
/// caller (HCN-009).
pub(crate) fn record_hashes(
    recorder: &mut Recorder,
    place: u64,
    (field, (input, lines)): (&FieldTags<'_>, (&[u8], &[HeaderLine])),
    (hashed, picks, digest): (&[u8], &[Pick], &[u8; 32]),
    (octets, facts): (u64, Option<&BodyFacts>),
) {
    if !recorder.records() {
        return;
    }
    let mut names = Vec::with_capacity(field.names.len());
    let mut listed = Vec::with_capacity(field.names.len());
    for name in field.names {
        names.push(name.as_bytes());
        listed.push(caller_data(name.as_bytes()));
    }
    let mut oversigned = 0;
    for pick in picks {
        if *pick == Pick::NoneLeft {
            oversigned += 1;
        }
    }
    let params = [
        ("names", Value::List(listed)),
        ("oversigned", count(oversigned)),
    ];
    let signature = [SLOT, place];
    let position = [SLOT, place, H_TAG];
    let code = &DkimCode::SignH;
    recorder.record(&step(
        &position,
        code,
        None,
        &params,
        &["RFC 6376 §5.4"],
        false,
    ));
    let (header, body) = field.canonicalization;
    let body_hash = [SLOT, place, BODY_HASH];
    if let Some(facts) = facts {
        // RFC 6376 §5.3: a signer converts a bare CR or LF to CRLF before signing.
        record_body_facts(recorder, (&body_hash, &[], &["RFC 6376 §5.3"]), facts);
    }
    let canonicalization = match body {
        Algorithm::Simple => "simple",
        Algorithm::Relaxed => "relaxed",
    };
    let params = [
        ("canonicalization", keyword(canonicalization)),
        ("hash", Value::Hash(field.body_hash.to_vec())),
        ("octets", Value::Count(octets)),
    ];
    let code = &DkimCode::SignBodyHash;
    recorder.record(&step(&body_hash, code, None, &params, BODY_CITES, false));
    let signed = Hashed {
        names: &names,
        header,
        own: None,
        from: FROM_CALLER,
    };
    let at = (signature.as_slice(), HEADER_HASH);
    record_header_hash(
        recorder,
        at,
        (input, lines),
        (signed, picks),
        (hashed, digest),
    );
}
