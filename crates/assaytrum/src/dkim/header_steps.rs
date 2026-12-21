//! The trace steps of the header hash of one signature (TRC-008, DKV-011, HCN-004, HCN-009):
//! `dkim.header_hash` at child 6 of the signature, a `dkim.h_name` for each name in `h=` with
//! the caution `dkim.caution.own_field` under a name that selected the signature's own field,
//! and `dkim.signature_field`. A signature that passed gets the caution
//! `dkim.caution.from_not_oversigned` when its `h=` names `from` and every `from` selected a
//! field (DKV-010). In verification, the names and the signature field are data from the
//! sender. Signing puts `dkim.header_hash` at child 3 of its signature, with the names and the
//! signature field from the caller. The selected fields come from the sender in both.

use super::codes::{DkimCode, FROM_SENDER, sender_data};
use super::header_hash::{Pick, Signature};
use super::steps::{count, keyword, step};
use crate::canonical::header::{HeaderMode, write_field};
use crate::header::section::HeaderLine;
use crate::tags::canon::Algorithm;
use crate::trace::recorder::Recorder;
use crate::trace::wide;
use crate::trace::writer::Step;
use crate::{Data, EventKind, Parties, Value};

/// The first `dkim.h_name` under `dkim.header_hash`, one for each name in `h=`, in order: the
/// name at index i, counted from 0, is at this child plus i ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const FIRST_H_NAME: u64 = 1;

/// The base of `dkim.signature_field`, child m + 1 of `dkim.header_hash`, where `h=` has m
/// names ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const SIGNATURE_FIELD_BASE: u64 = 1;

/// The base of `dkim.caution.from_not_oversigned`, child m + 2 of `dkim.header_hash`, where
/// `h=` has m names ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const FROM_NOT_OVERSIGNED_BASE: u64 = 2;

/// `dkim.caution.own_field`, child 1 of `dkim.h_name` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const OWN_FIELD: u64 = 1;

/// The cites of `dkim.h_name` for a name that selected a field.
const NAME_CITES: &[&str] = &["RFC 6376 §5.4"];

/// The cites of `dkim.h_name` for a name with no field left.
const NONE_CITES: &[&str] = &["RFC 6376 §5.4", "RFC 6376 §3.5"];

/// The cites of `dkim.header_hash` and `dkim.signature_field`.
const HASH_CITES: &[&str] = &["RFC 6376 §3.7"];

/// The cites of `dkim.caution.own_field`.
const OWN_FIELD_CITES: &[&str] = &["RFC 6376 §3.5", "RFC 6376 §3.7", "RFC 6376 §5.4"];

/// The cites of `dkim.caution.from_not_oversigned`.
const FROM_CITES: &[&str] = &["RFC 6376 §5.4", "RFC 6376 §8.15"];

/// The header hash of one signature, as its steps show it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Hashed<'a> {
    /// The names of `h=`, in order.
    pub(crate) names: &'a [&'a [u8]],
    /// The header canonicalization of `c=` (RFC 6376 §3.4).
    pub(crate) header: Algorithm,
    /// The line of the signature's own field, which a name can select (HCN-004), in
    /// verification, and `None` for a field being written.
    pub(crate) own: Option<usize>,
    /// Who controls the names and the signature field: the sender in verification, the caller
    /// in signing.
    pub(crate) from: Parties,
}

impl Hashed<'_> {
    /// The header hash of the field `signed` in verification.
    pub(crate) fn verifying<'a>(signed: &Signature<'a>) -> Hashed<'a> {
        Hashed {
            names: signed.names,
            header: signed.header,
            own: Some(signed.line),
            from: FROM_SENDER,
        }
    }
}

/// Records the steps of the header hash at child `child` of `signature`, the
/// position of its `dkim.header_hash` step: `signed` is what it hashed, `picks` what each name
/// in its `h=` selected, `hashed` the header hash input built from `input` and its `lines`,
/// and `digest` the SHA-256 hash of it. Records nothing more once the inputs disagree with
/// what built the input: `picks` of another length than the names, or a selected field that
/// doesn't write.
pub(crate) fn record_header_hash(
    recorder: &mut Recorder,
    (signature, child): (&[u64], u64),
    (input, lines): (&[u8], &[HeaderLine]),
    (signed, picks): (Hashed<'_>, &[Pick]),
    (hashed, digest): (&[u8], &[u8; 32]),
) {
    if !recorder.records() || signed.names.len() != picks.len() {
        return;
    }
    let header_hash = [signature, &[child]].concat();
    let header_hash = header_hash.as_slice();
    let (mode, canonicalization) = match signed.header {
        Algorithm::Simple => (HeaderMode::Simple, "simple"),
        Algorithm::Relaxed => (HeaderMode::Relaxed, "relaxed"),
    };
    let mut position = header_hash.to_vec();
    // The octets of `hashed` that the selected fields took, which the signature field follows.
    let mut taken = 0;
    let mut form = Vec::new();
    let mut params = Vec::new();
    for (index, (name, pick)) in signed.names.iter().zip(picks).enumerate() {
        position.truncate(header_hash.len());
        position.push(FIRST_H_NAME + wide(index));
        params.clear();
        params.push(("name", data(name, signed.from)));
        let line = match (pick, signed.own) {
            (Pick::Field(line), _) => lines.get(*line),
            (Pick::OwnField, Some(own)) => lines.get(own),
            (Pick::OwnField, None) | (Pick::NoneLeft, _) => None,
        };
        if let Some(line) = line {
            form.clear();
            // `hash_input` wrote this field from the same input, so only another input fails.
            if !write_field(input, line, mode, &mut form) {
                return;
            }
            let place = instance((signed.names, picks), (index, name));
            params.push(("instance", count(place)));
            params.push(("field", sender_data(&form)));
            taken += form.len();
        }
        let (outcome, cite) = match pick {
            Pick::Field(_) => ("selected", NAME_CITES),
            Pick::OwnField => ("own_field", NAME_CITES),
            Pick::NoneLeft => ("none", NONE_CITES),
        };
        if *pick == Pick::OwnField {
            let caution = [position.as_slice(), &[OWN_FIELD]].concat();
            record_caution(recorder, &caution, &DkimCode::OwnField, OWN_FIELD_CITES);
        }
        let code = &DkimCode::HName;
        recorder.record(&step(&position, code, Some(outcome), &params, cite, false));
    }
    // The signature field comes after the fields in the input (RFC 6376 §3.7).
    position.truncate(header_hash.len());
    position.push(SIGNATURE_FIELD_BASE + wide(signed.names.len()));
    if let Some(field) = hashed.get(taken..) {
        let params = [("field", data(field, signed.from))];
        let code = &DkimCode::SignatureField;
        recorder.record(&step(&position, code, None, &params, HASH_CITES, false));
    }
    let params = [
        ("canonicalization", keyword(canonicalization)),
        ("hash", Value::Hash(digest.to_vec())),
    ];
    let code = &DkimCode::HeaderHash;
    recorder.record(&step(header_hash, code, None, &params, HASH_CITES, false));
}

/// The bytes `bytes`, which `from` control, as a data value.
fn data(bytes: &[u8], from: Parties) -> Value {
    Value::Data(Data {
        bytes: bytes.to_vec(),
        from,
    })
}

/// Records `dkim.caution.from_not_oversigned` under the `dkim.header_hash` step at child
/// `child` of `signature`, a signature that passed, when the `h=` of `signed` names `from`
/// and every `from` selected a field, as `picks` say.
pub(crate) fn record_from_not_oversigned(
    recorder: &mut Recorder,
    (signature, child): (&[u64], u64),
    (signed, picks): (&Signature<'_>, &[Pick]),
) {
    if !recorder.records() || signed.names.len() != picks.len() {
        return;
    }
    let header_hash = [signature, &[child]].concat();
    let header_hash = header_hash.as_slice();
    let mut named = false;
    for (name, pick) in signed.names.iter().zip(picks) {
        if name.eq_ignore_ascii_case(b"from") {
            // A `from` with no field left means `h=` names From more times than the message
            // has From fields, so a From field added later breaks the signature.
            if *pick == Pick::NoneLeft {
                return;
            }
            named = true;
        }
    }
    if named {
        let child = FROM_NOT_OVERSIGNED_BASE + wide(signed.names.len());
        let caution = [header_hash, &[child]].concat();
        record_caution(recorder, &caution, &DkimCode::FromNotOversigned, FROM_CITES);
    }
}

/// The place of the field that the name at `index` selected among the fields of that name,
/// counted from the bottom: one more than the names before it in `h=` that name the same
/// field and selected one (RFC 6376 §5.4).
fn instance((names, picks): (&[&[u8]], &[Pick]), (index, name): (usize, &[u8])) -> usize {
    let mut place = 1;
    for (earlier, pick) in names.iter().zip(picks).take(index) {
        if *pick != Pick::NoneLeft && earlier.eq_ignore_ascii_case(name) {
            place += 1;
        }
    }
    place
}

/// Records the caution `code` at `position`, which has no parameters.
fn record_caution(
    recorder: &mut Recorder,
    position: &[u64],
    code: &'static DkimCode,
    cite: &'static [&'static str],
) {
    recorder.record(&Step {
        position,
        kind: EventKind::Caution,
        code,
        outcome: None,
        params: &[],
        cite,
        decided: false,
    });
}

#[cfg(test)]
mod tests {
    use super::{Hashed, record_from_not_oversigned, record_header_hash};
    use crate::Level;
    use crate::crypto::{HashAlgorithm, HashState};
    use crate::dkim::header_hash::{Signature, hash_input};
    use crate::dkim::lookup_steps::tests::{Events, at, holds};
    use crate::header::section::{LineKind, split};
    use crate::tags::canon::canonicalization;
    use crate::tags::fields::names as name_ranges;
    use crate::tags::{Grammar, TagList};
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};

    /// The position of `dkim.header_hash` under the first signature, child 6 of `[3,1]`. The
    /// tests write positions as numbers rather than with the constants of the code, since the
    /// positions pin the trace format and match the scenarios; m + 1 and m + 2 follow the rows
    /// of trace-codes.md.
    const HEADER_HASH_STEP: [u64; 3] = [3, 1, 6];

    /// The position of child `child` of `parent`.
    fn child(parent: &[u64], child: u64) -> Vec<u64> {
        [parent, &[child]].concat()
    }

    /// The DKIM-Signature field of CAN-180 up to `h=`.
    const HEAD: &str = "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed; d=void.test; s=s;\r\n h=";

    /// The DKIM-Signature field of CAN-180 after the value of `h=`.
    const TAIL: &str = "; bh=frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=;\r\n b=AAAA\r\n";

    /// A header section of the signature of CAN-180 with `h_tag`, then `rest`.
    fn message(h_tag: &str, rest: &str) -> String {
        [HEAD, h_tag, TAIL, rest].concat()
    }

    /// The header hash steps of the signature on the first line of `header`, at `[3,1]`, and
    /// the From caution when it `passed`.
    fn steps(header: &str, passed: bool) -> Events {
        let input = header.as_bytes();
        let section = split(input);
        let lines = section.lines();
        let LineKind::Field { value, .. } = &lines[0].kind else {
            panic!("{header}");
        };
        let field = &input[value.clone()];
        let list = TagList::parse(field, Grammar::Dkim).unwrap();
        let (mut h_value, mut b_tag, mut c_value) = (None, None, None);
        for tag in list.tags() {
            match &field[tag.name.clone()] {
                b"h" => h_value = Some(&field[tag.value.clone()]),
                b"b" => b_tag = Some(tag),
                b"c" => c_value = Some(&field[tag.value.clone()]),
                _ => {}
            }
        }
        let h_value = h_value.unwrap();
        let mut selected = Vec::new();
        for range in name_ranges(h_value).unwrap() {
            selected.push(&h_value[range]);
        }
        let signed = Signature {
            line: 0,
            names: &selected,
            b_tag: b_tag.unwrap(),
            header: canonicalization(c_value).unwrap().header,
        };
        let mut hashed = Vec::new();
        let picks = hash_input(input, lines, &signed, &mut hashed).unwrap();
        let mut state = HashState::new(HashAlgorithm::Sha256);
        state.update(&hashed);
        let digest: [u8; 32] = state.finish().as_bytes().try_into().unwrap();
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let built = (hashed.as_slice(), &digest);
        record_header_hash(
            &mut recorder,
            (&HEADER_HASH_STEP[..2], HEADER_HASH_STEP[2]),
            (input, lines),
            (Hashed::verifying(&signed), &picks),
            built,
        );
        if passed {
            let read = (&signed, &picks[..]);
            let at = (&HEADER_HASH_STEP[..2], HEADER_HASH_STEP[2]);
            record_from_not_oversigned(&mut recorder, at, read);
        }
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

    /// HCN-001 to HCN-003, RFC 6376 §3.7: `dkim.header_hash` at child 6 gives the header
    /// canonicalization and the SHA-256 hash of the input that CAN-180 gives (the header hash
    /// part of STEP-100).
    #[test]
    fn step_100_the_header_hash() {
        let header = message(
            "From:Subject",
            "From: a@void.test\r\nTo: b@void.test\r\nSubject: Hi\r\n",
        );
        let events = steps(&header, false);
        let hash = r#""code":"dkim.header_hash","params":{"canonicalization":"relaxed","hash":"w4hua3XgOJtCawwuWXVZDypIn8m7jqhEeG/EgD2y/OI="},"cite":["RFC 6376 §3.7"]"#;
        holds(&events, &HEADER_HASH_STEP, &[hash]);
    }

    /// DKV-011, HCN-009, RFC 6376 §5.4 and §3.5: each name in `h=` gets a `dkim.h_name` with
    /// the name as written, and the instance and canonical form of the field it selected, or
    /// the outcome `none` when no field of that name is left. `dkim.signature_field` follows
    /// at child m + 1 with the signature field as hashed (STEP-108, and the trace part of
    /// STEP-034).
    #[test]
    fn step_034_108_the_names_of_h_and_the_signature_field() {
        let (h_tag, names) = ("from:subject:to", 3);
        let header = message(h_tag, "From: a@void.test\r\nSubject: Hi\r\n");
        let events = steps(&header, false);
        let from = r#""code":"dkim.h_name","outcome":"selected","params":{"name":{"text":"from","from":["sender"]},"instance":1,"field":{"text":"from:a@void.test\r\n","from":["sender"]}},"cite":["RFC 6376 §5.4"]"#;
        holds(&events, &child(&HEADER_HASH_STEP, 1), &[from]);
        let subject = r#""outcome":"selected","params":{"name":{"text":"subject","#;
        holds(&events, &child(&HEADER_HASH_STEP, 2), &[subject]);
        let to = r#""outcome":"none","params":{"name":{"text":"to","from":["sender"]}},"cite":["RFC 6376 §5.4","RFC 6376 §3.5"]"#;
        holds(&events, &child(&HEADER_HASH_STEP, 3), &[to]);
        let field = [
            r#""code":"dkim.signature_field","params":{"field":{"text":"dkim-signature:v=1; a=ed25519-sha256;"#,
            r#" h=from:subject:to; bh=frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=; b=","from":["sender"]}},"cite":["RFC 6376 §3.7"]"#,
        ];
        let signature_field = child(&HEADER_HASH_STEP, names + 1);
        holds(&events, &signature_field, &field);
        let header = message("from:reply-to", "From: a@void.test\r\n");
        let events = steps(&header, false);
        let reply_to = r#""outcome":"none","params":{"name":{"text":"reply-to","#;
        holds(&events, &child(&HEADER_HASH_STEP, 2), &[reply_to]);
    }

    /// HCN-004, ADR 0028, RFC 6376 §3.5, §3.7 and §5.4: a name that selected the signature's
    /// own field has the outcome `own_field` with its instance, and the caution at its child 1
    /// (the trace part of STEP-036).
    #[test]
    fn step_036_a_name_that_selects_the_signature_s_own_field() {
        let older =
            "DKIM-Signature: v=1; a=ed25519-sha256; d=void.test; s=t; h=from; bh=YWJj; b=YWJj\r\n";
        let rest = [older, "From: a@void.test\r\n"].concat();
        let header = message("from:dkim-signature:dkim-signature", &rest);
        let events = steps(&header, false);
        let selected = [r#""outcome":"selected""#, r#""instance":1"#];
        holds(&events, &child(&HEADER_HASH_STEP, 2), &selected);
        let own = [
            r#""outcome":"own_field""#,
            r#""instance":2,"field":{"text":"dkim-signature:v=1; a=ed25519-sha256;"#,
            r#"b=AAAA\r\n","from":["sender"]}"#,
        ];
        holds(&events, &child(&HEADER_HASH_STEP, 3), &own);
        let caution = r#""kind":"caution","code":"dkim.caution.own_field","cite":["RFC 6376 §3.5","RFC 6376 §3.7","RFC 6376 §5.4"]"#;
        holds(&events, &child(&child(&HEADER_HASH_STEP, 3), 1), &[caution]);
        let none = child(&child(&HEADER_HASH_STEP, 2), 1);
        assert!(at(&events, &none).is_none(), "{events:?}");
    }

    /// DKV-010, RFC 6376 §5.4 and §8.15: a signature that passed with `h=` naming From only as
    /// many times as the message has From fields gets the caution at child m + 2. One that
    /// didn't pass gets none (the trace part of STEP-030).
    #[test]
    fn step_030_from_not_oversigned() {
        let (h_tag, names) = ("from:to:subject", 3);
        let header = message(h_tag, "From: a@void.test\r\n");
        let events = steps(&header, true);
        let caution = r#""kind":"caution","code":"dkim.caution.from_not_oversigned","cite":["RFC 6376 §5.4","RFC 6376 §8.15"]"#;
        let position = child(&HEADER_HASH_STEP, names + 2);
        holds(&events, &position, &[caution]);
        let events = steps(&header, false);
        assert!(at(&events, &position).is_none(), "{events:?}");
    }

    /// DKV-010, DKV-011, RFC 6376 §5.4: with `h=` naming `from` once more than the message has
    /// From fields, the second `from` has the outcome `none`, and the signature gets no From
    /// caution (the trace part of STEP-031).
    #[test]
    fn step_031_an_oversigned_from_gets_no_caution() {
        let (h_tag, names) = ("from:from:to:subject", 4);
        let header = message(h_tag, "From: a@void.test\r\n");
        let events = steps(&header, true);
        let second = child(&HEADER_HASH_STEP, 2);
        holds(&events, &second, &[r#""outcome":"none""#]);
        let caution = child(&HEADER_HASH_STEP, names + 2);
        assert!(at(&events, &caution).is_none(), "{events:?}");
    }
}
