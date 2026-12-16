//! The trace steps of draft-09 §14.4: `dkim2.envelope`, the envelope against the highest
//! DKIM2-Signature field, with the hint of ADS-024 below a path that differs only in quoting
//! (TRC-002).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use super::codes::{Dkim2Code, SLOT, count, keyword, sender_data, step};
use super::custody::{Broken, Chain, Passed, Sent, Walk, digits};
use super::fields::set::Fields;
use super::fields::signature::{Custody, Signature};
use crate::address::envelope::{ForwardPath, Mailbox, ReversePath};
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{EventKind, Value};

/// `dkim2.custody`, child 3 of `dkim2.verify`
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim2-tree)).
pub(crate) const CUSTODY: u64 = 3;

/// `dkim2.envelope`, child 1 of `dkim2.custody`, and `dkim2.hint.quoted_local_part`, child 1
/// of `dkim2.envelope`
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim2-tree)).
const FIRST: u64 = 1;

/// The cites of `dkim2.envelope`.
const ENVELOPE_CITES: [&str; 2] = [
    "draft-ietf-dkim-dkim2-spec-09 §12.2",
    "draft-ietf-dkim-dkim2-spec-09 §14.4",
];

/// The cites of `dkim2.envelope` when the highest signature has `nd=`.
const NEXT_CITES: [&str; 3] = [
    "draft-ietf-dkim-dkim2-spec-09 §12.2",
    "draft-ietf-dkim-dkim2-spec-09 §14.4",
    "draft-ietf-dkim-dkim2-spec-09 §12.3",
];

/// The parameters of a step, in the order its entry lists them.
type Params = Vec<(&'static str, Value)>;

/// The header section and the DKIM2 fields read from it.
type Source<'a> = (&'a [u8], &'a Fields);

/// Records `dkim2.envelope` for the envelope check of `walk`, the chain of custody of the
/// fields of `source` against the envelope `sent`: matched, awaiting the caller's signature,
/// or the path that broke a rule, with its string and the hint of ADS-024.
pub(crate) fn record_envelope(
    recorder: &mut Recorder,
    (source, sent): (Source<'_>, &Sent<'_>),
    walk: &Walk,
) {
    if !recorder.records() {
        return;
    }
    let mut params = Vec::new();
    let mut quoted = None;
    let (outcome, cite, decided): (_, &[&str], _) = match (walk.passed.first(), &walk.chain) {
        (Some(Passed::Envelope { at }), _) => {
            push_number(&mut params, source, *at);
            ("matched", &ENVELOPE_CITES, false)
        }
        // An nd= that awaits the caller decides dkim2.custody, unless a link below breaks a
        // rule. Whether dkim2.custody decides the result rests on the other checks (ADR 0086).
        (Some(Passed::Awaiting { at }), chain) => {
            push_number(&mut params, source, *at);
            push_next(&mut params, source, *at);
            let decided = matches!(chain, Ok(Chain::Awaiting { .. }));
            ("awaiting", &NEXT_CITES, decided)
        }
        (_, Err(broken)) => {
            let Some(cite) = push_broken(&mut params, (source, sent), broken, &mut quoted) else {
                return;
            };
            ("fail", cite, true)
        }
        // Valid fields hold a signature, and the envelope check runs first, so a walk with no
        // envelope check and no broken rule has no envelope to show.
        (_, Ok(_)) => return,
    };
    let position = [SLOT, CUSTODY, FIRST];
    let code = &Dkim2Code::Envelope;
    let envelope = step(&position, code, Some(outcome), &params, cite, decided);
    recorder.record(&envelope);
    if let Some((recorded, envelope)) = quoted {
        record_hint(recorder, &position, recorded, envelope);
    }
}

/// Adds the parameters of `broken`, a rule of the envelope check, with its string, and puts
/// into `quoted` the local parts that differ only in quoting. Gives the cites of the step, or
/// `None` for a rule of a later check.
fn push_broken<'a>(
    params: &mut Params,
    (source, sent): (Source<'a>, &Sent<'a>),
    broken: &Broken,
    quoted: &mut Option<(&'a [u8], &'a [u8])>,
) -> Option<&'static [&'static str]> {
    let cite: &'static [&'static str] = match broken {
        Broken::MailFrom {
            at,
            quoting,
            sent: octets,
        } => {
            push_path(params, source, *at, ("mail_from", None, octets));
            if *quoting {
                *quoted = mail_from_parts(source, *at, sent);
            }
            &ENVELOPE_CITES
        }
        Broken::RcptTo {
            at,
            index,
            quoting,
            sent: octets,
        } => {
            push_path(params, source, *at, ("rcpt_to", Some(*index), octets));
            if let Some(place) = quoting {
                *quoted = rcpt_to_parts(source, (*at, *place), (sent, *index));
            }
            &ENVELOPE_CITES
        }
        Broken::UnexpectedNext { at } => {
            push_number(params, source, *at);
            push_next(params, source, *at);
            params.push(("rule", keyword("unexpected_next")));
            &NEXT_CITES
        }
        Broken::MailFromDomain { .. }
        | Broken::Next { .. }
        | Broken::MailFromLink { .. }
        | Broken::DomainLink { .. } => return None,
    };
    if let Some(text) = broken.draft_text(source.0, source.1) {
        params.push(("draft_text", sender_data(text.as_bytes())));
    }
    Some(cite)
}

/// Records `dkim2.hint.quoted_local_part` below `envelope` for the local part `recorded`, of a
/// path that the signature recorded, and `sent`, of the envelope (ADS-024).
fn record_hint(recorder: &mut Recorder, envelope: &[u64], recorded: &[u8], sent: &[u8]) {
    let position = [envelope, &[FIRST]].concat();
    let params = [
        ("recorded", sender_data(recorded)),
        ("envelope", sender_data(sent)),
    ];
    recorder.record(&Step {
        position: &position,
        kind: EventKind::Hint,
        code: &Dkim2Code::QuotedLocalPart,
        outcome: None,
        params: &params,
        cite: &["RFC 5321 §4.1.2", "draft-ietf-dkim-dkim2-spec-09 §14.4"],
        decided: true,
    });
}

/// Adds the parameters of an envelope path that failed: `number`, `rule`, `index` from 1 for
/// the RCPT TO at the place `index`, and `sent`, the path as the verifying caller gave it.
fn push_path(
    params: &mut Params,
    source: Source<'_>,
    at: usize,
    (rule, index, sent): (&'static str, Option<usize>, &[u8]),
) {
    push_number(params, source, at);
    params.push(("rule", keyword(rule)));
    if let Some(index) = index {
        params.push(("index", count(index.saturating_add(1))));
    }
    params.push(("sent", sender_data(sent)));
}

/// Adds `number`, the `i=` digits of the signature at `at` as written. Valid fields hold them.
fn push_number(params: &mut Params, (raw, fields): Source<'_>, at: usize) {
    if let Some(digits) = digits(raw, fields, at) {
        params.push(("number", Value::Number(digits.to_owned())));
    }
}

/// Adds `next`, the `nd=` of the signature at `at` as written, when it has one.
fn push_next(params: &mut Params, source: Source<'_>, at: usize) {
    if let Some((value, signature)) = placed(source, at)
        && let Custody::Next(next) = &signature.custody
        && let Some(written) = value.get(next.written.clone())
    {
        params.push(("next", sender_data(written)));
    }
}

/// The value of the DKIM2-Signature field at `at` of `fields`, in which the ranges of its
/// domains count, and the signature it holds.
fn placed<'a>((raw, fields): Source<'a>, at: usize) -> Option<(&'a [u8], &'a Signature)> {
    let placed = fields.signatures.get(at)?;
    Some((raw.get(placed.value.clone())?, &placed.field))
}

/// The local parts of `mf=` of the signature at `at` and of MAIL FROM in `sent`, as written.
fn mail_from_parts<'a>(
    source: Source<'a>,
    at: usize,
    sent: &Sent<'a>,
) -> Option<(&'a [u8], &'a [u8])> {
    let (_, signature) = placed(source, at)?;
    let Custody::Envelope { mail_from, .. } = &signature.custody else {
        return None;
    };
    let (ReversePath::Mailbox(recorded), ReversePath::Mailbox(envelope)) =
        (&mail_from.path, &sent.mail_from.path)
    else {
        return None;
    };
    let recorded = local_part(&mail_from.octets, recorded)?;
    Some((recorded, local_part(&sent.mail_from.octets, envelope)?))
}

/// The local parts of the path at `place` of `rt=` of the signature at `at` and of the RCPT TO
/// at `index` of `sent`, as written.
fn rcpt_to_parts<'a>(
    source: Source<'a>,
    (at, place): (usize, usize),
    (sent, index): (&Sent<'a>, usize),
) -> Option<(&'a [u8], &'a [u8])> {
    let (_, signature) = placed(source, at)?;
    let Custody::Envelope { recipients, .. } = &signature.custody else {
        return None;
    };
    let recorded = recipients.get(place)?;
    let (first, rest) = sent.rcpt_to;
    let envelope = match index.checked_sub(1) {
        None => first,
        Some(later) => rest.get(later)?,
    };
    let (ForwardPath::Mailbox(left), ForwardPath::Mailbox(right)) =
        (&recorded.path, &envelope.path)
    else {
        return None;
    };
    let recorded_part = local_part(&recorded.octets, left)?;
    Some((recorded_part, local_part(&envelope.octets, right)?))
}

/// The local part of `mailbox` as `octets` writes it.
fn local_part<'a>(octets: &'a [u8], mailbox: &Mailbox) -> Option<&'a [u8]> {
    octets.get(mailbox.local_part.written.clone())
}

#[cfg(test)]
mod tests {
    use super::record_envelope;
    use crate::dkim2::custody::tests::{envelope, header, null, paths};
    use crate::dkim2::custody::{Sent, check};
    use crate::dkim2::field_steps::tests::{Events, at, events, holds};
    use crate::dkim2::fields::set::read;
    use crate::header::section::split;
    use crate::trace::recorder::Recorder;
    use crate::{Domain, Level, Limits, Parties};

    /// The caller as the only party.
    const CALLER: Parties = Parties {
        caller: true,
        dns: false,
        sender: false,
    };

    /// The steps that checking the envelope records for DKIM2-Signature fields with the `i=`,
    /// `d=` and custody tags of `signatures`, MAIL FROM `mail_from`, RCPT TO `rcpt_to`, which
    /// holds one path at least, and a caller that signs as `signs_as`.
    fn steps(
        signatures: &[(&str, &str, String)],
        mail_from: &str,
        rcpt_to: &[&str],
        signs_as: &[&str],
    ) -> Events {
        let raw = header(signatures);
        let bytes = raw.as_bytes();
        let fields = read(bytes, &split(bytes), &Limits::default());
        let fields = fields.unwrap().unwrap();
        let (from, to) = paths(mail_from, rcpt_to);
        let (first, rest) = to.split_first().unwrap();
        let sent = Sent {
            mail_from: &from,
            rcpt_to: (first, rest),
        };
        let mut domains = Vec::new();
        for name in signs_as {
            domains.push(Domain::new(name.as_bytes(), name, CALLER).unwrap());
        }
        let walk = check(&fields, &sent, &domains);
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        record_envelope(&mut recorder, ((bytes, &fields), &sent), &walk);
        events(&mut recorder)
    }

    /// `text` as data from the sender, as a step writes it.
    fn data(text: &str) -> String {
        format!(r#"{{"text":"{text}","from":["sender"]}}"#)
    }

    /// TRC-002, draft-09 §12.2, §12.3, §14.4, ADR 0085: an envelope that matches, an `nd=`
    /// that awaits the caller, and one that the caller doesn't sign as (STEP-200).
    #[test]
    fn step_200_the_envelope() {
        let mail = envelope("<a@void.test>", &["<c@void.test>"]);
        let signatures = [("1", "void.test", null()), ("2", "void.test", mail)];
        let events = steps(&signatures, "<a@void.test>", &["<c@void.test>"], &[]);
        let matched = concat!(
            r#""code":"dkim2.envelope","outcome":"matched","params":{"number":"2"},"#,
            r#""cite":["draft-ietf-dkim-dkim2-spec-09 §12.2","#,
            r#""draft-ietf-dkim-dkim2-spec-09 §14.4"]"#
        );
        holds(&events, &[4, 3, 1], &[matched], &[]);
        assert!(at(&events, &[4, 3]).is_none());
        assert!(at(&events, &[4, 3, 2]).is_none());
        let next = String::from("nd=next.void.test");
        let signatures = [("1", "void.test", null()), ("2", "void.test", next)];
        let (from, to) = ("<z@void.test>", ["<q@other.test>"]);
        let events = steps(&signatures, from, &to, &["next.void.test"]);
        let awaiting = format!(
            r#""outcome":"awaiting","params":{{"number":"2","next":{}}}"#,
            data("next.void.test")
        );
        let cite = r#""draft-ietf-dkim-dkim2-spec-09 §12.3"]"#;
        holds(&events, &[4, 3, 1], &[&awaiting, cite], &[]);
        let events = steps(&signatures, from, &to, &[]);
        let text = data("FAIL: DKIM2-Signature i=2 unexpected nd= tag");
        let unexpected = format!(
            r#""outcome":"fail","params":{{"number":"2","next":{},"rule":"unexpected_next","draft_text":{text}}}"#,
            data("next.void.test")
        );
        holds(&events, &[4, 3, 1], &[&unexpected, cite], &[]);
    }

    /// ADS-024, DK2-013, draft-09 §12.2, §14.4, RFC 5321 §4.1.2: an envelope that fails names
    /// the path, and the hint shows the local parts that differ only in quoting (STEP-201,
    /// PATH-063, PATH-067).
    #[test]
    fn step_201_the_envelope_fails() {
        let both = envelope("<a@void.test>", &["<b@void.test>", "<c@void.test>"]);
        let signatures = [("1", "void.test", both)];
        let quoted = r#"<\"a\"@void.test>"#;
        let events = steps(&signatures, "<\"a\"@void.test>", &["<b@void.test>"], &[]);
        let text = data(&format!(
            "FAIL: DKIM2-Signature i=1 MAIL FROM {quoted} did not match"
        ));
        let failed = format!(
            r#""outcome":"fail","params":{{"number":"1","rule":"mail_from","sent":{},"draft_text":{text}}}"#,
            data(quoted)
        );
        holds(&events, &[4, 3, 1], &[&failed], &[]);
        let hint = format!(
            r#""kind":"hint","code":"dkim2.hint.quoted_local_part","params":{{"recorded":{},"envelope":{}}},"cite":["RFC 5321 §4.1.2","draft-ietf-dkim-dkim2-spec-09 §14.4"]"#,
            data("a"),
            data(r#"\"a\""#)
        );
        holds(&events, &[4, 3, 1, 1], &[&hint], &[]);
        let to = ["<b@void.test>", "<\"c\"@void.test>"];
        let events = steps(&signatures, "<a@void.test>", &to, &[]);
        let rcpt = format!(
            r#""rule":"rcpt_to","index":2,"sent":{}"#,
            data(r#"<\"c\"@void.test>"#)
        );
        holds(&events, &[4, 3, 1], &[&rcpt], &[]);
        let hint = format!(
            r#""recorded":{},"envelope":{}"#,
            data("c"),
            data(r#"\"c\""#)
        );
        holds(&events, &[4, 3, 1, 1], &[&hint], &[]);
        let events = steps(&signatures, "<a@void.test>", &["<d@void.test>"], &[]);
        holds(&events, &[4, 3, 1], &[r#""rule":"rcpt_to","index":1"#], &[]);
        assert!(at(&events, &[4, 3, 1, 1]).is_none());
    }
}
