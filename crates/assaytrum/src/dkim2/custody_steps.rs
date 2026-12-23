//! The trace steps of draft-12 §14.4: `dkim2.custody`, and a step for each check of the chain
//! of custody that ran, in the order it ran: `dkim2.envelope`, with the hint of ADS-024 below
//! a path that differs only in quoting, a `dkim2.domain_match` for each signature, and a
//! `dkim2.link` for each step of the walk (TRC-002).

use super::codes::{
    Dkim2Code, FROM_CALLER, FROM_SENDER, SLOT, count, data, keyword, sender_data, step,
};
use super::custody::{Broken, Chain, Link, Passed, Sent, SentPath, Walk, digits};
use super::field_steps::path_rule;
use super::fields::set::Fields;
use super::fields::signature::{Custody, Signature};
use crate::address::envelope::{ForwardPath, Mailbox, PathError, ReversePath};
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{EventKind, Parties, Value};

/// `dkim2.custody`, child 3 of `dkim2.verify`
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim2-tree)).
pub(crate) const CUSTODY: u64 = 3;

/// `dkim2.envelope`, child 1 of `dkim2.custody`, and `dkim2.hint.quoted_local_part`, child 1
/// of `dkim2.envelope`
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim2-tree)).
const FIRST: u64 = 1;

/// The position of `dkim2.envelope`, which finds an `nd=` that awaits the caller's signature.
pub(crate) const ENVELOPE: [u64; 3] = [SLOT, CUSTODY, FIRST];

/// The cites of `dkim2.envelope`.
const ENVELOPE_CITES: [&str; 2] = [
    "draft-ietf-dkim-dkim2-spec-12 §12.2",
    "draft-ietf-dkim-dkim2-spec-12 §14.4",
];

/// The cites of `dkim2.envelope` when the highest signature has `nd=`.
const NEXT_CITES: [&str; 3] = [
    "draft-ietf-dkim-dkim2-spec-12 §12.2",
    "draft-ietf-dkim-dkim2-spec-12 §14.4",
    "draft-ietf-dkim-dkim2-spec-12 §12.3",
];

/// The cites of `dkim2.envelope` when a MAIL FROM or RCPT TO breaks a rule of RFC 5321.
const UNPARSED_CITES: [&str; 3] = [
    "draft-ietf-dkim-dkim2-spec-12 §12.2",
    "draft-ietf-dkim-dkim2-spec-12 §14.4",
    "RFC 5321 §4.1.2",
];

/// The cites of `dkim2.domain_match`.
const MATCH_CITES: [&str; 3] = [
    "draft-ietf-dkim-dkim2-spec-12 §7.1",
    "draft-ietf-dkim-dkim2-spec-12 §7.2",
    "draft-ietf-dkim-dkim2-spec-12 §14.4",
];

/// The cites of `dkim2.link`, and of `dkim2.link` for `d=` against the `nd=` below.
const LINK_CITES: [&str; 2] = [
    "draft-ietf-dkim-dkim2-spec-12 §7.1",
    "draft-ietf-dkim-dkim2-spec-12 §14.4",
];
const LINK_NEXT_CITES: [&str; 3] = [
    "draft-ietf-dkim-dkim2-spec-12 §7.1",
    "draft-ietf-dkim-dkim2-spec-12 §14.4",
    "draft-ietf-dkim-dkim2-spec-12 §12.3",
];

/// The parameters of a step, in the order its entry lists them.
type Params = Vec<(&'static str, Value)>;

/// The header section and the DKIM2 fields read from it.
type Source<'a> = (&'a [u8], &'a Fields);

/// Whose chain of custody a walk is.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Chained<'a> {
    /// That of a received message, against the envelope `sent`. `later_passed` says whether
    /// every check of draft-12 §14 after the chain of custody passed: an `awaiting` decides the
    /// result only then (ADR 0086).
    Received {
        sent: &'a Sent<'a>,
        later_passed: bool,
    },
    /// That of a message to sign, with the new signature at the place `new` of
    /// [`Fields::signatures`]. It records the outgoing envelope, so there is no
    /// `dkim2.envelope` (ADR 0110).
    ToSign { new: usize },
}

/// Records `dkim2.custody` at `position` for `walk`, the chain of custody `chained` of the
/// fields of `source`, and a step for each check that ran.
pub(crate) fn record_custody(
    recorder: &mut Recorder,
    position: &[u64],
    (source, chained): (Source<'_>, Chained<'_>),
    walk: &Walk,
) {
    if !recorder.records() {
        return;
    }
    // The checks run in a fixed order and stop at the first broken rule, so counting them from
    // 1 gives the child numbers of the trace codes. The envelope check has child 1.
    let (mut child, later_passed, new) = match chained {
        Chained::Received { sent, later_passed } => {
            record_envelope(recorder, (source, sent), walk, later_passed);
            (0_u64, later_passed, None)
        }
        Chained::ToSign { new } => (FIRST, true, Some(new)),
    };
    for passed in &walk.passed {
        child = child.saturating_add(1);
        let position = [position, &[child]].concat();
        record_passed(recorder, &position, (source, new), *passed);
    }
    let mut params = Vec::new();
    let (outcome, decided) = match &walk.chain {
        Ok(Chain::Holds) => ("holds", false),
        Ok(Chain::Awaiting { .. }) => {
            params.push(("check", Value::Count(FIRST)));
            ("awaiting", later_passed)
        }
        // No check of §14 runs after a broken rule.
        Err(broken) => {
            child = child.saturating_add(1);
            let position = [position, &[child]].concat();
            record_later(recorder, &position, source, broken);
            params.push(("check", Value::Count(child)));
            ("fail", true)
        }
    };
    let code = &Dkim2Code::Custody;
    let cite = ["draft-ietf-dkim-dkim2-spec-12 §14.4"];
    let custody = step(position, code, Some(outcome), &params, &cite, decided);
    recorder.record(&custody);
}

/// The position of the step of a check that broke a rule after the checks `passed`, numbered
/// as `record_custody` numbers it.
pub(crate) fn broken_step(passed: &[Passed]) -> Vec<u64> {
    let mut child = 0_u64;
    for _ in passed {
        child = child.saturating_add(1);
    }
    vec![SLOT, CUSTODY, child.saturating_add(1)]
}

/// Records the step at `position` for `passed`, a check after the envelope that passed. The
/// signature at the place `new`, if given, is the new one of DKIM2 signing.
fn record_passed(
    recorder: &mut Recorder,
    position: &[u64],
    (source, new): (Source<'_>, Option<usize>),
    passed: Passed,
) {
    let mut params = Vec::new();
    let (code, outcome, cite): (_, _, &[&str]) = match passed {
        Passed::Domain { at } => {
            push_domains(&mut params, source, at, party(at, new));
            (&Dkim2Code::DomainMatch, "matched", &MATCH_CITES)
        }
        Passed::NoDomain { at } => {
            push_number(&mut params, source, at);
            (&Dkim2Code::DomainMatch, "skipped", &MATCH_CITES)
        }
        Passed::Link { at, below, kind } => {
            let cite = push_link(&mut params, source, (at, below), kind);
            (&Dkim2Code::Link, "matched", cite)
        }
        // record_envelope records the envelope check.
        Passed::Envelope { .. } | Passed::Awaiting { .. } => return,
    };
    recorder.record(&step(position, code, Some(outcome), &params, cite, false));
}

/// Records the step at `position` for `broken`, a rule of a check after the envelope, with the
/// string of draft-12 §14.4.
fn record_later(recorder: &mut Recorder, position: &[u64], source: Source<'_>, broken: &Broken) {
    let mut params = Vec::new();
    let (code, cite): (_, &[&str]) = match *broken {
        Broken::MailFromDomain { at } => {
            // A new signature can't break this rule: `Signing::new` checks it (VAL-246).
            push_domains(&mut params, source, at, FROM_SENDER);
            (&Dkim2Code::DomainMatch, &MATCH_CITES)
        }
        Broken::Next { at, below } => {
            let cite = push_link(&mut params, source, (at, below), Link::Next);
            (&Dkim2Code::Link, cite)
        }
        Broken::MailFromLink { at, below } => {
            let cite = push_link(&mut params, source, (at, below), Link::MailFrom);
            (&Dkim2Code::Link, cite)
        }
        Broken::DomainLink { at, below } => {
            let cite = push_link(&mut params, source, (at, below), Link::Domain);
            (&Dkim2Code::Link, cite)
        }
        // record_envelope records the rules of the envelope check.
        Broken::MailFrom { .. } | Broken::RcptTo { .. } | Broken::UnexpectedNext { .. } => return,
    };
    push_text(&mut params, source, broken);
    recorder.record(&step(position, code, Some("fail"), &params, cite, true));
}

/// Records `dkim2.envelope` for the envelope check of `walk`, the chain of custody of the
/// fields of `source` against the envelope `sent`: matched, awaiting the caller's signature,
/// or the path that broke a rule, with its string and the hint of ADS-024. `later_passed` is
/// as for [`record_custody`].
fn record_envelope(
    recorder: &mut Recorder,
    (source, sent): (Source<'_>, &Sent<'_>),
    walk: &Walk,
    later_passed: bool,
) {
    let mut params = Vec::new();
    let mut quoted = None;
    let (outcome, cite, decided): (_, &[&str], _) = match (walk.passed.first(), &walk.chain) {
        (Some(Passed::Envelope { at }), _) => {
            push_number(&mut params, source, *at);
            ("matched", &ENVELOPE_CITES, false)
        }
        // An nd= that awaits the caller decides dkim2.custody, unless a link below breaks a
        // rule, and is on the decided path only when every later check passed (ADR 0086).
        (Some(Passed::Awaiting { at }), chain) => {
            push_number(&mut params, source, *at);
            push_next(&mut params, source, *at);
            let decided = later_passed && matches!(chain, Ok(Chain::Awaiting { .. }));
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
        // ADR 0102: `sent` holds the path whole, as the verifying caller gave it.
        Broken::MailFrom { at, quoting, .. } => {
            let octets = &sent.mail_from.octets;
            push_path(params, source, *at, ("mail_from", None, octets));
            if *quoting {
                *quoted = mail_from_parts(source, *at, sent);
            }
            push_unparsed(params, &sent.mail_from.path)
        }
        Broken::RcptTo {
            at,
            index,
            quoting,
            sent: shown,
        } => match nth_rcpt_to(sent, *index) {
            Some(path) => {
                push_path(params, source, *at, ("rcpt_to", Some(*index), &path.octets));
                if let Some(place) = quoting {
                    *quoted = rcpt_to_parts(source, (*at, *place), (sent, *index));
                }
                push_unparsed(params, &path.path)
            }
            // The walk takes `index` from `sent`, so it names a RCPT TO.
            None => {
                push_path(params, source, *at, ("rcpt_to", Some(*index), shown));
                &ENVELOPE_CITES
            }
        },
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
    push_text(params, source, broken);
    Some(cite)
}

/// Adds `draft_text`, the string of draft-12 §14.4 for `broken`.
fn push_text(params: &mut Params, (raw, fields): Source<'_>, broken: &Broken) {
    if let Some(text) = broken.draft_text(raw, fields) {
        params.push(("draft_text", sender_data(text.as_bytes())));
    }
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
        cite: &["RFC 5321 §4.1.2", "draft-ietf-dkim-dkim2-spec-12 §14.4"],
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

/// Adds `path_rule` or `limit`, and `path_offset`, when `path`, of a MAIL FROM or RCPT TO,
/// doesn't parse, and gives the cites of the step (ADR 0102).
fn push_unparsed<T>(params: &mut Params, path: &Result<T, PathError>) -> &'static [&'static str] {
    match path {
        Ok(_) => &ENVELOPE_CITES,
        Err(PathError::Syntax(rule, offset)) => {
            params.push(("path_rule", keyword(path_rule(*rule))));
            params.push(("path_offset", count(*offset)));
            &UNPARSED_CITES
        }
        // A path over address_size (SAF-002) breaks no rule of RFC 5321 to cite.
        Err(PathError::TooLong(limit)) => {
            params.push(("limit", keyword("address_size")));
            params.push(("path_offset", count(*limit)));
            &ENVELOPE_CITES
        }
    }
}

/// Adds `number`, the `i=` digits of the signature at `at` as written. Valid fields hold them.
fn push_number(params: &mut Params, (raw, fields): Source<'_>, at: usize) {
    if let Some(digits) = digits(raw, fields, at) {
        params.push(("number", Value::Number(digits.to_owned())));
    }
}

/// Who controls the domains of the signature at `at`: the signing caller for the new one of DKIM2
/// signing, at the place `new`, and the sender for every other.
fn party(at: usize, new: Option<usize>) -> Parties {
    match new == Some(at) {
        true => FROM_CALLER,
        false => FROM_SENDER,
    }
}

/// Adds `number`, `mail_from`, the path that `mf=` decodes to when it isn't `<>`, and `domain`,
/// `d=` as written, of the signature at `at`, whose domains `from` controls.
fn push_domains(params: &mut Params, source: Source<'_>, at: usize, from: Parties) {
    push_number(params, source, at);
    let Some((value, signature)) = placed(source, at) else {
        return;
    };
    if let Custody::Envelope { mail_from, .. } = &signature.custody
        && let ReversePath::Mailbox(_) = mail_from.path
    {
        params.push(("mail_from", data(&mail_from.octets, from)));
    }
    if let Some(domain) = value.get(signature.domain.written.clone()) {
        params.push(("domain", data(domain, from)));
    }
}

/// Adds `number`, `below` and `compared` for the signature at `upper` against the one at
/// `below`, which compared `kind`, and gives the cites of the step.
fn push_link(
    params: &mut Params,
    source: Source<'_>,
    (upper, below): (usize, usize),
    kind: Link,
) -> &'static [&'static str] {
    push_number(params, source, upper);
    if let Some(digits) = digits(source.0, source.1, below) {
        params.push(("below", Value::Number(digits.to_owned())));
    }
    let (compared, cite): (_, &'static [&'static str]) = match kind {
        Link::MailFrom => ("mail_from", &LINK_CITES),
        Link::Domain => ("domain", &LINK_CITES),
        Link::Next => ("next", &LINK_NEXT_CITES),
    };
    params.push(("compared", keyword(compared)));
    cite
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
    let (ReversePath::Mailbox(recorded), Ok(ReversePath::Mailbox(envelope))) =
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
    let envelope = nth_rcpt_to(sent, index)?;
    let (ForwardPath::Mailbox(left), Ok(ForwardPath::Mailbox(right))) =
        (&recorded.path, &envelope.path)
    else {
        return None;
    };
    let recorded_part = local_part(&recorded.octets, left)?;
    Some((recorded_part, local_part(&envelope.octets, right)?))
}

/// The RCPT TO at `index` of `sent`, counted from 0 in the caller's order.
fn nth_rcpt_to<'a>(sent: &Sent<'a>, index: usize) -> Option<&'a SentPath<ForwardPath>> {
    let (first, rest) = sent.rcpt_to;
    match index.checked_sub(1) {
        None => Some(first),
        Some(later) => rest.get(later),
    }
}

/// The local part of `mailbox` as `octets` writes it.
fn local_part<'a>(octets: &'a [u8], mailbox: &Mailbox) -> Option<&'a [u8]> {
    octets.get(mailbox.local_part.written.clone())
}

#[cfg(test)]
mod tests {
    use super::{Chained, record_custody, record_envelope};
    use crate::dkim2::codes::{Dkim2Code, SLOT, step};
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

    /// What a test records: `dkim2.envelope` alone, or the chain of custody at a level, with
    /// whether every check after it passed, below a stand-in for `dkim2.verify`.
    #[derive(Clone, Copy)]
    enum Record {
        Envelope,
        Custody(Level, bool),
    }

    /// The steps that checking the envelope records for the arguments of [`recorded`].
    fn steps(
        signatures: &[(&str, &str, String)],
        mail_from: &str,
        rcpt_to: &[&str],
        signs_as: &[&str],
    ) -> Events {
        recorded(Record::Envelope, signatures, (mail_from, rcpt_to), signs_as)
    }

    /// The steps of the chain of custody at the full level for the arguments of [`recorded`],
    /// with every check after it passed.
    fn chain(
        signatures: &[(&str, &str, String)],
        mail_from: &str,
        rcpt_to: &[&str],
        signs_as: &[&str],
    ) -> Events {
        let record = Record::Custody(Level::Full, true);
        recorded(record, signatures, (mail_from, rcpt_to), signs_as)
    }

    /// The steps that `record` gives for DKIM2-Signature fields with the `i=`, `d=` and custody
    /// tags of `signatures`, MAIL FROM `mail_from`, RCPT TO `rcpt_to`, which holds one path at
    /// least, and a caller that signs as `signs_as`.
    fn recorded(
        record: Record,
        signatures: &[(&str, &str, String)],
        (mail_from, rcpt_to): (&str, &[&str]),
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
        let source = (bytes, &fields);
        let Record::Custody(level, later_passed) = record else {
            let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
            record_envelope(&mut recorder, (source, &sent), &walk, true);
            return events(&mut recorder);
        };
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let chained = Chained::Received {
            sent: &sent,
            later_passed,
        };
        record_custody(&mut recorder, &[4, 3], (source, chained), &walk);
        // A stand-in for dkim2.verify, the top step that the evaluation records.
        recorder.record(&step(&[SLOT], &Dkim2Code::Tag, None, &[], &[], false));
        events(&mut recorder)
    }

    /// `text` as data from the sender, as a step writes it.
    fn data(text: &str) -> String {
        format!(r#"{{"text":"{text}","from":["sender"]}}"#)
    }

    /// TRC-002, draft-12 §12.2, §12.3, §14.4, ADR 0085: an envelope that matches, an `nd=`
    /// that awaits the caller, and one that the caller doesn't sign as (STEP-200).
    #[test]
    fn step_200_the_envelope() {
        let mail = envelope("<a@void.test>", &["<c@void.test>"]);
        let signatures = [("1", "void.test", null()), ("2", "void.test", mail)];
        let events = steps(&signatures, "<a@void.test>", &["<c@void.test>"], &[]);
        let matched = concat!(
            r#""code":"dkim2.envelope","outcome":"matched","params":{"number":"2"},"#,
            r#""cite":["draft-ietf-dkim-dkim2-spec-12 §12.2","#,
            r#""draft-ietf-dkim-dkim2-spec-12 §14.4"]"#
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
        let cite = r#""draft-ietf-dkim-dkim2-spec-12 §12.3"]"#;
        holds(&events, &[4, 3, 1], &[&awaiting, cite], &[]);
        let events = steps(&signatures, from, &to, &[]);
        let text = data("FAIL: DKIM2-Signature i=2 unexpected nd= tag");
        let unexpected = format!(
            r#""outcome":"fail","params":{{"number":"2","next":{},"rule":"unexpected_next","draft_text":{text}}}"#,
            data("next.void.test")
        );
        holds(&events, &[4, 3, 1], &[&unexpected, cite], &[]);
    }

    /// ADS-024, DK2-013, draft-12 §12.2, §14.4, RFC 5321 §4.1.2: an envelope that fails names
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
            r#""kind":"hint","code":"dkim2.hint.quoted_local_part","params":{{"recorded":{},"envelope":{}}},"cite":["RFC 5321 §4.1.2","draft-ietf-dkim-dkim2-spec-12 §14.4"]"#,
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

    /// TRC-002, draft-12 §12.2, §14.4, RFC 5321 §4.1.2, ADR 0102: a MAIL FROM or RCPT TO that
    /// doesn't parse gives the rule it broke or the limit, and the byte where the parser stopped
    /// (STEP-255).
    #[test]
    fn step_255_a_value_that_isnt_a_path() {
        let mail = envelope("<a@void.test>", &["<b@void.test>"]);
        let signatures = [("1", "void.test", mail)];
        let to = ["<b@void.test>"];
        let events = steps(&signatures, "a@void.test", &to, &[]);
        let failed = format!(
            r#""outcome":"fail","params":{{"number":"1","rule":"mail_from","sent":{},"path_rule":"Path","path_offset":0,"draft_text":{}}},"cite":["draft-ietf-dkim-dkim2-spec-12 §12.2","draft-ietf-dkim-dkim2-spec-12 §14.4","RFC 5321 §4.1.2"]"#,
            data("a@void.test"),
            data("FAIL: DKIM2-Signature i=1 MAIL FROM a@void.test did not match")
        );
        holds(&events, &[4, 3, 1], &[&failed], &[]);
        assert!(at(&events, &[4, 3, 1, 1]).is_none());
        let two = ["<b@void.test>", "<c@void.test"];
        let events = steps(&signatures, "<a@void.test>", &two, &[]);
        let rcpt = format!(
            r#""rule":"rcpt_to","index":2,"sent":{},"path_rule":"Path","path_offset":12,"#,
            data("<c@void.test")
        );
        holds(&events, &[4, 3, 1], &[&rcpt], &[]);
        assert!(at(&events, &[4, 3, 1, 1]).is_none());
        // One octet more than the default address_size.
        let long = format!("<{}@void.test>", "a".repeat(1024 - 11));
        let events = steps(&signatures, &long, &to, &[]);
        let limit = r#""limit":"address_size","path_offset":1024,"#;
        let cite = r#"},"cite":["draft-ietf-dkim-dkim2-spec-12 §12.2","draft-ietf-dkim-dkim2-spec-12 §14.4"]"#;
        holds(&events, &[4, 3, 1], &[limit, cite], &["path_rule"]);
        assert!(at(&events, &[4, 3, 1, 1]).is_none());
    }

    /// TRC-002, draft-12 §14.4, ADR 0102: `sent` keeps a MAIL FROM that doesn't parse whole, and
    /// `draft_text` shows its first `address_size` octets with no control octet (STEP-256).
    #[test]
    fn step_256_the_trace_keeps_the_whole_value() {
        let mail = envelope("<a@void.test>", &["<b@void.test>"]);
        let signatures = [("1", "void.test", mail)];
        let to = ["<b@void.test>"];
        // One octet more than the default address_size.
        let long = format!("<{}@void.test>", "a".repeat(1024 - 11));
        let events = steps(&signatures, &long, &to, &[]);
        let sent = format!(r#""sent":{},"#, data(&long));
        // The first 1,024 octets: all but the `>`.
        let first = format!("<{}@void.test", "a".repeat(1024 - 11));
        let shown = format!("FAIL: DKIM2-Signature i=1 MAIL FROM {first} did not match");
        let text = format!(r#""draft_text":{}"#, data(&shown));
        holds(&events, &[4, 3, 1], &[&sent, &text], &[]);
        let long = format!("<{}@void.test>", "c".repeat(1024 - 11));
        let events = steps(&signatures, "<a@void.test>", &[&long], &[]);
        let sent = format!(r#""sent":{},"#, data(&long));
        let first = format!("<{}@void.test", "c".repeat(1024 - 11));
        let shown = format!("FAIL: DKIM2-Signature i=1 RCPT TO {first} did not match");
        let text = format!(r#""draft_text":{}"#, data(&shown));
        holds(&events, &[4, 3, 1], &[&sent, &text], &[]);
        let events = steps(&signatures, "<a@void.test>\r\nX", &to, &[]);
        let sent = format!(r#""sent":{},"#, data(r"<a@void.test>\r\nX"));
        let cleaned = "<a@void.test>\u{FFFD}\u{FFFD}X";
        let shown = format!("FAIL: DKIM2-Signature i=1 MAIL FROM {cleaned} did not match");
        let text = format!(r#""draft_text":{}"#, data(&shown));
        holds(&events, &[4, 3, 1], &[&sent, &text], &[]);
    }

    /// TRC-002, draft-12 §7.1, §14.4: a chain that holds gives a step for each check, in the
    /// order the checks ran (STEP-202).
    #[test]
    fn step_202_a_chain_that_holds() {
        let mail = envelope("<a@void.test>", &["<c@void.test>"]);
        let signatures = [("1", "void.test", null()), ("2", "void.test", mail)];
        let events = chain(&signatures, "<a@void.test>", &["<c@void.test>"], &[]);
        let matched = r#""code":"dkim2.envelope","outcome":"matched","params":{"number":"2"}"#;
        holds(&events, &[4, 3, 1], &[matched], &[]);
        let skipped = r#""code":"dkim2.domain_match","outcome":"skipped","params":{"number":"1"}"#;
        holds(&events, &[4, 3, 2], &[skipped], &[]);
        let domain = format!(
            r#""outcome":"matched","params":{{"number":"2","mail_from":{},"domain":{}}}"#,
            data("<a@void.test>"),
            data("void.test")
        );
        let cite =
            r#""cite":["draft-ietf-dkim-dkim2-spec-12 §7.1","draft-ietf-dkim-dkim2-spec-12 §7.2","#;
        holds(&events, &[4, 3, 3], &[&domain, cite], &[]);
        let link = concat!(
            r#""code":"dkim2.link","outcome":"matched","#,
            r#""params":{"number":"2","below":"1","compared":"mail_from"}"#
        );
        holds(&events, &[4, 3, 4], &[link], &[]);
        let custody = r#""code":"dkim2.custody","outcome":"holds","cite""#;
        holds(&events, &[4, 3], &[custody], &["params"]);
        assert!(at(&events, &[4, 3, 5]).is_none());
    }

    /// DK2-013, draft-12 §7.1, §14.4, ADR 0085: the steps stop at the check that broke a rule,
    /// which carries the string, and the parent names it (STEP-203).
    #[test]
    fn step_203_the_check_that_fails() {
        let mail = envelope("<a@void.test>", &["<c@void.test>"]);
        let signatures = [
            ("1", "void.test", null()),
            ("2", "void.test", mail),
            ("3", "other.test", null()),
        ];
        let events = chain(&signatures, "<>", &["<b@void.test>"], &[]);
        holds(
            &events,
            &[4, 3, 1],
            &[r#""outcome":"matched","params":{"number":"3"}"#],
            &[],
        );
        for (child, outcome) in [(2, "skipped"), (3, "matched"), (4, "skipped")] {
            let found = format!(r#""code":"dkim2.domain_match","outcome":"{outcome}""#);
            holds(&events, &[4, 3, child], &[&found], &[]);
        }
        let link = r#""params":{"number":"2","below":"1","compared":"mail_from"}"#;
        holds(&events, &[4, 3, 5], &[link], &[]);
        let text = data("FAIL: DKIM2-Signature i=3 d= does not match the rt= of i=2");
        let failed = format!(
            r#""outcome":"fail","params":{{"number":"3","below":"2","compared":"domain","draft_text":{text}}}"#
        );
        holds(&events, &[4, 3, 6], &[&failed], &[]);
        let custody = r#""code":"dkim2.custody","outcome":"fail","params":{"check":6}"#;
        holds(&events, &[4, 3], &[custody], &[]);
        assert!(at(&events, &[4, 3, 7]).is_none());
        let other = envelope("<a@other.test>", &["<b@void.test>"]);
        let signatures = [("1", "void.test", other)];
        let events = chain(&signatures, "<a@other.test>", &["<b@void.test>"], &[]);
        let text = data("FAIL: DKIM2-Signature i=1 mf= and d= do not match");
        let failed = format!(
            r#""outcome":"fail","params":{{"number":"1","mail_from":{},"domain":{},"draft_text":{text}}}"#,
            data("<a@other.test>"),
            data("void.test")
        );
        holds(&events, &[4, 3, 2], &[&failed], &[]);
        holds(&events, &[4, 3], &[r#""params":{"check":2}"#], &[]);
        assert!(at(&events, &[4, 3, 3]).is_none());
    }

    /// draft-12 §12.3, §14.4, ADR 0085: an `nd=` that awaits the caller, one that the caller
    /// doesn't sign as, and a `d=` above an `nd=` that names another domain (STEP-204).
    #[test]
    fn step_204_the_next_domain() {
        let next = String::from("nd=next.void.test");
        let signatures = [("1", "void.test", null()), ("2", "void.test", next.clone())];
        let (from, to) = ("<z@void.test>", ["<q@other.test>"]);
        let events = chain(&signatures, from, &to, &["next.void.test"]);
        let awaiting = format!(
            r#""outcome":"awaiting","params":{{"number":"2","next":{}}}"#,
            data("next.void.test")
        );
        holds(&events, &[4, 3, 1], &[&awaiting], &[]);
        for child in [2, 3] {
            holds(&events, &[4, 3, child], &[r#""outcome":"skipped""#], &[]);
        }
        let link = r#""outcome":"matched","params":{"number":"2","below":"1","compared":"domain"}"#;
        holds(&events, &[4, 3, 4], &[link], &[]);
        let custody = r#""code":"dkim2.custody","outcome":"awaiting","params":{"check":1}"#;
        holds(&events, &[4, 3], &[custody], &[]);
        let events = chain(&signatures, from, &to, &[]);
        holds(&events, &[4, 3, 1], &[r#""rule":"unexpected_next""#], &[]);
        holds(
            &events,
            &[4, 3],
            &[r#""outcome":"fail","params":{"check":1}"#],
            &[],
        );
        assert!(at(&events, &[4, 3, 2]).is_none());
        let above = [
            ("1", "void.test", null()),
            ("2", "void.test", next),
            ("3", "other.void.test", null()),
        ];
        let events = chain(&above, "<>", &["<b@void.test>"], &[]);
        let text = data("FAIL: DKIM2-Signature i=2 nd= does not match");
        let failed = format!(
            r#""outcome":"fail","params":{{"number":"3","below":"2","compared":"next","draft_text":{text}}}"#
        );
        let cite = r#""draft-ietf-dkim-dkim2-spec-12 §12.3"]"#;
        holds(&events, &[4, 3, 6], &[&failed, cite], &[]);
        holds(&events, &[4, 3], &[r#""params":{"check":6}"#], &[]);
    }

    /// TRC-004, draft-12 §14.1, ADR 0086: at the summary level, `awaiting` is on the decided
    /// path only when every check after the chain of custody passed, a `fail` always, and a
    /// chain that holds never (STEP-205).
    #[test]
    fn step_205_the_decided_path() {
        let next = String::from("nd=next.void.test");
        let waits = [("1", "void.test", null()), ("2", "void.test", next)];
        let envelope_of = ("<z@void.test>", &["<q@other.test>"][..]);
        let signs = ["next.void.test"];
        let passed = Record::Custody(Level::Summary, true);
        let events = recorded(passed, &waits, envelope_of, &signs);
        holds(&events, &[4, 3], &[r#""outcome":"awaiting""#], &[]);
        holds(&events, &[4, 3, 1], &[r#""outcome":"awaiting""#], &[]);
        // The root, the stand-in, the chain of custody and its envelope step.
        assert_eq!(events.len(), 4, "{events:?}");
        let failed = Record::Custody(Level::Summary, false);
        assert_eq!(recorded(failed, &waits, envelope_of, &signs).len(), 2);
        let mail = envelope("<a@void.test>", &["<c@void.test>"]);
        let broken = [
            ("1", "void.test", null()),
            ("2", "void.test", mail.clone()),
            ("3", "other.test", null()),
        ];
        let events = recorded(passed, &broken, ("<>", &["<b@void.test>"]), &[]);
        holds(&events, &[4, 3], &[r#""outcome":"fail""#], &[]);
        holds(&events, &[4, 3, 6], &[r#""outcome":"fail""#], &[]);
        assert_eq!(events.len(), 4, "{events:?}");
        let holding = [("1", "void.test", null()), ("2", "void.test", mail)];
        let envelope_of = ("<a@void.test>", &["<c@void.test>"][..]);
        assert_eq!(recorded(passed, &holding, envelope_of, &[]).len(), 2);
    }
}
