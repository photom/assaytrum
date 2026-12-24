//! Demo cases: a check as a file, and the check of such a file (DEM-004, ADR 0131).

use assaytrum::{
    DemoCase, DmarcMode, DocumentLimits, Kind, LineEndings, Snapshot, SnapshotResolver,
};

use crate::page::{CheckFailure, CheckInput, CheckReport};

use super::{Answers, report, set_up};

/// The bytes of a case, as [`page::save_case`](crate::save_case) describes.
pub(crate) fn save(
    message: &[u8],
    converted: bool,
    input: &CheckInput,
    events: Vec<String>,
) -> Result<Vec<u8>, CheckFailure> {
    let (envelope, options) = set_up(input)?;
    let mut trace = String::new();
    for event in events {
        trace.push('\u{1e}');
        trace.push_str(&event);
        trace.push('\n');
    }
    let snapshot = Snapshot::from_trace(trace.as_bytes(), &DocumentLimits::default())?;
    let line_endings = match converted {
        true => LineEndings::Lf,
        false => LineEndings::Crlf,
    };
    let case = DemoCase::new(message.to_vec(), line_endings, envelope, &options, snapshot);
    Ok(case.to_bytes())
}

/// The case in the file `bytes`, if the page can show its check: DMARC is one of its kinds.
pub(crate) fn open(bytes: &[u8]) -> Result<DemoCase, CheckFailure> {
    let case = DemoCase::parse(bytes, &DocumentLimits::default())?;
    match case.kinds.contains(&Kind::Dmarc) {
        true => Ok(case),
        false => Err(CheckFailure::new(
            "demo.case_kinds",
            String::from("demo.case_kinds: the case holds a check without DMARC"),
        )),
    }
}

/// Checks the message of `case` again with the answers that the case holds.
pub(crate) fn replay(case: &DemoCase) -> Result<CheckReport, CheckFailure> {
    let answers = Answers {
        resolver: SnapshotResolver::new(case.snapshot.clone()),
        suffixes: None,
    };
    report(
        &case.checked_message(),
        &case.envelope,
        case.options(),
        &answers,
    )
}

/// What the form of the page shows of `case`, with the answers of the case as its snapshot.
pub(crate) fn input(case: &DemoCase) -> Result<CheckInput, CheckFailure> {
    let mut input = CheckInput::new(case.time.unix_seconds());
    if let Some(client_ip) = case.envelope.client_ip {
        input.client_ip = Some(client_ip.to_string());
    }
    if let Some(helo) = &case.envelope.helo {
        input.helo = Some(text(helo)?);
    }
    if let Some(mail_from) = &case.envelope.mail_from {
        input.mail_from = Some(address(mail_from)?);
    }
    for rcpt_to in &case.envelope.rcpt_to {
        input.rcpt_to.push(address(rcpt_to)?);
    }
    input.time_checks = case.time_checks;
    input.rfc7489 = case.dmarc_mode == DmarcMode::Rfc7489;
    input.snapshot = Some(case.snapshot.to_bytes());
    Ok(input)
}

/// A part of the envelope as text, which a field of the form can show.
fn text(octets: &[u8]) -> Result<String, CheckFailure> {
    match String::from_utf8(octets.to_vec()) {
        Ok(text) => Ok(text),
        Err(_) => Err(CheckFailure::new(
            "demo.case_text",
            String::from("demo.case_text: a part of the envelope isn't UTF-8 text"),
        )),
    }
}

/// `path` as text without the angle brackets of RFC 5321 §4.1.2, which [`super::path`] puts back.
/// The null reverse-path keeps them.
fn address(path: &[u8]) -> Result<String, CheckFailure> {
    let path = text(path)?;
    match path.strip_prefix('<') {
        Some(rest) => match rest.strip_suffix('>') {
            None | Some("") => Ok(path),
            Some(address) => Ok(String::from(address)),
        },
        None => Ok(path),
    }
}
