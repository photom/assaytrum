//! The trace steps of DKIM signing: `dkim.sign` at `[6]`, with a `dkim.sign.signature` for each
//! entry of the options, in their order (TRC-002,
//! [Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#dkim-signing)).

use super::codes::{DkimCode, caller_data};
use super::signing::field::EntryTags;
use super::steps::{count, keyword, step};
use crate::trace::recorder::Recorder;
use crate::{HeaderFieldOut, SignatureError};

/// The trace slot of DKIM signing.
const SLOT: u64 = 6;

/// The section that `dkim.sign` and `dkim.sign.signature` cite.
const SIGN_CITES: &[&str] = &["RFC 6376 §5"];

/// Records a `dkim.sign.signature` for each entry of the options, with its tag values in
/// `tags` and what it gave in `entries`, then `dkim.sign`, which holds the error of the lowest
/// entry that stopped (SGN-004). Each stopped signature holds the code of its own error.
pub(crate) fn record_signing(
    recorder: &mut Recorder,
    tags: &[EntryTags],
    entries: &[Result<HeaderFieldOut, SignatureError>],
) {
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
        let position = (&[SLOT, place][..], decided);
        record_signature(recorder, position, tags, entry.as_ref().err());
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
fn lowest_error(
    entries: &[Result<HeaderFieldOut, SignatureError>],
) -> Option<(usize, &SignatureError)> {
    for (index, entry) in entries.iter().enumerate() {
        if let Err(error) = entry {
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
