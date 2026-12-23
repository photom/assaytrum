//! The fuzz entry point of the body canonicalizers.

use core::ops::Range;

use crate::Place;
use crate::canonical::body::{BodyCanonicalizer, BodyMode};
use crate::canonical::places::BodyFacts;
use crate::trace::wide;

/// The most places of one kind that a run keeps.
const PLACES: usize = 4;

/// Canonicalizes a body as `simple` and as `relaxed`, whole and in chunks (CAN-091). The first
/// three octets of `input` give the size of a chunk, the room for output in each call and `l=`,
/// and the rest is the body. Returns whether each run gives the canonical body of RFC 6376 §3.4.3
/// or §3.4.4 up to `l=`, its length, and the places where it differs from the body (CAN-086,
/// CAN-130).
pub fn body(input: &[u8]) -> bool {
    let Some(([chunk, room, length], body)) = input.split_first_chunk() else {
        return true;
    };
    let sizes = [
        (body.len().max(1), body.len() + 2),
        (1 + usize::from(chunk % 16), 1 + usize::from(room % 8)),
    ];
    let length = match length % 2 {
        0 => None,
        _ => Some(u64::from(length / 2)),
    };
    let mut kept = true;
    for (mode, form) in [
        (BodyMode::Simple, simple(body)),
        (BodyMode::Relaxed, relaxed(body)),
    ] {
        let expected = cut(body, form, length);
        for size in sizes {
            kept &= run(mode, length, body, size) == expected;
        }
    }
    kept
}

/// What a run gives: the canonical octets up to `l=`, how many there are without that cut, and
/// what canonicalization did to the body.
type Canonical = (Vec<u8>, u64, Option<BodyFacts>);

/// The canonical body of `body` up to `length`, with chunks and room for output of these sizes.
fn run(
    mode: BodyMode,
    length: Option<u64>,
    body: &[u8],
    (chunk, room): (usize, usize),
) -> Canonical {
    let mut canonicalizer = BodyCanonicalizer::with_place_count(mode, length, PLACES);
    let mut buffer = vec![0; room];
    let mut output = Vec::new();
    for chunk in body.chunks(chunk) {
        let mut rest = chunk;
        while !rest.is_empty() {
            let moved = canonicalizer.update(rest, &mut buffer);
            output.extend(buffer.iter().take(moved.written));
            rest = match rest.get(moved.read..) {
                Some(unread) => unread,
                None => break,
            };
        }
    }
    let mut tail = canonicalizer.finish();
    loop {
        let drained = tail.drain(&mut buffer);
        output.extend(buffer.iter().take(drained.written));
        if drained.complete {
            return (output, tail.canonical_len(), tail.facts().cloned());
        }
    }
}

/// A whole canonical body.
struct Form {
    /// Its octets, each with the offset of the octet of the body that gave it. The octets of an
    /// added CRLF have the offset of the end of the body.
    octets: Vec<(u8, usize)>,
    /// What canonicalization did to the body, without the cut and the bare octets.
    facts: BodyFacts,
}

/// What a run over `body`, whose canonical body is `form`, gives with `length` as `l=`. The cut
/// is at the first canonical octet past `length` (RFC 6376 §3.5).
fn cut(body: &[u8], form: Form, length: Option<u64>) -> Canonical {
    let mut output = Vec::new();
    let mut facts = form.facts;
    for (at, (octet, offset)) in form.octets.iter().enumerate() {
        if length == Some(wide(at)) {
            facts.cut = Some(Place {
                canonical: length,
                ..place(body, *offset)
            });
            break;
        }
        output.push(*octet);
    }
    for (at, octet) in body.iter().enumerate() {
        let after = body.get(at + 1) == Some(&b'\n');
        let before = at > 0 && body.get(at - 1) == Some(&b'\r');
        let bare = match octet {
            b'\r' => !after,
            b'\n' => !before,
            _ => false,
        };
        if bare {
            facts.bare_cr += u64::from(*octet == b'\r');
            facts.bare.push(place(body, at), PLACES);
        }
    }
    (output, wide(form.octets.len()), Some(facts))
}

/// The place of the octet at `offset` in `body`. Only a CRLF ends a line (STR-011).
fn place(body: &[u8], offset: usize) -> Place {
    let mut line = 1;
    for (at, pair) in body.windows(2).enumerate() {
        if pair == b"\r\n" && at + 1 < offset {
            line += 1;
        }
    }
    Place {
        offset: wide(offset),
        line,
        canonical: None,
    }
}

/// The `simple` canonical body: all but the empty lines at the end, or a CRLF alone when nothing
/// else is left (RFC 6376 §3.4.3).
fn simple(body: &[u8]) -> Form {
    let mut content = body;
    let mut endings = 0;
    while let Some(shorter) = content.strip_suffix(b"\r\n") {
        content = shorter;
        endings += 1;
    }
    let mut octets = Vec::new();
    for (at, octet) in body.iter().enumerate().take(content.len() + 2) {
        octets.push((*octet, at));
    }
    if endings == 0 {
        octets.extend([(b'\r', body.len()), (b'\n', body.len())]);
    }
    let mut facts = BodyFacts::new();
    facts.crlf_added = endings == 0 || content.is_empty();
    // The first line ending after the content belongs to it.
    let (start, empty) = match content.len() {
        0 => (0, endings),
        length => (length + 2, endings.max(1) - 1),
    };
    if empty > 0 {
        facts.empty_lines = Some((place(body, start), empty));
    }
    Form { octets, facts }
}

/// The `relaxed` canonical body: each run of WSP is one SP, WSP at the end of a line goes, and
/// then the empty lines at the end go. A body that isn't empty after that ends with a CRLF
/// (RFC 6376 §3.4.4).
fn relaxed(body: &[u8]) -> Form {
    let mut form = Form {
        octets: Vec::new(),
        facts: BodyFacts::new(),
    };
    // Where the last line with content ends in the canonical body, its line ending included.
    let mut content = 0;
    let mut start = 0;
    while start < body.len() {
        let mut end = start;
        while end < body.len() && body.get(end..end + 2) != Some(b"\r\n") {
            end += 1;
        }
        let before = form.octets.len();
        line(body, start..end, &mut form);
        let ended = end < body.len();
        if form.octets.len() > before {
            // An added CRLF has no octets of its own in the body.
            let feed = if ended { end + 1 } else { end };
            form.octets.extend([(b'\r', end), (b'\n', feed)]);
            content = form.octets.len();
            form.facts.empty_lines = None;
            form.facts.crlf_added = !ended;
        } else if ended {
            form.octets.extend([(b'\r', end), (b'\n', end + 1)]);
            form.facts.empty_lines = match form.facts.empty_lines {
                Some((first, count)) => Some((first, count + 1)),
                None => Some((place(body, start), 1)),
            };
        }
        start = end + 2;
    }
    form.octets.truncate(content);
    form
}

/// Adds the line at `range` of `body` to `form`, with one SP for each run of WSP and nothing for
/// the run at its end. Each run whose octets change is a fact (CAN-132, CAN-133).
fn line(body: &[u8], range: Range<usize>, form: &mut Form) {
    let mut run: Option<Range<usize>> = None;
    for at in range {
        let Some(octet) = body.get(at) else {
            continue;
        };
        if matches!(octet, b' ' | b'\t') {
            let first = match run {
                Some(run) => run.start,
                None => at,
            };
            run = Some(first..at + 1);
            continue;
        }
        if let Some(run) = run.take() {
            form.octets.push((b' ', run.start));
            if body.get(run.clone()) != Some(b" ") {
                form.facts.wsp_runs.push(place(body, run.start), PLACES);
            }
        }
        form.octets.push((*octet, at));
    }
    if let Some(run) = run {
        form.facts.wsp_trailing.push(place(body, run.start), PLACES);
    }
}

#[cfg(test)]
mod tests {
    use super::body;
    use crate::random::Random;

    /// STR-005, TRC-010, RFC 6376 §3.4.3, §3.4.4 and §3.5.
    #[test]
    fn can_091_any_body() {
        let parts = ["a", "b", " ", "\t", "\r", "\n", "\r\n", "\r\n"];
        let mut random = Random::new(0x3c6e_f372_fe94_f82b);
        for _ in 0..8_000 {
            let mut input = Vec::new();
            for _ in 0..3 {
                input.push(u8::try_from(random.below(64)).unwrap());
            }
            let count = random.below(24);
            input.extend_from_slice(random.text(&parts, count).as_bytes());
            assert!(body(&input), "{:?}", input.escape_ascii().to_string());
        }
    }
}
