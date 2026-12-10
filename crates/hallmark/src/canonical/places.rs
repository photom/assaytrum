//! What body canonicalization changed in a body, for the trace (TRC-010, ADR 0041): the runs
//! of WSP that `relaxed` turned into one SP or removed at the end of a line, and the bare CR
//! and LF octets that canonicalization keeps. Each kind keeps its count and its first places,
//! up to a limit (TRC-005), so the memory doesn't grow with the body (STR-001).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the checks and signings come later")
)]

use crate::Place;
use crate::trace::wide;

/// The places of one kind of body change: how many there are, and the first ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Places {
    /// How many there are.
    pub(crate) count: u64,
    /// The first ones, in body order, up to the limit.
    pub(crate) first: Vec<Place>,
}

impl Places {
    /// No places.
    pub(crate) fn new() -> Self {
        Self {
            count: 0,
            first: Vec::new(),
        }
    }

    /// Counts `place`, and keeps it while fewer than `limit` are kept.
    pub(crate) fn push(&mut self, place: Place, limit: usize) {
        self.count += 1;
        if self.first.len() < limit {
            self.first.push(place);
        }
    }

    /// Whether the limit left places out.
    pub(crate) fn cut_short(&self) -> bool {
        self.count > wide(self.first.len())
    }
}

/// What canonicalization changed in one body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BodyFacts {
    /// The runs of WSP that `relaxed` turned into one SP and whose bytes changed: two or more
    /// WSP, or a single HTAB (RFC 6376 §3.4.4). Each place is the first WSP of its run.
    pub(crate) wsp_runs: Places,
    /// The runs of WSP that `relaxed` removed at the end of a line (RFC 6376 §3.4.4), the end
    /// of the body included.
    pub(crate) wsp_trailing: Places,
    /// The bare CR octets.
    pub(crate) bare_cr: u64,
    /// The bare CR and LF octets, and their places in body order (STR-011).
    pub(crate) bare: Places,
}

impl BodyFacts {
    /// Nothing changed yet.
    pub(crate) fn new() -> Self {
        Self {
            wsp_runs: Places::new(),
            wsp_trailing: Places::new(),
            bare_cr: 0,
            bare: Places::new(),
        }
    }

    /// The bare LF octets. Each bare CR is also in `bare`, so `bare_cr` never passes its count.
    pub(crate) fn bare_lf(&self) -> u64 {
        self.bare.count - self.bare_cr
    }
}

/// What the canonicalizer does with an octet, or with the held run of WSP, that the tracker
/// notes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Note {
    /// The next octet is a CR that the canonicalizer holds.
    HoldCr,
    /// The held CR is a bare CR, since no LF follows it (STR-011).
    BareCr,
    /// The next octet is the LF of a line ending, which removes the held run of WSP
    /// (RFC 6376 §3.4.4).
    LineEnding,
    /// The next octet is WSP that `relaxed` holds.
    Wsp(u8),
    /// The next octet is a bare LF (STR-011).
    BareLf,
    /// A data octet goes out, with the held run of WSP as one SP.
    Commit,
    /// The canonicalizer moved past the next octet, which ends no line.
    Read,
}

/// A run of WSP that `relaxed` holds: where it starts, and whether its bytes change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Run {
    /// Its first WSP.
    start: Place,
    /// Whether it holds two or more WSP, or an HTAB.
    changed: bool,
}

/// Follows the offset and line of each octet of a body as the canonicalizer reads it, and
/// keeps the facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Tracker {
    /// The most places kept for each kind of change.
    place_count: usize,
    /// The offset of the next octet in the body.
    offset: u64,
    /// The line of the next octet, from 1. Only a CRLF ends a line (STR-011).
    line: u64,
    /// The run of WSP that `relaxed` holds.
    run: Option<Run>,
    /// The place of the CR that the canonicalizer holds.
    cr: Option<Place>,
    /// The facts so far.
    facts: BodyFacts,
}

impl Tracker {
    /// A tracker that keeps `place_count` places of each kind.
    pub(crate) fn new(place_count: usize) -> Self {
        Self {
            place_count,
            offset: 0,
            line: 1,
            run: None,
            cr: None,
            facts: BodyFacts::new(),
        }
    }

    /// The place of the next octet.
    fn here(&self) -> Place {
        Place {
            offset: self.offset,
            line: self.line,
            canonical: None,
        }
    }

    /// Notes what the canonicalizer does.
    pub(crate) fn note(&mut self, note: Note) {
        match note {
            Note::HoldCr => self.cr = Some(self.here()),
            Note::BareCr => {
                if let Some(place) = self.cr.take() {
                    self.facts.bare_cr += 1;
                    self.facts.bare.push(place, self.place_count);
                }
            }
            Note::LineEnding => {
                self.line_ending();
                self.offset += 1;
                self.line += 1;
            }
            Note::Wsp(octet) => self.wsp(octet),
            Note::BareLf => {
                let place = self.here();
                self.facts.bare.push(place, self.place_count);
            }
            Note::Commit => self.commit(),
            Note::Read => self.offset += 1,
        }
    }

    /// Notes the next octet, `octet`, as WSP that `relaxed` holds.
    fn wsp(&mut self, octet: u8) {
        match &mut self.run {
            Some(run) => run.changed = true,
            None => {
                let start = self.here();
                let changed = octet == b'\t';
                self.run = Some(Run { start, changed });
            }
        }
    }

    /// Notes a line ending, which ends the held CR and removes the held run of WSP
    /// (RFC 6376 §3.4.4).
    fn line_ending(&mut self) {
        self.cr = None;
        if let Some(run) = self.run.take() {
            self.facts.wsp_trailing.push(run.start, self.place_count);
        }
    }

    /// Notes a data octet, which writes the held run of WSP as one SP.
    fn commit(&mut self) {
        if let Some(run) = self.run.take()
            && run.changed
        {
            self.facts.wsp_runs.push(run.start, self.place_count);
        }
    }

    /// The facts of the body. WSP at the end of the body is WSP at the end of a line
    /// (RFC 6376 §3.4.4).
    pub(crate) fn finish(mut self) -> BodyFacts {
        self.line_ending();
        self.facts
    }
}

#[cfg(test)]
mod tests {
    use super::BodyFacts;
    use crate::Place;
    use crate::canonical::body::BodyCanonicalizer;
    use crate::canonical::body::BodyMode::{self, Relaxed, Simple};

    /// The facts of `chunks` with `limit` places and `room` octets of output in each call.
    /// One octet of room leaves output waiting when the body ends (CAN-090).
    fn run(mode: BodyMode, limit: usize, chunks: &[&[u8]], room: usize) -> BodyFacts {
        let mut canonicalizer = BodyCanonicalizer::with_place_count(mode, None, limit);
        let mut output = vec![0_u8; room];
        for chunk in chunks {
            let mut rest: &[u8] = chunk;
            while !rest.is_empty() {
                rest = &rest[canonicalizer.update(rest, &mut output).read..];
            }
        }
        let mut tail = canonicalizer.finish();
        while !tail.drain(&mut output).complete {}
        tail.facts().unwrap().clone()
    }

    /// The facts of `input` with `limit` places, after checking that one octet per chunk and
    /// every split into two chunks give the same with either room (CAN-130, STR-005).
    fn facts(mode: BodyMode, input: &[u8], limit: usize) -> BodyFacts {
        let whole = run(mode, limit, &[input], 4096);
        let mut splits = vec![input.chunks(1).collect::<Vec<_>>()];
        for at in 0..=input.len() {
            let (head, tail) = input.split_at(at);
            splits.push(vec![head, tail]);
        }
        for chunks in &splits {
            for room in [1, 4096] {
                let found = run(mode, limit, chunks, room);
                assert_eq!(found, whole, "{chunks:?}, room {room}");
            }
        }
        whole
    }

    /// A place in the body.
    fn place(offset: u64, line: u64) -> Place {
        Place {
            offset,
            line,
            canonical: None,
        }
    }

    /// TRC-010, TRC-005: three lines with WSP at the end and a limit of 2 places count 3,
    /// keep 2, and say the list was cut short (the body part of STEP-062).
    #[test]
    fn step_062_a_limit_cuts_the_list_short() {
        let found = facts(Relaxed, b"a \r\nb \r\nc \r\n", 2);
        assert_eq!(found.wsp_trailing.count, 3);
        assert_eq!(found.wsp_trailing.first, [place(1, 1), place(5, 2)]);
        assert!(found.wsp_trailing.cut_short());
    }

    /// STR-011: bare CR and LF are counted where they stand, and only a CRLF ends a line, also
    /// at the end of the body. A body without them has none (the body parts of STEP-065 and
    /// STEP-067).
    #[test]
    fn step_065_067_bare_octets() {
        let found = facts(Simple, b"A\nB\r\nC\rD\r\n", 10);
        assert_eq!((found.bare_cr, found.bare_lf()), (1, 1));
        assert_eq!(found.bare.first, [place(1, 1), place(6, 2)]);
        assert_eq!(facts(Relaxed, b"A\r\nB\r\n", 10).bare.count, 0);
        assert_eq!(facts(Simple, b"A\r", 10).bare.first, [place(1, 1)]);
    }

    /// RFC 6376 §3.4.4: a run of WSP that changed bytes is counted at its first WSP. A single
    /// SP changes nothing (the body part of STEP-110, and CAN-133).
    #[test]
    fn step_110_can_133_runs_of_wsp() {
        let found = facts(Relaxed, b"a  b\r\n", 10);
        assert_eq!(found.wsp_runs.first, [place(1, 1)]);
        assert!(!found.wsp_runs.cut_short());
        let found = facts(Relaxed, b"a b\tc  d\r\n", 10);
        assert_eq!(found.wsp_runs.first, [place(3, 1), place(5, 1)]);
        assert_eq!(found.wsp_trailing.count, 0);
        assert_eq!(facts(Simple, b"a  b \r\n", 10), BodyFacts::new());
    }

    /// RFC 6376 §3.4.4: `relaxed` removes WSP at the end of each line, lines of WSP included,
    /// and WSP at the end of the body counts as the end of a line (the WSP part of CAN-132).
    #[test]
    fn can_132_wsp_at_the_end_of_lines() {
        let found = facts(Relaxed, b"A\r\n \r\n\t\r\n", 10);
        assert_eq!(found.wsp_trailing.first, [place(3, 2), place(6, 3)]);
        assert_eq!(facts(Relaxed, b"A  ", 10).wsp_trailing.first, [place(1, 1)]);
    }
}
