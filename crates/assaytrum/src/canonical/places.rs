//! What body canonicalization did to a body, for the trace (TRC-010, ADR 0041): where the
//! `l=` cut falls, where the empty lines at the end start, whether a CRLF was added, the runs
//! of WSP that `relaxed` turned into one SP or removed at the end of a line, and the bare CR
//! and LF octets that canonicalization keeps. Only the cut has a canonical offset. The runs of
//! WSP and the bare octets keep their count and their first places, up to a limit (TRC-005),
//! so the memory doesn't grow with the body (STR-001).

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

/// What canonicalization did to one body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BodyFacts {
    /// Where the `l=` cut falls, with the canonical offset `l`, when the canonical body is
    /// longer than `l=`: the octet that gave canonical octet `l` (RFC 6376 §3.5).
    pub(crate) cut: Option<Place>,
    /// Where the empty lines at the end start, and how many there are (RFC 6376 §3.4.3 and
    /// §3.4.4). Only lines that a CRLF ends count, and in `relaxed` those that held only WSP
    /// count too.
    pub(crate) empty_lines: Option<(Place, u64)>,
    /// Whether canonicalization added a CRLF at the end.
    pub(crate) crlf_added: bool,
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
            cut: None,
            empty_lines: None,
            crlf_added: false,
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
    /// (RFC 6376 §3.4.4). `held` line endings come before it, and `written` canonical octets
    /// are out, so it would give the canonical octets from `written + 2 * held`.
    LineEnding {
        /// The line endings held before it.
        held: u64,
        /// The canonical octets out so far.
        written: u64,
    },
    /// The next octet is WSP that `relaxed` holds.
    Wsp(u8),
    /// The next octet is a bare LF (STR-011).
    BareLf,
    /// A data octet goes out after `held` line endings and, when `space`, the held run of WSP
    /// as one SP, from canonical octet `written`. It is the held CR, or the next octet.
    Commit {
        /// The line endings held before it.
        held: u64,
        /// Whether the held run of WSP goes out as one SP before it.
        space: bool,
        /// The canonical octets out so far.
        written: u64,
    },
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
    /// `l=`: the canonical octets past it aren't hashed (RFC 6376 §3.5).
    length: Option<u64>,
    /// The offset of the next octet in the body.
    offset: u64,
    /// The line of the next octet, from 1. Only a CRLF ends a line (STR-011).
    line: u64,
    /// The run of WSP that `relaxed` holds.
    run: Option<Run>,
    /// The place of the CR that the canonicalizer holds.
    cr: Option<Place>,
    /// Where the line after the first held line ending starts.
    after_content: Option<Place>,
    /// The CR or LF of a held line ending that would give canonical octet `l`.
    cut_line_ending: Option<Place>,
    /// The facts so far.
    facts: BodyFacts,
}

impl Tracker {
    /// A tracker that keeps `place_count` places of each kind, for a body cut at `length`.
    pub(crate) fn new(place_count: usize, length: Option<u64>) -> Self {
        Self {
            place_count,
            length,
            offset: 0,
            line: 1,
            run: None,
            cr: None,
            after_content: None,
            cut_line_ending: None,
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
            // The CR stays held: it goes out as the data octet that `Commit` notes next.
            Note::BareCr => {
                if let Some(place) = self.cr {
                    self.facts.bare_cr += 1;
                    self.facts.bare.push(place, self.place_count);
                }
            }
            Note::LineEnding { held, written } => {
                self.line_ending(held, written);
                self.offset += 1;
                self.line += 1;
            }
            Note::Wsp(octet) => self.wsp(octet),
            Note::BareLf => {
                let place = self.here();
                self.facts.bare.push(place, self.place_count);
            }
            Note::Commit {
                held,
                space,
                written,
            } => self.commit((held, space), written),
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

    /// Notes the line ending whose LF is the next octet, after `held` held line endings and
    /// `written` canonical octets. It ends the held CR and removes the held run of WSP
    /// (RFC 6376 §3.4.4).
    fn line_ending(&mut self, held: u64, written: u64) {
        let at = written + 2 * held;
        if let (None, Some(length)) = (self.facts.cut, self.length)
            && (at..at + 2).contains(&length)
        {
            // The CR gives canonical octet `at`, and the LF the one after it.
            let place = match (length == at, self.cr) {
                (true, Some(cr)) => cr,
                _ => self.here(),
            };
            self.cut_line_ending = Some(cut_at(place, length));
        }
        if held == 0 {
            let offset = self.offset + 1;
            let line = self.line + 1;
            let canonical = None;
            self.after_content = Some(Place {
                offset,
                line,
                canonical,
            });
        }
        self.cr = None;
        if let Some(run) = self.run.take() {
            self.facts.wsp_trailing.push(run.start, self.place_count);
        }
    }

    /// Notes a data octet, the held CR or the next octet, which goes out after `held` line
    /// endings and, when `space`, the held run of WSP as one SP, from canonical octet `written`.
    fn commit(&mut self, (held, space): (u64, bool), written: u64) {
        let place = match self.cr.take() {
            Some(cr) => cr,
            None => self.here(),
        };
        let space_at = written + 2 * held;
        let octet_at = space_at + u64::from(space);
        let run = self.run.take();
        if let (None, Some(length)) = (self.facts.cut, self.length) {
            let start = match run {
                Some(run) if space && length == space_at => Some(run.start),
                _ => None,
            };
            self.facts.cut = match ((written..space_at).contains(&length), start) {
                (true, _) => self.cut_line_ending,
                (false, Some(start)) => Some(cut_at(start, length)),
                (false, None) if length == octet_at => Some(cut_at(place, length)),
                (false, None) => None,
            };
        }
        if let Some(run) = run
            && run.changed
        {
            self.facts.wsp_runs.push(run.start, self.place_count);
        }
        self.after_content = None;
        self.cut_line_ending = None;
    }

    /// The facts of the body, which ends with `held` line endings held. `content` says whether
    /// it has content, and `end` gives the canonical offset of the CRLF written at the end,
    /// when one is.
    pub(crate) fn finish(mut self, (held, content): (u64, bool), end: Option<u64>) -> BodyFacts {
        // WSP at the end of the body is WSP at the end of a line (RFC 6376 §3.4.4).
        if let Some(run) = self.run.take() {
            self.facts.wsp_trailing.push(run.start, self.place_count);
        }
        let first_line = Place {
            offset: 0,
            line: 1,
            canonical: None,
        };
        self.facts.empty_lines = match (content, held, self.after_content) {
            (false, 1.., _) => Some((first_line, held)),
            (true, 2.., Some(start)) => Some((start, held - 1)),
            _ => None,
        };
        // A body with content whose last line ending is held keeps that CRLF at the end, and
        // any other CRLF at the end is added (RFC 6376 §3.4.3 and §3.4.4).
        self.facts.crlf_added = end.is_some() && (held == 0 || !content);
        if let (None, Some(at), Some(length)) = (self.facts.cut, end, self.length)
            && (at..at + 2).contains(&length)
        {
            self.facts.cut = match held {
                0 => Some(cut_at(self.here(), length)),
                _ => self.cut_line_ending,
            };
        }
        self.facts
    }
}

/// `place` as the place of the `l=` cut at canonical octet `length`.
fn cut_at(place: Place, length: u64) -> Place {
    Place {
        canonical: Some(length),
        ..place
    }
}

#[cfg(test)]
mod tests {
    use super::BodyFacts;
    use crate::Place;
    use crate::canonical::body::BodyCanonicalizer;
    use crate::canonical::body::BodyMode::{self, Relaxed, Simple};

    /// The facts of `chunks` with `l=` and `limit` places, and `room` octets of output in each
    /// call. One octet of room leaves output waiting when the body ends (CAN-090).
    fn run(
        mode: BodyMode,
        (length, limit): (Option<u64>, usize),
        chunks: &[&[u8]],
        room: usize,
    ) -> BodyFacts {
        let mut canonicalizer = BodyCanonicalizer::with_place_count(mode, length, limit);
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

    /// The facts of `input` with `limit` places.
    fn facts(mode: BodyMode, input: &[u8], limit: usize) -> BodyFacts {
        facts_cut(mode, (None, limit), input)
    }

    /// The facts of `input` with `l=` and `limit` places, after checking that one octet per
    /// chunk and every split into two chunks give the same with either room (CAN-130, STR-005).
    fn facts_cut(mode: BodyMode, options: (Option<u64>, usize), input: &[u8]) -> BodyFacts {
        let (length, limit) = options;
        let whole = run(mode, (length, limit), &[input], 4096);
        let mut splits = vec![input.chunks(1).collect::<Vec<_>>()];
        for at in 0..=input.len() {
            let (head, tail) = input.split_at(at);
            splits.push(vec![head, tail]);
        }
        for chunks in &splits {
            for room in [1, 4096] {
                let found = run(mode, (length, limit), chunks, room);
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

    /// A place of the `l=` cut.
    fn cut(offset: u64, line: u64, canonical: u64) -> Option<Place> {
        Some(Place {
            offset,
            line,
            canonical: Some(canonical),
        })
    }

    /// TRC-010, RFC 6376 §3.4.3 and §3.5: the cut, and the empty lines at the end from the
    /// line after the last content. A body without a CRLF at its end gets one (the body parts
    /// of STEP-061 and STEP-064).
    #[test]
    fn step_061_064_the_cut_and_the_end() {
        let found = facts_cut(Simple, (Some(3), 10), b"A\r\nB\r\n\r\n\r\n");
        assert_eq!(found.cut, cut(3, 2, 3));
        assert_eq!(found.empty_lines, Some((place(6, 3), 2)));
        assert!(!found.crlf_added);
        assert!(facts(Simple, b"A", 10).crlf_added);
        assert!(facts(Simple, b"A\r", 10).crlf_added);
    }

    /// RFC 6376 §3.5: the cut falls at the octet that gave canonical octet `l`: a held line
    /// ending, the start of a run of WSP, the end of a body whose CRLF was added, or the CRLF
    /// that ends the body. A body no longer than `l=` has no cut (CAN-131).
    #[test]
    fn can_131_where_the_cut_falls() {
        let held = facts_cut(Relaxed, (Some(3), 10), b"A\r\n \r\nB\r\n");
        assert_eq!(held.cut, cut(4, 2, 3));
        let run = facts_cut(Relaxed, (Some(1), 10), b"A \tB\r\n");
        assert_eq!(run.cut, cut(1, 1, 1));
        assert_eq!(facts_cut(Simple, (Some(1), 10), b"A").cut, cut(1, 1, 1));
        let end = facts_cut(Simple, (Some(2), 10), b"A\r\n\r\n");
        assert_eq!(end.cut, cut(2, 1, 2));
        assert_eq!(facts_cut(Simple, (Some(2), 10), b"A").cut, cut(1, 1, 2));
        assert_eq!(facts_cut(Relaxed, (Some(1), 10), b"A  ").cut, cut(3, 1, 1));
        assert_eq!(facts_cut(Simple, (Some(1), 10), b"A\rB").cut, cut(1, 1, 1));
        assert_eq!(facts_cut(Simple, (Some(3), 10), b"A\r\n").cut, None);
    }

    /// RFC 6376 §3.4.3 and §3.4.4: an empty body gets a CRLF in `simple` only, a body of empty
    /// lines loses them all and gets a CRLF in `simple` only, and a body that ends in one CRLF
    /// has neither (CAN-134).
    #[test]
    fn can_134_empty_bodies_and_empty_lines() {
        assert!(facts(Simple, b"", 10).crlf_added);
        assert_eq!(facts(Relaxed, b"", 10), BodyFacts::new());
        for (mode, added) in [(Simple, true), (Relaxed, false)] {
            let found = facts(mode, b"\r\n\r\n", 10);
            assert_eq!(found.empty_lines, Some((place(0, 1), 2)));
            assert_eq!(found.crlf_added, added);
        }
        assert_eq!(facts(Simple, b"A\r\n", 10), BodyFacts::new());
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
    /// then the empty lines at the end, so a line of WSP at the end counts for both. WSP at the
    /// end of the body counts as the end of a line (CAN-132).
    #[test]
    fn can_132_wsp_at_the_end_of_lines() {
        let found = facts(Relaxed, b"A\r\n \r\n\t\r\n", 10);
        assert_eq!(found.wsp_trailing.first, [place(3, 2), place(6, 3)]);
        assert_eq!(found.empty_lines, Some((place(3, 2), 2)));
        let found = facts(Relaxed, b"A  ", 10);
        assert_eq!(found.wsp_trailing.first, [place(1, 1)]);
        assert!(found.crlf_added);
        let found = facts(Relaxed, b"A\r\n\r\n  ", 10);
        assert_eq!(found.empty_lines, Some((place(3, 2), 1)));
        assert_eq!(found.wsp_trailing.first, [place(5, 3)]);
    }
}
