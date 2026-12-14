//! The rebuild of one earlier body from the body that a stage reads in chunks, as one body
//! recipe describes it (draft-09 §5.2). Lines end at CRLF, a bare CR or LF is an octet of its
//! line (ADR 0037), and line numbers count the raw body (ADR 0008). The stage holds its place,
//! never a line of the body (DK2-006).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use super::recipe::Step;
use crate::canonical::body::{Drained, Moved};
use crate::tags::number::Number;

/// A note for the trace, which the stage gives when the body ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Note {
    /// The `c` step at `step` copied `line`, the first empty line of the end of the raw body
    /// that it copied, which draft-09 §6.1 drops (ADR 0008).
    RawLine { step: usize, line: u64 },
    /// The `c` step at `step` copied `line`, the last line of a body with no CRLF, and wrote a
    /// CRLF after it (ADR 0087).
    AddedLineEnding { step: usize, line: u64 },
}

/// The `c` step at `step` names a line past the end of the body (draft-09 §5.2, §14.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PastEnd {
    /// The place of the step in the recipe, from 0.
    pub(crate) step: usize,
}

/// The output of one call, and the octets written to its start.
struct Out<'o>(&'o mut [u8], usize);

impl Out<'_> {
    /// Writes `octet` and gives `true`, or gives `false` when the output is full.
    fn put(&mut self, octet: u8) -> bool {
        let Some(slot) = self.0.get_mut(self.1) else {
            return false;
        };
        *slot = octet;
        self.1 += 1;
        true
    }
}

/// Where a stage stands in the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Line {
    /// Between lines: the next octet starts one.
    Between,
    /// Inside a line.
    Reading {
        /// Whether the running `c` step copies it.
        copied: bool,
        /// Whether it holds an octet besides its CRLF.
        content: bool,
        /// Whether the last octet read is a CR, which an LF may follow.
        cr: bool,
    },
}

/// A line that the stage reads, with the facts of [`Line::Reading`] in the order of its
/// fields.
fn reading(copied: bool, content: bool, cr: bool) -> Line {
    Line::Reading {
        copied,
        content,
        cr,
    }
}

/// What one octet did.
enum Took {
    /// The stage read it.
    Read,
    /// The stage moved on, and reads it next.
    Again,
    /// The output is full.
    Full,
}

/// One recipe stage, which reads the body in chunks.
#[derive(Debug, Clone)]
pub(crate) struct Stage<'r> {
    /// The steps of the body recipe.
    steps: &'r [Step],
    /// The running step.
    step: usize,
    /// In a `d` or `u` step, the line that it writes.
    piece: usize,
    /// The octets of that line written, its CRLF counted.
    offset: usize,
    /// The number of the line read last, or 0 before the first.
    number: u64,
    /// Where the stage stands.
    line: Line,
    /// The LF of a CRLF whose CR is written.
    lf_owed: bool,
    /// For each `c` step, the first empty line it copied in the run of empty lines that ends
    /// what's read (ADR 0008).
    run: Vec<Note>,
}

/// What a stage hands out once the body has ended.
#[derive(Debug, Clone)]
pub(crate) struct End<'r> {
    /// The stage.
    stage: Stage<'r>,
    /// A CR that ends the body inside a copied line, still to write.
    cr: bool,
    /// The octets of the CRLF after a copied last line with none, still to write (ADR 0087).
    added: u8,
    /// The notes for the trace.
    notes: Vec<Note>,
}

impl<'r> Stage<'r> {
    /// A stage that rebuilds the body that `steps` describe.
    pub(crate) fn new(steps: &'r [Step]) -> Self {
        let (line, lf_owed, run) = (Line::Between, false, Vec::new());
        let (step, piece, offset, number) = (0, 0, 0, 0);
        Stage {
            steps,
            step,
            piece,
            offset,
            number,
            line,
            lf_owed,
            run,
        }
    }

    /// Reads `chunk` and writes rebuilt octets to `output`, until either runs out.
    pub(crate) fn update(&mut self, chunk: &[u8], output: &mut [u8]) -> Moved {
        let mut out = Out(output, 0);
        let mut read = 0;
        while let Some(&octet) = chunk.get(read) {
            match self.take(octet, &mut out) {
                Took::Read => read += 1,
                Took::Again => {}
                Took::Full => break,
            }
        }
        self.owed(&mut out);
        Moved {
            read,
            written: out.1,
        }
    }

    /// Ends the body.
    pub(crate) fn finish(mut self) -> End<'r> {
        let (mut cr, mut added, mut last) = (false, 0, None);
        // The body ends inside a line, with no CRLF: a CR read last is an octet of it.
        if let Line::Reading {
            copied,
            content,
            cr: pending,
        } = self.line
        {
            if copied {
                (cr, added) = (pending, 2);
                let (step, line) = (self.step, self.number);
                last = Some(Note::AddedLineEnding { step, line });
            }
            self.end_line(copied, content || pending);
        }
        let mut notes = core::mem::take(&mut self.run);
        notes.extend(last);
        End {
            stage: self,
            cr,
            added,
            notes,
        }
    }

    /// Takes `octet`, the next of the body.
    fn take(&mut self, octet: u8, out: &mut Out<'_>) -> Took {
        if !self.owed(out) {
            return Took::Full;
        }
        let Line::Reading {
            copied,
            content,
            cr,
        } = self.line
        else {
            // The d and u steps before the next c step come before the line, which begins now,
            // so a full output leaves it begun and the next call reads its first octet.
            if !self.lines(out) {
                return Took::Full;
            }
            self.number += 1;
            let copied = self.copies();
            self.line = reading(copied, false, false);
            return Took::Again;
        };
        if cr && octet == b'\n' {
            if copied && !out.put(b'\r') {
                return Took::Full;
            }
            self.lf_owed = copied;
            self.end_line(copied, content);
            return Took::Read;
        }
        if cr {
            // ADR 0037: a CR that no LF follows is an octet of the line.
            if copied && !out.put(b'\r') {
                return Took::Full;
            }
            self.line = reading(copied, true, false);
            return Took::Again;
        }
        let is_cr = octet == b'\r';
        if copied && !is_cr && !out.put(octet) {
            return Took::Full;
        }
        self.line = reading(copied, content || !is_cr, is_cr);
        Took::Read
    }

    /// Writes the LF owed after a CR, and gives whether the output had room for it.
    fn owed(&mut self, out: &mut Out<'_>) -> bool {
        if self.lf_owed && !out.put(b'\n') {
            return false;
        }
        self.lf_owed = false;
        true
    }

    /// Writes the lines of the `d` and `u` steps from the running step to the next `c` step or
    /// the end of the recipe, each with CRLF, and gives whether the output had room for them.
    fn lines(&mut self, out: &mut Out<'_>) -> bool {
        let steps = self.steps;
        while let Some(Step::Lines(values)) = steps.get(self.step) {
            let Some(value) = values.get(self.piece) else {
                (self.step, self.piece) = (self.step + 1, 0);
                continue;
            };
            if !write_line(value, &mut self.offset, out) {
                return false;
            }
            (self.piece, self.offset) = (self.piece + 1, 0);
        }
        true
    }

    /// Whether the running step is a `c` step that copies the line numbered `number`.
    fn copies(&self) -> bool {
        let Some(Step::Copy {
            start: Number::Finite(start),
            end,
        }) = self.steps.get(self.step)
        else {
            return false;
        };
        let within = match end {
            Number::Finite(end) => self.number <= *end,
            Number::Infinite => true,
        };
        *start <= self.number && within
    }

    /// Ends the line numbered `number`, which the running step copied or not, and which held an
    /// octet besides its CRLF or not.
    fn end_line(&mut self, copied: bool, content: bool) {
        self.line = Line::Between;
        let (step, line) = (self.step, self.number);
        if content {
            // A line with an octet ends the run of empty lines.
            self.run.clear();
        } else if copied
            && !matches!(self.run.last(), Some(Note::RawLine { step: last, .. }) if *last == step)
        {
            self.run.push(Note::RawLine { step, line });
        }
        let last = matches!(
            self.steps.get(step),
            Some(Step::Copy { end: Number::Finite(end), .. }) if *end == line
        );
        if copied && last {
            self.step += 1;
        }
    }
}

/// Writes `value` and its CRLF from the octet at `offset`, and gives whether the output had
/// room for all of them.
fn write_line(value: &[u8], offset: &mut usize, out: &mut Out<'_>) -> bool {
    while *offset < value.len() + 2 {
        let octet = match value.get(*offset) {
            Some(octet) => *octet,
            None if *offset == value.len() => b'\r',
            None => b'\n',
        };
        if !out.put(octet) {
            return false;
        }
        *offset += 1;
    }
    true
}

impl End<'_> {
    /// Writes the rest of the rebuilt body to `output`, or gives the `c` step that names a line
    /// past the end.
    pub(crate) fn drain(&mut self, output: &mut [u8]) -> Result<Drained, PastEnd> {
        let mut out = Out(output, 0);
        let complete = self.flush(&mut out);
        // Once the d and u steps are written, the running step is a c step that the body ended
        // before, or the recipe is done.
        if complete && self.stage.step < self.stage.steps.len() {
            return Err(PastEnd {
                step: self.stage.step,
            });
        }
        let written = out.1;
        Ok(Drained { written, complete })
    }

    /// The notes for the trace.
    pub(crate) fn notes(&self) -> &[Note] {
        &self.notes
    }

    /// Writes what the end owes and the remaining `d` and `u` steps, and gives whether the
    /// output had room for them.
    fn flush(&mut self, out: &mut Out<'_>) -> bool {
        if !self.stage.owed(out) {
            return false;
        }
        if self.cr && !out.put(b'\r') {
            return false;
        }
        self.cr = false;
        while self.added > 0 {
            let octet = if self.added == 2 { b'\r' } else { b'\n' };
            if !out.put(octet) {
                return false;
            }
            self.added -= 1;
        }
        self.stage.lines(out)
    }
}

#[cfg(test)]
mod tests {
    use super::{Note, PastEnd, Stage};
    use crate::canonical::body::{BodyCanonicalizer, BodyMode};
    use crate::crypto::{HashAlgorithm, HashState};
    use crate::dkim2::recipe::Step;
    use crate::tags::number::Number;

    /// A `c` step from `start` to `end`.
    fn copy(start: u64, end: u64) -> Step {
        let (start, end) = (Number::Finite(start), Number::Finite(end));
        Step::Copy { start, end }
    }

    /// A `d` step with `lines`.
    fn lines(lines: &[&str]) -> Step {
        let mut values = Vec::new();
        for line in lines {
            values.push(line.as_bytes().to_vec());
        }
        Step::Lines(values)
    }

    /// The body that `steps` rebuild from `body`, read `chunk` octets at a time with room for
    /// `room` octets of output, and the notes; or the step past the end.
    fn rebuild(steps: &[Step], body: &str, chunk: usize, room: usize) -> Rebuilt {
        let (mut stage, mut out, mut rebuilt) = (Stage::new(steps), vec![0; room], Vec::new());
        for mut rest in body.as_bytes().chunks(chunk) {
            let mut full = true;
            while !rest.is_empty() || full {
                let moved = stage.update(rest, &mut out);
                rebuilt.extend_from_slice(&out[..moved.written]);
                (rest, full) = (&rest[moved.read..], moved.written == room);
            }
        }
        let mut end = stage.finish();
        let mut complete = false;
        while !complete {
            let drained = end.drain(&mut out)?;
            rebuilt.extend_from_slice(&out[..drained.written]);
            complete = drained.complete;
        }
        Ok((String::from_utf8(rebuilt).unwrap(), end.notes().to_vec()))
    }

    /// A rebuilt body and its notes, or the step past the end.
    type Rebuilt = Result<(String, Vec<Note>), PastEnd>;

    /// The body that `steps` rebuild from `body`, which must work.
    fn rebuilt(steps: &[Step], body: &str) -> String {
        rebuild(steps, body, 4096, 4096).unwrap().0
    }

    /// The DKIM2 body hash of `body`: SHA-256 over its `simple` canonical form (draft-09 §6.1).
    fn body_hash(mut rest: &[u8]) -> Vec<u8> {
        let mut canonicalizer = BodyCanonicalizer::new(BodyMode::Simple, None);
        let (mut state, mut out) = (HashState::new(HashAlgorithm::Sha256), [0; 64]);
        while !rest.is_empty() {
            let moved = canonicalizer.update(rest, &mut out);
            state.update(&out[..moved.written]);
            rest = &rest[moved.read..];
        }
        let (mut tail, mut complete) = (canonicalizer.finish(), false);
        while !complete {
            let drained = tail.drain(&mut out);
            state.update(&out[..drained.written]);
            complete = drained.complete;
        }
        state.finish().as_bytes().to_vec()
    }

    /// DK2-008, ADR 0087, draft-09 §5.2: a copied last line with no CRLF gets one.
    #[test]
    fn can_340_a_copied_last_line_gets_crlf() {
        let steps = [copy(2, 2), lines(&["X"])];
        assert_eq!(rebuilt(&steps, "A\r\nB"), "B\r\nX\r\n");
    }

    /// ADR 0087, draft-09 §5.2, §6.1: the rebuilt body that ends with the copied line.
    #[test]
    fn can_341_the_last_line_alone() {
        let rebuilt = rebuilt(&[copy(1, 2)], "A\r\nB");
        assert_eq!(rebuilt, "A\r\nB\r\n");
        assert_eq!(body_hash(rebuilt.as_bytes()), body_hash(b"A\r\nB"));
    }

    /// The steps and the body of CAN-342 and CAN-343.
    const BODY: &str = "L1\r\nL2\r\nL3\r\nL4\r\n";

    /// DK2-006, draft-09 §5.2: d steps, skipped lines, and lines after the last step.
    #[test]
    fn can_342_steps_in_order() {
        let steps = [lines(&["A"]), copy(2, 3), lines(&["B", "C"])];
        assert_eq!(rebuilt(&steps, BODY), "A\r\nL2\r\nL3\r\nB\r\nC\r\n");
    }

    /// DK2-006, draft-09 §5.2: one octet per chunk or the whole body, with room for one octet.
    #[test]
    fn can_343_one_octet_at_a_time() {
        let steps = [lines(&["A"]), copy(2, 3), lines(&["B", "C"])];
        for chunk in [1, BODY.len()] {
            let (bytes, _) = rebuild(&steps, BODY, chunk, 1).unwrap();
            assert_eq!(bytes, "A\r\nL2\r\nL3\r\nB\r\nC\r\n", "{chunk}");
        }
        let crlf = rebuild(&[copy(2, 2), lines(&["X"])], "A\r\nB", 1, 1);
        assert_eq!(crlf.unwrap().0, "B\r\nX\r\n");
    }

    /// DK2-007, draft-09 §14.2: a c step that names a line past the end.
    #[test]
    fn can_344_a_copy_past_the_end() {
        let inside = rebuild(&[copy(2, 3)], "L1\r\nL2\r\n", 4096, 4096);
        assert_eq!(inside.unwrap_err(), PastEnd { step: 0 });
        let after = rebuild(&[copy(1, 1), copy(3, 3)], "L1\r\nL2\r\n", 4096, 4096);
        assert_eq!(after.unwrap_err(), PastEnd { step: 1 });
    }

    /// ADR 0037, draft-09 §5.2: a bare CR and a bare LF are octets of their line.
    #[test]
    fn can_345_bare_cr_and_lf() {
        for chunk in [1, 4096] {
            let (bytes, _) = rebuild(&[copy(1, 1)], "A\rB\nC\r\nD\r\n", chunk, 1).unwrap();
            assert_eq!(bytes, "A\rB\nC\r\n", "{chunk}");
        }
    }

    /// DK2-008, ADR 0008, ADR 0087: the notes for the trace.
    #[test]
    fn can_346_notes() {
        let empty = rebuild(&[copy(1, 3)], "A\r\n\r\n\r\n", 4096, 4096).unwrap();
        assert_eq!(empty.1, [Note::RawLine { step: 0, line: 2 }]);
        let last = rebuild(&[copy(1, 2)], "A\r\nB", 4096, 4096).unwrap();
        assert_eq!(last.1, [Note::AddedLineEnding { step: 0, line: 2 }]);
        let none = rebuild(&[copy(1, 2)], "A\r\nB\r\n", 4096, 4096).unwrap();
        assert_eq!(none.1, []);
    }
}
