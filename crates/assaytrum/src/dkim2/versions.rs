//! The chain of earlier versions of a body (draft-09 §5.2, §9.2): the body recipe of
//! Message-Instance `m=k` rebuilds version `k-1` from version `k`, so a level for each version
//! that a body recipe changes reads the octets of the level above, and the first level reads
//! the current body. Each level hands out the `simple` canonical octets of its version, which
//! the body hashes take (draft-09 §6.1), all in one pass over the body (DK2-006).

use std::sync::Arc;

use super::fields::set::Fields;
use super::rebuild::{End, Note, PastEnd, Stage};
use super::recipe::{Body, Recipes, Step};
use crate::canonical::body::{BodyCanonicalizer, BodyMode, BodyTail};
use crate::tags::number::Number;

/// Octets that a level holds, and that one call hands out at most.
const ROOM: usize = 4096;

/// Canonical octets of one version.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Output<'a> {
    /// The version, the `m=` of its Message-Instance.
    pub(crate) version: u64,
    /// The octets, which follow the version's earlier output.
    pub(crate) bytes: &'a [u8],
}

/// A body recipe whose `c` step names a line past the end of the version it reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Rejected {
    /// The `m=` of the Message-Instance whose body recipe it is.
    pub(crate) instance: u64,
    /// The place of the step in the recipe, from 0.
    pub(crate) step: usize,
}

/// What a level does with the octets it reads.
#[derive(Debug, Clone)]
enum Produce {
    /// The body, or the version above, still comes.
    Running(Stage),
    /// The version above has ended.
    Ending(End),
    /// The version is written, with its notes for the trace.
    Done(Vec<Note>),
}

/// The canonicalizer of a level's version.
#[derive(Debug, Clone)]
enum Canon {
    /// The version still comes.
    Running(BodyCanonicalizer),
    /// The version has ended.
    Ending(BodyTail),
    /// The canonical octets are all handed out.
    Done,
}

/// One version that a body recipe rebuilds.
#[derive(Debug, Clone)]
struct Level {
    /// The `m=` of the Message-Instance whose body recipe rebuilds the version.
    instance: u64,
    /// The stage.
    produce: Produce,
    /// The octets of the version written and not yet read by both readers.
    raw: Box<[u8]>,
    /// How many of `raw` hold octets.
    len: usize,
    /// How many of them the canonicalizer read.
    canon_read: usize,
    /// How many of them the level below read.
    child_read: usize,
    /// The canonicalizer.
    canon: Canon,
}

/// The chain of a message's earlier versions.
#[derive(Debug, Clone)]
pub(crate) struct Chain {
    /// The levels, from the highest version down.
    levels: Vec<Level>,
    /// Each version that no body recipe changes, with the version whose body it is.
    same: Vec<(u64, u64)>,
    /// The room for canonical output.
    room: Box<[u8]>,
}

/// What one look at the levels found.
enum Work {
    /// Canonical octets of a version, at the start of the room.
    Output(u64, usize),
    /// Octets moved between levels.
    Moved,
    /// Nothing to do.
    Idle,
}

/// One chunk of the current body on its way through the chain. The caller takes its output
/// until [`ChainPass::output`] gives `None`: a pass dropped before then leaves the levels
/// without the rest of the chunk, as a pass of the body pipeline does.
#[derive(Debug)]
#[must_use = "the levels read the chunk only while its output is taken"]
pub(crate) struct ChainPass<'c, 'b> {
    /// The chain.
    chain: &'c mut Chain,
    /// The chunk.
    chunk: &'b [u8],
    /// Octets of the chunk that the first level read.
    read: usize,
}

impl Chain {
    /// The chain of the earlier versions that the Message-Instance fields of `fields` describe.
    pub(crate) fn new(fields: &Fields) -> Self {
        Chain::over(&descending(fields))
    }

    /// The chain of `instances`, the `m=` and the recipes of Message-Instance fields from the
    /// highest down.
    pub(crate) fn over(instances: &[(u64, Option<&Recipes>)]) -> Self {
        let mut levels = Vec::new();
        let mut same = Vec::new();
        // The version that the next level reads: the current body at first.
        let mut source = match instances.first() {
            Some((highest, _)) => *highest,
            None => 0,
        };
        for &(number, recipes) in instances {
            // ADR 0082: no version comes before m=1.
            if number < 2 {
                break;
            }
            match recipes {
                Some(Recipes {
                    body: Some(Body::Steps(steps)),
                    ..
                }) => {
                    levels.push(Level::new(number, steps));
                    source = number - 1;
                }
                // draft-09 §5.2: no `b` means no change to the body.
                Some(Recipes { body: None, .. }) | None => same.push((number - 1, source)),
                // ADR 0082: verification refuses fields with a null body recipe above m=1. Signing
                // may write one, which leaves the version below without a body (DK2-014).
                Some(Recipes {
                    body: Some(Body::Null),
                    ..
                }) => break,
            }
        }
        let room = vec![0; ROOM].into_boxed_slice();
        Chain { levels, same, room }
    }

    /// The versions that the levels rebuild, from the highest down.
    pub(crate) fn rebuilt(&self) -> Vec<u64> {
        let mut versions = Vec::with_capacity(self.levels.len());
        for level in &self.levels {
            versions.push(level.instance - 1);
        }
        versions
    }

    /// The versions that no body recipe changes, each with the version whose body it is.
    pub(crate) fn same(&self) -> &[(u64, u64)] {
        &self.same
    }

    /// Starts `chunk` of the current body through the chain.
    pub(crate) fn pass<'c, 'b>(&'c mut self, chunk: &'b [u8]) -> ChainPass<'c, 'b> {
        ChainPass {
            chain: self,
            chunk,
            read: 0,
        }
    }

    /// The canonical octets of the next version that has them, once the body has ended, or the
    /// body recipe that names a line past the end. `Ok(None)` when every version is out.
    pub(crate) fn end_output(&mut self) -> Result<Option<Output<'_>>, Rejected> {
        loop {
            match self.work() {
                Work::Output(version, written) => return Ok(self.output(version, written)),
                Work::Moved => continue,
                Work::Idle => {}
            }
            match self.advance()? {
                Work::Output(version, written) => return Ok(self.output(version, written)),
                Work::Moved => {}
                Work::Idle => return Ok(None),
            }
        }
    }

    /// The notes for the trace, each with the `m=` of the Message-Instance whose body recipe
    /// it is, once every version is out.
    pub(crate) fn notes(&self) -> Vec<(u64, Note)> {
        let mut notes = Vec::new();
        for level in &self.levels {
            let Produce::Done(done) = &level.produce else {
                continue;
            };
            for note in done {
                notes.push((level.instance, *note));
            }
        }
        notes
    }

    /// The room, which holds the octets of the last output until the caller takes the next.
    pub(crate) fn room(&self) -> &[u8] {
        &self.room
    }

    /// The output of `written` octets of `version` at the start of the room.
    fn output(&self, version: u64, written: usize) -> Option<Output<'_>> {
        let bytes = self.room.get(..written)?;
        Some(Output { version, bytes })
    }

    /// Moves octets once, from the lowest level up, so a level's octets are read before the
    /// level writes more.
    fn work(&mut self) -> Work {
        for at in (0..self.levels.len()).rev() {
            let (upper, lower) = self.levels.split_at_mut(at + 1);
            let Some(level) = upper.last_mut() else {
                continue;
            };
            let found = level.work(lower.first_mut(), &mut self.room);
            if !matches!(found, Work::Idle) {
                return found;
            }
        }
        Work::Idle
    }

    /// Ends the next level whose input has ended, writes the end of a version, or ends a
    /// canonicalizer, once.
    fn advance(&mut self) -> Result<Work, Rejected> {
        let mut above_done = true;
        for level in &mut self.levels {
            let found = level.advance(above_done, &mut self.room)?;
            if !matches!(found, Work::Idle) {
                return Ok(found);
            }
            above_done = matches!(level.produce, Produce::Done(_)) && level.len == level.child_read;
        }
        Ok(Work::Idle)
    }
}

impl ChainPass<'_, '_> {
    /// Octets of the chunk that the chain has read.
    pub(crate) fn read(&self) -> usize {
        self.read
    }

    /// The next canonical octets of a version, or `None` when the chain has read the whole
    /// chunk and handed out what it can.
    pub(crate) fn output(&mut self) -> Option<Output<'_>> {
        loop {
            match self.chain.work() {
                Work::Output(version, written) => return self.chain.output(version, written),
                Work::Moved => continue,
                Work::Idle => {}
            }
            let rest = self.chunk.get(self.read..)?;
            let first = self.chain.levels.first_mut()?;
            if rest.is_empty() {
                return None;
            }
            // Once the body has ended, the first level reads nothing more.
            let read = first.take(rest);
            if read == 0 {
                return None;
            }
            self.read += read;
        }
    }
}

impl Level {
    /// A level that rebuilds the version below Message-Instance `instance` with `steps`.
    fn new(instance: u64, steps: &Arc<[Step]>) -> Self {
        let canon = Canon::Running(BodyCanonicalizer::new(BodyMode::Simple, None));
        let stage = Stage::new(Arc::clone(steps));
        let (produce, raw) = (Produce::Running(stage), vec![0; ROOM]);
        Level {
            instance,
            produce,
            raw: raw.into_boxed_slice(),
            len: 0,
            canon_read: 0,
            child_read: 0,
            canon,
        }
    }

    /// Reads `input`, octets of the version above, and gives how many.
    fn take(&mut self, input: &[u8]) -> usize {
        let (Produce::Running(stage), Some(free)) =
            (&mut self.produce, self.raw.get_mut(self.len..))
        else {
            return 0;
        };
        let moved = stage.update(input, free);
        self.len += moved.written;
        moved.read
    }

    /// Hands this level's octets to its canonicalizer and to `child`, the level below, once.
    fn work(&mut self, child: Option<&mut Level>, room: &mut [u8]) -> Work {
        let Some(held) = self.raw.get(..self.len) else {
            return Work::Idle;
        };
        if let (Canon::Running(canonicalizer), Some(input)) =
            (&mut self.canon, held.get(self.canon_read..))
            && !input.is_empty()
        {
            let moved = canonicalizer.update(input, room);
            self.canon_read += moved.read;
            if moved.written > 0 {
                return Work::Output(self.instance - 1, moved.written);
            }
            if moved.read > 0 {
                return Work::Moved;
            }
        }
        let has_child = child.is_some();
        if let (Some(child), Some(input)) = (child, held.get(self.child_read..))
            && !input.is_empty()
        {
            let read = child.take(input);
            self.child_read += read;
            if read > 0 {
                return Work::Moved;
            }
        }
        // Both readers have the octets, so the buffer starts over.
        let read = self.canon_read == self.len && (!has_child || self.child_read == self.len);
        if self.len > 0 && read {
            (self.len, self.canon_read, self.child_read) = (0, 0, 0);
            return Work::Moved;
        }
        Work::Idle
    }

    /// Ends the stage once `above_done` says the version above has ended, writes the end of
    /// the version, or ends the canonicalizer, once.
    fn advance(&mut self, above_done: bool, room: &mut [u8]) -> Result<Work, Rejected> {
        match &mut self.produce {
            Produce::Running(_) if above_done => {
                let Produce::Running(stage) =
                    core::mem::replace(&mut self.produce, Produce::Done(Vec::new()))
                else {
                    return Ok(Work::Idle);
                };
                self.produce = Produce::Ending(stage.finish());
                return Ok(Work::Moved);
            }
            Produce::Running(_) => return Ok(Work::Idle),
            Produce::Ending(end) => {
                let Some(free) = self.raw.get_mut(self.len..) else {
                    return Ok(Work::Idle);
                };
                if free.is_empty() {
                    return Ok(Work::Idle);
                }
                let drained = match end.drain(free) {
                    Ok(drained) => drained,
                    Err(PastEnd { step }) => {
                        let instance = self.instance;
                        return Err(Rejected { instance, step });
                    }
                };
                self.len += drained.written;
                if drained.complete {
                    self.produce = Produce::Done(end.notes().to_vec());
                }
                return Ok(Work::Moved);
            }
            Produce::Done(_) => {}
        }
        if self.canon_read < self.len {
            return Ok(Work::Idle);
        }
        match &mut self.canon {
            Canon::Running(_) => {
                let Canon::Running(canonicalizer) =
                    core::mem::replace(&mut self.canon, Canon::Done)
                else {
                    return Ok(Work::Idle);
                };
                self.canon = Canon::Ending(canonicalizer.finish());
                Ok(Work::Moved)
            }
            Canon::Ending(tail) => {
                let drained = tail.drain(room);
                if drained.complete {
                    self.canon = Canon::Done;
                }
                if drained.written > 0 {
                    return Ok(Work::Output(self.instance - 1, drained.written));
                }
                Ok(Work::Moved)
            }
            Canon::Done => Ok(Work::Idle),
        }
    }
}

/// The Message-Instance fields of `fields` from the highest `m=` down, each with its number, in
/// the order that the numbering of draft-09 §14.2 recorded.
fn descending(fields: &Fields) -> Vec<(u64, Option<&Recipes>)> {
    let mut order = Vec::with_capacity(fields.instance_order.len());
    for at in fields.instance_order.iter().rev() {
        let Some(placed) = fields.instances.get(*at) else {
            continue;
        };
        if let Number::Finite(number) = placed.field.number.value {
            order.push((number, placed.field.recipes.as_ref()));
        }
    }
    order
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{Chain, Rejected};
    use crate::Limits;
    use crate::base64;
    use crate::dkim2::fields::set::{Fields, read};
    use crate::dkim2::rebuild::Note;
    use crate::header::section::split;

    /// The DKIM2 fields of a message whose Message-Instance `m=k` has the recipes of entry
    /// `k-1` of `recipes`, JSON or no `r=`, with one signature.
    pub(crate) fn fields(recipes: &[Option<&str>]) -> Fields {
        let (_, fields) = section("From: a@void.test\r\n", recipes);
        fields
    }

    /// The header section of `head`, then the Message-Instance fields whose `m=k` has the
    /// recipes of entry `k-1` of `recipes`, JSON or no `r=`, then one signature, with its DKIM2
    /// fields.
    pub(crate) fn section(head: &str, recipes: &[Option<&str>]) -> (String, Fields) {
        let mut raw = String::from(head);
        for (at, recipe) in recipes.iter().enumerate() {
            let number = (at + 1).to_string();
            raw.push_str("Message-Instance: m=");
            raw.push_str(&number);
            raw.push_str("; h=sha256:AAAA:BBBB");
            if let Some(json) = recipe {
                let mut encoded = Vec::new();
                base64::encode(json.as_bytes(), &mut encoded);
                raw.push_str("; r=");
                raw.push_str(&String::from_utf8(encoded).unwrap());
            }
            raw.push_str("\r\n");
        }
        let top = recipes.len().to_string();
        raw.push_str("DKIM2-Signature: i=1; m=");
        raw.push_str(&top);
        raw.push_str("; t=1700000000; d=void.test; s=one:rsa-sha256:AAAA; mf=PD4=; ");
        raw.push_str("rt=PGJAdm9pZC50ZXN0Pg==\r\n");
        let bytes = raw.as_bytes();
        let fields = read(bytes, &split(bytes), &Limits::default())
            .unwrap()
            .unwrap();
        (raw, fields)
    }

    /// The canonical octets of each version that `fields` rebuild from `body`, read `chunk`
    /// octets at a time, by version from the highest down, and the versions named the same.
    fn versions(fields: &Fields, body: &str, chunk: usize) -> Result<Versions, Rejected> {
        // ADR 0097: the chain holds its recipes, so it outlives the fields it is built from.
        let mut chain = Chain::new(&fields.clone());
        let mut out: Vec<(u64, Vec<u8>)> = Vec::new();
        for piece in body.as_bytes().chunks(chunk) {
            let mut pass = chain.pass(piece);
            while let Some(output) = pass.output() {
                append(&mut out, output.version, output.bytes);
            }
        }
        while let Some(output) = chain.end_output()? {
            append(&mut out, output.version, output.bytes);
        }
        // A chunk after the end of the body goes nowhere.
        assert_eq!(chain.pass(b"late").output(), None);
        let mut texts = Vec::new();
        for (version, bytes) in out {
            texts.push((version, String::from_utf8(bytes).unwrap()));
        }
        Ok((texts, chain.same().to_vec(), chain.notes()))
    }

    /// The canonical octets by version, the versions named the same, and the notes.
    type Versions = (Vec<(u64, String)>, Vec<(u64, u64)>, Vec<(u64, Note)>);

    /// Adds `bytes` to the octets of `version` in `out`.
    fn append(out: &mut Vec<(u64, Vec<u8>)>, version: u64, bytes: &[u8]) {
        for (known, octets) in out.iter_mut() {
            if *known == version {
                octets.extend_from_slice(bytes);
                return;
            }
        }
        out.push((version, bytes.to_vec()));
    }

    /// The recipes of CAN-347.
    pub(crate) const CAN_347: [Option<&str>; 3] = [
        None,
        Some(r#"{"b":[{"c":[2,2]}]}"#),
        Some(r#"{"b":[{"c":[1,1]},{"d":["X",""]}]}"#),
    ];

    /// The canonical octets that CAN-347 and CAN-349 expect.
    fn can_347_versions() -> Vec<(u64, String)> {
        vec![(2, String::from("A\r\nX\r\n")), (1, String::from("X\r\n"))]
    }

    /// DK2-006, draft-09 §5.2, §6.1, §9.2: each version from the one above.
    #[test]
    fn can_347_versions_in_one_pass() {
        let fields = fields(&CAN_347);
        let (texts, same, notes) = versions(&fields, "A\r\nB\r\n\r\n", 4096).unwrap();
        assert_eq!(texts, can_347_versions());
        assert_eq!((same, notes), (vec![], vec![]));
    }

    /// DK2-006, draft-09 §5.2: a version that no body recipe changes.
    #[test]
    fn can_348_an_unchanged_version() {
        let header = Some(r#"{"h":{"subject":[{"d":["Hi"]}]}}"#);
        for top in [header, None] {
            let fields = fields(&[None, Some(r#"{"b":[{"c":[2,2]}]}"#), top]);
            let (texts, same, _) = versions(&fields, "A\r\nB\r\n", 4096).unwrap();
            assert_eq!(texts, [(1, String::from("B\r\n"))]);
            assert_eq!(same, [(2, 3)]);
        }
    }

    /// DK2-006, draft-09 §5.2: one octet per chunk.
    #[test]
    fn can_349_one_octet_per_chunk() {
        let fields = fields(&CAN_347);
        let (texts, _, _) = versions(&fields, "A\r\nB\r\n\r\n", 1).unwrap();
        assert_eq!(texts, can_347_versions());
    }

    /// DK2-007, draft-09 §14.2: a c step past the end of its version.
    #[test]
    fn can_350_a_copy_past_the_end() {
        let fields = fields(&[None, Some(r#"{"b":[{"c":[1,1]},{"c":[5,5]}]}"#)]);
        let rejected = versions(&fields, "A\r\n", 4096).unwrap_err();
        let expected = Rejected {
            instance: 2,
            step: 1,
        };
        assert_eq!(rejected, expected);
    }

    /// DK2-008, ADR 0087: the notes of each level, with the Message-Instance.
    #[test]
    fn can_351_notes_through_the_chain() {
        let fields = fields(&[None, Some(r#"{"b":[{"c":[1,2]}]}"#)]);
        let (texts, _, notes) = versions(&fields, "A\r\nB", 4096).unwrap();
        assert_eq!(texts, [(1, String::from("A\r\nB\r\n"))]);
        let note = Note::AddedLineEnding { step: 0, line: 2 };
        assert_eq!(notes, [(2, note)]);
    }
}
