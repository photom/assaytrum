//! The body pipeline: one canonicalizer for each distinct form that the signatures need, so
//! each chunk passes through each of them once (STR-010). It hands out canonical bytes, and
//! DKIM and DKIM2 hash them, because `canonical` doesn't use `crypto` (ADR 0059).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the checks and signings come later")
)]

use super::body::{BodyCanonicalizer, BodyMode, BodyTail};
use super::places::BodyFacts;

/// Octets of output that one call hands out at most.
const ROOM: usize = 4096;

/// A body canonicalization and the `l=` that cuts it (RFC 6376 §3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Form {
    /// The canonicalization.
    pub(crate) mode: BodyMode,
    /// The canonical octets written, or all of them if `None`.
    pub(crate) length: Option<u64>,
}

/// One form of a pipeline, by its place among the distinct forms. An id belongs to the
/// [`Forms`] that gave it and to the pipeline built from them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FormId(usize);

/// The distinct forms that a pipeline will hold, gathered before the body starts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Forms {
    /// Each distinct form once, in the order first added.
    forms: Vec<Form>,
}

/// Canonical octets of one form.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Output<'a> {
    /// The form they belong to.
    pub(crate) form: FormId,
    /// The octets, which follow the form's earlier output.
    pub(crate) bytes: &'a [u8],
}

/// A pipeline that takes the body in chunks.
#[derive(Debug, Clone)]
pub(crate) struct BodyPipeline {
    /// A canonicalizer for each distinct form, in the order of [`Forms`].
    canonicalizers: Vec<BodyCanonicalizer>,
    /// The room for output.
    room: [u8; ROOM],
}

/// One chunk on its way through every canonicalizer of a pipeline. It borrows the pipeline,
/// so the next chunk and the end of the body wait until it is dropped. The caller takes its
/// output until [`ChunkPass::output`] gives `None`: a pass dropped before then leaves the
/// canonicalizers after it without the chunk.
#[derive(Debug)]
#[must_use = "every canonicalizer reads the chunk only while its output is taken"]
pub(crate) struct ChunkPass<'p, 'c> {
    /// The pipeline.
    pipeline: &'p mut BodyPipeline,
    /// The chunk.
    chunk: &'c [u8],
    /// The canonicalizer that the chunk goes to next.
    next: usize,
    /// Octets of the chunk that it has read.
    read: usize,
}

/// The end of a body, which hands out what each form holds back and the CRLF at its end.
#[derive(Debug, Clone)]
pub(crate) struct PipelineEnd {
    /// A tail for each distinct form, in the order of [`Forms`].
    tails: Vec<BodyTail>,
    /// The tail that hands out next.
    next: usize,
    /// The room for output.
    room: [u8; ROOM],
}

impl FormId {
    /// The form's place among the distinct forms, from 0, which a caller can use to keep one
    /// state for each form, such as a hash.
    pub(crate) fn place(self) -> usize {
        self.0
    }
}

impl Forms {
    /// No forms.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Adds `form`, unless it's there already, and gives its id.
    pub(crate) fn add(&mut self, form: Form) -> FormId {
        // The limits bound the signatures, so a scan stays short.
        for (at, known) in self.forms.iter().enumerate() {
            if *known == form {
                return FormId(at);
            }
        }
        self.forms.push(form);
        FormId(self.forms.len() - 1)
    }

    /// How many distinct forms there are.
    pub(crate) fn len(&self) -> usize {
        self.forms.len()
    }
}

impl BodyPipeline {
    /// A pipeline with a canonicalizer for each of `forms`.
    pub(crate) fn new(forms: &Forms) -> Self {
        Self::build(forms, None)
    }

    /// A pipeline like [`new`](Self::new) whose canonicalizers also keep the first
    /// `place_count` places of each kind of change for the trace (TRC-010).
    pub(crate) fn with_place_count(forms: &Forms, place_count: usize) -> Self {
        Self::build(forms, Some(place_count))
    }

    /// A pipeline with a canonicalizer for each of `forms`, which keeps places when
    /// `place_count` is given.
    fn build(forms: &Forms, place_count: Option<usize>) -> Self {
        let mut canonicalizers = Vec::with_capacity(forms.forms.len());
        for form in &forms.forms {
            let canonicalizer = match place_count {
                Some(count) => BodyCanonicalizer::with_place_count(form.mode, form.length, count),
                None => BodyCanonicalizer::new(form.mode, form.length),
            };
            canonicalizers.push(canonicalizer);
        }
        Self {
            canonicalizers,
            room: [0; ROOM],
        }
    }

    /// Starts `chunk` on its way through every canonicalizer.
    pub(crate) fn pass<'p, 'c>(&'p mut self, chunk: &'c [u8]) -> ChunkPass<'p, 'c> {
        ChunkPass {
            pipeline: self,
            chunk,
            next: 0,
            read: 0,
        }
    }

    /// Ends the body.
    pub(crate) fn finish(self) -> PipelineEnd {
        let mut tails = Vec::with_capacity(self.canonicalizers.len());
        for canonicalizer in self.canonicalizers {
            tails.push(canonicalizer.finish());
        }
        PipelineEnd {
            tails,
            next: 0,
            room: self.room,
        }
    }
}

impl ChunkPass<'_, '_> {
    /// Gives the next canonical octets of a form, or `None` once every canonicalizer has read
    /// the chunk.
    pub(crate) fn output(&mut self) -> Option<Output<'_>> {
        loop {
            let canonicalizer = self.pipeline.canonicalizers.get_mut(self.next)?;
            // `read` grows only by what a canonicalizer read of the rest, so it stays within
            // the chunk.
            let rest = self.chunk.get(self.read..)?;
            let moved = canonicalizer.update(rest, &mut self.pipeline.room);
            let form = FormId(self.next);
            if moved.read == rest.len() {
                self.next += 1;
                self.read = 0;
            } else {
                self.read += moved.read;
            }
            if moved.written > 0 {
                return output(&self.pipeline.room, form, moved.written);
            }
        }
    }
}

impl PipelineEnd {
    /// Gives the next canonical octets of a form, or `None` once every form is complete.
    pub(crate) fn drain(&mut self) -> Option<Output<'_>> {
        loop {
            let tail = self.tails.get_mut(self.next)?;
            let drained = tail.drain(&mut self.room);
            let form = FormId(self.next);
            if drained.complete {
                self.next += 1;
            }
            if drained.written > 0 {
                return output(&self.room, form, drained.written);
            }
        }
    }

    /// What canonicalization did to the body in `form`, when the pipeline kept places
    /// (TRC-010).
    pub(crate) fn facts(&self, form: FormId) -> Option<&BodyFacts> {
        self.tails.get(form.0)?.facts()
    }

    /// The canonical length of `form`, octets past its `l=` included (DKV-006). Complete once
    /// [`PipelineEnd::drain`] gives `None`.
    pub(crate) fn canonical_len(&self, form: FormId) -> Option<u64> {
        let tail = self.tails.get(form.0)?;
        Some(tail.canonical_len())
    }
}

/// The first `written` octets of `room`, as output of `form`. A canonicalizer counts only the
/// octets it stored in the room it gets, so `written` never exceeds the room.
fn output(room: &[u8], form: FormId, written: usize) -> Option<Output<'_>> {
    let bytes = room.get(..written)?;
    Some(Output { form, bytes })
}

#[cfg(test)]
mod tests {
    use super::super::body::BodyCanonicalizer;
    use super::super::body::BodyMode::{Relaxed, Simple};
    use super::{BodyPipeline, Form, FormId, Forms, PipelineEnd};

    /// RFC 6376 §3.4.5's example body.
    const EXAMPLE: &[u8] = b" C \r\nD \t E\r\n\r\n\r\n";

    /// The forms of CAN-320, the first three distinct.
    const FORMS: [Form; 4] = [
        Form {
            mode: Simple,
            length: None,
        },
        Form {
            mode: Relaxed,
            length: None,
        },
        Form {
            mode: Relaxed,
            length: Some(5),
        },
        Form {
            mode: Simple,
            length: None,
        },
    ];

    /// Passes `chunks` through a pipeline of `forms`, and gives each form's output joined and
    /// its canonical length.
    fn run(forms: &Forms, chunks: &[&[u8]]) -> Vec<(Vec<u8>, u64)> {
        let mut outputs = vec![Vec::new(); forms.len()];
        let mut pipeline = BodyPipeline::new(forms);
        for chunk in chunks {
            let mut pass = pipeline.pass(chunk);
            while let Some(output) = pass.output() {
                assert!(!output.bytes.is_empty());
                outputs[output.form.0].extend_from_slice(output.bytes);
            }
        }
        let mut end = pipeline.finish();
        while let Some(output) = end.drain() {
            assert!(!output.bytes.is_empty());
            outputs[output.form.0].extend_from_slice(output.bytes);
        }
        let mut results = Vec::new();
        for (at, output) in outputs.into_iter().enumerate() {
            results.push((output, end.canonical_len(FormId(at)).unwrap()));
        }
        results
    }

    fn forms() -> (Forms, Vec<FormId>) {
        let mut forms = Forms::new();
        let mut ids = Vec::new();
        for form in FORMS {
            ids.push(forms.add(form));
        }
        (forms, ids)
    }

    /// Canonicalization rules of `canonicalization.md`: one canonicalizer for each distinct
    /// mode and `l=`.
    #[test]
    fn can_320_one_canonicalizer_for_each_distinct_form() {
        let (forms, ids) = forms();
        assert_eq!(forms.len(), 3);
        assert_eq!(ids, [FormId(0), FormId(1), FormId(2), FormId(0)]);
    }

    /// RFC 6376 §3.4.5 and §3.5, split at every point and one octet per chunk (STR-005).
    #[test]
    fn can_321_each_form_gets_its_canonical_body() {
        let (forms, _) = forms();
        let expected = [
            (b" C \r\nD \t E\r\n".to_vec(), 12),
            (b" C\r\nD E\r\n".to_vec(), 9),
            (b" C\r\nD".to_vec(), 9),
        ];
        let mut splits = vec![vec![EXAMPLE]];
        for at in 0..=EXAMPLE.len() {
            let (head, tail) = EXAMPLE.split_at(at);
            splits.push(vec![head, tail]);
        }
        splits.push(EXAMPLE.chunks(1).collect());
        for chunks in &splits {
            assert_eq!(run(&forms, chunks), expected, "{chunks:?}");
        }
    }

    /// Output larger than the room comes out in parts, in order (STR-001).
    #[test]
    fn can_322_output_larger_than_the_room() {
        let mut forms = Forms::new();
        forms.add(FORMS[0]);
        let body = b"A\r\n".repeat(100_000);
        let chunks: Vec<&[u8]> = body.chunks(65_535).collect();
        let len = u64::try_from(body.len()).unwrap();
        assert_eq!(run(&forms, &chunks), [(body.clone(), len)]);
    }

    #[test]
    fn can_323_a_pipeline_with_no_forms_gives_nothing() {
        let forms = Forms::new();
        assert_eq!(forms.len(), 0);
        assert!(run(&forms, &[EXAMPLE]).is_empty());
        let mut pipeline = BodyPipeline::new(&forms);
        assert_eq!(pipeline.pass(EXAMPLE).output(), None);
        let mut end = pipeline.finish();
        assert_eq!(end.drain(), None);
        assert_eq!(end.canonical_len(FormId(0)), None);
    }

    /// Passes `body` through `pipeline` one octet at a time, and ends it.
    fn octet_by_octet(mut pipeline: BodyPipeline, body: &[u8]) -> PipelineEnd {
        for chunk in body.chunks(1) {
            let mut pass = pipeline.pass(chunk);
            while pass.output().is_some() {}
        }
        let mut end = pipeline.finish();
        while end.drain().is_some() {}
        end
    }

    /// TRC-010, TRC-005: each form of a pipeline keeps the places that a canonicalizer of that
    /// form keeps alone, up to the place count, and a pipeline built with no place count keeps
    /// none (CAN-324).
    #[test]
    fn can_324_each_form_keeps_its_places() {
        let body = b"a  b  c  d\r\nc\nd \r\n\r\n";
        let pair = [
            Form {
                mode: Relaxed,
                length: None,
            },
            Form {
                mode: Simple,
                length: Some(3),
            },
        ];
        let mut forms = Forms::new();
        let mut ids = Vec::new();
        for form in pair {
            ids.push(forms.add(form));
        }
        let end = octet_by_octet(BodyPipeline::with_place_count(&forms, 2), body);
        for (form, id) in pair.iter().zip(&ids) {
            let mut alone = BodyCanonicalizer::with_place_count(form.mode, form.length, 2);
            let mut room = [0_u8; 64];
            assert_eq!(alone.update(body, &mut room).read, body.len());
            let tail = alone.finish();
            assert!(tail.facts().is_some());
            assert_eq!(end.facts(*id), tail.facts(), "{form:?}");
        }
        // Three runs of two spaces, of which `relaxed` lists the first two.
        let runs = &end.facts(ids[0]).unwrap().wsp_runs;
        assert_eq!((runs.count, runs.first.len()), (3, 2));
        assert!(runs.cut_short());
        let plain = octet_by_octet(BodyPipeline::new(&forms), body);
        for id in &ids {
            assert_eq!(plain.facts(*id), None);
        }
    }
}
