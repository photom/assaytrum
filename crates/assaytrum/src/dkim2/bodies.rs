//! The body of each version of a message as it arrives (draft-12 §6.1, §9.2): the current
//! version through a `simple` form of the body pipeline, which also gives the facts of the body
//! as received (TRC-010), and the earlier versions through the chain of versions. Each version's
//! canonical octets go to a `sha256` and a `sha512` hash, the two of draft-12 §3.1, as they come,
//! so no version is held whole (DK2-006).

use std::collections::BTreeMap;

use super::fields::set::Fields;
use super::rebuild::Note;
use super::recipe::Recipes;
use super::versions::{Chain, Output, Rejected};
use crate::canonical::body::BodyMode;
use crate::canonical::pipeline::{BodyPipeline, Form, FormId, Forms, PipelineEnd};
use crate::canonical::places::BodyFacts;
use crate::crypto::{Digest, HashAlgorithm, HashState};
use crate::trace::wide;

/// The number of the version that DKIM2 signing sends. Signing rebuilds only the version below it,
/// so it counts these two from 1, whatever `m=` they get.
pub(crate) const OUTGOING: usize = 2;

/// The body hashes of one version, with both hashes of draft-12 §3.1, and the count of canonical
/// octets they took (§6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BodyHashes {
    /// The `sha256` digest.
    pub(crate) sha256: Digest,
    /// The `sha512` digest.
    pub(crate) sha512: Digest,
    /// The canonical octets.
    pub(crate) octets: u64,
}

/// The body of each version, once the body has ended.
#[derive(Debug)]
pub(crate) struct Bodies {
    /// The body hashes of each version, by `m=` from 1: `None` for a version below a body recipe
    /// whose `c` step went past the end, which isn't built (ADR 0096), and for one below a null
    /// body recipe, whose body nobody can rebuild (draft-12 §5.2).
    pub(crate) versions: Vec<Option<BodyHashes>>,
    /// The notes of the body recipes, each with the `m=` of the Message-Instance that holds it.
    pub(crate) notes: Vec<(u64, Note)>,
    /// The body recipe whose `c` step went past the end, if one did.
    pub(crate) rejected: Option<Rejected>,
    /// The end of the current body, which holds its facts.
    end: PipelineEnd,
    /// The form of the current version in `end`.
    form: FormId,
}

/// The body of each version while it arrives.
#[derive(Debug)]
pub(crate) struct Reading {
    /// The count of Message-Instance fields, which is the `m=` of the current version, the
    /// highest, once they are valid (draft-12 §14.2).
    count: usize,
    /// The pipeline of the current version.
    pipeline: BodyPipeline,
    /// Its one form, `simple` with no length.
    form: FormId,
    /// The hashes of the current version.
    hashing: Hashing,
    /// The chain of the earlier versions.
    chain: Chain,
    /// The hashes of each version that the chain rebuilds, by `m=`.
    rebuilt: BTreeMap<u64, Hashing>,
}

/// The hashes of one version while its canonical octets come.
#[derive(Debug)]
struct Hashing {
    /// The `sha256` state.
    sha256: HashState,
    /// The `sha512` state.
    sha512: HashState,
    /// The canonical octets so far.
    octets: u64,
}

impl Reading {
    /// The reading of the body of each version that `fields` describe, whose pipeline keeps
    /// `place_count` places for the trace, if given.
    pub(crate) fn new(fields: &Fields, place_count: Option<usize>) -> Self {
        Reading::over(fields.instances.len(), Chain::new(fields), place_count)
    }

    /// The reading of the body of a message to sign, as version [`OUTGOING`], and of the version
    /// below, which `recipes`, those of the new Message-Instance, rebuild (DK2-014). Its pipeline
    /// keeps `place_count` places for the trace, if given.
    pub(crate) fn outgoing(recipes: Option<&Recipes>, place_count: Option<usize>) -> Self {
        let chain = Chain::over(&[(wide(OUTGOING), recipes)]);
        Reading::over(OUTGOING, chain, place_count)
    }

    /// The reading of the current version, whose `m=` is `count`, and of those of `chain`.
    fn over(count: usize, chain: Chain, place_count: Option<usize>) -> Self {
        let mut forms = Forms::new();
        let form = forms.add(Form {
            mode: BodyMode::Simple,
            length: None,
        });
        let pipeline = match place_count {
            Some(count) => BodyPipeline::with_place_count(&forms, count),
            None => BodyPipeline::new(&forms),
        };
        let mut rebuilt = BTreeMap::new();
        for version in chain.rebuilt() {
            rebuilt.insert(version, Hashing::new());
        }
        Reading {
            count,
            pipeline,
            form,
            hashing: Hashing::new(),
            chain,
            rebuilt,
        }
    }

    /// Takes the next chunk of the current body.
    pub(crate) fn body(&mut self, chunk: &[u8]) {
        let mut pass = self.pipeline.pass(chunk);
        while let Some(output) = pass.output() {
            self.hashing.update(output.bytes);
        }
        let mut pass = self.chain.pass(chunk);
        while let Some(output) = pass.output() {
            hash_rebuilt(&mut self.rebuilt, &output);
        }
    }

    /// Ends the body: each version takes what its canonicalizer held back, and the chain ends
    /// its levels from the top, or stops at a body recipe whose `c` step goes past the end. The
    /// versions at or above that recipe's Message-Instance are complete by then.
    pub(crate) fn finish(mut self) -> Bodies {
        let mut end = self.pipeline.finish();
        while let Some(output) = end.drain() {
            self.hashing.update(output.bytes);
        }
        let rejected = loop {
            match self.chain.end_output() {
                Ok(Some(output)) => hash_rebuilt(&mut self.rebuilt, &output),
                Ok(None) => break None,
                Err(rejected) => break Some(rejected),
            }
        };
        let mut versions = vec![None; self.count];
        put(&mut versions, wide(self.count), self.hashing.finish());
        for (version, hashing) in self.rebuilt {
            let built = match rejected {
                Some(Rejected { instance, .. }) => version >= instance,
                None => true,
            };
            if built {
                put(&mut versions, version, hashing.finish());
            }
        }
        for (version, source) in self.chain.same() {
            if let Some(hashes) = hashes_of(&versions, *source) {
                put(&mut versions, *version, hashes);
            }
        }
        Bodies {
            versions,
            notes: self.chain.notes(),
            rejected,
            end,
            form: self.form,
        }
    }
}

impl Bodies {
    /// The facts of the body as received, or of the body to sign, when the pipeline kept places
    /// (TRC-010).
    pub(crate) fn facts(&self) -> Option<&BodyFacts> {
        self.end.facts(self.form)
    }
}

impl Hashing {
    /// Hashes of no octets yet.
    fn new() -> Self {
        Hashing {
            sha256: HashState::new(HashAlgorithm::Sha256),
            sha512: HashState::new(HashAlgorithm::Sha512),
            octets: 0,
        }
    }

    /// Takes the next canonical octets.
    fn update(&mut self, bytes: &[u8]) {
        self.sha256.update(bytes);
        self.sha512.update(bytes);
        self.octets = self.octets.saturating_add(wide(bytes.len()));
    }

    /// The body hashes.
    fn finish(self) -> BodyHashes {
        BodyHashes {
            sha256: self.sha256.finish(),
            sha512: self.sha512.finish(),
            octets: self.octets,
        }
    }
}

/// Hashes `output`, octets of a version that the chain rebuilds, in `rebuilt`. The chain hands
/// out only the versions of its levels, which `rebuilt` holds.
fn hash_rebuilt(rebuilt: &mut BTreeMap<u64, Hashing>, output: &Output<'_>) {
    if let Some(hashing) = rebuilt.get_mut(&output.version) {
        hashing.update(output.bytes);
    }
}

/// Sets the body hashes of `version` in `versions`. The versions of valid fields run from 1 to
/// the count of Message-Instance fields (draft-12 §14.2), which is the length of `versions`.
fn put(versions: &mut [Option<BodyHashes>], version: u64, hashes: BodyHashes) {
    if let Some(at) = place(version)
        && let Some(slot) = versions.get_mut(at)
    {
        *slot = Some(hashes);
    }
}

/// The body hashes of `version` in `versions`, if it was built.
fn hashes_of(versions: &[Option<BodyHashes>], version: u64) -> Option<BodyHashes> {
    *versions.get(place(version)?)?
}

/// The place of `version`, an `m=` from 1, in the versions.
fn place(version: u64) -> Option<usize> {
    usize::try_from(version.checked_sub(1)?).ok()
}

#[cfg(test)]
mod tests {
    use super::{Bodies, BodyHashes, Reading};
    use crate::crypto::HashAlgorithm;
    use crate::dkim2::hashes::tests::hash;
    use crate::dkim2::rebuild::Note;
    use crate::dkim2::versions::Rejected;
    use crate::dkim2::versions::tests::{CAN_347, fields};

    /// The body hashes of the canonical octets `canonical`.
    fn hashes(canonical: &str) -> Option<BodyHashes> {
        let bytes = canonical.as_bytes();
        Some(BodyHashes {
            sha256: hash(HashAlgorithm::Sha256, bytes),
            sha512: hash(HashAlgorithm::Sha512, bytes),
            octets: u64::try_from(bytes.len()).unwrap(),
        })
    }

    /// The body of each version that `recipes`, the recipes of Message-Instance `m=k` at entry
    /// `k-1`, rebuild from `body`, read `chunk` octets at a time, with `places` places kept.
    fn bodies(
        recipes: &[Option<&str>],
        body: &str,
        (chunk, places): (usize, Option<usize>),
    ) -> Bodies {
        let mut reading = Reading::new(&fields(recipes), places);
        for piece in body.as_bytes().chunks(chunk) {
            reading.body(piece);
        }
        reading.finish()
    }

    /// The body of each version as `bodies` gives it with places kept, read in one chunk, after
    /// checking that one octet at a time gives the same.
    fn read(recipes: &[Option<&str>], body: &str) -> Bodies {
        let whole = bodies(recipes, body, (4096, Some(16)));
        let octets = bodies(recipes, body, (1, Some(16)));
        assert_eq!(whole.versions, octets.versions);
        assert_eq!(
            (&whole.notes, whole.rejected),
            (&octets.notes, octets.rejected)
        );
        assert_eq!(whole.facts(), octets.facts());
        whole
    }

    /// DV2-064, DK2-006, DK2-008, ADR 0087, ADR 0096, draft-12 §5.2, §6.1, §9.2: the body hashes
    /// of each version, with the facts of the body as received and the chain's notes.
    #[test]
    fn dv2_064_the_body_of_each_version() {
        let first = read(&CAN_347, "A\r\nB\r\n\r\n");
        let expected = [hashes("X\r\n"), hashes("A\r\nX\r\n"), hashes("A\r\nB\r\n")];
        assert_eq!(first.versions, expected);
        assert_eq!((first.notes.len(), first.rejected), (0, None));
        assert!(matches!(first.facts().unwrap().empty_lines, Some((_, 1))));
        let plain = bodies(&CAN_347, "A\r\nB\r\n\r\n", (4096, None));
        assert_eq!((&plain.versions, plain.facts()), (&expected.to_vec(), None));
        let copy = Some(r#"{"b":[{"c":[2,2]}]}"#);
        let same = read(&[None, copy, None], "A\r\nB\r\n");
        let both = hashes("A\r\nB\r\n");
        assert_eq!(same.versions, [hashes("B\r\n"), both, both]);
        let (past, first_line) = (
            Some(r#"{"b":[{"c":[5,5]}]}"#),
            Some(r#"{"b":[{"c":[1,1]}]}"#),
        );
        let rejected = read(&[None, past, first_line], "A\r\nB\r\n");
        assert_eq!(rejected.versions, [None, hashes("A\r\n"), both]);
        let step = Rejected {
            instance: 2,
            step: 0,
        };
        assert_eq!(rejected.rejected, Some(step));
        let noted = read(&[None, Some(r#"{"b":[{"c":[1,2]}]}"#)], "A\r\nB");
        let note = Note::AddedLineEnding { step: 0, line: 2 };
        assert_eq!(noted.notes, [(2, note)]);
        assert_eq!(noted.versions, [both, both]);
    }
}
