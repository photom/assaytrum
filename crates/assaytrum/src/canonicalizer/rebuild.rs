//! The DKIM2 mode of the public canonicalizer with a rebuild: the Message-Instance values that
//! the caller gives, and the chain of earlier versions that verification runs too (draft-09 §5.2,
//! DK2-006, STR-012).

use core::ops::Range;

use super::instances::{above, broken_step, read_all};
use super::{CanonicalizerError, Finish, Progress, Rebuild};
use crate::Limits;
use crate::dkim2::versions::Chain;

/// An earlier version on its way out.
#[derive(Debug)]
pub(super) struct Rebuilt {
    /// The versions from the current body down to `version`.
    chain: Chain,
    /// The version to hand out, one that the chain rebuilds.
    version: u64,
    /// The octets of `version` in the chain's room that the caller hasn't taken.
    waiting: Range<usize>,
    /// Whether `finish` has run.
    ended: bool,
}

impl Rebuilt {
    /// The version that `rebuild` names, or `None` when it has the current body.
    pub(super) fn new(
        rebuild: &Rebuild,
        limits: &Limits,
    ) -> Result<Option<Rebuilt>, CanonicalizerError> {
        let instances = read_all(&rebuild.instances, limits)?;
        let chain = Chain::over(&above(&instances, rebuild.version)?);
        let mut version = rebuild.version;
        for (same, source) in chain.same() {
            if *same == rebuild.version {
                version = *source;
            }
        }
        if !chain.rebuilt().contains(&version) {
            return Ok(None);
        }
        Ok(Some(Rebuilt {
            chain,
            version,
            waiting: 0..0,
            ended: false,
        }))
    }

    /// Reads `chunk` and writes octets of the version, as [`super::Canonicalizer::canonicalize`]
    /// does.
    pub(super) fn canonicalize(
        &mut self,
        chunk: &[u8],
        output: &mut [u8],
    ) -> Result<Progress, CanonicalizerError> {
        if self.ended {
            return Err(CanonicalizerError::Ended);
        }
        if output.is_empty() {
            return Err(CanonicalizerError::BufferEmpty);
        }
        let (mut read, mut written) = (0, 0);
        while self.give(output, &mut written) {
            let Some(rest) = chunk.get(read..) else {
                break;
            };
            let mut pass = self.chain.pass(rest);
            let next = match pass.output() {
                Some(next) => Some((next.version, next.bytes.len())),
                None => None,
            };
            read += pass.read();
            let Some((version, length)) = next else {
                break;
            };
            if version == self.version {
                self.waiting = 0..length;
            }
        }
        Ok(Progress { read, written })
    }

    /// Writes the rest of the version, as [`super::Canonicalizer::finish`] does.
    pub(super) fn finish(&mut self, output: &mut [u8]) -> Result<Finish, CanonicalizerError> {
        self.ended = true;
        let mut written = 0;
        while self.give(output, &mut written) {
            match self.chain.end_output() {
                Ok(Some(next)) if next.version == self.version => {
                    self.waiting = 0..next.bytes.len();
                }
                Ok(Some(_)) => {}
                Ok(None) => {
                    let complete = true;
                    return Ok(Finish { written, complete });
                }
                Err(rejected) => {
                    return Err(broken_step(Some(rejected.instance), rejected.step));
                }
            }
        }
        let complete = false;
        Ok(Finish { written, complete })
    }

    /// Copies waiting octets into `output` from `written` on, and gives whether none is left.
    fn give(&mut self, output: &mut [u8], written: &mut usize) -> bool {
        if let (Some(held), Some(free)) = (
            self.chain.room().get(self.waiting.clone()),
            output.get_mut(*written..),
        ) {
            for (slot, octet) in free.iter_mut().zip(held) {
                *slot = *octet;
            }
            let given = held.len().min(free.len());
            self.waiting.start += given;
            *written += given;
        }
        self.waiting.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use crate::CanonicalizerMode::Dkim2;
    use crate::canonicalizer::instances::tests::{value, values};
    use crate::crypto::{HashAlgorithm, HashState};
    use crate::dkim2::versions::tests::CAN_347;
    use crate::{Canonicalizer, CanonicalizerError, Limits, Rebuild, base64};

    /// The canonicalizer that rebuilds `version` from `instances`, or that streams the current
    /// body when `version` is 0.
    fn canonicalizer(version: u64, instances: Vec<Vec<u8>>) -> Canonicalizer {
        let rebuild = match version {
            0 => None,
            version => Some(Rebuild::new(version, instances)),
        };
        Canonicalizer::new(Dkim2, None, rebuild, &Limits::default()).unwrap()
    }

    /// What `canonicalizer` streams for `body`, read `chunk` octets at a time with room for
    /// `room` octets of output.
    fn stream(mut canonicalizer: Canonicalizer, body: &str, chunk: usize, room: usize) -> String {
        let (mut output, mut streamed) = (vec![0; room], Vec::new());
        for mut rest in body.as_bytes().chunks(chunk) {
            while !rest.is_empty() {
                let progress = canonicalizer.canonicalize(rest, &mut output).unwrap();
                assert!(progress.read + progress.written > 0);
                streamed.extend_from_slice(&output[..progress.written]);
                rest = &rest[progress.read..];
            }
        }
        loop {
            let finish = canonicalizer.finish(&mut output).unwrap();
            streamed.extend_from_slice(&output[..finish.written]);
            if finish.complete {
                return String::from_utf8(streamed).unwrap();
            }
        }
    }

    /// STR-012, DK2-006, draft-09 §5.2: the body hash of instance 1 is the SHA-256 of
    /// `A\r\nB\r\n`.
    #[test]
    fn can_305_the_body_hash_of_an_earlier_version() {
        let hash = "ezWbUow9BnIDjUkzjpmIcGNQYA7F9lFM7Vd4TVv6a9o=";
        let first = format!("m=1; h=sha256:AAAA:{hash}").into_bytes();
        let second = value(2, Some(r#"{"b":[{"c":[1,1]},{"c":[3,3]}]}"#));
        let canonicalizer = canonicalizer(1, vec![second, first]);
        let streamed = stream(canonicalizer, "A\r\nX\r\nB\r\n", 64, 64);
        let mut state = HashState::new(HashAlgorithm::Sha256);
        state.update(streamed.as_bytes());
        let mut encoded = Vec::new();
        base64::encode(state.finish().as_bytes(), &mut encoded);
        assert_eq!(encoded, hash.as_bytes());
    }

    /// STR-012, STR-005: the versions don't depend on the chunks and the room, with a line longer
    /// than the buffers of the chain.
    #[test]
    fn can_308_any_chunks_and_any_room() {
        let line = "A".repeat(5_000);
        let body = format!("{line}\r\nB\r\n\r\n");
        for (chunk, room) in [(1, 1), (1, 8_192), (8_192, 1), (8_192, 8_192)] {
            let second = stream(canonicalizer(2, values(&CAN_347)), &body, chunk, room);
            assert_eq!(second, format!("{line}\r\nX\r\n"), "{chunk} {room}");
            let first = stream(canonicalizer(1, values(&CAN_347)), &body, chunk, room);
            assert_eq!(first, "X\r\n", "{chunk} {room}");
        }
    }

    /// STR-012, draft-09 §5.2, §6.1: a version that no body recipe changes, and no rebuild.
    #[test]
    fn can_309_an_unchanged_version_and_the_current_body() {
        let recipes = [None, None, Some(r#"{"b":[{"c":[2,2]}]}"#), None];
        let current = "A  A \r\nB\r\n";
        for (version, expected) in [(3, current), (1, "B\r\n"), (0, current)] {
            let canonicalizer = canonicalizer(version, values(&recipes));
            let streamed = stream(canonicalizer, "A  A \r\nB\r\n\r\n", 64, 64);
            assert_eq!(streamed, expected, "{version}");
        }
    }

    /// STR-012, draft-09 §6.1: DKIM2 has no `l=`.
    #[test]
    fn api_601_a_length_in_the_dkim2_mode() {
        let error = Canonicalizer::new(Dkim2, Some(5), None, &Limits::default()).unwrap_err();
        assert_eq!(error, CanonicalizerError::LengthNotAllowed);
    }

    /// STR-003: an output buffer of 0 bytes reads nothing.
    #[test]
    fn api_611_a_rebuild_with_an_empty_output_buffer() {
        let mut canonicalizer = canonicalizer(1, values(&CAN_347));
        let error = canonicalizer.canonicalize(b"A\r\n", &mut []);
        assert_eq!(error, Err(CanonicalizerError::BufferEmpty));
        assert_eq!(stream(canonicalizer, "A\r\n", 64, 64), "X\r\n");
    }

    /// DK2-007: a step past the end of the body, which each later `finish` names again.
    #[test]
    fn api_616_a_step_past_the_end() {
        let (past, kept) = (
            Some(r#"{"b":[{"c":[1,20]}]}"#),
            Some(r#"{"b":[{"c":[1,9]}]}"#),
        );
        for (recipes, instance) in [([None, past, kept], 2), ([None, kept, past], 3)] {
            let mut canonicalizer = canonicalizer(1, values(&recipes));
            let (body, mut output) = ("A\r\n".repeat(10), [0; 64]);
            let progress = canonicalizer.canonicalize(body.as_bytes(), &mut output);
            assert_eq!(progress.unwrap().read, 30);
            for _ in 0..2 {
                let expected = CanonicalizerError::RecipeInvalid {
                    instance: Some(instance),
                    step: Some(1),
                    limit: None,
                };
                assert_eq!(canonicalizer.finish(&mut output), Err(expected));
            }
            let ended = canonicalizer.canonicalize(b"A\r\n", &mut output);
            assert_eq!(ended, Err(CanonicalizerError::Ended));
        }
    }
}
