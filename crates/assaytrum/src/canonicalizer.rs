//! The public canonicalizer, in the application layer. It joins the body
//! canonicalization of the crate-private `canonical` module with the recipe
//! reading of `dkim2`
//! ([ADR 0143](https://github.com/photom/assaytrum/blob/main/docs/adr/0143-the-modules-of-the-assaytrum-crate-are-bounded-contexts-in-five-layers-and-ci-checks-what-each-one-uses.md)).

#[cfg(feature = "unstable-dkim2")]
mod instances;
#[cfg(feature = "unstable-dkim2")]
mod rebuild;

#[cfg(feature = "unstable-dkim2")]
use self::rebuild::Rebuilt;
use crate::canonical::body::{BodyCanonicalizer, BodyMode, BodyTail};
use crate::parse::write_parse_error;
use crate::{Limit, Limits, LimitsError, ParseError};

/// Streams out the canonical body that a check or a signing hashes, for
/// callers that want to see it, such as the demo (STR-012,
/// [ADR 0041](https://github.com/photom/assaytrum/blob/main/docs/adr/0041-the-trace-records-places-in-the-body-and-a-separate-api-streams-the-canonical-body.md)).
///
/// It runs the same code as checks and signings, and is separate from them.
/// The caller passes each body chunk to [`canonicalize`](Self::canonicalize),
/// calling again with the rest of the chunk until all of it is read, then
/// calls [`finish`](Self::finish) until the output is complete.
/// [Lifecycle](https://github.com/photom/assaytrum/blob/main/docs/reference/design/lifecycle.md#canonicalizer)
/// gives its states, Streaming and Ended.
///
/// | Rule | Requirements |
/// |---|---|
/// | Between calls, the canonicalizer holds counts, flags and at most one octet of output, all of fixed size, and no reference to an input chunk. A rebuild also holds its recipes and, for each version on the way, a buffer of fixed size | STR-001, STR-007, DK2-006 |
/// | The output doesn't depend on where the chunks are cut | STR-005 |
/// | A bare CR or LF is an octet of the body | STR-011 |
/// | A call that returns an error changes nothing, except a `finish` that finds a recipe error: the canonicalizer is in Ended from then on, and each later `finish` gives the same error | DK2-007 |
#[derive(Debug)]
pub struct Canonicalizer {
    /// Where the canonicalizer is in its lifecycle.
    state: State,
}

/// The states of a [`Canonicalizer`].
#[derive(Debug)]
enum State {
    /// Body chunks go in, and canonical bytes come out.
    Streaming(BodyCanonicalizer),
    /// `finish` has run, and the rest of the canonical body waits for room.
    Ended(BodyTail),
    /// An earlier DKIM2 version, in Streaming or in Ended.
    #[cfg(feature = "unstable-dkim2")]
    Rebuilding(Rebuilt),
}

impl Canonicalizer {
    /// Makes a canonicalizer in Streaming.
    ///
    /// # Parameters
    ///
    /// - `mode`: the canonical form to stream.
    /// - `length`: the `l=` length in octets, to cut the canonical body at.
    /// - `rebuild`: the earlier DKIM2 version to stream instead of the current
    ///   body.
    /// - `limits`: the limits that apply to the recipes: `message_instance_count`,
    ///   `recipe_step_count`, `recipe_size` and `recipe_depth`.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-600 | `limits` | Each limit within its range, and `header_field_size` at most `header_section_size`, as [`Limits::validate`](crate::Limits::validate) checks them | [`canonicalizer.limits_invalid`](CanonicalizerError::LimitsInvalid), which carries the [`LimitsError`](crate::LimitsError) | PAR-004 | API-600 |
    /// | VAL-601 | `length` | `Some` only with `Simple` or `Relaxed` | [`canonicalizer.length_not_allowed`](CanonicalizerError::LengthNotAllowed) | STR-012, draft-12 §6.1 | API-601 |
    /// | VAL-602 | `rebuild` | `Some` only with `Dkim2` | [`canonicalizer.rebuild_not_allowed`](CanonicalizerError::RebuildNotAllowed) | STR-012 | API-602 |
    /// | VAL-603 | `rebuild` | Each Message-Instance value parses, at most `message_instance_count` of them, and each has an `m=` of its own of at least 1 | [`canonicalizer.instance_invalid`](CanonicalizerError::InstanceInvalid), with the parse error | DK2-006, SAF-002, draft-12 §9.1 | API-603, API-607, API-608, API-612 |
    /// | VAL-604 | `rebuild` | `version` is below the highest instance, and every instance from the highest down to `version` is given | [`canonicalizer.instance_missing`](CanonicalizerError::InstanceMissing), which names the instance | DK2-006 | API-604 |
    /// | VAL-605 | `rebuild` | No recipe on the way is a null body recipe | [`canonicalizer.null_recipe`](CanonicalizerError::NullRecipe) | DK2-007 | API-605 |
    /// | VAL-606 | `rebuild` | Each recipe keeps its `c` steps in ascending order without overlap, and stays within `recipe_step_count`, `recipe_size` and `recipe_depth` | [`canonicalizer.recipe_invalid`](CanonicalizerError::RecipeInvalid), with the Message-Instance and the step or the limit | DK2-007, SAF-002, draft-12 §5.2 | API-606, API-609 |
    ///
    /// Requirements: STR-012.
    #[cfg_attr(
        not(feature = "unstable-dkim2"),
        expect(
            clippy::needless_pass_by_value,
            reason = "only the dkim2 mode reads the rebuild (VAL-602)"
        )
    )]
    pub fn new(
        mode: CanonicalizerMode,
        length: Option<u64>,
        rebuild: Option<Rebuild>,
        limits: &Limits,
    ) -> Result<Canonicalizer, CanonicalizerError> {
        if let Err(error) = limits.validate() {
            return Err(CanonicalizerError::LimitsInvalid(error));
        }
        let mode = match mode {
            CanonicalizerMode::Simple => BodyMode::Simple,
            CanonicalizerMode::Relaxed => BodyMode::Relaxed,
            #[cfg(feature = "unstable-dkim2")]
            CanonicalizerMode::Dkim2 => return Canonicalizer::dkim2(length, rebuild, limits),
        };
        if rebuild.is_some() {
            return Err(CanonicalizerError::RebuildNotAllowed);
        }
        let body = BodyCanonicalizer::new(mode, length);
        Ok(Canonicalizer {
            state: State::Streaming(body),
        })
    }

    /// A canonicalizer for the DKIM2 body hash input, which has the `simple` form (draft-12 §6.1).
    #[cfg(feature = "unstable-dkim2")]
    fn dkim2(
        length: Option<u64>,
        rebuild: Option<Rebuild>,
        limits: &Limits,
    ) -> Result<Canonicalizer, CanonicalizerError> {
        if length.is_some() {
            return Err(CanonicalizerError::LengthNotAllowed);
        }
        if let Some(rebuild) = rebuild
            && let Some(rebuilt) = Rebuilt::new(&rebuild, limits)?
        {
            let state = State::Rebuilding(rebuilt);
            return Ok(Canonicalizer { state });
        }
        let body = BodyCanonicalizer::new(BodyMode::Simple, None);
        Ok(Canonicalizer {
            state: State::Streaming(body),
        })
    }

    /// Canonicalizes the next body bytes into `output`.
    ///
    /// Accepted in Streaming. It gives how many octets of `chunk` it read and
    /// how many it wrote into `output`. The caller calls again with the rest of
    /// the chunk until all of it is read.
    ///
    /// # Parameters
    ///
    /// - `chunk`: the next body bytes, with CRLF line endings, cut anywhere
    ///   (STR-011).
    /// - `output`: where the canonical bytes go, from the start of the buffer.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-610 | The call | The canonicalizer is in Streaming | [`canonicalizer.ended`](CanonicalizerError::Ended) | STR-012 | API-610 |
    /// | VAL-611 | `output` | Holds at least 1 byte | [`canonicalizer.buffer_empty`](CanonicalizerError::BufferEmpty) | STR-003 | API-611 |
    ///
    /// Requirements: STR-001, STR-005.
    pub fn canonicalize(
        &mut self,
        chunk: &[u8],
        output: &mut [u8],
    ) -> Result<Progress, CanonicalizerError> {
        let body = match &mut self.state {
            State::Streaming(body) => body,
            State::Ended(_) => return Err(CanonicalizerError::Ended),
            #[cfg(feature = "unstable-dkim2")]
            State::Rebuilding(rebuilt) => return rebuilt.canonicalize(chunk, output),
        };
        if output.is_empty() {
            return Err(CanonicalizerError::BufferEmpty);
        }
        let moved = body.update(chunk, output);
        Ok(Progress {
            read: moved.read,
            written: moved.written,
        })
    }

    /// Writes the rest of the canonical body into `output`.
    ///
    /// Accepted in Streaming and Ended. The first call moves the canonicalizer
    /// to Ended. It gives how many octets it wrote and whether the output is
    /// complete. Once the output is complete, `finish` writes nothing and gives
    /// `complete` as true.
    ///
    /// # Parameters
    ///
    /// - `output`: where the canonical bytes go, from the start of the buffer.
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-615 | `output` | Holds at least 1 byte | [`canonicalizer.buffer_empty`](CanonicalizerError::BufferEmpty) | STR-003 | API-615 |
    /// | VAL-616 | `rebuild` of [`new`](Self::new) | Every line that a recipe copies lies within the body | [`canonicalizer.recipe_invalid`](CanonicalizerError::RecipeInvalid), with the Message-Instance and the step | DK2-007 | API-616 |
    ///
    /// Requirements: STR-012.
    pub fn finish(&mut self, output: &mut [u8]) -> Result<Finish, CanonicalizerError> {
        if output.is_empty() {
            return Err(CanonicalizerError::BufferEmpty);
        }
        match &mut self.state {
            State::Ended(tail) => Ok(drain(tail, output)),
            #[cfg(feature = "unstable-dkim2")]
            State::Rebuilding(rebuilt) => rebuilt.finish(output),
            State::Streaming(body) => {
                // The body canonicalizer keeps no places here, so the copy
                // holds only counts and flags, and allocates nothing.
                let mut tail = body.clone().finish();
                let finish = drain(&mut tail, output);
                self.state = State::Ended(tail);
                Ok(finish)
            }
        }
    }
}

/// Writes what waits in `tail` into `output`.
fn drain(tail: &mut BodyTail, output: &mut [u8]) -> Finish {
    let drained = tail.drain(output);
    Finish {
        written: drained.written,
        complete: drained.complete,
    }
}

/// The canonical form that a [`Canonicalizer`] streams.
///
/// `Dkim2` exists only with the `unstable-dkim2` feature, so the enum is
/// `#[non_exhaustive]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CanonicalizerMode {
    /// The body of RFC 6376 §3.4.3, cut at `length` if given (STR-012).
    Simple,
    /// The body of RFC 6376 §3.4.4, cut at `length` if given (STR-012).
    Relaxed,
    /// The DKIM2 body hash input of draft-12 §6.1, of the current body or of
    /// the version that `rebuild` names (STR-012, DK2-006). Available with the
    /// `unstable-dkim2` feature.
    #[cfg(feature = "unstable-dkim2")]
    Dkim2,
}

/// The earlier DKIM2 version that a [`Canonicalizer`] rebuilds and streams
/// (DK2-006).
///
/// The caller builds it with `Rebuild::new`, which exists only with the
/// `unstable-dkim2` feature. Without the feature, the caller passes `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Rebuild {
    /// The `m=` of the Message-Instance whose body to rebuild.
    pub version: u64,
    /// Message-Instance field values, each without the field name and the
    /// final CRLF: those from the highest `m=` down to `version`, in any
    /// order. Others, such as those below `version`, may be there too.
    pub instances: Vec<Vec<u8>>,
}

impl Rebuild {
    /// Names the earlier version to rebuild. Available with the
    /// `unstable-dkim2` feature.
    ///
    /// # Parameters
    ///
    /// - `version`: the `m=` of the Message-Instance whose body to rebuild.
    /// - `instances`: Message-Instance field values, each without the field
    ///   name and the final CRLF: those from the highest `m=` down to
    ///   `version`, in any order. Others, such as those below `version`, may be
    ///   there too.
    ///
    /// Building a rebuild checks nothing. [`Canonicalizer::new`] checks it.
    ///
    /// Requirements: DK2-006.
    #[cfg(feature = "unstable-dkim2")]
    pub fn new(version: u64, instances: Vec<Vec<u8>>) -> Rebuild {
        Rebuild { version, instances }
    }
}

/// What one call of [`Canonicalizer::canonicalize`] read and wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Progress {
    /// Octets of `chunk` read, from its start (STR-001).
    pub read: usize,
    /// Octets written into `output`, from its start (STR-003).
    pub written: usize,
}

/// What one call of [`Canonicalizer::finish`] wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finish {
    /// Octets written into `output`, from its start (STR-003).
    pub written: usize,
    /// The output is complete, and later calls write nothing (STR-012).
    pub complete: bool,
}

/// The error of the methods of [`Canonicalizer`].
///
/// | Code | Variant | Given by | Rules | Requirements |
/// |---|---|---|---|---|
/// | `canonicalizer.limits_invalid` | [`LimitsInvalid`](Self::LimitsInvalid) | [`Canonicalizer::new`] | VAL-600 | PAR-004 |
/// | `canonicalizer.length_not_allowed` | [`LengthNotAllowed`](Self::LengthNotAllowed) | [`Canonicalizer::new`] | VAL-601 | STR-012 |
/// | `canonicalizer.rebuild_not_allowed` | [`RebuildNotAllowed`](Self::RebuildNotAllowed) | [`Canonicalizer::new`] | VAL-602 | STR-012 |
/// | `canonicalizer.instance_invalid` | [`InstanceInvalid`](Self::InstanceInvalid) | [`Canonicalizer::new`] | VAL-603 | DK2-006 |
/// | `canonicalizer.instance_missing` | [`InstanceMissing`](Self::InstanceMissing) | [`Canonicalizer::new`] | VAL-604 | DK2-006 |
/// | `canonicalizer.null_recipe` | [`NullRecipe`](Self::NullRecipe) | [`Canonicalizer::new`] | VAL-605 | DK2-007 |
/// | `canonicalizer.recipe_invalid` | [`RecipeInvalid`](Self::RecipeInvalid) | [`Canonicalizer::new`], [`Canonicalizer::finish`] | VAL-606, VAL-616 | DK2-007 |
/// | `canonicalizer.ended` | [`Ended`](Self::Ended) | [`Canonicalizer::canonicalize`] | VAL-610 | STR-012 |
/// | `canonicalizer.buffer_empty` | [`BufferEmpty`](Self::BufferEmpty) | [`Canonicalizer::canonicalize`], [`Canonicalizer::finish`] | VAL-611, VAL-615 | STR-003 |
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CanonicalizerError {
    /// `canonicalizer.limits_invalid`: limits that break a rule of their `validate` method.
    LimitsInvalid(LimitsError),
    /// `canonicalizer.length_not_allowed`: an `l=` length in `Dkim2` mode.
    LengthNotAllowed,
    /// `canonicalizer.rebuild_not_allowed`: a rebuild outside `Dkim2` mode.
    RebuildNotAllowed,
    /// `canonicalizer.instance_invalid`: a Message-Instance value that doesn't
    /// parse, or whose `m=` is 0, over 64 bits or that of another value, or too
    /// many values.
    InstanceInvalid(ParseError),
    /// `canonicalizer.instance_missing`: the version asked for, or an instance
    /// on the way to it, is missing.
    InstanceMissing {
        /// The highest instance that the rebuild needs and the values don't
        /// hold.
        instance: u64,
    },
    /// `canonicalizer.null_recipe`: a null body recipe on the way to the
    /// version asked for.
    NullRecipe,
    /// `canonicalizer.recipe_invalid`: a body recipe with a step that breaks
    /// draft-12 §5.2 or names a line past the end of the body, or a recipe that
    /// reaches a limit.
    RecipeInvalid {
        /// The `m=` of the Message-Instance that holds the recipe. `None` when
        /// that value has no `m=`, or one that isn't a number of at most 64
        /// bits.
        instance: Option<u64>,
        /// The step that broke the rule, counted from 1.
        step: Option<u64>,
        /// The limit the recipe reached.
        limit: Option<Limit>,
    },
    /// `canonicalizer.ended`: a chunk after `finish`.
    Ended,
    /// `canonicalizer.buffer_empty`: an output buffer of 0 bytes.
    BufferEmpty,
}

impl CanonicalizerError {
    /// The error's code, such as `canonicalizer.ended` (STB-001).
    pub fn code(&self) -> &'static str {
        match self {
            CanonicalizerError::LimitsInvalid(_) => "canonicalizer.limits_invalid",
            CanonicalizerError::LengthNotAllowed => "canonicalizer.length_not_allowed",
            CanonicalizerError::RebuildNotAllowed => "canonicalizer.rebuild_not_allowed",
            CanonicalizerError::InstanceInvalid(_) => "canonicalizer.instance_invalid",
            CanonicalizerError::InstanceMissing { .. } => "canonicalizer.instance_missing",
            CanonicalizerError::NullRecipe => "canonicalizer.null_recipe",
            CanonicalizerError::RecipeInvalid { .. } => "canonicalizer.recipe_invalid",
            CanonicalizerError::Ended => "canonicalizer.ended",
            CanonicalizerError::BufferEmpty => "canonicalizer.buffer_empty",
        }
    }
}

impl core::fmt::Display for CanonicalizerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let code = self.code();
        match self {
            CanonicalizerError::LimitsInvalid(error) => write!(f, "{code}: {error}"),
            CanonicalizerError::LengthNotAllowed => {
                write!(f, "{code}: an l= length in the dkim2 mode")
            }
            CanonicalizerError::RebuildNotAllowed => {
                write!(f, "{code}: a rebuild outside the dkim2 mode")
            }
            CanonicalizerError::InstanceInvalid(error) => {
                write!(f, "{code}: ")?;
                write_parse_error(f, error)
            }
            CanonicalizerError::InstanceMissing { instance } => {
                write!(f, "{code}: Message-Instance {instance} is missing")
            }
            CanonicalizerError::NullRecipe => write!(
                f,
                "{code}: a null body recipe on the way to the version asked for"
            ),
            CanonicalizerError::RecipeInvalid {
                instance,
                step,
                limit,
            } => {
                write!(f, "{code}: a recipe")?;
                if let Some(instance) = instance {
                    write!(f, " of Message-Instance {instance}")?;
                }
                f.write_str(" is invalid")?;
                if let Some(step) = step {
                    write!(f, " at step {step}")?;
                }
                match limit {
                    Some(limit) => write!(f, ", where it reached {}", limit.name()),
                    None => Ok(()),
                }
            }
            CanonicalizerError::Ended => write!(f, "{code}: a body chunk after finish"),
            CanonicalizerError::BufferEmpty => write!(f, "{code}: an output buffer of 0 bytes"),
        }
    }
}

impl std::error::Error for CanonicalizerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CanonicalizerError::LimitsInvalid(error) => Some(error),
            CanonicalizerError::LengthNotAllowed
            | CanonicalizerError::RebuildNotAllowed
            | CanonicalizerError::InstanceInvalid(_)
            | CanonicalizerError::InstanceMissing { .. }
            | CanonicalizerError::NullRecipe
            | CanonicalizerError::RecipeInvalid { .. }
            | CanonicalizerError::Ended
            | CanonicalizerError::BufferEmpty => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::CanonicalizerMode::{Relaxed, Simple};
    use super::{Canonicalizer, CanonicalizerError, CanonicalizerMode};
    use crate::{Limit, Limits, LimitsError};

    /// RFC 6376 §3.4.5's example body.
    const EXAMPLE: &[u8] = b" C \r\nD \t E\r\n\r\n\r\n";

    /// The output of a canonicalizer for `mode` and `length` that takes
    /// `chunks`, with `room` bytes of output in each call.
    fn stream(
        mode: CanonicalizerMode,
        length: Option<u64>,
        chunks: &[&[u8]],
        room: usize,
    ) -> Vec<u8> {
        let limits = Limits::default();
        let mut canonicalizer = Canonicalizer::new(mode, length, None, &limits).unwrap();
        let mut output = vec![0_u8; room];
        let mut body = Vec::new();
        for chunk in chunks {
            let mut rest: &[u8] = chunk;
            while !rest.is_empty() {
                let progress = canonicalizer.canonicalize(rest, &mut output).unwrap();
                body.extend_from_slice(&output[..progress.written]);
                rest = &rest[progress.read..];
            }
        }
        loop {
            let finish = canonicalizer.finish(&mut output).unwrap();
            body.extend_from_slice(&output[..finish.written]);
            if finish.complete {
                return body;
            }
        }
    }

    /// A canonicalizer for `mode` with the default limits, no `l=` and no
    /// rebuild.
    fn canonicalizer(mode: CanonicalizerMode) -> Canonicalizer {
        Canonicalizer::new(mode, None, None, &Limits::default()).unwrap()
    }

    /// STR-012, RFC 6376 §3.4.5: the example body comes out as CAN-004 and
    /// CAN-021 give it, with room for one byte or for all of it.
    #[test]
    fn can_300_the_example_body_in_simple_and_relaxed() {
        for room in [1, 4096] {
            assert_eq!(stream(Simple, None, &[EXAMPLE], room), b" C \r\nD \t E\r\n");
            assert_eq!(stream(Relaxed, None, &[EXAMPLE], room), b" C\r\nD E\r\n");
        }
    }

    /// STR-012, STR-005: one byte per chunk gives the bytes of CAN-300.
    #[test]
    fn can_301_one_byte_per_chunk() {
        let chunks: Vec<&[u8]> = EXAMPLE.chunks(1).collect();
        for room in [1, 4096] {
            assert_eq!(stream(Simple, None, &chunks, room), b" C \r\nD \t E\r\n");
            assert_eq!(stream(Relaxed, None, &chunks, room), b" C\r\nD E\r\n");
        }
    }

    /// STR-012, RFC 6376 §3.5: `l=5` cuts the relaxed example body after the
    /// 5 octets that CAN-120 hashes.
    #[test]
    fn can_302_the_l_cut() {
        assert_eq!(stream(Relaxed, Some(5), &[EXAMPLE], 4096), b" C\r\nD");
        assert_eq!(stream(Relaxed, Some(5), &[EXAMPLE], 1), b" C\r\nD");
    }

    /// STR-012, STR-001, STR-007: a million empty lines at the end come out as
    /// nothing, each chunk is read whole, and streaming allocates nothing, so
    /// the canonicalizer holds no input bytes between calls.
    #[test]
    fn can_306_a_million_empty_lines_hold_no_input() {
        let mut body = b"A\r\n".to_vec();
        for _ in 0..1_000_000 {
            body.extend_from_slice(b"\r\n");
        }
        let mut canonicalizer = canonicalizer(Simple);
        let mut output = [0_u8; 4096];
        let mut canonical = Vec::with_capacity(16);
        let before = assaytrum_test_alloc::allocations();
        for chunk in body.chunks(65_535) {
            let progress = canonicalizer.canonicalize(chunk, &mut output).unwrap();
            assert_eq!(progress.read, chunk.len());
            canonical.extend_from_slice(&output[..progress.written]);
        }
        loop {
            let finish = canonicalizer.finish(&mut output).unwrap();
            canonical.extend_from_slice(&output[..finish.written]);
            if finish.complete {
                break;
            }
        }
        assert_eq!(assaytrum_test_alloc::allocations() - before, 0);
        assert_eq!(canonical, b"A\r\n");
    }

    /// STR-012, STR-011: a bare LF is an octet of the body (CAN-063).
    #[test]
    fn can_307_a_bare_lf() {
        assert_eq!(stream(Simple, None, &[b"A\nB\r\n"], 4096), b"A\nB\r\n");
    }

    /// Checks that `error` has `code`, and that its text starts with it.
    fn assert_code(error: &CanonicalizerError, code: &str) {
        assert_eq!(error.code(), code);
        let text = error.to_string();
        assert!(text.starts_with(&format!("{code}: ")), "{text}");
    }

    /// PAR-004: `new` checks the limits first.
    #[test]
    fn api_600_limits_out_of_range() {
        let limits = Limits {
            recipe_depth: 0,
            ..Limits::default()
        };
        let error = Canonicalizer::new(Relaxed, None, None, &limits).unwrap_err();
        let limit = Limit::RecipeDepth;
        let expected = CanonicalizerError::LimitsInvalid(LimitsError::OutOfRange { limit });
        assert_eq!(error, expected);
        assert_code(&error, "canonicalizer.limits_invalid");
        let text = "canonicalizer.limits_invalid: limits.out_of_range";
        assert!(error.to_string().starts_with(text), "{error}");
    }

    /// STR-012: only the DKIM2 mode takes a rebuild. A caller builds one only
    /// with `unstable-dkim2`.
    #[cfg(feature = "unstable-dkim2")]
    #[test]
    fn api_602_a_rebuild_outside_the_dkim2_mode() {
        let rebuild = super::Rebuild::new(1, vec![b"m=2".to_vec(), b"m=1".to_vec()]);
        let limits = Limits::default();
        let error = Canonicalizer::new(Relaxed, None, Some(rebuild), &limits).unwrap_err();
        assert_eq!(error, CanonicalizerError::RebuildNotAllowed);
        assert_code(&error, "canonicalizer.rebuild_not_allowed");
    }

    /// STR-012: a chunk after `finish` gives an error.
    #[test]
    fn api_610_a_chunk_after_finish() {
        let mut canonicalizer = canonicalizer(Relaxed);
        let mut output = [0_u8; 16];
        canonicalizer.finish(&mut output).unwrap();
        let result = canonicalizer.canonicalize(b"A\r\n", &mut output);
        assert_eq!(result, Err(CanonicalizerError::Ended));
        assert_code(&CanonicalizerError::Ended, "canonicalizer.ended");
    }

    /// STR-003: an output buffer of 0 bytes gives an error and reads nothing,
    /// so the next call reads the whole chunk.
    #[test]
    fn api_611_an_empty_output_buffer_reads_nothing() {
        let mut canonicalizer = canonicalizer(Simple);
        let result = canonicalizer.canonicalize(b"A\r\n", &mut []);
        let empty = CanonicalizerError::BufferEmpty;
        assert_code(&empty, "canonicalizer.buffer_empty");
        assert_eq!(result, Err(empty));
        let mut output = [0_u8; 16];
        let progress = canonicalizer.canonicalize(b"A\r\n", &mut output).unwrap();
        assert_eq!((progress.read, progress.written), (3, 1));
        assert_eq!(&output[..1], b"A");
    }

    /// STR-003, STR-012: `finish` with 0 bytes gives an error and leaves the
    /// canonicalizer in Streaming. Once the output is complete, `finish`
    /// writes nothing.
    #[test]
    fn api_615_finish_with_an_empty_output_buffer() {
        let mut canonicalizer = canonicalizer(Simple);
        let mut output = [0_u8; 16];
        canonicalizer.canonicalize(b"A\r\n", &mut output).unwrap();
        let error = canonicalizer.finish(&mut []).unwrap_err();
        assert_eq!(error, CanonicalizerError::BufferEmpty);
        let progress = canonicalizer.canonicalize(b"B\r\n", &mut output).unwrap();
        assert_eq!(&output[..progress.written], b"\r\nB");
        let finish = canonicalizer.finish(&mut output).unwrap();
        assert_eq!((finish.written, finish.complete), (2, true));
        assert_eq!(&output[..2], b"\r\n");
        let finish = canonicalizer.finish(&mut output).unwrap();
        assert_eq!((finish.written, finish.complete), (0, true));
    }
}
