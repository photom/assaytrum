//! The fuzz entry point of the rebuild of earlier DKIM2 bodies.

use crate::base64;
use crate::json::{separate, write_string};
use crate::{Canonicalizer, CanonicalizerError, CanonicalizerMode, Limits, Rebuild};

/// The steps that change the body, or the fields of one name, into those of the version before.
pub(super) type Steps<'a> = Vec<Step<'a>>;

/// One step of a recipe (draft-12 §5.1, §5.2).
pub(super) enum Step<'a> {
    /// `c`: copy the lines or fields from the first number to the last.
    Copy(usize, usize),
    /// `d`, or `u` when the flag is set: add these lines or values.
    Lines(bool, Vec<&'a str>),
}

/// The lines that a `d` or a `u` step can add.
const LINES: [&str; 4] = ["", "a", " b\t", "é\""];

/// The octets that choose what a run does.
pub(super) struct Choices<'a>(pub(super) &'a [u8]);

impl Choices<'_> {
    /// The next choice below `end`, or 0 when no octet is left.
    pub(super) fn below(&mut self, end: u8) -> usize {
        match self.0 {
            [first, rest @ ..] => {
                self.0 = rest;
                usize::from(first % end)
            }
            [] => 0,
        }
    }

    /// A recipe of a Message-Instance, or `None` for one without: up to three steps, whose `c`
    /// steps are in ascending order and copy more lines from a body `repeated` times.
    pub(super) fn steps(&mut self, repeated: usize) -> Option<Steps<'static>> {
        let count = match self.below(5) {
            4 => return None,
            count => count,
        };
        let mut steps = Vec::new();
        let mut last = 0;
        for _ in 0..count {
            let kind = self.below(4);
            if kind < 2 {
                let start = last + 1 + self.below(3);
                last = start + self.below(4) * repeated;
                steps.push(Step::Copy(start, last));
                continue;
            }
            let mut lines = Vec::new();
            for _ in 0..self.below(3) + 1 {
                lines.extend(LINES.get(self.below(4)).copied());
            }
            steps.push(Step::Lines(kind == 3, lines));
        }
        Some(steps)
    }
}

/// The octets of `body` up to each CRLF, and those after the last one when there are any. A bare
/// CR or LF is an octet of its line (ADR 0037).
fn lines(body: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0;
    for (at, pair) in body.windows(2).enumerate() {
        if pair == b"\r\n" {
            lines.extend(body.get(start..at));
            start = at + 2;
        }
    }
    if start < body.len() {
        lines.extend(body.get(start..));
    }
    lines
}

/// The version before `body`, which `steps` describe, or the number of the step that copies a
/// line past the end of `body`. A CRLF ends each line (draft-12 §5.2, ADR 0087).
fn earlier(body: &[u8], steps: &Steps) -> Result<Vec<u8>, u64> {
    let lines = lines(body);
    let mut out = Vec::new();
    for (step, number) in steps.iter().zip(1..) {
        let added = match step {
            Step::Copy(start, end) => match lines.get(start - 1..*end) {
                Some(copied) => copied.to_vec(),
                None => return Err(number),
            },
            Step::Lines(_, added) => {
                let mut octets = Vec::new();
                for line in added {
                    octets.push(line.as_bytes());
                }
                octets
            }
        };
        for line in added {
            out.extend_from_slice(line);
            out.extend_from_slice(b"\r\n");
        }
    }
    Ok(out)
}

/// The input of the body hash of `body` (draft-12 §6.1).
fn hashed(body: &[u8]) -> Vec<u8> {
    let mut content = body;
    while let Some(shorter) = content.strip_suffix(b"\r\n") {
        content = shorter;
    }
    [content, b"\r\n"].concat()
}

/// Appends a step that adds `lines` to `json`: `u` with their base64, or `d` with their text.
fn write_lines(encoded: bool, lines: &[&str], json: &mut Vec<u8>) {
    json.extend_from_slice(if encoded { b"{\"u\":[" } else { b"{\"d\":[" });
    for (at, line) in lines.iter().enumerate() {
        separate(at, json);
        if encoded {
            json.push(b'"');
            base64::encode(line.as_bytes(), json);
            json.push(b'"');
        } else {
            write_string(line, json);
        }
    }
    json.extend_from_slice(b"]}");
}

/// Appends a recipe of `steps` to `json`.
pub(super) fn write_steps(steps: &Steps, json: &mut Vec<u8>) {
    json.push(b'[');
    for (at, step) in steps.iter().enumerate() {
        separate(at, json);
        match step {
            Step::Copy(start, end) => {
                json.extend_from_slice(format!("{{\"c\":[{start},{end}]}}").as_bytes());
            }
            Step::Lines(encoded, lines) => write_lines(*encoded, lines, json),
        }
    }
    json.push(b']');
}

/// The value of the Message-Instance `number`, whose body recipe has `steps`.
fn instance(number: usize, steps: Option<&Steps>) -> Vec<u8> {
    let mut value = format!("m={number}; h=sha256:AAAA:AAAA").into_bytes();
    let Some(steps) = steps else {
        return value;
    };
    let mut json = b"{\"b\":".to_vec();
    write_steps(steps, &mut json);
    json.push(b'}');
    value.extend_from_slice(b"; r=");
    base64::encode(&json, &mut value);
    value
}

/// What the canonicalizer streams for `body` with `rebuild`, in chunks and with room for output
/// of these sizes, or the numbers of the Message-Instance and of the step that it names. `None` for
/// any other end.
fn stream(
    rebuild: Option<Rebuild>,
    body: &[u8],
    (chunk, room): (usize, usize),
) -> Option<Result<Vec<u8>, (u64, u64)>> {
    let limits = Limits::default();
    let mut canonicalizer =
        Canonicalizer::new(CanonicalizerMode::Dkim2, None, rebuild, &limits).ok()?;
    let mut buffer = vec![0; room];
    let mut output = Vec::new();
    for chunk in body.chunks(chunk) {
        let mut rest = chunk;
        while !rest.is_empty() {
            let progress = canonicalizer.canonicalize(rest, &mut buffer).ok()?;
            if progress.read + progress.written == 0 {
                return None;
            }
            output.extend_from_slice(buffer.get(..progress.written)?);
            rest = rest.get(progress.read..)?;
        }
    }
    loop {
        match canonicalizer.finish(&mut buffer) {
            Ok(finish) => {
                output.extend_from_slice(buffer.get(..finish.written)?);
                if finish.complete {
                    return Some(Ok(output));
                }
                if finish.written == 0 {
                    return None;
                }
            }
            Err(CanonicalizerError::RecipeInvalid {
                instance: Some(instance),
                step: Some(step),
                limit: None,
            }) => return Some(Err((instance, step))),
            Err(_) => return None,
        }
    }
}

/// Rebuilds each version of a body from up to three body recipes (CAN-352). The first octets of
/// `input` choose the size of a chunk, the room for output in each call and the recipes. The rest
/// is the current body, or its first 32 octets repeated are. Returns whether the canonicalizer
/// streams the body hash input of each version, or names the recipe and the step that copies a line
/// past the end, as applying the recipes to the lines of the whole body does.
pub fn body_versions(input: &[u8]) -> bool {
    let (kept, _) = run(input);
    kept
}

/// What [`body_versions`] returns, with version 1, or the numbers of the Message-Instance and of the
/// step that break a version on the way to it.
fn run(input: &[u8]) -> (bool, Result<Vec<u8>, (u64, u64)>) {
    let mut choices = Choices(input);
    // A repeated body fills the buffer of a version more than once.
    let repeated = if choices.below(16) == 15 { 2_000 } else { 1 };
    let chunk = repeated * (1 + choices.below(24));
    let sizes = (chunk, repeated * (1 + choices.below(8)));
    let recipes = [
        choices.steps(repeated),
        choices.steps(repeated),
        choices.steps(repeated),
    ];
    let mut instances = vec![instance(1, None)];
    for (at, steps) in recipes.iter().enumerate() {
        instances.push(instance(at + 2, steps.as_ref()));
    }
    let part = match choices.0.get(..32) {
        Some(part) if repeated > 1 => part,
        _ => choices.0,
    };
    let body = part.repeat(repeated);
    let mut kept = stream(None, &body, sizes) == Some(Ok(hashed(&body)));
    let mut expected = Ok(body.clone());
    for (version, steps) in [1, 2, 3].into_iter().zip(&recipes).rev() {
        if let (Ok(above), Some(steps)) = (&expected, steps) {
            expected = match earlier(above, steps) {
                Ok(body) => Ok(body),
                Err(step) => Err((version + 1, step)),
            };
        }
        let hash_input = match &expected {
            Ok(body) => Ok(hashed(body)),
            Err(broken) => Err(*broken),
        };
        let rebuild = Rebuild::new(version, instances.clone());
        kept &= stream(Some(rebuild), &body, sizes) == Some(hash_input);
    }
    (kept, expected)
}

#[cfg(test)]
mod tests {
    use super::run;
    use crate::random::Random;

    /// STR-012, STR-005, DK2-006, DK2-007, draft-12 §5.2 and §6.1.
    #[test]
    fn can_352_any_body_and_any_recipes() {
        let parts = ["a", "b", " ", "\r", "\n", "\r\n", "\r\n", "\r\n"];
        let mut random = Random::new(0x5be0_cd19_137e_2179);
        let (mut rebuilt, mut past_end) = (0, 0);
        for _ in 0..4_000 {
            let mut input = Vec::new();
            for _ in 0..random.below(40) {
                input.push(u8::try_from(random.below(256)).unwrap());
            }
            let count = random.below(24);
            input.extend_from_slice(random.text(&parts, count).as_bytes());
            let (kept, first) = run(&input);
            assert!(kept, "{}", input.escape_ascii());
            match first {
                Ok(_) => rebuilt += 1,
                Err(_) => past_end += 1,
            }
        }
        assert!(rebuilt > 500 && past_end > 500, "{rebuilt} {past_end}");
    }
}
