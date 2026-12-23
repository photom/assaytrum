//! The recipes of a Message-Instance (draft-12 §5): the JSON object of `r=`, read against the
//! schema of §5 and the rules of §5.1 and §5.2, in the order the JSON is written, with the order
//! of the `c` steps of each recipe and `recipe_step_count`. The rebuilds find the lines and fields
//! that a step names.

use core::fmt::Write;
use std::sync::Arc;

use super::fields::size;
use super::header_hash::rule_for;
use crate::Limits;
use crate::base64;
use crate::header::is_field_name;
use crate::json::Json;
use crate::tags::number::{Digits, Number, decimal};

/// The recipes of one Message-Instance. At least one of `header` and `body` is there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Recipes {
    /// `h`: each header field name, lowercase, with its steps, in the order of the object.
    /// `None` when the header fields didn't change (draft-12 §5.1).
    pub(crate) header: Option<Vec<(String, Vec<Step>)>>,
    /// `b`. `None` when the body didn't change (draft-12 §5.2).
    pub(crate) body: Option<Body>,
}

/// What `b` says about the earlier body (draft-12 §5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Body {
    /// `null`: the earlier body can't be rebuilt.
    Null,
    /// The steps that rebuild it, shared with the stage that rebuilds the body (ADR 0097).
    Steps(Arc<[Step]>),
}

/// One step of a recipe (draft-12 §5.1, §5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Step {
    /// `c`: copy the fields or lines `start` to `end`, numbers of at least 1 (ADR 0081).
    Copy {
        /// The first.
        start: StepNumber,
        /// The last.
        end: StepNumber,
    },
    /// `d` or `u`, as `form` says: add these lines or values, those of `u` decoded, none with CR
    /// or LF.
    Lines {
        /// The key, `d` or `u`.
        form: LineForm,
        /// The lines or values.
        values: Vec<Vec<u8>>,
    },
}

/// A number of a `c` step with its digits as written, which a number of more than 64 bits
/// needs to be quoted (ADR 0081, ADR 0096).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StepNumber {
    /// The number.
    pub(crate) value: Number,
    /// Its digits, as the JSON text writes them.
    pub(crate) digits: String,
}

/// How a `d` or `u` step writes its lines or values (draft-12 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LineForm {
    /// `d`: UTF-8 strings.
    Utf8,
    /// `u`: canonical base64, decoded when read.
    Base64,
}

/// One recipe of [`Recipes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Recipe {
    /// The header recipe at this place in `h`, from 0.
    Header(usize),
    /// The body recipe.
    Body,
}

/// A step that breaks a rule: one that the reader refuses, or a `c` step that names a header
/// field past the count of its name, or a body line past the end of the version it reads
/// (draft-12 §5.1, §5.2, ADR 0096).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BrokenStep {
    /// The recipe that holds it.
    pub(crate) recipe: Recipe,
    /// The place of the step in the recipe, from 0.
    pub(crate) step: usize,
}

impl Recipes {
    /// The steps of `recipe`, or `None` when these recipes have no such recipe or `b` is null.
    pub(crate) fn steps(&self, recipe: Recipe) -> Option<&[Step]> {
        match recipe {
            Recipe::Header(index) => {
                let (_, steps) = self.header.as_ref()?.get(index)?;
                Some(steps)
            }
            Recipe::Body => match &self.body {
                Some(Body::Steps(steps)) => Some(steps),
                Some(Body::Null) | None => None,
            },
        }
    }

    /// `broken` as compact JSON with its numbers as written, as the string of draft-12 §14.2
    /// quotes a recipe step (ADR 0081, ADR 0096), or `None` when it names no `c` step of these
    /// recipes.
    pub(crate) fn quote(&self, broken: BrokenStep) -> Option<String> {
        let Some(Step::Copy { start, end }) = self.steps(broken.recipe)?.get(broken.step) else {
            return None;
        };
        Some(format!(r#"{{"c":[{},{}]}}"#, start.digits, end.digits))
    }
}

/// Why the recipes break the schema of draft-12 §5 or the rules of §5.1 and §5.2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Fault {
    /// The object holds neither `h` nor `b`.
    Empty,
    /// `h` isn't an object with at least one member, each an array of steps.
    Header,
    /// `b` is neither an array of steps nor `null`.
    Body,
    /// A key outside a step holds an uppercase letter (draft-12 §5, ADR 0079).
    UppercaseKey,
    /// A recipe holds more steps than `recipe_step_count` (SAF-002).
    StepCount,
    /// A key of `h` isn't a header field name (§5.1, RFC 5322 §3.6.8).
    FieldName,
    /// `h` names a field that draft-12 §4 or §6.2 leaves unsigned (§5.1).
    Unsigned,
    /// A step breaks the schema or §5.1 and §5.2.
    Step {
        /// The step's place.
        broken: BrokenStep,
        /// The step as compact JSON.
        written: String,
    },
}

/// Reads `members`, the members of the JSON object of `r=`, in order. A key that the schema
/// doesn't name is ignored, as JSON Schema does where the schema doesn't forbid it.
pub(crate) fn read(members: &[(String, Json)], limits: &Limits) -> Result<Recipes, Fault> {
    let mut header = None;
    let mut body = None;
    for (key, value) in members {
        check_lowercase(key)?;
        match key.as_str() {
            "h" => header = Some(read_header(value, limits)?),
            "b" => body = Some(read_body(value, limits)?),
            _ => check_keys(value)?,
        }
    }
    if header.is_none() && body.is_none() {
        return Err(Fault::Empty);
    }
    Ok(Recipes { header, body })
}

/// Checks that `key`, a key outside a step, holds no uppercase letter (draft-12 §5, ADR 0079).
fn check_lowercase(key: &str) -> Result<(), Fault> {
    for octet in key.bytes() {
        if octet.is_ascii_uppercase() {
            return Err(Fault::UppercaseKey);
        }
    }
    Ok(())
}

/// Checks that every key in `value`, a value that the schema doesn't name, is lowercase, at any
/// depth (draft-12 §5).
fn check_keys(value: &Json) -> Result<(), Fault> {
    match value {
        Json::Object(members) => {
            for (key, item) in members {
                check_lowercase(key)?;
                check_keys(item)?;
            }
        }
        Json::Array(items) => {
            for item in items {
                check_keys(item)?;
            }
        }
        Json::Null | Json::Bool(_) | Json::Number(_) | Json::String(_) => {}
    }
    Ok(())
}

/// Reads `h`: an object with at least one member, whose keys name signed fields and whose
/// values are arrays of steps (draft-12 §5, §5.1).
fn read_header(value: &Json, limits: &Limits) -> Result<Vec<(String, Vec<Step>)>, Fault> {
    let Json::Object(members) = value else {
        return Err(Fault::Header);
    };
    if members.is_empty() {
        return Err(Fault::Header);
    }
    let mut header = Vec::new();
    for (name, steps) in members {
        check_lowercase(name)?;
        // draft-12 §5.1: the keys of `h` are header field names.
        if !is_field_name(name) {
            return Err(Fault::FieldName);
        }
        if rule_for(name.as_bytes()).is_some() {
            return Err(Fault::Unsigned);
        }
        let Json::Array(steps) = steps else {
            return Err(Fault::Header);
        };
        let recipe = Recipe::Header(header.len());
        header.push((name.clone(), read_steps(steps, recipe, limits)?));
    }
    Ok(header)
}

/// Reads `b`: an array of steps, or `null` (draft-12 §5, §5.2).
fn read_body(value: &Json, limits: &Limits) -> Result<Body, Fault> {
    match value {
        Json::Null => Ok(Body::Null),
        Json::Array(steps) => Ok(Body::Steps(read_steps(steps, Recipe::Body, limits)?.into())),
        Json::Bool(_) | Json::Number(_) | Json::String(_) | Json::Object(_) => Err(Fault::Body),
    }
}

/// Reads each step of `steps`, those of `recipe`, in order: at most `recipe_step_count` of them,
/// counted before any is read, with each `c` step ending no lower than it starts and starting
/// above the end of every `c` step before it (draft-12 §5.1, §5.2).
fn read_steps(steps: &[Json], recipe: Recipe, limits: &Limits) -> Result<Vec<Step>, Fault> {
    if steps.len() > size(limits.recipe_step_count) {
        return Err(Fault::StepCount);
    }
    let mut read = Vec::new();
    let mut copied = None;
    for step in steps {
        let valid = match read_step(step) {
            Some(Step::Copy { start, end }) if end.value < start.value => None,
            Some(Step::Copy { start, .. }) if matches!(copied, Some(last) if start.value <= last) => {
                None
            }
            other => other,
        };
        match valid {
            Some(valid) => {
                if let Step::Copy { end, .. } = &valid {
                    copied = Some(end.value);
                }
                read.push(valid);
            }
            None => {
                let (step, written) = (read.len(), compact(step));
                let broken = BrokenStep { recipe, step };
                return Err(Fault::Step { broken, written });
            }
        }
    }
    Ok(read)
}

/// Reads `step`, an object with exactly one of `c`, `d` and `u`, or `None` when it breaks the
/// schema or §5.1 and §5.2.
fn read_step(step: &Json) -> Option<Step> {
    let Json::Object(members) = step else {
        return None;
    };
    let [(key, value)] = members.as_slice() else {
        return None;
    };
    match key.as_str() {
        "c" => read_copy(value),
        "d" => read_lines(value, LineForm::Utf8),
        "u" => read_lines(value, LineForm::Base64),
        _ => None,
    }
}

/// Reads the two numbers of a `c` step: plain decimal integers of at least 1 (ADR 0081).
fn read_copy(value: &Json) -> Option<Step> {
    let Json::Array(numbers) = value else {
        return None;
    };
    let [Json::Number(start), Json::Number(end)] = numbers.as_slice() else {
        return None;
    };
    Some(Step::Copy {
        start: line_number(start)?,
        end: line_number(end)?,
    })
}

/// `text`, a JSON number, as a line or field number: digits alone, and at least 1.
fn line_number(text: &str) -> Option<StepNumber> {
    match decimal(text.as_bytes(), Digits::Dkim2) {
        Ok(Number::Finite(0)) | Err(_) => None,
        Ok(value) => Some(StepNumber {
            value,
            digits: text.to_owned(),
        }),
    }
}

/// Reads the strings of a `d` or `u` step, as `form` says, those of `u` from canonical base64
/// with no white space. There is at least one, and none holds CR or LF.
fn read_lines(value: &Json, form: LineForm) -> Option<Step> {
    let Json::Array(strings) = value else {
        return None;
    };
    if strings.is_empty() {
        return None;
    }
    let mut lines = Vec::new();
    for string in strings {
        let Json::String(text) = string else {
            return None;
        };
        let line = match form {
            LineForm::Base64 => decode_line(text)?,
            LineForm::Utf8 => text.as_bytes().to_vec(),
        };
        if line.contains(&b'\r') || line.contains(&b'\n') {
            return None;
        }
        lines.push(line);
    }
    Some(Step::Lines {
        form,
        values: lines,
    })
}

/// The octets of a `u` string: canonical base64 with no white space, as the `base64-line` of
/// draft-12 §5 has it. An empty string is an empty line.
fn decode_line(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() {
        return Some(Vec::new());
    }
    for octet in text.bytes() {
        if !matches!(octet, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'=') {
            return None;
        }
    }
    base64::decode(text.as_bytes()).ok()
}

/// `value` as compact JSON: no white space, strings with the escapes of RFC 8259 §7 that they
/// need, and numbers as written.
fn compact(value: &Json) -> String {
    let mut text = String::new();
    write(value, &mut text);
    text
}

/// Appends `value` as compact JSON to `text`.
fn write(value: &Json, text: &mut String) {
    match value {
        Json::Null => text.push_str("null"),
        Json::Bool(true) => text.push_str("true"),
        Json::Bool(false) => text.push_str("false"),
        Json::Number(number) => text.push_str(number),
        Json::String(string) => quote(string, text),
        Json::Array(items) => {
            text.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    text.push(',');
                }
                write(item, text);
            }
            text.push(']');
        }
        Json::Object(members) => {
            text.push('{');
            for (index, (key, item)) in members.iter().enumerate() {
                if index > 0 {
                    text.push(',');
                }
                quote(key, text);
                text.push(':');
                write(item, text);
            }
            text.push('}');
        }
    }
}

/// Appends `string` as a JSON string to `text`, escaping `"`, `\` and the control characters
/// that RFC 8259 §7 requires.
fn quote(string: &str, text: &mut String) {
    text.push('"');
    for character in string.chars() {
        match character {
            '"' => text.push_str("\\\""),
            '\\' => text.push_str("\\\\"),
            '\n' => text.push_str("\\n"),
            '\r' => text.push_str("\\r"),
            '\t' => text.push_str("\\t"),
            '\u{8}' => text.push_str("\\b"),
            '\u{c}' => text.push_str("\\f"),
            // Writing to a `String` doesn't fail.
            '\u{0}'..='\u{1f}' => {
                let _ = write!(text, "\\u{:04x}", u32::from(character));
            }
            _ => text.push(character),
        }
    }
    text.push('"');
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{LineForm, Step, StepNumber};
    use crate::tags::number::Number;

    /// A `c` step from `start` to `end`, with their digits.
    pub(crate) fn copy(start: u64, end: u64) -> Step {
        Step::Copy {
            start: number(start),
            end: number(end),
        }
    }

    /// `value` as a number of a `c` step.
    fn number(value: u64) -> StepNumber {
        let digits = value.to_string();
        let value = Number::Finite(value);
        StepNumber { value, digits }
    }

    /// A `d` step with `values`.
    pub(crate) fn data(values: &[&str]) -> Step {
        lines(LineForm::Utf8, values)
    }

    /// A `u` step whose values decode to `values`.
    pub(crate) fn encoded(values: &[&str]) -> Step {
        lines(LineForm::Base64, values)
    }

    /// A step of `form` with `values`.
    fn lines(form: LineForm, values: &[&str]) -> Step {
        let mut lines = Vec::new();
        for value in values {
            lines.push(value.as_bytes().to_vec());
        }
        Step::Lines {
            form,
            values: lines,
        }
    }
}
