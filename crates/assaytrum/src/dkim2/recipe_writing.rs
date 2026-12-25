//! The recipes of a new Message-Instance, from the changes that a Reviser describes (DK2-014):
//! their steps, and the JSON object of `r=` that holds them (draft-12 §5).

use std::sync::Arc;

use super::rebuild::Note;
use super::recipe::{Body, LineForm, Recipes, Step, StepNumber};
use crate::base64;
use crate::dkim2::signing::options::{BodyRevision, EarlierLines, FieldRevision, Revision};
use crate::json::write_string;
use crate::tags::number::Number;
use crate::{FieldForm, LeadingSpace};

/// The recipes that `revision` describes, with header field values in the form `form`, or `None`
/// when it describes no change. `Signing::new` has checked it (VAL-242 to VAL-245).
pub(crate) fn described(revision: &Revision, form: FieldForm) -> Option<Recipes> {
    let header = header_recipes(&revision.header_fields, form);
    let body = match &revision.body {
        Some(BodyRevision::Earlier(runs)) => Some(Body::Steps(body_steps(runs))),
        Some(BodyRevision::NullRecipe) => Some(Body::Null),
        None => None,
    };
    if header.is_none() && body.is_none() {
        return None;
    }
    Some(Recipes { header, body })
}

/// The header recipes of `fields`, or `None` when no field changed. Each gives all the earlier
/// values of its name, so it copies no field of the message (draft-12 §5.1).
fn header_recipes(fields: &[FieldRevision], form: FieldForm) -> Option<Vec<(String, Vec<Step>)>> {
    if fields.is_empty() {
        return None;
    }
    let mut recipes = Vec::with_capacity(fields.len());
    for field in fields {
        let mut steps = Vec::new();
        for value in &field.earlier_values {
            push_line(unfolded(value, form), &mut steps);
        }
        recipes.push((field.name.to_ascii_lowercase(), steps));
    }
    Some(recipes)
}

/// `value`, a field value in the form `form`, on one line: without the line breaks of its folds,
/// and with the SP that the receiving side removed (draft-12 §5.1, STR-008).
fn unfolded(value: &[u8], form: FieldForm) -> Vec<u8> {
    let mut line = Vec::with_capacity(value.len() + 1);
    if form.leading_space == LeadingSpace::Removed {
        line.push(b' ');
    }
    for octet in value {
        // VAL-245: each CR and LF belongs to a fold.
        if !matches!(octet, b'\r' | b'\n') {
            line.push(*octet);
        }
    }
    line
}

/// The steps of the body recipe that `runs` describe (draft-12 §5.2).
fn body_steps(runs: &[EarlierLines]) -> Arc<[Step]> {
    let mut steps = Vec::with_capacity(runs.len());
    for run in runs {
        match run {
            EarlierLines::Unchanged { first, last } => steps.push(Step::Copy {
                start: step_number(*first),
                end: step_number(*last),
            }),
            EarlierLines::Replaced(lines) => {
                for line in lines {
                    push_line(line.clone(), &mut steps);
                }
            }
        }
    }
    steps.into()
}

/// `value` as a number of a `c` step.
fn step_number(value: u64) -> StepNumber {
    StepNumber {
        value: Number::Finite(value),
        digits: value.to_string(),
    }
}

/// Adds `line` to the last of `steps` when its form fits, and otherwise as a step of its own: `u`
/// only when `line` isn't UTF-8 (draft-12 §5).
fn push_line(line: Vec<u8>, steps: &mut Vec<Step>) {
    let needed = match std::str::from_utf8(&line) {
        Ok(_) => LineForm::Utf8,
        Err(_) => LineForm::Base64,
    };
    if let Some(Step::Lines { form, values }) = steps.last_mut()
        && *form == needed
    {
        values.push(line);
        return;
    }
    steps.push(Step::Lines {
        form: needed,
        values: vec![line],
    });
}

/// `recipes` as the new Message-Instance writes them, once the body of the outgoing message has
/// ended with the last line `open`, if a string of a recipe can hold it. `notes` are those that the
/// rebuild gave for the steps, and [`given`] says which copied lines a `d` or `u` step gives
/// instead. Of the empty lines at the end of the body, it gives `most`, a count that no recipe
/// within `recipe_size` reaches, so the memory doesn't grow with the body (STR-001).
pub(crate) fn settled(
    recipes: &Recipes,
    notes: &[(u64, Note)],
    open: Option<&[u8]>,
    most: usize,
) -> Recipes {
    let Some(Body::Steps(steps)) = &recipes.body else {
        return recipes.clone();
    };
    let mut settled = Vec::with_capacity(steps.len());
    let mut room = 0..most;
    for (at, step) in steps.iter().enumerate() {
        let follows = at + 1 < steps.len();
        match (step, given(notes, at, (open, follows))) {
            (
                Step::Copy {
                    start,
                    end:
                        StepNumber {
                            value: Number::Finite(last),
                            ..
                        },
                },
                Some((line, content)),
            ) => {
                if start.value < Number::Finite(line) {
                    settled.push(Step::Copy {
                        start: start.clone(),
                        end: step_number(line - 1),
                    });
                }
                for _ in (line..=*last).zip(room.by_ref()) {
                    push_line(content.to_vec(), &mut settled);
                }
            }
            (Step::Copy { .. }, _) => settled.push(step.clone()),
            (Step::Lines { values, .. }, _) => {
                for value in values {
                    push_line(value.clone(), &mut settled);
                }
            }
        }
    }
    Recipes {
        header: recipes.header.clone(),
        body: Some(Body::Steps(settled.into())),
    }
}

/// The first line that the `c` step at `at` copies and a `d` or `u` step has to give, with the
/// content that it and each line below it have, or `None` when the `c` step stays as it is. The
/// `notes` of the rebuild name two such lines: an empty one at the end of the body (ADR 0008), and
/// `open`, a last line with no CRLF that a string can hold, if another step `follows` (ADR 0087).
fn given<'a>(
    notes: &[(u64, Note)],
    at: usize,
    (open, follows): (Option<&'a [u8]>, bool),
) -> Option<(u64, &'a [u8])> {
    for (_, note) in notes {
        match *note {
            Note::RawLine { step, line } if step == at => return Some((line, b"")),
            Note::AddedLineEnding { step, line } if step == at && follows => {
                return Some((line, open?));
            }
            Note::RawLine { .. } | Note::AddedLineEnding { .. } => {}
        }
    }
    None
}

/// The JSON object of `r=` that holds `recipes`, with no white space (draft-12 §5).
pub(crate) fn json(recipes: &Recipes) -> Vec<u8> {
    let mut text = Vec::from(b"{");
    if let Some(header) = &recipes.header {
        text.extend_from_slice(b"\"h\":{");
        for (index, (name, steps)) in header.iter().enumerate() {
            separate(index, &mut text);
            write_string(name, &mut text);
            text.push(b':');
            write_steps(steps, &mut text);
        }
        text.push(b'}');
    }
    if let Some(body) = &recipes.body {
        separate(usize::from(recipes.header.is_some()), &mut text);
        text.extend_from_slice(b"\"b\":");
        match body {
            Body::Null => text.extend_from_slice(b"null"),
            Body::Steps(steps) => write_steps(steps, &mut text),
        }
    }
    text.push(b'}');
    text
}

/// Appends the comma before the item at `index`, unless it is the first.
fn separate(index: usize, text: &mut Vec<u8>) {
    if index > 0 {
        text.push(b',');
    }
}

/// Appends `steps`, one recipe, as an array of steps (draft-12 §5).
fn write_steps(steps: &[Step], text: &mut Vec<u8>) {
    text.push(b'[');
    for (index, step) in steps.iter().enumerate() {
        separate(index, text);
        match step {
            Step::Copy { start, end } => {
                let copy = format!(r#"{{"c":[{},{}]}}"#, start.digits, end.digits);
                text.extend_from_slice(copy.as_bytes());
            }
            Step::Lines { form, values } => write_lines(*form, values, text),
        }
    }
    text.push(b']');
}

/// Appends the `d` or `u` step, as `form` says, that adds `values` (draft-12 §5).
fn write_lines(form: LineForm, values: &[Vec<u8>], text: &mut Vec<u8>) {
    text.extend_from_slice(match form {
        LineForm::Utf8 => b"{\"d\":[",
        LineForm::Base64 => b"{\"u\":[",
    });
    for (index, value) in values.iter().enumerate() {
        separate(index, text);
        match form {
            // The values of a `d` step are UTF-8, so none loses an octet.
            LineForm::Utf8 => write_string(&String::from_utf8_lossy(value), text),
            LineForm::Base64 => {
                text.push(b'"');
                base64::encode(value, text);
                text.push(b'"');
            }
        }
    }
    text.extend_from_slice(b"]}");
}

#[cfg(test)]
mod tests {
    use super::{described, json, settled};
    use crate::dkim2::bodies::{Bodies, Reading};
    use crate::dkim2::recipe::{Recipes, read};
    use crate::dkim2::signing::open_line::OpenLine;
    use crate::dkim2::signing::options::{BodyRevision, EarlierLines, FieldRevision, Revision};
    use crate::json::{Dialect, Json, read_as};
    use crate::{FieldForm, LeadingSpace, Limits, LineBreak};

    /// The changed field `name` with the earlier values `values`.
    fn field(name: &str, values: &[&[u8]]) -> FieldRevision {
        let mut earlier_values = Vec::new();
        for value in values {
            earlier_values.push(value.to_vec());
        }
        FieldRevision {
            name: name.to_owned(),
            earlier_values,
        }
    }

    /// Checks that the recipes of `revision`, whose values have the form `form`, are `expected`.
    #[track_caller]
    fn gives(revision: &Revision, form: FieldForm, expected: &str) {
        let recipes = described(revision, form).unwrap();
        assert_eq!(String::from_utf8(json(&recipes)).unwrap(), expected);
    }

    /// SIGN-074, DK2-014 and draft-12 §5, §5.1: each changed field gives a recipe with its
    /// earlier values, and `u` only where `d` can't hold one.
    #[test]
    fn sign_074_the_header_recipes_of_a_revision() {
        let revision = Revision {
            body: None,
            header_fields: vec![
                field("Subject", &[b" Old\r\n text"]),
                field("To", &[]),
                field("CC", &[b" a", b" b", b" \xff", b" c"]),
            ],
        };
        let expected = concat!(
            r#"{"h":{"subject":[{"d":[" Old text"]}],"to":[],"#,
            r#""cc":[{"d":[" a"," b"]},{"u":["IP8="]},{"d":[" c"]}]}}"#
        );
        gives(&revision, FieldForm::default(), expected);
    }

    /// SIGN-075, DK2-014, STR-008 and draft-12 §5.1: the recipe holds the value that the message
    /// had, whichever form the signing caller gives it in.
    #[test]
    fn sign_075_the_values_in_the_form_of_a_milter() {
        let revision = Revision {
            body: None,
            header_fields: vec![field("Subject", &[b"Old\n text"])],
        };
        let form = FieldForm {
            folds: LineBreak::Lf,
            leading_space: LeadingSpace::Removed,
        };
        let expected = r#"{"h":{"subject":[{"d":[" Old text"]}]}}"#;
        gives(&revision, form, expected);
    }

    /// SIGN-076, DK2-014 and draft-12 §5, §5.2: the body recipe follows the description, a null
    /// recipe is `null`, and no change gives no recipes.
    #[test]
    fn sign_076_the_body_recipe_of_a_revision() {
        let lines = vec![b"Old text".to_vec(), Vec::new(), vec![0xff]];
        let runs = vec![
            EarlierLines::Unchanged { first: 1, last: 4 },
            EarlierLines::Replaced(lines),
            EarlierLines::Unchanged { first: 5, last: 9 },
        ];
        let mut revision = Revision {
            body: Some(BodyRevision::Earlier(runs)),
            header_fields: Vec::new(),
        };
        let expected = r#"{"b":[{"c":[1,4]},{"d":["Old text",""]},{"u":["/w=="]},{"c":[5,9]}]}"#;
        gives(&revision, FieldForm::default(), expected);
        revision.body = Some(BodyRevision::NullRecipe);
        gives(&revision, FieldForm::default(), r#"{"b":null}"#);
        assert_eq!(described(&Revision::default(), FieldForm::default()), None);
    }

    /// SIGN-077, DK2-014, DK2-007 and draft-12 §5: the reader of `r=` finds the steps that
    /// assaytrum wrote.
    #[test]
    fn sign_077_the_reader_finds_the_steps_written() {
        let text = "\"\\\t\u{0}é\u{ffff}".as_bytes();
        let revision = Revision {
            body: Some(BodyRevision::Earlier(vec![EarlierLines::Replaced(vec![
                text.to_vec(),
            ])])),
            header_fields: vec![field("Subject", &[text])],
        };
        let written = described(&revision, FieldForm::default()).unwrap();
        let limits = Limits::default();
        let object = read_as(&json(&written), limits.recipe_depth, Dialect::Recipe);
        let Ok(Json::Object(members)) = object else {
            panic!("{object:?}");
        };
        assert_eq!(read(&members, &limits), Ok(written));
    }

    /// The bodies of `body`, the outgoing one, and of the version that `recipes` rebuild from it,
    /// with the last line of `body`, both read `chunk` octets at a time.
    fn rebuilt(recipes: &Recipes, body: &[u8], chunk: usize) -> (Bodies, OpenLine) {
        let mut reading = Reading::outgoing(Some(recipes), None);
        let mut open = OpenLine::new(16);
        for piece in body.chunks(chunk) {
            reading.body(piece);
            open.read(piece);
        }
        (reading.finish(), open)
    }

    /// Checks that the revision with `runs` and an earlier Subject value gives the body recipe
    /// `expected` once the outgoing `body` has ended, beside its header recipe, and that it rebuilds
    /// the version that `runs` describe.
    #[track_caller]
    fn settles(runs: &[EarlierLines], body: &[u8], expected: &str) {
        let revision = Revision {
            body: Some(BodyRevision::Earlier(runs.to_vec())),
            header_fields: vec![field("Subject", &[b" Old"])],
        };
        let expected = format!(r#"{{"h":{{"subject":[{{"d":[" Old"]}}]}},"b":[{expected}]}}"#);
        let copied = described(&revision, FieldForm::default()).unwrap();
        for chunk in [1, 2, 3, 4096] {
            let (bodies, open) = rebuilt(&copied, body, chunk);
            let written = settled(&copied, &bodies.notes, open.string(), 16);
            let text = String::from_utf8(json(&written)).unwrap();
            assert_eq!(text, expected, "{chunk}");
            let (again, _) = rebuilt(&written, body, chunk);
            assert_eq!(again.versions, bodies.versions);
        }
    }

    /// The lines `first` to `last` of the new body, unchanged.
    fn unchanged(first: u64, last: u64) -> EarlierLines {
        EarlierLines::Unchanged { first, last }
    }

    /// The lines `lines` of the earlier body.
    fn replaced(lines: &[&[u8]]) -> EarlierLines {
        let mut replaced = Vec::new();
        for line in lines {
            replaced.push(line.to_vec());
        }
        EarlierLines::Replaced(replaced)
    }

    /// SIGN-041, SIGN-105, DK2-014, ADR 0087 and draft-12 §5.2: a last line with no CRLF goes into
    /// a `d` or `u` step when lines follow it and the step can hold it.
    #[test]
    fn sign_041_a_last_line_with_no_crlf() {
        let (both, x) = (unchanged(1, 2), replaced(&[b"X"]));
        let followed = [both.clone(), x.clone()];
        settles(&followed, b"A\r\nB", r#"{"c":[1,1]},{"d":["B","X"]}"#);
        settles(&[both], b"A\r\nB", r#"{"c":[1,2]}"#);
        settles(&followed, b"A\r\nB\r\n", r#"{"c":[1,2]},{"d":["X"]}"#);
        let expected = r#"{"c":[1,1]},{"u":["/w=="]},{"d":["X"]}"#;
        settles(&followed, b"A\r\n\xff", expected);
        let around = [unchanged(1, 1), x.clone(), unchanged(3, 3), x];
        settles(
            &around,
            b"A\r\nB\r\nC",
            r#"{"c":[1,1]},{"d":["X","C","X"]}"#,
        );
        for body in [b"A\r\nB\nC".as_slice(), b"A\r\nB\r"] {
            settles(&followed, body, r#"{"c":[1,2]},{"d":["X"]}"#);
        }
    }

    /// SIGN-103, DK2-008, DK2-014, ADR 0008 and draft-12 §5.2, §6.1: the empty lines at the end of
    /// the body go into `d` steps, and an empty line above another line stays in its `c` step.
    #[test]
    fn sign_103_empty_lines_at_the_end_of_the_body() {
        let body = b"A\r\n\r\n\r\n";
        settles(&[unchanged(1, 3)], body, r#"{"c":[1,1]},{"d":["",""]}"#);
        let followed = [unchanged(2, 3), replaced(&[b"X"])];
        settles(&followed, body, r#"{"d":["","","X"]}"#);
        let split = [unchanged(1, 2), replaced(&[b"X"]), unchanged(3, 3)];
        settles(&split, body, r#"{"c":[1,1]},{"d":["","X",""]}"#);
        settles(&[unchanged(1, 3)], b"\r\n\r\nA\r\n", r#"{"c":[1,3]}"#);
    }
}
