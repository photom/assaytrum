//! The header fields of each version of a message (draft-09 §5.1): the header recipes of
//! Message-Instance `m=k` rebuild the fields of version `k-1` from those of version `k`, and
//! the header hash of draft-09 §6.2 reads each version's fields. The header section is held
//! whole, so a version's set refers to its lines and to the values of the recipes.

use std::collections::BTreeMap;

use super::header_hash::{LeftOut, fields_by_name};
use super::recipe::{BrokenStep, Recipe, Step, StepNumber};
use crate::canonical::header::{HeaderMode, write_field, write_relaxed};
use crate::header::section::{HeaderLine, LineKind};
use crate::tags::number::Number;

/// One header field of a version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Field<'a> {
    /// The field at this index among the lines of the current header section.
    Line(usize),
    /// A field that a `d` or `u` step gives: the recipe's name, lowercase, and the value.
    Given {
        /// The name.
        name: &'a str,
        /// The value, with no CR or LF.
        value: &'a [u8],
    },
}

/// The fields of one version that the DKIM2 header hash takes: each lowercased name with its
/// fields from the bottom up, the order in which the hash takes fields of one name (§6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeaderSet<'a> {
    /// The names, in ascending order of their octets, with their fields.
    names: BTreeMap<Vec<u8>, Vec<Field<'a>>>,
    /// The lines of the current header section that no version's hash takes (HCN-009).
    left_out: Vec<LeftOut>,
}

impl<'a> HeaderSet<'a> {
    /// The fields of the current header section `input`, split into `lines`, that the hash
    /// takes (HCN-009). `None` when a name lies outside `input`.
    pub(crate) fn current(input: &[u8], lines: &[HeaderLine]) -> Option<Self> {
        let mut left_out = Vec::new();
        let by_name = fields_by_name(input, lines, &mut left_out)?;
        let mut names = BTreeMap::new();
        for (name, indices) in by_name {
            let mut fields = Vec::with_capacity(indices.len());
            for index in indices.iter().rev() {
                fields.push(Field::Line(*index));
            }
            names.insert(name, fields);
        }
        Some(HeaderSet { names, left_out })
    }

    /// The fields of the version before this one, which the header recipes `recipes`, each a
    /// lowercase field name with its steps, rebuild (draft-09 §5.1), or the first `c` step that
    /// names a field past the count of its name (§14.2).
    pub(crate) fn earlier(
        mut self,
        recipes: &'a [(String, Vec<Step>)],
    ) -> Result<Self, BrokenStep> {
        for (index, (name, steps)) in recipes.iter().enumerate() {
            let fields = match self.names.get(name.as_bytes()) {
                Some(fields) => fields.as_slice(),
                None => &[],
            };
            let rebuilt = match rebuild(name, steps, fields) {
                Ok(rebuilt) => rebuilt,
                Err(step) => {
                    let recipe = Recipe::Header(index);
                    return Err(BrokenStep { recipe, step });
                }
            };
            // §5.1: an empty recipe removes every field of its name.
            if rebuilt.is_empty() {
                self.names.remove(name.as_bytes());
            } else {
                self.names.insert(name.as_bytes().to_vec(), rebuilt);
            }
        }
        Ok(self)
    }

    /// The fields that this version's hash takes, in the order they enter it.
    pub(crate) fn taken(&self) -> Vec<Field<'a>> {
        let mut taken = Vec::new();
        for field in self.names.values().flatten() {
            taken.push(*field);
        }
        taken
    }

    /// The fields of `name`, a field name in any case, each in the `relaxed` form that the hash
    /// takes, from the bottom up (draft-09 §6.2). `input` and `lines` are those of the current
    /// header section. `None` when a field lies outside `input`.
    pub(crate) fn relaxed(
        &self,
        name: &[u8],
        input: &[u8],
        lines: &[HeaderLine],
    ) -> Option<Vec<Vec<u8>>> {
        let mut relaxed = Vec::new();
        // The names are lowercase (§6.2).
        let Some(fields) = self.names.get(&name.to_ascii_lowercase()) else {
            return Some(relaxed);
        };
        for field in fields {
            let mut output = Vec::new();
            if !write(field, input, lines, &mut output) {
                return None;
            }
            relaxed.push(output);
        }
        Some(relaxed)
    }

    /// The values of the fields of `name`, a field name in any case, as written, from the bottom
    /// up: for a field of the current header section `input`, split into `lines`, the octets
    /// from the one after the colon to the CRLF that ends the field, and otherwise the value of
    /// the step that gives it. `None` when a field lies outside `input`.
    pub(crate) fn values<'v>(
        &self,
        name: &[u8],
        input: &'v [u8],
        lines: &[HeaderLine],
    ) -> Option<Vec<&'v [u8]>>
    where
        'a: 'v,
    {
        let mut values = Vec::new();
        let Some(fields) = self.names.get(&name.to_ascii_lowercase()) else {
            return Some(values);
        };
        for field in fields {
            values.push(value(field, input, lines)?);
        }
        Some(values)
    }

    /// The lines of the current header section that the hash leaves out, in header order.
    pub(crate) fn left_out(&self) -> &[LeftOut] {
        &self.left_out
    }

    /// Appends the DKIM2 header hash input of this version to `output` (draft-09 §6.2): the
    /// names in ascending order, each name's fields from the bottom up, each in the `relaxed`
    /// form. `input` and `lines` are those of the current header section. Gives `false` and
    /// appends nothing when a field lies outside `input`.
    pub(crate) fn hash_input(
        &self,
        input: &[u8],
        lines: &[HeaderLine],
        output: &mut Vec<u8>,
    ) -> bool {
        // A failure cuts `output` back to this length, so it appends nothing.
        let start = output.len();
        for field in self.names.values().flatten() {
            if !write(field, input, lines, output) {
                output.truncate(start);
                return false;
            }
        }
        true
    }
}

/// The value of `field` as written, or `None` when it lies outside `input`, the current header
/// section split into `lines`.
fn value<'v>(field: &Field<'v>, input: &'v [u8], lines: &[HeaderLine]) -> Option<&'v [u8]> {
    match field {
        Field::Line(index) => {
            let LineKind::Field { value, .. } = &lines.get(*index)?.kind else {
                return None;
            };
            input.get(value.clone())
        }
        Field::Given { value, .. } => Some(value),
    }
}

/// Appends `field` in the `relaxed` form to `output`, and gives `false` when it lies outside
/// `input`, the current header section split into `lines`.
pub(crate) fn write(
    field: &Field<'_>,
    input: &[u8],
    lines: &[HeaderLine],
    output: &mut Vec<u8>,
) -> bool {
    match field {
        Field::Line(index) => match lines.get(*index) {
            Some(line) => write_field(input, line, HeaderMode::Relaxed, output),
            None => false,
        },
        Field::Given { name, value } => {
            write_relaxed(name.as_bytes(), value, output);
            true
        }
    }
}

/// The fields of `name` that `steps` emit, from the bottom up, out of `fields`, the fields of
/// that name in the version after, which count from 1 at the bottom, or the place of the `c` step
/// that names a field past them.
fn rebuild<'a>(
    name: &'a str,
    steps: &'a [Step],
    fields: &[Field<'a>],
) -> Result<Vec<Field<'a>>, usize> {
    let mut rebuilt = Vec::new();
    for (step, recipe_step) in steps.iter().enumerate() {
        match recipe_step {
            Step::Copy {
                start:
                    StepNumber {
                        value: Number::Finite(start),
                        ..
                    },
                end:
                    StepNumber {
                        value: Number::Finite(end),
                        ..
                    },
            } => {
                // A field that a recipe emits later stands above one it emits earlier.
                let copied = copy(fields, *start, *end);
                let Some(copied) = copied else {
                    return Err(step);
                };
                rebuilt.extend_from_slice(copied);
            }
            Step::Copy { .. } => return Err(step),
            Step::Lines { values, .. } => {
                for value in values {
                    rebuilt.push(Field::Given { name, value });
                }
            }
        }
    }
    Ok(rebuilt)
}

/// The fields numbered `start` to `end` of `fields`, which count from 1, or `None` when the
/// numbers go past them.
fn copy<'f, 'a>(fields: &'f [Field<'a>], start: u64, end: u64) -> Option<&'f [Field<'a>]> {
    let first = usize::try_from(start).ok()?.checked_sub(1)?;
    let last = usize::try_from(end).ok()?;
    fields.get(first..last)
}

#[cfg(test)]
mod tests {
    use super::{Field, HeaderSet};
    use crate::dkim2::header_hash::hash_input;
    use crate::dkim2::recipe::Step;
    use crate::dkim2::recipe::tests::{copy, data};
    use crate::dkim2::recipe::{BrokenStep, Recipe};
    use crate::header::section::split;

    /// One header recipe: the name and its steps.
    fn recipe(name: &str, steps: Vec<Step>) -> Vec<(String, Vec<Step>)> {
        vec![(String::from(name), steps)]
    }

    /// The hash input of `set` for the header section `header`.
    fn input(set: &HeaderSet<'_>, header: &str) -> String {
        let section = split(header.as_bytes());
        let lines = section.lines();
        let mut output = Vec::new();
        assert!(set.hash_input(header.as_bytes(), lines, &mut output));
        String::from_utf8(output).unwrap()
    }

    /// The hash input of the version that `recipes` rebuild from the header section `header`.
    fn earlier(header: &str, recipes: &[(String, Vec<Step>)]) -> String {
        let section = split(header.as_bytes());
        let lines = section.lines();
        let current = HeaderSet::current(header.as_bytes(), lines).unwrap();
        input(&current.earlier(recipes).unwrap(), header)
    }

    /// The header section of CAN-360 and CAN-363.
    const THREE: &str = "Subject: S3\r\nTo: t\r\nSubject: S2\r\nSubject: S1\r\n";

    /// HCN-005, draft-09 §5.1, §6.2: a d step's value in the relaxed form.
    #[test]
    fn can_226_a_given_field_is_relaxed() {
        let steps = recipe("subject", vec![data(&["  Hi \t there "])]);
        let header = "Subject: [list] Hi there\r\n";
        assert_eq!(earlier(header, &steps), "subject:Hi there\r\n");
    }

    /// HCN-005, draft-09 §5.1, §6.2: copies count from the bottom and keep their order.
    #[test]
    fn can_360_copies_from_the_bottom() {
        let steps = recipe("subject", vec![copy(2, 3)]);
        let expected = "subject:S2\r\nsubject:S3\r\nto:t\r\n";
        assert_eq!(earlier(THREE, &steps), expected);
    }

    /// draft-09 §5.1, §6.2: an empty recipe removes every field of its name.
    #[test]
    fn can_361_an_empty_recipe() {
        let header = "Subject: S\r\nTo: t\r\n";
        assert_eq!(earlier(header, &recipe("to", vec![])), "subject:S\r\n");
    }

    /// draft-09 §5.1, §6.2: a d step gives a field that the current version doesn't have.
    #[test]
    fn can_362_a_new_field() {
        let steps = recipe("cc", vec![data(&["c@void.test"])]);
        let expected = "cc:c@void.test\r\nsubject:S\r\n";
        assert_eq!(earlier("Subject: S\r\n", &steps), expected);
    }

    /// DK2-007, draft-09 §5.1, §14.2: a c step past the count of its name.
    #[test]
    fn can_363_a_copy_past_the_count() {
        let section = split(THREE.as_bytes());
        let lines = section.lines();
        let current = HeaderSet::current(THREE.as_bytes(), lines).unwrap();
        let steps = recipe("subject", vec![copy(1, 4)]);
        let broken = current.earlier(&steps).unwrap_err();
        let recipe = Recipe::Header(0);
        assert_eq!(broken, BrokenStep { recipe, step: 0 });
    }

    /// draft-09 §5.1, §6.2, §9.2: version 1 copies a field that version 2 got from a d step.
    #[test]
    fn can_364_versions_one_after_another() {
        let header = "Subject: New\r\n";
        let section = split(header.as_bytes());
        let lines = section.lines();
        let third = HeaderSet::current(header.as_bytes(), lines).unwrap();
        let three = recipe("subject", vec![lines_step("Old")]);
        let two = recipe("subject", vec![copy(1, 1), lines_step("Older")]);
        let second = third.earlier(&three).unwrap();
        assert_eq!(input(&second, header), "subject:Old\r\n");
        let first = second.earlier(&two).unwrap();
        assert_eq!(input(&first, header), "subject:Old\r\nsubject:Older\r\n");
    }

    /// A `d` step with the one value `value`.
    fn lines_step(value: &str) -> Step {
        data(&[value])
    }

    /// HCN-005, draft-09 §6.2: the current version's set takes what the header hash takes.
    #[test]
    fn can_365_the_current_version() {
        let header = concat!(
            "DKIM2-Signature: i=1; m=1; d=void.test; s=sel:ed25519-sha256:CCCC\r\n",
            "Message-Instance: m=1; h=sha256:AAAA:BBBB\r\n",
            "Received: from mx.void.test\r\n",
            "Subject: Hi\r\nFrom: a@void.test\r\nTo: b@void.test\r\n",
        );
        let section = split(header.as_bytes());
        let lines = section.lines();
        let mut expected = Vec::new();
        let selection = hash_input(header.as_bytes(), lines, &mut expected).unwrap();
        let current = HeaderSet::current(header.as_bytes(), lines).unwrap();
        assert_eq!(input(&current, header).as_bytes(), expected);
        let mut taken = Vec::new();
        for index in selection.taken {
            taken.push(Field::Line(index));
        }
        assert_eq!(
            (current.taken(), current.left_out()),
            (taken, &selection.left_out[..])
        );
    }

    /// draft-09 §6.2: a field outside the input cuts the output back.
    #[test]
    fn can_366_a_failure_appends_nothing() {
        let header = "A: 1\r\nB: 22222\r\n";
        let section = split(header.as_bytes());
        let lines = section.lines();
        let current = HeaderSet::current(header.as_bytes(), lines).unwrap();
        let mut output = b"kept".to_vec();
        let cut = header.as_bytes().get(..10).unwrap();
        assert!(!current.hash_input(cut, lines, &mut output));
        assert_eq!(output, b"kept");
    }
}
