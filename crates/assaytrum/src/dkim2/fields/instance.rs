//! The Message-Instance field (draft-12 §9): its tags `m=`, `h=` and `r=`, the checks of one
//! field in the order they run, and the string of draft-12 §14.2 for the first that fails.

use core::ops::Range;

use super::{Decimal, number, own_text, permerror, uppercase_name};
use crate::dkim2::recipe::{self, Recipes};
use crate::tags::groups::{Groups, GroupsError, HashValues, hashes};
use crate::tags::number::{Digits, decimal};
use crate::tags::recipe::{RecipeError, recipes};
use crate::tags::{Grammar, TagList, TagListError};
use crate::{Limit, Limits};

/// A Message-Instance field that passed the checks of one field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MessageInstance {
    /// `m=`.
    pub(crate) number: Decimal,
    /// `h=`, the groups of hash sets, whose algorithm ranges count from the start of the
    /// field.
    pub(crate) hashes: Groups<HashValues>,
    /// `r=`, when the field has one.
    pub(crate) recipes: Option<Recipes>,
}

/// A Message-Instance field that failed a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Invalid {
    /// The `m=` digits, as a range of the field, when the tag list parses and `m=` holds
    /// digits (ADR 0080).
    pub(crate) number: Option<Range<usize>>,
    /// The check that failed.
    pub(crate) fault: Fault,
}

/// The check that failed, in the order the checks run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Fault {
    /// The tag list breaks draft-12 §8 (HDR-006).
    List(TagListError),
    /// A tag name holds an uppercase letter, as its range in the field (ADR 0079).
    UppercaseName(Range<usize>),
    /// `m=` isn't `1*DIGIT`: the offset in the field of the first octet that breaks it.
    Number(usize),
    /// `h=` doesn't decode. The decoder's offsets count from `start`, where the value starts
    /// in the field.
    Hashes {
        /// Where the value starts in the field.
        start: usize,
        /// What the decoder found.
        error: GroupsError,
    },
    /// `r=` doesn't decode. The decoder's base64 offsets count from `start`, where the value
    /// starts in the field, and its JSON offsets count in the decoded JSON.
    Recipes {
        /// Where the value starts in the field.
        start: usize,
        /// What the decoder found.
        error: RecipeError,
    },
    /// `r=` decodes to JSON that breaks the schema of draft-12 §5 or the rules of §5.1 and
    /// §5.2.
    Recipe {
        /// Where the value starts in the field.
        start: usize,
        /// What the recipe reader found.
        fault: recipe::Fault,
    },
    /// A tag that draft-12 §9 requires, `m` or `h`, is missing.
    Missing(&'static str),
}

/// The kind of field, as a text names it.
const KIND: &str = "Message-Instance";

/// The kind and the tag that a string of draft-12 §14.2 names the field by.
const LABEL: &str = "Message-Instance m";

/// Reads `field`, the value of a Message-Instance field after its colon, folds included, with
/// the recipe limits of `limits`.
pub(crate) fn read(field: &[u8], limits: &Limits) -> Result<MessageInstance, Invalid> {
    let list = match TagList::parse(field, Grammar::Dkim2) {
        Ok(list) => list,
        Err(error) => {
            return Err(Invalid {
                number: None,
                fault: Fault::List(error),
            });
        }
    };
    let number = number(field, &list, b"m");
    if let Some(name) = uppercase_name(field, &list) {
        return Err(Invalid {
            number,
            fault: Fault::UppercaseName(name),
        });
    }
    match decode(field, &list, limits) {
        Ok(instance) => Ok(instance),
        Err(fault) => Err(Invalid { number, fault }),
    }
}

/// Decodes the values of the tags that draft-12 §9 defines, in the order of the field, so the
/// first value that breaks its rule decides, then checks that the required tags are there.
fn decode(field: &[u8], list: &TagList, limits: &Limits) -> Result<MessageInstance, Fault> {
    let mut number = None;
    let mut groups = None;
    let mut members = None;
    for tag in list.tags() {
        let (Some(name), Some(value)) = (field.get(tag.name.clone()), field.get(tag.value.clone()))
        else {
            continue;
        };
        let start = tag.value.start;
        match name {
            b"m" => number = Some(read_number(value, start)?),
            b"h" => groups = Some(read_hashes(value, start)?),
            b"r" => members = Some(read_recipes(value, start, limits)?),
            // draft-12 §8: a tag that the draft doesn't define is ignored.
            _ => {}
        }
    }
    let Some(number) = number else {
        return Err(Fault::Missing("m"));
    };
    let Some(hashes) = groups else {
        return Err(Fault::Missing("h"));
    };
    Ok(MessageInstance {
        number,
        hashes,
        recipes: members,
    })
}

/// Reads `r=`, the base64 of a JSON object of recipes (draft-12 §5, §9.2), whose value starts at
/// `start` in the field.
fn read_recipes(value: &[u8], start: usize, limits: &Limits) -> Result<Recipes, Fault> {
    let members = match recipes(value, limits) {
        Ok(members) => members,
        Err(error) => return Err(Fault::Recipes { start, error }),
    };
    match recipe::read(&members, limits) {
        Ok(read) => Ok(read),
        Err(fault) => Err(Fault::Recipe { start, fault }),
    }
}

/// Reads `m=`, `1*DIGIT` (draft-12 §9.1), whose value starts at `start` in the field.
fn read_number(value: &[u8], start: usize) -> Result<Decimal, Fault> {
    match decimal(value, Digits::Dkim2) {
        Ok(read) => Ok(Decimal {
            written: start..start + value.len(),
            value: read,
        }),
        Err(error) => Err(Fault::Number(start + error.0)),
    }
}

/// Reads `h=` (draft-12 §9.3), whose value starts at `start` in the field, and moves the
/// algorithm ranges to count from the start of the field.
fn read_hashes(value: &[u8], start: usize) -> Result<Groups<HashValues>, Fault> {
    let mut groups = match hashes(value) {
        Ok(groups) => groups,
        Err(error) => return Err(Fault::Hashes { start, error }),
    };
    for group in &mut groups {
        for set in group {
            set.algorithm = start + set.algorithm.start..start + set.algorithm.end;
        }
    }
    Ok(groups)
}

impl Invalid {
    /// The limit that decided the failure, also where draft-12 §14.2 gives the case the string
    /// `JSON is unacceptably complex` (ADR 0098).
    pub(crate) fn limit(&self) -> Option<Limit> {
        match &self.fault {
            Fault::Recipes {
                error: RecipeError::Size(_),
                ..
            } => Some(Limit::RecipeSize),
            Fault::Recipes {
                error: RecipeError::Depth(_),
                ..
            } => Some(Limit::RecipeDepth),
            Fault::Recipe {
                fault: recipe::Fault::StepCount,
                ..
            } => Some(Limit::RecipeStepCount),
            Fault::Recipes {
                error: RecipeError::Value(_) | RecipeError::Json(_) | RecipeError::Object(_),
                ..
            }
            | Fault::Recipe {
                fault:
                    recipe::Fault::Empty
                    | recipe::Fault::Header
                    | recipe::Fault::Body
                    | recipe::Fault::UppercaseKey
                    | recipe::Fault::FieldName
                    | recipe::Fault::Unsigned
                    | recipe::Fault::Step { .. },
                ..
            }
            | Fault::List(_)
            | Fault::UppercaseName(_)
            | Fault::Number(_)
            | Fault::Hashes { .. }
            | Fault::Missing(_) => None,
        }
    }

    /// The string of draft-12 §14.2 for the field `field`, or `None` when the field has no
    /// `m=` digits to name it by (ADR 0080).
    pub(crate) fn draft_text(&self, field: &[u8]) -> Option<String> {
        permerror(field, LABEL, self.number.clone(), &self.problem())
    }

    /// The text for the field `field` (ADR 0117): its draft string, or for a field with no
    /// `m=` digits, the same problem with the field named by `place`, its place among the
    /// Message-Instance fields from the top of the header section.
    pub(crate) fn text(&self, field: &[u8], place: usize) -> Option<String> {
        let name = (LABEL, self.number.clone());
        own_text(field, name, (KIND, place), &self.problem())
    }

    /// The problem that the string of draft-12 §14.2 names for the fault.
    fn problem(&self) -> String {
        let owned;
        let problem = match &self.fault {
            Fault::Missing(tag) => {
                owned = format!("tag={tag} missing");
                owned.as_str()
            }
            Fault::Recipe {
                fault: recipe::Fault::Step { written, .. },
                ..
            } => {
                owned = format!("recipe {written} is invalid");
                owned.as_str()
            }
            // draft-12 §9.2: r= holds an object of recipes, so JSON that breaks its schema
            // outside a step is not the JSON r= needs.
            Fault::Recipe {
                fault:
                    recipe::Fault::Empty
                    | recipe::Fault::Header
                    | recipe::Fault::Body
                    | recipe::Fault::UppercaseKey
                    | recipe::Fault::FieldName
                    | recipe::Fault::Unsigned,
                ..
            } => "contains invalid JSON",
            // draft-12 §14.2 leaves what is unacceptably complex to the verifier (SAF-002).
            Fault::Recipe {
                fault: recipe::Fault::StepCount,
                ..
            } => "JSON is unacceptably complex",
            // A fault that leaves no m= digits, such as a list that doesn't parse, gets no
            // string from `permerror` (ADR 0080).
            Fault::List(_) | Fault::UppercaseName(_) | Fault::Number(_) => "syntax error",
            Fault::Hashes { error, .. } => match error {
                GroupsError::Repeat(_) => "has a duplicate hash algorithm",
                GroupsError::Algorithm(_)
                | GroupsError::Selector(_)
                | GroupsError::Colon(_)
                | GroupsError::Separator(_)
                | GroupsError::Value(_) => "syntax error",
            },
            Fault::Recipes { error, .. } => match error {
                RecipeError::Value(_) => "syntax error",
                // draft-12 §9.2: r= holds a JSON object, so other JSON is not what it needs.
                RecipeError::Json(_) | RecipeError::Object(_) => "contains invalid JSON",
                RecipeError::Size(_) | RecipeError::Depth(_) => "JSON is unacceptably complex",
            },
        };
        problem.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::{Fault, read};
    use crate::dkim2::recipe::tests::{copy, data, encoded};
    use crate::dkim2::recipe::{Body, Recipes, Step};
    use crate::limits::as_size;
    use crate::tags::number::Number;
    use crate::{Limit, Limits};

    /// The string of draft-12 §14.2 for the Message-Instance `field`, read with `limits`, or
    /// `None` when the field gives none. The field must be invalid.
    fn text_with(field: &str, limits: &Limits) -> Option<String> {
        let invalid = read(field.as_bytes(), limits).unwrap_err();
        invalid.draft_text(field.as_bytes())
    }

    /// The string for `field` with the default limits.
    fn text(field: &str) -> Option<String> {
        text_with(field, &Limits::default())
    }

    /// The string `PERMERROR: Message-Instance m=<number> <problem>`.
    fn permerror(number: &str, problem: &str) -> Option<String> {
        Some(format!("PERMERROR: Message-Instance m={number} {problem}"))
    }

    /// HDR-007, DK2-013, draft-12 §9.3, §14.2: `h=` names an algorithm twice.
    #[test]
    fn tag_041_a_duplicate_hash_algorithm() {
        let field = "m=1; h=sha256:AAAA:BBBB|sha256:CCCC:DDDD";
        let problem = "has a duplicate hash algorithm";
        assert_eq!(text(field), permerror("1", problem));
    }

    /// HDR-008, DK2-013, draft-12 §14.2: `r=` decodes to text that breaks RFC 8259.
    #[test]
    fn tag_047_invalid_json() {
        let field = "m=1; h=sha256:AAAA:BBBB; r=eyJiIjo=";
        assert_eq!(text(field), permerror("1", "contains invalid JSON"));
    }

    /// HDR-006 to HDR-008, draft-12 §8, §9: a field with every tag and one the draft doesn't
    /// define.
    #[test]
    fn tag_056_a_valid_field() {
        let recipe = "eyJiIjpbeyJjIjpbMSwyXX1dfQ==";
        let field = format!("m=1; h=sha256:AAAA:BBBB,sha512:CCCC:DDDD; r={recipe}; zz=9");
        let bytes = field.as_bytes();
        let instance = read(bytes, &Limits::default()).unwrap();
        assert_eq!(instance.number.value, Number::Finite(1));
        assert_eq!(&bytes[instance.number.written.clone()], b"1");
        assert!(instance.hashes.rest.is_empty(), "one group");
        let group = &instance.hashes.first;
        let mut names = Vec::new();
        for set in group {
            names.push(&bytes[set.algorithm.clone()]);
        }
        assert_eq!(names, [b"sha256", b"sha512"]);
        assert_eq!(group.rest[0].body, [0x0c, 0x30, 0xc3]);
        let body = Some(Body::Steps(vec![copy(1, 2)].into()));
        let recipes = Recipes { header: None, body };
        assert_eq!(instance.recipes, Some(recipes));
        let field = "m=1; h=sha256:AAAA:BBBB|sha512:CCCC:DDDD";
        let bytes = field.as_bytes();
        let groups = read(bytes, &Limits::default()).unwrap().hashes;
        assert_eq!(&bytes[groups.first.first.algorithm.clone()], b"sha256");
        let [second] = groups.rest.as_slice() else {
            panic!("two groups");
        };
        assert_eq!(&bytes[second.first.algorithm.clone()], b"sha512");
    }

    /// DK2-013, ADR 0080, draft-12 §9, §14.2: a missing `h=` names the field by `m=`, and a
    /// field without `m=` has no string.
    #[test]
    fn tag_057_missing_tags() {
        assert_eq!(text("m=1"), permerror("1", "tag=h missing"));
        let no_number = read(b"h=sha256:AAAA:BBBB", &Limits::default()).unwrap_err();
        assert_eq!(no_number.fault, Fault::Missing("m"));
        assert_eq!(no_number.draft_text(b"h=sha256:AAAA:BBBB"), None);
        let neither = read(b"r=eyJiIjpudWxsfQ==", &Limits::default()).unwrap_err();
        assert_eq!(neither.fault, Fault::Missing("m"));
    }

    /// DK2-013, ADR 0117, draft-12 §9, §14.2: a field with no `m=` digits is named by its place
    /// in its text, and a field with them takes its draft string as its text.
    #[test]
    fn tag_081_the_text() {
        let place = "PERMERROR: Message-Instance field 2 from the top";
        let cases = [
            ("h=sha256:AAAA:BBBB", "tag=m missing"),
            ("m=x; h=sha256:AAAA:BBBB", "syntax error"),
            ("M=1; h=sha256:AAAA:BBBB", "syntax error"),
        ];
        for (field, problem) in cases {
            let invalid = read(field.as_bytes(), &Limits::default()).unwrap_err();
            assert_eq!(invalid.draft_text(field.as_bytes()), None);
            let text = Some(format!("{place} {problem}"));
            assert_eq!(invalid.text(field.as_bytes(), 2), text);
        }
        let field = b"m=1; h=sha256:AAAA";
        let invalid = read(field, &Limits::default()).unwrap_err();
        let draft = permerror("1", "syntax error");
        assert_eq!(invalid.draft_text(field), draft);
        assert_eq!(invalid.text(field, 2), draft);
    }

    /// HDR-006, ADR 0079, ADR 0080, draft-12 §8, §9: tag names are lowercase.
    #[test]
    fn tag_058_an_uppercase_tag_name() {
        let upper = read(b"M=1; h=sha256:AAAA:BBBB", &Limits::default()).unwrap_err();
        assert_eq!(upper.fault, Fault::UppercaseName(0..1));
        assert_eq!(upper.draft_text(b"M=1; h=sha256:AAAA:BBBB"), None);
        let field = "m=1; h=sha256:AAAA:BBBB; Foo=x";
        assert_eq!(text(field), permerror("1", "syntax error"));
    }

    /// DK2-013, HDR-007, HDR-008, ADR 0080, draft-12 §9.1, §14.2: values that break their
    /// rules, with and without `m=` digits to name the field by.
    #[test]
    fn tag_059_syntax_errors() {
        assert_eq!(text("m=1; h=sha256:AAAA"), permerror("1", "syntax error"));
        assert_eq!(text("m=01; h=sha256:AAAA"), permerror("01", "syntax error"));
        assert_eq!(text("m=1 h=sha256:AAAA:BBBB"), None);
        assert_eq!(text("m=1; m=2; h=sha256:AAAA:BBBB"), None);
        let padding = "m=1; h=sha256:AAAA:BBBB; r=eyJiIjo";
        assert_eq!(text(padding), permerror("1", "syntax error"));
    }

    /// DK2-013, HDR-008, SAF-002, draft-12 §9.2, §14.2: JSON that isn't an object, and JSON
    /// past the recipe limits.
    #[test]
    fn tag_061_recipes_that_are_no_object_or_too_complex() {
        let not_object = "m=1; h=sha256:AAAA:BBBB; r=WzFd";
        assert_eq!(text(not_object), permerror("1", "contains invalid JSON"));
        let complex = permerror("1", "JSON is unacceptably complex");
        let small = Limits {
            recipe_size: 1,
            ..Limits::default()
        };
        let empty = "m=1; h=sha256:AAAA:BBBB; r=e30=";
        assert_eq!(text_with(empty, &small), complex);
        let shallow = Limits {
            recipe_depth: 2,
            ..Limits::default()
        };
        let deep = "m=1; h=sha256:AAAA:BBBB; r=eyJiIjpbW11dfQ==";
        assert_eq!(text_with(deep, &shallow), complex);
    }

    /// DK2-013, PAR-005, draft-12 §14.2: the values decode in the order of the field, and the
    /// first that fails gives the string.
    #[test]
    fn tag_062_the_first_value_that_fails() {
        let json_first = "m=1; r=WzFd; h=sha256:AAAA:BBBB|sha256:CCCC:DDDD";
        assert_eq!(text(json_first), permerror("1", "contains invalid JSON"));
        let hashes_first = "m=1; h=sha256:AAAA:BBBB|sha256:CCCC:DDDD; r=WzFd";
        let problem = "has a duplicate hash algorithm";
        assert_eq!(text(hashes_first), permerror("1", problem));
    }
    /// A Message-Instance `m=1; h=sha256:AAAA:BBBB` whose `r=` is the base64 of `json`.
    fn with_recipes(json: &str) -> String {
        let mut encoded = Vec::new();
        crate::base64::encode(json.as_bytes(), &mut encoded);
        let encoded = String::from_utf8(encoded).unwrap();
        format!("m=1; h=sha256:AAAA:BBBB; r={encoded}")
    }

    /// The recipes of a Message-Instance whose `r=` encodes `json`, which must be valid.
    fn recipes(json: &str) -> Recipes {
        let field = with_recipes(json);
        let instance = read(field.as_bytes(), &Limits::default()).unwrap();
        instance.recipes.unwrap()
    }

    /// DK2-007, ADR 0081, ADR 0096, draft-12 §5.2: a `c` number keeps its digits as written,
    /// also one of more than 64 bits, and a `d` step and a `u` step stay apart (TAG-080).
    #[test]
    fn tag_080_steps_keep_what_was_written() {
        let json = r#"{"b":[{"c":[2,18446744073709551616]},{"d":["A"]},{"u":["QQ=="]}]}"#;
        let Some(Body::Steps(steps)) = recipes(json).body else {
            panic!("a body recipe");
        };
        let [Step::Copy { start, end }, utf8, base64] = &*steps else {
            panic!("three steps: {steps:?}");
        };
        let first = (start.value, start.digits.as_str());
        assert_eq!(first, (Number::Finite(2), "2"));
        let digits = "18446744073709551616";
        assert_eq!((end.value, end.digits.as_str()), (Number::Infinite, digits));
        assert_eq!(*utf8, data(&["A"]));
        assert_eq!(*base64, encoded(&["A"]));
    }

    /// HDR-008, draft-12 §5, §5.1, §5.2: recipes that follow the schema.
    #[test]
    fn tag_074_valid_recipes() {
        let full =
            r#"{"h":{"subject":[{"c":[1,1]},{"d":["Old"]}]},"b":[{"c":[1,3]},{"u":["QQ=="]}]}"#;
        let header = vec![copy(1, 1), data(&["Old"])];
        let body = vec![copy(1, 3), encoded(&["A"])];
        let expected = Recipes {
            header: Some(vec![("subject".to_owned(), header)]),
            body: Some(Body::Steps(body.into())),
        };
        assert_eq!(recipes(full), expected);
        assert_eq!(recipes(r#"{"b":null}"#).body, Some(Body::Null));
        let removed = recipes(r#"{"h":{"subject":[]}}"#);
        assert_eq!(removed.header, Some(vec![("subject".to_owned(), vec![])]));
        assert_eq!(removed.body, None);
        assert_eq!(
            recipes(r#"{"b":[],"x":1}"#).body,
            Some(Body::Steps(vec![].into()))
        );
    }

    /// DK2-013, ADR 0079, draft-12 §4, §5, §5.1, §14.2: faults outside any step.
    #[test]
    fn tag_075_faults_outside_a_step() {
        let cases = r#"{} ; {"x":1} ; {"h":{}} ; {"h":[]} ; {"h":{"subject":{}}} ; {"b":1}
            ; {"B":[]} ; {"h":{"Subject":[]}} ; {"h":{"received":[]}} ; {"h":{"x-mailer":[]}}
            ; {"h":{"dkim2-signature":[]}} ; {"b":null,"x":{"Y":1}} ; {"h":{"":[]}}
            ; {"h":{"a b":[]}}"#;
        assert_eq!(cases.split(" ; ").count(), 14);
        for json in cases.split(" ; ") {
            let json = json.trim();
            let expected = permerror("1", "contains invalid JSON");
            assert_eq!(text(&with_recipes(json)), expected, "{json}");
        }
    }

    /// DK2-013, ADR 0081, draft-12 §5, §5.2, §14.2: steps that break the schema, each quoted.
    #[test]
    fn tag_076_steps_that_break_the_schema() {
        let cases = r#"{"c":[1,2],"d":["a"]} ; {"C":[1,2]} ; {"c":[1]} ; {"c":[0,1]} ; {"c":[1.0,2]}
            ; {"d":[]} ; {"u":["QQ"]} ; {"u":["Q Q=="]} ; {"u":["DQ=="]} ; 1"#;
        for step in cases.split(" ; ") {
            let step = step.trim();
            let field = with_recipes(&format!(r#"{{"b":[{step}]}}"#));
            let expected = permerror("1", &format!("recipe {step} is invalid"));
            assert_eq!(text(&field), expected, "{step}");
        }
    }

    /// DK2-013, draft-12 §5, §14.2, RFC 8259 §7: the step comes back as compact JSON, and the
    /// object is read in the order it's written.
    #[test]
    fn tag_077_compact_steps_and_the_order_of_the_object() {
        let spaced = r#"{ "b" : [ { "d" : [ "a\"b", "c\nd", "\u0041" ] } ] }"#;
        let compact = r#"recipe {"d":["a\"b","c\nd","A"]} is invalid"#;
        assert_eq!(text(&with_recipes(spaced)), permerror("1", compact));
        let upper_first = r#"{"B":1,"b":[{"c":[0,1]}]}"#;
        let expected = permerror("1", "contains invalid JSON");
        assert_eq!(text(&with_recipes(upper_first)), expected);
    }

    /// DK2-007, DK2-013, draft-12 §5.1, §5.2, §14.2: the order of the `c` steps of each recipe,
    /// and the step that breaks it.
    #[test]
    fn tag_078_the_order_of_copy_steps() {
        let cases = [
            (r#"{"b":[{"c":[5,6]},{"c":[3,4]}]}"#, r#"{"c":[3,4]}"#),
            (r#"{"b":[{"c":[1,2]},{"c":[2,3]}]}"#, r#"{"c":[2,3]}"#),
            (r#"{"b":[{"c":[2,1]}]}"#, r#"{"c":[2,1]}"#),
            (
                r#"{"h":{"subject":[{"c":[2,2]},{"c":[1,1]}]}}"#,
                r#"{"c":[1,1]}"#,
            ),
        ];
        for (json, step) in cases {
            let expected = permerror("1", &format!("recipe {step} is invalid"));
            assert_eq!(text(&with_recipes(json)), expected, "{json}");
        }
        let mixed = recipes(r#"{"b":[{"c":[1,2]},{"d":["x"]},{"c":[3,3]}]}"#);
        let Some(Body::Steps(steps)) = mixed.body else {
            panic!("body steps");
        };
        assert_eq!(steps.len(), 3);
        let fields = recipes(r#"{"h":{"subject":[{"c":[2,2]}],"to":[{"c":[1,1]}]}}"#);
        let mut names = Vec::new();
        for (name, steps) in fields.header.unwrap() {
            names.push((name, steps.len()));
        }
        assert_eq!(names, [("subject".to_owned(), 1), ("to".to_owned(), 1)]);
    }

    /// SAF-002, DK2-007, draft-12 §14.2: `recipe_step_count` counts the steps of each recipe.
    #[test]
    fn tag_079_the_step_count() {
        let two = Limits {
            recipe_step_count: 2,
            ..Limits::default()
        };
        let complex = permerror("1", "JSON is unacceptably complex");
        let body = r#"{"b":[{"c":[1,1]},{"c":[2,2]},{"c":[3,3]}]}"#;
        assert_eq!(text_with(&with_recipes(body), &two), complex);
        let header = r#"{"h":{"subject":[{"d":["a"]},{"d":["b"]},{"d":["c"]}]}}"#;
        assert_eq!(text_with(&with_recipes(header), &two), complex);
        let field = with_recipes(r#"{"b":[{"c":[1,1]},{"c":[2,2]}]}"#);
        assert!(read(field.as_bytes(), &two).is_ok());
    }

    /// Reads recipes with `arrays` nested arrays, in `b` and in a member that the schema doesn't
    /// name, with `limits`. Each parses, fails on its schema, or names the depth limit.
    fn nested(arrays: usize, limits: &Limits) {
        let text = "[".repeat(arrays) + &"]".repeat(arrays);
        let step = with_recipes(&format!(r#"{{"b":{text}}}"#));
        let step = read(step.as_bytes(), limits);
        let ignored = with_recipes(&format!(r#"{{"b":[],"x":{text}}}"#));
        let ignored = read(ignored.as_bytes(), limits);
        // The object is one level.
        if arrays < as_size(limits.recipe_depth) {
            // An array of `b` holds steps, which are objects.
            assert_eq!(step.is_ok(), arrays == 1, "{arrays}");
            assert!(ignored.is_ok(), "{arrays}");
            return;
        }
        for past in [step, ignored] {
            let limit = past.unwrap_err().limit();
            assert_eq!(limit, Some(Limit::RecipeDepth), "{arrays}");
        }
    }

    /// PAR-005, SAF-001, SAF-002, draft-12 §5: arrays nested down to the deepest that
    /// `recipe_size` allows.
    #[test]
    fn prs_005_arrays_nested_to_any_depth() {
        // 13 octets stand around the arrays of `x`.
        let deepest = (as_size(Limits::default().recipe_size) - 13) / 2;
        for recipe_depth in [1, Limits::default().recipe_depth, 64] {
            let limits = Limits {
                recipe_depth,
                ..Limits::default()
            };
            for arrays in (1..100).chain([1_000, deepest]) {
                nested(arrays, &limits);
            }
        }
    }
}
