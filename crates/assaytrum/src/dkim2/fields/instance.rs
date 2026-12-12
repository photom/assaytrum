//! The Message-Instance field (draft-09 §9): its tags `m=`, `h=` and `r=`, the checks of one
//! field in the order they run, and the string of draft-09 §14.2 for the first that fails.

use core::ops::Range;

use super::{Decimal, number, uppercase_name};
use crate::Limits;
use crate::json::Json;
use crate::tags::groups::{GroupsError, HashValues, hashes};
use crate::tags::number::{Digits, decimal};
use crate::tags::recipe::{RecipeError, recipes};
use crate::tags::{Grammar, TagList, TagListError};

/// A Message-Instance field that passed the checks of one field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MessageInstance {
    /// `m=`.
    pub(crate) number: Decimal,
    /// `h=`, the groups of hash sets, whose algorithm ranges count from the start of the
    /// field.
    pub(crate) hashes: Vec<Vec<HashValues>>,
    /// `r=`, the members of its JSON object, when the field has one.
    pub(crate) recipes: Option<Vec<(String, Json)>>,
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
    /// The tag list breaks draft-09 §8 (HDR-006).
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
    /// A tag that draft-09 §9 requires, `m` or `h`, is missing.
    Missing(&'static str),
}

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

/// Decodes the values of the tags that draft-09 §9 defines, in the order of the field, so the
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
            b"r" => match recipes(value, limits) {
                Ok(read) => members = Some(read),
                Err(error) => return Err(Fault::Recipes { start, error }),
            },
            // draft-09 §8: a tag that the draft doesn't define is ignored.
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

/// Reads `m=`, `1*DIGIT` (draft-09 §9.1), whose value starts at `start` in the field.
fn read_number(value: &[u8], start: usize) -> Result<Decimal, Fault> {
    match decimal(value, Digits::Dkim2) {
        Ok(read) => Ok(Decimal {
            written: start..start + value.len(),
            value: read,
        }),
        Err(error) => Err(Fault::Number(start + error.0)),
    }
}

/// Reads `h=` (draft-09 §9.3), whose value starts at `start` in the field, and moves the
/// algorithm ranges to count from the start of the field.
fn read_hashes(value: &[u8], start: usize) -> Result<Vec<Vec<HashValues>>, Fault> {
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
    /// The string of draft-09 §14.2 for the field `field`, or `None` when the field has no
    /// `m=` digits to name it by (ADR 0080).
    pub(crate) fn draft_text(&self, field: &[u8]) -> Option<String> {
        let digits = field.get(self.number.clone()?)?;
        // The range holds digits alone, which are ASCII.
        let digits = core::str::from_utf8(digits).ok()?;
        let problem = match &self.fault {
            Fault::Missing(tag) => {
                let text = format!("PERMERROR: Message-Instance m={digits} tag={tag} missing");
                return Some(text);
            }
            // A list that doesn't parse and an m= that isn't digits leave no digits, so the
            // `?` above returns first for them (ADR 0080).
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
                // draft-09 §9.2: r= holds a JSON object, so other JSON is not what it needs.
                RecipeError::Json(_) | RecipeError::Object(_) => "contains invalid JSON",
                RecipeError::Size(_) | RecipeError::Depth(_) => "JSON is unacceptably complex",
            },
        };
        Some(format!("PERMERROR: Message-Instance m={digits} {problem}"))
    }
}

#[cfg(test)]
mod tests {
    use super::{Fault, read};
    use crate::Limits;
    use crate::json::Json;
    use crate::tags::number::Number;

    /// The string of draft-09 §14.2 for the Message-Instance `field`, read with `limits`, or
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

    /// HDR-007, DK2-013, draft-09 §9.3, §14.2: `h=` names an algorithm twice.
    #[test]
    fn tag_041_a_duplicate_hash_algorithm() {
        let field = "m=1; h=sha256:AAAA:BBBB|sha256:CCCC:DDDD";
        let problem = "has a duplicate hash algorithm";
        assert_eq!(text(field), permerror("1", problem));
    }

    /// HDR-008, DK2-013, draft-09 §14.2: `r=` decodes to text that breaks RFC 8259.
    #[test]
    fn tag_047_invalid_json() {
        let field = "m=1; h=sha256:AAAA:BBBB; r=eyJiIjo=";
        assert_eq!(text(field), permerror("1", "contains invalid JSON"));
    }

    /// HDR-006 to HDR-008, draft-09 §8, §9: a field with every tag and one the draft doesn't
    /// define.
    #[test]
    fn tag_056_a_valid_field() {
        let recipe = "eyJiIjpbeyJjIjpbMSwyXX1dfQ==";
        let field = format!("m=1; h=sha256:AAAA:BBBB,sha512:CCCC:DDDD; r={recipe}; zz=9");
        let bytes = field.as_bytes();
        let instance = read(bytes, &Limits::default()).unwrap();
        assert_eq!(instance.number.value, Number::Finite(1));
        assert_eq!(&bytes[instance.number.written.clone()], b"1");
        let [group] = instance.hashes.as_slice() else {
            panic!("one group");
        };
        let mut names = Vec::new();
        for set in group {
            names.push(&bytes[set.algorithm.clone()]);
        }
        assert_eq!(names, [b"sha256", b"sha512"]);
        assert_eq!(group[1].body, [0x0c, 0x30, 0xc3]);
        let numbers = Json::Array(vec![Json::Number("1".into()), Json::Number("2".into())]);
        let step = Json::Object(vec![("c".to_owned(), numbers)]);
        let recipes = vec![("b".to_owned(), Json::Array(vec![step]))];
        assert_eq!(instance.recipes, Some(recipes));
    }

    /// DK2-013, ADR 0080, draft-09 §9, §14.2: a missing `h=` names the field by `m=`, and a
    /// field without `m=` has no string.
    #[test]
    fn tag_057_missing_tags() {
        assert_eq!(text("m=1"), permerror("1", "tag=h missing"));
        let no_number = read(b"h=sha256:AAAA:BBBB", &Limits::default()).unwrap_err();
        assert_eq!(no_number.fault, Fault::Missing("m"));
        assert_eq!(no_number.draft_text(b"h=sha256:AAAA:BBBB"), None);
        let neither = read(b"r=e30=", &Limits::default()).unwrap_err();
        assert_eq!(neither.fault, Fault::Missing("m"));
    }

    /// HDR-006, ADR 0079, ADR 0080, draft-09 §8, §9: tag names are lowercase.
    #[test]
    fn tag_058_an_uppercase_tag_name() {
        let upper = read(b"M=1; h=sha256:AAAA:BBBB", &Limits::default()).unwrap_err();
        assert_eq!(upper.fault, Fault::UppercaseName(0..1));
        assert_eq!(upper.draft_text(b"M=1; h=sha256:AAAA:BBBB"), None);
        let field = "m=1; h=sha256:AAAA:BBBB; Foo=x";
        assert_eq!(text(field), permerror("1", "syntax error"));
    }

    /// DK2-013, HDR-007, HDR-008, ADR 0080, draft-09 §9.1, §14.2: values that break their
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

    /// DK2-013, HDR-008, SAF-002, draft-09 §9.2, §14.2: JSON that isn't an object, and JSON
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

    /// DK2-013, PAR-005, draft-09 §14.2: the values decode in the order of the field, and the
    /// first that fails gives the string.
    #[test]
    fn tag_062_the_first_value_that_fails() {
        let json_first = "m=1; r=WzFd; h=sha256:AAAA:BBBB|sha256:CCCC:DDDD";
        assert_eq!(text(json_first), permerror("1", "contains invalid JSON"));
        let hashes_first = "m=1; h=sha256:AAAA:BBBB|sha256:CCCC:DDDD; r=WzFd";
        let problem = "has a duplicate hash algorithm";
        assert_eq!(text(hashes_first), permerror("1", problem));
    }
}
