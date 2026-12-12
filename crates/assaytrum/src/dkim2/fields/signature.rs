//! The DKIM2-Signature field (draft-09 §10): its tags `i=`, `m=`, `t=`, `d=`, `s=`, `n=` and
//! `f=`, the checks of one field in the order they run, and the string of draft-09 §14.2 for
//! the first that fails.

use core::ops::Range;

use super::{Decimal, number, permerror, uppercase_name};
use crate::address::dkim::dkim2_domain;
use crate::address::envelope::PathError;
use crate::address::parts::DomainName;
use crate::tags::flags::{FlagsError, flags};
use crate::tags::groups::{GroupsError, SignatureValue, signatures};
use crate::tags::number::{Digits, Number, decimal};
use crate::tags::{Grammar, TagList, TagListError};

/// A DKIM2-Signature field that passed the checks of one field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Signature {
    /// `i=`, the sequence number of the field (draft-09 §10.1).
    pub(crate) sequence: Decimal,
    /// `m=`, the highest Message-Instance when the field was added (draft-09 §10.2).
    pub(crate) instance: Decimal,
    /// `t=` (draft-09 §10.4).
    pub(crate) timestamp: Decimal,
    /// `d=`, whose range counts from the start of the field (draft-09 §10.8).
    pub(crate) domain: DomainName,
    /// `s=`, the groups of signatures, whose ranges count from the start of the field
    /// (draft-09 §10.9).
    pub(crate) signatures: Vec<Vec<SignatureValue>>,
    /// Whether `f=` holds the `exploded` flag (draft-09 §10.10).
    pub(crate) exploded: bool,
}

/// A DKIM2-Signature field that failed a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Invalid {
    /// The `i=` digits, as a range of the field, when the tag list parses and `i=` holds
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
    /// `i=`, `m=` or `t=` isn't `1*DIGIT`.
    Number {
        /// The tag's name.
        tag: &'static str,
        /// The offset in the field of the first octet that breaks the rule.
        at: usize,
    },
    /// `d=` isn't an RFC 5321 Domain. The reader's offsets count from `start`, where the
    /// value starts in the field.
    Domain {
        /// Where the value starts in the field.
        start: usize,
        /// What the reader found.
        error: PathError,
    },
    /// `s=` doesn't decode. The decoder's offsets count from `start`, where the value starts
    /// in the field.
    Signatures {
        /// Where the value starts in the field.
        start: usize,
        /// What the decoder found.
        error: GroupsError,
    },
    /// `n=` holds more than 64 octets, or an octet other than printable ASCII: the offset in
    /// the field of the first octet that breaks the rule.
    Nonce(usize),
    /// `f=` doesn't decode. The decoder's offsets count from `start`, where the value starts
    /// in the field.
    Flags {
        /// Where the value starts in the field.
        start: usize,
        /// What the decoder found.
        error: FlagsError,
    },
    /// A tag that draft-09 §10 requires, `i`, `m`, `t`, `d` or `s`, is missing.
    Missing(&'static str),
    /// `i=` is 1, and `f=` holds the `exploded` flag (draft-09 §12.5).
    Exploded,
}

/// The most octets of a nonce (draft-09 §10.3).
const NONCE_SIZE: usize = 64;

/// Reads `field`, the value of a DKIM2-Signature field after its colon, folds included.
pub(crate) fn read(field: &[u8]) -> Result<Signature, Invalid> {
    let list = match TagList::parse(field, Grammar::Dkim2) {
        Ok(list) => list,
        Err(error) => {
            return Err(Invalid {
                number: None,
                fault: Fault::List(error),
            });
        }
    };
    let number = number(field, &list, b"i");
    if let Some(name) = uppercase_name(field, &list) {
        return Err(Invalid {
            number,
            fault: Fault::UppercaseName(name),
        });
    }
    match decode(field, &list) {
        Ok(signature) => Ok(signature),
        Err(fault) => Err(Invalid { number, fault }),
    }
}

/// Decodes the values of the tags that this reader reads, in the order of the field, so the
/// first value that breaks its rule decides, then checks that the required tags are there in
/// the order `i`, `m`, `t`, `d`, `s`.
fn decode(field: &[u8], list: &TagList) -> Result<Signature, Fault> {
    let mut sequence = None;
    let mut instance = None;
    let mut timestamp = None;
    let mut domain = None;
    let mut groups = None;
    let mut exploded = false;
    for tag in list.tags() {
        let (Some(name), Some(value)) = (field.get(tag.name.clone()), field.get(tag.value.clone()))
        else {
            continue;
        };
        let start = tag.value.start;
        match name {
            b"i" => sequence = Some(read_number("i", value, start)?),
            b"m" => instance = Some(read_number("m", value, start)?),
            b"t" => timestamp = Some(read_number("t", value, start)?),
            b"d" => domain = Some(read_domain(value, start)?),
            b"s" => groups = Some(read_signatures(value, start)?),
            b"n" => check_nonce(value, start)?,
            b"f" => exploded = read_exploded(value, start)?,
            // draft-09 §8: a tag that this reader doesn't read is ignored.
            _ => {}
        }
    }
    let Some(sequence) = sequence else {
        return Err(Fault::Missing("i"));
    };
    let Some(instance) = instance else {
        return Err(Fault::Missing("m"));
    };
    let Some(timestamp) = timestamp else {
        return Err(Fault::Missing("t"));
    };
    let Some(domain) = domain else {
        return Err(Fault::Missing("d"));
    };
    let Some(signatures) = groups else {
        return Err(Fault::Missing("s"));
    };
    // draft-09 §12.5: the first DKIM2-Signature never carries the exploded flag.
    if exploded && sequence.value == Number::Finite(1) {
        return Err(Fault::Exploded);
    }
    Ok(Signature {
        sequence,
        instance,
        timestamp,
        domain,
        signatures,
        exploded,
    })
}

/// Reads the value of the tag `tag`, `1*DIGIT` (draft-09 §10.1, §10.2, §10.4), which starts at
/// `start` in the field.
fn read_number(tag: &'static str, value: &[u8], start: usize) -> Result<Decimal, Fault> {
    match decimal(value, Digits::Dkim2) {
        Ok(read) => Ok(Decimal {
            written: start..start + value.len(),
            value: read,
        }),
        Err(error) => Err(Fault::Number {
            tag,
            at: start + error.0,
        }),
    }
}

/// Reads `d=` (draft-09 §10.8), whose value starts at `start` in the field, with its range
/// moved to count from the start of the field.
fn read_domain(value: &[u8], start: usize) -> Result<DomainName, Fault> {
    match dkim2_domain(value) {
        Ok(mut domain) => {
            domain.written = start + domain.written.start..start + domain.written.end;
            Ok(domain)
        }
        Err(error) => Err(Fault::Domain { start, error }),
    }
}

/// Reads `s=` (draft-09 §10.9), whose value starts at `start` in the field, with its ranges
/// moved to count from the start of the field.
fn read_signatures(value: &[u8], start: usize) -> Result<Vec<Vec<SignatureValue>>, Fault> {
    let mut groups = match signatures(value) {
        Ok(groups) => groups,
        Err(error) => return Err(Fault::Signatures { start, error }),
    };
    for group in &mut groups {
        for set in group {
            set.selector = shifted(&set.selector, start);
            set.algorithm = shifted(&set.algorithm, start);
            set.written = shifted(&set.written, start);
        }
    }
    Ok(groups)
}

/// Checks `n=`, `*64(%x21-3A / %x3C-7E)` (draft-09 §10.3), whose value starts at `start` in
/// the field.
fn check_nonce(value: &[u8], start: usize) -> Result<(), Fault> {
    for (at, octet) in value.iter().enumerate() {
        if at == NONCE_SIZE || !matches!(octet, 0x21..=0x3a | 0x3c..=0x7e) {
            return Err(Fault::Nonce(start + at));
        }
    }
    Ok(())
}

/// Reads `f=` (draft-09 §10.10), whose value starts at `start` in the field, and gives whether
/// it holds the `exploded` flag. A flag that the draft doesn't define has no effect.
fn read_exploded(value: &[u8], start: usize) -> Result<bool, Fault> {
    let read = match flags(value) {
        Ok(read) => read,
        Err(error) => return Err(Fault::Flags { start, error }),
    };
    for flag in read {
        if value.get(flag) == Some(b"exploded") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `range`, moved by `start`.
fn shifted(range: &Range<usize>, start: usize) -> Range<usize> {
    start + range.start..start + range.end
}

impl Invalid {
    /// The string of draft-09 §14.2 for the field `field`, or `None` when the field has no
    /// `i=` digits to name it by (ADR 0080).
    pub(crate) fn draft_text(&self, field: &[u8]) -> Option<String> {
        let missing;
        let problem = match &self.fault {
            Fault::Missing(tag) => {
                missing = format!("tag={tag} missing");
                missing.as_str()
            }
            Fault::Signatures {
                error: GroupsError::Repeat(_),
                ..
            } => "has a duplicate selector",
            // draft-09 §14.2 writes this string with `i=1` and no placeholder, so it stays the
            // same however the field writes its digits.
            Fault::Exploded => {
                let text = "PERMERROR: DKIM2-Signature i=1 has an exploded flag";
                return Some(text.to_owned());
            }
            // A fault that leaves no i= digits, such as a list that doesn't parse, gets no
            // string from `permerror` (ADR 0080).
            Fault::List(_)
            | Fault::UppercaseName(_)
            | Fault::Number { .. }
            | Fault::Domain { .. }
            | Fault::Signatures { .. }
            | Fault::Nonce(_)
            | Fault::Flags { .. } => "syntax error",
        };
        permerror(field, "DKIM2-Signature i", self.number.clone(), problem)
    }
}

#[cfg(test)]
mod tests {
    use super::{Fault, read};
    use crate::tags::number::Number;

    /// A field with every tag that draft-09 §10 requires and that this reader reads.
    const FIELD: &str = "i=1; m=1; t=1700000000; d=void.test; s=one:rsa-sha256:AAAA";

    /// The string of draft-09 §14.2 for the DKIM2-Signature `field`, or `None` when the field
    /// gives none. The field must be invalid.
    fn text(field: &str) -> Option<String> {
        let bytes = field.as_bytes();
        read(bytes).unwrap_err().draft_text(bytes)
    }

    /// The string `PERMERROR: DKIM2-Signature i=1 <problem>`.
    fn permerror(problem: &str) -> Option<String> {
        Some(format!("PERMERROR: DKIM2-Signature i=1 {problem}"))
    }

    /// HDR-006, DK2-013, ADR 0080, draft-09 §8: a value outside ASCII breaks the tag list, so
    /// no `i=` digits name the field.
    #[test]
    fn tag_009_a_value_outside_ascii() {
        let field = FIELD.replace("d=void.test", "d=例え.test");
        let invalid = read(field.as_bytes()).unwrap_err();
        assert!(matches!(invalid.fault, Fault::List(_)));
        assert_eq!(invalid.draft_text(field.as_bytes()), None);
    }

    /// HDR-007, DK2-013, draft-09 §10.9, §14.2: `s=` names a selector twice.
    #[test]
    fn tag_043_a_duplicate_selector() {
        let selectors = "s=one:rsa-sha256:AAAA|one:ed25519-sha256:BBBB";
        let field = FIELD.replace("s=one:rsa-sha256:AAAA", selectors);
        assert_eq!(text(&field), permerror("has a duplicate selector"));
    }

    /// HDR-006, HDR-007, ADS-008, draft-09 §2.13, §8, §10: a field with every tag this reader
    /// reads and one the draft doesn't define, and a `d=` with one label.
    #[test]
    fn tag_063_a_valid_field() {
        let signatures = "s=one:rsa-sha256:AAAA,two:ed25519-sha256:BBBB";
        let field = format!("i=1; m=2; t=1700000000; d=void.test; {signatures}; zz=9");
        let bytes = field.as_bytes();
        let signature = read(bytes).unwrap();
        assert_eq!(signature.sequence.value, Number::Finite(1));
        assert_eq!(signature.instance.value, Number::Finite(2));
        assert_eq!(signature.timestamp.value, Number::Finite(1_700_000_000));
        assert_eq!(&bytes[signature.domain.written.clone()], b"void.test");
        let [group] = signature.signatures.as_slice() else {
            panic!("one group");
        };
        let mut selectors = Vec::new();
        for set in group {
            selectors.push(&bytes[set.selector.clone()]);
        }
        assert_eq!(selectors, [b"one", b"two"]);
        let one_label = FIELD.replace("d=void.test", "d=test");
        assert_eq!(read(one_label.as_bytes()).unwrap().domain.value, b"test");
    }

    /// DK2-013, ADR 0080, draft-09 §10, §14.2: the required tags, checked in the order `i`,
    /// `m`, `t`, `d`, `s`.
    #[test]
    fn tag_064_missing_tags() {
        let no_s = "i=1; m=1; t=1700000000; d=void.test";
        assert_eq!(text(no_s), permerror("tag=s missing"));
        let no_i = "m=1; t=1700000000; d=void.test; s=one:rsa-sha256:AAAA";
        let invalid = read(no_i.as_bytes()).unwrap_err();
        assert_eq!(invalid.fault, Fault::Missing("i"));
        assert_eq!(invalid.draft_text(no_i.as_bytes()), None);
        let no_m = "i=1; s=one:rsa-sha256:AAAA";
        assert_eq!(text(no_m), permerror("tag=m missing"));
    }

    /// DK2-013, HDR-013, ADS-008, ADR 0079, ADR 0080, draft-09 §10, §14.2: values that break
    /// their rules, and tag names that aren't lowercase.
    #[test]
    fn tag_065_syntax_errors() {
        let syntax = permerror("syntax error");
        for (from, to) in [
            ("m=1", "m=x"),
            ("t=1700000000", "t=12a"),
            ("d=void.test", "d=void.test."),
            ("d=void.test", "d=-a.test"),
        ] {
            assert_eq!(text(&FIELD.replace(from, to)), syntax, "{to}");
        }
        assert_eq!(text(&FIELD.replace("i=1", "i=x")), None);
        assert_eq!(text(&FIELD.replace("i=1", "I=1")), None);
        assert_eq!(text(&format!("{FIELD}; Nd=x")), syntax);
    }

    /// DK2-013, draft-09 §10.3, §14.2: a nonce holds at most 64 octets of printable ASCII,
    /// and no white space.
    #[test]
    fn tag_068_the_nonce() {
        let longest = "n".repeat(64);
        assert!(read(format!("{FIELD}; n={longest}").as_bytes()).is_ok());
        let syntax = permerror("syntax error");
        assert_eq!(text(&format!("{FIELD}; n={longest}n")), syntax);
        assert_eq!(text(&format!("{FIELD}; n=a b")), syntax);
    }

    /// DK2-013, draft-09 §10.10, §12.5, §14.2: the first signature has no exploded flag, and a
    /// flag the draft doesn't define has no effect.
    #[test]
    fn tag_069_the_exploded_flag() {
        let first = format!("{FIELD}; f=exploded");
        assert_eq!(text(&first), permerror("has an exploded flag"));
        let second = first.replace("i=1", "i=2");
        assert!(read(second.as_bytes()).unwrap().exploded);
        let other = format!("{FIELD}; f=Exploded,feedback");
        assert!(!read(other.as_bytes()).unwrap().exploded);
        let zero = first.replace("i=1", "i=01");
        assert_eq!(text(&zero), permerror("has an exploded flag"));
    }
}
