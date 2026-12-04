//! SPF macros (RFC 7208 §7): the grammar of `macro-string`, `domain-spec` and
//! `explain-string` (§7.1). Expansion comes with the evaluation.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the SPF evaluation comes later")
)]

use super::record::{RecordError, Rule};

/// Where a macro string stands, which decides what it may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place {
    /// The argument of a term: no spaces, and no `c`, `r` or `t` ([ADR 0021]).
    ///
    /// [ADR 0021]: https://github.com/photom/hallmark/blob/main/docs/adr/0021-spf-reads-v-spf1-without-regard-to-case-and-allows-c-r-and-t-only-in-explanations.md
    Term,
    /// Explanation text, which `exp=` fetches: spaces, and every letter (§6.2, §7.1).
    Explanation,
}

/// Checks `text`, at offset `at` in its record, against `macro-string` (§7.1), or against
/// `explain-string` in [`Place::Explanation`]. Gives the offset in `text` after the last
/// `macro-expand`, if there is one.
pub(crate) fn macro_string(
    text: &[u8],
    at: usize,
    place: Place,
) -> Result<Option<usize>, RecordError> {
    let mut last_expand = None;
    let mut index = 0;
    while let Some(&octet) = text.get(index) {
        match octet {
            b'%' => {
                index = expand(text, index, at, place)?;
                last_expand = Some(index);
            }
            b' ' if place == Place::Explanation => index += 1,
            // `macro-literal`: the visible characters other than `%`.
            0x21..=0x7e => index += 1,
            0x80..=0xff => return Err(error(Rule::UsAscii, at + index)),
            _ => return Err(error(Rule::MacroLiteral, at + index)),
        }
    }
    Ok(last_expand)
}

/// Checks the `macro-expand` that starts with the `%` at `start` in `text`, and gives the
/// offset after it (§7.1).
fn expand(text: &[u8], start: usize, at: usize, place: Place) -> Result<usize, RecordError> {
    match text.get(start + 1) {
        Some(b'%' | b'_' | b'-') => return Ok(start + 2),
        Some(b'{') => {}
        _ => return Err(error(Rule::MacroExpand, at + start)),
    }
    let letter_at = start + 2;
    let Some(letter) = text.get(letter_at) else {
        return Err(error(Rule::MacroLetter, at + letter_at));
    };
    // ABNF strings ignore case; an uppercase letter asks for URL encoding (§7.3).
    let letter = letter.to_ascii_lowercase();
    let allowed = match letter {
        b's' | b'l' | b'o' | b'd' | b'i' | b'p' | b'h' | b'v' => true,
        b'c' | b'r' | b't' => place == Place::Explanation,
        _ => false,
    };
    if !allowed {
        return Err(error(Rule::MacroLetter, at + letter_at));
    }
    let digits_at = letter_at + 1;
    let mut index = digits_at;
    let mut only_zeros = true;
    while let Some(digit) = text.get(index)
        && digit.is_ascii_digit()
    {
        only_zeros &= *digit == b'0';
        index += 1;
    }
    // §7.3: a digit transformer of zero isn't allowed.
    if index > digits_at && only_zeros {
        return Err(error(Rule::Transformers, at + digits_at));
    }
    if matches!(text.get(index), Some(b'r' | b'R')) {
        index += 1;
    }
    while matches!(
        text.get(index),
        Some(b'.' | b'-' | b'+' | b',' | b'/' | b'_' | b'=')
    ) {
        index += 1;
    }
    if text.get(index) != Some(&b'}') {
        return Err(error(Rule::MacroExpand, at + index));
    }
    Ok(index + 1)
}

/// Checks `text`, at offset `at` in its record, against `domain-spec`: a `macro-string` that
/// ends in a `macro-expand`, or in a dot and a `toplabel`, with perhaps a dot after either
/// (§7.1). §7.3 says that a dot at the end of a name is accepted, which REC-013 applies to a
/// name that ends in a macro too.
pub(crate) fn domain_spec(text: &[u8], at: usize) -> Result<(), RecordError> {
    let last_expand = macro_string(text, at, Place::Term)?;
    let before_dot = match text.split_last() {
        Some((b'.', rest)) => rest.len(),
        _ => text.len(),
    };
    if !text.is_empty() && (last_expand == Some(text.len()) || last_expand == Some(before_dot)) {
        return Ok(());
    }
    // The literal text after the last macro, or the whole text if it has none.
    let tail = match last_expand {
        Some(end) => text.get(end..),
        None => Some(text),
    };
    let Some(tail) = tail else {
        return Err(error(Rule::DomainEnd, at + text.len()));
    };
    let tail_start = text.len() - tail.len();
    // §7.3: a dot at the end of the name is accepted.
    let tail = match tail.split_last() {
        Some((b'.', rest)) => rest,
        _ => tail,
    };
    let mut dot = None;
    for (index, octet) in tail.iter().enumerate() {
        if *octet == b'.' {
            dot = Some(index);
        }
    }
    let Some(dot) = dot else {
        return Err(error(Rule::DomainEnd, at + tail_start));
    };
    let label_at = dot + 1;
    let Some(label) = tail.get(label_at..) else {
        return Err(error(Rule::DomainEnd, at + tail_start + dot));
    };
    if !is_toplabel(label) {
        return Err(error(Rule::Toplabel, at + tail_start + label_at));
    }
    Ok(())
}

/// Checks `text`, explanation text that `exp=` fetched, against `explain-string` (§6.2,
/// §7.1).
pub(crate) fn explain_string(text: &[u8]) -> Result<(), RecordError> {
    macro_string(text, 0, Place::Explanation)?;
    Ok(())
}

/// Whether `label` is a `toplabel`: letters, digits and hyphens, not all digits, and with no
/// hyphen at either end (§7.1).
fn is_toplabel(label: &[u8]) -> bool {
    let (Some(first), Some(last)) = (label.first(), label.last()) else {
        return false;
    };
    let mut letter = false;
    let mut hyphen = false;
    for octet in label {
        match octet {
            b'a'..=b'z' | b'A'..=b'Z' => letter = true,
            b'0'..=b'9' => {}
            b'-' => hyphen = true,
            _ => return false,
        }
    }
    let ends = first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric();
    if hyphen { ends } else { letter }
}

/// The error of `rule` at `at`.
fn error(rule: Rule, at: usize) -> RecordError {
    RecordError { rule, at }
}

#[cfg(test)]
mod tests {
    use super::{Place, domain_spec, explain_string, macro_string};
    use crate::spf::record::{RecordError, Rule};

    /// The error of `rule` at the offset of the first `part` in `text`.
    fn broke(text: &str, rule: Rule, part: &str) -> Result<(), RecordError> {
        let at = text.find(part).unwrap();
        Err(RecordError { rule, at })
    }

    /// RFC 7208 §7.1 and §7.3, REC-013: `domain-spec`.
    #[test]
    fn spr_040_to_042_and_048_the_end_of_a_domain_spec() {
        assert_eq!(
            domain_spec(b"localhost", 0),
            broke("localhost", Rule::DomainEnd, "l")
        );
        let digits = "192.0.2.1";
        assert_eq!(
            domain_spec(digits.as_bytes(), 0),
            Err(RecordError {
                rule: Rule::Toplabel,
                at: digits.len() - 1,
            })
        );
        for good in [
            "mail.void.test.",
            "mail.void.test",
            "%{d}",
            "%{ir}.%{v}._spf.%{d2}",
            "a.b-2",
            "a.1-2",
            "%{d}.%%",
            "x/y.void.test",
            "%{d}.",
            "%{i}._spf.%{d}.",
        ] {
            assert_eq!(domain_spec(good.as_bytes(), 0), Ok(()), "{good}");
        }
        for (bad, rule, at) in [
            ("", Rule::DomainEnd, 0),
            ("%{d}..", Rule::Toplabel, 5),
            ("void.-test", Rule::Toplabel, 5),
            ("void.test-", Rule::Toplabel, 5),
            ("void.te_st", Rule::Toplabel, 5),
        ] {
            let expected = Err(RecordError { rule, at });
            assert_eq!(domain_spec(bad.as_bytes(), 0), expected, "{bad}");
        }
    }

    /// RFC 7208 §7.1 and §7.3, REC-013, ADR 0021: `macro-expand`.
    #[test]
    fn spr_043_to_047_macros() {
        let paren = "%(ir).void.test";
        assert_eq!(
            domain_spec(paren.as_bytes(), 0),
            broke(paren, Rule::MacroExpand, "%")
        );
        let zero = "%{d0}.void.test";
        assert_eq!(
            domain_spec(zero.as_bytes(), 0),
            broke(zero, Rule::Transformers, "0")
        );
        let long = "%{i99999999999999999999r}.void.test";
        assert_eq!(domain_spec(long.as_bytes(), 0), Ok(()));
        for term_only in ["%{t}.void.test", "%{r}.void.test", "%{C}.void.test"] {
            let expected = Err(RecordError {
                rule: Rule::MacroLetter,
                at: 2,
            });
            assert_eq!(
                domain_spec(term_only.as_bytes(), 0),
                expected,
                "{term_only}"
            );
        }
        for (bad, rule, at) in [
            ("%{z}", Rule::MacroLetter, 2),
            ("%{", Rule::MacroLetter, 2),
            ("%{d", Rule::MacroExpand, 3),
            ("%{d*}", Rule::MacroExpand, 3),
            ("%", Rule::MacroExpand, 0),
            ("a\u{7f}", Rule::MacroLiteral, 1),
        ] {
            let expected: Result<Option<usize>, RecordError> = Err(RecordError { rule, at });
            assert_eq!(
                macro_string(bad.as_bytes(), 0, Place::Term),
                expected,
                "{bad}"
            );
        }
        let full = "%{l1r-.}.%_%-%%x";
        assert_eq!(macro_string(full.as_bytes(), 0, Place::Term), Ok(Some(15)));
        assert_eq!(macro_string(b"plain", 0, Place::Term), Ok(None));
    }

    /// RFC 7208 §6.2 and §7.1, REC-016: `explain-string`.
    #[test]
    fn spr_080_and_083_to_084_explanation_text() {
        assert_eq!(explain_string(b"%{c} at %{t} via %{r}"), Ok(()));
        assert_eq!(
            explain_string("café".as_bytes()),
            Err(RecordError {
                rule: Rule::UsAscii,
                at: 3,
            })
        );
        assert_eq!(
            explain_string(b"100% sure"),
            Err(RecordError {
                rule: Rule::MacroExpand,
                at: 3,
            })
        );
    }
}
