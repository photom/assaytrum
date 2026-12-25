//! The public function that gives a caller the lookup form of a domain name, and its error
//! (ADS-009, ADR 0135).

use super::lookup;
use crate::trace::wide;
// The doc comments link to items of other modules.
#[cfg(doc)]
use crate::{Domain, Question, SuffixQuestion};

/// The lookup form of the domain name `domain`: `ü.test` gives `xn--tda.test`.
///
/// A check gives its caller domain names in lookup form: in the name of a [`Question`], the domain
/// of a [`SuffixQuestion`] and [`Domain::lookup`]. A caller that compares them with names of its
/// own, from a configuration file or a list of public suffixes, converts its names with this
/// function first. It runs the code that checks use, so both sides get the same form.
///
/// | Label | In the lookup form |
/// |---|---|
/// | Holds a non-ASCII character, as in `ü.test` | An A-label, `xn--tda` |
/// | Begins with `xn--`, in any case | The same A-label in lowercase |
/// | Any other ASCII label, such as `Void` or `foo_bar` | As written, with its case |
///
/// ASCII labels keep their case, so compare two lookup forms with
/// [`str::eq_ignore_ascii_case`]. A final dot stays too, and `void.test.` names the same domain as
/// `void.test` (ADS-003).
///
/// The function maps no character to another one. An uppercase letter in a label with a non-ASCII
/// character is an error, as in `Ü.test` and `Bücher.test` (RFC 5891 §5.4, RFC 5892 §2.2). A caller
/// that takes names from people can lowercase them first, which RFC 5891 §5.2 leaves to it.
///
/// ```
/// use assaytrum::lookup_form;
///
/// let own = lookup_form("例え.test")?;
/// assert_eq!(own, "xn--r8jz45g.test");
/// assert!(own.eq_ignore_ascii_case("xn--r8jz45g.TEST"));
/// assert!(lookup_form("Ü.test").is_err());
/// # Ok::<(), assaytrum::DomainError>(())
/// ```
///
/// # Parameters
///
/// - `domain`: the domain name as text, with or without a final dot. An address literal such as
///   `[192.0.2.1]` is no domain name, and the function doesn't tell the two apart.
///
/// # Validation
///
/// | ID | Input | Rule | Error code | Requirement | Scenario |
/// |---|---|---|---|---|---|
/// | VAL-320 | `domain` | Each label keeps the [domain name rules](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#domain-name-rules) from `a_label` to `label_length` | [`domain.label_invalid`](DomainError::LabelInvalid) | ADS-002, ADS-004, ADS-009 | API-320 |
/// | VAL-321 | `domain` | The name takes at most 255 octets in DNS, the length octets of its labels and the root included | [`domain.name_too_long`](DomainError::NameTooLong) | ADS-004, RFC 1035 §2.3.4 | API-321 |
///
/// Requirements: ADS-009.
pub fn lookup_form(domain: &str) -> Result<String, DomainError> {
    let facts = match lookup::lookup_form(domain) {
        Ok(lookup) => return Ok(lookup),
        Err(broken) => broken.facts(),
    };
    let Some(label) = facts.label else {
        return Err(DomainError::NameTooLong);
    };
    Err(DomainError::LabelInvalid {
        label: wide(label),
        rule: facts.keyword.to_owned(),
        code_point: facts.code_point,
    })
}

/// The error of [`lookup_form`] (ADS-009).
///
/// | Code | Variant | Given by | Rules | Requirements |
/// |---|---|---|---|---|
/// | `domain.label_invalid` | [`LabelInvalid`](Self::LabelInvalid) | [`lookup_form`] | VAL-320 | ADS-002, ADS-004, ADS-009 |
/// | `domain.name_too_long` | [`NameTooLong`](Self::NameTooLong) | [`lookup_form`] | VAL-321 | ADS-004 |
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DomainError {
    /// `domain.label_invalid`: a label breaks one of the
    /// [domain name rules](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#domain-name-rules).
    LabelInvalid {
        /// The first label that breaks a rule, counted from 1 at the left (ADS-009).
        label: u64,
        /// The keyword of the first rule it breaks, such as `disallowed`, as the trace writes it
        /// (ADS-009).
        rule: String,
        /// The first code point that breaks the rule. `None` for a rule about the whole label, such
        /// as `label_length` (ADS-009).
        code_point: Option<char>,
    },
    /// `domain.name_too_long`: the name takes more than 255 octets in DNS (ADS-004).
    NameTooLong,
}

impl DomainError {
    /// The error's code, such as `domain.label_invalid` (STB-001).
    pub fn code(&self) -> &'static str {
        match self {
            DomainError::LabelInvalid { .. } => "domain.label_invalid",
            DomainError::NameTooLong => "domain.name_too_long",
        }
    }
}

impl core::fmt::Display for DomainError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: ", self.code())?;
        match self {
            DomainError::LabelInvalid {
                label,
                rule,
                code_point,
            } => {
                write!(f, "label {label} of the domain breaks the rule {rule}")?;
                match code_point {
                    Some(character) => write!(f, " with U+{:04X}", u32::from(*character)),
                    None => Ok(()),
                }
            }
            DomainError::NameTooLong => f.write_str("the domain takes more than 255 octets in DNS"),
        }
    }
}

impl std::error::Error for DomainError {}

#[cfg(test)]
mod tests {
    use super::{DomainError, lookup_form};

    /// ADS-009, RFC 5891 §5.3 to §5.5, ADR 0014: ASCII labels and a final dot stay as written, and
    /// the error names the label, the rule and the code point.
    #[test]
    fn api_320_a_caller_gets_the_lookup_form_or_the_broken_rule() {
        for (domain, expected) in [
            ("ü.test", "xn--tda.test"),
            ("Foo_Bar.TEST.", "Foo_Bar.TEST."),
            ("XN--BCHER-KVA.Test", "xn--bcher-kva.Test"),
        ] {
            assert_eq!(lookup_form(domain).unwrap(), expected);
        }
        let long = format!("void.{}", "a".repeat(64));
        for (domain, label, rule, code_point) in [
            ("Ü.test", 1, "disallowed", Some('Ü')),
            ("void.Bücher.test", 2, "disallowed", Some('B')),
            ("xn--abc-.test", 1, "a_label", None),
            ("void..test", 2, "empty_label", None),
            ("", 1, "empty_label", None),
            (&long, 2, "label_length", None),
        ] {
            let error = lookup_form(domain).unwrap_err();
            assert_eq!(error.code(), "domain.label_invalid");
            let rule = rule.to_owned();
            let expected = DomainError::LabelInvalid {
                label,
                rule,
                code_point,
            };
            assert_eq!(error, expected, "{domain}");
        }
        let text = lookup_form("Ü.test").unwrap_err().to_string();
        let expected =
            "domain.label_invalid: label 1 of the domain breaks the rule disallowed with U+00DC";
        assert_eq!(text, expected);
        let text = lookup_form("").unwrap_err().to_string();
        assert!(text.ends_with("the rule empty_label"), "{text}");
    }

    /// ADS-004, RFC 1035 §2.3.4 and §3.1: a name of 253 characters takes 255 octets in DNS.
    #[test]
    fn api_321_a_name_takes_at_most_255_octets_in_dns() {
        let label = "a".repeat(61);
        let fits = format!("{label}.{label}.{label}.{label}.aaaaa");
        assert_eq!(lookup_form(&fits).unwrap(), fits);
        let error = lookup_form(&format!("{fits}a")).unwrap_err();
        assert_eq!(error, DomainError::NameTooLong);
        assert_eq!(error.code(), "domain.name_too_long");
        assert!(error.to_string().starts_with("domain.name_too_long: "));
    }
}
