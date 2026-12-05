//! The facts that a trace step gives for a domain name without a lookup form:
//! the keyword of the rule it broke, the label, the code point and the cites
//! of [Domain name rules](https://github.com/photom/hallmark/blob/main/docs/reference/trace-codes.md#domain-name-rules)
//! (ADS-004, TRC-011).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the SPF evaluation comes in a later change")
)]

use super::label::Broken;
use super::lookup::{LabelRule, NoLookupForm};

/// The facts of one broken rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RuleFacts {
    /// The rule's keyword, such as `label_length`.
    pub(crate) keyword: &'static str,
    /// The label that broke it, counted from 1 at the left. `None` for
    /// `name_length`, which the whole name breaks.
    pub(crate) label: Option<usize>,
    /// The scalar value of the first code point that broke it, for the rules
    /// that name one.
    pub(crate) code_point: Option<u32>,
    /// The sections the rule applies.
    pub(crate) cites: &'static [&'static str],
}

impl NoLookupForm {
    /// The facts that a trace step gives for this reason.
    pub(crate) fn facts(&self) -> RuleFacts {
        let NoLookupForm::Label { label, rule } = *self else {
            return RuleFacts {
                keyword: "name_length",
                label: None,
                code_point: None,
                cites: &[LENGTH, "RFC 1035 §3.1"],
            };
        };
        let (keyword, code_point, cites): (_, _, &'static [&'static str]) = match rule {
            LabelRule::ALabel => (
                "a_label",
                None,
                &["RFC 5891 §5.3", "RFC 5890 §2.3.2.1", "RFC 3492 §6.2"],
            ),
            LabelRule::Label(Broken::NotNfc) => ("not_nfc", None, &[U_LABEL]),
            LabelRule::Label(Broken::Hyphens34) => ("hyphens_3_4", None, &[U_LABEL]),
            LabelRule::Label(Broken::LeadingCombiningMark(character)) => {
                ("leading_combining_mark", Some(character), &[U_LABEL])
            }
            LabelRule::Label(Broken::Disallowed(character)) => {
                ("disallowed", Some(character), &[U_LABEL, "RFC 5892 §3"])
            }
            LabelRule::Label(Broken::Unassigned(character)) => {
                ("unassigned", Some(character), &[U_LABEL, "RFC 5892 §2.10"])
            }
            LabelRule::Label(Broken::ContextJ(character)) => {
                ("contextj", Some(character), context_cites(character))
            }
            LabelRule::Label(Broken::ContextO(character)) => {
                ("contexto", Some(character), context_cites(character))
            }
            LabelRule::Label(Broken::Bidi) => ("bidi", None, &[U_LABEL, "RFC 5893 §2"]),
            LabelRule::EmptyLabel => ("empty_label", None, &[LENGTH]),
            LabelRule::LabelLength => ("label_length", None, &[LENGTH]),
        };
        let code_point = match code_point {
            Some(character) => Some(u32::from(character)),
            None => None,
        };
        RuleFacts {
            keyword,
            label: Some(label),
            code_point,
            cites,
        }
    }
}

/// The section of the checks of a putative U-label (RFC 5891 §5.4).
const U_LABEL: &str = "RFC 5891 §5.4";

/// The section of the limits on labels and names (RFC 1035 §2.3.4).
const LENGTH: &str = "RFC 1035 §2.3.4";

/// The cites of a CONTEXTJ or CONTEXTO code point: RFC 5891 §5.4 and the
/// appendix of RFC 5892 that holds its rule.
fn context_cites(character: char) -> &'static [&'static str] {
    match character {
        '\u{200c}' => &[U_LABEL, "RFC 5892 Appendix A.1"],
        '\u{200d}' => &[U_LABEL, "RFC 5892 Appendix A.2"],
        '\u{b7}' => &[U_LABEL, "RFC 5892 Appendix A.3"],
        '\u{375}' => &[U_LABEL, "RFC 5892 Appendix A.4"],
        '\u{5f3}' => &[U_LABEL, "RFC 5892 Appendix A.5"],
        '\u{5f4}' => &[U_LABEL, "RFC 5892 Appendix A.6"],
        '\u{30fb}' => &[U_LABEL, "RFC 5892 Appendix A.7"],
        '\u{660}'..='\u{669}' => &[U_LABEL, "RFC 5892 Appendix A.8"],
        // The other CONTEXTO code points of RFC 5892 §2.6 are U+06F0 to U+06F9.
        _ => &[U_LABEL, "RFC 5892 Appendix A.9"],
    }
}

#[cfg(test)]
mod tests {
    use super::RuleFacts;
    use crate::idna::label::Broken;
    use crate::idna::lookup::{LabelRule, NoLookupForm};

    /// The section of the checks of a putative U-label.
    const S54: &str = "RFC 5891 §5.4";

    /// The section of the limits on labels and names.
    const LENGTH: &str = "RFC 1035 §2.3.4";

    /// The facts of a reason in label 2.
    fn facts(rule: LabelRule) -> RuleFacts {
        NoLookupForm::Label { label: 2, rule }.facts()
    }

    /// Checks the facts of `rule` in label 2.
    fn check(rule: LabelRule, keyword: &str, code_point: Option<u32>, cites: &[&str]) {
        let found = facts(rule);
        assert_eq!(found.keyword, keyword);
        assert_eq!(found.label, Some(2), "{keyword}");
        assert_eq!(found.code_point, code_point, "{keyword}");
        assert_eq!(found.cites, cites, "{keyword}");
    }

    /// ADS-004 and TRC-011: the rules that name no code point, and
    /// `name_length`, which names no label (DOM-056).
    #[test]
    fn dom_056_rules_without_a_code_point() {
        let a_label = ["RFC 5891 §5.3", "RFC 5890 §2.3.2.1", "RFC 3492 §6.2"];
        check(LabelRule::ALabel, "a_label", None, &a_label);
        check(LabelRule::Label(Broken::NotNfc), "not_nfc", None, &[S54]);
        check(
            LabelRule::Label(Broken::Hyphens34),
            "hyphens_3_4",
            None,
            &[S54],
        );
        check(
            LabelRule::Label(Broken::Bidi),
            "bidi",
            None,
            &[S54, "RFC 5893 §2"],
        );
        check(LabelRule::EmptyLabel, "empty_label", None, &[LENGTH]);
        check(LabelRule::LabelLength, "label_length", None, &[LENGTH]);
        let whole = RuleFacts {
            keyword: "name_length",
            label: None,
            code_point: None,
            cites: &[LENGTH, "RFC 1035 §3.1"],
        };
        assert_eq!(NoLookupForm::NameLength.facts(), whole);
    }

    /// ADS-004, TRC-011 and RFC 5892 Appendix A: the rules that name a code
    /// point, and the appendix of each CONTEXTJ and CONTEXTO rule (DOM-056).
    #[test]
    fn dom_056_rules_with_a_code_point() {
        let cases: [(Broken, &str, u32, &str); 9] = [
            (
                Broken::LeadingCombiningMark('\u{301}'),
                "leading_combining_mark",
                0x301,
                "",
            ),
            (
                Broken::Disallowed('\u{2028}'),
                "disallowed",
                0x2028,
                "RFC 5892 §3",
            ),
            (
                Broken::Unassigned('\u{378}'),
                "unassigned",
                0x378,
                "RFC 5892 §2.10",
            ),
            (
                Broken::ContextJ('\u{200c}'),
                "contextj",
                0x200c,
                "RFC 5892 Appendix A.1",
            ),
            (
                Broken::ContextJ('\u{200d}'),
                "contextj",
                0x200d,
                "RFC 5892 Appendix A.2",
            ),
            (
                Broken::ContextO('\u{b7}'),
                "contexto",
                0xb7,
                "RFC 5892 Appendix A.3",
            ),
            (
                Broken::ContextO('\u{375}'),
                "contexto",
                0x375,
                "RFC 5892 Appendix A.4",
            ),
            (
                Broken::ContextO('\u{5f4}'),
                "contexto",
                0x5f4,
                "RFC 5892 Appendix A.6",
            ),
            (
                Broken::ContextO('\u{660}'),
                "contexto",
                0x660,
                "RFC 5892 Appendix A.8",
            ),
        ];
        for (broken, keyword, code_point, second) in cases {
            let both = [S54, second];
            let cites: &[&str] = if second.is_empty() { &both[..1] } else { &both };
            check(LabelRule::Label(broken), keyword, Some(code_point), cites);
        }
    }
}
