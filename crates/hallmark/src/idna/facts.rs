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
        let _ = self;
        RuleFacts {
            keyword: "",
            label: None,
            code_point: None,
            cites: &[],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RuleFacts;
    use crate::idna::label::Broken;
    use crate::idna::lookup::{LabelRule, NoLookupForm};

    /// The facts of a reason in label 2.
    fn facts(rule: LabelRule) -> RuleFacts {
        NoLookupForm::Label { label: 2, rule }.facts()
    }

    /// ADS-004, TRC-011 and RFC 5892 Appendix A: each rule's keyword, label,
    /// code point and cites (DOM-056).
    #[test]
    fn dom_056_the_facts_of_each_domain_name_rule() {
        const S54: &str = "RFC 5891 §5.4";
        const LENGTH: &[&str] = &["RFC 1035 §2.3.4"];
        let cases: [(LabelRule, &str, Option<u32>, &[&str]); 15] = [
            (
                LabelRule::ALabel,
                "a_label",
                None,
                &["RFC 5891 §5.3", "RFC 5890 §2.3.2.1", "RFC 3492 §6.2"],
            ),
            (LabelRule::Label(Broken::NotNfc), "not_nfc", None, &[S54]),
            (LabelRule::Label(Broken::Hyphens34), "hyphens_3_4", None, &[S54]),
            (
                LabelRule::Label(Broken::LeadingCombiningMark('\u{301}')),
                "leading_combining_mark",
                Some(0x301),
                &[S54],
            ),
            (
                LabelRule::Label(Broken::Disallowed('\u{2028}')),
                "disallowed",
                Some(0x2028),
                &[S54, "RFC 5892 §3"],
            ),
            (
                LabelRule::Label(Broken::Unassigned('\u{378}')),
                "unassigned",
                Some(0x378),
                &[S54, "RFC 5892 §2.10"],
            ),
            (
                LabelRule::Label(Broken::ContextJ('\u{200c}')),
                "contextj",
                Some(0x200c),
                &[S54, "RFC 5892 Appendix A.1"],
            ),
            (
                LabelRule::Label(Broken::ContextJ('\u{200d}')),
                "contextj",
                Some(0x200d),
                &[S54, "RFC 5892 Appendix A.2"],
            ),
            (
                LabelRule::Label(Broken::ContextO('\u{b7}')),
                "contexto",
                Some(0xb7),
                &[S54, "RFC 5892 Appendix A.3"],
            ),
            (
                LabelRule::Label(Broken::ContextO('\u{375}')),
                "contexto",
                Some(0x375),
                &[S54, "RFC 5892 Appendix A.4"],
            ),
            (
                LabelRule::Label(Broken::ContextO('\u{5f4}')),
                "contexto",
                Some(0x5f4),
                &[S54, "RFC 5892 Appendix A.6"],
            ),
            (
                LabelRule::Label(Broken::ContextO('\u{660}')),
                "contexto",
                Some(0x660),
                &[S54, "RFC 5892 Appendix A.8"],
            ),
            (
                LabelRule::Label(Broken::Bidi),
                "bidi",
                None,
                &[S54, "RFC 5893 §2"],
            ),
            (LabelRule::EmptyLabel, "empty_label", None, LENGTH),
            (LabelRule::LabelLength, "label_length", None, LENGTH),
        ];
        for (rule, keyword, code_point, cites) in cases {
            let expected = RuleFacts {
                keyword,
                label: Some(2),
                code_point,
                cites,
            };
            assert_eq!(facts(rule), expected, "{keyword}");
        }
        let whole = RuleFacts {
            keyword: "name_length",
            label: None,
            code_point: None,
            cites: &["RFC 1035 §2.3.4", "RFC 1035 §3.1"],
        };
        assert_eq!(NoLookupForm::NameLength.facts(), whole);
    }
}
