//! The facts that a trace step gives for a domain name without a lookup form:
//! the keyword of the rule it broke, the label, the code point and the cites
//! of [Domain name rules](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#domain-name-rules)
//! (ADS-004, TRC-011).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the SPF evaluation comes in a later change")
)]

use super::label::Broken;
use super::lookup::{LabelRule, NoLookupForm};
use crate::Value;
use crate::trace::wide;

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

impl RuleFacts {
    /// Appends the parameters `rule`, `label` and `code_point` that a step
    /// gives for these facts.
    pub(crate) fn push_params(&self, params: &mut Vec<(&'static str, Value)>) {
        params.push(("rule", Value::Keyword(self.keyword.to_owned())));
        if let Some(label) = self.label {
            params.push(("label", Value::Count(wide(label))));
        }
        if let Some(code_point) = self.code_point {
            params.push(("code_point", Value::Count(u64::from(code_point))));
        }
    }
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
        '\u{6f0}'..='\u{6f9}' => &[U_LABEL, "RFC 5892 Appendix A.9"],
        // RFC 5892 §2.6 lists no other CONTEXTJ or CONTEXTO code point, and
        // a code point without a rule of its own cites only §5.4.
        _ => &[U_LABEL],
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
        let mark = Broken::LeadingCombiningMark('\u{301}');
        check(
            LabelRule::Label(mark),
            "leading_combining_mark",
            Some(0x301),
            &[S54],
        );
        let disallowed = Broken::Disallowed('\u{2028}');
        check(
            LabelRule::Label(disallowed),
            "disallowed",
            Some(0x2028),
            &[S54, "RFC 5892 §3"],
        );
        let unassigned = Broken::Unassigned('\u{378}');
        check(
            LabelRule::Label(unassigned),
            "unassigned",
            Some(0x378),
            &[S54, "RFC 5892 §2.10"],
        );
        let contexts = [
            (0x200c, "A.1"),
            (0x200d, "A.2"),
            (0xb7, "A.3"),
            (0x375, "A.4"),
            (0x5f3, "A.5"),
            (0x5f4, "A.6"),
            (0x30fb, "A.7"),
            (0x660, "A.8"),
            (0x669, "A.8"),
            (0x6f1, "A.9"),
        ];
        for (value, appendix) in contexts {
            let character = char::from_u32(value).unwrap();
            let (broken, keyword) = if matches!(value, 0x200c..=0x200d) {
                (Broken::ContextJ(character), "contextj")
            } else {
                (Broken::ContextO(character), "contexto")
            };
            let cite = format!("RFC 5892 Appendix {appendix}");
            check(
                LabelRule::Label(broken),
                keyword,
                Some(value),
                &[S54, &cite],
            );
        }
        // U+0041 has no rule of its own.
        let other = Broken::ContextO('A');
        check(LabelRule::Label(other), "contexto", Some(0x41), &[S54]);
    }
}
