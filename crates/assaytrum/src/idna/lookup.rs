//! The lookup form of a domain name (ADS-002 to ADS-004): each U-label becomes an A-label
//! through the lookup protocol of RFC 5891 §5, each A-label is checked and lowercased (§5.3),
//! other ASCII labels stay as written (ADR 0014), and the labels and the name must fit RFC 1035
//! §2.3.4. The domain name rules of the trace codes give the order of the checks.

use super::label::{Broken, check, check_bidi, is_rtl};
use super::punycode::{decode, encode};

/// The most octets in a label (RFC 1035 §2.3.4).
const LABEL_OCTETS: usize = 63;

/// The most octets of a name on the wire: its labels, a length octet before each, and the root
/// (RFC 1035 §2.3.4 and §3.1).
const NAME_OCTETS: usize = 255;

/// The ACE prefix of an A-label (RFC 5890 §2.3.2.1).
const ACE_PREFIX: &str = "xn--";

/// Why a domain name has no lookup form: the first rule of the domain name rules that it breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoLookupForm {
    /// A label broke `rule`. `label` counts from 1 at the left.
    Label { label: usize, rule: LabelRule },
    /// `name_length`: the whole name takes more than 255 octets on the wire.
    NameLength,
}

/// A rule that one label of a domain name breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LabelRule {
    /// `a_label`: it begins with `xn--` but isn't an A-label (RFC 5891 §5.3).
    ALabel,
    /// One of the rules from `not_nfc` to `bidi` (RFC 5891 §5.4).
    Label(Broken),
    /// `empty_label`: it is empty, other than the root after a final dot.
    EmptyLabel,
    /// `label_length`: its lookup form has more than 63 octets.
    LabelLength,
}

/// A label as the lookup form reads it.
#[derive(Debug)]
enum Form<'a> {
    /// ASCII with no `xn--` prefix, which stays as written (ADR 0014).
    Ascii(&'a str),
    /// A putative U-label: it holds a non-ASCII code point.
    Unicode(Vec<char>),
    /// A label with the `xn--` prefix in any case, lowercased, and its decoded code points, or
    /// `None` when it isn't an A-label.
    Ace(String, Option<Vec<char>>),
    /// A label with the `xn--` prefix and more than 63 octets, which isn't decoded and so makes
    /// no RTL label.
    AceTooLong,
}

/// The lookup form of `domain`, or the first rule that it breaks.
pub(crate) fn lookup_form(domain: &str) -> Result<String, NoLookupForm> {
    // The root after a final dot is no label (RFC 1035 §3.1), and the lookup form keeps the dot.
    // A name that is only the root has no label at all.
    if domain == "." {
        return Ok(domain.to_owned());
    }
    let (name, rooted) = match domain.strip_suffix('.') {
        Some(name) => (name, true),
        None => (domain, false),
    };
    let mut forms = Vec::new();
    for label in name.split('.') {
        forms.push(form(label));
    }
    // A Bidi domain name has an RTL label, and only labels with a non-ASCII code point can be
    // RTL (RFC 5893 §1.4).
    let mut bidi = false;
    for form in &forms {
        if let Form::Unicode(chars) | Form::Ace(_, Some(chars)) = form {
            bidi |= is_rtl(chars);
        }
    }
    let mut lookup = String::with_capacity(domain.len());
    for (index, form) in forms.iter().enumerate() {
        if index > 0 {
            lookup.push('.');
        }
        match label_lookup(form, bidi) {
            Ok(part) => lookup.push_str(&part),
            Err(rule) => {
                let label = index + 1;
                return Err(NoLookupForm::Label { label, rule });
            }
        }
    }
    // Each dot stands for the length octet of the label after it, and the first label's length
    // octet and the root add two.
    if lookup.len() + 2 > NAME_OCTETS {
        return Err(NoLookupForm::NameLength);
    }
    if rooted {
        lookup.push('.');
    }
    Ok(lookup)
}

/// `name` with each A-label as the U-label that it encodes (RFC 5891 §5.3), and its other labels
/// as written. `None` when a label begins with `xn--` and isn't an A-label.
pub(crate) fn unicode_form(name: &str) -> Option<String> {
    let mut unicode = String::with_capacity(name.len());
    for (index, label) in name.split('.').enumerate() {
        if index > 0 {
            unicode.push('.');
        }
        match form(label) {
            Form::Ascii(_) | Form::Unicode(_) => unicode.push_str(label),
            Form::Ace(_, Some(chars)) if u_label_rules(&chars, is_rtl(&chars)).is_ok() => {
                for character in chars {
                    unicode.push(character);
                }
            }
            Form::Ace(..) | Form::AceTooLong => return None,
        }
    }
    Some(unicode)
}

/// How the lookup form reads `label`. An `xn--` label of 63 octets or fewer is decoded (RFC 5891
/// §5.3, RFC 5890 §2.3.2.1).
fn form(label: &str) -> Form<'_> {
    let prefixed = match label.get(..ACE_PREFIX.len()) {
        Some(start) => start.eq_ignore_ascii_case(ACE_PREFIX),
        None => false,
    };
    if !prefixed {
        if label.is_ascii() {
            return Form::Ascii(label);
        }
        return Form::Unicode(label.chars().collect());
    }
    if label.len() > LABEL_OCTETS {
        return Form::AceTooLong;
    }
    let lowered = label.to_ascii_lowercase();
    let decoded = a_label(&lowered);
    Form::Ace(lowered, decoded)
}

/// The code points of the lowercased `xn--` label `lowered`, if it is an A-label: its Punycode
/// decodes to a string with a non-ASCII code point that encodes back to the same Punycode.
fn a_label(lowered: &str) -> Option<Vec<char>> {
    let punycode = lowered.get(ACE_PREFIX.len()..)?;
    let decoded = decode(punycode.as_bytes()).ok()?;
    let mut non_ascii = false;
    for character in &decoded {
        non_ascii |= !character.is_ascii();
    }
    let mut encoded = Vec::new();
    encode(&decoded, &mut encoded).ok()?;
    if non_ascii && encoded == punycode.as_bytes() {
        Some(decoded)
    } else {
        None
    }
}

/// The lookup form of one label, or the first rule it breaks, in the order of the domain name
/// rules. `bidi` tells whether the name is a Bidi domain name.
fn label_lookup(form: &Form<'_>, bidi: bool) -> Result<String, LabelRule> {
    match form {
        Form::Ascii(label) => {
            if label.is_empty() {
                return Err(LabelRule::EmptyLabel);
            }
            if label.len() > LABEL_OCTETS {
                return Err(LabelRule::LabelLength);
            }
            Ok((*label).to_owned())
        }
        Form::Unicode(chars) => {
            u_label_rules(chars, bidi)?;
            // Punycode writes at least one octet for each code point and the prefix adds four,
            // so a label of more code points can't fit, and isn't encoded.
            if chars.len() > LABEL_OCTETS - ACE_PREFIX.len() {
                return Err(LabelRule::LabelLength);
            }
            // With 59 code points or fewer, no delta passes 32 bits, so the encoder doesn't
            // overflow (RFC 3492 §6.4).
            let mut encoded = Vec::new();
            if encode(chars, &mut encoded).is_err()
                || ACE_PREFIX.len() + encoded.len() > LABEL_OCTETS
            {
                return Err(LabelRule::LabelLength);
            }
            let mut lookup = String::from(ACE_PREFIX);
            for octet in encoded {
                lookup.push(char::from(octet));
            }
            Ok(lookup)
        }
        Form::AceTooLong => Err(LabelRule::LabelLength),
        Form::Ace(lowered, decoded) => {
            let Some(chars) = decoded else {
                return Err(LabelRule::ALabel);
            };
            u_label_rules(chars, bidi)?;
            Ok(lowered.clone())
        }
    }
}

/// The rules from `not_nfc` to `bidi` on a putative U-label, the last only in a Bidi domain name.
fn u_label_rules(chars: &[char], bidi: bool) -> Result<(), LabelRule> {
    if let Err(broken) = check(chars) {
        return Err(LabelRule::Label(broken));
    }
    if bidi && let Err(broken) = check_bidi(chars) {
        return Err(LabelRule::Label(broken));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{LabelRule, NoLookupForm, lookup_form};
    use crate::idna::label::Broken;

    /// The failure of label `label` for `rule` of the label rules.
    fn broken(label: usize, rule: Broken) -> Result<String, NoLookupForm> {
        let rule = LabelRule::Label(rule);
        Err(NoLookupForm::Label { label, rule })
    }

    /// RFC 5891 §5.4 and §5.5, RFC 3492, ADR 0012 and ADR 0055: lookup forms and the rule that a
    /// name without one breaks first (DOM-001 to DOM-008, DOM-018 to DOM-024).
    #[test]
    fn dom_001_to_024_the_lookup_form_of_a_name() {
        let cases = [
            ("void.test", Ok("void.test".to_owned())),
            ("例え.test", Ok("xn--r8jz45g.test".to_owned())),
            ("bücher.test", Ok("xn--bcher-kva.test".to_owned())),
            ("Bücher.test", broken(1, Broken::Disallowed('B'))),
            ("bu\u{308}cher.test", broken(1, Broken::NotNfc)),
            (
                "\u{308}a.test",
                broken(1, Broken::LeadingCombiningMark('\u{308}')),
            ),
            ("xn--ls8h.test", broken(1, Broken::Disallowed('\u{1F4A9}'))),
            ("a\u{5E9}.test", broken(1, Broken::Bidi)),
            ("ab--ü.test", broken(1, Broken::Hyphens34)),
            ("a\u{378}.test", broken(1, Broken::Unassigned('\u{378}'))),
            ("a\u{200C}b.test", broken(1, Broken::ContextJ('\u{200C}'))),
            ("a\u{B7}b.test", broken(1, Broken::ContextO('\u{B7}'))),
            ("l\u{B7}l.test", Ok("xn--ll-0ea.test".to_owned())),
            ("a\u{30FB}b.test", broken(1, Broken::ContextO('\u{30FB}'))),
        ];
        for (domain, expected) in cases {
            assert_eq!(lookup_form(domain), expected, "{domain:?}");
        }
        let a_label = Err(NoLookupForm::Label {
            label: 1,
            rule: LabelRule::ALabel,
        });
        assert_eq!(lookup_form("xn--abc-.test"), a_label);
        let empty = Err(NoLookupForm::Label {
            label: 2,
            rule: LabelRule::EmptyLabel,
        });
        assert_eq!(lookup_form("ü..test"), empty);
        let long = format!("{}test", "ü.".repeat(128));
        assert_eq!(lookup_form(&long), Err(NoLookupForm::NameLength));
    }

    /// RFC 1035 §2.3.4 and §3.1: a name takes its text and two more octets on the wire, with or
    /// without the final dot, so 253 characters fit and 254 don't. The root alone has no label.
    #[test]
    fn dom_053_a_name_fits_in_255_octets_on_the_wire() {
        let label = "a".repeat(61);
        let fits = format!("{label}.{label}.{label}.{label}.{}", "a".repeat(5));
        assert_eq!(fits.len(), 253);
        assert_eq!(lookup_form(&fits), Ok(fits.clone()));
        let rooted = format!("{fits}.");
        assert_eq!(lookup_form(&rooted), Ok(rooted.clone()));
        let over = format!("{fits}a");
        assert_eq!(lookup_form(&over), Err(NoLookupForm::NameLength));
        assert_eq!(lookup_form("."), Ok(".".to_owned()));
    }

    /// RFC 5891 §5.3 and RFC 1035 §3.1: an A-label is lowercased, and the root after a final dot
    /// stays in the lookup form.
    #[test]
    fn dom_051_an_a_label_is_lowercased_and_the_root_dot_stays() {
        let lookup = lookup_form("XN--BCHER-KVA.Test.").unwrap();
        assert_eq!(lookup, "xn--bcher-kva.Test.");
    }

    /// RFC 1035 §2.3.4 and ADR 0064: a label whose lookup form would pass 63 octets breaks
    /// `label_length`; a long `xn--` label isn't decoded, and a long U-label isn't encoded.
    #[test]
    fn dom_052_a_label_over_63_octets_breaks_label_length() {
        let length = Err(NoLookupForm::Label {
            label: 1,
            rule: LabelRule::LabelLength,
        });
        let ascii = format!("{}.test", "a".repeat(64));
        assert_eq!(lookup_form(&ascii), length);
        let unicode = format!("{}.test", "ü".repeat(60));
        assert_eq!(lookup_form(&unicode), length);
        let ace = format!("xn--{}.test", "a".repeat(60));
        assert_eq!(lookup_form(&ace), length);
        // Decoding or encoding labels this long would take 10^10 steps.
        let huge_ace = format!("xn--{}.test", "a".repeat(100_000));
        assert_eq!(lookup_form(&huge_ace), length);
        let huge_unicode = format!("{}.test", "ü".repeat(100_000));
        assert_eq!(lookup_form(&huge_unicode), length);
        let fits = format!("{}.test", "a".repeat(63));
        assert_eq!(lookup_form(&fits), Ok(fits.clone()));
        // A long xn-- label isn't decoded, so it makes no RTL label, and `ü-` breaks no Bidi
        // Rule before it.
        let ltr = format!("ü-.xn--{}.test", "a".repeat(60));
        let second = Err(NoLookupForm::Label {
            label: 2,
            rule: LabelRule::LabelLength,
        });
        assert_eq!(lookup_form(&ltr), second);
    }
}
