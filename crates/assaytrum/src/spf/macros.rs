//! SPF macros (RFC 7208 §7): the grammar of `macro-string`, `domain-spec` and
//! `explain-string` (§7.1), their expansion (§7.3), and the checks of a target name after it
//! (§7.3, REC-015).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the SPF evaluation comes later")
)]

use super::record::{RecordError, Rule};
use core::net::IpAddr;
use std::borrow::Cow;

/// Where a macro string stands, which decides what it may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place {
    /// The argument of a term: no spaces, and no `c`, `r` or `t` ([ADR 0021]).
    ///
    /// [ADR 0021]: https://github.com/photom/assaytrum/blob/main/docs/adr/0021-spf-reads-v-spf1-without-regard-to-case-and-allows-c-r-and-t-only-in-explanations.md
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
                index = check_expand(text, index, at, place)?;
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
fn check_expand(text: &[u8], start: usize, at: usize, place: Place) -> Result<usize, RecordError> {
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

/// The values that macros expand to (RFC 7208 §7.3).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Values<'a> {
    /// The local part of `<sender>`, as written (ADS-023, ADR 0015).
    pub(crate) local: &'a [u8],
    /// The domain of `<sender>`.
    pub(crate) sender_domain: &'a [u8],
    /// The current `<domain>`.
    pub(crate) domain: &'a [u8],
    /// `<ip>`, the client's address. An IPv4-mapped IPv6 address expands as the IPv4 address
    /// it holds (RFC 7208 §5).
    pub(crate) client: IpAddr,
    /// The HELO name.
    pub(crate) helo: &'a [u8],
    /// A validated name for the client, for `p`. Without one, `p` is `unknown`.
    pub(crate) validated: Option<&'a str>,
    /// The receiving host, for `r`. Without one, `r` is `unknown` (§7.3).
    pub(crate) receiver: Option<&'a [u8]>,
    /// The verification time in seconds since 1970, for `t` (TIM-001).
    pub(crate) time: u64,
}

/// Why a target name can't be looked up after expansion (REC-015, ADS-004). Each holds the
/// number of the label, from 1, in the name after the cut to 253 characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NameProblem {
    /// An empty label, other than the root after a final dot.
    EmptyLabel(usize),
    /// A label of more than 63 octets.
    LongLabel(usize),
}

/// The expansion of `text`, which [`macro_string`] has accepted for its place (§7.3). It
/// doesn't check the grammar again: the letters that a place allows and the zero
/// transformer are the grammar's to refuse. `None` for text that isn't a macro string.
pub(crate) fn expand(text: &[u8], values: &Values<'_>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut index = 0;
    while let Some(&octet) = text.get(index) {
        if octet != b'%' {
            out.push(octet);
            index += 1;
            continue;
        }
        match text.get(index + 1) {
            Some(b'%') => out.push(b'%'),
            Some(b'_') => out.push(b' '),
            Some(b'-') => out.extend_from_slice(b"%20"),
            Some(b'{') => {
                index = expand_one(text, index + 2, values, &mut out)?;
                continue;
            }
            _ => return None,
        }
        index += 2;
    }
    Some(out)
}

/// Expands the macro whose letter is at `start` into `out`, and gives the offset after its
/// `}` (§7.3).
fn expand_one(text: &[u8], start: usize, values: &Values<'_>, out: &mut Vec<u8>) -> Option<usize> {
    let letter = *text.get(start)?;
    let value = value(letter.to_ascii_lowercase(), values)?;
    let mut index = start + 1;
    let digits_at = index;
    let mut keep: usize = 0;
    while let Some(digit) = text.get(index)
        && digit.is_ascii_digit()
    {
        // A transformer too large to hold keeps every part (SPR-045).
        keep = keep
            .saturating_mul(10)
            .saturating_add(usize::from(digit - b'0'));
        index += 1;
    }
    let keep = if index > digits_at { Some(keep) } else { None };
    let reverse = matches!(text.get(index), Some(b'r' | b'R'));
    if reverse {
        index += 1;
    }
    let delimiters_at = index;
    while matches!(
        text.get(index),
        Some(b'.' | b'-' | b'+' | b',' | b'/' | b'_' | b'=')
    ) {
        index += 1;
    }
    let delimiters = text.get(delimiters_at..index)?;
    if text.get(index) != Some(&b'}') {
        return None;
    }
    let transformed = transform(&value, delimiters, reverse, keep);
    if letter.is_ascii_uppercase() {
        escape(&transformed, out);
    } else {
        out.extend_from_slice(&transformed);
    }
    Some(index + 1)
}

/// The value of the macro `letter`, in lowercase (§7.3). It borrows what `values` holds.
fn value<'a>(letter: u8, values: &Values<'a>) -> Option<Cow<'a, [u8]>> {
    let unknown: &[u8] = b"unknown";
    let client = values.client.to_canonical();
    let value = match letter {
        b's' => Cow::Owned([values.local, b"@", values.sender_domain].concat()),
        b'l' => Cow::Borrowed(values.local),
        b'o' => Cow::Borrowed(values.sender_domain),
        b'd' => Cow::Borrowed(values.domain),
        b'i' => Cow::Owned(dotted(client)),
        b'p' => match values.validated {
            Some(name) => Cow::Borrowed(name.as_bytes()),
            None => Cow::Borrowed(unknown),
        },
        b'v' => match client {
            IpAddr::V4(_) => Cow::Borrowed(b"in-addr".as_slice()),
            IpAddr::V6(_) => Cow::Borrowed(b"ip6".as_slice()),
        },
        b'h' => Cow::Borrowed(values.helo),
        // RFC 5952 §4 for IPv6, one of the forms §7.3 allows (REC-014).
        b'c' => Cow::Owned(client.to_string().into_bytes()),
        b'r' => match values.receiver {
            Some(host) => Cow::Borrowed(host),
            None => Cow::Borrowed(unknown),
        },
        b't' => Cow::Owned(values.time.to_string().into_bytes()),
        _ => return None,
    };
    Some(value)
}

/// The client address for `i`: an IPv4 address in dotted form, and an IPv6 address as its 32
/// hexadecimal nibbles separated by dots (§7.3).
fn dotted(client: IpAddr) -> Vec<u8> {
    let IpAddr::V6(address) = client else {
        return client.to_string().into_bytes();
    };
    let hex = b"0123456789abcdef";
    let mut out = Vec::new();
    for octet in address.octets() {
        for nibble in [octet >> 4, octet & 0x0f] {
            if !out.is_empty() {
                out.push(b'.');
            }
            if let Some(digit) = hex.get(usize::from(nibble)) {
                out.push(*digit);
            }
        }
    }
    out
}

/// `value` split at `delimiters` (a dot when there are none), reversed for `r`, cut to the
/// rightmost `keep` parts, and joined with dots (§7.3).
fn transform(value: &[u8], delimiters: &[u8], reverse: bool, keep: Option<usize>) -> Vec<u8> {
    let mut parts: Vec<&[u8]> = Vec::new();
    let mut start = 0;
    for (index, octet) in value.iter().enumerate() {
        let splits = if delimiters.is_empty() {
            *octet == b'.'
        } else {
            delimiters.contains(octet)
        };
        if splits && let Some(part) = value.get(start..index) {
            parts.push(part);
            start = index + 1;
        }
    }
    if let Some(part) = value.get(start..) {
        parts.push(part);
    }
    if reverse {
        parts.reverse();
    }
    let skip = match keep {
        Some(count) if count < parts.len() => parts.len() - count,
        _ => 0,
    };
    let mut out = Vec::new();
    let Some(kept) = parts.get(skip..) else {
        return out;
    };
    for part in kept {
        if !out.is_empty() {
            out.push(b'.');
        }
        out.extend_from_slice(part);
    }
    out
}

/// Appends `text` URL-escaped into `out`: each octet outside the unreserved set of RFC 3986
/// §2.3 becomes `%` and two uppercase hexadecimal digits (§7.3).
fn escape(text: &[u8], out: &mut Vec<u8>) {
    let hex = b"0123456789ABCDEF";
    for octet in text {
        if octet.is_ascii_alphanumeric() || matches!(octet, b'-' | b'.' | b'_' | b'~') {
            out.push(*octet);
            continue;
        }
        out.push(b'%');
        for nibble in [octet >> 4, octet & 0x0f] {
            if let Some(digit) = hex.get(usize::from(nibble)) {
                out.push(*digit);
            }
        }
    }
}

/// The name that `expanded` gives for a DNS question: cut from the left, by whole labels, to
/// 253 characters, not counting a final dot for the root (§7.3), then checked against ADS-004
/// (REC-015). A cut stops before it would leave only the root.
pub(crate) fn target(expanded: &[u8]) -> Result<&[u8], NameProblem> {
    let name = cut(expanded);
    let mut label = 1;
    let mut length = 0;
    for (index, octet) in name.iter().enumerate() {
        if *octet != b'.' {
            length += 1;
            continue;
        }
        if length == 0 {
            return Err(NameProblem::EmptyLabel(label));
        }
        if length > 63 {
            return Err(NameProblem::LongLabel(label));
        }
        // A dot at the end leaves the root, which is no empty label.
        if index + 1 < name.len() {
            label += 1;
        }
        length = 0;
    }
    if length > 63 {
        return Err(NameProblem::LongLabel(label));
    }
    if length == 0 && name.last() != Some(&b'.') {
        return Err(NameProblem::EmptyLabel(label));
    }
    Ok(name)
}

/// `expanded` cut from the left, by whole labels, to 253 characters, not
/// counting a final dot for the root (RFC 7208 §7.3, RES-015). The cut stops
/// before it would leave only the root.
pub(crate) fn cut(expanded: &[u8]) -> &[u8] {
    let mut name = expanded;
    while written_length(name) > 253 {
        let mut dot = None;
        for (index, octet) in name.iter().enumerate() {
            if *octet == b'.' {
                dot = Some(index);
                break;
            }
        }
        let Some(dot) = dot else {
            break;
        };
        let Some(rest) = name.get(dot + 1..) else {
            break;
        };
        if rest.is_empty() {
            break;
        }
        name = rest;
    }
    name
}

/// The length of `name` without a final dot for the root, as §7.3 counts it.
fn written_length(name: &[u8]) -> usize {
    match name.split_last() {
        Some((b'.', rest)) => rest.len(),
        _ => name.len(),
    }
}

/// The error of `rule` at `at`.
fn error(rule: Rule, at: usize) -> RecordError {
    RecordError { rule, at }
}

#[cfg(test)]
mod tests {
    use super::{
        NameProblem, Place, Values, domain_spec, expand, explain_string, macro_string, target,
    };
    use crate::spf::record::{RecordError, Rule};
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

    /// The values of the examples in RFC 7208 §7.4, with `email.void.test`, and the IPv4
    /// client.
    fn example() -> Values<'static> {
        Values {
            local: b"strong-bad",
            sender_domain: b"email.void.test",
            domain: b"email.void.test",
            client: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)),
            helo: b"mx.void.test",
            validated: None,
            receiver: None,
            time: 0,
        }
    }

    /// The expansion of `text` with `values`, as text.
    fn expanded(text: &str, values: &Values<'_>) -> String {
        String::from_utf8(expand(text.as_bytes(), values).unwrap()).unwrap()
    }

    /// SPF-005, REC-014, RFC 7208 §7.3 and §7.4.
    #[test]
    fn spr_055_the_macros_of_rfc_7208_section_7_4() {
        let values = example();
        let cases = [
            ("%{s}", "strong-bad@email.void.test"),
            ("%{o}", "email.void.test"),
            ("%{d}", "email.void.test"),
            ("%{d4}", "email.void.test"),
            ("%{d3}", "email.void.test"),
            ("%{d2}", "void.test"),
            ("%{d1}", "test"),
            ("%{dr}", "test.void.email"),
            ("%{d2r}", "void.email"),
            ("%{l}", "strong-bad"),
            ("%{l-}", "strong.bad"),
            ("%{lr}", "strong-bad"),
            ("%{lr-}", "bad.strong"),
            ("%{l1r-}", "strong"),
        ];
        for (text, want) in cases {
            assert_eq!(expanded(text, &values), want, "{text}");
        }
    }

    /// SPF-005, REC-014, RFC 7208 §7.3, §7.4, and RFC 3986 §2.3.
    #[test]
    fn spr_045_056_057_addresses_transformers_and_escapes() {
        let mut values = example();
        let text = "%{ir}.%{v}._spf.%{d2}";
        assert_eq!(expanded(text, &values), "3.2.0.192.in-addr._spf.void.test");
        assert_eq!(expanded("%{S}", &values), "strong-bad%40email.void.test");
        values.client = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let long = "%{i99999999999999999999r}.void.test";
        assert_eq!(expanded(long, &values), "1.2.0.192.void.test");
        values.client = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xcb01));
        let nibbles =
            "1.0.b.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6._spf.void.test";
        assert_eq!(expanded(text, &values), nibbles);
        assert_eq!(expanded("%%%_%-", &values), "% %20");
        // RFC 7208 §5: an IPv4-mapped client expands as IPv4.
        values.client = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 3).to_ipv6_mapped());
        assert_eq!(expanded(text, &values), "3.2.0.192.in-addr._spf.void.test");
    }

    /// REC-014, TIM-001, GEN-002, RFC 7208 §7.3 and RFC 5952 §4, for the expansion.
    #[test]
    fn spr_080_081_explanation_macros() {
        let mut values = example();
        values.client = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xcb01));
        values.time = 1_794_614_400;
        let text = "%{c} at %{t} via %{r}";
        assert_eq!(
            expanded(text, &values),
            "2001:db8::cb01 at 1794614400 via unknown"
        );
        values.receiver = Some(b"mx.void.test");
        assert_eq!(
            expanded(text, &values),
            "2001:db8::cb01 at 1794614400 via mx.void.test"
        );
        assert_eq!(expanded("%{p}", &values), "unknown");
        values.validated = Some("mx.email.void.test");
        assert_eq!(expanded("%{p}", &values), "mx.email.void.test");
    }

    /// DNS-008, REC-015, ADS-004 and RFC 7208 §7.3, for the name.
    #[test]
    fn res_015_and_spr_070_071_target_names() {
        let label = "a".repeat(61);
        let long = format!("{label}.{label}.{label}.{label}.{label}.void.test");
        assert_eq!(long.len(), 319);
        let kept = format!("{label}.{label}.{label}.void.test");
        assert_eq!(target(long.as_bytes()), Ok(kept.as_bytes()));
        assert_eq!(kept.len(), 195);
        assert_eq!(
            target(b"\"a..b\".void.test"),
            Err(NameProblem::EmptyLabel(2))
        );
        let wide = format!("{}.a.void.test", "a".repeat(64));
        assert_eq!(target(wide.as_bytes()), Err(NameProblem::LongLabel(1)));
        assert_eq!(
            target(b"mail.void.test."),
            Ok(b"mail.void.test.".as_slice())
        );
        assert_eq!(target(b".void.test"), Err(NameProblem::EmptyLabel(1)));
        assert_eq!(target(b""), Err(NameProblem::EmptyLabel(1)));
        // A final dot doesn't count toward the 253 characters.
        let fits = format!("{label}.{label}.{label}.{}.void.test.", "a".repeat(57));
        assert_eq!(fits.len(), 254);
        assert_eq!(target(fits.as_bytes()), Ok(fits.as_bytes()));
        let one = format!("{}.", "a".repeat(300));
        assert_eq!(target(one.as_bytes()), Err(NameProblem::LongLabel(1)));
    }
}
