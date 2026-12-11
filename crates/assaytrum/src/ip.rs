//! The IPv4 and IPv6 text forms of address literals (RFC 5321 §4.1.3) and of the SPF `ip4` and
//! `ip6` terms (RFC 7208 §5.6, with RFC 4291 §2.2).

#![cfg_attr(
    not(any(test, feature = "fuzzing")),
    expect(dead_code, reason = "the address and SPF parsers come later")
)]

use std::net::{Ipv4Addr, Ipv6Addr};

/// The grammar that reads the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Grammar {
    /// The address literals of RFC 5321 §4.1.3: each number of a dotted quad is an `Snum` of
    /// one to three digits, and `::` stands for at least two groups of zeros.
    Smtp,
    /// The `ip4` and `ip6` terms of SPF: each number of an `ip4` dotted quad is a `qnum` without
    /// leading zeros (RFC 7208 §5.6), and in `ip6` `::` stands for at least one group (RFC 4291
    /// §2.2).
    Spf,
}

/// A rule of the text forms that the text broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IpRule {
    /// A number of a dotted quad, `Snum` or `qnum` by the grammar.
    Number,
    /// A dotted quad that hasn't four numbers.
    Ipv4,
    /// A group of an IPv6 address that isn't one to four hexadecimal digits (`IPv6-hex`).
    Group,
    /// An IPv6 address with the wrong number of groups, or `::` more than once.
    Ipv6,
}

/// Why a text isn't an address: the rule it broke, and where.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IpError {
    /// The rule.
    pub(crate) rule: IpRule,
    /// The offset in the text of the number or group that broke the rule, of the field where
    /// `::` appears again or a ninth group begins, or the end of the text for too few groups.
    pub(crate) at: usize,
}

/// The IPv4 address that `text` writes as a dotted quad.
pub(crate) fn ipv4(text: &[u8], grammar: Grammar) -> Result<Ipv4Addr, IpError> {
    let octets = quad(text, 0, grammar)?;
    Ok(Ipv4Addr::from(octets))
}

/// The IPv6 address that `text` writes: groups of hexadecimal digits between colons, `::` at
/// most once for a run of zero groups, and perhaps a dotted quad for the last 32 bits. The
/// numbers of that dotted quad are decimal values up to 255 of one to three digits in both
/// grammars: RFC 4291 §2.2 asks for the standard IPv4 representation, and RFC 7208 §5.6 keeps
/// `qnum` for `ip4`.
pub(crate) fn ipv6(text: &[u8], grammar: Grammar) -> Result<Ipv6Addr, IpError> {
    let (head, tail) = match double_colon(text, 0) {
        Some(at) => {
            if let Some(again) = double_colon(text, at + 2) {
                return Err(error(IpRule::Ipv6, again));
            }
            let (Some(head), Some(tail)) = (text.get(..at), text.get(at + 2..)) else {
                return Err(error(IpRule::Ipv6, at));
            };
            (head, Some((tail, at + 2)))
        }
        None => (text, None),
    };
    let head = groups(head, 0, tail.is_none())?;
    let tail = match tail {
        Some((part, at)) => Some(groups(part, at, true)?),
        None => None,
    };
    let mut address = [0_u16; 8];
    match tail {
        None => {
            if head.len() != 8 {
                return Err(error(IpRule::Ipv6, text.len()));
            }
            address.copy_from_slice(&head);
        }
        Some(tail) => {
            // `::` stands for at least two groups in RFC 5321 and at least one in RFC 4291.
            let least = match grammar {
                Grammar::Smtp => 2,
                Grammar::Spf => 1,
            };
            if head.len() + tail.len() + least > 8 {
                return Err(error(IpRule::Ipv6, text.len()));
            }
            for (slot, group) in address.iter_mut().zip(&head) {
                *slot = *group;
            }
            for (slot, group) in address.iter_mut().rev().zip(tail.iter().rev()) {
                *slot = *group;
            }
        }
    }
    Ok(Ipv6Addr::from(address))
}

/// The groups of `part`, which starts at offset `at` of the text. Its last field may be a dotted
/// quad, which gives two groups, when `quad_last` holds. A ninth group stops the reading, since
/// no address has one.
fn groups(part: &[u8], at: usize, quad_last: bool) -> Result<Vec<u16>, IpError> {
    let mut groups = Vec::with_capacity(8);
    if part.is_empty() {
        return Ok(groups);
    }
    let mut start = 0;
    loop {
        let end = match colon(part, start) {
            Some(end) => end,
            None => part.len(),
        };
        let Some(field) = part.get(start..end) else {
            return Err(error(IpRule::Group, at + start));
        };
        let last = end == part.len();
        if groups.len() >= 8 {
            return Err(error(IpRule::Ipv6, at + start));
        }
        if last && quad_last && field.contains(&b'.') {
            let [first, second, third, fourth] = quad(field, at + start, Grammar::Smtp)?;
            groups.push(u16::from_be_bytes([first, second]));
            groups.push(u16::from_be_bytes([third, fourth]));
        } else {
            groups.push(group(field, at + start)?);
        }
        if last {
            return Ok(groups);
        }
        start = end + 1;
    }
}

/// The value of a group of one to four hexadecimal digits at offset `at` (`IPv6-hex`).
fn group(field: &[u8], at: usize) -> Result<u16, IpError> {
    if field.is_empty() || field.len() > 4 {
        return Err(error(IpRule::Group, at));
    }
    let mut value: u32 = 0;
    for octet in field {
        let Some(digit) = char::from(*octet).to_digit(16) else {
            return Err(error(IpRule::Group, at));
        };
        value = value * 16 + digit;
    }
    // Four hexadecimal digits fit in 16 bits.
    match u16::try_from(value) {
        Ok(value) => Ok(value),
        Err(_) => Err(error(IpRule::Group, at)),
    }
}

/// The four numbers of the dotted quad `text`, which starts at offset `at`.
fn quad(text: &[u8], at: usize, grammar: Grammar) -> Result<[u8; 4], IpError> {
    let mut octets = [0_u8; 4];
    let mut start = 0;
    for (index, octet) in octets.iter_mut().enumerate() {
        let end = match dot(text, start) {
            Some(end) if index < 3 => end,
            Some(end) => return Err(error(IpRule::Ipv4, at + end)),
            None if index == 3 => text.len(),
            None => return Err(error(IpRule::Ipv4, at + text.len())),
        };
        let Some(field) = text.get(start..end) else {
            return Err(error(IpRule::Number, at + start));
        };
        *octet = number(field, at + start, grammar)?;
        start = end + 1;
    }
    Ok(octets)
}

/// The value of one number of a dotted quad at offset `at`: an `Snum` of one to three digits
/// up to 255 (RFC 5321 §4.1.3), or a `qnum` of the same values without leading zeros
/// (RFC 7208 §5.6).
fn number(field: &[u8], at: usize, grammar: Grammar) -> Result<u8, IpError> {
    let leading_zero = field.len() > 1 && field.first() == Some(&b'0');
    if field.is_empty() || field.len() > 3 || (grammar == Grammar::Spf && leading_zero) {
        return Err(error(IpRule::Number, at));
    }
    let mut value: u16 = 0;
    for octet in field {
        if !octet.is_ascii_digit() {
            return Err(error(IpRule::Number, at));
        }
        value = value * 10 + u16::from(octet - b'0');
    }
    match u8::try_from(value) {
        Ok(value) => Ok(value),
        Err(_) => Err(error(IpRule::Number, at)),
    }
}

/// The offset of the first `::` in `text` at or after `from`.
fn double_colon(text: &[u8], from: usize) -> Option<usize> {
    let mut index = from;
    while let Some(octet) = text.get(index) {
        if *octet == b':' && text.get(index + 1) == Some(&b':') {
            return Some(index);
        }
        index += 1;
    }
    None
}

/// The offset of the first colon in `part` at or after `from`.
fn colon(part: &[u8], from: usize) -> Option<usize> {
    find(part, from, b':')
}

/// The offset of the first dot in `text` at or after `from`.
fn dot(text: &[u8], from: usize) -> Option<usize> {
    find(text, from, b'.')
}

/// The offset of the first `wanted` in `text` at or after `from`.
fn find(text: &[u8], from: usize, wanted: u8) -> Option<usize> {
    let mut index = from;
    while let Some(octet) = text.get(index) {
        if *octet == wanted {
            return Some(index);
        }
        index += 1;
    }
    None
}

/// The error for `rule` at offset `at`.
fn error(rule: IpRule, at: usize) -> IpError {
    IpError { rule, at }
}

#[cfg(test)]
mod tests {
    use super::{Grammar, IpError, IpRule, ipv4, ipv6};
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// The error for `rule` at offset `at`.
    fn broke<T>(rule: IpRule, at: usize) -> Result<T, IpError> {
        Err(IpError { rule, at })
    }

    /// The IPv6 address `text`, written as Rust reads it.
    fn v6(text: &str) -> Ipv6Addr {
        text.parse().unwrap()
    }

    /// RFC 5321 §4.1.3: `Snum` allows leading zeros.
    #[test]
    fn ip_001_an_address_literal_reads_snum() {
        let address = Ipv4Addr::new(192, 0, 2, 1);
        assert_eq!(ipv4(b"192.0.2.1", Grammar::Smtp), Ok(address));
        assert_eq!(ipv4(b"192.0.2.01", Grammar::Smtp), Ok(address));
        assert_eq!(ipv4(b"192.0.2", Grammar::Smtp), broke(IpRule::Ipv4, 7));
        assert_eq!(
            ipv4(b"192.0.2.256", Grammar::Smtp),
            broke(IpRule::Number, 8)
        );
        assert_eq!(
            ipv4(b"192.0.2.1234", Grammar::Smtp),
            broke(IpRule::Number, 8)
        );
    }

    /// RFC 7208 §5.6: `qnum` has no leading zeros.
    #[test]
    fn ip_002_spf_reads_qnum() {
        let address = Ipv4Addr::new(192, 0, 2, 1);
        assert_eq!(ipv4(b"192.0.2.1", Grammar::Spf), Ok(address));
        assert_eq!(ipv4(b"192.0.2.01", Grammar::Spf), broke(IpRule::Number, 8));
    }

    /// RFC 5321 §4.1.3 and RFC 4291 §2.2: the forms both grammars read.
    #[test]
    fn ip_003_both_grammars_read_the_ipv6_forms() {
        let cases = [
            ("2001:db8::1", "2001:db8::1"),
            ("2001:db8::192.0.2.1", "2001:db8::c000:201"),
            ("::", "::"),
            ("::ffff:192.0.2.1", "::ffff:c000:201"),
            ("1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8"),
            ("1:2:3:4:5:6:192.0.2.1", "1:2:3:4:5:6:c000:201"),
        ];
        for (text, address) in cases {
            for grammar in [Grammar::Smtp, Grammar::Spf] {
                assert_eq!(ipv6(text.as_bytes(), grammar), Ok(v6(address)), "{text}");
            }
        }
    }

    /// RFC 5321 §4.1.3 and RFC 4291 §2.2: texts that neither grammar reads.
    #[test]
    fn ip_004_neither_grammar_reads_these() {
        let cases = [
            ("2001:db8::1::2", broke(IpRule::Ipv6, 11)),
            ("fe80::1%eth0", broke(IpRule::Group, 6)),
            (":1", broke(IpRule::Group, 0)),
            ("12345::", broke(IpRule::Group, 0)),
            ("1:2:3:4:5:6:7", broke(IpRule::Ipv6, 13)),
        ];
        for (text, expected) in cases {
            for grammar in [Grammar::Smtp, Grammar::Spf] {
                assert_eq!(ipv6(text.as_bytes(), grammar), expected, "{text}");
            }
        }
    }

    /// RFC 5321 §4.1.3 against RFC 4291 §2.2: `::` for a single group.
    #[test]
    fn ip_005_only_spf_lets_double_colon_stand_for_one_group() {
        let cases = [
            ("1:2:3:4:5:6:7::", "1:2:3:4:5:6:7:0"),
            ("1:2:3:4:5::192.0.2.1", "1:2:3:4:5:0:c000:201"),
        ];
        // The dotted quad of an IPv6 address may have leading zeros in both grammars.
        let zeros = Ok(v6("::ffff:c000:201"));
        assert_eq!(ipv6(b"::ffff:192.0.2.01", Grammar::Spf), zeros);
        assert_eq!(ipv6(b"::ffff:192.0.2.01", Grammar::Smtp), zeros);
        // A ninth group stops the reading where it begins.
        let long = "1:".repeat(10_000) + "1";
        assert_eq!(ipv6(long.as_bytes(), Grammar::Spf), broke(IpRule::Ipv6, 16));
        for (text, address) in cases {
            assert_eq!(
                ipv6(text.as_bytes(), Grammar::Spf),
                Ok(v6(address)),
                "{text}"
            );
            let end = text.len();
            assert_eq!(
                ipv6(text.as_bytes(), Grammar::Smtp),
                broke(IpRule::Ipv6, end)
            );
        }
    }
}
