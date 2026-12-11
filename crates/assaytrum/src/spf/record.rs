//! The SPF record (RFC 7208 §4.5, §4.6, §5 and §6): the choice of the SPF record among the TXT
//! records of a name, and its terms. The parser reads the whole record before any term runs
//! (REC-010).
//!
//! [`Record::parse`] checks the whole record: US-ASCII (§3.1), the separators, the qualifiers,
//! the mechanisms with their arguments, the modifiers with their values, and that `redirect`
//! and `exp` appear once. A syntax error anywhere refuses the whole record (§4.6). Each
//! `domain-spec` and modifier value stays a range, which holds the macro grammar of §7.1.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the SPF evaluation comes later")
)]

use super::macros::{self, Place};
use crate::ip::{self, Grammar, IpRule};
use core::net::{Ipv4Addr, Ipv6Addr};
use core::ops::Range;

/// The version that starts an SPF record (RFC 7208 §4.5).
const VERSION: &[u8] = b"v=spf1";

/// The SPF records among the TXT records of a name (RFC 7208 §4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Selection<'a> {
    /// No record begins with the version: the result is `none`.
    None,
    /// One record, the SPF record.
    One(&'a [u8]),
    /// More than one record begins with the version: the result is `permerror`.
    Many,
}

/// A qualifier, the result that a directive gives when its mechanism matches (RFC 7208
/// §4.6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Qualifier {
    /// `+`, or no qualifier.
    Pass,
    /// `-`.
    Fail,
    /// `~`.
    SoftFail,
    /// `?`.
    Neutral,
}

/// The name of a mechanism (RFC 7208 §5), without regard to ASCII case (§4.6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `all` (§5.1).
    All,
    /// `include` (§5.2).
    Include,
    /// `a` (§5.3).
    #[expect(
        clippy::min_ident_chars,
        reason = "RFC 7208 §5.3 names the mechanism a"
    )]
    A,
    /// `mx` (§5.4).
    Mx,
    /// `ptr` (§5.5).
    Ptr,
    /// `ip4` (§5.6).
    Ip4,
    /// `ip6` (§5.6).
    Ip6,
    /// `exists` (§5.7).
    Exists,
}

/// A mechanism with its arguments (RFC 7208 §5). A `domain-spec` is a range into the record.
/// A CIDR length that the record leaves out holds the default of §5.6: 32 for IPv4 and 128 for
/// IPv6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Mechanism {
    /// `all` (§5.1).
    All,
    /// `include` and its `domain-spec` (§5.2).
    Include(Range<usize>),
    /// `a`, with its `domain-spec` if it has one (§5.3).
    #[expect(
        clippy::min_ident_chars,
        reason = "RFC 7208 §5.3 names the mechanism a"
    )]
    A {
        /// The `domain-spec`.
        domain: Option<Range<usize>>,
        /// The IPv4 CIDR length.
        ip4: u8,
        /// The IPv6 CIDR length.
        ip6: u8,
    },
    /// `mx`, with its `domain-spec` if it has one (§5.4).
    Mx {
        /// The `domain-spec`.
        domain: Option<Range<usize>>,
        /// The IPv4 CIDR length.
        ip4: u8,
        /// The IPv6 CIDR length.
        ip6: u8,
    },
    /// `ptr`, with its `domain-spec` if it has one (§5.5).
    Ptr(Option<Range<usize>>),
    /// `ip4` and its network (§5.6).
    Ip4(Ipv4Addr, u8),
    /// `ip6` and its network (§5.6).
    Ip6(Ipv6Addr, u8),
    /// `exists` and its `domain-spec` (§5.7).
    Exists(Range<usize>),
}

/// A directive: a qualifier and a mechanism (RFC 7208 §4.6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Directive {
    /// The qualifier.
    pub(crate) qualifier: Qualifier,
    /// The mechanism.
    pub(crate) mechanism: Mechanism,
    /// The range of the term in the record.
    pub(crate) term: Range<usize>,
}

/// A modifier that assaytrum ignores (RFC 7208 §6), which the trace lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unknown {
    /// The range of its name.
    pub(crate) name: Range<usize>,
    /// The range of its value.
    pub(crate) value: Range<usize>,
}

/// An SPF record that parses (RFC 7208 §4.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Record {
    /// The directives, in record order.
    pub(crate) directives: Vec<Directive>,
    /// The `domain-spec` of `redirect=` (§6.1).
    pub(crate) redirect: Option<Range<usize>>,
    /// The `domain-spec` of `exp=` (§6.2).
    pub(crate) exp: Option<Range<usize>>,
    /// The modifiers assaytrum ignores, in record order.
    pub(crate) unknown: Vec<Unknown>,
}

/// The ABNF rule of RFC 7208 that a record broke, or the modifier that appears twice (§6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rule {
    /// `terms`: a byte between terms other than a space.
    Terms,
    /// `mechanism`: a term that is no mechanism, or a qualifier before a modifier.
    Mechanism,
    /// `name`: the name of a modifier.
    Name,
    /// The form of one mechanism, named by the mechanism: an argument it needs, or one it can't
    /// take.
    Form(&'static str),
    /// `qnum`: a number of an `ip4` network.
    Qnum,
    /// `ip4-network`.
    Ip4Network,
    /// `ip6-network`.
    Ip6Network,
    /// `ip4-cidr-length`.
    Ip4Cidr,
    /// `ip6-cidr-length`.
    Ip6Cidr,
    /// `US-ASCII`: a byte outside US-ASCII (§3.1).
    UsAscii,
    /// `macro-expand`: a `%` that starts no macro, or a macro that doesn't end with `}`.
    MacroExpand,
    /// `macro-letter`: a letter that isn't a macro, or `c`, `r` or `t` outside explanation
    /// text.
    MacroLetter,
    /// `transformers`: a digit transformer of zero.
    Transformers,
    /// `macro-literal`: a control byte in a macro string.
    MacroLiteral,
    /// `domain-end`: a `domain-spec` that ends in neither a dot and a top label nor a macro.
    DomainEnd,
    /// `toplabel`: a top label that isn't letters, digits and hyphens, is all digits, or starts
    /// or ends with a hyphen.
    Toplabel,
    /// `redirect` appears twice.
    Redirect,
    /// `exp` appears twice.
    Exp,
}

/// Why an SPF record doesn't parse: the rule and the offset of the first byte that broke it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecordError {
    /// The rule.
    pub(crate) rule: Rule,
    /// The offset in the record.
    pub(crate) at: usize,
}

impl Rule {
    /// The name of the rule, as the trace records it (`spf.parse`).
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Terms => "terms",
            Self::Mechanism => "mechanism",
            Self::Name => "name",
            Self::Form(name) => name,
            Self::Qnum => "qnum",
            Self::Ip4Network => "ip4-network",
            Self::Ip6Network => "ip6-network",
            Self::Ip4Cidr => "ip4-cidr-length",
            Self::Ip6Cidr => "ip6-cidr-length",
            Self::UsAscii => "US-ASCII",
            Self::MacroExpand => "macro-expand",
            Self::MacroLetter => "macro-letter",
            Self::Transformers => "transformers",
            Self::MacroLiteral => "macro-literal",
            Self::DomainEnd => "domain-end",
            Self::Toplabel => "toplabel",
            Self::Redirect => "redirect",
            Self::Exp => "exp",
        }
    }
}

/// Whether `record` is an SPF record: it begins with `v=spf1`, without regard to ASCII case,
/// followed by a space or its end (RFC 7208 §4.5, SPF-007).
pub(crate) fn is_spf(record: &[u8]) -> bool {
    let Some(version) = record.get(..VERSION.len()) else {
        return false;
    };
    version.eq_ignore_ascii_case(VERSION) && matches!(record.get(VERSION.len()), None | Some(b' '))
}

/// The SPF record among `records`, the TXT records of a name with the strings of each joined
/// (RFC 7208 §3.3, §4.5).
pub(crate) fn select(records: &[Vec<u8>]) -> Selection<'_> {
    let mut found = Selection::None;
    for record in records {
        if !is_spf(record) {
            continue;
        }
        if found != Selection::None {
            return Selection::Many;
        }
        found = Selection::One(record);
    }
    found
}

impl Record {
    /// Parses the terms of `record`, an SPF record that [`is_spf`] accepted. Every term is read
    /// before the record is used (REC-010), with the checks that the module documentation
    /// lists.
    pub(crate) fn parse(record: &[u8]) -> Result<Self, RecordError> {
        let mut parsed = Self {
            directives: Vec::new(),
            redirect: None,
            exp: None,
            unknown: Vec::new(),
        };
        // §3.1: the record is US-ASCII. A byte outside it is a syntax error (REC-001).
        for (index, octet) in record.iter().enumerate() {
            if !octet.is_ascii() {
                return Err(error(Rule::UsAscii, index));
            }
        }
        let mut at = VERSION.len();
        loop {
            while record.get(at) == Some(&b' ') {
                at += 1;
            }
            if at >= record.len() {
                return Ok(parsed);
            }
            let end = term_end(record, at)?;
            let Some(text) = record.get(at..end) else {
                return Err(error(Rule::Terms, at));
            };
            parsed.term(text, at)?;
            at = end;
        }
    }

    /// Reads `text`, the term at offset `start`, into the record.
    fn term(&mut self, text: &[u8], start: usize) -> Result<(), RecordError> {
        let (qualifier, skip) = match text.first() {
            Some(b'+') => (Some(Qualifier::Pass), 1),
            Some(b'-') => (Some(Qualifier::Fail), 1),
            Some(b'~') => (Some(Qualifier::SoftFail), 1),
            Some(b'?') => (Some(Qualifier::Neutral), 1),
            _ => (None, 0),
        };
        let name_start = start + skip;
        let mut name_len = 0;
        while let Some(octet) = text.get(skip + name_len)
            && !matches!(octet, b':' | b'/' | b'=')
        {
            name_len += 1;
        }
        let (Some(name), Some(rest)) =
            (text.get(skip..skip + name_len), text.get(skip + name_len..))
        else {
            return Err(error(Rule::Mechanism, name_start));
        };
        let rest_start = name_start + name_len;
        if let Some((b'=', value)) = rest.split_first() {
            // A qualifier can't come before a modifier (§4.6.1).
            if qualifier.is_some() {
                return Err(error(Rule::Mechanism, name_start));
            }
            return self.modifier(name, name_start, value, rest_start + 1);
        }
        let kind = kind(name, name_start)?;
        let mechanism = mechanism(kind, rest, rest_start)?;
        let qualifier = match qualifier {
            Some(qualifier) => qualifier,
            // §4.6.2: a directive with no qualifier has the qualifier `+`.
            None => Qualifier::Pass,
        };
        self.directives.push(Directive {
            qualifier,
            mechanism,
            term: start..start + text.len(),
        });
        Ok(())
    }

    /// Reads the modifier named `name`, at offset `start`, whose `value` is at offset
    /// `value_at` (§6). `redirect` and `exp` take a `domain-spec`, and the others a
    /// `macro-string` (§4.6.1).
    fn modifier(
        &mut self,
        name: &[u8],
        start: usize,
        value: &[u8],
        value_at: usize,
    ) -> Result<(), RecordError> {
        if let Some(bad) = bad_name(name) {
            return Err(error(Rule::Name, start + bad));
        }
        let range = value_at..value_at + value.len();
        // A second `redirect` or `exp` is the error, whatever its value holds (§6).
        if name.eq_ignore_ascii_case(b"redirect") {
            set_once(&mut self.redirect, range, Rule::Redirect, start)?;
            return macros::domain_spec(value, value_at);
        }
        if name.eq_ignore_ascii_case(b"exp") {
            set_once(&mut self.exp, range, Rule::Exp, start)?;
            return macros::domain_spec(value, value_at);
        }
        macros::macro_string(value, value_at, Place::Term)?;
        let value = range;
        self.unknown.push(Unknown {
            name: start..start + name.len(),
            value,
        });
        Ok(())
    }
}

/// The end of the term that starts at `at`: the next space or the end of the record. A tab or
/// another control byte can't stand between terms (§4.6.1).
fn term_end(record: &[u8], at: usize) -> Result<usize, RecordError> {
    let mut end = at;
    while let Some(&octet) = record.get(end)
        && octet != b' '
    {
        if octet < 0x21 || octet == 0x7f {
            return Err(error(Rule::Terms, end));
        }
        end += 1;
    }
    Ok(end)
}

/// The mechanism named `name`, at offset `start`, without regard to ASCII case (§4.6.1).
fn kind(name: &[u8], start: usize) -> Result<Kind, RecordError> {
    let kinds = [
        (b"all".as_slice(), Kind::All),
        (b"include", Kind::Include),
        (b"a", Kind::A),
        (b"mx", Kind::Mx),
        (b"ptr", Kind::Ptr),
        (b"ip4", Kind::Ip4),
        (b"ip6", Kind::Ip6),
        (b"exists", Kind::Exists),
    ];
    for (text, kind) in kinds {
        if name.eq_ignore_ascii_case(text) {
            return Ok(kind);
        }
    }
    Err(error(Rule::Mechanism, start))
}

/// The mechanism `kind` with `argument`, the rest of its term, at offset `at` (§5).
fn mechanism(kind: Kind, argument: &[u8], at: usize) -> Result<Mechanism, RecordError> {
    match kind {
        Kind::All => {
            if !argument.is_empty() {
                return Err(error(Rule::Form("all"), at));
            }
            Ok(Mechanism::All)
        }
        Kind::Include => Ok(Mechanism::Include(required(argument, at, "include")?)),
        Kind::Exists => Ok(Mechanism::Exists(required(argument, at, "exists")?)),
        Kind::Ptr => {
            let (domain, cidr_at) = optional(argument, at, "ptr")?;
            if cidr_at < argument.len() {
                return Err(error(Rule::Form("ptr"), at + cidr_at));
            }
            Ok(Mechanism::Ptr(domain))
        }
        Kind::A => {
            let (domain, cidr_at) = optional(argument, at, "a")?;
            let (ip4, ip6) = dual_cidr(argument.get(cidr_at..), at + cidr_at)?;
            Ok(Mechanism::A { domain, ip4, ip6 })
        }
        Kind::Mx => {
            let (domain, cidr_at) = optional(argument, at, "mx")?;
            let (ip4, ip6) = dual_cidr(argument.get(cidr_at..), at + cidr_at)?;
            Ok(Mechanism::Mx { domain, ip4, ip6 })
        }
        Kind::Ip4 => ip4(argument, at),
        Kind::Ip6 => ip6(argument, at),
    }
}

/// The `domain-spec` of `include` or `exists`, whose `argument` at offset `at` must be
/// `":" domain-spec`.
fn required(argument: &[u8], at: usize, form: &'static str) -> Result<Range<usize>, RecordError> {
    let Some((b':', spec)) = argument.split_first() else {
        return Err(error(Rule::Form(form), at));
    };
    if spec.is_empty() {
        return Err(error(Rule::Form(form), at));
    }
    macros::domain_spec(spec, at + 1)?;
    Ok(at + 1..at + argument.len())
}

/// The `[ ":" domain-spec ]` of `a`, `mx` or `ptr`, whose `argument` is at offset `at`, and
/// where the dual CIDR length starts in `argument`. A `domain-spec` ends in a top label or a
/// macro (§7.1), so a `/` and digits at its end belong to the CIDR length.
fn optional(
    argument: &[u8],
    at: usize,
    form: &'static str,
) -> Result<(Option<Range<usize>>, usize), RecordError> {
    match argument.first() {
        None => Ok((None, 0)),
        Some(b'/') => Ok((None, 0)),
        Some(b':') => {
            let cidr_at = argument.len() - cidr_suffix(argument);
            let Some(spec) = argument.get(1..cidr_at) else {
                return Err(error(Rule::Form(form), at));
            };
            if spec.is_empty() {
                return Err(error(Rule::Form(form), at));
            }
            macros::domain_spec(spec, at + 1)?;
            Ok((Some(at + 1..at + cidr_at), cidr_at))
        }
        Some(_) => Err(error(Rule::Form(form), at)),
    }
}

/// The length of a dual CIDR length at the end of `argument`: `//` and digits, `/` and digits,
/// or `/` and digits before `//` and digits. Its digits are checked later.
fn cidr_suffix(argument: &[u8]) -> usize {
    let mut end = argument.len();
    let ip6 = digits_before(argument, end);
    if ip6 > 0 && slashes_before(argument, end - ip6) >= 2 {
        end -= ip6 + 2;
    }
    let ip4 = digits_before(argument, end);
    if ip4 > 0 && slashes_before(argument, end - ip4) >= 1 {
        end -= ip4 + 1;
    }
    argument.len() - end
}

/// How many digits come right before `end` in `bytes`.
fn digits_before(bytes: &[u8], end: usize) -> usize {
    let mut count = 0;
    while count < end
        && let Some(octet) = bytes.get(end - count - 1)
        && octet.is_ascii_digit()
    {
        count += 1;
    }
    count
}

/// How many slashes come right before `end` in `bytes`, up to two.
fn slashes_before(bytes: &[u8], end: usize) -> usize {
    let mut count = 0;
    while count < 2 && count < end && bytes.get(end - count - 1) == Some(&b'/') {
        count += 1;
    }
    count
}

/// The `dual-cidr-length` `text` at offset `at` (§5.6): the IPv4 length and the IPv6 length,
/// each 32 or 128 when the record leaves it out.
fn dual_cidr(text: Option<&[u8]>, at: usize) -> Result<(u8, u8), RecordError> {
    let Some(text) = text else {
        return Err(error(Rule::Ip4Cidr, at));
    };
    if text.is_empty() {
        return Ok((32, 128));
    }
    let (ip4_text, ip6) = match find(text, b"//") {
        Some(split) => {
            let (Some(ip4_part), Some(ip6_part)) = (text.get(..split), text.get(split + 1..))
            else {
                return Err(error(Rule::Ip6Cidr, at + split));
            };
            (ip4_part, Some((ip6_part, split + 1)))
        }
        None => (text, None),
    };
    let ip4 = if ip4_text.is_empty() {
        32
    } else {
        cidr(ip4_text, at, 32, Rule::Ip4Cidr)?
    };
    let ip6 = match ip6 {
        Some((part, offset)) => cidr(part, at + offset, 128, Rule::Ip6Cidr)?,
        None => 128,
    };
    Ok((ip4, ip6))
}

/// The CIDR length `text` at offset `at`: a `/`, then `0` or digits without a leading zero, no
/// more than `max` (§5.6, PAR-003). An error is at the offset of the `/` (PRS-002).
fn cidr(text: &[u8], at: usize, max: u8, rule: Rule) -> Result<u8, RecordError> {
    let Some((b'/', digits)) = text.split_first() else {
        return Err(error(rule, at));
    };
    let leading_zero = digits.len() > 1 && digits.first() == Some(&b'0');
    if digits.is_empty() || digits.len() > 3 || leading_zero {
        return Err(error(rule, at));
    }
    let mut value: u16 = 0;
    for octet in digits {
        if !octet.is_ascii_digit() {
            return Err(error(rule, at));
        }
        value = value * 10 + u16::from(octet - b'0');
    }
    match u8::try_from(value) {
        Ok(length) if length <= max => Ok(length),
        _ => Err(error(rule, at)),
    }
}

/// The `ip4` mechanism, whose `argument` at offset `at` is `":" ip4-network
/// [ ip4-cidr-length ]` (§5.6).
fn ip4(argument: &[u8], at: usize) -> Result<Mechanism, RecordError> {
    let (address, cidr_text, start) = network_parts(argument, at, "ip4")?;
    let network = match ip::ipv4(address, Grammar::Spf) {
        Ok(network) => network,
        Err(failure) => {
            let rule = match failure.rule {
                IpRule::Number => Rule::Qnum,
                _ => Rule::Ip4Network,
            };
            return Err(error(rule, start + failure.at));
        }
    };
    let prefix = if cidr_text.is_empty() {
        32
    } else {
        cidr(cidr_text, start + address.len(), 32, Rule::Ip4Cidr)?
    };
    Ok(Mechanism::Ip4(network, prefix))
}

/// The `ip6` mechanism, whose `argument` at offset `at` is `":" ip6-network
/// [ ip6-cidr-length ]` (§5.6).
fn ip6(argument: &[u8], at: usize) -> Result<Mechanism, RecordError> {
    let (address, cidr_text, start) = network_parts(argument, at, "ip6")?;
    let network = match ip::ipv6(address, Grammar::Spf) {
        Ok(network) => network,
        Err(failure) => return Err(error(Rule::Ip6Network, start + failure.at)),
    };
    let prefix = if cidr_text.is_empty() {
        128
    } else {
        cidr(cidr_text, start + address.len(), 128, Rule::Ip6Cidr)?
    };
    Ok(Mechanism::Ip6(network, prefix))
}

/// The network, CIDR length and network offset of an `ip4` or `ip6` `argument` at `at`.
fn network_parts<'a>(
    argument: &'a [u8],
    at: usize,
    form: &'static str,
) -> Result<(&'a [u8], &'a [u8], usize), RecordError> {
    let Some((b':', after)) = argument.split_first() else {
        return Err(error(Rule::Form(form), at));
    };
    let split = match find(after, b"/") {
        Some(split) => split,
        None => after.len(),
    };
    let (Some(address), Some(cidr_text)) = (after.get(..split), after.get(split..)) else {
        return Err(error(Rule::Form(form), at));
    };
    Ok((address, cidr_text, at + 1))
}

/// The offset of the first `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let mut at = 0;
    while at + needle.len() <= haystack.len() {
        if haystack.get(at..at + needle.len()) == Some(needle) {
            return Some(at);
        }
        at += 1;
    }
    None
}

/// The offset of the first byte that breaks `name = ALPHA *( ALPHA / DIGIT / "-" / "_" / "." )`
/// (§4.6.1).
fn bad_name(name: &[u8]) -> Option<usize> {
    let Some(first) = name.first() else {
        return Some(0);
    };
    if !first.is_ascii_alphabetic() {
        return Some(0);
    }
    for (at, octet) in name.iter().enumerate() {
        if !(octet.is_ascii_alphanumeric() || matches!(octet, b'-' | b'_' | b'.')) {
            return Some(at);
        }
    }
    None
}

/// Sets `slot` to `value`, or gives `rule` at `at` if it holds one: `redirect` and `exp`
/// appear at most once (§6).
fn set_once(
    slot: &mut Option<Range<usize>>,
    value: Range<usize>,
    rule: Rule,
    at: usize,
) -> Result<(), RecordError> {
    if slot.is_some() {
        return Err(error(rule, at));
    }
    *slot = Some(value);
    Ok(())
}

/// The error of `rule` at `at`.
fn error(rule: Rule, at: usize) -> RecordError {
    RecordError { rule, at }
}

#[cfg(test)]
mod tests {
    use super::{Mechanism, Qualifier, Record, RecordError, Rule, Selection, select};
    use core::net::{Ipv4Addr, Ipv6Addr};

    /// The records of `texts`, as the TXT answer gives them with their strings joined.
    fn records(texts: &[&str]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for text in texts {
            out.push(text.as_bytes().to_vec());
        }
        out
    }

    /// The record `text` parsed.
    fn parse(text: &str) -> Result<Record, RecordError> {
        Record::parse(text.as_bytes())
    }

    /// The error of `rule` at the offset of the first `at` in `text`.
    fn broke(text: &str, rule: Rule, at: &str) -> Result<Record, RecordError> {
        let offset = text.find(at).unwrap();
        Err(RecordError { rule, at: offset })
    }

    /// The mechanisms of `text`, which parses.
    fn mechanisms(text: &str) -> Vec<Mechanism> {
        let mut out = Vec::new();
        for directive in parse(text).unwrap().directives {
            out.push(directive.mechanism);
        }
        out
    }

    /// The range of the first `part` in `text`.
    fn range(text: &str, part: &str) -> core::ops::Range<usize> {
        let start = text.find(part).unwrap();
        start..start + part.len()
    }

    /// SPF-007 and RFC 7208 §4.5, for selection. SPF runs in a later slice.
    #[test]
    fn spr_001_to_005_the_spf_record_among_the_txt_records() {
        let upper = records(&["V=SPF1 -all"]);
        assert_eq!(select(&upper), Selection::One(b"V=SPF1 -all"));
        assert_eq!(select(&records(&["v=spf10 -all"])), Selection::None);
        assert_eq!(select(&records(&["v=spf1\t-all"])), Selection::None);
        let mixed = records(&["hello", "v=spf1 -all"]);
        assert_eq!(select(&mixed), Selection::One(b"v=spf1 -all"));
        let two = records(&["v=spf1 -all", "v=spf1 +all"]);
        assert_eq!(select(&two), Selection::Many);
        assert_eq!(select(&records(&["v=spf1"])), Selection::One(b"v=spf1"));
        assert_eq!(select(&records(&[])), Selection::None);
    }

    /// REC-010 and RFC 7208 §4.6, §4.7, for parsing. The results come with the evaluation.
    #[test]
    fn spr_006_and_010_to_012_terms_and_their_separators() {
        let empty = parse("v=spf1").unwrap();
        assert!(empty.directives.is_empty());
        let text = "v=spf1 -all foo";
        assert_eq!(parse(text), broke(text, Rule::Mechanism, "foo"));
        let spaced = "v=spf1  ip4:192.0.2.1   -all  ";
        let parsed = parse(spaced).unwrap();
        assert_eq!(parsed.directives.len(), 2);
        assert_eq!(parsed.directives[1].term, range(spaced, "-all"));
        assert_eq!(parsed.directives[1].qualifier, Qualifier::Fail);
        let tab = "v=spf1 ip4:192.0.2.1\t-all";
        assert_eq!(parse(tab), broke(tab, Rule::Terms, "\t"));
    }

    /// REC-011 and RFC 7208 §4.6.1, §6, for parsing.
    #[test]
    fn spr_013_to_020_mechanisms_and_modifiers() {
        let upper = mechanisms("v=spf1 IP4:192.0.2.1 -ALL");
        assert_eq!(upper[1], Mechanism::All);
        let unknown = "v=spf1 ip4=192.0.2.1 -all";
        let parsed = parse(unknown).unwrap();
        assert_eq!(parsed.directives.len(), 1);
        assert_eq!(parsed.unknown[0].name, range(unknown, "ip4"));
        assert_eq!(parsed.unknown[0].value, range(unknown, "192.0.2.1"));
        let twice = parse("v=spf1 foo=bar foo=baz -all").unwrap();
        assert_eq!(twice.unknown.len(), 2);
        let redirects = "v=spf1 redirect=a.void.test redirect=b.void.test";
        let second = redirects.rfind("redirect").unwrap();
        let expected = Err(RecordError {
            rule: Rule::Redirect,
            at: second,
        });
        assert_eq!(parse(redirects), expected);
        let exps = "v=spf1 -all exp=a.void.test exp=b.void.test";
        let second = exps.rfind("exp").unwrap();
        let expected = Err(RecordError {
            rule: Rule::Exp,
            at: second,
        });
        assert_eq!(parse(exps), expected);
        let qualified = "v=spf1 -redirect=a.void.test";
        assert_eq!(
            parse(qualified),
            broke(qualified, Rule::Mechanism, "redirect")
        );
        let with_all = "v=spf1 redirect=other.void.test -all";
        let parsed = parse(with_all).unwrap();
        assert_eq!(parsed.redirect, Some(range(with_all, "other.void.test")));
        assert_eq!(parsed.directives[0].mechanism, Mechanism::All);
        let ip5 = "v=spf1 ip5:192.0.2.1 -all";
        assert_eq!(parse(ip5), broke(ip5, Rule::Mechanism, "ip5"));
    }

    /// REC-011 and RFC 7208 §5: the arguments that each mechanism takes.
    #[test]
    fn spr_013_and_021_the_forms_of_the_mechanisms() {
        let text = "v=spf1 include:i.test a a:a.test/24 mx//64 mx:m.test/28//60 ptr ptr:p.test \
                    exists:e.test exp=x.test";
        let found = mechanisms(text);
        assert_eq!(found[0], Mechanism::Include(range(text, "i.test")));
        let plain = Mechanism::A {
            domain: None,
            ip4: 32,
            ip6: 128,
        };
        assert_eq!(found[1], plain);
        let named = Mechanism::A {
            domain: Some(range(text, "a.test")),
            ip4: 24,
            ip6: 128,
        };
        assert_eq!(found[2], named);
        let ip6_only = Mechanism::Mx {
            domain: None,
            ip4: 32,
            ip6: 64,
        };
        assert_eq!(found[3], ip6_only);
        let both = Mechanism::Mx {
            domain: Some(range(text, "m.test")),
            ip4: 28,
            ip6: 60,
        };
        assert_eq!(found[4], both);
        assert_eq!(found[5], Mechanism::Ptr(None));
        assert_eq!(found[6], Mechanism::Ptr(Some(range(text, "p.test"))));
        assert_eq!(found[7], Mechanism::Exists(range(text, "e.test")));
        assert_eq!(parse(text).unwrap().exp, Some(range(text, "x.test")));
        for (bad, at, form) in [
            ("v=spf1 all:x.void.test", ":x", "all"),
            ("v=spf1 include", " ", "include"),
            ("v=spf1 include:", ":", "include"),
            ("v=spf1 exists", " ", "exists"),
            ("v=spf1 ptr/24", "/24", "ptr"),
            ("v=spf1 ip4", " ", "ip4"),
        ] {
            let offset = match bad.rfind(at) {
                Some(offset) if at != " " => offset,
                _ => bad.len(),
            };
            let expected = Err(RecordError {
                rule: Rule::Form(form),
                at: offset,
            });
            assert_eq!(parse(bad), expected, "{bad}");
        }
        // With no colon, the whole term is a name, and `a.test` is no mechanism.
        let dotted = "v=spf1 a.test";
        assert_eq!(parse(dotted), broke(dotted, Rule::Mechanism, "a.test"));
    }

    /// REC-012, PAR-001, PAR-003, RFC 7208 §5.6 and RFC 4291 §2.2, for parsing.
    #[test]
    fn spr_030_to_039_and_prs_002_addresses_and_cidr_lengths() {
        let zero = "v=spf1 ip4:192.0.2.01 -all";
        assert_eq!(parse(zero), broke(zero, Rule::Qnum, "01"));
        let short = "v=spf1 ip4:192.0.2 -all";
        assert_eq!(parse(short).unwrap_err().rule, Rule::Ip4Network);
        let length = "v=spf1 ip4:192.0.2.0/032 -all";
        assert_eq!(parse(length), broke(length, Rule::Ip4Cidr, "/032"));
        let network = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0);
        let found = mechanisms("v=spf1 ip6:2001:db8::/32 -all");
        assert_eq!(found[0], Mechanism::Ip6(network, 32));
        let quad = mechanisms("v=spf1 ip6:2001:db8::192.0.2.1 -all");
        let address = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0xc000, 0x201);
        assert_eq!(quad[0], Mechanism::Ip6(address, 128));
        let twice = "v=spf1 ip6:2001:db8::1::2 -all";
        assert_eq!(parse(twice).unwrap_err().rule, Rule::Ip6Network);
        let zone = "v=spf1 ip6:fe80::1%eth0 -all";
        assert_eq!(parse(zone).unwrap_err().rule, Rule::Ip6Network);
        let over = "v=spf1 ip6:2001:db8::/129 -all";
        assert_eq!(parse(over), broke(over, Rule::Ip6Cidr, "/129"));
        let dual = mechanisms("v=spf1 a//64 -all");
        let expected = Mechanism::A {
            domain: None,
            ip4: 32,
            ip6: 64,
        };
        assert_eq!(dual[0], expected);
        let ip4 = mechanisms("v=spf1 ip4:192.0.2.0/24");
        assert_eq!(ip4[0], Mechanism::Ip4(Ipv4Addr::new(192, 0, 2, 0), 24));
        let over_ip4 = "v=spf1 a/33";
        assert_eq!(parse(over_ip4), broke(over_ip4, Rule::Ip4Cidr, "/33"));
        let both = "v=spf1 mx:m.void.test/28//60";
        let expected = Mechanism::Mx {
            domain: Some(range(both, "m.void.test")),
            ip4: 28,
            ip6: 60,
        };
        assert_eq!(mechanisms(both)[0], expected);
        let prs = "v=spf1 ip4:192.0.2.0/33 -all";
        assert_eq!(parse(prs), broke(prs, Rule::Ip4Cidr, "/33"));
    }

    /// RFC 7208 §3.1, §6, §7.1 and §7.3, REC-001, REC-013, ADR 0021: `Record::parse` checks
    /// every byte, `domain-spec` and modifier value.
    #[test]
    fn spr_007_and_040_to_048_the_macro_grammar_in_a_record() {
        let accent = "v=spf1 a:café.void.test -all";
        assert_eq!(parse(accent), broke(accent, Rule::UsAscii, "é"));
        let local = "v=spf1 a:localhost -all";
        assert_eq!(parse(local), broke(local, Rule::DomainEnd, "localhost"));
        let digits = "v=spf1 a:192.0.2.1 -all";
        let top = digits.find(".1 ").unwrap() + 1;
        let expected = Err(RecordError {
            rule: Rule::Toplabel,
            at: top,
        });
        assert_eq!(parse(digits), expected);
        let time = "v=spf1 exists:%{t}.void.test -all";
        assert_eq!(parse(time), broke(time, Rule::MacroLetter, "t}"));
        let receiver = "v=spf1 -all exp=%{r}.void.test";
        assert_eq!(parse(receiver), broke(receiver, Rule::MacroLetter, "r}"));
        let empty = "v=spf1 redirect= -all";
        let end = empty.find(" -all").unwrap();
        let expected = Err(RecordError {
            rule: Rule::DomainEnd,
            at: end,
        });
        assert_eq!(parse(empty), expected);
        let dotted = parse("v=spf1 redirect=%{d}. -all").unwrap();
        assert!(dotted.redirect.is_some());
        // The second `redirect` is the error, though its value breaks `domain-end` too.
        let twice = "v=spf1 redirect=a.void.test redirect=localhost";
        assert_eq!(parse(twice).unwrap_err().rule, Rule::Redirect);
        let letter = "v=spf1 foo=%{z} -all";
        assert_eq!(parse(letter), broke(letter, Rule::MacroLetter, "z"));
        assert!(parse("v=spf1 foo= -all").is_ok());
    }

    /// The names that the trace records for each rule (`spf.parse`).
    #[test]
    fn spr_010_rule_names() {
        assert_eq!(Rule::Terms.name(), "terms");
        assert_eq!(Rule::Mechanism.name(), "mechanism");
        assert_eq!(Rule::Name.name(), "name");
        assert_eq!(Rule::Redirect.name(), "redirect");
        assert_eq!(Rule::Form("include").name(), "include");
        assert_eq!(Rule::Qnum.name(), "qnum");
        assert_eq!(Rule::Ip4Network.name(), "ip4-network");
        assert_eq!(Rule::Ip6Network.name(), "ip6-network");
        assert_eq!(Rule::Ip4Cidr.name(), "ip4-cidr-length");
        assert_eq!(Rule::Ip6Cidr.name(), "ip6-cidr-length");
        assert_eq!(Rule::UsAscii.name(), "US-ASCII");
        assert_eq!(Rule::MacroExpand.name(), "macro-expand");
        assert_eq!(Rule::MacroLetter.name(), "macro-letter");
        assert_eq!(Rule::Transformers.name(), "transformers");
        assert_eq!(Rule::MacroLiteral.name(), "macro-literal");
        assert_eq!(Rule::DomainEnd.name(), "domain-end");
        assert_eq!(Rule::Toplabel.name(), "toplabel");
        assert_eq!(Rule::Exp.name(), "exp");
    }
}
