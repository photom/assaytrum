//! The header address parser: address lists with groups (RFC 5322 §3.4, RFC 6854), mailboxes
//! with raw display names (ADS-011), the addr-spec of §3.4.1 with comments and folding white
//! space (§3.2.2), quoted strings (§3.2.4), domain literals, the obsolete forms of §4.4, and the
//! UTF-8 of RFC 6532 §3.2 (ADS-010).

use super::parts::{DomainName, Host, Literal, LocalPart};
use std::ops::Range;

/// The characters of `atext` besides letters and digits (RFC 5322 §3.2.3).
const ATEXT: &[u8] = b"!#$%&'*+-/=?^_`{|}~";

/// A rule of RFC 5322 or RFC 6532 that an address broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rule {
    /// `UTF8-non-ascii` (RFC 6532 §3.1): octets beyond ASCII that aren't UTF-8.
    Utf8,
    /// `comment`: an octet a comment can't hold, or a comment without its `)`.
    Comment,
    /// `quoted-string`: an octet a quoted string can't hold, or one without its closing quote.
    QuotedString,
    /// `local-part`: a word missing before, between or after the dots.
    LocalPart,
    /// `addr-spec`: the `@`, or the end of the address.
    AddrSpec,
    /// `domain`: an atom missing before, between or after the dots.
    Domain,
    /// `domain-literal`: an octet a domain literal can't hold, or one without its `]`.
    DomainLiteral,
    /// `address-list`: no address, or a comma or `;` missing or out of place.
    AddressList,
    /// `group`: a group without its `;`, or one inside another.
    Group,
    /// `mailbox`: a member that is neither a mailbox nor the start of a group.
    Mailbox,
    /// `angle-addr` and `obs-route`: an angle-addr without its `>`, or a route out of order.
    AngleAddr,
}

impl Rule {
    /// The name of the rule in the ABNF of RFC 5322, or of RFC 6532 for UTF-8.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Rule::Utf8 => "UTF8-non-ascii",
            Rule::Comment => "comment",
            Rule::QuotedString => "quoted-string",
            Rule::LocalPart => "local-part",
            Rule::AddrSpec => "addr-spec",
            Rule::Domain => "domain",
            Rule::DomainLiteral => "domain-literal",
            Rule::AddressList => "address-list",
            Rule::Group => "group",
            Rule::Mailbox => "mailbox",
            Rule::AngleAddr => "angle-addr",
        }
    }
}

/// Why an address doesn't parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddressError {
    /// The rule that failed, and the offset where it failed (PAR-001).
    Syntax(Rule, usize),
    /// Comments nest deeper than `comment_depth` (HDR-011, SAF-002), with the offset of the `(`
    /// that crosses it.
    CommentDepth(usize),
    /// The list holds more mailboxes than `mailbox_count` (SAF-002), with the offset of the first
    /// mailbox past the limit.
    MailboxCount(usize),
    /// The address of a mailbox, its local part value, `@` and domain value, is longer than
    /// `address_size` (ADS-007, SAF-002), with the offset where its addr-spec starts.
    TooLong(usize),
}

/// The limits of SAF-002 that an address list meets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ListLimits {
    /// `comment_depth`.
    pub(crate) comment_depth: usize,
    /// `mailbox_count`.
    pub(crate) mailbox_count: usize,
    /// `address_size`.
    pub(crate) address_size: usize,
}

/// A mailbox of an address list (RFC 5322 §3.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mailbox {
    /// Where the input writes the display name, raw (ADS-011), if the mailbox has one.
    pub(crate) display_name: Option<Range<usize>>,
    /// The addr-spec.
    pub(crate) addr_spec: AddrSpec,
    /// The index in `AddressList::groups` of the group that holds the mailbox (RFC 6854).
    pub(crate) group: Option<usize>,
}

/// The mailboxes of an address list in order, and its groups (ADS-010).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AddressList {
    /// The mailboxes.
    pub(crate) mailboxes: Vec<Mailbox>,
    /// Where the input writes the display name of each group.
    pub(crate) groups: Vec<Range<usize>>,
}

/// An addr-spec: a local part and a domain or domain literal (RFC 5322 §3.4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AddrSpec {
    /// The local part.
    pub(crate) local_part: LocalPart,
    /// The domain or domain literal.
    pub(crate) host: Host,
}

/// Reads all of `input`, a From field value, as an address list (RFC 5322 §3.4, §3.6.2, RFC 6854
/// §2.1).
pub(crate) fn address_list(input: &[u8], limits: &ListLimits) -> Result<AddressList, AddressError> {
    if let Err(error) = std::str::from_utf8(input) {
        return Err(AddressError::Syntax(Rule::Utf8, error.valid_up_to()));
    }
    let mut list = AddressList {
        mailboxes: Vec::new(),
        groups: Vec::new(),
    };
    let mut group = None;
    // Whether a comma, the start of the list or of a group came before the next member. Empty
    // members between commas are the obsolete form of §4.4.
    let mut separated = true;
    let mut index = 0;
    loop {
        index = cfws(input, index, limits.comment_depth)?;
        match input.get(index) {
            None => break,
            Some(b',') => {
                separated = true;
                index += 1;
            }
            Some(b';') if group.is_none() => {
                return Err(AddressError::Syntax(Rule::AddressList, index));
            }
            Some(b';') => {
                group = None;
                separated = false;
                index += 1;
            }
            Some(_) if !separated => return Err(AddressError::Syntax(Rule::AddressList, index)),
            Some(_) => (index, separated) = member(input, index, limits, &mut list, &mut group)?,
        }
    }
    if group.is_some() {
        return Err(AddressError::Syntax(Rule::Group, index));
    }
    if list.mailboxes.is_empty() && list.groups.is_empty() {
        return Err(AddressError::Syntax(Rule::AddressList, index));
    }
    Ok(list)
}

/// Reads one member of a list at `at`: a mailbox, which joins `list`, or the display name and
/// colon that start a group, which becomes `group`. Gives the offset after it, and whether it
/// started a group, after which the next member needs no comma.
fn member(
    input: &[u8],
    at: usize,
    limits: &ListLimits,
    list: &mut AddressList,
    group: &mut Option<usize>,
) -> Result<(usize, bool), AddressError> {
    let depth = limits.comment_depth;
    let (name_end, after) = phrase(input, at, depth)?;
    let named = name_end > at;
    let (display_name, addr_spec, end) = match input.get(after) {
        Some(b'@') => {
            let (spec, end) = addr_spec_at(input, at, depth)?;
            (None, spec, end)
        }
        Some(b'<') => {
            let (spec, end) = angle_addr(input, after, depth)?;
            (named.then_some(at..name_end), spec, end)
        }
        Some(b':') if named && group.is_none() => {
            list.groups.push(at..name_end);
            *group = Some(list.groups.len() - 1);
            return Ok((after + 1, true));
        }
        Some(b':') if named => return Err(AddressError::Syntax(Rule::Group, after)),
        _ => return Err(AddressError::Syntax(Rule::Mailbox, after)),
    };
    if list.mailboxes.len() >= limits.mailbox_count {
        return Err(AddressError::MailboxCount(at));
    }
    // The limit counts an address (the limits design): the local part and domain values, which
    // hold no display name, bracket, comment or fold, or a domain literal as written.
    let host = match &addr_spec.host {
        Host::Domain(name) => name.value.len(),
        Host::Literal(range, _) => range.len(),
    };
    if addr_spec.local_part.value.len() + 1 + host > limits.address_size {
        let start = addr_spec.local_part.written.start;
        return Err(AddressError::TooLong(start));
    }
    let group = *group;
    list.mailboxes.push(Mailbox {
        display_name,
        addr_spec,
        group,
    });
    Ok((end, false))
}

/// Reads the words, dots and CFWS of a phrase at `at` (`obs-phrase`, §4.1): a display name, or
/// the words of a local part that the caller reads again. Gives the end of its last word or dot,
/// which is `at` when no word starts there, and the offset after the CFWS that follows.
fn phrase(input: &[u8], at: usize, depth: usize) -> Result<(usize, usize), AddressError> {
    let mut scratch = Vec::new();
    let mut end = at;
    let mut index = at;
    loop {
        let next = match input.get(index) {
            Some(b'"') => quoted_string(input, index, &mut scratch)?,
            Some(b'.') if end > at => index + 1,
            _ => atext(input, index),
        };
        if next == index {
            return Ok((end, index));
        }
        scratch.clear();
        end = next;
        index = cfws(input, next, depth)?;
    }
}

/// Reads an angle-addr at `at`, the `<`, with an obsolete route that it ignores (§3.4, §4.4).
/// Gives the addr-spec and the offset after the `>`.
fn angle_addr(input: &[u8], at: usize, depth: usize) -> Result<(AddrSpec, usize), AddressError> {
    let mut index = cfws(input, at + 1, depth)?;
    if matches!(input.get(index), Some(b'@' | b',')) {
        index = route(input, index, depth)?;
    }
    let (spec, end) = addr_spec_at(input, index, depth)?;
    match input.get(end) {
        Some(b'>') => Ok((spec, end + 1)),
        _ => Err(AddressError::Syntax(Rule::AngleAddr, end)),
    }
}

/// Reads an obsolete route at `at`: domains after `@`, with commas between them, then a colon
/// (`obs-route`, §4.4). §4.4 says to ignore the route, so this gives only the offset after the
/// colon.
fn route(input: &[u8], at: usize, depth: usize) -> Result<usize, AddressError> {
    let mut index = at;
    // Whether a domain came since the last comma, and whether any came at all.
    let mut since_comma = false;
    let mut any = false;
    loop {
        index = cfws(input, index, depth)?;
        match input.get(index) {
            Some(b',') => {
                since_comma = false;
                index += 1;
            }
            Some(b'@') if !since_comma => {
                index = domain(input, index + 1, depth)?.1;
                since_comma = true;
                any = true;
            }
            Some(b':') if any => return Ok(index + 1),
            _ => return Err(AddressError::Syntax(Rule::AngleAddr, index)),
        }
    }
}

/// Reads an addr-spec at `at`, and gives it and the offset after the CFWS that follows it.
fn addr_spec_at(input: &[u8], at: usize, depth: usize) -> Result<(AddrSpec, usize), AddressError> {
    let (local_part, after) = local_part(input, at, depth)?;
    if input.get(after) != Some(&b'@') {
        return Err(AddressError::Syntax(Rule::AddrSpec, after));
    }
    let (host, end) = domain(input, after + 1, depth)?;
    Ok((AddrSpec { local_part, host }, end))
}

/// Reads a local-part at `at`, `word *("." word)` with CFWS around each word (§3.4.1, §4.4),
/// and gives it and the offset after the CFWS that follows it.
fn local_part(input: &[u8], at: usize, depth: usize) -> Result<(LocalPart, usize), AddressError> {
    let start = cfws(input, at, depth)?;
    let mut value = Vec::new();
    let mut index = start;
    loop {
        let end = word(input, index, &mut value)?;
        let after = cfws(input, end, depth)?;
        if input.get(after) != Some(&b'.') {
            return Ok((
                LocalPart {
                    written: start..end,
                    value,
                },
                after,
            ));
        }
        value.push(b'.');
        index = cfws(input, after + 1, depth)?;
    }
}

/// Reads a word at `at`, an atom's text or a quoted string, adds its value to `value`, and gives
/// the offset after it.
fn word(input: &[u8], at: usize, value: &mut Vec<u8>) -> Result<usize, AddressError> {
    if input.get(at) == Some(&b'"') {
        return quoted_string(input, at, value);
    }
    let end = atext(input, at);
    match input.get(at..end) {
        Some(text) if !text.is_empty() => {
            value.extend_from_slice(text);
            Ok(end)
        }
        _ => Err(AddressError::Syntax(Rule::LocalPart, at)),
    }
}

/// Reads a domain at `at`: a domain literal, or `atom *("." atom)` with CFWS around each atom
/// (§3.4.1, §4.4). Gives it and the offset after the CFWS that follows it.
pub(crate) fn domain(input: &[u8], at: usize, depth: usize) -> Result<(Host, usize), AddressError> {
    let start = cfws(input, at, depth)?;
    if input.get(start) == Some(&b'[') {
        let end = domain_literal(input, start)?;
        let after = cfws(input, end, depth)?;
        return Ok((Host::Literal(start..end, Literal::Text), after));
    }
    let mut value = Vec::new();
    let mut index = start;
    loop {
        let end = atext(input, index);
        match input.get(index..end) {
            Some(text) if !text.is_empty() => value.extend_from_slice(text),
            _ => return Err(AddressError::Syntax(Rule::Domain, index)),
        }
        let after = cfws(input, end, depth)?;
        if input.get(after) != Some(&b'.') {
            let name = DomainName {
                written: start..end,
                value,
            };
            return Ok((Host::Domain(name), after));
        }
        value.push(b'.');
        index = cfws(input, after + 1, depth)?;
    }
}

/// The offset after the run of atext at `at` (RFC 5322 §3.2.3, RFC 6532 §3.2).
pub(crate) fn atext(input: &[u8], at: usize) -> usize {
    let mut index = at;
    while let Some(octet) = input.get(index) {
        if !(octet.is_ascii_alphanumeric() || ATEXT.contains(octet) || *octet >= 128) {
            break;
        }
        index += 1;
    }
    index
}

/// Reads a quoted string at `at`, the opening quote, adds its value to `value`, and gives the
/// offset after the closing quote. The value leaves out the quotes, the backslash of each quoted
/// pair and the CRLF of each fold (§3.2.4).
pub(crate) fn quoted_string(
    input: &[u8],
    at: usize,
    value: &mut Vec<u8>,
) -> Result<usize, AddressError> {
    let mut index = at + 1;
    loop {
        match input.get(index) {
            Some(b'"') => return Ok(index + 1),
            Some(b'\\') => {
                index = quoted_pair(input, index, Rule::QuotedString)?;
                if let Some(octet) = input.get(index - 1) {
                    value.push(*octet);
                }
            }
            Some(b'\r') if fold(input, index) => index += 2,
            Some(octet) if text(*octet, b"\"\\") || wsp(*octet) => {
                value.push(*octet);
                index += 1;
            }
            _ => return Err(AddressError::Syntax(Rule::QuotedString, index)),
        }
    }
}

/// Reads a domain literal at `at`, the `[`, and gives the offset after its `]`: dtext, quoted
/// pairs and folding white space (§3.4.1, §4.4).
fn domain_literal(input: &[u8], at: usize) -> Result<usize, AddressError> {
    let mut index = at + 1;
    loop {
        match input.get(index) {
            Some(b']') => return Ok(index + 1),
            Some(b'\\') => index = quoted_pair(input, index, Rule::DomainLiteral)?,
            Some(b'\r') if fold(input, index) => index += 2,
            Some(octet) if text(*octet, b"[]\\") || wsp(*octet) => index += 1,
            _ => return Err(AddressError::Syntax(Rule::DomainLiteral, index)),
        }
    }
}

/// The offset after the CFWS at `at`, if any: white space, folds and comments (§3.2.2).
pub(crate) fn cfws(input: &[u8], at: usize, depth: usize) -> Result<usize, AddressError> {
    let mut index = at;
    loop {
        match input.get(index) {
            Some(b' ' | b'\t') => index += 1,
            Some(b'\r') if fold(input, index) => index += 2,
            Some(b'(') => index = comment(input, index, depth)?,
            _ => return Ok(index),
        }
    }
}

/// Reads a comment at `at`, the `(`, with the comments nested in it, and gives the offset after
/// its `)`. A counter keeps the nesting, so the parser needs no recursion (PAR-005).
fn comment(input: &[u8], at: usize, depth: usize) -> Result<usize, AddressError> {
    let mut level: usize = 0;
    let mut index = at;
    loop {
        match input.get(index) {
            Some(b'(') => {
                level += 1;
                if level > depth {
                    return Err(AddressError::CommentDepth(index));
                }
                index += 1;
            }
            Some(b')') => {
                level = level.saturating_sub(1);
                index += 1;
                if level == 0 {
                    return Ok(index);
                }
            }
            Some(b'\\') => index = quoted_pair(input, index, Rule::Comment)?,
            Some(b'\r') if fold(input, index) => index += 2,
            Some(octet) if text(*octet, b"()\\") || wsp(*octet) => index += 1,
            _ => return Err(AddressError::Syntax(Rule::Comment, index)),
        }
    }
}

/// The offset after the quoted pair at `at`, the backslash: any octet may follow it (§3.2.1,
/// §4.1, RFC 6532 §3.2). With none, the error of `rule` points at the end of the input.
fn quoted_pair(input: &[u8], at: usize, rule: Rule) -> Result<usize, AddressError> {
    if at + 1 < input.len() {
        Ok(at + 2)
    } else {
        Err(AddressError::Syntax(rule, at + 1))
    }
}

/// Whether a fold starts at `at`: CRLF followed by WSP (§3.2.2). The WSP stays in the input.
fn fold(input: &[u8], at: usize) -> bool {
    match input.get(at..at + 3) {
        Some([b'\r', b'\n', next]) => wsp(*next),
        _ => false,
    }
}

/// Whether `octet` is WSP.
fn wsp(octet: u8) -> bool {
    octet == b' ' || octet == b'\t'
}

/// Whether `octet` is ctext, qtext or dtext, the text of a comment, a quoted string or a domain
/// literal: printable ASCII other than `excluded`, obs-NO-WS-CTL (§4.1, §4.4) and octets beyond
/// ASCII (RFC 6532 §3.2).
fn text(octet: u8, excluded: &[u8]) -> bool {
    matches!(octet, 1..=8 | 11 | 12 | 14..=31 | 33..=255) && !excluded.contains(&octet)
}

#[cfg(test)]
mod tests {
    use super::{
        AddrSpec, AddressError, AddressList, ListLimits, Rule, addr_spec_at, address_list,
    };
    use crate::address::parts::{DomainName, Host, Literal, LocalPart};
    use std::ops::Range;

    /// The default of `comment_depth`.
    const DEPTH: usize = 16;

    /// The defaults of `comment_depth`, `mailbox_count` and `address_size`.
    const LIMITS: ListLimits = ListLimits {
        comment_depth: DEPTH,
        mailbox_count: 64,
        address_size: 1024,
    };

    /// The address list that `input` holds.
    fn list(input: &str) -> AddressList {
        address_list(input.as_bytes(), &LIMITS).unwrap()
    }

    /// Each mailbox of the list in `input` as its local part and domain values, or its literal as
    /// written.
    fn specs(input: &str) -> Vec<String> {
        let mut specs = Vec::new();
        for mailbox in list(input).mailboxes {
            let local = String::from_utf8(mailbox.addr_spec.local_part.value).unwrap();
            let host = match mailbox.addr_spec.host {
                Host::Domain(name) => String::from_utf8(name.value).unwrap(),
                Host::Literal(range, _) => input.get(range).unwrap().to_string(),
            };
            specs.push(format!("{local}@{host}"));
        }
        specs
    }

    /// Reads all of `input` as an addr-spec with the CFWS around it. `depth` is `comment_depth`.
    fn addr_spec(input: &[u8], depth: usize) -> Result<AddrSpec, AddressError> {
        if let Err(error) = std::str::from_utf8(input) {
            return Err(AddressError::Syntax(Rule::Utf8, error.valid_up_to()));
        }
        let (spec, end) = addr_spec_at(input, 0, depth)?;
        if end != input.len() {
            return Err(AddressError::Syntax(Rule::AddrSpec, end));
        }
        Ok(spec)
    }

    /// The addr-spec that `input` holds.
    fn parse(input: &str) -> AddrSpec {
        addr_spec(input.as_bytes(), DEPTH).unwrap()
    }

    /// A local part written at `written` with `value`.
    fn local(written: Range<usize>, value: &str) -> LocalPart {
        let value = value.as_bytes().to_vec();
        LocalPart { written, value }
    }

    /// A domain written at `written` with `value`.
    fn domain(written: Range<usize>, value: &str) -> Host {
        let value = value.as_bytes().to_vec();
        Host::Domain(DomainName { written, value })
    }

    /// RFC 5322 §3.4.1 and §3.2.4: a dot-atom address and a quoted local part (ADDR-002,
    /// ADDR-004). This is the addr-spec half of those scenarios.
    #[test]
    fn addr_002_004_local_parts() {
        let spec = parse("jdoe@void.test");
        assert_eq!(spec.local_part, local(0..4, "jdoe"));
        assert_eq!(spec.host, domain(5..14, "void.test"));
        let spec = parse(r#""john smith"@void.test"#);
        assert_eq!(spec.local_part, local(0..12, "john smith"));
    }

    /// RFC 5322 §3.2.2 and §4.4: comments, and comments and white space around the dots
    /// (ADDR-003, ADDR-009, ADDR-017). This is the addr-spec half of those scenarios.
    #[test]
    fn addr_003_009_017_comments_and_obsolete_forms() {
        let spec = parse("pete(his account)@silly.test(his host)");
        assert_eq!(spec.local_part, local(0..4, "pete"));
        assert_eq!(spec.host, domain(18..28, "silly.test"));
        assert_eq!(parse("jdoe@void  . test").host, domain(5..17, "void.test"));
        let spec = parse("john (x) . smith@void.test");
        assert_eq!(spec.local_part, local(0..16, "john.smith"));
    }

    /// RFC 6532 §3.2 and RFC 5322 §3.4.1: a UTF-8 local part and a domain literal (ADDR-012,
    /// ADDR-020). This is the addr-spec half of those scenarios.
    #[test]
    fn addr_012_020_utf8_and_domain_literal() {
        assert_eq!(parse("用户@void.test").local_part, local(0..6, "用户"));
        let literal = Host::Literal(2..13, Literal::Text);
        assert_eq!(parse("a@[192.0.2.1]").host, literal);
    }

    /// HDR-011 and SAF-002: comments nested to `comment_depth`, then one level deeper
    /// (ADDR-014).
    #[test]
    fn addr_014_comment_depth() {
        let at_limit = format!("{}{}a@void.test", "(".repeat(DEPTH), ")".repeat(DEPTH));
        assert_eq!(
            parse(&at_limit).local_part,
            local(2 * DEPTH..2 * DEPTH + 1, "a")
        );
        let past = format!(
            "{}{}a@void.test",
            "(".repeat(DEPTH + 1),
            ")".repeat(DEPTH + 1)
        );
        let error = AddressError::CommentDepth(DEPTH);
        assert_eq!(addr_spec(past.as_bytes(), DEPTH), Err(error));
    }

    /// RFC 5322 §3.2.2, §3.2.4 and §4.4: a fold and a comment after the domain, quoted pairs
    /// and a fold in a quoted string, and a quoted pair in a domain literal (ADDR-018).
    #[test]
    fn addr_018_folds_and_quoted_pairs() {
        assert_eq!(
            parse("a@void.test\r\n (c)").host,
            domain(2..11, "void.test")
        );
        assert_eq!(parse(r#""a\"b"@void.test"#).local_part, local(0..6, "a\"b"));
        assert_eq!(
            parse("\"a\r\n b\"@void.test").local_part,
            local(0..7, "a b")
        );
        let literal = Host::Literal(2..8, Literal::Text);
        assert_eq!(parse(r"a@[a\]b]").host, literal);
    }

    /// RFC 5322 §3.4.1 and RFC 6532 §3.2: addresses that don't parse (ADDR-019).
    #[test]
    fn addr_019_errors() {
        let cases: [(&[u8], AddressError); 14] = [
            (b"@void.test", AddressError::Syntax(Rule::LocalPart, 0)),
            (b"a.@void.test", AddressError::Syntax(Rule::LocalPart, 2)),
            (b"a@", AddressError::Syntax(Rule::Domain, 2)),
            (b"a@void.", AddressError::Syntax(Rule::Domain, 7)),
            (b"ab", AddressError::Syntax(Rule::AddrSpec, 2)),
            (b"a@void.test x", AddressError::Syntax(Rule::AddrSpec, 12)),
            (
                b"\"a@void.test",
                AddressError::Syntax(Rule::QuotedString, 12),
            ),
            (b"a(b@void.test", AddressError::Syntax(Rule::Comment, 13)),
            (
                b"a@[192.0.2.1",
                AddressError::Syntax(Rule::DomainLiteral, 12),
            ),
            (b"a@void.test\n", AddressError::Syntax(Rule::AddrSpec, 11)),
            (b"\xFF@void.test", AddressError::Syntax(Rule::Utf8, 0)),
            (b"\"a\\", AddressError::Syntax(Rule::QuotedString, 3)),
            (b"a@[\\", AddressError::Syntax(Rule::DomainLiteral, 4)),
            (b"(\\", AddressError::Syntax(Rule::Comment, 2)),
        ];
        for (input, error) in cases {
            assert_eq!(addr_spec(input, DEPTH), Err(error), "{input:?}");
        }
    }

    /// RFC 5322 §3.4 and ADS-011: display names kept as written, encoded words included
    /// (ADDR-001, ADDR-002, ADDR-011).
    #[test]
    fn addr_001_002_011_display_names() {
        let input = r#""Joe Q. Public" <john.q.public@void.test>"#;
        assert_eq!(list(input).mailboxes[0].display_name, Some(0..15));
        assert_eq!(specs(input), ["john.q.public@void.test"]);
        assert_eq!(list("jdoe@void.test").mailboxes[0].display_name, None);
        let input = "=?UTF-8?B?w6k=?= <a@void.test>";
        assert_eq!(list(input).mailboxes[0].display_name, Some(0..16));
        assert_eq!(specs(input), ["a@void.test"]);
    }

    /// RFC 5322 §3.2.2 and §4.4: comments around a mailbox, and an obsolete route that the
    /// parser ignores (ADDR-003, ADDR-008).
    #[test]
    fn addr_003_008_comments_and_route() {
        let input = r"Pete(A nice \) chap) <pete(his account)@silly.test(his host)>";
        assert_eq!(list(input).mailboxes[0].display_name, Some(0..4));
        assert_eq!(specs(input), ["pete@silly.test"]);
        let input = "Mary Smith <@node.test:mary@void.test>";
        assert_eq!(list(input).mailboxes[0].display_name, Some(0..10));
        assert_eq!(specs(input), ["mary@void.test"]);
    }

    /// RFC 6854 §2.1 and RFC 5322 §3.4: a group with two mailboxes, and an empty group
    /// (ADDR-005, ADDR-006). This is the parsing half of those scenarios.
    #[test]
    fn addr_005_006_groups() {
        let input = "A Group:Ed Jones <c@a.test>,joe@where.test;";
        let parsed = list(input);
        assert_eq!(parsed.groups.len(), 1);
        assert_eq!(parsed.groups[0], 0..7);
        assert_eq!(parsed.mailboxes[0].display_name, Some(8..16));
        assert_eq!(parsed.mailboxes[0].group, Some(0));
        assert_eq!(parsed.mailboxes[1].group, Some(0));
        assert_eq!(specs(input), ["c@a.test", "joe@where.test"]);
        let parsed = list("Undisclosed recipients:;");
        assert_eq!(parsed.groups.len(), 1);
        assert_eq!(parsed.groups[0], 0..22);
        assert!(parsed.mailboxes.is_empty());
    }

    /// RFC 5322 §3.4 and §4.4: two mailboxes, empty members, and a domain literal beside a
    /// domain (ADDR-007, ADDR-010, ADDR-021). This is the parsing half of those scenarios.
    #[test]
    fn addr_007_010_021_lists() {
        assert_eq!(
            specs("a@void.test, b@void.test"),
            ["a@void.test", "b@void.test"]
        );
        assert_eq!(specs(", a@void.test,"), ["a@void.test"]);
        let input = "a@[192.0.2.1], b@void.test";
        assert_eq!(specs(input), ["a@[192.0.2.1]", "b@void.test"]);
        let literal = Host::Literal(2..13, Literal::Text);
        assert_eq!(list(input).mailboxes[0].addr_spec.host, literal);
    }

    /// RFC 5322 §3.4: an angle-addr without its `>` (ADDR-013). This is the parsing half of
    /// that scenario.
    #[test]
    fn addr_013_unclosed_angle_addr() {
        let error = AddressError::Syntax(Rule::AngleAddr, 12);
        assert_eq!(address_list(b"<a@void.test", &LIMITS), Err(error));
    }

    /// SAF-002 and ADS-007: the `mailbox_count` and `address_size` limits (ADDR-022).
    #[test]
    fn addr_022_limits() {
        let two = ListLimits {
            mailbox_count: 2,
            ..LIMITS
        };
        let input = b"a@void.test, b@void.test, c@void.test";
        assert_eq!(
            address_list(input, &two),
            Err(AddressError::MailboxCount(26))
        );
        let at_limit = ListLimits {
            address_size: 11,
            ..LIMITS
        };
        assert!(address_list(b"Joe <a@void.test>", &at_limit).is_ok());
        assert!(address_list(b"a (a comment) @ void.test", &at_limit).is_ok());
        let thirteen = ListLimits {
            address_size: 13,
            ..LIMITS
        };
        assert!(address_list(b"a.(x)b@void.(y)test", &thirteen).is_ok());
        let past = ListLimits {
            address_size: 10,
            ..LIMITS
        };
        let error = AddressError::TooLong(5);
        assert_eq!(address_list(b"Joe <a@void.test>", &past), Err(error));
    }

    /// HDR-011 and SAF-002: comments nested one level past `comment_depth` in a From field
    /// (ADDR-014).
    #[test]
    fn addr_014_comment_depth_in_a_list() {
        let past = format!(
            "{}{}a@void.test",
            "(".repeat(DEPTH + 1),
            ")".repeat(DEPTH + 1)
        );
        let error = AddressError::CommentDepth(DEPTH);
        assert_eq!(address_list(past.as_bytes(), &LIMITS), Err(error));
    }

    /// RFC 5322 §3.4 and §4.4, and RFC 6854 §2.1: address lists that don't parse (ADDR-023).
    #[test]
    fn addr_023_list_errors() {
        let cases: [(&[u8], AddressError); 10] = [
            (
                b"a@void.test b@void.test",
                AddressError::Syntax(Rule::AddressList, 12),
            ),
            (b"G:a@void.test", AddressError::Syntax(Rule::Group, 13)),
            (b"G:H:a@void.test;", AddressError::Syntax(Rule::Group, 3)),
            (b"", AddressError::Syntax(Rule::AddressList, 0)),
            (b"a@void.test;", AddressError::Syntax(Rule::AddressList, 11)),
            (
                b"john smith@void.test",
                AddressError::Syntax(Rule::AddrSpec, 5),
            ),
            (
                b"Joe <a@void.test",
                AddressError::Syntax(Rule::AngleAddr, 16),
            ),
            (
                b"<@a.test@b.test:c@void.test>",
                AddressError::Syntax(Rule::AngleAddr, 8),
            ),
            (b"Joe;", AddressError::Syntax(Rule::Mailbox, 3)),
            (
                b"a@void.test,;",
                AddressError::Syntax(Rule::AddressList, 12),
            ),
        ];
        for (input, error) in cases {
            assert_eq!(address_list(input, &LIMITS), Err(error), "{input:?}");
        }
    }
}
