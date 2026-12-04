//! The SPF record (RFC 7208 §4.5, §4.6, §5 and §6): the choice of the SPF record among the TXT
//! records of a name, and its terms. The parser reads the whole record before any term runs
//! (REC-010).
//!
//! [`Record::parse`] checks the separators, the qualifiers, the names of the mechanisms and
//! the modifiers, and that `redirect` and `exp` appear once. It doesn't yet check the
//! arguments of a mechanism, the value of a modifier, or bytes outside US-ASCII: a mechanism
//! keeps the rest of its term as a range, and a modifier its value. The parsers of those
//! grammars join `Record::parse` before any evaluation reads a record, so that a syntax error
//! anywhere refuses the whole record (RFC 7208 §4.6).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the SPF evaluation comes later")
)]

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
pub(crate) enum Kind {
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

/// A directive: a qualifier and a mechanism (RFC 7208 §4.6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Directive {
    /// The qualifier.
    pub(crate) qualifier: Qualifier,
    /// The mechanism.
    pub(crate) kind: Kind,
    /// The range of the rest of the term after the mechanism's name: its arguments.
    pub(crate) argument: Range<usize>,
    /// The range of the term in the record.
    pub(crate) term: Range<usize>,
}

/// A modifier that hallmark ignores (RFC 7208 §6), which the trace lists.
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
    /// The modifiers hallmark ignores, in record order.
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
            let value = rest_start + 1..rest_start + 1 + value.len();
            return self.modifier(name, name_start, value);
        }
        let kind = kind(name, name_start)?;
        let qualifier = match qualifier {
            Some(qualifier) => qualifier,
            // §4.6.2: a directive with no qualifier has the qualifier `+`.
            None => Qualifier::Pass,
        };
        self.directives.push(Directive {
            qualifier,
            kind,
            argument: rest_start..rest_start + rest.len(),
            term: start..start + text.len(),
        });
        Ok(())
    }

    /// Reads the modifier named `name`, at offset `start`, whose value is at `value` (§6).
    fn modifier(
        &mut self,
        name: &[u8],
        start: usize,
        value: Range<usize>,
    ) -> Result<(), RecordError> {
        if let Some(bad) = bad_name(name) {
            return Err(error(Rule::Name, start + bad));
        }
        if name.eq_ignore_ascii_case(b"redirect") {
            return set_once(&mut self.redirect, value, Rule::Redirect, start);
        }
        if name.eq_ignore_ascii_case(b"exp") {
            return set_once(&mut self.exp, value, Rule::Exp, start);
        }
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
    use super::{Kind, Qualifier, Record, RecordError, Rule, Selection, select};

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

    /// The mechanisms of `text`, which parses, with the ranges of their arguments.
    fn mechanisms(text: &str) -> Vec<(Kind, core::ops::Range<usize>)> {
        let mut out = Vec::new();
        for directive in parse(text).unwrap().directives {
            out.push((directive.kind, directive.argument));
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
        assert_eq!(upper[1].0, Kind::All);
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
        assert_eq!(parsed.directives[0].kind, Kind::All);
        let ip5 = "v=spf1 ip5:192.0.2.1 -all";
        assert_eq!(parse(ip5), broke(ip5, Rule::Mechanism, "ip5"));
    }

    /// REC-011 and RFC 7208 §5: each mechanism keeps the rest of its term for its arguments.
    #[test]
    fn spr_013_mechanism_names_and_arguments() {
        let text =
            "v=spf1 include:i.test a mx//64 ptr:p.test ip4:192.0.2.0/24 exists:e.test Ip6:x all";
        let found = mechanisms(text);
        let kinds = [
            Kind::Include,
            Kind::A,
            Kind::Mx,
            Kind::Ptr,
            Kind::Ip4,
            Kind::Exists,
            Kind::Ip6,
            Kind::All,
        ];
        for (index, kind) in kinds.iter().enumerate() {
            assert_eq!(found[index].0, *kind);
        }
        assert_eq!(found[0].1, range(text, ":i.test"));
        assert_eq!(
            found[1].1,
            range(text, "a ").start + 1..range(text, "a ").start + 1
        );
        assert_eq!(found[2].1, range(text, "//64"));
        assert_eq!(found[4].1, range(text, ":192.0.2.0/24"));
        assert_eq!(found[7].1, text.len()..text.len());
        // With no colon, the whole term is a name, and `a.test` is no mechanism.
        let dotted = "v=spf1 a.test";
        assert_eq!(parse(dotted), broke(dotted, Rule::Mechanism, "a.test"));
    }

    /// The names that the trace records for each rule (`spf.parse`).
    #[test]
    fn spr_010_rule_names() {
        assert_eq!(Rule::Terms.name(), "terms");
        assert_eq!(Rule::Mechanism.name(), "mechanism");
        assert_eq!(Rule::Name.name(), "name");
        assert_eq!(Rule::Redirect.name(), "redirect");
        assert_eq!(Rule::Exp.name(), "exp");
    }
}
