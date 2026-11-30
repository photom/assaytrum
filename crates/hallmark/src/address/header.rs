//! The header address parser: the addr-spec of RFC 5322 §3.4.1, with comments and folding white
//! space (§3.2.2), quoted strings (§3.2.4), domain literals, the obsolete local part and domain
//! of §4.4, and the UTF-8 of RFC 6532 §3.2 (ADS-010).

#![cfg_attr(not(test), expect(dead_code, reason = "the From field comes later"))]

use super::parts::{Host, LocalPart};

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
}

/// Why an address doesn't parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddressError {
    /// The rule that failed, and the offset where it failed (PAR-001).
    Syntax(Rule, usize),
    /// Comments nest deeper than `comment_depth` (HDR-011, SAF-002), with the offset of the `(`
    /// that crosses it.
    CommentDepth(usize),
}

/// An addr-spec: a local part and a domain or domain literal (RFC 5322 §3.4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AddrSpec {
    /// The local part.
    pub(crate) local_part: LocalPart,
    /// The domain or domain literal.
    pub(crate) host: Host,
}

/// Reads all of `input` as an addr-spec with the CFWS around it. `depth` is `comment_depth`.
pub(crate) fn addr_spec(input: &[u8], depth: usize) -> Result<AddrSpec, AddressError> {
    let _ = (input, depth);
    Err(AddressError::Syntax(Rule::AddrSpec, 0))
}

#[cfg(test)]
mod tests {
    use super::{AddrSpec, AddressError, Rule, addr_spec};
    use crate::address::parts::{DomainName, Host, Literal, LocalPart};
    use std::ops::Range;

    /// The default of `comment_depth`.
    const DEPTH: usize = 16;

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
        let cases: [(&[u8], AddressError); 11] = [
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
        ];
        for (input, error) in cases {
            assert_eq!(addr_spec(input, DEPTH), Err(error), "{input:?}");
        }
    }
}
