//! The parts that both address parsers return: a local part, and a domain name, an address
//! literal or a domain literal (ADS-001).

#![cfg_attr(not(test), expect(dead_code, reason = "the checks come later"))]

#[cfg(feature = "unstable-dkim2")]
use crate::idna::lookup::lookup_form;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Range;

/// A local part, as written and without its quoting (ADS-006).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalPart {
    /// Where the input writes it.
    pub(crate) written: Range<usize>,
    /// The value: without the quotes, the backslash of each quoted pair and the CRLF of each fold
    /// in a quoted string, and without the comments and folding white space of an obsolete local
    /// part (RFC 5322 §3.2.4, §4.4).
    pub(crate) value: Vec<u8>,
}

/// A domain name, as written and as its labels read. The lookup form comes from
/// `idna::lookup` on the value, and the public `Domain` of results carries both (ADS-002).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DomainName {
    /// Where the input writes it.
    pub(crate) written: Range<usize>,
    /// The labels joined by dots, without the comments and folding white space of an obsolete
    /// domain (RFC 5322 §4.4).
    pub(crate) value: Vec<u8>,
}

impl DomainName {
    /// The lookup form of the domain (ADS-002), or `None` when it has none. The address parsers
    /// read the labels as UTF-8.
    #[cfg(feature = "unstable-dkim2")]
    pub(crate) fn lookup(&self) -> Option<String> {
        let text = core::str::from_utf8(&self.value).ok()?;
        lookup_form(text).ok()
    }
}

/// What an address literal (RFC 5321 §4.1.3) or a domain literal (RFC 5322 §3.4.1) holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Literal {
    /// An IPv4 address.
    V4(Ipv4Addr),
    /// An IPv6 address, after the tag `IPv6:`.
    V6(Ipv6Addr),
    /// A General-address-literal: a Standardized-tag other than `IPv6` in any case (RFC 5234
    /// §2.3), a colon and dcontent.
    General,
    /// A domain literal of a header address (RFC 5322 §3.4.1), whose dtext no grammar reads
    /// further.
    Text,
}

/// The part after the `@`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Host {
    /// A domain name.
    Domain(DomainName),
    /// An address literal or a domain literal, where the input writes it with its brackets, and
    /// what it holds.
    Literal(Range<usize>, Literal),
}
