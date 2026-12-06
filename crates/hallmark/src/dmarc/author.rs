//! The author domain: what the From fields give DMARC (RFC 9989 §5.3.1, RFC 7489 §6.6.1,
//! DMC-002). One From field that parses, whose mailboxes all name one domain with a lookup form,
//! gives that domain. From fields that DMARC can't read as one domain are a threat (RFC 9989
//! §11.5, ADR 0075), and From fields that show no domain a domain owner could protect leave
//! DMARC not applied.

use super::discovery::FROM_SENDER;
use crate::HeaderLimit;
use crate::address::Domain;
use crate::address::header::{ListLimits, address_list};
use crate::address::parts::Host;
use std::collections::HashSet;

/// What the From fields give DMARC (DMC-002, ADR 0075).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Found {
    /// One author domain, written as its first mailbox writes it.
    One(Domain),
    /// A threat, with every case the From fields show (RFC 9989 §11.5).
    Threat(Threats),
    /// No domain that a domain owner could protect, so DMARC isn't applied.
    NotApplied(Missing),
}

/// The cases that make the From fields a threat. At least one holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Threats {
    /// The From fields name more than one domain with a lookup form.
    pub(crate) several_domains: bool,
    /// The message has more than one From field (RFC 5322 §3.6).
    pub(crate) several_from_fields: bool,
    /// A domain literal sits next to a domain that isn't a literal.
    pub(crate) domain_literal: bool,
    /// A domain has no lookup form (ADS-002).
    pub(crate) no_lookup_form: bool,
    /// A From field doesn't parse, including one over a limit of the address parser.
    pub(crate) from_unparsable: bool,
    /// The header limit that stopped the splitter, past which a From field may lie (SAF-002).
    pub(crate) header_limit: Option<HeaderLimit>,
}

/// Why DMARC isn't applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Missing {
    /// The message has no From field.
    NoFrom,
    /// The one From field holds no mailbox, such as an empty group (RFC 6854).
    NoMailbox,
    /// The one From field holds only domain literals (ADS-005).
    DomainLiteral,
}

/// The domain of one mailbox.
enum Read {
    /// A domain with a lookup form, and its name as the set of distinct domains keys it.
    Lookup(Domain, String),
    /// A domain literal.
    Literal,
    /// A domain with no lookup form.
    Invalid,
}

/// What `values`, the From field values that the splitter gave in header order, give DMARC,
/// with `header_limit`, the header limit that stopped the splitter, if one did.
pub(crate) fn author_domain(
    values: &[&[u8]],
    header_limit: Option<HeaderLimit>,
    limits: &ListLimits,
) -> Found {
    let mut from_unparsable = false;
    let mut reads = Vec::new();
    for value in values {
        match reads_of(value, limits) {
            Some(read) => reads.extend(read),
            None => from_unparsable = true,
        }
    }
    let no_mailbox = reads.is_empty();
    let mut domains = Vec::new();
    let mut names = HashSet::new();
    let (mut literal, mut named, mut invalid) = (false, false, false);
    for read in reads {
        match read {
            Read::Lookup(domain, name) => {
                named = true;
                if names.insert(name) {
                    domains.push(domain);
                }
            }
            Read::Literal => literal = true,
            Read::Invalid => (named, invalid) = (true, true),
        }
    }
    let threats = Threats {
        several_domains: domains.len() > 1,
        several_from_fields: values.len() > 1,
        domain_literal: literal && named,
        no_lookup_form: invalid,
        from_unparsable,
        header_limit,
    };
    if threats.any() {
        Found::Threat(threats)
    } else if let Some(domain) = domains.into_iter().next() {
        Found::One(domain)
    } else if values.is_empty() {
        Found::NotApplied(Missing::NoFrom)
    } else if no_mailbox {
        Found::NotApplied(Missing::NoMailbox)
    } else {
        Found::NotApplied(Missing::DomainLiteral)
    }
}

impl Threats {
    /// Whether any case holds.
    fn any(&self) -> bool {
        self.several_domains
            || self.several_from_fields
            || self.domain_literal
            || self.no_lookup_form
            || self.from_unparsable
            || self.header_limit.is_some()
    }
}

/// The name of `domain` as the set of distinct domains keys it: its lookup form in lowercase,
/// without the final dot, since domains compare in lookup form without regard to ASCII case and
/// to a final dot (ADS-003), as `Domain::same_name` does. A set keeps many mailboxes linear.
fn name_key(domain: &Domain) -> Option<String> {
    let lookup = domain.lookup.as_deref()?;
    let name = match lookup.strip_suffix('.') {
        Some(relative) => relative,
        None => lookup,
    };
    Some(name.to_ascii_lowercase())
}

/// The domains of the mailboxes of the From field `value`, or `None` when it doesn't parse.
fn reads_of(value: &[u8], limits: &ListLimits) -> Option<Vec<Read>> {
    let list = address_list(value, limits).ok()?;
    let mut reads = Vec::new();
    for mailbox in list.mailboxes {
        let read = match mailbox.addr_spec.host {
            Host::Literal(..) => Read::Literal,
            Host::Domain(name) => {
                // The parser read the whole value as UTF-8, and a domain's labels end at ASCII.
                let text = std::str::from_utf8(&name.value).ok()?;
                match Domain::new(value.get(name.written)?, text, FROM_SENDER) {
                    Ok(domain) => match name_key(&domain) {
                        Some(name) => Read::Lookup(domain, name),
                        None => Read::Invalid,
                    },
                    Err(_) => Read::Invalid,
                }
            }
        };
        reads.push(read);
    }
    Some(reads)
}

#[cfg(test)]
mod tests {
    use super::{Found, Missing, Threats, author_domain};
    use crate::HeaderLimit;
    use crate::address::header::ListLimits;

    /// The defaults of `comment_depth`, `mailboxes` and `address_size`.
    const LIMITS: ListLimits = ListLimits {
        comment_depth: 16,
        mailboxes: 64,
        address_size: 1024,
    };

    /// What the From field values `values` give, with `header_limit`.
    fn read(values: &[&str], header_limit: Option<HeaderLimit>) -> Found {
        let mut bytes = Vec::new();
        for value in values {
            bytes.push(value.as_bytes());
        }
        author_domain(&bytes, header_limit, &LIMITS)
    }

    /// The threat with `cases`, one letter for each case that holds, in the order of `Threats`:
    /// `d`omains, `f`ields, `l`iteral, `n`o lookup form, `u`nparsable; and `header_limit`.
    fn threat(cases: &str, header_limit: Option<HeaderLimit>) -> Found {
        Found::Threat(Threats {
            several_domains: cases.contains('d'),
            several_from_fields: cases.contains('f'),
            domain_literal: cases.contains('l'),
            no_lookup_form: cases.contains('n'),
            from_unparsable: cases.contains('u'),
            header_limit,
        })
    }

    /// The lookup form of the author domain that `values` give.
    fn one(values: &[&str]) -> String {
        match read(values, None) {
            Found::One(domain) => domain.lookup.unwrap(),
            other => panic!("{values:?}: {other:?}"),
        }
    }

    /// RFC 9989 §5.3.1, DMC-002, ADS-003: one From field whose mailboxes name one domain gives
    /// it, compared without regard to case and in lookup form, as the first mailbox writes it
    /// (ADDR-007, ADDR-097, ADDR-098).
    #[test]
    fn addr_007_097_098_one_author_domain() {
        assert_eq!(one(&[" a@void.test, b@void.test"]), "void.test");
        assert_eq!(one(&[" a@Void.TEST, b@void.test"]), "Void.TEST");
        assert_eq!(
            one(&[" a@例え.test, b@xn--r8jz45g.test"]),
            "xn--r8jz45g.test"
        );
    }

    /// RFC 9989 §11.5, ADR 0075: more than one domain, more than one From field, a domain
    /// literal next to another domain, a domain with no lookup form and a field that doesn't
    /// parse are threats, each listed (ADDR-005, ADDR-013, ADDR-015, ADDR-016, ADDR-021,
    /// ADDR-091, ADDR-092, ADDR-094, ADDR-099, ADDR-100, ADDR-102, FLD-055).
    #[test]
    fn addr_005_013_015_016_021_091_092_094_099_100_102_fld_055_threats() {
        let cases: [(&[&str], &str); 12] = [
            (&[" A Group:Ed Jones <c@a.test>,joe@where.test;"], "d"),
            (&[" <a@void.test"], "u"),
            (&[" a@void.test", " b@other.test"], "df"),
            (&[" a@void.test", " b@void.test"], "f"),
            (&[" a@[192.0.2.1], b@void.test"], "l"),
            (&[" a@xn--a.test"], "n"),
            (&[" a@xn--a.test, b@void.test"], "n"),
            (&[" a@[192.0.2.1]", " b@[192.0.2.2]"], "f"),
            (&[" a@void.test."], "u"),
            (&[" a@Bücher.test"], "n"),
            (&[" a@[192.0.2.1], b@xn--a.test"], "ln"),
            (&[" a@void.test\n"], "u"),
        ];
        for (values, expected) in cases {
            assert_eq!(read(values, None), threat(expected, None), "{values:?}");
        }
    }

    /// SAF-002, ADR 0075: a From field over the `mailboxes` limit doesn't parse, and a header
    /// limit is a threat that names the limit, with the cases of the fields read before it
    /// (ADDR-095, and the author domain's part of FLD-056: the splitter's part comes with the
    /// evaluation).
    #[test]
    fn addr_095_and_header_limits() {
        let mut limits = LIMITS;
        limits.mailboxes = 2;
        let values: [&[u8]; 1] = [b" a@void.test, b@void.test, c@void.test"];
        assert_eq!(author_domain(&values, None, &limits), threat("u", None));
        for limit in [
            HeaderLimit::HeaderFields,
            HeaderLimit::HeaderFieldSize,
            HeaderLimit::HeaderSectionSize,
        ] {
            assert_eq!(
                read(&[" a@void.test"], Some(limit)),
                threat("", Some(limit))
            );
            let several = read(&[" a@void.test", " b@other.test"], Some(limit));
            assert_eq!(several, threat("df", Some(limit)));
        }
        let none = read(&[], Some(HeaderLimit::HeaderFields));
        assert_eq!(none, threat("", Some(HeaderLimit::HeaderFields)));
    }

    /// DMC-002, ADS-005, ADR 0075: no From field, one with no mailbox, and one with only domain
    /// literals leave DMARC not applied (ADDR-006, ADDR-020, ADDR-093, ADDR-096).
    #[test]
    fn addr_006_020_093_096_not_applied() {
        let cases: [(&[&str], Missing); 4] = [
            (&[], Missing::NoFrom),
            (&[" Undisclosed recipients:;"], Missing::NoMailbox),
            (&[" a@[192.0.2.1]"], Missing::DomainLiteral),
            (&[" a@[192.0.2.1], b@[192.0.2.2]"], Missing::DomainLiteral),
        ];
        for (values, missing) in cases {
            assert_eq!(read(values, None), Found::NotApplied(missing), "{values:?}");
        }
    }
}
