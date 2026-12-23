//! Domain names as results name them. The header and envelope address
//! parsers stay crate-private.

use crate::idna::lookup::{NoLookupForm, lookup_form};
use crate::{Data, Parties};

pub(crate) mod dkim;
pub(crate) mod envelope;
pub(crate) mod header;
pub(crate) mod parts;

/// A domain name as a result names it (ADS-002).
///
/// assaytrum builds it, and the caller reads its fields. `==` compares the fields as they are;
/// domain names compare in their lookup form without regard to case (ADS-003).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Domain {
    /// The name as the input wrote it, with the parties that control it
    /// (ADS-002, TRC-013).
    pub written: Data,
    /// The lookup form, in ASCII with A-labels, or `None` when the conversion
    /// failed or the labels don't fit (ADS-002 to ADS-004).
    pub lookup: Option<String>,
}

impl Domain {
    /// The domain that the input wrote as `written`, with `from` as the parties that control it,
    /// whose labels read as `value`. With no lookup form, gives the domain with the rule that
    /// `value` broke, for the trace (ADS-002 to ADS-004).
    pub(crate) fn new(
        written: &[u8],
        value: &str,
        from: Parties,
    ) -> Result<Domain, (Domain, NoLookupForm)> {
        let written = Data {
            bytes: written.to_vec(),
            from,
        };
        match lookup_form(value) {
            Ok(lookup) => Ok(Domain {
                written,
                lookup: Some(lookup),
            }),
            Err(broken) => Err((
                Domain {
                    written,
                    lookup: None,
                },
                broken,
            )),
        }
    }
}

/// Whether the lookup forms `first` and `second` name one domain, without regard to ASCII case
/// and to a final dot (ADS-003, RFC 4343, RFC 1034 §3.1). `None`, for a domain with no lookup
/// form, equals nothing, not even itself.
pub(crate) fn same_name(first: Option<&str>, second: Option<&str>) -> bool {
    let (Some(first), Some(second)) = (first, second) else {
        return false;
    };
    without_root(first).eq_ignore_ascii_case(without_root(second))
}

/// `name` without the final dot that writes the root, if it has one (RFC 1034 §3.1).
pub(crate) fn without_root(name: &str) -> &str {
    match name.strip_suffix('.') {
        Some(relative) => relative,
        None => name,
    }
}

#[cfg(test)]
mod tests {
    use super::{Domain, same_name};
    use crate::Parties;
    use crate::address::header::{ListLimits, address_list};
    use crate::address::parts::Host;
    use crate::idna::label::Broken;
    use crate::idna::lookup::{LabelRule, NoLookupForm};

    /// The sender as the only party.
    const SENDER: Parties = Parties {
        caller: false,
        dns: false,
        sender: true,
    };

    /// The defaults of `comment_depth`, `mailbox_count` and `address_size`.
    const LIMITS: ListLimits = ListLimits {
        comment_depth: 16,
        mailbox_count: 64,
        address_size: 1024,
    };

    /// The domain of the one mailbox of the From value `input`, and the rule its value broke, if
    /// any.
    fn domain(input: &str) -> (Domain, Option<NoLookupForm>) {
        let list = address_list(input.as_bytes(), &LIMITS).unwrap();
        let host = &list.mailboxes[0].addr_spec.host;
        let Host::Domain(name) = host else {
            panic!("{input}: {host:?}");
        };
        let written = input.as_bytes().get(name.written.clone()).unwrap();
        let value = std::str::from_utf8(&name.value).unwrap();
        match Domain::new(written, value, SENDER) {
            Ok(domain) => (domain, None),
            Err((domain, broken)) => (domain, Some(broken)),
        }
    }

    /// ADS-002, ADS-004 and TRC-013: the written form with its parties, and the lookup form or
    /// the rule that breaks it (DOM-054).
    #[test]
    fn dom_054_domains_from_header_addresses() {
        let (void, broken) = domain("a@Void . TEST");
        assert_eq!(void.written.bytes, b"Void . TEST");
        assert_eq!(void.written.from, SENDER);
        assert_eq!(void.lookup.as_deref(), Some("Void.TEST"));
        assert_eq!(broken, None);
        let (idn, _) = domain("a@例え.test");
        assert_eq!(idn.lookup.as_deref(), Some("xn--r8jz45g.test"));
        let (upper, broken) = domain("a@Bücher.test");
        assert_eq!(upper.written.bytes, "Bücher.test".as_bytes());
        assert_eq!(upper.lookup, None);
        let rule = LabelRule::Label(Broken::Disallowed('B'));
        assert_eq!(broken, Some(NoLookupForm::Label { label: 1, rule }));
    }

    /// Whether `first` and `second` name one domain.
    fn same(first: &Domain, second: &Domain) -> bool {
        same_name(first.lookup.as_deref(), second.lookup.as_deref())
    }

    /// ADS-003, RFC 4343 and RFC 1034 §3.1: domains compare in their lookup form without regard
    /// to case and to a final dot, and one without a lookup form equals nothing (DOM-009,
    /// DOM-055).
    #[test]
    fn dom_009_055_comparison() {
        let lower = domain("a@void.test").0;
        assert!(same(&domain("a@Void.TEST").0, &lower));
        let encoded = domain("a@XN--R8JZ45G.test").0;
        assert!(same(&domain("a@例え.test").0, &encoded));
        assert!(!same(&lower, &encoded));
        let upper = domain("a@Bücher.test").0;
        assert!(!same(&upper, &upper));
        let rooted = Domain::new(b"Void.TEST.", "Void.TEST.", SENDER).unwrap();
        assert!(same(&rooted, &lower));
    }
}
