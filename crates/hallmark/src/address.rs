//! Domain names as results name them. The header and envelope address
//! parsers stay crate-private.

use crate::idna::lookup::NoLookupForm;
use crate::{Data, Parties};

pub(crate) mod envelope;
pub(crate) mod header;
pub(crate) mod parts;

/// A domain name as a result names it (ADS-002).
///
/// hallmark builds it, and the caller reads its fields.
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
    /// whose labels read as `value`. Gives also the rule that `value` broke when it has no lookup
    /// form, for the trace (ADS-002 to ADS-004).
    #[cfg_attr(not(test), expect(dead_code, reason = "the checks come later"))]
    pub(crate) fn new(
        written: &[u8],
        value: &str,
        from: Parties,
    ) -> (Domain, Option<NoLookupForm>) {
        let _ = (written, value, from);
        let written = Data {
            bytes: Vec::new(),
            from,
        };
        (
            Domain {
                written,
                lookup: None,
            },
            None,
        )
    }

    /// Whether the two domains have the same lookup form, without regard to ASCII case (ADS-003,
    /// RFC 4343). A domain with no lookup form is the same as no domain.
    #[cfg_attr(not(test), expect(dead_code, reason = "the checks come later"))]
    pub(crate) fn same_name(&self, other: &Domain) -> bool {
        let _ = other;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::Domain;
    use crate::Parties;
    use crate::address::header::addr_spec;
    use crate::address::parts::Host;
    use crate::idna::label::Broken;
    use crate::idna::lookup::{LabelRule, NoLookupForm};

    /// The sender as the only party.
    const SENDER: Parties = Parties {
        caller: false,
        dns: false,
        sender: true,
    };

    /// The domain of the header address `input`, and the rule its value broke, if any.
    fn domain(input: &str) -> (Domain, Option<NoLookupForm>) {
        let spec = addr_spec(input.as_bytes(), 16).unwrap();
        let Host::Domain(name) = spec.host else {
            panic!("{input}: {:?}", spec.host);
        };
        let written = input.as_bytes().get(name.written).unwrap();
        Domain::new(written, std::str::from_utf8(&name.value).unwrap(), SENDER)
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

    /// ADS-003 and RFC 4343: domains compare in their lookup form without regard to case, and
    /// one without a lookup form equals nothing (DOM-009, DOM-055).
    #[test]
    fn dom_009_055_comparison() {
        assert!(domain("a@Void.TEST").0.same_name(&domain("a@void.test").0));
        assert!(
            domain("a@例え.test")
                .0
                .same_name(&domain("a@XN--R8JZ45G.test").0)
        );
        let upper = domain("a@Bücher.test").0;
        assert!(!upper.same_name(&upper));
    }
}
