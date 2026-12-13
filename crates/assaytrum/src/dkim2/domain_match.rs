//! The relaxed domain match of draft-09 §7.2, on domains in their lookup form (ADS-002, ADS-003).
//! Each use in §7.1 reads the domain part of an address first and gives a literal no match
//! itself (§7.2 step 2).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use crate::address::{Domain, without_root};

/// What the relaxed domain match of two domains found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Relaxed {
    /// Parameter1 equals Parameter2 once its `removed` leftmost labels are gone, 0 for an exact
    /// match (§7.2 steps 3 and 5).
    Match { removed: usize },
    /// Parameter1 has no dot left before it equals Parameter2 (§7.2 step 4).
    NoMatch,
    /// A domain has no lookup form, so it matches no domain, and the match removes no label from
    /// it (ADS-003, DK2-012).
    NoLookupForm,
}

/// The relaxed domain match of `first`, Parameter1, with `second`, Parameter2 (draft-09 §7.2).
pub(crate) fn relaxed(first: &Domain, second: &Domain) -> Relaxed {
    relaxed_forms(first.lookup.as_deref(), second.lookup.as_deref())
}

/// The relaxed domain match of the lookup forms `first`, Parameter1, and `second`, Parameter2,
/// each `None` for a domain with none (draft-09 §7.2).
pub(crate) fn relaxed_forms(first: Option<&str>, second: Option<&str>) -> Relaxed {
    let (Some(first), Some(second)) = (first, second) else {
        return Relaxed::NoLookupForm;
    };
    // Domains compare without regard to a final dot (ADS-003).
    let second = without_root(second);
    let mut rest = without_root(first);
    let mut removed = 0;
    loop {
        // Step 3: an exact match, without regard to ASCII case.
        if rest.eq_ignore_ascii_case(second) {
            return Relaxed::Match { removed };
        }
        // Steps 4 and 5: with no dot there is no match, and otherwise the leftmost label and the
        // dot after it go.
        let Some((_, parent)) = rest.split_once('.') else {
            return Relaxed::NoMatch;
        };
        rest = parent;
        removed += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::{Relaxed, relaxed};
    use crate::Parties;
    use crate::address::Domain;

    /// The sender as the only party.
    const SENDER: Parties = Parties {
        caller: false,
        dns: false,
        sender: true,
    };

    /// The relaxed domain match of the domains written `first` and `second`.
    fn compare(first: &str, second: &str) -> Relaxed {
        let mut domains = Vec::new();
        for text in [first, second] {
            let domain = match Domain::new(text.as_bytes(), text, SENDER) {
                Ok(domain) | Err((domain, _)) => domain,
            };
            domains.push(domain);
        }
        relaxed(&domains[0], &domains[1])
    }

    /// ADS-002, ADS-003, draft-09 §7.2: matches, with the labels gone from Parameter1.
    #[test]
    fn path_069_matches() {
        let cases = [
            ("Void.TEST", "void.test", 0),
            ("a.b.void.test", "void.test", 2),
            ("sub.void.test", "test", 2),
            ("sub.例え.test", "xn--r8jz45g.test", 1),
        ];
        for (first, second, removed) in cases {
            let found = compare(first, second);
            assert_eq!(found, Relaxed::Match { removed }, "{first} {second}");
        }
    }

    /// draft-09 §7.2: only Parameter1 loses labels, and a label goes whole.
    #[test]
    fn path_070_no_matches() {
        let cases = [
            ("void.test", "sub.void.test"),
            ("evoid.test", "void.test"),
            ("test", "void.test"),
        ];
        for (first, second) in cases {
            let found = compare(first, second);
            assert_eq!(found, Relaxed::NoMatch, "{first} {second}");
        }
    }

    /// ADS-002, ADS-003, draft-09 §7.2: a domain with no lookup form matches no domain.
    #[test]
    fn path_071_domains_with_no_lookup_form() {
        let cases = [
            ("Bücher.void.test", "void.test"),
            ("void.test", "xn--a.test"),
        ];
        for (first, second) in cases {
            let found = compare(first, second);
            assert_eq!(found, Relaxed::NoLookupForm, "{first} {second}");
        }
    }
}
