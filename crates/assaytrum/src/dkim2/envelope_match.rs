//! The envelope comparison of the DKIM2 chain of custody (draft-09 §12.2, §14.4): MAIL FROM
//! against the decoded `mf=`, and a RCPT TO against a path of the decoded `rt=`, with local
//! parts as written (ADR 0016), domains in their lookup form without regard to case (ADS-003),
//! and address literals as written without regard to case (ADR 0084).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use super::fields::signature::Recorded;
use crate::address::envelope::{ForwardPath, Mailbox, ReversePath};
use crate::address::parts::{DomainName, Host};
use crate::address::without_root;
use crate::idna::lookup::lookup_form;

/// What comparing a path of the envelope with a path that a signature recorded found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathMatch {
    /// The paths match.
    Match,
    /// The paths don't match. `quoting` is set when the hosts match and the local parts differ
    /// only in their quoting, which RFC 5321 §4.1.2 reads as one mailbox, for the hint of
    /// ADS-024.
    NoMatch { quoting: bool },
}

/// Compares MAIL FROM, the path `sent` read from `octets`, with `recorded`, the path of `mf=`.
pub(crate) fn mail_from(
    octets: &[u8],
    sent: &ReversePath,
    recorded: &Recorded<ReversePath>,
) -> PathMatch {
    match (sent, &recorded.path) {
        // RFC 5321 §4.1.1.2: the null path `<>` matches only itself.
        (ReversePath::Null, ReversePath::Null) => PathMatch::Match,
        (ReversePath::Mailbox(left), ReversePath::Mailbox(right)) => {
            mailbox(octets, left, &recorded.octets, right)
        }
        (ReversePath::Null, ReversePath::Mailbox(_))
        | (ReversePath::Mailbox(_), ReversePath::Null) => PathMatch::NoMatch { quoting: false },
    }
}

/// Compares a RCPT TO, the path `sent` read from `octets`, with `recorded`, a path of `rt=`.
pub(crate) fn rcpt_to(
    octets: &[u8],
    sent: &ForwardPath,
    recorded: &Recorded<ForwardPath>,
) -> PathMatch {
    match (sent, &recorded.path) {
        // RFC 5321 §4.1.1.3: `<Postmaster>` matches only itself, and its local part compares
        // as written (ADR 0016). The octets of the path are the path alone.
        (ForwardPath::Postmaster, ForwardPath::Postmaster) if octets == recorded.octets => {
            PathMatch::Match
        }
        (ForwardPath::Postmaster, ForwardPath::Postmaster) => PathMatch::NoMatch { quoting: false },
        (ForwardPath::Mailbox(left), ForwardPath::Mailbox(right)) => {
            mailbox(octets, left, &recorded.octets, right)
        }
        (ForwardPath::Postmaster, ForwardPath::Mailbox(_))
        | (ForwardPath::Mailbox(_), ForwardPath::Postmaster) => {
            PathMatch::NoMatch { quoting: false }
        }
    }
}

/// Compares the mailbox `left`, read from `left_octets`, with `right`, read from
/// `right_octets`. The parser leaves a source route out of a mailbox (RFC 5321 §4.1.2).
fn mailbox(left_octets: &[u8], left: &Mailbox, right_octets: &[u8], right: &Mailbox) -> PathMatch {
    let hosts = same_host(left_octets, &left.host, right_octets, &right.host);
    let (Some(left_written), Some(right_written)) = (
        left_octets.get(left.local_part.written.clone()),
        right_octets.get(right.local_part.written.clone()),
    ) else {
        return PathMatch::NoMatch { quoting: false };
    };
    // ADR 0016: local parts compare as written, quotes and backslashes included.
    if hosts && left_written == right_written {
        return PathMatch::Match;
    }
    // The local parts differ as written, and the hint needs them to have one value.
    let quoting = hosts && left.local_part.value == right.local_part.value;
    PathMatch::NoMatch { quoting }
}

/// Whether the host `left`, read from `left_octets`, matches `right`, read from
/// `right_octets`: two domains with the same lookup form, or two address literals written the
/// same, each without regard to ASCII case.
fn same_host(left_octets: &[u8], left: &Host, right_octets: &[u8], right: &Host) -> bool {
    match (left, right) {
        (Host::Domain(left), Host::Domain(right)) => {
            let (Some(left), Some(right)) = (lookup(left), lookup(right)) else {
                // ADS-003: a domain with no lookup form matches no domain.
                return false;
            };
            without_root(&left).eq_ignore_ascii_case(without_root(&right))
        }
        // ADR 0084: brackets included.
        (Host::Literal(left, _), Host::Literal(right, _)) => {
            match (
                left_octets.get(left.clone()),
                right_octets.get(right.clone()),
            ) {
                (Some(left), Some(right)) => left.eq_ignore_ascii_case(right),
                _ => false,
            }
        }
        (Host::Domain(_), Host::Literal(..)) | (Host::Literal(..), Host::Domain(_)) => false,
    }
}

/// The lookup form of `name`, whose labels the envelope parser read as UTF-8 (ADS-002).
fn lookup(name: &DomainName) -> Option<String> {
    let text = core::str::from_utf8(&name.value).ok()?;
    lookup_form(text).ok()
}

#[cfg(test)]
mod tests {
    use super::PathMatch::{Match, NoMatch};
    use super::{PathMatch, mail_from, rcpt_to};
    use crate::address::envelope::{forward_path, reverse_path};
    use crate::dkim2::fields::signature::Recorded;

    /// The default `address_size`.
    const SIZE: usize = 1024;

    /// MAIL FROM `sent` compared with an `mf=` that decodes to `recorded`.
    fn from(sent: &str, recorded: &str) -> PathMatch {
        let path = reverse_path(sent.as_bytes(), SIZE).unwrap();
        let octets = recorded.as_bytes().to_vec();
        let recorded = Recorded {
            path: reverse_path(&octets, SIZE).unwrap(),
            octets,
        };
        mail_from(sent.as_bytes(), &path, &recorded)
    }

    /// RCPT TO `sent` compared with an `rt=` path that decodes to `recorded`.
    fn to(sent: &str, recorded: &str) -> PathMatch {
        let path = forward_path(sent.as_bytes(), SIZE).unwrap();
        let octets = recorded.as_bytes().to_vec();
        let recorded = Recorded {
            path: forward_path(&octets, SIZE).unwrap(),
            octets,
        };
        rcpt_to(sent.as_bytes(), &path, &recorded)
    }

    /// ADS-024, draft-09 §12.2, §14.4: domains compare without regard to case.
    #[test]
    fn path_060_domain_case() {
        assert_eq!(from("<a@VOID.test>", "<a@void.test>"), Match);
    }

    /// ADS-024, ADR 0016, draft-09 §12.2, §14.4: local parts are case-sensitive.
    #[test]
    fn path_061_local_part_case() {
        let found = from("<A@void.test>", "<a@void.test>");
        assert_eq!(found, NoMatch { quoting: false });
    }

    /// ADS-024, draft-09 §18: domains compare in their lookup form.
    #[test]
    fn path_062_lookup_forms() {
        assert_eq!(from("<a@例え.test>", "<a@xn--r8jz45g.test>"), Match);
    }

    /// ADS-024, ADR 0016, draft-09 §14.4, RFC 5321 §4.1.2: local parts differ in quoting.
    #[test]
    fn path_063_quoting_in_mail_from() {
        let found = from("<\"a\"@void.test>", "<a@void.test>");
        assert_eq!(found, NoMatch { quoting: true });
    }

    /// ADS-024, ADR 0016, draft-09 §10.5, RFC 5321 §4.1.2: a source route in MAIL FROM.
    #[test]
    fn path_064_source_route_in_mail_from() {
        assert_eq!(from("<@relay.test:a@void.test>", "<a@void.test>"), Match);
    }

    /// ADS-024, ADR 0016, draft-09 §10.6, §14.4, RFC 5321 §4.1.2: quoting in RCPT TO.
    #[test]
    fn path_067_quoting_in_rcpt_to() {
        let found = to("<\"b\"@void.test>", "<b@void.test>");
        assert_eq!(found, NoMatch { quoting: true });
    }

    /// ADS-024, ADR 0016, draft-09 §10.5, RFC 5321 §4.1.2: a source route in `mf=`.
    #[test]
    fn path_068_source_route_in_mf() {
        assert_eq!(from("<a@void.test>", "<@relay.test:a@void.test>"), Match);
    }

    /// ADR 0084, draft-09 §14.4, RFC 5321 §4.1.3: address literals as written.
    #[test]
    fn path_072_address_literals() {
        let cases = [
            ("<a@[IPv6:::1]>", "<a@[ipv6:::1]>", Match),
            (
                "<a@[IPv6:::1]>",
                "<a@[IPv6:0::1]>",
                NoMatch { quoting: false },
            ),
            (
                "<a@[IPv6:::1]>",
                "<a@ipv6.void.test>",
                NoMatch { quoting: false },
            ),
            ("<a@[192.0.2.1]>", "<a@[192.0.2.1]>", Match),
        ];
        for (sent, recorded, expected) in cases {
            assert_eq!(from(sent, recorded), expected, "{sent} {recorded}");
        }
    }

    /// ADS-024, ADR 0016, RFC 5321 §4.1.1.2, §4.1.1.3: the null path, `<Postmaster>` as
    /// written, and the hint only when the hosts match.
    #[test]
    fn path_073_null_postmaster_and_the_hint() {
        assert_eq!(from("<>", "<>"), Match);
        assert_eq!(from("<>", "<a@void.test>"), NoMatch { quoting: false });
        assert_eq!(to("<Postmaster>", "<Postmaster>"), Match);
        let case = to("<Postmaster>", "<postmaster>");
        assert_eq!(case, NoMatch { quoting: false });
        let domain = to("<Postmaster>", "<postmaster@void.test>");
        assert_eq!(domain, NoMatch { quoting: false });
        let hosts = from("<\"a\"@void.test>", "<a@other.test>");
        assert_eq!(hosts, NoMatch { quoting: false });
    }

    /// ADS-002, ADS-003, ADS-024: a domain with no lookup form matches no domain, not even
    /// itself.
    #[test]
    fn path_074_domains_with_no_lookup_form() {
        let found = from("<a@Bücher.test>", "<a@Bücher.test>");
        assert_eq!(found, NoMatch { quoting: false });
    }
}
