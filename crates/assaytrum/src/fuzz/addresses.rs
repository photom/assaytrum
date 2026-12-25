//! The fuzz entry points of the address parsers and of the lookup form of domain names.

use core::ops::Range;

use super::range_within;
use crate::Limits;
use crate::address::dkim::{identity, selector, signing_domain};
use crate::address::envelope::{
    Mailbox, Octets, PathError, ReversePath, broken_path, helo, reverse_path,
};
use crate::address::header::{AddrSpec, AddressError, ListLimits, address_list};
use crate::address::parts::{DomainName, Host};
use crate::address::without_root;
#[cfg(feature = "unstable-dkim2")]
use crate::address::{dkim::dkim2_domain, envelope::ForwardPath, envelope::forward_path};
use crate::idna::label::Broken;
use crate::idna::lookup::{LabelRule, NoLookupForm, lookup_form, unicode_form};
use crate::limits::as_size;

/// Runs the header address parser on `input` with the default limits, and with small ones that a
/// short input reaches (ADDR-090). Returns whether each error has an offset within `input` or at
/// its end, and whether the mailboxes of each list lie within `input` in order, keep to the
/// limits and read the same when their address stands alone.
pub fn header_addresses(input: &[u8]) -> bool {
    let limits = Limits::default();
    let usual = ListLimits {
        comment_depth: as_size(limits.comment_depth),
        mailbox_count: as_size(limits.mailbox_count),
        address_size: as_size(limits.address_size),
    };
    let small = ListLimits {
        comment_depth: 2,
        mailbox_count: 2,
        address_size: 12,
    };
    mailboxes(input, &usual) && mailboxes(input, &small)
}

/// What [`header_addresses`] checks, for one set of limits.
fn mailboxes(input: &[u8], limits: &ListLimits) -> bool {
    let list = match address_list(input, limits) {
        Ok(list) => list,
        Err(
            AddressError::Syntax(_, at)
            | AddressError::CommentDepth(at)
            | AddressError::MailboxCount(at)
            | AddressError::TooLong(at),
        ) => return at <= input.len(),
    };
    let mut kept = list.mailboxes.len() <= limits.mailbox_count;
    let mut end = 0;
    for mailbox in &list.mailboxes {
        let (local_part, host) = written(&mailbox.addr_spec);
        if let Some(name) = &mailbox.display_name {
            // The `<` stands between the name and the address.
            kept &= match input.get(name.end..local_part.start) {
                Some(between) => between.contains(&b'<'),
                None => false,
            };
            kept &= end <= name.start && name.start < name.end;
        }
        if let Some(group) = mailbox.group {
            kept &= group < list.groups.len();
        }
        kept &= end <= local_part.start && local_part.end < host.start;
        end = host.end;
        kept &= alone(input, &mailbox.addr_spec, limits);
    }
    for group in &list.groups {
        kept &= range_within(group, input);
    }
    kept
}

/// Where the input writes the local part of `addr_spec`, and its domain or literal.
fn written(addr_spec: &AddrSpec) -> (&Range<usize>, &Range<usize>) {
    let host = match &addr_spec.host {
        Host::Domain(name) => &name.written,
        Host::Literal(range, _) => range,
    };
    (&addr_spec.local_part.written, host)
}

/// Whether the parts of `addr_spec` in `input`, which begin and end with no white space and no
/// comment, make a list of one mailbox with an `@` between them. It has the same local part and
/// the same domain or literal.
fn alone(input: &[u8], addr_spec: &AddrSpec, limits: &ListLimits) -> bool {
    let (local_part, host) = written(addr_spec);
    let (Some(local_part), Some(host)) = (input.get(local_part.clone()), input.get(host.clone()))
    else {
        return false;
    };
    for part in [local_part, host] {
        if matches!(part.first(), None | Some(b' ' | b'\t' | b'\r' | b'('))
            || matches!(part.last(), Some(b' ' | b'\t' | b'\n' | b')'))
        {
            return false;
        }
    }
    let Ok(list) = address_list(&[local_part, b"@", host].concat(), limits) else {
        return false;
    };
    let [mailbox] = list.mailboxes.as_slice() else {
        return false;
    };
    let same_host = match (&addr_spec.host, &mailbox.addr_spec.host) {
        (Host::Domain(name), Host::Domain(again)) => name.value == again.value,
        (Host::Literal(_, literal), Host::Literal(_, again)) => literal == again,
        (Host::Domain(_), Host::Literal(..)) | (Host::Literal(..), Host::Domain(_)) => false,
    };
    same_host && addr_spec.local_part.value == mailbox.addr_spec.local_part.value
}

/// Runs the parsers of envelope paths and HELO names on `input`, with the default limit and with
/// a small one, and those of the DKIM tags that hold domain names and addresses (PATH-090).
/// Returns whether each error has an offset within `input` or at its end, or is the limit that
/// `input` passes, and whether each name and mailbox takes up all of `input`, as do the local part
/// and the domain of a MAIL FROM that is no path.
pub fn envelope_addresses(input: &[u8]) -> bool {
    let limits = Limits::default();
    let mut kept = true;
    for limit in [as_size(limits.address_size), 16] {
        kept &= match reverse_path(input, limit) {
            Ok(ReversePath::Null) => input == b"<>",
            Ok(ReversePath::Mailbox(mailbox)) => path(input, &mailbox),
            Err(error) => explained(input, error, limit) && broken(input, error, limit),
        };
        #[cfg(feature = "unstable-dkim2")]
        {
            kept &= match forward_path(input, limit) {
                Ok(ForwardPath::Postmaster) => input.eq_ignore_ascii_case(b"<postmaster>"),
                Ok(ForwardPath::Mailbox(mailbox)) => path(input, &mailbox),
                Err(error) => explained(input, error, limit),
            };
        }
    }
    for limit in [as_size(limits.helo_size), 16] {
        kept &= match helo(input, limit) {
            Ok(Host::Domain(name)) => whole(input, &name),
            Ok(Host::Literal(range, _)) => range == (0..input.len()),
            Err(error) => explained(input, error, limit),
        };
    }
    for octets in [Octets::Ascii, Octets::Utf8] {
        kept &= tag_values(input, octets);
    }
    kept
}

/// What [`envelope_addresses`] checks of the DKIM tags, with `octets` in them.
fn tag_values(input: &[u8], octets: Octets) -> bool {
    #[cfg(feature = "unstable-dkim2")]
    if !name(input, dkim2_domain(input, octets)) {
        return false;
    }
    name(input, signing_domain(input, octets))
        && name(input, selector(input, octets))
        && address(input, octets)
}

/// Whether the identity that `input` holds is all of it, a local part or nothing before the `@`
/// and the domain after it, or an error with an offset.
fn address(input: &[u8], octets: Octets) -> bool {
    let identity = match identity(input, octets) {
        Ok(identity) => identity,
        Err(error) => return explained(input, error, usize::MAX),
    };
    let at = match &identity.local_part {
        Some(local_part) => local_part.written.end,
        None => 0,
    };
    input.get(at) == Some(&b'@')
        && identity.domain.written == (at + 1..input.len())
        && input.ends_with(&identity.domain.value)
}

/// Whether `read` is a name that takes up all of `input`, or an error with an offset.
fn name(input: &[u8], read: Result<DomainName, PathError>) -> bool {
    match read {
        Ok(name) => whole(input, &name),
        Err(error) => explained(input, error, usize::MAX),
    }
}

/// Whether `error` has an offset within `input` or at its end, or is the `limit` that `input`
/// passes.
fn explained(input: &[u8], error: PathError, limit: usize) -> bool {
    match error {
        PathError::Syntax(_, at) => at <= input.len(),
        PathError::TooLong(at) => at == limit && limit < input.len(),
    }
}

/// Whether `name` is all of `input`.
fn whole(input: &[u8], name: &DomainName) -> bool {
    name.written == (0..input.len()) && name.value == input
}

/// Whether `mailbox` ends the path `input`, with a local part.
fn path(input: &[u8], mailbox: &Mailbox) -> bool {
    let local_part = &mailbox.local_part.written;
    !local_part.is_empty() && enclosed(input, local_part, &mailbox.host)
}

/// Whether the local part, which can be empty, and the domain that `input` names although it is no
/// path, for the `error` of the path parser, end it like those of a path.
fn broken(input: &[u8], error: PathError, limit: usize) -> bool {
    match broken_path(input, error) {
        Ok(path) => enclosed(input, &path.local_part, &path.host),
        Err(error) => explained(input, error, limit),
    }
}

/// Whether `input` ends with `local_part` after the `<` or the `:` of a source route, an `@`,
/// `host` and `>`.
fn enclosed(input: &[u8], local_part: &Range<usize>, host: &Host) -> bool {
    let Range { start, end: at } = *local_part;
    let host = match host {
        Host::Domain(name) => {
            if input.get(name.written.clone()) != Some(&name.value[..]) {
                return false;
            }
            &name.written
        }
        Host::Literal(range, _) => range,
    };
    let opened = matches!(input.get(..start), Some([b'<'] | [b'<', .., b':']));
    opened
        && start <= at
        && input.get(at) == Some(&b'@')
        && host.start == at + 1
        && input.get(host.end..) == Some(b">")
}

/// Runs the conversion of a domain name to its lookup form on `input`, when `input` is UTF-8
/// (DOM-090). Returns whether each lookup form is ASCII, fits RFC 1035 §2.3.4, and converts to
/// itself, as its Unicode form does, and whether each failure names a rule that the label it
/// counts to breaks on its own too, except for the Bidi rule, which needs the whole name.
pub fn domain_name(input: &[u8]) -> bool {
    let Ok(name) = core::str::from_utf8(input) else {
        return true;
    };
    match lookup_form(name) {
        Ok(lookup) => {
            let again = match unicode_form(&lookup) {
                Some(unicode) => lookup_form(&unicode),
                None => return false,
            };
            fits(&lookup) && again.as_ref() == Ok(&lookup) && lookup_form(&lookup) == Ok(lookup)
        }
        Err(NoLookupForm::NameLength) => {
            let mut kept = true;
            for label in without_root(name).split('.') {
                kept &= lookup_form(label).is_ok();
            }
            kept
        }
        Err(NoLookupForm::Label { label, rule }) => {
            let Some(before) = label.checked_sub(1) else {
                return false;
            };
            let Some(broken) = without_root(name).split('.').nth(before) else {
                return false;
            };
            match lookup_form(broken) {
                Err(NoLookupForm::Label { rule: alone, .. }) if alone == rule => true,
                // Another label can make the name a Bidi domain name (RFC 5893 §1.4), whose rule
                // comes before the length of the label.
                Ok(_) => rule == LabelRule::Label(Broken::Bidi),
                Err(NoLookupForm::Label { rule: alone, .. }) => {
                    alone == LabelRule::LabelLength && rule == LabelRule::Label(Broken::Bidi)
                }
                Err(NoLookupForm::NameLength) => false,
            }
        }
    }
}

/// Whether `lookup` is ASCII, with labels of 1 to 63 octets that take 255 octets on the wire at
/// most, or the root alone.
fn fits(lookup: &str) -> bool {
    let name = without_root(lookup);
    let mut kept = lookup.is_ascii() && name.len() + 2 <= 255;
    for label in name.split('.') {
        kept &= lookup == "." || (1..=63).contains(&label.len());
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::{domain_name, envelope_addresses, header_addresses};
    use crate::random::Random;

    /// The texts that hold random parts of the grammars, some of them between `<` and `>`.
    fn texts(parts: &[&str], seed: u64) -> Vec<String> {
        let mut random = Random::new(seed);
        let mut texts = Vec::new();
        for _ in 0..4_000 {
            let count = random.below(7);
            let text = random.text(parts, count);
            texts.push(match random.below(3) {
                0 => format!("<{text}>"),
                _ => text,
            });
        }
        texts
    }

    /// Addresses, and parts of header addresses, paths and HELO names.
    const ADDRESSES: [&str; 28] = [
        "a@void.test",
        "a@b,c@d,",
        "b.c@[192.0.2.1]",
        "\"x y\"@void.test",
        "\"\\\"\"@[IPv6:::1]",
        " (d) e . f @ void . (g) test",
        "Joe <",
        "<@a.test,@b.test:",
        "<",
        ">",
        ">",
        ",",
        ",",
        ":",
        ";",
        "(",
        ")",
        " ",
        "\r\n ",
        "\"",
        "\\",
        "[",
        "@",
        "void.test",
        "postmaster",
        "-",
        "\u{e9}",
        "\0",
    ];

    /// SAF-001, PAR-001, RFC 5322 §3.4 and §4.4.
    #[test]
    fn addr_090_any_address_list() {
        for text in texts(&ADDRESSES, 0xa54f_f53a_5f1d_36f1) {
            assert!(header_addresses(text.as_bytes()), "{text:?}");
        }
    }

    /// SAF-001, PAR-001, RFC 5321 §4.1.1.1 and §4.1.2, RFC 6376 §3.5.
    #[test]
    fn path_090_any_path_and_name() {
        for text in texts(&ADDRESSES, 0x510e_527f_ade6_82d1) {
            assert!(envelope_addresses(text.as_bytes()), "{text:?}");
        }
        assert!(envelope_addresses(b"<a@\xff>"));
        assert!(envelope_addresses(b"<\xff@a.test>"));
    }

    /// SAF-001, ADS-004, RFC 5891 §5 and RFC 1035 §2.3.4.
    #[test]
    fn dom_090_any_domain_name() {
        let (long, longer) = ("a".repeat(57), "a".repeat(62));
        let parts = [
            "a",
            "B",
            "7",
            "-",
            "--",
            ".",
            ".",
            "xn--",
            "XN--r8jz45g",
            "xn--bcher-kva",
            "xn---r8jz45g",
            "\u{fc}",
            "\u{4f8b}\u{3048}",
            "\u{5d0}",
            "\u{5d0}\u{5d1}",
            "\u{661}",
            "\u{200d}",
            "\u{301}",
            "\u{df}",
            "\u{c9}",
            "\u{378}",
            &long,
            &longer,
        ];
        for text in texts(&parts, 0x9b05_688c_2b3e_6c1f) {
            assert!(domain_name(text.as_bytes()), "{text:?}");
        }
    }
}
