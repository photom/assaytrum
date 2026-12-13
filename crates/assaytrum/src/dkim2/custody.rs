//! The chain of custody across the DKIM2-Signature fields of a message (draft-09 §7.1, §14.4):
//! `d=` against `mf=` for each signature, then the walk from `i=2` up, in the order of §14.4,
//! the lowest `i=` first within each check (ADR 0085). These checks don't look at the envelope,
//! so a highest signature with `nd=` passes them: the envelope check, which runs before them,
//! judges it.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use super::domain_match::{Relaxed, relaxed_forms};
use super::fields::set::Fields;
use super::fields::signature::{Custody, Recorded, Signature};
use crate::address::envelope::{ForwardPath, ReversePath};
use crate::address::parts::{DomainName, Host};
use crate::address::without_root;

/// A rule of the chain of custody across signatures that the fields broke (draft-09 §14.4).
/// Each index is a place in [`Fields::signatures`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Broken {
    /// The domain of `mf=` doesn't match `d=` under the relaxed domain match (§7.1 item 2).
    MailFromDomain { at: usize },
    /// The signature at `at` has `nd=`, and the signature above it has another `d=` (§7.1
    /// item 1, §12.3).
    Next { at: usize },
    /// The domain of `mf=` matches no `rt=` address of the signature `below` (§7.1 item 1).
    MailFromLink { at: usize, below: usize },
    /// `d=`, of a signature with `mf=<>` or `nd=`, matches no `rt=` address of the signature
    /// `below` (§7.1 item 1, ADR 0085).
    DomainLink { at: usize, below: usize },
}

/// Checks `d=` against `mf=` for each signature of `fields`, then walks the chain from `i=2` up.
/// It leaves the envelope, and an `nd=` in the highest signature, to the envelope check.
pub(crate) fn across(fields: &Fields) -> Result<(), Broken> {
    let order = ascending(fields);
    // §7.1 item 2: no match is sought when `mf=` is `<>` or the signature has `nd=`.
    for (at, signature) in &order {
        if let Custody::Envelope { mail_from, .. } = &signature.custody
            && let ReversePath::Mailbox(mailbox) = &mail_from.path
        {
            let first = form(host_name(&mailbox.host));
            let second = signature.domain.lookup();
            if !relaxed_match(first.as_deref(), second.as_deref()) {
                return Err(Broken::MailFromDomain { at: *at });
            }
        }
    }
    // §7.1 item 1: the i=1 signature isn't checked, and each one above it is checked against
    // the one below, in ascending order.
    for pair in order.windows(2) {
        let [(below, lower), (at, upper)] = pair else {
            continue;
        };
        link(*below, lower, *at, upper)?;
    }
    Ok(())
}

/// The signatures of `fields` in ascending order of `i=`, each with its place in
/// [`Fields::signatures`], as the numbering of §14.2 recorded them.
fn ascending(fields: &Fields) -> Vec<(usize, &Signature)> {
    let mut order = Vec::with_capacity(fields.signature_order.len());
    for at in &fields.signature_order {
        if let Some(placed) = fields.signatures.get(*at) {
            order.push((*at, &placed.field));
        }
    }
    order
}

/// Checks the signature `upper`, at `at`, against `lower`, the one below it at `below`.
fn link(below: usize, lower: &Signature, at: usize, upper: &Signature) -> Result<(), Broken> {
    let recipients = match &lower.custody {
        // §7.1 item 1, §12.3: the d= above an nd= is required to be the same as the nd= value,
        // and the relaxed matches don't apply.
        Custody::Next(next) if same_name(next, &upper.domain) => return Ok(()),
        Custody::Next(_) => return Err(Broken::Next { at: below }),
        Custody::Envelope { recipients, .. } => recipients,
    };
    match &upper.custody {
        // The mf= value is Parameter1, and the rt= value Parameter2.
        Custody::Envelope {
            mail_from:
                Recorded {
                    path: ReversePath::Mailbox(mailbox),
                    ..
                },
            ..
        } => {
            let first = form(host_name(&mailbox.host));
            for recipient in recipients {
                let second = form(address_name(&recipient.path));
                if relaxed_match(first.as_deref(), second.as_deref()) {
                    return Ok(());
                }
            }
            Err(Broken::MailFromLink { at, below })
        }
        // With mf=<> or nd=, the rt= value is Parameter1, and the d= value Parameter2.
        Custody::Envelope {
            mail_from:
                Recorded {
                    path: ReversePath::Null,
                    ..
                },
            ..
        }
        | Custody::Next(_) => {
            let second = upper.domain.lookup();
            for recipient in recipients {
                let first = form(address_name(&recipient.path));
                if relaxed_match(first.as_deref(), second.as_deref()) {
                    return Ok(());
                }
            }
            Err(Broken::DomainLink { at, below })
        }
    }
}

/// Whether the lookup form `first`, Parameter1, matches `second`, Parameter2, under the relaxed
/// domain match. `None` stands for an address literal or `<Postmaster>`, which never match
/// (§7.2 step 2), and for a domain with no lookup form.
fn relaxed_match(first: Option<&str>, second: Option<&str>) -> bool {
    matches!(relaxed_forms(first, second), Relaxed::Match { .. })
}

/// The lookup form of `name`, or `None` for no domain or a domain with no lookup form. Each
/// comparison converts a domain once, outside its loop over `rt=` addresses.
fn form(name: Option<&DomainName>) -> Option<String> {
    name?.lookup()
}

/// The domain of `host`, or `None` for an address literal.
fn host_name(host: &Host) -> Option<&DomainName> {
    match host {
        Host::Domain(name) => Some(name),
        Host::Literal(..) => None,
    }
}

/// The domain of the forward-path `path`, or `None` for an address literal or `<Postmaster>`.
fn address_name(path: &ForwardPath) -> Option<&DomainName> {
    match path {
        ForwardPath::Mailbox(mailbox) => host_name(&mailbox.host),
        ForwardPath::Postmaster => None,
    }
}

/// Whether two domains have the same lookup form, without regard to ASCII case (ADS-003,
/// ADS-008). A domain with no lookup form equals no domain.
fn same_name(first: &DomainName, second: &DomainName) -> bool {
    let (Some(first), Some(second)) = (first.lookup(), second.lookup()) else {
        return false;
    };
    without_root(&first).eq_ignore_ascii_case(without_root(&second))
}

impl Broken {
    /// The string of draft-09 §14.4, with the `i=` digits as written in the header section
    /// `raw` (ADR 0080).
    pub(crate) fn draft_text(&self, raw: &[u8], fields: &Fields) -> Option<String> {
        let text = match *self {
            Broken::MailFromDomain { at } => {
                format!("i={} mf= and d= do not match", digits(raw, fields, at)?)
            }
            Broken::Next { at } => format!("i={} nd= does not match", digits(raw, fields, at)?),
            Broken::MailFromLink { at, below } => format!(
                "i={} mf= does not match the rt= of i={}",
                digits(raw, fields, at)?,
                digits(raw, fields, below)?
            ),
            Broken::DomainLink { at, below } => format!(
                "i={} d= does not match the rt= of i={}",
                digits(raw, fields, at)?,
                digits(raw, fields, below)?
            ),
        };
        Some(format!("FAIL: DKIM2-Signature {text}"))
    }
}

/// The `i=` digits of the signature at `at` of `fields`, as the header section `raw` writes them.
fn digits<'a>(raw: &'a [u8], fields: &Fields, at: usize) -> Option<&'a str> {
    let placed = fields.signatures.get(at)?;
    let value = raw.get(placed.value.clone())?;
    let written = value.get(placed.field.sequence.written.clone())?;
    core::str::from_utf8(written).ok()
}

#[cfg(test)]
mod tests {
    use super::across;
    use crate::Limits;
    use crate::base64;
    use crate::dkim2::fields::set::read;
    use crate::header::section::split;

    /// The base64 of `path`.
    fn encoded(path: &str) -> String {
        let mut out = Vec::new();
        base64::encode(path.as_bytes(), &mut out);
        String::from_utf8(out).unwrap()
    }

    /// The tags `mf=` and `rt=` of the paths `mail_from` and `recipients`.
    fn envelope(mail_from: &str, recipients: &[&str]) -> String {
        let mut paths = Vec::new();
        for recipient in recipients {
            paths.push(encoded(recipient));
        }
        let rt = paths.join(",");
        format!("mf={}; rt={rt}", encoded(mail_from))
    }

    /// The default `mf=` and `rt=`: the null path, and `<b@void.test>`.
    fn null() -> String {
        envelope("<>", &["<b@void.test>"])
    }

    /// The string the chain of custody gives for DKIM2-Signature fields with the `i=`, `d=` and
    /// custody tags of `signatures`, or `None` when it holds.
    fn chain(signatures: &[(&str, &str, String)]) -> Option<String> {
        let mut raw = String::from("From: a@void.test\r\n");
        raw.push_str("Message-Instance: m=1; h=sha256:AAAA:BBBB\r\n");
        for (sequence, domain, custody) in signatures {
            raw.push_str("DKIM2-Signature: i=");
            raw.push_str(sequence);
            raw.push_str("; m=1; t=1700000000; s=one:rsa-sha256:AAAA; d=");
            raw.push_str(domain);
            raw.push_str("; ");
            raw.push_str(custody);
            raw.push_str("\r\n");
        }
        let bytes = raw.as_bytes();
        let fields = read(bytes, &split(bytes), &Limits::default())
            .unwrap()
            .unwrap();
        match across(&fields) {
            Ok(()) => None,
            Err(broken) => Some(broken.draft_text(bytes, &fields).unwrap()),
        }
    }

    /// The string of draft-09 §14.4 for `text`.
    fn fail(text: &str) -> Option<String> {
        Some(format!("FAIL: DKIM2-Signature {text}"))
    }

    /// draft-09 §7.1 item 2, §7.2, §14.4, ADR 0085: `d=` against `mf=`, the lowest `i=` first and
    /// before the walk.
    #[test]
    fn dv2_010_d_against_mf() {
        let sub = envelope("<a@sub.void.test>", &["<b@void.test>"]);
        assert_eq!(chain(&[("1", "void.test", sub)]), None);
        let other = envelope("<a@other.test>", &["<b@void.test>"]);
        let broken = fail("i=1 mf= and d= do not match");
        assert_eq!(chain(&[("1", "void.test", other.clone())]), broken);
        let literal = envelope("<a@[192.0.2.1]>", &["<b@void.test>"]);
        assert_eq!(chain(&[("1", "void.test", literal)]), broken);
        assert_eq!(chain(&[("1", "void.test", null())]), None);
        let two = [("2", "void.test", other.clone()), ("1", "void.test", other)];
        assert_eq!(chain(&two), broken);
    }

    /// draft-09 §7.1 item 1, §14.4, ADR 0080: `mf=` against the `rt=` below, with the digits as
    /// written.
    #[test]
    fn dv2_011_mf_against_the_rt_below() {
        let below = envelope("<>", &["<b@relay.test>", "<c@void.test>"]);
        let mail = envelope("<x@mail.void.test>", &["<d@void.test>"]);
        let holds = [("2", "void.test", mail), ("1", "void.test", below.clone())];
        assert_eq!(chain(&holds), None);
        let other = envelope("<x@other.test>", &["<d@void.test>"]);
        let broken = [
            ("2", "other.test", other.clone()),
            ("1", "void.test", below.clone()),
        ];
        let text = fail("i=2 mf= does not match the rt= of i=1");
        assert_eq!(chain(&broken), text);
        let zero = [("02", "other.test", other), ("1", "void.test", below)];
        let text = fail("i=02 mf= does not match the rt= of i=1");
        assert_eq!(chain(&zero), text);
    }

    /// draft-09 §7.1 item 1, §14.4, ADR 0085: `d=` against the `rt=` below, for `mf=<>` and for
    /// `nd=`.
    #[test]
    fn dv2_012_d_against_the_rt_below() {
        let below = envelope("<>", &["<b@sub.void.test>"]);
        let holds = [
            ("2", "void.test", null()),
            ("1", "void.test", below.clone()),
        ];
        assert_eq!(chain(&holds), None);
        let text = fail("i=2 d= does not match the rt= of i=1");
        let other = [
            ("2", "other.test", null()),
            ("1", "void.test", below.clone()),
        ];
        assert_eq!(chain(&other), text);
        let next = [
            ("3", "next.void.test", null()),
            ("2", "other.test", String::from("nd=next.void.test")),
            ("1", "void.test", below),
        ];
        assert_eq!(chain(&next), text);
        let postmaster = envelope("<>", &["<Postmaster>"]);
        let none = [("2", "void.test", null()), ("1", "void.test", postmaster)];
        assert_eq!(chain(&none), text);
    }

    /// draft-09 §7.1 item 1, §12.3, §14.4, ADR 0085: the `d=` above an `nd=`.
    #[test]
    fn dv2_013_the_d_above_an_nd() {
        let next = String::from("nd=next.void.test");
        let mut fields = [
            ("3", "NEXT.void.test", null()),
            ("2", "void.test", next),
            ("1", "void.test", null()),
        ];
        assert_eq!(chain(&fields), None);
        let text = fail("i=2 nd= does not match");
        fields[0].1 = "other.void.test";
        assert_eq!(chain(&fields), text);
        fields[0].1 = "sub.next.void.test";
        assert_eq!(chain(&fields), text);
    }
}
