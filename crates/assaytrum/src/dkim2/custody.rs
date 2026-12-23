//! The chain of custody of a message (draft-09 §7.1, §12.2, §12.3, §14.4), in the order of
//! §14.4, the lowest `i=` first within each check (ADR 0085): the envelope against the highest
//! DKIM2-Signature, then `d=` against `mf=` for each signature, then the walk from `i=2` up.

use super::domain_match::{Relaxed, relaxed_forms};
use super::envelope_match::{self, PathMatch};
use super::fields::set::Fields;
use super::fields::signature::{Custody, Recorded, Signature};
use crate::address::envelope::{ForwardPath, PathError, ReversePath, forward_path, reverse_path};
use crate::address::parts::{DomainName, Host};
use crate::address::{Domain, without_root};

/// A rule of the chain of custody that the fields broke (draft-09 §14.4). Each `at` and `below`
/// is a place in [`Fields::signatures`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Broken {
    /// MAIL FROM doesn't match `mf=` of the highest signature (§12.2). `sent` holds the octets
    /// of MAIL FROM that the string shows (ADR 0102), and `quoting` is the hint of ADS-024.
    MailFrom {
        at: usize,
        quoting: bool,
        sent: Vec<u8>,
    },
    /// The RCPT TO at `index` of the envelope matches no path of `rt=` of the highest signature
    /// (§12.2). `sent` holds the octets of that RCPT TO that the string shows (ADR 0102), and
    /// `quoting` is the place in `rt=` of the first path that differs from it only in the
    /// quoting of the local part, for the hint of ADS-024.
    RcptTo {
        at: usize,
        index: usize,
        quoting: Option<usize>,
        sent: Vec<u8>,
    },
    /// The highest signature has `nd=`, and the verifying caller doesn't sign as that domain
    /// (§12.3, ADR 0085).
    UnexpectedNext { at: usize },
    /// The domain of `mf=` doesn't match `d=` under the relaxed domain match (§7.1 item 2).
    MailFromDomain { at: usize },
    /// The signature `below` has `nd=`, and the signature at `at`, above it, has another `d=`
    /// (§7.1 item 1, §12.3).
    Next { at: usize, below: usize },
    /// The domain of `mf=` matches no `rt=` address of the signature `below` (§7.1 item 1).
    MailFromLink { at: usize, below: usize },
    /// `d=`, of a signature with `mf=<>` or `nd=`, matches no `rt=` address of the signature
    /// `below` (§7.1 item 1, ADR 0085).
    DomainLink { at: usize, below: usize },
}

/// A path of the envelope: the octets that the verifying caller gave, and the path they hold,
/// or why they don't parse as one (ADS-020, ADS-021). A value that doesn't parse matches no
/// path (ADR 0102).
pub(crate) type SentPath<T> = Recorded<Result<T, PathError>>;

/// The SMTP envelope, each path with the octets that the verifying caller gave (ADS-020,
/// ADS-021).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Sent<'a> {
    /// MAIL FROM.
    pub(crate) mail_from: &'a SentPath<ReversePath>,
    /// The first RCPT TO and the rest, in the caller's order: SMTP has one at least, and
    /// VAL-105 checks it.
    pub(crate) rcpt_to: (&'a SentPath<ForwardPath>, &'a [SentPath<ForwardPath>]),
}

/// The SMTP envelope that the verifying caller gave, which the evaluation keeps until the trace
/// of the chain of custody is written (ADS-020, ADS-021).
pub(crate) struct Envelope {
    /// MAIL FROM.
    pub(crate) mail_from: SentPath<ReversePath>,
    /// The first RCPT TO and the rest, in the caller's order: SMTP has one at least, and
    /// VAL-105 checks it.
    pub(crate) rcpt_to: (SentPath<ForwardPath>, Vec<SentPath<ForwardPath>>),
}

impl Envelope {
    /// The envelope of MAIL FROM `mail_from` and RCPT TO, the first path and the rest, with the
    /// octets that the verifying caller gave. Each path is parsed under `address_size`, and one
    /// that doesn't parse keeps the rule it broke and matches no path (ADS-020, ADS-021,
    /// ADR 0102).
    pub(crate) fn new(
        mail_from: &[u8],
        (first, rest): (&[u8], &[Vec<u8>]),
        address_size: usize,
    ) -> Envelope {
        let mut others = Vec::new();
        for path in rest {
            others.push(sent_forward(path, address_size));
        }
        let mail_from = Recorded {
            octets: mail_from.to_vec(),
            path: reverse_path(mail_from, address_size),
        };
        Envelope {
            mail_from,
            rcpt_to: (sent_forward(first, address_size), others),
        }
    }

    /// The envelope as the chain of custody reads it.
    pub(crate) fn sent(&self) -> Sent<'_> {
        let (first, rest) = &self.rcpt_to;
        Sent {
            mail_from: &self.mail_from,
            rcpt_to: (first, rest),
        }
    }
}

/// The RCPT TO path `octets`, parsed under `address_size`.
fn sent_forward(octets: &[u8], address_size: usize) -> SentPath<ForwardPath> {
    Recorded {
        octets: octets.to_vec(),
        path: forward_path(octets, address_size),
    }
}

/// A chain of custody that no rule breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Chain {
    /// Every check passed.
    Holds,
    /// The highest signature, at `at`, has `nd=` naming a domain that the verifying caller signs
    /// as, and the other checks passed: the message isn't yet Fully Verified and awaits the
    /// caller's signature (§12.3, §14.4, ADR 0085). When every other check of §14 passes too,
    /// the result is FAIL with a reason of its own (ADR 0086).
    Awaiting { at: usize },
}

/// A check of the chain of custody that passed (draft-09 §14.4). Each `at` and `below` is a
/// place in [`Fields::signatures`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Passed {
    /// MAIL FROM and each RCPT TO matched the highest signature, at `at` (§12.2).
    Envelope { at: usize },
    /// The highest signature, at `at`, has `nd=` naming a domain that the verifying caller signs
    /// as, so the envelope wasn't compared (§12.3, ADR 0085).
    Awaiting { at: usize },
    /// The domain of `mf=` matched `d=` of the signature at `at` (§7.1 item 2).
    Domain { at: usize },
    /// The signature at `at` has `mf=<>` or `nd=`, which leaves no domain to compare (§7.1
    /// item 2).
    NoDomain { at: usize },
    /// The signature at `at` matched the one below it, at `below`, by comparing `kind` (§7.1
    /// item 1).
    Link { at: usize, below: usize, kind: Link },
}

/// What a signature of the walk compared with the one below it (draft-09 §7.1 item 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Link {
    /// The domain of its `mf=` against the `rt=` addresses below.
    MailFrom,
    /// Its `d=`, for `mf=<>` or `nd=`, against the `rt=` addresses below (ADR 0085).
    Domain,
    /// Its `d=` against the `nd=` below (§12.3).
    Next,
}

/// The chain of custody: the checks that passed, in the order they ran, and the chain they
/// give, or the rule that the next check found broken. No check runs after that one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Walk {
    /// The checks that passed.
    pub(crate) passed: Vec<Passed>,
    /// The chain, or the first rule broken.
    pub(crate) chain: Result<Chain, Broken>,
}

/// Checks the chain of custody of `fields` against the envelope `sent`, for a verifying caller
/// that signs as the domains `signs_as`, which the check options name (ADR 0086).
pub(crate) fn check(fields: &Fields, sent: &Sent<'_>, signs_as: &[Domain]) -> Walk {
    let mut passed = Vec::new();
    let chain = run(fields, (sent, signs_as), &mut passed);
    Walk { passed, chain }
}

/// Checks the chain of custody of `fields` but for the envelope, which DKIM2 signing records and
/// so has nothing to compare with (ADR 0110).
pub(crate) fn links(fields: &Fields) -> Result<(), Broken> {
    across(&ascending(fields), &mut Vec::new())
}

/// Runs the checks of [`check`], and adds each one that passes to `passed`.
fn run(
    fields: &Fields,
    (sent, signs_as): (&Sent<'_>, &[Domain]),
    passed: &mut Vec<Passed>,
) -> Result<Chain, Broken> {
    let order = ascending(fields);
    // Valid fields hold the i=1 signature at least (§14.2), and the last in ascending order is
    // the highest. A set with no signature has no envelope to check and no rule to break.
    let mut chain = Chain::Holds;
    if let Some(&(at, highest)) = order.last() {
        chain = envelope(at, highest, sent, signs_as)?;
        passed.push(match chain {
            Chain::Holds => Passed::Envelope { at },
            Chain::Awaiting { at } => Passed::Awaiting { at },
        });
    }
    across(&order, passed)?;
    Ok(chain)
}

/// Checks the envelope `sent` against `highest`, the highest signature, at `at` (§12.2, §12.3).
fn envelope(
    at: usize,
    highest: &Signature,
    sent: &Sent<'_>,
    signs_as: &[Domain],
) -> Result<Chain, Broken> {
    let recipients = match &highest.custody {
        // ADR 0085: the system that nd= names awaits its own signature, and the envelope can't
        // be checked against a signature with no mf= or rt=.
        Custody::Next(next) => {
            let next = next.lookup();
            for domain in signs_as {
                if same_form(next.as_deref(), domain.lookup.as_deref()) {
                    return Ok(Chain::Awaiting { at });
                }
            }
            return Err(Broken::UnexpectedNext { at });
        }
        Custody::Envelope {
            mail_from,
            recipients,
        } => {
            let from = sent.mail_from;
            let found = match &from.path {
                Ok(path) => envelope_match::mail_from(&from.octets, path, mail_from),
                // ADR 0102: a MAIL FROM that doesn't parse matches no path.
                Err(_) => PathMatch::NoMatch { quoting: false },
            };
            if let PathMatch::NoMatch { quoting } = found {
                let sent = shown(from);
                return Err(Broken::MailFrom { at, quoting, sent });
            }
            recipients
        }
    };
    // §12.2: rt= may hold more paths than RCPT TO uses, and each RCPT TO has to be in it.
    let (first, rest) = sent.rcpt_to;
    for (index, sent) in core::iter::once(first).chain(rest).enumerate() {
        if let Err(quoting) = recipient(sent, recipients) {
            let sent = shown(sent);
            return Err(Broken::RcptTo {
                at,
                index,
                quoting,
                sent,
            });
        }
    }
    Ok(Chain::Holds)
}

/// The octets of the path `sent` that the string of draft-09 §14.4 shows: the first
/// `address_size` of a value over that limit, and otherwise all of them (ADR 0102).
fn shown<T>(sent: &SentPath<T>) -> Vec<u8> {
    let octets = sent.octets.as_slice();
    let cut = match &sent.path {
        Err(PathError::TooLong(limit)) => octets.get(..*limit),
        // Any other value is within address_size.
        Ok(_) | Err(PathError::Syntax(..)) => None,
    };
    match cut {
        Some(cut) => cut.to_vec(),
        None => octets.to_vec(),
    }
}

/// Compares the RCPT TO `sent` with each path of `rt=`, `recipients`: a match, or the place in
/// `rt=` of the first path that differs from it only in quoting, for the hint of ADS-024.
fn recipient(
    sent: &SentPath<ForwardPath>,
    recipients: &[Recorded<ForwardPath>],
) -> Result<(), Option<usize>> {
    // ADR 0102: a RCPT TO that doesn't parse matches no path.
    let Ok(path) = &sent.path else {
        return Err(None);
    };
    let mut quoting = None;
    for (place, recorded) in recipients.iter().enumerate() {
        match envelope_match::rcpt_to(&sent.octets, path, recorded) {
            PathMatch::Match => return Ok(()),
            // The hint names the first path that differs only in quoting.
            PathMatch::NoMatch { quoting: true } if quoting.is_none() => quoting = Some(place),
            PathMatch::NoMatch { .. } => {}
        }
    }
    Err(quoting)
}

/// Checks `d=` against `mf=` for each signature of `order`, in ascending order of `i=`, then
/// walks the chain from `i=2` up: the checks of §14.4 that follow the envelope. Each check
/// that passes goes into `passed`.
fn across(order: &[(usize, &Signature)], passed: &mut Vec<Passed>) -> Result<(), Broken> {
    // §7.1 item 2: no match is sought when `mf=` is `<>` or the signature has `nd=`.
    for &(at, signature) in order {
        if let Custody::Envelope { mail_from, .. } = &signature.custody
            && let ReversePath::Mailbox(mailbox) = &mail_from.path
        {
            let first = form(host_name(&mailbox.host));
            let second = signature.domain.lookup();
            if !relaxed_match(first.as_deref(), second.as_deref()) {
                return Err(Broken::MailFromDomain { at });
            }
            passed.push(Passed::Domain { at });
        } else {
            passed.push(Passed::NoDomain { at });
        }
    }
    // §7.1 item 1: the i=1 signature isn't checked, and each one above it is checked against
    // the one below, in ascending order.
    for pair in order.windows(2) {
        let &[(below, lower), (at, upper)] = pair else {
            continue;
        };
        let kind = link(below, lower, at, upper)?;
        passed.push(Passed::Link { at, below, kind });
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

/// Checks the signature `upper`, at `at`, against `lower`, the one below it at `below`, and
/// gives what it compared.
fn link(below: usize, lower: &Signature, at: usize, upper: &Signature) -> Result<Link, Broken> {
    let recipients = match &lower.custody {
        // §7.1 item 1, §12.3: the d= above an nd= is required to be the same as the nd= value,
        // and the relaxed matches don't apply.
        Custody::Next(next) if same_name(next, &upper.domain) => return Ok(Link::Next),
        Custody::Next(_) => return Err(Broken::Next { at, below }),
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
                    return Ok(Link::MailFrom);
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
                    return Ok(Link::Domain);
                }
            }
            Err(Broken::DomainLink { at, below })
        }
    }
}

/// Whether the lookup form `first`, Parameter1, matches `second`, Parameter2, under the relaxed
/// domain match. `None` stands for an address literal or `<Postmaster>`, which never match
/// (§7.2 step 2), and for a domain with no lookup form.
pub(crate) fn relaxed_match(first: Option<&str>, second: Option<&str>) -> bool {
    matches!(relaxed_forms(first, second), Relaxed::Match { .. })
}

/// The lookup form of `name`, or `None` for no domain or a domain with no lookup form. Each
/// comparison converts a domain once, outside its loop over `rt=` addresses.
pub(crate) fn form(name: Option<&DomainName>) -> Option<String> {
    name?.lookup()
}

/// The domain of `host`, or `None` for an address literal.
pub(crate) fn host_name(host: &Host) -> Option<&DomainName> {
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
    same_form(first.lookup().as_deref(), second.lookup().as_deref())
}

/// Whether the lookup forms `first` and `second` name one domain, without regard to ASCII case
/// and to a final dot. `None`, for a domain with no lookup form, equals nothing.
fn same_form(first: Option<&str>, second: Option<&str>) -> bool {
    let (Some(first), Some(second)) = (first, second) else {
        return false;
    };
    without_root(first).eq_ignore_ascii_case(without_root(second))
}

impl Broken {
    /// The signature that the string of draft-09 §14.4 names after `DKIM2-Signature`, a place in
    /// [`Fields::signatures`], to which the failure is attributed (authres-02 §3.2.2).
    pub(crate) fn signature(&self) -> usize {
        match *self {
            Broken::MailFrom { at, .. }
            | Broken::RcptTo { at, .. }
            | Broken::UnexpectedNext { at }
            | Broken::MailFromDomain { at }
            | Broken::MailFromLink { at, .. }
            | Broken::DomainLink { at, .. } => at,
            // The string of an nd= that the signature above doesn't match names the signature
            // with nd=.
            Broken::Next { below, .. } => below,
        }
    }

    /// The string of draft-09 §14.4, with the `i=` digits as written in the header section
    /// `raw` (ADR 0080), and the octets of a path of the envelope that `sent` holds, cleaned
    /// (ADR 0102).
    pub(crate) fn draft_text(&self, raw: &[u8], fields: &Fields) -> Option<String> {
        let text = match self {
            Broken::MailFrom { at, sent, .. } => format!(
                "i={} MAIL FROM {} did not match",
                digits(raw, fields, *at)?,
                cleaned(sent)
            ),
            Broken::RcptTo { at, sent, .. } => format!(
                "i={} RCPT TO {} did not match",
                digits(raw, fields, *at)?,
                cleaned(sent)
            ),
            Broken::UnexpectedNext { at } => {
                format!("i={} unexpected nd= tag", digits(raw, fields, *at)?)
            }
            Broken::MailFromDomain { at } => {
                format!("i={} mf= and d= do not match", digits(raw, fields, *at)?)
            }
            Broken::Next { below, .. } => {
                format!("i={} nd= does not match", digits(raw, fields, *below)?)
            }
            Broken::MailFromLink { at, below } => format!(
                "i={} mf= does not match the rt= of i={}",
                digits(raw, fields, *at)?,
                digits(raw, fields, *below)?
            ),
            Broken::DomainLink { at, below } => format!(
                "i={} d= does not match the rt= of i={}",
                digits(raw, fields, *at)?,
                digits(raw, fields, *below)?
            ),
        };
        Some(format!("FAIL: DKIM2-Signature {text}"))
    }
}

/// The octets `sent`, of a MAIL FROM or RCPT TO, as the string of draft-09 §14.4 shows them:
/// invalid UTF-8 and each octet below U+0020 as U+FFFD (ADR 0102).
fn cleaned(sent: &[u8]) -> String {
    let mut text = String::new();
    for character in String::from_utf8_lossy(sent).chars() {
        if character < ' ' {
            text.push(char::REPLACEMENT_CHARACTER);
        } else {
            text.push(character);
        }
    }
    text
}

/// The `i=` digits of the signature at `at` of `fields`, as the header section `raw` writes them.
pub(super) fn digits<'a>(raw: &'a [u8], fields: &Fields, at: usize) -> Option<&'a str> {
    let placed = fields.signatures.get(at)?;
    placed.field.sequence.digits(raw.get(placed.value.clone())?)
}

/// The text of a message that awaits the verifying caller's signature (ADR 0086, ADR 0103):
/// the highest signature, at `at` of `fields`, with its `i=` digits and its `nd=` as the header
/// section `raw` writes them. The draft has no string for it. `None` when the signature has no
/// `nd=`, or when `raw` doesn't hold them.
pub(crate) fn awaiting_text(raw: &[u8], fields: &Fields, at: usize) -> Option<String> {
    let placed = fields.signatures.get(at)?;
    let Custody::Next(next) = &placed.field.custody else {
        return None;
    };
    let field = raw.get(placed.value.clone())?;
    let written = core::str::from_utf8(field.get(next.written.clone())?).ok()?;
    let digits = digits(raw, fields, at)?;
    Some(format!(
        "FAIL: DKIM2-Signature i={digits} awaits the signature of {written}"
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{
        Broken, Chain, Envelope, Link, Passed, Sent, SentPath, Walk, across, ascending,
        awaiting_text, check,
    };
    use crate::address::Domain;
    use crate::address::envelope::{ForwardPath, ReversePath, forward_path, reverse_path};
    use crate::base64;
    use crate::dkim2::fields::set::{Fields, read};
    use crate::dkim2::fields::signature::Recorded;
    use crate::header::section::split;
    use crate::{Limits, Parties};

    /// The default `address_size`.
    const SIZE: usize = 1024;

    /// The caller as the only party.
    const CALLER: Parties = Parties {
        caller: true,
        dns: false,
        sender: false,
    };

    /// The base64 of `path`.
    fn encoded(path: &str) -> String {
        let mut out = Vec::new();
        base64::encode(path.as_bytes(), &mut out);
        String::from_utf8(out).unwrap()
    }

    /// The tags `mf=` and `rt=` of the paths `mail_from` and `recipients`.
    pub(crate) fn envelope(mail_from: &str, recipients: &[&str]) -> String {
        let mut paths = Vec::new();
        for recipient in recipients {
            paths.push(encoded(recipient));
        }
        let rt = paths.join(",");
        format!("mf={}; rt={rt}", encoded(mail_from))
    }

    /// The default `mf=` and `rt=`: the null path, and `<b@void.test>`.
    pub(crate) fn null() -> String {
        envelope("<>", &["<b@void.test>"])
    }

    /// A header section with DKIM2-Signature fields with the `i=`, `d=` and custody tags of
    /// `signatures`, from the top.
    pub(crate) fn header(signatures: &[(&str, &str, String)]) -> String {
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
        raw
    }

    /// The DKIM2 fields of the header section `raw`, which must be valid.
    fn fields(raw: &str) -> Fields {
        let bytes = raw.as_bytes();
        read(bytes, &split(bytes), &Limits::default())
            .unwrap()
            .unwrap()
    }

    /// The envelope paths of MAIL FROM `mail_from` and RCPT TO `rcpt_to`, each with the rule it
    /// broke when it doesn't parse.
    pub(crate) fn paths(
        mail_from: &str,
        rcpt_to: &[&str],
    ) -> (SentPath<ReversePath>, Vec<SentPath<ForwardPath>>) {
        let octets = mail_from.as_bytes().to_vec();
        let from = Recorded {
            path: reverse_path(&octets, SIZE),
            octets,
        };
        let mut to = Vec::new();
        for path in rcpt_to {
            let octets = path.as_bytes().to_vec();
            to.push(Recorded {
                path: forward_path(&octets, SIZE),
                octets,
            });
        }
        (from, to)
    }

    /// The string the checks after the envelope give for DKIM2-Signature fields with the `i=`,
    /// `d=` and custody tags of `signatures`, or `None` when they hold.
    fn chain(signatures: &[(&str, &str, String)]) -> Option<String> {
        let raw = header(signatures);
        let fields = fields(&raw);
        match across(&ascending(&fields), &mut Vec::new()) {
            Ok(()) => None,
            Err(broken) => Some(broken.draft_text(raw.as_bytes(), &fields).unwrap()),
        }
    }

    /// The outcome of the whole chain of custody for `signatures`, MAIL FROM `mail_from`, RCPT
    /// TO `rcpt_to`, which holds one path at least, and a caller that signs as `signs_as`: the
    /// chain, or the string of the failure and the failure.
    fn custody(
        signatures: &[(&str, &str, String)],
        mail_from: &str,
        rcpt_to: &[&str],
        signs_as: &[&str],
    ) -> Result<Chain, (String, Broken)> {
        let raw = header(signatures);
        let fields = fields(&raw);
        match walked(signatures, mail_from, rcpt_to, signs_as).chain {
            Ok(chain) => Ok(chain),
            Err(broken) => Err((broken.draft_text(raw.as_bytes(), &fields).unwrap(), broken)),
        }
    }

    /// The walk of the chain of custody for the arguments of [`custody`].
    fn walked(
        signatures: &[(&str, &str, String)],
        mail_from: &str,
        rcpt_to: &[&str],
        signs_as: &[&str],
    ) -> Walk {
        let fields = fields(&header(signatures));
        let (from, to) = paths(mail_from, rcpt_to);
        let (first, rest) = to.split_first().unwrap();
        let sent = Sent {
            mail_from: &from,
            rcpt_to: (first, rest),
        };
        let mut domains = Vec::new();
        for name in signs_as {
            domains.push(Domain::new(name.as_bytes(), name, CALLER).unwrap());
        }
        check(&fields, &sent, &domains)
    }

    /// The chain that `outcome` holds, or the string of its failure.
    fn text(outcome: Result<Chain, (String, Broken)>) -> Result<Chain, String> {
        match outcome {
            Ok(chain) => Ok(chain),
            Err((text, _)) => Err(text),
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

    /// draft-09 §12.2, §14.4, ADR 0016, ADR 0085: MAIL FROM against `mf=` of the highest
    /// signature, before `d=` against `mf=`.
    #[test]
    fn dv2_014_mail_from() {
        let mail = envelope("<a@void.test>", &["<b@void.test>"]);
        let mut fields = [("2", "void.test", mail), ("1", "void.test", null())];
        let to = ["<b@void.test>"];
        let holds = Ok(Chain::Holds);
        assert_eq!(text(custody(&fields, "<a@void.test>", &to, &[])), holds);
        assert_eq!(text(custody(&fields, "<a@VOID.test>", &to, &[])), holds);
        let line = "FAIL: DKIM2-Signature i=2 MAIL FROM <A@void.test> did not match";
        let broken = Broken::MailFrom {
            at: 0,
            quoting: false,
            sent: b"<A@void.test>".to_vec(),
        };
        let found = custody(&fields, "<A@void.test>", &to, &[]);
        assert_eq!(found, Err((String::from(line), broken)));
        fields[0].2 = envelope("<a@other.test>", &["<b@void.test>"]);
        let line = "FAIL: DKIM2-Signature i=2 MAIL FROM <z@void.test> did not match";
        let found = custody(&fields, "<z@void.test>", &to, &[]);
        assert_eq!(text(found), Err(String::from(line)));
    }

    /// draft-09 §12.2, §14.4, ADS-024, ADR 0085: each RCPT TO against `rt=` of the highest
    /// signature.
    #[test]
    fn dv2_015_rcpt_to() {
        let both = envelope("<>", &["<b@void.test>", "<c@void.test>"]);
        let fields = [("1", "void.test", both)];
        let holds = Ok(Chain::Holds);
        assert_eq!(text(custody(&fields, "<>", &["<c@void.test>"], &[])), holds);
        assert_eq!(text(custody(&fields, "<>", &["<c@VOID.test>"], &[])), holds);
        let line = "FAIL: DKIM2-Signature i=1 RCPT TO <d@void.test> did not match";
        let broken = Broken::RcptTo {
            at: 0,
            index: 1,
            quoting: None,
            sent: b"<d@void.test>".to_vec(),
        };
        let two = ["<b@void.test>", "<d@void.test>"];
        let found = custody(&fields, "<>", &two, &[]);
        assert_eq!(found, Err((String::from(line), broken)));
        let quoted = "<\"b\"@void.test>";
        let line = format!("FAIL: DKIM2-Signature i=1 RCPT TO {quoted} did not match");
        let broken = Broken::RcptTo {
            at: 0,
            index: 0,
            quoting: Some(0),
            sent: quoted.as_bytes().to_vec(),
        };
        let found = custody(&fields, "<>", &[quoted], &[]);
        assert_eq!(found, Err((line, broken)));
    }

    /// draft-09 §12.2, §14.4, ADS-020, ADS-021, ADR 0102: a MAIL FROM or RCPT TO that doesn't
    /// parse matches no path.
    #[test]
    fn dv2_071_a_value_that_isnt_a_path() {
        let mail = envelope("<a@void.test>", &["<b@void.test>"]);
        let fields = [("1", "void.test", mail)];
        let to = ["<b@void.test>"];
        let line = "FAIL: DKIM2-Signature i=1 MAIL FROM a@void.test did not match";
        let broken = Broken::MailFrom {
            at: 0,
            quoting: false,
            sent: b"a@void.test".to_vec(),
        };
        let found = custody(&fields, "a@void.test", &to, &[]);
        assert_eq!(found, Err((String::from(line), broken)));
        let line = "FAIL: DKIM2-Signature i=1 RCPT TO <c@void.test did not match";
        let broken = Broken::RcptTo {
            at: 0,
            index: 1,
            quoting: None,
            sent: b"<c@void.test".to_vec(),
        };
        let two = ["<b@void.test>", "<c@void.test"];
        let found = custody(&fields, "<a@void.test>", &two, &[]);
        assert_eq!(found, Err((String::from(line), broken)));
        // One octet more than the default address_size: the string shows the first SIZE, all
        // but the `>`.
        let long = format!("<{}@void.test>", "a".repeat(SIZE - 11));
        let shown = format!("<{}@void.test", "a".repeat(SIZE - 11));
        let line = format!("FAIL: DKIM2-Signature i=1 MAIL FROM {shown} did not match");
        assert_eq!(text(custody(&fields, &long, &to, &[])), Err(line));
        let long = format!("<{}@void.test>", "c".repeat(SIZE - 11));
        let shown = format!("<{}@void.test", "c".repeat(SIZE - 11));
        let line = format!("FAIL: DKIM2-Signature i=1 RCPT TO {shown} did not match");
        let found = custody(&fields, "<a@void.test>", &[&long], &[]);
        assert_eq!(text(found), Err(line));
        let next = String::from("nd=next.void.test");
        let fields = [("2", "void.test", next), ("1", "void.test", null())];
        let awaiting = custody(&fields, "a@void.test", &to, &["next.void.test"]);
        assert_eq!(text(awaiting), Ok(Chain::Awaiting { at: 0 }));
    }

    /// draft-09 §12.2, §14.4, ADR 0102: the string shows each octet below U+0020 of a MAIL FROM
    /// that doesn't parse as U+FFFD, as it shows invalid UTF-8, and keeps DEL.
    #[test]
    fn dv2_072_the_string_holds_no_control_octet() {
        let mail = envelope("<a@void.test>", &["<b@void.test>"]);
        let raw = header(&[("1", "void.test", mail)]);
        let fields = fields(&raw);
        let cases: [(&[u8], &str); 5] = [
            (b"<a\tb@void.test>", "<a\u{FFFD}b@void.test>"),
            (b"<a@void.test>\r\nX", "<a@void.test>\u{FFFD}\u{FFFD}X"),
            (b"<a\x7f@void.test>", "<a\u{7f}@void.test>"),
            (b"<a@void.test>\xff", "<a@void.test>\u{FFFD}"),
            (b"<a b@void.test>", "<a b@void.test>"),
        ];
        for (mail_from, shown) in cases {
            let sent = Envelope::new(mail_from, (b"<b@void.test>", &[]), SIZE);
            let Err(broken) = check(&fields, &sent.sent(), &[]).chain else {
                panic!("{mail_from:?} matched");
            };
            let line = format!("FAIL: DKIM2-Signature i=1 MAIL FROM {shown} did not match");
            assert_eq!(broken.draft_text(raw.as_bytes(), &fields), Some(line));
        }
        let sent = Envelope::new(b"<a@void.test>", (b"<b@void.test>\r\nX", &[]), SIZE);
        let Err(broken) = check(&fields, &sent.sent(), &[]).chain else {
            panic!("the RCPT TO matched");
        };
        let line = "FAIL: DKIM2-Signature i=1 RCPT TO <b@void.test>\u{FFFD}\u{FFFD}X did not match";
        assert_eq!(
            broken.draft_text(raw.as_bytes(), &fields),
            Some(String::from(line))
        );
    }

    /// draft-09 §12.3, §14.4, ADR 0085: an `nd=` in the highest signature, for a caller that
    /// signs as its domain and for one that doesn't.
    #[test]
    fn dv2_016_an_nd_in_the_highest_signature() {
        let next = String::from("nd=next.void.test");
        let mut fields = [("2", "void.test", next), ("1", "void.test", null())];
        // An envelope that matches nothing, which the check doesn't compare.
        let (from, to) = ("<z@void.test>", ["<q@other.test>"]);
        let awaiting = Ok(Chain::Awaiting { at: 0 });
        let lower = custody(&fields, from, &to, &["next.void.test"]);
        assert_eq!(text(lower), awaiting);
        let upper = custody(&fields, from, &to, &["NEXT.void.test"]);
        assert_eq!(text(upper), awaiting);
        let line = String::from("FAIL: DKIM2-Signature i=2 unexpected nd= tag");
        assert_eq!(text(custody(&fields, from, &to, &[])), Err(line.clone()));
        let other = custody(&fields, from, &to, &["other.test"]);
        assert_eq!(text(other), Err(line));
        fields[0].1 = "other.test";
        let line = String::from("FAIL: DKIM2-Signature i=2 d= does not match the rt= of i=1");
        let after = custody(&fields, from, &to, &["next.void.test"]);
        assert_eq!(text(after), Err(line));
    }

    /// draft-09 §7.1, §12.3, §14.4, ADR 0085: the checks that passed, in the order they ran,
    /// up to the first failure (DV2-042).
    #[test]
    fn dv2_042_the_checks_that_passed() {
        let mail = envelope("<a@void.test>", &["<c@void.test>"]);
        let signatures = [
            ("1", "void.test", null()),
            ("2", "void.test", mail),
            ("3", "other.test", null()),
        ];
        let walk = walked(&signatures, "<>", &["<b@void.test>"], &[]);
        let passed = [
            Passed::Envelope { at: 2 },
            Passed::NoDomain { at: 0 },
            Passed::Domain { at: 1 },
            Passed::NoDomain { at: 2 },
            Passed::Link {
                at: 1,
                below: 0,
                kind: Link::MailFrom,
            },
        ];
        assert_eq!(walk.passed, passed);
        assert_eq!(walk.chain, Err(Broken::DomainLink { at: 2, below: 1 }));
        let next = String::from("nd=next.void.test");
        let awaiting = [("1", "void.test", null()), ("2", "void.test", next)];
        let walk = walked(&awaiting, "<>", &["<b@void.test>"], &["next.void.test"]);
        let passed = [
            Passed::Awaiting { at: 1 },
            Passed::NoDomain { at: 0 },
            Passed::NoDomain { at: 1 },
            Passed::Link {
                at: 1,
                below: 0,
                kind: Link::Domain,
            },
        ];
        assert_eq!(walk.passed, passed);
        assert_eq!(walk.chain, Ok(Chain::Awaiting { at: 1 }));
    }

    /// ADS-024, draft-09 §12.2, §14.4, RFC 5321 §4.1.2: a RCPT TO that fails names the first
    /// path of `rt=` that differs from it only in quoting (DV2-043).
    #[test]
    fn dv2_043_the_path_that_differs_in_quoting() {
        let both = envelope("<>", &["<b@void.test>", "<c@void.test>"]);
        let fields = [("1", "void.test", both)];
        for (sent, quoting) in [("<\"c\"@void.test>", Some(1)), ("<\"d\"@void.test>", None)] {
            let line = format!("FAIL: DKIM2-Signature i=1 RCPT TO {sent} did not match");
            let broken = Broken::RcptTo {
                at: 0,
                index: 0,
                quoting,
                sent: sent.as_bytes().to_vec(),
            };
            assert_eq!(custody(&fields, "<>", &[sent], &[]), Err((line, broken)));
        }
    }

    /// DV2-052, ADR 0086, ADR 0103, draft-09 §12.3, §14.4: the text of a message that awaits the
    /// caller's signature names `nd=` as the field writes it.
    #[test]
    fn dv2_052_the_text_of_an_awaited_signature() {
        for next in ["next.void.test", "NEXT.void.test"] {
            let signatures = [
                ("2", "void.test", format!("nd={next}")),
                ("1", "void.test", null()),
            ];
            let raw = header(&signatures);
            let fields = fields(&raw);
            let text = format!("FAIL: DKIM2-Signature i=2 awaits the signature of {next}");
            assert_eq!(awaiting_text(raw.as_bytes(), &fields, 0), Some(text));
        }
    }
}
