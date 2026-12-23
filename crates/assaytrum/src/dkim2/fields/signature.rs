//! The DKIM2-Signature field (draft-12 §10): its tags `i=`, `m=`, `t=`, `d=`, `s=`, `n=`, `f=`,
//! `mf=`, `rt=` and `nd=`, the checks of one field in the order they run, and the string of
//! draft-12 §14.2 for the first that fails.

use core::ops::Range;

use super::{Decimal, number, own_text, permerror, size, uppercase_name};
use crate::address::dkim::dkim2_domain;
use crate::address::envelope::{
    ForwardPath, Octets, PathError, ReversePath, Rule, forward_path, reverse_path,
};
use crate::address::parts::DomainName;
use crate::base64::{self, Base64Error};
use crate::tags::flags::{FlagsError, flags};
use crate::tags::groups::{Groups, GroupsError, SignatureValue, signatures};
use crate::tags::number::{Digits, Number, decimal};
use crate::tags::{Grammar, Tag, TagList, TagListError};
use crate::{Limit, Limits};

/// A DKIM2-Signature field that passed the checks of one field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Signature {
    /// `i=`, the sequence number of the field (draft-12 §10.1).
    pub(crate) sequence: Decimal,
    /// `m=`, the highest Message-Instance when the field was added (draft-12 §10.2).
    pub(crate) instance: Decimal,
    /// `t=` (draft-12 §10.4).
    pub(crate) timestamp: Decimal,
    /// `d=`, whose range counts from the start of the field (draft-12 §10.8).
    pub(crate) domain: DomainName,
    /// `s=`, the groups of signatures, whose ranges count from the start of the field
    /// (draft-12 §10.9).
    pub(crate) signatures: Groups<SignatureValue>,
    /// The `s=` tag, as ranges of the field, which the signing input empties (HCN-007).
    pub(crate) s_tag: Tag,
    /// Whether `f=` holds the `exploded` flag (draft-12 §10.10).
    pub(crate) exploded: bool,
    /// `mf=` and `rt=`, or `nd=`.
    pub(crate) custody: Custody,
}

/// The chain of custody tags of a field: `nd=`, or both `mf=` and `rt=` (draft-12 §10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Custody {
    /// `mf=` and `rt=`, the envelope with which the signer sent the message (draft-12 §10.5,
    /// §10.6).
    Envelope {
        /// `mf=`, the Reverse-path.
        mail_from: Recorded<ReversePath>,
        /// `rt=`, the Forward-paths.
        recipients: Vec<Recorded<ForwardPath>>,
    },
    /// `nd=`, the signing domain of the next signature, whose range counts from the start of
    /// the field (draft-12 §10.7).
    Next(DomainName),
}

/// A path with the octets it was read from, in which the ranges of the path count: a path of
/// `mf=` or `rt=` with the decoded octets of its base64string, or a path of the envelope with
/// the octets that the verifying caller gave. The chain of custody reads a local part as written
/// (ADR 0016).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Recorded<T> {
    /// The decoded octets.
    pub(crate) octets: Vec<u8>,
    /// The path that the octets hold.
    pub(crate) path: T,
}

/// A DKIM2-Signature field that failed a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Invalid {
    /// The `i=` digits, as a range of the field, when the tag list parses and `i=` holds
    /// digits (ADR 0080).
    pub(crate) number: Option<Range<usize>>,
    /// The check that failed.
    pub(crate) fault: Fault,
}

/// The check that failed, in the order the checks run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Fault {
    /// The tag list breaks draft-12 §8 (HDR-006).
    List(TagListError),
    /// A tag name holds an uppercase letter, as its range in the field (ADR 0079).
    UppercaseName(Range<usize>),
    /// `i=`, `m=` or `t=` isn't `1*DIGIT`.
    Number {
        /// The tag.
        tag: NumberTag,
        /// The offset in the field of the first octet that breaks the rule.
        at: usize,
    },
    /// `d=` or `nd=` isn't an RFC 5321 Domain. The reader's offsets count from `start`, where
    /// the value starts in the field.
    Domain {
        /// The tag's name.
        tag: &'static str,
        /// Where the value starts in the field.
        start: usize,
        /// What the reader found.
        error: PathError,
    },
    /// `s=` doesn't decode. The decoder's offsets count from `start`, where the value starts
    /// in the field.
    Signatures {
        /// Where the value starts in the field.
        start: usize,
        /// What the decoder found.
        error: GroupsError,
    },
    /// `n=` holds more than 64 octets, or an octet other than printable ASCII: the offset in
    /// the field of the first octet that breaks the rule.
    Nonce(usize),
    /// `f=` doesn't decode. The decoder's offsets count from `start`, where the value starts
    /// in the field.
    Flags {
        /// Where the value starts in the field.
        start: usize,
        /// What the decoder found.
        error: FlagsError,
    },
    /// One path of `mf=` or `rt=` doesn't decode. `start` is where its base64string starts in
    /// the field.
    Path {
        /// The tag's name.
        tag: &'static str,
        /// Where the base64string starts in the field.
        start: usize,
        /// What the decoder or the path reader found.
        error: PathFault,
    },
    /// `rt=` holds more paths than `rt_entry_count`, or a path of `mf=` or `rt=` holds more
    /// octets than `address_size` (SAF-002).
    Limit {
        /// The tag's name.
        tag: &'static str,
        /// The limit.
        limit: SignatureLimit,
    },
    /// A tag that draft-12 §10 requires is missing: `i`, `m`, `t`, `d` or `s`, or `mf` or `rt`
    /// in a field without `nd=`.
    Missing(&'static str),
    /// `nd=` comes with `mf=` or `rt=`, which it excludes (draft-12 §10.7). The tag named is
    /// `mf` if the field has it, else `rt`.
    Unexpected(&'static str),
    /// `i=` is 1, and `f=` holds the `exploded` flag (draft-12 §12.5).
    Exploded,
}

/// A limit that a DKIM2-Signature field can reach (SAF-002). Each variant is the [`Limit`] of
/// the same name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignatureLimit {
    /// `rt_entry_count`: paths in `rt=`.
    RtEntryCount,
    /// `address_size`: octets of one path of `mf=` or `rt=`.
    AddressSize,
}

impl SignatureLimit {
    /// The name that [Limits](https://github.com/photom/assaytrum/blob/main/docs/reference/design/limits.md) writes, such as `rt_entry_count`.
    pub(crate) fn name(self) -> &'static str {
        self.limit().name()
    }

    /// The [`Limit`] of the same name.
    pub(crate) fn limit(self) -> Limit {
        match self {
            SignatureLimit::RtEntryCount => Limit::RtEntryCount,
            SignatureLimit::AddressSize => Limit::AddressSize,
        }
    }

    /// The problem that the text names for the tag `tag` over the limit, with the value that
    /// `limits` sets (ADR 0117).
    fn problem(self, tag: &str, limits: &Limits) -> String {
        match self {
            SignatureLimit::RtEntryCount => {
                format!("{tag}= has more than {} addresses", limits.rt_entry_count)
            }
            SignatureLimit::AddressSize => {
                let size = limits.address_size;
                format!("{tag}= has an address of more than {size} octets")
            }
        }
    }
}

/// A tag whose value is `1*DIGIT` (draft-12 §10.1, §10.2, §10.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NumberTag {
    /// `i=`, the sequence number.
    Sequence,
    /// `m=`, the highest numbered Message-Instance.
    Instance,
    /// `t=`, the timestamp.
    Timestamp,
}

impl NumberTag {
    /// The tag's name.
    pub(crate) fn name(self) -> &'static str {
        match self {
            NumberTag::Sequence => "i",
            NumberTag::Instance => "m",
            NumberTag::Timestamp => "t",
        }
    }
}

/// Why one path of `mf=` or `rt=` doesn't decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PathFault {
    /// The base64string breaks a rule of the base64 decoder, at an offset from its start.
    Base64(Base64Error),
    /// The decoded octets break a rule of RFC 5321 §4.1.2.
    Syntax {
        /// The rule.
        rule: Rule,
        /// The offset in `path` where the rule fails.
        at: usize,
        /// The decoded octets.
        path: Vec<u8>,
    },
}

/// The kind of field, as a text names it.
const KIND: &str = "DKIM2-Signature";

/// The kind and the tag that a string of draft-12 §14.2 names the field by.
const LABEL: &str = "DKIM2-Signature i";

/// The string of draft-12 §14.2 for a first signature with the `exploded` flag.
const EXPLODED: &str = "PERMERROR: DKIM2-Signature i=1 has an exploded flag";

/// The most octets of a nonce (draft-12 §10.3).
const NONCE_SIZE: usize = 64;

/// Reads `field`, the value of a DKIM2-Signature field after its colon, folds included.
/// `limits` gives `address_size` and `rt_entry_count`.
pub(crate) fn read(field: &[u8], limits: &Limits) -> Result<Signature, Invalid> {
    let list = match TagList::parse(field, Grammar::Dkim2) {
        Ok(list) => list,
        Err(error) => {
            return Err(Invalid {
                number: None,
                fault: Fault::List(error),
            });
        }
    };
    let number = number(field, &list, b"i");
    if let Some(name) = uppercase_name(field, &list) {
        return Err(Invalid {
            number,
            fault: Fault::UppercaseName(name),
        });
    }
    match decode(field, &list, limits) {
        Ok(signature) => Ok(signature),
        Err(fault) => Err(Invalid { number, fault }),
    }
}

/// Decodes the values of the tags that this reader reads, in the order of the field, so the
/// first value that breaks its rule decides, then checks that the required tags are there in
/// the order `i`, `m`, `t`, `d`, `s`, then the chain of custody tags.
fn decode(field: &[u8], list: &TagList, limits: &Limits) -> Result<Signature, Fault> {
    let mut sequence = None;
    let mut instance = None;
    let mut timestamp = None;
    let mut domain = None;
    let mut groups = None;
    let mut exploded = false;
    let mut mail_from = None;
    let mut recipients = None;
    let mut next = None;
    for tag in list.tags() {
        let (Some(name), Some(value)) = (field.get(tag.name.clone()), field.get(tag.value.clone()))
        else {
            continue;
        };
        let start = tag.value.start;
        match name {
            b"i" => sequence = Some(read_number(NumberTag::Sequence, value, start)?),
            b"m" => instance = Some(read_number(NumberTag::Instance, value, start)?),
            b"t" => timestamp = Some(read_number(NumberTag::Timestamp, value, start)?),
            b"d" => domain = Some(read_domain("d", value, start)?),
            b"s" => groups = Some((read_signatures(value, start)?, tag.clone())),
            b"n" => check_nonce(value, start)?,
            b"f" => exploded = read_exploded(value, start)?,
            b"mf" => mail_from = Some(read_mail_from(value, start, limits)?),
            b"rt" => recipients = Some(read_recipients(value, start, limits)?),
            b"nd" => next = Some(read_domain("nd", value, start)?),
            // draft-12 §8: a tag that this reader doesn't read is ignored.
            _ => {}
        }
    }
    let Some(sequence) = sequence else {
        return Err(Fault::Missing("i"));
    };
    let Some(instance) = instance else {
        return Err(Fault::Missing("m"));
    };
    let Some(timestamp) = timestamp else {
        return Err(Fault::Missing("t"));
    };
    let Some(domain) = domain else {
        return Err(Fault::Missing("d"));
    };
    let Some((signatures, s_tag)) = groups else {
        return Err(Fault::Missing("s"));
    };
    let custody = custody(mail_from, recipients, next)?;
    // draft-12 §12.5: the first DKIM2-Signature never carries the exploded flag.
    if exploded && sequence.value == Number::Finite(1) {
        return Err(Fault::Exploded);
    }
    Ok(Signature {
        sequence,
        instance,
        timestamp,
        domain,
        signatures,
        s_tag,
        exploded,
        custody,
    })
}

/// The chain of custody of a field: `nd=`, or both `mf=` and `rt=`, and no other mix
/// (draft-12 §10, §10.7). A missing tag names `mf` before `rt`, and so does a tag that comes
/// with `nd=`.
fn custody(
    mail_from: Option<Recorded<ReversePath>>,
    recipients: Option<Vec<Recorded<ForwardPath>>>,
    next: Option<DomainName>,
) -> Result<Custody, Fault> {
    match (mail_from, recipients, next) {
        (None, None, Some(domain)) => Ok(Custody::Next(domain)),
        (Some(mail_from), Some(recipients), None) => Ok(Custody::Envelope {
            mail_from,
            recipients,
        }),
        (Some(_), _, Some(_)) => Err(Fault::Unexpected("mf")),
        (None, Some(_), Some(_)) => Err(Fault::Unexpected("rt")),
        (Some(_), None, None) => Err(Fault::Missing("rt")),
        (None, _, None) => Err(Fault::Missing("mf")),
    }
}

/// Reads the value of the tag `tag`, `1*DIGIT` (draft-12 §10.1, §10.2, §10.4), which starts at
/// `start` in the field.
fn read_number(tag: NumberTag, value: &[u8], start: usize) -> Result<Decimal, Fault> {
    match decimal(value, Digits::Dkim2) {
        Ok(read) => Ok(Decimal {
            written: start..start + value.len(),
            value: read,
        }),
        Err(error) => Err(Fault::Number {
            tag,
            at: start + error.0,
        }),
    }
}

/// Reads `d=` or `nd=` (draft-12 §10.7, §10.8), the tag `tag`, whose value starts at `start` in
/// the field, with its range moved to count from the start of the field.
fn read_domain(tag: &'static str, value: &[u8], start: usize) -> Result<DomainName, Fault> {
    match dkim2_domain(value, Octets::Ascii) {
        Ok(mut domain) => {
            domain.written = start + domain.written.start..start + domain.written.end;
            Ok(domain)
        }
        Err(error) => Err(Fault::Domain { tag, start, error }),
    }
}

/// Reads `s=` (draft-12 §10.9), whose value starts at `start` in the field, with its ranges
/// moved to count from the start of the field.
fn read_signatures(value: &[u8], start: usize) -> Result<Groups<SignatureValue>, Fault> {
    let mut groups = match signatures(value) {
        Ok(groups) => groups,
        Err(error) => return Err(Fault::Signatures { start, error }),
    };
    for group in &mut groups {
        for set in group {
            set.selector = shifted(&set.selector, start);
            set.algorithm = shifted(&set.algorithm, start);
            set.written = shifted(&set.written, start);
        }
    }
    Ok(groups)
}

/// The first octet of `value` that breaks `nonce-value`, `*64(%x21-3A / %x3C-7E)` (draft-12
/// §10.3), or `None` when `value` is one.
pub(crate) fn nonce_fault(value: &[u8]) -> Option<usize> {
    for (at, octet) in value.iter().enumerate() {
        if at == NONCE_SIZE || !matches!(octet, 0x21..=0x3a | 0x3c..=0x7e) {
            return Some(at);
        }
    }
    None
}

/// Checks `n=`, whose value starts at `start` in the field.
fn check_nonce(value: &[u8], start: usize) -> Result<(), Fault> {
    match nonce_fault(value) {
        Some(at) => Err(Fault::Nonce(start + at)),
        None => Ok(()),
    }
}

/// Reads `f=` (draft-12 §10.10), whose value starts at `start` in the field, and gives whether
/// it holds the `exploded` flag. A flag that the draft doesn't define has no effect.
fn read_exploded(value: &[u8], start: usize) -> Result<bool, Fault> {
    let read = match flags(value) {
        Ok(read) => read,
        Err(error) => return Err(Fault::Flags { start, error }),
    };
    for flag in read {
        if value.get(flag) == Some(b"exploded") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Reads `mf=`, the base64 of a Reverse-path (draft-12 §10.5), whose value starts at `start` in
/// the field.
fn read_mail_from(
    value: &[u8],
    start: usize,
    limits: &Limits,
) -> Result<Recorded<ReversePath>, Fault> {
    let octets = decode_path("mf", value, start)?;
    match reverse_path(&octets, size(limits.address_size)) {
        Ok(path) => Ok(Recorded { octets, path }),
        Err(error) => Err(path_fault(("mf", start), octets, error)),
    }
}

/// Reads `rt=`, base64strings of Forward-paths joined by `,` (draft-12 §10.6), whose value
/// starts at `start` in the field. A path past `rt_entry_count` gives the limit before it is
/// read.
fn read_recipients(
    value: &[u8],
    start: usize,
    limits: &Limits,
) -> Result<Vec<Recorded<ForwardPath>>, Fault> {
    let mut paths = Vec::new();
    let mut rest = value;
    let mut at = start;
    loop {
        if paths.len() == size(limits.rt_entry_count) {
            return Err(Fault::Limit {
                tag: "rt",
                limit: SignatureLimit::RtEntryCount,
            });
        }
        let (written, after) = split_comma(rest);
        let octets = decode_path("rt", written, at)?;
        match forward_path(&octets, size(limits.address_size)) {
            Ok(path) => paths.push(Recorded { octets, path }),
            Err(error) => return Err(path_fault(("rt", at), octets, error)),
        }
        let Some(after) = after else {
            return Ok(paths);
        };
        at += written.len() + 1;
        rest = after;
    }
}

/// `bytes` up to its first `,`, and what follows that comma, or all of `bytes` and `None` when
/// it holds no comma.
fn split_comma(bytes: &[u8]) -> (&[u8], Option<&[u8]>) {
    for (at, octet) in bytes.iter().enumerate() {
        if *octet != b',' {
            continue;
        }
        let Some((before, after)) = bytes.split_at_checked(at) else {
            return (bytes, None);
        };
        return (before, after.get(1..));
    }
    (bytes, None)
}

/// Decodes `written`, one base64string of the tag `tag`, which starts at `start` in the field.
fn decode_path(tag: &'static str, written: &[u8], start: usize) -> Result<Vec<u8>, Fault> {
    match base64::decode(written) {
        Ok(octets) => Ok(octets),
        Err(error) => Err(Fault::Path {
            tag,
            start,
            error: PathFault::Base64(error),
        }),
    }
}

/// The fault of `path`, the decoded octets of a path of the tag `tag` that doesn't read, whose
/// base64string starts at `start` in the field. A path over `address_size` reaches the limit.
fn path_fault((tag, start): (&'static str, usize), path: Vec<u8>, error: PathError) -> Fault {
    match error {
        PathError::Syntax(rule, at) => Fault::Path {
            tag,
            start,
            error: PathFault::Syntax { rule, at, path },
        },
        PathError::TooLong(_) => Fault::Limit {
            tag,
            limit: SignatureLimit::AddressSize,
        },
    }
}

/// `range`, moved by `start`.
fn shifted(range: &Range<usize>, start: usize) -> Range<usize> {
    start + range.start..start + range.end
}

impl Invalid {
    /// The limit that decided the failure (ADR 0098).
    pub(crate) fn limit(&self) -> Option<Limit> {
        match &self.fault {
            Fault::Limit { limit, .. } => Some(limit.limit()),
            Fault::List(_)
            | Fault::UppercaseName(_)
            | Fault::Number { .. }
            | Fault::Domain { .. }
            | Fault::Signatures { .. }
            | Fault::Nonce(_)
            | Fault::Flags { .. }
            | Fault::Path { .. }
            | Fault::Missing(_)
            | Fault::Unexpected(_)
            | Fault::Exploded => None,
        }
    }

    /// The string of draft-12 §14.2 for the field `field`, or `None` for a limit, or when the
    /// field has no `i=` digits to name it by (ADR 0080).
    pub(crate) fn draft_text(&self, field: &[u8]) -> Option<String> {
        // draft-12 §14.2 writes this string with `i=1` and no placeholder, so it stays the
        // same however the field writes its digits.
        if self.fault == Fault::Exploded {
            return Some(EXPLODED.to_owned());
        }
        let problem = self.problem().ok()?;
        permerror(field, LABEL, self.number.clone(), &problem)
    }

    /// The text for the field `field` (ADR 0117): its draft string, or the problem with the
    /// value that `limits` sets for a limit, and with the field named by `place`, its place
    /// among the DKIM2-Signature fields from the top of the header section, when it has no
    /// `i=` digits.
    pub(crate) fn text(&self, field: &[u8], place: usize, limits: &Limits) -> Option<String> {
        if let Some(text) = self.draft_text(field) {
            return Some(text);
        }
        let problem = match self.problem() {
            Ok(problem) => problem,
            Err((tag, limit)) => limit.problem(tag, limits),
        };
        let name = (LABEL, self.number.clone());
        own_text(field, name, (KIND, place), &problem)
    }

    /// The problem that the string of draft-12 §14.2 names for the fault, or the tag and the
    /// limit it went over, for which the draft has no string (DK2-013).
    fn problem(&self) -> Result<String, (&'static str, SignatureLimit)> {
        let tag_text;
        let problem = match &self.fault {
            Fault::Missing(tag) => {
                tag_text = format!("tag={tag} missing");
                tag_text.as_str()
            }
            Fault::Unexpected(tag) => {
                tag_text = format!("tag={tag} was unexpected");
                tag_text.as_str()
            }
            Fault::Limit { tag, limit } => return Err((tag, *limit)),
            Fault::Signatures {
                error: GroupsError::Repeat(_),
                ..
            } => "has a duplicate selector",
            Fault::Exploded => "has an exploded flag",
            // A fault that leaves no i= digits, such as a list that doesn't parse, gets no
            // string from `permerror` (ADR 0080).
            Fault::List(_)
            | Fault::UppercaseName(_)
            | Fault::Number { .. }
            | Fault::Domain { .. }
            | Fault::Signatures { .. }
            | Fault::Nonce(_)
            | Fault::Flags { .. }
            | Fault::Path { .. } => "syntax error",
        };
        Ok(problem.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::{Custody, Fault, Invalid, Signature, SignatureLimit, read};
    use crate::Limits;
    use crate::address::envelope::{ForwardPath, ReversePath};
    use crate::address::parts::Host;
    use crate::tags::number::Number;

    /// A field with every tag that draft-12 §10 requires: `mf=` holds the null path `<>`, and
    /// `rt=` the path `<b@void.test>`.
    const FIELD: &str = concat!(
        "i=1; m=1; t=1700000000; d=void.test; s=one:rsa-sha256:AAAA; ",
        "mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg=="
    );

    /// The base64 of `<a@void.test>`.
    const A_PATH: &str = "PGFAdm9pZC50ZXN0Pg==";

    /// The base64 of `<b@void.test>`.
    const B_PATH: &str = "PGJAdm9pZC50ZXN0Pg==";

    /// The base64 of `<c@void.test>`.
    const C_PATH: &str = "PGNAdm9pZC50ZXN0Pg==";

    /// Reads `field` with the default limits.
    fn parse(field: &[u8]) -> Result<Signature, Invalid> {
        read(field, &Limits::default())
    }

    /// The local part and domain of `path`, a path with a mailbox at a domain, joined by `@`.
    fn address(path: &ForwardPath) -> Vec<u8> {
        let ForwardPath::Mailbox(mailbox) = path else {
            panic!("a mailbox");
        };
        let Host::Domain(domain) = &mailbox.host else {
            panic!("a domain");
        };
        [&mailbox.local_part.value[..], b"@", &domain.value[..]].concat()
    }

    /// The paths of `field`, which must hold `mf=` and `rt=`.
    fn envelope(field: &str) -> (ReversePath, Vec<ForwardPath>) {
        let Custody::Envelope {
            mail_from,
            recipients,
        } = parse(field.as_bytes()).unwrap().custody
        else {
            panic!("mf= and rt=");
        };
        let mut paths = Vec::new();
        for recipient in recipients {
            paths.push(recipient.path);
        }
        (mail_from.path, paths)
    }

    /// The string of draft-12 §14.2 for the DKIM2-Signature `field`, or `None` when the field
    /// gives none. The field must be invalid.
    fn text(field: &str) -> Option<String> {
        let bytes = field.as_bytes();
        parse(bytes).unwrap_err().draft_text(bytes)
    }

    /// The string `PERMERROR: DKIM2-Signature i=1 <problem>`.
    fn permerror(problem: &str) -> Option<String> {
        Some(format!("PERMERROR: DKIM2-Signature i=1 {problem}"))
    }

    /// The text of the DKIM2-Signature `field`, the first from the top, read with `limits`. The
    /// field must be invalid, with no draft string.
    fn own(field: &str, limits: &Limits) -> String {
        let bytes = field.as_bytes();
        let invalid = read(bytes, limits).unwrap_err();
        assert_eq!(invalid.draft_text(bytes), None);
        invalid.text(bytes, 1, limits).unwrap()
    }

    /// HDR-006, DK2-013, ADR 0080, draft-12 §8: a value outside ASCII breaks the tag list, so
    /// no `i=` digits name the field.
    #[test]
    fn tag_009_a_value_outside_ascii() {
        let field = FIELD.replace("d=void.test", "d=例え.test");
        let invalid = parse(field.as_bytes()).unwrap_err();
        assert!(matches!(invalid.fault, Fault::List(_)));
        assert_eq!(invalid.draft_text(field.as_bytes()), None);
    }

    /// HDR-007, DK2-013, draft-12 §10.9, §14.2: `s=` names a selector twice.
    #[test]
    fn tag_043_a_duplicate_selector() {
        let selectors = "s=one:rsa-sha256:AAAA|one:ed25519-sha256:BBBB";
        let field = FIELD.replace("s=one:rsa-sha256:AAAA", selectors);
        assert_eq!(text(&field), permerror("has a duplicate selector"));
    }

    /// HDR-006, HDR-007, ADS-008, draft-12 §2.13, §8, §10: a field with the required tags, `mf=`
    /// and `rt=`, and one tag the draft doesn't define, and a `d=` with one label.
    #[test]
    fn tag_063_a_valid_field() {
        let signatures = "s=one:rsa-sha256:AAAA,two:ed25519-sha256:BBBB";
        let custody = format!("mf=PD4=; rt={B_PATH}");
        let field = format!("i=1; m=2; t=1700000000; d=void.test; {signatures}; {custody}; zz=9");
        let bytes = field.as_bytes();
        let signature = parse(bytes).unwrap();
        assert_eq!(signature.sequence.value, Number::Finite(1));
        assert_eq!(signature.instance.value, Number::Finite(2));
        assert_eq!(signature.timestamp.value, Number::Finite(1_700_000_000));
        assert_eq!(&bytes[signature.domain.written.clone()], b"void.test");
        assert!(signature.signatures.rest.is_empty(), "one group");
        let mut selectors = Vec::new();
        for set in &signature.signatures.first {
            selectors.push(&bytes[set.selector.clone()]);
        }
        assert_eq!(selectors, [b"one", b"two"]);
        let one_label = FIELD.replace("d=void.test", "d=test");
        assert_eq!(parse(one_label.as_bytes()).unwrap().domain.value, b"test");
        let groups = field.replace(signatures, "s=one:rsa-sha256:AAAA|two:ed25519-sha256:BBBB");
        let bytes = groups.as_bytes();
        let signatures = parse(bytes).unwrap().signatures;
        let [second] = signatures.rest.as_slice() else {
            panic!("two groups");
        };
        let set = &second.first;
        assert_eq!(&bytes[set.selector.clone()], b"two");
        assert_eq!(&bytes[set.algorithm.clone()], b"ed25519-sha256");
        assert_eq!(&bytes[set.written.clone()], b"BBBB");
    }

    /// DK2-013, ADR 0080, draft-12 §10, §14.2: the required tags, checked in the order `i`,
    /// `m`, `t`, `d`, `s`.
    #[test]
    fn tag_064_missing_tags() {
        let no_s = "i=1; m=1; t=1700000000; d=void.test";
        assert_eq!(text(no_s), permerror("tag=s missing"));
        let no_i = "m=1; t=1700000000; d=void.test; s=one:rsa-sha256:AAAA";
        let invalid = parse(no_i.as_bytes()).unwrap_err();
        assert_eq!(invalid.fault, Fault::Missing("i"));
        assert_eq!(invalid.draft_text(no_i.as_bytes()), None);
        let no_m = "i=1; s=one:rsa-sha256:AAAA";
        assert_eq!(text(no_m), permerror("tag=m missing"));
    }

    /// DK2-013, HDR-013, ADS-008, ADR 0079, ADR 0080, draft-12 §10, §14.2: values that break
    /// their rules, and tag names that aren't lowercase.
    #[test]
    fn tag_065_syntax_errors() {
        let syntax = permerror("syntax error");
        for (from, to) in [
            ("m=1", "m=x"),
            ("t=1700000000", "t=12a"),
            ("d=void.test", "d=void.test."),
            ("d=void.test", "d=-a.test"),
        ] {
            assert_eq!(text(&FIELD.replace(from, to)), syntax, "{to}");
        }
        assert_eq!(text(&FIELD.replace("i=1", "i=x")), None);
        assert_eq!(text(&FIELD.replace("i=1", "I=1")), None);
        assert_eq!(text(&format!("{FIELD}; Nd=x")), syntax);
    }

    /// DK2-013, draft-12 §10.3, §14.2: a nonce holds at most 64 octets of printable ASCII,
    /// and no white space.
    #[test]
    fn tag_068_the_nonce() {
        let longest = "n".repeat(64);
        assert!(parse(format!("{FIELD}; n={longest}").as_bytes()).is_ok());
        let syntax = permerror("syntax error");
        assert_eq!(text(&format!("{FIELD}; n={longest}n")), syntax);
        assert_eq!(text(&format!("{FIELD}; n=a b")), syntax);
    }

    /// DK2-013, draft-12 §10.10, §12.5, §14.2: the first signature has no exploded flag, and a
    /// flag the draft doesn't define has no effect.
    #[test]
    fn tag_069_the_exploded_flag() {
        let first = format!("{FIELD}; f=exploded");
        assert_eq!(text(&first), permerror("has an exploded flag"));
        let second = first.replace("i=1", "i=2");
        assert!(parse(second.as_bytes()).unwrap().exploded);
        let other = format!("{FIELD}; f=Exploded,feedback");
        assert!(!parse(other.as_bytes()).unwrap().exploded);
        let zero = first.replace("i=1", "i=01");
        assert_eq!(text(&zero), permerror("has an exploded flag"));
    }

    /// HDR-008, draft-12 §10.5, §10.6: `mf=` and `rt=` decode to paths, angle brackets
    /// included.
    #[test]
    fn tag_044_paths() {
        let custody = format!("mf={A_PATH}; rt={B_PATH},{C_PATH}");
        let field = FIELD.replace(&format!("mf=PD4=; rt={B_PATH}"), &custody);
        let (mail_from, recipients) = envelope(&field);
        let ReversePath::Mailbox(from) = mail_from else {
            panic!("a mailbox");
        };
        assert_eq!(address(&ForwardPath::Mailbox(from)), b"a@void.test");
        let addresses = [address(&recipients[0]), address(&recipients[1])];
        assert_eq!(
            addresses,
            [b"b@void.test".to_vec(), b"c@void.test".to_vec()]
        );
    }

    /// HDR-008, draft-12 §10.5: `mf=PD4=` is the null path.
    #[test]
    fn tag_045_the_null_path() {
        let (mail_from, _) = envelope(FIELD);
        assert_eq!(mail_from, ReversePath::Null);
        let Custody::Envelope { mail_from, .. } = parse(FIELD.as_bytes()).unwrap().custody else {
            panic!("mf= and rt=");
        };
        assert_eq!(mail_from.octets, b"<>");
    }

    /// HDR-007, ADS-008, draft-12 §10.7: `nd=` in place of `mf=` and `rt=`.
    #[test]
    fn tag_070_the_next_domain() {
        let field = FIELD.replace(&format!("mf=PD4=; rt={B_PATH}"), "nd=next.void.test");
        let field = field.replace("i=1", "i=2");
        let Custody::Next(domain) = parse(field.as_bytes()).unwrap().custody else {
            panic!("nd=");
        };
        assert_eq!(domain.value, b"next.void.test");
        assert_eq!(&field.as_bytes()[domain.written], b"next.void.test");
    }

    /// DK2-013, draft-12 §10, §10.7, §14.2: `nd=`, or both `mf=` and `rt=`, and a missing or
    /// unexpected tag names `mf` before `rt`.
    #[test]
    fn tag_071_the_chain_of_custody_tags() {
        let core = "i=1; m=1; t=1700000000; d=void.test; s=one:rsa-sha256:AAAA";
        let mf = format!("mf={A_PATH}");
        let rt = format!("rt={B_PATH}");
        let nd = "nd=next.void.test";
        let cases = [
            (String::new(), "tag=mf missing"),
            (format!("; {mf}"), "tag=rt missing"),
            (format!("; {rt}"), "tag=mf missing"),
            (format!("; {nd}; {mf}"), "tag=mf was unexpected"),
            (format!("; {nd}; {rt}"), "tag=rt was unexpected"),
            (format!("; {rt}; {mf}; {nd}"), "tag=mf was unexpected"),
        ];
        for (tags, problem) in cases {
            assert_eq!(text(&format!("{core}{tags}")), permerror(problem), "{tags}");
        }
    }

    /// DK2-013, HDR-008, draft-12 §10.5 to §10.7, §14.2: paths and a next domain that don't
    /// read.
    #[test]
    fn tag_072_paths_and_domains_that_dont_read() {
        let syntax = permerror("syntax error");
        for mf in ["mf=PGFA", "mf=PGF"] {
            assert_eq!(text(&FIELD.replace("mf=PD4=", mf)), syntax, "{mf}");
        }
        let folded = FIELD.replace(
            &format!("rt={B_PATH}"),
            &format!("rt={B_PATH},\r\n {C_PATH}"),
        );
        assert_eq!(text(&folded), syntax);
        let spaced = format!("rt=PGFiQHZvaWQudGVzdD4= ,{C_PATH}");
        let spaced = FIELD.replace(&format!("rt={B_PATH}"), &spaced);
        assert_eq!(text(&spaced), syntax);
        let custody = format!("mf=PD4=; rt={B_PATH}");
        let dot = FIELD.replace(&custody, "nd=next.void.test.");
        assert_eq!(text(&dot), syntax);
    }

    /// DK2-013, SAF-002, draft-12 §10.6, §14.2: `rt_entry_count` and `address_size` are limits,
    /// for which the draft has no string.
    #[test]
    fn tag_073_limits() {
        let two = FIELD.replace(&format!("rt={B_PATH}"), &format!("rt={B_PATH},{C_PATH}"));
        let one_path = Limits {
            rt_entry_count: 1,
            ..Limits::default()
        };
        let invalid = read(two.as_bytes(), &one_path).unwrap_err();
        let limit = SignatureLimit::RtEntryCount;
        assert_eq!(invalid.fault, Fault::Limit { tag: "rt", limit });
        assert_eq!(invalid.draft_text(two.as_bytes()), None);
        let long = FIELD.replace("mf=PD4=", &format!("mf={A_PATH}"));
        let short = Limits {
            address_size: 12,
            ..Limits::default()
        };
        let invalid = read(long.as_bytes(), &short).unwrap_err();
        let limit = SignatureLimit::AddressSize;
        assert_eq!(invalid.fault, Fault::Limit { tag: "mf", limit });
        assert_eq!(invalid.draft_text(long.as_bytes()), None);
        let long = FIELD.replace(&format!("rt={B_PATH}"), &format!("rt={A_PATH}"));
        let invalid = read(long.as_bytes(), &short).unwrap_err();
        assert_eq!(invalid.fault, Fault::Limit { tag: "rt", limit });
    }

    /// DK2-013, SAF-002, ADR 0117, draft-12 §10, §10.6, §14.2: a field with no `i=` digits is
    /// named by its place in its text, a limit gives the value the caller set, and a field with
    /// a draft string takes it as its text.
    #[test]
    fn tag_082_the_text() {
        let place = "PERMERROR: DKIM2-Signature field 1 from the top";
        let numbered = "PERMERROR: DKIM2-Signature i=1";
        let no_i = "m=1; t=1700000000; d=void.test; s=one:rsa-sha256:AAAA";
        assert_eq!(
            own(no_i, &Limits::default()),
            format!("{place} tag=i missing")
        );
        let two = FIELD.replace(&format!("rt={B_PATH}"), &format!("rt={B_PATH},{C_PATH}"));
        let one_path = Limits {
            rt_entry_count: 1,
            ..Limits::default()
        };
        let problem = "rt= has more than 1 addresses";
        assert_eq!(own(&two, &one_path), format!("{numbered} {problem}"));
        let unnumbered = two.replace("i=1; ", "");
        assert_eq!(own(&unnumbered, &one_path), format!("{place} {problem}"));
        let short = Limits {
            address_size: 12,
            ..Limits::default()
        };
        let long = FIELD.replace("mf=PD4=", &format!("mf={A_PATH}"));
        let problem = "mf= has an address of more than 12 octets";
        assert_eq!(own(&long, &short), format!("{numbered} {problem}"));
        let long = FIELD.replace(&format!("rt={B_PATH}"), &format!("rt={A_PATH}"));
        let problem = "rt= has an address of more than 12 octets";
        assert_eq!(own(&long, &short), format!("{numbered} {problem}"));
        let exploded = format!("{FIELD}; f=exploded");
        let invalid = parse(exploded.as_bytes()).unwrap_err();
        let draft = permerror("has an exploded flag");
        assert_eq!(invalid.draft_text(exploded.as_bytes()), draft);
        let text = invalid.text(exploded.as_bytes(), 1, &Limits::default());
        assert_eq!(text, draft);
    }
}
