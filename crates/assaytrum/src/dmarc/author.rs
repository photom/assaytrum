//! The author domain: what the From fields give DMARC (RFC 9989 §5.3.1, RFC 7489 §6.6.1,
//! DMC-002). One From field that parses, whose mailboxes all name one domain with a lookup form,
//! gives that domain. From fields that DMARC can't read as one domain are a threat (RFC 9989
//! §11.5, ADR 0075), and From fields that show no domain a domain owner could protect leave
//! DMARC not applied.

use super::codes::{DmarcCode, step};
use super::discovery::FROM_SENDER;
use super::discovery::organizational::sender_data;
use crate::address::Domain;
use crate::address::header::{ListLimits, address_list};
use crate::address::parts::Host;
use crate::idna::lookup::{NoLookupForm, lookup_form};
use crate::idna::unicode::UNICODE_VERSION;
use crate::trace::recorder::Recorder;
use crate::trace::wide;
use crate::{Data, HeaderLimit, Value};
use core::ops::Range;
use std::collections::HashSet;

/// The first `dmarc.mailbox` under `dmarc.author`, one for each mailbox in the order of the From
/// fields and of the mailboxes in each: the mailbox at index i, counted from 0, is at this child
/// plus i ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dmarc-tree)).
const FIRST_MAILBOX: u64 = 1;

/// What the From fields give DMARC (DMC-002, ADR 0075).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Found {
    /// One author domain, written as its first mailbox writes it, and its lookup form.
    One { domain: Domain, lookup: String },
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

/// The domain of one mailbox. The ranges point into the value of its From field, so the
/// trace reads the written text there and a check that doesn't record copies nothing
/// (TRC-004).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Read {
    /// A domain with a lookup form.
    Lookup {
        /// The domain as written.
        written: Range<usize>,
        /// The lookup form, in ASCII with A-labels (ADS-002).
        lookup: String,
    },
    /// A domain literal, as written.
    Literal(Range<usize>),
    /// A domain with no lookup form, as written, and the rule it broke.
    Invalid(Range<usize>, NoLookupForm),
}

/// One mailbox of a From field that parses, with ranges into the field's value.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    /// The From field that holds it, from 1 in the order of the header section.
    field: usize,
    /// The display name, raw, if the mailbox has one (ADS-011).
    display_name: Option<Range<usize>>,
    /// The local part as written.
    local_part: Range<usize>,
    /// Its domain.
    read: Read,
    /// The domain holds a non-ASCII label.
    unicode: bool,
}

/// The From fields as DMARC reads them, and what they give.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Author<'a> {
    /// The From field values read, which the ranges of the mailboxes point into.
    values: &'a [&'a [u8]],
    /// The From fields read.
    from_fields: usize,
    /// The From fields that don't parse, from 1.
    unparsable: Vec<usize>,
    /// The mailboxes of the From fields that parse, in order.
    mailboxes: Vec<Seen>,
    /// The mailbox that writes each distinct domain with a lookup form first, by index.
    distinct: Vec<usize>,
    /// What the From fields give.
    found: Found,
}

impl<'a> Author<'a> {
    /// Reads `values`, the From field values that the splitter gave in header order, with
    /// `header_limit`, the header limit that stopped the splitter, if one did.
    pub(crate) fn read(
        values: &'a [&'a [u8]],
        header_limit: Option<HeaderLimit>,
        limits: &ListLimits,
    ) -> Author<'a> {
        let mut unparsable = Vec::new();
        let mut mailboxes = Vec::new();
        for (index, value) in values.iter().enumerate() {
            match mailboxes_of(value, index + 1, limits) {
                Some(seen) => mailboxes.extend(seen),
                None => unparsable.push(index + 1),
            }
        }
        let distinct = distinct_domains(&mailboxes);
        let (mut literal, mut named, mut invalid) = (false, false, false);
        for seen in &mailboxes {
            match &seen.read {
                Read::Lookup { .. } => named = true,
                Read::Literal(_) => literal = true,
                Read::Invalid(..) => (named, invalid) = (true, true),
            }
        }
        let threats = Threats {
            several_domains: distinct.len() > 1,
            several_from_fields: values.len() > 1,
            domain_literal: literal && named,
            no_lookup_form: invalid,
            from_unparsable: !unparsable.is_empty(),
            header_limit,
        };
        let found = if threats.any() {
            Found::Threat(threats)
        } else if let Some(found) = first_domain(values, &mailboxes, &distinct) {
            found
        } else if values.is_empty() {
            Found::NotApplied(Missing::NoFrom)
        } else if mailboxes.is_empty() {
            Found::NotApplied(Missing::NoMailbox)
        } else {
            Found::NotApplied(Missing::DomainLiteral)
        };
        Author {
            values,
            from_fields: values.len(),
            unparsable,
            mailboxes,
            distinct,
            found,
        }
    }

    /// What the From fields give.
    pub(crate) fn found(&self) -> &Found {
        &self.found
    }

    /// Records `dmarc.author` at `position`, with one `dmarc.mailbox` for each mailbox at
    /// child k, which reads its text from the From field values. Each is on the decided path,
    /// as the evidence of the author domain.
    pub(crate) fn record(&self, recorder: &mut Recorder, position: &[u64]) {
        if !recorder.records() {
            return;
        }
        let mut params = vec![("from_fields", Value::Count(wide(self.from_fields)))];
        if !self.unparsable.is_empty() {
            let mut fields = Vec::new();
            for field in &self.unparsable {
                fields.push(Value::Count(wide(*field)));
            }
            params.push(("unparsable", Value::List(fields)));
        }
        let mut names = Vec::new();
        for index in &self.distinct {
            if let Some(Seen {
                read: Read::Lookup { lookup, .. },
                ..
            }) = self.mailboxes.get(*index)
            {
                names.push(sender_data(lookup));
            }
        }
        params.push(("domains", Value::List(names)));
        let mut cites = vec!["RFC 9989 §5.3.1", "RFC 7489 §6.6.1"];
        let outcome = match &self.found {
            Found::One { .. } => "one",
            Found::NotApplied(missing) => {
                params.push(("case", keyword(missing.keyword())));
                "none"
            }
            Found::Threat(threats) => {
                threats.push_params(&mut params);
                cites.push("RFC 9989 §11.5");
                "threat"
            }
        };
        recorder.record(&step(
            position,
            &DmarcCode::Author,
            outcome,
            &params,
            &cites,
            true,
        ));
        for (index, seen) in self.mailboxes.iter().enumerate() {
            // `read` took each field from these values.
            let Some(value) = self.values.get(seen.field - 1) else {
                continue;
            };
            let place = [position, &[FIRST_MAILBOX + wide(index)]].concat();
            seen.record(value, recorder, &place);
        }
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

    /// Appends `threats`, the keyword of each case that holds, and `limit` after a header limit.
    fn push_params(&self, params: &mut Vec<(&'static str, Value)>) {
        let cases = [
            (self.several_domains, "several_domains"),
            (self.several_from_fields, "several_from_fields"),
            (self.domain_literal, "domain_literal"),
            (self.no_lookup_form, "no_lookup_form"),
            (self.from_unparsable, "from_unparsable"),
            (self.header_limit.is_some(), "header_limit"),
        ];
        let mut threats = Vec::new();
        for (holds, name) in cases {
            if holds {
                threats.push(keyword(name));
            }
        }
        params.push(("threats", Value::List(threats)));
        if let Some(limit) = self.header_limit {
            params.push(("limit", keyword(limit.name())));
        }
    }
}

impl Missing {
    /// The keyword of the case.
    fn keyword(self) -> &'static str {
        match self {
            Missing::NoFrom => "no_from",
            Missing::NoMailbox => "no_mailbox",
            Missing::DomainLiteral => "domain_literal",
        }
    }
}

impl Seen {
    /// Records `dmarc.mailbox` at `position`, with the text of `value`, the value of its From
    /// field (ADS-002, ADS-005, ADS-030).
    /// It records nothing for a range outside `value`, which the parser never gives.
    fn record(&self, value: &[u8], recorder: &mut Recorder, position: &[u64]) {
        let mut params = vec![("field", Value::Count(wide(self.field)))];
        if let Some(name) = &self.display_name {
            let Some(name) = sender_bytes(value, name) else {
                return;
            };
            params.push(("display_name", name));
        }
        let Some(local_part) = sender_bytes(value, &self.local_part) else {
            return;
        };
        params.push(("local_part", local_part));
        let mut cites = vec!["RFC 5322 §3.4"];
        if self.unicode {
            cites.push("RFC 5891 §5");
        }
        let outcome = match &self.read {
            Read::Lookup { written, lookup } => {
                let Some(written) = sender_bytes(value, written) else {
                    return;
                };
                params.push(("domain", written));
                params.push(("lookup", sender_data(lookup)));
                self.push_unicode(&mut params);
                "lookup_form"
            }
            Read::Literal(written) => {
                let Some(written) = sender_bytes(value, written) else {
                    return;
                };
                params.push(("domain", written));
                "domain_literal"
            }
            Read::Invalid(written, broken) => {
                let Some(written) = sender_bytes(value, written) else {
                    return;
                };
                params.push(("domain", written));
                self.push_unicode(&mut params);
                let facts = broken.facts();
                facts.push_params(&mut params);
                cites.extend_from_slice(facts.cites);
                "invalid"
            }
        };
        recorder.record(&step(
            position,
            &DmarcCode::Mailbox,
            outcome,
            &params,
            &cites,
            true,
        ));
    }

    /// Appends `unicode`, the version of the conversion tables, when the domain holds a
    /// non-ASCII label (ADR 0055).
    fn push_unicode(&self, params: &mut Vec<(&'static str, Value)>) {
        if self.unicode {
            params.push(("unicode", keyword(UNICODE_VERSION)));
        }
    }
}

/// The name that `lookup`, a lookup form, gives the set of distinct domains: in lowercase and
/// without the final dot, since domains compare in lookup form without regard to ASCII case and
/// to a final dot (ADS-003), as `Domain::same_name` does.
fn name_key(lookup: &str) -> String {
    let name = match lookup.strip_suffix('.') {
        Some(relative) => relative,
        None => lookup,
    };
    name.to_ascii_lowercase()
}

/// The mailboxes of the From field `value`, the `field`-th, or `None` when it doesn't parse.
fn mailboxes_of(value: &[u8], field: usize, limits: &ListLimits) -> Option<Vec<Seen>> {
    let list = address_list(value, limits).ok()?;
    let mut seen = Vec::new();
    for mailbox in list.mailboxes {
        // Each range must lie in the value, or the field doesn't parse.
        let display_name = mailbox.display_name;
        if let Some(range) = &display_name {
            value.get(range.clone())?;
        }
        let local_part = mailbox.addr_spec.local_part.written;
        value.get(local_part.clone())?;
        let (read, unicode) = match mailbox.addr_spec.host {
            Host::Literal(range, _) => {
                value.get(range.clone())?;
                (Read::Literal(range), false)
            }
            Host::Domain(name) => {
                // The parser read the whole value as UTF-8, and a domain's labels end at ASCII.
                let text = std::str::from_utf8(&name.value).ok()?;
                let written = name.written;
                value.get(written.clone())?;
                let read = match lookup_form(text) {
                    Ok(lookup) => Read::Lookup { written, lookup },
                    Err(broken) => Read::Invalid(written, broken),
                };
                (read, !text.is_ascii())
            }
        };
        seen.push(Seen {
            field,
            display_name,
            local_part,
            read,
            unicode,
        });
    }
    Some(seen)
}

/// The index of the mailbox that writes each distinct domain with a lookup form first, through a
/// set keyed on their names, so that many mailboxes cost linear time.
fn distinct_domains(mailboxes: &[Seen]) -> Vec<usize> {
    let mut distinct = Vec::new();
    let mut names = HashSet::new();
    for (index, seen) in mailboxes.iter().enumerate() {
        if let Read::Lookup { lookup, .. } = &seen.read
            && names.insert(name_key(lookup))
        {
            distinct.push(index);
        }
    }
    distinct
}

/// The author domain: the domain of the mailbox that writes the first distinct domain, as
/// written in its From field among `values`, with its lookup form.
fn first_domain(values: &[&[u8]], mailboxes: &[Seen], distinct: &[usize]) -> Option<Found> {
    let seen = mailboxes.get(*distinct.first()?)?;
    let Read::Lookup { written, lookup } = &seen.read else {
        return None;
    };
    let value = values.get(seen.field - 1)?;
    let written = Data {
        bytes: value.get(written.clone())?.to_vec(),
        from: FROM_SENDER,
    };
    let domain = Domain {
        written,
        lookup: Some(lookup.clone()),
    };
    let lookup = lookup.clone();
    Some(Found::One { domain, lookup })
}

/// The keyword `name`.
fn keyword(name: &str) -> Value {
    Value::Keyword(name.to_owned())
}

/// The bytes of `value` in `range`, as the sender wrote them, or `None` for a range outside
/// `value`.
fn sender_bytes(value: &[u8], range: &Range<usize>) -> Option<Value> {
    let bytes = value.get(range.clone())?.to_vec();
    Some(Value::Data(Data {
        bytes,
        from: FROM_SENDER,
    }))
}

#[cfg(test)]
mod tests {
    use super::{Author, Found, Missing, Threats};
    use crate::address::header::ListLimits;
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};
    use crate::{HeaderLimit, Level};

    /// The defaults of `comment_depth`, `mailbox_count` and `address_size`.
    const LIMITS: ListLimits = ListLimits {
        comment_depth: 16,
        mailbox_count: 64,
        address_size: 1024,
    };

    /// The position of `dmarc.author`.
    const AUTHOR: [u64; 2] = [5, 1];

    /// What the From field values `values` give, with `header_limit`.
    fn read(values: &[&str], header_limit: Option<HeaderLimit>) -> Found {
        let mut bytes = Vec::new();
        for value in values {
            bytes.push(value.as_bytes());
        }
        Author::read(&bytes, header_limit, &LIMITS).found
    }

    /// The events of `dmarc.author` and its mailboxes for `values`, by position.
    fn events(values: &[&str], header_limit: Option<HeaderLimit>) -> Vec<(Vec<u64>, String)> {
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let mut bytes = Vec::new();
        for value in values {
            bytes.push(value.as_bytes());
        }
        Author::read(&bytes, header_limit, &LIMITS).record(&mut recorder, &AUTHOR);
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let length = recorder.read(&mut buffer);
        let mut events = Vec::new();
        for (offset, event) in split_records(&buffer[..length]).unwrap() {
            let position = event_position(event, offset, 16).unwrap().path;
            if position.starts_with(&AUTHOR) {
                events.push((position, String::from_utf8(event.to_vec()).unwrap()));
            }
        }
        events
    }

    /// The event at `[5,1]` and `tail`.
    fn at<'a>(events: &'a [(Vec<u64>, String)], tail: &[u64]) -> &'a str {
        let position = [AUTHOR.as_slice(), tail].concat();
        for (found, text) in events {
            if *found == position {
                return text;
            }
        }
        panic!("no event at {position:?} in {events:?}");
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
            Found::One { lookup, .. } => lookup,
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

    /// SAF-002, ADR 0075: a From field over the `mailbox_count` limit doesn't parse, and a header
    /// limit is a threat that names the limit, with the cases of the fields read before it
    /// (ADDR-095, and the author domain's part of FLD-056: the splitter's part comes with the
    /// evaluation).
    #[test]
    fn addr_095_and_header_limits() {
        let mut limits = LIMITS;
        limits.mailbox_count = 2;
        let values: [&[u8]; 1] = [b" a@void.test, b@void.test, c@void.test"];
        assert_eq!(
            *Author::read(&values, None, &limits).found(),
            threat("u", None)
        );
        for limit in [
            HeaderLimit::HeaderFieldCount,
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
        let none = read(&[], Some(HeaderLimit::HeaderFieldCount));
        assert_eq!(none, threat("", Some(HeaderLimit::HeaderFieldCount)));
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

    /// The `dmarc.author` step and its mailboxes for one domain, a domain literal, a U-label and
    /// no From field (STEP-130, STEP-147, STEP-148, ADDR-096).
    #[test]
    fn step_130_147_148_author_and_mailboxes() {
        let trace = events(&[" a@void.test"], None);
        let expected = r#""code":"dmarc.author","outcome":"one","params":{"from_fields":1,"domains":[{"text":"void.test","from":["sender"]}]},"cite":["RFC 9989 §5.3.1","RFC 7489 §6.6.1"]"#;
        assert!(at(&trace, &[]).contains(expected), "{trace:?}");
        let expected = r#""code":"dmarc.mailbox","outcome":"lookup_form","params":{"field":1,"local_part":{"text":"a","from":["sender"]},"domain":{"text":"void.test","from":["sender"]},"lookup":{"text":"void.test","from":["sender"]}},"cite":["RFC 5322 §3.4"]"#;
        assert!(at(&trace, &[1]).contains(expected), "{trace:?}");
        assert_eq!(trace.len(), 2);
        let trace = events(&[" a@[192.0.2.1]"], None);
        let expected =
            r#""outcome":"none","params":{"from_fields":1,"domains":[],"case":"domain_literal"}"#;
        assert!(at(&trace, &[]).contains(expected), "{trace:?}");
        let expected = r#""outcome":"domain_literal","params":{"field":1,"local_part":{"text":"a","from":["sender"]},"domain":{"text":"[192.0.2.1]","from":["sender"]}}"#;
        assert!(at(&trace, &[1]).contains(expected), "{trace:?}");
        let trace = events(&[" Joe <user@例え.test>"], None);
        let expected = r#""outcome":"lookup_form","params":{"field":1,"display_name":{"text":"Joe","from":["sender"]},"local_part":{"text":"user","from":["sender"]},"domain":{"text":"例え.test","from":["sender"]},"lookup":{"text":"xn--r8jz45g.test","from":["sender"]},"unicode":"12.0.0"},"cite":["RFC 5322 §3.4","RFC 5891 §5"]"#;
        assert!(at(&trace, &[1]).contains(expected), "{trace:?}");
        let trace = events(&[], None);
        let expected =
            r#""outcome":"none","params":{"from_fields":0,"domains":[],"case":"no_from"}"#;
        assert!(at(&trace, &[]).contains(expected), "{trace:?}");
        assert_eq!(trace.len(), 1);
    }

    /// The `dmarc.author` step of a threat: its cases, the From fields that don't parse, a
    /// mailbox with no lookup form, and a header limit (STEP-146, STEP-163, STEP-164, ADDR-091,
    /// ADDR-100).
    #[test]
    fn step_146_163_164_threats() {
        let trace = events(&[" a@one.test, b@two.test"], None);
        let expected = r#""outcome":"threat","params":{"from_fields":1,"domains":[{"text":"one.test","from":["sender"]},{"text":"two.test","from":["sender"]}],"threats":["several_domains"]},"cite":["RFC 9989 §5.3.1","RFC 7489 §6.6.1","RFC 9989 §11.5"]"#;
        assert!(at(&trace, &[]).contains(expected), "{trace:?}");
        let trace = events(&[" a@void.test", " <b@void.test"], None);
        let expected = r#""params":{"from_fields":2,"unparsable":[2],"domains":[{"text":"void.test","from":["sender"]}],"threats":["several_from_fields","from_unparsable"]}"#;
        assert!(at(&trace, &[]).contains(expected), "{trace:?}");
        assert!(at(&trace, &[1]).contains(r#""local_part":{"text":"a""#));
        assert_eq!(trace.len(), 2);
        let trace = events(&[" a@void.test"], Some(HeaderLimit::HeaderFieldCount));
        let expected = r#""params":{"from_fields":1,"domains":[{"text":"void.test","from":["sender"]}],"threats":["header_limit"],"limit":"header_field_count"}"#;
        assert!(at(&trace, &[]).contains(expected), "{trace:?}");
        let trace = events(&[" a@xn--a.test"], None);
        assert!(at(&trace, &[]).contains(r#""domains":[],"threats":["no_lookup_form"]"#));
        let expected = r#""outcome":"invalid","params":{"field":1,"local_part":{"text":"a","from":["sender"]},"domain":{"text":"xn--a.test","from":["sender"]},"rule":"disallowed","label":1,"code_point":128},"cite":["RFC 5322 §3.4","RFC 5891 §5.4","RFC 5892 §3"]"#;
        assert!(at(&trace, &[1]).contains(expected), "{trace:?}");
        let trace = events(&[" a@Bücher.test"], None);
        let expected = r#""domain":{"text":"Bücher.test","from":["sender"]},"unicode":"12.0.0","rule":"disallowed","label":1,"code_point":66},"cite":["RFC 5322 §3.4","RFC 5891 §5","RFC 5891 §5.4","RFC 5892 §3"]"#;
        assert!(at(&trace, &[1]).contains(expected), "{trace:?}");
    }
}
