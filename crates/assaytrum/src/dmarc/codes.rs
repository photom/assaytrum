//! The codes of the `dmarc` area
//! ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#dmarc),
//! [ADR 0112](https://github.com/photom/assaytrum/blob/main/docs/adr/0112-each-context-owns-its-trace-codes-and-a-table-of-their-english-texts-and-the-english-renderer-sits-in-the-application-layer.md)).

use crate::EventKind;
use crate::Value;
use crate::trace::codes::{CodeEntry, ParamType};
use crate::trace::recorder::Code;
use crate::trace::writer::Step;

/// A code of the `dmarc` area.
pub(crate) enum DmarcCode {
    /// `dmarc`: the slot of DMARC, with its mode.
    Slot,
    /// `dmarc.result`: the result and its reason.
    Result,
    /// `dmarc.author`: what the From fields give.
    Author,
    /// `dmarc.mailbox`: one mailbox of the From fields.
    Mailbox,
    /// `dmarc.discovery`: policy discovery for one author domain.
    Discovery,
    /// `dmarc.suffix`: the public suffix of a domain, in RFC 7489 mode.
    Suffix,
    /// `dmarc.query`: the DMARC records at one name.
    Query,
    /// `dmarc.txt_record`: one TXT record at that name.
    TxtRecord,
    /// `dmarc.record`: the record that applies.
    Record,
    /// `dmarc.tag`: one piece of that record.
    Tag,
    /// `dmarc.alignment`: the alignment of the identifiers.
    Alignment,
    /// `dmarc.identifier`: one authenticated identifier.
    Identifier,
    /// `dmarc.hint.forwarded`: an SPF failure next to an aligned DKIM pass.
    HintForwarded,
    /// `dmarc.org_domain`: the organizational domain of a domain that
    /// relaxed alignment compares.
    OrgDomain,
    /// `dmarc.policy`: the policy tag that applies, or why none does.
    Policy,
    /// `dmarc.pct_ignored`: a `pct` that reads as 100.
    PctIgnored,
}

/// The entries of the `dmarc` codes, in the order of the page.
pub(crate) const DMARC_CODES: &[CodeEntry] = &[
    CodeEntry {
        code: "dmarc",
        params: &[("mode", ParamType::Keyword)],
    },
    CodeEntry {
        code: "dmarc.author",
        params: &[
            ("from_fields", ParamType::Count),
            ("unparsable", ParamType::List(&ParamType::Count)),
            ("domains", ParamType::List(&ParamType::Data)),
            ("case", ParamType::Keyword),
            ("threats", ParamType::List(&ParamType::Keyword)),
            ("limit", ParamType::Keyword),
        ],
    },
    CodeEntry {
        code: "dmarc.mailbox",
        params: &[
            ("field", ParamType::Count),
            ("display_name", ParamType::Data),
            ("local_part", ParamType::Data),
            ("domain", ParamType::Data),
            ("lookup", ParamType::Data),
            ("unicode", ParamType::Keyword),
            ("rule", ParamType::Keyword),
            ("label", ParamType::Count),
            ("code_point", ParamType::Count),
        ],
    },
    CodeEntry {
        code: "dmarc.result",
        params: &[
            ("domain", ParamType::Data),
            ("reason", ParamType::Keyword),
            ("identifier", ParamType::Position),
            ("limit", ParamType::Keyword),
            ("testing_keys", ParamType::Boolean),
        ],
    },
    CodeEntry {
        code: "dmarc.discovery",
        params: &[("found_at", ParamType::Data), ("limit", ParamType::Keyword)],
    },
    CodeEntry {
        code: "dmarc.suffix",
        params: &[
            ("domain", ParamType::Data),
            ("labels", ParamType::Count),
            ("list", ParamType::Data),
            ("organizational", ParamType::Data),
            ("description", ParamType::Data),
            ("limit", ParamType::Keyword),
        ],
    },
    CodeEntry {
        code: "dmarc.query",
        params: &[("name", ParamType::Data), ("psd", ParamType::Keyword)],
    },
    CodeEntry {
        code: "dmarc.txt_record",
        params: &[("record", ParamType::Data), ("reason", ParamType::Keyword)],
    },
    CodeEntry {
        code: "dmarc.record",
        params: &[("record", ParamType::Data)],
    },
    CodeEntry {
        code: "dmarc.tag",
        params: &[
            ("name", ParamType::Data),
            ("value", ParamType::Data),
            ("start", ParamType::Count),
            ("end", ParamType::Count),
            ("default", ParamType::Keyword),
            ("invalid_uris", ParamType::List(&ParamType::Count)),
        ],
    },
    CodeEntry {
        code: "dmarc.alignment",
        params: &[
            ("aspf", ParamType::Keyword),
            ("adkim", ParamType::Keyword),
            ("identifiers", ParamType::Count),
        ],
    },
    CodeEntry {
        code: "dmarc.org_domain",
        params: &[
            ("domain", ParamType::Data),
            ("organizational", ParamType::Data),
            ("limit", ParamType::Keyword),
        ],
    },
    CodeEntry {
        code: "dmarc.identifier",
        params: &[
            ("result", ParamType::Position),
            ("domain", ParamType::Data),
            ("mode", ParamType::Keyword),
            ("testing", ParamType::Boolean),
            ("rule", ParamType::Keyword),
        ],
    },
    CodeEntry {
        code: "dmarc.policy",
        params: &[
            ("tag", ParamType::Keyword),
            ("value", ParamType::Data),
            ("policy", ParamType::Keyword),
            ("rule", ParamType::Keyword),
            ("test_mode", ParamType::Keyword),
            ("limit", ParamType::Keyword),
        ],
    },
    CodeEntry {
        code: "dmarc.pct_ignored",
        params: &[("pct", ParamType::Data)],
    },
    CodeEntry {
        code: "dmarc.hint.forwarded",
        params: &[("spf", ParamType::Position), ("dkim", ParamType::Position)],
    },
];

impl Code for DmarcCode {
    fn text(&self) -> &'static str {
        match self {
            DmarcCode::Slot => "dmarc",
            DmarcCode::Result => "dmarc.result",
            DmarcCode::Author => "dmarc.author",
            DmarcCode::Mailbox => "dmarc.mailbox",
            DmarcCode::Discovery => "dmarc.discovery",
            DmarcCode::Suffix => "dmarc.suffix",
            DmarcCode::Query => "dmarc.query",
            DmarcCode::TxtRecord => "dmarc.txt_record",
            DmarcCode::Record => "dmarc.record",
            DmarcCode::Tag => "dmarc.tag",
            DmarcCode::Alignment => "dmarc.alignment",
            DmarcCode::Identifier => "dmarc.identifier",
            DmarcCode::HintForwarded => "dmarc.hint.forwarded",
            DmarcCode::OrgDomain => "dmarc.org_domain",
            DmarcCode::Policy => "dmarc.policy",
            DmarcCode::PctIgnored => "dmarc.pct_ignored",
        }
    }
}

/// A fact step of the `dmarc` area.
pub(super) fn step<'a>(
    position: &'a [u64],
    code: &'static DmarcCode,
    outcome: &'static str,
    params: &'a [(&'static str, Value)],
    cite: &'a [&'static str],
    decided: bool,
) -> Step<'a> {
    Step {
        position,
        kind: EventKind::Fact,
        code,
        outcome: Some(outcome),
        params,
        cite,
        decided,
    }
}
