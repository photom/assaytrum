//! The codes of the `dmarc` area
//! ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#dmarc),
//! [ADR 0061](https://github.com/photom/assaytrum/blob/main/docs/adr/0061-each-context-owns-its-trace-codes-and-the-english-renderer-sits-in-the-application-layer.md)).

use crate::EventKind;
use crate::Value;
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
