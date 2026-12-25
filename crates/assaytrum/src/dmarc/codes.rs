//! The codes of the `dmarc` area
//! ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#dmarc),
//! [ADR 0112](https://github.com/photom/assaytrum/blob/main/docs/adr/0112-each-context-owns-its-trace-codes-and-a-table-of-their-english-texts-and-the-english-renderer-sits-in-the-application-layer.md)).

use crate::EventKind;
use crate::Value;
use crate::trace::codes::{CodeEntry, ParamType, Text};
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
    /// `dmarc.unfinished`: one SPF or DKIM result with a temporary error.
    Unfinished,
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
            ("result", ParamType::Position),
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
            ("unfinished", ParamType::Count),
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
        code: "dmarc.unfinished",
        params: &[
            ("result", ParamType::Position),
            ("domain", ParamType::Data),
            ("mode", ParamType::Keyword),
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

/// The English texts of the `dmarc` codes, in the order of the page.
#[rustfmt::skip]
pub(crate) const DMARC_TEXTS: &[Text] = &[
    Text("dmarc", &[], "DMARC under {mode}."),
    Text("dmarc.author", &[], "From fields: {from_fields}. Their domains: {domains}. The author domain: {outcome}."),
    Text("dmarc.mailbox", &[], "From field {field} holds {local_part} at the domain {domain}: {outcome}."),
    Text("dmarc.mailbox", &[], " The domain breaks {rule}."),
    Text("dmarc.result", &[], "DMARC for {domain}: {outcome}, {reason}."),
    Text("dmarc.result", &[], "DMARC: {outcome}, {reason}."),
    Text("dmarc.discovery", &[("outcome", "found")], "Policy discovery: the record of {found_at} applies."),
    Text("dmarc.discovery", &[], "Policy discovery: {outcome}."),
    Text("dmarc.suffix", &[("outcome", "unavailable")], "No public suffix is available for {domain}."),
    Text("dmarc.suffix", &[], "The organizational domain of {domain} is {organizational}. Labels in its public suffix: {labels}."),
    Text("dmarc.suffix", &[], " The name of the list: {list}."),
    Text("dmarc.suffix", &[], " The caller describes why: {description}"),
    Text("dmarc.query", &[], "DMARC records at {name}: {outcome}."),
    Text("dmarc.txt_record", &[], "The TXT record {record}: {outcome}."),
    Text("dmarc.txt_record", &[], " The reason is {reason}."),
    Text("dmarc.record", &[], "The record {record} applies."),
    Text("dmarc.tag", &[], "{name}={value}: {outcome}."),
    Text("dmarc.tag", &[], "{value}: {outcome}."),
    Text("dmarc.tag", &[], " The tag takes its default, {default}."),
    Text("dmarc.alignment", &[], "Alignment with aspf={aspf} and adkim={adkim}: {outcome}. Authenticated identifiers: {identifiers}."),
    Text("dmarc.alignment", &[], " Results with a temporary error: {unfinished}."),
    Text("dmarc.org_domain", &[("outcome", "found")], "The organizational domain of {domain} is {organizational}."),
    Text("dmarc.org_domain", &[], "The organizational domain of {domain} is unknown."),
    Text("dmarc.identifier", &[], "The identifier {domain} from {result}, in {mode} alignment: {outcome}."),
    Text("dmarc.identifier", &[("rule", "different_last_label")], " It and the author domain end in different labels, so they have different organizational domains."),
    Text("dmarc.identifier", &[("rule", "outside")], " It isn't the author domain's organizational domain or below it, so its own organizational domain is a different one."),
    Text("dmarc.identifier", &[("rule", "author_unknown")], " The author domain's organizational domain is unknown."),
    Text("dmarc.unfinished", &[], "The result {result} for {domain} ended in a temporary error. In {mode} alignment: {outcome}."),
    Text("dmarc.unfinished", &[("rule", "different_last_label")], " It and the author domain end in different labels, so they have different organizational domains."),
    Text("dmarc.unfinished", &[("rule", "outside")], " It isn't the author domain's organizational domain or below it, so its own organizational domain is a different one."),
    Text("dmarc.unfinished", &[("rule", "author_unknown")], " The author domain's organizational domain is unknown."),
    Text("dmarc.policy", &[("outcome", "undetermined")], "The question whether the author domain exists got no answer, and the result doesn't rest on it: an identifier aligned and passed, or alignment can't tell whether one did."),
    Text("dmarc.policy", &[("outcome", "temperror")], "The question whether the author domain exists failed, and the result needs its answer, because no identifier aligned and passed."),
    Text("dmarc.policy", &[("outcome", "limit")], "The question whether the author domain exists reached the limit {limit}, and the result needs its answer, because no identifier aligned and passed."),
    Text("dmarc.policy", &[("rule", "invalid_tag")], "A policy tag of the record is missing or invalid, so the rule for an invalid policy tag applies: {outcome}."),
    Text("dmarc.policy", &[], "The policy {policy}, from {tag}={value} by the rule {rule}: {outcome}."),
    Text("dmarc.policy", &[], " The record asks for test mode with {test_mode}."),
    Text("dmarc.pct_ignored", &[], "pct={pct} reads as if pct were absent, which means 100: assaytrum supports only pct=0 and pct=100."),
    Text("dmarc.hint.forwarded", &[], "The message may have been forwarded by a mediator that kept the original MAIL FROM: SPF failed, but an aligned DKIM signature passed."),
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
            DmarcCode::Unfinished => "dmarc.unfinished",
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
