//! The codes of the `spf` area
//! ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#spf),
//! [ADR 0112](https://github.com/photom/assaytrum/blob/main/docs/adr/0112-each-context-owns-its-trace-codes-and-a-table-of-their-english-texts-and-the-english-renderer-sits-in-the-application-layer.md)).

use crate::trace::codes::{CodeEntry, ParamType, Text};
use crate::trace::recorder::Code;

/// A code of the `spf` area. The terms, limits and explanations add theirs
/// when they come.
pub(crate) enum SpfCode {
    /// `spf.helo`: the SPF check of the HELO identity.
    Helo,
    /// `spf.mail_from`: the SPF check of the MAIL FROM identity.
    MailFrom,
    /// `spf.check_host`: one `check_host()`.
    CheckHost,
    /// `spf.domain_invalid`: the `<domain>` failed initial processing.
    DomainInvalid,
    /// `spf.records`: the record selection.
    Records,
    /// `spf.record`: one TXT record in the selection.
    Record,
    /// `spf.parse`: the parse of the SPF record.
    Parse,
    /// `spf.term`: one term of the record.
    Term,
    /// `spf.default`: no mechanism matched and no `redirect` applies.
    Default,
    /// `spf.target`: the target name of a term after expansion.
    Target,
    /// `spf.limit.lookups`: the eleventh term that causes a DNS lookup.
    LimitLookups,
    /// `spf.limit.void_lookups`: a void lookup over `spf_void_lookup_count`.
    LimitVoidLookups,
    /// `spf.limit.mx`: an MX answer of more than 10 records.
    LimitMx,
    /// `spf.limit.check`: a DNS question past a limit of the check, such as
    /// `dns_question_count`.
    LimitCheck,
    /// `spf.explanation`: the explanation of a `fail` (RFC 7208 §6.2).
    Explanation,
}

/// The entries of the `spf` codes, in the order of the page.
pub(crate) const SPF_CODES: &[CodeEntry] = &[
    CodeEntry {
        code: "spf.helo",
        params: &[
            ("ip", ParamType::Address),
            ("sender", ParamType::Data),
            ("domain", ParamType::Data),
        ],
    },
    CodeEntry {
        code: "spf.mail_from",
        params: &[
            ("ip", ParamType::Address),
            ("sender", ParamType::Data),
            ("domain", ParamType::Data),
            ("rule", ParamType::Keyword),
            ("offset", ParamType::Count),
        ],
    },
    CodeEntry {
        code: "spf.check_host",
        params: &[("domain", ParamType::Data)],
    },
    CodeEntry {
        code: "spf.domain_invalid",
        params: &[
            ("rule", ParamType::Keyword),
            ("offset", ParamType::Count),
            ("label", ParamType::Count),
            ("code_point", ParamType::Count),
        ],
    },
    CodeEntry {
        code: "spf.records",
        params: &[("selected", ParamType::Count)],
    },
    CodeEntry {
        code: "spf.record",
        params: &[("record", ParamType::Data), ("version", ParamType::Data)],
    },
    CodeEntry {
        code: "spf.parse",
        params: &[("rule", ParamType::Keyword), ("offset", ParamType::Count)],
    },
    CodeEntry {
        code: "spf.term",
        params: &[
            ("text", ParamType::Data),
            ("name", ParamType::Keyword),
            ("qualifier", ParamType::Keyword),
            ("lookups", ParamType::Count),
            ("void_lookups", ParamType::Count),
        ],
    },
    CodeEntry {
        code: "spf.target",
        params: &[
            ("spec", ParamType::Data),
            ("name", ParamType::Data),
            ("rule", ParamType::Keyword),
        ],
    },
    CodeEntry {
        code: "spf.limit.lookups",
        params: &[("term", ParamType::Position), ("count", ParamType::Count)],
    },
    CodeEntry {
        code: "spf.limit.void_lookups",
        params: &[
            ("term", ParamType::Position),
            ("count", ParamType::Count),
            ("limit", ParamType::Count),
        ],
    },
    CodeEntry {
        code: "spf.limit.mx",
        params: &[("term", ParamType::Position), ("count", ParamType::Count)],
    },
    CodeEntry {
        code: "spf.limit.check",
        params: &[("term", ParamType::Position), ("limit", ParamType::Keyword)],
    },
    CodeEntry {
        code: "spf.default",
        params: &[],
    },
    CodeEntry {
        code: "spf.explanation",
        params: &[
            ("text", ParamType::Data),
            ("explanation", ParamType::Data),
            ("reason", ParamType::Keyword),
            ("limit", ParamType::Keyword),
        ],
    },
];

/// The English texts of the `spf` codes, in the order of the page.
#[rustfmt::skip]
pub(crate) const SPF_TEXTS: &[Text] = &[
    Text("spf.helo", &[], "SPF for the HELO identity {sender}, from {ip}: {outcome}."),
    Text("spf.mail_from", &[], "SPF for the MAIL FROM identity {sender}, from {ip}: {outcome}."),
    Text("spf.mail_from", &[], " MAIL FROM doesn't parse ({rule} at octet {offset}), but its domain does."),
    Text("spf.check_host", &[], "check_host() for {domain}: {outcome}."),
    Text("spf.domain_invalid", &[("rule", "domain_literal")], "The domain is an address literal, so the result is none."),
    Text("spf.domain_invalid", &[], "The value doesn't parse ({rule} at octet {offset}), so the result is none."),
    Text("spf.domain_invalid", &[], "The domain isn't a valid domain name ({rule}), so the result is none."),
    Text("spf.records", &[], "SPF records among the TXT records: {selected}."),
    Text("spf.record", &[("outcome", "selected")], "The record {record} is selected."),
    Text("spf.record", &[], "The record {record} is dropped: it begins with {version}, not v=spf1."),
    Text("spf.parse", &[("outcome", "parsed")], "The record parses."),
    Text("spf.parse", &[], "The record doesn't parse: {rule} at byte {offset}."),
    Text("spf.term", &[], "The term {text}: {outcome}. Lookups so far: {lookups}, void lookups: {void_lookups}."),
    Text("spf.term", &[("outcome", "ignored"), ("name", "redirect")], " The record holds all, so redirect has no effect."),
    Text("spf.target", &[], "The target {spec} expands to {name}."),
    Text("spf.target", &[("outcome", "invalid")], " The name is invalid ({rule}), so no question goes out for it."),
    Text("spf.limit.lookups", &[], "This is term {count} that causes a DNS lookup, over the limit of 10."),
    Text("spf.limit.void_lookups", &[], "This is void lookup {count}, over the limit of {limit}."),
    Text("spf.limit.mx", &[], "The MX answer has {count} records, over the limit of 10."),
    Text("spf.limit.check", &[], "The DNS question reached the limit {limit}."),
    Text("spf.default", &[], "No mechanism matched and no redirect applies, so the result is neutral."),
    Text("spf.explanation", &[("outcome", "explained")], "A third party explains the result: {explanation}"),
    Text("spf.explanation", &[], "The result has no explanation ({reason})."),
];

impl Code for SpfCode {
    fn text(&self) -> &'static str {
        match self {
            SpfCode::Helo => "spf.helo",
            SpfCode::MailFrom => "spf.mail_from",
            SpfCode::CheckHost => "spf.check_host",
            SpfCode::DomainInvalid => "spf.domain_invalid",
            SpfCode::Records => "spf.records",
            SpfCode::Record => "spf.record",
            SpfCode::Parse => "spf.parse",
            SpfCode::Term => "spf.term",
            SpfCode::Default => "spf.default",
            SpfCode::Target => "spf.target",
            SpfCode::LimitLookups => "spf.limit.lookups",
            SpfCode::LimitVoidLookups => "spf.limit.void_lookups",
            SpfCode::LimitMx => "spf.limit.mx",
            SpfCode::LimitCheck => "spf.limit.check",
            SpfCode::Explanation => "spf.explanation",
        }
    }
}
