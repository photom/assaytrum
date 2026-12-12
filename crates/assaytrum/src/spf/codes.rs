//! The codes of the `spf` area
//! ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#spf),
//! [ADR 0061](https://github.com/photom/assaytrum/blob/main/docs/adr/0061-each-context-owns-its-trace-codes-and-the-english-renderer-sits-in-the-application-layer.md)).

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
