//! The codes of the `dmarc` area
//! ([Trace codes](https://github.com/photom/hallmark/blob/main/docs/reference/trace-codes.md#dmarc),
//! [ADR 0061](https://github.com/photom/hallmark/blob/main/docs/adr/0061-each-context-owns-its-trace-codes-and-the-english-renderer-sits-in-the-application-layer.md)).

use crate::trace::recorder::Code;

/// A code of the `dmarc` area.
pub(crate) enum DmarcCode {
    /// `dmarc.discovery`: policy discovery for one author domain.
    Discovery,
    /// `dmarc.suffix`: the public suffix of a domain, in RFC 7489 mode.
    Suffix,
    /// `dmarc.query`: the DMARC records at one name.
    Query,
    /// `dmarc.txt_record`: one TXT record at that name.
    TxtRecord,
}

impl Code for DmarcCode {
    fn text(&self) -> &'static str {
        match self {
            DmarcCode::Discovery => "dmarc.discovery",
            DmarcCode::Suffix => "dmarc.suffix",
            DmarcCode::Query => "dmarc.query",
            DmarcCode::TxtRecord => "dmarc.txt_record",
        }
    }
}
