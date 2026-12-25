//! The SPF and DKIM results that a temporary error kept from finishing
//! (DMC-013, ADR 0134).

use crate::Position;

/// Which check gave an unfinished result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    /// SPF for MAIL FROM, with `temperror`.
    Spf,
    /// A DKIM signature, with TEMPFAIL.
    Dkim,
}

/// An SPF or DKIM result that ended in a temporary error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unfinished {
    pub(crate) source: Source,
    /// The domain that a pass would authenticate, in lookup form.
    pub(crate) domain: String,
    /// The position of the SPF result or the DKIM signature.
    pub(crate) result: Position,
}
