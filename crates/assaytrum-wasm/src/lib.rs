//! WebAssembly bindings for assaytrum.
//!
//! This crate holds the code that only the browser needs. The `assaytrum` crate itself depends on
//! no browser crate.
//!
//! The demo calls [`check_message`] with a message, its envelope and pasted DNS records. The
//! [`CheckReport`] that comes back has the results as typed values, so the page never reads an
//! outcome from English text, and the steps of the trace at two levels.
//!
//! [`save_case`] writes a check as a file, and a [`SavedCase`] checks its message again (DEM-004).
//!
//! A [`LookupCheck`] gives the same report without pasted records. It names the DNS lookups that the
//! check needs, and takes one response of a DNS-over-HTTPS server at a time.
//!
//! In RFC 7489 mode, a check takes its public suffixes from a [`SuffixList`] (DEM-009).
//!
//! A [`SigningKey`] signs a message with DKIM or DKIM2 and gives the DNS record of the key (DEM-019).

mod check;
pub mod dns_message;
pub mod dns_query;
pub mod dns_response;
mod page;
mod report;
mod sign;
pub mod suffix_list;
pub mod test_key;

pub use page::{
    AlignmentReport, AlignmentWord, CheckFailure, CheckInput, CheckReport, Dkim2ReasonWord,
    Dkim2Report, Dkim2StateWord, DkimOutcomeWord, DkimReasonWord, DkimReport, DmarcOutcomeWord,
    DmarcReasonWord, DmarcReport, FromThreatReport, Lookup, LookupCheck, SavedCase, SignInput,
    SignedMessage, SigningKey, SpfOutcomeWord, SpfReasonWord, SpfReport, Step, SuffixList,
    check_message, save_case,
};
