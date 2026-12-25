//! What the page sees: the types and the function that cross from Rust to JavaScript.
#![expect(
    clippy::disallowed_methods,
    missing_docs,
    reason = "wasm-bindgen writes code with closures and items without documentation"
)]

use assaytrum::{DemoCase, LineEndings};
use wasm_bindgen::prelude::wasm_bindgen;

use crate::check::{self, cases, lookup};
use crate::suffix_list;

mod signing;
mod words;

pub use signing::{SignInput, SignedMessage, SigningKey};
pub use words::{
    AlignmentWord, Dkim2ReasonWord, Dkim2StateWord, DkimOutcomeWord, DkimReasonWord,
    DmarcOutcomeWord, DmarcReasonWord, SpfOutcomeWord, SpfReasonWord,
};

/// Checks `message` with the envelope, the records and the time of `input`.
///
/// SPF runs when the input has the client IP address, the HELO name and MAIL FROM. DKIM2 runs when
/// it has MAIL FROM and at least one RCPT TO. DKIM and DMARC always run. Without SPF, DMARC takes
/// SPF as absent.
///
/// The check runs twice with the same answers, once for each level of the trace, because the trace
/// doesn't say which steps of the full level belong to the summary level.
///
/// Requirements: DEM-001, DEM-002, DEM-005, DEM-013.
#[wasm_bindgen(js_name = checkMessage)]
pub fn check_message(message: &[u8], input: &CheckInput) -> Result<CheckReport, CheckFailure> {
    check::check_message(message, input)
}

/// What a check needs besides the message.
#[wasm_bindgen(getter_with_clone)]
#[derive(Debug, Clone)]
pub struct CheckInput {
    /// The client IP address, as the user typed it.
    pub client_ip: Option<String>,
    /// The HELO or EHLO name.
    pub helo: Option<String>,
    /// The MAIL FROM path, with or without its angle brackets. `<>` is the null reverse-path.
    pub mail_from: Option<String>,
    /// The RCPT TO paths, with or without their angle brackets.
    pub rcpt_to: Vec<String>,
    /// DNS records, one per line in the presentation format of RFC 1035 §5.1 (DNS-010).
    pub records: String,
    /// The answers of a case, as one snapshot (Trace format). The check then ignores `records`.
    pub snapshot: Option<Vec<u8>>,
    /// The verification time, in seconds since 1970-01-01T00:00:00Z (TIM-001).
    pub time: u64,
    /// Whether the check compares timestamps with the verification time (TIM-002).
    pub time_checks: bool,
    /// Whether DMARC follows RFC 7489 instead of RFC 9989 (DMC-001).
    pub rfc7489: bool,
    /// The list that answers the public suffix questions of RFC 7489 mode, unless `snapshot` does.
    pub(crate) suffix_list: Option<suffix_list::SuffixList>,
}

#[wasm_bindgen]
impl CheckInput {
    /// Input for a check at `time` with no envelope and no records, with the time checks on, and with
    /// DMARC by RFC 9989.
    #[wasm_bindgen(constructor)]
    pub fn new(time: u64) -> CheckInput {
        CheckInput {
            client_ip: None,
            helo: None,
            mail_from: None,
            rcpt_to: Vec::new(),
            records: String::new(),
            snapshot: None,
            time,
            time_checks: true,
            rfc7489: false,
            suffix_list: None,
        }
    }

    /// Takes the public suffixes of a check in RFC 7489 mode from `list` (DEM-009).
    #[wasm_bindgen(js_name = useSuffixList)]
    pub fn use_suffix_list(&mut self, list: &SuffixList) {
        self.suffix_list = Some(list.list.clone());
    }
}

/// A copy of the Public Suffix List (DEM-009, ADR 0136).
#[wasm_bindgen]
pub struct SuffixList {
    list: suffix_list::SuffixList,
}

#[wasm_bindgen]
impl SuffixList {
    /// Reads the file `bytes` of the list.
    #[wasm_bindgen(constructor)]
    pub fn new(bytes: &[u8]) -> Result<SuffixList, CheckFailure> {
        let list = suffix_list::SuffixList::parse(bytes)?;
        Ok(SuffixList { list })
    }

    /// The version of the list, which starts with its date, such as `2026-12-23_14-22-00_UTC`.
    #[wasm_bindgen(getter)]
    pub fn version(&self) -> String {
        self.list.version.clone()
    }
}

/// The file of a check that the user saves (DEM-004): `message` as the user gave it, the envelope and
/// the options of `input`, and the DNS answers in `events`, which are the steps of the full level.
///
/// `converted` says whether the check got the message with a CR before each LF that had none.
#[wasm_bindgen(js_name = saveCase)]
pub fn save_case(
    message: &[u8],
    converted: bool,
    input: &CheckInput,
    events: Vec<String>,
) -> Result<Vec<u8>, CheckFailure> {
    cases::save(message, converted, input, events)
}

/// A case from a file (DEM-004). It holds all that its check needs, so nothing is sent.
#[wasm_bindgen]
pub struct SavedCase {
    case: DemoCase,
}

#[wasm_bindgen]
impl SavedCase {
    /// Reads the case in the file `bytes`.
    #[wasm_bindgen(constructor)]
    pub fn new(bytes: &[u8]) -> Result<SavedCase, CheckFailure> {
        let case = cases::open(bytes)?;
        Ok(SavedCase { case })
    }

    /// The message as the user of the case gave it.
    #[wasm_bindgen(getter)]
    pub fn message(&self) -> Vec<u8> {
        self.case.message.clone()
    }

    /// Whether the check gets the message with a CR before each LF that has none.
    #[wasm_bindgen(getter)]
    pub fn converted(&self) -> bool {
        self.case.line_endings == LineEndings::Lf
    }

    /// The message as the check gets it.
    #[wasm_bindgen(getter, js_name = checkedMessage)]
    pub fn checked_message(&self) -> Vec<u8> {
        self.case.checked_message()
    }

    /// The names of the options that this version of the page doesn't know. The result can differ
    /// from the one that the user of the case saw.
    #[wasm_bindgen(getter, js_name = unknownOptions)]
    pub fn unknown_options(&self) -> Vec<String> {
        self.case.unknown_options.clone()
    }

    /// The envelope, the time and the options of the case, with its DNS answers as the snapshot.
    pub fn input(&self) -> Result<CheckInput, CheckFailure> {
        cases::input(&self.case)
    }

    /// Checks the message again with the DNS answers of the case.
    pub fn check(&self) -> Result<CheckReport, CheckFailure> {
        cases::replay(&self.case)
    }
}

/// A check whose DNS lookups the page makes (DEM-016).
///
/// The page takes the lookups, fetches the URL of each and hands over the response, or says why it
/// has none. New lookups can follow each answer. When all of them have an answer, the page takes
/// the report.
///
/// Requirements: DEM-002, DEM-016, DEM-017, CHK-002.
#[wasm_bindgen]
pub struct LookupCheck {
    check: lookup::LookupCheck,
}

#[wasm_bindgen]
impl LookupCheck {
    /// Starts a check of `message` with the envelope and the time of `input`, whose records it
    /// ignores. `server` is the URL of a DNS-over-HTTPS server, such as
    /// `https://dns.google/dns-query`.
    #[wasm_bindgen(constructor)]
    pub fn new(
        message: &[u8],
        input: &CheckInput,
        server: String,
    ) -> Result<LookupCheck, CheckFailure> {
        let check = lookup::LookupCheck::new(message, input, server)?;
        Ok(LookupCheck { check })
    }

    /// The lookups that the check needs since the last call.
    #[wasm_bindgen(js_name = takeLookups)]
    pub fn take_lookups(&mut self) -> Result<Vec<Lookup>, CheckFailure> {
        self.check.take_lookups()
    }

    /// Takes the HTTP response to the lookup `number`. `media_type` is the value of its
    /// Content-Type field, or empty when it has none.
    pub fn respond(
        &mut self,
        number: usize,
        status: u16,
        media_type: &str,
        body: &[u8],
    ) -> Result<(), CheckFailure> {
        self.check.respond(number, status, media_type, body)
    }

    /// Ends the lookup `number` without a response. The check records `reason` with a temporary
    /// failure (DNS-009).
    pub fn fail(&mut self, number: usize, reason: &str) -> Result<(), CheckFailure> {
        self.check.fail(number, reason)
    }

    /// The events of the full level so far, each as one JSON text, in the order in which the check
    /// wrote them. The page reads there which term of an SPF record a lookup comes from.
    pub fn events(&mut self) -> Result<Vec<String>, CheckFailure> {
        self.check.events()
    }

    /// The report, once each lookup has its answer.
    pub fn report(&mut self) -> Result<CheckReport, CheckFailure> {
        self.check.report()
    }
}

/// One DNS lookup of a [`LookupCheck`].
#[wasm_bindgen(getter_with_clone)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lookup {
    /// The number by which the page names the lookup.
    pub number: usize,
    /// The type of the records, such as `TXT`.
    pub record_type: String,
    /// The name that the server sees.
    pub name: String,
    /// The URL of the GET request (RFC 8484 §4.1).
    pub url: String,
}

/// Why a check gave no result.
#[wasm_bindgen(getter_with_clone)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckFailure {
    /// The library's error code, `demo.client_ip` for a client IP address that isn't one,
    /// `demo.unknown_lookup` for a number that no lookup has, `demo.case_kinds` for a case without
    /// DMARC, `demo.case_text` for a case whose envelope the form can't show, `demo.suffix_list` for
    /// a list that the binding can't read, or `demo.no_random` for a browser without random octets.
    /// `demo.key_form`, `demo.key_algorithm` and `demo.key_seed` are for a key that the page can't
    /// use (ADR 0133).
    pub code: String,
    /// The error in English.
    pub text: String,
    /// The line of the pasted records that the error is about, from 1.
    pub line: Option<u32>,
}

/// The results of a check and the steps behind them.
///
/// Each position comes as its counts with a dot between them, such as `3.1.7`.
#[wasm_bindgen(getter_with_clone)]
#[derive(Debug, Clone)]
pub struct CheckReport {
    /// SPF for the MAIL FROM identity, or nothing when the input lacked a part that SPF needs.
    pub spf: Option<SpfReport>,
    /// The DKIM signatures, in the order of their fields from the top.
    pub dkim: Vec<DkimReport>,
    /// Whether a limit of the header section kept DKIM from reading the signatures.
    pub dkim_stopped: bool,
    /// DKIM2, or nothing when the input lacked a part that DKIM2 needs.
    pub dkim2: Option<Dkim2Report>,
    /// DMARC.
    pub dmarc: Option<DmarcReport>,
    /// The steps of the summary level, in the order of their positions (TRC-004).
    pub deciding_steps: Vec<Step>,
    /// The steps of the full level, in the order of their positions (TRC-004).
    pub all_steps: Vec<Step>,
}

/// One step of the trace.
#[wasm_bindgen(getter_with_clone)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// The event as one JSON text (Trace format).
    pub event: String,
    /// The event in English (TRC-011).
    pub text: String,
}

/// The result of SPF.
#[wasm_bindgen(getter_with_clone)]
#[derive(Debug, Clone)]
pub struct SpfReport {
    /// The domain that SPF checked, as the envelope wrote it.
    pub domain: String,
    /// The result.
    pub outcome: SpfOutcomeWord,
    /// Why SPF gave it.
    pub reason: SpfReasonWord,
    /// The position of the term behind the reason, when one is.
    pub reason_step: Option<String>,
    /// The position of the result in the trace.
    pub position: String,
}

/// The result of one DKIM signature.
#[wasm_bindgen(getter_with_clone)]
#[derive(Debug, Clone)]
pub struct DkimReport {
    /// The domain in `d=`, when the field has one.
    pub domain: Option<String>,
    /// The selector in `s=`, when the field has one.
    pub selector: Option<String>,
    /// The result.
    pub outcome: DkimOutcomeWord,
    /// Why the signature gave it.
    pub reason: DkimReasonWord,
    /// The position of the step behind the reason, when one is.
    pub reason_step: Option<String>,
    /// The limit that the signature reached, when one is behind the result.
    pub limit: Option<String>,
    /// The position of the result in the trace.
    pub position: String,
}

/// The result of DKIM2.
#[wasm_bindgen(getter_with_clone)]
#[derive(Debug, Clone)]
pub struct Dkim2Report {
    /// The state.
    pub state: Dkim2StateWord,
    /// Why DKIM2 gave it.
    pub reason: Dkim2ReasonWord,
    /// The position of the step behind the reason, when one is.
    pub reason_step: Option<String>,
    /// The limit that the message reached, when one is behind the state.
    pub limit: Option<String>,
    /// The signing domain of each null recipe behind `localpass`: the domains that the user has to
    /// trust to accept the message (DK2-013).
    pub null_recipe_domains: Vec<String>,
    /// The position of the result in the trace.
    pub position: String,
}

/// The result of DMARC.
#[wasm_bindgen(getter_with_clone)]
#[derive(Debug, Clone)]
pub struct DmarcReport {
    /// The domain in the From field, when the field has one.
    pub author_domain: Option<String>,
    /// The result.
    pub outcome: DmarcOutcomeWord,
    /// Why DMARC gave it.
    pub reason: DmarcReasonWord,
    /// The name of the question that failed, or of the domain without a public suffix.
    pub reason_name: Option<String>,
    /// The position of the SPF result or the signature that a temporary error kept from finishing,
    /// when that is the reason.
    pub reason_result: Option<String>,
    /// The limit that DMARC reached, when one is behind the result.
    pub limit: Option<String>,
    /// The cases of a threat, when the result is one.
    pub threat: Option<FromThreatReport>,
    /// The tag that names the policy, `p`, `sp` or `np`, when one applied.
    pub policy_tag: Option<String>,
    /// The value of that tag, as the domain published it.
    pub policy: Option<String>,
    /// Whether the domain owner tests the policy, with `t=y` (RFC 9989 §4.7).
    pub test_mode: bool,
    /// Whether the pass rests only on DKIM keys in testing mode (DMC-008).
    pub rests_on_testing_keys: bool,
    /// The identifiers that DMARC compared with the domain in From.
    pub alignments: Vec<AlignmentReport>,
    /// The position of the result in the trace.
    pub position: String,
}

/// The cases of a threat, one or more of which apply (DMC-002, RFC 9989 §11.5).
#[wasm_bindgen]
#[derive(Debug, Clone, Copy)]
pub struct FromThreatReport {
    /// The mailboxes have several domains.
    pub several_domains: bool,
    /// The message has several From fields.
    pub several_from_fields: bool,
    /// A mailbox has an address literal in place of a domain.
    pub domain_literal: bool,
    /// A domain has no lookup form.
    pub no_lookup_form: bool,
    /// The field doesn't parse.
    pub from_unparsable: bool,
    /// The header section reached a limit.
    pub header_limit: bool,
}

/// One identifier that DMARC compared with the domain in From.
#[wasm_bindgen(getter_with_clone)]
#[derive(Debug, Clone)]
pub struct AlignmentReport {
    /// The position of the SPF or DKIM result that gave the identifier.
    pub identifier: String,
    /// The identifier's domain.
    pub domain: String,
    /// Whether the domains align.
    pub status: AlignmentWord,
}
