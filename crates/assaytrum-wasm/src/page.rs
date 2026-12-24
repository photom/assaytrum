//! What the page sees: the types and the function that cross from Rust to JavaScript.
#![expect(
    clippy::disallowed_methods,
    missing_docs,
    reason = "wasm-bindgen writes code with closures and items without documentation"
)]

use wasm_bindgen::prelude::wasm_bindgen;

use crate::check;

mod words;

pub use words::{
    Dkim2ReasonWord, Dkim2StateWord, DkimOutcomeWord, DkimReasonWord, SpfOutcomeWord, SpfReasonWord,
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
    /// The verification time, in seconds since 1970-01-01T00:00:00Z (TIM-001).
    pub time: u64,
    /// Whether the check compares timestamps with the verification time (TIM-002).
    pub time_checks: bool,
}

#[wasm_bindgen]
impl CheckInput {
    /// Input for a check at `time` with no envelope and no records, and with the time checks on.
    #[wasm_bindgen(constructor)]
    pub fn new(time: u64) -> CheckInput {
        CheckInput {
            client_ip: None,
            helo: None,
            mail_from: None,
            rcpt_to: Vec::new(),
            records: String::new(),
            time,
            time_checks: true,
        }
    }
}

/// Why a check gave no result.
#[wasm_bindgen(getter_with_clone)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckFailure {
    /// The library's error code, or `demo.client_ip` for a client IP address that isn't one.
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
