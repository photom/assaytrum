//! The results of a check in the form that the page reads.

use assaytrum::{CheckResults, Domain, Position, SpfOutcome, SpfReason, SpfResult};

use crate::page::{CheckReport, SpfOutcomeWord, SpfReasonWord, SpfReport, Step};

impl CheckReport {
    /// The report of `results`, with the steps of both levels.
    pub(crate) fn new(
        results: &CheckResults,
        deciding_steps: Vec<Step>,
        all_steps: Vec<Step>,
    ) -> CheckReport {
        CheckReport {
            spf: match &results.spf_mail_from {
                Some(result) => Some(SpfReport::new(result)),
                None => None,
            },
            deciding_steps,
            all_steps,
        }
    }
}

impl SpfReport {
    fn new(result: &SpfResult) -> SpfReport {
        let reason_step = match &result.reason {
            SpfReason::Matched { term }
            | SpfReason::LookupLimit { term }
            | SpfReason::VoidLookupLimit { term }
            | SpfReason::MxLimit { term }
            | SpfReason::Nested { term }
            | SpfReason::CheckLimit {
                term: Some(term), ..
            } => Some(position(term)),
            _ => None,
        };
        SpfReport {
            domain: written(&result.domain),
            outcome: SpfOutcomeWord::from(&result.outcome),
            reason: SpfReasonWord::from(&result.reason),
            reason_step,
            position: position(&result.position),
        }
    }
}

/// The counts of `position` with a dot between them.
fn position(position: &Position) -> String {
    let mut text = String::new();
    for count in &position.path {
        if !text.is_empty() {
            text.push('.');
        }
        text.push_str(&count.to_string());
    }
    text
}

/// `domain` as its input wrote it.
fn written(domain: &Domain) -> String {
    text(&domain.written.bytes)
}

/// `bytes` as text to show. Each octet that isn't UTF-8 shows as U+FFFD.
fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

impl From<&SpfOutcome> for SpfOutcomeWord {
    fn from(value: &SpfOutcome) -> SpfOutcomeWord {
        match value {
            SpfOutcome::None => SpfOutcomeWord::None,
            SpfOutcome::Neutral => SpfOutcomeWord::Neutral,
            SpfOutcome::Pass => SpfOutcomeWord::Pass,
            SpfOutcome::Fail => SpfOutcomeWord::Fail,
            SpfOutcome::Softfail => SpfOutcomeWord::Softfail,
            SpfOutcome::Temperror => SpfOutcomeWord::Temperror,
            SpfOutcome::Permerror => SpfOutcomeWord::Permerror,
        }
    }
}

impl From<&SpfReason> for SpfReasonWord {
    fn from(value: &SpfReason) -> SpfReasonWord {
        match value {
            SpfReason::Matched { .. } => SpfReasonWord::Matched,
            SpfReason::Default => SpfReasonWord::Default,
            SpfReason::NoValidDomain => SpfReasonWord::NoValidDomain,
            SpfReason::NoRecord => SpfReasonWord::NoRecord,
            SpfReason::SeveralRecords => SpfReasonWord::SeveralRecords,
            SpfReason::TemporaryFailure { .. } => SpfReasonWord::TemporaryFailure,
            SpfReason::Syntax(_) => SpfReasonWord::Syntax,
            SpfReason::LookupLimit { .. } => SpfReasonWord::LookupLimit,
            SpfReason::VoidLookupLimit { .. } => SpfReasonWord::VoidLookupLimit,
            SpfReason::MxLimit { .. } => SpfReasonWord::MxLimit,
            SpfReason::CheckLimit { .. } => SpfReasonWord::CheckLimit,
            SpfReason::Nested { .. } => SpfReasonWord::Nested,
            _ => SpfReasonWord::Other,
        }
    }
}
