//! The results of a check in the form that the page reads.

use assaytrum::{
    CheckResults, Dkim2Reason, Dkim2Result, Dkim2State, DkimOutcome, DkimReason, DkimResult,
    Domain, Limit, Position, SpfOutcome, SpfReason, SpfResult,
};

use crate::page::{
    CheckReport, Dkim2ReasonWord, Dkim2Report, Dkim2StateWord, DkimOutcomeWord, DkimReasonWord,
    DkimReport, SpfOutcomeWord, SpfReasonWord, SpfReport, Step,
};

impl CheckReport {
    /// The report of `results`, with the steps of both levels.
    pub(crate) fn new(
        results: &CheckResults,
        deciding_steps: Vec<Step>,
        all_steps: Vec<Step>,
    ) -> CheckReport {
        let mut dkim = Vec::new();
        let mut dkim_stopped = false;
        if let Some(signatures) = &results.dkim {
            dkim_stopped = signatures.stopped.is_some();
            for signature in &signatures.signatures {
                dkim.push(DkimReport::new(signature));
            }
        }
        CheckReport {
            spf: match &results.spf_mail_from {
                Some(result) => Some(SpfReport::new(result)),
                None => None,
            },
            dkim,
            dkim_stopped,
            dkim2: match &results.dkim2 {
                Some(result) => Some(Dkim2Report::new(result)),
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

impl DkimReport {
    fn new(result: &DkimResult) -> DkimReport {
        let (reason_step, limit) = match &result.reason {
            DkimReason::Field { step, .. }
            | DkimReason::Key { step, .. }
            | DkimReason::BodyHash { step }
            | DkimReason::Signature { step } => (Some(position(step)), None),
            DkimReason::Limit(limit) => (None, Some(limit_name(*limit))),
            _ => (None, None),
        };
        DkimReport {
            domain: match &result.domain {
                Some(domain) => Some(written(domain)),
                None => None,
            },
            selector: match &result.selector {
                Some(selector) => Some(text(&selector.bytes)),
                None => None,
            },
            outcome: DkimOutcomeWord::from(&result.outcome),
            reason: DkimReasonWord::from(&result.reason),
            reason_step,
            limit,
            position: position(&result.position),
        }
    }
}

impl Dkim2Report {
    fn new(result: &Dkim2Result) -> Dkim2Report {
        let (reason_step, limit) = match &result.reason {
            Dkim2Reason::NullRecipe { step }
            | Dkim2Reason::Fields { step }
            | Dkim2Reason::Timestamps { step }
            | Dkim2Reason::ChainOfCustody { step }
            | Dkim2Reason::AwaitingSignature { step }
            | Dkim2Reason::Keys { step }
            | Dkim2Reason::Signatures { step }
            | Dkim2Reason::Hashes { step }
            | Dkim2Reason::AuthenticFrom { step }
            | Dkim2Reason::FromUnchanged { step } => (Some(position(step)), None),
            Dkim2Reason::Limit(limit) => (None, Some(limit_name(*limit))),
            _ => (None, None),
        };
        let mut null_recipe_domains = Vec::new();
        for recipe in &result.null_recipes {
            null_recipe_domains.push(written(&recipe.domain));
        }
        Dkim2Report {
            state: Dkim2StateWord::from(&result.state),
            reason: Dkim2ReasonWord::from(&result.reason),
            reason_step,
            limit,
            null_recipe_domains,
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

/// The name of `limit` in the reference page on limits.
fn limit_name(limit: Limit) -> String {
    String::from(limit.name())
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

impl From<&DkimOutcome> for DkimOutcomeWord {
    fn from(value: &DkimOutcome) -> DkimOutcomeWord {
        match value {
            DkimOutcome::Success => DkimOutcomeWord::Success,
            DkimOutcome::Permfail => DkimOutcomeWord::Permfail,
            DkimOutcome::Tempfail => DkimOutcomeWord::Tempfail,
        }
    }
}

impl From<&DkimReason> for DkimReasonWord {
    fn from(value: &DkimReason) -> DkimReasonWord {
        match value {
            DkimReason::Verified => DkimReasonWord::Verified,
            DkimReason::Field { .. } => DkimReasonWord::Field,
            DkimReason::Key { .. } => DkimReasonWord::Key,
            DkimReason::BodyHash { .. } => DkimReasonWord::BodyHash,
            DkimReason::Signature { .. } => DkimReasonWord::Signature,
            DkimReason::Limit(_) => DkimReasonWord::Limit,
            DkimReason::KeyTemporaryFailure { .. } => DkimReasonWord::KeyTemporaryFailure,
            _ => DkimReasonWord::Other,
        }
    }
}

impl From<&Dkim2State> for Dkim2StateWord {
    fn from(value: &Dkim2State) -> Dkim2StateWord {
        match value {
            Dkim2State::None => Dkim2StateWord::None,
            Dkim2State::Pass => Dkim2StateWord::Pass,
            Dkim2State::Localpass => Dkim2StateWord::Localpass,
            Dkim2State::Fail => Dkim2StateWord::Fail,
            Dkim2State::Permerror => Dkim2StateWord::Permerror,
            Dkim2State::Temperror => Dkim2StateWord::Temperror,
        }
    }
}

impl From<&Dkim2Reason> for Dkim2ReasonWord {
    fn from(value: &Dkim2Reason) -> Dkim2ReasonWord {
        match value {
            Dkim2Reason::NoFields => Dkim2ReasonWord::NoFields,
            Dkim2Reason::Verified => Dkim2ReasonWord::Verified,
            Dkim2Reason::NullRecipe { .. } => Dkim2ReasonWord::NullRecipe,
            Dkim2Reason::Fields { .. } => Dkim2ReasonWord::Fields,
            Dkim2Reason::Timestamps { .. } => Dkim2ReasonWord::Timestamps,
            Dkim2Reason::ChainOfCustody { .. } => Dkim2ReasonWord::ChainOfCustody,
            Dkim2Reason::AwaitingSignature { .. } => Dkim2ReasonWord::AwaitingSignature,
            Dkim2Reason::Keys { .. } => Dkim2ReasonWord::Keys,
            Dkim2Reason::Signatures { .. } => Dkim2ReasonWord::Signatures,
            Dkim2Reason::Hashes { .. } => Dkim2ReasonWord::Hashes,
            Dkim2Reason::AuthenticFrom { .. } => Dkim2ReasonWord::AuthenticFrom,
            Dkim2Reason::FromUnchanged { .. } => Dkim2ReasonWord::FromUnchanged,
            Dkim2Reason::Limit(_) => Dkim2ReasonWord::Limit,
            _ => Dkim2ReasonWord::Other,
        }
    }
}
