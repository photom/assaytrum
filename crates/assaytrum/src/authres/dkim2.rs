//! The `dkim2` result of an Authentication-Results field (authres-02 §3). The typed reason and the
//! state select a fixed phrase (AR-002, ADR 0056).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the function that writes the results comes later")
)]

use super::writer::ResultItems;
use crate::{Dkim2Reason, Dkim2Result, Dkim2State};

/// The one `dkim2` result of the message.
pub(super) fn dkim2(result: &Dkim2Result) -> ResultItems {
    let value = match result.state {
        Dkim2State::None => "none",
        Dkim2State::Pass => "pass",
        Dkim2State::Fail => "fail",
        Dkim2State::Permerror => "permerror",
        Dkim2State::Temperror => "temperror",
    };
    let mut items = ResultItems::new("dkim2", value);
    items.reason(dkim2_reason(&result.reason, result.state));
    if let Some(domain) = &result.header_d {
        items.address("header.d", &domain.bytes);
    }
    if let Some(sequence) = &result.header_i {
        items.word("header.i", &sequence.bytes);
    }
    items
}

/// The phrase of a DKIM2 reason. A key, a hash algorithm, a recipe or a policy record can keep a
/// step from finishing its comparison, and the state tells whether one did.
fn dkim2_reason(reason: &Dkim2Reason, state: Dkim2State) -> &'static str {
    let (temporary, permanent) = (Dkim2State::Temperror, Dkim2State::Permerror);
    match reason {
        Dkim2Reason::NoFields => "no DKIM2 header fields found",
        Dkim2Reason::Verified => "signatures and chain of custody verified",
        Dkim2Reason::Fields { .. } => "DKIM2 header fields not valid",
        Dkim2Reason::Timestamps { .. } => "timestamp out of range",
        Dkim2Reason::ChainOfCustody { .. } => "chain of custody broken",
        Dkim2Reason::AwaitingSignature { .. } => "message awaits the next signature",
        Dkim2Reason::Keys { .. } if state == temporary => "public key unavailable",
        Dkim2Reason::Keys { .. } => "public key missing or not usable",
        Dkim2Reason::Signatures { .. } if state == permanent => "signature could not be checked",
        Dkim2Reason::Signatures { .. } => "signature did not verify",
        Dkim2Reason::Hashes { .. } if state == permanent => "message hashes could not be checked",
        Dkim2Reason::Hashes { .. } => "header or body hash did not match",
        Dkim2Reason::AuthenticFrom { .. } if state == temporary => "domain policy unavailable",
        Dkim2Reason::AuthenticFrom { .. } if state == permanent => "domain policy not usable",
        Dkim2Reason::AuthenticFrom { .. } => "From field not authentic",
        Dkim2Reason::Limit(_) => "limit reached",
    }
}

#[cfg(test)]
mod tests {
    use super::super::writer::line;
    use super::dkim2;
    use crate::{Data, Dkim2Reason, Dkim2Result, Dkim2State, Limit, Parties, Position};

    /// The data `text` from the sender.
    fn data(text: &str) -> Data {
        Data {
            bytes: text.as_bytes().to_vec(),
            from: Parties {
                caller: false,
                dns: false,
                sender: true,
            },
        }
    }

    /// The result with `state` and `reason`, with text and without properties.
    fn result(state: Dkim2State, reason: Dkim2Reason) -> Dkim2Result {
        Dkim2Result {
            state,
            reason,
            draft_text: Some("draft text".to_owned()),
            text: Some("text".to_owned()),
            header_d: None,
            header_i: None,
            position: Position { path: vec![4] },
        }
    }

    /// authres-02 §3.1, draft-09 §14 and AR-002: the result value of each state, and the phrase of
    /// each reason in the states that it gives.
    #[test]
    fn arh_052_each_dkim2_reason() {
        let step = Position { path: vec![4, 1] };
        let (fail, temperror, permerror) = (
            Dkim2State::Fail,
            Dkim2State::Temperror,
            Dkim2State::Permerror,
        );
        let keys = Dkim2Reason::Keys { step: step.clone() };
        let signatures = Dkim2Reason::Signatures { step: step.clone() };
        let hashes = Dkim2Reason::Hashes { step: step.clone() };
        let from = Dkim2Reason::AuthenticFrom { step: step.clone() };
        let fields = Dkim2Reason::Fields { step: step.clone() };
        let timestamps = Dkim2Reason::Timestamps { step: step.clone() };
        let custody = Dkim2Reason::ChainOfCustody { step: step.clone() };
        let awaiting = Dkim2Reason::AwaitingSignature { step };
        let limit = Dkim2Reason::Limit(Limit::RecipeSize);
        let verified = "signatures and chain of custody verified";
        for (state, reason, value, phrase) in [
            (
                Dkim2State::None,
                Dkim2Reason::NoFields,
                "none",
                "no DKIM2 header fields found",
            ),
            (Dkim2State::Pass, Dkim2Reason::Verified, "pass", verified),
            (
                permerror,
                fields,
                "permerror",
                "DKIM2 header fields not valid",
            ),
            (fail, timestamps, "fail", "timestamp out of range"),
            (fail, custody, "fail", "chain of custody broken"),
            (fail, awaiting, "fail", "message awaits the next signature"),
            (
                temperror,
                keys.clone(),
                "temperror",
                "public key unavailable",
            ),
            (
                permerror,
                keys,
                "permerror",
                "public key missing or not usable",
            ),
            (fail, signatures.clone(), "fail", "signature did not verify"),
            (
                permerror,
                signatures,
                "permerror",
                "signature could not be checked",
            ),
            (
                fail,
                hashes.clone(),
                "fail",
                "header or body hash did not match",
            ),
            (
                permerror,
                hashes,
                "permerror",
                "message hashes could not be checked",
            ),
            (fail, from.clone(), "fail", "From field not authentic"),
            (
                temperror,
                from.clone(),
                "temperror",
                "domain policy unavailable",
            ),
            (permerror, from, "permerror", "domain policy not usable"),
            (permerror, limit, "permerror", "limit reached"),
        ] {
            let expected = format!("dkim2={value} reason=\"{phrase}\"");
            assert_eq!(line(dkim2(&result(state, reason))), expected);
        }
    }

    /// authres-02 §3.2: the domain of the first signature, and the number of the one that failed.
    #[test]
    fn arh_053_dkim2_properties() {
        let reason = Dkim2Reason::Limit(Limit::RsaKeyBits);
        let mut result = result(Dkim2State::Permerror, reason);
        let start = "dkim2=permerror reason=\"limit reached\"";
        result.header_i = Some(data("02"));
        assert_eq!(line(dkim2(&result)), format!("{start} header.i=02"));
        result.header_d = Some(data("例え.test"));
        let expected = format!("{start} header.d=例え.test header.i=02");
        assert_eq!(line(dkim2(&result)), expected);
    }
}
