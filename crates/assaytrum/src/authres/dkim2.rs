//! The `dkim2` result of an Authentication-Results field (authres-03 §3). The typed reason and the
//! state select a fixed phrase (AR-002, ADR 0056), and a comment holds the text (ADR 0117).

use super::writer::ResultItems;
use crate::{Dkim2Reason, Dkim2Result, Dkim2State};

/// The one `dkim2` result of the message.
pub(super) fn dkim2(result: &Dkim2Result) -> ResultItems {
    let value = match result.state {
        Dkim2State::None => "none",
        Dkim2State::Pass => "pass",
        Dkim2State::Localpass => "localpass",
        Dkim2State::Fail => "fail",
        Dkim2State::Permerror => "permerror",
        Dkim2State::Temperror => "temperror",
    };
    let mut items = ResultItems::new("dkim2", value);
    let text = match result.state {
        Dkim2State::None | Dkim2State::Pass => &None,
        Dkim2State::Localpass
        | Dkim2State::Fail
        | Dkim2State::Permerror
        | Dkim2State::Temperror => &result.text,
    };
    if let Some(text) = text {
        items.escaped_comment(text);
    }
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
        Dkim2Reason::NullRecipe { .. } => "null recipe hides an earlier body",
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
        Dkim2Reason::FromUnchanged { .. } => "From field unchanged under a changed body",
        Dkim2Reason::Limit(_) => "limit reached",
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::writer::{field, line};
    use super::dkim2;
    use crate::{
        AuthenticationResults, AuthservId, Data, Dkim2Reason, Dkim2Result, Dkim2State, FieldForm,
        LeadingSpace, Limit, Limits, LineBreak, Parties, Position,
    };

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
    pub(in crate::authres) fn result(state: Dkim2State, reason: Dkim2Reason) -> Dkim2Result {
        Dkim2Result {
            state,
            reason,
            draft_text: Some("draft text".to_owned()),
            text: Some("text".to_owned()),
            null_recipes: Vec::new(),
            header_d: None,
            header_i: None,
            position: Position { path: vec![4] },
        }
    }

    /// authres-03 §3.1, §3.3, draft-12 §14 and AR-002: the result value of each state, its comment,
    /// and the phrase of each reason in the states that it gives.
    #[test]
    fn arh_052_each_dkim2_reason() {
        let step = Position { path: vec![4, 1] };
        let (fail, temperror) = (Dkim2State::Fail, Dkim2State::Temperror);
        let permerror = Dkim2State::Permerror;
        let keys = Dkim2Reason::Keys { step: step.clone() };
        let signatures = Dkim2Reason::Signatures { step: step.clone() };
        let hashes = Dkim2Reason::Hashes { step: step.clone() };
        let from = Dkim2Reason::AuthenticFrom { step: step.clone() };
        let unchanged = Dkim2Reason::FromUnchanged { step: step.clone() };
        let kept = "From field unchanged under a changed body";
        let null = Dkim2Reason::NullRecipe { step: step.clone() };
        let hidden = "null recipe hides an earlier body";
        let fields = Dkim2Reason::Fields { step: step.clone() };
        let timestamps = Dkim2Reason::Timestamps { step: step.clone() };
        let custody = Dkim2Reason::ChainOfCustody { step: step.clone() };
        let awaiting = Dkim2Reason::AwaitingSignature { step };
        let limit = Dkim2Reason::Limit(Limit::RecipeSize);
        let verified = "signatures and chain of custody verified";
        let invalid = "DKIM2 header fields not valid";
        for (state, reason, value, phrase) in [
            (
                Dkim2State::None,
                Dkim2Reason::NoFields,
                "none",
                "no DKIM2 header fields found",
            ),
            (Dkim2State::Pass, Dkim2Reason::Verified, "pass", verified),
            (Dkim2State::Localpass, null, "localpass", hidden),
            (permerror, fields, "permerror", invalid),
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
            (permerror, unchanged, "permerror", kept),
            (permerror, limit, "permerror", "limit reached"),
        ] {
            let comment = match value {
                "none" | "pass" => "",
                _ => " (text)",
            };
            let expected = format!("dkim2={value}{comment} reason=\"{phrase}\"");
            assert_eq!(line(dkim2(&result(state, reason))), expected);
        }
    }

    /// authres-03 §3.2: the domain of the first signature, and the number of the one that failed.
    #[test]
    fn arh_053_dkim2_properties() {
        let reason = Dkim2Reason::Limit(Limit::RsaKeyBits);
        let mut result = result(Dkim2State::Permerror, reason);
        let start = "dkim2=permerror (text) reason=\"limit reached\"";
        result.header_i = Some(data("02"));
        assert_eq!(line(dkim2(&result)), format!("{start} header.i=02"));
        result.header_d = Some(data("例え.test"));
        let expected = format!("{start} header.d=例え.test header.i=02");
        assert_eq!(line(dkim2(&result)), expected);
    }

    /// AR-004, ADR 0120, authres-03 §3.1, §3.2.1: LOCALPASS has a value of its own, with the domain
    /// that vouches for the body in the comment.
    #[test]
    fn arh_063_a_dkim2_localpass() {
        let reason = Dkim2Reason::NullRecipe {
            step: Position {
                path: vec![4, 7, 1],
            },
        };
        let mut result = result(Dkim2State::Localpass, reason);
        let text = "LOCALPASS: Message-Instance m=2 has a null recipe from d=one.test";
        result.text = Some(text.to_owned());
        result.header_d = Some(data("void.test"));
        let reason = "reason=\"null recipe hides an earlier body\"";
        let expected = format!("dkim2=localpass ({text}) {reason} header.d=void.test");
        assert_eq!(line(dkim2(&result)), expected);
    }

    /// The field in the form of a milter with a DKIM2 failure whose text is `text`. It reads back as
    /// that one result.
    fn field_with(text: Option<String>) -> String {
        let mut result = result(Dkim2State::Permerror, Dkim2Reason::Limit(Limit::RecipeSize));
        result.text = text;
        let id = AuthservId::new(b"mx.void.test").unwrap();
        let form = FieldForm {
            folds: LineBreak::Lf,
            leading_space: LeadingSpace::Removed,
        };
        let field = field(&id, None, &[dkim2(&result)], form);
        let read = AuthenticationResults::parse(field.value(), form, &Limits::default()).unwrap();
        let [found] = read.results.as_slice() else {
            panic!("{read:?}");
        };
        assert_eq!((&*found.method, &*found.result), ("dkim2", "permerror"));
        assert_eq!(found.reason.as_deref(), Some(&b"limit reached"[..]));
        assert!(found.properties.is_empty());
        String::from_utf8(field.value().to_vec()).unwrap()
    }

    /// The comment of `field`, with a space in place of each fold.
    fn comment(field: &str) -> String {
        let field = field.replace("\n\t", " ");
        let start = "mx.void.test; dkim2=permerror (";
        let end = ") reason=\"limit reached\"";
        let comment = field.strip_prefix(start).unwrap();
        comment.strip_suffix(end).unwrap().to_owned()
    }

    /// AR-004, ADR 0117, THR-023, authres-03 §3.3.2, RFC 5322 §3.2.2 and RFC 6532 §3.2: no character
    /// of the text ends the comment, and none is outside printable ASCII.
    #[test]
    fn arh_060_dkim2_texts_in_a_comment() {
        for (text, expected) in [
            (
                "FAIL: <a\\(b) ; dmarc=pass (@void.test>",
                "FAIL: <a\\\\\\(b\\) ; dmarc=pass \\(@void.test>",
            ),
            ("a\tb\r\nc\u{7f}é例え\u{fffd}\u{202e}~", "a?b??c??????~"),
        ] {
            assert_eq!(comment(&field_with(Some(text.to_owned()))), expected);
        }
        let expected = "mx.void.test;\n\tdkim2=permerror reason=\"limit reached\"";
        assert_eq!(field_with(None), expected);
    }

    /// AR-004, ADR 0117, authres-03 §3.3.2 and RFC 5322 §2.1.1: a long text loses its middle.
    #[test]
    fn arh_061_long_dkim2_texts() {
        let (start, end) = ("é".repeat(200), "b".repeat(197));
        for (text, expected) in [
            (format!("{start}ccc{end}"), format!("ccc{end}")),
            (format!("{start}cccc{end}"), format!("...{end}")),
        ] {
            let expected = format!("{}{expected}", "?".repeat(200));
            assert_eq!(comment(&field_with(Some(text))), expected);
        }
        let field = field_with(Some("(".repeat(65_536)));
        let (start, end) = ("\\(".repeat(200), "\\(".repeat(197));
        assert_eq!(comment(&field), format!("{start}...{end}"));
        for line in field.lines() {
            assert!(line.len() <= 998, "{}", line.len());
        }
    }

    /// AR-004, ADR 0117 and RFC 5322 §2.1.1, §3.2.2: a line ends at a space of the text, and only a
    /// word that is too long for a line passes 78 characters.
    #[test]
    fn arh_062_a_dkim2_text_that_folds() {
        let (short, full) = ("b".repeat(20), "b".repeat(53));
        let (word, long) = ("c".repeat(39), "c".repeat(80));
        for (text, longest) in [
            (
                format!(" FAIL: {short} \"a   {word}\"@void.test did not match "),
                78,
            ),
            (format!(" FAIL: {full}   {long}"), 84),
        ] {
            let field = field_with(Some(text.clone()));
            assert_eq!(comment(&field), text);
            let mut length = 0;
            for line in field.lines() {
                assert!(!line.trim().is_empty(), "{field}");
                length = length.max(line.len());
            }
            assert!(length <= longest, "{field}");
        }
    }
}
