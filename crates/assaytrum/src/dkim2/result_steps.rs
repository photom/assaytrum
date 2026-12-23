//! The trace steps of the whole message: `dkim2.verify`, the top step of DKIM2, and
//! `dkim2.result`, its last child, with the output state of draft-12 §14.1 (DK2-013, ADR 0117) and
//! a `dkim2.null_recipe` for each null body recipe that the result names (ADR 0120).

use super::codes::{Dkim2Code, SLOT, count, keyword, sender_data, step};
use super::signature_steps::state_outcome;
use super::{Dkim2NullRecipe, State};
use crate::trace::recorder::Recorder;
use crate::trace::wide;
use crate::{HeaderLimit, Limit, Value};

/// `dkim2.result`, child 7 of `dkim2.verify`
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim2-tree)).
pub(crate) const RESULT: u64 = 7;

/// What `dkim2.verify` says of the header section (draft-12 §14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verify {
    /// The fields of each kind in the header section, also past the count limits.
    Checked {
        /// The Message-Instance fields.
        instances: usize,
        /// The DKIM2-Signature fields.
        signatures: usize,
    },
    /// The splitter stopped at this limit, so DKIM2 read no field (SAF-002).
    Stopped(HeaderLimit),
}

/// The cite of `dkim2.verify`.
const VERIFY_CITES: [&str; 1] = ["draft-ietf-dkim-dkim2-spec-12 §14"];

/// Records `dkim2.verify` for `verify`, on the decided path.
pub(crate) fn record_verify(recorder: &mut Recorder, verify: Verify) {
    if !recorder.records() {
        return;
    }
    let (outcome, params) = match verify {
        Verify::Checked {
            instances,
            signatures,
        } => {
            let params = vec![
                ("instances", count(instances)),
                ("signatures", count(signatures)),
            ];
            ("checked", params)
        }
        Verify::Stopped(limit) => ("permerror", vec![("limit", keyword(limit.name()))]),
    };
    let (code, outcome) = (&Dkim2Code::Verify, Some(outcome));
    recorder.record(&step(&[SLOT], code, outcome, &params, &VERIFY_CITES, true));
}

/// The output of DKIM2 verification (draft-12 §14.1), with what `dkim2.result` records of a
/// state other than PASS (DK2-013).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Output {
    /// NONE: the message has no DKIM2 field (§14.2).
    None,
    /// PASS: a Fully Verified DKIM2 Message.
    Pass,
    /// LOCALPASS: a Correctly Transported DKIM2 Message with a null body recipe.
    Localpass,
    /// FAIL, TEMPERROR or PERMERROR.
    NotPass {
        /// The state.
        state: State,
        /// The string of draft-12 §14 with its placeholders filled in, where the draft has one.
        draft_text: Option<String>,
        /// The limit that decided (SAF-002).
        limit: Option<Limit>,
    },
}

/// The cite of every outcome.
const CITE: &str = "draft-ietf-dkim-dkim2-spec-12 §14.1";

/// The cites of `none`, whose string draft-12 §14.2 gives.
const NONE_CITES: [&str; 2] = [CITE, "draft-ietf-dkim-dkim2-spec-12 §14.2"];

/// The cites of `localpass`.
const LOCALPASS_CITES: [&str; 2] = [CITE, WHOLE];

/// The cite of a message with a null body recipe.
const WHOLE: &str = "draft-ietf-dkim-dkim2-spec-12 §13";

/// The cites of `dkim2.null_recipe`.
const RECIPE_CITES: [&str; 2] = ["draft-ietf-dkim-dkim2-spec-12 §11.2", WHOLE];

/// Records `dkim2.result` for `output`, on the decided path, and a `dkim2.null_recipe` below it
/// for each of `recipes`, the null body recipes that the result names, which are on the decided
/// path for LOCALPASS. The step leaves out the text of ADR 0117, since the steps below already
/// say which check failed. NONE gets no string: its string is fixed, and no party controls it
/// (TRC-013).
pub(crate) fn record_result(recorder: &mut Recorder, output: &Output, recipes: &[Dkim2NullRecipe]) {
    if !recorder.records() {
        return;
    }
    let decided = *output == Output::Localpass;
    for (place, recipe) in recipes.iter().enumerate() {
        let position = [SLOT, RESULT, wide(place) + 1];
        let params = [
            ("number", Value::Number(recipe.instance.to_string())),
            ("signature", Value::Number(recipe.signature.to_string())),
            ("domain", Value::Data(recipe.domain.written.clone())),
        ];
        let code = &Dkim2Code::NullRecipe;
        recorder.record(&step(
            &position,
            code,
            None,
            &params,
            &RECIPE_CITES,
            decided,
        ));
    }
    let mut params = Vec::new();
    let (outcome, cites): (&str, &[&str]) = match output {
        Output::None => ("none", &NONE_CITES),
        Output::Pass => ("pass", &[CITE]),
        Output::Localpass => ("localpass", &LOCALPASS_CITES),
        Output::NotPass {
            state,
            draft_text,
            limit,
        } => {
            if let Some(draft) = draft_text {
                params.push(("draft_text", sender_data(draft.as_bytes())));
            }
            if let Some(limit) = limit {
                params.push(("limit", keyword(limit.name())));
            }
            (state_outcome(*state), &[CITE])
        }
    };
    let position = [SLOT, RESULT];
    let code = &Dkim2Code::Result;
    recorder.record(&step(&position, code, Some(outcome), &params, cites, true));
}

#[cfg(test)]
mod tests {
    use super::{Output, Verify, record_result, record_verify};
    use crate::address::Domain;
    use crate::dkim2::codes::{Dkim2Code, FROM_SENDER, step};
    use crate::dkim2::field_steps::tests::{Events, at, events, has, has_step, holds};
    use crate::dkim2::{Dkim2NullRecipe, State};
    use crate::trace::recorder::Recorder;
    use crate::{HeaderLimit, Level, Limit};

    /// The steps that recording `output` at the summary level gives, which holds the decided
    /// path alone.
    fn steps(output: &Output) -> Events {
        named(Level::Summary, output, &[])
    }

    /// The steps that recording `output` with `recipes` at `level` gives. A stand-in top step at
    /// `[4]` keeps the path.
    fn named(level: Level, output: &Output, recipes: &[Dkim2NullRecipe]) -> Events {
        let mut recorder = Recorder::new(level, None, 1 << 20);
        record_result(&mut recorder, output, recipes);
        recorder.record(&step(&[4], &Dkim2Code::Tag, None, &[], &[], false));
        events(&mut recorder)
    }

    /// The steps that recording `verify` at the summary level gives.
    fn verified(verify: Verify) -> Events {
        let mut recorder = Recorder::new(Level::Summary, None, 1 << 20);
        record_verify(&mut recorder, verify);
        events(&mut recorder)
    }

    /// DK2-003, DK2-013, SAF-002, draft-12 §14: the top step counts the fields of each kind, or
    /// names the header limit that stopped DKIM2, on the decided path (STEP-248).
    #[test]
    fn step_248_the_top_step() {
        let cite = r#""cite":["draft-ietf-dkim-dkim2-spec-12 §14"]"#;
        let checked = ("dkim2.verify", "checked");
        let counts = Verify::Checked {
            instances: 2,
            signatures: 3,
        };
        let events = verified(counts);
        has(&events, &[4], checked, r#"{"instances":2,"signatures":3}"#);
        holds(&events, &[4], &[cite], &[]);
        let none = Verify::Checked {
            instances: 0,
            signatures: 0,
        };
        has(
            &verified(none),
            &[4],
            checked,
            r#"{"instances":0,"signatures":0}"#,
        );
        let events = verified(Verify::Stopped(HeaderLimit::HeaderFieldCount));
        let stopped = ("dkim2.verify", "permerror");
        has(&events, &[4], stopped, r#"{"limit":"header_field_count"}"#);
        holds(&events, &[4], &[cite], &[]);
    }

    /// The null body recipe of `m=<instance>`, with `i=<signature>` for `domain`.
    fn null_recipe(instance: u64, signature: u64, domain: &str) -> Dkim2NullRecipe {
        let (Ok(domain) | Err((domain, _))) = Domain::new(domain.as_bytes(), domain, FROM_SENDER);
        Dkim2NullRecipe {
            instance,
            signature,
            domain,
        }
    }

    /// The parameters of `dkim2.null_recipe` for that null body recipe.
    fn hidden(instance: u64, signature: u64, domain: &str) -> String {
        let domain = format!(r#"{{"text":"{domain}","from":["sender"]}}"#);
        format!(r#"{{"number":"{instance}","signature":"{signature}","domain":{domain}}}"#)
    }

    /// DK2-007, DK2-013, TRC-004, ADR 0120, draft-12 §11.2, §13, §14.1: LOCALPASS puts each null
    /// body recipe on the decided path, and an output that another check gives doesn't (STEP-285).
    #[test]
    fn step_285_the_null_body_recipes() {
        let recipes = [
            null_recipe(1, 1, "void.test"),
            null_recipe(3, 2, "ONE.test"),
        ];
        let spec = "draft-ietf-dkim-dkim2-spec-12";
        let whole = format!(r#""cite":["{spec} §14.1","{spec} §13"]"#);
        let change = format!(r#""cite":["{spec} §11.2","{spec} §13"]"#);
        let hides = ("dkim2.null_recipe", None);
        for level in [Level::Summary, Level::Full] {
            let events = named(level, &Output::Localpass, &recipes);
            has(&events, &[4, 7], result("localpass"), "{}");
            holds(&events, &[4, 7], &[&whole], &[]);
            has_step(&events, &[4, 7, 1], hides, &hidden(1, 1, "void.test"));
            has_step(&events, &[4, 7, 2], hides, &hidden(3, 2, "ONE.test"));
            holds(&events, &[4, 7, 1], &[&change], &[]);
        }
        let awaiting = Output::NotPass {
            state: State::Fail,
            draft_text: None,
            limit: None,
        };
        let events = named(Level::Summary, &awaiting, &recipes[..1]);
        has(&events, &[4, 7], result("fail"), "{}");
        assert_eq!(at(&events, &[4, 7, 1]), None);
        let events = named(Level::Full, &awaiting, &recipes[..1]);
        has_step(&events, &[4, 7, 1], hides, &hidden(1, 1, "void.test"));
    }

    /// The code `dkim2.result` with `outcome`.
    fn result(outcome: &str) -> (&str, &str) {
        ("dkim2.result", outcome)
    }

    /// DK2-013, TRC-013, draft-12 §14.1, §14.2: NONE and PASS carry no strings, and the step is
    /// on the decided path (STEP-246).
    #[test]
    fn step_246_none_and_pass() {
        let events = steps(&Output::None);
        has(&events, &[4, 7], result("none"), "{}");
        let cites = concat!(
            r#""cite":["draft-ietf-dkim-dkim2-spec-12 §14.1","#,
            r#""draft-ietf-dkim-dkim2-spec-12 §14.2"]"#
        );
        holds(&events, &[4, 7], &[cites], &[]);
        let events = steps(&Output::Pass);
        has(&events, &[4, 7], result("pass"), "{}");
        let cite = r#""cite":["draft-ietf-dkim-dkim2-spec-12 §14.1"]"#;
        holds(&events, &[4, 7], &[cite], &[]);
    }

    /// DK2-013, SAF-002, TRC-013, ADR 0117, draft-12 §14.1: a state other than PASS records its
    /// draft string and its limit, and never the text (STEP-247).
    #[test]
    fn step_247_the_strings() {
        let complex = "PERMERROR: Message-Instance m=1 JSON is unacceptably complex";
        let output = Output::NotPass {
            state: State::Permanent,
            draft_text: Some(complex.to_owned()),
            limit: Some(Limit::RecipeSize),
        };
        let draft = format!(r#"{{"text":"{complex}","from":["sender"]}}"#);
        let params = format!(r#"{{"draft_text":{draft},"limit":"recipe_size"}}"#);
        has(&steps(&output), &[4, 7], result("permerror"), &params);
        let output = Output::NotPass {
            state: State::Permanent,
            draft_text: None,
            limit: Some(Limit::MessageInstanceCount),
        };
        let params = r#"{"limit":"message_instance_count"}"#;
        has(&steps(&output), &[4, 7], result("permerror"), params);
        let output = Output::NotPass {
            state: State::Fail,
            draft_text: None,
            limit: None,
        };
        has(&steps(&output), &[4, 7], result("fail"), "{}");
        let fetched = "TEMPERROR: DKIM2-Signature i=1 public key sel could not be fetched";
        let output = Output::NotPass {
            state: State::Temporary,
            draft_text: Some(fetched.to_owned()),
            limit: None,
        };
        let draft = format!(r#"{{"text":"{fetched}","from":["sender"]}}"#);
        let params = format!(r#"{{"draft_text":{draft}}}"#);
        has(&steps(&output), &[4, 7], result("temperror"), &params);
    }
}
