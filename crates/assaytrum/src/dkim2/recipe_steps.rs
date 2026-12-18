//! The trace steps of the recipes of one Message-Instance (draft-09 §5.1, §5.2, DK2-004): a
//! `dkim2.recipe` for each recipe, after the hash-sets of its `dkim2.instance`, with a
//! `dkim2.recipe_step` for each of its steps.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use super::codes::{Dkim2Code, count, keyword, sender_data, step};
use super::hash_steps::BEFORE_SETS;
use super::recipe::{Body, LineForm, Recipes, Step};
use crate::Value;
use crate::tags::number::Number;
use crate::trace::recorder::Recorder;

/// The cite of a header recipe and its steps.
const HEADER_CITES: [&str; 1] = ["draft-ietf-dkim-dkim2-spec-09 §5.1"];

/// The cite of the body recipe and its steps.
const BODY_CITES: [&str; 1] = ["draft-ietf-dkim-dkim2-spec-09 §5.2"];

/// The outcome of a recipe or a step that ran to its end.
const APPLIED: &str = "applied";

/// A recipe as the trace names it.
#[derive(Debug, Clone, Copy)]
enum Kind<'r> {
    /// A header recipe, with its field name.
    Header(&'r str),
    /// The body recipe.
    Body,
}

/// Records the recipes of the `dkim2.instance` at `instance`, whose `h=` has `sets` hash-sets,
/// as its children after them: the header recipes in the order of `h`, then the body recipe,
/// each with its steps, every one of which ran to its end. The instance's version was built,
/// and its `m=` is 2 or more (ADR 0082).
pub(crate) fn record_recipes(
    recorder: &mut Recorder,
    instance: &[u64],
    (sets, recipes): (u64, &Recipes),
) {
    if !recorder.records() {
        return;
    }
    let mut child = BEFORE_SETS + sets;
    if let Some(header) = &recipes.header {
        for (name, steps) in header {
            child += 1;
            let position = [instance, &[child]].concat();
            record_recipe(recorder, &position, (Kind::Header(name), steps));
        }
    }
    match &recipes.body {
        Some(Body::Steps(steps)) => {
            child += 1;
            let position = [instance, &[child]].concat();
            record_recipe(recorder, &position, (Kind::Body, steps));
        }
        // draft-09 §5.2: no `b` means no change to the body. ADR 0082: the fields hold no null
        // body recipe above m=1.
        None | Some(Body::Null) => {}
    }
}

/// Records the `dkim2.recipe` at `position` for the recipe of `kind` with `steps`, after a
/// `dkim2.recipe_step` for each step.
fn record_recipe(recorder: &mut Recorder, position: &[u64], (kind, steps): (Kind<'_>, &[Step])) {
    let cites = cites(kind);
    let mut child = 0;
    for recipe_step in steps {
        child += 1;
        let params = step_params(recipe_step);
        let at = [position, &[child]].concat();
        let code = &Dkim2Code::RecipeStep;
        recorder.record(&step(&at, code, Some(APPLIED), &params, cites, false));
    }
    let params = match kind {
        Kind::Header(name) => vec![
            ("kind", keyword("header")),
            ("name", sender_data(name.as_bytes())),
        ],
        Kind::Body => vec![("kind", keyword("body"))],
    };
    let code = &Dkim2Code::Recipe;
    recorder.record(&step(position, code, Some(APPLIED), &params, cites, false));
}

/// The cites of a recipe of `kind` and of its steps.
fn cites(kind: Kind<'_>) -> &'static [&'static str] {
    match kind {
        Kind::Header(_) => &HEADER_CITES,
        Kind::Body => &BODY_CITES,
    }
}

/// The parameters of `recipe_step`: its key, the numbers of a `c` step as written, and the
/// fields or lines it emitted.
fn step_params(recipe_step: &Step) -> Vec<(&'static str, Value)> {
    match recipe_step {
        Step::Copy { start, end } => {
            let mut params = vec![
                ("key", keyword("c")),
                ("start", Value::Number(start.digits.clone())),
                ("end", Value::Number(end.digits.clone())),
            ];
            if let Some(copied) = copied(start.value, end.value) {
                params.push(("count", Value::Count(copied)));
            }
            params
        }
        Step::Lines { form, values } => {
            let key = match form {
                LineForm::Utf8 => "d",
                LineForm::Base64 => "u",
            };
            vec![("key", keyword(key)), ("count", count(values.len()))]
        }
    }
}

/// The fields or lines from `start` to `end` that a `c` step emitted, or `None` when a number
/// is too large for 64 bits, which a step that ran to its end doesn't have: no version holds
/// that many.
fn copied(start: Number, end: Number) -> Option<u64> {
    let (Number::Finite(start), Number::Finite(end)) = (start, end) else {
        return None;
    };
    end.checked_sub(start)?.checked_add(1)
}

#[cfg(test)]
mod tests {
    use super::record_recipes;
    use crate::Level;
    use crate::dkim2::field_steps::tests::{Events, events, has, holds};
    use crate::dkim2::recipe::tests::{copy, data, encoded};
    use crate::dkim2::recipe::{Body, Recipes};
    use crate::trace::recorder::Recorder;

    /// The position of the `dkim2.instance` of `m=2`.
    const INSTANCE: [u64; 3] = [4, 5, 2];

    /// The codes of the steps.
    const RECIPE: &str = "dkim2.recipe";
    const STEP: &str = "dkim2.recipe_step";

    /// The cites of a recipe or a step in a header recipe, and in the body recipe.
    const HEADER: &str = r#""cite":["draft-ietf-dkim-dkim2-spec-09 §5.1"]"#;
    const BODY: &str = r#""cite":["draft-ietf-dkim-dkim2-spec-09 §5.2"]"#;

    /// The parameters of a header recipe for `name`, and of the body recipe.
    fn header(name: &str) -> String {
        format!(r#"{{"kind":"header","name":{{"text":"{name}","from":["sender"]}}}}"#)
    }
    const BODY_PARAMS: &str = r#"{"kind":"body"}"#;

    /// The recipes of STEP-230: `subject` with `{"c":[1,1]}` and `{"d":["Old"]}`, an empty
    /// `to`, and a body recipe with `{"c":[1,3]}` and `{"u":["QQ=="]}`.
    fn recipes() -> Recipes {
        let subject = (String::from("subject"), vec![copy(1, 1), data(&["Old"])]);
        let to = (String::from("to"), Vec::new());
        let body = Body::Steps(vec![copy(1, 3), encoded(&["A"])]);
        Recipes {
            header: Some(vec![subject, to]),
            body: Some(body),
        }
    }

    /// The steps that recording `recipes` under an instance with `sets` hash-sets gives.
    fn steps(sets: u64, recipes: &Recipes) -> Events {
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        record_recipes(&mut recorder, &INSTANCE, (sets, recipes));
        events(&mut recorder)
    }

    /// The position of `path` below the instance.
    fn child(path: &[u64]) -> Vec<u64> {
        [INSTANCE.as_slice(), path].concat()
    }

    /// The positions below the instance in `events`.
    fn below(events: &Events) -> Vec<Vec<u64>> {
        let mut positions = Vec::new();
        for (position, _) in events {
            if position.len() > INSTANCE.len() {
                positions.push(position.clone());
            }
        }
        positions
    }

    /// DK2-004, draft-09 §5.1, §5.2: each recipe after the hash-set, the header recipes in the
    /// order of `h`, then the body recipe, with each step and what it emitted (STEP-230).
    #[test]
    fn step_230_recipes_that_run_to_the_end() {
        let events = steps(1, &recipes());
        has(
            &events,
            &child(&[4]),
            (RECIPE, "applied"),
            &header("subject"),
        );
        holds(&events, &child(&[4]), &[HEADER], &[]);
        let copied = r#"{"key":"c","start":"1","end":"1","count":1}"#;
        has(&events, &child(&[4, 1]), (STEP, "applied"), copied);
        holds(&events, &child(&[4, 1]), &[HEADER], &[]);
        let added = r#"{"key":"d","count":1}"#;
        has(&events, &child(&[4, 2]), (STEP, "applied"), added);
        has(&events, &child(&[5]), (RECIPE, "applied"), &header("to"));
        has(&events, &child(&[6]), (RECIPE, "applied"), BODY_PARAMS);
        holds(&events, &child(&[6]), &[BODY], &[]);
        let copied = r#"{"key":"c","start":"1","end":"3","count":3}"#;
        has(&events, &child(&[6, 1]), (STEP, "applied"), copied);
        holds(&events, &child(&[6, 1]), &[BODY], &[]);
        let added = r#"{"key":"u","count":1}"#;
        has(&events, &child(&[6, 2]), (STEP, "applied"), added);
        let order = [
            [4, 1].as_slice(),
            &[4, 2],
            &[4],
            &[5],
            &[6, 1],
            &[6, 2],
            &[6],
        ];
        let mut expected = Vec::new();
        for path in order {
            expected.push(child(path));
        }
        assert_eq!(below(&events), expected);
    }
}
