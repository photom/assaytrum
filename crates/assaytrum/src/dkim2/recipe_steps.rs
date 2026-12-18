//! The trace steps of the recipes of one Message-Instance (draft-09 §5.1, §5.2, DK2-004): a
//! `dkim2.recipe` for each recipe, after the hash-sets of its `dkim2.instance`, with a
//! `dkim2.recipe_step` for each of its steps.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use super::codes::{Dkim2Code, count, keyword, sender_data, step};
use super::hash_steps::BEFORE_SETS;
use super::recipe::{Body, BrokenStep, LineForm, Recipe, Recipes, Step};
use crate::Value;
use crate::tags::number::Number;
use crate::trace::recorder::Recorder;

/// The cites of a header recipe and its steps, then past the end (ADR 0096).
const HEADER_CITES: [&str; 1] = ["draft-ietf-dkim-dkim2-spec-09 §5.1"];
const HEADER_PAST_END_CITES: [&str; 2] = [
    "draft-ietf-dkim-dkim2-spec-09 §5.1",
    "draft-ietf-dkim-dkim2-spec-09 §14.2",
];

/// The cites of the body recipe and its steps, then past the end (ADR 0096).
const BODY_CITES: [&str; 1] = ["draft-ietf-dkim-dkim2-spec-09 §5.2"];
const BODY_PAST_END_CITES: [&str; 2] = [
    "draft-ietf-dkim-dkim2-spec-09 §5.2",
    "draft-ietf-dkim-dkim2-spec-09 §14.2",
];

/// A recipe as the trace names it.
#[derive(Debug, Clone, Copy)]
enum Kind<'r> {
    /// A header recipe, with its field name.
    Header(&'r str),
    /// The body recipe.
    Body,
}

/// How far a recipe or one of its steps ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ran {
    /// To its end.
    Applied,
    /// To the step at this place, from 0, which went past the end.
    PastEnd(usize),
    /// Not at all, as a recipe or a step before it went past the end.
    Skipped,
}

impl Ran {
    /// How far the recipe's step at `place`, from 0, ran.
    fn step(self, place: usize) -> Ran {
        match self {
            Ran::Applied => Ran::Applied,
            Ran::PastEnd(past) if place < past => Ran::Applied,
            Ran::PastEnd(past) if place == past => Ran::PastEnd(past),
            Ran::PastEnd(_) | Ran::Skipped => Ran::Skipped,
        }
    }

    /// The outcome as the trace writes it.
    fn text(self) -> &'static str {
        match self {
            Ran::Applied => "applied",
            Ran::PastEnd(_) => "past_end",
            Ran::Skipped => "skipped",
        }
    }
}

/// Records the recipes of the `dkim2.instance` at `instance`, whose `h=` has `sets` hash-sets,
/// as its children after them: the header recipes in the order of `h`, then the body recipe,
/// each with its steps. `broken` is the `c` step that went past the end, if any, and `decided`
/// says whether the instance decides the hashes with its PERMERROR (ADR 0096). The instance's
/// version was built, and its `m=` is 2 or more (ADR 0082).
pub(crate) fn record_recipes(
    recorder: &mut Recorder,
    (instance, decided): (&[u64], bool),
    (sets, recipes): (u64, &Recipes),
    broken: Option<BrokenStep>,
) {
    if !recorder.records() {
        return;
    }
    let mut child = BEFORE_SETS + sets;
    // Once a recipe goes past the end, the version it rebuilds can't be built (ADR 0096).
    let mut past = false;
    if let Some(header) = &recipes.header {
        for (index, (name, steps)) in header.iter().enumerate() {
            child += 1;
            let ran = ran(broken, Recipe::Header(index), &mut past);
            let position = [instance, &[child]].concat();
            let recipe = (Kind::Header(name), steps.as_slice());
            record_recipe(recorder, (&position, decided), recipe, ran);
        }
    }
    match &recipes.body {
        Some(Body::Steps(steps)) => {
            child += 1;
            let ran = ran(broken, Recipe::Body, &mut past);
            let position = [instance, &[child]].concat();
            let recipe = (Kind::Body, steps.as_slice());
            record_recipe(recorder, (&position, decided), recipe, ran);
        }
        // draft-09 §5.2: no `b` means no change to the body. ADR 0082: the fields hold no null
        // body recipe above m=1.
        None | Some(Body::Null) => {}
    }
}

/// How far `recipe` ran, with `broken` past the end, if any, and `past` saying whether a recipe
/// before it went past the end.
fn ran(broken: Option<BrokenStep>, recipe: Recipe, past: &mut bool) -> Ran {
    if *past {
        return Ran::Skipped;
    }
    match broken {
        Some(broken) if broken.recipe == recipe => {
            *past = true;
            Ran::PastEnd(broken.step)
        }
        Some(_) | None => Ran::Applied,
    }
}

/// Records the `dkim2.recipe` at `position` for the recipe of `kind` with `steps`, which ran as
/// `ran`, after a `dkim2.recipe_step` for each step. What went past the end is on the decided
/// path when `decided` says so.
fn record_recipe(
    recorder: &mut Recorder,
    (position, decided): (&[u64], bool),
    (kind, steps): (Kind<'_>, &[Step]),
    ran: Ran,
) {
    let mut child = 0;
    for (place, recipe_step) in steps.iter().enumerate() {
        child += 1;
        let ran = ran.step(place);
        let params = step_params(recipe_step, ran);
        let at = [position, &[child]].concat();
        let code = &Dkim2Code::RecipeStep;
        record_ran(recorder, (&at, decided), (code, kind), (ran, &params));
    }
    let params = match kind {
        Kind::Header(name) => vec![
            ("kind", keyword("header")),
            ("name", sender_data(name.as_bytes())),
        ],
        Kind::Body => vec![("kind", keyword("body"))],
    };
    let (at, code) = ((position, decided), &Dkim2Code::Recipe);
    record_ran(recorder, at, (code, kind), (ran, &params));
}

/// Records the step of `code` at `position`, for a recipe of `kind` or one of its steps, which
/// ran as `ran`, with `params`. What went past the end is on the decided path when `decided`
/// says so.
fn record_ran(
    recorder: &mut Recorder,
    (position, decided): (&[u64], bool),
    (code, kind): (&'static Dkim2Code, Kind<'_>),
    (ran, params): (Ran, &[(&'static str, Value)]),
) {
    let past_end = matches!(ran, Ran::PastEnd(_));
    let (text, cites) = (Some(ran.text()), cites(kind, past_end));
    let decided = decided && past_end;
    recorder.record(&step(position, code, text, params, cites, decided));
}

/// The cites of a recipe of `kind` or of one of its steps, which went past the end or not.
fn cites(kind: Kind<'_>, past_end: bool) -> &'static [&'static str] {
    match (kind, past_end) {
        (Kind::Header(_), false) => &HEADER_CITES,
        (Kind::Header(_), true) => &HEADER_PAST_END_CITES,
        (Kind::Body, false) => &BODY_CITES,
        (Kind::Body, true) => &BODY_PAST_END_CITES,
    }
}

/// The parameters of `recipe_step`, which ran as `ran`: its key, the numbers of a `c` step as
/// written, and, once applied, the fields or lines it emitted.
fn step_params(recipe_step: &Step, ran: Ran) -> Vec<(&'static str, Value)> {
    let applied = ran == Ran::Applied;
    match recipe_step {
        Step::Copy { start, end } => {
            let mut params = vec![
                ("key", keyword("c")),
                ("start", Value::Number(start.digits.clone())),
                ("end", Value::Number(end.digits.clone())),
            ];
            if applied && let Some(copied) = copied(start.value, end.value) {
                params.push(("count", Value::Count(copied)));
            }
            params
        }
        Step::Lines { form, values } => {
            let key = match form {
                LineForm::Utf8 => "d",
                LineForm::Base64 => "u",
            };
            let mut params = vec![("key", keyword(key))];
            if applied {
                params.push(("count", count(values.len())));
            }
            params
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
    use crate::dkim2::codes::{Dkim2Code, step};
    use crate::dkim2::field_steps::tests::{Events, events, has, holds};
    use crate::dkim2::recipe::tests::{copy, data, encoded};
    use crate::dkim2::recipe::{Body, BrokenStep, Recipe, Recipes, Step, StepNumber};
    use crate::tags::number::Number;
    use crate::trace::recorder::Recorder;

    /// The position of the `dkim2.instance` of `m=2`.
    const INSTANCE: [u64; 3] = [4, 5, 2];

    /// The codes of the steps.
    const RECIPE: &str = "dkim2.recipe";
    const STEP: &str = "dkim2.recipe_step";

    /// The cites of a recipe or a step in a header recipe, and in the body recipe, then the
    /// same past the end.
    const HEADER: &str = r#""cite":["draft-ietf-dkim-dkim2-spec-09 §5.1"]"#;
    const BODY: &str = r#""cite":["draft-ietf-dkim-dkim2-spec-09 §5.2"]"#;
    const HEADER_PAST: &str =
        r#""cite":["draft-ietf-dkim-dkim2-spec-09 §5.1","draft-ietf-dkim-dkim2-spec-09 §14.2"]"#;
    const BODY_PAST: &str =
        r#""cite":["draft-ietf-dkim-dkim2-spec-09 §5.2","draft-ietf-dkim-dkim2-spec-09 §14.2"]"#;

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

    /// The steps that recording `recipes` under an instance with `sets` hash-sets gives, with
    /// `broken` past the end, at `level`, with the instance deciding or not. At the summary
    /// level, stand-ins for the steps above the recipes are on the path.
    fn steps(
        (sets, recipes): (u64, &Recipes),
        broken: Option<BrokenStep>,
        (level, decided): (Level, bool),
    ) -> Events {
        let mut recorder = Recorder::new(level, None, 1 << 20);
        record_recipes(&mut recorder, (&INSTANCE, decided), (sets, recipes), broken);
        if level == Level::Summary {
            for end in 1..=3 {
                let above = step(&INSTANCE[..end], &Dkim2Code::Key, None, &[], &[], true);
                recorder.record(&above);
            }
        }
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

    /// The `c` step past the count of `subject` in STEP-231.
    const SUBJECT_COPY: BrokenStep = BrokenStep {
        recipe: Recipe::Header(0),
        step: 0,
    };

    /// DK2-004, draft-09 §5.1, §5.2: each recipe after the hash-set, the header recipes in the
    /// order of `h`, then the body recipe, with each step and what it emitted (STEP-230).
    #[test]
    fn step_230_recipes_that_run_to_the_end() {
        let recipes = recipes();
        let events = steps((1, &recipes), None, (Level::Full, false));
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

    /// DK2-007, draft-09 §5.1, §14.2, ADR 0096: a header recipe past the end, with the steps
    /// after it and the recipes after it skipped (STEP-231).
    #[test]
    fn step_231_a_header_recipe_past_the_end() {
        let recipes = recipes();
        let broken = Some(SUBJECT_COPY);
        let events = steps((1, &recipes), broken, (Level::Full, false));
        has(
            &events,
            &child(&[4]),
            (RECIPE, "past_end"),
            &header("subject"),
        );
        holds(&events, &child(&[4]), &[HEADER_PAST], &[]);
        let past = r#"{"key":"c","start":"1","end":"1"}"#;
        has(&events, &child(&[4, 1]), (STEP, "past_end"), past);
        holds(&events, &child(&[4, 1]), &[HEADER_PAST], &[]);
        has(
            &events,
            &child(&[4, 2]),
            (STEP, "skipped"),
            r#"{"key":"d"}"#,
        );
        holds(&events, &child(&[4, 2]), &[HEADER], &[]);
        has(&events, &child(&[5]), (RECIPE, "skipped"), &header("to"));
        has(&events, &child(&[6]), (RECIPE, "skipped"), BODY_PARAMS);
        holds(&events, &child(&[6]), &[BODY], &[]);
        let skipped = r#"{"key":"c","start":"1","end":"3"}"#;
        has(&events, &child(&[6, 1]), (STEP, "skipped"), skipped);
        has(
            &events,
            &child(&[6, 2]),
            (STEP, "skipped"),
            r#"{"key":"u"}"#,
        );
    }

    /// DK2-007, draft-09 §5.2, §14.2, ADR 0081, ADR 0096: the body recipe after two hash-sets,
    /// past the end in its second step, which keeps its digits as written (STEP-232).
    #[test]
    fn step_232_a_body_recipe_past_the_end() {
        let start = StepNumber {
            value: Number::Finite(5),
            digits: String::from("5"),
        };
        let end = StepNumber {
            value: Number::Infinite,
            digits: String::from("18446744073709551616"),
        };
        let steps_of = vec![copy(1, 3), Step::Copy { start, end }, data(&["X"])];
        let recipes = Recipes {
            header: None,
            body: Some(Body::Steps(steps_of)),
        };
        let broken = Some(BrokenStep {
            recipe: Recipe::Body,
            step: 1,
        });
        let events = steps((2, &recipes), broken, (Level::Full, false));
        has(&events, &child(&[5]), (RECIPE, "past_end"), BODY_PARAMS);
        holds(&events, &child(&[5]), &[BODY_PAST], &[]);
        let copied = r#"{"key":"c","start":"1","end":"3","count":3}"#;
        has(&events, &child(&[5, 1]), (STEP, "applied"), copied);
        let past = r#"{"key":"c","start":"5","end":"18446744073709551616"}"#;
        has(&events, &child(&[5, 2]), (STEP, "past_end"), past);
        holds(&events, &child(&[5, 2]), &[BODY_PAST], &[]);
        has(
            &events,
            &child(&[5, 3]),
            (STEP, "skipped"),
            r#"{"key":"d"}"#,
        );
        let expected = vec![child(&[5, 1]), child(&[5, 2]), child(&[5, 3]), child(&[5])];
        assert_eq!(below(&events), expected);
    }

    /// TRC-004, ADR 0096: at the summary level, the recipe and the step past the end when the
    /// instance decides with their PERMERROR, and no recipe otherwise (STEP-233).
    #[test]
    fn step_233_recipes_in_the_summary() {
        let recipes = recipes();
        let broken = Some(SUBJECT_COPY);
        let decided = steps((1, &recipes), broken, (Level::Summary, true));
        assert_eq!(below(&decided), [child(&[4]), child(&[4, 1])]);
        let not_decided = steps((1, &recipes), broken, (Level::Summary, false));
        assert!(below(&not_decided).is_empty());
    }
}
