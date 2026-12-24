//! The Message-Instance values that a rebuild of the public canonicalizer reads: the recipes on
//! the way to the version asked for, and the error for a value that can't be used (draft-12 §5.2,
//! §9, DK2-006, DK2-007).

use std::collections::BTreeMap;

use super::CanonicalizerError;
use crate::dkim2::field_steps::{base64_offset, hashes_rule, list_rule, recipe_rule};
use crate::dkim2::fields::instance::{Fault, Invalid, read};
use crate::dkim2::fields::size;
use crate::dkim2::recipe::{self, Body, Recipe, Recipes};
use crate::tags::number::{Digits, Number, decimal};
use crate::tags::recipe::RecipeError;
use crate::trace::wide;
use crate::{Limit, Limits, ParseError};

/// The input of a parse error whose offset counts in a Message-Instance value.
const VALUE: &str = "Message-Instance value";

/// The input of a parse error whose offset counts in the JSON that `r=` holds.
const JSON: &str = "JSON of a Message-Instance r= tag";

/// The recipes of each Message-Instance in `values`, by `m=`.
pub(super) fn read_all(
    values: &[Vec<u8>],
    limits: &Limits,
) -> Result<BTreeMap<u64, Option<Recipes>>, CanonicalizerError> {
    if values.len() > size(limits.message_instance_count) {
        let place = ("mi-field", 0, "list of Message-Instance values");
        return Err(invalid(place, Some(Limit::MessageInstanceCount)));
    }
    let mut instances = BTreeMap::new();
    for value in values {
        let instance = match read(value, limits) {
            Ok(instance) => instance,
            Err(error) => return Err(refused(value, &error)),
        };
        let number = &instance.number;
        // draft-12 §9.1: the numbers start at 1, and none occurs twice.
        let valid = match number.value {
            Number::Finite(own) if own > 0 => instances.insert(own, instance.recipes).is_none(),
            Number::Finite(_) | Number::Infinite => false,
        };
        if !valid {
            return Err(invalid(("mi-m-tag", number.written.start, VALUE), None));
        }
    }
    Ok(instances)
}

/// The instances above `version` with their recipes, from the highest down.
pub(super) fn above(
    instances: &BTreeMap<u64, Option<Recipes>>,
    version: u64,
) -> Result<Vec<(u64, Option<&Recipes>)>, CanonicalizerError> {
    // The recipes of the next instance rebuild a version, and no `m=` follows the last `u64`.
    let Some(mut highest) = version.checked_add(1) else {
        return Err(CanonicalizerError::InstanceMissing { instance: version });
    };
    if let Some((number, _)) = instances.last_key_value() {
        highest = highest.max(*number);
    }
    let mut above = Vec::new();
    for instance in (version..=highest).rev() {
        let Some(recipes) = instances.get(&instance) else {
            return Err(CanonicalizerError::InstanceMissing { instance });
        };
        if instance > version {
            above.push((instance, recipes.as_ref()));
        }
    }
    for (_, recipes) in &above {
        if matches!(recipes, Some(recipes) if recipes.body == Some(Body::Null)) {
            return Err(CanonicalizerError::NullRecipe);
        }
    }
    Ok(above)
}

/// The error for `value`, a Message-Instance value that broke a rule or a limit, as `error` says.
fn refused(value: &[u8], error: &Invalid) -> CanonicalizerError {
    let instance = own_number(value, error);
    let place = match &error.fault {
        Fault::List(error) => {
            let (rule, _, at) = list_rule(value, error);
            (rule, at, VALUE)
        }
        Fault::UppercaseName(name) => ("uppercase_name", name.start, VALUE),
        Fault::Number(at) => ("mi-m-tag", *at, VALUE),
        Fault::Hashes { start, error } => {
            let (rule, at) = hashes_rule(error);
            (rule, start + at, VALUE)
        }
        Fault::Recipes { start, error } => match error {
            RecipeError::Value(error) => ("base64string", start + base64_offset(error), VALUE),
            RecipeError::Json(at) => ("JSON-text", *at, JSON),
            RecipeError::Object(at) => ("object", *at, JSON),
            RecipeError::Size(_) => return limited(instance, Limit::RecipeSize),
            RecipeError::Depth(_) => return limited(instance, Limit::RecipeDepth),
        },
        Fault::Recipe { start, fault } => match (fault, recipe_rule(fault)) {
            (recipe::Fault::Step { broken, .. }, _) if broken.recipe == Recipe::Body => {
                return broken_step(instance, broken.step);
            }
            (_, Some(rule)) => (rule, *start, VALUE),
            (_, None) => return limited(instance, Limit::RecipeStepCount),
        },
        // The value ends without the tag, `m` or `h`.
        Fault::Missing("m") => ("mi-m-tag", value.len(), VALUE),
        Fault::Missing(_) => ("mi-h-tag", value.len(), VALUE),
    };
    invalid(place, None)
}

/// The error for the rule, the offset and the input of a parse error, and the limit it reached.
fn invalid((rule, offset, input): (&str, usize, &str), limit: Option<Limit>) -> CanonicalizerError {
    CanonicalizerError::InstanceInvalid(ParseError {
        rule: rule.to_owned(),
        offset: wide(offset),
        input: input.to_owned(),
        limit,
    })
}

/// The `m=` of `value`, a Message-Instance value that broke a rule, when it holds a number of at most
/// 64 bits.
fn own_number(value: &[u8], error: &Invalid) -> Option<u64> {
    let digits = value.get(error.number.clone()?)?;
    match decimal(digits, Digits::Dkim2) {
        Ok(Number::Finite(own)) => Some(own),
        Ok(Number::Infinite) | Err(_) => None,
    }
}

/// The error for the step at place `step`, from 0, of the body recipe of `instance`.
pub(super) fn broken_step(instance: Option<u64>, step: usize) -> CanonicalizerError {
    CanonicalizerError::RecipeInvalid {
        instance,
        step: Some(wide(step) + 1),
        limit: None,
    }
}

/// The error for a recipe of `instance` that reached `limit`.
fn limited(instance: Option<u64>, limit: Limit) -> CanonicalizerError {
    CanonicalizerError::RecipeInvalid {
        instance,
        step: None,
        limit: Some(limit),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::{JSON, VALUE};
    use crate::CanonicalizerMode::Dkim2;
    use crate::{Canonicalizer, CanonicalizerError, Limit, Limits, ParseError, Rebuild, base64};

    /// The Message-Instance value with `m=<number>` and the recipes `json`, or no `r=`.
    pub(crate) fn value(number: usize, json: Option<&str>) -> Vec<u8> {
        let mut value = format!("m={number}; h=sha256:AAAA:BBBB").into_bytes();
        if let Some(json) = json {
            value.extend_from_slice(b"; r=");
            base64::encode(json.as_bytes(), &mut value);
        }
        value
    }

    /// The Message-Instance values whose `m=k` has the recipes of entry `k-1` of `recipes`.
    pub(crate) fn values(recipes: &[Option<&str>]) -> Vec<Vec<u8>> {
        let mut values = Vec::new();
        for (at, json) in recipes.iter().enumerate() {
            values.push(value(at + 1, *json));
        }
        values
    }

    /// Makes a canonicalizer that rebuilds `version` from `instances` within `limits`.
    fn within(
        version: u64,
        instances: &[Vec<u8>],
        limits: &Limits,
    ) -> Result<(), CanonicalizerError> {
        let rebuild = Rebuild::new(version, instances.to_vec());
        Canonicalizer::new(Dkim2, None, Some(rebuild), limits)?;
        Ok(())
    }

    /// The error of reading `instances` to rebuild `version`.
    fn refused(version: u64, instances: &[Vec<u8>]) -> CanonicalizerError {
        within(version, instances, &Limits::default()).unwrap_err()
    }

    /// Checks that `error` names `rule` at `offset` of `input`.
    fn assert_breaks(error: &CanonicalizerError, rule: &str, offset: usize, input: &str) {
        let expected = ParseError {
            rule: rule.to_owned(),
            offset: u64::try_from(offset).unwrap(),
            input: input.to_owned(),
            limit: None,
        };
        assert_eq!(error, &CanonicalizerError::InstanceInvalid(expected));
    }

    /// DK2-006, draft-12 §9.1: a value without `m=`.
    #[test]
    fn api_603_a_value_without_a_number() {
        let field = b"h=sha256:AAAA:BBBB".to_vec();
        assert_breaks(&refused(1, &[field]), "mi-m-tag", 18, VALUE);
    }

    /// DK2-006: each instance from the highest down to the version is there, and one above it.
    #[test]
    fn api_604_a_missing_instance() {
        for (number, given, missing) in [
            (1, vec![3, 1], 2),
            (1, vec![3, 2], 1),
            (3, vec![3, 1], 4),
            (0, vec![2, 1], 0),
            (1, vec![], 2),
            (u64::MAX, vec![1], u64::MAX),
        ] {
            let mut instances = Vec::new();
            for instance in given {
                instances.push(value(instance, None));
            }
            let expected = CanonicalizerError::InstanceMissing { instance: missing };
            assert_eq!(refused(number, &instances), expected);
        }
    }

    /// DK2-007: a null body recipe stops only the versions below it.
    #[test]
    fn api_605_a_null_body_recipe() {
        let recipes = [None, Some(r#"{"b":null}"#), Some(r#"{"b":[]}"#)];
        let error = refused(1, &values(&recipes));
        assert_eq!(error, CanonicalizerError::NullRecipe);
        let below = within(2, &values(&recipes), &Limits::default());
        assert_eq!(below, Ok(()));
    }

    /// DK2-007, draft-12 §5.2: the `c` steps go up. The error names the Message-Instance as its
    /// value does.
    #[test]
    fn api_606_steps_out_of_order() {
        let (broken, kept) = (r#"{"b":[{"c":[5,6]},{"c":[3,4]}]}"#, r#"{"b":[]}"#);
        let recipe = String::from_utf8(value(2, Some(broken))).unwrap();
        let (_, tags) = recipe.split_once("; ").unwrap();
        for (instances, instance, named) in [
            (
                values(&[None, Some(broken), Some(kept)]),
                Some(2),
                " of Message-Instance 2",
            ),
            (
                values(&[None, Some(kept), Some(broken)]),
                Some(3),
                " of Message-Instance 3",
            ),
            (
                vec![value(0, Some(broken))],
                Some(0),
                " of Message-Instance 0",
            ),
            (vec![tags.into()], None, ""),
            (vec![format!("{tags}; m=x").into()], None, ""),
            (
                vec![format!("m=18446744073709551616; {tags}").into()],
                None,
                "",
            ),
        ] {
            let error = refused(1, &instances);
            let (step, limit) = (Some(2), None);
            let expected = CanonicalizerError::RecipeInvalid {
                instance,
                step,
                limit,
            };
            assert_eq!(error, expected);
            let text =
                format!("canonicalizer.recipe_invalid: a recipe{named} is invalid at step 2");
            assert_eq!(error.to_string(), text);
        }
    }

    /// DK2-006, draft-12 §9.1: the numbers start at 1, and none occurs twice.
    #[test]
    fn api_607_a_number_twice_and_the_number_0() {
        let (two, one) = (value(2, None), value(1, None));
        let error = refused(1, &[two.clone(), two, one.clone()]);
        assert_breaks(&error, "mi-m-tag", 2, VALUE);
        let error = refused(0, &[one, value(0, None)]);
        assert_breaks(&error, "mi-m-tag", 2, VALUE);
    }

    /// SAF-002: more values than `message_instance_count`.
    #[test]
    fn api_608_too_many_values() {
        let limits = Limits {
            message_instance_count: 2,
            ..Limits::default()
        };
        let mut instances = values(&[None, None]);
        assert_eq!(within(1, &instances, &limits), Ok(()));
        instances.push(value(3, None));
        let error = within(1, &instances, &limits).unwrap_err();
        let text = "canonicalizer.instance_invalid: the list of Message-Instance values broke \
                    the rule mi-field at offset 0, because of the limit message_instance_count";
        assert_eq!(error.to_string(), text);
    }

    /// SAF-002: a recipe that reaches a limit.
    #[test]
    fn api_609_a_recipe_past_a_limit() {
        let recipe = r#"{"b":[{"c":[1,1]},{"c":[2,2]}]}"#;
        for (steps, size, depth, limit) in [
            (1, 64, 16, Limit::RecipeStepCount),
            (2, 8, 16, Limit::RecipeSize),
            (2, 64, 1, Limit::RecipeDepth),
        ] {
            let limits = Limits {
                recipe_step_count: steps,
                recipe_size: size,
                recipe_depth: depth,
                ..Limits::default()
            };
            let expected = CanonicalizerError::RecipeInvalid {
                instance: Some(2),
                step: None,
                limit: Some(limit),
            };
            let instances = values(&[None, Some(recipe)]);
            assert_eq!(within(1, &instances, &limits), Err(expected));
        }
    }

    /// PAR-001, DK2-006: the rule, the offset and the input of each way a value breaks.
    #[test]
    fn api_612_values_that_do_not_parse() {
        for (field, rule, offset) in [
            ("m=1; h", "tag-spec", 6),
            ("m=1; H=sha256:AAAA:BBBB", "uppercase_name", 5),
            ("m=x; h=sha256:AAAA:BBBB", "mi-m-tag", 2),
            ("m=1; h=sha256", "hash-set", 13),
            ("m=1", "mi-h-tag", 3),
            ("m=1; r=!; h=sha256:AAAA:BBBB", "base64string", 7),
        ] {
            assert_breaks(&refused(1, &[field.into()]), rule, offset, VALUE);
        }
        // `r=` starts after the 27 octets of `m=2; h=sha256:AAAA:BBBB; r=`.
        let header = r#"{"h":{"subject":[{"c":[2,1]}]}}"#;
        for (json, rule, offset, input) in [
            ("{", "JSON-text", 1, JSON),
            (" [1]", "object", 1, JSON),
            ("{}", "no_recipe", 27, VALUE),
            (header, "recipe_step", 27, VALUE),
        ] {
            let error = refused(1, &values(&[None, Some(json)]));
            assert_breaks(&error, rule, offset, input);
        }
    }
}
