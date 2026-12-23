//! The null body recipes of a message, each with the signing domain for the change (draft-12
//! §11.2, §13, ADR 0120).

use super::Dkim2NullRecipe;
use super::fields::set::Fields;
use super::recipe::{Body, Recipes};
use crate::address::Domain;
use crate::dkim2::codes::FROM_SENDER;
use crate::tags::number::Number;

/// The null body recipes of `fields` in ascending order of `m=`, each with the signature for the
/// change: the lowest `i=` whose `m=` is at least that of the Message-Instance (draft-12 §11.2).
/// `None` when no signature covers one, which the check of the fields rules out, so an evaluation
/// that can't name every null body recipe gives no result.
pub(crate) fn null_recipes(fields: &Fields) -> Option<Vec<Dkim2NullRecipe>> {
    let mut found = Vec::new();
    for &at in &fields.instance_order {
        let instance = &fields.instances.get(at)?.field;
        let Some(Recipes {
            body: Some(Body::Null),
            ..
        }) = &instance.recipes
        else {
            continue;
        };
        let covering = fields.covering(instance.number.value)?;
        let signature = &fields.signatures.get(covering)?.field;
        let (Number::Finite(instance), Number::Finite(sequence)) =
            (instance.number.value, signature.sequence.value)
        else {
            return None;
        };
        // draft-12 §10.8: `d=` holds no comment and no white space, so its labels are the name as
        // written.
        let written = &signature.domain.value;
        let (Ok(domain) | Err((domain, _))) =
            Domain::new(written, &String::from_utf8_lossy(written), FROM_SENDER);
        found.push(Dkim2NullRecipe {
            instance,
            signature: sequence,
            domain,
        });
    }
    Some(found)
}

/// The text of LOCALPASS, which names each of `recipes`. The draft has no string for the state
/// (ADR 0117, ADR 0120).
pub(crate) fn localpass_text(recipes: &[Dkim2NullRecipe]) -> String {
    let mut parts = Vec::with_capacity(recipes.len());
    for recipe in recipes {
        let domain = String::from_utf8_lossy(&recipe.domain.written.bytes);
        let instance = recipe.instance;
        parts.push(format!(
            "Message-Instance m={instance} has a null recipe from d={domain}"
        ));
    }
    format!("LOCALPASS: {}", parts.join(", "))
}

#[cfg(test)]
mod tests {
    use super::null_recipes;
    use crate::Limits;
    use crate::dkim2::fields::set::tests::{instance, null_instance, section, signature};
    use crate::dkim2::fields::set::{numbered, pick};
    use crate::header::section::split;

    /// The `m=`, the `i=`, and `d=` as written and in lookup form, of each null body recipe that
    /// `fields` hold.
    fn named(fields: &[String]) -> Vec<(u64, u64, String, Option<String>)> {
        let raw = section(fields);
        let bytes = raw.as_bytes();
        let fields = numbered(pick(bytes, &split(bytes)), &Limits::default()).unwrap();
        let mut named = Vec::new();
        for recipe in null_recipes(&fields).unwrap() {
            let written = String::from_utf8(recipe.domain.written.bytes).unwrap();
            let lookup = recipe.domain.lookup;
            named.push((recipe.instance, recipe.signature, written, lookup));
        }
        named
    }

    /// DV2-075, DK2-007, DK2-013, ADS-002, ADR 0120, draft-12 §11.2, §13: each null body recipe
    /// has the domain of the lowest `i=` that covers it, `m=1` included.
    #[test]
    fn dv2_075_each_null_body_recipe() {
        let fields = [
            null_instance("4"),
            instance("3"),
            null_instance("2"),
            null_instance("1"),
            signature("4", "4"),
            signature("3", "3").replace("void.test", "two.test"),
            signature("2", "3").replace("void.test", "ONE.test"),
            signature("1", "1"),
        ];
        let mut expected = Vec::new();
        for (number, sequence, domain) in
            [(1, 1, "void.test"), (2, 2, "ONE.test"), (4, 4, "void.test")]
        {
            let lookup = Some(domain.to_owned());
            expected.push((number, sequence, domain.to_owned(), lookup));
        }
        assert_eq!(named(&fields), expected);
        assert_eq!(named(&[instance("1"), signature("1", "1")]), []);
    }
}
