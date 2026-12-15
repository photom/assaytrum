//! The From check of draft-09 §11 and §14.8: the versions whose From fields the check reads, and
//! the DKIM2-Signature that each version is checked against (ADR 0091).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use super::fields::set::Fields;
use crate::tags::groups::OneOrMore;
use crate::tags::number::Number;
use crate::trace::wide;

/// A version whose From fields the From check reads, with the signature it's checked against
/// (draft-09 §11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Relevant {
    /// The version, from 1: version `k` is the message that Message-Instance `m=k` describes.
    pub(crate) version: usize,
    /// The signature, a place in [`Fields::signatures`].
    pub(crate) at: usize,
}

/// The versions whose From fields the From check reads, in ascending order, each with the
/// signature that it's checked against (draft-09 §11, §14.8, ADR 0091). `from` holds the From
/// fields of each version, version `k` at place `k-1`: each field in the form of §6.2, from the
/// bottom up.
///
/// The version that the `m=` of `i=1` names is checked against `i=1`. A later version `k` whose
/// From fields differ from those of version `k-1`, in number, in order or in form, is checked
/// against the lowest `i=` whose `m=` is `k` or more.
///
/// Gives `None` when `from` doesn't hold one version for each Message-Instance field, when the
/// `m=` of `i=1` names none of them, or when a changed version finds no signature. The fields
/// check keeps each `m=` from 1 to the count of Message-Instance fields and puts the highest at
/// the count (draft-09 §10.2, §12.1), so for fields that passed it, only a `from` of another
/// length gives `None`.
pub(crate) fn relevant(fields: &Fields, from: &[Vec<Vec<u8>>]) -> Option<OneOrMore<Relevant>> {
    if from.len() != fields.instances.len() {
        return None;
    }
    // The signatures in ascending order of `i=`, each with its `m=`.
    let mut signed = Vec::with_capacity(fields.signature_order.len());
    for &at in &fields.signature_order {
        let placed = fields.signatures.get(at)?;
        signed.push((at, placed.field.instance.value));
    }
    let &(first, instance) = signed.first()?;
    let first_version = named(instance, from.len())?;
    let mut relevant = OneOrMore {
        first: Relevant {
            version: first_version,
            at: first,
        },
        rest: Vec::new(),
    };
    // draft-09 §11: a version whose From fields differ from those before had them changed by
    // the system that added its Message-Instance. Version `k` stands at place `k-1`, and
    // `version` is 2 or more here.
    for version in first_version + 1..=from.len() {
        if from.get(version - 2) == from.get(version - 1) {
            continue;
        }
        let at = lowest(&signed, version)?;
        relevant.rest.push(Relevant { version, at });
    }
    Some(relevant)
}

/// The version that the `m=` `instance` names, when it is one of the `count` versions from 1.
fn named(instance: Number, count: usize) -> Option<usize> {
    let Number::Finite(instance) = instance else {
        return None;
    };
    let version = usize::try_from(instance).ok()?;
    (1..=count).contains(&version).then_some(version)
}

/// The place of the lowest `i=` among `signed`, in ascending order of `i=` with each `m=`, whose
/// `m=` is `version` or more.
fn lowest(signed: &[(usize, Number)], version: usize) -> Option<usize> {
    let version = Number::Finite(wide(version));
    for &(at, instance) in signed {
        if instance >= version {
            return Some(at);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::relevant;
    use crate::Limits;
    use crate::dkim2::fields::set::{Fields, read};
    use crate::dkim2::header_sets::HeaderSet;
    use crate::dkim2::recipe::Step;
    use crate::header::section::split;
    use crate::tags::number::Number;

    /// A `d` step with `values`.
    fn given(values: &[&str]) -> Vec<Step> {
        let mut lines = Vec::new();
        for value in values {
            lines.push(value.as_bytes().to_vec());
        }
        vec![Step::Lines(lines)]
    }

    /// A `c` step from `start` to `end`.
    fn copy(start: u64, end: u64) -> Vec<Step> {
        let (start, end) = (Number::Finite(start), Number::Finite(end));
        vec![Step::Copy { start, end }]
    }

    /// A header section with a From field for each value of `from`, from the top, the
    /// Message-Instance fields `m=1` to `m=<instances>`, and a DKIM2-Signature field for each
    /// `i=` and `m=` of `signatures`.
    fn header(from: &[&str], instances: usize, signatures: &[(u64, u64)]) -> String {
        let mut raw = String::new();
        for value in from {
            raw.push_str(&format!("From:{value}\r\n"));
        }
        for number in (1..=instances).rev() {
            raw.push_str(&format!(
                "Message-Instance: m={number}; h=sha256:AAAA:BBBB\r\n"
            ));
        }
        for (sequence, instance) in signatures.iter().rev() {
            raw.push_str(&format!(
                "DKIM2-Signature: i={sequence}; m={instance}; t=1700000000; \
                 s=one:rsa-sha256:AAAA; d=void.test; mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg==\r\n"
            ));
        }
        raw
    }

    /// The From fields of each version, from version 1, and the DKIM2 fields of a header section
    /// with `from` and `signatures`. `recipes` holds the recipe for `from` of each
    /// Message-Instance from `m=2`, or `None` for none.
    fn versions(
        from: &[&str],
        signatures: &[(u64, u64)],
        recipes: &[Option<Vec<Step>>],
    ) -> (Vec<Vec<Vec<u8>>>, Fields) {
        let raw = header(from, recipes.len() + 1, signatures);
        let bytes = raw.as_bytes();
        let section = split(bytes);
        let fields = read(bytes, &section, &Limits::default()).unwrap().unwrap();
        let mut built = Vec::new();
        for recipe in recipes {
            match recipe {
                Some(steps) => built.push(vec![(String::from("from"), steps.clone())]),
                None => built.push(Vec::new()),
            }
        }
        // The current header section is the highest version, and the recipes of `m=k` rebuild
        // version `k-1`, from `m=2` down to version 1.
        let mut set = HeaderSet::current(bytes, &section.lines).unwrap();
        let mut versions = vec![set.relaxed(b"from", bytes, &section.lines).unwrap()];
        for recipe in built.iter().rev() {
            set = set.earlier(recipe).unwrap();
            versions.push(set.relaxed(b"from", bytes, &section.lines).unwrap());
        }
        versions.reverse();
        (versions, fields)
    }

    /// The versions that the From check reads, each with the `i=` of its signature, for the
    /// header section and recipes of [`versions`].
    fn picked(
        from: &[&str],
        signatures: &[(u64, u64)],
        recipes: &[Option<Vec<Step>>],
    ) -> Vec<(usize, u64)> {
        let (versions, fields) = versions(from, signatures, recipes);
        let mut picked = Vec::new();
        for found in &relevant(&fields, &versions).unwrap() {
            let signature = &fields.signatures[found.at].field.sequence.value;
            let Number::Finite(sequence) = *signature else {
                panic!("i= is finite");
            };
            picked.push((found.version, sequence));
        }
        picked
    }

    /// The signatures `i=1` with `m=1` and `i=2` with `m=2`.
    const TWO: &[(u64, u64)] = &[(1, 1), (2, 2)];

    /// DV2-031, DK2-012, draft-09 §11, §14.8: the version `i=1` signed, and a later change.
    #[test]
    fn dv2_031_a_change_of_the_from_field() {
        let unchanged = picked(&[" a@news.void.test"], TWO, &[None]);
        assert_eq!(unchanged, [(1, 1)]);
        let munged = given(&[" a@news.void.test"]);
        let changed = picked(&[" list@lists.void.test"], TWO, &[Some(munged)]);
        assert_eq!(changed, [(1, 1), (2, 2)]);
    }

    /// DV2-032, draft-09 §5.1, §6.2, §11: a recipe that rebuilds the same field changes nothing.
    #[test]
    fn dv2_032_a_recipe_without_a_change() {
        let folded = &["\r\n a@news.void.test "];
        let same = given(&[" a@news.void.test"]);
        assert_eq!(picked(folded, TWO, &[Some(same)]), [(1, 1)]);
        assert_eq!(picked(folded, TWO, &[Some(copy(1, 1))]), [(1, 1)]);
    }

    /// DV2-033, draft-09 §6.2, §11: a change of the display name alone.
    #[test]
    fn dv2_033_the_display_name_alone() {
        let renamed = &[" Alice via List <a@news.void.test>"];
        let before = given(&[" Alice <a@news.void.test>"]);
        assert_eq!(picked(renamed, TWO, &[Some(before)]), [(1, 1), (2, 2)]);
    }

    /// DV2-034, draft-09 §5.1, §6.2: a field that one version lacks, and fields in another order.
    #[test]
    fn dv2_034_presence_and_order() {
        let added = picked(&[" a@news.void.test"], TWO, &[Some(Vec::new())]);
        assert_eq!(added, [(1, 1), (2, 2)]);
        let both = &[" a@news.void.test", " b@news.void.test"];
        let swapped = given(&[" a@news.void.test", " b@news.void.test"]);
        assert_eq!(picked(both, TWO, &[Some(swapped)]), [(1, 1), (2, 2)]);
    }

    /// DV2-035, draft-09 §11, §12.1: the lowest `i=` whose `m=` is the version or more.
    #[test]
    fn dv2_035_the_signature_of_each_version() {
        let three = &[(1, 1), (2, 1), (3, 3)];
        let recipes = [
            Some(given(&[" a@news.void.test"])),
            Some(given(&[" b@news.void.test"])),
        ];
        let picked_three = picked(&[" c@news.void.test"], three, &recipes);
        assert_eq!(picked_three, [(1, 1), (2, 3), (3, 3)]);
        let before = [Some(given(&[" a@news.void.test"]))];
        let first_later = picked(&[" b@news.void.test"], &[(1, 2), (2, 2)], &before);
        assert_eq!(first_later, [(2, 1)]);
        let (versions, fields) = versions(&[" c@news.void.test"], three, &recipes);
        assert_eq!(relevant(&fields, versions.get(1..).unwrap()), None);
    }
}
