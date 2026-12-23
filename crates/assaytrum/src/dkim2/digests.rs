//! The digests of the version that each Message-Instance describes (draft-12 §6.1, §6.2,
//! §14.7): the versions are built from the highest `m=` down, each header set from the one above
//! by the header recipes of the instance above it (§5.1), and each body hash comes from the body
//! as it arrived (DK2-006).

use super::bodies::{Bodies, BodyHashes};
use super::fields::set::Fields;
use super::hashes::{Computed, InstanceHashes, Version};
use super::header_sets::HeaderSet;
use super::recipe::{BrokenStep, Recipe, Recipes};
use super::versions::Rejected;
use crate::crypto::{Digest, HashAlgorithm, HashState};
use crate::header::section::HeaderLine;
use crate::trace::wide;

/// The header section as received and its lines.
pub(crate) type Section<'a> = (&'a [u8], &'a [HeaderLine]);

/// The hashes of each Message-Instance of `fields`, read from the header section `raw`, split
/// into `lines`, whose body of each version `bodies` holds, from the highest `m=` down. A version
/// below a null body recipe has its header hashes alone, since nobody can rebuild its body
/// (draft-12 §5.2, §13). `None` when `fields` don't come from `raw`.
pub(crate) fn instance_hashes<'f>(
    (raw, lines): Section<'_>,
    fields: &'f Fields,
    bodies: &Bodies,
) -> Option<Vec<InstanceHashes<'f>>> {
    // The header set of the next version down, until a version isn't built.
    let mut set = Some(HeaderSet::current(raw, lines)?);
    let mut hashes = Vec::with_capacity(fields.instance_order.len());
    // §14.2 numbers the instances from 1 in the order of `instance_order`.
    for (place, at) in fields.instance_order.iter().enumerate().rev() {
        let number = place.checked_add(1)?;
        let instance = &fields.instances.get(*at)?.field;
        let body = bodies.versions.get(place).copied().flatten();
        let version = match set.take() {
            // `earlier` gives no header set below a recipe that went past the end, so a version
            // with a header set and no body is below a null body recipe.
            Some(current) => {
                let computed = computed(&current, (raw, lines), body)?;
                let recipes = instance.recipes.as_ref();
                let (below, broken) = earlier(current.clone(), (number, recipes), bodies.rejected);
                set = below;
                Version::Built {
                    computed: Box::new(computed),
                    header: current,
                    broken,
                }
            }
            None => Version::NotBuilt,
        };
        hashes.push(InstanceHashes {
            number,
            at: *at,
            version,
        });
    }
    Some(hashes)
}

/// The header set of the version below the Message-Instance numbered `number` with `recipes`, whose
/// header recipes rebuild it from `set`, or the `c` step past the end that stops it: the first in
/// the order of the trace, the header recipes in the order of `h`, then the body recipe, which
/// `rejected` names when the body stopped there.
pub(crate) fn earlier<'f>(
    set: HeaderSet<'f>,
    (number, recipes): (usize, Option<&'f Recipes>),
    rejected: Option<Rejected>,
) -> (Option<HeaderSet<'f>>, Option<BrokenStep>) {
    // §9.2: no version comes before m=1.
    if number < 2 {
        return (None, None);
    }
    let header = match recipes {
        Some(Recipes {
            header: Some(recipes),
            ..
        }) => set.earlier(recipes),
        // §5.1: no `h` means no change to the header fields.
        Some(Recipes { header: None, .. }) | None => Ok(set),
    };
    match (header, rejected) {
        (Err(step), _) => (None, Some(step)),
        (Ok(_), Some(Rejected { instance, step })) if instance == wide(number) => {
            let recipe = Recipe::Body;
            (None, Some(BrokenStep { recipe, step }))
        }
        (Ok(below), Some(_) | None) => (Some(below), None),
    }
}

/// The hashes of the version whose header set is `set`, from the header section `raw`, split into
/// `lines`, and whose body hashes are `body`, if they are known. `None` when a field lies outside
/// `raw`.
pub(crate) fn computed(
    set: &HeaderSet<'_>,
    (raw, lines): Section<'_>,
    body: Option<BodyHashes>,
) -> Option<Computed> {
    let mut input = Vec::new();
    if !set.hash_input(raw, lines, &mut input) {
        return None;
    }
    Some(Computed {
        sha256: digest(HashAlgorithm::Sha256, &input),
        sha512: digest(HashAlgorithm::Sha512, &input),
        body,
    })
}

/// The `algorithm` digest of `input`.
fn digest(algorithm: HashAlgorithm, input: &[u8]) -> Digest {
    let mut state = HashState::new(algorithm);
    state.update(input);
    state.finish()
}

#[cfg(test)]
mod tests {
    use super::instance_hashes;
    use crate::crypto::HashAlgorithm;
    use crate::dkim2::bodies::{BodyHashes, Reading};
    use crate::dkim2::fields::set::Fields;
    use crate::dkim2::hashes::tests::hash;
    use crate::dkim2::hashes::{Computed, InstanceHashes, Version};
    use crate::dkim2::header_sets::tests::current_input;
    use crate::dkim2::recipe::{BrokenStep, Recipe};
    use crate::dkim2::versions::tests::section;
    use crate::header::section::split;

    /// The header fields above the DKIM2 fields of DV2-065.
    const HEAD: &str = "From: a@void.test\r\nSubject: New\r\n";

    /// What one Message-Instance holds: `m=`, and for a built version its hashes and its broken
    /// step.
    type Outline = (usize, Option<(Computed, Option<BrokenStep>)>);

    /// The outline of the digests that `recipes` give for the current body `body`.
    fn outline(recipes: &[Option<&str>], body: &str) -> Vec<Outline> {
        let (raw, fields) = section(HEAD, recipes);
        let built = built(&raw, &fields, body);
        let mut outline = Vec::new();
        for hashes in built {
            let version = match hashes.version {
                Version::Built {
                    computed, broken, ..
                } => Some((*computed, broken)),
                Version::NotBuilt => None,
            };
            outline.push((hashes.number, version));
        }
        outline
    }

    /// The hashes of each Message-Instance of `fields`, read from `raw`, for the body `body`.
    fn built<'f>(raw: &str, fields: &'f Fields, body: &str) -> Vec<InstanceHashes<'f>> {
        let mut reading = Reading::new(fields, None);
        reading.body(body.as_bytes());
        let bodies = reading.finish();
        let bytes = raw.as_bytes();
        instance_hashes((bytes, split(bytes).lines()), fields, &bodies).unwrap()
    }

    /// The digests of the header section `head`, above the DKIM2 fields, and of the canonical
    /// body `body`.
    fn computed(head: &str, body: &str) -> Computed {
        let (raw, _) = section(head, &[None]);
        let input = current_input(&raw);
        let body = body.as_bytes();
        Computed {
            sha256: hash(HashAlgorithm::Sha256, &input),
            sha512: hash(HashAlgorithm::Sha512, &input),
            body: Some(BodyHashes {
                sha256: hash(HashAlgorithm::Sha256, body),
                sha512: hash(HashAlgorithm::Sha512, body),
                octets: u64::try_from(body.len()).unwrap(),
            }),
        }
    }

    /// DV2-065, DK2-006, DK2-007, HCN-005, ADR 0096, draft-12 §5.1, §6.2, §9.2, §14.7: the
    /// digests of each version, and the step that stops the versions below it.
    #[test]
    fn dv2_065_the_digests_of_each_version() {
        let body = "A\r\nB\r\n";
        let both = Some(r#"{"h":{"subject":[{"d":["Old"]}]},"b":[{"c":[1,1]}]}"#);
        let now = computed(HEAD, body);
        let old = computed("From: a@void.test\r\nSubject: Old\r\n", "A\r\n");
        let expected = vec![
            (3, Some((now, None))),
            (2, Some((old, None))),
            (1, Some((old, None))),
        ];
        assert_eq!(outline(&[None, None, both], body), expected);
        let header = Some(r#"{"h":{"subject":[{"c":[2,2]}]}}"#);
        let at_header = BrokenStep {
            recipe: Recipe::Header(0),
            step: 0,
        };
        let expected = vec![(3, Some((now, Some(at_header)))), (2, None), (1, None)];
        assert_eq!(outline(&[None, None, header], body), expected);
        let past = Some(r#"{"b":[{"c":[5,5]}]}"#);
        let at_body = BrokenStep {
            recipe: Recipe::Body,
            step: 0,
        };
        let expected = vec![
            (3, Some((now, None))),
            (2, Some((now, Some(at_body)))),
            (1, None),
        ];
        assert_eq!(outline(&[None, past, None], body), expected);
        let broken = Some(r#"{"h":{"subject":[{"c":[2,2]}]},"b":[{"c":[5,5]}]}"#);
        let expected = vec![(3, Some((now, Some(at_header)))), (2, None), (1, None)];
        assert_eq!(outline(&[None, None, broken], body), expected);
        let first = outline(&[header, None, None], body);
        assert_eq!(first.last(), Some(&(1, Some((now, None)))));
    }

    /// DV2-073, DK2-006, DK2-007, draft-12 §5.2, §13: the versions below a null body recipe have
    /// the hashes of their header fields and no body, and no body recipe below it runs.
    #[test]
    fn dv2_073_the_versions_below_a_null_body_recipe() {
        let null = Some(r#"{"h":{"subject":[{"d":["Old"]}]},"b":null}"#);
        let past = Some(r#"{"h":{"subject":[]},"b":[{"c":[5,5]}]}"#);
        let versions = [
            computed(HEAD, "A\r\nB\r\n"),
            Computed {
                body: None,
                ..computed("From: a@void.test\r\nSubject: Old\r\n", "")
            },
            Computed {
                body: None,
                ..computed("From: a@void.test\r\n", "")
            },
        ];
        let mut expected = Vec::new();
        for (number, version) in [3, 2, 1].into_iter().zip(versions) {
            expected.push((number, Some((version, None))));
        }
        assert_eq!(outline(&[None, past, null], "A\r\nB\r\n"), expected);
    }
}
