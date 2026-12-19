//! The digests of the version that each Message-Instance describes (draft-09 §6.1, §6.2,
//! §14.7): the versions are built from the highest `m=` down, each header set from the one above
//! by the header recipes of the instance above it (§5.1), and each body hash comes from the body
//! as it arrived (DK2-006).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use super::bodies::{Bodies, BodyHashes};
use super::fields::instance::MessageInstance;
use super::fields::set::Fields;
use super::hashes::{Computed, Digests, InstanceHashes, Version};
use super::header_sets::HeaderSet;
use super::recipe::{BrokenStep, Recipe, Recipes};
use super::versions::Rejected;
use crate::crypto::{Digest, HashAlgorithm, HashState};
use crate::header::section::HeaderLine;
use crate::trace::wide;

/// The header section as received and its lines.
type Section<'a> = (&'a [u8], &'a [HeaderLine]);

/// The hashes of each Message-Instance of `fields`, read from the header section `raw`, split
/// into `lines`, whose body of each version `bodies` holds, from the highest `m=` down. `None`
/// when `fields` don't come from `raw`.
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
        let version = match (set.take(), body) {
            (Some(current), Some(body)) => {
                let computed = computed(&current, (raw, lines), body)?;
                let (below, broken) = earlier(current.clone(), (number, instance), bodies.rejected);
                set = below;
                Version::Built {
                    computed: Box::new(computed),
                    header: current,
                    octets: body.octets,
                    broken,
                }
            }
            (None, _) | (Some(_), None) => Version::NotBuilt,
        };
        hashes.push(InstanceHashes {
            number,
            at: *at,
            version,
        });
    }
    Some(hashes)
}

/// The header set of the version below Message-Instance `instance`, numbered `number`, which its
/// header recipes rebuild from `set`, or the `c` step past the end that stops it: the first in
/// the order of the trace, the header recipes in the order of `h`, then the body recipe, which
/// `rejected` names when the body stopped there.
fn earlier<'f>(
    set: HeaderSet<'f>,
    (number, instance): (usize, &'f MessageInstance),
    rejected: Option<Rejected>,
) -> (Option<HeaderSet<'f>>, Option<BrokenStep>) {
    // §9.2: no version comes before m=1.
    if number < 2 {
        return (None, None);
    }
    let header = match &instance.recipes {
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

/// The digests of the version whose header set is `set`, from the header section `raw`, split
/// into `lines`, and whose body hashes are `body`. `None` when a field lies outside `raw`.
fn computed(set: &HeaderSet<'_>, (raw, lines): Section<'_>, body: BodyHashes) -> Option<Computed> {
    let mut input = Vec::new();
    if !set.hash_input(raw, lines, &mut input) {
        return None;
    }
    Some(Computed {
        sha256: Digests {
            header: digest(HashAlgorithm::Sha256, &input),
            body: body.sha256,
        },
        sha512: Digests {
            header: digest(HashAlgorithm::Sha512, &input),
            body: body.sha512,
        },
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
    use crate::dkim2::bodies::Reading;
    use crate::dkim2::fields::set::Fields;
    use crate::dkim2::hashes::tests::hash;
    use crate::dkim2::hashes::{Computed, Digests, InstanceHashes, Version};
    use crate::dkim2::header_hash::hash_input;
    use crate::dkim2::recipe::{BrokenStep, Recipe};
    use crate::dkim2::versions::tests::section;
    use crate::header::section::split;

    /// The header fields above the DKIM2 fields of DV2-065.
    const HEAD: &str = "From: a@void.test\r\nSubject: New\r\n";

    /// What one Message-Instance holds: `m=`, and for a built version its digests, its octets
    /// and its broken step.
    type Outline = (usize, Option<(Computed, u64, Option<BrokenStep>)>);

    /// The outline of the digests that `recipes` give for the current body `body`.
    fn outline(recipes: &[Option<&str>], body: &str) -> Vec<Outline> {
        let (raw, fields) = section(HEAD, recipes);
        let built = built(&raw, &fields, body);
        let mut outline = Vec::new();
        for hashes in built {
            let version = match hashes.version {
                Version::Built {
                    computed,
                    octets,
                    broken,
                    ..
                } => Some((*computed, octets, broken)),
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
        instance_hashes((bytes, &split(bytes).lines), fields, &bodies).unwrap()
    }

    /// The digests of the header section `head`, above the DKIM2 fields, and of the canonical
    /// body `body`.
    fn computed(head: &str, body: &str) -> Computed {
        let (raw, _) = section(head, &[None]);
        let bytes = raw.as_bytes();
        let mut input = Vec::new();
        hash_input(bytes, &split(bytes).lines, &mut input).unwrap();
        let body = body.as_bytes();
        Computed {
            sha256: digests(HashAlgorithm::Sha256, &input, body),
            sha512: digests(HashAlgorithm::Sha512, &input, body),
        }
    }

    /// The `algorithm` digests of the header hash input `header` and the canonical body `body`.
    fn digests(algorithm: HashAlgorithm, header: &[u8], body: &[u8]) -> Digests {
        Digests {
            header: hash(algorithm, header),
            body: hash(algorithm, body),
        }
    }

    /// DV2-065, DK2-006, DK2-007, HCN-005, ADR 0096, draft-09 §5.1, §6.2, §9.2, §14.7: the
    /// digests of each version, and the step that stops the versions below it.
    #[test]
    fn dv2_065_the_digests_of_each_version() {
        let body = "A\r\nB\r\n";
        let both = Some(r#"{"h":{"subject":[{"d":["Old"]}]},"b":[{"c":[1,1]}]}"#);
        let now = computed(HEAD, body);
        let old = computed("From: a@void.test\r\nSubject: Old\r\n", "A\r\n");
        let expected = vec![
            (3, Some((now, 6, None))),
            (2, Some((old, 3, None))),
            (1, Some((old, 3, None))),
        ];
        assert_eq!(outline(&[None, None, both], body), expected);
        let header = Some(r#"{"h":{"subject":[{"c":[2,2]}]}}"#);
        let at_header = BrokenStep {
            recipe: Recipe::Header(0),
            step: 0,
        };
        let expected = vec![(3, Some((now, 6, Some(at_header)))), (2, None), (1, None)];
        assert_eq!(outline(&[None, None, header], body), expected);
        let past = Some(r#"{"b":[{"c":[5,5]}]}"#);
        let at_body = BrokenStep {
            recipe: Recipe::Body,
            step: 0,
        };
        let expected = vec![
            (3, Some((now, 6, None))),
            (2, Some((now, 6, Some(at_body)))),
            (1, None),
        ];
        assert_eq!(outline(&[None, past, None], body), expected);
        let broken = Some(r#"{"h":{"subject":[{"c":[2,2]}]},"b":[{"c":[5,5]}]}"#);
        let expected = vec![(3, Some((now, 6, Some(at_header)))), (2, None), (1, None)];
        assert_eq!(outline(&[None, None, broken], body), expected);
        let first = outline(&[header, None, None], body);
        assert_eq!(first.last(), Some(&(1, Some((now, 6, None)))));
    }
}
