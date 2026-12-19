//! The signature verification calculation of draft-09 §14.6: each DKIM2-Signature, by ascending
//! `i=`, checked over its signing input with the keys that the answers to the key questions give
//! (§14.5).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use super::fields::set::Fields;
use super::key::Key;
use super::keys::{KeyFailure, key, key_name};
use super::questions::Answers;
use super::signatures::{Checked, SetError, SetResult, SignatureSets, algorithm, check_set};
use super::signing_input::signature_input;
use crate::Limits;
use crate::dns::codes::Lookup;
use crate::header::section::split;
use crate::tags::groups::{OneOrMore, SignatureValue};

/// The key of one sig-set, for its `dkim2.key` step.
pub(crate) struct SetKey<'a> {
    /// The key name as the evaluation asked it, and the answer to its question. `None` when the
    /// name has no lookup form, which asks nothing (ADR 0089).
    pub(crate) asked: Option<(&'a str, &'a Lookup<'a>)>,
    /// The key, or why there is none.
    pub(crate) key: Result<Key, KeyFailure>,
}

/// One DKIM2-Signature, checked.
pub(crate) struct Verified<'a> {
    /// Its sig-sets with their intermediate results.
    pub(crate) sets: SignatureSets,
    /// The key of each sig-set, in the order of `s=`: `None` for a set whose sig-name names no
    /// algorithm, which needs no key.
    pub(crate) keys: Vec<Option<SetKey<'a>>>,
}

/// Checks each DKIM2-Signature of `fields`, read from the header section `raw`, by ascending
/// `i=`, over its signing input (HCN-007) with the keys of `answers` (§14.5, §14.6), under
/// `limits`. `None`, and nothing checked, when an answer is missing or `fields` don't come from
/// `raw`.
pub(crate) fn verify<'a>(
    raw: &[u8],
    fields: &Fields,
    answers: &Answers<'a>,
    limits: &Limits,
) -> Option<Vec<Verified<'a>>> {
    let lines = split(raw).lines;
    let mut verified = Vec::new();
    for (place, at) in fields.signature_order.iter().enumerate() {
        let input = signature_input(raw, &lines, fields, *at)?;
        let signature = Signature {
            number: place.checked_add(1)?,
            at: *at,
            input: &input,
        };
        verified.push(signature.verify(raw, fields, answers, limits)?);
    }
    Some(verified)
}

/// One DKIM2-Signature to check: its `i=`, which valid fields number from 1 by ascending order
/// (§14.2), its place in `Fields::signatures`, and its signing input.
struct Signature<'s> {
    /// `i=`.
    number: usize,
    /// The place of the field in `Fields::signatures`.
    at: usize,
    /// The signing input.
    input: &'s [u8],
}

impl Signature<'_> {
    /// Checks each sig-set of the signature, a field of `fields` read from `raw`, with the keys
    /// of `answers`, under `limits`, in the order of `s=`.
    fn verify<'a>(
        &self,
        raw: &[u8],
        fields: &Fields,
        answers: &Answers<'a>,
        limits: &Limits,
    ) -> Option<Verified<'a>> {
        let placed = fields.signatures.get(self.at)?;
        let field = raw.get(placed.value.clone())?;
        let signer = Signer {
            field,
            domain: &placed.field.domain.value,
            input: self.input,
        };
        let mut keys = Vec::new();
        let groups = &placed.field.signatures;
        let first = signer.group(&groups.first, answers, limits, &mut keys)?;
        let mut rest = Vec::new();
        for sets in &groups.rest {
            rest.push(signer.group(sets, answers, limits, &mut keys)?);
        }
        let sets = SignatureSets {
            number: self.number,
            at: self.at,
            sets: OneOrMore { first, rest },
        };
        Some(Verified { sets, keys })
    }
}

/// What the sig-sets of one DKIM2-Signature share: the field's value, which their ranges count
/// in, `d=`, and the signing input.
struct Signer<'s> {
    /// The value of the field.
    field: &'s [u8],
    /// `d=`, which each key name ends with.
    domain: &'s [u8],
    /// The signing input.
    input: &'s [u8],
}

impl Signer<'_> {
    /// Checks the sig-sets of a group, `sets`, in order, and adds the key of each to `keys`.
    fn group<'a>(
        &self,
        sets: &OneOrMore<SignatureValue>,
        answers: &Answers<'a>,
        limits: &Limits,
        keys: &mut Vec<Option<SetKey<'a>>>,
    ) -> Option<OneOrMore<Checked>> {
        let first = self.set(&sets.first, answers, limits, keys)?;
        let mut rest = Vec::new();
        for set in &sets.rest {
            rest.push(self.set(set, answers, limits, keys)?);
        }
        Some(OneOrMore { first, rest })
    }

    /// Checks the sig-set `set` with the key that `answers` give for its key name, and adds the
    /// key to `keys`. A sig-name that names no algorithm gets PERMERROR without a key (§14.6
    /// step 4).
    fn set<'a>(
        &self,
        set: &SignatureValue,
        answers: &Answers<'a>,
        limits: &Limits,
        keys: &mut Vec<Option<SetKey<'a>>>,
    ) -> Option<Checked> {
        let Some(algorithm) = algorithm(self.field, set) else {
            keys.push(None);
            return Some(checked(set, SetResult::Error(SetError::Unknown)));
        };
        let selector = self.field.get(set.selector.clone())?;
        let (asked, key) = match key_name(selector, self.domain) {
            // ADR 0089: a key name with no lookup form asks nothing, and its key does not exist.
            None => (None, Err(KeyFailure::NoLookupForm)),
            Some(name) => {
                let (name, lookup) = answers.lookup(&name)?;
                (Some((name, lookup)), key(lookup, algorithm))
            }
        };
        let result = check_set(algorithm, &key, self.input, &set.signature, limits);
        keys.push(Some(SetKey { asked, key }));
        Some(checked(set, result))
    }
}

/// The sig-set `set` with its intermediate result `result`.
fn checked(set: &SignatureValue, result: SetResult) -> Checked {
    Checked {
        selector: set.selector.clone(),
        algorithm: set.algorithm.clone(),
        result,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{SetKey, Verified, verify};
    use crate::Limits;
    use crate::base64;
    use crate::crypto::{ed25519, sha256};
    use crate::dkim2::fields::set::{Fields, read};
    use crate::dkim2::key::Problem;
    use crate::dkim2::keys::KeyFailure;
    use crate::dkim2::questions::asked;
    use crate::dkim2::signatures::{SetError, SetResult};
    use crate::dkim2::signing_input::signature_input;
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};
    use crate::header::section::split;

    /// The seeds of the Ed25519 keys of `one` and `two`.
    pub(crate) const ONE: [u8; 32] = [1; 32];
    pub(crate) const TWO: [u8; 32] = [2; 32];

    /// A DKIM2-Signature field of `void.test` with `i=` `sequence` and `s=` `sets`, whose chain
    /// of custody holds for MAIL FROM `<>` and RCPT TO `<b@void.test>`.
    pub(crate) fn field(sequence: &str, sets: &str) -> String {
        let custody = "mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg==";
        let tags = format!("i={sequence}; m=1; t=1700000000; s={sets}; d=void.test; {custody}");
        format!("DKIM2-Signature: {tags}\r\n")
    }

    /// `raw` with each placeholder of `signers`, the value of a sig-set of the signature at a
    /// place of the fields, replaced by the base64 of the Ed25519 signature that the key of a
    /// seed makes over its signing input, or over other data. The signers come by ascending
    /// `i=`, so each signs the values below it.
    pub(crate) fn signed(raw: &str, signers: &[(&str, usize, [u8; 32], bool)]) -> String {
        let mut raw = raw.to_owned();
        for (placeholder, at, seed, over_input) in signers {
            let bytes = raw.as_bytes();
            let fields = read(bytes, &split(bytes), &Limits::default())
                .unwrap()
                .unwrap();
            let input = signature_input(bytes, &split(bytes).lines, &fields, *at).unwrap();
            let data = match over_input {
                true => input,
                false => b"other".to_vec(),
            };
            let signature = ed25519::SecretKey::from_bytes(seed).sign(&sha256(&data));
            let mut value = Vec::new();
            base64::encode(&signature, &mut value);
            raw = raw.replace(placeholder, &String::from_utf8(value).unwrap());
        }
        raw
    }

    /// The answer that holds the key record of the Ed25519 key of `seed`.
    pub(crate) fn record(seed: [u8; 32]) -> Answer {
        let public = ed25519::SecretKey::from_bytes(&seed)
            .public_key()
            .to_bytes();
        let mut key = b"k=ed25519; p=".to_vec();
        base64::encode(&public, &mut key);
        Answer::Records(vec![Record::Txt(vec![key])])
    }

    /// What a set's key gave: the key name that it asked, if any, and whether a key was found.
    type Keyed = Option<(Option<String>, bool)>;

    /// The results of the sets of `verified`, each with what its key gave, or `None` for a set
    /// that needs no key.
    fn outcome(verified: &Verified<'_>) -> Vec<(SetResult, Keyed)> {
        let mut outcome = Vec::new();
        let mut keys = verified.keys.iter();
        for sets in &verified.sets.sets {
            for set in sets {
                outcome.push((set.result.clone(), keyed(keys.next().unwrap())));
            }
        }
        assert!(keys.next().is_none());
        outcome
    }

    /// What `key`, the key of a set, gave.
    fn keyed(key: &Option<SetKey<'_>>) -> Keyed {
        let key = key.as_ref()?;
        let asked = match key.asked {
            Some((name, _)) => Some(name.to_owned()),
            None => None,
        };
        Some((asked, key.key.is_ok()))
    }

    /// DV2-062, DK2-009, DK2-010, DNS-007, HCN-007, ADR 0089, draft-09 §14.5 and §14.6: the
    /// signatures, checked with the keys of the answers that the check hands over.
    #[test]
    fn dv2_062_the_signatures_with_the_answers() {
        let (section, fields) = message();
        let raw = section.as_bytes();
        let questions = asked(raw, &fields);
        let names = ["one", "two", "four"];
        let mut expected_names = Vec::new();
        for name in names {
            expected_names.push(format!("{name}._domainkey.void.test"));
        }
        assert_eq!(questions.open(), expected_names);
        let records = answers();
        let lookups = [
            Lookup::Answer(&records[0]),
            Lookup::Answer(&records[1]),
            Lookup::Answer(&records[2]),
        ];
        let answers = questions.answers(&lookups);
        let verified = verify(raw, &fields, &answers, &Limits::default()).unwrap();
        let one = Some((Some(expected_names[0].clone()), true));
        let unknown = SetResult::Error(SetError::Unknown);
        assert_eq!(
            outcome(&verified[0]),
            [(SetResult::Pass, one.clone()), (unknown, None)]
        );
        let missing = SetResult::Error(SetError::Key(KeyFailure::Records(Problem::Missing)));
        let no_form = SetResult::Error(SetError::Key(KeyFailure::NoLookupForm));
        let expected = [
            (SetResult::Pass, one),
            (
                SetResult::Incorrect,
                Some((Some(expected_names[1].clone()), true)),
            ),
            (missing, Some((Some(expected_names[2].clone()), false))),
            (no_form, Some((None, false))),
        ];
        assert_eq!(outcome(&verified[1]), expected);
        assert_eq!((verified[0].sets.number, verified[1].sets.number), (1, 2));
        let fewer = questions.answers(&lookups[..2]);
        assert!(verify(raw, &fields, &fewer, &Limits::default()).is_none());
    }

    /// The signed header section of DV2-062 and its DKIM2 fields: `i=1` with `one` and `three`,
    /// and `i=2` with the groups `ONE,two`, `four` and a selector of 64 octets.
    pub(crate) fn message() -> (String, Fields) {
        let long = "a".repeat(64);
        let top = format!(
            "ONE:ed25519-sha256:S3S3,two:ed25519-sha256:S4S4|four:ed25519-sha256:S5S5|\
             {long}:ed25519-sha256:S6S6"
        );
        let below = "one:ed25519-sha256:S1S1,three:x-unknown:S2S2";
        let unsigned = format!(
            "Message-Instance: m=1; h=sha256:EEEE:FFFF\r\n{}{}",
            field("2", &top),
            field("1", below),
        );
        let signers = [
            ("S1S1", 1, ONE, true),
            ("S3S3", 0, ONE, true),
            ("S4S4", 0, TWO, false),
        ];
        let section = signed(&unsigned, &signers);
        let raw = section.as_bytes();
        let fields = read(raw, &split(raw), &Limits::default()).unwrap().unwrap();
        (section, fields)
    }

    /// The answers of DV2-062: the key records of `one` and `two`, and no records for `four`.
    pub(crate) fn answers() -> [Answer; 3] {
        [record(ONE), record(TWO), Answer::NoRecords]
    }
}
