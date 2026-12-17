//! The trace steps of draft-09 §14.7: a `dkim2.hash_set` for each hash-set of a Message-Instance
//! (TRC-002, DK2-010).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use core::ops::Range;

use super::codes::{Dkim2Code, SLOT, count, keyword, sender_data, step};
use super::fields::instance::MessageInstance;
use super::fields::set::Fields;
use super::hashes::{
    Computed, Failed, InstanceHashes, SetHashes, Version, combine_instances, compare, named,
    set_hashes,
};
use crate::Value;
use crate::tags::groups::HashValues;
use crate::trace::recorder::Recorder;
use crate::trace::wide;

/// The child of `dkim2.verify` that `dkim2.hashes` is.
const HASHES: u64 = 5;

/// The cites of `dkim2.hashes`.
const HASHES_CITES: [&str; 2] = [
    "draft-ietf-dkim-dkim2-spec-09 §13",
    "draft-ietf-dkim-dkim2-spec-09 §14.7",
];

/// The cite of `dkim2.hash_set` and `dkim2.instance`.
const SET_CITES: [&str; 1] = ["draft-ietf-dkim-dkim2-spec-09 §14.7"];

/// The cites of a `dkim2.instance` whose recipe step went past the end (ADR 0096).
const RECIPE_CITES: [&str; 2] = [
    "draft-ietf-dkim-dkim2-spec-09 §14.7",
    "draft-ietf-dkim-dkim2-spec-09 §14.2",
];

/// The child number before the first hash-set: children 1 and 2 of `dkim2.instance` are its
/// header hash and its body hash.
const BEFORE_SETS: u64 = 2;

/// A Message-Instance field and what it reads to.
type Instance<'a> = (&'a [u8], &'a MessageInstance);

/// Records `dkim2.hashes` for `instances`, the Message-Instance fields of `fields`, read from the
/// header section `raw`, in any order, with a `dkim2.instance` and its hash-sets for each. The
/// instances combine as `hash-all`, and the highest `m=` with the combined state decides
/// (ADR 0096). `deciding` says whether every check before the hashes passed.
pub(crate) fn record_hashes(
    recorder: &mut Recorder,
    deciding: bool,
    (raw, fields): (&[u8], &Fields),
    instances: &[InstanceHashes],
) {
    if !recorder.records() {
        return;
    }
    let (mut places, mut checks) = (Vec::new(), Vec::new());
    for hashes in instances {
        // Valid fields hold the instance, and its value lies in the header section.
        if let Some(placed) = fields.instances.get(hashes.at)
            && let Some(field) = raw.get(placed.value.clone())
        {
            places.push((hashes, (field, &placed.field)));
            checks.push(hashes.check(field, &placed.field));
        }
    }
    let combined = combine_instances(&checks);
    let mut params = Vec::new();
    for ((hashes, place), check) in places.iter().zip(&checks) {
        let names = matches!(&combined, Err(failed) if failed.at == hashes.at);
        if names {
            params.push(("instance", count(hashes.number)));
        }
        let result = check.result.as_ref();
        record_instance(recorder, (*place, deciding && names), hashes, result);
    }
    // A result that isn't PASS decides once every check before the hashes passed, even when the
    // hashes finished before the signatures (draft-09 §14.1).
    let (outcome, decided) = match &combined {
        Ok(()) => ("passed", false),
        Err(failed) => (failed_outcome(&failed.failed), deciding),
    };
    let (position, code) = ([SLOT, HASHES], &Dkim2Code::Hashes);
    let cites = &HASHES_CITES;
    let step = step(&position, code, Some(outcome), &params, cites, decided);
    recorder.record(&step);
}

/// Records the `dkim2.instance` of `hashes`, read to `place`, whose check gives `result`, and a
/// `dkim2.hash_set` for each of its hash-sets when its version was built. `decided` says
/// whether it decides the hashes.
fn record_instance(
    recorder: &mut Recorder,
    (place, decided): (Instance<'_>, bool),
    hashes: &InstanceHashes,
    result: Option<&Result<(), Failed>>,
) {
    let position = [SLOT, HASHES, wide(hashes.number)];
    if let Version::Built { computed, .. } = &hashes.version {
        record_hash_sets(recorder, (&position, decided), place, computed);
    }
    let (field, instance) = place;
    let mut params = Vec::new();
    if let Some(digits) = instance.number.digits(field) {
        params.push(("number", Value::Number(digits.to_owned())));
    }
    let mut cites: &[&str] = &SET_CITES;
    let outcome = match result {
        None => "skipped",
        Some(Ok(())) => "passed",
        Some(Err(failed)) => {
            if let Some(set) = named_set(instance, failed) {
                params.push(("set", Value::Count(set)));
            }
            if let Some(text) = failed.draft_text(field, instance) {
                params.push(("draft_text", sender_data(text.as_bytes())));
            }
            if matches!(failed, Failed::Recipe { .. }) {
                cites = &RECIPE_CITES;
            }
            failed_outcome(failed)
        }
    };
    let code = &Dkim2Code::Instance;
    let step = step(&position, code, Some(outcome), &params, cites, decided);
    recorder.record(&step);
}

/// The child number of the hash-set of `instance` that `failed` names, or `None` for a result
/// that names no set (ADR 0088, ADR 0096).
fn named_set(instance: &MessageInstance, failed: &Failed) -> Option<u64> {
    let name = failed.hash_name()?;
    let mut child = BEFORE_SETS;
    for sets in &instance.hashes {
        for set in sets {
            child += 1;
            // A hash-name's range is its place in the field, so it names one set.
            if set.algorithm == *name {
                return Some(child);
            }
        }
    }
    None
}

/// The outcome of a step for `failed`. Hashes give no TEMPERROR (draft-09 §14.7).
fn failed_outcome(failed: &Failed) -> &'static str {
    match failed.fails() {
        true => "fail",
        false => "permerror",
    }
}

/// Records a `dkim2.hash_set` for each hash-set of `instance`, read from `field` and compared
/// with `computed`, the digests of its version, as children of its `dkim2.instance` at
/// `position`, which `deciding` says is on the decided path or not. The sets that the
/// instance's own result names decide (ADR 0088).
pub(crate) fn record_hash_sets(
    recorder: &mut Recorder,
    (position, deciding): (&[u64], bool),
    (field, instance): Instance<'_>,
    computed: &Computed,
) {
    if !recorder.records() {
        return;
    }
    let combined = compare(field, instance, computed);
    let (mut group, mut child) = (0, BEFORE_SETS);
    for sets in &instance.hashes {
        group += 1;
        let named = named(field, sets, computed);
        for set in sets {
            child += 1;
            let decided = deciding && decides(&combined, set, named.as_ref());
            let position = [position, &[child]].concat();
            let set = (group, set, computed);
            record_set(recorder, (&position, decided), (field, instance), set);
        }
    }
}

/// Whether `set` decides `combined`, the result of its instance's hash-sets (ADR 0088): the set
/// that the result names, or, when every group fails, the set that names the result of its
/// group, whose hash-name is `named`.
fn decides(combined: &Result<(), Failed>, set: &HashValues, named: Option<&Range<usize>>) -> bool {
    match combined {
        Ok(()) => false,
        Err(Failed::NoGroupPassed) => named == Some(&set.algorithm),
        Err(failed) => failed.hash_name() == Some(&set.algorithm),
    }
}

/// Records the `dkim2.hash_set` at `position` for `set`, a hash-set of `instance` in `group`,
/// compared with `computed`.
fn record_set(
    recorder: &mut Recorder,
    (position, decided): (&[u64], bool),
    (field, instance): Instance<'_>,
    (group, set, computed): (u64, &HashValues, &Computed),
) {
    let mut params = vec![("group", Value::Count(group))];
    if let Some(name) = field.get(set.algorithm.clone()) {
        params.push(("algorithm", sender_data(name)));
    }
    let hashes = set_hashes(field, set, computed);
    if let SetHashes::Compared { header, body } = hashes {
        params.push(("header", keyword(matched(header))));
        params.push(("body", keyword(matched(body))));
    }
    let outcome = match hashes.result(&set.algorithm) {
        Ok(()) => "passed",
        Err(failed) => {
            if let Some(text) = failed.draft_text(field, instance) {
                params.push(("draft_text", sender_data(text.as_bytes())));
            }
            failed_outcome(&failed)
        }
    };
    let code = &Dkim2Code::HashSet;
    let step = step(position, code, Some(outcome), &params, &SET_CITES, decided);
    recorder.record(&step);
}

/// The keyword for a hash that matches the computed one, or not.
fn matched(same: bool) -> &'static str {
    match same {
        true => "match",
        false => "mismatch",
    }
}

#[cfg(test)]
mod tests {
    use super::{record_hash_sets, record_hashes};
    use crate::crypto::HashAlgorithm;
    use crate::dkim2::codes::{Dkim2Code, step};
    use crate::dkim2::field_steps::tests::{Events, at, events, has};
    use crate::dkim2::fields::instance::read;
    use crate::dkim2::fields::set::{self, Fields};
    use crate::dkim2::hashes::tests::{bad_body, bad_header, both, good};
    use crate::dkim2::hashes::{InstanceHashes, Version};
    use crate::header::section::split;
    use crate::trace::recorder::Recorder;
    use crate::{Level, Limits};

    /// The positions of the `dkim2.instance` and of its first two hash-sets.
    const INSTANCE: [u64; 3] = [4, 5, 1];
    const FIRST: [u64; 4] = [4, 5, 1, 3];
    const SECOND: [u64; 4] = [4, 5, 1, 4];

    /// The code of the step.
    const HASH_SET: &str = "dkim2.hash_set";

    /// The steps that recording the hash-sets of `m=1; h=<hashes>`, compared with [`both`],
    /// gives at `level`, with the instance on the decided path or not. At the summary level,
    /// stand-ins for the steps above the sets are on the path.
    fn steps(hashes: &str, (level, deciding): (Level, bool)) -> Events {
        let field = format!("m=1; h={hashes}");
        let instance = read(field.as_bytes(), &Limits::default()).unwrap();
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let place = (field.as_bytes(), &instance);
        record_hash_sets(&mut recorder, (&INSTANCE, deciding), place, &both());
        if level == Level::Summary {
            for (end, decided) in [(1, false), (2, true), (3, deciding)] {
                let above = step(&INSTANCE[..end], &Dkim2Code::Key, None, &[], &[], decided);
                recorder.record(&above);
            }
        }
        events(&mut recorder)
    }

    /// The steps of [`steps`] at the full level, with the instance on the decided path.
    fn full(hashes: &str) -> Events {
        steps(hashes, (Level::Full, true))
    }

    /// The positions below the instance that [`steps`] gives at the summary level.
    fn below(hashes: &str, deciding: bool) -> Vec<Vec<u64>> {
        let mut positions = Vec::new();
        for (position, _) in steps(hashes, (Level::Summary, deciding)) {
            if position.len() > INSTANCE.len() {
                positions.push(position);
            }
        }
        positions
    }

    /// The parameters of a hash-set in `group` with `algorithm`, then the members `more`.
    fn set(group: u64, algorithm: &str, more: &str) -> String {
        let algorithm = format!(r#""algorithm":{{"text":"{algorithm}","from":["sender"]}}"#);
        format!(r#"{{"group":{group},{algorithm}{more}}}"#)
    }

    /// The members `header` and `body`.
    fn compared(header: &str, body: &str) -> String {
        format!(r#","header":"{header}","body":"{body}""#)
    }

    /// The member `draft_text` with `<state>: Message-Instance m=1 <problem>`.
    fn text(state: &str, problem: &str) -> String {
        text_at("1", state, problem)
    }

    /// The member `draft_text` with `<state>: Message-Instance m=<number> <problem>`.
    fn text_at(number: &str, state: &str, problem: &str) -> String {
        let text = format!("{state}: Message-Instance m={number} {problem}");
        format!(r#","draft_text":{{"text":"{text}","from":["sender"]}}"#)
    }

    /// DK2-010, draft-09 §14.7, ADR 0088: each hash-set with its group, hash-name and the
    /// hashes it compared, and its own string (STEP-217).
    #[test]
    fn step_217_the_hash_sets() {
        let (sha256, sha512) = (HashAlgorithm::Sha256, HashAlgorithm::Sha512);
        let (good256, good512) = (good("sha256", sha256), good("sha512", sha512));
        let events = full(&format!("{good256},{good512}"));
        let matched = compared("match", "match");
        let (first, second) = (set(1, "sha256", &matched), set(1, "sha512", &matched));
        has(&events, &FIRST, (HASH_SET, "passed"), &first);
        has(&events, &SECOND, (HASH_SET, "passed"), &second);
        let events = full(&format!("{good256},{}", bad_body("sha512", sha512)));
        let body = text("FAIL", "body hash sha512 mismatch");
        let more = format!("{}{body}", compared("match", "mismatch"));
        let failed = set(1, "sha512", &more);
        has(&events, &SECOND, (HASH_SET, "fail"), &failed);
        let events = full(&format!("{}|{good512}", bad_header("sha256", sha256)));
        let header = text("FAIL", "header hash sha256 mismatch");
        let more = format!("{}{header}", compared("mismatch", "match"));
        let failed = set(1, "sha256", &more);
        has(&events, &FIRST, (HASH_SET, "fail"), &failed);
        let second = set(2, "sha512", &matched);
        has(&events, &SECOND, (HASH_SET, "passed"), &second);
        let events = full(&good("sha1", sha256));
        let unknown = set(1, "sha1", &text("PERMERROR", "algorithm sha1 unknown"));
        has(&events, &FIRST, (HASH_SET, "permerror"), &unknown);
    }

    /// TRC-004, draft-09 §14.7, ADR 0088: at the summary level, the set that the instance's
    /// result names, or the set that names each group's result when every group fails, and no
    /// set below an instance that passes or is off the path (STEP-218).
    #[test]
    fn step_218_the_decided_path() {
        let (sha256, sha512) = (HashAlgorithm::Sha256, HashAlgorithm::Sha512);
        let (good256, good512) = (good("sha256", sha256), good("sha512", sha512));
        let (bad256, bad512) = (bad_body("sha256", sha256), bad_body("sha512", sha512));
        let (sha1, sha3) = (good("sha1", sha256), good("sha3", sha256));
        let one = format!("{good256},{bad512}");
        assert_eq!(below(&one, true), vec![SECOND.to_vec()]);
        let two = vec![FIRST.to_vec(), SECOND.to_vec()];
        assert_eq!(below(&format!("{bad256}|{bad512}"), true), two);
        assert_eq!(below(&format!("{bad256}|{sha1}"), true), two);
        assert_eq!(below(&format!("{sha1}|{sha3}"), true), vec![FIRST.to_vec()]);
        assert!(below(&format!("{good256},{good512}"), true).is_empty());
        assert!(below(&one, false).is_empty());
    }

    /// The positions of `dkim2.hashes` and of the instance `m=2`.
    const HASHES: [u64; 2] = [4, 5];
    const HIGHEST: [u64; 3] = [4, 5, 2];

    /// The codes of the steps.
    const HASHES_CODE: &str = "dkim2.hashes";
    const INSTANCE_CODE: &str = "dkim2.instance";

    /// The `c` step past the end of STEP-220, and the end of its string in a JSON text.
    const PAST_END: &str = r#"{"c":[3,9]}"#;
    const PAST_END_TEXT: &str = r#"recipe {\"c\":[3,9]} is invalid"#;

    /// The cites of an instance whose recipe step went past the end.
    const RECIPE_CITES: &str = concat!(
        r#""cite":["draft-ietf-dkim-dkim2-spec-09 §14.7","#,
        r#""draft-ietf-dkim-dkim2-spec-09 §14.2"]"#
    );

    /// The header section with the Message-Instance `m=2`, whose `h=` is `highest`, above
    /// `m=1`, whose `h=` is `lowest`, and a DKIM2-Signature with `m=2`, and its DKIM2 fields.
    fn two(lowest: &str, highest: &str) -> (String, Fields) {
        let signature = concat!(
            "i=1; m=2; t=1700000000; s=a:ed25519-sha256:AAAA; d=void.test; ",
            "mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg=="
        );
        let raw = format!(
            "Message-Instance: m=2; h={highest}\r\n\
             Message-Instance: m=1; h={lowest}\r\n\
             DKIM2-Signature: {signature}\r\n"
        );
        let bytes = raw.as_bytes();
        let fields = set::read(bytes, &split(bytes), &Limits::default())
            .unwrap()
            .unwrap();
        (raw, fields)
    }

    /// A version that was built, with the digests of [`both`] and `broken`, a `c` step past
    /// the end, if any.
    fn built(broken: Option<String>) -> Version {
        let computed = Box::new(both());
        Version::Built { computed, broken }
    }

    /// The steps that recording `m=1` with the `h=` value `lowest` and `m=2` with `highest`,
    /// whose versions are `below` and `above`, gives at `level`, with every check before the
    /// hashes passed or not. The instances are handed over in the order of the header section,
    /// `m=2` first. At the summary level, a stand-in for the top step is at `[4]`.
    fn hashes(
        (lowest, highest): (&str, &str),
        (below, above): (Version, Version),
        (level, deciding): (Level, bool),
    ) -> Events {
        let (raw, fields) = two(lowest, highest);
        let (low, high) = (fields.instance_order[0], fields.instance_order[1]);
        let instances = [
            InstanceHashes {
                number: 2,
                at: high,
                version: above,
            },
            InstanceHashes {
                number: 1,
                at: low,
                version: below,
            },
        ];
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let section = (raw.as_bytes(), &fields);
        record_hashes(&mut recorder, deciding, section, &instances);
        if level == Level::Summary {
            recorder.record(&step(&[4], &Dkim2Code::Key, None, &[], &[], false));
        }
        events(&mut recorder)
    }

    /// The steps of [`hashes`] at the full level, with both versions built and every check
    /// before the hashes passed.
    fn pair(lowest: &str, highest: &str) -> Events {
        let versions = (built(None), built(None));
        hashes((lowest, highest), versions, (Level::Full, true))
    }

    /// The positions below `[4]` that [`hashes`] gives at the summary level.
    fn path(values: (&str, &str), versions: (Version, Version), deciding: bool) -> Vec<Vec<u64>> {
        let mut positions = Vec::new();
        for (position, _) in hashes(values, versions, (Level::Summary, deciding)) {
            if position.len() > 1 {
                positions.push(position);
            }
        }
        positions
    }

    /// The parameters of an instance step with `number`, then the members `more`.
    fn instance(number: &str, more: &str) -> String {
        format!(r#"{{"number":"{number}"{more}}}"#)
    }

    /// DK2-010, draft-09 §14.7, ADR 0096: each Message-Instance by `m=`, and the instance that
    /// decides (STEP-219).
    #[test]
    fn step_219_the_instances() {
        let sha256 = HashAlgorithm::Sha256;
        let (matching, differing) = (good("sha256", sha256), bad_body("sha256", sha256));
        let events = pair(&differing, &matching);
        let body = text("FAIL", "body hash sha256 mismatch");
        let failed = instance("1", &format!(r#","set":3{body}"#));
        has(&events, &INSTANCE, (INSTANCE_CODE, "fail"), &failed);
        has(&events, &FIRST, (HASH_SET, "fail"), &bad_set());
        let passed = instance("2", "");
        has(&events, &HIGHEST, (INSTANCE_CODE, "passed"), &passed);
        has(&events, &HASHES, (HASHES_CODE, "fail"), r#"{"instance":1}"#);
        let events = pair(&matching, &matching);
        has(&events, &HASHES, (HASHES_CODE, "passed"), "{}");
    }

    /// The parameters of the `sha256` hash-set of STEP-219 with another body hash.
    fn bad_set() -> String {
        let body = text("FAIL", "body hash sha256 mismatch");
        let more = format!("{}{body}", compared("match", "mismatch"));
        set(1, "sha256", &more)
    }

    /// DK2-007, DK2-010, draft-09 §14.2, §14.7, ADR 0096: the highest `m=` with the combined
    /// state decides, FAIL outranks PERMERROR, and a recipe step past the end gives its holder
    /// PERMERROR and leaves the instances below it out (STEP-220).
    #[test]
    fn step_220_the_highest_instance_decides() {
        let sha256 = HashAlgorithm::Sha256;
        let (body, header) = (bad_body("sha256", sha256), bad_header("sha256", sha256));
        let events = pair(&body, &header);
        has(&events, &HASHES, (HASHES_CODE, "fail"), r#"{"instance":2}"#);
        let events = pair(&body, &good("sha1", sha256));
        has(&events, &HASHES, (HASHES_CODE, "fail"), r#"{"instance":1}"#);
        let unknown = text_at("2", "PERMERROR", "algorithm sha1 unknown");
        let permanent = instance("2", &format!(r#","set":3{unknown}"#));
        has(&events, &HIGHEST, (INSTANCE_CODE, "permerror"), &permanent);
        let matching = good("sha256", sha256);
        let versions = (Version::NotBuilt, built(Some(PAST_END.to_owned())));
        let events = hashes((&matching, &matching), versions, (Level::Full, true));
        let recipe = instance("2", &text_at("2", "PERMERROR", PAST_END_TEXT));
        has(&events, &HIGHEST, (INSTANCE_CODE, "permerror"), &recipe);
        assert!(at(&events, &HIGHEST).unwrap().contains(RECIPE_CITES));
        let skipped = instance("1", "");
        has(&events, &INSTANCE, (INSTANCE_CODE, "skipped"), &skipped);
        for (position, _) in &events {
            assert!(!(position.starts_with(&INSTANCE) && position.len() > INSTANCE.len()));
        }
        let highest = r#"{"instance":2}"#;
        has(&events, &HASHES, (HASHES_CODE, "permerror"), highest);
    }

    /// TRC-004, draft-09 §14.1, ADR 0096: at the summary level, the hashes, the instance that
    /// decided and the sets its result names, once every check before the hashes passed
    /// (STEP-221).
    #[test]
    fn step_221_the_decided_path() {
        let sha256 = HashAlgorithm::Sha256;
        let (matching, differing) = (good("sha256", sha256), bad_body("sha256", sha256));
        let failing = (differing.as_str(), matching.as_str());
        let decided = vec![HASHES.to_vec(), INSTANCE.to_vec(), FIRST.to_vec()];
        assert_eq!(path(failing, (built(None), built(None)), true), decided);
        assert!(path(failing, (built(None), built(None)), false).is_empty());
        let passing = (matching.as_str(), matching.as_str());
        let broken = (Version::NotBuilt, built(Some(PAST_END.to_owned())));
        let holder = vec![HASHES.to_vec(), HIGHEST.to_vec()];
        assert_eq!(path(passing, broken, true), holder);
        assert!(path(passing, (built(None), built(None)), true).is_empty());
    }
}
