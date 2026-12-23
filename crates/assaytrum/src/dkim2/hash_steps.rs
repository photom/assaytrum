//! The trace steps of draft-12 §14.7: a `dkim2.hash_set` for each hash-set of a Message-Instance
//! (TRC-002, DK2-010).

use core::ops::Range;
use std::collections::BTreeMap;

use super::body_steps::record_body_hash;
use super::codes::{Dkim2Code, FROM_SENDER, SLOT, count, keyword, sender_data, step};
use super::fields::instance::MessageInstance;
use super::fields::set::Fields;
use super::hashes::{
    Computed, Failed, InstanceFailed, InstanceHashes, SetHashes, Version, combine_instances,
    compare, named, set_hashes,
};
use super::header_steps::record_header_hash;
use super::rebuild::Note;
use super::recipe::Recipe;
use super::recipe_steps::record_recipes;
use crate::canonical::places::BodyFacts;
use crate::header::section::HeaderLine;
use crate::tags::groups::HashValues;
use crate::tags::number::Number;
use crate::trace::recorder::Recorder;
use crate::trace::wide;
use crate::{Parties, Value};

/// The child of `dkim2.verify` that `dkim2.hashes` is.
const HASHES: u64 = 5;

/// The cites of `dkim2.hashes`.
const HASHES_CITES: [&str; 2] = [
    "draft-ietf-dkim-dkim2-spec-12 §13",
    "draft-ietf-dkim-dkim2-spec-12 §14.7",
];

/// The cite of `dkim2.hash_set` and `dkim2.instance`.
const SET_CITES: [&str; 1] = ["draft-ietf-dkim-dkim2-spec-12 §14.7"];

/// The cites of a `dkim2.instance` whose recipe step went past the end (ADR 0096).
const RECIPE_CITES: [&str; 2] = [
    "draft-ietf-dkim-dkim2-spec-12 §14.7",
    "draft-ietf-dkim-dkim2-spec-12 §14.2",
];

/// The child number before the first hash-set: children 1 and 2 of `dkim2.instance` are its
/// header hash and its body hash.
pub(super) const BEFORE_SETS: u64 = 2;

/// A Message-Instance field and what it reads to.
type Instance<'a> = (&'a [u8], &'a MessageInstance);

/// The version that a Message-Instance describes, and the result of its hashes.
type Checked<'a> = (&'a Version<'a>, Option<&'a Result<(), Failed>>);

/// The header section as received and its lines.
type Section<'a> = (&'a [u8], &'a [HeaderLine]);

/// What the steps of a Message-Instance read besides its field and its hashes.
pub(crate) struct Source<'a> {
    /// The header section, split into lines.
    pub(crate) section: Section<'a>,
    /// The facts of the body, if the instance describes the message itself.
    pub(crate) body: Option<&'a BodyFacts>,
    /// The chain's notes of the instance's body recipe, or `None` when no recipe of it ran.
    pub(crate) notes: Option<&'a [Note]>,
    /// Who gave the recipes that rebuilt the instance's version: the sender, or the signing caller
    /// for a revision.
    pub(crate) given: Parties,
}

/// Records `dkim2.hashes` for `instances`, the Message-Instance fields of `fields`, read from the
/// header section `raw`, split into `lines`, in any order, with a `dkim2.instance` and its
/// hash-sets for each. The instances combine as `hash-all`, and the highest `m=` with the
/// combined state decides (ADR 0096). `facts` describe the body as received, and `notes` are the
/// chain's notes of the body recipes, each with the `m=` that holds its recipe. `deciding` says
/// whether every check before the hashes passed.
pub(crate) fn record_hashes(
    recorder: &mut Recorder,
    deciding: bool,
    (raw, lines, fields): (&[u8], &[HeaderLine], &Fields),
    (instances, facts, notes): (&[InstanceHashes<'_>], &BodyFacts, &[(u64, Note)]),
) {
    if !recorder.records() {
        return;
    }
    let mut noted: BTreeMap<u64, Vec<Note>> = BTreeMap::new();
    for (number, note) in notes {
        noted.entry(*number).or_default().push(*note);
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
        // §14.2 makes `m=` run from 1 to the count of fields, so the highest instance describes
        // the body as received.
        let body = (hashes.number == fields.instances.len()).then_some(facts);
        let own = match noted.get(&wide(hashes.number)) {
            Some(own) => own.as_slice(),
            // The chain gave no note for the body recipe of this instance.
            None => &[],
        };
        // draft-12 §12.1: no instance describes the version before m=1, so its recipes rebuild
        // none that the check compares.
        let source = Source {
            section: (raw, lines),
            body,
            notes: (hashes.number >= 2).then_some(own),
            given: FROM_SENDER,
        };
        let position = [SLOT, HASHES, wide(hashes.number)];
        let place = (*place, (&hashes.version, check.result.as_ref()));
        record_instance(recorder, (&position, deciding && names), place, &source);
    }
    // A result that isn't PASS decides once every check before the hashes passed, even when the
    // hashes finished before the signatures (draft-12 §14.1).
    let (outcome, decided) = match &combined {
        Ok(()) => ("passed", false),
        Err(failed) => (failed_outcome(&failed.failed), deciding),
    };
    let (position, code) = ([SLOT, HASHES], &Dkim2Code::Hashes);
    let cites = &HASHES_CITES;
    let step = step(&position, code, Some(outcome), &params, cites, decided);
    recorder.record(&step);
}

/// Records at `position` the `dkim2.instance` read to `place`, whose `version` gives `result`, and,
/// when the version was built, its header hash, its body hash, a `dkim2.hash_set` for each of its
/// hash-sets, and its recipes if they ran, from `source`. `decided` says whether the instance
/// decides the hashes, or stops DKIM2 signing.
pub(crate) fn record_instance(
    recorder: &mut Recorder,
    (position, decided): (&[u64], bool),
    (place, (version, result)): (Instance<'_>, Checked<'_>),
    source: &Source<'_>,
) {
    if !recorder.records() {
        return;
    }
    let (field, instance) = place;
    if let Version::Built {
        computed,
        header,
        broken,
    } = version
    {
        let (header_differs, body_differs) = differing(place, computed);
        let header_hash = (position, decided && header_differs);
        let set = (header, source.given);
        record_header_hash(recorder, header_hash, source.section, set, computed);
        if let Some(hashes) = &computed.body {
            let body_hash = (position, decided && body_differs);
            record_body_hash(recorder, body_hash, hashes, source.body);
        }
        record_hash_sets(recorder, (position, decided), place, computed);
        if let (Some(notes), Some(recipes)) = (source.notes, &instance.recipes) {
            // Only the PERMERROR of a step past the end puts a recipe on the decided path
            // (ADR 0096).
            let decided = decided && matches!(result, Some(Err(Failed::Recipe { .. })));
            let recipes = (set_count(instance), recipes, source.given);
            // draft-12 §5.2: below a null body recipe, no body recipe has a body to read.
            let notes = computed.body.is_some().then_some(notes);
            record_recipes(recorder, (position, decided), recipes, (*broken, notes));
        }
    }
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
    let step = step(position, code, Some(outcome), &params, cites, decided);
    recorder.record(&step);
}

/// The position of the step that decides the hashes with `failed`, the failure of the instance
/// that decides them (ADR 0096), among the Message-Instance fields of `fields`: the deepest step
/// on the decided path whose outcome gives the state.
pub(crate) fn failed_step(fields: &Fields, failed: &InstanceFailed) -> Vec<u64> {
    let mut position = vec![SLOT, HASHES];
    // Valid fields hold the instance with a finite `m=` (draft-12 §14.2), so this returns only
    // past `dkim2.hashes`, which is on the decided path too.
    let Some(placed) = fields.instances.get(failed.at) else {
        return position;
    };
    let Number::Finite(number) = placed.field.number.value else {
        return position;
    };
    position.push(number);
    let instance = &placed.field;
    match &failed.failed {
        Failed::Recipe { step } => {
            if let Some(child) = recipe_child(instance, step.recipe) {
                position.push(child);
                position.push(wide(step.step).saturating_add(1));
            }
        }
        Failed::HeaderMismatch { .. }
        | Failed::BodyMismatch { .. }
        | Failed::NoGroupPassed
        | Failed::Unknown { .. } => {
            // A FAIL with more than one group names no set, and the instance holds its string.
            if let Some(child) = named_set(instance, &failed.failed) {
                position.push(child);
            }
        }
    }
    position
}

/// The child number of `recipe` of `instance`, after its hash-sets: the header recipes in the
/// order of `h`, then the body recipe, as `record_recipes` numbers them.
fn recipe_child(instance: &MessageInstance, recipe: Recipe) -> Option<u64> {
    let recipes = instance.recipes.as_ref()?;
    let headers = match &recipes.header {
        Some(header) => wide(header.len()),
        None => 0,
    };
    let after = match recipe {
        Recipe::Header(index) => wide(index).checked_add(1)?,
        Recipe::Body => headers.checked_add(1)?,
    };
    BEFORE_SETS
        .checked_add(set_count(instance))?
        .checked_add(after)
}

/// The count of hash-sets in the `h=` of `instance`.
fn set_count(instance: &MessageInstance) -> u64 {
    let mut sets = 0;
    for group in &instance.hashes {
        for _ in group {
            sets += 1;
        }
    }
    sets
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

/// The outcome of a step for `failed`. Hashes give no TEMPERROR (draft-12 §14.7).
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

/// Whether a set that decides the result of `instance`, read from `field` and compared with
/// `computed`, has a header hash that differs, and whether one has a matching header hash and a
/// body hash that differs: the hash steps that go on the decided path with the instance.
fn differing((field, instance): Instance<'_>, computed: &Computed) -> (bool, bool) {
    let combined = compare(field, instance, computed);
    let (mut header, mut body) = (false, false);
    for sets in &instance.hashes {
        let named = named(field, sets, computed);
        for set in sets {
            let SetHashes::Compared {
                header: matches, ..
            } = set_hashes(field, set, computed)
            else {
                continue;
            };
            // A set that decides has a hash that differs: the body hash if the header hash matches.
            if decides(&combined, set, named.as_ref()) {
                header |= !matches;
                body |= matches;
            }
        }
    }
    (header, body)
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
        if let Some(body) = body {
            params.push(("body", keyword(matched(body))));
        }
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
    use super::{failed_step, record_hash_sets, record_hashes};
    use crate::canonical::body::{BodyCanonicalizer, BodyMode};
    use crate::canonical::places::BodyFacts;
    use crate::crypto::HashAlgorithm;
    use crate::dkim2::codes::{Dkim2Code, step};
    use crate::dkim2::field_steps::tests::{Events, at, events, has, has_step, holds};
    use crate::dkim2::fields::instance::read;
    use crate::dkim2::fields::set::{Fields, numbered, pick};
    use crate::dkim2::hashes::tests::{bad_body, bad_header, body, both, good};
    use crate::dkim2::hashes::{Computed, Failed, InstanceFailed, InstanceHashes, Version};
    use crate::dkim2::header_sets::HeaderSet;
    use crate::dkim2::rebuild::Note;
    use crate::dkim2::recipe::{BrokenStep, Recipe};
    use crate::header::section::split;
    use crate::trace::recorder::Recorder;
    use crate::{Level, Limits, base64};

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
                let above = step(&INSTANCE[..end], &Dkim2Code::Tag, None, &[], &[], decided);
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

    /// DK2-010, draft-12 §14.7, ADR 0088: each hash-set with its group, hash-name and the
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

    /// TRC-004, draft-12 §14.7, ADR 0088: at the summary level, the set that the instance's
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

    /// The place of that step: the first of the body recipe.
    const BODY_STEP: BrokenStep = BrokenStep {
        recipe: Recipe::Body,
        step: 0,
    };

    /// `hashes`, then `r=` with the recipes `json`, as the value of `h=` in [`section`].
    fn with_recipes(hashes: &str, json: &str) -> String {
        let mut encoded = Vec::new();
        base64::encode(json.as_bytes(), &mut encoded);
        format!("{hashes}; r={}", String::from_utf8(encoded).unwrap())
    }

    /// `hashes`, then `r=` with the body recipe that holds only the step of [`PAST_END`].
    fn holding(hashes: &str) -> String {
        with_recipes(hashes, &format!(r#"{{"b":[{PAST_END}]}}"#))
    }

    /// The cites of an instance whose recipe step went past the end.
    const RECIPE_CITES: &str = concat!(
        r#""cite":["draft-ietf-dkim-dkim2-spec-12 §14.7","#,
        r#""draft-ietf-dkim-dkim2-spec-12 §14.2"]"#
    );

    /// The header section with the Message-Instance `m=2`, whose `h=` is `highest`, above
    /// `m=1`, whose `h=` is `lowest`, and a DKIM2-Signature with `m=2`.
    fn section(lowest: &str, highest: &str) -> String {
        let signature = concat!(
            "i=1; m=2; t=1700000000; s=a:ed25519-sha256:AAAA; d=void.test; ",
            "mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg=="
        );
        format!(
            "Message-Instance: m=2; h={highest}\r\n\
             Message-Instance: m=1; h={lowest}\r\n\
             DKIM2-Signature: {signature}\r\n"
        )
    }

    /// The header section of [`section`] and its DKIM2 fields.
    fn two(lowest: &str, highest: &str) -> (String, Fields) {
        let raw = section(lowest, highest);
        let bytes = raw.as_bytes();
        let fields = numbered(pick(bytes, &split(bytes)), &Limits::default()).unwrap();
        (raw, fields)
    }

    /// A version that was built, with the hashes of [`both`], `octets` canonical octets and
    /// `broken`, a `c` step past the end, if any. Its header set depends only on the field names
    /// of [`section`], which are the same for any `h=` and `r=`.
    fn built(octets: u64, broken: Option<BrokenStep>) -> Version<'static> {
        let raw = section("", "");
        let section = split(raw.as_bytes());
        let lines = section.lines();
        let header = HeaderSet::current(raw.as_bytes(), lines).unwrap();
        let computed = Computed {
            body: Some(body(octets)),
            ..both()
        };
        Version::Built {
            computed: Box::new(computed),
            header,
            broken,
        }
    }

    /// The facts of the body as received, `A`, CRLF, CRLF, which ends with one empty line.
    fn facts() -> BodyFacts {
        let mut canonicalizer = BodyCanonicalizer::with_place_count(BodyMode::Simple, None, 16);
        let mut output = [0_u8; 64];
        assert_eq!(canonicalizer.update(b"A\r\n\r\n", &mut output).read, 5);
        let mut tail = canonicalizer.finish();
        while !tail.drain(&mut output).complete {}
        tail.facts().unwrap().clone()
    }

    /// The steps that recording `m=1` with the `h=` value `lowest` and `m=2` with `highest`,
    /// whose versions are `below` and `above`, gives at `level`, with every check before the
    /// hashes passed or not. The instances are handed over in the order of the header section,
    /// `m=2` first. At the summary level, a stand-in for the top step is at `[4]`.
    fn hashes(
        values: (&str, &str),
        versions: (Version<'static>, Version<'static>),
        mode: (Level, bool),
    ) -> Events {
        noted(values, versions, mode, &[])
    }

    /// The steps of [`hashes`], with `notes`, the chain's notes of the body recipes.
    fn noted(
        (lowest, highest): (&str, &str),
        (below, above): (Version<'static>, Version<'static>),
        (level, deciding): (Level, bool),
        notes: &[(u64, Note)],
    ) -> Events {
        let (raw, fields) = two(lowest, highest);
        let section = split(raw.as_bytes());
        let lines = section.lines();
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
        let section = (raw.as_bytes(), lines, &fields);
        let body = (&instances[..], &facts(), notes);
        record_hashes(&mut recorder, deciding, section, body);
        if level == Level::Summary {
            recorder.record(&step(&[4], &Dkim2Code::Tag, None, &[], &[], false));
        }
        events(&mut recorder)
    }

    /// The steps of [`hashes`] at the full level, with both versions built and every check
    /// before the hashes passed.
    fn pair(lowest: &str, highest: &str) -> Events {
        let versions = (built(7, None), built(3, None));
        hashes((lowest, highest), versions, (Level::Full, true))
    }

    /// The positions below `[4]` that [`hashes`] gives at the summary level.
    fn path(
        values: (&str, &str),
        versions: (Version<'static>, Version<'static>),
        deciding: bool,
    ) -> Vec<Vec<u64>> {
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

    /// DK2-010, draft-12 §14.7, ADR 0096: each Message-Instance by `m=`, and the instance that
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

    /// DK2-007, DK2-010, draft-12 §14.2, §14.7, ADR 0096: the highest `m=` with the combined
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
        let (matching, held) = (good("sha256", sha256), holding(&good("sha256", sha256)));
        let versions = (Version::NotBuilt, built(3, Some(BODY_STEP)));
        let events = hashes((&matching, &held), versions, (Level::Full, true));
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

    /// TRC-004, draft-12 §14.1, ADR 0096: at the summary level, the hashes, the instance that
    /// decided and the sets its result names, once every check before the hashes passed
    /// (STEP-221).
    #[test]
    fn step_221_the_decided_path() {
        let sha256 = HashAlgorithm::Sha256;
        let (matching, differing) = (good("sha256", sha256), bad_body("sha256", sha256));
        let failing = (differing.as_str(), matching.as_str());
        let mut decided = vec![HASHES.to_vec(), INSTANCE.to_vec()];
        decided.extend([hash_step(2), FIRST.to_vec()]);
        assert_eq!(path(failing, both_built(), true), decided);
        assert!(path(failing, both_built(), false).is_empty());
        let held = holding(&matching);
        let passing = (matching.as_str(), held.as_str());
        let broken = (Version::NotBuilt, built(3, Some(BODY_STEP)));
        let recipe = [HIGHEST.as_slice(), &[4]].concat();
        let past_end = [recipe.as_slice(), &[1]].concat();
        let holder = vec![HASHES.to_vec(), HIGHEST.to_vec(), recipe, past_end];
        assert_eq!(path(passing, broken, true), holder);
        assert!(path(passing, both_built(), true).is_empty());
    }

    /// Both versions built, with 7 and 3 canonical octets.
    fn both_built() -> (Version<'static>, Version<'static>) {
        (built(7, None), built(3, None))
    }

    /// The position of child `child` of `m=1`: its header hash for 1, its body hash for 2.
    fn hash_step(child: u64) -> Vec<u64> {
        [INSTANCE.as_slice(), &[child]].concat()
    }

    /// The positions of the children of `parent` in `events`.
    fn children(events: &Events, parent: &[u64]) -> Vec<Vec<u64>> {
        let mut positions = Vec::new();
        for (position, _) in events {
            if position.len() == parent.len() + 1 && position.starts_with(parent) {
                positions.push(position.clone());
            }
        }
        positions
    }

    /// HCN-009, TRC-010, draft-12 §6.1, §6.2: each built version gets its header hash and its
    /// body hash, and only the highest instance's body hash describes the body as received
    /// (STEP-228).
    #[test]
    fn step_228_the_hash_steps_of_each_instance() {
        let matching = good("sha256", HashAlgorithm::Sha256);
        let events = pair(&matching, &matching);
        for (instance, octets) in [(INSTANCE, 7), (HIGHEST, 3)] {
            let header_hash = [instance.as_slice(), &[1]].concat();
            let code = [r#""code":"dkim2.header_hash""#];
            holds(&events, &header_hash, &code, &[]);
            let lines = children(&events, &header_hash);
            assert_eq!(lines.len(), 3, "{lines:?}");
            for line in &lines {
                holds(&events, line, &[r#""code":"dkim2.left_out_line""#], &[]);
            }
            let body_hash = [instance.as_slice(), &[2]].concat();
            let counted = format!(r#""octets":{octets}"#);
            holds(
                &events,
                &body_hash,
                &[r#""code":"dkim2.body_hash""#, &counted],
                &[],
            );
        }
        assert!(children(&events, &hash_step(2)).is_empty());
        let highest = [HIGHEST.as_slice(), &[2]].concat();
        let empty = [highest.as_slice(), &[2]].concat();
        holds(&events, &empty, &[r#""code":"body.empty_lines""#], &[]);
        assert_eq!(children(&events, &highest), [empty]);
    }

    /// TRC-004, draft-12 §14.7, ADR 0088: the header hash or the body hash of the instance that
    /// decided is on the path when a set its result names differs in that hash (STEP-229).
    #[test]
    fn step_229_the_hash_steps_on_the_decided_path() {
        let (sha256, sha512) = (HashAlgorithm::Sha256, HashAlgorithm::Sha512);
        let matching = good("sha256", sha256);
        let header = bad_header("sha256", sha256);
        let top = vec![HASHES.to_vec(), INSTANCE.to_vec()];
        let mut decided = top.clone();
        decided.extend([hash_step(1), FIRST.to_vec()]);
        assert_eq!(path((&header, &matching), both_built(), true), decided);
        let groups = format!("{header}|{}", bad_body("sha512", sha512));
        let mut decided = top.clone();
        decided.extend([hash_step(1), hash_step(2), FIRST.to_vec(), SECOND.to_vec()]);
        assert_eq!(path((&groups, &matching), both_built(), true), decided);
        let unknown = good("sha1", sha256);
        let mut decided = top;
        decided.push(FIRST.to_vec());
        assert_eq!(path((&unknown, &matching), both_built(), true), decided);
    }

    /// DK2-004, DK2-008, ADR 0087, draft-12 §12.1: each instance above `m=1` has its recipes after
    /// its hash-sets, with the chain's notes under their steps (STEP-235).
    #[test]
    fn step_235_the_recipes_of_each_instance() {
        let matching = good("sha256", HashAlgorithm::Sha256);
        let lowest = with_recipes(&matching, r#"{"h":{"subject":[]}}"#);
        let highest = with_recipes(&matching, r#"{"b":[{"c":[1,2]}]}"#);
        let notes = [(2, Note::AddedLineEnding { step: 0, line: 2 })];
        let full = (Level::Full, true);
        let events = noted((&lowest, &highest), both_built(), full, &notes);
        let recipe = [HIGHEST.as_slice(), &[4]].concat();
        has(
            &events,
            &recipe,
            ("dkim2.recipe", "applied"),
            r#"{"kind":"body"}"#,
        );
        let copied = [recipe.as_slice(), &[1]].concat();
        let params = r#"{"key":"c","start":"1","end":"2","count":2}"#;
        has(&events, &copied, ("dkim2.recipe_step", "applied"), params);
        let note = [copied.as_slice(), &[1]].concat();
        let added = ("dkim2.added_line_ending", None);
        has_step(&events, &note, added, r#"{"line":2}"#);
        assert!(at(&events, &[INSTANCE.as_slice(), &[4]].concat()).is_none());
    }

    /// A version below a null body recipe: the hashes of [`both`] without those of a body.
    fn bodiless() -> Version<'static> {
        let Version::Built {
            mut computed,
            header,
            broken,
        } = built(0, None)
        else {
            panic!("the version isn't built");
        };
        computed.body = None;
        Version::Built {
            computed,
            header,
            broken,
        }
    }

    /// DK2-004, DK2-007, draft-12 §5.2, §13: a null body recipe, and the version below it, whose
    /// header hash alone is compared and whose body recipe has nothing to read (STEP-284).
    #[test]
    fn step_284_an_instance_below_a_null_body_recipe() {
        let sha256 = HashAlgorithm::Sha256;
        let (matching, other_body) = (good("sha256", sha256), bad_body("sha256", sha256));
        let (body, full) = (r#"{"kind":"body"}"#, (Level::Full, true));
        let null = with_recipes(&matching, r#"{"b":null}"#);
        let events = hashes((&other_body, &null), (bodiless(), built(3, None)), full);
        has(&events, &HASHES, (HASHES_CODE, "passed"), "{}");
        let recipe = [HIGHEST.as_slice(), &[4]].concat();
        has(&events, &recipe, ("dkim2.recipe", "null"), body);
        assert!(at(&events, &[INSTANCE.as_slice(), &[2]].concat()).is_none());
        let header = set(1, "sha256", r#","header":"match""#);
        has(&events, &FIRST, (HASH_SET, "passed"), &header);
        let steps = with_recipes(&matching, r#"{"b":[{"c":[1,2]}]}"#);
        let events = hashes((&matching, &steps), (bodiless(), bodiless()), full);
        has(&events, &recipe, ("dkim2.recipe", "skipped"), body);
        let copy = [recipe.as_slice(), &[1]].concat();
        let params = r#"{"key":"c","start":"1","end":"2"}"#;
        has(&events, &copy, ("dkim2.recipe_step", "skipped"), params);
    }

    /// STEP-253, TRC-004, ADR 0088, ADR 0096, draft-12 §14.7: the step that decides the hashes.
    #[test]
    fn step_253_the_step_that_decides() {
        let recipes = concat!(
            r#"{"h":{"subject":[{"c":[1,1]},{"c":[2,2]}]},"#,
            r#""b":[{"c":[1,1]},{"c":[5,5]}]}"#
        );
        let highest = with_recipes("sha256:AAAA:BBBB,sha512:CCCC:DDDD", recipes);
        let (_, fields) = two("sha256:AAAA:BBBB", &highest);
        let at = fields.instance_order[1];
        let second = fields.instances[at].field.hashes.first.rest[0]
            .algorithm
            .clone();
        let cases = [
            (
                Failed::HeaderMismatch { algorithm: second },
                vec![4, 5, 2, 4],
            ),
            (Failed::NoGroupPassed, vec![4, 5, 2]),
            (recipe(Recipe::Header(0)), vec![4, 5, 2, 5, 2]),
            (recipe(Recipe::Body), vec![4, 5, 2, 6, 2]),
        ];
        for (failed, expected) in cases {
            let failed = InstanceFailed { at, failed };
            assert_eq!(failed_step(&fields, &failed), expected, "{failed:?}");
        }
    }

    /// A failure of the recipe step 1 of `recipe`.
    fn recipe(recipe: Recipe) -> Failed {
        let step = BrokenStep { recipe, step: 1 };
        Failed::Recipe { step }
    }
}
