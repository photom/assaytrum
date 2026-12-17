//! The trace steps of draft-09 §14.7: a `dkim2.hash_set` for each hash-set of a Message-Instance
//! (TRC-002, DK2-010).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use core::ops::Range;

use super::codes::{Dkim2Code, keyword, sender_data, step};
use super::fields::instance::MessageInstance;
use super::hashes::{Computed, Failed, SetHashes, compare, named, set_hashes};
use crate::Value;
use crate::tags::groups::HashValues;
use crate::trace::recorder::Recorder;

/// The cite of `dkim2.hash_set`.
const SET_CITES: [&str; 1] = ["draft-ietf-dkim-dkim2-spec-09 §14.7"];

/// The child number before the first hash-set: children 1 and 2 of `dkim2.instance` are its
/// header hash and its body hash.
const BEFORE_SETS: u64 = 2;

/// A Message-Instance field and what it reads to.
type Instance<'a> = (&'a [u8], &'a MessageInstance);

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
            match failed.fails() {
                true => "fail",
                false => "permerror",
            }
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
    use super::record_hash_sets;
    use crate::crypto::HashAlgorithm;
    use crate::dkim2::codes::{Dkim2Code, step};
    use crate::dkim2::field_steps::tests::{Events, events, has};
    use crate::dkim2::fields::instance::read;
    use crate::dkim2::hashes::tests::{bad_body, bad_header, both, good};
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
        let text = format!("{state}: Message-Instance m=1 {problem}");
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
}
