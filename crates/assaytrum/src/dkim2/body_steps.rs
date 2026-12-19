//! The trace step of the DKIM2 body hash of one version (draft-09 §6.1, TRC-010):
//! `dkim2.body_hash`, with the `body.*` steps of the body as received under the highest
//! Message-Instance.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use super::codes::{Dkim2Code, step};
use super::hashes::Computed;
use crate::Value;
use crate::canonical::codes::record_body_facts;
use crate::canonical::places::BodyFacts;
use crate::trace::recorder::Recorder;

/// The child of `dkim2.instance` that `dkim2.body_hash` is.
const BODY_HASH: u64 = 2;

/// The cite of `dkim2.body_hash`, which the `body.*` steps under it add to their own.
const HASH_CITES: [&str; 1] = ["draft-ietf-dkim-dkim2-spec-09 §6.1"];

/// Records the body hash of a version at child 2 of its `dkim2.instance` at `instance`, which
/// `decided` puts on the decided path or not: the body digests of `computed` over `octets`
/// canonical octets, and the `body.*` steps of `facts`, the facts of the body as received, which
/// only the highest instance has.
pub(crate) fn record_body_hash(
    recorder: &mut Recorder,
    (instance, decided): (&[u64], bool),
    (computed, octets): (&Computed, u64),
    facts: Option<&BodyFacts>,
) {
    if !recorder.records() {
        return;
    }
    let body_hash = [instance, &[BODY_HASH]].concat();
    if let Some(facts) = facts {
        record_body_facts(recorder, (&body_hash, &HASH_CITES), facts);
    }
    let sha256 = Value::Hash(computed.sha256.body.as_bytes().to_vec());
    let sha512 = Value::Hash(computed.sha512.body.as_bytes().to_vec());
    let octets = Value::Count(octets);
    let params = [("sha256", sha256), ("sha512", sha512), ("octets", octets)];
    let (code, cites) = (&Dkim2Code::BodyHash, &HASH_CITES);
    recorder.record(&step(&body_hash, code, None, &params, cites, decided));
}

#[cfg(test)]
mod tests {
    use super::record_body_hash;
    use crate::Level;
    use crate::base64;
    use crate::canonical::body::{BodyCanonicalizer, BodyMode};
    use crate::dkim2::codes::{Dkim2Code, step};
    use crate::dkim2::field_steps::tests::{Events, at, events, has_step, holds};
    use crate::dkim2::hashes::tests::both;
    use crate::trace::recorder::Recorder;

    /// The body of STEP-225: `A`, a bare CR, `B`, then two CRLFs.
    const BODY: &[u8] = b"A\rB\r\n\r\n";

    /// The positions of the instance and of its body hash.
    const INSTANCE: [u64; 3] = [4, 5, 1];
    const BODY_HASH: [u64; 4] = [4, 5, 1, 2];

    /// The steps that recording the body hash of [`BODY`] gives at `level`, with the body hash
    /// on the decided path or not, as the body as received when `current`. At the summary level,
    /// stand-ins for the steps above it are on the path.
    fn steps((level, decided): (Level, bool), current: bool) -> Events {
        let mut canonicalizer = BodyCanonicalizer::with_place_count(BodyMode::Simple, None, 16);
        let mut output = [0_u8; 64];
        assert_eq!(canonicalizer.update(BODY, &mut output).read, BODY.len());
        let mut tail = canonicalizer.finish();
        while !tail.drain(&mut output).complete {}
        let facts = if current { tail.facts() } else { None };
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let hashed = (&both(), tail.canonical_len());
        record_body_hash(&mut recorder, (INSTANCE.as_slice(), decided), hashed, facts);
        if level == Level::Summary {
            for end in 1..=3 {
                let above = step(&INSTANCE[..end], &Dkim2Code::Key, None, &[], &[], true);
                recorder.record(&above);
            }
        }
        events(&mut recorder)
    }

    /// The position of child `child` of the body hash.
    fn child(child: u64) -> Vec<u64> {
        [BODY_HASH.as_slice(), &[child]].concat()
    }

    /// The parameters of `dkim2.body_hash` with the body digests of [`both`] over `octets`.
    fn digests(octets: u64) -> String {
        let computed = both();
        let (mut sha256, mut sha512) = (Vec::new(), Vec::new());
        base64::encode(computed.sha256.body.as_bytes(), &mut sha256);
        base64::encode(computed.sha512.body.as_bytes(), &mut sha512);
        let sha256 = String::from_utf8(sha256).unwrap();
        let sha512 = String::from_utf8(sha512).unwrap();
        format!(r#"{{"sha256":"{sha256}","sha512":"{sha512}","octets":{octets}}}"#)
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

    /// TRC-010, DK2-006, STR-011, draft-09 §6.1: the body hash of the body as received, with
    /// its digests and octets, and the body steps under it, which also cite §6.1 (STEP-225).
    #[test]
    fn step_225_the_body_hash_of_the_body_as_received() {
        let events = steps((Level::Full, true), true);
        has_step(&events, &BODY_HASH, ("dkim2.body_hash", None), &digests(5));
        let cite = r#""cite":["draft-ietf-dkim-dkim2-spec-09 §6.1"]"#;
        assert!(at(&events, &BODY_HASH).unwrap().contains(cite));
        let end =
            r#""cite":["RFC 6376 §3.4.3","RFC 6376 §3.4.4","draft-ietf-dkim-dkim2-spec-09 §6.1"]"#;
        let empty = [r#""code":"body.empty_lines""#, r#""lines":1"#, end];
        holds(&events, &child(2), &empty, &[]);
        let cites =
            r#""cite":["RFC 5322 §2.3","RFC 5321 §2.3.8","draft-ietf-dkim-dkim2-spec-09 §6.1"]"#;
        let bare = [
            r#""kind":"caution","code":"body.bare_cr_lf""#,
            r#""cr":1,"lf":0"#,
            cites,
        ];
        holds(&events, &child(6), &bare, &[]);
        assert_eq!(below(&events), [child(2), child(6), BODY_HASH.to_vec()]);
    }

    /// TRC-010, DK2-006, draft-09 §6.1: the body hash of a lower version has no body steps
    /// (STEP-226).
    #[test]
    fn step_226_the_body_hash_of_a_lower_version() {
        let events = steps((Level::Full, true), false);
        has_step(&events, &BODY_HASH, ("dkim2.body_hash", None), &digests(5));
        assert_eq!(below(&events), [BODY_HASH.to_vec()]);
    }

    /// TRC-004, TRC-010: at the summary level the body hash is on the path when the caller
    /// decides so, and its caution always is (STEP-227).
    #[test]
    fn step_227_the_body_hash_in_the_summary() {
        let decided = steps((Level::Summary, true), true);
        assert_eq!(below(&decided), [BODY_HASH.to_vec(), child(6)]);
        let not_decided = steps((Level::Summary, false), true);
        assert_eq!(below(&not_decided), [child(6)]);
    }
}
