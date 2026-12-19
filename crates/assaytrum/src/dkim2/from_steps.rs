//! The trace steps of the From check of draft-09 §11 and §14.8: `dkim2.from`, and a
//! `dkim2.from_version` for each version (ADR 0092).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use std::collections::BTreeMap;

use super::authentic::{FromCheck, FromFailed, Matched, Unauthentic};
use super::codes::{Dkim2Code, SLOT, count, keyword, sender_data, step};
use super::custody::digits;
use super::fields::set::Fields;
use super::signature_steps::state_outcome;
use crate::Value;
use crate::tags::groups::OneOrMore;
use crate::trace::recorder::Recorder;
use crate::trace::wide;

/// The child number of `dkim2.from` under `dkim2.verify`.
const FROM: u64 = 6;

/// The cites of `dkim2.from`.
const FROM_CITES: [&str; 2] = [
    "draft-ietf-dkim-dkim2-spec-09 §11",
    "draft-ietf-dkim-dkim2-spec-09 §14.8",
];

/// The cites of `dkim2.from_version`, then with a match of a subdomain.
const VERSION_CITES: [&str; 3] = [
    "draft-ietf-dkim-dkim2-spec-09 §7.1",
    "draft-ietf-dkim-dkim2-spec-09 §11",
    "draft-ietf-dkim-dkim2-spec-09 §14.8",
];
const SUBDOMAIN_CITES: [&str; 4] = [
    "draft-ietf-dkim-dkim2-spec-09 §7.1",
    "draft-ietf-dkim-dkim2-spec-09 §11",
    "draft-ietf-dkim-dkim2-spec-09 §11.1",
    "draft-ietf-dkim-dkim2-spec-09 §14.8",
];

/// The parameters of a step.
type Params = Vec<(&'static str, Value)>;

/// The header section and its DKIM2 fields.
type Source<'a> = (&'a [u8], &'a Fields);

/// Which domain of a match lost its leftmost labels (draft-09 §7.1 item 3).
#[derive(Debug, Clone, Copy)]
enum Direction {
    /// The From domain, which then matches `d=`.
    FromDomain,
    /// `d=`, which then matches the From domain, so that `d=` is a subdomain of it.
    Subdomain,
}

/// What the From check did with one version.
#[derive(Debug, Clone, Copy)]
enum Read<'c> {
    /// It checked the version.
    Checked(&'c FromCheck),
    /// The version has the From fields of the version before.
    Unchanged,
    /// The version comes before the one that the `m=` of `i=1` names.
    Unsigned,
}

/// Records `dkim2.from` for `checks`, the From checks of the versions that the check read, in
/// any order, which combine to `combined`, with a `dkim2.from_version` for each version of
/// `fields`, read from the header section `raw`. `deciding` says whether every check before the
/// From check passed.
pub(crate) fn record_from(
    recorder: &mut Recorder,
    deciding: bool,
    (raw, fields): Source<'_>,
    (checks, combined): (&OneOrMore<FromCheck>, &Result<(), FromFailed>),
) {
    if !recorder.records() {
        return;
    }
    // §11: the check reads the version that the `m=` of `i=1` names first, and only later ones.
    let mut first = checks.first.relevant.version;
    let mut read = BTreeMap::new();
    for check in checks {
        first = first.min(check.relevant.version);
        read.insert(check.relevant.version, check);
    }
    let decided = match combined {
        Ok(()) => None,
        Err(failed) => Some(failed.relevant.version),
    };
    for version in 1..=fields.instances.len() {
        let position = [SLOT, FROM, wide(version)];
        let what = match read.get(&version) {
            Some(check) => Read::Checked(check),
            None if version < first => Read::Unsigned,
            None => Read::Unchanged,
        };
        let on_path = deciding && decided == Some(version);
        record_version(recorder, (&position, on_path), (raw, fields), what);
    }
    let mut params = Vec::new();
    let outcome = match combined {
        Ok(()) => "passed",
        Err(failed) => {
            params.push(("version", count(failed.relevant.version)));
            state_outcome(failed.state())
        }
    };
    let position = [SLOT, FROM];
    let decided = deciding && decided.is_some();
    let (code, cites) = (&Dkim2Code::From, FROM_CITES.as_slice());
    let step = step(&position, code, Some(outcome), &params, cites, decided);
    recorder.record(&step);
}

/// Records the `dkim2.from_version` at `position` of a version that the check did `what` with.
/// `decided` says whether it decides the From check.
fn record_version(
    recorder: &mut Recorder,
    (position, decided): (&[u64], bool),
    source: Source<'_>,
    what: Read<'_>,
) {
    let mut params = Vec::new();
    let (outcome, cites) = match what {
        Read::Checked(check) => checked(&mut params, source, check),
        Read::Unchanged => ("unchanged", VERSION_CITES.as_slice()),
        Read::Unsigned => ("unsigned", VERSION_CITES.as_slice()),
    };
    let code = &Dkim2Code::FromVersion;
    let step = step(position, code, Some(outcome), &params, cites, decided);
    recorder.record(&step);
}

/// Adds the parameters of the version that `check` read, and gives its outcome and cites.
fn checked(
    params: &mut Params,
    (raw, fields): Source<'_>,
    check: &FromCheck,
) -> (&'static str, &'static [&'static str]) {
    let at = check.relevant.at;
    if let Some(digits) = digits(raw, fields, at) {
        params.push(("number", Value::Number(digits.to_owned())));
    }
    if let Some(placed) = fields.signatures.get(at)
        && let Some(value) = raw.get(placed.value.clone())
        && let Some(signing) = value.get(placed.field.domain.written.clone())
    {
        params.push(("signing_domain", sender_data(signing)));
    }
    let why = match &check.result {
        Ok(Matched::Authentic { removed, domain }) => {
            let cites = push_match(params, (Direction::FromDomain, *removed, domain));
            return ("authentic", cites);
        }
        Ok(Matched::Subdomain { removed, domain }) => {
            let cites = push_match(params, (Direction::Subdomain, *removed, domain));
            return ("authentic", cites);
        }
        Err(why) => why,
    };
    let cites = match why {
        Unauthentic::Fields(_) => VERSION_CITES.as_slice(),
        Unauthentic::Policy {
            removed, domain, ..
        } => push_match(params, (Direction::Subdomain, *removed, domain)),
    };
    if let Some(text) = why.draft_text(raw, fields, at) {
        params.push(("draft_text", sender_data(text.as_bytes())));
    }
    (state_outcome(why.state()), cites)
}

/// Adds `domain`, the From domain, `match` for `direction`, and `removed`, the labels gone, and
/// gives the cites of the version.
fn push_match(
    params: &mut Params,
    (direction, removed, domain): (Direction, usize, &str),
) -> &'static [&'static str] {
    let (kind, cites) = match direction {
        Direction::FromDomain => ("from_domain", VERSION_CITES.as_slice()),
        Direction::Subdomain => ("subdomain", SUBDOMAIN_CITES.as_slice()),
    };
    params.push(("domain", sender_data(domain.as_bytes())));
    params.push(("match", keyword(kind)));
    params.push(("removed", count(removed)));
    cites
}

#[cfg(test)]
mod tests {
    use super::record_from;
    use crate::dkim2::authentic::{
        FromCheck, Matched, NotAuthentic, Relevant, Unauthentic, combine,
    };
    use crate::dkim2::codes::{Dkim2Code, step};
    use crate::dkim2::field_steps::tests::{Events, events, has, holds};
    use crate::dkim2::fields::set::read;
    use crate::dkim2::policy::PolicyFailure;
    use crate::header::section::split;
    use crate::tags::groups::OneOrMore;
    use crate::trace::recorder::Recorder;
    use crate::{Level, Limits};

    /// One version that the check read: the version, the `i=` of its signature, and its result.
    type Read = (usize, usize, Result<Matched, Unauthentic>);

    /// A header section with the Message-Instance fields `m=1` to `m=<instances>`, and a
    /// DKIM2-Signature field for each `i=`, `m=` and `d=` of `signatures`.
    fn header(instances: u64, signatures: &[(u64, u64, &str)]) -> String {
        let mut raw = String::new();
        for number in (1..=instances).rev() {
            let line = format!("Message-Instance: m={number}; h=sha256:AAAA:BBBB\r\n");
            raw.push_str(&line);
        }
        for (sequence, instance, domain) in signatures.iter().rev() {
            raw.push_str(&format!(
                "DKIM2-Signature: i={sequence}; m={instance}; t=1700000000; \
                 s=one:rsa-sha256:AAAA; d={domain}; mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg==\r\n"
            ));
        }
        raw
    }

    /// The steps of the From check of `versions` in the header section `raw`, at `level`, with
    /// `deciding`. At the summary level, a stand-in top step at `[4]` keeps the path.
    fn from(raw: &str, versions: Vec<Read>, (level, deciding): (Level, bool)) -> Events {
        let bytes = raw.as_bytes();
        let fields = read(bytes, &split(bytes), &Limits::default());
        let fields = fields.unwrap().unwrap();
        let mut checks = Vec::new();
        for (version, sequence, result) in versions {
            let at = fields.signature_order[sequence - 1];
            let relevant = Relevant { version, at };
            checks.push(FromCheck { relevant, result });
        }
        let mut checks = checks.into_iter();
        let first = checks.next().unwrap();
        let rest: Vec<FromCheck> = checks.collect();
        let checks = OneOrMore { first, rest };
        let combined = combine(&checks);
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let (source, result) = ((bytes, &fields), (&checks, &combined));
        record_from(&mut recorder, deciding, source, result);
        if level == Level::Summary {
            recorder.record(&step(&[4], &Dkim2Code::Key, None, &[], &[], false));
        }
        events(&mut recorder)
    }

    /// The From domain `domain`, which matches `d=` once its `removed` labels are gone.
    fn authentic(removed: usize, domain: &str) -> Result<Matched, Unauthentic> {
        let domain = String::from(domain);
        Ok(Matched::Authentic { removed, domain })
    }

    /// `d=`, which matches the From domain `domain` once its `removed` labels are gone, and
    /// whose Domain Policy Record authorized it.
    fn subdomain(removed: usize, domain: &str) -> Result<Matched, Unauthentic> {
        let domain = String::from(domain);
        Ok(Matched::Subdomain { removed, domain })
    }

    /// `text` as data from the sender.
    fn data(text: &str) -> String {
        format!(r#"{{"text":"{text}","from":["sender"]}}"#)
    }

    /// The parameters of a version read against `i=<number>` with `d=<signing>`, then the
    /// members `more`.
    fn version(number: &str, signing: &str, more: &str) -> String {
        let signing = data(signing);
        format!(r#"{{"number":"{number}","signing_domain":{signing}{more}}}"#)
    }

    /// The members of a match of the From domain `domain` by `kind`, with `removed` labels gone.
    fn matched(domain: &str, kind: &str, removed: usize) -> String {
        let domain = data(domain);
        format!(r#","domain":{domain},"match":"{kind}","removed":{removed}"#)
    }

    /// The signatures `i=1` with `m=1` and `i=2` with `m=3`, both with `d=void.test`.
    const THREE: &[(u64, u64, &str)] = &[(1, 1, "void.test"), (2, 3, "void.test")];

    /// The one signature `i=1` with `m=2` and `d=mail.void.test`.
    const LATE: &[(u64, u64, &str)] = &[(1, 2, "mail.void.test")];

    /// DK2-012, draft-09 §11, §14.8, ADR 0092: every version, read or not (STEP-236).
    #[test]
    fn step_236_every_version() {
        let versions = vec![
            (1, 1, authentic(0, "void.test")),
            (3, 2, authentic(1, "mail.void.test")),
        ];
        let events = from(&header(3, THREE), versions, (Level::Full, true));
        has(&events, &[4, 6], ("dkim2.from", "passed"), "{}");
        let code = "dkim2.from_version";
        let exact = matched("void.test", "from_domain", 0);
        let first = version("1", "void.test", &exact);
        has(&events, &[4, 6, 1], (code, "authentic"), &first);
        holds(&events, &[4, 6, 1], &["§7.1", "§11", "§14.8"], &["§11.1"]);
        has(&events, &[4, 6, 2], (code, "unchanged"), "{}");
        let parent = matched("mail.void.test", "from_domain", 1);
        let third = version("2", "void.test", &parent);
        has(&events, &[4, 6, 3], (code, "authentic"), &third);
    }

    /// DK2-012, draft-09 §11.1, ADR 0092: a version below the first signature, and a match of a
    /// subdomain (STEP-237).
    #[test]
    fn step_237_unsigned_and_a_subdomain() {
        let versions = vec![(2, 1, subdomain(1, "void.test"))];
        let events = from(&header(2, LATE), versions, (Level::Full, true));
        let code = "dkim2.from_version";
        has(&events, &[4, 6, 1], (code, "unsigned"), "{}");
        let up = matched("void.test", "subdomain", 1);
        let second = version("1", "mail.void.test", &up);
        has(&events, &[4, 6, 2], (code, "authentic"), &second);
        holds(&events, &[4, 6, 2], &["§11.1"], &[]);
    }

    /// The member `draft_text` with `text`.
    fn text(text: &str) -> String {
        format!(r#","draft_text":{}"#, data(text))
    }

    /// The From checks of STEP-238 that fail: two From fields in version 1, and a From domain in
    /// version 3 that matches neither way.
    fn failed() -> Vec<Read> {
        let several = Unauthentic::Fields(NotAuthentic::SeveralFields { count: 2 });
        let domain = String::from("other.test");
        let other = Unauthentic::Fields(NotAuthentic::NoMatch { domain });
        vec![(1, 1, Err(several)), (3, 2, Err(other))]
    }

    /// DK2-012, draft-09 §14.8, ADR 0092: failures, and the lowest version that decides
    /// (STEP-238).
    #[test]
    fn step_238_the_version_that_decides() {
        let events = from(&header(3, THREE), failed(), (Level::Full, true));
        let code = "dkim2.from_version";
        let several = "FAIL: DKIM2-Signature i=1 From has more than one address";
        let first = version("1", "void.test", &text(several));
        has(&events, &[4, 6, 1], (code, "fail"), &first);
        let other = "FAIL: DKIM2-Signature i=2 matching From is not authentic";
        let third = version("2", "void.test", &text(other));
        has(&events, &[4, 6, 3], (code, "fail"), &third);
        has(&events, &[4, 6], ("dkim2.from", "fail"), r#"{"version":1}"#);
        let failure = PolicyFailure::Failed(None);
        let policy = Unauthentic::Policy {
            removed: 1,
            domain: String::from("void.test"),
            failure,
        };
        let versions = vec![(2, 1, Err(policy))];
        let events = from(&header(2, LATE), versions, (Level::Full, true));
        let unavailable = "TEMPERROR: DKIM2-Signature i=1 policy for void.test unavailable";
        let text = text(unavailable);
        let up = format!("{}{text}", matched("void.test", "subdomain", 1));
        let second = version("1", "mail.void.test", &up);
        has(&events, &[4, 6, 2], (code, "temperror"), &second);
        let temporary = r#"{"version":2}"#;
        has(&events, &[4, 6], ("dkim2.from", "temperror"), temporary);
    }

    /// The positions below `[4]` that the From checks of STEP-238 that fail give at the summary
    /// level, with `deciding`.
    fn path(deciding: bool) -> Vec<Vec<u64>> {
        let mut positions = Vec::new();
        for (position, _) in from(&header(3, THREE), failed(), (Level::Summary, deciding)) {
            if position.len() > 1 {
                positions.push(position);
            }
        }
        positions
    }

    /// TRC-004, draft-09 §14.1, ADR 0092: the version that decided is on the path (STEP-239).
    #[test]
    fn step_239_the_decided_path() {
        assert_eq!(path(true), [vec![4, 6], vec![4, 6, 1]]);
        assert_eq!(path(false), Vec::<Vec<u64>>::new());
    }
}
